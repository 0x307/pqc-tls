//! Shared Pure-PQ Mutual TLS 1.3 (`ML-KEM-768` + RFC 9881 `ML-DSA-65`) Provider,
//! Client, and Server Configuration Builder.
//!
//! Eliminates duplicated `rustls::crypto::CryptoProvider` shims across downstream consumers:
//! - Key Exchange: strictly pure `NamedGroup::MLKEM768` (`pqc-kem` FIPS 203, zero X25519)
//! - Mutual X.509v3 Authentication: strictly `SignatureScheme::ML_DSA_65` (`pqc-certs` + `pqc-sig` FIPS 204)
//! - Symmetric Framing & AEADs: TLS 1.3 only, 256-bit suites (`TLS13_AES_256_GCM_SHA384` / `TLS13_CHACHA20_POLY1305_SHA256`)
//! - Zero session resumption, zero 0-RTT early data, explicit ALPN verification

use std::fmt;
use std::sync::Arc;

use pqc_certs::crypto::verify_signature_ctx;
use pqc_certs::{PqcSigner, PurePqcPolicy};
use pqc_kem::fips203::MlKem768Keypair;
use pqc_kem::types::{KemAlgorithm, KemCiphertext, KemPublicKey};
use pqc_sig::types::{SigAlgorithm, SigPublicKey, Signature};
use rustls::crypto::{
    ActiveKeyExchange, CompletedKeyExchange, CryptoProvider, KeyProvider, SharedSecret,
    SupportedKxGroup, WebPkiSupportedAlgorithms,
};
use rustls::pki_types::{
    alg_id, AlgorithmIdentifier, CertificateDer, InvalidSignature, PrivateKeyDer,
    SignatureVerificationAlgorithm, SubjectPublicKeyInfoDer,
};
use rustls::server::WebPkiClientVerifier;
use rustls::sign::{Signer, SigningKey};
use rustls::{
    ClientConfig, CommonState, NamedGroup, ProtocolVersion, RootCertStore, ServerConfig,
    SignatureAlgorithm, SignatureScheme,
};
use x509_cert::der::asn1::BitString;
use x509_cert::der::Encode;
use x509_cert::spki::{AlgorithmIdentifierOwned, SubjectPublicKeyInfoOwned};

use crate::{crypto_provider, KeyExchange, TlsError, ML_DSA_65_OID};

/// Leaf certificate and PKCS#8 `ML-DSA-65` private key for a pure-PQ mTLS 1.3 endpoint.
#[derive(Debug)]
pub struct PurePqIdentity {
    /// DER-encoded RFC 9881 `ML-DSA-65` leaf X.509v3 certificate.
    pub leaf: CertificateDer<'static>,
    /// DER-encoded PKCS#8 `ML-DSA-65` private key.
    pub private_key: PrivateKeyDer<'static>,
}

#[derive(Debug)]
struct PurePqKemGroup;

impl SupportedKxGroup for PurePqKemGroup {
    fn start(&self) -> Result<Box<dyn ActiveKeyExchange>, rustls::Error> {
        let key = MlKem768Keypair::generate(&mut rand::rngs::OsRng)
            .map_err(|_| rustls::Error::FailedToGetRandomBytes)?;
        let public = key.public_key().bytes;
        Ok(Box::new(PurePqShare { key, public }))
    }

    fn start_and_complete(&self, peer: &[u8]) -> Result<CompletedKeyExchange, rustls::Error> {
        if peer.len() != KemAlgorithm::MlKem768.public_key_size() {
            return Err(rustls::Error::PeerMisbehaved(
                rustls::PeerMisbehaved::InvalidKeyShare,
            ));
        }
        let (ct, secret) = MlKem768Keypair::encapsulate(
            &mut rand::rngs::OsRng,
            &KemPublicKey::new(KemAlgorithm::MlKem768, peer.to_vec()),
        )
        .map_err(|_| rustls::Error::PeerMisbehaved(rustls::PeerMisbehaved::InvalidKeyShare))?;
        Ok(CompletedKeyExchange {
            group: self.name(),
            pub_key: ct.bytes,
            secret: SharedSecret::from(secret.as_bytes()),
        })
    }

    fn name(&self) -> NamedGroup {
        NamedGroup::MLKEM768
    }
}

struct PurePqShare {
    key: MlKem768Keypair,
    public: Vec<u8>,
}

impl ActiveKeyExchange for PurePqShare {
    fn complete(self: Box<Self>, peer: &[u8]) -> Result<SharedSecret, rustls::Error> {
        if peer.len() != KemAlgorithm::MlKem768.ciphertext_size() {
            return Err(rustls::Error::PeerMisbehaved(
                rustls::PeerMisbehaved::InvalidKeyShare,
            ));
        }
        let secret = self
            .key
            .decapsulate(&KemCiphertext::new(KemAlgorithm::MlKem768, peer.to_vec()))
            .map_err(|_| rustls::Error::PeerMisbehaved(rustls::PeerMisbehaved::InvalidKeyShare))?;
        Ok(SharedSecret::from(secret.as_bytes()))
    }

    fn pub_key(&self) -> &[u8] {
        &self.public
    }

    fn group(&self) -> NamedGroup {
        NamedGroup::MLKEM768
    }
}

#[derive(Debug)]
struct PurePqKeyProvider;

impl KeyProvider for PurePqKeyProvider {
    fn load_private_key(
        &self,
        private_key: PrivateKeyDer<'static>,
    ) -> Result<Arc<dyn SigningKey>, rustls::Error> {
        let PrivateKeyDer::Pkcs8(pkcs8) = private_key else {
            return Err(rustls::Error::General(
                "pure-PQ TLS requires PKCS#8 private key".into(),
            ));
        };
        let key = PqcSigner::from_pkcs8_der(pkcs8.secret_pkcs8_der())
            .map_err(|_| rustls::Error::General("invalid ML-DSA-65 PKCS#8 key".into()))?;
        let public = key.public_key();
        if public.algorithm != SigAlgorithm::MlDsa65 {
            return Err(rustls::Error::General(
                "pure-PQ TLS requires ML-DSA-65 signing key".into(),
            ));
        }
        let spki = SubjectPublicKeyInfoOwned {
            algorithm: AlgorithmIdentifierOwned {
                oid: ML_DSA_65_OID,
                parameters: None,
            },
            subject_public_key: BitString::from_bytes(&public.bytes)
                .map_err(|_| rustls::Error::General("invalid ML-DSA-65 public key".into()))?,
        }
        .to_der()
        .map_err(|_| rustls::Error::General("SPKI DER encode failed".into()))?;
        Ok(Arc::new(PurePqSigningKey {
            key: Arc::new(key),
            spki,
        }))
    }
}

struct PurePqSigningKey {
    key: Arc<PqcSigner>,
    spki: Vec<u8>,
}

impl fmt::Debug for PurePqSigningKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PurePqSigningKey").finish_non_exhaustive()
    }
}

impl SigningKey for PurePqSigningKey {
    fn choose_scheme(&self, offered: &[SignatureScheme]) -> Option<Box<dyn Signer>> {
        offered
            .contains(&SignatureScheme::ML_DSA_65)
            .then(|| Box::new(PurePqSigner(self.key.clone())) as Box<dyn Signer>)
    }

    fn public_key(&self) -> Option<SubjectPublicKeyInfoDer<'_>> {
        Some(SubjectPublicKeyInfoDer::from(self.spki.as_slice()))
    }

    fn algorithm(&self) -> SignatureAlgorithm {
        SignatureAlgorithm::Unknown(0)
    }
}

struct PurePqSigner(Arc<PqcSigner>);

impl fmt::Debug for PurePqSigner {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PurePqSigner").finish_non_exhaustive()
    }
}

impl Signer for PurePqSigner {
    fn sign(&self, message: &[u8]) -> Result<Vec<u8>, rustls::Error> {
        self.0
            .sign_ctx(&mut rand::rngs::OsRng, b"", message)
            .map(|sig| sig.bytes)
            .map_err(|_| rustls::Error::General("ML-DSA-65 TLS sign failed".into()))
    }

    fn scheme(&self) -> SignatureScheme {
        SignatureScheme::ML_DSA_65
    }
}

#[derive(Debug)]
struct PurePqVerifier;

impl SignatureVerificationAlgorithm for PurePqVerifier {
    fn verify_signature(
        &self,
        public_key: &[u8],
        message: &[u8],
        signature: &[u8],
    ) -> Result<(), InvalidSignature> {
        if public_key.len() != SigAlgorithm::MlDsa65.public_key_size()
            || signature.len() != SigAlgorithm::MlDsa65.signature_size()
        {
            return Err(InvalidSignature);
        }
        verify_signature_ctx(
            &SigPublicKey::new(SigAlgorithm::MlDsa65, public_key.to_vec()),
            b"",
            message,
            &Signature::new(SigAlgorithm::MlDsa65, signature.to_vec()),
            &PurePqcPolicy::strict_module_lattice_level3(),
        )
        .map_err(|_| InvalidSignature)
    }

    fn public_key_alg_id(&self) -> AlgorithmIdentifier {
        alg_id::ML_DSA_65
    }

    fn signature_alg_id(&self) -> AlgorithmIdentifier {
        alg_id::ML_DSA_65
    }
}

const PURE_PQ_VERIFIERS: &[&dyn SignatureVerificationAlgorithm] = &[&PurePqVerifier];

/// Construct the canonical pure-PQ `CryptoProvider`: `ML-KEM-768` + `ML-DSA-65` + 256-bit TLS 1.3 AEADs.
pub fn pure_pq_crypto_provider() -> Arc<CryptoProvider> {
    let mut provider = crypto_provider(KeyExchange::PureMlKem768);
    provider.kx_groups = vec![&PurePqKemGroup];
    provider.key_provider = &PurePqKeyProvider;
    provider.signature_verification_algorithms = WebPkiSupportedAlgorithms {
        all: PURE_PQ_VERIFIERS,
        mapping: &[(SignatureScheme::ML_DSA_65, PURE_PQ_VERIFIERS)],
    };
    Arc::new(provider)
}

fn build_roots(roots: Vec<CertificateDer<'static>>) -> Result<RootCertStore, TlsError> {
    if roots.is_empty() || roots.len() > crate::MAX_CA_CERTS {
        return Err(TlsError::Rustls(
            "root CA bundle must contain 1..=256 certificates".into(),
        ));
    }
    let mut store = RootCertStore::empty();
    for root in roots {
        store
            .add(root)
            .map_err(|e| TlsError::Rustls(format!("invalid CA root: {e}")))?;
    }
    Ok(store)
}

/// Build a pure-PQ mutual TLS 1.3 [`ClientConfig`] (`ML-KEM-768` + `ML-DSA-65`, zero resumption,
/// zero 0-RTT, explicit `alpn`).
pub fn build_pure_pq_client_config(
    roots: Vec<CertificateDer<'static>>,
    identity: PurePqIdentity,
    alpn: &[u8],
) -> Result<Arc<ClientConfig>, TlsError> {
    let root_store = build_roots(roots)?;
    let mut cfg = ClientConfig::builder_with_provider(pure_pq_crypto_provider())
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|e| TlsError::Rustls(e.to_string()))?
        .with_root_certificates(root_store)
        .with_client_auth_cert(vec![identity.leaf], identity.private_key)
        .map_err(|e| TlsError::Rustls(e.to_string()))?;
    cfg.alpn_protocols = vec![alpn.to_vec()];
    cfg.resumption = rustls::client::Resumption::disabled();
    cfg.enable_early_data = false;
    Ok(Arc::new(cfg))
}

/// Build a pure-PQ mutual TLS 1.3 [`ServerConfig`] (`ML-KEM-768` + `ML-DSA-65`, mutual client
/// certificate verification against `roots`, zero tickets, zero 0-RTT, explicit `alpn`).
pub fn build_pure_pq_server_config(
    roots: Vec<CertificateDer<'static>>,
    identity: PurePqIdentity,
    alpn: &[u8],
) -> Result<Arc<ServerConfig>, TlsError> {
    let root_store = build_roots(roots)?;
    let provider = pure_pq_crypto_provider();
    let verifier = WebPkiClientVerifier::builder_with_provider(Arc::new(root_store), provider.clone())
        .build()
        .map_err(|e| TlsError::Rustls(e.to_string()))?;
    let mut cfg = ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|e| TlsError::Rustls(e.to_string()))?
        .with_client_cert_verifier(verifier)
        .with_single_cert(vec![identity.leaf], identity.private_key)
        .map_err(|e| TlsError::Rustls(e.to_string()))?;
    cfg.alpn_protocols = vec![alpn.to_vec()];
    cfg.send_tls13_tickets = 0;
    cfg.max_early_data_size = 0;
    Ok(Arc::new(cfg))
}

/// Post-handshake assertion that a connection negotiated TLS 1.3, pure `NamedGroup::MLKEM768`,
/// and the exact expected ALPN token.
pub fn verify_pure_pq_negotiation(
    conn: &CommonState,
    expected_alpn: &[u8],
) -> Result<(), TlsError> {
    if conn.protocol_version() != Some(ProtocolVersion::TLSv1_3) {
        return Err(TlsError::Rustls("pure-PQ mTLS requires TLS 1.3".into()));
    }
    if conn.negotiated_key_exchange_group().map(|g| g.name()) != Some(NamedGroup::MLKEM768) {
        return Err(TlsError::Rustls(
            "pure-PQ mTLS requires negotiated NamedGroup::MLKEM768".into(),
        ));
    }
    if conn.alpn_protocol() != Some(expected_alpn) {
        return Err(TlsError::Rustls("pure-PQ mTLS ALPN mismatch".into()));
    }
    Ok(())
}

/// Compute the canonical 32-byte KMAC256 leaf-certificate fingerprint used by [`PqRevocationList`].
pub fn pure_pq_cert_fingerprint(cert_der: &[u8]) -> [u8; 32] {
    pqc_certs::profile::kmac256_32(
        b"AETHEL_TLS_PQ_CERT_FP_V1",
        cert_der,
        b"x509-leaf-der",
    )
}

/// Pure Post-Quantum (`ML-DSA-65`) Signed Certificate Revocation List / Stapled Status object
/// enforcing fail-closed peer certificate revocation checking with freshness bounds.
#[derive(Clone, Debug, serde::Serialize, serde::Deserialize)]
pub struct PqRevocationList {
    /// Revocation list schema version (`1`).
    pub version: u16,
    /// Unix timestamp (seconds) when this CRL became valid.
    pub this_update: u64,
    /// Unix timestamp (seconds) after which this CRL expires and verification fails closed.
    pub next_update: u64,
    /// Sorted list of revoked 32-byte KMAC256 leaf-certificate fingerprints.
    pub revoked_fingerprints: Vec<[u8; 32]>,
    /// Detached RFC 9881 `ML-DSA-65` signature by the CRL issuer.
    pub signature: Vec<u8>,
}

impl PqRevocationList {
    const SIGNING_CTX: &'static [u8] = b"aethel-tls/pq-crl/v1";

    fn canonical_tbs(
        version: u16,
        this_update: u64,
        next_update: u64,
        revoked: &[[u8; 32]],
    ) -> Vec<u8> {
        let mut t = pqc_certs::profile::Transcript::new(b"AETHEL_TLS_PQ_CRL_V1");
        t.append_u64(b"version", version as u64);
        t.append_u64(b"this_update", this_update);
        t.append_u64(b"next_update", next_update);
        t.append_u64(b"count", revoked.len() as u64);
        for fp in revoked {
            t.append_bytes(b"fp", fp);
        }
        t.as_bytes().to_vec()
    }

    /// Issue a signed `ML-DSA-65` revocation list valid over `[this_update, next_update]`.
    pub fn issue(
        issuer_signer: &PqcSigner,
        this_update: u64,
        next_update: u64,
        mut revoked_fingerprints: Vec<[u8; 32]>,
    ) -> Result<Self, TlsError> {
        if next_update <= this_update {
            return Err(TlsError::Rustls(
                "PQ CRL next_update must be strictly after this_update".into(),
            ));
        }
        revoked_fingerprints.sort_unstable();
        revoked_fingerprints.dedup();
        let tbs = Self::canonical_tbs(1, this_update, next_update, &revoked_fingerprints);
        let sig = issuer_signer
            .sign_ctx(&mut rand::rngs::OsRng, Self::SIGNING_CTX, &tbs)
            .map_err(|e| TlsError::Rustls(format!("PQ CRL ML-DSA-65 sign failed: {e}")))?;
        Ok(Self {
            version: 1,
            this_update,
            next_update,
            revoked_fingerprints,
            signature: sig.bytes,
        })
    }

    /// Verify the `ML-DSA-65` signature against `trusted_issuer_pk` and freshness at `now_unix`.
    pub fn verify(
        &self,
        trusted_issuer_pk: &SigPublicKey,
        now_unix: u64,
    ) -> Result<(), TlsError> {
        if self.version != 1 {
            return Err(TlsError::Rustls("unsupported PQ CRL version".into()));
        }
        if now_unix < self.this_update || now_unix > self.next_update {
            return Err(TlsError::Rustls(format!(
                "PQ CRL expired or not yet valid (now={now_unix}, window={}..={})",
                self.this_update, self.next_update
            )));
        }
        let tbs = Self::canonical_tbs(
            self.version,
            self.this_update,
            self.next_update,
            &self.revoked_fingerprints,
        );
        verify_signature_ctx(
            trusted_issuer_pk,
            Self::SIGNING_CTX,
            &tbs,
            &Signature::new(SigAlgorithm::MlDsa65, self.signature.clone()),
            &PurePqcPolicy::strict_module_lattice_level3(),
        )
        .map_err(|e| TlsError::Rustls(format!("PQ CRL signature invalid: {e}")))?;
        Ok(())
    }

    /// Check whether `leaf_cert_der` is revoked under this verified CRL (fail-closed if revoked).
    pub fn check_cert_not_revoked(
        &self,
        leaf_cert_der: &[u8],
        trusted_issuer_pk: &SigPublicKey,
        now_unix: u64,
    ) -> Result<(), TlsError> {
        self.verify(trusted_issuer_pk, now_unix)?;
        let fp = pure_pq_cert_fingerprint(leaf_cert_der);
        if self.revoked_fingerprints.contains(&fp) {
            return Err(TlsError::Rustls(
                "peer certificate is revoked in PQ CRL (fail closed)".into(),
            ));
        }
        Ok(())
    }
}

/// Post-handshake assertion verifying TLS 1.3, pure `NamedGroup::MLKEM768`, exact `expected_alpn`,
/// AND fail-closed peer leaf certificate revocation status against a signed [`PqRevocationList`].
pub fn verify_pure_pq_negotiation_with_crl(
    conn: &CommonState,
    expected_alpn: &[u8],
    crl: &PqRevocationList,
    trusted_issuer_pk: &SigPublicKey,
    now_unix: u64,
) -> Result<(), TlsError> {
    verify_pure_pq_negotiation(conn, expected_alpn)?;
    let peer_leaf = conn
        .peer_certificates()
        .and_then(|chain| chain.first())
        .ok_or_else(|| TlsError::Rustls("pure-PQ mTLS missing peer leaf certificate".into()))?;
    crl.check_cert_not_revoked(peer_leaf.as_ref(), trusted_issuer_pk, now_unix)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pure_pq_provider_enforces_mlkem768_and_mldsa65_only() {
        let p = pure_pq_crypto_provider();
        assert_eq!(p.kx_groups.len(), 1);
        assert_eq!(p.kx_groups[0].name(), NamedGroup::MLKEM768);
        assert_eq!(
            p.signature_verification_algorithms.supported_schemes(),
            [SignatureScheme::ML_DSA_65]
        );
        // Roundtrip KEM share interoperability with aws-lc-rs reference MLKEM768
        let reference = crypto_provider(KeyExchange::PureMlKem768);
        let cli = p.kx_groups[0].start().unwrap();
        let srv = reference.kx_groups[0]
            .start_and_complete(cli.pub_key())
            .unwrap();
        let cli_ss = cli.complete(&srv.pub_key).unwrap();
        assert_eq!(cli_ss.secret_bytes(), srv.secret.secret_bytes());
    }

    #[test]
    fn pq_crl_enforces_signature_freshness_and_revocation_fail_closed() {
        let issuer = PqcSigner::generate(SigAlgorithm::MlDsa65, &mut rand::rngs::OsRng).unwrap();
        let issuer_pk = issuer.public_key();
        let good_cert = b"good-leaf-der-bytes";
        let bad_cert = b"revoked-leaf-der-bytes";
        let revoked_fp = pure_pq_cert_fingerprint(bad_cert);

        let crl = PqRevocationList::issue(&issuer, 1_000, 2_000, vec![revoked_fp]).unwrap();

        // Good cert passes inside freshness window.
        crl.check_cert_not_revoked(good_cert, &issuer_pk, 1_500)
            .unwrap();

        // Revoked cert MUST fail closed!
        assert!(
            crl.check_cert_not_revoked(bad_cert, &issuer_pk, 1_500)
                .is_err()
        );

        // Stale/expired CRL MUST fail closed!
        assert!(
            crl.check_cert_not_revoked(good_cert, &issuer_pk, 2_001)
                .is_err()
        );

        // Tampered CRL signature MUST fail closed!
        let mut tampered = crl.clone();
        tampered.signature[0] ^= 0xFF;
        assert!(
            tampered
                .check_cert_not_revoked(good_cert, &issuer_pk, 1_500)
                .is_err()
        );
    }
}
