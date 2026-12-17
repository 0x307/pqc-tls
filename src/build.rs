//! Building the rustls client configuration (re-reading every file on each call) and the
//! client-side handshakes.

use std::io::Read;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use rustls::client::ClientConnection;
use rustls::crypto::{aws_lc_rs, CryptoProvider};
use rustls::sign::CertifiedKey;
use rustls::{ClientConfig, NamedGroup, RootCertStore, SignatureScheme};
use rustls_pki_types::pem::{PemObject, SectionKind};
use rustls_pki_types::{CertificateDer, PrivateKeyDer};
use tokio::io::AsyncReadExt;
use tokio::net::TcpStream;
use tokio_rustls::client::TlsStream;
use tokio_rustls::TlsConnector;
use x509_cert::der::asn1::ObjectIdentifier;
use x509_cert::der::Decode;
use zeroize::Zeroizing;

/// RFC 9881 OID for `id-ml-dsa-65` (`2.16.840.1.101.3.4.3.18`).
pub const ML_DSA_65_OID: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.16.840.1.101.3.4.3.18");
/// RFC 9909 OID for `id-slh-dsa-sha2-192s` (`2.16.840.1.101.3.4.3.22`).
pub const SLH_DSA_SHA2_192S_OID: ObjectIdentifier =
    ObjectIdentifier::new_unwrap("2.16.840.1.101.3.4.3.22");
/// RFC 9909 OID for pure-Keccak `id-slh-dsa-shake-192s` (`2.16.840.1.101.3.4.3.28`).
pub const SLH_DSA_SHAKE_192S_OID: ObjectIdentifier =
    ObjectIdentifier::new_unwrap("2.16.840.1.101.3.4.3.28");
/// RFC 5280 OID for `id-kp-clientAuth` (`1.3.6.1.5.5.7.3.2`).
pub const CLIENT_AUTH_EKU_OID: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.3.6.1.5.5.7.3.2");

use crate::config::{KeyExchange, TlsClientConfig};
use crate::error::{TlsError, TlsFile};
use crate::policy::Profile;
use crate::resolver::ReloadingClientCert;

/// Size bound for each PEM input.
pub const MAX_PEM_FILE_BYTES: u64 = 1024 * 1024;
/// Upper bound for the number of CA certificates in `ca_file`.
pub const MAX_CA_CERTS: usize = 256;
/// Upper bound for the length of the client chain in `cert_file`.
pub const MAX_CHAIN_CERTS: usize = 16;
/// Deadline for a TLS handshake (and for the plaintext INFO read of the fallback).
pub const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
/// Upper bound for the plaintext INFO line of the §3.1 fallback (nats `max_control_line` is
/// 32 KiB in the rendered server config).
pub const MAX_INFO_LINE: usize = 64 * 1024;

/// The aws-lc-rs provider restricted to `kx` and to TLS 1.3 cipher suites.
///
/// * `PqPreferred` → key-exchange groups `[X25519MLKEM768, X25519]`
/// * `PqOnly` → `[X25519MLKEM768]` (hybrid key share required by Go 1.27 `nats-server`) and only 256-bit AEAD suites
/// * `PureMlKem768` → `[MLKEM768]` (pure Module-LWE, zero X25519) and only 256-bit AEAD suites
pub fn crypto_provider(kx: KeyExchange) -> CryptoProvider {
    use aws_lc_rs::kx_group::{MLKEM768, X25519, X25519MLKEM768};
    let mut p = aws_lc_rs::default_provider();
    p.kx_groups = match kx {
        KeyExchange::PqPreferred => vec![X25519MLKEM768, X25519],
        KeyExchange::PqOnly => vec![X25519MLKEM768],
        KeyExchange::PureMlKem768 => vec![MLKEM768],
    };
    // Robust against `tls12` being feature-unified on by another crate of the build.
    p.cipher_suites
        .retain(|s| s.version().version == rustls::ProtocolVersion::TLSv1_3);
    if matches!(kx, KeyExchange::PqOnly | KeyExchange::PureMlKem768) {
        p.cipher_suites.retain(|suite| {
            matches!(
                suite.suite(),
                rustls::CipherSuite::TLS13_AES_256_GCM_SHA384
                    | rustls::CipherSuite::TLS13_CHACHA20_POLY1305_SHA256
            )
        });
    }
    p
}

/// The key-exchange groups offered for `kx`, in preference order.
pub fn kx_group_names(kx: KeyExchange) -> Vec<NamedGroup> {
    crypto_provider(kx)
        .kx_groups
        .iter()
        .map(|g| g.name())
        .collect()
}

/// Installs the aethel aws-lc-rs provider (`pq_preferred`) as the rustls process default.
///
/// **Not needed** by this crate (every config is built with an explicit provider) nor by
/// async-nats when `ConnectOptions::tls_client_config` is used. Only for third-party code that
/// calls `rustls::ClientConfig::builder()` while both the `ring` and `aws_lc_rs` rustls features
/// are compiled in. Idempotent; an already installed provider is kept.
pub fn install_default_provider() {
    let _ = crypto_provider(KeyExchange::PqPreferred).install_default();
}

/// Reads a regular file of at most [`MAX_PEM_FILE_BYTES`].
fn read_bounded(file: TlsFile, path: &Path) -> Result<Zeroizing<Vec<u8>>, TlsError> {
    let f = std::fs::File::open(path).map_err(|e| TlsError::read(file, path, e.to_string()))?;
    let meta = f
        .metadata()
        .map_err(|e| TlsError::read(file, path, e.to_string()))?;
    if !meta.is_file() {
        return Err(TlsError::read(file, path, "not a regular file"));
    }
    if meta.len() > MAX_PEM_FILE_BYTES {
        return Err(TlsError::read(file, path, "file exceeds the 1 MiB bound"));
    }
    let mut buf = Zeroizing::new(Vec::with_capacity(meta.len() as usize));
    f.take(MAX_PEM_FILE_BYTES + 1)
        .read_to_end(&mut buf)
        .map_err(|e| TlsError::read(file, path, e.to_string()))?;
    if buf.len() as u64 > MAX_PEM_FILE_BYTES {
        return Err(TlsError::read(file, path, "file exceeds the 1 MiB bound"));
    }
    Ok(buf)
}

fn is_private_key(kind: SectionKind) -> bool {
    matches!(
        kind,
        SectionKind::PrivateKey | SectionKind::RsaPrivateKey | SectionKind::EcPrivateKey
    )
}

/// All `CERTIFICATE` sections of a public PEM file; any private key in it is refused (a key in a
/// public bundle means the bundle was rendered wrongly and the key is exposed).
pub(crate) fn read_certs(
    file: TlsFile,
    path: &Path,
    max: usize,
) -> Result<Vec<CertificateDer<'static>>, TlsError> {
    let buf = read_bounded(file, path)?;
    let mut certs = Vec::new();
    for item in <(SectionKind, Vec<u8>)>::pem_slice_iter(&buf) {
        let (kind, der) = item.map_err(|_| TlsError::pem(file, path, "malformed PEM"))?;
        if is_private_key(kind) {
            let _ = Zeroizing::new(der);
            return Err(TlsError::pem(
                file,
                path,
                "contains a private key; only certificates are allowed",
            ));
        }
        if kind == SectionKind::Certificate {
            if certs.len() == max {
                return Err(TlsError::pem(file, path, "too many certificates"));
            }
            certs.push(CertificateDer::from(der));
        }
    }
    if certs.is_empty() {
        return Err(TlsError::pem(file, path, "no CERTIFICATE found"));
    }
    Ok(certs)
}

/// Exactly one private key and nothing else. The permission audit and the read use **one**
/// handle (RT-V1-015); the parent directory is audited as well.
fn read_key(path: &Path, profile: Profile) -> Result<PrivateKeyDer<'static>, TlsError> {
    let buf = crate::perms::read_private_key_checked(path, profile, MAX_PEM_FILE_BYTES)?;
    let mut key = None;
    for item in <(SectionKind, Vec<u8>)>::pem_slice_iter(&buf) {
        // never surface PEM parser details for the secret file
        let (kind, der) = item.map_err(|_| TlsError::pem(TlsFile::Key, path, "malformed PEM"))?;
        let der = Zeroizing::new(der);
        if !is_private_key(kind) {
            return Err(TlsError::pem(
                TlsFile::Key,
                path,
                "must contain only the private key",
            ));
        }
        if key.is_some() {
            return Err(TlsError::pem(
                TlsFile::Key,
                path,
                "contains more than one private key",
            ));
        }
        key = PrivateKeyDer::from_pem(kind, der.to_vec());
    }
    key.ok_or_else(|| TlsError::pem(TlsFile::Key, path, "no private key found"))
}

/// Reads and validates a client identity: key-file permissions (per `profile`, R-TLS-6), chain
/// (≤ [`MAX_CHAIN_CERTS`], no private key), exactly one private key, provider support, and a
/// **strict** key ↔ leaf match (`Unknown` consistency is refused as well; rustls' own `from_der`
/// accepts it).
pub(crate) fn load_certified_key(
    cert_file: &Path,
    key_file: &Path,
    provider: &CryptoProvider,
    profile: Profile,
) -> Result<CertifiedKey, TlsError> {
    let chain = read_certs(TlsFile::Cert, cert_file, MAX_CHAIN_CERTS)?;
    if provider
        .signature_verification_algorithms
        .supported_schemes()
        == [SignatureScheme::ML_DSA_65]
    {
        check_ml_dsa_chain(&chain, TlsFile::Cert, cert_file)?;
    }
    let key = read_key(key_file, profile)?;
    let signing_key = provider
        .key_provider
        .load_private_key(key)
        .map_err(|_| TlsError::UnsupportedKey(key_file.to_path_buf()))?;
    let certified = CertifiedKey::new(chain, signing_key);
    certified.keys_match().map_err(|_| TlsError::KeyMismatch {
        cert: cert_file.to_path_buf(),
        key: key_file.to_path_buf(),
    })?;
    Ok(certified)
}

fn certificate_algorithms(
    bytes: &CertificateDer<'_>,
    file: TlsFile,
    path: &Path,
) -> Result<
    (
        x509_cert::spki::AlgorithmIdentifierOwned,
        x509_cert::spki::AlgorithmIdentifierOwned,
    ),
    TlsError,
> {
    let cert = x509_cert::Certificate::from_der(bytes).map_err(|e| TlsError::Certificate {
        file,
        path: path.to_owned(),
        reason: e.to_string(),
    })?;
    Ok((
        cert.tbs_certificate.subject_public_key_info.algorithm,
        cert.signature_algorithm,
    ))
}

fn check_ml_dsa_chain(
    chain: &[CertificateDer<'_>],
    file: TlsFile,
    path: &Path,
) -> Result<(), TlsError> {
    use x509_cert::ext::pkix::{BasicConstraints, ExtendedKeyUsage};

    for (idx, cert_der) in chain.iter().enumerate() {
        let cert =
            x509_cert::Certificate::from_der(cert_der).map_err(|e| TlsError::Certificate {
                file,
                path: path.to_owned(),
                reason: e.to_string(),
            })?;
        let key = &cert.tbs_certificate.subject_public_key_info.algorithm;
        let signature = &cert.signature_algorithm;
        if [key, signature]
            .into_iter()
            .any(|algorithm| algorithm.oid != ML_DSA_65_OID || algorithm.parameters.is_some())
        {
            return Err(TlsError::Certificate {
                file,
                path: path.to_owned(),
                reason: "requires ML-DSA-65 keys and signatures throughout the certificate chain"
                    .into(),
            });
        }
        if file == TlsFile::Cert && idx == 0 {
            if cert
                .tbs_certificate
                .get::<BasicConstraints>()
                .map_err(|e| TlsError::Certificate {
                    file,
                    path: path.to_owned(),
                    reason: e.to_string(),
                })?
                .is_some_and(|(_, bc)| bc.ca)
            {
                return Err(TlsError::Certificate {
                    file,
                    path: path.to_owned(),
                    reason: "client leaf certificate must not assert BasicConstraints CA=true"
                        .into(),
                });
            }
            if let Some((_, eku)) = cert
                .tbs_certificate
                .get::<ExtendedKeyUsage>()
                .map_err(|e| TlsError::Certificate {
                    file,
                    path: path.to_owned(),
                    reason: e.to_string(),
                })?
            {
                if !eku.0.contains(&CLIENT_AUTH_EKU_OID) {
                    return Err(TlsError::Certificate {
                        file,
                        path: path.to_owned(),
                        reason: "client leaf ExtendedKeyUsage must include id-kp-clientAuth".into(),
                    });
                }
            }
        }
    }
    Ok(())
}

fn certificate_provider(
    ca: &[CertificateDer<'_>],
    settings: &TlsClientConfig,
) -> Result<CryptoProvider, TlsError> {
    let mut provider = crypto_provider(settings.key_exchange);
    let mut ml_dsa = false;
    for cert in ca {
        let (key, signature) = certificate_algorithms(cert, TlsFile::Ca, &settings.ca_file)?;
        for algorithm in [key, signature] {
            if algorithm.oid == SLH_DSA_SHA2_192S_OID || algorithm.oid == SLH_DSA_SHAKE_192S_OID {
                return Err(TlsError::Certificate {
                    file: TlsFile::Ca,
                    path: settings.ca_file.clone(),
                    reason:
                        "SLH-DSA (SHA2-192s / SHAKE-192s) is reserved for offline PKI issuance pending TLS 1.3 provider handshake support; use ML-DSA-65 for online TLS"
                            .into(),
                });
            }
            ml_dsa |= algorithm.oid == ML_DSA_65_OID;
        }
    }
    if ml_dsa {
        check_ml_dsa_chain(ca, TlsFile::Ca, &settings.ca_file)?;
        if !matches!(
            settings.key_exchange,
            KeyExchange::PqOnly | KeyExchange::PureMlKem768
        ) || !settings.handshake_first
        {
            return Err(TlsError::ProductionHandshakePolicy);
        }
        let algorithms = &mut provider.signature_verification_algorithms;
        let entry = algorithms
            .mapping
            .iter()
            .find(|(scheme, _)| *scheme == SignatureScheme::ML_DSA_65)
            .ok_or_else(|| TlsError::Rustls("TLS provider lacks ML-DSA-65 support".into()))?;
        algorithms.all = entry.1;
        algorithms.mapping = std::slice::from_ref(entry);
    }
    Ok(provider)
}

impl TlsClientConfig {
    /// Builds a fresh rustls [`ClientConfig`], reading all three files now (any error is fatal).
    ///
    /// TLS 1.3 only; explicit aws-lc-rs provider with the [`KeyExchange`] groups; root store =
    /// only the `ca_file` certificates (no system / WebPKI roots); client authentication through
    /// a [`ReloadingClientCert`] — `cert_file` + `key_file` are re-read and re-validated on every
    /// later handshake when they change (rotation without restart; fail closed when they become
    /// invalid); no ALPN. The CA bundle is fixed at build time: a CA rotation needs a rebuild.
    ///
    /// Key-file permissions are enforced with **production** strictness (R-TLS-6); use
    /// [`TlsClientConfig::build_for`] to pass the caller's [`Profile`].
    pub fn build(&self) -> Result<Arc<ClientConfig>, TlsError> {
        self.build_for(Profile::Production)
    }

    /// As [`TlsClientConfig::build`], with the deployment [`Profile`] of the caller (it only
    /// changes the outcome of a failed key-file permission check on Windows: see
    /// [`crate::check_private_key_permissions_for`]).
    pub fn build_for(&self, profile: Profile) -> Result<Arc<ClientConfig>, TlsError> {
        self.build_client_config_for(profile).map(Arc::new)
    }

    /// As [`TlsClientConfig::build`], unwrapped — `async_nats::ConnectOptions::tls_client_config`
    /// takes an owned `rustls::ClientConfig`. Production strictness.
    pub fn build_client_config(&self) -> Result<ClientConfig, TlsError> {
        self.build_client_config_for(Profile::Production)
    }

    /// As [`TlsClientConfig::build_client_config`], with the caller's [`Profile`].
    pub fn build_client_config_for(&self, profile: Profile) -> Result<ClientConfig, TlsError> {
        self.build_client_config_with_resolver_for(profile)
            .map(|(c, _)| c)
    }

    /// As [`TlsClientConfig::build_client_config`], plus the installed [`ReloadingClientCert`]
    /// (for its reload / failure counters). Production strictness.
    pub fn build_client_config_with_resolver(
        &self,
    ) -> Result<(ClientConfig, Arc<ReloadingClientCert>), TlsError> {
        self.build_client_config_with_resolver_for(Profile::Production)
    }

    /// As [`TlsClientConfig::build_client_config_with_resolver`], with the caller's [`Profile`];
    /// the installed resolver applies the same profile on every later reload.
    pub fn build_client_config_with_resolver_for(
        &self,
        profile: Profile,
    ) -> Result<(ClientConfig, Arc<ReloadingClientCert>), TlsError> {
        self.check_syntax()?;
        if profile.is_production()
            && (self.key_exchange != KeyExchange::PqOnly || !self.handshake_first)
        {
            return Err(TlsError::ProductionHandshakePolicy);
        }
        crate::perms::check_private_key_permissions_for(&self.key_file, profile)?;

        let ca = read_certs(TlsFile::Ca, &self.ca_file, MAX_CA_CERTS)?;
        let provider = Arc::new(certificate_provider(&ca, self)?);
        let mut roots = RootCertStore::empty();
        for c in ca {
            // `add` (not `add_parsable_certificates`): an unusable anchor is an error, not skipped
            roots.add(c).map_err(|e| TlsError::Certificate {
                file: TlsFile::Ca,
                path: self.ca_file.clone(),
                reason: format!("not a usable trust anchor: {e}"),
            })?;
        }

        let resolver = Arc::new(ReloadingClientCert::new_for(
            self.cert_file.clone(),
            self.key_file.clone(),
            provider.clone(),
            profile,
        )?);

        let mut cfg = ClientConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&rustls::version::TLS13])
            .map_err(|e| TlsError::Rustls(e.to_string()))?
            .with_root_certificates(roots)
            .with_client_cert_resolver(resolver.clone());
        // No session resumption: a resumed TLS 1.3 session (PSK from a server ticket) carries the
        // client certificate of the ORIGINAL handshake and never consults the resolver, so a
        // rotated, deleted or invalid certificate would keep authenticating on reconnect. Every
        // (re)connect is a full handshake with the current, re-validated certificate.
        cfg.resumption = rustls::client::Resumption::disabled();
        debug_assert!(cfg.alpn_protocols.is_empty());
        Ok((cfg, resolver))
    }
}

/// TLS-first client handshake over an established TCP stream (nats-server
/// `handshake_first: true`): no plaintext byte is read or written. Builds a fresh config (files
/// re-read), verifies the server against `ca_file` / `server_name`, bounded by
/// [`HANDSHAKE_TIMEOUT`]. Refuses a config with `handshake_first = false` (use
/// [`connect_tls_after_info`]). Production strictness for the key-file permissions (R-TLS-6);
/// see [`connect_tls_for`].
pub async fn connect_tls(
    tcp: TcpStream,
    cfg: &TlsClientConfig,
) -> Result<TlsStream<TcpStream>, TlsError> {
    connect_tls_for(tcp, cfg, Profile::Production).await
}

/// As [`connect_tls`], with the deployment [`Profile`] of the caller.
pub async fn connect_tls_for(
    tcp: TcpStream,
    cfg: &TlsClientConfig,
    profile: Profile,
) -> Result<TlsStream<TcpStream>, TlsError> {
    if !cfg.handshake_first {
        return Err(TlsError::ModeMismatch(
            "connect_tls is TLS-first; handshake_first = false needs connect_tls_after_info",
        ));
    }
    handshake(tcp, cfg, profile).await
}

async fn handshake(
    tcp: TcpStream,
    cfg: &TlsClientConfig,
    profile: Profile,
) -> Result<TlsStream<TcpStream>, TlsError> {
    let config = cfg.build_for(profile)?;
    let name = cfg.server_name()?;
    let connector = TlsConnector::from(config);
    match tokio::time::timeout(HANDSHAKE_TIMEOUT, connector.connect(name, tcp)).await {
        Err(_) => Err(TlsError::Timeout(cfg.server_name.clone())),
        Ok(Err(e)) => Err(TlsError::Handshake {
            server_name: cfg.server_name.clone(),
            reason: e.to_string(),
        }),
        Ok(Ok(s)) => Ok(s),
    }
}

/// The doc 10 §3.1 fallback for servers without `handshake_first`: read the plaintext `INFO`
/// line (bounded by [`MAX_INFO_LINE`] and [`HANDSHAKE_TIMEOUT`]), **require**
/// `"tls_required": true` (otherwise refuse — never continue in plaintext), then perform the TLS
/// handshake. Returns the stream and the raw INFO line (including `\r\n`).
///
/// The INFO line was received before TLS and is **unauthenticated**: callers may forward it but
/// must not take trust decisions from its content. Requires `handshake_first = false`.
pub async fn connect_tls_after_info(
    tcp: TcpStream,
    cfg: &TlsClientConfig,
) -> Result<(TlsStream<TcpStream>, Vec<u8>), TlsError> {
    connect_tls_after_info_for(tcp, cfg, Profile::Production).await
}

/// As [`connect_tls_after_info`], with the deployment [`Profile`] of the caller.
pub async fn connect_tls_after_info_for(
    mut tcp: TcpStream,
    cfg: &TlsClientConfig,
    profile: Profile,
) -> Result<(TlsStream<TcpStream>, Vec<u8>), TlsError> {
    if cfg.handshake_first {
        return Err(TlsError::ModeMismatch(
            "connect_tls_after_info is the INFO-then-TLS fallback; it needs handshake_first = false",
        ));
    }
    // validate the files before touching the network
    cfg.build_for(profile)?;
    let line = match tokio::time::timeout(HANDSHAKE_TIMEOUT, read_info_line(&mut tcp)).await {
        Err(_) => return Err(TlsError::Timeout(cfg.server_name.clone())),
        Ok(r) => r?,
    };
    check_info_requires_tls(&line)?;
    let stream = handshake(tcp, cfg, profile).await?;
    Ok((stream, line))
}

/// Byte-wise read up to and including `\r\n` (no read-ahead: the TLS ClientHello must be the
/// next thing on the wire, and nothing after INFO may be swallowed).
async fn read_info_line(tcp: &mut TcpStream) -> Result<Vec<u8>, TlsError> {
    let mut line = Vec::with_capacity(1024);
    let mut b = [0u8; 1];
    loop {
        let n = tcp
            .read(&mut b)
            .await
            .map_err(|_| TlsError::Info("read failed"))?;
        if n == 0 {
            return Err(TlsError::Info("connection closed before INFO"));
        }
        line.push(b[0]);
        if line.ends_with(b"\r\n") {
            return Ok(line);
        }
        if line.len() >= MAX_INFO_LINE {
            return Err(TlsError::Info("INFO line too long"));
        }
    }
}

/// `INFO {json}\r\n` with `"tls_required": true`.
pub(crate) fn check_info_requires_tls(line: &[u8]) -> Result<(), TlsError> {
    let body = line
        .strip_prefix(b"INFO ")
        .ok_or(TlsError::Info("first line is not INFO"))?;
    let body = body.strip_suffix(b"\r\n").unwrap_or(body);
    let v: serde_json::Value =
        serde_json::from_slice(body).map_err(|_| TlsError::Info("INFO is not valid JSON"))?;
    match v.get("tls_required") {
        Some(serde_json::Value::Bool(true)) => Ok(()),
        _ => Err(TlsError::Info(
            "server does not require TLS (tls_required != true); refusing",
        )),
    }
}

/// The negotiated key-exchange group of a finished handshake, e.g. `"X25519MLKEM768"`.
/// For a [`TlsStream`], pass `stream.get_ref().1`.
pub fn negotiated_group_name(conn: &ClientConnection) -> Option<String> {
    conn.negotiated_key_exchange_group()
        .map(|g| format!("{:?}", g.name()))
}

#[cfg(test)]
mod v020_kx_and_oid_tests {
    use super::*;

    #[test]
    fn pure_ml_kem_768_kx_offers_only_mlkem768_and_256_bit_tls13_suites() {
        let groups = kx_group_names(KeyExchange::PureMlKem768);
        assert_eq!(groups, vec![NamedGroup::MLKEM768]);

        let pq_only_groups = kx_group_names(KeyExchange::PqOnly);
        assert_eq!(pq_only_groups, vec![NamedGroup::X25519MLKEM768]);

        let provider = crypto_provider(KeyExchange::PureMlKem768);
        assert!(!provider.cipher_suites.is_empty());
        for suite in &provider.cipher_suites {
            assert!(matches!(
                suite.suite(),
                rustls::CipherSuite::TLS13_AES_256_GCM_SHA384
                    | rustls::CipherSuite::TLS13_CHACHA20_POLY1305_SHA256
            ));
        }
        assert_ne!(SLH_DSA_SHA2_192S_OID, SLH_DSA_SHAKE_192S_OID);
    }
}

/// [`negotiated_group_name`] for a [`TlsStream`].
pub fn stream_negotiated_group_name(stream: &TlsStream<TcpStream>) -> Option<String> {
    negotiated_group_name(stream.get_ref().1)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn groups_per_policy() {
        assert_eq!(
            kx_group_names(KeyExchange::PqPreferred),
            vec![NamedGroup::X25519MLKEM768, NamedGroup::X25519]
        );
        assert_eq!(
            kx_group_names(KeyExchange::PqOnly),
            vec![NamedGroup::X25519MLKEM768]
        );
    }

    #[test]
    fn tls13_suites_only() {
        let p = crypto_provider(KeyExchange::PqPreferred);
        assert!(!p.cipher_suites.is_empty());
        assert!(p
            .cipher_suites
            .iter()
            .all(|s| s.version().version == rustls::ProtocolVersion::TLSv1_3));
    }

    #[test]
    fn group_debug_names_are_iana_names() {
        assert_eq!(
            format!("{:?}", NamedGroup::X25519MLKEM768),
            "X25519MLKEM768"
        );
        assert_eq!(format!("{:?}", NamedGroup::X25519), "X25519");
    }

    #[test]
    fn info_requires_tls() {
        assert!(check_info_requires_tls(b"INFO {\"tls_required\":true}\r\n").is_ok());
        for bad in [
            &b"INFO {\"tls_required\":false}\r\n"[..],
            b"INFO {}\r\n",
            b"INFO {\"tls_required\":\"true\"}\r\n",
            b"INFO not-json\r\n",
            b"-ERR 'x'\r\n",
        ] {
            assert!(check_info_requires_tls(bad).is_err());
        }
    }
}
