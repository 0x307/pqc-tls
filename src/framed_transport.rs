//! Pure Post-Quantum Mutual-Authenticated Framed Record Transport (`pure-pq-framed`).
//!
//! Provides a shared, zero-classical-crypto, mutual-authenticated record transport across
//! `0x307` consumers (`RedQueen`, `axion-slate`, `gntz.ai`):
//! - **Key Exchange:** dual-ephemeral `ML-KEM-1024` (NIST FIPS 203 Level 5) forward secrecy
//! - **Mutual Authentication:** `ML-DSA-65` (Suite `0x0001`, [`SecurityProfile::StandardPqc`](pqc_sig::SecurityProfile::StandardPqc))
//!   or `ML-DSA-87` (Suite `0x0002`, [`SecurityProfile::Cnsa20Strict`](pqc_sig::SecurityProfile::Cnsa20Strict)) verified via
//!   [`pqc_sig::verify_ctx_with_profile`]
//! - **Transcript & Key Schedule:** length-prefixed domain-separated `SHA3-512` (FIPS 202)
//! - **Record Protection:** `AES-256-GCM` with monotonic 64-bit sequence nonces and bound AAD
//! - **Fail-Closed Downgrade Guard:** rejects classical TLS ClientHello, PostgreSQL
//!   `SSLRequest`, hybrid/unknown suites, plaintext HTTP/pgwire, and `ML-DSA-65` downgrades
//!   when [`SecurityProfile::Cnsa20Strict`](pqc_sig::SecurityProfile::Cnsa20Strict) is active.

use std::time::Duration;

use aes_gcm::aead::{Aead, Payload};
use aes_gcm::{Aes256Gcm, KeyInit, Nonce};
use pqc_kem::fips203::MlKem1024Keypair;
use pqc_kem::types::{KemAlgorithm, KemCiphertext, KemPublicKey};
use pqc_sig::fips204::{MlDsa65Keypair, MlDsa87Keypair};
use pqc_sig::types::{SigAlgorithm, SigPublicKey, Signature};
use pqc_sig::SecurityProfile;
use rand::RngCore;
use sha3::{Digest, Sha3_512};
use thiserror::Error;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use zeroize::Zeroizing;

/// Default protocol magic bytes (`PQFT`). Callers may customize via [`FramedTransportConfig`].
pub const DEFAULT_FRAMED_MAGIC: [u8; 4] = *b"PQFT";
/// Wire protocol version (`1`).
pub const FRAMED_PROTOCOL_VERSION: u16 = 1;
/// Suite `0x0001`: Pure `ML-KEM-1024` + `ML-DSA-65` + `SHA3-512` + `AES-256-GCM`.
pub const SUITE_MLKEM1024_MLDSA65_AES256GCM: u16 = 0x0001;
/// Suite `0x0002`: NSA `CNSA-2.0-STRICT` — `ML-KEM-1024` + `ML-DSA-87` + `SHA3-512` + `AES-256-GCM`.
pub const SUITE_CNSA_2_0_STRICT: u16 = 0x0002;

/// `ML-KEM-1024` public key wire size in bytes.
pub const ML_KEM_1024_PK_LEN: usize = 1568;
/// `ML-KEM-1024` ciphertext wire size in bytes.
pub const ML_KEM_1024_CT_LEN: usize = 1568;
/// `ML-DSA-65` public key wire size in bytes.
pub const ML_DSA_65_PK_LEN: usize = 1952;
/// `ML-DSA-65` signature wire size in bytes.
pub const ML_DSA_65_SIG_LEN: usize = 3309;
/// `ML-DSA-87` public key wire size in bytes.
pub const ML_DSA_87_PK_LEN: usize = 2592;
/// `ML-DSA-87` signature wire size in bytes.
pub const ML_DSA_87_SIG_LEN: usize = 4627;
/// Default maximum encrypted record payload size (`16 MiB + 4 KiB`).
pub const DEFAULT_MAX_RECORD_BYTES: usize = 16 * 1024 * 1024 + 4096;
/// Default handshake timeout (`10 s`).
pub const DEFAULT_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
/// Default per-record idle read/write timeout (`30 s`).
pub const DEFAULT_IDLE_TIMEOUT: Duration = Duration::from_secs(30);

/// Negotiated cipher suite for a [`PurePqFramedStream`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FramedSuite {
    /// Suite `0x0001`: `ML-KEM-1024` + `ML-DSA-65` + `SHA3-512` + `AES-256-GCM`.
    MlKem1024MlDsa65Aes256Gcm,
    /// Suite `0x0002`: `ML-KEM-1024` + `ML-DSA-87` (`CNSA-2.0-STRICT`) + `SHA3-512` + `AES-256-GCM`.
    Cnsa20StrictMlKem1024MlDsa87Aes256Gcm,
}

impl FramedSuite {
    /// Wire suite code (`0x0001` or `0x0002`).
    #[inline]
    pub const fn wire_code(self) -> u16 {
        match self {
            Self::MlKem1024MlDsa65Aes256Gcm => SUITE_MLKEM1024_MLDSA65_AES256GCM,
            Self::Cnsa20StrictMlKem1024MlDsa87Aes256Gcm => SUITE_CNSA_2_0_STRICT,
        }
    }

    /// Signature algorithm required by this suite.
    #[inline]
    pub const fn sig_algorithm(self) -> SigAlgorithm {
        match self {
            Self::MlKem1024MlDsa65Aes256Gcm => SigAlgorithm::MlDsa65,
            Self::Cnsa20StrictMlKem1024MlDsa87Aes256Gcm => SigAlgorithm::MlDsa87,
        }
    }

    /// Public key wire length in bytes for this suite's signature algorithm.
    #[inline]
    pub const fn sig_pk_len(self) -> usize {
        match self {
            Self::MlKem1024MlDsa65Aes256Gcm => ML_DSA_65_PK_LEN,
            Self::Cnsa20StrictMlKem1024MlDsa87Aes256Gcm => ML_DSA_87_PK_LEN,
        }
    }

    /// Signature wire length in bytes for this suite's signature algorithm.
    #[inline]
    pub const fn sig_len(self) -> usize {
        match self {
            Self::MlKem1024MlDsa65Aes256Gcm => ML_DSA_65_SIG_LEN,
            Self::Cnsa20StrictMlKem1024MlDsa87Aes256Gcm => ML_DSA_87_SIG_LEN,
        }
    }

    /// Minimum [`SecurityProfile`] satisfied by this suite.
    #[inline]
    pub const fn security_profile(self) -> SecurityProfile {
        match self {
            Self::MlKem1024MlDsa65Aes256Gcm => SecurityProfile::StandardPqc,
            Self::Cnsa20StrictMlKem1024MlDsa87Aes256Gcm => SecurityProfile::Cnsa20Strict,
        }
    }
}

/// Errors produced by [`PurePqFramedStream`] handshakes and record framing.
#[derive(Debug, Error)]
pub enum FramedTransportError {
    /// Classical TLS ClientHello or PostgreSQL `SSLRequest` was received.
    #[error("classical TLS ClientHello or SSLRequest is forbidden by pure-PQ framed transport")]
    ClassicalTlsForbidden,

    /// Plaintext HTTP or cleartext startup bytes were received.
    #[error("plaintext HTTP or cleartext startup is forbidden by pure-PQ framed transport")]
    PlaintextForbidden,

    /// Peer offered an unknown or hybrid cipher suite.
    #[error("hybrid or unknown cipher suite 0x{0:04x} forbidden")]
    HybridOrUnknownSuiteForbidden(u16),

    /// Peer attempted to downgrade a `CNSA-2.0-STRICT` endpoint to Suite `0x0001` (`ML-DSA-65`).
    #[error(
        "CNSA-2.0-STRICT suite downgrade forbidden (expected 0x{expected:04x}, peer offered 0x{actual:04x})"
    )]
    SuiteDowngradeForbidden {
        /// Required suite code.
        expected: u16,
        /// Suite code offered by the peer.
        actual: u16,
    },

    /// Unsupported wire protocol version.
    #[error("unsupported pure-PQ framed transport version {0}")]
    UnsupportedVersion(u16),

    /// Peer identity was rejected by the caller's trust policy.
    #[error("peer '{0}' not authorized by trust policy")]
    UntrustedPeer(String),

    /// `ML-DSA` mutual authentication or `SecurityProfile` verification failed.
    #[error("ML-DSA mutual authentication failed: {0}")]
    MutualAuthFailed(String),

    /// `ML-KEM-1024` key encapsulation or decapsulation failed.
    #[error("ML-KEM-1024 key agreement failed: {0}")]
    KemFailed(String),

    /// `AES-256-GCM` record encryption or authentication failed.
    #[error("AES-256-GCM record authentication failed")]
    RecordDecryptFailed,

    /// Malformed frame, timeout, or size/sequence limit exceeded.
    #[error("protocol error: {0}")]
    Protocol(String),

    /// Underlying asynchronous I/O error.
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
}

/// Protocol wire parameters and domain-separation labels for [`PurePqFramedStream`].
#[derive(Debug, Clone, Copy)]
pub struct FramedTransportConfig {
    /// 4-byte wire protocol magic prefix (e.g. `b"PQFT"` or `b"RQPT"`).
    pub magic: [u8; 4],
    /// Wire protocol version (default `1`).
    pub version: u16,
    /// 6-byte record AAD prefix bound into every `AES-256-GCM` record (e.g. `b"PQFTv1"`).
    pub record_aad_prefix: [u8; 6],
    /// Domain label for the Flight 2 server transcript hash & signature context.
    pub server_transcript_domain: &'static [u8],
    /// Domain label for the Flight 3 client transcript hash & signature context.
    pub client_transcript_domain: &'static [u8],
    /// Domain label for client-to-server key & IV derivation.
    pub key_c2s_domain: &'static [u8],
    /// Domain label for server-to-client key & IV derivation.
    pub key_s2c_domain: &'static [u8],
    /// Domain label for the 256-bit session MAC key derivation.
    pub session_mac_domain: &'static [u8],
    /// Handshake completion timeout.
    pub handshake_timeout: Duration,
    /// Per-record idle read/write timeout.
    pub idle_timeout: Duration,
    /// Maximum plaintext bytes permitted in a single encrypted record.
    pub max_record_bytes: usize,
}

impl Default for FramedTransportConfig {
    fn default() -> Self {
        Self {
            magic: DEFAULT_FRAMED_MAGIC,
            version: FRAMED_PROTOCOL_VERSION,
            record_aad_prefix: *b"PQFTv1",
            server_transcript_domain: b"0x307:pqc-tls:framed-v1:server",
            client_transcript_domain: b"0x307:pqc-tls:framed-v1:client",
            key_c2s_domain: b"0x307:pqc-tls:framed-v1:key-c2s",
            key_s2c_domain: b"0x307:pqc-tls:framed-v1:key-s2c",
            session_mac_domain: b"0x307:pqc-tls:framed-v1:session-mac",
            handshake_timeout: DEFAULT_HANDSHAKE_TIMEOUT,
            idle_timeout: DEFAULT_IDLE_TIMEOUT,
            max_record_bytes: DEFAULT_MAX_RECORD_BYTES,
        }
    }
}

/// Signing key interface for [`PurePqFramedStream`] endpoints.
///
/// Implemented out of the box for [`MlDsa65Keypair`] (`Suite 0x0001`) and
/// [`MlDsa87Keypair`] (`Suite 0x0002`, `CNSA-2.0-STRICT`).
pub trait FramedSigner {
    /// Suite corresponding to this signer's key type.
    fn suite(&self) -> FramedSuite;
    /// Public key transmitted on the wire.
    fn public_key(&self) -> SigPublicKey;
    /// Produce a context-bound deterministic `ML-DSA` signature over the handshake transcript.
    fn sign_transcript(&self, ctx: &[u8], msg: &[u8]) -> Result<Signature, FramedTransportError>;
}

impl FramedSigner for MlDsa65Keypair {
    fn suite(&self) -> FramedSuite {
        FramedSuite::MlKem1024MlDsa65Aes256Gcm
    }

    fn public_key(&self) -> SigPublicKey {
        MlDsa65Keypair::public_key(self)
    }

    fn sign_transcript(&self, ctx: &[u8], msg: &[u8]) -> Result<Signature, FramedTransportError> {
        self.sign_ctx_deterministic(ctx, msg)
            .map_err(|e| FramedTransportError::MutualAuthFailed(e.to_string()))
    }
}

impl FramedSigner for MlDsa87Keypair {
    fn suite(&self) -> FramedSuite {
        FramedSuite::Cnsa20StrictMlKem1024MlDsa87Aes256Gcm
    }

    fn public_key(&self) -> SigPublicKey {
        MlDsa87Keypair::public_key(self)
    }

    fn sign_transcript(&self, ctx: &[u8], msg: &[u8]) -> Result<Signature, FramedTransportError> {
        self.sign_ctx_deterministic(ctx, msg)
            .map_err(|e| FramedTransportError::MutualAuthFailed(e.to_string()))
    }
}

fn domain_sha3_512(domain: &[u8], parts: &[&[u8]]) -> [u8; 64] {
    let mut h = Sha3_512::new();
    h.update(domain);
    h.update([0u8]);
    for p in parts {
        h.update((p.len() as u64).to_le_bytes());
        h.update(p);
    }
    let out = h.finalize();
    let mut arr = [0u8; 64];
    arr.copy_from_slice(&out);
    arr
}

struct SessionKeys {
    send_key: Zeroizing<[u8; 32]>,
    recv_key: Zeroizing<[u8; 32]>,
    send_iv_base: Zeroizing<[u8; 12]>,
    recv_iv_base: Zeroizing<[u8; 12]>,
    session_mac_key: Zeroizing<[u8; 32]>,
    send_dir: u8,
    recv_dir: u8,
}

fn derive_session_keys(
    config: &FramedTransportConfig,
    ss_s2c: &[u8],
    ss_c2s: &[u8],
    transcript_hash: &[u8; 64],
    is_server: bool,
) -> SessionKeys {
    let c2s_mat = Zeroizing::new(domain_sha3_512(
        config.key_c2s_domain,
        &[ss_s2c, ss_c2s, transcript_hash],
    ));
    let s2c_mat = Zeroizing::new(domain_sha3_512(
        config.key_s2c_domain,
        &[ss_s2c, ss_c2s, transcript_hash],
    ));
    let mac_mat = Zeroizing::new(domain_sha3_512(
        config.session_mac_domain,
        &[ss_s2c, ss_c2s, transcript_hash],
    ));

    let mut c2s_key = Zeroizing::new([0u8; 32]);
    let mut c2s_iv = Zeroizing::new([0u8; 12]);
    c2s_key.copy_from_slice(&c2s_mat[0..32]);
    c2s_iv.copy_from_slice(&c2s_mat[32..44]);

    let mut s2c_key = Zeroizing::new([0u8; 32]);
    let mut s2c_iv = Zeroizing::new([0u8; 12]);
    s2c_key.copy_from_slice(&s2c_mat[0..32]);
    s2c_iv.copy_from_slice(&s2c_mat[32..44]);

    let mut mac_key = Zeroizing::new([0u8; 32]);
    mac_key.copy_from_slice(&mac_mat[0..32]);

    if is_server {
        SessionKeys {
            send_key: s2c_key,
            recv_key: c2s_key,
            send_iv_base: s2c_iv,
            recv_iv_base: c2s_iv,
            session_mac_key: mac_key,
            send_dir: 1,
            recv_dir: 0,
        }
    } else {
        SessionKeys {
            send_key: c2s_key,
            recv_key: s2c_key,
            send_iv_base: c2s_iv,
            recv_iv_base: s2c_iv,
            session_mac_key: mac_key,
            send_dir: 0,
            recv_dir: 1,
        }
    }
}

/// Classify non-matching first 4 bytes to fail closed with explicit classical-TLS / plaintext codes.
pub fn classify_rejected_magic(first4: [u8; 4]) -> FramedTransportError {
    if first4[0] == 0x16 && first4[1] == 0x03 {
        return FramedTransportError::ClassicalTlsForbidden;
    }
    if first4 == [0x00, 0x00, 0x00, 0x08] {
        return FramedTransportError::ClassicalTlsForbidden;
    }
    if first4[0] == 0x00 && first4[1] == 0x00 {
        return FramedTransportError::PlaintextForbidden;
    }
    if matches!(
        &first4,
        b"GET " | b"POST" | b"PUT " | b"HEAD" | b"DELE" | b"OPTI" | b"PATC"
    ) {
        return FramedTransportError::PlaintextForbidden;
    }
    FramedTransportError::PlaintextForbidden
}

/// Mutual-authenticated Pure-PQ framed record stream (`ML-KEM-1024` + `ML-DSA-65/87` +
/// `AES-256-GCM`).
pub struct PurePqFramedStream<S> {
    io: S,
    config: FramedTransportConfig,
    suite: FramedSuite,
    peer_id: String,
    peer_public_key: SigPublicKey,
    keys: SessionKeys,
    send_seq: u64,
    recv_seq: u64,
}

impl<S> PurePqFramedStream<S> {
    /// Authenticated peer identifier returned by the caller's trust callback.
    pub fn peer_id(&self) -> &str {
        &self.peer_id
    }

    /// Verified peer `ML-DSA` public key.
    pub fn peer_public_key(&self) -> &SigPublicKey {
        &self.peer_public_key
    }

    /// Negotiated Pure-PQ suite (`0x0001` or `0x0002`).
    pub fn negotiated_suite(&self) -> FramedSuite {
        self.suite
    }

    /// 256-bit symmetric session MAC key derived from the dual-ephemeral `ML-KEM-1024` handshake.
    pub fn session_mac_key(&self) -> &[u8; 32] {
        &self.keys.session_mac_key
    }

    fn make_nonce(base: &[u8; 12], seq: u64) -> [u8; 12] {
        let mut n = *base;
        let seq_bytes = seq.to_be_bytes();
        for i in 0..8 {
            n[4 + i] ^= seq_bytes[i];
        }
        n
    }

    fn make_aad(&self, dir: u8, seq: u64) -> [u8; 15] {
        let mut aad = [0u8; 15];
        aad[0..6].copy_from_slice(&self.config.record_aad_prefix);
        aad[6] = dir;
        aad[7..15].copy_from_slice(&seq.to_le_bytes());
        aad
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin> PurePqFramedStream<S> {
    /// Perform a server-side Pure-PQ mutual-authenticated handshake enforcing `profile`.
    ///
    /// When `profile == SecurityProfile::Cnsa20Strict`, requires a `ML-DSA-87` signer (`0x0002`)
    /// and rejects `ML-DSA-65` (`0x0001`) clients with
    /// [`FramedTransportError::SuiteDowngradeForbidden`].
    pub async fn accept<K, F>(
        io: S,
        server_signer: &K,
        profile: SecurityProfile,
        config: FramedTransportConfig,
        authorize_peer: F,
    ) -> Result<Self, FramedTransportError>
    where
        K: FramedSigner,
        F: FnOnce(&SigPublicKey) -> Result<String, FramedTransportError>,
    {
        tokio::time::timeout(
            config.handshake_timeout,
            Self::accept_inner(io, server_signer, profile, config, authorize_peer),
        )
        .await
        .map_err(|_| FramedTransportError::Protocol("pure-PQ framed handshake timeout".into()))?
    }

    async fn accept_inner<K, F>(
        mut io: S,
        server_signer: &K,
        profile: SecurityProfile,
        config: FramedTransportConfig,
        authorize_peer: F,
    ) -> Result<Self, FramedTransportError>
    where
        K: FramedSigner,
        F: FnOnce(&SigPublicKey) -> Result<String, FramedTransportError>,
    {
        let expected_suite = server_signer.suite();
        if profile == SecurityProfile::Cnsa20Strict
            && expected_suite != FramedSuite::Cnsa20StrictMlKem1024MlDsa87Aes256Gcm
        {
            return Err(FramedTransportError::SuiteDowngradeForbidden {
                expected: SUITE_CNSA_2_0_STRICT,
                actual: expected_suite.wire_code(),
            });
        }

        // ── Flight 1: ClientHello ───────────────────────────────────────────
        let mut magic = [0u8; 4];
        io.read_exact(&mut magic).await?;
        if magic != config.magic {
            return Err(classify_rejected_magic(magic));
        }

        let mut hdr = [0u8; 4];
        io.read_exact(&mut hdr).await?;
        let ver = u16::from_le_bytes([hdr[0], hdr[1]]);
        let suite_code = u16::from_le_bytes([hdr[2], hdr[3]]);
        if ver != config.version {
            return Err(FramedTransportError::UnsupportedVersion(ver));
        }
        if profile == SecurityProfile::Cnsa20Strict
            && suite_code == SUITE_MLKEM1024_MLDSA65_AES256GCM
        {
            return Err(FramedTransportError::SuiteDowngradeForbidden {
                expected: SUITE_CNSA_2_0_STRICT,
                actual: suite_code,
            });
        }
        if suite_code != expected_suite.wire_code() {
            return Err(FramedTransportError::HybridOrUnknownSuiteForbidden(
                suite_code,
            ));
        }

        let mut c_nonce = [0u8; 32];
        let mut c_sig_pk_bytes = vec![0u8; expected_suite.sig_pk_len()];
        let mut c_kem_pk_bytes = vec![0u8; ML_KEM_1024_PK_LEN];
        io.read_exact(&mut c_nonce).await?;
        io.read_exact(&mut c_sig_pk_bytes).await?;
        io.read_exact(&mut c_kem_pk_bytes).await?;

        let client_sig_pk =
            SigPublicKey::new(expected_suite.sig_algorithm(), c_sig_pk_bytes.clone());
        let client_id = authorize_peer(&client_sig_pk)?;
        let client_kem_pk = KemPublicKey::new(KemAlgorithm::MlKem1024, c_kem_pk_bytes.clone());

        // ── Flight 2: ServerHello ───────────────────────────────────────────
        let mut rng = rand::rngs::OsRng;
        let mut s_nonce = [0u8; 32];
        rng.fill_bytes(&mut s_nonce);

        let (server_ct, ss_s2c) = MlKem1024Keypair::encapsulate(&mut rng, &client_kem_pk)
            .map_err(|e| FramedTransportError::KemFailed(e.to_string()))?;
        let server_ephem_kem = MlKem1024Keypair::generate(&mut rng)
            .map_err(|e| FramedTransportError::KemFailed(e.to_string()))?;
        let s_ephem_pk_bytes = server_ephem_kem.public_key().bytes.clone();
        let s_sig_pk_bytes = server_signer.public_key().as_bytes().to_vec();

        let t12 = domain_sha3_512(
            config.server_transcript_domain,
            &[
                &magic,
                &hdr,
                &c_nonce,
                &c_sig_pk_bytes,
                &c_kem_pk_bytes,
                &s_nonce,
                &s_sig_pk_bytes,
                &server_ct.bytes,
                &s_ephem_pk_bytes,
            ],
        );
        let server_sig = server_signer.sign_transcript(config.server_transcript_domain, &t12)?;

        let mut s_buf = Vec::with_capacity(
            4 + 32
                + expected_suite.sig_pk_len()
                + ML_KEM_1024_CT_LEN
                + ML_KEM_1024_PK_LEN
                + expected_suite.sig_len(),
        );
        s_buf.extend_from_slice(&config.magic);
        s_buf.extend_from_slice(&s_nonce);
        s_buf.extend_from_slice(&s_sig_pk_bytes);
        s_buf.extend_from_slice(&server_ct.bytes);
        s_buf.extend_from_slice(&s_ephem_pk_bytes);
        s_buf.extend_from_slice(server_sig.as_bytes());
        io.write_all(&s_buf).await?;
        io.flush().await?;

        // ── Flight 3: ClientFinish ──────────────────────────────────────────
        let mut c_ct_bytes = vec![0u8; ML_KEM_1024_CT_LEN];
        let mut c_sig_bytes = vec![0u8; expected_suite.sig_len()];
        io.read_exact(&mut c_ct_bytes).await?;
        io.read_exact(&mut c_sig_bytes).await?;

        let t123 = domain_sha3_512(
            config.client_transcript_domain,
            &[&t12, server_sig.as_bytes(), &c_ct_bytes],
        );
        let c_sig = Signature::new(expected_suite.sig_algorithm(), c_sig_bytes);
        pqc_sig::verify_ctx_with_profile(
            profile,
            &client_sig_pk,
            config.client_transcript_domain,
            &t123,
            &c_sig,
        )
        .map_err(|e| {
            FramedTransportError::MutualAuthFailed(format!("client verify failed: {e}"))
        })?;

        let c_ct = KemCiphertext::new(KemAlgorithm::MlKem1024, c_ct_bytes);
        let ss_c2s = server_ephem_kem
            .decapsulate(&c_ct)
            .map_err(|e| FramedTransportError::KemFailed(e.to_string()))?;

        let keys = derive_session_keys(&config, ss_s2c.as_bytes(), ss_c2s.as_bytes(), &t123, true);
        Ok(Self {
            io,
            config,
            suite: expected_suite,
            peer_id: client_id,
            peer_public_key: client_sig_pk,
            keys,
            send_seq: 0,
            recv_seq: 0,
        })
    }

    /// Perform a client-side Pure-PQ mutual-authenticated handshake enforcing `profile`.
    pub async fn connect<K, F>(
        io: S,
        client_signer: &K,
        profile: SecurityProfile,
        config: FramedTransportConfig,
        authorize_peer: F,
    ) -> Result<Self, FramedTransportError>
    where
        K: FramedSigner,
        F: FnOnce(&SigPublicKey) -> Result<String, FramedTransportError>,
    {
        tokio::time::timeout(
            config.handshake_timeout,
            Self::connect_inner(io, client_signer, profile, config, authorize_peer),
        )
        .await
        .map_err(|_| FramedTransportError::Protocol("pure-PQ framed handshake timeout".into()))?
    }

    async fn connect_inner<K, F>(
        mut io: S,
        client_signer: &K,
        profile: SecurityProfile,
        config: FramedTransportConfig,
        authorize_peer: F,
    ) -> Result<Self, FramedTransportError>
    where
        K: FramedSigner,
        F: FnOnce(&SigPublicKey) -> Result<String, FramedTransportError>,
    {
        let suite = client_signer.suite();
        if profile == SecurityProfile::Cnsa20Strict
            && suite != FramedSuite::Cnsa20StrictMlKem1024MlDsa87Aes256Gcm
        {
            return Err(FramedTransportError::SuiteDowngradeForbidden {
                expected: SUITE_CNSA_2_0_STRICT,
                actual: suite.wire_code(),
            });
        }

        let mut rng = rand::rngs::OsRng;
        let mut c_nonce = [0u8; 32];
        rng.fill_bytes(&mut c_nonce);

        let client_ephem_kem = MlKem1024Keypair::generate(&mut rng)
            .map_err(|e| FramedTransportError::KemFailed(e.to_string()))?;
        let c_ephem_pk_bytes = client_ephem_kem.public_key().bytes.clone();
        let c_sig_pk_bytes = client_signer.public_key().as_bytes().to_vec();

        let mut hdr = [0u8; 4];
        hdr[0..2].copy_from_slice(&config.version.to_le_bytes());
        hdr[2..4].copy_from_slice(&suite.wire_code().to_le_bytes());

        // ── Flight 1: ClientHello ───────────────────────────────────────────
        let mut c_buf = Vec::with_capacity(8 + 32 + suite.sig_pk_len() + ML_KEM_1024_PK_LEN);
        c_buf.extend_from_slice(&config.magic);
        c_buf.extend_from_slice(&hdr);
        c_buf.extend_from_slice(&c_nonce);
        c_buf.extend_from_slice(&c_sig_pk_bytes);
        c_buf.extend_from_slice(&c_ephem_pk_bytes);
        io.write_all(&c_buf).await?;
        io.flush().await?;

        // ── Flight 2: ServerHello ───────────────────────────────────────────
        let mut s_magic = [0u8; 4];
        io.read_exact(&mut s_magic).await?;
        if s_magic != config.magic {
            return Err(classify_rejected_magic(s_magic));
        }

        let mut s_nonce = [0u8; 32];
        let mut s_sig_pk_bytes = vec![0u8; suite.sig_pk_len()];
        let mut s_ct_bytes = vec![0u8; ML_KEM_1024_CT_LEN];
        let mut s_ephem_pk_bytes = vec![0u8; ML_KEM_1024_PK_LEN];
        let mut s_sig_bytes = vec![0u8; suite.sig_len()];
        io.read_exact(&mut s_nonce).await?;
        io.read_exact(&mut s_sig_pk_bytes).await?;
        io.read_exact(&mut s_ct_bytes).await?;
        io.read_exact(&mut s_ephem_pk_bytes).await?;
        io.read_exact(&mut s_sig_bytes).await?;

        let server_sig_pk = SigPublicKey::new(suite.sig_algorithm(), s_sig_pk_bytes.clone());
        let server_id = authorize_peer(&server_sig_pk)?;

        let t12 = domain_sha3_512(
            config.server_transcript_domain,
            &[
                &config.magic,
                &hdr,
                &c_nonce,
                &c_sig_pk_bytes,
                &c_ephem_pk_bytes,
                &s_nonce,
                &s_sig_pk_bytes,
                &s_ct_bytes,
                &s_ephem_pk_bytes,
            ],
        );
        let s_sig = Signature::new(suite.sig_algorithm(), s_sig_bytes.clone());
        pqc_sig::verify_ctx_with_profile(
            profile,
            &server_sig_pk,
            config.server_transcript_domain,
            &t12,
            &s_sig,
        )
        .map_err(|e| {
            FramedTransportError::MutualAuthFailed(format!("server verify failed: {e}"))
        })?;

        let s_ct = KemCiphertext::new(KemAlgorithm::MlKem1024, s_ct_bytes);
        let ss_s2c = client_ephem_kem
            .decapsulate(&s_ct)
            .map_err(|e| FramedTransportError::KemFailed(e.to_string()))?;

        // ── Flight 3: ClientFinish ──────────────────────────────────────────
        let server_ephem_pk = KemPublicKey::new(KemAlgorithm::MlKem1024, s_ephem_pk_bytes);
        let (c_ct, ss_c2s) = MlKem1024Keypair::encapsulate(&mut rng, &server_ephem_pk)
            .map_err(|e| FramedTransportError::KemFailed(e.to_string()))?;
        let t123 = domain_sha3_512(
            config.client_transcript_domain,
            &[&t12, &s_sig_bytes, &c_ct.bytes],
        );
        let client_sig = client_signer.sign_transcript(config.client_transcript_domain, &t123)?;

        let mut f_buf = Vec::with_capacity(ML_KEM_1024_CT_LEN + suite.sig_len());
        f_buf.extend_from_slice(&c_ct.bytes);
        f_buf.extend_from_slice(client_sig.as_bytes());
        io.write_all(&f_buf).await?;
        io.flush().await?;

        let keys = derive_session_keys(&config, ss_s2c.as_bytes(), ss_c2s.as_bytes(), &t123, false);
        Ok(Self {
            io,
            config,
            suite,
            peer_id: server_id,
            peer_public_key: server_sig_pk,
            keys,
            send_seq: 0,
            recv_seq: 0,
        })
    }

    /// Encrypt and transmit one `AES-256-GCM` authenticated record over the stream.
    pub async fn send_record(&mut self, plaintext: &[u8]) -> Result<(), FramedTransportError> {
        let timeout = self.config.idle_timeout;
        tokio::time::timeout(timeout, self.send_record_inner(plaintext))
            .await
            .map_err(|_| FramedTransportError::Protocol("pure-PQ framed write timeout".into()))?
    }

    async fn send_record_inner(&mut self, plaintext: &[u8]) -> Result<(), FramedTransportError> {
        if plaintext.len() > self.config.max_record_bytes {
            return Err(FramedTransportError::Protocol(
                "record exceeds configured max_record_bytes".into(),
            ));
        }
        let seq = self.send_seq;
        self.send_seq = self.send_seq.checked_add(1).ok_or_else(|| {
            FramedTransportError::Protocol("send sequence counter exhausted".into())
        })?;

        let cipher = Aes256Gcm::new_from_slice(&*self.keys.send_key)
            .map_err(|_| FramedTransportError::RecordDecryptFailed)?;
        let nonce_arr = Self::make_nonce(&self.keys.send_iv_base, seq);
        let aad = self.make_aad(self.keys.send_dir, seq);
        let ct = cipher
            .encrypt(
                Nonce::from_slice(&nonce_arr),
                Payload {
                    msg: plaintext,
                    aad: &aad,
                },
            )
            .map_err(|_| FramedTransportError::RecordDecryptFailed)?;

        let len = u32::try_from(ct.len())
            .map_err(|_| FramedTransportError::Protocol("ciphertext length overflow".into()))?;
        self.io.write_all(&len.to_le_bytes()).await?;
        self.io.write_all(&ct).await?;
        self.io.flush().await?;
        Ok(())
    }

    /// Receive and authenticate-decrypt one `AES-256-GCM` record from the stream.
    pub async fn recv_record(&mut self) -> Result<Vec<u8>, FramedTransportError> {
        let timeout = self.config.idle_timeout;
        tokio::time::timeout(timeout, self.recv_record_inner())
            .await
            .map_err(|_| FramedTransportError::Protocol("pure-PQ framed read timeout".into()))?
    }

    async fn recv_record_inner(&mut self) -> Result<Vec<u8>, FramedTransportError> {
        let mut len_buf = [0u8; 4];
        self.io.read_exact(&mut len_buf).await?;
        let ct_len = u32::from_le_bytes(len_buf) as usize;
        if !(16..=self.config.max_record_bytes + 16).contains(&ct_len) {
            return Err(FramedTransportError::Protocol(format!(
                "invalid record length {ct_len}"
            )));
        }
        let mut ct = vec![0u8; ct_len];
        self.io.read_exact(&mut ct).await?;

        let seq = self.recv_seq;
        self.recv_seq = self.recv_seq.checked_add(1).ok_or_else(|| {
            FramedTransportError::Protocol("recv sequence counter exhausted".into())
        })?;

        let cipher = Aes256Gcm::new_from_slice(&*self.keys.recv_key)
            .map_err(|_| FramedTransportError::RecordDecryptFailed)?;
        let nonce_arr = Self::make_nonce(&self.keys.recv_iv_base, seq);
        let aad = self.make_aad(self.keys.recv_dir, seq);
        cipher
            .decrypt(
                Nonce::from_slice(&nonce_arr),
                Payload {
                    msg: &ct,
                    aad: &aad,
                },
            )
            .map_err(|_| FramedTransportError::RecordDecryptFailed)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn standard_pqc_and_cnsa_2_0_strict_roundtrip_and_downgrade_blocked() {
        let mut rng = rand::rngs::OsRng;
        let cfg = FramedTransportConfig::default();

        // 1. StandardPqc (ML-KEM-1024 + ML-DSA-65 + AES-256-GCM)
        let srv65 = MlDsa65Keypair::generate(&mut rng).unwrap();
        let cli65 = MlDsa65Keypair::generate(&mut rng).unwrap();
        let (a, b) = tokio::io::duplex(64 * 1024);
        let s_task = tokio::spawn(async move {
            let mut s =
                PurePqFramedStream::accept(a, &srv65, SecurityProfile::StandardPqc, cfg, |_| {
                    Ok("client-65".to_string())
                })
                .await
                .unwrap();
            let req = s.recv_record().await.unwrap();
            assert_eq!(req, b"PING-65");
            s.send_record(b"PONG-65").await.unwrap();
            s.negotiated_suite()
        });
        let mut c =
            PurePqFramedStream::connect(b, &cli65, SecurityProfile::StandardPqc, cfg, |_| {
                Ok("server-65".to_string())
            })
            .await
            .unwrap();
        c.send_record(b"PING-65").await.unwrap();
        assert_eq!(c.recv_record().await.unwrap(), b"PONG-65");
        assert_eq!(
            s_task.await.unwrap(),
            FramedSuite::MlKem1024MlDsa65Aes256Gcm
        );

        // 2. CNSA-2.0-STRICT (ML-KEM-1024 + ML-DSA-87 + AES-256-GCM)
        let srv87 = MlDsa87Keypair::generate(&mut rng).unwrap();
        let cli87 = MlDsa87Keypair::generate(&mut rng).unwrap();
        let (a2, b2) = tokio::io::duplex(64 * 1024);
        let srv87_ref = std::sync::Arc::new(srv87);
        let srv87_clone = std::sync::Arc::clone(&srv87_ref);
        let s2_task = tokio::spawn(async move {
            let mut s = PurePqFramedStream::accept(
                a2,
                srv87_clone.as_ref(),
                SecurityProfile::Cnsa20Strict,
                cfg,
                |_| Ok("client-87".to_string()),
            )
            .await
            .unwrap();
            let req = s.recv_record().await.unwrap();
            assert_eq!(req, b"CNSA-PING");
            s.send_record(b"CNSA-PONG").await.unwrap();
            s.negotiated_suite()
        });
        let mut c2 =
            PurePqFramedStream::connect(b2, &cli87, SecurityProfile::Cnsa20Strict, cfg, |_| {
                Ok("server-87".to_string())
            })
            .await
            .unwrap();
        c2.send_record(b"CNSA-PING").await.unwrap();
        assert_eq!(c2.recv_record().await.unwrap(), b"CNSA-PONG");
        assert_eq!(
            s2_task.await.unwrap(),
            FramedSuite::Cnsa20StrictMlKem1024MlDsa87Aes256Gcm
        );

        // 3. ML-DSA-65 downgrade against CNSA-2.0-STRICT server MUST fail closed
        let (a3, b3) = tokio::io::duplex(64 * 1024);
        let srv87_clone2 = std::sync::Arc::clone(&srv87_ref);
        let s3_task = tokio::spawn(async move {
            PurePqFramedStream::accept(
                a3,
                srv87_clone2.as_ref(),
                SecurityProfile::Cnsa20Strict,
                cfg,
                |_| Ok("any".to_string()),
            )
            .await
        });
        let _ = PurePqFramedStream::connect(b3, &cli65, SecurityProfile::StandardPqc, cfg, |_| {
            Ok("any".to_string())
        })
        .await;
        let err = s3_task.await.unwrap().err().expect("downgrade must fail");
        assert!(matches!(
            err,
            FramedTransportError::SuiteDowngradeForbidden {
                expected: SUITE_CNSA_2_0_STRICT,
                actual: SUITE_MLKEM1024_MLDSA65_AES256GCM
            }
        ));

        // 4. Classical TLS ClientHello rejected fail-closed
        let (a4, mut b4) = tokio::io::duplex(1024);
        b4.write_all(&[0x16, 0x03, 0x01, 0x00, 0x05]).await.unwrap();
        drop(b4);
        let err4 = PurePqFramedStream::accept(
            a4,
            srv87_ref.as_ref(),
            SecurityProfile::Cnsa20Strict,
            cfg,
            |_| Ok("any".to_string()),
        )
        .await
        .err()
        .expect("classical TLS must fail");
        assert!(matches!(err4, FramedTransportError::ClassicalTlsForbidden));
    }
}
