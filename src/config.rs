//! [`TlsClientConfig`]: the C-1 configuration struct shared by every NATS client of the system
//! (node JetStream link, refresher, callout, Sentinel upstream).

use std::path::{Component, Path, PathBuf};

use rustls_pki_types::ServerName;
use serde::{Deserialize, Serialize};

use crate::error::{TlsError, TlsFile};
use crate::pathroot::PathRoot;
use crate::policy::Profile;

/// Upper bound for `server_name` (the DNS limit).
pub const MAX_SERVER_NAME_LEN: usize = 253;
/// Upper bound for each configured path.
pub const MAX_PATH_LEN: usize = 4096;

/// Key-exchange policy (doc 10 §3.1, decision Q-7).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum KeyExchange {
    /// `"pq_preferred"` (development compatibility): offer `[X25519MLKEM768, X25519]`. The hybrid group is sent as
    /// the first key share; a classical-only server can still negotiate X25519.
    PqPreferred,
    /// `"pq_only"`: offer `[X25519MLKEM768]` only (TLS 1.3 hybrid key exchange required by Go 1.27
    /// `crypto/tls` and `nats-server` route handshakes) with 256-bit AEAD suites; a server without
    /// post-quantum hybrid support is refused.
    #[default]
    PqOnly,
    /// `"pure_ml_kem_768"`: offer pure Module-LWE `[MLKEM768]` ONLY (zero classical X25519 key share)
    /// with 256-bit TLS 1.3 AEAD suites, for native pure-ML-KEM-768 TLS 1.3 peers.
    PureMlKem768,
}

fn default_true() -> bool {
    true
}

/// mTLS client configuration for one NATS link.
///
/// All four strings are mandatory (mTLS everywhere): `ca_file` is the **only** trust anchor set
/// (no system / WebPKI roots), `cert_file` + `key_file` are the client identity, `server_name` is
/// the name the server certificate is verified against (and the SNI).
///
/// Strict serde (`deny_unknown_fields`), usable from TOML (`[jetstream.tls]`, `[nats.tls]`,
/// `[upstream_tls]`) and JSON (`nats_tls`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TlsClientConfig {
    /// PEM bundle of the CA(s) that issued the server certificate.
    pub ca_file: PathBuf,
    /// PEM client certificate chain, leaf first.
    pub cert_file: PathBuf,
    /// PEM private key (exactly one; PKCS#8, SEC1 or PKCS#1).
    pub key_file: PathBuf,
    /// DNS name or IP address the server certificate must be valid for.
    pub server_name: String,
    /// `true` (default): TLS before INFO (nats-server `handshake_first: true`); no plaintext byte
    /// is exchanged. `false`: the standard NATS upgrade (read INFO, require `tls_required`, then
    /// TLS) — the doc 10 §3.1 fallback.
    #[serde(default = "default_true")]
    pub handshake_first: bool,
    /// Key-exchange group policy; default `pq_only`.
    #[serde(default)]
    pub key_exchange: KeyExchange,
}

impl TlsClientConfig {
    /// The three file paths (CA, cert, key) — e.g. for [`crate::check_no_dev_marker`].
    pub fn paths(&self) -> [&Path; 3] {
        [&self.ca_file, &self.cert_file, &self.key_file]
    }

    /// `server_name` as a rustls [`ServerName`], after the syntax and length checks.
    pub fn server_name(&self) -> Result<ServerName<'static>, TlsError> {
        let s = self.server_name.as_str();
        if s.is_empty() {
            return Err(TlsError::EmptyField("server_name"));
        }
        if s.len() > MAX_SERVER_NAME_LEN {
            return Err(TlsError::InvalidServerName("longer than 253 bytes"));
        }
        if !s.bytes().all(|b| b.is_ascii_graphic()) {
            return Err(TlsError::InvalidServerName(
                "whitespace, control or non-ASCII characters",
            ));
        }
        if s.starts_with('[') || s.ends_with(']') {
            return Err(TlsError::InvalidServerName(
                "write IPv6 addresses without brackets",
            ));
        }
        ServerName::try_from(s.to_string())
            .map_err(|_| TlsError::InvalidServerName("not a DNS name or IP address"))
    }

    /// Checks that need no I/O: non-empty fields, path syntax, `server_name`.
    pub(crate) fn check_syntax(&self) -> Result<(), TlsError> {
        for (file, p, name) in [
            (TlsFile::Ca, &self.ca_file, "ca_file"),
            (TlsFile::Cert, &self.cert_file, "cert_file"),
            (TlsFile::Key, &self.key_file, "key_file"),
        ] {
            check_path(file, p, name)?;
        }
        self.server_name()?;
        Ok(())
    }

    /// Full validation (fatal at start-up): non-empty fields, `server_name` syntax, files exist
    /// and parse (CA ≥ 1 certificate and no private key, chain ≥ 1 certificate and no private
    /// key, key file exactly one private key), size bounds, key-file permissions, and the key
    /// matches the leaf certificate. This performs every step of [`TlsClientConfig::build`]
    /// (production strictness for the key-file permissions; see
    /// [`TlsClientConfig::validate_for`]).
    pub fn validate(&self) -> Result<(), TlsError> {
        self.validate_for(Profile::Production)
    }

    /// As [`TlsClientConfig::validate`], with the deployment [`Profile`] of the caller (R-TLS-6:
    /// on Windows a key file that is not owner-only is an error under `production` and a
    /// once-per-path warning under `dev`; Unix is unaffected).
    pub fn validate_for(&self, profile: Profile) -> Result<(), TlsError> {
        self.build_for(profile).map(|_| ())
    }

    /// A copy with every path mapped through `root` (`--check-config --path-root <dir>`).
    ///
    /// Paths containing `..` are left unchanged (never rewritten under the root) and are then
    /// refused by [`TlsClientConfig::validate`].
    pub fn with_path_root(&self, root: &PathRoot) -> TlsClientConfig {
        TlsClientConfig {
            ca_file: root.map(&self.ca_file),
            cert_file: root.map(&self.cert_file),
            key_file: root.map(&self.key_file),
            ..self.clone()
        }
    }

    /// notAfter of the leaf certificate (first PEM certificate of `cert_file`), in Unix
    /// seconds — the value of `aethel_tls_client_cert_not_after_seconds{link}`.
    pub fn cert_not_after_unix(&self) -> Result<u64, TlsError> {
        crate::expiry::cert_not_after_unix(&self.cert_file)
    }
}

fn check_path(file: TlsFile, p: &Path, name: &'static str) -> Result<(), TlsError> {
    if p.as_os_str().is_empty() {
        return Err(TlsError::EmptyField(name));
    }
    let bad = |reason| TlsError::BadPath {
        file,
        path: p.to_path_buf(),
        reason,
    };
    if p.as_os_str().len() > MAX_PATH_LEN {
        return Err(bad("path is too long"));
    }
    if p.components().any(|c| matches!(c, Component::ParentDir)) {
        return Err(bad("`..` components are not allowed"));
    }
    Ok(())
}
