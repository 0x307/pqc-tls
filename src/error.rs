//! Typed errors. No variant ever carries key material: PEM / parser details of the private-key
//! file are reduced to a fixed category string, and URLs are never echoed (they may contain
//! credentials that the policy is refusing).

use std::fmt;
use std::path::{Path, PathBuf};

/// Which of the three PEM inputs an error refers to.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TlsFile {
    /// `ca_file`: the only trust anchors.
    Ca,
    /// `cert_file`: the client certificate chain (leaf first).
    Cert,
    /// `key_file`: the client private key (secret).
    Key,
}

impl fmt::Display for TlsFile {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            TlsFile::Ca => "ca_file",
            TlsFile::Cert => "cert_file",
            TlsFile::Key => "key_file",
        })
    }
}

/// Errors of [`crate::TlsClientConfig`] validation / build / connect and of the shared policy
/// helpers that operate on files ([`crate::check_no_dev_marker`], [`crate::PathRoot::try_map`]).
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum TlsError {
    /// Native production links require hybrid key exchange and TLS before NATS INFO.
    #[error("production TLS requires key_exchange = pq_only and handshake_first = true")]
    ProductionHandshakePolicy,
    /// A mandatory field is empty (all four are mandatory: mTLS everywhere).
    #[error("tls: `{0}` must not be empty")]
    EmptyField(&'static str),
    /// `server_name` is not a DNS name / IP address, or exceeds the length bound.
    #[error("tls: `server_name` is not a valid DNS name or IP address ({0})")]
    InvalidServerName(&'static str),
    /// A path is unacceptable before any I/O (too long, contains `..`).
    #[error("tls: {file} `{path}`: {reason}")]
    BadPath {
        /// The field.
        file: TlsFile,
        /// The offending path.
        path: PathBuf,
        /// Why it is refused.
        reason: &'static str,
    },
    /// The file could not be read (missing, not a regular file, too large, I/O).
    #[error("tls: {file} `{path}`: {reason}")]
    Read {
        /// The field.
        file: TlsFile,
        /// The path.
        path: PathBuf,
        /// Why (no file content).
        reason: String,
    },
    /// The PEM content is malformed or has the wrong number / kind of items.
    #[error("tls: {file} `{path}`: {reason}")]
    Pem {
        /// The field.
        file: TlsFile,
        /// The path.
        path: PathBuf,
        /// A fixed category, never PEM content.
        reason: &'static str,
    },
    /// A certificate could not be used (bad trust anchor, unparsable leaf, …).
    #[error("tls: {file} `{path}`: {reason}")]
    Certificate {
        /// The field.
        file: TlsFile,
        /// The path.
        path: PathBuf,
        /// Why.
        reason: String,
    },
    /// The private key is not supported by the aws-lc-rs provider.
    #[error("tls: key_file `{0}`: unsupported or malformed private key")]
    UnsupportedKey(PathBuf),
    /// The private key does not belong to the leaf certificate (or consistency is unknown).
    #[error("tls: key_file `{key}` does not match the leaf certificate of `{cert}`")]
    KeyMismatch {
        /// cert_file.
        cert: PathBuf,
        /// key_file.
        key: PathBuf,
    },
    /// The private key file is readable by group/other (or otherwise too permissive).
    #[error("tls: key_file `{path}`: {reason}")]
    KeyPermissions {
        /// The key path.
        path: PathBuf,
        /// Why.
        reason: String,
    },
    /// rustls refused the configuration.
    #[error("tls: building the rustls client configuration failed: {0}")]
    Rustls(String),
    /// TCP / TLS handshake failure or a refused server.
    #[error("tls: handshake with `{server_name}` failed: {reason}")]
    Handshake {
        /// The SNI / verification name.
        server_name: String,
        /// Why (rustls / io error text; no key material).
        reason: String,
    },
    /// The handshake (or the pre-TLS INFO read of the fallback) exceeded its deadline.
    #[error("tls: handshake with `{0}` timed out")]
    Timeout(String),
    /// [`crate::connect_tls`] was called with `handshake_first = false`, or
    /// [`crate::connect_tls_after_info`] with `handshake_first = true`.
    #[error("tls: {0}")]
    ModeMismatch(&'static str),
    /// The plaintext INFO of the §3.1 fallback was missing, malformed or did not require TLS.
    #[error("tls: server INFO refused: {0}")]
    Info(&'static str),
    /// A `DEV-ONLY` marker was found next to a referenced file (production profile lock).
    #[error("a `DEV-ONLY` marker exists at `{0}`: development material is refused under the production profile")]
    DevMarker(PathBuf),
    /// The marker check could not determine whether a marker exists (fail closed).
    #[error("cannot check for a `DEV-ONLY` marker at `{path}`: {reason}")]
    MarkerCheck {
        /// The marker path probed.
        path: PathBuf,
        /// I/O error text.
        reason: String,
    },
    /// [`crate::PathRoot::try_map`] refused a path.
    #[error("path `{path}`: {reason}")]
    PathRoot {
        /// The path.
        path: PathBuf,
        /// Why.
        reason: &'static str,
    },
}

impl TlsError {
    pub(crate) fn read(file: TlsFile, path: &Path, reason: impl Into<String>) -> Self {
        TlsError::Read {
            file,
            path: path.to_path_buf(),
            reason: reason.into(),
        }
    }

    pub(crate) fn pem(file: TlsFile, path: &Path, reason: &'static str) -> Self {
        TlsError::Pem {
            file,
            path: path.to_path_buf(),
            reason,
        }
    }
}

/// Why a NATS URL / transport combination is refused by [`crate::check_nats_url`].
///
/// Deliberately carries no part of the URL: a refused URL may embed a password.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum EndpointError {
    /// A production NATS TLS link would permit a downgrade or pre-TLS data.
    #[error("production TLS requires key_exchange = pq_only and handshake_first = true")]
    ProductionHandshakePolicy,
    /// Empty URL.
    #[error("nats url is empty")]
    Empty,
    /// Longer than [`crate::policy::MAX_URL_LEN`].
    #[error("nats url is too long")]
    TooLong,
    /// Whitespace, control or non-ASCII characters.
    #[error("nats url contains whitespace, control or non-ASCII characters")]
    IllegalCharacters,
    /// Not `tls://` or `nats://`.
    #[error("nats url scheme must be `tls://` or `nats://`")]
    BadScheme,
    /// `user:pass@` / `token@` in the URL: credentials belong in files, never in URLs.
    #[error("nats url must not embed credentials (userinfo `…@`); use the password/credential file settings")]
    EmbeddedCredentials,
    /// `/…`, `?…` or `#…` after the authority.
    #[error("nats url must not contain a path, query or fragment")]
    PathQueryFragment,
    /// No explicit `:port`.
    #[error("nats url must have an explicit port")]
    MissingPort,
    /// Port not in 1..=65535 or not canonical decimal.
    #[error("nats url port must be a decimal number in 1..=65535")]
    BadPort,
    /// Host syntax violation.
    #[error("nats url host is invalid: {0}")]
    BadHost(&'static str),
    /// `tls://` without a `tls` section.
    #[error("`tls://` requires a TLS client configuration (client certificate, key and CA)")]
    TlsSchemeWithoutTls,
    /// `nats://` while a `tls` section is configured (ambiguous: write `tls://`).
    #[error("`nats://` together with a TLS configuration is ambiguous; use `tls://`")]
    PlaintextWithTls,
    /// `nats://` to a non-loopback host: always refused, no override exists.
    #[error(
        "plaintext `nats://` is only possible on loopback; use `tls://` with a TLS configuration"
    )]
    PlaintextNonLoopback,
    /// `nats://` on loopback without `allow_plaintext_loopback = true`.
    #[error("plaintext `nats://` on loopback requires `allow_plaintext_loopback = true` (dev profile only)")]
    PlaintextLoopbackNotAllowed,
    /// `nats://` under `profile = "production"`.
    #[error("plaintext `nats://` is refused under the production profile; use `tls://`")]
    PlaintextInProduction,
}
