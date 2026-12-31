//! # `pqc-tls` — Strict Post-Quantum & Hybrid TLS 1.3 mTLS Client Runtime
//!
//! Strict mTLS client configuration for every NATS link of the system, plus the shared policy
//! primitives the production binaries need:
//!
//! * [`TlsClientConfig`]: `ca_file` / `cert_file` / `key_file` / `server_name` (all mandatory),
//!   `handshake_first` (default `true`), `key_exchange` (default `pq_only`). Strict serde.
//!   [`TlsClientConfig::build`] re-reads the files on every call and produces a TLS 1.3-only
//!   rustls config with an explicit **aws-lc-rs** provider (hybrid **X25519MLKEM768** first,
//!   classical X25519 allowed unless `pq_only`), only the `ca_file` anchors (no system roots),
//!   and the client certificate.
//! * [`ReloadingClientCert`]: the client-certificate resolver of every built config — re-reads
//!   and re-validates `cert_file` / `key_file` on each handshake when they changed (doc 10 §3.4:
//!   async-nats reuses one config for all reconnects) and fails closed when they are invalid.
//! * [`connect_tls`] (TLS-first) and [`connect_tls_after_info`] (§3.1 fallback), with
//!   [`negotiated_group_name`] for logging / asserting the key exchange.
//! * [`check_nats_url`] / [`is_loopback_host`] / [`Profile`]: the C-2 endpoint policy.
//! * [`PathRoot`] (`--path-root`), [`check_no_dev_marker`] (`DEV-ONLY`, §7.4),
//!   [`check_private_key_permissions`], [`cert_not_after_unix`] (expiry metric).
//!
//! # Key-file permissions and the profile (R-TLS-6)
//! Unix: the key file must be `0400` / `0600` in every profile. Windows: the DACL is audited
//! (only the owner, SYSTEM and Administrators may hold access); a violation is an error under
//! [`Profile::Production`] and a once-per-path warning under [`Profile::Dev`]. The entry points
//! without a profile ([`TlsClientConfig::build`], [`TlsClientConfig::validate`],
//! [`connect_tls`], …) are **strict** (production semantics); callers that know their profile
//! use the `*_for` variants ([`TlsClientConfig::validate_for`], …). There is no environment
//! variable or other switch that weakens the production behaviour.
//!
//! No process-global crypto provider is installed implicitly; see
//! [`install_default_provider`].

// The Windows ACL audit (`winacl`) is the only module with `unsafe`; everywhere else the crate
// forbids it outright.
#![cfg_attr(not(windows), forbid(unsafe_code))]
#![cfg_attr(windows, deny(unsafe_code))]
#![deny(missing_docs)]

#[cfg(feature = "rustls-mtls")]
mod build;
#[cfg(feature = "rustls-mtls")]
mod config;
#[cfg(feature = "rustls-mtls")]
mod error;
#[cfg(feature = "rustls-mtls")]
mod expiry;
/// Pure Post-Quantum mutual-authenticated framed record transport (`ML-KEM-1024` +
/// `ML-DSA-65/87` + `CNSA-2.0-STRICT` `SecurityProfile` + `SHA3-512` + `AES-256-GCM`).
#[cfg(feature = "pure-pq-framed")]
pub mod framed_transport;
#[cfg(feature = "rustls-mtls")]
mod marker;
#[cfg(feature = "rustls-mtls")]
mod pathroot;
#[cfg(feature = "rustls-mtls")]
mod perms;
/// Endpoint policy helpers for NATS and service-mesh URLs.
#[cfg(feature = "rustls-mtls")]
pub mod policy;
/// Shared pure-PQ mutual TLS 1.3 (`rustls` + `ML-KEM-768` + `ML-DSA-65`) provider.
#[cfg(feature = "pure-pqc-mtls")]
pub mod pure_pq;
#[cfg(feature = "rustls-mtls")]
mod resolver;
#[cfg(feature = "rustls-mtls")]
mod secret_file;
#[cfg(all(windows, feature = "rustls-mtls"))]
mod winacl;

#[cfg(feature = "rustls-mtls")]
pub use build::{
    connect_tls, connect_tls_after_info, connect_tls_after_info_for, connect_tls_for,
    crypto_provider, install_default_provider, kx_group_names, negotiated_group_name,
    stream_negotiated_group_name, CLIENT_AUTH_EKU_OID, HANDSHAKE_TIMEOUT, MAX_CA_CERTS,
    MAX_CHAIN_CERTS, MAX_INFO_LINE, MAX_PEM_FILE_BYTES, ML_DSA_65_OID, SLH_DSA_SHA2_192S_OID,
    SLH_DSA_SHAKE_192S_OID,
};
#[cfg(feature = "rustls-mtls")]
pub use config::{KeyExchange, TlsClientConfig, MAX_PATH_LEN, MAX_SERVER_NAME_LEN};
#[cfg(feature = "rustls-mtls")]
pub use error::{EndpointError, TlsError, TlsFile};
#[cfg(feature = "rustls-mtls")]
pub use expiry::cert_not_after_unix;
#[cfg(feature = "rustls-mtls")]
pub use marker::{check_no_dev_marker, DEV_ONLY_MARKER};
#[cfg(feature = "rustls-mtls")]
pub use pathroot::{PathRoot, CANONICAL_PREFIXES};
#[cfg(feature = "rustls-mtls")]
pub use perms::{
    check_private_key_permissions, check_private_key_permissions_for, read_private_key_checked,
};
#[cfg(feature = "rustls-mtls")]
pub use policy::{
    check_nats_url, is_loopback_host, server_name_matches_host, NatsTransport, NatsUrlPlan, Profile,
};
#[cfg(feature = "rustls-mtls")]
pub use resolver::ReloadingClientCert;

/// Re-exports for consumers that need the exact rustls / tokio-rustls types of this crate.
#[cfg(feature = "rustls-mtls")]
pub use rustls;
#[cfg(feature = "rustls-mtls")]
pub use tokio_rustls;
