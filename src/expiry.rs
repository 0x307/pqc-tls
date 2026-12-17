//! Certificate expiry for metrics (`aethel_tls_client_cert_not_after_seconds{link}`).
//!
//! Only notAfter is extracted (x509-cert); no path validation is performed here — trust is
//! decided by rustls / webpki during the handshake.

use std::path::Path;

use x509_cert::der::Decode;

use crate::build::{read_certs, MAX_CHAIN_CERTS};
use crate::error::{TlsError, TlsFile};

/// notAfter (Unix seconds) of the leaf certificate: the first `CERTIFICATE` of the PEM file.
pub fn cert_not_after_unix(path: impl AsRef<Path>) -> Result<u64, TlsError> {
    let path = path.as_ref();
    let certs = read_certs(TlsFile::Cert, path, MAX_CHAIN_CERTS)?;
    let leaf = &certs[0];
    let cert =
        x509_cert::Certificate::from_der(leaf.as_ref()).map_err(|e| TlsError::Certificate {
            file: TlsFile::Cert,
            path: path.to_path_buf(),
            reason: format!("leaf certificate is not valid DER X.509: {e}"),
        })?;
    Ok(cert
        .tbs_certificate
        .validity
        .not_after
        .to_unix_duration()
        .as_secs())
}
