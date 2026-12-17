//! Per-handshake client-certificate reload (doc 10 §3.4, WP-P1 C-1 "re-read TLS files on every
//! (re)connect attempt").
//!
//! async-nats keeps **one** `rustls::ClientConfig` for the lifetime of a `Client` and reuses it
//! for every reconnect. [`ReloadingClientCert`] is the `ResolvesClientCert` installed in every
//! config built by [`crate::TlsClientConfig::build`]: on each handshake it compares the
//! `(len, mtime)` of `cert_file` and `key_file` with the values of the last load and, when either
//! changed, re-reads and **re-validates** both (size bounds, key-file permissions, PEM shape,
//! key ↔ leaf match) before serving the new [`CertifiedKey`].
//!
//! **Fail closed:** when a file has disappeared, cannot be read, or no longer validates, the
//! resolver drops the previously served key, counts the failure
//! ([`ReloadingClientCert::reload_failures`]) and returns `None` — rustls then sends no client
//! certificate and an mTLS server (`verify: true`) refuses the handshake. A deleted or garbage
//! certificate is never "kept alive" from memory. When valid files reappear, the next handshake
//! loads them.
//!
//! Configs built by [`crate::TlsClientConfig::build`] **disable TLS session resumption**: a
//! resumed TLS 1.3 session re-uses the certificate of the original handshake and never calls
//! this resolver, which would defeat both rotation and fail-closed behaviour.
//!
//! A cert/key pair that is replaced non-atomically (cert first, key a moment later) fails the
//! key-match check for the handshakes in between; the following reconnect picks up the
//! consistent pair. Write rotated material with rename-into-place where possible.
//!
//! **Not covered:** the CA trust anchors (`ca_file`) are read once at build time (rustls has no
//! resolver for the root store). A CA bundle rotation needs a rebuild of the configuration — i.e.
//! a reconnect through a freshly built config or a process restart.

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::SystemTime;

use rustls::client::ResolvesClientCert;
use rustls::crypto::CryptoProvider;
use rustls::sign::CertifiedKey;
use rustls::SignatureScheme;

use crate::error::{TlsError, TlsFile};
use crate::policy::Profile;

/// What is compared to detect a changed file.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Stamp {
    len: u64,
    modified: Option<SystemTime>,
}

fn stamp(file: TlsFile, p: &Path) -> Result<Stamp, TlsError> {
    let m = std::fs::metadata(p).map_err(|e| TlsError::read(file, p, e.to_string()))?;
    Ok(Stamp {
        len: m.len(),
        modified: m.modified().ok(),
    })
}

#[derive(Debug, Default)]
struct State {
    /// `(cert, key)` stamps of the last load attempt (`None` = unknown / unreadable).
    stamps: Option<(Stamp, Stamp)>,
    /// The key that is served; `None` after a failed reload (fail closed).
    current: Option<Arc<CertifiedKey>>,
    /// Display text of the last reload failure (never contains key material).
    last_error: Option<String>,
}

/// Client-certificate resolver that re-reads `cert_file` / `key_file` when they change and fails
/// closed when they become invalid. See the module docs.
pub struct ReloadingClientCert {
    cert_file: PathBuf,
    key_file: PathBuf,
    provider: Arc<CryptoProvider>,
    /// Applied to the key-file permission check of every (re)load (R-TLS-6).
    profile: Profile,
    state: Mutex<State>,
    reloads: AtomicU64,
    failures: AtomicU64,
}

impl std::fmt::Debug for ReloadingClientCert {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ReloadingClientCert")
            .field("cert_file", &self.cert_file)
            .field("key_file", &self.key_file)
            .field("reloads", &self.reloads())
            .field("reload_failures", &self.reload_failures())
            .finish_non_exhaustive()
    }
}

impl ReloadingClientCert {
    /// Loads and validates the pair now; any error is returned (fatal at start-up). Key-file
    /// permissions are enforced with production strictness; see [`ReloadingClientCert::new_for`].
    pub fn new(
        cert_file: impl Into<PathBuf>,
        key_file: impl Into<PathBuf>,
        provider: Arc<CryptoProvider>,
    ) -> Result<Self, TlsError> {
        Self::new_for(cert_file, key_file, provider, Profile::Production)
    }

    /// As [`ReloadingClientCert::new`], with the deployment [`Profile`] applied to the key-file
    /// permission check of the initial load and of every reload.
    pub fn new_for(
        cert_file: impl Into<PathBuf>,
        key_file: impl Into<PathBuf>,
        provider: Arc<CryptoProvider>,
        profile: Profile,
    ) -> Result<Self, TlsError> {
        let (cert_file, key_file) = (cert_file.into(), key_file.into());
        // stamps first: a change between stamp and read only causes one extra reload later
        let stamps = (
            stamp(TlsFile::Cert, &cert_file)?,
            stamp(TlsFile::Key, &key_file)?,
        );
        let ck = crate::build::load_certified_key(&cert_file, &key_file, &provider, profile)?;
        Ok(Self {
            cert_file,
            key_file,
            provider,
            profile,
            state: Mutex::new(State {
                stamps: Some(stamps),
                current: Some(Arc::new(ck)),
                last_error: None,
            }),
            reloads: AtomicU64::new(0),
            failures: AtomicU64::new(0),
        })
    }

    /// Successful reloads after the initial load.
    pub fn reloads(&self) -> u64 {
        self.reloads.load(Ordering::Relaxed)
    }

    /// Handshakes for which no certificate could be served (file missing, unreadable, invalid).
    pub fn reload_failures(&self) -> u64 {
        self.failures.load(Ordering::Relaxed)
    }

    /// The error of the most recent failed reload, cleared by the next successful one. Never
    /// contains key material (the [`TlsError`] display text).
    pub fn last_error(&self) -> Option<String> {
        self.state.lock().ok().and_then(|g| g.last_error.clone())
    }

    /// What the next handshake would present: checks the files, reloads if they changed, and
    /// returns `None` (fail closed) when they are missing or invalid. Called by
    /// [`ResolvesClientCert::resolve`].
    pub fn current(&self) -> Option<Arc<CertifiedKey>> {
        let Ok(mut g) = self.state.lock() else {
            self.failures.fetch_add(1, Ordering::Relaxed);
            return None;
        };
        let now = match (
            stamp(TlsFile::Cert, &self.cert_file),
            stamp(TlsFile::Key, &self.key_file),
        ) {
            (Ok(c), Ok(k)) => (c, k),
            (Err(e), _) | (_, Err(e)) => {
                g.stamps = None;
                g.current = None;
                g.last_error = Some(e.to_string());
                self.failures.fetch_add(1, Ordering::Relaxed);
                return None;
            }
        };
        if g.stamps == Some(now) {
            if let Some(ck) = &g.current {
                return Some(ck.clone());
            }
        }
        // changed, or the previous attempt failed: re-read and re-validate both files
        match crate::build::load_certified_key(
            &self.cert_file,
            &self.key_file,
            &self.provider,
            self.profile,
        ) {
            Ok(ck) => {
                let ck = Arc::new(ck);
                g.stamps = Some(now);
                g.current = Some(ck.clone());
                g.last_error = None;
                self.reloads.fetch_add(1, Ordering::Relaxed);
                Some(ck)
            }
            Err(e) => {
                g.stamps = Some(now);
                g.current = None;
                g.last_error = Some(e.to_string());
                self.failures.fetch_add(1, Ordering::Relaxed);
                None
            }
        }
    }
}

impl ResolvesClientCert for ReloadingClientCert {
    fn resolve(
        &self,
        _root_hint_subjects: &[&[u8]],
        _sigschemes: &[SignatureScheme],
    ) -> Option<Arc<CertifiedKey>> {
        self.current()
    }

    fn has_certs(&self) -> bool {
        // mTLS everywhere: always announce a certificate; `resolve` fails closed with `None`.
        true
    }
}
