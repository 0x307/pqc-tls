//! Test PKI (rcgen): CAs, server / client leaves, and file helpers.
#![allow(dead_code)]

use std::path::{Path, PathBuf};

use pqc_tls::{KeyExchange, TlsClientConfig};
use rcgen::{
    BasicConstraints, CertificateParams, CertifiedIssuer, DnType, ExtendedKeyUsagePurpose, IsCa,
    KeyPair, KeyUsagePurpose,
};

/// notAfter used for every leaf: 2035-01-01T00:00:00Z.
pub const LEAF_NOT_AFTER_UNIX: u64 = 2_051_222_400;

pub struct Ca {
    pub issuer: CertifiedIssuer<'static, KeyPair>,
}

impl Ca {
    pub fn new(cn: &str) -> Self {
        let mut p = CertificateParams::new(Vec::<String>::new()).unwrap();
        p.distinguished_name.push(DnType::CommonName, cn);
        p.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        p.key_usages = vec![
            KeyUsagePurpose::KeyCertSign,
            KeyUsagePurpose::CrlSign,
            KeyUsagePurpose::DigitalSignature,
        ];
        let issuer = CertifiedIssuer::self_signed(p, KeyPair::generate().unwrap()).unwrap();
        Ca { issuer }
    }

    pub fn pem(&self) -> String {
        self.issuer.pem()
    }

    /// (cert_pem, key_pem) of a leaf signed by this CA.
    pub fn leaf(&self, cn: &str, sans: &[&str], server: bool) -> (String, String) {
        let mut p =
            CertificateParams::new(sans.iter().map(|s| s.to_string()).collect::<Vec<_>>()).unwrap();
        p.distinguished_name.push(DnType::CommonName, cn);
        p.not_after = rcgen::date_time_ymd(2035, 1, 1);
        p.key_usages = vec![KeyUsagePurpose::DigitalSignature];
        p.extended_key_usages = vec![if server {
            ExtendedKeyUsagePurpose::ServerAuth
        } else {
            ExtendedKeyUsagePurpose::ClientAuth
        }];
        p.use_authority_key_identifier_extension = true;
        let key = KeyPair::generate().unwrap();
        let cert = p.signed_by(&key, &*self.issuer).unwrap();
        (cert.pem(), key.serialize_pem())
    }
}

pub fn write(dir: &Path, name: &str, content: &str) -> PathBuf {
    let p = dir.join(name);
    std::fs::write(&p, content).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o600)).unwrap();
    }
    // R-TLS-6: key files get an owner-only DACL whatever the ACL of the directory they are
    // created in (a temp dir on another drive may inherit Users / Authenticated Users ACEs).
    #[cfg(windows)]
    if name.ends_with(".key") {
        restrict_to_owner(&p);
        // RT-V1-015: the audit also refuses a parent directory that others can write to
        // (`%TEMP%` may be a shared directory), so the directory becomes private as well.
        if let Some(dir) = p.parent() {
            restrict_dir_to_owner(dir);
        }
    }
    p
}

/// Windows: the directory's DACL names only the current user and is inherited by its children.
#[cfg(windows)]
pub fn restrict_dir_to_owner(dir: &Path) {
    let out = std::process::Command::new("whoami")
        .args(["/user", "/fo", "csv", "/nh"])
        .output()
        .expect("whoami");
    let text = String::from_utf8_lossy(&out.stdout).to_string();
    let sid = text
        .trim()
        .rsplit(',')
        .next()
        .unwrap()
        .trim_matches('"')
        .to_string();
    assert!(sid.starts_with("S-1-5-"), "unexpected whoami output");
    let st = std::process::Command::new("icacls")
        .arg(dir)
        .args(["/inheritance:r", "/grant:r", &format!("*{sid}:(OI)(CI)F")])
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .status()
        .expect("icacls");
    assert!(st.success(), "icacls failed for {}", dir.display());
}

/// Windows: adds `grant` (e.g. `*S-1-1-0:R` = Everyone: read) to the DACL of `path`.
#[cfg(windows)]
pub fn grant(path: &Path, grant: &str) {
    let st = std::process::Command::new("icacls")
        .arg(path)
        .args(["/grant", grant])
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .status()
        .expect("icacls");
    assert!(st.success(), "icacls /grant {grant} failed");
}

/// Windows: replaces the DACL of `path` by one that names only the current user (inheritance
/// removed) — the shape the production profile accepts. Uses the user's SID, not the name.
#[cfg(windows)]
pub fn restrict_to_owner(path: &Path) {
    let out = std::process::Command::new("whoami")
        .args(["/user", "/fo", "csv", "/nh"])
        .output()
        .expect("whoami");
    let text = String::from_utf8_lossy(&out.stdout).to_string();
    let sid = text
        .trim()
        .rsplit(',')
        .next()
        .unwrap()
        .trim_matches('"')
        .to_string();
    assert!(sid.starts_with("S-1-5-"), "unexpected whoami output");
    let st = std::process::Command::new("icacls")
        .arg(path)
        .args(["/inheritance:r", "/grant:r", &format!("*{sid}:F")])
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .status()
        .expect("icacls");
    assert!(st.success(), "icacls failed for {}", path.display());
}

/// A complete set of files: `server_ca` verifies the server, `client` is signed by `client_ca`.
pub struct ClientFiles {
    pub ca_file: PathBuf,
    pub cert_file: PathBuf,
    pub key_file: PathBuf,
}

pub fn client_files(dir: &Path, prefix: &str, server_ca: &Ca, client_ca: &Ca) -> ClientFiles {
    let (cert, key) = client_ca.leaf(&format!("{prefix}-client"), &[], false);
    ClientFiles {
        ca_file: write(dir, &format!("{prefix}-ca.pem"), &server_ca.pem()),
        cert_file: write(dir, &format!("{prefix}-client.crt"), &cert),
        key_file: write(dir, &format!("{prefix}-client.key"), &key),
    }
}

pub fn tls_config(f: &ClientFiles, server_name: &str, kx: KeyExchange) -> TlsClientConfig {
    TlsClientConfig {
        ca_file: f.ca_file.clone(),
        cert_file: f.cert_file.clone(),
        key_file: f.key_file.clone(),
        server_name: server_name.into(),
        handshake_first: true,
        key_exchange: kx,
    }
}
