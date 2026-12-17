//! Per-handshake client-certificate reload (doc 10 §3.4): one `ClientConfig` (as async-nats keeps
//! it across reconnects) picks up a rotated cert/key pair, and fails closed — no certificate, the
//! mTLS server refuses — when the files are deleted or replaced by garbage.

#[path = "support/watchdog.rs"]
mod watchdog;

mod common;

use std::path::Path;
use std::sync::Arc;
use std::time::{Duration, SystemTime};

use pqc_tls::rustls::pki_types::pem::PemObject;
use pqc_tls::rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName};
use pqc_tls::rustls::server::WebPkiClientVerifier;
use pqc_tls::rustls::{self, ClientConfig, RootCertStore, ServerConfig};
use pqc_tls::tokio_rustls::{TlsAcceptor, TlsConnector};
use pqc_tls::{crypto_provider, KeyExchange};
use common::{client_files, tls_config, write, Ca};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

fn server_config(ca: &Ca) -> Arc<ServerConfig> {
    let (cert, key) = ca.leaf("server", &["localhost"], true);
    let chain = vec![CertificateDer::from_pem_slice(cert.as_bytes()).unwrap()];
    let key = PrivateKeyDer::from_pem_slice(key.as_bytes()).unwrap();
    let mut roots = RootCertStore::empty();
    roots
        .add(CertificateDer::from_pem_slice(ca.pem().as_bytes()).unwrap())
        .unwrap();
    let provider = Arc::new(crypto_provider(KeyExchange::PqPreferred));
    let verifier = WebPkiClientVerifier::builder_with_provider(Arc::new(roots), provider.clone())
        .build()
        .unwrap();
    Arc::new(
        ServerConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&rustls::version::TLS13])
            .unwrap()
            .with_client_cert_verifier(verifier)
            .with_single_cert(chain, key)
            .unwrap(),
    )
}

/// One mTLS handshake with `client`; returns the leaf DER the server saw, or the error.
async fn handshake(
    server: Arc<ServerConfig>,
    client: Arc<ClientConfig>,
) -> Result<Vec<u8>, String> {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = l.local_addr().unwrap().port();
    let srv = tokio::spawn(async move {
        let (tcp, _) = l.accept().await.map_err(|e| e.to_string())?;
        let mut s = TlsAcceptor::from(server)
            .accept(tcp)
            .await
            .map_err(|e| e.to_string())?;
        let leaf = s
            .get_ref()
            .1
            .peer_certificates()
            .and_then(|c| c.first())
            .map(|c| c.as_ref().to_vec())
            .ok_or("no client certificate")?;
        let mut b = [0u8; 4];
        s.read_exact(&mut b).await.map_err(|e| e.to_string())?;
        s.write_all(b"PONG").await.map_err(|e| e.to_string())?;
        s.flush().await.map_err(|e| e.to_string())?;
        Ok::<_, String>(leaf)
    });
    let tcp = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    let name = ServerName::try_from("localhost").unwrap();
    let client_side = async {
        let mut s = TlsConnector::from(client)
            .connect(name, tcp)
            .await
            .map_err(|e| e.to_string())?;
        s.write_all(b"PING").await.map_err(|e| e.to_string())?;
        let mut b = [0u8; 4];
        s.read_exact(&mut b).await.map_err(|e| e.to_string())?;
        Ok::<_, String>(())
    };
    let c = tokio::time::timeout(Duration::from_secs(10), client_side)
        .await
        .map_err(|_| "client timeout".to_string())?;
    let s = tokio::time::timeout(Duration::from_secs(10), srv)
        .await
        .map_err(|_| "server timeout".to_string())?
        .map_err(|e| e.to_string())?;
    c?;
    s
}

fn der_of(pem: &str) -> Vec<u8> {
    CertificateDer::from_pem_slice(pem.as_bytes())
        .unwrap()
        .as_ref()
        .to_vec()
}

/// Force a distinct mtime (independent of the filesystem's timestamp granularity).
fn touch(p: &Path, secs_ahead: u64) {
    let f = std::fs::File::options().write(true).open(p).unwrap();
    f.set_modified(SystemTime::now() + Duration::from_secs(secs_ahead))
        .unwrap();
}

fn rotate(dir: &Path, ca: &Ca, cn: &str, secs_ahead: u64) -> String {
    let (cert, key) = ca.leaf(cn, &[], false);
    write(dir, "c-client.crt", &cert);
    write(dir, "c-client.key", &key);
    touch(&dir.join("c-client.crt"), secs_ahead);
    touch(&dir.join("c-client.key"), secs_ahead);
    cert
}

#[test]
fn session_resumption_is_disabled() {
    let d = tempfile::tempdir().unwrap();
    let ca = Ca::new("ca");
    let f = client_files(d.path(), "c", &ca, &ca);
    let cfg = tls_config(&f, "localhost", KeyExchange::PqOnly)
        .build_client_config()
        .unwrap();
    // a resumed session would present the ORIGINAL certificate without asking the resolver
    let dbg = format!("{:?}", cfg.resumption);
    assert!(dbg.contains("Disabled"), "{dbg}");
}

#[tokio::test]
async fn one_config_picks_up_a_rotated_client_certificate() {
    let _w = watchdog::arm(watchdog::UNIT);
    let d = tempfile::tempdir().unwrap();
    let ca = Ca::new("ca");
    let f = client_files(d.path(), "c", &ca, &ca);
    let first = der_of(&std::fs::read_to_string(&f.cert_file).unwrap());
    let cfg = tls_config(&f, "localhost", KeyExchange::PqOnly);
    let (client, resolver) = cfg.build_client_config_with_resolver().unwrap();
    let client = Arc::new(client);
    let server = server_config(&ca);

    // unchanged files: the loaded key is served, nothing is re-read
    assert_eq!(
        handshake(server.clone(), client.clone()).await.unwrap(),
        first
    );
    assert_eq!(
        handshake(server.clone(), client.clone()).await.unwrap(),
        first
    );
    assert_eq!((resolver.reloads(), resolver.reload_failures()), (0, 0));

    // rotation: the SAME config presents the new leaf on the next handshake
    let second = der_of(&rotate(d.path(), &ca, "rotated", 10));
    assert_ne!(first, second);
    assert_eq!(
        handshake(server.clone(), client.clone()).await.unwrap(),
        second
    );
    assert_eq!((resolver.reloads(), resolver.reload_failures()), (1, 0));
    // and it stays on the new one
    assert_eq!(
        handshake(server.clone(), client.clone()).await.unwrap(),
        second
    );
    assert_eq!(resolver.reloads(), 1);
    assert!(resolver.last_error().is_none());
}

#[tokio::test]
async fn garbage_or_deleted_files_fail_closed_and_recover() {
    let _w = watchdog::arm(watchdog::UNIT);
    let d = tempfile::tempdir().unwrap();
    let ca = Ca::new("ca");
    let f = client_files(d.path(), "c", &ca, &ca);
    let cfg = tls_config(&f, "localhost", KeyExchange::PqOnly);
    let (client, resolver) = cfg.build_client_config_with_resolver().unwrap();
    let client = Arc::new(client);
    let server = server_config(&ca);
    assert!(handshake(server.clone(), client.clone()).await.is_ok());

    // garbage certificate: the old (still cached) key is NOT served any more
    write(d.path(), "c-client.crt", "not a certificate");
    touch(&f.cert_file, 10);
    assert!(resolver.current().is_none());
    let r = handshake(server.clone(), client.clone()).await;
    assert!(r.is_err(), "no certificate must be presented: {r:?}");
    assert!(resolver.reload_failures() >= 2);
    assert!(resolver
        .last_error()
        .is_some_and(|e| e.contains("cert_file")));

    // a valid cert with a key that does not belong to it: refused as well
    let (other_cert, _) = ca.leaf("other", &[], false);
    write(d.path(), "c-client.crt", &other_cert);
    touch(&f.cert_file, 20);
    assert!(resolver.current().is_none());
    assert!(resolver
        .last_error()
        .is_some_and(|e| e.contains("does not match")));

    // valid pair again: served again
    let good = der_of(&rotate(d.path(), &ca, "restored", 30));
    assert_eq!(
        handshake(server.clone(), client.clone()).await.unwrap(),
        good
    );
    assert!(resolver.last_error().is_none());

    // deleted key file: fail closed
    let before = resolver.reload_failures();
    std::fs::remove_file(&f.key_file).unwrap();
    assert!(resolver.current().is_none());
    assert!(handshake(server.clone(), client.clone()).await.is_err());
    assert!(resolver.reload_failures() >= before + 2);
    assert!(resolver
        .last_error()
        .is_some_and(|e| e.contains("key_file")));
    // error texts never contain PEM / key material
    assert!(!resolver.last_error().unwrap().contains("PRIVATE KEY"));
}
