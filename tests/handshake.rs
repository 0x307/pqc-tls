//! In-process handshakes against a rustls server (no nats-server needed): TLS-first connect,
//! hybrid group negotiation, CA pinning, client-auth refusal, and the INFO-then-TLS fallback.

#[path = "support/watchdog.rs"]
mod watchdog;

mod common;

use std::sync::Arc;

use pqc_tls::rustls::pki_types::pem::PemObject;
use pqc_tls::rustls::pki_types::{CertificateDer, PrivateKeyDer};
use pqc_tls::rustls::server::WebPkiClientVerifier;
use pqc_tls::rustls::{self, RootCertStore, ServerConfig};
use pqc_tls::tokio_rustls::TlsAcceptor;
use pqc_tls::{
    connect_tls, connect_tls_after_info, crypto_provider, stream_negotiated_group_name,
    KeyExchange, TlsError,
};
use common::{client_files, tls_config, Ca};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

/// A TLS 1.3 server requiring client certs from `client_ca`, with server groups `server_kx`.
fn server_config(
    server_ca: &Ca,
    client_ca: &Ca,
    server_groups: Vec<&'static dyn rustls::crypto::SupportedKxGroup>,
) -> Arc<ServerConfig> {
    let (cert, key) = server_ca.leaf("server", &["localhost", "127.0.0.1"], true);
    let chain = vec![CertificateDer::from_pem_slice(cert.as_bytes()).unwrap()];
    let key = PrivateKeyDer::from_pem_slice(key.as_bytes()).unwrap();
    let mut roots = RootCertStore::empty();
    roots
        .add(CertificateDer::from_pem_slice(client_ca.pem().as_bytes()).unwrap())
        .unwrap();
    let mut provider = crypto_provider(KeyExchange::PqPreferred);
    provider.kx_groups = server_groups;
    let provider = Arc::new(provider);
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

/// Accepts one connection; optionally sends a plaintext INFO first; replies "PONG" over TLS.
async fn serve_once(
    cfg: Arc<ServerConfig>,
    info: Option<&'static str>,
) -> (u16, tokio::task::JoinHandle<Result<(), String>>) {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = l.local_addr().unwrap().port();
    let h = tokio::spawn(async move {
        let (mut tcp, _) = l.accept().await.map_err(|e| e.to_string())?;
        if let Some(i) = info {
            tcp.write_all(i.as_bytes())
                .await
                .map_err(|e| e.to_string())?;
        }
        let mut s = TlsAcceptor::from(cfg)
            .accept(tcp)
            .await
            .map_err(|e| e.to_string())?;
        let mut b = [0u8; 4];
        s.read_exact(&mut b).await.map_err(|e| e.to_string())?;
        s.write_all(b"PONG").await.map_err(|e| e.to_string())?;
        s.flush().await.map_err(|e| e.to_string())?;
        Ok(())
    });
    (port, h)
}

#[tokio::test]
async fn tls_first_negotiates_hybrid_group() {
    let _w = watchdog::arm(watchdog::UNIT);
    let d = tempfile::tempdir().unwrap();
    let ca = Ca::new("ca");
    let f = client_files(d.path(), "c", &ca, &ca);
    {
        let kx = KeyExchange::PqOnly;
        let (port, h) = serve_once(
            server_config(
                &ca,
                &ca,
                crypto_provider(KeyExchange::PqPreferred).kx_groups,
            ),
            None,
        )
        .await;
        let tcp = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
        let mut s = connect_tls(tcp, &tls_config(&f, "localhost", kx))
            .await
            .unwrap();
        assert_eq!(
            stream_negotiated_group_name(&s).as_deref(),
            Some("X25519MLKEM768")
        );
        assert_eq!(
            s.get_ref().1.protocol_version(),
            Some(rustls::ProtocolVersion::TLSv1_3)
        );
        s.write_all(b"PING").await.unwrap();
        let mut b = [0u8; 4];
        s.read_exact(&mut b).await.unwrap();
        assert_eq!(&b, b"PONG");
        h.await.unwrap().unwrap();
    }
}

#[tokio::test]
async fn classical_only_server_pq_preferred_falls_back_pq_only_refuses() {
    let _w = watchdog::arm(watchdog::UNIT);
    let d = tempfile::tempdir().unwrap();
    let ca = Ca::new("ca");
    let f = client_files(d.path(), "c", &ca, &ca);
    let classical = vec![rustls::crypto::aws_lc_rs::kx_group::X25519];

    let (port, h) = serve_once(server_config(&ca, &ca, classical.clone()), None).await;
    let tcp = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    let mut s = pqc_tls::connect_tls_for(
        tcp,
        &tls_config(&f, "localhost", KeyExchange::PqPreferred),
        pqc_tls::Profile::Dev,
    )
    .await
    .unwrap();
    assert_eq!(stream_negotiated_group_name(&s).as_deref(), Some("X25519"));
    s.write_all(b"PING").await.unwrap();
    let mut b = [0u8; 4];
    s.read_exact(&mut b).await.unwrap();
    h.await.unwrap().unwrap();

    let (port, h) = serve_once(server_config(&ca, &ca, classical), None).await;
    let tcp = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    let r = connect_tls(tcp, &tls_config(&f, "localhost", KeyExchange::PqOnly)).await;
    assert!(matches!(r, Err(TlsError::Handshake { .. })), "{r:?}");
    assert!(h.await.unwrap().is_err());
}

#[tokio::test]
async fn server_from_other_ca_or_wrong_name_refused() {
    let _w = watchdog::arm(watchdog::UNIT);
    let d = tempfile::tempdir().unwrap();
    let server_ca = Ca::new("server-ca");
    let other = Ca::new("other-ca");
    // client trusts `other` only
    let f = client_files(d.path(), "c", &other, &server_ca);
    let (port, h) = serve_once(
        server_config(
            &server_ca,
            &server_ca,
            crypto_provider(KeyExchange::PqPreferred).kx_groups,
        ),
        None,
    )
    .await;
    let tcp = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    let r = connect_tls(tcp, &tls_config(&f, "localhost", KeyExchange::PqOnly)).await;
    assert!(matches!(r, Err(TlsError::Handshake { .. })), "{r:?}");
    let _ = h.await;

    // right CA, wrong name
    let f = client_files(d.path(), "n", &server_ca, &server_ca);
    let (port, h) = serve_once(
        server_config(
            &server_ca,
            &server_ca,
            crypto_provider(KeyExchange::PqPreferred).kx_groups,
        ),
        None,
    )
    .await;
    let tcp = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    let r = connect_tls(
        tcp,
        &tls_config(&f, "nats.elsewhere.example", KeyExchange::PqOnly),
    )
    .await;
    assert!(matches!(r, Err(TlsError::Handshake { .. })), "{r:?}");
    let _ = h.await;
}

#[tokio::test]
async fn client_cert_from_untrusted_ca_refused_by_server() {
    let _w = watchdog::arm(watchdog::UNIT);
    let d = tempfile::tempdir().unwrap();
    let server_ca = Ca::new("server-ca");
    let clients_ca = Ca::new("clients-ca");
    let routes_ca = Ca::new("routes-ca");
    let f = client_files(d.path(), "r", &server_ca, &routes_ca);
    let (port, h) = serve_once(
        server_config(
            &server_ca,
            &clients_ca,
            crypto_provider(KeyExchange::PqPreferred).kx_groups,
        ),
        None,
    )
    .await;
    let tcp = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    // TLS 1.3: the client may finish its side before the server's alert arrives; the server
    // must refuse in any case, and no application data may flow.
    if let Ok(mut s) = connect_tls(tcp, &tls_config(&f, "localhost", KeyExchange::PqOnly)).await {
        let _ = s.write_all(b"PING").await;
        let mut b = [0u8; 4];
        assert!(s.read_exact(&mut b).await.is_err());
    }
    assert!(
        h.await.unwrap().is_err(),
        "server must refuse the routes-CA client cert"
    );
}

#[tokio::test]
async fn info_then_tls_fallback() {
    let _w = watchdog::arm(watchdog::UNIT);
    let d = tempfile::tempdir().unwrap();
    let ca = Ca::new("ca");
    let f = client_files(d.path(), "c", &ca, &ca);
    let mut cfg = tls_config(&f, "localhost", KeyExchange::PqPreferred);

    // mode mismatch both ways (checked before any I/O)
    let dummy = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let dport = dummy.local_addr().unwrap().port();
    let tcp = TcpStream::connect(("127.0.0.1", dport)).await.unwrap();
    assert!(matches!(
        connect_tls_after_info(tcp, &cfg).await,
        Err(TlsError::ModeMismatch(_))
    ));
    cfg.handshake_first = false;
    let tcp = TcpStream::connect(("127.0.0.1", dport)).await.unwrap();
    assert!(matches!(
        connect_tls(tcp, &cfg).await,
        Err(TlsError::ModeMismatch(_))
    ));
    drop(dummy);

    let info = "INFO {\"server_id\":\"x\",\"tls_required\":true,\"tls_verify\":true}\r\n";
    let (port, h) = serve_once(
        server_config(
            &ca,
            &ca,
            crypto_provider(KeyExchange::PqPreferred).kx_groups,
        ),
        Some(info),
    )
    .await;
    let tcp = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    let (mut s, line) = pqc_tls::connect_tls_after_info_for(tcp, &cfg, pqc_tls::Profile::Dev)
        .await
        .unwrap();
    assert_eq!(line, info.as_bytes());
    assert_eq!(
        stream_negotiated_group_name(&s).as_deref(),
        Some("X25519MLKEM768")
    );
    s.write_all(b"PING").await.unwrap();
    let mut b = [0u8; 4];
    s.read_exact(&mut b).await.unwrap();
    h.await.unwrap().unwrap();

    // a server that does not require TLS is refused (never continue in plaintext)
    let (port, h) = serve_once(
        server_config(
            &ca,
            &ca,
            crypto_provider(KeyExchange::PqPreferred).kx_groups,
        ),
        Some("INFO {\"server_id\":\"x\",\"tls_required\":false}\r\n"),
    )
    .await;
    let tcp = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    assert!(matches!(
        pqc_tls::connect_tls_after_info_for(tcp, &cfg, pqc_tls::Profile::Dev).await,
        Err(TlsError::Info(_))
    ));
    h.abort();
}
