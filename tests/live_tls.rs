//! WP-P1 T-3: live TLS confirmation against a **real nats-server** (`#[ignore]`; run with
//! `cargo test -p pqc-tls --test live_tls -- --ignored --test-threads=1 --nocapture`).
//!
//! Server: rcgen dev CA (= clients CA, also issues the server cert, SAN `localhost` +
//! `127.0.0.1`), a separate routes CA, `tls { verify: true, handshake_first: true,
//! min_version: "1.3", timeout: 2 }`, user/password authorization, ephemeral port.
//!
//! Proves: TLS-first (`connect_tls` sees `INFO {` only after TLS; async-nats `tls_first()`
//! round trip), plaintext gets no INFO, no client cert / routes-CA cert / TLS 1.2-only refused,
//! negotiated group X25519MLKEM768 (`pq_preferred`) and `pq_only` connects. A second server
//! without `handshake_first` exercises the doc 10 §3.1 INFO-then-TLS fallback.
//!
//! Skips (passes vacuously, printing `SKIP`) when no nats-server binary is found
//! (`NATS_SERVER` env, `PATH`, `D:\devtools\nats-server.exe`, …).

#[path = "support/require.rs"]
mod require;
#[path = "support/watchdog.rs"]
mod watchdog;

mod common;

use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::Arc;
use std::time::{Duration, Instant};

use pqc_tls::rustls::pki_types::pem::PemObject;
use pqc_tls::rustls::pki_types::{CertificateDer, ServerName};
use pqc_tls::rustls::{self, ClientConfig, RootCertStore};
use pqc_tls::tokio_rustls::TlsConnector;
use pqc_tls::{
    connect_tls, crypto_provider, stream_negotiated_group_name, KeyExchange, TlsClientConfig,
};
use common::{write, Ca};
use futures_util::StreamExt;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

const USER: &str = "aethel";
const PASS: &str = "live-tls-pw";

/// Kill-on-drop guard for the nats-server child.
struct Server {
    child: Child,
    log: PathBuf,
}
impl Drop for Server {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}
impl Server {
    fn log_tail(&self) -> String {
        let s = std::fs::read_to_string(&self.log).unwrap_or_default();
        let lines: Vec<&str> = s.lines().collect();
        lines[lines.len().saturating_sub(25)..].join("\n")
    }
}

/// `NATS_SERVER` env, then `PATH`, then common install locations.
fn locate_nats_server() -> Option<PathBuf> {
    let mut candidates: Vec<PathBuf> = Vec::new();
    if let Some(p) = std::env::var_os("NATS_SERVER") {
        candidates.push(p.into());
    }
    candidates.push("nats-server".into());
    for p in [
        r"D:\devtools\nats-server.exe",
        r"C:\devtools\nats-server.exe",
        r"C:\Program Files\nats-server\nats-server.exe",
        "/usr/local/bin/nats-server",
        "/usr/bin/nats-server",
        "/opt/homebrew/bin/nats-server",
    ] {
        candidates.push(p.into());
    }
    candidates.into_iter().find(|c| {
        Command::new(c)
            .arg("--version")
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .map(|s| s.success())
            .unwrap_or(false)
    })
}

fn free_port() -> u16 {
    std::net::TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

fn conf_path(p: &Path) -> String {
    p.display().to_string().replace('\\', "/")
}

struct Pki {
    dir: tempfile::TempDir,
    dev_ca: Ca,
    routes_ca: Ca,
    dev_ca_file: PathBuf,
    server_cert: PathBuf,
    server_key: PathBuf,
}

fn pki() -> Pki {
    let dir = tempfile::tempdir().unwrap();
    let dev_ca = Ca::new("aethel dev clients+server CA");
    let routes_ca = Ca::new("aethel dev routes CA");
    let (sc, sk) = dev_ca.leaf("nats-server", &["localhost", "127.0.0.1"], true);
    Pki {
        dev_ca_file: write(dir.path(), "clients-ca.pem", &dev_ca.pem()),
        server_cert: write(dir.path(), "server.crt", &sc),
        server_key: write(dir.path(), "server.key", &sk),
        dir,
        dev_ca,
        routes_ca,
    }
}

impl Pki {
    /// A client config whose cert is issued by `issuer`; trusts the dev CA for the server.
    fn client(&self, name: &str, issuer: &Ca, kx: KeyExchange) -> TlsClientConfig {
        let (c, k) = issuer.leaf(name, &[], false);
        TlsClientConfig {
            ca_file: self.dev_ca_file.clone(),
            cert_file: write(self.dir.path(), &format!("{name}.crt"), &c),
            key_file: write(self.dir.path(), &format!("{name}.key"), &k),
            server_name: "localhost".into(),
            handshake_first: true,
            key_exchange: kx,
        }
    }
}

fn start_server(bin: &Path, pki: &Pki, port: u16, handshake_first: bool) -> Server {
    let hf = if handshake_first {
        "  handshake_first: true\n"
    } else {
        ""
    };
    let conf = format!(
        "listen: 127.0.0.1:{port}\n\
         tls {{\n  cert_file: \"{}\"\n  key_file: \"{}\"\n  ca_file: \"{}\"\n  verify: true\n{hf}  min_version: \"1.3\"\n  timeout: 2\n}}\n\
         authorization {{\n  user: {USER}\n  password: \"{PASS}\"\n}}\n",
        conf_path(&pki.server_cert),
        conf_path(&pki.server_key),
        conf_path(&pki.dev_ca_file),
    );
    let conf_file = pki.dir.path().join(format!("nats-{port}.conf"));
    std::fs::write(&conf_file, &conf).unwrap();
    let log = pki.dir.path().join(format!("nats-{port}.log"));
    let child = Command::new(bin)
        .arg("-c")
        .arg(&conf_file)
        .arg("-l")
        .arg(&log)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn nats-server");
    Server { child, log }
}

/// Wait until the port accepts TCP (≤ 10 s).
async fn wait_port(port: u16, server: &mut Server) {
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        if let Ok(Some(st)) = server.child.try_wait() {
            panic!(
                "nats-server exited early ({st}); log:\n{}",
                server.log_tail()
            );
        }
        if TcpStream::connect(("127.0.0.1", port)).await.is_ok() {
            // give the listener a moment to finish its own start-up logging
            tokio::time::sleep(Duration::from_millis(100)).await;
            return;
        }
        assert!(
            Instant::now() < deadline,
            "nats-server did not listen; log:\n{}",
            server.log_tail()
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

/// Read until `want` bytes or EOF / error / `limit` elapses.
async fn read_some<S: AsyncReadExt + Unpin>(
    s: &mut S,
    want: usize,
    limit: Duration,
) -> (Vec<u8>, &'static str) {
    let mut buf = Vec::new();
    let deadline = tokio::time::Instant::now() + limit;
    while buf.len() < want {
        let mut b = [0u8; 4096];
        match tokio::time::timeout_at(deadline, s.read(&mut b)).await {
            Err(_) => return (buf, "timeout"),
            Ok(Err(_)) => return (buf, "error"),
            Ok(Ok(0)) => return (buf, "eof"),
            Ok(Ok(n)) => buf.extend_from_slice(&b[..n]),
        }
    }
    (buf, "data")
}

fn show(b: &[u8]) -> String {
    String::from_utf8_lossy(&b[..b.len().min(60)])
        .escape_debug()
        .to_string()
}

/// A TLS 1.2-only ClientHello (no `supported_versions` extension, TLS 1.2 ECDHE suites).
fn tls12_only_client_hello() -> Vec<u8> {
    let mut body = vec![0x03, 0x03];
    body.extend_from_slice(&[0x42; 32]); // random
    body.push(0); // session id
    let suites: [u16; 6] = [0xc02b, 0xc02f, 0xc02c, 0xc030, 0xcca9, 0xcca8];
    body.extend_from_slice(&((suites.len() * 2) as u16).to_be_bytes());
    for s in suites {
        body.extend_from_slice(&s.to_be_bytes());
    }
    body.extend_from_slice(&[0x01, 0x00]); // compression: null
    let mut ext = Vec::new();
    let host = b"localhost";
    // server_name
    ext.extend_from_slice(&[0x00, 0x00]);
    ext.extend_from_slice(&((host.len() + 5) as u16).to_be_bytes());
    ext.extend_from_slice(&((host.len() + 3) as u16).to_be_bytes());
    ext.push(0);
    ext.extend_from_slice(&(host.len() as u16).to_be_bytes());
    ext.extend_from_slice(host);
    // supported_groups: x25519, secp256r1
    ext.extend_from_slice(&[0x00, 0x0a, 0x00, 0x06, 0x00, 0x04, 0x00, 0x1d, 0x00, 0x17]);
    // ec_point_formats: uncompressed
    ext.extend_from_slice(&[0x00, 0x0b, 0x00, 0x02, 0x01, 0x00]);
    // signature_algorithms: ecdsa_secp256r1_sha256, rsa_pss_rsae_sha256, rsa_pkcs1_sha256
    ext.extend_from_slice(&[
        0x00, 0x0d, 0x00, 0x08, 0x00, 0x06, 0x04, 0x03, 0x08, 0x04, 0x04, 0x01,
    ]);
    body.extend_from_slice(&(ext.len() as u16).to_be_bytes());
    body.extend_from_slice(&ext);
    let mut hs = vec![0x01];
    hs.extend_from_slice(&(body.len() as u32).to_be_bytes()[1..]);
    hs.extend_from_slice(&body);
    let mut rec = vec![0x16, 0x03, 0x01];
    rec.extend_from_slice(&(hs.len() as u16).to_be_bytes());
    rec.extend_from_slice(&hs);
    rec
}

/// After a refused mTLS attempt: the handshake fails, or no INFO ever arrives.
async fn assert_refused(
    label: &str,
    r: Result<pqc_tls::tokio_rustls::client::TlsStream<TcpStream>, String>,
) {
    match r {
        Err(e) => println!("  {label}: handshake refused: {e}"),
        Ok(mut s) => {
            let (b, how) = read_some(&mut s, 6, Duration::from_secs(5)).await;
            println!(
                "  {label}: client-side handshake finished, then {how} ({} bytes)",
                b.len()
            );
            assert!(
                !b.starts_with(b"INFO"),
                "{label}: server sent INFO: {}",
                show(&b)
            );
        }
    }
}

macro_rules! need_server {
    () => {
        match locate_nats_server() {
            Some(b) => {
                let v = Command::new(&b).arg("--version").output().unwrap();
                println!("nats-server: {} ({})", b.display(), String::from_utf8_lossy(&v.stdout).trim());
                b
            }
            None => {
                require::skip("nats-server not found (NATS_SERVER / PATH / D:\\devtools) — live TLS test not run");
                return;
            }
        }
    };
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "needs a nats-server binary"]
async fn handshake_first_info_after_tls_and_hybrid_group() {
    let _watchdog = watchdog::arm(watchdog::LIVE);
    let bin = need_server!();
    let pki = pki();
    let port = free_port();
    let mut server = start_server(&bin, &pki, port, true);
    wait_port(port, &mut server).await;

    for kx in [KeyExchange::PqPreferred, KeyExchange::PqOnly] {
        let profile = if kx == KeyExchange::PqOnly {
            pqc_tls::Profile::Production
        } else {
            pqc_tls::Profile::Dev
        };
        let cfg = pki.client(&format!("node-{kx:?}"), &pki.dev_ca, kx);
        cfg.validate_for(profile).unwrap();
        let tcp = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
        let mut s = pqc_tls::connect_tls_for(tcp, &cfg, profile)
            .await
            .unwrap_or_else(|e| panic!("{kx:?}: {e}\nlog:\n{}", server.log_tail()));
        let group = stream_negotiated_group_name(&s);
        println!(
            "  {kx:?}: TLS-first handshake OK, version {:?}, negotiated group {group:?}",
            s.get_ref().1.protocol_version()
        );
        let (b, how) = read_some(&mut s, 6, Duration::from_secs(5)).await;
        println!("  {kx:?}: first bytes after TLS ({how}): {}", show(&b));
        assert!(
            b.starts_with(b"INFO {"),
            "{kx:?}: expected INFO after TLS, got {}",
            show(&b)
        );
        assert_eq!(
            s.get_ref().1.protocol_version(),
            Some(rustls::ProtocolVersion::TLSv1_3)
        );
        assert_eq!(
            group.as_deref(),
            Some("X25519MLKEM768"),
            "{kx:?}: observed group {group:?}"
        );
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "needs a nats-server binary"]
async fn async_nats_tls_first_round_trip() {
    let _watchdog = watchdog::arm(watchdog::LIVE);
    let bin = need_server!();
    let pki = pki();
    let port = free_port();
    let mut server = start_server(&bin, &pki, port, true);
    wait_port(port, &mut server).await;
    let cfg = pki.client("node-a", &pki.dev_ca, KeyExchange::PqOnly);

    let client = async_nats::ConnectOptions::with_user_and_password(USER.into(), PASS.into())
        .tls_client_config(cfg.build_client_config().unwrap())
        .require_tls(true)
        .tls_first()
        .connect(format!("tls://localhost:{port}"))
        .await
        .unwrap_or_else(|e| {
            panic!(
                "async-nats tls_first connect: {e}\nlog:\n{}",
                server.log_tail()
            )
        });
    let info = client.server_info();
    println!(
        "  async-nats tls_first: connected to {} {} (tls_required={})",
        info.server_name, info.version, info.tls_required
    );
    let mut sub = client.subscribe("aethel.tls.live").await.unwrap();
    client
        .publish("aethel.tls.live", "hello over hybrid PQ TLS".into())
        .await
        .unwrap();
    client.flush().await.unwrap();
    let msg = tokio::time::timeout(Duration::from_secs(5), sub.next())
        .await
        .expect("round trip timed out")
        .expect("subscription closed");
    assert_eq!(&msg.payload[..], b"hello over hybrid PQ TLS");
    println!("  async-nats tls_first: publish/subscribe round trip OK");

    // wrong password over a valid mTLS connection is still refused (TLS authenticates
    // transport only, never the user)
    let r = async_nats::ConnectOptions::with_user_and_password(USER.into(), "wrong".into())
        .tls_client_config(cfg.build_client_config().unwrap())
        .require_tls(true)
        .tls_first()
        .connect(format!("tls://localhost:{port}"))
        .await;
    assert!(r.is_err(), "wrong password must be refused");
    drop(client);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "needs a nats-server binary"]
async fn refusals_plaintext_no_cert_routes_ca_tls12() {
    let _watchdog = watchdog::arm(watchdog::LIVE);
    let bin = need_server!();
    let pki = pki();
    let port = free_port();
    let mut server = start_server(&bin, &pki, port, true);
    wait_port(port, &mut server).await;

    // 2. plaintext: passive read, then an active plaintext CONNECT/PING
    let mut tcp = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    let (b, how) = read_some(&mut tcp, 4, Duration::from_secs(4)).await;
    println!(
        "  plaintext (passive): {how}, {} bytes: {}",
        b.len(),
        show(&b)
    );
    assert!(!b.starts_with(b"INFO"), "plaintext client received INFO");
    let mut tcp = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    let _ = tcp
        .write_all(
            format!("CONNECT {{\"user\":\"{USER}\",\"pass\":\"{PASS}\"}}\r\nPING\r\n").as_bytes(),
        )
        .await;
    let (b, how) = read_some(&mut tcp, 4, Duration::from_secs(4)).await;
    println!(
        "  plaintext (CONNECT/PING): {how}, {} bytes: {:02x?}",
        b.len(),
        &b[..b.len().min(8)]
    );
    assert!(!b.starts_with(b"INFO") && !b.windows(4).any(|w| w == b"PONG"));

    // 3. no client certificate (in-test rustls config without client auth)
    let mut roots = RootCertStore::empty();
    roots
        .add(CertificateDer::from_pem_slice(pki.dev_ca.pem().as_bytes()).unwrap())
        .unwrap();
    let no_auth =
        ClientConfig::builder_with_provider(Arc::new(crypto_provider(KeyExchange::PqPreferred)))
            .with_protocol_versions(&[&rustls::version::TLS13])
            .unwrap()
            .with_root_certificates(roots)
            .with_no_client_auth();
    let tcp = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    let r = TlsConnector::from(Arc::new(no_auth))
        .connect(ServerName::try_from("localhost").unwrap(), tcp)
        .await
        .map_err(|e| e.to_string());
    assert_refused("no client cert", r).await;

    // 4. client certificate from the routes CA
    let routes_client = pki.client("route-client", &pki.routes_ca, KeyExchange::PqOnly);
    routes_client.validate().unwrap(); // locally valid: the refusal is the server's
    let tcp = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    let r = connect_tls(tcp, &routes_client)
        .await
        .map_err(|e| e.to_string());
    assert_refused("routes-CA client cert", r).await;

    // 6. TLS 1.2-only ClientHello
    let mut tcp = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    tcp.write_all(&tls12_only_client_hello()).await.unwrap();
    let (b, how) = read_some(&mut tcp, 7, Duration::from_secs(5)).await;
    println!(
        "  TLS 1.2-only ClientHello: {how}, response {:02x?}",
        &b[..b.len().min(7)]
    );
    assert!(
        b.first() != Some(&0x16),
        "server answered a TLS 1.2-only hello with a handshake record"
    );
    assert!(!b.starts_with(b"INFO"));
    if b.len() >= 7 {
        assert_eq!(b[0], 0x15, "expected a TLS alert record");
        println!(
            "  TLS 1.2-only: alert level {} description {} (70 = protocol_version)",
            b[5], b[6]
        );
    }

    // the server is still healthy for a correct client afterwards
    let good = pki.client("node-ok", &pki.dev_ca, KeyExchange::PqOnly);
    let tcp = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    let mut s = connect_tls(tcp, &good).await.unwrap();
    let (b, _) = read_some(&mut s, 6, Duration::from_secs(5)).await;
    assert!(b.starts_with(b"INFO {"));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "needs a nats-server binary"]
async fn fallback_info_then_tls_without_handshake_first() {
    let _watchdog = watchdog::arm(watchdog::LIVE);
    let bin = need_server!();
    let pki = pki();
    let port = free_port();
    let mut server = start_server(&bin, &pki, port, false);
    wait_port(port, &mut server).await;
    let mut cfg = pki.client("node-fb", &pki.dev_ca, KeyExchange::PqPreferred);
    cfg.handshake_first = false;

    let tcp = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    let (mut s, info) = pqc_tls::connect_tls_after_info_for(tcp, &cfg, pqc_tls::Profile::Dev)
        .await
        .unwrap_or_else(|e| panic!("fallback: {e}\nlog:\n{}", server.log_tail()));
    println!(
        "  fallback: plaintext INFO ({} bytes) required TLS; group {:?}",
        info.len(),
        stream_negotiated_group_name(&s)
    );
    assert!(info.starts_with(b"INFO {"));
    assert_eq!(
        stream_negotiated_group_name(&s).as_deref(),
        Some("X25519MLKEM768")
    );
    s.write_all(
        format!("CONNECT {{\"user\":\"{USER}\",\"pass\":\"{PASS}\",\"verbose\":false,\"tls_required\":true}}\r\nPING\r\n")
            .as_bytes(),
    )
    .await
    .unwrap();
    let (b, how) = read_some(&mut s, 6, Duration::from_secs(5)).await;
    println!("  fallback: after CONNECT/PING ({how}): {}", show(&b));
    assert!(
        b.windows(4).any(|w| w == b"PONG"),
        "expected PONG, got {}",
        show(&b)
    );

    // async-nats without tls_first: standard upgrade with require_tls
    let client = async_nats::ConnectOptions::with_user_and_password(USER.into(), PASS.into())
        .tls_client_config(
            cfg.build_client_config_for(pqc_tls::Profile::Dev)
                .unwrap(),
        )
        .require_tls(true)
        .connect(format!("tls://localhost:{port}"))
        .await
        .unwrap_or_else(|e| panic!("async-nats standard TLS: {e}\nlog:\n{}", server.log_tail()));
    client.flush().await.unwrap();
    println!("  fallback: async-nats standard (INFO-then-TLS) connect OK");

    // a TLS-first client against this server must not succeed
    let mut first = cfg.clone();
    first.handshake_first = true;
    first.key_exchange = KeyExchange::PqOnly;
    let tcp = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    let r = connect_tls(tcp, &first).await;
    println!(
        "  TLS-first against a non-handshake_first server: {:?}",
        r.as_ref().err()
    );
    assert!(r.is_err());
}
