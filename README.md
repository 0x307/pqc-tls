# `pqc-tls`

Part of the [Hx4 Open-Source Primitives](https://0x307.com/crates), memory-safe Rust and WebAssembly cryptography built by 0x307.

**Strict Post-Quantum & Hybrid TLS 1.3 mTLS Client Runtime (`rustls` + `aws-lc-rs`, `X25519MLKEM768` + `ML-DSA-65`), Fail-Closed Hot-Reloading Client Identities, and OS Private-Key Permission Guards for NATS & Service Links.**

Part of the **[0x307](https://0x307.com/crates)** post-quantum trust & transport Trifecta.

---

## Overview

`pqc-tls` provides a hardened, production-first **TLS 1.3 mutual-TLS client engine** built on `tokio`, `rustls`, and `aws-lc-rs` for services connecting to post-quantum-enabled TLS 1.3 endpoints such as **Go 1.27 `nats-server` / JetStream clusters**:

- **TLS 1.3 + Hybrid Post-Quantum Key Exchange (`X25519MLKEM768`)**:
  - `KeyExchange::PqOnly` (production default): restricts key exchange strictly to `X25519MLKEM768` and 256-bit AEAD suites (`TLS13_AES_256_GCM_SHA384`, `TLS13_CHACHA20_POLY1305_SHA256`).
  - `KeyExchange::PqPreferred` (dev fallback): offers `[X25519MLKEM768, X25519]`.
  - TLS 1.2 and WebPKI/system root stores are unconditionally excluded; only explicit `ca_file` anchors are trusted.
- **Pure `ML-DSA-65` (RFC 9881) mTLS Chain Pinning**:
  - Detects `ML-DSA-65` (`2.16.840.1.101.3.4.3.18`) CAs issued by [`pqc-pki`](https://github.com/0x307/pqc-pki) or OpenSSL 4, enforces pure `ML-DSA-65` signatures across the full chain, locks `SignatureScheme::ML_DSA_65`, and enforces `PqOnly` + `handshake_first`.
- **Zero-Downtime, Fail-Closed Client Certificate Hot-Reloading (`ReloadingClientCert`)**:
  - Session resumption is disabled so every reconnect executes a full TLS 1.3 mTLS handshake consulting `ReloadingClientCert`.
  - Automatically reloads rotated `cert_file` / `key_file` pairs on change and **fails closed** (refusing to present stale credentials) if files are deleted, mismatched, or corrupted.
- **Single-Handle OS Private-Key Permission Auditing (`check_private_key_permissions`)**:
  - **Unix**: enforces `0400` / `0600` key permissions and private parent directory ownership on the opened file descriptor (preventing TOCTOU races).
  - **Windows**: audits the file and parent-directory Win32 DACL (through the secret-file permission checks), allowing access only to the file owner, `SYSTEM`, and `Administrators` in `Profile::Production`.
- **NATS Endpoint & Deployment Guards**:
  - TLS-first (`connect_tls`) and bounded `INFO`-then-TLS (`connect_tls_after_info`, requiring `"tls_required": true`) connectors.
  - `check_nats_url`, `PathRoot` canonical path-prefix sandboxing, `DEV-ONLY` marker rejection (`check_no_dev_marker`), and leaf expiry inspection (`cert_not_after_unix`).

---

## What runs today vs. what is designed

The private-key file permission checks (Unix owner and mode via one open descriptor, Windows DACL audit) are built into this crate.

**Runs today**, covered by tests in this repository: TLS 1.3 client connections with explicit trust
roots, in-process handshakes against a `rustls` server, client certificate reload with fail-closed
behaviour, and configuration and key-permission checks.

**Not covered by the default test run:** the tests against a real `nats-server` are `#[ignore]`d and
need a server binary. Interoperability with Go 1.27 `nats-server` and OpenSSL 4 is
a design target that no test here demonstrates.

None of this has been independently audited, and there is no CMVP / FIPS 140-3 validation.

## Quick Start

```rust
use pqc_tls::{connect_tls, stream_negotiated_group_name, KeyExchange, TlsClientConfig};
use tokio::net::TcpStream;

# async fn example() -> Result<(), Box<dyn std::error::Error>> {
let cfg = TlsClientConfig {
    ca_file: "/etc/aethel/public/ca/server-ca.pem".into(),
    cert_file: "/run/secrets/aethel/node/tls/tls.crt".into(),
    key_file: "/run/secrets/aethel/node/tls/tls.key".into(),
    server_name: "nats.aethel.internal".into(),
    handshake_first: true,
    key_exchange: KeyExchange::PqOnly,
};

let tcp = TcpStream::connect("127.0.0.1:4222").await?;
let tls_stream = connect_tls(tcp, &cfg).await?;
assert_eq!(
    stream_negotiated_group_name(&tls_stream).as_deref(),
    Some("X25519MLKEM768")
);
# Ok(())
# }
```

---

## The 0x307 Post-Quantum Trust & Transport Trifecta

| Crate | Environment & Crypto Posture | Primary Role |
|---|---|---|
| [`pqc-pki`](https://github.com/0x307/pqc-pki) | `std`, Pure-Rust (`pqc-certs` + `x509-cert`) | **Standard X.509v3 & PKCS#8 Trust Anchor Provisioning** (RFC 9881 `ML-DSA-65` & RFC 9909 `SLH-DSA-SHA2-192s`) for OpenSSL 4, Go 1.27 `nats-server`, and `pqc-tls`. |
| **`pqc-tls`** (this crate) | `std`, `tokio` + `rustls` + `aws-lc-rs` | **Hybrid TLS 1.3 Runtime & Hot-Reloading mTLS Engine** (`X25519MLKEM768` key exchange + `ML-DSA-65` mutual TLS, Windows DACL / Unix `0600` key-permission guards, atomic reload, fail-closed policy). |
| [`pqc-certs`](https://github.com/0x307/pqc-certs) | `#![no_std]` + `alloc`, WASM-native (`wasm32-wasip2`), **100% Zero-Classical** | **Pure-PQC Native Certificates, Dual-Signed `ValidatorRoster`s, Fail-Closed Revocation, and `no_std` X.509/PKCS#8 Bridge** (the base for `pqc-pki`). |

**Audit status:** `pqc-tls` has not yet undergone an independent third-party security audit and holds no NIST CMVP / FIPS 140-3 certificate. See [`SECURITY.md`](./SECURITY.md) and [`STABILITY.md`](./STABILITY.md).

## Maintainer and Support

Ed Johnson is the named maintainer. This is a best-effort, single-maintainer project. See
[`STABILITY.md`](./STABILITY.md) for the support posture and [`SECURITY.md`](./SECURITY.md) to report a
vulnerability.

## License

Apache-2.0. See [`LICENSE`](./LICENSE) and [`NOTICE`](./NOTICE).
