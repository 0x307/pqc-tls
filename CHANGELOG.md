# Changelog

All notable changes to `pqc-tls` are documented in this file in [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) format.

## [0.2.1] - 2026-12-31

- Added the `pure-pq-framed` feature: a mutually authenticated record transport using ML-KEM-1024, ML-DSA-65 or ML-DSA-87, SHA3-512 and AES-256-GCM. With `SecurityProfile::Cnsa20Strict` it accepts ML-DSA-87 only.
- The rustls code is now behind the `rustls-mtls` feature, which is on by default. If you set `default-features = false`, add `rustls-mtls` to keep it.

## [0.2.0] - 2026-12-10

- First release on crates.io.

- The private-key file permission checks (single open descriptor, symlinks refused, owner and mode checks on Unix; DACL audit on Windows) are built into the crate.
- Added the `pure-pqc-mtls` feature: pure post-quantum mTLS 1.3 client and server configs, and ML-DSA-65 revocation lists with a fail-closed CRL-checking negotiation verifier.

## [0.1.0] - 2026-12-09

### Added
- **Standalone Post-Quantum / Hybrid TLS 1.3 mTLS Client Runtime (`pqc-tls`)**: Extracted as a standalone crate from the Aethel protocol stack with zero workspace or local-path coupling.
- **TLS 1.3 `aws-lc-rs` Provider (`crypto_provider`, `TlsClientConfig`)**: `KeyExchange::PqOnly` (`X25519MLKEM768` + 256-bit AEAD suites) and `KeyExchange::PqPreferred`, plus pure RFC 9881 `ML-DSA-65` chain enforcement.
- **Fail-Closed Hot-Reloading Client Resolver (`ReloadingClientCert`)**: Per-handshake certificate/key rotation detection with TLS session resumption disabled so rotated or revoked credentials take effect immediately.
- **OS Private-Key Permission Auditing (`check_private_key_permissions`, `winacl`)**: Single-handle Unix `0400`/`0600` and Windows Win32 DACL checks for private keys and parent directories.
- **NATS Connectors & Deployment Policy (`connect_tls`, `connect_tls_after_info`, `check_nats_url`, `PathRoot`, `check_no_dev_marker`, `cert_not_after_unix`)**.
