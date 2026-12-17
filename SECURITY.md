# Security Policy

## Scope & Guarantees

- **Crate-Wide `unsafe` Denial (Single Audited Win32 Exception):** `pqc-tls` enforces `#![deny(unsafe_code)]` crate-wide, permitting `unsafe` solely inside `src/winacl.rs` for Win32 DACL inspection of private-key file handles on Windows.
- **TLS 1.3 & Explicit Trust Roots Only:** TLS 1.2, session resumption tickets (which bypass per-handshake certificate re-validation), and implicit OS/WebPKI trust stores are disabled.
- **Fail-Closed Hot-Reloading:** `ReloadingClientCert` re-reads and verifies `cert_file` and `key_file` consistency on every reconnect after file modification and refuses to present stale credentials if reload validation fails.
- **Single-Handle Secret Read & Permission Check:** Private key permissions (`0400`/`0600` on Unix; owner/`SYSTEM`/`Administrators` DACL on Windows) are verified on the same file handle used to read the bounded PEM payload, with `zeroize::Zeroizing` scrubbing intermediate secret buffers.

## Audit Status

`pqc-tls` has not yet undergone an independent third-party security audit and holds no NIST CMVP / FIPS 140-3 validation.

## Reporting a vulnerability

Email **security@0x307.com**. Please do not open a public GitHub issue for a suspected
vulnerability. Include the affected version, reproduction steps and impact if known.

Reports are acknowledged within **5 business days**. Security fixes land on the latest
published `0.x` minor; older minors are not backported to.
