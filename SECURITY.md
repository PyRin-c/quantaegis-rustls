# Security Policy

## Maturity & Production Readiness Status

> **Current Maturity Stage: Stage 3 (`pre-audit`) — Pre-`1.0.0`, External Audit Not Completed**
>
> `quantaegis-rustls` is in Stage 3 (`pre-audit`): the public API, Policy B dependency graph,
> threat model, and traceability matrix ([docs/AUDIT_SCOPE.md](docs/AUDIT_SCOPE.md)) are prepared
> for an independent third-party cryptographic audit, which has **not** yet been completed. Do not
> claim FIPS 140-3 CMVP certification. Full post-quantum authentication applies **only** when
> `CertificatePolicy::PostQuantumOnly` / `TlsPolicy::pqc_strict()` is active; `Compatible` and
> default `HybridRequired` permit classical PKI certificates (`capabilities().classical_authentication == true`).

| Stage | Label | Meaning |
| :--- | :--- | :--- |
| **Stage 0** | `design` | Architecture, ADRs, supply-chain gates, M0 foundation, and M1 RFC 10024 key exchange |
| **Stage 1** | `experimental` | Standalone Pure-Rust TLS 1.3 & QUIC (RFC 9001/9369) provider passing bidirectional interop against reference `rustls`, OpenSSL 3.5+/4.x, and Go 1.25+ |
| **Stage 2** | `hardened` | Adversarial reviews (M0–M5+), negative/downgrade testing, `cargo-fuzz` targets + deterministic fuzz smoke tests, zeroizing HKDF/nonces/ECDH/keys, and isolated Criterion benchmarks complete |
| **Stage 3** (Current) | `pre-audit` | Verification-only Public WebPKI RSA (`rsa 0.10.0`) added under `AllowClassical`, audit scope & traceability package (`docs/AUDIT_SCOPE.md`) and release checklist (`docs/RELEASE_CHECKLIST.md`) ready; awaiting independent security audit |
| **Stage 4** | `audited` | Independent cryptographic audit completed and critical/high findings resolved (`>= 1.0.0`) |

## Core Security Invariants

- **Memory safety**: `#![forbid(unsafe_code)]` across the entire crate; `unwrap_used`, `expect_used`, and `panic` denied by Clippy.
- **No implicit fallback**: Disallowed algorithms are excluded from the constructed provider; strict policies fail closed instead of downgrading.
- **No `hazmat` in production builds**: `quantaegis-ml-kem/hazmat` and `quantaegis-ml-dsa/hazmat` are never enabled in standard builds (checked in CI via `cargo tree -e features`).
- **No native C TLS/crypto backends**: Standard builds forbid `openssl`, `openssl-sys`, `ring`, `aws-lc-rs`, `aws-lc-sys`, and `aws-lc-fips-sys` (enforced by `deny.toml` and CI).
- **Standards fidelity**: TLS hybrid key exchange follows RFC 10024 (`X25519MLKEM768` = `ML-KEM-768 || X25519` [64 B], `SECP256R1MLKEM768` = `secp256r1 || ML-KEM-768` [64 B], `SECP384R1MLKEM1024` = `secp384r1 || ML-KEM-1024` [80 B]). QuantAegis's generic `X-Wing` combiner MUST NEVER be registered as TLS `X25519MLKEM768`.
- **Secret hygiene**: Secret keys, ephemeral scalars, intermediate ECDH points/coordinates, per-record/per-packet nonces, and shared secrets are zeroized on drop and redacted in `Debug` / `Display` / error messages.
- **QUIC wrapper caveat (`quinn 0.11`)**: `quinn 0.11`'s `QuicClientConfig` does not expose `negotiated_cipher_suite()` to callers (preventing post-handshake `verify_quic_connection_policy` checks against a peer server downgrading to `TLS_AES_128_GCM_SHA256`), and `quinn/rustls-aws-lc-rs` / `quinn/rustls-ring` re-introduce a native backend for RFC 9001 §5.8 Retry tags. Server-side `quantaegis-rustls` enforces 256-bit 1-RTT suites in-handshake via `Require256BitOfferCertResolver`.

## Reporting a Vulnerability

Do **not** open a public GitHub issue or pull request for suspected cryptographic flaws, side-channel leaks, or memory safety issues. Report findings privately via [GitHub Private Vulnerability Reporting](https://github.com/PyRin-c/quantaegis-rustls/security/advisories/new).
