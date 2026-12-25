# Security Policy

## Maturity & Production Readiness Status

> **Current Maturity Stage: Stage 2 (`hardened` / M5 fuzzing, benchmarks, and hardening complete) — Pre-`1.0.0`, External Audit Not Completed**
>
> `quantaegis-rustls` is pre-`1.0.0` software and has **not** completed an independent third-party cryptographic audit. Do not claim FIPS 140-3 CMVP certification. Full post-quantum authentication applies **only** when `CertificatePolicy::PostQuantumOnly` / `TlsPolicy::pqc_strict()` is active; `Compatible` and default `HybridRequired` permit classical PKI certificates (`capabilities().classical_authentication == true`).

| Stage | Label | Meaning |
| :--- | :--- | :--- |
| **Stage 0** | `design` | Architecture, ADRs, supply-chain gates, M0 foundation, and M1 RFC 10024 key exchange |
| **Stage 1** | `experimental` | Standalone Pure-Rust TLS 1.3 & QUIC (RFC 9001/9369) provider passing bidirectional interop against reference `rustls`, OpenSSL 3.6+/4.x, and Go 1.27+ |
| **Stage 2** (Current) | `hardened` | Adversarial reviews (M0–M4), negative/downgrade testing, `cargo-fuzz` targets + deterministic fuzz smoke tests, zeroizing HKDF/nonces/keys, and isolated Criterion benchmarks complete |
| **Stage 3** | `pre-audit` | API frozen, traceability complete, undergoing independent security audit |
| **Stage 4** | `audited` | Independent cryptographic audit completed and critical/high findings resolved (`>= 1.0.0`) |

## Core Security Invariants

- **Memory safety**: `#![forbid(unsafe_code)]` across the entire crate; `unwrap_used`, `expect_used`, and `panic` denied by Clippy.
- **No implicit fallback**: Disallowed algorithms are excluded from the constructed provider; strict policies fail closed instead of downgrading.
- **No `hazmat` in production builds**: `quantaegis-ml-kem/hazmat` and `quantaegis-ml-dsa/hazmat` are never enabled in standard builds (checked in CI via `cargo tree -e features`).
- **No native C TLS/crypto backends**: Standard builds forbid `openssl`, `openssl-sys`, `ring`, `aws-lc-rs`, `aws-lc-sys`, and `aws-lc-fips-sys` (enforced by `deny.toml` and CI).
- **Standards fidelity**: TLS hybrid key exchange follows RFC 10024 (`X25519MLKEM768`, 64-byte concatenated shared secret). QuantAegis's generic `X-Wing` combiner MUST NEVER be registered as TLS `X25519MLKEM768`.
- **Secret hygiene**: Secret keys, ephemeral scalars, and shared secrets are zeroized on drop and redacted in `Debug` / `Display` / error messages.

## Reporting a Vulnerability

Do **not** open a public GitHub issue or pull request for suspected cryptographic flaws, side-channel leaks, or memory safety issues. Report findings privately via GitHub Private Vulnerability Reporting once the remote repository is published.
