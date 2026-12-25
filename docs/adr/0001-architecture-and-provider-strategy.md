# ADR 0001: Architecture and Provider Strategy (B → A → C)

- Date: 2026-12-25
- Status: Accepted (M0 baseline)

## Context

We are building `quantaegis-rustls`, a standalone cryptographic provider for `rustls` (`0.23.x`) centered on QuantAegis Post-Quantum Cryptography (`v0.3.0`).

## Decisions

1. **Independent Repository**:
   - `quantaegis-rustls` lives in its own repository rather than inside the core QuantAegis lockstep workspace.
   - This prevents TLS-specific dependencies (`rustls`, `rustls-webpki` under ISC, classical curve/PKI crates) from expanding QuantAegis's core `Cargo.lock` and `THIRD_PARTY_NOTICES.txt`, avoids lockstep version coupling with Python/Wasm/C ABI releases, and prevents workspace feature unification from activating `quantaegis-ml-kem/hazmat` (which `quantaegis-hybrid` and `quantaegis-sdk` enable internally).
2. **Priority Order B → A → C**:
   - **B (Primary)**: Standalone Pure-Rust `CryptoProvider` built on QuantAegis Layer 1 crates (`quantaegis-core`, `quantaegis-ml-kem`, `quantaegis-ml-dsa`) plus audited Pure-Rust crates (`x25519-dalek`, `ed25519-dalek`, `aes-gcm`, `chacha20poly1305`, `sha2`, `hmac`, `hkdf`, `getrandom`, etc.).
   - **A (Diagnostics / Comparison Only)**: Isolated in an excluded test crate when needed; forbidden in standard builds and never used as an implicit fallback.
   - **C (Long-Term Optional In-Housing)**: Only adopted via separate ADRs when clear security, audit-boundary, or performance benefits are demonstrated.
3. **Rustls Baseline (`0.23.49`)**:
   - Target `rustls >= 0.23.49` with `default-features = false` (no `aws-lc-rs`, no `ring`, no `tls12` in initial milestones).
   - Never mutate process-global default providers (`CryptoProvider::install_default`); prefer explicit `builder_with_provider(...)` and `ClientConfig::kx_selector`.
4. **RFC 10024 vs. X-Wing**:
   - `X25519MLKEM768` MUST implement RFC 10024 wire layout (`1,216 B` client share, `1,120 B` server share, `64 B` concatenated shared secret `mlkem_ss || x25519_ss`).
   - QuantAegis's generic `X-Wing` combiner MUST NOT be used for TLS `X25519MLKEM768`.
5. **Supply-Chain Guardrails**:
   - Enforce `#![forbid(unsafe_code)]` and `clippy::{unwrap_used, expect_used, panic} = "deny"`.
   - Enforce `deny.toml` and CI `cargo tree -e features` checks to reject `openssl`, `openssl-sys`, `ring`, `aws-lc-rs`, `aws-lc-sys`, `aws-lc-fips-sys`, and `quantaegis-*/hazmat`.
