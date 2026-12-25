# quantaegis-rustls

> **Status: Stage 0 (`design` / M1 key exchange complete) — Pre-`1.0.0`, not ready for production use.**
> An independent third-party cryptographic audit has not been completed, and full TLS 1.3 `CryptoProvider` assembly is not yet implemented. See [SECURITY.md](SECURITY.md) for current maturity and guarantees.

`quantaegis-rustls` is an independent, Pure-Rust `rustls` (`0.23.x`) cryptographic provider centered on [QuantAegis](https://github.com/PyRin-c/quantaegis) Post-Quantum Cryptography (ML-KEM / ML-DSA).

## Development Strategy: B → A → C

1. **B (Primary target)**: Build a standalone Pure-Rust `rustls::crypto::CryptoProvider` using QuantAegis Layer 1 primitives (`quantaegis-core`, `quantaegis-ml-kem`, `quantaegis-ml-dsa`) together with audited Pure-Rust crates for classical crypto, AEAD, hash/HKDF, and OS CSPRNG. Standard builds do **not** require OpenSSL, AWS-LC, or `ring`.
2. **A (Isolated comparison / diagnostics only)**: If differential debugging or benchmarking against an existing provider is needed, keep it in an isolated, excluded crate — never in standard builds and never as an implicit fallback.
3. **C (Selective long-term in-housing)**: Consider replacing external pure-Rust primitives with QuantAegis implementations only when justified by a dedicated ADR, specification vectors, constant-time evidence, and audit plan.

## Current Milestone (M1: Key Exchange)

Implemented so far:
- Crate layout, `#![forbid(unsafe_code)]`, strict Clippy lints (`unwrap_used`, `expect_used`, `panic` denied).
- Supply-chain policy ([deny.toml](deny.toml)) and CI checks forbidding `openssl`, `openssl-sys`, `ring`, `aws-lc-*`, and `quantaegis-*/hazmat`.
- `error`: structured non-panicking error type.
- `random`: OS CSPRNG adapter (`getrandom`) implementing both `rustls::crypto::SecureRandom` and `quantaegis_core::CryptoRng`.
- `policy`: explicit TLS 1.3 policy profiles (`Compatible`, `HybridRequired`, `PqcStrict`) with fail-closed validation.
- `kx` (**M1**):
  - `X25519MLKEM768` (RFC 10024): `quantaegis-ml-kem` (`MlKem768`) + `x25519-dalek` with 64-byte concatenated shared secret, `start_and_complete`, `hybrid_component` classical reuse, strict length checks, FIPS 203 §7.2 encapsulation key validation, low-order/all-zero X25519 rejection, and preserved ML-KEM implicit rejection.
  - `MLKEM768` / `MLKEM1024` (FIPS 203) and `X25519` (RFC 7748) TLS 1.3 groups.
  - `kx_groups_for_policy(&TlsPolicy)` fail-closed group selection.

Not yet implemented (intentionally omitted from public API until verified):
- TLS 1.3 AEAD, Hash, HKDF, classical signatures, and standalone `provider()` (M2)
- ML-DSA certificate authentication, WebPKI integration, and `PqcStrict` enforcement (M3)
- QUIC packet/header protection (M4)

## Verification Commands

```sh
cargo fmt --all -- --check
cargo clippy --all-targets --locked -- -D warnings
cargo test --all-targets --locked
cargo doc --locked --no-deps
```

## License

Licensed under the [Apache License, Version 2.0](LICENSE).
