# quantaegis-rustls

[![CI](https://github.com/PyRin-c/quantaegis-rustls/actions/workflows/ci.yml/badge.svg)](https://github.com/PyRin-c/quantaegis-rustls/actions/workflows/ci.yml)
[![Crates.io](https://img.shields.io/crates/v/quantaegis-rustls.svg)](https://crates.io/crates/quantaegis-rustls)
[![Docs.rs](https://docs.rs/quantaegis-rustls/badge.svg)](https://docs.rs/quantaegis-rustls)
[![License: Apache-2.0](https://img.shields.io/badge/license-Apache--2.0-blue.svg)](LICENSE)

> **Status: Stage 3 (`pre-audit`) — Pre-`1.0.0`, external audit not completed.**
> An independent third-party cryptographic audit has not been completed. See [SECURITY.md](SECURITY.md), [docs/AUDIT_SCOPE.md](docs/AUDIT_SCOPE.md), and [docs/RELEASE_CHECKLIST.md](docs/RELEASE_CHECKLIST.md) for current maturity, traceability, and release gates.

`quantaegis-rustls` is an independent, Pure-Rust `rustls` (`0.23.x`) cryptographic provider centered on [QuantAegis](https://github.com/PyRin-c/quantaegis) Post-Quantum Cryptography (`ML-KEM` / `ML-DSA`).

## Development Strategy: B → A → C

1. **B (Primary target)**: Build a standalone Pure-Rust `rustls::crypto::CryptoProvider` using QuantAegis Layer 1 primitives (`quantaegis-core`, `quantaegis-ml-kem`, `quantaegis-ml-dsa`) together with audited Pure-Rust crates for classical crypto, AEAD, hash/HKDF, and OS CSPRNG. Standard builds do **not** require OpenSSL, AWS-LC, or `ring`.
2. **A (Isolated comparison / diagnostics only)**: Differential interop and apples-to-apples benchmarks against reference `rustls` (`aws_lc_rs`) live in isolated excluded workspaces (`interop/`, `benches/`) — never in standard builds and never as an implicit fallback.
3. **C (Selective long-term in-housing)**: Consider replacing external pure-Rust primitives with QuantAegis implementations only when justified by a dedicated ADR, specification vectors, constant-time evidence, and audit plan.

## Current Milestone (Stage 3: Pre-Audit & Release Readiness)

Implemented and verified:
- **Policy-B Standalone Provider (`provider`, `provider_with_policy`, `capabilities`)**:
  - Zero `openssl`, `openssl-sys`, `ring`, `aws-lc-*`, `quantaegis-{hybrid,sdk}`, or `quantaegis-*/hazmat` in standard builds and tests.
  - `#![forbid(unsafe_code)]`, `unwrap_used`/`expect_used`/`panic` denied by Clippy.
- **Key Exchange (`kx`, RFC 10024 / FIPS 203 / RFC 7748 / RFC 8446)**:
  - `X25519MLKEM768` (`ML-KEM-768 || X25519`), `SECP256R1MLKEM768` (`secp256r1 || ML-KEM-768`), and `SECP384R1MLKEM1024` (`secp384r1 || ML-KEM-1024`) with `start_and_complete`, `hybrid_component` classical reuse, FIPS 203 §7.2 key validation, low-order X25519 rejection, strict uncompressed SEC1 P-256/P-384 validation, and preserved ML-KEM implicit rejection.
  - Pure PQ `MLKEM768`, `MLKEM1024`, and classical `X25519`, `SECP256R1`, `SECP384R1`.
- **TLS 1.3 & QUIC Symmetric Crypto (`hash`, `hkdf`, `aead`, `quic`)**:
  - `TLS_AES_256_GCM_SHA384`, `TLS_CHACHA20_POLY1305_SHA256`, `TLS_AES_128_GCM_SHA256` (`aes-gcm` / `chacha20poly1305` with `zeroize` and zeroized per-record/per-packet nonces).
  - Direct RFC 2104/5869 HKDF over `sha2` (`zeroize` enabled) with `SecretBytes` PRK storage.
  - **QUIC (RFC 9001 v1 / RFC 9369 v2 / Multipath QUIC)**: packet protection (`encrypt_in_place*` / `decrypt_in_place*`), atomic header protection (AES-128/256-ECB and `ChaChaCore` supporting `counter == u32::MAX`), `QUIC_INITIAL_SUITE`, `TlsPolicy::for_quic()`, in-handshake 256-bit offer enforcement, `verify_quic_connection_policy`, and `quic_{client,server}_config_*` helpers.
- **Post-Quantum & Classical Authentication (`signature`, `key_provider`)**:
  - **ML-DSA-44 / ML-DSA-65 / ML-DSA-87** (NIST FIPS 204, `quantaegis-ml-dsa`, `draft-ietf-tls-mldsa`) with `sign_into_with_workspace` and strict RFC 9881 + RFC 5958 §2 PKCS#8 decoding (`seed`, `expandedKey`, `both`, v2 pairwise consistency check).
  - **Ed25519** (strict RFC 8032 canonical public key + `verify_strict`), **ECDSA P-256**, and **ECDSA P-384** (hedged OS-CSPRNG signing) with `SigningKey::public_key()` SPKI consistency validation.
  - **Verification-only Public WebPKI RSA (`rsa 0.10.0`, zero `unsafe`, `RUSTSEC-2023-0071` patched)**: `RSA-PSS` (`SHA-256/384/512`, exact salt len) for TLS 1.3 `CertificateVerify` and `RSA-PKCS#1 v1.5` (`2048..=8192`-bit keys) for X.509 chains under `CertificatePolicy::AllowClassical` only; RSA private-key loading/signing is explicitly forbidden.
  - **`PqcOnlyKeyProvider`** and **`PQC_ONLY_SUPPORTED_ALGORITHMS`** enforcing Category 3+ ML-DSA (`ML-DSA-65` / `ML-DSA-87`) end to end under `PqcStrict` / `CertificatePolicy::PostQuantumOnly`.
- **Fuzzing, Benchmarks, Examples & Isolated Interop (`fuzz/`, `benches/`, `examples/`, `interop/`)**:
  - 4 `cargo-fuzz` targets (`kx_shares`, `rfc9881_pkcs8`, `mldsa_verify`, `quic_hp_and_aead`) + deterministic cross-platform `tests/fuzz_smoke.rs`.
  - Isolated Criterion benchmark suite (`benches/`) comparing `quantaegis-rustls` vs `rustls` (`aws_lc_rs`) on identical KX, handshakes, and QUIC AEAD workloads.
  - Runnable end-to-end TCP TLS 1.3 & QUIC v1 example CLI (`cargo run --example pqc_tls_demo`).
  - Bidirectional TLS 1.3 and QUIC v1/v2 interop against reference `rustls` (`aws_lc_rs`), OpenSSL 3.5+/4.x, Go 1.25+ (`crypto/tls`), and real UDP `quinn`.

## Verification Commands

```sh
cargo fmt --all -- --check
cargo clippy --all-targets --all-features --locked -- -D warnings
cargo test --all-targets --all-features --locked
cargo doc --all-features --locked --no-deps
cargo run --example pqc_tls_demo --locked
cargo tree --locked --all-features -e features

# Isolated external interop suite (requires Go 1.25+ and OpenSSL 3.5+):
cargo test --manifest-path interop/Cargo.toml --all-targets --locked

# Isolated Criterion benchmarks (Policy B vs reference rustls aws_lc_rs):
cargo bench --manifest-path benches/Cargo.toml --bench tls_and_quic --locked -- --quick

# LibFuzzer continuous fuzzing (Linux/macOS with cargo-fuzz + nightly):
cargo +nightly fuzz run --fuzz-dir fuzz kx_shares
```

## License

Licensed under the [Apache License, Version 2.0](LICENSE).
