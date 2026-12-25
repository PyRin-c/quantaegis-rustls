# quantaegis-rustls

> **Status: Stage 1 (`experimental` / M3 PQC authentication & `PqcStrict` complete) — Pre-`1.0.0`, not ready for production use.**
> An independent third-party cryptographic audit has not been completed. QUIC packet/header protection (M4) is not yet implemented. See [SECURITY.md](SECURITY.md) for current maturity and guarantees.

`quantaegis-rustls` is an independent, Pure-Rust `rustls` (`0.23.x`) cryptographic provider centered on [QuantAegis](https://github.com/PyRin-c/quantaegis) Post-Quantum Cryptography (`ML-KEM` / `ML-DSA`).

## Development Strategy: B → A → C

1. **B (Primary target)**: Build a standalone Pure-Rust `rustls::crypto::CryptoProvider` using QuantAegis Layer 1 primitives (`quantaegis-core`, `quantaegis-ml-kem`, `quantaegis-ml-dsa`) together with audited Pure-Rust crates for classical crypto, AEAD, hash/HKDF, and OS CSPRNG. Standard builds do **not** require OpenSSL, AWS-LC, or `ring`.
2. **A (Isolated comparison / diagnostics only)**: If differential debugging or benchmarking against an existing provider is needed, keep it in an isolated, excluded crate — never in standard builds and never as an implicit fallback.
3. **C (Selective long-term in-housing)**: Consider replacing external pure-Rust primitives with QuantAegis implementations only when justified by a dedicated ADR, specification vectors, constant-time evidence, and audit plan.

## Current Milestone (M3: PQC Authentication, mTLS & `PqcStrict`)

Implemented and verified:
- **Policy-B Standalone Provider (`provider`, `provider_with_policy`, `capabilities`)**:
  - Zero `openssl`, `openssl-sys`, `ring`, `aws-lc-*`, `quantaegis-{hybrid,sdk}`, or `quantaegis-*/hazmat` in standard builds and tests.
  - `#![forbid(unsafe_code)]`, `unwrap_used`/`expect_used`/`panic` denied by Clippy.
- **Key Exchange (`kx`, RFC 10024 / FIPS 203 / RFC 7748)**:
  - `X25519MLKEM768` (`quantaegis-ml-kem` `MlKem768` + `x25519-dalek` `EphemeralSecret`, 64-byte raw concatenation, `start_and_complete`, `hybrid_component` classical reuse, FIPS 203 §7.2 key validation, low-order X25519 rejection, preserved ML-KEM implicit rejection).
  - `MLKEM768`, `MLKEM1024`, and classical `X25519`.
- **TLS 1.3 Symmetric Crypto (`hash`, `hkdf`, `aead`)**:
  - `TLS_AES_256_GCM_SHA384`, `TLS_CHACHA20_POLY1305_SHA256`, `TLS_AES_128_GCM_SHA256` (`aes-gcm` / `chacha20poly1305` with `zeroize`).
  - Direct zeroizing HKDF (`hkdf::SimpleHkdf` + `hmac::SimpleHmac` with `zeroize`).
- **Post-Quantum & Classical Authentication (`signature`, `key_provider`)**:
  - **ML-DSA-44 / ML-DSA-65 / ML-DSA-87** (NIST FIPS 204, `quantaegis-ml-dsa`, `draft-ietf-tls-mldsa`) for `rustls-webpki` certificate chains and TLS 1.3 `CertificateVerify`, using `sign_into_with_workspace` and strict RFC 9881 + RFC 5958 §2 PKCS#8 decoding (`seed`, `expandedKey`, `both`, and v2 `[1] publicKey` validation).
  - **Ed25519** (`verify_strict`), **ECDSA P-256**, and **ECDSA P-384** with `SigningKey::public_key()` SPKI consistency validation.
  - **`PqcOnlyKeyProvider`** and **`PQC_ONLY_SUPPORTED_ALGORITHMS`** enforcing Category 3+ ML-DSA (`ML-DSA-65` / `ML-DSA-87`) end to end under `PqcStrict` / `CertificatePolicy::PostQuantumOnly`.
- **Policy-Enforcing TLS 1.3 & mTLS Helpers**:
  - `client_config_with_roots`, `client_config_with_roots_and_client_auth`, `server_config_with_single_cert`, `server_config_with_client_auth`, `apply_policy_to_*`, and `PolicyKeyShareSelector`.
- **Isolated External Interop Suite (`interop/`)**:
  - Bidirectional TLS 1.3 (`X25519MLKEM768` + classical & ML-DSA-65/87 certificates) and negative tests against reference `rustls` (`aws_lc_rs`), OpenSSL 3.6+/4.x, and Go 1.27+ (`crypto/tls`).

Not yet implemented (planned milestones):
- QUIC packet/header protection (M4)
- Public-PKI RSA-PSS / RSA-PKCS#1 verification evaluation
- Continuous fuzzing, constant-time/zeroization audits, benchmarks, and crates.io publication (M5)

## Verification Commands

```sh
cargo fmt --all -- --check
cargo clippy --all-targets --all-features --locked -- -D warnings
cargo test --all-targets --all-features --locked
cargo doc --all-features --locked --no-deps
cargo tree --locked --all-features -e features
# Isolated external interop suite (requires Go 1.24+ and OpenSSL 3.5+):
cargo test --manifest-path interop/Cargo.toml --all-targets --locked
```

## License

Licensed under the [Apache License, Version 2.0](LICENSE).
