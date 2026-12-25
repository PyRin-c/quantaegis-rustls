# quantaegis-rustls

> **Status: Stage 1 (`experimental` / M2 standalone TLS 1.3 provider) — Pre-`1.0.0`, not ready for production use.**
> An independent third-party cryptographic audit has not been completed. ML-DSA certificate authentication (M3) and QUIC (M4) are not yet implemented. See [SECURITY.md](SECURITY.md) for current maturity and guarantees.

`quantaegis-rustls` is an independent, Pure-Rust `rustls` (`0.23.x`) cryptographic provider centered on [QuantAegis](https://github.com/PyRin-c/quantaegis) Post-Quantum Cryptography (ML-KEM / ML-DSA).

## Development Strategy: B → A → C

1. **B (Primary target)**: Build a standalone Pure-Rust `rustls::crypto::CryptoProvider` using QuantAegis Layer 1 primitives (`quantaegis-core`, `quantaegis-ml-kem`, `quantaegis-ml-dsa`) together with audited Pure-Rust crates for classical crypto, AEAD, hash/HKDF, and OS CSPRNG. Standard builds do **not** require OpenSSL, AWS-LC, or `ring`.
2. **A (Isolated comparison / diagnostics only)**: If differential debugging or benchmarking against an existing provider is needed, keep it in an isolated, excluded crate — never in standard builds and never as an implicit fallback.
3. **C (Selective long-term in-housing)**: Consider replacing external pure-Rust primitives with QuantAegis implementations only when justified by a dedicated ADR, specification vectors, constant-time evidence, and audit plan.

## Current Milestone (M2: Standalone TLS 1.3 Provider)

Implemented and tested:
- **Policy-B Standalone Provider (`provider`, `provider_with_policy`, `capabilities`)**:
  - Zero `openssl`, `openssl-sys`, `ring`, `aws-lc-*`, or `quantaegis-*/hazmat` in standard builds and tests.
  - `#![forbid(unsafe_code)]`, `unwrap_used`/`expect_used`/`panic` denied by Clippy.
- **Key Exchange (`kx`, RFC 10024 / FIPS 203 / RFC 7748)**:
  - `X25519MLKEM768` (`quantaegis-ml-kem` `MlKem768` + `x25519-dalek` `EphemeralSecret`, 64-byte raw concatenation, `start_and_complete`, `hybrid_component` classical reuse, FIPS 203 §7.2 key validation, low-order X25519 rejection, preserved ML-KEM implicit rejection).
  - `MLKEM768`, `MLKEM1024`, and classical `X25519`.
- **TLS 1.3 Symmetric Crypto (`hash`, `hkdf`, `aead`)**:
  - `TLS_AES_256_GCM_SHA384`, `TLS_CHACHA20_POLY1305_SHA256`, `TLS_AES_128_GCM_SHA256` (`aes-gcm` / `chacha20poly1305` with `zeroize`).
  - Direct zeroizing HKDF (`hkdf::SimpleHkdf` + `hmac::SimpleHmac` with `zeroize`), avoiding unzeroized PRK `Vec<u8>` temporaries.
- **Classical Authentication (`signature`, `key_provider`)**:
  - Ed25519 (`ed25519-dalek` `verify_strict`), ECDSA P-256 (`p256`), and ECDSA P-384 (`p384`) for `rustls-webpki` verification and PKCS#8 / SEC1 private key loading with `SigningKey::public_key()` SPKI consistency validation.
- **Policy-Enforcing Config Helpers (`client_config_with_roots`, `server_config_with_single_cert`, `apply_policy_to_*`)**:
  - Enforces TLS 1.3 only, disables 0-RTT early data, installs `PolicyKeyShareSelector`, and disables session tickets/resumption under `HybridRequired`.
  - Fails closed if `PqcStrict` / `CertificatePolicy::PostQuantumOnly` is requested before M3 ML-DSA lands.

Not yet implemented (planned milestones):
- External interop test harness against OpenSSL 3.5 / Go 1.27+ / reference `rustls` (M2 interop follow-up)
- Public-PKI RSA-PSS / RSA-PKCS#1 verification evaluation
- ML-DSA (`ML-DSA-44/65/87`) authentication, RFC 9881 PKCS#8 loading, mTLS, and `PqcStrict` (M3)
- QUIC packet/header protection (M4)

## Verification Commands

```sh
cargo fmt --all -- --check
cargo clippy --all-targets --all-features --locked -- -D warnings
cargo test --all-targets --all-features --locked
cargo doc --all-features --locked --no-deps
cargo tree --locked --all-features -e features
```

## License

Licensed under the [Apache License, Version 2.0](LICENSE).
