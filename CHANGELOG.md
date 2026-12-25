# Changelog

All notable changes to `quantaegis-rustls` are documented in this file.

> **Maturity Notice**: `quantaegis-rustls` is pre-`1.0.0` (`0.1.0-alpha.0`). An independent
> third-party cryptographic audit has **not** yet been completed, and no FIPS 140-3 CMVP
> certification is claimed.

## [0.1.0-alpha.0] - 2026-12-26 (M0–M5+ / Stage 3 `pre-audit` Preview)

### Added
- **M0 (Foundation & Policy B Supply-Chain Gates)**:
  - Standalone `#![forbid(unsafe_code)]` Pure-Rust crate layout (`rustls 0.23.49`, MSRV `1.88`, Edition `2024`).
  - `TlsPolicy` profiles (`Compatible`, `HybridRequired`, `PqcStrict`) with fail-closed validation and `Capabilities` diagnostic inspection.
  - `OsSecureRandom` (`rustls::crypto::SecureRandom` + `quantaegis_core::CryptoRng` + `rand_core::TryCryptoRng`).
  - `deny.toml` and CI supply-chain gate forbidding `openssl*`, `ring`, `aws-lc-*`, `quantaegis-hybrid`, `quantaegis-sdk`, and `quantaegis-*/hazmat` in standard builds.
- **M1 (RFC 10024 Key Exchange)**:
  - `X25519MLKEM768` (64-byte `ML-KEM-768 || X25519` concatenation), `MLKEM768`, `MLKEM1024`, and `X25519` with FIPS 203 encapsulation-key validation, implicit rejection preservation, and RFC 7748 all-zero shared-secret rejection.
- **M2 (Standalone Pure-Rust TLS 1.3 Provider & Strict Interop)**:
  - Pure-Rust SHA-256 / SHA-384, zeroizing RFC 2104/5869 HKDF, AES-256-GCM / ChaCha20-Poly1305 / AES-128-GCM TLS 1.3 record ciphers, Ed25519 / ECDSA P-256 / ECDSA P-384 signing & verification, and `PolicyKeyShareSelector`.
  - Isolated `interop/` workspace verified bidirectionally against reference `rustls (aws_lc_rs)`, Go 1.25+, OpenSSL 3.5+, and OpenSSL 4.1+.
- **M3 (FIPS 204 ML-DSA Authentication, RFC 9881, mTLS & `PqcStrict`)**:
  - `ML-DSA-44` / `ML-DSA-65` / `ML-DSA-87` signing and WebPKI verification (`PqcOnlyKeyProvider`, `PQC_ONLY_SUPPORTED_ALGORITHMS`).
  - RFC 9881 PKCS#8 v1/v2 private key decoding (`seed`, `expandedKey`, `both`) with pairwise consistency verification.
  - Full post-quantum mTLS builders (`client_config_with_roots_and_client_auth`, `server_config_with_client_auth`) verified against OpenSSL 3.6+/4.1+ and `rustls (aws_lc_rs)`.
- **M4 (QUIC RFC 9001 / RFC 9369 / Multipath)**:
  - `QUIC_AES_256_GCM`, `QUIC_CHACHA20_POLY1305`, `QUIC_AES_128_GCM`, and `QUIC_INITIAL_SUITE`.
  - Direct `ChaChaCore::<R20, Ietf>` header protection handling `counter == u32::MAX`, atomic header protection validation, zeroized per-packet nonces, and Multipath QUIC `*_for_path` support.
  - Explicit `TlsPolicy::for_quic()` opt-in, server-side in-handshake 256-bit offer enforcement (`Require256BitOfferCertResolver`), TCP/QUIC policy boundary separation, `verify_quic_connection_policy`, and QUIC mTLS/ALPN builders.
- **M5 (Fuzzing, Benchmarks, Examples & Hardening)**:
  - Independent `fuzz/` (`cargo-fuzz`) workspace with 4 attack-surface targets (`kx_shares`, `rfc9881_pkcs8`, `mldsa_verify`, `quic_hp_and_aead`) plus deterministic cross-platform `tests/fuzz_smoke.rs`.
  - Isolated `benches/` Criterion workspace comparing `quantaegis-rustls` vs `rustls (aws_lc_rs)` for `X25519MLKEM768` KX, full TLS 1.3 handshakes, and QUIC 1-RTT AEAD throughput.
  - Runnable loopback TCP TLS 1.3 & QUIC v1 example CLI (`examples/pqc_tls_demo.rs`).
- **M5+ Extensions (Additional RFC 10024 Hybrids & Real-Socket `quinn` QUIC Interop)**:
  - Added `SECP256R1MLKEM768` (`secp256r1 || ML-KEM-768`), `SECP384R1MLKEM1024` (`secp384r1 || ML-KEM-1024`), `SECP256R1`, and `SECP384R1` with zero new root crate dependencies (`Cargo.lock` unchanged), verified bidirectionally against reference `rustls (aws_lc_rs)` and OpenSSL 3.6+/4.1+.
  - Added real loopback UDP socket `quinn` QUIC interop tests (`interop/tests/quinn_real_socket_interop.rs`) verifying bidirectional `quantaegis-rustls` <-> `aws_lc_rs` and full post-quantum `PqcStrict.for_quic()` (ML-DSA-65 + `X25519MLKEM768` + ALPN `h3`) streams over UDP.
- **Stage 3 (`pre-audit`) Preparation & Verification-Only Public WebPKI RSA**:
  - Added verification-only Public WebPKI `RSA-PSS` (`SHA-256/384/512`, RFC 8446 §4.2.3 exact salt length) and X.509 `RSA-PKCS#1 v1.5` (`2048..=8192`-bit keys, including RFC 4055 §2.1 absent-params) via Pure-Rust `rsa 0.10.0` (zero `unsafe`, `RUSTSEC-2023-0071` patched, zero duplicate crates), gated strictly to `CertificatePolicy::AllowClassical` while forbidding RSA private-key loading/signing.
  - Added `docs/AUDIT_SCOPE.md`, `docs/RELEASE_CHECKLIST.md`, and `.github/workflows/security.yml` (scheduled libFuzzer + `cargo-deny`), and extended CI with `fuzz-check`, `sha1`/`rsa-hazmat` supply-chain bans, and OpenSSL 3.5+ runner detection.
