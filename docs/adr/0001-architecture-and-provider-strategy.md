# ADR 0001: Standalone Pure-Rust Provider Architecture

- Date: 2026-12-25
- Status: Accepted

## Context

`quantaegis-rustls` provides a post-quantum cryptographic provider for `rustls` (`0.23.x`) centered on [QuantAegis](https://github.com/PyRin-c/quantaegis) Post-Quantum Cryptography (`ML-KEM` and `ML-DSA`).

## Decisions

1. **Independent Repository**:
   - `quantaegis-rustls` lives in its own repository rather than inside the core QuantAegis workspace.
   - This keeps TLS-specific dependencies (`rustls`, `rustls-webpki`, classical PKI crates) out of QuantAegis's core lockfile and notices, avoids lockstep version coupling with Python/WebAssembly/C ABI releases, and prevents Cargo workspace feature unification from enabling `quantaegis-ml-kem/hazmat` (used internally by `quantaegis-hybrid` and `quantaegis-sdk`).
2. **Standalone Pure-Rust Provider**:
   - Standard builds combine QuantAegis Layer 1 PQC primitives (`quantaegis-core`, `quantaegis-ml-kem`, `quantaegis-ml-dsa`) with audited Pure-Rust crates (`x25519-dalek`, `ed25519-dalek`, `p256`, `p384`, `rsa` verification-only by default with opt-in `rsa-signing`, `aes-gcm`, `chacha20poly1305`, `sha2`, `getrandom`).
   - Native C cryptographic backends (`openssl*`, `ring`, `aws-lc-*`, `boring*`) and native compression crates (`zstd-sys`, `libz-sys`) are forbidden in standard builds and tests.
   - Differential external interoperability tests, benchmarks against reference `rustls` (`aws_lc_rs`), and LibFuzzer harnesses live in isolated excluded workspaces (`interop/`, `benches/`, `fuzz/`).
3. **Explicit Provider Configuration (`rustls 0.23.x`)**:
   - Target `rustls 0.23.49` with `default-features = false` (TLS 1.3 and QUIC only by default).
   - Optional classical migration features (`rsa-signing` for `2048..=4096`-bit Pure-Rust RSA signing and `tls12` for safe `ECDHE` + `AEAD` TLS 1.2 fallback with mandatory RFC 7627 EMS) are disabled by default, require both Cargo feature enablement and explicit `TlsPolicy` opt-in, and remain forbidden under `PqcStrict` (and `tls12` is also forbidden under `HybridRequired` and QUIC).
   - Never mutate process-global default providers (`CryptoProvider::install_default`); provide explicit `TlsPolicy`-driven config builders (including custom `ResolvesServerCert` SNI builders wrapped in `PolicyEnforcingCertResolver`) and `PolicyKeyShareSelector`.
4. **RFC 10024 Hybrid Wire Fidelity**:
   - Hybrid TLS 1.3 key exchanges follow RFC 10024 raw concatenation (`X25519MLKEM768` = `ML-KEM-768 || X25519` [64 B], `SECP256R1MLKEM768` = `secp256r1 || ML-KEM-768` [64 B], `SECP384R1MLKEM1024` = `secp384r1 || ML-KEM-1024` [80 B]).
   - QuantAegis's generic `X-Wing` combiner is never substituted for TLS `X25519MLKEM768`.
5. **Supply-Chain & Memory-Safety Guardrails**:
   - Enforce `#![forbid(unsafe_code)]` and `clippy::{unwrap_used, expect_used, panic} = "deny"`.
   - Enforce `deny.toml` and CI `cargo tree --target all -e features` checks rejecting native C crypto backends, `sha1`, `num-bigint-dig`, `quantaegis-*/hazmat`, and `rsa/hazmat`.
