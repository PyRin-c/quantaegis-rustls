# quantaegis-rustls

[![CI](https://github.com/PyRin-c/quantaegis-rustls/actions/workflows/ci.yml/badge.svg)](https://github.com/PyRin-c/quantaegis-rustls/actions/workflows/ci.yml)
[![Crates.io](https://img.shields.io/crates/v/quantaegis-rustls.svg)](https://crates.io/crates/quantaegis-rustls)
[![Docs.rs](https://docs.rs/quantaegis-rustls/badge.svg)](https://docs.rs/quantaegis-rustls)
[![License: Apache-2.0](https://img.shields.io/badge/license-Apache--2.0-blue.svg)](LICENSE)

A **Pure-Rust**, `#![forbid(unsafe_code)]` cryptographic provider for [`rustls`](https://github.com/rustls/rustls) (`0.23.x`) centered on [QuantAegis](https://github.com/PyRin-c/quantaegis) Post-Quantum Cryptography (**ML-KEM** / **ML-DSA**), with full **TLS 1.3** and **QUIC** (RFC 9001 / RFC 9369 / Multipath) support and **zero native C cryptographic dependencies** (no OpenSSL, AWS-LC, or `ring`).

> **Pre-`1.0.0` Status (`0.1.0-alpha.2`)**
> An independent third-party cryptographic audit has **not** yet been completed, and no FIPS 140-3 CMVP validation is claimed. Review [SECURITY.md](SECURITY.md) and [docs/AUDIT_SCOPE.md](docs/AUDIT_SCOPE.md) before evaluating in sensitive environments.

---

## Highlights

- **100% Pure Safe Rust**: `#![forbid(unsafe_code)]` across the crate, with `unwrap_used`, `expect_used`, and `panic` denied by Clippy. Zero OpenSSL, AWS-LC, `ring`, `sha1`, or `hazmat` dependencies in standard builds.
- **Post-Quantum & Hybrid Key Exchange (RFC 10024 / FIPS 203)**:
  - Hybrids: `X25519MLKEM768`, `SECP256R1MLKEM768`, `SECP384R1MLKEM1024`
  - Pure PQ: `MLKEM1024`, `MLKEM768`
  - Classical: `X25519`, `SECP256R1`, `SECP384R1`
- **Post-Quantum & Public WebPKI Authentication (FIPS 204 / RFC 9881)**:
  - `ML-DSA-44`, `ML-DSA-65`, `ML-DSA-87` signing & WebPKI verification (RFC 9881 PKCS#8 v1/v2 `seed`, `expandedKey`, and `both`)
  - `Ed25519`, `ECDSA P-256`, `ECDSA P-384` signing & verification
  - **Verification-only Public WebPKI RSA by default** (`RSA-PSS` SHA-256/384/512 for TLS 1.3 `CertificateVerify`, `RSA-PKCS#1 v1.5` for X.509 chains, `2048..=8192`-bit keys; opt-in `2048..=4096`-bit Pure-Rust RSA signing and safe ECDHE+AEAD TLS 1.2 fallback with RFC 7627 EMS are available via Cargo features `rsa-signing` and `tls12` + explicit `TlsPolicy` opt-in, and remain forbidden under `PqcStrict`)
- **Explicit Fail-Closed Security Policies**:
  - `TlsPolicy::compatible()`, `TlsPolicy::hybrid_required()`, `TlsPolicy::pqc_strict()`, and `.for_quic()` opt-in
  - Disallowed algorithms are omitted from the `CryptoProvider` itself—no silent downgrades
- **QUIC Ready (RFC 9001 v1, RFC 9369 v2, Multipath QUIC)**:
  - Packet AEAD, atomic AES-ECB / `ChaCha20` (supporting wire `counter == u32::MAX`) header protection, `QUIC_INITIAL_SUITE`, and server-side in-handshake 256-bit suite enforcement
- **Verified Interoperability**:
  - Tested bidirectionally against reference `rustls` (`aws_lc_rs`), OpenSSL 3.5+/4.x, Go 1.25+ (`crypto/tls`), and real UDP `quinn` sockets

---

## Installation

Minimum Supported Rust Version (MSRV): **Rust 1.88** (Edition 2024).

```toml
[dependencies]
quantaegis-rustls = "0.1.0-alpha.2"
rustls = { version = "0.23.49", default-features = false, features = ["std"] }
```

### Optional Cargo Features

Default builds (`default = []`) are **TLS 1.3 & QUIC only** with **verification-only RSA**. Classical migration features require **two explicit gates**: enabling the Cargo feature **and** opting in on `TlsPolicy` (both remain forbidden under `TlsPolicy::pqc_strict()`):

| Feature | Default | Policy Opt-In | Scope & Guardrails |
| :--- | :--- | :--- | :--- |
| `rsa-signing` | Off | `policy.with_rsa_signing(true)` | Pure-Rust `2048..=4096`-bit RSA signing (PKCS#8/PKCS#1, `8192`-byte DER cap, OS-RNG blinding) under `CertificatePolicy::AllowClassical` only |
| `tls12` | Off | `policy.with_tls12_compatible(true)` | Safe `ECDHE` + `AEAD` TLS 1.2 fallback (`AES-256-GCM`, `ChaCha20-Poly1305`, `AES-128-GCM`) with mandatory RFC 7627 EMS under `TlsProfile::Compatible` TCP-TLS only (no CBC, SHA-1, RC4, 3DES, static RSA KX, or QUIC) |

```toml
# Optional migration features (only if serving legacy RSA certificates or TLS 1.2 clients):
quantaegis-rustls = { version = "0.1.0-alpha.2", features = ["rsa-signing", "tls12"] }
```

---

## Quick Start

### TLS 1.3 Client (Hybrid Key Exchange Required)

```rust
use std::sync::Arc;
use quantaegis_rustls::{TlsPolicy, client_config_with_roots};
use rustls::RootCertStore;

fn build_client(roots: RootCertStore) -> Result<Arc<rustls::ClientConfig>, quantaegis_rustls::Error> {
    // Requires RFC 10024 PQ/T hybrid key exchange (`X25519MLKEM768`, `SECP256R1MLKEM768`,
    // `SECP384R1MLKEM1024`) and 256-bit AEAD suites, while verifying standard WebPKI certificates.
    let config = client_config_with_roots(&TlsPolicy::hybrid_required(), roots)?;
    Ok(Arc::new(config))
}
```

### Full Post-Quantum TLS 1.3 (`PqcStrict`: ML-KEM + ML-DSA-65/87 Only)

```rust
use std::sync::Arc;
use quantaegis_rustls::{TlsPolicy, server_config_with_single_cert};
use rustls_pki_types::{CertificateDer, PrivateKeyDer};

fn build_pqc_server(
    cert_chain: Vec<CertificateDer<'static>>,
    key_der: PrivateKeyDer<'static>,
) -> Result<Arc<rustls::ServerConfig>, quantaegis_rustls::Error> {
    // Rejects all classical key exchanges, classical certificates, AES-128-GCM, 0-RTT, and ML-DSA-44.
    let config = server_config_with_single_cert(&TlsPolicy::pqc_strict(), cert_chain, key_der)?;
    Ok(Arc::new(config))
}
```

### QUIC Server & Client (`TlsPolicy::for_quic()`)

```rust
use std::sync::Arc;
use quantaegis_rustls::{TlsPolicy, quic_client_config_with_roots, quic_server_config_with_single_cert};
use rustls::RootCertStore;
use rustls_pki_types::{CertificateDer, PrivateKeyDer};

fn build_quic_configs(
    roots: RootCertStore,
    cert_chain: Vec<CertificateDer<'static>>,
    key_der: PrivateKeyDer<'static>,
) -> Result<(Arc<rustls::ClientConfig>, Arc<rustls::ServerConfig>), quantaegis_rustls::Error> {
    let policy = TlsPolicy::pqc_strict().for_quic();

    let mut client = quic_client_config_with_roots(&policy, roots)?;
    client.alpn_protocols = vec![b"h3".to_vec()];

    let mut server = quic_server_config_with_single_cert(&policy, cert_chain, key_der)?;
    server.alpn_protocols = vec![b"h3".to_vec()];

    Ok((Arc::new(client), Arc::new(server)))
}
```

### Multi-Host SNI & Live Certificate Rotation (`ResolvesServerCert`)

```rust
use std::sync::Arc;
use quantaegis_rustls::{TlsPolicy, provider_with_policy, server_config_with_cert_resolver};
use rustls::server::ResolvesServerCert;
use rustls::sign::CertifiedKey;
use rustls_pki_types::{CertificateDer, PrivateKeyDer};

fn load_certified_key(
    policy: &TlsPolicy,
    cert_chain: Vec<CertificateDer<'static>>,
    key_der: PrivateKeyDer<'static>,
) -> Result<Arc<CertifiedKey>, quantaegis_rustls::Error> {
    // Always load keys via `provider_with_policy(policy)?.key_provider` so key-loading rules
    // (such as opt-in `rsa-signing` / `tls12` schemes and `PqcStrict` checks) match the server.
    let provider = provider_with_policy(policy)?;
    let signing_key = provider.key_provider.load_private_key(key_der)?;
    Ok(Arc::new(CertifiedKey::new(cert_chain, signing_key)))
}

fn build_sni_server(
    policy: &TlsPolicy,
    resolver: Arc<dyn ResolvesServerCert>,
) -> Result<Arc<rustls::ServerConfig>, quantaegis_rustls::Error> {
    // Wraps `resolver` in `PolicyEnforcingCertResolver` automatically; do not overwrite
    // `config.cert_resolver` after building.
    let config = server_config_with_cert_resolver(policy, resolver)?;
    Ok(Arc::new(config))
}
```

### Opt-In Migration Policy (`rsa-signing` + `tls12`)

```rust
#[cfg(all(feature = "rsa-signing", feature = "tls12"))]
fn migration_policy() -> quantaegis_rustls::TlsPolicy {
    // Prefer TLS 1.3 + X25519MLKEM768 while permitting RSA server certs and safe ECDHE+AEAD
    // TLS 1.2 (with mandatory RFC 7627 EMS) for legacy clients.
    quantaegis_rustls::TlsPolicy::compatible()
        .with_rsa_signing(true)
        .with_tls12_compatible(true)
}
```

Run the self-contained loopback TCP TLS 1.3 & QUIC v1 demo:

```sh
cargo run --example pqc_tls_demo
```

---

## Security Policy Profiles

Inspect the exact effective algorithms of any policy at runtime with `quantaegis_rustls::capabilities(&policy)`:

| Profile | Key Exchange Groups | Cipher Suites (TCP-TLS) | Certificates / Auth | Resumption & 0-RTT |
| :--- | :--- | :--- | :--- | :--- |
| `TlsPolicy::compatible()` | `X25519MLKEM768`, `SECP256R1MLKEM768`, `SECP384R1MLKEM1024`, `X25519`, `SECP256R1`, `SECP384R1` | `AES-256-GCM`, `ChaCha20-Poly1305`, `AES-128-GCM` | ML-DSA-65/87/44, Ed25519, ECDSA P-256/384, WebPKI RSA verify | Resumption allowed (0-RTT disabled) |
| `TlsPolicy::hybrid_required()` | `X25519MLKEM768`, `SECP256R1MLKEM768`, `SECP384R1MLKEM1024` | `AES-256-GCM`, `ChaCha20-Poly1305` | Same as `Compatible` (configurable via `.with_certificates(...)`) | Disabled |
| `TlsPolicy::pqc_strict()` | `X25519MLKEM768`, `SECP384R1MLKEM1024`, `SECP256R1MLKEM768`, `MLKEM1024`, `MLKEM768` | `AES-256-GCM`, `ChaCha20-Poly1305` | **Category 3+ PQ only** (`ML-DSA-65`, `ML-DSA-87`) | Disabled |
| `*.for_quic()` | Same as base profile | Adds RFC 9001 §5.2 Initial `AES-128-GCM` at lowest priority; servers reject AES-128-only `ClientHello`s in-handshake | Same as base profile | Same as base profile |

---

## Supported Algorithms & Standards

| Category | Algorithms | Standards |
| :--- | :--- | :--- |
| **Key Exchange** | `X25519MLKEM768`, `SECP256R1MLKEM768`, `SECP384R1MLKEM1024`, `MLKEM1024`, `MLKEM768`, `X25519`, `SECP256R1`, `SECP384R1` | RFC 10024, NIST FIPS 203, RFC 7748, RFC 8446 §4.2.8.2 |
| **Signatures (Sign + Verify)** | `ML-DSA-44`, `ML-DSA-65`, `ML-DSA-87`, `Ed25519`, `ECDSA P-256`, `ECDSA P-384` | NIST FIPS 204, RFC 9881, RFC 8032, FIPS 186-5 |
| **RSA Signatures** | **Default (Verify Only)**: `RSA-PSS` (`SHA-256/384/512`), `RSA-PKCS#1 v1.5` (`SHA-256/384/512`, X.509 chains, `2048..=8192` bits)<br>**Opt-in (`rsa-signing`)**: Pure-Rust `2048..=4096`-bit signing with OS-RNG blinding (`RSA-PSS` for TLS 1.3; `RSA-PKCS#1 v1.5` SHA-256/384/512 only when `tls12` is also enabled) | RFC 8017, RFC 4055, RFC 8446 §4.2.3 |
| **TLS 1.3 & QUIC AEAD** | `TLS_AES_256_GCM_SHA384`, `TLS_CHACHA20_POLY1305_SHA256`, `TLS_AES_128_GCM_SHA256` | RFC 8446 / 9846, RFC 9001, RFC 9369, Multipath QUIC |
| **Opt-In Safe TLS 1.2 AEAD (`tls12`)** | `TLS_ECDHE_{ECDSA,RSA}_WITH_{AES_256_GCM_SHA384,CHACHA20_POLY1305_SHA256,AES_128_GCM_SHA256}` (RFC 7627 EMS mandatory; `Compatible` TCP-TLS only) | RFC 5246, RFC 5289, RFC 7627, RFC 7905, RFC 9325 |
| **Hash, KDF & PRF** | `SHA-256`, `SHA-384`, zeroizing `HKDF-SHA256` / `HKDF-SHA384`, and opt-in TLS 1.2 `HMAC-SHA256` / `HMAC-SHA384` PRF | FIPS 180-4, RFC 2104, RFC 5869, RFC 5246 §5 |

---

## Development, Interop & Benchmarking

The root crate has zero native C crypto dependencies. Differential external interoperability tests, Criterion benchmarks, and `cargo-fuzz` targets live in separate isolated workspaces (`interop/`, `benches/`, `fuzz/`):

```sh
# Standard Pure-Rust build, lint, tests, docs, and example
cargo fmt --all -- --check
cargo clippy --all-targets --all-features --locked -- -D warnings
cargo test --all-targets --all-features --locked
cargo doc --all-features --locked --no-deps
cargo run --example pqc_tls_demo --locked

# Isolated external interop suite (rustls aws_lc_rs, quinn, Go 1.25+, OpenSSL 3.5+)
cargo test --manifest-path interop/Cargo.toml --all-targets --locked

# Isolated Criterion benchmarks (quantaegis-rustls vs reference rustls aws_lc_rs)
cargo bench --manifest-path benches/Cargo.toml --bench tls_and_quic --locked -- --quick

# LibFuzzer continuous fuzzing (Linux/macOS with nightly + cargo-fuzz)
cargo +nightly fuzz run --fuzz-dir fuzz kx_shares
```

## Documentation & Security

- [SECURITY.md](SECURITY.md) — Maturity status, security invariants, and private vulnerability reporting
- [docs/AUDIT_SCOPE.md](docs/AUDIT_SCOPE.md) — External audit scope, RFC traceability matrix, and zeroization inventory
- [CONTRIBUTING.md](CONTRIBUTING.md) — Contributor guidelines and supply-chain verification rules
- [CHANGELOG.md](CHANGELOG.md) — Release history

## License

Licensed under the [Apache License, Version 2.0](LICENSE).
