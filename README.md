# quantaegis-rustls

[![CI](https://github.com/PyRin-c/quantaegis-rustls/actions/workflows/ci.yml/badge.svg)](https://github.com/PyRin-c/quantaegis-rustls/actions/workflows/ci.yml)
[![OpenSSF Scorecard](https://api.scorecard.dev/projects/github.com/PyRin-c/quantaegis-rustls/badge)](https://scorecard.dev/viewer/?uri=github.com/PyRin-c/quantaegis-rustls)
[![Crates.io](https://img.shields.io/crates/v/quantaegis-rustls.svg)](https://crates.io/crates/quantaegis-rustls)
[![Docs.rs](https://docs.rs/quantaegis-rustls/badge.svg)](https://docs.rs/quantaegis-rustls)
[![License: Apache-2.0](https://img.shields.io/badge/license-Apache--2.0-blue.svg)](LICENSE)

A Pure-Rust [`rustls`](https://github.com/rustls/rustls) 0.23 cryptographic provider built on [QuantAegis](https://github.com/PyRin-c/quantaegis) ML-KEM and ML-DSA. It supplies TLS 1.3 and QUIC packet protection without a native C crypto backend in the standard dependency graph.

> **0.1.0 · Pre-audit release.** An independent cryptographic audit has not been completed. No FIPS 140-3 validation is claimed. Review [security limitations](SECURITY.md) and the [audit scope](docs/AUDIT_SCOPE.md) before deployment.

[Choose a policy](#choosing-a-policy) · [Quick start](#quick-start) · [Benchmarks](docs/PERFORMANCE.md) · [API compatibility](CONTRIBUTING.md#api-compatibility) · [Release notes](CHANGELOG.md)

## Highlights

- **Dependency policy**. This crate forbids unsafe code. The standard graph excludes OpenSSL, AWS-LC, `ring`, SHA-1 and the `hazmat` features of QuantAegis and RSA. The transitive `ghash` dependency uses `polyval/hazmat`. Check your application's resolved graph if other dependencies also enable `rustls` features. The [release SBOM](docs/RELEASE_CHECKLIST.md#release-assets) covers the provider's locked dependencies.
- **Post-Quantum & Hybrid Key Exchange (RFC 10024 / FIPS 203)**:
  - Hybrids: `X25519MLKEM768`, `SECP256R1MLKEM768`, `SECP384R1MLKEM1024`
  - Pure PQ: `MLKEM1024`, `MLKEM768`
  - Classical: `X25519`, `SECP256R1`, `SECP384R1`
- **Post-Quantum & Public WebPKI Authentication (FIPS 204 / RFC 9881)**:
  - `ML-DSA-44`, `ML-DSA-65`, `ML-DSA-87` signing & WebPKI verification (RFC 9881 PKCS#8 v1/v2 `seed`, `expandedKey`, and `both`)
  - `Ed25519`, `ECDSA P-256`, `ECDSA P-384` signing & verification
  - **Verification-only Public WebPKI RSA by default** (`RSA-PSS` SHA-256/384/512 for TLS 1.3 `CertificateVerify`, `RSA-PKCS#1 v1.5` for X.509 chains, `2048..=8192`-bit keys; opt-in `2048..=4096`-bit Pure-Rust RSA signing and safe ECDHE+AEAD TLS 1.2 fallback with RFC 7627 EMS are available via Cargo features `rsa-signing` and `tls12` + explicit `TlsPolicy` opt-in, and remain forbidden under `PqcStrict`)
- **Policy controls**. Config builders apply algorithm selection, authentication and session controls. Strict [QUIC clients](#quic-server-and-client) also need to check the negotiated suite.
- **QUIC**. Packet AEAD, header protection, QUIC v1/v2 and multipath packet nonces. Bring your own transport.
- **Verified Interoperability**:
  - Tested bidirectionally against reference `rustls` (`aws_lc_rs`), OpenSSL 3.5+/4.x, Go 1.25+ (`crypto/tls`), and real UDP `quinn` sockets

---

## Installation

Minimum Supported Rust Version (MSRV): **Rust 1.88** (Edition 2024).

```toml
[dependencies]
quantaegis-rustls = "0.1.0"
rustls = { version = "0.23.49", default-features = false, features = ["std"] }
```

The `0.1.0` requirement accepts compatible `0.1.x` updates. Use `rustls` with its default features disabled as shown above.

### Optional Cargo Features

Default builds (`default = []`) are **TLS 1.3 & QUIC only** with **verification-only RSA**. Classical migration features require **two explicit gates**: enabling the Cargo feature **and** opting in on `TlsPolicy` (both remain forbidden under `TlsPolicy::pqc_strict()`):

| Feature | Default | Policy Opt-In | Scope & Guardrails |
| :--- | :--- | :--- | :--- |
| `rsa-signing` | Off | `policy.with_rsa_signing(true)` | Pure-Rust `2048..=4096`-bit RSA signing (PKCS#8/PKCS#1, `8192`-byte DER cap, OS-RNG blinding) under `CertificatePolicy::AllowClassical` only |
| `tls12` | Off | `policy.with_tls12_compatible(true)` | Safe `ECDHE` + `AEAD` TLS 1.2 fallback (`AES-256-GCM`, `ChaCha20-Poly1305`, `AES-128-GCM`) with mandatory RFC 7627 EMS under `TlsProfile::Compatible` TCP-TLS only (no CBC, SHA-1, RC4, 3DES, static RSA KX, or QUIC) |

```toml
# Replace the quantaegis-rustls line above, keeping the rustls dependency.
quantaegis-rustls = { version = "0.1.0", features = ["rsa-signing", "tls12"] }
```

---

## Choosing a policy

| Use case | Starting point | What to check |
| --- | --- | --- |
| Public HTTPS endpoints with varied TLS 1.3 support | `TlsPolicy::compatible()` (default) | Classical-only key exchange and certificates are allowed. Use this when hybrid negotiation is optional. |
| Services requiring hybrid key exchange with an existing PKI | `TlsPolicy::hybrid_required()` | Both peers must support a common hybrid group. Classical signatures are still allowed. |
| Controlled fleets with post-quantum PKI | `TlsPolicy::pqc_strict()` | Provision ML-DSA-65/87 credentials and trust roots. Both pure ML-KEM and the listed hybrid groups are permitted. |
| Legacy TCP clients | `compatible()` plus the required migration options | Enable TLS 1.2 and RSA signing independently. Neither is required for RSA certificate verification in TLS 1.3. |

Use the configuration helpers below. If you assemble a raw provider, follow the additional steps documented on [`provider_with_policy`](https://docs.rs/quantaegis-rustls/0.1.0/quantaegis_rustls/provider/fn.provider_with_policy.html). Inspect `capabilities(&policy)?` for the permitted algorithms. A connection's negotiated algorithms depend on both peers.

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

### TLS 1.3 server with post-quantum authentication (`PqcStrict`)

```rust
use std::sync::Arc;
use quantaegis_rustls::{TlsPolicy, server_config_with_single_cert};
use rustls::pki_types::{CertificateDer, PrivateKeyDer};

fn build_pqc_server(
    cert_chain: Vec<CertificateDer<'static>>,
    key_der: PrivateKeyDer<'static>,
) -> Result<Arc<rustls::ServerConfig>, quantaegis_rustls::Error> {
    // Rejects classical-only key exchanges, classical certificates, AES-128-GCM, 0-RTT, and ML-DSA-44.
    let config = server_config_with_single_cert(&TlsPolicy::pqc_strict(), cert_chain, key_der)?;
    Ok(Arc::new(config))
}
```

### QUIC server and client

Call `.for_quic()` after setting the cipher policy. QUIC Initial packets use AES-128-GCM. With the standard `HybridRequired` and `PqcStrict` profiles the server requires a 256-bit offer. **On the client, verify the negotiated suite after the handshake and before using 1-RTT application data.** Close the connection on failure. `Compatible` permits AES-128-GCM for 1-RTT too.

```rust
use std::sync::Arc;
use quantaegis_rustls::{
    TlsPolicy, quic_client_config_with_roots, quic_server_config_with_single_cert,
    verify_quic_connection_policy,
};
use rustls::RootCertStore;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};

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

// Call from the handshake-completion handler for the policy used above.
fn check_before_application_data(
    conn: &rustls::quic::Connection,
) -> Result<(), quantaegis_rustls::Error> {
    verify_quic_connection_policy(&TlsPolicy::pqc_strict().for_quic(), conn)
}
```

See the [end-to-end example](examples/pqc_tls_demo.rs) for the handshake loop. With mutual TLS, wait for the server to finish client authentication even if 1-RTT keys are already available.

**`quinn 0.11` limitation.** Its standard client wrapper does not expose the negotiated suite. For strict 256-bit enforcement use a transport that exposes the rustls connection or the negotiated suite and run the check there. See [SECURITY.md](SECURITY.md) for the native Retry backend caveat.

### Multi-Host SNI & Live Certificate Rotation (`ResolvesServerCert`)

```rust
use std::sync::Arc;
use quantaegis_rustls::{TlsPolicy, provider_with_policy, server_config_with_cert_resolver};
use rustls::server::ResolvesServerCert;
use rustls::sign::CertifiedKey;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};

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

Use the optional dependency declaration above for this example. Both features must be enabled on `quantaegis-rustls`.

```rust
fn migration_policy() -> quantaegis_rustls::TlsPolicy {
    // Prefer TLS 1.3 + X25519MLKEM768 while permitting RSA server certs and safe ECDHE+AEAD
    // TLS 1.2 (with mandatory RFC 7627 EMS) for legacy clients.
    quantaegis_rustls::TlsPolicy::compatible()
        .with_rsa_signing(true)
        .with_tls12_compatible(true)
}

fn main() -> Result<(), quantaegis_rustls::Error> {
    migration_policy().validate()
}
```

From the repository root, run the loopback TCP TLS 1.3 and in-memory QUIC v1 demo.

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
| `*.for_quic()` | Same as base profile | Initial packets use AES-128-GCM. For 1-RTT, `Compatible` allows AES-128. The strict presets require a 256-bit offer at the server and a post-handshake client check. | Same as base profile | Same as base profile |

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
cargo test --doc --all-features --locked
python3 scripts/check_readme.py
cargo doc --all-features --locked --no-deps
cargo run --example pqc_tls_demo --locked

# Isolated external interop suite (rustls aws_lc_rs, quinn, Go 1.25+, OpenSSL 3.5+)
cargo test --manifest-path interop/Cargo.toml --all-targets --locked

# Isolated Criterion benchmarks (quantaegis-rustls vs reference rustls aws_lc_rs)
cargo bench --manifest-path benches/Cargo.toml --bench tls_and_quic --locked -- --quick

# LibFuzzer continuous fuzzing (Linux/macOS with nightly + cargo-fuzz)
cargo +nightly fuzz run --fuzz-dir fuzz kx_shares
```

The socket tests run locally. They cover HTTP/1.1 over mutually authenticated TLS with Go,
including connection reuse and a 65,537-byte body, and multiple QUIC streams over IPv4 and
IPv6 loopback. They require both loopback address families. CI runs these tests on Linux
and Windows, compares [six benchmarks](docs/PERFORMANCE.md) against the RC, and replays
saved inputs in the [daily security workflow](.github/workflows/security.yml).

## Documentation & Security

- [Report a non-security bug or request a feature](https://github.com/PyRin-c/quantaegis-rustls/issues/new/choose). [Report suspected vulnerabilities privately](SECURITY.md#reporting-a-vulnerability).
- [Verify release artifacts](SECURITY.md#verifying-release-artifacts) with the GitHub CLI
- [SECURITY.md](SECURITY.md) — Maturity status, security invariants, and private vulnerability reporting
- [docs/AUDIT_SCOPE.md](docs/AUDIT_SCOPE.md) — External audit scope, RFC traceability matrix, and zeroization inventory
- [CONTRIBUTING.md](CONTRIBUTING.md) — Contributor guidelines and supply-chain verification rules
- [CHANGELOG.md](CHANGELOG.md) — Release history

## License

Licensed under the [Apache License, Version 2.0](LICENSE).
