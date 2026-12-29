# Changelog

All notable changes to `quantaegis-rustls` are documented in this file.

> **Maturity Notice**: `quantaegis-rustls` is pre-`1.0.0` (`0.1.0`). An independent
> third-party cryptographic audit has **not** yet been completed, and no FIPS 140-3 CMVP
> certification is claimed.

## [0.1.0]

This is the first non-prerelease of `quantaegis-rustls`. The provider implementation, public
API, default features and Rust 1.88 minimum are unchanged from `0.1.0-rc.1`.

### Upgrading from the RC

Replace the exact prerelease pin with `quantaegis-rustls = "0.1.0"` and refresh the
application lockfile. This accepts compatible `0.1.x` updates. Keep the existing `rustls`
0.23 dependency with default features disabled and `std` enabled. No code changes are required.

The default `Compatible` policy permits classical negotiation. Choose `HybridRequired`
to require hybrid key exchange. `PqcStrict` requires post-quantum authentication as well
as post-quantum or hybrid key exchange. RSA signing and TLS 1.2 still require explicit opt-in.

### Verification and releases

- Run the four existing fuzz targets daily and replay saved inputs before each run.
- Compare six Criterion measurements against the RC in both execution orders on one runner.
- Exercise mutually authenticated HTTPS with Go across two requests on one connection and multiple QUIC streams over IPv4 and IPv6 with quinn.
- Check the packaged crate against the crates.io checksum and verify the signed provenance of the crate and CycloneDX inventory before attaching them to the GitHub Release. See [verification instructions](https://github.com/PyRin-c/quantaegis-rustls/blob/v0.1.0/SECURITY.md#verifying-release-artifacts).

### Limitations

The project remains at Stage 3 (pre-audit). No independent cryptographic audit has been
completed and no FIPS 140-3 validation is claimed. Review the [audit scope](https://github.com/PyRin-c/quantaegis-rustls/blob/v0.1.0/docs/AUDIT_SCOPE.md)
before deployment.

## [0.1.0-rc.1] - Release candidate

This is the first candidate for `0.1.0`. It preserves the provider implementation, public API,
default features and Rust 1.88 minimum from `0.1.0-alpha.3`. Independent cryptographic audit
is pending. No FIPS 140-3 validation is claimed.

### Upgrading from alpha

- Pin `quantaegis-rustls = "=0.1.0-rc.1"` and keep `rustls` on `0.23.49` or a compatible version with default features disabled and `std` enabled. Refresh the application's lockfile.
- From `alpha.3`, no API migration is required. Consumers of earlier alphas can now use custom certificate resolvers and the optional `rsa-signing` and `tls12` features. Both options require explicit policy activation.
- The default `Compatible` policy allows classical key exchange and certificates. Choose `HybridRequired` for hybrid key exchange or `PqcStrict` for ML-DSA-65/87 authentication with post-quantum or hybrid key exchange.

### Changes since alpha.3

- Corrected the installation examples, documented policy selection, and added downstream README tests and full-feature documentation on docs.rs.
- Added API compatibility checks, replayable QUIC test inputs, fresh packet keys in tests and benchmarks, and CodeQL for Rust, Actions and the Go peer.
- Published [benchmark methodology and measurements](https://github.com/PyRin-c/quantaegis-rustls/blob/v0.1.0-rc.1/docs/PERFORMANCE.md) and added a CycloneDX 1.6 inventory to the GitHub Release workflow.

### Known limitations

- Strict QUIC clients must call `verify_quic_connection_policy` after handshake completion and before application data. The stock `quinn 0.11` client wrapper does not expose the negotiated suite.
- A PKCS#8 v1 ML-DSA expanded key without an embedded public key can defer certificate/key mismatch detection to the handshake. Prefer a seed, both representations or a v2 key with a public key.
- Review the [security policy](https://github.com/PyRin-c/quantaegis-rustls/blob/v0.1.0-rc.1/SECURITY.md) before evaluation. Report security concerns privately.

## [0.1.0-alpha.3] - 2026-12-28

### Changed
- Upgraded QuantAegis Layer 1 PQC dependencies (`quantaegis-core`, `quantaegis-ml-dsa`, `quantaegis-ml-kem`, and transitive `quantaegis-sha3`) from `0.3.0` to `0.3.1`, picking up reduced buffer copies/allocations/stack usage and zeroized FIPS hash/SHAKE intermediate hardening.

## [0.1.0-alpha.2] - 2026-12-26

### Added
- **Multi-Host SNI & Dynamic Certificate Rotation Builders**:
  - Added `server_config_with_cert_resolver`, `server_config_with_cert_resolver_and_client_auth`, `quic_server_config_with_cert_resolver`, and `quic_server_config_with_cert_resolver_and_client_auth`.
  - Replaced `Require256BitOfferCertResolver` with `PolicyEnforcingCertResolver`, enforcing Category 3+ ML-DSA server keys under `PqcStrict`, RSA signing gating, and in-handshake QUIC 256-bit suite offers even for custom `ResolvesServerCert` implementations.
- **Opt-In Classical Migration Features (Disabled by Default)**:
  - `rsa-signing` Cargo feature + `TlsPolicy::with_rsa_signing(true)`: Pure-Rust `2048..=4096`-bit RSA private-key signing (`QuantAegisRsaKeyProvider`, `QuantAegisRsaTls12KeyProvider`) with OS-RNG blinding and an `8192`-byte pre-parse DER cap, strictly restricted to `CertificatePolicy::AllowClassical` (forbidden under `PqcStrict`).
  - `tls12` Cargo feature + `TlsPolicy::with_tls12_compatible(true)`: Safe Pure-Rust TLS 1.2 fallback (`ECDHE` + `AEAD` only — `AES-256-GCM`, `ChaCha20-Poly1305`, `AES-128-GCM` with `ECDSA`/`Ed25519`/`RSA` authentication, zeroizing `HMAC-SHA256`/`HMAC-SHA384` PRF, and mandatory RFC 7627 Extended Master Secret; forbids CBC, RC4, 3DES, SHA-1, and static RSA key exchange), strictly restricted to `TlsProfile::Compatible` TCP-TLS (forbidden under `HybridRequired`, `PqcStrict`, and QUIC).
- **Zero-Allocation Thread-Local ML-DSA Signing Workspace**:
  - Reuses a per-thread `ZeroizeOnDrop`-guarded workspace (`MLDSA_SIGN_WORKSPACE`) across ML-DSA-44/65/87 handshakes with an automatic zeroized fallback for re-entrant calls.
- **Transport & Error Consistency**:
  - Added `TlsPolicy::is_quic()` and unified `.for_quic()` validation so TCP-TLS builders consistently reject all QUIC-marked policies (including `TlsPolicy::compatible().for_quic()`) and catch builder-order divergence (`for_quic().with_cipher_suites(Require256Bit)`).
  - Implemented `std::error::Error::source()` on `Error` to expose the inner `rustls::Error` for `Error::TlsConfig`, preserved specific `WebPkiClientVerifier` builder errors, and marked `Capabilities` `#[non_exhaustive]`.

### Changed
- Expanded CI (`ci.yml`) and `deny.toml` supply-chain gates to test all feature combinations (`default`, `rsa-signing`, `tls12`, `--all-features`), verify MSRV `1.88.0` with `--all-features`, and ban `boring`, `boring-sys`, `zstd-sys`, and `libz-sys`.
- Expanded integration and unit tests with real ECDSA P-256 / P-384 TLS 1.2 handshakes, real ML-DSA-44 `PolicyEnforcingCertResolver` rejection/acceptance tests, ML-DSA signature verification, and thread-local workspace reuse/zeroization/re-entrancy checks.
- Updated `README.md`, `SECURITY.md`, `docs/AUDIT_SCOPE.md`, `CONTRIBUTING.md`, `AGENTS.md`, and ADR 0001 to reflect optional migration features, `PolicyEnforcingCertResolver`, custom resolver key-loading guidance, and complete zeroization/traceability inventories.

## [0.1.0-alpha.1] - 2026-12-26

### Changed
- Polished public-facing documentation (`README.md`, `SECURITY.md`, `CONTRIBUTING.md`, `CHANGELOG.md`, `src/lib.rs`, `docs/AUDIT_SCOPE.md`, `docs/adr/0001-architecture-and-provider-strategy.md`) with installation instructions, Quick Start TLS 1.3 & QUIC examples, policy/algorithm tables, and crates.io/docs.rs badges, removing internal planning terminology.
- Hardened `.github/workflows/release.yml` for idempotent crates.io OIDC Trusted Publishing and automatic GitHub Prerelease creation.

## [0.1.0-alpha.0] - 2026-12-26

Initial pre-`1.0.0` alpha preview of `quantaegis-rustls`.

### Added
- **Standalone Pure-Rust `rustls` (`0.23.49`) Provider**:
  - `#![forbid(unsafe_code)]`, `clippy::{unwrap_used, expect_used, panic} = "deny"`, MSRV `1.88`, Edition `2024`.
  - Zero native C cryptographic backends (`openssl*`, `ring`, `aws-lc-*`), zero `sha1`, and zero `hazmat` features in standard builds, enforced via `deny.toml` and CI.
  - Explicit `TlsPolicy` profiles (`Compatible`, `HybridRequired`, `PqcStrict`, and `.for_quic()`) with fail-closed validation, `PolicyKeyShareSelector`, and secret-free `Capabilities` inspection.
  - `OsSecureRandom` bridging `getrandom` to `rustls::crypto::SecureRandom`, `quantaegis_core::CryptoRng`, and `rand_core::TryCryptoRng`.
- **Key Exchange (RFC 10024 / FIPS 203 / RFC 7748 / RFC 8446)**:
  - Post-quantum/classical hybrids: `X25519MLKEM768` (`ML-KEM-768 || X25519`), `SECP256R1MLKEM768` (`secp256r1 || ML-KEM-768`), and `SECP384R1MLKEM1024` (`secp384r1 || ML-KEM-1024`).
  - Pure post-quantum `MLKEM1024` / `MLKEM768` and classical `X25519` / `SECP256R1` / `SECP384R1` with FIPS 203 encapsulation-key validation, preserved ML-KEM implicit rejection, RFC 7748 non-contributory rejection, strict uncompressed SEC1 point validation, and zeroized ECDH intermediates.
- **TLS 1.3 & QUIC Symmetric Cryptography (RFC 8446 / 9846 / 9001 / 9369)**:
  - `TLS_AES_256_GCM_SHA384`, `TLS_CHACHA20_POLY1305_SHA256`, and `TLS_AES_128_GCM_SHA256` with zeroized static IVs and per-record/per-packet nonces.
  - Direct RFC 2104/5869 zeroizing HKDF over `sha2`.
  - QUIC v1/v2 & Multipath QUIC packet AEAD (`QUIC_AES_256_GCM`, `QUIC_CHACHA20_POLY1305`, `QUIC_AES_128_GCM`, `QUIC_INITIAL_SUITE`), atomic AES-ECB / `ChaChaCore` (`u32::MAX` counter-safe) header protection, server-side 256-bit offer enforcement, and `verify_quic_connection_policy`.
- **Post-Quantum & Public WebPKI Authentication (FIPS 204 / RFC 9881 / RFC 8017)**:
  - `ML-DSA-44`, `ML-DSA-65`, and `ML-DSA-87` signing and WebPKI verification (`PqcOnlyKeyProvider`, `PQC_ONLY_SUPPORTED_ALGORITHMS`), with RFC 9881 PKCS#8 v1/v2 (`seed`, `expandedKey`, `both`) decoding and v2 pairwise consistency checks.
  - Classical `Ed25519`, `ECDSA P-256`, and `ECDSA P-384` signing and verification (strict RFC 8032 canonical public keys and RFC 5480 §2.2 SEC1 validation).
  - Verification-only Public WebPKI `RSA-PSS` (`SHA-256/384/512`, exact salt length) and X.509 `RSA-PKCS#1 v1.5` (`2048..=8192` bits) via Pure-Rust `rsa 0.10.0` under `CertificatePolicy::AllowClassical` only; RSA private-key loading/signing is forbidden.
  - Full TLS 1.3 and QUIC mTLS builders (`*_with_roots_and_client_auth`, `*_with_client_auth`).
- **Verification, Fuzzing, Benchmarks & Examples**:
  - Runnable TCP TLS 1.3 & QUIC v1 example CLI (`examples/pqc_tls_demo.rs`).
  - Deterministic cross-platform fuzz smoke tests (`tests/fuzz_smoke.rs`) and 4 isolated `cargo-fuzz` targets (`fuzz/`).
  - Isolated Criterion benchmark suite (`benches/`) and external interoperability suite (`interop/`) verified against reference `rustls` (`aws_lc_rs`), OpenSSL 3.5+/4.x, Go 1.25+, and real UDP `quinn`.
  - Pre-audit traceability documentation (`docs/AUDIT_SCOPE.md`, `docs/RELEASE_CHECKLIST.md`) and GitHub Actions CI / scheduled security fuzzing / OIDC release workflows.
