# External Cryptographic Audit Scope & Traceability Matrix (`Stage 3: pre-audit`)

> **Status**: Prepared for independent third-party cryptographic audit. **External audit has NOT
> been completed**, and **no FIPS 140-3 CMVP validation is claimed**.

## 1. Crate & Architecture Summary

- **Crate**: `quantaegis-rustls` (`v0.1.0`, Edition `2024`, MSRV `1.88`, Apache-2.0, pre-audit release)
- **Architecture**: Standalone Pure-Rust `rustls 0.23.49` `CryptoProvider` built on QuantAegis Layer 1 PQC primitives and Pure-Rust dependencies; zero resolved native C crypto or compression crates (`openssl*`, `aws-lc-*`, `ring`, `boring*`, `zstd-sys`, `libz-sys`, `sha1`, `num-bigint-dig`) across all targets (`cargo tree --locked --all-features --target all -e features`; note that `Cargo.lock` retains an inactive optional metadata entry for `ring` under `rustls-webpki` when `default-features = false`); `#![forbid(unsafe_code)]`; `clippy::{unwrap_used, expect_used, panic} = "deny"`.
- **Dependency inventory**. The [release SBOM](RELEASE_CHECKLIST.md#release-assets) describes active normal and build dependencies. CI prohibits `quantaegis-*/hazmat` and `rsa/hazmat`. The locked `ghash` dependency enables `polyval/hazmat`.
- **Feature Matrix**:
  - `default = []`: TLS 1.3 & QUIC only, RSA verification-only.
  - `rsa-signing` (opt-in + `TlsPolicy::with_rsa_signing(true)`): Pure-Rust `2048..=4096`-bit RSA signing under `CertificatePolicy::AllowClassical` only.
  - `tls12` (opt-in + `TlsPolicy::with_tls12_compatible(true)`): Safe `ECDHE` + `AEAD` TLS 1.2 fallback with mandatory RFC 7627 EMS under `TlsProfile::Compatible` TCP-TLS only.
- **Isolated Excluded Workspaces** (never linked into standard builds):
  - `interop/` — Bidirectional interop tests against `rustls (aws_lc_rs)`, OpenSSL 3.5+/4.x, Go 1.25+, and `quinn`. Socket tests include HTTPS connection reuse with client certificates and multiple QUIC streams on IPv4 and IPv6 loopback.
  - `benches/` — Criterion benchmarks against `rustls (aws_lc_rs)` and [regression checks](PERFORMANCE.md) against the published RC.
  - `fuzz/` — `cargo-fuzz` / `libfuzzer-sys` harnesses.

## 2. Standards-to-Code Traceability Matrix

| Standard / RFC | Feature / Algorithm | Source Module(s) | Verification Tests |
| :--- | :--- | :--- | :--- |
| **NIST FIPS 203** | ML-KEM-768 / ML-KEM-1024 keygen, encaps, decaps, §7.2 ek validation, implicit rejection | `src/kx/mlkem.rs` | `tests/kx_rfc10024.rs`, `tests/fuzz_smoke.rs` |
| **RFC 10024** | `X25519MLKEM768` (`PQ \|\| Cl`, 64 B), `SECP256R1MLKEM768` (`Cl \|\| PQ`, 64 B), `SECP384R1MLKEM1024` (`Cl \|\| PQ`, 80 B) | `src/kx/mod.rs`, `src/kx/hybrid.rs` | `tests/kx_rfc10024.rs`, `interop/tests/{rustls_aws_lc_rs,openssl_tls,go_tls}_interop.rs` |
| **RFC 7748 / RFC 8446 §4.2.8.2** | `X25519` (all-zero/low-order rejection), `SECP256R1` / `SECP384R1` (uncompressed `0x04` SEC1 only, pre-keygen validation) | `src/kx/x25519.rs`, `src/kx/ecdh.rs` | `tests/kx_rfc10024.rs`, `tests/fuzz_smoke.rs` |
| **NIST FIPS 204 / draft-ietf-tls-mldsa** | `ML-DSA-44` / `ML-DSA-65` / `ML-DSA-87` signing & WebPKI verification | `src/signature/mldsa.rs` | `tests/mldsa_pqc_strict_and_mtls.rs`, `interop/tests/mldsa_external_interop.rs` |
| **RFC 9881 / RFC 5958 §2** | ML-DSA PKCS#8 v1/v2 private key decoding (`seed`, `expandedKey`, `both`, v2 pairwise consistency, `[0] Attributes` DER check) | `src/key_provider/rfc9881.rs` | `tests/mldsa_pqc_strict_and_mtls.rs`, `tests/fuzz_smoke.rs` |
| **RFC 8032 / FIPS 186-5** | Classical `Ed25519` (canonical PK + `verify_strict`) & `ECDSA P-256 / P-384` (hedged OS-CSPRNG signing) | `src/signature/classical.rs`, `src/key_provider.rs` | `tests/tls13_handshake.rs`, `tests/fuzz_smoke.rs` |
| **RFC 8017 / RFC 4055 / RFC 8446 §4.2.3** | Default verification-only Public WebPKI `RSA-PSS` (`SHA-256/384/512`, exact salt len) & X.509 `RSA-PKCS#1 v1.5` (`2048..=8192`-bit keys); opt-in `rsa-signing` Pure-Rust `2048..=4096`-bit signing (`8192`-byte DER cap, OS-RNG blinding, `AllowClassical` only) | `src/signature/rsa.rs`, `src/signature/mod.rs`, `src/key_provider.rs` | `tests/rsa_webpki_verify.rs`, `tests/cert_resolver_rsa_tls12.rs`, `interop/tests/{rustls_aws_lc_rs,openssl_tls}_interop.rs` |
| **FIPS 180-4 / RFC 2104 / RFC 5869** | SHA-256 / SHA-384, direct zeroizing HKDF-Extract/Expand, and opt-in TLS 1.2 `HMAC-SHA256` / `HMAC-SHA384` PRF | `src/hash.rs`, `src/hkdf.rs` | `src/hash.rs` & `src/hkdf.rs` unit tests, `tests/cert_resolver_rsa_tls12.rs` |
| **RFC 8446 / RFC 9846** | TLS 1.3 `AES-256-GCM-SHA384`, `ChaCha20-Poly1305-SHA256`, `AES-128-GCM-SHA256` + zeroized per-record nonces | `src/aead.rs` | `tests/tls13_handshake.rs`, `interop/tests/rustls_aws_lc_rs_interop.rs` |
| **RFC 5246 / RFC 5289 / RFC 7627 / RFC 7905 / RFC 9325** | Opt-in (`tls12`) safe TLS 1.2 `ECDHE` + `AEAD` cipher suites (`AES-256-GCM`, `ChaCha20-Poly1305`, `AES-128-GCM` with `ECDSA`/`Ed25519`/`RSA`), mandatory Extended Master Secret (`require_ems = true`), zero CBC/RC4/3DES/SHA-1/static RSA KX | `src/tls12.rs`, `src/hkdf.rs`, `src/provider.rs` | `tests/cert_resolver_rsa_tls12.rs` (Ed25519, ECDSA P-256/P-384, RSA, tamper rejection, policy boundaries) |
| **RFC 9001 / RFC 9369 / Multipath QUIC** | QUIC v1/v2 packet AEAD, `*_for_path` nonces, RFC 9001 AEAD limits, atomic AES/ChaCha20 (`u32::MAX` counter) header protection, `QUIC_INITIAL_SUITE` | `src/quic.rs`, `src/provider.rs` | `src/quic.rs` unit tests, `tests/quic_rfc9001.rs`, `interop/tests/{quic_aws_lc_rs,quinn_real_socket}_interop.rs` |
| **Policy / Fail-Closed Enforcement** | `TlsPolicy` (`Compatible`, `HybridRequired`, `PqcStrict`, `.for_quic()`, `.is_quic()`, opt-in `.with_rsa_signing()` / `.with_tls12_compatible()`), `PolicyKeyShareSelector`, `PolicyEnforcingCertResolver`, `*_with_cert_resolver*` SNI builders, `verify_quic_connection_policy` | `src/policy.rs`, `src/provider.rs` | `tests/tls13_handshake.rs`, `tests/mldsa_pqc_strict_and_mtls.rs`, `tests/quic_rfc9001.rs`, `tests/cert_resolver_rsa_tls12.rs` |

## 3. Secret Lifecycle & Zeroization Inventory

| Secret Material | Container / Mechanism | Wipe Guarantee |
| :--- | :--- | :--- |
| ML-KEM decapsulation keys & shared secrets | `quantaegis_ml_kem` / `SecretBytes` | Zeroized on drop |
| X25519 ephemeral scalars & one-shot RNG seed | `x25519_dalek::EphemeralSecret` (`zeroize`), `SecretBytes<32>` | Zeroized on drop + per-byte consume wipe |
| P-256 / P-384 ephemeral scalars & ECDH intermediates | `Zeroizing<NonZeroScalar>`, explicit `.zeroize()` on `ProjectivePoint`, `AffinePoint`, `FieldBytes` | Zeroized on all exit paths |
| HKDF PRK, `ipad`/`opad` key blocks, output buffers, opt-in TLS 1.2 PRF HMAC keys (`HmacSha256Key`, `HmacSha384Key`) | `SecretBytes`, `Zeroizing<Vec<u8>>`, `sha2` (`zeroize`) | Zeroized on drop |
| TLS 1.3, QUIC & opt-in TLS 1.2 AEAD keys, static IVs, GCM salts, per-record/packet nonces | `aes-gcm` / `chacha20poly1305` (`zeroize`), `SecretBytes<12>`, `SecretBytes<4>` | Zeroized on drop |
| QUIC header protection keys, `ChaChaCore` state, keystream blocks & 5-byte masks | `aes` / `chacha20` (`zeroize`), `SecretBytes<32>`, `SecretBytes<5>`, explicit `.zeroize()` on 16/64 B blocks | Zeroized on drop |
| ML-DSA / Ed25519 / ECDSA / opt-in RSA (`rsa::PrivateKey`) signing keys & PKCS#8 parse intermediates | `Arc<SigningKey>`, `SecretBytes`, `zeroize` on crate types | Zeroized on drop |
| ML-DSA thread-local signing scratchpad (`MLDSA_SIGN_WORKSPACE`) & re-entrant fallback | `thread_local! RefCell<Vec<u32>>` / fallback `Vec<u32>` wrapped in `ZeroizeOnDrop` guard | Zeroized on every exit path (normal & error) |

## 4. Internal Adversarial Review History

| Scope | Verdict | Findings Resolved | Fix Commit |
| :--- | :--- | :--- | :--- |
| Foundation & RFC 10024 Key Exchange | CONDITIONAL GO | 0 C / 0 H / 3 M / 5 L | `3afe90e` |
| TLS 1.3 Provider, ML-DSA, RFC 9881, `PqcStrict` | CONDITIONAL GO | 0 C / 2 H / 3 M / 5 L | `e0f9d54` |
| QUIC (RFC 9001 / RFC 9369 / Multipath) | CONDITIONAL GO | 0 C / 2 H / 3 M / 2 L | `c33776d` |
| Fuzzing, Benchmarks, ECDH Hybrids, `quinn`, RSA Evaluation | CONDITIONAL GO | 0 C / 1 H / 4 M / 4 L | `9e6a1e0` |
| Pre-Public Self-Audit (RSA, ECDSA, Provider Policy, CI) | CONDITIONAL READY | 0 C / 0 H / 5 M / 6 L | `38733f6` |

## 5. Known Limitations & Explicit Non-Goals for Auditors

1. **TLS 1.3 only by default (strictly opt-in safe TLS 1.2)**: Default builds (`default = []`) compile without TLS 1.2. The optional `tls12` Cargo feature requires explicit `TlsPolicy::compatible().with_tls12_compatible(true)` activation, mandates RFC 7627 Extended Master Secret (`require_ems = true`), restricts suites to `ECDHE` + `AEAD` (no CBC, RC4, 3DES, SHA-1, or static RSA KX), and is rejected under `HybridRequired`, `PqcStrict`, and QUIC.
2. **Verification-only RSA by default (strictly opt-in migration signing)**: Default builds and `QuantAegisKeyProvider` / `PqcOnlyKeyProvider` refuse RSA private keys. Enabling Cargo feature `rsa-signing` + `TlsPolicy::with_rsa_signing(true)` activates Pure-Rust `2048..=4096`-bit RSA signing (`8192`-byte DER pre-parse cap, OS-RNG blinding, `RSA-PSS` for TLS 1.3, `RSA-PKCS#1 v1.5` SHA-256/384/512 only when `tls12` is also active) under `CertificatePolicy::AllowClassical` only (forbidden under `PqcStrict`).
3. **Custom `ResolvesServerCert` trust boundary**: Callers using `server_config_with_cert_resolver*` or `quic_server_config_with_cert_resolver*` own SNI lookup, certificate/key lifecycle, and loading private keys via `provider_with_policy(&policy)?.key_provider`. `PolicyEnforcingCertResolver` enforces Category 3+ ML-DSA under `PqcStrict`, RSA signing gating, and QUIC 256-bit offers fail-closed provided `config.cert_resolver` is not overwritten after construction.
4. **RFC 9881 PKCS#8 v1 `expandedKey`-only ML-DSA keys**: Keys encoded as PKCS#8 v1 (`version = 0`) `expandedKey` without an embedded `[1] publicKey` return `SigningKey::public_key() == None` (deferring certificate/key mismatch checks until live handshakes). Prefer `seed`, `both`, or PKCS#8 v2 for load-time SPKI mismatch and pairwise consistency validation.
5. **0-RTT & unverified resumption**: Disabled by default under `HybridRequired` and `PqcStrict` (`max_early_data_size = 0`, `send_half_rtt_data = false`, `DisabledTicketer`, `Resumption::disabled()`).
6. **`quinn 0.11` client caveat**: `quinn 0.11` hides `rustls::quic::Connection::negotiated_cipher_suite()` from `HandshakeData` and requires a native backend feature for RFC 9001 §5.8 Retry tag verification; see `SECURITY.md` and `src/provider.rs`.
7. **No FIPS 140-3 CMVP claim**: `fips()` returns `false` on all algorithms.
8. **Constant-time verification**: Relies on upstream implementations (`quantaegis-*`, `x25519-dalek`, `ed25519-dalek`, `p256`, `p384`, `aes-gcm`, `chacha20poly1305`) plus OS-RNG blinding on opt-in `rsa` signing and compiler-level hygiene; formal hardware-level `dudect`/`ctgrind` timing campaigns remain part of the Stage 3 → Stage 4 audit phase.
