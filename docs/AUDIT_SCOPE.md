# External Cryptographic Audit Scope & Traceability Matrix (`Stage 3: pre-audit`)

> **Status**: Prepared for independent third-party cryptographic audit. **External audit has NOT
> been completed**, and **no FIPS 140-3 CMVP validation is claimed**.

## 1. Crate & Architecture Summary

- **Crate**: `quantaegis-rustls` (`v0.1.0-alpha.1`, Edition `2024`, MSRV `1.88`, Apache-2.0, pre-1.0 alpha preview)
- **Architecture**: Standalone Pure-Rust `rustls 0.23.49` `CryptoProvider` built on QuantAegis Layer 1 PQC primitives + audited Pure-Rust dependencies; zero OpenSSL / AWS-LC / `ring` / `sha1` linkage; `#![forbid(unsafe_code)]`; `clippy::{unwrap_used, expect_used, panic} = "deny"`.
- **Isolated Excluded Workspaces** (never linked into standard builds):
  - `interop/` — Bidirectional interop tests against `rustls (aws_lc_rs)`, OpenSSL 3.5+/4.x, Go 1.25+, and `quinn`.
  - `benches/` — Apples-to-apples Criterion benchmarks against `rustls (aws_lc_rs)`.
  - `fuzz/` — `cargo-fuzz` / `libfuzzer-sys` harnesses.

## 2. Standards-to-Code Traceability Matrix

| Standard / RFC | Feature / Algorithm | Source Module(s) | Verification Tests |
| :--- | :--- | :--- | :--- |
| **NIST FIPS 203** | ML-KEM-768 / ML-KEM-1024 keygen, encaps, decaps, §7.2 ek validation, implicit rejection | `src/kx/mlkem.rs` | `tests/kx_rfc10024.rs`, `tests/fuzz_smoke.rs` |
| **RFC 10024** | `X25519MLKEM768` (`PQ \|\| Cl`, 64 B), `SECP256R1MLKEM768` (`Cl \|\| PQ`, 64 B), `SECP384R1MLKEM1024` (`Cl \|\| PQ`, 80 B) | `src/kx/mod.rs`, `src/kx/hybrid.rs` | `tests/kx_rfc10024.rs`, `interop/tests/{rustls_aws_lc_rs,openssl_tls,go_tls}_interop.rs` |
| **RFC 7748 / RFC 8446 §4.2.8.2** | `X25519` (all-zero/low-order rejection), `SECP256R1` / `SECP384R1` (uncompressed `0x04` SEC1 only, pre-keygen validation) | `src/kx/x25519.rs`, `src/kx/ecdh.rs` | `tests/kx_rfc10024.rs`, `tests/fuzz_smoke.rs` |
| **NIST FIPS 204 / draft-ietf-tls-mldsa** | `ML-DSA-44` / `ML-DSA-65` / `ML-DSA-87` signing & WebPKI verification | `src/signature/mldsa.rs` | `tests/mldsa_pqc_strict_and_mtls.rs`, `interop/tests/mldsa_external_interop.rs` |
| **RFC 9881 / RFC 5958 §2** | ML-DSA PKCS#8 v1/v2 private key decoding (`seed`, `expandedKey`, `both`, v2 pairwise consistency, `[0] Attributes` DER check) | `src/key_provider/rfc9881.rs` | `tests/mldsa_pqc_strict_and_mtls.rs`, `tests/fuzz_smoke.rs` |
| **RFC 8032 / FIPS 186-5** | Classical `Ed25519` (canonical PK + `verify_strict`) & `ECDSA P-256 / P-384` (hedged OS-CSPRNG signing) | `src/signature/classical.rs`, `src/key_provider/mod.rs` | `tests/tls13_handshake.rs`, `tests/fuzz_smoke.rs` |
| **RFC 8017 / RFC 4055 / RFC 8446 §4.2.3** | Verification-only Public WebPKI `RSA-PSS` (`SHA-256/384/512`, exact salt len) & X.509 `RSA-PKCS#1 v1.5` (`2048..=8192`-bit keys; RSA signing forbidden) | `src/signature/rsa.rs`, `src/signature/mod.rs` | `tests/rsa_webpki_verify.rs`, `interop/tests/{rustls_aws_lc_rs,openssl_tls}_interop.rs` |
| **FIPS 180-4 / RFC 2104 / RFC 5869** | SHA-256 / SHA-384 & direct zeroizing HKDF-Extract/Expand | `src/hash.rs`, `src/hkdf.rs` | `src/hash.rs` & `src/hkdf.rs` unit tests |
| **RFC 8446 / RFC 9846** | TLS 1.3 `AES-256-GCM-SHA384`, `ChaCha20-Poly1305-SHA256`, `AES-128-GCM-SHA256` + zeroized per-record nonces | `src/aead.rs` | `tests/tls13_handshake.rs`, `interop/tests/rustls_aws_lc_rs_interop.rs` |
| **RFC 9001 / RFC 9369 / Multipath QUIC** | QUIC v1/v2 packet AEAD, `*_for_path` nonces, RFC 9001 AEAD limits, atomic AES/ChaCha20 (`u32::MAX` counter) header protection, `QUIC_INITIAL_SUITE` | `src/quic.rs`, `src/provider.rs` | `src/quic.rs` unit tests, `tests/quic_rfc9001.rs`, `interop/tests/{quic_aws_lc_rs,quinn_real_socket}_interop.rs` |
| **Policy / Fail-Closed Enforcement** | `TlsPolicy` (`Compatible`, `HybridRequired`, `PqcStrict`, `.for_quic()`), `PolicyKeyShareSelector`, `Require256BitOfferCertResolver`, `verify_quic_connection_policy` | `src/policy.rs`, `src/provider.rs` | `tests/tls13_handshake.rs`, `tests/mldsa_pqc_strict_and_mtls.rs`, `tests/quic_rfc9001.rs` |

## 3. Secret Lifecycle & Zeroization Inventory

| Secret Material | Container / Mechanism | Wipe Guarantee |
| :--- | :--- | :--- |
| ML-KEM decapsulation keys & shared secrets | `quantaegis_ml_kem` / `SecretBytes` | Zeroized on drop |
| X25519 ephemeral scalars & one-shot RNG seed | `x25519_dalek::EphemeralSecret` (`zeroize`), `SecretBytes<32>` | Zeroized on drop + per-byte consume wipe |
| P-256 / P-384 ephemeral scalars & ECDH intermediates | `Zeroizing<NonZeroScalar>`, explicit `.zeroize()` on `ProjectivePoint`, `AffinePoint`, `FieldBytes` | Zeroized on all exit paths |
| HKDF PRK, `ipad`/`opad` key blocks, output buffers | `SecretBytes`, `sha2` (`zeroize`) | Zeroized on drop |
| TLS 1.3 & QUIC AEAD keys, static IVs, per-record/packet nonces | `aes-gcm` / `chacha20poly1305` (`zeroize`), `SecretBytes<12>` | Zeroized on drop |
| QUIC header protection keys, `ChaChaCore` state, keystream blocks & 5-byte masks | `aes` / `chacha20` (`zeroize`), `SecretBytes<32>`, `SecretBytes<5>`, explicit `.zeroize()` on 16/64 B blocks | Zeroized on drop |
| ML-DSA / Ed25519 / ECDSA signing keys & PKCS#8 parse intermediates | `Arc<SigningKey>`, `SecretBytes`, `zeroize` on crate types | Zeroized on drop |

## 4. Internal Adversarial Review History

| Scope | Verdict | Findings Resolved | Fix Commit |
| :--- | :--- | :--- | :--- |
| Foundation & RFC 10024 Key Exchange | CONDITIONAL GO | 0 C / 0 H / 3 M / 5 L | `3afe90e` |
| TLS 1.3 Provider, ML-DSA, RFC 9881, `PqcStrict` | CONDITIONAL GO | 0 C / 2 H / 3 M / 5 L | `e0f9d54` |
| QUIC (RFC 9001 / RFC 9369 / Multipath) | CONDITIONAL GO | 0 C / 2 H / 3 M / 2 L | `c33776d` |
| Fuzzing, Benchmarks, ECDH Hybrids, `quinn`, RSA Evaluation | CONDITIONAL GO | 0 C / 1 H / 4 M / 4 L | `9e6a1e0` |
| Pre-Public Self-Audit (RSA, ECDSA, Provider Policy, CI) | CONDITIONAL READY | 0 C / 0 H / 5 M / 6 L | `38733f6` |

## 5. Known Limitations & Explicit Non-Goals for Auditors

1. **TLS 1.3 only**: TLS 1.2 is intentionally unsupported.
2. **RSA is verification-only**: `QuantAegisKeyProvider` and `PqcOnlyKeyProvider` intentionally refuse RSA private keys (PKCS#1 and PKCS#8). `rsa 0.10.0` is used strictly for public-key verification (`2048..=8192` bits) under `CertificatePolicy::AllowClassical` only.
3. **RFC 9881 PKCS#8 v1 `expandedKey`-only ML-DSA keys**: Keys encoded as PKCS#8 v1 (`version = 0`) `expandedKey` without an embedded `[1] publicKey` return `SigningKey::public_key() == None` (deferring certificate/key mismatch checks until live handshakes). Prefer `seed`, `both`, or PKCS#8 v2 for load-time SPKI mismatch and pairwise consistency validation.
4. **0-RTT & unverified resumption**: Disabled by default under `HybridRequired` and `PqcStrict` (`max_early_data_size = 0`, `send_half_rtt_data = false`, `DisabledTicketer`, `Resumption::disabled()`).
5. **`quinn 0.11` client caveat**: `quinn 0.11` hides `rustls::quic::Connection::negotiated_cipher_suite()` from `HandshakeData` and requires a native backend feature for RFC 9001 §5.8 Retry tag verification; see `SECURITY.md` and `src/provider.rs`.
6. **No FIPS 140-3 CMVP claim**: `fips()` returns `false` on all algorithms.
7. **Constant-time verification**: Relies on audited constant-time upstream implementations (`quantaegis-*`, `x25519-dalek`, `ed25519-dalek`, `p256`, `p384`, `aes-gcm`, `chacha20poly1305`) plus compiler-level hygiene; formal hardware-level `dudect`/`ctgrind` timing campaigns remain part of the Stage 3 → Stage 4 audit phase.
