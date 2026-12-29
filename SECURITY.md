# Security Policy

## Maturity & Production Readiness Status

> **Current Maturity: Pre-`1.0.0` (`0.1.0`, Pre-Audit) — External Audit Not Completed**
>
> `quantaegis-rustls` has completed internal security reviews, cross-implementation interoperability
> testing, deterministic & LibFuzzer fuzzing, and traceability documentation
> ([docs/AUDIT_SCOPE.md](docs/AUDIT_SCOPE.md)), but an **independent third-party cryptographic
> audit has not yet been completed**. Do not claim FIPS 140-3 CMVP certification.
>
> Full post-quantum authentication applies **only** when `CertificatePolicy::PostQuantumOnly` /
> `TlsPolicy::pqc_strict()` is active. The default `Compatible` policy and the `HybridRequired`
> preset permit classical WebPKI certificates (`capabilities(&policy)?.classical_authentication`).

| Stage | Label | Meaning |
| :--- | :--- | :--- |
| **Stage 0** | `design` | Architecture, ADRs, supply-chain gates, and RFC 10024 key exchange |
| **Stage 1** | `experimental` | Standalone Pure-Rust TLS 1.3 & QUIC provider passing bidirectional interop against reference `rustls`, OpenSSL 3.5+/4.x, and Go 1.25+ |
| **Stage 2** | `hardened` | Internal security reviews, negative/downgrade test suites, `cargo-fuzz` targets, zeroizing HKDF/nonces/ECDH/keys, and isolated benchmarks complete |
| **Stage 3** (Current) | `pre-audit` | `0.1.0` is the first non-prerelease. [Audit scope and verification evidence](docs/AUDIT_SCOPE.md) are available. No independent audit is scheduled. |
| **Stage 4** | `audited` | Independent cryptographic audit completed and critical/high findings resolved (`>= 1.0.0`) |

## Core Security Invariants

- **Memory safety**: `#![forbid(unsafe_code)]` across the entire crate; `unwrap_used`, `expect_used`, and `panic` denied by Clippy.
- **No implicit fallback**: Disallowed algorithms are excluded from the constructed `CryptoProvider`; strict policies fail closed instead of downgrading.
- **Restricted features**. CI checks the resolved graph for `quantaegis-*/hazmat`, `rsa/hazmat` and SHA-1. The locked `aes-gcm → ghash → polyval` dependency chain enables `polyval/hazmat`. Feature names are scoped to a package.
- **Pure-Rust supply chain**: Standard builds forbid `openssl`, `openssl-sys`, `ring`, `aws-lc-rs`, `aws-lc-sys`, `aws-lc-fips-sys`, `boring`, `boring-sys`, `zstd-sys`, `libz-sys`, and `num-bigint-dig`.
- **Standards fidelity**: TLS hybrid key exchange follows RFC 10024 (`X25519MLKEM768` = `ML-KEM-768 || X25519` [64 B], `SECP256R1MLKEM768` = `secp256r1 || ML-KEM-768` [64 B], `SECP384R1MLKEM1024` = `secp384r1 || ML-KEM-1024` [80 B]). QuantAegis's generic `X-Wing` combiner is never registered as TLS `X25519MLKEM768`.
- **Verification-only RSA by default (opt-in migration signing)**: Public WebPKI RSA (`2048..=8192` bits) is supported for verification under `CertificatePolicy::AllowClassical`. Default builds (`default = []`) and `QuantAegisKeyProvider` / `PqcOnlyKeyProvider` forbid RSA private-key loading and signing. Pure-Rust RSA signing (`2048..=4096` bits with OS-RNG blinding) and safe ECDHE+AEAD TLS 1.2 fallback (with RFC 7627 EMS enforced; no CBC, SHA-1, RC4, 3DES, or static RSA KX) are strictly opt-in via Cargo features (`rsa-signing`, `tls12`) **and** explicit `TlsPolicy` methods, and remain forbidden under `PqcStrict`.
- **Secret hygiene**: Secret keys, ephemeral scalars, intermediate ECDH points/coordinates, per-record/per-packet nonces, and shared secrets are zeroized on drop and redacted in `Debug` / `Display` / error messages.
- **QUIC clients**. For `hybrid_required().for_quic()` and `pqc_strict().for_quic()`, call `verify_quic_connection_policy` after handshake completion, before exchanging application data. Terminate on error. `compatible().for_quic()` permits AES-128-GCM for 1-RTT.
- **QUIC wrapper caveat (`quinn 0.11`)**: `quinn 0.11`'s `QuicClientConfig` does not expose `negotiated_cipher_suite()` to callers (preventing post-handshake `verify_quic_connection_policy` checks against a peer server downgrading to `TLS_AES_128_GCM_SHA256`), and `quinn/rustls-aws-lc-rs` / `quinn/rustls-ring` pull in a native backend for RFC 9001 §5.8 Retry tags. With the strict presets the server enforces 256-bit 1-RTT suites in-handshake via `PolicyEnforcingCertResolver`.

## Verifying release artifacts

Starting with `0.1.0`, the tag workflow checks the locally built package against the
crates.io SHA-256 checksum before signing the package and its CycloneDX inventory.
Use the GitHub CLI to verify the downloaded files against the expected release workflow,
tag and commit. Obtain the expected commit from your reviewed checkout.

```sh
repo=PyRin-c/quantaegis-rustls
tag=v0.1.0
commit=$(git rev-parse --verify "$tag^{commit}") || exit 1
base="quantaegis-rustls-${tag#v}"
gh release download "$tag" --repo "$repo" --pattern "$base.*" || exit 1
for file in "$base.crate" "$base.cdx.json"; do
  gh attestation verify "$file" --repo "$repo" --bundle "$base.sigstore.json" \
    --signer-workflow "$repo/.github/workflows/release.yml" \
    --source-ref "refs/tags/$tag" --source-digest "$commit" || exit 1
done
```

The same command can verify the `.crate` downloaded directly from crates.io. The bundle
ties the file digests to the workflow. An independent audit of the provider remains pending.

## Reporting a Vulnerability

Do **not** open a public GitHub issue or pull request for suspected cryptographic flaws, side-channel leaks, or memory safety issues. Report findings privately via [GitHub Private Vulnerability Reporting](https://github.com/PyRin-c/quantaegis-rustls/security/advisories/new).
