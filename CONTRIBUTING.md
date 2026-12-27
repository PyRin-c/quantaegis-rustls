# Contributing to `quantaegis-rustls`

Thank you for your interest in contributing to `quantaegis-rustls`.

## Security & Architecture Guardrails

1. **Pure-Rust standard build**: Standard builds and root tests MUST NOT introduce `openssl`, `openssl-sys`, `ring`, `aws-lc-rs`, `aws-lc-sys`, `aws-lc-fips-sys`, `boring`, `boring-sys`, `zstd-sys`, `libz-sys`, `sha1`, `num-bigint-dig`, `quantaegis-hybrid`, or `quantaegis-sdk`.
2. **No `hazmat` features**: Never activate `quantaegis-*/hazmat` or `rsa/hazmat` in standard builds.
3. **Memory & panic safety**: `#![forbid(unsafe_code)]` is enforced crate-wide, and `clippy::{unwrap_used, expect_used, panic}` are denied. Untrusted peer inputs must never panic.
4. **Isolated workspaces**: Any differential interop, benchmark, or fuzzing harness that links `aws-lc-rs`, `quinn`, `libfuzzer-sys`, or external peers must live exclusively inside `interop/`, `benches/`, or `fuzz/`.
5. **Standards fidelity**: Never substitute `QuantAegis`'s generic X-Wing combiner for RFC 10024 TLS `X25519MLKEM768`, never enable RSA signing or TLS 1.2 by default or under `PqcStrict`, and never permit `RSA_PKCS1_*` in TLS 1.3 `CertificateVerify`.

## Pull Requests and Review

Use a pull request for changes to `main`, including maintainer and dependency updates.
Keep the branch up to date and check the [CI](.github/workflows/ci.yml) and
[CodeQL](.github/workflows/codeql.yml) results before merging.

Ask another maintainer to review the latest diff when one is available.
For external contributions and Dependabot updates, review the changes and record
approval on GitHub before merging. Request a fresh review if the diff changes.
Automated checks alone do not count as independent review.

## Verification Before Opening a Pull Request

```sh
cargo fmt --all -- --check
cargo clippy --all-targets --all-features --locked -- -D warnings
cargo test --all-targets --all-features --locked
cargo run --example pqc_tls_demo --locked
RUSTDOCFLAGS="-D warnings" cargo doc --all-features --locked --no-deps
cargo tree --locked --all-features --target all -e features
```

If you touch interop, benchmarks, or fuzz targets, also verify the corresponding isolated workspace:

```sh
cargo test --manifest-path interop/Cargo.toml --all-targets --locked
cargo clippy --manifest-path benches/Cargo.toml --all-targets --locked -- -D warnings
cargo +nightly check --manifest-path fuzz/Cargo.toml --bins --locked
```

## Security Vulnerabilities

Do **not** open public issues or pull requests for suspected security flaws. Follow [SECURITY.md](SECURITY.md) to report findings privately.
