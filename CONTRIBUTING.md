# Contributing to `quantaegis-rustls`

Thank you for your interest in contributing to `quantaegis-rustls`.

## Security & Architecture Guardrails

1. **Pure-Rust standard build**: Standard builds and root tests MUST NOT introduce `openssl`, `openssl-sys`, `ring`, `aws-lc-rs`, `aws-lc-sys`, `aws-lc-fips-sys`, `boring`, `boring-sys`, `zstd-sys`, `libz-sys`, `sha1`, `num-bigint-dig`, `quantaegis-hybrid`, or `quantaegis-sdk`.
2. **Restricted `hazmat` features**: Never activate `quantaegis-*/hazmat` or `rsa/hazmat` in standard builds.
3. **Memory & panic safety**: `#![forbid(unsafe_code)]` is enforced crate-wide, and `clippy::{unwrap_used, expect_used, panic}` are denied. Untrusted peer inputs must never panic.
4. **Isolated workspaces**: Any differential interop, benchmark, or fuzzing harness that links `aws-lc-rs`, `quinn`, `libfuzzer-sys`, or external peers must live exclusively inside `interop/`, `benches/`, or `fuzz/`.
5. **Standards fidelity**: Never substitute `QuantAegis`'s generic X-Wing combiner for RFC 10024 TLS `X25519MLKEM768`, never enable RSA signing or TLS 1.2 by default or under `PqcStrict`, and never permit `RSA_PKCS1_*` in TLS 1.3 `CertificateVerify`.

## API compatibility

The `0.1.0` public API is the compatibility baseline for `0.1.x`. This includes the crate-root
re-exports, public items in the low-level modules, the `rsa-signing` and `tls12` APIs, and
the default feature set. During `0.1.x`, preserve these paths and signatures, Rust 1.88
support, default policy semantics and existing opt-in requirements. Additions must remain
source compatible. Schedule breaking changes for `0.2.0`. Document security fixes that
tighten input acceptance in the changelog.

Compare against the most recent published baseline before merging a release. CI checks
for breaking changes even when the version contains a prerelease suffix. Update the baseline after publication.
Review behavioral changes separately, including policy defaults and negotiation order.

```sh
cargo install cargo-semver-checks --version 0.52.0 --locked
cargo semver-checks --baseline-version 0.1.0-rc.1 --release-type minor --default-features
cargo semver-checks --baseline-version 0.1.0-rc.1 --release-type minor --default-features --features rsa-signing
cargo semver-checks --baseline-version 0.1.0-rc.1 --release-type minor --default-features --features tls12
cargo semver-checks --baseline-version 0.1.0-rc.1 --release-type minor --all-features
```

On Windows, if the linker reaches its path limit, set `CARGO_TARGET_DIR` to a short
writable path before running `cargo semver-checks`.

## Pull Requests and Review

Use a pull request for changes to `main`, including maintainer and dependency updates.
Include automated tests for new functionality and a regression test for each bug fix
where practical. Describe any gaps in the PR.

Keep the branch up to date. Alongside [CI](.github/workflows/ci.yml), the
[CodeQL ruleset](.github/rulesets/require-codeql.json) requires all three
[analysis jobs](.github/workflows/codeql.yml) for Rust, GitHub Actions and Go.
GitHub also checks the results. New errors and security alerts of medium severity
or higher in the PR diff block merging.

Ask another maintainer to review the latest diff when one is available.
For external contributions and Dependabot updates, review the latest diff and use
**Review changes → Approve** on GitHub before merging. Request a fresh review if
the diff changes. If no independent reviewer is available for a sole maintainer's
own PR, record that in the PR. Automated checks alone do not count as approval.

## Verification Before Opening a Pull Request

```sh
cargo fmt --all -- --check
cargo clippy --all-targets --all-features --locked -- -D warnings
cargo test --all-targets --locked
cargo test --all-targets --all-features --locked
cargo test --doc --all-features --locked
python3 scripts/check_readme.py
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
