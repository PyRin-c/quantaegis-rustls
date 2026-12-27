# Release & Stage 3 → Stage 4 Readiness Checklist

## 1. Local Pre-Push Verification (Completed)

- [x] `#![forbid(unsafe_code)]`, `unwrap_used` / `expect_used` / `panic` denied across root crate.
- [x] `cargo fmt --all -- --check`, `cargo clippy --all-targets --all-features --locked -- -D warnings`, `RUSTDOCFLAGS=-D warnings cargo doc --all-features --locked --no-deps`.
- [x] Root test suite (unit + RFC 10024 KX + TLS 1.3 + ML-DSA/mTLS + QUIC RFC 9001/9369 + RSA WebPKI verify + deterministic fuzz smoke) passing 100% under `--locked`.
- [x] Runnable example `cargo run --example pqc_tls_demo --locked` verified end to end.
- [x] Pure-Rust supply-chain gate clean across all targets (`cargo tree --locked --all-features --target all -e features`): 0 forbidden crates (`openssl*`, `ring`, `aws-lc-*`, `quantaegis-{hybrid,sdk}`, `sha1`, `num-bigint-dig`), 0 `hazmat`/`sha1` features on `quantaegis-*` or `rsa`, 0 duplicate crate versions in the resolved dependency graph (`cargo tree --locked --target all -d`).
- [x] Isolated `interop/` suite passing against `rustls (aws_lc_rs)`, Go 1.25+, OpenSSL 3.5+/4.x, and real UDP `quinn`.
- [x] Isolated `benches/` Criterion comparison verified (`--bench tls_and_quic --locked -- --quick`).
- [x] Isolated `fuzz/` workspace locked (`fuzz/Cargo.lock`) and formatted.
- [x] Internal adversarial security reviews completed with 0 Critical / 0 High open findings.
- [x] `docs/AUDIT_SCOPE.md`, `SECURITY.md`, `CONTRIBUTING.md`, `CHANGELOG.md`, and `README.md` truthfully state pre-`1.0.0` / audit-not-completed / non-FIPS status.

## 2. GitHub Checks Before Release

- [ ] Open a release PR against `main` and follow the [review process](../CONTRIBUTING.md#pull-requests-and-review). Verify that the branch is up to date and all required [CI checks](../.github/workflows/ci.yml) pass.
- [ ] Confirm that [CodeQL](../.github/workflows/codeql.yml) reports results for Rust, GitHub Actions and the Go interop peer. Review new [code scanning alerts](https://github.com/PyRin-c/quantaegis-rustls/security/code-scanning).
- [ ] Run the [scheduled security workflow](../.github/workflows/security.yml) manually and check the libFuzzer and cargo-deny results.
- [ ] Verify that the [private vulnerability reporting link](../SECURITY.md#reporting-a-vulnerability) works.

### OpenSSF Scorecard follow-up

- Apply the [`main` ruleset](https://github.com/PyRin-c/quantaegis-rustls/rules/30504463) to administrators, require branches to be up to date and dismiss stale approvals. Before requiring code owner and last-push approval, ensure that each path in [CODEOWNERS](../.github/CODEOWNERS) has another eligible reviewer.
- The [Maintained check](https://github.com/ossf/scorecard/blob/main/docs/checks.md#maintained) needs more than 90 days of repository history. Review the [weekly Scorecard results](https://github.com/PyRin-c/quantaegis-rustls/actions/workflows/scorecard.yml) once the repository reaches that age.
- For the [OpenSSF Best Practices self-assessment](https://www.bestpractices.dev/en/projects/new), use `https://github.com/PyRin-c/quantaegis-rustls` as the repository URL. Support answers with the [security policy](../SECURITY.md), [contribution guide](../CONTRIBUTING.md), [test evidence](AUDIT_SCOPE.md) and [release history](../CHANGELOG.md).

## 3. Stage 3 (`pre-audit`) → Stage 4 (`audited`) Exit Criteria

- [ ] GitHub Actions CI green on Linux, Windows, and macOS (including MSRV `1.88.0`, `cargo-deny`, and `fuzz-check`).
- [ ] Timed Linux `cargo +nightly fuzz` campaigns run cleanly across `kx_shares`, `rfc9881_pkcs8`, `mldsa_verify`, and `quic_hp_and_aead` with zero crashes or OOMs.
- [ ] Constant-time regression suite (`dudect` / `ctgrind` on Linux) executed and archived with audit artifacts.
- [ ] Public API frozen (`v0.1.0-rc.1` / `v1.0.0-rc.1`) and handed off to independent cryptographic auditors with `docs/AUDIT_SCOPE.md`.
- [ ] All Critical and High third-party audit findings resolved and re-verified; audit report linked from `SECURITY.md`.
- [ ] Bump version to `1.0.0`, tag `v1.0.0`, generate CycloneDX/SPDX SBOM, and publish via `.github/workflows/release.yml` (crates.io OIDC Trusted Publishing).
