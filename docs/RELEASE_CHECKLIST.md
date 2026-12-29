# Release checklist

## 1. Local checks for 0.1.0-rc.1

Use [CONTRIBUTING.md](../CONTRIBUTING.md) for the root verification commands and
[API compatibility policy](../CONTRIBUTING.md#api-compatibility). The RC is a
pre-audit evaluation release. Stage 4 has separate criteria below.

- [x] Match the manifest, all four lockfiles, README pins, crate docs, CHANGELOG, SECURITY and audit scope to the candidate. Keep the unpublished harness packages independently versioned.
- [x] Check formatting, Clippy, default and all-feature tests, doctests, rustdoc and the loopback demo. Test `rsa-signing` and `tls12` separately.
- [x] Run the downstream README examples with Rust 1.88.0 and Python 3.11+ using `python3 scripts/check_readme.py`.
- [x] Compare default, individual and combined features with `0.1.0-alpha.3`. Check behavior manually if defaults or negotiation order change.
- [x] Check the all-target feature tree for forbidden crates, `quantaegis-*/hazmat`, `rsa/hazmat` and SHA-1. The separate `polyval/hazmat` feature is documented in [SECURITY.md](../SECURITY.md).
- [x] Review the [performance results](PERFORMANCE.md) and the [audit scope](AUDIT_SCOPE.md). Preserve the external audit and FIPS disclaimers.
- [x] Inspect the local package and dry-run publication. Verify that the comparison, fuzz and release tools are excluded.
- [ ] Rerun `cargo package --list --locked` and `cargo publish --dry-run --locked` on the clean release commit.

### Release assets

Run `python3 scripts/release_assets.py` from the repository root. Review both files
under `target/release-assets/` or download the `release-assets` artifact from CI.

- `notes.md` contains the first versioned entry of [CHANGELOG.md](../CHANGELOG.md). Check upgrade instructions and known limitations.
- `quantaegis-rustls-0.1.0-rc.1.cdx.json` is a CycloneDX 1.6 inventory. It covers the normal and build dependencies resolved for all features and targets, including registry package checksums from `Cargo.lock`. Dev dependencies, inactive optional packages and isolated workspaces are excluded. Downstream applications resolve their own dependency graph.

## 2. GitHub Checks Before Release

- [ ] Open a release PR against `main` and follow the [review process](../CONTRIBUTING.md#pull-requests-and-review). Verify that the branch is up to date and all required [CI checks](../.github/workflows/ci.yml) pass.
- [ ] Confirm that [CodeQL](../.github/workflows/codeql.yml) reports results for Rust, GitHub Actions and the Go interop peer. Review new [code scanning alerts](https://github.com/PyRin-c/quantaegis-rustls/security/code-scanning).
- [ ] Run the [scheduled security workflow](../.github/workflows/security.yml) manually and check the libFuzzer and cargo-deny results.
- [ ] Verify that the [private vulnerability reporting link](../SECURITY.md#reporting-a-vulnerability) works.
- [ ] Run the [release workflow](../.github/workflows/release.yml) via manual dispatch. It checks packaging without publishing. Only a matching tag push publishes to crates.io and creates the GitHub Release with notes and SBOM.
- [ ] After release approval, tag the verified commit as `v0.1.0-rc.1`. Confirm the GitHub prerelease, attached SBOM, crates.io version and docs.rs feature coverage. Update the compatibility baseline for the next release.

### Promotion to 0.1.0

Review RC feedback and outstanding issues, rerun the release checks against the final
commit and compare the public API with the published RC. Update the version and notes
for `0.1.0` while retaining the pre-audit status. Publish the final tag only after review.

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
