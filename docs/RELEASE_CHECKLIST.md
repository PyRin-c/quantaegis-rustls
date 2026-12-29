# Release checklist

## 1. Local checks for 0.1.0

The first non-prerelease stays at Stage 3. Independent audit is deferred. See
[CONTRIBUTING.md](../CONTRIBUTING.md) for commands and the
[API compatibility policy](../CONTRIBUTING.md#api-compatibility).

- [x] Align the manifest, four lockfiles, README, crate docs, CHANGELOG, SECURITY and audit scope. Unpublished harness packages keep their own versions.
- [x] Run formatting, Clippy, feature matrix tests, doctests, rustdoc, the loopback demo and the Rust 1.88.0 checks. Test the README from a downstream crate.
- [x] Check source compatibility with `0.1.0-rc.1` for default features, `rsa-signing`, `tls12` and all features. Review defaults and negotiation order separately.
- [x] Inspect all targets for prohibited crates, `quantaegis-*/hazmat`, `rsa/hazmat` and SHA-1. The separate `polyval/hazmat` feature is documented in [SECURITY.md](../SECURITY.md).
- [x] Replay a saved input on all four existing targets under Linux. Timed runs are checked separately below.
- [x] Compare six [performance measurements](PERFORMANCE.md) with the RC in both orders. Review any one-off differences.
- [x] Run the Go HTTPS and IPv4/IPv6 QUIC loopback suites on Windows and Linux. Also run the OpenSSL 3.5+ tests where available.
- [x] Validate the CycloneDX inventory, check the active dependency graph and review the [audit scope](AUDIT_SCOPE.md).
- [x] Inspect all 48 package entries and dry-run publication with `--allow-dirty`. Isolated workspaces and release tools are excluded. Test the extracted package with all features.

### Release assets

Run `python3 scripts/release_assets.py` from the repository root. Review `notes.md`
and `quantaegis-rustls-0.1.0.cdx.json` in `target/release-assets/` or the CI
`release-assets` artifact. Notes come from the first versioned entry in
[CHANGELOG.md](../CHANGELOG.md). The CycloneDX 1.6 inventory lists active normal and
build dependencies for all features and targets with registry checksums from `Cargo.lock`.
It excludes dev dependencies, inactive optional packages and isolated workspaces.
Applications resolve their own dependencies.

## 2. GitHub checks and publication

- [ ] Review RC feedback and open issues. Open a release PR against `main` and follow the [review process](../CONTRIBUTING.md#pull-requests-and-review). Check all [CI jobs](../.github/workflows/ci.yml), including Windows socket tests and both benchmark rounds.
- [ ] Confirm [CodeQL](../.github/workflows/codeql.yml) results for Rust, GitHub Actions and the Go peer. Check the [private reporting link](../SECURITY.md#reporting-a-vulnerability).
- [ ] Dispatch the [security workflow](../.github/workflows/security.yml) on the release commit. Verify cargo-deny and all four 300-second runs. Check the next run restores each target's saved inputs.
- [ ] Run `cargo package --list --locked` and `cargo publish --dry-run --locked` on the clean release commit. Dispatch the [release workflow](../.github/workflows/release.yml) to review the package, notes and inventory without publishing or signing.
- [ ] After approval, push `v0.1.0` at the verified commit. Confirm crates.io publication, checksum comparison, signing and GitHub Release creation. If signing fails after publication, investigate and rerun the tag workflow on the same commit. It skips publishing an existing version and checks its digest before signing.
- [ ] Verify the GitHub Release is a full release. Follow the [verification instructions](../SECURITY.md#verifying-release-artifacts) for the crate and inventory with the attached `.sigstore.json` bundle. Check docs.rs features and update the API baseline for subsequent changes.

### OpenSSF Scorecard follow-up

- Review [Scorecard results](https://github.com/PyRin-c/quantaegis-rustls/actions/workflows/scorecard.yml) after publishing. Check [Signed-Releases](https://github.com/ossf/scorecard/blob/main/docs/checks.md#signed-releases) against the actual release assets.
- Run `gh ruleset check main` and compare the [live CodeQL ruleset](https://github.com/PyRin-c/quantaegis-rustls/rules/30773691)
  with [its JSON definition](../.github/rulesets/require-codeql.json). Update GitHub settings separately when
  changing the file. Keep all three job names in sync. The [SAST check](https://github.com/ossf/scorecard/blob/main/docs/checks.md#sast)
  samples recent merged PRs, which can include PRs that predate [CodeQL adoption](https://github.com/PyRin-c/quantaegis-rustls/pull/4).
- Follow the [review process](../CONTRIBUTING.md#pull-requests-and-review). The [main ruleset](https://github.com/PyRin-c/quantaegis-rustls/rules/30504463)
  requires up-to-date checks, dismisses stale approvals and has no bypass. Once a second maintainer with
  write access covers every path in [CODEOWNERS](../.github/CODEOWNERS), require one approval, code owner
  review and approval of the latest push. Verify that each maintainer can review the other's PRs.
- Revisit [Maintained](https://github.com/ossf/scorecard/blob/main/docs/checks.md#maintained) on the first
  weekly run after the repository reaches 90 days on 2027-03-25 at 15:39 UTC.
- Use the [OpenSSF Best Practices evidence](../.github/OPENSSF_BEST_PRACTICES.md) to prepare the maintainer's assessment.

## 3. Stage 3 (`pre-audit`) → Stage 4 (`audited`) Exit Criteria

- [ ] GitHub Actions CI green on Linux, Windows, and macOS (including MSRV `1.88.0`, `cargo-deny`, and `fuzz-check`).
- [ ] Timed Linux `cargo +nightly fuzz` campaigns run cleanly across `kx_shares`, `rfc9881_pkcs8`, `mldsa_verify`, and `quic_hp_and_aead` with zero crashes or OOMs.
- [ ] Constant-time regression suite (`dudect` / `ctgrind` on Linux) executed and archived with audit artifacts.
- [ ] Public API frozen (`v1.0.0-rc.1`) and handed off to independent cryptographic auditors with `docs/AUDIT_SCOPE.md`.
- [ ] All Critical and High third-party audit findings resolved and re-verified; audit report linked from `SECURITY.md`.
- [ ] Bump version to `1.0.0`, tag `v1.0.0`, generate CycloneDX/SPDX SBOM, and publish via `.github/workflows/release.yml` (crates.io OIDC Trusted Publishing).
