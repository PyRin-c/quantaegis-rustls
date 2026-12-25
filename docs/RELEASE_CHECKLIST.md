# Release & Stage 3 → Stage 4 Readiness Checklist

## 1. Local Pre-Push Verification (Completed)

- [x] `#![forbid(unsafe_code)]`, `unwrap_used` / `expect_used` / `panic` denied across root crate.
- [x] `cargo fmt --all -- --check`, `cargo clippy --all-targets --all-features --locked -- -D warnings`, `RUSTDOCFLAGS=-D warnings cargo doc --all-features --locked --no-deps`.
- [x] Root test suite (unit + RFC 10024 KX + TLS 1.3 + ML-DSA/mTLS + QUIC RFC 9001/9369 + RSA WebPKI verify + deterministic fuzz smoke) passing 100% under `--locked`.
- [x] Runnable example `cargo run --example pqc_tls_demo --locked` verified end to end.
- [x] Policy B supply-chain gate clean across all targets (`cargo tree --locked --all-features --target all -e features`): 0 forbidden crates (`openssl*`, `ring`, `aws-lc-*`, `quantaegis-{hybrid,sdk}`, `sha1`, `num-bigint-dig`), 0 `hazmat`/`sha1` features, 0 duplicate crate versions in the resolved dependency graph (`cargo tree --locked --target all -d`).
- [x] Isolated `interop/` suite passing against `rustls (aws_lc_rs)`, Go 1.25+, OpenSSL 3.5+/4.x, and real UDP `quinn`.
- [x] Isolated `benches/` Criterion comparison verified (`--bench tls_and_quic --locked -- --quick`).
- [x] Isolated `fuzz/` workspace locked (`fuzz/Cargo.lock`) and formatted.
- [x] Internal Carbon security reviews (M0–M5+ and Pre-Public Self-Audit) completed with 0 Critical / 0 High open findings.
- [x] `docs/AUDIT_SCOPE.md`, `SECURITY.md`, `CONTRIBUTING.md`, `CHANGELOG.md`, and `README.md` truthfully state pre-`1.0.0` / audit-not-completed / non-FIPS status.

## 2. GitHub Repository Publication & CI Verification (Next Action)

Run from the repository root once ready to publish and trigger GitHub Actions:

```sh
# 1. Confirm GitHub CLI authentication:
gh auth status

# 2. Create repository and push `main` (use `--public` or `--private`):
gh repo create PyRin-c/quantaegis-rustls --public --source . --remote origin --push

# 3. Enable GitHub Private Vulnerability Reporting (disabled by default on new repos):
gh api -X PUT repos/PyRin-c/quantaegis-rustls/private-vulnerability-reporting

# 4. Verify all GitHub Actions jobs pass on main:
#    - lint-and-test (ubuntu-latest, windows-latest, macos-latest)
#    - msrv (Rust 1.88.0)
#    - deny (cargo-deny --locked check)
#    - fuzz-check (nightly compile check for fuzz/ --locked)
#    - benches-check (benches/ clippy & smoke test --locked)
#    - interop (rustls aws_lc_rs, QUIC, quinn, Go)
#    - Manual trigger of .github/workflows/security.yml (libFuzzer + cargo-deny)
```

## 3. Stage 3 (`pre-audit`) → Stage 4 (`audited`) Exit Criteria

- [ ] GitHub Actions CI green on Linux, Windows, and macOS (including MSRV `1.88.0`, `cargo-deny`, and `fuzz-check`).
- [ ] Timed Linux `cargo +nightly fuzz` campaigns run cleanly across `kx_shares`, `rfc9881_pkcs8`, `mldsa_verify`, and `quic_hp_and_aead` with zero crashes or OOMs.
- [ ] Constant-time regression suite (`dudect` / `ctgrind` on Linux) executed and archived with audit artifacts.
- [ ] Public API frozen (`v0.1.0-rc.1` / `v1.0.0-rc.1`) and handed off to independent cryptographic auditors with `docs/AUDIT_SCOPE.md`.
- [ ] All Critical and High third-party audit findings resolved and re-verified; audit report linked from `SECURITY.md`.
- [ ] Bump version to `1.0.0`, tag `v1.0.0`, generate CycloneDX/SPDX SBOM, and publish via `.github/workflows/release.yml` (crates.io OIDC Trusted Publishing).
