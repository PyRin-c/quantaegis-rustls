# Release & Stage 3 → Stage 4 Readiness Checklist

## 1. Local Pre-Push Verification (Completed)

- [x] `#![forbid(unsafe_code)]`, `unwrap_used` / `expect_used` / `panic` denied across root crate.
- [x] `cargo fmt --all -- --check`, `cargo clippy --all-targets --all-features --locked -- -D warnings`, `RUSTDOCFLAGS=-D warnings cargo doc --all-features --locked --no-deps`.
- [x] Root test suite (unit + RFC 10024 KX + TLS 1.3 + ML-DSA/mTLS + QUIC RFC 9001/9369 + RSA WebPKI verify + deterministic fuzz smoke) passing 100% under `--locked`.
- [x] Runnable example `cargo run --example pqc_tls_demo --locked` verified end to end.
- [x] Policy B supply-chain gate clean: 0 forbidden crates (`openssl*`, `ring`, `aws-lc-*`, `quantaegis-{hybrid,sdk}`, `sha1`, `num-bigint-dig`), 0 `hazmat`/`sha1` features, 0 duplicate crate versions in `Cargo.lock`.
- [x] Isolated `interop/` suite passing against `rustls (aws_lc_rs)`, Go 1.24+, OpenSSL 3.5+/4.x, and real UDP `quinn`.
- [x] Isolated `benches/` Criterion comparison verified (`--bench tls_and_quic --locked -- --quick`).
- [x] Internal Carbon security reviews completed and all findings resolved across M0–M5+.
- [x] `docs/AUDIT_SCOPE.md`, `SECURITY.md`, `CHANGELOG.md`, and `README.md` truthfully state pre-`1.0.0` / audit-not-completed / non-FIPS status.

## 2. GitHub Repository Publication & CI Verification (Next Action)

Run once ready to create the remote repository and trigger GitHub Actions:

```powershell
# 1. Authenticate if needed:
gh auth status

# 2. Create repository (choose --private for pre-audit or --public when ready):
gh repo create PyRin-c/quantaegis-rustls --private --source "E:\git_repo\quantaegis-rustls" --remote origin --push

# 3. Verify all GitHub Actions jobs pass on main:
#    - lint-and-test (ubuntu-latest, windows-latest, macos-latest)
#    - msrv (Rust 1.88.0)
#    - deny (cargo-deny --locked check)
#    - fuzz-check (nightly compile check for fuzz/)
#    - benches-check (benches/ clippy & smoke test)
#    - interop (rustls aws_lc_rs, QUIC, quinn, Go)
#    - Manual trigger of .github/workflows/security.yml (libFuzzer + cargo-audit)
```

## 3. Stage 3 (`pre-audit`) → Stage 4 (`audited`) Exit Criteria

- [ ] GitHub Actions CI green on Linux, Windows, and macOS (including MSRV `1.88.0` and `cargo-deny`).
- [ ] Timed Linux `cargo +nightly fuzz` campaigns run cleanly across `kx_shares`, `rfc9881_pkcs8`, `mldsa_verify`, and `quic_hp_and_aead` with zero crashes or OOMs.
- [ ] Constant-time regression suite (`dudect` / `ctgrind` on Linux) executed and archived with audit artifacts.
- [ ] Public API frozen (`v0.1.0-rc.1` / `v1.0.0-rc.1`) and handed off to independent cryptographic auditors with `docs/AUDIT_SCOPE.md`.
- [ ] All Critical and High third-party audit findings resolved and re-verified; audit report linked from `SECURITY.md`.
- [ ] Update `Cargo.toml` (`publish = true`), tag release, generate CycloneDX/SPDX SBOM, and publish to `crates.io`.
