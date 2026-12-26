# Working on quantaegis-rustls

## Core Engineering Rules

1. **Strategy B → A → C**:
   - Standard builds MUST follow Policy B (QuantAegis Layer 1 + audited Pure-Rust dependencies).
   - Never add `openssl`, `openssl-sys`, `ring`, `aws-lc-rs`, `aws-lc-sys`, `aws-lc-fips-sys`, `boring`, `boring-sys`, `zstd-sys`, or `libz-sys` to the main `Cargo.toml`.
   - Never enable `hazmat` features on `quantaegis-ml-kem` or `quantaegis-ml-dsa` in standard builds (and do not depend on `quantaegis-hybrid` or `quantaegis-sdk`, which enable `quantaegis-ml-kem/hazmat`).
   - Any Policy A comparison harness must live in an isolated, excluded manifest outside the main dependency graph.
2. **Code Safety**:
   - Keep `#![forbid(unsafe_code)]` and `clippy::{unwrap_used, expect_used, panic} = "deny"`.
   - Untrusted peer inputs (KeyShare, ciphertexts, signatures, DER/PEM keys) MUST NEVER panic.
   - Zeroize all secret buffers on drop and never log or format secret material.
3. **Standards Fidelity**:
   - TLS `X25519MLKEM768` follows RFC 10024 (64-byte concatenated shared secret). Never substitute X-Wing.
   - Do not list unimplemented algorithms or modes in public APIs.
4. **Verification Gate before Finishing Changes**:
   - `cargo fmt --all -- --check`
   - `cargo clippy --all-targets --all-features --locked -- -D warnings`
   - `cargo test --all-targets --locked` and `cargo test --all-targets --all-features --locked`
   - `cargo tree --locked --all-features --target all -e features` (verify no forbidden crates and no `hazmat`)
