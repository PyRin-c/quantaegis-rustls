## Summary / Motivation

<!-- Describe what this PR changes and why. Link related issues (e.g., Closes #123). -->

## Affected Areas

- [ ] Key Exchange (`src/kx.rs`, ML-KEM hybrids / classical groups)
- [ ] Signatures & PKI (`src/sign.rs`, `src/verify.rs`, `src/key_provider.rs`)
- [ ] AEAD / Hash / Cipher Suites (`src/aead.rs`, `src/cipher.rs`, `src/hash.rs`, `src/hmac.rs`)
- [ ] QUIC Packet & Header Protection (`src/quic.rs`)
- [ ] Interop / Fuzz / Benchmarks (`interop/`, `fuzz/`, `benches/`)
- [ ] CI / Release / Supply Chain (`.github/`, `deny.toml`)
- [ ] Documentation / Examples (`README.md`, `docs/`, `examples/`)

## Cryptographic & Security Impact

<!-- Mark N/A for pure docs/chore PRs; verify every applicable item for code changes. -->

- [ ] **Pure-Rust supply-chain invariant preserved**: No native C crypto crates (`openssl*`, `ring`, `aws-lc*`), no `quantaegis-*/hazmat` or `rsa/hazmat`, no `sha1`, and no `num-bigint-dig` added to the main dependency graph
- [ ] **Memory & panic safety**: `#![forbid(unsafe_code)]` preserved; untrusted wire/certificate/key inputs cannot trigger `unwrap`, `expect`, or `panic`
- [ ] **Zeroization & redaction**: Secret material is zeroized on drop and never exposed in `Debug` or error strings
- [ ] **Standards fidelity**: References exact RFC / FIPS / Internet-Draft identifiers and wire encodings

> **Security / Compatibility Notes** (breaking changes, wire-format changes, or `None`):
> - None

## Verification

<!-- Link the tests for new behavior or bug fixes and explain any coverage gaps. -->

```text
# Example:
# cargo fmt --all -- --check
# cargo clippy --all-targets --all-features --locked -- -D warnings
# cargo test --all-targets --all-features --locked
# cargo doc --all-features --locked --no-deps
# cargo deny check --locked
```

## Checklist

- [ ] PR title follows Conventional Commits (`<type>(<scope>): <summary>`)
- [ ] `cargo fmt`, `cargo clippy -D warnings`, `cargo test`, and `cargo doc` pass locally
- [ ] If dependencies changed: `cargo deny check --locked` passes and `cargo tree` confirms no forbidden crates/features
- [ ] [CHANGELOG.md](CHANGELOG.md) updated (or N/A for internal-only changes)

## Before merging

- [ ] CI and all three CodeQL analyses passed on the latest revision.
- [ ] A maintainer other than the author approved the latest diff on GitHub.

<!-- For a sole maintainer's own PR without independent review, leave the approval
box unchecked and note that no reviewer was available. -->
