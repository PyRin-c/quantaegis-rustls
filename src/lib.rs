//! Pure-Rust, `QuantAegis`-centered post-quantum cryptographic provider for `rustls` (`0.23.x`).
//!
//! > **Maturity: Stage 0 (`design` / M1 key exchange complete) — Pre-`1.0.0`, external audit not completed.**
//! > Full TLS 1.3 `CryptoProvider` assembly is under construction (M2); only verified foundation
//! > and RFC 10024 / FIPS 203 key-exchange modules are exposed here so unimplemented cryptography
//! > is never advertised prematurely.
//!
//! # Security & Engineering Invariants
//! - `#![forbid(unsafe_code)]` across the entire crate.
//! - Policy **B** default: built on `QuantAegis` Layer 1 PQC primitives and audited Pure-Rust
//!   dependencies without requiring OpenSSL, AWS-LC, or `ring`.
//! - `quantaegis-*/hazmat` features are never enabled in standard builds.
//! - Explicit TLS 1.3 policy profiles with fail-closed validation and no implicit downgrades.

#![forbid(unsafe_code)]

pub mod error;
pub mod kx;
pub mod policy;
pub mod random;

pub use error::Error;
pub use policy::{
    CertificatePolicy, CipherSuitePolicy, KeyExchangePolicy, ResumptionPolicy, TlsPolicy,
    TlsProfile,
};
pub use random::OsSecureRandom;
