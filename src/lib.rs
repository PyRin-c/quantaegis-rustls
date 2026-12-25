//! Pure-Rust, `QuantAegis`-centered post-quantum cryptographic provider for `rustls` (`0.23.x`).
//!
//! > **Maturity: Stage 1 (`experimental` / M3 PQC auth & `PqcStrict` complete) — Pre-`1.0.0`,
//! > external audit not completed.**
//! > Standalone TLS 1.3 handshakes with RFC 10024 `X25519MLKEM768`, FIPS 204 ML-DSA-44/65/87
//! > authentication (RFC 9881 PKCS#8 + WebPKI), mTLS, and `PqcStrict` are implemented; QUIC
//! > packet/header protection (M4) is not yet implemented.
//!
//! # Security & Engineering Invariants
//! - `#![forbid(unsafe_code)]` across the entire crate.
//! - Policy **B** default: built on `QuantAegis` Layer 1 PQC primitives and audited Pure-Rust
//!   dependencies without requiring OpenSSL, AWS-LC, or `ring`.
//! - `quantaegis-*/hazmat` features are never enabled in standard builds.
//! - Explicit TLS 1.3 policy profiles with fail-closed validation and no implicit downgrades.

#![forbid(unsafe_code)]

pub mod aead;
pub mod error;
pub mod hash;
pub mod hkdf;
pub mod key_provider;
pub mod kx;
pub mod policy;
pub mod provider;
pub mod random;
pub mod signature;

pub use error::Error;
pub use policy::{
    CertificatePolicy, CipherSuitePolicy, KeyExchangePolicy, ResumptionPolicy, TlsPolicy,
    TlsProfile,
};
pub use provider::{
    Capabilities, PolicyKeyShareSelector, apply_policy_to_client_config,
    apply_policy_to_server_config, capabilities, client_config_with_roots,
    client_config_with_roots_and_client_auth, provider, provider_with_policy,
    server_config_with_client_auth, server_config_with_single_cert,
};
pub use random::OsSecureRandom;
