//! Pure-Rust, `QuantAegis`-centered post-quantum cryptographic provider for `rustls` (`0.23.x`).
//!
//! > **Maturity: Pre-`1.0.0` (`0.1.0-rc.1`, pre-audit) — external cryptographic audit not yet
//! > completed.**
//! > This release candidate is for evaluation. No FIPS 140-3 validation is claimed.
//! > Implements standalone TLS 1.3 & QUIC (RFC 9001 / RFC 9369 / Multipath) with RFC 10024 hybrids
//! > (`X25519MLKEM768`, `SECP256R1MLKEM768`, `SECP384R1MLKEM1024`), pure `MLKEM768` / `MLKEM1024`,
//! > classical `X25519` / `SECP256R1` / `SECP384R1`, FIPS 204 ML-DSA-44/65/87 authentication
//! > (RFC 9881 PKCS#8 + WebPKI), classical Ed25519 / ECDSA authentication, verification-only
//! > Public WebPKI RSA (`2048..=8192` bits under `AllowClassical`), mTLS, `PqcStrict`, and
//! > explicitly opt-in classical migration features (`rsa-signing` for `2048..=4096`-bit RSA signing
//! > and `tls12` for safe ECDHE+AEAD TLS 1.2 fallback under `Compatible` only).
//!
//! # Security & Engineering Invariants
//! - `#![forbid(unsafe_code)]` across the entire crate.
//! - Pure-Rust standalone provider built on `QuantAegis` Layer 1 PQC primitives and
//!   Pure-Rust dependencies without requiring OpenSSL, AWS-LC, or `ring`.
//! - `quantaegis-*/hazmat`, `rsa/hazmat`, and `sha1` features are never enabled in standard builds.
//! - The default [`TlsPolicy::compatible`] permits classical key exchange and authentication.
//!   Require hybrid key exchange explicitly when the peer supports it.
//!
//! ```
//! use quantaegis_rustls::{TlsPolicy, capabilities};
//!
//! let hybrid = capabilities(&TlsPolicy::hybrid_required())?;
//! assert!(hybrid.classical_authentication);
//! let strict = capabilities(&TlsPolicy::pqc_strict())?;
//! assert!(!strict.classical_authentication);
//! # Ok::<(), quantaegis_rustls::Error>(())
//! ```
//!
//! For strict QUIC clients, call [`verify_quic_connection_policy`] after the handshake and
//! before exchanging application data. See [`quic_client_config_with_roots`] for wrapper limits.

#![forbid(unsafe_code)]

pub mod aead;
pub mod error;
pub mod hash;
pub mod hkdf;
pub mod key_provider;
pub mod kx;
pub mod policy;
pub mod provider;
pub mod quic;
pub mod random;
pub mod signature;
#[cfg(feature = "tls12")]
pub mod tls12;

pub use error::Error;
pub use policy::{
    CertificatePolicy, CipherSuitePolicy, KeyExchangePolicy, ResumptionPolicy, TlsPolicy,
    TlsProfile,
};
pub use provider::{
    Capabilities, PolicyKeyShareSelector, apply_policy_to_client_config,
    apply_policy_to_server_config, capabilities, client_config_with_roots,
    client_config_with_roots_and_client_auth, provider, provider_with_policy,
    quic_client_config_with_roots, quic_client_config_with_roots_and_client_auth,
    quic_server_config_with_cert_resolver, quic_server_config_with_cert_resolver_and_client_auth,
    quic_server_config_with_client_auth, quic_server_config_with_single_cert,
    server_config_with_cert_resolver, server_config_with_cert_resolver_and_client_auth,
    server_config_with_client_auth, server_config_with_single_cert, verify_quic_connection_policy,
};
pub use quic::QUIC_INITIAL_SUITE;
pub use random::OsSecureRandom;
