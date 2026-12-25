//! Signature verification algorithms for `rustls-webpki` and TLS 1.3 `CertificateVerify`.
//!
//! Classical algorithms (Ed25519, ECDSA P-256 / P-384) are provided in M2.
//! Post-quantum ML-DSA (`ML-DSA-44/65/87`) verification is scheduled for M3.

pub mod classical;

pub use classical::CLASSICAL_SUPPORTED_ALGORITHMS;
