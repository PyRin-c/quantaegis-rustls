//! Signature verification algorithms for `rustls-webpki` and TLS 1.3 `CertificateVerify`.
//!
//! Combines `QuantAegis` post-quantum ML-DSA (`ML-DSA-44/65/87`, NIST FIPS 204) with Pure-Rust
//! classical verification (`Ed25519`, `ECDSA P-256 / P-384`, and verification-only Public `WebPKI`
//! `RSA-PSS` / `RSA-PKCS#1 v1.5` for `2048..=8192`-bit keys), strictly filtered by [`TlsPolicy`].

pub mod classical;
pub mod mldsa;
pub mod rsa;

use rustls::SignatureScheme;
use rustls::crypto::WebPkiSupportedAlgorithms;

use crate::Error;
use crate::policy::{CertificatePolicy, TlsPolicy};

pub use classical::{
    CLASSICAL_SUPPORTED_ALGORITHMS, ECDSA_P256_SHA256, ECDSA_P256_SHA384, ECDSA_P384_SHA256,
    ECDSA_P384_SHA384, ED25519,
};
pub use mldsa::{ML_DSA_44, ML_DSA_65, ML_DSA_87};
pub use rsa::{
    RSA_PKCS1_2048_8192_SHA256, RSA_PKCS1_2048_8192_SHA256_ABSENT_PARAMS,
    RSA_PKCS1_2048_8192_SHA384, RSA_PKCS1_2048_8192_SHA384_ABSENT_PARAMS,
    RSA_PKCS1_2048_8192_SHA512, RSA_PKCS1_2048_8192_SHA512_ABSENT_PARAMS, RSA_PSS_2048_8192_SHA256,
    RSA_PSS_2048_8192_SHA384, RSA_PSS_2048_8192_SHA512,
};

/// Combined PQC + classical `WebPkiSupportedAlgorithms` set (`CertificatePolicy::AllowClassical`).
///
/// Prioritizes ML-DSA (`ML-DSA-65`, `ML-DSA-87`, `ML-DSA-44`) before Ed25519, ECDSA, and
/// verification-only Public `WebPKI` RSA (`RSA-PSS` for TLS 1.3 `CertificateVerify`; `RSA-PSS` and
/// `RSA-PKCS#1 v1.5` for X.509 certificate chains per RFC 8446 §4.2.3).
pub static ALL_SUPPORTED_ALGORITHMS: WebPkiSupportedAlgorithms = WebPkiSupportedAlgorithms {
    all: &[
        ML_DSA_65,
        ML_DSA_87,
        ML_DSA_44,
        ED25519,
        ECDSA_P384_SHA384,
        ECDSA_P256_SHA256,
        ECDSA_P256_SHA384,
        ECDSA_P384_SHA256,
        RSA_PSS_2048_8192_SHA256,
        RSA_PSS_2048_8192_SHA384,
        RSA_PSS_2048_8192_SHA512,
        RSA_PKCS1_2048_8192_SHA256,
        RSA_PKCS1_2048_8192_SHA384,
        RSA_PKCS1_2048_8192_SHA512,
        RSA_PKCS1_2048_8192_SHA256_ABSENT_PARAMS,
        RSA_PKCS1_2048_8192_SHA384_ABSENT_PARAMS,
        RSA_PKCS1_2048_8192_SHA512_ABSENT_PARAMS,
    ],
    mapping: &[
        (SignatureScheme::ML_DSA_65, &[ML_DSA_65]),
        (SignatureScheme::ML_DSA_87, &[ML_DSA_87]),
        (SignatureScheme::ML_DSA_44, &[ML_DSA_44]),
        (SignatureScheme::ED25519, &[ED25519]),
        (SignatureScheme::ECDSA_NISTP384_SHA384, &[ECDSA_P384_SHA384]),
        (SignatureScheme::ECDSA_NISTP256_SHA256, &[ECDSA_P256_SHA256]),
        (SignatureScheme::RSA_PSS_SHA256, &[RSA_PSS_2048_8192_SHA256]),
        (SignatureScheme::RSA_PSS_SHA384, &[RSA_PSS_2048_8192_SHA384]),
        (SignatureScheme::RSA_PSS_SHA512, &[RSA_PSS_2048_8192_SHA512]),
    ],
};

/// Combined PQC + classical `WebPkiSupportedAlgorithms` set for opt-in safe TLS 1.2 fallback
/// (`CertificatePolicy::AllowClassical` + `TlsPolicy::with_tls12_compatible(true)`).
///
/// Extends [`ALL_SUPPORTED_ALGORITHMS`] with `RSA_PKCS1_SHA256/384/512` handshake signature
/// mappings required by legacy TLS 1.2 peers (SHA-1 remains strictly forbidden).
#[cfg(feature = "tls12")]
pub static ALL_SUPPORTED_ALGORITHMS_TLS12: WebPkiSupportedAlgorithms = WebPkiSupportedAlgorithms {
    all: ALL_SUPPORTED_ALGORITHMS.all,
    mapping: &[
        (SignatureScheme::ML_DSA_65, &[ML_DSA_65]),
        (SignatureScheme::ML_DSA_87, &[ML_DSA_87]),
        (SignatureScheme::ML_DSA_44, &[ML_DSA_44]),
        (SignatureScheme::ED25519, &[ED25519]),
        (SignatureScheme::ECDSA_NISTP384_SHA384, &[ECDSA_P384_SHA384]),
        (SignatureScheme::ECDSA_NISTP256_SHA256, &[ECDSA_P256_SHA256]),
        (SignatureScheme::RSA_PSS_SHA256, &[RSA_PSS_2048_8192_SHA256]),
        (SignatureScheme::RSA_PSS_SHA384, &[RSA_PSS_2048_8192_SHA384]),
        (SignatureScheme::RSA_PSS_SHA512, &[RSA_PSS_2048_8192_SHA512]),
        (
            SignatureScheme::RSA_PKCS1_SHA256,
            &[
                RSA_PKCS1_2048_8192_SHA256,
                RSA_PKCS1_2048_8192_SHA256_ABSENT_PARAMS,
            ],
        ),
        (
            SignatureScheme::RSA_PKCS1_SHA384,
            &[
                RSA_PKCS1_2048_8192_SHA384,
                RSA_PKCS1_2048_8192_SHA384_ABSENT_PARAMS,
            ],
        ),
        (
            SignatureScheme::RSA_PKCS1_SHA512,
            &[
                RSA_PKCS1_2048_8192_SHA512,
                RSA_PKCS1_2048_8192_SHA512_ABSENT_PARAMS,
            ],
        ),
    ],
};

/// Category 3+ post-quantum-only `WebPkiSupportedAlgorithms` set (`CertificatePolicy::PostQuantumOnly`).
///
/// Excludes all classical signature algorithms and Category-2 `ML-DSA-44` from both X.509 chain
/// verification (`all`) and TLS 1.3 `CertificateVerify` (`mapping`).
pub static PQC_ONLY_SUPPORTED_ALGORITHMS: WebPkiSupportedAlgorithms = WebPkiSupportedAlgorithms {
    all: &[ML_DSA_65, ML_DSA_87],
    mapping: &[
        (SignatureScheme::ML_DSA_65, &[ML_DSA_65]),
        (SignatureScheme::ML_DSA_87, &[ML_DSA_87]),
    ],
};

/// Returns the `WebPkiSupportedAlgorithms` permitted by `policy`.
pub fn signature_algorithms_for_policy(
    policy: &TlsPolicy,
) -> Result<WebPkiSupportedAlgorithms, Error> {
    policy.validate()?;

    Ok(match policy.certificates() {
        CertificatePolicy::AllowClassical => {
            #[cfg(feature = "tls12")]
            if policy.tls12_compatible() {
                return Ok(ALL_SUPPORTED_ALGORITHMS_TLS12);
            }
            ALL_SUPPORTED_ALGORITHMS
        }
        CertificatePolicy::PostQuantumOnly => PQC_ONLY_SUPPORTED_ALGORITHMS,
    })
}
