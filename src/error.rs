//! Structured, non-panicking error types for `quantaegis-rustls`.

use core::fmt;

/// Error returned by `quantaegis-rustls` operations and policy validation.
///
/// Variants never embed raw secret material so `Display` and `Debug` outputs remain safe to log.
#[derive(Clone, Debug, PartialEq)]
#[non_exhaustive]
pub enum Error {
    /// Operating system CSPRNG failed to supply entropy.
    RngFailure,
    /// Input byte slice length did not match the specification-mandated size.
    InvalidLength {
        /// Expected byte length per specification.
        expected: usize,
        /// Actual byte length received.
        actual: usize,
    },
    /// Peer key-share payload failed cryptographic validation.
    InvalidKeyShare,
    /// Classical Diffie-Hellman step produced a non-contributory (all-zero) shared secret.
    NonContributoryKeyExchange,
    /// Requested TLS security policy is empty, unsupported, or internally contradictory.
    InvalidPolicy(&'static str),
    /// `rustls` rejected the TLS configuration (for example, invalid certificate/key pair).
    TlsConfig(rustls::Error),
    /// Underlying cryptographic primitive reported a failure.
    CryptoFailure,
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::RngFailure => f.write_str("OS CSPRNG failed to generate random bytes"),
            Self::InvalidLength { expected, actual } => {
                write!(
                    f,
                    "invalid cryptographic input length: expected {expected} bytes, got {actual} bytes"
                )
            }
            Self::InvalidKeyShare => f.write_str("peer TLS key share failed validation"),
            Self::NonContributoryKeyExchange => {
                f.write_str("key exchange produced a non-contributory shared secret")
            }
            Self::InvalidPolicy(reason) => write!(f, "invalid TLS security policy: {reason}"),
            Self::TlsConfig(err) => write!(f, "TLS configuration error: {err}"),
            Self::CryptoFailure => f.write_str("underlying cryptographic operation failed"),
        }
    }
}

impl std::error::Error for Error {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::TlsConfig(err) => Some(err),
            _ => None,
        }
    }
}

impl From<rustls::Error> for Error {
    fn from(err: rustls::Error) -> Self {
        Self::TlsConfig(err)
    }
}

impl From<quantaegis_core::Error> for Error {
    fn from(err: quantaegis_core::Error) -> Self {
        match err {
            quantaegis_core::Error::RngFailure => Self::RngFailure,
            quantaegis_core::Error::InvalidLength { expected, actual } => {
                Self::InvalidLength { expected, actual }
            }
            _ => Self::CryptoFailure,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn maps_quantaegis_errors_without_panicking() {
        assert_eq!(
            Error::from(quantaegis_core::Error::RngFailure),
            Error::RngFailure
        );
        assert_eq!(
            Error::from(quantaegis_core::Error::InvalidLength {
                expected: 1216,
                actual: 32,
            }),
            Error::InvalidLength {
                expected: 1216,
                actual: 32,
            }
        );
        assert_ne!(Error::InvalidKeyShare.to_string(), "");
    }

    #[test]
    fn exposes_inner_rustls_error_via_source() {
        use std::error::Error as _;

        let wrapped = Error::from(rustls::Error::InappropriateHandshakeMessage {
            expect_types: vec![],
            got_type: rustls::HandshakeType::ClientHello,
        });
        assert!(wrapped.source().is_some());
        assert!(Error::CryptoFailure.source().is_none());
    }
}
