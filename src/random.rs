//! Operating-system CSPRNG adapter shared by `rustls` and `quantaegis-core`.

use quantaegis_core::CryptoRng;
use rustls::crypto::{GetRandomFailed, SecureRandom};

/// OS-backed cryptographically secure random number generator (`getrandom`).
///
/// Implements both [`rustls::crypto::SecureRandom`] and [`quantaegis_core::CryptoRng`] so a
/// single fail-closed entropy source can drive TLS handshakes and `QuantAegis` primitives.
#[derive(Clone, Copy, Debug, Default)]
pub struct OsSecureRandom;

impl OsSecureRandom {
    /// Fills `dest` with cryptographically secure random bytes from the OS CSPRNG.
    pub fn fill_bytes(dest: &mut [u8]) -> Result<(), crate::Error> {
        getrandom::fill(dest).map_err(|_| crate::Error::RngFailure)
    }
}

impl SecureRandom for OsSecureRandom {
    fn fill(&self, buf: &mut [u8]) -> Result<(), GetRandomFailed> {
        getrandom::fill(buf).map_err(|_| GetRandomFailed)
    }
}

impl CryptoRng for OsSecureRandom {
    fn try_fill_bytes(&mut self, dest: &mut [u8]) -> quantaegis_core::Result<()> {
        getrandom::fill(dest).map_err(|_| quantaegis_core::Error::RngFailure)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fills_random_bytes_via_rustls_and_quantaegis_traits() {
        let mut a = [0u8; 32];
        let mut b = [0u8; 32];
        let mut rng = OsSecureRandom;

        assert!(SecureRandom::fill(&rng, &mut a).is_ok());
        assert!(CryptoRng::try_fill_bytes(&mut rng, &mut b).is_ok());
        assert_ne!(a, [0u8; 32]);
        assert_ne!(b, [0u8; 32]);
        assert_ne!(a, b);
    }
}
