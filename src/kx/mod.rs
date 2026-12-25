//! TLS 1.3 key exchange groups (`SupportedKxGroup` / `ActiveKeyExchange`).
//!
//! # Standards Implemented
//! - **RFC 10024** PQ/T hybrid key exchange groups:
//!   - **`X25519MLKEM768`** (`ML-KEM-768 || X25519`, `post_quantum_first = true`):
//!     client share `1,216` B (`ek[1,184] || x25519_pk[32]`), server share `1,120` B
//!     (`ct[1,088] || x25519_pk[32]`), shared secret `64` B (`mlkem_ss[32] || x25519_ss[32]`).
//!     Distinct from `QuantAegis`'s generic `X-Wing` combiner, which MUST NOT be registered as TLS
//!     `X25519MLKEM768`.
//!   - **`SECP256R1MLKEM768`** (`secp256r1 || ML-KEM-768`, `post_quantum_first = false`):
//!     client share `1,249` B (`p256_pk[65] || ek[1,184]`), server share `1,153` B
//!     (`p256_pk[65] || ct[1,088]`), shared secret `64` B (`p256_ss[32] || mlkem_ss[32]`).
//!   - **`SECP384R1MLKEM1024`** (`secp384r1 || ML-KEM-1024`, `post_quantum_first = false`):
//!     client share `1,665` B (`p384_pk[97] || ek[1,568]`), server share `1,665` B
//!     (`p384_pk[97] || ct[1,568]`), shared secret `80` B (`p384_ss[48] || mlkem_ss[32]`).
//! - **ML-KEM-768 / ML-KEM-1024** (`NamedGroup::MLKEM768` / `NamedGroup::MLKEM1024`): pure PQ
//!   KEM groups backed directly by `quantaegis-ml-kem`.
//! - **X25519 / `secp256r1` / `secp384r1`**: classical compatibility groups backed by
//!   `x25519-dalek`, `p256`, and `p384` with strict RFC 7748 / RFC 8446 §4.2.8.2 point validation.

mod ecdh;
mod hybrid;
mod mlkem;
mod x25519;

use rustls::crypto::SupportedKxGroup;
use rustls::{Error as RustlsError, NamedGroup, PeerMisbehaved};

use crate::Error;
use crate::policy::{KeyExchangePolicy, TlsPolicy};

pub use ecdh::{SECP256R1, SECP384R1};
pub use mlkem::{MLKEM768, MLKEM1024};
pub use x25519::X25519;

/// Exact byte length of an X25519 public key share (RFC 7748 / RFC 8446).
pub const X25519_SHARE_LEN: usize = 32;
/// Exact byte length of an uncompressed `secp256r1` public key share (`0x04 || X || Y`, 65 bytes).
pub const SECP256R1_SHARE_LEN: usize = 65;
/// Exact byte length of an uncompressed `secp384r1` public key share (`0x04 || X || Y`, 97 bytes).
pub const SECP384R1_SHARE_LEN: usize = 97;
/// Exact byte length of an ML-KEM-768 client encapsulation key share (FIPS 203).
pub const MLKEM768_CLIENT_SHARE_LEN: usize = quantaegis_ml_kem::ml_kem_768::EK_LEN;
/// Exact byte length of an ML-KEM-768 server ciphertext share (FIPS 203).
pub const MLKEM768_SERVER_SHARE_LEN: usize = quantaegis_ml_kem::ml_kem_768::CT_LEN;
/// Exact byte length of an ML-KEM-1024 client encapsulation key share (FIPS 203).
pub const MLKEM1024_CLIENT_SHARE_LEN: usize = quantaegis_ml_kem::ml_kem_1024::EK_LEN;
/// Exact byte length of an ML-KEM-1024 server ciphertext share (FIPS 203).
pub const MLKEM1024_SERVER_SHARE_LEN: usize = quantaegis_ml_kem::ml_kem_1024::CT_LEN;
/// Exact byte length of an `X25519MLKEM768` client key share (`1,216` bytes, RFC 10024).
pub const X25519MLKEM768_CLIENT_SHARE_LEN: usize = MLKEM768_CLIENT_SHARE_LEN + X25519_SHARE_LEN;
/// Exact byte length of an `X25519MLKEM768` server key share (`1,120` bytes, RFC 10024).
pub const X25519MLKEM768_SERVER_SHARE_LEN: usize = MLKEM768_SERVER_SHARE_LEN + X25519_SHARE_LEN;
/// Exact byte length of an `X25519MLKEM768` shared secret (`64` bytes, RFC 10024).
pub const X25519MLKEM768_SHARED_SECRET_LEN: usize = 64;
/// Exact byte length of a `secp256r1MLKEM768` client key share (`1,249` bytes, RFC 10024).
pub const SECP256R1MLKEM768_CLIENT_SHARE_LEN: usize =
    SECP256R1_SHARE_LEN + MLKEM768_CLIENT_SHARE_LEN;
/// Exact byte length of a `secp256r1MLKEM768` server key share (`1,153` bytes, RFC 10024).
pub const SECP256R1MLKEM768_SERVER_SHARE_LEN: usize =
    SECP256R1_SHARE_LEN + MLKEM768_SERVER_SHARE_LEN;
/// Exact byte length of a `secp256r1MLKEM768` shared secret (`64` bytes, RFC 10024).
pub const SECP256R1MLKEM768_SHARED_SECRET_LEN: usize = 64;
/// Exact byte length of a `secp384r1MLKEM1024` client key share (`1,665` bytes, RFC 10024).
pub const SECP384R1MLKEM1024_CLIENT_SHARE_LEN: usize =
    SECP384R1_SHARE_LEN + MLKEM1024_CLIENT_SHARE_LEN;
/// Exact byte length of a `secp384r1MLKEM1024` server key share (`1,665` bytes, RFC 10024).
pub const SECP384R1MLKEM1024_SERVER_SHARE_LEN: usize =
    SECP384R1_SHARE_LEN + MLKEM1024_SERVER_SHARE_LEN;
/// Exact byte length of a `secp384r1MLKEM1024` shared secret (`80` bytes, RFC 10024).
pub const SECP384R1MLKEM1024_SHARED_SECRET_LEN: usize = 80;

/// Standard `rustls` peer-misbehaved error for malformed or non-contributory key shares.
pub(crate) const INVALID_KEY_SHARE: RustlsError =
    RustlsError::PeerMisbehaved(PeerMisbehaved::InvalidKeyShare);

/// Classical `X25519` ECDHE key exchange group permitting opt-in TLS 1.2 fallback as well as
/// TLS 1.3.
#[cfg(feature = "tls12")]
pub static X25519_TLS12: &dyn SupportedKxGroup = &Tls12CompatGroup(X25519);

/// Classical `secp256r1` (NIST P-256) ECDHE key exchange group permitting opt-in TLS 1.2 fallback
/// as well as TLS 1.3.
#[cfg(feature = "tls12")]
pub static SECP256R1_TLS12: &dyn SupportedKxGroup = &Tls12CompatGroup(SECP256R1);

/// Classical `secp384r1` (NIST P-384) ECDHE key exchange group permitting opt-in TLS 1.2 fallback
/// as well as TLS 1.3.
#[cfg(feature = "tls12")]
pub static SECP384R1_TLS12: &dyn SupportedKxGroup = &Tls12CompatGroup(SECP384R1);

#[cfg(feature = "tls12")]
#[derive(Debug)]
struct Tls12CompatGroup(&'static dyn SupportedKxGroup);

#[cfg(feature = "tls12")]
impl SupportedKxGroup for Tls12CompatGroup {
    fn start(&self) -> Result<Box<dyn rustls::crypto::ActiveKeyExchange>, RustlsError> {
        self.0.start()
    }

    fn start_and_complete(
        &self,
        client_share: &[u8],
    ) -> Result<rustls::crypto::CompletedKeyExchange, RustlsError> {
        self.0.start_and_complete(client_share)
    }

    fn ffdhe_group(&self) -> Option<rustls::ffdhe_groups::FfdheGroup<'static>> {
        self.0.ffdhe_group()
    }

    fn name(&self) -> NamedGroup {
        self.0.name()
    }

    fn fips(&self) -> bool {
        self.0.fips()
    }

    fn usable_for_version(&self, version: rustls::ProtocolVersion) -> bool {
        matches!(
            version,
            rustls::ProtocolVersion::TLSv1_3 | rustls::ProtocolVersion::TLSv1_2
        )
    }
}

/// RFC 10024 `X25519MLKEM768` hybrid key exchange (`ML-KEM-768 || X25519`).
pub static X25519MLKEM768: &dyn SupportedKxGroup = &hybrid::Hybrid {
    classical: X25519,
    post_quantum: MLKEM768,
    name: NamedGroup::X25519MLKEM768,
    layout: hybrid::Layout {
        classical_share_len: X25519_SHARE_LEN,
        post_quantum_client_share_len: MLKEM768_CLIENT_SHARE_LEN,
        post_quantum_server_share_len: MLKEM768_SERVER_SHARE_LEN,
        post_quantum_first: true,
    },
};

/// RFC 10024 `secp256r1MLKEM768` hybrid key exchange (`secp256r1 || ML-KEM-768`).
pub static SECP256R1MLKEM768: &dyn SupportedKxGroup = &hybrid::Hybrid {
    classical: SECP256R1,
    post_quantum: MLKEM768,
    name: NamedGroup::secp256r1MLKEM768,
    layout: hybrid::Layout {
        classical_share_len: SECP256R1_SHARE_LEN,
        post_quantum_client_share_len: MLKEM768_CLIENT_SHARE_LEN,
        post_quantum_server_share_len: MLKEM768_SERVER_SHARE_LEN,
        post_quantum_first: false,
    },
};

/// RFC 10024 `secp384r1MLKEM1024` hybrid key exchange (`secp384r1 || ML-KEM-1024`).
pub static SECP384R1MLKEM1024: &dyn SupportedKxGroup = &hybrid::Hybrid {
    classical: SECP384R1,
    post_quantum: MLKEM1024,
    name: NamedGroup::secp384r1MLKEM1024,
    layout: hybrid::Layout {
        classical_share_len: SECP384R1_SHARE_LEN,
        post_quantum_client_share_len: MLKEM1024_CLIENT_SHARE_LEN,
        post_quantum_server_share_len: MLKEM1024_SERVER_SHARE_LEN,
        post_quantum_first: false,
    },
};

/// Returns the ordered list of key exchange groups permitted by `policy`.
///
/// Validates `policy` first and excludes disallowed groups completely so no implicit downgrade
/// can occur during TLS 1.3 handshake negotiation.
///
/// # Ordering Notes
/// - `Compatible` and `HybridRequired` prefer `X25519MLKEM768` -> `SECP256R1MLKEM768` ->
///   `SECP384R1MLKEM1024` for general latency/interoperability compatibility.
/// - `PqcStrict` prefers `X25519MLKEM768` -> `SECP384R1MLKEM1024` -> `SECP256R1MLKEM768` ->
///   `MLKEM1024` -> `MLKEM768` (prioritizing Category 5 `ML-KEM-1024` hybrids ahead of P-256).
/// - On classical-only peers under `Compatible`, `rustls 0.23`'s server `NamedGroup::rank()`
///   ranks `secp384r1` above `X25519` / `secp256r1` (matching upstream `rustls` defaults).
pub fn kx_groups_for_policy(
    policy: &TlsPolicy,
) -> Result<Vec<&'static dyn SupportedKxGroup>, Error> {
    policy.validate()?;

    let groups: Vec<&'static dyn SupportedKxGroup> = match policy.key_exchange() {
        KeyExchangePolicy::HybridPreferredWithClassical => {
            #[cfg(feature = "tls12")]
            if policy.tls12_compatible() {
                return Ok(vec![
                    X25519MLKEM768,
                    SECP256R1MLKEM768,
                    SECP384R1MLKEM1024,
                    X25519_TLS12,
                    SECP256R1_TLS12,
                    SECP384R1_TLS12,
                ]);
            }
            vec![
                X25519MLKEM768,
                SECP256R1MLKEM768,
                SECP384R1MLKEM1024,
                X25519,
                SECP256R1,
                SECP384R1,
            ]
        }
        KeyExchangePolicy::HybridOnly => {
            vec![X25519MLKEM768, SECP256R1MLKEM768, SECP384R1MLKEM1024]
        }
        KeyExchangePolicy::PostQuantumOrHybridOnly => vec![
            X25519MLKEM768,
            SECP384R1MLKEM1024,
            SECP256R1MLKEM768,
            MLKEM1024,
            MLKEM768,
        ],
    };

    Ok(groups)
}
