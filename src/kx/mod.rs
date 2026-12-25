//! TLS 1.3 key exchange groups (`SupportedKxGroup` / `ActiveKeyExchange`).
//!
//! # Standards Implemented
//! - **RFC 10024** (`X25519MLKEM768`): PQ/T hybrid key exchange combining `QuantAegis`
//!   **ML-KEM-768** (NIST FIPS 203) and **X25519** (RFC 7748) via 64-byte concatenation
//!   `ML-KEM-768 shared secret (32 B) || X25519 shared secret (32 B)`.
//!   - Client key share: `1,216` bytes (`ek[1,184] || x25519_pk[32]`).
//!   - Server key share: `1,120` bytes (`ct[1,088] || x25519_pk[32]`).
//!   - Shared secret: `64` bytes (`mlkem_ss[32] || x25519_ss[32]`).
//!   - **Note**: This is distinct from `QuantAegis`'s generic `X-Wing` combiner, which MUST NOT
//!     be registered as TLS `X25519MLKEM768`.
//! - **ML-KEM-768 / ML-KEM-1024** (`NamedGroup::MLKEM768` / `NamedGroup::MLKEM1024`): pure PQ
//!   KEM groups backed directly by `quantaegis-ml-kem`.
//! - **X25519** (`NamedGroup::X25519`): classical compatibility group backed by `x25519-dalek`
//!   with explicit non-contributory (all-zero) shared-secret rejection.

mod hybrid;
mod mlkem;
mod x25519;

use rustls::crypto::SupportedKxGroup;
use rustls::{Error as RustlsError, NamedGroup, PeerMisbehaved};

use crate::Error;
use crate::policy::{KeyExchangePolicy, TlsPolicy};

pub use mlkem::{MLKEM768, MLKEM1024};
pub use x25519::X25519;

/// Exact byte length of an X25519 public key share (RFC 7748 / RFC 8446).
pub const X25519_SHARE_LEN: usize = 32;
/// Exact byte length of an ML-KEM-768 client encapsulation key share (FIPS 203).
pub const MLKEM768_CLIENT_SHARE_LEN: usize = quantaegis_ml_kem::ml_kem_768::EK_LEN;
/// Exact byte length of an ML-KEM-768 server ciphertext share (FIPS 203).
pub const MLKEM768_SERVER_SHARE_LEN: usize = quantaegis_ml_kem::ml_kem_768::CT_LEN;
/// Exact byte length of an `X25519MLKEM768` client key share (`1,216` bytes, RFC 10024).
pub const X25519MLKEM768_CLIENT_SHARE_LEN: usize = MLKEM768_CLIENT_SHARE_LEN + X25519_SHARE_LEN;
/// Exact byte length of an `X25519MLKEM768` server key share (`1,120` bytes, RFC 10024).
pub const X25519MLKEM768_SERVER_SHARE_LEN: usize = MLKEM768_SERVER_SHARE_LEN + X25519_SHARE_LEN;
/// Exact byte length of an `X25519MLKEM768` shared secret (`64` bytes, RFC 10024).
pub const X25519MLKEM768_SHARED_SECRET_LEN: usize = 64;

/// Standard `rustls` peer-misbehaved error for malformed or non-contributory key shares.
pub(crate) const INVALID_KEY_SHARE: RustlsError =
    RustlsError::PeerMisbehaved(PeerMisbehaved::InvalidKeyShare);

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

/// Returns the ordered list of key exchange groups permitted by `policy`.
///
/// Validates `policy` first and excludes disallowed groups completely so no implicit downgrade
/// can occur during TLS 1.3 handshake negotiation.
pub fn kx_groups_for_policy(
    policy: &TlsPolicy,
) -> Result<Vec<&'static dyn SupportedKxGroup>, Error> {
    policy.validate()?;

    let groups: Vec<&'static dyn SupportedKxGroup> = match policy.key_exchange() {
        KeyExchangePolicy::HybridPreferredWithClassical => vec![X25519MLKEM768, X25519],
        KeyExchangePolicy::HybridOnly => vec![X25519MLKEM768],
        KeyExchangePolicy::PostQuantumOrHybridOnly => vec![X25519MLKEM768, MLKEM1024, MLKEM768],
    };

    Ok(groups)
}
