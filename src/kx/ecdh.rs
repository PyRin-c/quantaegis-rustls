//! Classical NIST P-256 (`secp256r1`) and P-384 (`secp384r1`) ECDHE TLS 1.3 key exchange
//! backed by audited Pure-Rust `p256` and `p384` crates.
//!
//! # Security Invariants
//! - Strictly enforces RFC 8446 §4.2.8.2 uncompressed SEC1 point encoding (`0x04 || X || Y`):
//!   `65` bytes for P-256 and `97` bytes for P-384. Compressed points (`0x02`/`0x03`), the point
//!   at infinity, and off-curve points are rejected with `PeerMisbehaved::InvalidKeyShare`.
//! - Ephemeral scalars are generated from [`OsSecureRandom`] via `NonZeroScalar::try_generate_from_rng`
//!   and wrapped in `Zeroizing`.
//! - Computed ECDH x-coordinate shared secrets are staged in [`SecretBytes`] and explicitly
//!   checked against the identity point before returning to `rustls`.

use p256::elliptic_curve::Generate;
use p256::elliptic_curve::point::AffineCoordinates;
use p256::elliptic_curve::sec1::ToSec1Point;
use quantaegis_core::SecretBytes;
use rustls::crypto::{ActiveKeyExchange, GetRandomFailed, SharedSecret, SupportedKxGroup};
use rustls::ffdhe_groups::FfdheGroup;
use rustls::{Error as RustlsError, NamedGroup, ProtocolVersion};
use zeroize::Zeroizing;

use crate::kx::{INVALID_KEY_SHARE, SECP256R1_SHARE_LEN, SECP384R1_SHARE_LEN};
use crate::random::OsSecureRandom;

/// Classical `secp256r1` (NIST P-256) ECDHE key exchange group (TLS 1.3).
pub static SECP256R1: &dyn SupportedKxGroup = &Secp256r1Group;

/// Classical `secp384r1` (NIST P-384) ECDHE key exchange group (TLS 1.3).
pub static SECP384R1: &dyn SupportedKxGroup = &Secp384r1Group;

#[derive(Debug)]
struct Secp256r1Group;

impl SupportedKxGroup for Secp256r1Group {
    fn start(&self) -> Result<Box<dyn ActiveKeyExchange>, RustlsError> {
        let mut rng = OsSecureRandom;
        let scalar = Zeroizing::new(
            p256::NonZeroScalar::try_generate_from_rng(&mut rng)
                .map_err(|_| RustlsError::from(GetRandomFailed))?,
        );
        let pub_key = p256::PublicKey::from_secret_scalar(&scalar);
        let point = pub_key.to_sec1_point(false);
        let mut public_key = [0u8; SECP256R1_SHARE_LEN];
        if point.as_bytes().len() != SECP256R1_SHARE_LEN {
            return Err(INVALID_KEY_SHARE);
        }
        public_key.copy_from_slice(point.as_bytes());

        Ok(Box::new(ActiveSecp256r1 { scalar, public_key }))
    }

    fn ffdhe_group(&self) -> Option<FfdheGroup<'static>> {
        None
    }

    fn name(&self) -> NamedGroup {
        NamedGroup::secp256r1
    }

    fn fips(&self) -> bool {
        false
    }

    fn usable_for_version(&self, version: ProtocolVersion) -> bool {
        version == ProtocolVersion::TLSv1_3
    }
}

struct ActiveSecp256r1 {
    scalar: Zeroizing<p256::NonZeroScalar>,
    public_key: [u8; SECP256R1_SHARE_LEN],
}

impl ActiveKeyExchange for ActiveSecp256r1 {
    fn complete(self: Box<Self>, peer_pub_key: &[u8]) -> Result<SharedSecret, RustlsError> {
        // RFC 8446 §4.2.8.2: uncompressed SEC1 point only (`0x04 || X || Y`, 65 bytes).
        if peer_pub_key.len() != SECP256R1_SHARE_LEN || peer_pub_key[0] != 0x04 {
            return Err(INVALID_KEY_SHARE);
        }
        let peer_pk =
            p256::PublicKey::from_sec1_bytes(peer_pub_key).map_err(|_| INVALID_KEY_SHARE)?;
        let secret_point =
            (p256::ProjectivePoint::from(peer_pk.as_affine()) * self.scalar.as_ref()).to_affine();
        if bool::from(secret_point.is_identity()) {
            return Err(INVALID_KEY_SHARE);
        }
        let x = secret_point.x();
        let mut shared = SecretBytes::new([0u8; 32]);
        shared.expose_secret_mut().copy_from_slice(x.as_slice());
        Ok(SharedSecret::from(shared.expose_secret().as_slice()))
    }

    fn pub_key(&self) -> &[u8] {
        &self.public_key
    }

    fn ffdhe_group(&self) -> Option<FfdheGroup<'static>> {
        None
    }

    fn group(&self) -> NamedGroup {
        NamedGroup::secp256r1
    }
}

#[derive(Debug)]
struct Secp384r1Group;

impl SupportedKxGroup for Secp384r1Group {
    fn start(&self) -> Result<Box<dyn ActiveKeyExchange>, RustlsError> {
        let mut rng = OsSecureRandom;
        let scalar = Zeroizing::new(
            p384::NonZeroScalar::try_generate_from_rng(&mut rng)
                .map_err(|_| RustlsError::from(GetRandomFailed))?,
        );
        let pub_key = p384::PublicKey::from_secret_scalar(&scalar);
        let point = pub_key.to_sec1_point(false);
        let mut public_key = [0u8; SECP384R1_SHARE_LEN];
        if point.as_bytes().len() != SECP384R1_SHARE_LEN {
            return Err(INVALID_KEY_SHARE);
        }
        public_key.copy_from_slice(point.as_bytes());

        Ok(Box::new(ActiveSecp384r1 { scalar, public_key }))
    }

    fn ffdhe_group(&self) -> Option<FfdheGroup<'static>> {
        None
    }

    fn name(&self) -> NamedGroup {
        NamedGroup::secp384r1
    }

    fn fips(&self) -> bool {
        false
    }

    fn usable_for_version(&self, version: ProtocolVersion) -> bool {
        version == ProtocolVersion::TLSv1_3
    }
}

struct ActiveSecp384r1 {
    scalar: Zeroizing<p384::NonZeroScalar>,
    public_key: [u8; SECP384R1_SHARE_LEN],
}

impl ActiveKeyExchange for ActiveSecp384r1 {
    fn complete(self: Box<Self>, peer_pub_key: &[u8]) -> Result<SharedSecret, RustlsError> {
        // RFC 8446 §4.2.8.2: uncompressed SEC1 point only (`0x04 || X || Y`, 97 bytes).
        if peer_pub_key.len() != SECP384R1_SHARE_LEN || peer_pub_key[0] != 0x04 {
            return Err(INVALID_KEY_SHARE);
        }
        let peer_pk =
            p384::PublicKey::from_sec1_bytes(peer_pub_key).map_err(|_| INVALID_KEY_SHARE)?;
        let secret_point =
            (p384::ProjectivePoint::from(peer_pk.as_affine()) * self.scalar.as_ref()).to_affine();
        if bool::from(secret_point.is_identity()) {
            return Err(INVALID_KEY_SHARE);
        }
        let x = secret_point.x();
        let mut shared = SecretBytes::new([0u8; 48]);
        shared.expose_secret_mut().copy_from_slice(x.as_slice());
        Ok(SharedSecret::from(shared.expose_secret().as_slice()))
    }

    fn pub_key(&self) -> &[u8] {
        &self.public_key
    }

    fn ffdhe_group(&self) -> Option<FfdheGroup<'static>> {
        None
    }

    fn group(&self) -> NamedGroup {
        NamedGroup::secp384r1
    }
}
