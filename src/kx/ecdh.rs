//! Classical NIST P-256 (`secp256r1`) and P-384 (`secp384r1`) ECDHE TLS 1.3 key exchange
//! backed by audited Pure-Rust `p256` and `p384` crates.
//!
//! # Security Invariants
//! - Strictly enforces RFC 8446 §4.2.8.2 uncompressed SEC1 point encoding (`0x04 || X || Y`):
//!   `65` bytes for P-256 and `97` bytes for P-384. Compressed points (`0x02`/`0x03`), the point
//!   at infinity, non-canonical coordinates (`>= p`), and off-curve points are rejected with
//!   `PeerMisbehaved::InvalidKeyShare`.
//! - `start_and_complete` validates the peer SEC1 point *before* invoking `OsSecureRandom` or
//!   performing scalar multiplication, preventing unauthenticated server CPU/CSPRNG exhaustion.
//! - Ephemeral scalars are wrapped in `Zeroizing<NonZeroScalar>`, and all intermediate ECDH
//!   points (`ProjectivePoint`, `AffinePoint`) and affine x-coordinates (`FieldBytes`) are
//!   explicitly zeroized on every exit path before returning `SharedSecret`.

use p256::elliptic_curve::Generate;
use p256::elliptic_curve::point::AffineCoordinates;
use p256::elliptic_curve::sec1::ToSec1Point;
use rustls::crypto::{
    ActiveKeyExchange, CompletedKeyExchange, GetRandomFailed, SharedSecret, SupportedKxGroup,
};
use rustls::ffdhe_groups::FfdheGroup;
use rustls::{Error as RustlsError, NamedGroup, ProtocolVersion};
use zeroize::{Zeroize, Zeroizing};

use crate::kx::{INVALID_KEY_SHARE, SECP256R1_SHARE_LEN, SECP384R1_SHARE_LEN};
use crate::random::OsSecureRandom;

/// Classical `secp256r1` (NIST P-256) ECDHE key exchange group (TLS 1.3).
pub static SECP256R1: &dyn SupportedKxGroup = &Secp256r1Group;

/// Classical `secp384r1` (NIST P-384) ECDHE key exchange group (TLS 1.3).
pub static SECP384R1: &dyn SupportedKxGroup = &Secp384r1Group;

fn parse_p256_uncompressed_peer(peer_pub_key: &[u8]) -> Result<p256::PublicKey, RustlsError> {
    if peer_pub_key.len() != SECP256R1_SHARE_LEN || peer_pub_key[0] != 0x04 {
        return Err(INVALID_KEY_SHARE);
    }
    p256::PublicKey::from_sec1_bytes(peer_pub_key).map_err(|_| INVALID_KEY_SHARE)
}

fn p256_ecdh_zeroizing(
    scalar: &p256::NonZeroScalar,
    peer_pk: &p256::PublicKey,
) -> Result<SharedSecret, RustlsError> {
    let mut secret_proj = p256::ProjectivePoint::from(peer_pk.as_affine()) * scalar.as_ref();
    let mut secret_point = secret_proj.to_affine();
    secret_proj.zeroize();

    let is_identity = bool::from(secret_point.is_identity());
    let mut x = secret_point.x();
    secret_point.zeroize();

    if is_identity {
        x.zeroize();
        return Err(INVALID_KEY_SHARE);
    }

    let mut out = Vec::with_capacity(32);
    out.extend_from_slice(x.as_slice());
    x.zeroize();
    Ok(SharedSecret::from(out))
}

fn parse_p384_uncompressed_peer(peer_pub_key: &[u8]) -> Result<p384::PublicKey, RustlsError> {
    if peer_pub_key.len() != SECP384R1_SHARE_LEN || peer_pub_key[0] != 0x04 {
        return Err(INVALID_KEY_SHARE);
    }
    p384::PublicKey::from_sec1_bytes(peer_pub_key).map_err(|_| INVALID_KEY_SHARE)
}

fn p384_ecdh_zeroizing(
    scalar: &p384::NonZeroScalar,
    peer_pk: &p384::PublicKey,
) -> Result<SharedSecret, RustlsError> {
    let mut secret_proj = p384::ProjectivePoint::from(peer_pk.as_affine()) * scalar.as_ref();
    let mut secret_point = secret_proj.to_affine();
    secret_proj.zeroize();

    let is_identity = bool::from(secret_point.is_identity());
    let mut x = secret_point.x();
    secret_point.zeroize();

    if is_identity {
        x.zeroize();
        return Err(INVALID_KEY_SHARE);
    }

    let mut out = Vec::with_capacity(48);
    out.extend_from_slice(x.as_slice());
    x.zeroize();
    Ok(SharedSecret::from(out))
}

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

    fn start_and_complete(&self, client_share: &[u8]) -> Result<CompletedKeyExchange, RustlsError> {
        // Validate peer uncompressed SEC1 point BEFORE consuming OS CSPRNG or scalar math.
        let peer_pk = parse_p256_uncompressed_peer(client_share)?;
        let mut rng = OsSecureRandom;
        let scalar = Zeroizing::new(
            p256::NonZeroScalar::try_generate_from_rng(&mut rng)
                .map_err(|_| RustlsError::from(GetRandomFailed))?,
        );
        let secret = p256_ecdh_zeroizing(&scalar, &peer_pk)?;
        let pub_key = p256::PublicKey::from_secret_scalar(&scalar);
        let point = pub_key.to_sec1_point(false);
        if point.as_bytes().len() != SECP256R1_SHARE_LEN {
            return Err(INVALID_KEY_SHARE);
        }

        Ok(CompletedKeyExchange {
            group: NamedGroup::secp256r1,
            pub_key: point.as_bytes().to_vec(),
            secret,
        })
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
        let peer_pk = parse_p256_uncompressed_peer(peer_pub_key)?;
        p256_ecdh_zeroizing(&self.scalar, &peer_pk)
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

    fn start_and_complete(&self, client_share: &[u8]) -> Result<CompletedKeyExchange, RustlsError> {
        // Validate peer uncompressed SEC1 point BEFORE consuming OS CSPRNG or scalar math.
        let peer_pk = parse_p384_uncompressed_peer(client_share)?;
        let mut rng = OsSecureRandom;
        let scalar = Zeroizing::new(
            p384::NonZeroScalar::try_generate_from_rng(&mut rng)
                .map_err(|_| RustlsError::from(GetRandomFailed))?,
        );
        let secret = p384_ecdh_zeroizing(&scalar, &peer_pk)?;
        let pub_key = p384::PublicKey::from_secret_scalar(&scalar);
        let point = pub_key.to_sec1_point(false);
        if point.as_bytes().len() != SECP384R1_SHARE_LEN {
            return Err(INVALID_KEY_SHARE);
        }

        Ok(CompletedKeyExchange {
            group: NamedGroup::secp384r1,
            pub_key: point.as_bytes().to_vec(),
            secret,
        })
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
        let peer_pk = parse_p384_uncompressed_peer(peer_pub_key)?;
        p384_ecdh_zeroizing(&self.scalar, &peer_pk)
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
