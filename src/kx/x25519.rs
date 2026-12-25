//! Classical X25519 (RFC 7748) TLS 1.3 key exchange backed by `x25519-dalek`.

use quantaegis_core::SecretBytes;
use rustls::crypto::{ActiveKeyExchange, SharedSecret, SupportedKxGroup};
use rustls::ffdhe_groups::FfdheGroup;
use rustls::{Error as RustlsError, NamedGroup, ProtocolVersion};
use x25519_dalek::{PublicKey, StaticSecret};

use crate::kx::{INVALID_KEY_SHARE, X25519_SHARE_LEN};
use crate::random::OsSecureRandom;

/// Classical `X25519` key exchange group (TLS 1.3).
pub static X25519: &dyn SupportedKxGroup = &X25519Group;

#[derive(Debug)]
struct X25519Group;

impl SupportedKxGroup for X25519Group {
    fn start(&self) -> Result<Box<dyn ActiveKeyExchange>, RustlsError> {
        let mut seed = SecretBytes::new([0u8; X25519_SHARE_LEN]);
        OsSecureRandom::fill_bytes(seed.expose_secret_mut())
            .map_err(|_| RustlsError::General("OS CSPRNG failure during X25519 keygen".into()))?;

        let secret = StaticSecret::from(*seed.expose_secret());
        let public = PublicKey::from(&secret);

        Ok(Box::new(ActiveX25519 {
            secret,
            public_key: public.to_bytes(),
        }))
    }

    fn ffdhe_group(&self) -> Option<FfdheGroup<'static>> {
        None
    }

    fn name(&self) -> NamedGroup {
        NamedGroup::X25519
    }

    fn fips(&self) -> bool {
        false
    }

    fn usable_for_version(&self, version: ProtocolVersion) -> bool {
        version == ProtocolVersion::TLSv1_3
    }
}

struct ActiveX25519 {
    secret: StaticSecret,
    public_key: [u8; X25519_SHARE_LEN],
}

impl ActiveKeyExchange for ActiveX25519 {
    fn complete(self: Box<Self>, peer_pub_key: &[u8]) -> Result<SharedSecret, RustlsError> {
        let peer_bytes: [u8; X25519_SHARE_LEN] =
            peer_pub_key.try_into().map_err(|_| INVALID_KEY_SHARE)?;
        let peer_pk = PublicKey::from(peer_bytes);
        let shared = self.secret.diffie_hellman(&peer_pk);

        // RFC 7748 Section 6.1 / RFC 8446 Section 7.4.2: reject all-zero / low-order outputs.
        if !shared.was_contributory() {
            return Err(INVALID_KEY_SHARE);
        }

        Ok(SharedSecret::from(shared.as_bytes().as_slice()))
    }

    fn pub_key(&self) -> &[u8] {
        &self.public_key
    }

    fn ffdhe_group(&self) -> Option<FfdheGroup<'static>> {
        None
    }

    fn group(&self) -> NamedGroup {
        NamedGroup::X25519
    }
}
