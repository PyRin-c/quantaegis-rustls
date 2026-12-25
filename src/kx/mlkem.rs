//! `QuantAegis` ML-KEM-768 and ML-KEM-1024 (NIST FIPS 203) TLS 1.3 key exchange groups.
//!
//! Uses `keygen_into`, `encaps_into`, and `decaps_into` directly into caller-owned heap or
//! zeroizing buffers to minimize transient stack copies of secret material.

use quantaegis_core::SharedSecret as QaSharedSecret;
use quantaegis_ml_kem::{MlKem768, MlKem1024, ml_kem_768, ml_kem_1024};
use rustls::crypto::{ActiveKeyExchange, CompletedKeyExchange, SharedSecret, SupportedKxGroup};
use rustls::ffdhe_groups::FfdheGroup;
use rustls::{Error as RustlsError, NamedGroup, ProtocolVersion};

use crate::kx::INVALID_KEY_SHARE;
use crate::random::OsSecureRandom;

/// Pure post-quantum `MLKEM768` (NIST Security Category 3, FIPS 203) key exchange group.
pub static MLKEM768: &dyn SupportedKxGroup = &MlKem768Group;

/// Pure post-quantum `MLKEM1024` (NIST Security Category 5, FIPS 203) key exchange group.
pub static MLKEM1024: &dyn SupportedKxGroup = &MlKem1024Group;

macro_rules! define_ml_kem_kx_group {
    (
        group_struct: $group_struct:ident,
        active_struct: $active_struct:ident,
        kem_type: $kem_type:ident,
        param_mod: $param_mod:ident,
        named_group: $named_group:expr,
    ) => {
        #[derive(Debug)]
        struct $group_struct;

        impl SupportedKxGroup for $group_struct {
            fn start(&self) -> Result<Box<dyn ActiveKeyExchange>, RustlsError> {
                let mut rng = OsSecureRandom;
                let mut ek = $param_mod::EncapsulationKey::zeroed();
                let mut dk = Box::new($param_mod::DecapsulationKey::zeroed());

                $kem_type::keygen_into(&mut rng, &mut ek, dk.as_mut()).map_err(|_| {
                    RustlsError::General("ML-KEM key generation failed (RNG error)".into())
                })?;

                Ok(Box::new($active_struct {
                    decaps_key: dk,
                    encaps_key: ek,
                }))
            }

            fn start_and_complete(
                &self,
                client_share: &[u8],
            ) -> Result<CompletedKeyExchange, RustlsError> {
                // FIPS 203 Section 7.2: validates exact length and all 12-bit coefficients < 3329.
                let ek = $param_mod::EncapsulationKey::from_bytes(client_share)
                    .map_err(|_| INVALID_KEY_SHARE)?;

                let mut rng = OsSecureRandom;
                let mut ct = $param_mod::Ciphertext::zeroed();
                let mut ss = QaSharedSecret::new([0u8; 32]);

                $kem_type::encaps_into(&ek, &mut rng, &mut ct, &mut ss).map_err(|_| {
                    RustlsError::General("ML-KEM encapsulation failed (RNG error)".into())
                })?;

                Ok(CompletedKeyExchange {
                    group: $named_group,
                    pub_key: ct.as_bytes().to_vec(),
                    secret: SharedSecret::from(ss.expose_secret().as_slice()),
                })
            }

            fn ffdhe_group(&self) -> Option<FfdheGroup<'static>> {
                None
            }

            fn name(&self) -> NamedGroup {
                $named_group
            }

            fn fips(&self) -> bool {
                false
            }

            fn usable_for_version(&self, version: ProtocolVersion) -> bool {
                version == ProtocolVersion::TLSv1_3
            }
        }

        struct $active_struct {
            decaps_key: Box<$param_mod::DecapsulationKey>,
            encaps_key: $param_mod::EncapsulationKey,
        }

        impl ActiveKeyExchange for $active_struct {
            fn complete(self: Box<Self>, peer_pub_key: &[u8]) -> Result<SharedSecret, RustlsError> {
                let ct = $param_mod::Ciphertext::from_bytes(peer_pub_key)
                    .map_err(|_| INVALID_KEY_SHARE)?;
                let mut ss = QaSharedSecret::new([0u8; 32]);

                // FIPS 203 Section 7.3: constant-time verification with implicit rejection.
                $kem_type::decaps_into(&self.decaps_key, &ct, &mut ss)
                    .map_err(|_| INVALID_KEY_SHARE)?;

                Ok(SharedSecret::from(ss.expose_secret().as_slice()))
            }

            fn pub_key(&self) -> &[u8] {
                self.encaps_key.as_bytes().as_slice()
            }

            fn ffdhe_group(&self) -> Option<FfdheGroup<'static>> {
                None
            }

            fn group(&self) -> NamedGroup {
                $named_group
            }
        }
    };
}

define_ml_kem_kx_group! {
    group_struct: MlKem768Group,
    active_struct: ActiveMlKem768,
    kem_type: MlKem768,
    param_mod: ml_kem_768,
    named_group: NamedGroup::MLKEM768,
}

define_ml_kem_kx_group! {
    group_struct: MlKem1024Group,
    active_struct: ActiveMlKem1024,
    kem_type: MlKem1024,
    param_mod: ml_kem_1024,
    named_group: NamedGroup::MLKEM1024,
}
