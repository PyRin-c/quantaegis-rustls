//! Pure-Rust `KeyProvider`, `SigningKey`, and `Signer` implementations.
//!
//! Supports:
//! - **ML-DSA-44 / ML-DSA-65 / ML-DSA-87** (RFC 9881 PKCS#8 `seed`, `expandedKey`, and `both`)
//!   backed by `quantaegis-ml-dsa` with workspace signing (`sign_into_with_workspace`).
//! - **Ed25519** (PKCS#8) and **ECDSA P-256 / P-384** (PKCS#8 and SEC1).
//!
//! [`QuantAegisKeyProvider`] accepts all supported keys (used under
//! [`crate::CertificatePolicy::AllowClassical`]), while [`PqcOnlyKeyProvider`] accepts only
//! Category 3+ post-quantum signing keys (`ML-DSA-65` and `ML-DSA-87`, used under
//! [`crate::CertificatePolicy::PostQuantumOnly`]).

mod rfc9881;

use core::fmt;
use std::sync::Arc;

use ed25519_dalek::Signer as _;
use p256::ecdsa::signature::RandomizedSigner as _;
use pkcs8::DecodePrivateKey;
use quantaegis_ml_dsa::{ml_dsa_44, ml_dsa_65, ml_dsa_87};
use rustls::crypto::{GetRandomFailed, KeyProvider};
use rustls::sign::{Signer, SigningKey, public_key_to_spki};
use rustls::{Error as RustlsError, SignatureAlgorithm, SignatureScheme};
use rustls_pki_types::{AlgorithmIdentifier, PrivateKeyDer, SubjectPublicKeyInfoDer, alg_id};

use crate::random::OsSecureRandom;
use rfc9881::{ParsedMlDsaKey, decode_mldsa_pkcs8_der};

/// Pure-Rust `rustls::crypto::KeyProvider` accepting ML-DSA-44/65/87, Ed25519, and ECDSA P-256/P-384.
#[derive(Debug)]
pub struct QuantAegisKeyProvider;

impl KeyProvider for QuantAegisKeyProvider {
    fn load_private_key(
        &self,
        key_der: PrivateKeyDer<'static>,
    ) -> Result<Arc<dyn SigningKey>, RustlsError> {
        match &key_der {
            PrivateKeyDer::Pkcs8(pkcs8_der) => {
                let bytes = pkcs8_der.secret_pkcs8_der();
                if let Some(mldsa) = decode_mldsa_pkcs8_der(bytes) {
                    return Ok(mldsa_to_signing_key(mldsa));
                }
                if let Ok(key) = ed25519_dalek::SigningKey::from_pkcs8_der(bytes) {
                    return Ok(Arc::new(Ed25519SigningKey(Arc::new(key))));
                }
                if let Ok(secret) = p256::SecretKey::from_pkcs8_der(bytes) {
                    let signing = p256::ecdsa::SigningKey::from(secret);
                    return Ok(Arc::new(EcdsaP256SigningKey(Arc::new(signing))));
                }
                if let Ok(secret) = p384::SecretKey::from_pkcs8_der(bytes) {
                    let signing = p384::ecdsa::SigningKey::from(secret);
                    return Ok(Arc::new(EcdsaP384SigningKey(Arc::new(signing))));
                }
                Err(RustlsError::General(
                    "unsupported or invalid PKCS#8 private key (expected ML-DSA-44/65/87, Ed25519, ECDSA P-256, or ECDSA P-384)"
                        .into(),
                ))
            }
            PrivateKeyDer::Sec1(sec1_der) => {
                let bytes = sec1_der.secret_sec1_der();
                if let Ok(secret) = p256::SecretKey::from_sec1_der(bytes) {
                    let signing = p256::ecdsa::SigningKey::from(secret);
                    return Ok(Arc::new(EcdsaP256SigningKey(Arc::new(signing))));
                }
                if let Ok(secret) = p384::SecretKey::from_sec1_der(bytes) {
                    let signing = p384::ecdsa::SigningKey::from(secret);
                    return Ok(Arc::new(EcdsaP384SigningKey(Arc::new(signing))));
                }
                Err(RustlsError::General(
                    "unsupported or invalid SEC1 private key (expected ECDSA P-256 or ECDSA P-384)"
                        .into(),
                ))
            }
            _ => Err(RustlsError::General(
                "unsupported private key encoding (expected PKCS#8 or SEC1)".into(),
            )),
        }
    }

    fn fips(&self) -> bool {
        false
    }
}

/// Strict post-quantum `rustls::crypto::KeyProvider` accepting only Category 3+ ML-DSA keys
/// (`ML-DSA-65` and `ML-DSA-87` in RFC 9881 PKCS#8 format).
///
/// Rejects classical keys (`Ed25519`, `ECDSA`, `RSA`) and Category-2 `ML-DSA-44` at load time.
#[derive(Debug)]
pub struct PqcOnlyKeyProvider;

impl KeyProvider for PqcOnlyKeyProvider {
    fn load_private_key(
        &self,
        key_der: PrivateKeyDer<'static>,
    ) -> Result<Arc<dyn SigningKey>, RustlsError> {
        let PrivateKeyDer::Pkcs8(pkcs8_der) = &key_der else {
            return Err(RustlsError::General(
                "PqcOnlyKeyProvider requires RFC 9881 PKCS#8 ML-DSA-65 or ML-DSA-87 private key"
                    .into(),
            ));
        };
        match decode_mldsa_pkcs8_der(pkcs8_der.secret_pkcs8_der()) {
            Some(parsed @ (ParsedMlDsaKey::MlDsa65 { .. } | ParsedMlDsaKey::MlDsa87 { .. })) => {
                Ok(mldsa_to_signing_key(parsed))
            }
            Some(ParsedMlDsaKey::MlDsa44 { .. }) => Err(RustlsError::General(
                "ML-DSA-44 is disallowed under PostQuantumOnly (Category 3+ ML-DSA-65/87 required)"
                    .into(),
            )),
            None => Err(RustlsError::General(
                "rejected non-PQC or malformed private key under PostQuantumOnly policy".into(),
            )),
        }
    }

    fn fips(&self) -> bool {
        false
    }
}

fn mldsa_to_signing_key(parsed: ParsedMlDsaKey) -> Arc<dyn SigningKey> {
    match parsed {
        ParsedMlDsaKey::MlDsa44 { sk, vk } => Arc::new(MlDsa44SigningKey { sk, vk }),
        ParsedMlDsaKey::MlDsa65 { sk, vk } => Arc::new(MlDsa65SigningKey { sk, vk }),
        ParsedMlDsaKey::MlDsa87 { sk, vk } => Arc::new(MlDsa87SigningKey { sk, vk }),
    }
}

macro_rules! define_ml_dsa_signing_key {
    (
        key_struct: $key_struct:ident,
        signer_struct: $signer_struct:ident,
        param_mod: $param_mod:ident,
        scheme: $scheme:expr,
        alg_id: $alg_id:expr,
    ) => {
        struct $key_struct {
            sk: Arc<$param_mod::SigningKey>,
            vk: Option<Box<$param_mod::VerifyingKey>>,
        }

        impl fmt::Debug for $key_struct {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.debug_struct(stringify!($key_struct))
                    .field("scheme", &$scheme)
                    .finish_non_exhaustive()
            }
        }

        impl SigningKey for $key_struct {
            fn choose_scheme(&self, offered: &[SignatureScheme]) -> Option<Box<dyn Signer>> {
                offered
                    .contains(&$scheme)
                    .then(|| Box::new($signer_struct(Arc::clone(&self.sk))) as Box<dyn Signer>)
            }

            /// Returns the SPKI public key when known (`seed`, `both`, or PKCS#8 v2 `[1] publicKey`).
            ///
            /// For PKCS#8 v1 (`version = 0`) `expandedKey`-only keys where no public key is
            /// embedded, returns `None`; prefer `seed`, `both`, or PKCS#8 v2 for load-time SPKI
            /// mismatch and pairwise consistency validation.
            fn public_key(&self) -> Option<SubjectPublicKeyInfoDer<'_>> {
                let alg: AlgorithmIdentifier = $alg_id;
                self.vk
                    .as_ref()
                    .map(|vk| public_key_to_spki(&alg, vk.as_bytes()))
            }

            fn algorithm(&self) -> SignatureAlgorithm {
                SignatureAlgorithm::Unknown(0)
            }
        }

        struct $signer_struct(Arc<$param_mod::SigningKey>);

        impl fmt::Debug for $signer_struct {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.debug_struct(stringify!($signer_struct))
                    .field("scheme", &$scheme)
                    .finish_non_exhaustive()
            }
        }

        impl Signer for $signer_struct {
            fn sign(&self, message: &[u8]) -> Result<Vec<u8>, RustlsError> {
                let mut rng = OsSecureRandom;
                let mut sig = vec![0u8; $param_mod::SIG_LEN];
                let mut workspace = vec![0u32; $param_mod::SIGNING_WORKSPACE_WORDS];
                // draft-ietf-tls-mldsa: Pure ML-DSA with empty context string.
                self.0
                    .sign_into_with_workspace(message, &[], &mut rng, &mut sig, &mut workspace)
                    .map_err(|err| match err {
                        quantaegis_core::Error::RngFailure => RustlsError::from(GetRandomFailed),
                        _ => RustlsError::General("ML-DSA signing failed".into()),
                    })?;
                Ok(sig)
            }

            fn scheme(&self) -> SignatureScheme {
                $scheme
            }
        }
    };
}

define_ml_dsa_signing_key! {
    key_struct: MlDsa44SigningKey,
    signer_struct: MlDsa44Signer,
    param_mod: ml_dsa_44,
    scheme: SignatureScheme::ML_DSA_44,
    alg_id: alg_id::ML_DSA_44,
}

define_ml_dsa_signing_key! {
    key_struct: MlDsa65SigningKey,
    signer_struct: MlDsa65Signer,
    param_mod: ml_dsa_65,
    scheme: SignatureScheme::ML_DSA_65,
    alg_id: alg_id::ML_DSA_65,
}

define_ml_dsa_signing_key! {
    key_struct: MlDsa87SigningKey,
    signer_struct: MlDsa87Signer,
    param_mod: ml_dsa_87,
    scheme: SignatureScheme::ML_DSA_87,
    alg_id: alg_id::ML_DSA_87,
}

struct Ed25519SigningKey(Arc<ed25519_dalek::SigningKey>);

impl fmt::Debug for Ed25519SigningKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Ed25519SigningKey")
            .field("algorithm", &SignatureAlgorithm::ED25519)
            .finish_non_exhaustive()
    }
}

impl SigningKey for Ed25519SigningKey {
    fn choose_scheme(&self, offered: &[SignatureScheme]) -> Option<Box<dyn Signer>> {
        offered
            .contains(&SignatureScheme::ED25519)
            .then(|| Box::new(Ed25519Signer(Arc::clone(&self.0))) as Box<dyn Signer>)
    }

    fn public_key(&self) -> Option<SubjectPublicKeyInfoDer<'_>> {
        let vk = self.0.verifying_key();
        Some(public_key_to_spki(&alg_id::ED25519, vk.as_bytes()))
    }

    fn algorithm(&self) -> SignatureAlgorithm {
        SignatureAlgorithm::ED25519
    }
}

struct Ed25519Signer(Arc<ed25519_dalek::SigningKey>);

impl fmt::Debug for Ed25519Signer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Ed25519Signer")
            .field("scheme", &SignatureScheme::ED25519)
            .finish_non_exhaustive()
    }
}

impl Signer for Ed25519Signer {
    fn sign(&self, message: &[u8]) -> Result<Vec<u8>, RustlsError> {
        let sig = self.0.sign(message);
        Ok(sig.to_bytes().to_vec())
    }

    fn scheme(&self) -> SignatureScheme {
        SignatureScheme::ED25519
    }
}

struct EcdsaP256SigningKey(Arc<p256::ecdsa::SigningKey>);

impl fmt::Debug for EcdsaP256SigningKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("EcdsaP256SigningKey")
            .field("algorithm", &SignatureAlgorithm::ECDSA)
            .finish_non_exhaustive()
    }
}

impl SigningKey for EcdsaP256SigningKey {
    fn choose_scheme(&self, offered: &[SignatureScheme]) -> Option<Box<dyn Signer>> {
        offered
            .contains(&SignatureScheme::ECDSA_NISTP256_SHA256)
            .then(|| Box::new(EcdsaP256Signer(Arc::clone(&self.0))) as Box<dyn Signer>)
    }

    fn public_key(&self) -> Option<SubjectPublicKeyInfoDer<'_>> {
        let point = self.0.verifying_key().to_sec1_point(false);
        Some(public_key_to_spki(&alg_id::ECDSA_P256, point.as_bytes()))
    }

    fn algorithm(&self) -> SignatureAlgorithm {
        SignatureAlgorithm::ECDSA
    }
}

struct EcdsaP256Signer(Arc<p256::ecdsa::SigningKey>);

impl fmt::Debug for EcdsaP256Signer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("EcdsaP256Signer")
            .field("scheme", &SignatureScheme::ECDSA_NISTP256_SHA256)
            .finish_non_exhaustive()
    }
}

impl Signer for EcdsaP256Signer {
    fn sign(&self, message: &[u8]) -> Result<Vec<u8>, RustlsError> {
        let mut rng = OsSecureRandom;
        let sig: p256::ecdsa::DerSignature = self
            .0
            .try_sign_with_rng(&mut rng, message)
            .map_err(|_| RustlsError::from(GetRandomFailed))?;
        Ok(sig.as_bytes().to_vec())
    }

    fn scheme(&self) -> SignatureScheme {
        SignatureScheme::ECDSA_NISTP256_SHA256
    }
}

struct EcdsaP384SigningKey(Arc<p384::ecdsa::SigningKey>);

impl fmt::Debug for EcdsaP384SigningKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("EcdsaP384SigningKey")
            .field("algorithm", &SignatureAlgorithm::ECDSA)
            .finish_non_exhaustive()
    }
}

impl SigningKey for EcdsaP384SigningKey {
    fn choose_scheme(&self, offered: &[SignatureScheme]) -> Option<Box<dyn Signer>> {
        offered
            .contains(&SignatureScheme::ECDSA_NISTP384_SHA384)
            .then(|| Box::new(EcdsaP384Signer(Arc::clone(&self.0))) as Box<dyn Signer>)
    }

    fn public_key(&self) -> Option<SubjectPublicKeyInfoDer<'_>> {
        let point = self.0.verifying_key().to_sec1_point(false);
        Some(public_key_to_spki(&alg_id::ECDSA_P384, point.as_bytes()))
    }

    fn algorithm(&self) -> SignatureAlgorithm {
        SignatureAlgorithm::ECDSA
    }
}

struct EcdsaP384Signer(Arc<p384::ecdsa::SigningKey>);

impl fmt::Debug for EcdsaP384Signer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("EcdsaP384Signer")
            .field("scheme", &SignatureScheme::ECDSA_NISTP384_SHA384)
            .finish_non_exhaustive()
    }
}

impl Signer for EcdsaP384Signer {
    fn sign(&self, message: &[u8]) -> Result<Vec<u8>, RustlsError> {
        let mut rng = OsSecureRandom;
        let sig: p384::ecdsa::DerSignature = self
            .0
            .try_sign_with_rng(&mut rng, message)
            .map_err(|_| RustlsError::from(GetRandomFailed))?;
        Ok(sig.as_bytes().to_vec())
    }

    fn scheme(&self) -> SignatureScheme {
        SignatureScheme::ECDSA_NISTP384_SHA384
    }
}
