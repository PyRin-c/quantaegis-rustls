//! Pure-Rust `KeyProvider`, `SigningKey`, and `Signer` implementations.
//!
//! Supports PKCS#8 Ed25519 and PKCS#8 / SEC1 ECDSA (P-256 and P-384) in M2.
//! Every [`SigningKey`] implements [`SigningKey::public_key`] so `rustls` validates
//! certificate-to-private-key consistency during configuration loading.

use core::fmt;
use std::sync::Arc;

use ed25519_dalek::Signer as _;
use pkcs8::DecodePrivateKey;
use rustls::crypto::KeyProvider;
use rustls::sign::{Signer, SigningKey, public_key_to_spki};
use rustls::{Error as RustlsError, SignatureAlgorithm, SignatureScheme};
use rustls_pki_types::{PrivateKeyDer, SubjectPublicKeyInfoDer, alg_id};

/// Pure-Rust `rustls::crypto::KeyProvider` for `quantaegis-rustls`.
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
                    "unsupported or invalid PKCS#8 private key (expected Ed25519, ECDSA P-256, or ECDSA P-384)"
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
        let sig: p256::ecdsa::DerSignature = self.0.sign(message);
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
        let sig: p384::ecdsa::DerSignature = self.0.sign(message);
        Ok(sig.as_bytes().to_vec())
    }

    fn scheme(&self) -> SignatureScheme {
        SignatureScheme::ECDSA_NISTP384_SHA384
    }
}
