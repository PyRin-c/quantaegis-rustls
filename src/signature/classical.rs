//! Classical Pure-Rust signature verification algorithms for `rustls-webpki`.
//!
//! Separates X.509 certificate-chain verification (`all`) from TLS 1.3 `CertificateVerify`
//! signature negotiation (`mapping`).

use ed25519_dalek::{Signature as Ed25519Signature, VerifyingKey as Ed25519VerifyingKey};
use p256::ecdsa::signature::{Verifier as _, hazmat::PrehashVerifier as _};
use rustls::SignatureScheme;
use rustls::crypto::WebPkiSupportedAlgorithms;
use rustls_pki_types::{
    AlgorithmIdentifier, InvalidSignature, SignatureVerificationAlgorithm, alg_id,
};
use sha2::{Digest, Sha256, Sha384};

/// Strict Ed25519 verification (`ed25519-dalek` `verify_strict`).
pub static ED25519: &dyn SignatureVerificationAlgorithm = &Ed25519Verifier;

/// ECDSA P-256 with SHA-256 ASN.1 DER signature verification (`p256`).
pub static ECDSA_P256_SHA256: &dyn SignatureVerificationAlgorithm = &EcdsaP256Sha256Verifier;

/// ECDSA P-256 with SHA-384 ASN.1 DER signature verification (`p256`, X.509 chain verification).
pub static ECDSA_P256_SHA384: &dyn SignatureVerificationAlgorithm = &EcdsaP256Sha384Verifier;

/// ECDSA P-384 with SHA-384 ASN.1 DER signature verification (`p384`).
pub static ECDSA_P384_SHA384: &dyn SignatureVerificationAlgorithm = &EcdsaP384Sha384Verifier;

/// ECDSA P-384 with SHA-256 ASN.1 DER signature verification (`p384`, X.509 chain verification).
pub static ECDSA_P384_SHA256: &dyn SignatureVerificationAlgorithm = &EcdsaP384Sha256Verifier;

/// Classical `WebPkiSupportedAlgorithms` set for M2 TLS 1.3 handshakes and X.509 chain validation.
///
/// Preference order for TLS 1.3 `CertificateVerify`:
/// 1. `ED25519`
/// 2. `ECDSA_NISTP384_SHA384`
/// 3. `ECDSA_NISTP256_SHA256`
pub static CLASSICAL_SUPPORTED_ALGORITHMS: WebPkiSupportedAlgorithms = WebPkiSupportedAlgorithms {
    all: &[
        ED25519,
        ECDSA_P384_SHA384,
        ECDSA_P256_SHA256,
        ECDSA_P256_SHA384,
        ECDSA_P384_SHA256,
    ],
    mapping: &[
        (SignatureScheme::ED25519, &[ED25519]),
        (SignatureScheme::ECDSA_NISTP384_SHA384, &[ECDSA_P384_SHA384]),
        (SignatureScheme::ECDSA_NISTP256_SHA256, &[ECDSA_P256_SHA256]),
    ],
};

#[derive(Debug)]
struct Ed25519Verifier;

impl SignatureVerificationAlgorithm for Ed25519Verifier {
    fn public_key_alg_id(&self) -> AlgorithmIdentifier {
        alg_id::ED25519
    }

    fn signature_alg_id(&self) -> AlgorithmIdentifier {
        alg_id::ED25519
    }

    fn verify_signature(
        &self,
        public_key: &[u8],
        message: &[u8],
        signature: &[u8],
    ) -> Result<(), InvalidSignature> {
        let pk_bytes: [u8; 32] = public_key.try_into().map_err(|_| InvalidSignature)?;
        let vk = Ed25519VerifyingKey::from_bytes(&pk_bytes).map_err(|_| InvalidSignature)?;
        // RFC 8032 §5.1.3 / NIST SP 800-186: reject non-canonical y >= 2^255 - 19 encodings.
        if vk.to_edwards().compress().as_bytes() != &pk_bytes {
            return Err(InvalidSignature);
        }
        let sig = Ed25519Signature::from_slice(signature).map_err(|_| InvalidSignature)?;
        vk.verify_strict(message, &sig)
            .map_err(|_| InvalidSignature)
    }

    fn fips(&self) -> bool {
        false
    }
}

#[derive(Debug)]
struct EcdsaP256Sha256Verifier;

impl SignatureVerificationAlgorithm for EcdsaP256Sha256Verifier {
    fn public_key_alg_id(&self) -> AlgorithmIdentifier {
        alg_id::ECDSA_P256
    }

    fn signature_alg_id(&self) -> AlgorithmIdentifier {
        alg_id::ECDSA_SHA256
    }

    fn verify_signature(
        &self,
        public_key: &[u8],
        message: &[u8],
        signature: &[u8],
    ) -> Result<(), InvalidSignature> {
        // RFC 5480 §2.2: accept only uncompressed (0x04) or compressed (0x02/0x03) SEC1 points;
        // explicitly reject non-standard Tag::Compact (0x05) accepted by sec1::EncodedPoint.
        if !matches!(public_key.first(), Some(0x02..=0x04)) {
            return Err(InvalidSignature);
        }
        let vk =
            p256::ecdsa::VerifyingKey::from_sec1_bytes(public_key).map_err(|_| InvalidSignature)?;
        let sig = p256::ecdsa::DerSignature::from_bytes(signature).map_err(|_| InvalidSignature)?;
        vk.verify(message, &sig).map_err(|_| InvalidSignature)
    }

    fn fips(&self) -> bool {
        false
    }
}

#[derive(Debug)]
struct EcdsaP256Sha384Verifier;

impl SignatureVerificationAlgorithm for EcdsaP256Sha384Verifier {
    fn public_key_alg_id(&self) -> AlgorithmIdentifier {
        alg_id::ECDSA_P256
    }

    fn signature_alg_id(&self) -> AlgorithmIdentifier {
        alg_id::ECDSA_SHA384
    }

    fn verify_signature(
        &self,
        public_key: &[u8],
        message: &[u8],
        signature: &[u8],
    ) -> Result<(), InvalidSignature> {
        if !matches!(public_key.first(), Some(0x02..=0x04)) {
            return Err(InvalidSignature);
        }
        let vk =
            p256::ecdsa::VerifyingKey::from_sec1_bytes(public_key).map_err(|_| InvalidSignature)?;
        let sig = p256::ecdsa::DerSignature::from_bytes(signature).map_err(|_| InvalidSignature)?;
        let digest = Sha384::digest(message);
        vk.verify_prehash(digest.as_slice(), &sig)
            .map_err(|_| InvalidSignature)
    }

    fn fips(&self) -> bool {
        false
    }
}

#[derive(Debug)]
struct EcdsaP384Sha384Verifier;

impl SignatureVerificationAlgorithm for EcdsaP384Sha384Verifier {
    fn public_key_alg_id(&self) -> AlgorithmIdentifier {
        alg_id::ECDSA_P384
    }

    fn signature_alg_id(&self) -> AlgorithmIdentifier {
        alg_id::ECDSA_SHA384
    }

    fn verify_signature(
        &self,
        public_key: &[u8],
        message: &[u8],
        signature: &[u8],
    ) -> Result<(), InvalidSignature> {
        if !matches!(public_key.first(), Some(0x02..=0x04)) {
            return Err(InvalidSignature);
        }
        let vk =
            p384::ecdsa::VerifyingKey::from_sec1_bytes(public_key).map_err(|_| InvalidSignature)?;
        let sig = p384::ecdsa::DerSignature::from_bytes(signature).map_err(|_| InvalidSignature)?;
        vk.verify(message, &sig).map_err(|_| InvalidSignature)
    }

    fn fips(&self) -> bool {
        false
    }
}

#[derive(Debug)]
struct EcdsaP384Sha256Verifier;

impl SignatureVerificationAlgorithm for EcdsaP384Sha256Verifier {
    fn public_key_alg_id(&self) -> AlgorithmIdentifier {
        alg_id::ECDSA_P384
    }

    fn signature_alg_id(&self) -> AlgorithmIdentifier {
        alg_id::ECDSA_SHA256
    }

    fn verify_signature(
        &self,
        public_key: &[u8],
        message: &[u8],
        signature: &[u8],
    ) -> Result<(), InvalidSignature> {
        if !matches!(public_key.first(), Some(0x02..=0x04)) {
            return Err(InvalidSignature);
        }
        let vk =
            p384::ecdsa::VerifyingKey::from_sec1_bytes(public_key).map_err(|_| InvalidSignature)?;
        let sig = p384::ecdsa::DerSignature::from_bytes(signature).map_err(|_| InvalidSignature)?;
        let digest = Sha256::digest(message);
        vk.verify_prehash(digest.as_slice(), &sig)
            .map_err(|_| InvalidSignature)
    }

    fn fips(&self) -> bool {
        false
    }
}
