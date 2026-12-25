//! Pure-Rust, **verification-only** Public `WebPKI` RSA-PSS and RSA-PKCS#1 v1.5 signature
//! verification (`rsa 0.10.0`, zero `unsafe`, `RUSTSEC-2023-0071` patched).
//!
//! # Security Invariants
//! - **Verification only by default**: `QuantAegisKeyProvider` and `PqcOnlyKeyProvider` forbid RSA
//!   private-key loading and signing. Only public key verification (needed to validate real-world
//!   `WebPKI` trust anchors, intermediates, and classical peer servers under
//!   [`crate::CertificatePolicy::AllowClassical`]) is exposed in this module. Opt-in `2048..=4096`-bit
//!   RSA signing is separately gated behind Cargo feature `rsa-signing` and explicit
//!   `TlsPolicy::with_rsa_signing(true)`.
//! - **Strict modulus & exponent bounds**: Overrides `rsa 0.10.0`'s 1024-bit default minimum by
//!   enforcing `2048..=8192`-bit odd moduli and odd public exponents `3 <= e <= (1 << 33) - 1`.
//! - **RFC 8446 §4.2.3 compliance**:
//!   - Only `RSA_PSS_SHA256/384/512` (with exact `salt_len == Digest::output_size()`) are mapped
//!     for TLS 1.3 `CertificateVerify`.
//!   - `RSA_PKCS1_2048_8192_SHA*` (including RFC 4055 §2.1 absent-parameter variants) are only
//!     registered in `WebPkiSupportedAlgorithms::all` for X.509 certificate chain verification.
//! - **Never active under `PqcStrict`**: `PQC_ONLY_SUPPORTED_ALGORITHMS` excludes all RSA
//!   algorithms completely.

use rsa::pkcs1::RsaPublicKeyRef;
use rsa::pkcs8::der::{Decode, asn1::AsUintRef};
use rsa::sha2::{Sha256, Sha384, Sha512};
use rsa::{BoxedUint, PublicKey};
use rustls_pki_types::{
    AlgorithmIdentifier, InvalidSignature, SignatureVerificationAlgorithm, alg_id,
};

const MIN_RSA_BITS: usize = 2048;
const MAX_RSA_BITS: usize = 8192;
const MAX_RSA_MODULUS_BYTES: usize = MAX_RSA_BITS / 8;

/// RFC 4055 §2.1 `sha256WithRSAEncryption` `AlgorithmIdentifier` with absent NULL parameters.
const ALG_RSA_PKCS1_SHA256_ABSENT_PARAMS: AlgorithmIdentifier = AlgorithmIdentifier::from_slice(&[
    0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0b,
]);

/// RFC 4055 §2.1 `sha384WithRSAEncryption` `AlgorithmIdentifier` with absent NULL parameters.
const ALG_RSA_PKCS1_SHA384_ABSENT_PARAMS: AlgorithmIdentifier = AlgorithmIdentifier::from_slice(&[
    0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0c,
]);

/// RFC 4055 §2.1 `sha512WithRSAEncryption` `AlgorithmIdentifier` with absent NULL parameters.
const ALG_RSA_PKCS1_SHA512_ABSENT_PARAMS: AlgorithmIdentifier = AlgorithmIdentifier::from_slice(&[
    0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0d,
]);

/// RSASSA-PSS with SHA-256 (`2048..=8192`-bit RSA public keys, `salt_len == 32`).
pub static RSA_PSS_2048_8192_SHA256: &dyn SignatureVerificationAlgorithm = &RsaVerifyAlg {
    sig_alg_id: alg_id::RSA_PSS_SHA256,
    kind: RsaVerifyKind::PssSha256,
};

/// RSASSA-PSS with SHA-384 (`2048..=8192`-bit RSA public keys, `salt_len == 48`).
pub static RSA_PSS_2048_8192_SHA384: &dyn SignatureVerificationAlgorithm = &RsaVerifyAlg {
    sig_alg_id: alg_id::RSA_PSS_SHA384,
    kind: RsaVerifyKind::PssSha384,
};

/// RSASSA-PSS with SHA-512 (`2048..=8192`-bit RSA public keys, `salt_len == 64`).
pub static RSA_PSS_2048_8192_SHA512: &dyn SignatureVerificationAlgorithm = &RsaVerifyAlg {
    sig_alg_id: alg_id::RSA_PSS_SHA512,
    kind: RsaVerifyKind::PssSha512,
};

/// RSASSA-PKCS1-v1_5 with SHA-256 (`2048..=8192`-bit RSA public keys, X.509 chains only).
pub static RSA_PKCS1_2048_8192_SHA256: &dyn SignatureVerificationAlgorithm = &RsaVerifyAlg {
    sig_alg_id: alg_id::RSA_PKCS1_SHA256,
    kind: RsaVerifyKind::Pkcs1Sha256,
};

/// RSASSA-PKCS1-v1_5 with SHA-384 (`2048..=8192`-bit RSA public keys, X.509 chains only).
pub static RSA_PKCS1_2048_8192_SHA384: &dyn SignatureVerificationAlgorithm = &RsaVerifyAlg {
    sig_alg_id: alg_id::RSA_PKCS1_SHA384,
    kind: RsaVerifyKind::Pkcs1Sha384,
};

/// RSASSA-PKCS1-v1_5 with SHA-512 (`2048..=8192`-bit RSA public keys, X.509 chains only).
pub static RSA_PKCS1_2048_8192_SHA512: &dyn SignatureVerificationAlgorithm = &RsaVerifyAlg {
    sig_alg_id: alg_id::RSA_PKCS1_SHA512,
    kind: RsaVerifyKind::Pkcs1Sha512,
};

/// RSASSA-PKCS1-v1_5 with SHA-256 and absent NULL parameters (X.509 chains only).
pub static RSA_PKCS1_2048_8192_SHA256_ABSENT_PARAMS: &dyn SignatureVerificationAlgorithm =
    &RsaVerifyAlg {
        sig_alg_id: ALG_RSA_PKCS1_SHA256_ABSENT_PARAMS,
        kind: RsaVerifyKind::Pkcs1Sha256,
    };

/// RSASSA-PKCS1-v1_5 with SHA-384 and absent NULL parameters (X.509 chains only).
pub static RSA_PKCS1_2048_8192_SHA384_ABSENT_PARAMS: &dyn SignatureVerificationAlgorithm =
    &RsaVerifyAlg {
        sig_alg_id: ALG_RSA_PKCS1_SHA384_ABSENT_PARAMS,
        kind: RsaVerifyKind::Pkcs1Sha384,
    };

/// RSASSA-PKCS1-v1_5 with SHA-512 and absent NULL parameters (X.509 chains only).
pub static RSA_PKCS1_2048_8192_SHA512_ABSENT_PARAMS: &dyn SignatureVerificationAlgorithm =
    &RsaVerifyAlg {
        sig_alg_id: ALG_RSA_PKCS1_SHA512_ABSENT_PARAMS,
        kind: RsaVerifyKind::Pkcs1Sha512,
    };

#[derive(Clone, Copy, Debug)]
enum RsaVerifyKind {
    PssSha256,
    PssSha384,
    PssSha512,
    Pkcs1Sha256,
    Pkcs1Sha384,
    Pkcs1Sha512,
}

#[derive(Debug)]
struct RsaVerifyAlg {
    sig_alg_id: AlgorithmIdentifier,
    kind: RsaVerifyKind,
}

fn parse_rsa_public_key(public_key_der: &[u8]) -> Result<PublicKey, InvalidSignature> {
    let pkcs1 = RsaPublicKeyRef::from_der(public_key_der).map_err(|_| InvalidSignature)?;
    let n_bytes = pkcs1.modulus.as_uint_ref().as_bytes();
    let e_bytes = pkcs1.public_exponent.as_uint_ref().as_bytes();

    // Bound byte lengths before big-integer allocation to prevent DoS via oversized keys.
    if n_bytes.is_empty()
        || n_bytes.len() > MAX_RSA_MODULUS_BYTES
        || e_bytes.is_empty()
        || e_bytes.len() > 8
    {
        return Err(InvalidSignature);
    }

    let n_bits = u32::try_from(n_bytes.len())
        .ok()
        .and_then(|b| b.checked_mul(8))
        .ok_or(InvalidSignature)?;
    let e_bits = u32::try_from(e_bytes.len())
        .ok()
        .and_then(|b| b.checked_mul(8))
        .ok_or(InvalidSignature)?;

    let n = BoxedUint::from_be_slice(n_bytes, n_bits).map_err(|_| InvalidSignature)?;
    let e = BoxedUint::from_be_slice(e_bytes, e_bits).map_err(|_| InvalidSignature)?;

    // Strictly enforce 2048..=8192-bit odd modulus and odd exponent 3 <= e <= (1 << 33) - 1.
    PublicKey::new_with_size_limits(n, e, MIN_RSA_BITS..=MAX_RSA_BITS).map_err(|_| InvalidSignature)
}

impl SignatureVerificationAlgorithm for RsaVerifyAlg {
    fn public_key_alg_id(&self) -> AlgorithmIdentifier {
        alg_id::RSA_ENCRYPTION
    }

    fn signature_alg_id(&self) -> AlgorithmIdentifier {
        self.sig_alg_id
    }

    fn verify_signature(
        &self,
        public_key: &[u8],
        message: &[u8],
        signature: &[u8],
    ) -> Result<(), InvalidSignature> {
        let key = parse_rsa_public_key(public_key)?;
        let res = match self.kind {
            RsaVerifyKind::PssSha256 => key.pss_verify::<Sha256>(message, signature),
            RsaVerifyKind::PssSha384 => key.pss_verify::<Sha384>(message, signature),
            RsaVerifyKind::PssSha512 => key.pss_verify::<Sha512>(message, signature),
            RsaVerifyKind::Pkcs1Sha256 => key.pkcs1v15_verify::<Sha256>(message, signature),
            RsaVerifyKind::Pkcs1Sha384 => key.pkcs1v15_verify::<Sha384>(message, signature),
            RsaVerifyKind::Pkcs1Sha512 => key.pkcs1v15_verify::<Sha512>(message, signature),
        };
        res.map_err(|_| InvalidSignature)
    }

    fn fips(&self) -> bool {
        false
    }
}
