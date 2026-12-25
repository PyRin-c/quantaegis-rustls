//! `QuantAegis` ML-DSA-44, ML-DSA-65, and ML-DSA-87 (NIST FIPS 204) signature verification
//! algorithms for `rustls-webpki` and TLS 1.3 `CertificateVerify` (`draft-ietf-tls-mldsa`).

use quantaegis_ml_dsa::{ml_dsa_44, ml_dsa_65, ml_dsa_87};
use rustls_pki_types::{
    AlgorithmIdentifier, InvalidSignature, SignatureVerificationAlgorithm, alg_id,
};

/// `QuantAegis` ML-DSA-44 (NIST Category 2, FIPS 204) Pure ML-DSA verifier.
pub static ML_DSA_44: &dyn SignatureVerificationAlgorithm = &MlDsa44Verifier;

/// `QuantAegis` ML-DSA-65 (NIST Category 3, FIPS 204) Pure ML-DSA verifier.
pub static ML_DSA_65: &dyn SignatureVerificationAlgorithm = &MlDsa65Verifier;

/// `QuantAegis` ML-DSA-87 (NIST Category 5, FIPS 204) Pure ML-DSA verifier.
pub static ML_DSA_87: &dyn SignatureVerificationAlgorithm = &MlDsa87Verifier;

macro_rules! define_ml_dsa_verifier {
    (
        struct_name: $struct_name:ident,
        param_mod: $param_mod:ident,
        alg_id: $alg_id:expr,
    ) => {
        #[derive(Debug)]
        struct $struct_name;

        impl SignatureVerificationAlgorithm for $struct_name {
            fn public_key_alg_id(&self) -> AlgorithmIdentifier {
                $alg_id
            }

            fn signature_alg_id(&self) -> AlgorithmIdentifier {
                $alg_id
            }

            fn verify_signature(
                &self,
                public_key: &[u8],
                message: &[u8],
                signature: &[u8],
            ) -> Result<(), InvalidSignature> {
                let vk = $param_mod::VerifyingKey::from_bytes(public_key)
                    .map_err(|_| InvalidSignature)?;
                let sig =
                    $param_mod::Signature::from_bytes(signature).map_err(|_| InvalidSignature)?;
                // draft-ietf-tls-mldsa / RFC 9881: Pure ML-DSA with empty context string.
                vk.verify(message, &[], &sig).map_err(|_| InvalidSignature)
            }

            fn fips(&self) -> bool {
                false
            }
        }
    };
}

define_ml_dsa_verifier! {
    struct_name: MlDsa44Verifier,
    param_mod: ml_dsa_44,
    alg_id: alg_id::ML_DSA_44,
}

define_ml_dsa_verifier! {
    struct_name: MlDsa65Verifier,
    param_mod: ml_dsa_65,
    alg_id: alg_id::ML_DSA_65,
}

define_ml_dsa_verifier! {
    struct_name: MlDsa87Verifier,
    param_mod: ml_dsa_87,
    alg_id: alg_id::ML_DSA_87,
}
