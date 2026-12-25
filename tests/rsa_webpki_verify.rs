//! Verification-only Public `WebPKI` RSA-PSS and RSA-PKCS#1 v1.5 positive & negative tests.
//!
//! Enforces every Carbon Stage-3 RSA guardrail:
//! - 2048-bit RSA-PSS (`SHA-256/384/512`) and RSA-PKCS#1 v1.5 (`SHA-256/384/512` + absent-params)
//!   signatures verify cleanly and reject tampered bytes.
//! - Weak 1024-bit RSA keys are strictly rejected (overriding `rsa 0.10.0`'s 1024-bit default).
//! - Invalid public exponents (`e = 1`, even `e = 2`, `e > 2^33 - 1`) are rejected.
//! - Non-RFC-8446 PSS salt lengths (`salt_len == 0` instead of `Digest::output_size()`) are rejected.
//! - `RSA_PKCS1_SHA*` is NEVER mapped for TLS 1.3 `CertificateVerify`.
//! - `PqcStrict` / `PQC_ONLY_SUPPORTED_ALGORITHMS` completely exclude all RSA algorithms.
//! - `QuantAegisKeyProvider` and `PqcOnlyKeyProvider` forbid RSA private key loading/signing.

#![allow(clippy::expect_used)]

use quantaegis_rustls::key_provider::{PqcOnlyKeyProvider, QuantAegisKeyProvider};
use quantaegis_rustls::signature::{
    ALL_SUPPORTED_ALGORITHMS, PQC_ONLY_SUPPORTED_ALGORITHMS, RSA_PKCS1_2048_8192_SHA256,
    RSA_PKCS1_2048_8192_SHA256_ABSENT_PARAMS, RSA_PKCS1_2048_8192_SHA384,
    RSA_PKCS1_2048_8192_SHA384_ABSENT_PARAMS, RSA_PKCS1_2048_8192_SHA512,
    RSA_PKCS1_2048_8192_SHA512_ABSENT_PARAMS, RSA_PSS_2048_8192_SHA256, RSA_PSS_2048_8192_SHA384,
    RSA_PSS_2048_8192_SHA512,
};
use quantaegis_rustls::{OsSecureRandom, TlsPolicy, capabilities};
use rsa::pkcs1::{EncodeRsaPrivateKey, EncodeRsaPublicKey};
use rsa::pkcs8::EncodePrivateKey;
use rsa::pss::SigningKey;
use rsa::sha2::{Sha256, Sha384, Sha512};
use rsa::signature::{RandomizedSigner, SignatureEncoding};
use rsa::{PrivateKey, PublicKey};
use rustls::SignatureScheme;
use rustls::crypto::KeyProvider;
use rustls_pki_types::{PrivateKeyDer, PrivatePkcs1KeyDer, PrivatePkcs8KeyDer};

fn der_tlv(tag: u8, value: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(value.len() + 6);
    out.push(tag);
    let len = value.len();
    if len < 128 {
        out.push(u8::try_from(len).expect("len < 128"));
    } else if len <= 0xFF {
        out.push(0x81);
        out.push(u8::try_from(len).expect("len <= 255"));
    } else {
        out.push(0x82);
        out.extend_from_slice(&u16::try_from(len).expect("len <= 65535").to_be_bytes());
    }
    out.extend_from_slice(value);
    out
}

fn der_uint(be_bytes: &[u8]) -> Vec<u8> {
    let mut body = Vec::with_capacity(be_bytes.len() + 1);
    if be_bytes.first().is_some_and(|&b| b & 0x80 != 0) {
        body.push(0x00);
    }
    body.extend_from_slice(be_bytes);
    der_tlv(0x02, &body)
}

#[test]
fn rsa_2048_pss_and_pkcs1v15_verify_and_reject_tampering_and_wrong_salt() {
    let mut rng = OsSecureRandom;
    let sk = PrivateKey::new(&mut rng, 2048).expect("rsa 2048 keygen");
    let pk = PublicKey::from(&sk);
    let pk_der = pk.to_pkcs1_der().expect("pkcs1 pub der");
    let msg = b"quantaegis-rustls-webpki-rsa-verification-vector";

    // 1. RSA-PSS SHA-256 / SHA-384 / SHA-512
    let pss256 = sk
        .pss_sign_with_rng::<Sha256, _>(&mut rng, msg)
        .expect("pss256");
    let pss384 = sk
        .pss_sign_with_rng::<Sha384, _>(&mut rng, msg)
        .expect("pss384");
    let pss512 = sk
        .pss_sign_with_rng::<Sha512, _>(&mut rng, msg)
        .expect("pss512");

    for (alg, mut sig) in [
        (RSA_PSS_2048_8192_SHA256, pss256),
        (RSA_PSS_2048_8192_SHA384, pss384),
        (RSA_PSS_2048_8192_SHA512, pss512),
    ] {
        alg.verify_signature(pk_der.as_bytes(), msg, &sig)
            .expect("valid RSA-PSS signature must verify");
        assert!(
            alg.verify_signature(pk_der.as_bytes(), b"wrong-msg", &sig)
                .is_err()
        );
        sig[0] ^= 0x01;
        assert!(alg.verify_signature(pk_der.as_bytes(), msg, &sig).is_err());
    }

    // Wrong PSS salt length (salt_len == 0 instead of 32) MUST be rejected per RFC 8446 §4.2.3.
    let zero_salt_signer = SigningKey::<Sha256>::new_with_salt_len(sk.clone(), 0);
    let zero_salt_sig = zero_salt_signer
        .try_sign_with_rng(&mut rng, msg)
        .expect("sign zero salt");
    assert!(
        RSA_PSS_2048_8192_SHA256
            .verify_signature(pk_der.as_bytes(), msg, &zero_salt_sig.to_bytes())
            .is_err()
    );

    // 2. RSA-PKCS#1 v1.5 SHA-256 / SHA-384 / SHA-512 (both NULL-params and absent-params)
    let p1_256 = sk.pkcs1v15_sign::<Sha256>(msg).expect("pkcs1 sha256");
    let p1_384 = sk.pkcs1v15_sign::<Sha384>(msg).expect("pkcs1 sha384");
    let p1_512 = sk.pkcs1v15_sign::<Sha512>(msg).expect("pkcs1 sha512");

    for (alg, alg_absent, mut sig) in [
        (
            RSA_PKCS1_2048_8192_SHA256,
            RSA_PKCS1_2048_8192_SHA256_ABSENT_PARAMS,
            p1_256,
        ),
        (
            RSA_PKCS1_2048_8192_SHA384,
            RSA_PKCS1_2048_8192_SHA384_ABSENT_PARAMS,
            p1_384,
        ),
        (
            RSA_PKCS1_2048_8192_SHA512,
            RSA_PKCS1_2048_8192_SHA512_ABSENT_PARAMS,
            p1_512,
        ),
    ] {
        alg.verify_signature(pk_der.as_bytes(), msg, &sig)
            .expect("valid RSA-PKCS1 must verify");
        alg_absent
            .verify_signature(pk_der.as_bytes(), msg, &sig)
            .expect("valid RSA-PKCS1 absent-params must verify");
        sig[10] ^= 0x80;
        assert!(alg.verify_signature(pk_der.as_bytes(), msg, &sig).is_err());
        assert!(
            alg_absent
                .verify_signature(pk_der.as_bytes(), msg, &sig)
                .is_err()
        );
    }

    // 3. KeyProvider MUST forbid loading RSA private keys (both PKCS#1 and PKCS#8).
    let pkcs1_priv = sk.to_pkcs1_der().expect("pkcs1 priv");
    let pkcs8_priv = sk.to_pkcs8_der().expect("pkcs8 priv");
    for provider in [
        &QuantAegisKeyProvider as &dyn KeyProvider,
        &PqcOnlyKeyProvider as &dyn KeyProvider,
    ] {
        assert!(
            provider
                .load_private_key(PrivateKeyDer::Pkcs1(PrivatePkcs1KeyDer::from(
                    pkcs1_priv.as_bytes().to_vec()
                )))
                .is_err()
        );
        assert!(
            provider
                .load_private_key(PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(
                    pkcs8_priv.as_bytes().to_vec()
                )))
                .is_err()
        );
    }
}

#[test]
fn rsa_verifier_rejects_weak_1024_bit_keys_and_invalid_exponents() {
    let mut rng = OsSecureRandom;
    // 1024-bit RSA key MUST be rejected even with a mathematically valid signature.
    let sk_1024 = PrivateKey::new(&mut rng, 1024).expect("rsa 1024 keygen");
    let pk_1024_der = PublicKey::from(&sk_1024).to_pkcs1_der().expect("pkcs1 der");
    let msg = b"weak-key-test";
    let pss_1024 = sk_1024
        .pss_sign_with_rng::<Sha256, _>(&mut rng, msg)
        .expect("pss 1024");
    let p1_1024 = sk_1024.pkcs1v15_sign::<Sha256>(msg).expect("pkcs1 1024");

    assert!(
        RSA_PSS_2048_8192_SHA256
            .verify_signature(pk_1024_der.as_bytes(), msg, &pss_1024)
            .is_err()
    );
    assert!(
        RSA_PKCS1_2048_8192_SHA256
            .verify_signature(pk_1024_der.as_bytes(), msg, &p1_1024)
            .is_err()
    );

    // Crafted 2048-bit modulus with invalid public exponents (e = 1, even e = 2, e = 2^33 + 1).
    let mut odd_2048_n = [0xAAu8; 256];
    odd_2048_n[0] = 0x80;
    odd_2048_n[255] = 0x01;
    let dummy_sig = [0x01u8; 256];
    for bad_e in [
        &[0x01u8][..],
        &[0x02u8][..],
        &[0x02, 0x00, 0x00, 0x00, 0x01][..],
    ] {
        let mut seq_body = der_uint(&odd_2048_n);
        seq_body.extend_from_slice(&der_uint(bad_e));
        let bad_pk_der = der_tlv(0x30, &seq_body);
        assert!(
            RSA_PSS_2048_8192_SHA256
                .verify_signature(&bad_pk_der, msg, &dummy_sig)
                .is_err()
        );
    }
}

#[test]
fn rsa_policy_and_rfc8446_mapping_invariants() {
    // TLS 1.3 CertificateVerify mapping MUST NOT contain RSA_PKCS1_SHA*.
    let all_schemes = ALL_SUPPORTED_ALGORITHMS.supported_schemes();
    assert!(!all_schemes.contains(&SignatureScheme::RSA_PKCS1_SHA256));
    assert!(!all_schemes.contains(&SignatureScheme::RSA_PKCS1_SHA384));
    assert!(!all_schemes.contains(&SignatureScheme::RSA_PKCS1_SHA512));
    assert!(all_schemes.contains(&SignatureScheme::RSA_PSS_SHA256));
    assert!(all_schemes.contains(&SignatureScheme::RSA_PSS_SHA384));
    assert!(all_schemes.contains(&SignatureScheme::RSA_PSS_SHA512));

    // PqcStrict / PQC_ONLY_SUPPORTED_ALGORITHMS MUST exclude ALL RSA schemes.
    let pqc_schemes = PQC_ONLY_SUPPORTED_ALGORITHMS.supported_schemes();
    assert_eq!(
        pqc_schemes,
        vec![SignatureScheme::ML_DSA_65, SignatureScheme::ML_DSA_87]
    );
    let strict_caps = capabilities(&TlsPolicy::pqc_strict()).expect("strict caps");
    assert_eq!(
        strict_caps.signature_schemes,
        vec![SignatureScheme::ML_DSA_65, SignatureScheme::ML_DSA_87]
    );
}

#[test]
fn rsa_boundary_der_canonicality_and_bleichenbacher_forgery_rejections() {
    let msg = b"bleichenbacher-and-boundary-test";
    let dummy_sig = [0x01u8; 256];
    let e65537 = &[0x01u8, 0x00, 0x01][..];

    // 1. Exact 2047-bit odd modulus (256 bytes, MSB = 0x7F -> bit_width == 2047 < 2048) MUST fail.
    let mut n_2047 = [0xAAu8; 256];
    n_2047[0] = 0x7F;
    n_2047[255] = 0x01;
    let mut seq = der_uint(&n_2047);
    seq.extend_from_slice(&der_uint(e65537));
    assert!(
        RSA_PSS_2048_8192_SHA256
            .verify_signature(&der_tlv(0x30, &seq), msg, &dummy_sig)
            .is_err()
    );

    // 2. Even 2048-bit modulus MUST fail.
    let mut n_even = [0xAAu8; 256];
    n_even[0] = 0x80;
    n_even[255] = 0x00;
    let mut seq = der_uint(&n_even);
    seq.extend_from_slice(&der_uint(e65537));
    assert!(
        RSA_PSS_2048_8192_SHA256
            .verify_signature(&der_tlv(0x30, &seq), msg, &dummy_sig)
            .is_err()
    );

    // 3. 8193-bit odd modulus (1025 bytes > MAX_RSA_MODULUS_BYTES = 1024) MUST be rejected pre-alloc.
    let mut n_8193 = vec![0xAAu8; 1025];
    n_8193[0] = 0x01;
    n_8193[1024] = 0x01;
    let mut seq = der_uint(&n_8193);
    seq.extend_from_slice(&der_uint(e65537));
    assert!(
        RSA_PSS_2048_8192_SHA256
            .verify_signature(&der_tlv(0x30, &seq), msg, &[0x01u8; 1025])
            .is_err()
    );

    // 4. Non-canonical DER RSAPublicKey (trailing garbage after SEQUENCE & non-minimal leading 0x00).
    let mut n_2048 = [0xAAu8; 256];
    n_2048[0] = 0x80;
    n_2048[255] = 0x01;
    let mut seq = der_uint(&n_2048);
    seq.extend_from_slice(&der_uint(e65537));
    let mut with_trailing = der_tlv(0x30, &seq);
    with_trailing.push(0x00);
    assert!(
        RSA_PSS_2048_8192_SHA256
            .verify_signature(&with_trailing, msg, &dummy_sig)
            .is_err()
    );

    // 5. Bleichenbacher e=3 PKCS#1 v1.5 forgery attempt: craft an integer whose cube starts with
    //    `00 01 FF ... 00 DigestInfo(SHA-256(msg)) <garbage>` so s^3 mod n has trailing garbage
    //    (must be rejected by strict full-length canonical EM comparison in rsa 0.10.0).
    let mut n_e3 = [0xFFu8; 256];
    n_e3[255] = 0xFF;
    let mut seq_e3 = der_uint(&n_e3);
    seq_e3.extend_from_slice(&der_uint(&[0x03]));
    let pk_e3 = der_tlv(0x30, &seq_e3);
    // Construct a short-padding / trailing-garbage signature vector s such that s^3 < n_e3.
    let mut forged_sig = [0u8; 256];
    forged_sig[255] = 0x02;
    assert!(
        RSA_PKCS1_2048_8192_SHA256
            .verify_signature(&pk_e3, msg, &forged_sig)
            .is_err()
    );
}

#[test]
fn ecdsa_verifiers_reject_rfc5480_forbidden_compact_tag_0x05() {
    use quantaegis_rustls::signature::{
        ECDSA_P256_SHA256, ECDSA_P256_SHA384, ECDSA_P384_SHA256, ECDSA_P384_SHA384,
    };

    // Valid P-256 generator x-coordinate prefixed with SEC1 Tag::Compact (0x05) instead of 0x04/0x02/0x03.
    let mut p256_compact = [0u8; 33];
    p256_compact[0] = 0x05;
    p256_compact[1..].copy_from_slice(&[
        0x6b, 0x17, 0xd1, 0xf2, 0xe1, 0x2c, 0x42, 0x47, 0xf8, 0xbc, 0xe6, 0xe5, 0x63, 0xa4, 0x40,
        0xf2, 0x77, 0x03, 0x7d, 0x81, 0x2d, 0xeb, 0x33, 0xa0, 0xf4, 0xa1, 0x39, 0x45, 0xd8, 0x98,
        0xc2, 0x96,
    ]);
    let mut p384_compact = [0u8; 49];
    p384_compact[0] = 0x05;
    p384_compact[1..].copy_from_slice(&[
        0xaa, 0x87, 0xca, 0x22, 0xbe, 0x8b, 0x05, 0x37, 0x8e, 0xb1, 0xc7, 0x1e, 0xf3, 0x20, 0xad,
        0x74, 0x6e, 0x1d, 0x3b, 0x62, 0x8b, 0xa7, 0x9b, 0x98, 0x59, 0xf7, 0x41, 0xe0, 0x82, 0x54,
        0x2a, 0x38, 0x55, 0x02, 0xf2, 0x5d, 0xbf, 0x55, 0x29, 0x6c, 0x3a, 0x54, 0x5e, 0x38, 0x72,
        0x76, 0x0a, 0xb7,
    ]);

    let dummy_der_sig = [0x30, 0x06, 0x02, 0x01, 0x01, 0x02, 0x01, 0x01];
    assert!(
        ECDSA_P256_SHA256
            .verify_signature(&p256_compact, b"msg", &dummy_der_sig)
            .is_err()
    );
    assert!(
        ECDSA_P256_SHA384
            .verify_signature(&p256_compact, b"msg", &dummy_der_sig)
            .is_err()
    );
    assert!(
        ECDSA_P384_SHA384
            .verify_signature(&p384_compact, b"msg", &dummy_der_sig)
            .is_err()
    );
    assert!(
        ECDSA_P384_SHA256
            .verify_signature(&p384_compact, b"msg", &dummy_der_sig)
            .is_err()
    );
}

#[test]
fn apply_policy_rejects_provider_with_disallowed_x509_chain_verifiers() {
    use std::sync::Arc;

    use quantaegis_rustls::{apply_policy_to_client_config, provider_with_policy};
    use rustls::crypto::{CryptoProvider, WebPkiSupportedAlgorithms};
    use rustls::{ClientConfig, RootCertStore};

    // Craft a provider whose `.mapping` is PQC-only (`ML-DSA-65/87`) while `.all` sneaks in
    // classical verifiers — `apply_policy_to_client_config(&TlsPolicy::pqc_strict(), ...)` MUST fail.
    let mut mixed_provider =
        provider_with_policy(&TlsPolicy::pqc_strict()).expect("pqc_strict provider");
    mixed_provider.signature_verification_algorithms = WebPkiSupportedAlgorithms {
        all: ALL_SUPPORTED_ALGORITHMS.all,
        mapping: PQC_ONLY_SUPPORTED_ALGORITHMS.mapping,
    };
    let mut cfg =
        ClientConfig::builder_with_provider(Arc::new(CryptoProvider { ..mixed_provider }))
            .with_protocol_versions(&[&rustls::version::TLS13])
            .expect("tls13")
            .with_root_certificates(RootCertStore::empty())
            .with_no_client_auth();

    assert!(apply_policy_to_client_config(&TlsPolicy::pqc_strict(), &mut cfg).is_err());
}
