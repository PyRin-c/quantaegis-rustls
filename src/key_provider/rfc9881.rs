//! Strict RFC 9881 + RFC 5958 §2 PKCS#8 (`OneAsymmetricKey`) DER decoder for ML-DSA-44/65/87.
//!
//! Implemented directly over Layer 1 `quantaegis-ml-dsa` (no `hazmat` feature) so standard builds
//! never depend on `quantaegis-sdk`.
//!
//! Supports all three RFC 9881 private key `CHOICE` representations:
//! - `seed`: `[0] IMPLICIT OCTET STRING` (tag `0x80`, 32 bytes)
//! - `expandedKey`: `OCTET STRING` (tag `0x04`, `SK_LEN` bytes)
//! - `both`: `SEQUENCE { OCTET STRING (32), OCTET STRING (SK_LEN) }` (tag `0x30`, constant-time
//!   consistency verified against `from_seed(seed)`)

use std::sync::Arc;

use quantaegis_core::SecretBytes;
use quantaegis_core::ct::ct_eq_slice;
use quantaegis_ml_dsa::{MlDsa44, MlDsa65, MlDsa87, ml_dsa_44, ml_dsa_65, ml_dsa_87};

const TAG_INTEGER: u8 = 0x02;
const TAG_BIT_STRING: u8 = 0x03;
const TAG_OCTET_STRING: u8 = 0x04;
const TAG_OID: u8 = 0x06;
const TAG_SEQUENCE: u8 = 0x30;
const TAG_CTX_0_PRIMITIVE: u8 = 0x80;
const TAG_CTX_0_CONSTRUCTED: u8 = 0xA0;
const TAG_CTX_1_PRIMITIVE: u8 = 0x81;

/// DER OID value for `id-ml-dsa-44` (`2.16.840.1.101.3.4.3.17`).
const OID_ML_DSA_44: &[u8] = &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x11];
/// DER OID value for `id-ml-dsa-65` (`2.16.840.1.101.3.4.3.18`).
const OID_ML_DSA_65: &[u8] = &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x12];
/// DER OID value for `id-ml-dsa-87` (`2.16.840.1.101.3.4.3.19`).
const OID_ML_DSA_87: &[u8] = &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x13];

/// Decoded ML-DSA private key (stored directly in `Arc` to avoid unzeroized `Box -> Arc` copies)
/// and optional validated verifying key.
pub(crate) enum ParsedMlDsaKey {
    MlDsa44 {
        sk: Arc<ml_dsa_44::SigningKey>,
        vk: Option<Box<ml_dsa_44::VerifyingKey>>,
    },
    MlDsa65 {
        sk: Arc<ml_dsa_65::SigningKey>,
        vk: Option<Box<ml_dsa_65::VerifyingKey>>,
    },
    MlDsa87 {
        sk: Arc<ml_dsa_87::SigningKey>,
        vk: Option<Box<ml_dsa_87::VerifyingKey>>,
    },
}

#[derive(Clone, Copy)]
enum MlDsaAlg {
    Dsa44,
    Dsa65,
    Dsa87,
}

/// Parses a single canonical DER TLV element (`(tag, value, remaining)`).
///
/// Rejects indefinite lengths, non-minimal length encodings, and truncated inputs.
fn parse_der_tlv(input: &[u8]) -> Option<(u8, &[u8], &[u8])> {
    let (&tag, rest) = input.split_first()?;
    let (&len_first, rest) = rest.split_first()?;

    let (len, rest) = if len_first & 0x80 == 0 {
        (usize::from(len_first), rest)
    } else {
        let num_octets = usize::from(len_first & 0x7F);
        if num_octets == 0 || num_octets > 4 || rest.len() < num_octets {
            return None;
        }
        let (len_bytes, after_len) = rest.split_at(num_octets);
        // Reject leading zero octet (non-canonical DER length).
        if len_bytes[0] == 0 {
            return None;
        }
        let mut len = 0usize;
        for &b in len_bytes {
            len = (len << 8) | usize::from(b);
        }
        // Long form must only be used for lengths >= 128.
        if len < 128 {
            return None;
        }
        (len, after_len)
    };

    if rest.len() < len {
        return None;
    }
    let (val, tail) = rest.split_at(len);
    Some((tag, val, tail))
}

/// Decodes an RFC 9881 ML-DSA PKCS#8 DER private key (`OneAsymmetricKey`).
///
/// Returns `None` if `der` is not a valid RFC 9881 ML-DSA PKCS#8 structure or fails validation.
pub(crate) fn decode_mldsa_pkcs8_der(der: &[u8]) -> Option<ParsedMlDsaKey> {
    let (seq_tag, body, trailing) = parse_der_tlv(der)?;
    if seq_tag != TAG_SEQUENCE || !trailing.is_empty() {
        return None;
    }

    // 1. version INTEGER (0 = v1, 1 = v2)
    let (ver_tag, ver_bytes, rest) = parse_der_tlv(body)?;
    if ver_tag != TAG_INTEGER || ver_bytes.len() != 1 {
        return None;
    }
    let version = ver_bytes[0];
    if version != 0 && version != 1 {
        return None;
    }

    // 2. privateKeyAlgorithm AlgorithmIdentifier (parameters MUST be absent per RFC 9881)
    let (alg_tag, alg_body, rest) = parse_der_tlv(rest)?;
    if alg_tag != TAG_SEQUENCE {
        return None;
    }
    let (oid_tag, oid_val, alg_extra) = parse_der_tlv(alg_body)?;
    if oid_tag != TAG_OID || !alg_extra.is_empty() {
        return None;
    }
    let alg = if oid_val == OID_ML_DSA_44 {
        MlDsaAlg::Dsa44
    } else if oid_val == OID_ML_DSA_65 {
        MlDsaAlg::Dsa65
    } else if oid_val == OID_ML_DSA_87 {
        MlDsaAlg::Dsa87
    } else {
        return None;
    };

    // 3. privateKey OCTET STRING (wrapping RFC 9881 CHOICE)
    let (pk_tag, pk_inner, mut rest) = parse_der_tlv(rest)?;
    if pk_tag != TAG_OCTET_STRING {
        return None;
    }

    // Optional [0] IMPLICIT Attributes (must be canonical DER SEQUENCE of Attribute SEQUENCEs)
    if let Some((tag, attrs, after_attrs)) = parse_der_tlv(rest)
        && tag == TAG_CTX_0_CONSTRUCTED
    {
        let mut attr_cur = attrs;
        while !attr_cur.is_empty() {
            let (a_tag, a_body, next) = parse_der_tlv(attr_cur)?;
            if a_tag != TAG_SEQUENCE {
                return None;
            }
            // Each Attribute ::= SEQUENCE { type OBJECT IDENTIFIER, values SET OF ANY }
            let (oid_tag, _oid, after_oid) = parse_der_tlv(a_body)?;
            let (values_tag, _vals, attr_extra) = parse_der_tlv(after_oid)?;
            if oid_tag != TAG_OID || values_tag != 0x31 || !attr_extra.is_empty() {
                return None;
            }
            attr_cur = next;
        }
        rest = after_attrs;
    }

    // Optional [1] IMPLICIT PublicKey BIT STRING (RFC 5958 §2: forbidden in v1, required in v2)
    let public_key_bytes = if rest.is_empty() {
        if version != 0 {
            return None;
        }
        None
    } else {
        if version != 1 {
            return None;
        }
        let (pub_tag, pub_val, after_pub) = parse_der_tlv(rest)?;
        if pub_tag != TAG_CTX_1_PRIMITIVE || !after_pub.is_empty() {
            return None;
        }
        // RFC 5958: [1] IMPLICIT BIT STRING begins with 0x00 unused-bits octet.
        let (&unused_bits, raw_pk) = pub_val.split_first()?;
        if unused_bits != 0x00 {
            return None;
        }
        Some(raw_pk)
    };

    // Also allow standard BIT STRING inside [1] if never encountered? RFC 5958 defines IMPLICIT
    // BIT STRING, which carries the 0x00 unused-bits octet directly under tag 0x81.
    let _ = TAG_BIT_STRING;

    match alg {
        MlDsaAlg::Dsa44 => decode_variant_44(pk_inner, public_key_bytes),
        MlDsaAlg::Dsa65 => decode_variant_65(pk_inner, public_key_bytes),
        MlDsaAlg::Dsa87 => decode_variant_87(pk_inner, public_key_bytes),
    }
}

macro_rules! define_variant_decoder {
    (
        fn_name: $fn_name:ident,
        variant: $variant:ident,
        struct_type: $struct_type:ident,
        param_mod: $param_mod:ident,
    ) => {
        fn $fn_name(pk_inner: &[u8], pub_bytes: Option<&[u8]>) -> Option<ParsedMlDsaKey> {
            let (choice_tag, choice_val, trailing) = parse_der_tlv(pk_inner)?;
            if !trailing.is_empty() {
                return None;
            }

            let (sk, vk) = match choice_tag {
                // seed [0] IMPLICIT OCTET STRING (32 bytes)
                TAG_CTX_0_PRIMITIVE => {
                    if choice_val.len() != 32 {
                        return None;
                    }
                    let mut seed = SecretBytes::new([0u8; 32]);
                    seed.expose_secret_mut().copy_from_slice(choice_val);
                    let (derived_vk, derived_sk) = $struct_type::from_seed(seed.expose_secret());
                    if let Some(expected_pk) = pub_bytes
                        && !ct_eq_slice(derived_vk.as_bytes(), expected_pk).into_bool()
                    {
                        return None;
                    }
                    (Arc::new(derived_sk), Some(Box::new(derived_vk)))
                }
                // expandedKey OCTET STRING (SK_LEN bytes)
                TAG_OCTET_STRING => {
                    let parsed_sk = $param_mod::SigningKey::from_bytes(choice_val).ok()?;
                    let validated_vk = if let Some(expected_pk) = pub_bytes {
                        let parsed_vk = $param_mod::VerifyingKey::from_bytes(expected_pk).ok()?;
                        // Validate rho (first 32 bytes), tr (64-byte H(pk)), and full load-time
                        // pairwise consistency (s1, s2, t0) against the public key.
                        let rho_matches = ct_eq_slice(
                            &parsed_sk.expose_bytes()[..32],
                            &parsed_vk.as_bytes()[..32],
                        )
                        .into_bool();
                        let tr_matches = ct_eq_slice(&parsed_sk.tr(), &parsed_vk.tr()).into_bool();
                        if !rho_matches || !tr_matches {
                            return None;
                        }
                        let pct_sig = parsed_sk.sign_deterministic(b"", &[]).ok()?;
                        parsed_vk.verify(b"", &[], &pct_sig).ok()?;
                        Some(Box::new(parsed_vk))
                    } else {
                        None
                    };
                    (Arc::new(parsed_sk), validated_vk)
                }
                // both SEQUENCE { seed OCTET STRING (32), expandedKey OCTET STRING (SK_LEN) }
                TAG_SEQUENCE => {
                    let (s_tag, s_val, rest) = parse_der_tlv(choice_val)?;
                    let (e_tag, e_val, extra) = parse_der_tlv(rest)?;
                    if s_tag != TAG_OCTET_STRING
                        || e_tag != TAG_OCTET_STRING
                        || !extra.is_empty()
                        || s_val.len() != 32
                    {
                        return None;
                    }
                    let mut seed = SecretBytes::new([0u8; 32]);
                    seed.expose_secret_mut().copy_from_slice(s_val);
                    let (derived_vk, derived_sk) = $struct_type::from_seed(seed.expose_secret());
                    if e_val.len() != $param_mod::SK_LEN
                        || !ct_eq_slice(derived_sk.expose_bytes(), e_val).into_bool()
                    {
                        return None;
                    }
                    if let Some(expected_pk) = pub_bytes
                        && !ct_eq_slice(derived_vk.as_bytes(), expected_pk).into_bool()
                    {
                        return None;
                    }
                    (Arc::new(derived_sk), Some(Box::new(derived_vk)))
                }
                _ => return None,
            };

            Some(ParsedMlDsaKey::$variant { sk, vk })
        }
    };
}

define_variant_decoder! {
    fn_name: decode_variant_44,
    variant: MlDsa44,
    struct_type: MlDsa44,
    param_mod: ml_dsa_44,
}

define_variant_decoder! {
    fn_name: decode_variant_65,
    variant: MlDsa65,
    struct_type: MlDsa65,
    param_mod: ml_dsa_65,
}

define_variant_decoder! {
    fn_name: decode_variant_87,
    variant: MlDsa87,
    struct_type: MlDsa87,
    param_mod: ml_dsa_87,
}
