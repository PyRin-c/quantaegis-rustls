//! Direct Pure-Rust RFC 2104 HMAC and RFC 5869 HKDF (`SHA-256` / `SHA-384`) with full
//! secret zeroization on drop.
//!
//! Implemented directly over `sha2` (`features = ["zeroize"]`) with PRKs stored in
//! `quantaegis_core::SecretBytes` so PRKs, `ipad`/`opad` blocks, inner hash states, and
//! `T(i)` expansion intermediates are always zeroized on drop without leaving residual heap
//! copies.

use quantaegis_core::SecretBytes;
use rustls::crypto::hmac::Tag;
use rustls::crypto::tls13::{Hkdf, HkdfExpander, OkmBlock, OutputLengthError};
use sha2::{Digest, Sha256, Sha384};
use zeroize::Zeroize;

/// Pure-Rust TLS 1.3 HKDF-SHA-256 provider.
pub static HKDF_SHA256: &dyn Hkdf = &HkdfSha256;

/// Pure-Rust TLS 1.3 HKDF-SHA-384 provider.
pub static HKDF_SHA384: &dyn Hkdf = &HkdfSha384;

/// Pure-Rust RFC 2104 HMAC-SHA-256 provider for opt-in safe TLS 1.2 PRF.
#[cfg(feature = "tls12")]
pub static HMAC_SHA256: &dyn rustls::crypto::hmac::Hmac = &HmacSha256;

/// Pure-Rust RFC 2104 HMAC-SHA-384 provider for opt-in safe TLS 1.2 PRF.
#[cfg(feature = "tls12")]
pub static HMAC_SHA384: &dyn rustls::crypto::hmac::Hmac = &HmacSha384;

macro_rules! define_tls13_hkdf {
    (
        provider_struct: $provider_struct:ident,
        expander_struct: $expander_struct:ident,
        hmac_fn: $hmac_fn:ident,
        digest_type: $digest_type:ty,
        hash_len: $hash_len:expr,
        block_len: $block_len:expr,
    ) => {
        /// Computes RFC 2104 HMAC over `chunks` (with optional leading `prefix` and trailing
        /// `suffix`) and zeroizes all key-derived block intermediates before returning.
        fn $hmac_fn(
            key: &[u8],
            prefix: &[u8],
            chunks: &[&[u8]],
            suffix: &[u8],
            out: &mut [u8; $hash_len],
        ) {
            let mut key_block = SecretBytes::new([0u8; $block_len]);
            if key.len() > $block_len {
                let mut hashed = <$digest_type>::digest(key);
                key_block.expose_secret_mut()[..$hash_len].copy_from_slice(hashed.as_slice());
                hashed.as_mut_slice().zeroize();
            } else {
                key_block.expose_secret_mut()[..key.len()].copy_from_slice(key);
            }

            let mut ipad = SecretBytes::new([0x36u8; $block_len]);
            let mut opad = SecretBytes::new([0x5cu8; $block_len]);
            for i in 0..$block_len {
                let kb = key_block.expose_secret()[i];
                ipad.expose_secret_mut()[i] ^= kb;
                opad.expose_secret_mut()[i] ^= kb;
            }

            let mut inner = <$digest_type>::new();
            inner.update(ipad.expose_secret());
            inner.update(prefix);
            for chunk in chunks {
                inner.update(chunk);
            }
            inner.update(suffix);
            let mut inner_digest = inner.finalize();

            let mut outer = <$digest_type>::new();
            outer.update(opad.expose_secret());
            outer.update(inner_digest.as_slice());
            let mut final_digest = outer.finalize();
            out.copy_from_slice(final_digest.as_slice());

            inner_digest.as_mut_slice().zeroize();
            final_digest.as_mut_slice().zeroize();
        }

        #[derive(Debug)]
        struct $provider_struct;

        impl Hkdf for $provider_struct {
            fn extract_from_zero_ikm(&self, salt: Option<&[u8]>) -> Box<dyn HkdfExpander> {
                let zeroes = [0u8; $hash_len];
                self.extract_from_secret(salt, &zeroes)
            }

            fn extract_from_secret(
                &self,
                salt: Option<&[u8]>,
                secret: &[u8],
            ) -> Box<dyn HkdfExpander> {
                let zeroes = [0u8; $hash_len];
                let effective_salt = match salt {
                    Some(s) if !s.is_empty() => s,
                    _ => &zeroes,
                };
                let mut prk = SecretBytes::new([0u8; $hash_len]);
                $hmac_fn(effective_salt, &[], &[secret], &[], prk.expose_secret_mut());
                Box::new($expander_struct { prk })
            }

            fn expander_for_okm(&self, okm: &OkmBlock) -> Box<dyn HkdfExpander> {
                let raw = okm.as_ref();
                if raw.len() != $hash_len {
                    return Box::new(InvalidHkdfExpander($hash_len));
                }
                let mut prk = SecretBytes::new([0u8; $hash_len]);
                prk.expose_secret_mut().copy_from_slice(raw);
                Box::new($expander_struct { prk })
            }

            fn hmac_sign(&self, key: &OkmBlock, message: &[u8]) -> Tag {
                let mut out = SecretBytes::new([0u8; $hash_len]);
                $hmac_fn(key.as_ref(), &[], &[message], &[], out.expose_secret_mut());
                Tag::new(out.expose_secret())
            }

            fn fips(&self) -> bool {
                false
            }
        }

        struct $expander_struct {
            prk: SecretBytes<$hash_len>,
        }

        impl HkdfExpander for $expander_struct {
            fn expand_slice(
                &self,
                info: &[&[u8]],
                output: &mut [u8],
            ) -> Result<(), OutputLengthError> {
                if output.len() > 255 * $hash_len {
                    return Err(OutputLengthError);
                }

                let mut prev = SecretBytes::new([0u8; $hash_len]);
                let mut has_prev = false;
                for (idx, chunk) in output.chunks_mut($hash_len).enumerate() {
                    let Ok(counter) = u8::try_from(idx + 1) else {
                        return Err(OutputLengthError);
                    };
                    let mut next = SecretBytes::new([0u8; $hash_len]);
                    let prev_slice: &[u8] = if has_prev { prev.expose_secret() } else { &[] };
                    $hmac_fn(
                        self.prk.expose_secret(),
                        prev_slice,
                        info,
                        &[counter],
                        next.expose_secret_mut(),
                    );
                    chunk.copy_from_slice(&next.expose_secret()[..chunk.len()]);
                    prev.expose_secret_mut()
                        .copy_from_slice(next.expose_secret());
                    has_prev = true;
                }
                Ok(())
            }

            fn expand_block(&self, info: &[&[u8]]) -> OkmBlock {
                let mut out = SecretBytes::new([0u8; $hash_len]);
                $hmac_fn(
                    self.prk.expose_secret(),
                    &[],
                    info,
                    &[1u8],
                    out.expose_secret_mut(),
                );
                OkmBlock::new(out.expose_secret())
            }

            fn hash_len(&self) -> usize {
                $hash_len
            }
        }
    };
}

/// Fail-closed expander returned only if an externally constructed `OkmBlock` does not match
/// `HashLen`, avoiding `unwrap`/`panic` in `Hkdf::expander_for_okm`.
struct InvalidHkdfExpander(usize);

impl HkdfExpander for InvalidHkdfExpander {
    fn expand_slice(&self, _info: &[&[u8]], _output: &mut [u8]) -> Result<(), OutputLengthError> {
        Err(OutputLengthError)
    }

    fn expand_block(&self, _info: &[&[u8]]) -> OkmBlock {
        OkmBlock::new(&[0u8; OkmBlock::MAX_LEN][..self.0])
    }

    fn hash_len(&self) -> usize {
        self.0
    }
}

define_tls13_hkdf! {
    provider_struct: HkdfSha256,
    expander_struct: HkdfSha256Expander,
    hmac_fn: hmac_sha256_into,
    digest_type: Sha256,
    hash_len: 32,
    block_len: 64,
}

define_tls13_hkdf! {
    provider_struct: HkdfSha384,
    expander_struct: HkdfSha384Expander,
    hmac_fn: hmac_sha384_into,
    digest_type: Sha384,
    hash_len: 48,
    block_len: 128,
}

#[cfg(feature = "tls12")]
macro_rules! define_tls12_hmac {
    (
        provider_struct: $provider_struct:ident,
        key_struct: $key_struct:ident,
        hmac_fn: $hmac_fn:ident,
        hash_len: $hash_len:expr,
    ) => {
        #[derive(Debug)]
        struct $provider_struct;

        impl rustls::crypto::hmac::Hmac for $provider_struct {
            fn with_key(&self, key: &[u8]) -> Box<dyn rustls::crypto::hmac::Key> {
                Box::new($key_struct {
                    key: zeroize::Zeroizing::new(key.to_vec()),
                })
            }

            fn hash_output_len(&self) -> usize {
                $hash_len
            }

            fn fips(&self) -> bool {
                false
            }
        }

        struct $key_struct {
            key: zeroize::Zeroizing<Vec<u8>>,
        }

        impl rustls::crypto::hmac::Key for $key_struct {
            fn sign_concat(&self, first: &[u8], middle: &[&[u8]], last: &[u8]) -> Tag {
                let mut out = SecretBytes::new([0u8; $hash_len]);
                $hmac_fn(
                    self.key.as_slice(),
                    first,
                    middle,
                    last,
                    out.expose_secret_mut(),
                );
                Tag::new(out.expose_secret())
            }

            fn tag_len(&self) -> usize {
                $hash_len
            }
        }
    };
}

#[cfg(feature = "tls12")]
define_tls12_hmac! {
    provider_struct: HmacSha256,
    key_struct: HmacSha256Key,
    hmac_fn: hmac_sha256_into,
    hash_len: 32,
}

#[cfg(feature = "tls12")]
define_tls12_hmac! {
    provider_struct: HmacSha384,
    key_struct: HmacSha384Key,
    hmac_fn: hmac_sha384_into,
    hash_len: 48,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rfc5869_test_case_1_and_3_sha256() {
        // RFC 5869 Appendix A.1
        let ikm = [0x0bu8; 22];
        let salt = [
            0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c,
        ];
        let info: &[&[u8]] = &[
            &[0xf0, 0xf1, 0xf2],
            &[0xf3, 0xf4, 0xf5, 0xf6, 0xf7, 0xf8, 0xf9],
        ];
        let expander = HKDF_SHA256.extract_from_secret(Some(&salt), &ikm);
        let mut out = [0u8; 42];
        assert!(expander.expand_slice(info, &mut out).is_ok());
        assert_eq!(
            out,
            [
                0x3c, 0xb2, 0x5f, 0x25, 0xfa, 0xac, 0xd5, 0x7a, 0x90, 0x43, 0x4f, 0x64, 0xd0, 0x36,
                0x2f, 0x2a, 0x2d, 0x2d, 0x0a, 0x90, 0xcf, 0x1a, 0x5a, 0x4c, 0x5d, 0xb0, 0x2d, 0x56,
                0xec, 0xc4, 0xc5, 0xbf, 0x34, 0x00, 0x72, 0x08, 0xd5, 0xb8, 0x87, 0x18, 0x58, 0x65,
            ]
        );

        // RFC 5869 Appendix A.3 (empty salt & info)
        let exp3 = HKDF_SHA256.extract_from_secret(Some(&[]), &ikm);
        let mut out3 = [0u8; 42];
        assert!(exp3.expand_slice(&[], &mut out3).is_ok());
        assert_eq!(
            out3,
            [
                0x8d, 0xa4, 0xe7, 0x75, 0xa5, 0x63, 0xc1, 0x8f, 0x71, 0x5f, 0x80, 0x2a, 0x06, 0x3c,
                0x5a, 0x31, 0xb8, 0xa1, 0x1f, 0x5c, 0x5e, 0xe1, 0x87, 0x9e, 0xc3, 0x45, 0x4e, 0x5f,
                0x3c, 0x73, 0x8d, 0x2d, 0x9d, 0x20, 0x13, 0x95, 0xfa, 0xa4, 0xb6, 0x1a, 0x96, 0xc8,
            ]
        );
    }

    #[test]
    fn sha384_none_salt_long_key_and_output_length_limit() {
        let ikm = [0x0bu8; 40];
        let info = [&b"hel"[..], &b"lo"[..]];
        let expander = HKDF_SHA384.extract_from_secret(None, &ikm);
        let mut out = [0u8; 96];
        assert!(expander.expand_slice(&info, &mut out).is_ok());
        assert_eq!(
            out,
            [
                0xd5, 0x45, 0xdd, 0x3a, 0xff, 0x5b, 0x19, 0x46, 0xd4, 0x86, 0xfd, 0xb8, 0xd8, 0x88,
                0x2e, 0xe0, 0x1c, 0xc1, 0xa5, 0x48, 0xb6, 0x05, 0x75, 0xe4, 0xd7, 0x5d, 0x0f, 0x5f,
                0x23, 0x40, 0xee, 0x6c, 0x9e, 0x7c, 0x65, 0xd0, 0xee, 0x79, 0xdb, 0xb2, 0x07, 0x1d,
                0x66, 0xa5, 0x50, 0xc4, 0x8a, 0xa3, 0x93, 0x86, 0x8b, 0x7c, 0x69, 0x41, 0x6b, 0x3e,
                0x61, 0x44, 0x98, 0xb8, 0xc2, 0xfc, 0x82, 0x82, 0xae, 0xcd, 0x46, 0xcf, 0xb1, 0x47,
                0xdc, 0xd0, 0x69, 0x0d, 0x19, 0xad, 0xe6, 0x6c, 0x70, 0xfe, 0x87, 0x92, 0x04, 0xb6,
                0x82, 0x2d, 0x97, 0x7e, 0x46, 0x80, 0x4c, 0xe5, 0x76, 0x72, 0xb4, 0xb8,
            ]
        );

        // RFC 5869 Appendix A.2 (80-byte salt > 64-byte SHA-256 HMAC block size)
        let ikm2: Vec<u8> = (0x00u8..=0x4f).collect();
        let salt2: Vec<u8> = (0x60u8..=0xaf).collect();
        let info2: Vec<u8> = (0xb0u8..=0xff).collect();
        let exp2 = HKDF_SHA256.extract_from_secret(Some(&salt2), &ikm2);
        let mut out2 = [0u8; 82];
        assert!(exp2.expand_slice(&[&info2], &mut out2).is_ok());
        assert_eq!(
            out2,
            [
                0xb1, 0x1e, 0x39, 0x8d, 0xc8, 0x03, 0x27, 0xa1, 0xc8, 0xe7, 0xf7, 0x8c, 0x59, 0x6a,
                0x49, 0x34, 0x4f, 0x01, 0x2e, 0xda, 0x2d, 0x4e, 0xfa, 0xd8, 0xa0, 0x50, 0xcc, 0x4c,
                0x19, 0xaf, 0xa9, 0x7c, 0x59, 0x04, 0x5a, 0x99, 0xca, 0xc7, 0x82, 0x72, 0x71, 0xcb,
                0x41, 0xc6, 0x5e, 0x59, 0x0e, 0x09, 0xda, 0x32, 0x75, 0x60, 0x0c, 0x2f, 0x09, 0xb8,
                0x36, 0x77, 0x93, 0xa9, 0xac, 0xa3, 0xdb, 0x71, 0xcc, 0x30, 0xc5, 0x81, 0x79, 0xec,
                0x3e, 0x87, 0xc1, 0x4c, 0x01, 0xd5, 0xc1, 0xf3, 0x43, 0x4f, 0x1d, 0x87,
            ]
        );

        let mut too_long = vec![0u8; 32 * 255 + 1];
        assert!(
            HKDF_SHA256
                .extract_from_zero_ikm(None)
                .expand_slice(&[], &mut too_long)
                .is_err()
        );
    }
}
