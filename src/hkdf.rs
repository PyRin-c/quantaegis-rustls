//! Direct Pure-Rust TLS 1.3 HKDF (`SHA-256` / `SHA-384`) with zeroizing PRK storage.
//!
//! Implemented directly over `hkdf::SimpleHkdf` + `hmac::SimpleHmac` (with `hmac/zeroize`
//! enabled) rather than `rustls::crypto::tls13::HkdfUsingHmac`, avoiding upstream `HkdfUsingHmac`'s
//! unzeroized heap `Vec<u8>` intermediate PRK allocation.

use hkdf::SimpleHkdf;
use hmac::{KeyInit, Mac, SimpleHmac};
use rustls::crypto::hmac::Tag;
use rustls::crypto::tls13::{Hkdf, HkdfExpander, OkmBlock, OutputLengthError};
use sha2::{Sha256, Sha384};
use zeroize::Zeroize;

/// Pure-Rust TLS 1.3 HKDF-SHA-256 provider.
pub static HKDF_SHA256: &dyn Hkdf = &HkdfSha256;

/// Pure-Rust TLS 1.3 HKDF-SHA-384 provider.
pub static HKDF_SHA384: &dyn Hkdf = &HkdfSha384;

macro_rules! define_tls13_hkdf {
    (
        provider_struct: $provider_struct:ident,
        expander_struct: $expander_struct:ident,
        digest_type: $digest_type:ty,
        hash_len: $hash_len:expr,
    ) => {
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
                let (mut prk, expander) = SimpleHkdf::<$digest_type>::extract(salt, secret);
                prk.as_mut_slice().zeroize();
                Box::new($expander_struct(expander))
            }

            fn expander_for_okm(&self, okm: &OkmBlock) -> Box<dyn HkdfExpander> {
                if let Ok(expander) = SimpleHkdf::<$digest_type>::from_prk(okm.as_ref()) {
                    Box::new($expander_struct(expander))
                } else {
                    // OkmBlock produced by this provider always has exact length $hash_len;
                    // fail-closed fallback avoids panicking if an external caller passes a short
                    // OkmBlock directly.
                    Box::new(InvalidHkdfExpander($hash_len))
                }
            }

            fn hmac_sign(&self, key: &OkmBlock, message: &[u8]) -> Tag {
                let Ok(mut mac) = SimpleHmac::<$digest_type>::new_from_slice(key.as_ref()) else {
                    return Tag::new(&[0u8; $hash_len]);
                };
                mac.update(message);
                let mut out = mac.finalize().into_bytes();
                let tag = Tag::new(out.as_slice());
                out.as_mut_slice().zeroize();
                tag
            }

            fn fips(&self) -> bool {
                false
            }
        }

        struct $expander_struct(SimpleHkdf<$digest_type>);

        impl HkdfExpander for $expander_struct {
            fn expand_slice(
                &self,
                info: &[&[u8]],
                output: &mut [u8],
            ) -> Result<(), OutputLengthError> {
                self.0
                    .expand_multi_info(info, output)
                    .map_err(|_| OutputLengthError)
            }

            fn expand_block(&self, info: &[&[u8]]) -> OkmBlock {
                let mut buf = [0u8; $hash_len];
                let _ = self.0.expand_multi_info(info, &mut buf);
                let block = OkmBlock::new(&buf);
                buf.zeroize();
                block
            }

            fn hash_len(&self) -> usize {
                $hash_len
            }
        }
    };
}

/// Fail-closed expander returned only if an externally constructed `OkmBlock` is shorter than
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
    digest_type: Sha256,
    hash_len: 32,
}

define_tls13_hkdf! {
    provider_struct: HkdfSha384,
    expander_struct: HkdfSha384Expander,
    digest_type: Sha384,
    hash_len: 48,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rfc5869_test_case_1_sha256() {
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
    }

    #[test]
    fn sha384_none_salt_and_output_length_limit() {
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

        let mut too_long = vec![0u8; 32 * 255 + 1];
        assert!(
            HKDF_SHA256
                .extract_from_zero_ikm(None)
                .expand_slice(&[], &mut too_long)
                .is_err()
        );
    }
}
