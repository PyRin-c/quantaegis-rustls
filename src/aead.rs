//! Pure-Rust TLS 1.3 AEAD cipher suites (`AES-256-GCM`, `ChaCha20-Poly1305`, `AES-128-GCM`).
//!
//! Backed by `aes-gcm` (`0.11`, `zeroize` enabled) and `chacha20poly1305` (`0.11`, `zeroize`
//! enabled). Strictly follows RFC 8446 / RFC 9846 record framing and confidentiality limits,
//! and wires RFC 9001 QUIC packet/header protection via [`crate::quic`].

use aes_gcm::aead::consts::{U12, U16};
use aes_gcm::aead::{AeadInOut, KeyInit};
use aes_gcm::{Aes128Gcm, Aes256Gcm};
use chacha20poly1305::ChaCha20Poly1305;
use quantaegis_core::SecretBytes;
use rustls::crypto::CipherSuiteCommon;
use rustls::crypto::cipher::{
    AeadKey, InboundOpaqueMessage, InboundPlainMessage, Iv, MessageDecrypter, MessageEncrypter,
    NONCE_LEN, OutboundOpaqueMessage, OutboundPlainMessage, PrefixedPayload, Tls13AeadAlgorithm,
    UnsupportedOperationError, make_tls13_aad,
};
use rustls::{
    CipherSuite, ConnectionTrafficSecrets, ContentType, Error as RustlsError, ProtocolVersion,
    SupportedCipherSuite, Tls13CipherSuite,
};

use crate::Error;
use crate::hash::{SHA256, SHA384};
use crate::hkdf::{HKDF_SHA256, HKDF_SHA384};
use crate::policy::{CipherSuitePolicy, TlsPolicy};

const TAG_LEN: usize = 16;

/// TLS 1.3 `TLS_AES_256_GCM_SHA384` cipher suite (highest priority).
pub static TLS13_AES_256_GCM_SHA384: SupportedCipherSuite =
    SupportedCipherSuite::Tls13(&Tls13CipherSuite {
        common: CipherSuiteCommon {
            suite: CipherSuite::TLS13_AES_256_GCM_SHA384,
            hash_provider: SHA384,
            // RFC 8446 / draft-irtf-cfrg-aead-limits
            confidentiality_limit: 1 << 24,
        },
        hkdf_provider: HKDF_SHA384,
        aead_alg: &Aes256GcmAead,
        quic: Some(crate::quic::QUIC_AES_256_GCM),
    });

/// TLS 1.3 `TLS_CHACHA20_POLY1305_SHA256` cipher suite.
pub static TLS13_CHACHA20_POLY1305_SHA256: SupportedCipherSuite =
    SupportedCipherSuite::Tls13(&Tls13CipherSuite {
        common: CipherSuiteCommon {
            suite: CipherSuite::TLS13_CHACHA20_POLY1305_SHA256,
            hash_provider: SHA256,
            // draft-irtf-cfrg-aead-limits Section 5.2.1
            confidentiality_limit: u64::MAX,
        },
        hkdf_provider: HKDF_SHA256,
        aead_alg: &ChaCha20Poly1305Aead,
        quic: Some(crate::quic::QUIC_CHACHA20_POLY1305),
    });

/// Internal `Tls13CipherSuite` descriptor for `TLS_AES_128_GCM_SHA256` (shared with
/// [`crate::quic::QUIC_INITIAL_SUITE`]).
pub(crate) static TLS13_AES_128_GCM_SHA256_INNER: &Tls13CipherSuite = &Tls13CipherSuite {
    common: CipherSuiteCommon {
        suite: CipherSuite::TLS13_AES_128_GCM_SHA256,
        hash_provider: SHA256,
        confidentiality_limit: 1 << 24,
    },
    hkdf_provider: HKDF_SHA256,
    aead_alg: &Aes128GcmAead,
    quic: Some(crate::quic::QUIC_AES_128_GCM),
};

/// TLS 1.3 `TLS_AES_128_GCM_SHA256` cipher suite (compatibility profile and RFC 9001 §5.2 QUIC
/// Initial packet protection).
pub static TLS13_AES_128_GCM_SHA256: SupportedCipherSuite =
    SupportedCipherSuite::Tls13(TLS13_AES_128_GCM_SHA256_INNER);

/// Returns the ordered list of TLS 1.3 cipher suites permitted by `policy`.
///
/// Under [`CipherSuitePolicy::Require256Bit`], `TLS_AES_128_GCM_SHA256` is excluded completely.
/// For QUIC connections, use [`TlsPolicy::for_quic`] (which sets
/// [`CipherSuitePolicy::Prefer256BitWithQuicInitialAes128`]) so RFC 9001 §5.2 Initial packet
/// protection is available while 256-bit suites remain highest priority.
pub fn cipher_suites_for_policy(policy: &TlsPolicy) -> Result<Vec<SupportedCipherSuite>, Error> {
    policy.validate()?;

    #[cfg_attr(not(feature = "tls12"), expect(unused_mut))]
    let mut suites = match policy.cipher_suites() {
        CipherSuitePolicy::AllowAes128Gcm
        | CipherSuitePolicy::Prefer256BitWithQuicInitialAes128 => vec![
            TLS13_AES_256_GCM_SHA384,
            TLS13_CHACHA20_POLY1305_SHA256,
            TLS13_AES_128_GCM_SHA256,
        ],
        CipherSuitePolicy::Require256Bit => {
            vec![TLS13_AES_256_GCM_SHA384, TLS13_CHACHA20_POLY1305_SHA256]
        }
    };

    #[cfg(feature = "tls12")]
    if policy.tls12_compatible() {
        suites.extend(crate::tls12::tls12_cipher_suites_for_policy(policy)?);
    }

    Ok(suites)
}

#[derive(Debug)]
struct Aes256GcmAead;

impl Tls13AeadAlgorithm for Aes256GcmAead {
    fn encrypter(&self, key: AeadKey, iv: Iv) -> Box<dyn MessageEncrypter> {
        build_encrypter::<Aes256Gcm>(&key, &iv)
    }

    fn decrypter(&self, key: AeadKey, iv: Iv) -> Box<dyn MessageDecrypter> {
        build_decrypter::<Aes256Gcm>(&key, &iv)
    }

    fn key_len(&self) -> usize {
        32
    }

    fn extract_keys(
        &self,
        key: AeadKey,
        iv: Iv,
    ) -> Result<ConnectionTrafficSecrets, UnsupportedOperationError> {
        Ok(ConnectionTrafficSecrets::Aes256Gcm { key, iv })
    }

    fn fips(&self) -> bool {
        false
    }
}

#[derive(Debug)]
struct ChaCha20Poly1305Aead;

impl Tls13AeadAlgorithm for ChaCha20Poly1305Aead {
    fn encrypter(&self, key: AeadKey, iv: Iv) -> Box<dyn MessageEncrypter> {
        build_encrypter::<ChaCha20Poly1305>(&key, &iv)
    }

    fn decrypter(&self, key: AeadKey, iv: Iv) -> Box<dyn MessageDecrypter> {
        build_decrypter::<ChaCha20Poly1305>(&key, &iv)
    }

    fn key_len(&self) -> usize {
        32
    }

    fn extract_keys(
        &self,
        key: AeadKey,
        iv: Iv,
    ) -> Result<ConnectionTrafficSecrets, UnsupportedOperationError> {
        Ok(ConnectionTrafficSecrets::Chacha20Poly1305 { key, iv })
    }

    fn fips(&self) -> bool {
        false
    }
}

#[derive(Debug)]
struct Aes128GcmAead;

impl Tls13AeadAlgorithm for Aes128GcmAead {
    fn encrypter(&self, key: AeadKey, iv: Iv) -> Box<dyn MessageEncrypter> {
        build_encrypter::<Aes128Gcm>(&key, &iv)
    }

    fn decrypter(&self, key: AeadKey, iv: Iv) -> Box<dyn MessageDecrypter> {
        build_decrypter::<Aes128Gcm>(&key, &iv)
    }

    fn key_len(&self) -> usize {
        16
    }

    fn extract_keys(
        &self,
        key: AeadKey,
        iv: Iv,
    ) -> Result<ConnectionTrafficSecrets, UnsupportedOperationError> {
        Ok(ConnectionTrafficSecrets::Aes128Gcm { key, iv })
    }

    fn fips(&self) -> bool {
        false
    }
}

/// Copies a 12-byte static IV directly into a zeroizing [`SecretBytes`] without leaving an
/// intermediate unzeroized stack array behind.
#[inline]
pub(crate) fn zeroizing_iv(iv: &Iv) -> SecretBytes<NONCE_LEN> {
    let mut secret = SecretBytes::new([0u8; NONCE_LEN]);
    secret.expose_secret_mut().copy_from_slice(iv.as_ref());
    secret
}

/// Derives a TLS 1.3 or QUIC (single-path or multipath) 12-byte per-record/packet nonce directly
/// inside a zeroizing [`SecretBytes`] without materializing unzeroized `rustls::crypto::cipher::Iv`
/// or `Nonce` stack copies.
#[inline]
pub(crate) fn derive_zeroizing_nonce(
    iv: &SecretBytes<NONCE_LEN>,
    path_id: Option<u32>,
    seq_or_pn: u64,
) -> SecretBytes<NONCE_LEN> {
    let mut nonce = SecretBytes::new([0u8; NONCE_LEN]);
    let dst = nonce.expose_secret_mut();
    dst.copy_from_slice(iv.expose_secret());
    if let Some(pid) = path_id {
        for (d, b) in dst[..4].iter_mut().zip(pid.to_be_bytes()) {
            *d ^= b;
        }
    }
    for (d, b) in dst[4..].iter_mut().zip(seq_or_pn.to_be_bytes()) {
        *d ^= b;
    }
    nonce
}

fn build_encrypter<C>(key: &AeadKey, iv: &Iv) -> Box<dyn MessageEncrypter>
where
    C: AeadInOut<NonceSize = U12, TagSize = U16> + KeyInit + Send + Sync + 'static,
{
    match C::new_from_slice(key.as_ref()) {
        Ok(cipher) => Box::new(Tls13Cipher {
            cipher,
            iv: zeroizing_iv(iv),
        }),
        Err(_) => Box::new(InvalidCipher),
    }
}

fn build_decrypter<C>(key: &AeadKey, iv: &Iv) -> Box<dyn MessageDecrypter>
where
    C: AeadInOut<NonceSize = U12, TagSize = U16> + KeyInit + Send + Sync + 'static,
{
    match C::new_from_slice(key.as_ref()) {
        Ok(cipher) => Box::new(Tls13Cipher {
            cipher,
            iv: zeroizing_iv(iv),
        }),
        Err(_) => Box::new(InvalidCipher),
    }
}

struct Tls13Cipher<C> {
    cipher: C,
    iv: SecretBytes<NONCE_LEN>,
}

impl<C> MessageEncrypter for Tls13Cipher<C>
where
    C: AeadInOut<NonceSize = U12, TagSize = U16> + Send + Sync,
{
    fn encrypt(
        &mut self,
        msg: OutboundPlainMessage<'_>,
        seq: u64,
    ) -> Result<OutboundOpaqueMessage, RustlsError> {
        let total_len = self.encrypted_payload_len(msg.payload.len());
        let mut payload = PrefixedPayload::with_capacity(total_len);
        payload.extend_from_chunks(&msg.payload);
        payload.extend_from_slice(&msg.typ.to_array());

        let nonce = derive_zeroizing_nonce(&self.iv, None, seq);
        let aad = make_tls13_aad(total_len);

        let tag = self
            .cipher
            .encrypt_inout_detached(nonce.expose_secret().into(), &aad, payload.as_mut().into())
            .map_err(|_| RustlsError::EncryptError)?;
        payload.extend_from_slice(tag.as_slice());

        Ok(OutboundOpaqueMessage::new(
            ContentType::ApplicationData,
            // RFC 8446 Section 5.1: legacy_record_version is 0x0303 (TLS 1.2).
            ProtocolVersion::TLSv1_2,
            payload,
        ))
    }

    fn encrypted_payload_len(&self, payload_len: usize) -> usize {
        payload_len + 1 + TAG_LEN
    }
}

impl<C> MessageDecrypter for Tls13Cipher<C>
where
    C: AeadInOut<NonceSize = U12, TagSize = U16> + Send + Sync,
{
    fn decrypt<'a>(
        &mut self,
        mut msg: InboundOpaqueMessage<'a>,
        seq: u64,
    ) -> Result<InboundPlainMessage<'a>, RustlsError> {
        let payload = &mut msg.payload;
        if payload.len() < TAG_LEN {
            return Err(RustlsError::DecryptError);
        }

        let aad = make_tls13_aad(payload.len());
        let nonce = derive_zeroizing_nonce(&self.iv, None, seq);

        let plain_len = payload.len() - TAG_LEN;
        let (ciphertext, tag_slice) = payload.split_at_mut(plain_len);
        let tag = (&*tag_slice)
            .try_into()
            .map_err(|_| RustlsError::DecryptError)?;

        self.cipher
            .decrypt_inout_detached(nonce.expose_secret().into(), &aad, ciphertext.into(), tag)
            .map_err(|_| RustlsError::DecryptError)?;

        payload.truncate(plain_len);
        msg.into_tls13_unpadded_message()
    }
}

/// Fail-closed cipher returned only if an invalid key length is passed to `encrypter`/`decrypter`.
struct InvalidCipher;

impl MessageEncrypter for InvalidCipher {
    fn encrypt(
        &mut self,
        _msg: OutboundPlainMessage<'_>,
        _seq: u64,
    ) -> Result<OutboundOpaqueMessage, RustlsError> {
        Err(RustlsError::EncryptError)
    }

    fn encrypted_payload_len(&self, payload_len: usize) -> usize {
        payload_len + 1 + TAG_LEN
    }
}

impl MessageDecrypter for InvalidCipher {
    fn decrypt<'a>(
        &mut self,
        _msg: InboundOpaqueMessage<'a>,
        _seq: u64,
    ) -> Result<InboundPlainMessage<'a>, RustlsError> {
        Err(RustlsError::DecryptError)
    }
}
