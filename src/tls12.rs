//! Opt-in safe Pure-Rust TLS 1.2 cipher suites (`ECDHE` + `AEAD` only).
//!
//! Enabled solely via Cargo feature `tls12` **and** explicit
//! [`crate::TlsPolicy::with_tls12_compatible`] under [`crate::TlsProfile::Compatible`].
//!
//! # Security Invariants
//! - Forward secrecy required: strictly `KeyExchangeAlgorithm::ECDHE` (`X25519`, `secp256r1`,
//!   `secp384r1`). Static RSA key exchange and FFDHE are forbidden.
//! - AEAD only: `AES-256-GCM`, `ChaCha20-Poly1305`, and `AES-128-GCM` (zero CBC, RC4, 3DES, or
//!   SHA-1 MAC suites).
//! - Signatures: `Ed25519`, `ECDSA P-256/P-384`, `RSA-PSS` (`SHA-256/384/512`), and
//!   `RSA-PKCS#1 v1.5` (`SHA-256/384/512`). SHA-1 signatures are forbidden.
//! - All static IVs, salts, and per-record nonces are wrapped in `SecretBytes` and zeroized on
//!   drop; all cipher builders fail closed without panicking.

use aes_gcm::aead::consts::{U12, U16};
use aes_gcm::aead::{AeadInOut, KeyInit};
use aes_gcm::{Aes128Gcm, Aes256Gcm};
use chacha20poly1305::ChaCha20Poly1305;
use quantaegis_core::SecretBytes;
use rustls::crypto::cipher::{
    AeadKey, InboundOpaqueMessage, InboundPlainMessage, Iv, KeyBlockShape, MessageDecrypter,
    MessageEncrypter, NONCE_LEN, OutboundOpaqueMessage, OutboundPlainMessage, PrefixedPayload,
    Tls12AeadAlgorithm, UnsupportedOperationError, make_tls12_aad,
};
use rustls::crypto::tls12::PrfUsingHmac;
use rustls::crypto::{CipherSuiteCommon, KeyExchangeAlgorithm};
use rustls::{
    CipherSuite, ConnectionTrafficSecrets, Error as RustlsError, SignatureScheme,
    SupportedCipherSuite, Tls12CipherSuite,
};

use crate::Error;
use crate::aead::derive_zeroizing_nonce;
use crate::hash::{SHA256, SHA384};
use crate::hkdf::{HMAC_SHA256, HMAC_SHA384};
use crate::policy::{CipherSuitePolicy, TlsPolicy};

const TAG_LEN: usize = 16;
const GCM_FIXED_IV_LEN: usize = 4;
const GCM_EXPLICIT_NONCE_LEN: usize = 8;
const GCM_OVERHEAD: usize = GCM_EXPLICIT_NONCE_LEN + TAG_LEN;
const MAX_TLS12_FRAGMENT_LEN: usize = 16_384;

static PRF_SHA256: PrfUsingHmac<'static> = PrfUsingHmac(HMAC_SHA256);
static PRF_SHA384: PrfUsingHmac<'static> = PrfUsingHmac(HMAC_SHA384);

static TLS12_ECDSA_SCHEMES: &[SignatureScheme] = &[
    SignatureScheme::ED25519,
    SignatureScheme::ECDSA_NISTP384_SHA384,
    SignatureScheme::ECDSA_NISTP256_SHA256,
];

static TLS12_RSA_SCHEMES: &[SignatureScheme] = &[
    SignatureScheme::RSA_PSS_SHA512,
    SignatureScheme::RSA_PSS_SHA384,
    SignatureScheme::RSA_PSS_SHA256,
    SignatureScheme::RSA_PKCS1_SHA512,
    SignatureScheme::RSA_PKCS1_SHA384,
    SignatureScheme::RSA_PKCS1_SHA256,
];

/// Safe TLS 1.2 `TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384` cipher suite.
pub static TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384: SupportedCipherSuite =
    SupportedCipherSuite::Tls12(&Tls12CipherSuite {
        common: CipherSuiteCommon {
            suite: CipherSuite::TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384,
            hash_provider: SHA384,
            confidentiality_limit: 1 << 24,
        },
        prf_provider: &PRF_SHA384,
        kx: KeyExchangeAlgorithm::ECDHE,
        sign: TLS12_ECDSA_SCHEMES,
        aead_alg: &Tls12Aes256Gcm,
    });

/// Safe TLS 1.2 `TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256` cipher suite.
pub static TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256: SupportedCipherSuite =
    SupportedCipherSuite::Tls12(&Tls12CipherSuite {
        common: CipherSuiteCommon {
            suite: CipherSuite::TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256,
            hash_provider: SHA256,
            confidentiality_limit: u64::MAX,
        },
        prf_provider: &PRF_SHA256,
        kx: KeyExchangeAlgorithm::ECDHE,
        sign: TLS12_ECDSA_SCHEMES,
        aead_alg: &Tls12ChaCha20Poly1305,
    });

/// Safe TLS 1.2 `TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256` cipher suite.
pub static TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256: SupportedCipherSuite =
    SupportedCipherSuite::Tls12(&Tls12CipherSuite {
        common: CipherSuiteCommon {
            suite: CipherSuite::TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
            hash_provider: SHA256,
            confidentiality_limit: 1 << 24,
        },
        prf_provider: &PRF_SHA256,
        kx: KeyExchangeAlgorithm::ECDHE,
        sign: TLS12_ECDSA_SCHEMES,
        aead_alg: &Tls12Aes128Gcm,
    });

/// Safe TLS 1.2 `TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384` cipher suite.
pub static TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384: SupportedCipherSuite =
    SupportedCipherSuite::Tls12(&Tls12CipherSuite {
        common: CipherSuiteCommon {
            suite: CipherSuite::TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384,
            hash_provider: SHA384,
            confidentiality_limit: 1 << 24,
        },
        prf_provider: &PRF_SHA384,
        kx: KeyExchangeAlgorithm::ECDHE,
        sign: TLS12_RSA_SCHEMES,
        aead_alg: &Tls12Aes256Gcm,
    });

/// Safe TLS 1.2 `TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256` cipher suite.
pub static TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256: SupportedCipherSuite =
    SupportedCipherSuite::Tls12(&Tls12CipherSuite {
        common: CipherSuiteCommon {
            suite: CipherSuite::TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256,
            hash_provider: SHA256,
            confidentiality_limit: u64::MAX,
        },
        prf_provider: &PRF_SHA256,
        kx: KeyExchangeAlgorithm::ECDHE,
        sign: TLS12_RSA_SCHEMES,
        aead_alg: &Tls12ChaCha20Poly1305,
    });

/// Safe TLS 1.2 `TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256` cipher suite.
pub static TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256: SupportedCipherSuite =
    SupportedCipherSuite::Tls12(&Tls12CipherSuite {
        common: CipherSuiteCommon {
            suite: CipherSuite::TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
            hash_provider: SHA256,
            confidentiality_limit: 1 << 24,
        },
        prf_provider: &PRF_SHA256,
        kx: KeyExchangeAlgorithm::ECDHE,
        sign: TLS12_RSA_SCHEMES,
        aead_alg: &Tls12Aes128Gcm,
    });

/// Returns the ordered list of safe TLS 1.2 `ECDHE` + `AEAD` cipher suites for `policy`.
///
/// Returns an empty list if `policy.tls12_compatible()` is `false`.
pub fn tls12_cipher_suites_for_policy(
    policy: &TlsPolicy,
) -> Result<Vec<SupportedCipherSuite>, Error> {
    policy.validate()?;
    if !policy.tls12_compatible() {
        return Ok(Vec::new());
    }

    let mut suites = vec![
        TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384,
        TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256,
        TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384,
        TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256,
    ];
    if matches!(policy.cipher_suites(), CipherSuitePolicy::AllowAes128Gcm) {
        suites.push(TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256);
        suites.push(TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256);
    }
    Ok(suites)
}

fn assemble_gcm_iv(write_iv: &[u8], explicit: &[u8]) -> Option<SecretBytes<NONCE_LEN>> {
    if write_iv.len() != GCM_FIXED_IV_LEN || explicit.len() != GCM_EXPLICIT_NONCE_LEN {
        return None;
    }
    let mut iv = SecretBytes::new([0u8; NONCE_LEN]);
    let dst = iv.expose_secret_mut();
    dst[..GCM_FIXED_IV_LEN].copy_from_slice(write_iv);
    dst[GCM_FIXED_IV_LEN..].copy_from_slice(explicit);
    Some(iv)
}

fn extract_gcm_iv(write_iv: &[u8], explicit: &[u8]) -> Result<Iv, UnsupportedOperationError> {
    let secret = assemble_gcm_iv(write_iv, explicit).ok_or(UnsupportedOperationError)?;
    let mut raw = [0u8; NONCE_LEN];
    raw.copy_from_slice(secret.expose_secret());
    Ok(Iv::new(raw))
}

#[derive(Debug)]
struct Tls12Aes256Gcm;

impl Tls12AeadAlgorithm for Tls12Aes256Gcm {
    fn encrypter(&self, key: AeadKey, iv: &[u8], extra: &[u8]) -> Box<dyn MessageEncrypter> {
        build_gcm_encrypter::<Aes256Gcm>(&key, iv, extra)
    }

    fn decrypter(&self, key: AeadKey, iv: &[u8]) -> Box<dyn MessageDecrypter> {
        build_gcm_decrypter::<Aes256Gcm>(&key, iv)
    }

    fn key_block_shape(&self) -> KeyBlockShape {
        KeyBlockShape {
            enc_key_len: 32,
            fixed_iv_len: GCM_FIXED_IV_LEN,
            explicit_nonce_len: GCM_EXPLICIT_NONCE_LEN,
        }
    }

    fn extract_keys(
        &self,
        key: AeadKey,
        iv: &[u8],
        explicit: &[u8],
    ) -> Result<ConnectionTrafficSecrets, UnsupportedOperationError> {
        Ok(ConnectionTrafficSecrets::Aes256Gcm {
            key,
            iv: extract_gcm_iv(iv, explicit)?,
        })
    }

    fn fips(&self) -> bool {
        false
    }
}

#[derive(Debug)]
struct Tls12Aes128Gcm;

impl Tls12AeadAlgorithm for Tls12Aes128Gcm {
    fn encrypter(&self, key: AeadKey, iv: &[u8], extra: &[u8]) -> Box<dyn MessageEncrypter> {
        build_gcm_encrypter::<Aes128Gcm>(&key, iv, extra)
    }

    fn decrypter(&self, key: AeadKey, iv: &[u8]) -> Box<dyn MessageDecrypter> {
        build_gcm_decrypter::<Aes128Gcm>(&key, iv)
    }

    fn key_block_shape(&self) -> KeyBlockShape {
        KeyBlockShape {
            enc_key_len: 16,
            fixed_iv_len: GCM_FIXED_IV_LEN,
            explicit_nonce_len: GCM_EXPLICIT_NONCE_LEN,
        }
    }

    fn extract_keys(
        &self,
        key: AeadKey,
        iv: &[u8],
        explicit: &[u8],
    ) -> Result<ConnectionTrafficSecrets, UnsupportedOperationError> {
        Ok(ConnectionTrafficSecrets::Aes128Gcm {
            key,
            iv: extract_gcm_iv(iv, explicit)?,
        })
    }

    fn fips(&self) -> bool {
        false
    }
}

#[derive(Debug)]
struct Tls12ChaCha20Poly1305;

impl Tls12AeadAlgorithm for Tls12ChaCha20Poly1305 {
    fn encrypter(&self, key: AeadKey, iv: &[u8], _extra: &[u8]) -> Box<dyn MessageEncrypter> {
        build_chacha_encrypter(&key, iv)
    }

    fn decrypter(&self, key: AeadKey, iv: &[u8]) -> Box<dyn MessageDecrypter> {
        build_chacha_decrypter(&key, iv)
    }

    fn key_block_shape(&self) -> KeyBlockShape {
        KeyBlockShape {
            enc_key_len: 32,
            fixed_iv_len: NONCE_LEN,
            explicit_nonce_len: 0,
        }
    }

    fn extract_keys(
        &self,
        key: AeadKey,
        iv: &[u8],
        _explicit: &[u8],
    ) -> Result<ConnectionTrafficSecrets, UnsupportedOperationError> {
        let raw: [u8; NONCE_LEN] = iv.try_into().map_err(|_| UnsupportedOperationError)?;
        Ok(ConnectionTrafficSecrets::Chacha20Poly1305 {
            key,
            iv: Iv::new(raw),
        })
    }

    fn fips(&self) -> bool {
        false
    }
}

fn build_gcm_encrypter<C>(key: &AeadKey, write_iv: &[u8], extra: &[u8]) -> Box<dyn MessageEncrypter>
where
    C: AeadInOut<NonceSize = U12, TagSize = U16> + KeyInit + Send + Sync + 'static,
{
    let (Ok(cipher), Some(iv)) = (
        C::new_from_slice(key.as_ref()),
        assemble_gcm_iv(write_iv, extra),
    ) else {
        return Box::new(InvalidTls12Cipher(GCM_OVERHEAD));
    };
    Box::new(Tls12GcmEncrypter { cipher, iv })
}

fn build_gcm_decrypter<C>(key: &AeadKey, dec_iv: &[u8]) -> Box<dyn MessageDecrypter>
where
    C: AeadInOut<NonceSize = U12, TagSize = U16> + KeyInit + Send + Sync + 'static,
{
    let Ok(cipher) = C::new_from_slice(key.as_ref()) else {
        return Box::new(InvalidTls12Cipher(GCM_OVERHEAD));
    };
    let Ok(salt_bytes): Result<[u8; GCM_FIXED_IV_LEN], _> = dec_iv.try_into() else {
        return Box::new(InvalidTls12Cipher(GCM_OVERHEAD));
    };
    Box::new(Tls12GcmDecrypter {
        cipher,
        dec_salt: SecretBytes::new(salt_bytes),
    })
}

fn build_chacha_encrypter(key: &AeadKey, iv: &[u8]) -> Box<dyn MessageEncrypter> {
    let Ok(cipher) = ChaCha20Poly1305::new_from_slice(key.as_ref()) else {
        return Box::new(InvalidTls12Cipher(TAG_LEN));
    };
    let Ok(iv_bytes): Result<[u8; NONCE_LEN], _> = iv.try_into() else {
        return Box::new(InvalidTls12Cipher(TAG_LEN));
    };
    Box::new(Tls12ChaChaCipher {
        cipher,
        iv: SecretBytes::new(iv_bytes),
    })
}

fn build_chacha_decrypter(key: &AeadKey, iv: &[u8]) -> Box<dyn MessageDecrypter> {
    let Ok(cipher) = ChaCha20Poly1305::new_from_slice(key.as_ref()) else {
        return Box::new(InvalidTls12Cipher(TAG_LEN));
    };
    let Ok(iv_bytes): Result<[u8; NONCE_LEN], _> = iv.try_into() else {
        return Box::new(InvalidTls12Cipher(TAG_LEN));
    };
    Box::new(Tls12ChaChaCipher {
        cipher,
        iv: SecretBytes::new(iv_bytes),
    })
}

struct Tls12GcmEncrypter<C> {
    cipher: C,
    iv: SecretBytes<NONCE_LEN>,
}

impl<C> MessageEncrypter for Tls12GcmEncrypter<C>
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

        let nonce = derive_zeroizing_nonce(&self.iv, None, seq);
        let aad = make_tls12_aad(seq, msg.typ, msg.version, msg.payload.len());

        payload.extend_from_slice(&nonce.expose_secret()[GCM_FIXED_IV_LEN..]);
        payload.extend_from_chunks(&msg.payload);

        let ciphertext_buf = payload
            .as_mut()
            .get_mut(GCM_EXPLICIT_NONCE_LEN..)
            .ok_or(RustlsError::EncryptError)?;
        let tag = self
            .cipher
            .encrypt_inout_detached(nonce.expose_secret().into(), &aad, ciphertext_buf.into())
            .map_err(|_| RustlsError::EncryptError)?;
        payload.extend_from_slice(tag.as_slice());

        Ok(OutboundOpaqueMessage::new(msg.typ, msg.version, payload))
    }

    fn encrypted_payload_len(&self, payload_len: usize) -> usize {
        payload_len + GCM_OVERHEAD
    }
}

struct Tls12GcmDecrypter<C> {
    cipher: C,
    dec_salt: SecretBytes<GCM_FIXED_IV_LEN>,
}

impl<C> MessageDecrypter for Tls12GcmDecrypter<C>
where
    C: AeadInOut<NonceSize = U12, TagSize = U16> + Send + Sync,
{
    fn decrypt<'a>(
        &mut self,
        mut msg: InboundOpaqueMessage<'a>,
        seq: u64,
    ) -> Result<InboundPlainMessage<'a>, RustlsError> {
        let payload = &mut msg.payload;
        if payload.len() < GCM_OVERHEAD {
            return Err(RustlsError::DecryptError);
        }

        let plain_len = payload.len() - GCM_OVERHEAD;
        if plain_len > MAX_TLS12_FRAGMENT_LEN {
            return Err(RustlsError::PeerSentOversizedRecord);
        }

        let mut nonce = SecretBytes::new([0u8; NONCE_LEN]);
        {
            let dst = nonce.expose_secret_mut();
            dst[..GCM_FIXED_IV_LEN].copy_from_slice(self.dec_salt.expose_secret());
            dst[GCM_FIXED_IV_LEN..].copy_from_slice(&payload[..GCM_EXPLICIT_NONCE_LEN]);
        }

        let aad = make_tls12_aad(seq, msg.typ, msg.version, plain_len);
        let tag_offset = GCM_EXPLICIT_NONCE_LEN + plain_len;
        let (head_and_ct, tag_slice) = payload.split_at_mut(tag_offset);
        let ciphertext = head_and_ct
            .get_mut(GCM_EXPLICIT_NONCE_LEN..)
            .ok_or(RustlsError::DecryptError)?;
        let tag = (&*tag_slice)
            .try_into()
            .map_err(|_| RustlsError::DecryptError)?;

        self.cipher
            .decrypt_inout_detached(nonce.expose_secret().into(), &aad, ciphertext.into(), tag)
            .map_err(|_| RustlsError::DecryptError)?;

        payload.copy_within(GCM_EXPLICIT_NONCE_LEN..tag_offset, 0);
        payload.truncate(plain_len);
        Ok(msg.into_plain_message())
    }
}

struct Tls12ChaChaCipher {
    cipher: ChaCha20Poly1305,
    iv: SecretBytes<NONCE_LEN>,
}

impl MessageEncrypter for Tls12ChaChaCipher {
    fn encrypt(
        &mut self,
        msg: OutboundPlainMessage<'_>,
        seq: u64,
    ) -> Result<OutboundOpaqueMessage, RustlsError> {
        let total_len = self.encrypted_payload_len(msg.payload.len());
        let mut payload = PrefixedPayload::with_capacity(total_len);
        payload.extend_from_chunks(&msg.payload);

        let nonce = derive_zeroizing_nonce(&self.iv, None, seq);
        let aad = make_tls12_aad(seq, msg.typ, msg.version, msg.payload.len());

        let tag = self
            .cipher
            .encrypt_inout_detached(nonce.expose_secret().into(), &aad, payload.as_mut().into())
            .map_err(|_| RustlsError::EncryptError)?;
        payload.extend_from_slice(tag.as_slice());

        Ok(OutboundOpaqueMessage::new(msg.typ, msg.version, payload))
    }

    fn encrypted_payload_len(&self, payload_len: usize) -> usize {
        payload_len + TAG_LEN
    }
}

impl MessageDecrypter for Tls12ChaChaCipher {
    fn decrypt<'a>(
        &mut self,
        mut msg: InboundOpaqueMessage<'a>,
        seq: u64,
    ) -> Result<InboundPlainMessage<'a>, RustlsError> {
        let payload = &mut msg.payload;
        if payload.len() < TAG_LEN {
            return Err(RustlsError::DecryptError);
        }

        let plain_len = payload.len() - TAG_LEN;
        if plain_len > MAX_TLS12_FRAGMENT_LEN {
            return Err(RustlsError::PeerSentOversizedRecord);
        }

        let nonce = derive_zeroizing_nonce(&self.iv, None, seq);
        let aad = make_tls12_aad(seq, msg.typ, msg.version, plain_len);

        let (ciphertext, tag_slice) = payload.split_at_mut(plain_len);
        let tag = (&*tag_slice)
            .try_into()
            .map_err(|_| RustlsError::DecryptError)?;

        self.cipher
            .decrypt_inout_detached(nonce.expose_secret().into(), &aad, ciphertext.into(), tag)
            .map_err(|_| RustlsError::DecryptError)?;

        payload.truncate(plain_len);
        Ok(msg.into_plain_message())
    }
}

struct InvalidTls12Cipher(usize);

impl MessageEncrypter for InvalidTls12Cipher {
    fn encrypt(
        &mut self,
        _msg: OutboundPlainMessage<'_>,
        _seq: u64,
    ) -> Result<OutboundOpaqueMessage, RustlsError> {
        Err(RustlsError::EncryptError)
    }

    fn encrypted_payload_len(&self, payload_len: usize) -> usize {
        payload_len + self.0
    }
}

impl MessageDecrypter for InvalidTls12Cipher {
    fn decrypt<'a>(
        &mut self,
        _msg: InboundOpaqueMessage<'a>,
        _seq: u64,
    ) -> Result<InboundPlainMessage<'a>, RustlsError> {
        Err(RustlsError::DecryptError)
    }
}
