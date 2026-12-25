//! Pure-Rust QUIC packet protection and header protection (RFC 9001, RFC 9369 QUIC v2,
//! and multipath QUIC nonces) for `rustls::quic`.
//!
//! # Security Invariants
//! - All packet keys, static 12-byte IVs, header-protection keys, and transient keystream mask
//!   blocks are zeroized on drop (`aes/zeroize`, `chacha20/zeroize`, `SecretBytes`).
//! - Header protection validates `sample.len() == 16`, `(1..=4).contains(&packet_number.len())`,
//!   and `packet_number.len() >= pn_len` atomically before mutating `first` or `packet_number`.
//! - `ChaCha20` header protection uses `ChaChaCore::<R20, Ietf>` directly (`set_block_pos` +
//!   `write_keystream_block`), handling wire-controlled `counter == u32::MAX` (`sample[0..4] ==
//!   [0xFF; 4]`) without triggering `StreamCipherCoreWrapper`'s remaining-block overflow check.

use aes::cipher::{BlockCipherEncrypt, BlockSizeUser, KeyInit as BlockKeyInit, consts::U16};
use aes::{Aes128Enc, Aes256Enc};
use aes_gcm::aead::consts::{U12, U16 as AeadU16};
use aes_gcm::aead::{AeadInOut, KeyInit as AeadKeyInit};
use aes_gcm::{Aes128Gcm, Aes256Gcm};
use chacha20::cipher::{KeyIvInit, StreamCipherCore};
use chacha20::{ChaChaCore, R20, variants};
use chacha20poly1305::ChaCha20Poly1305;
use quantaegis_core::SecretBytes;
use rustls::Error as RustlsError;
use rustls::crypto::cipher::{AeadKey, Iv, NONCE_LEN};
use rustls::quic::{self, Algorithm, HeaderProtectionKey, PacketKey, Suite, Tag};
use zeroize::Zeroize;

use crate::aead::{TLS13_AES_128_GCM_SHA256_INNER, derive_zeroizing_nonce, zeroizing_iv};

const TAG_LEN: usize = 16;
const SAMPLE_LEN: usize = 16;
const HP_MASK_LEN: usize = 5;

/// QUIC packet/header protection algorithm for `TLS_AES_256_GCM_SHA384`.
pub static QUIC_AES_256_GCM: &dyn Algorithm = &QuicAes256Gcm;

/// QUIC packet/header protection algorithm for `TLS_CHACHA20_POLY1305_SHA256`.
pub static QUIC_CHACHA20_POLY1305: &dyn Algorithm = &QuicChaCha20Poly1305;

/// QUIC packet/header protection algorithm for `TLS_AES_128_GCM_SHA256` (also required by
/// RFC 9001 §5.2 for QUIC Initial packet protection).
pub static QUIC_AES_128_GCM: &dyn Algorithm = &QuicAes128Gcm;

/// RFC 9001 §5.2 QUIC Initial packet protection suite (`TLS_AES_128_GCM_SHA256`), exported for
/// direct [`rustls::quic::Keys::initial`] callers.
pub const QUIC_INITIAL_SUITE: Suite = Suite {
    suite: TLS13_AES_128_GCM_SHA256_INNER,
    quic: QUIC_AES_128_GCM,
};

#[derive(Debug)]
struct QuicAes256Gcm;

impl Algorithm for QuicAes256Gcm {
    fn packet_key(&self, key: AeadKey, iv: Iv) -> Box<dyn PacketKey> {
        // RFC 9001 Appendix B.1.1 & B.1.2
        build_packet_key::<Aes256Gcm>(&key, &iv, 1 << 23, 1 << 52)
    }

    fn header_protection_key(&self, key: AeadKey) -> Box<dyn HeaderProtectionKey> {
        build_aes_hp_key::<Aes256Enc>(&key)
    }

    fn aead_key_len(&self) -> usize {
        32
    }

    fn fips(&self) -> bool {
        false
    }
}

#[derive(Debug)]
struct QuicChaCha20Poly1305;

impl Algorithm for QuicChaCha20Poly1305 {
    fn packet_key(&self, key: AeadKey, iv: Iv) -> Box<dyn PacketKey> {
        // RFC 9001 Section 6.6
        build_packet_key::<ChaCha20Poly1305>(&key, &iv, u64::MAX, 1 << 36)
    }

    fn header_protection_key(&self, key: AeadKey) -> Box<dyn HeaderProtectionKey> {
        let key_bytes = key.as_ref();
        if key_bytes.len() != 32 {
            return Box::new(InvalidHeaderProtectionKey);
        }
        let mut secret = SecretBytes::new([0u8; 32]);
        secret.expose_secret_mut().copy_from_slice(key_bytes);
        Box::new(ChaCha20HeaderProtectionKey { key: secret })
    }

    fn aead_key_len(&self) -> usize {
        32
    }

    fn fips(&self) -> bool {
        false
    }
}

#[derive(Debug)]
struct QuicAes128Gcm;

impl Algorithm for QuicAes128Gcm {
    fn packet_key(&self, key: AeadKey, iv: Iv) -> Box<dyn PacketKey> {
        // RFC 9001 Appendix B.1.1 & B.1.2
        build_packet_key::<Aes128Gcm>(&key, &iv, 1 << 23, 1 << 52)
    }

    fn header_protection_key(&self, key: AeadKey) -> Box<dyn HeaderProtectionKey> {
        build_aes_hp_key::<Aes128Enc>(&key)
    }

    fn aead_key_len(&self) -> usize {
        16
    }

    fn fips(&self) -> bool {
        false
    }
}

fn build_packet_key<C>(
    key: &AeadKey,
    iv: &Iv,
    confidentiality_limit: u64,
    integrity_limit: u64,
) -> Box<dyn PacketKey>
where
    C: AeadInOut<NonceSize = U12, TagSize = AeadU16> + AeadKeyInit + Send + Sync + 'static,
{
    match C::new_from_slice(key.as_ref()) {
        Ok(cipher) => Box::new(QuicPacketKey {
            cipher,
            iv: zeroizing_iv(iv),
            confidentiality_limit,
            integrity_limit,
        }),
        Err(_) => Box::new(InvalidPacketKey),
    }
}

fn build_aes_hp_key<C>(key: &AeadKey) -> Box<dyn HeaderProtectionKey>
where
    C: BlockCipherEncrypt + BlockSizeUser<BlockSize = U16> + BlockKeyInit + Send + Sync + 'static,
{
    match C::new_from_slice(key.as_ref()) {
        Ok(cipher) => Box::new(AesHeaderProtectionKey { cipher }),
        Err(_) => Box::new(InvalidHeaderProtectionKey),
    }
}

struct QuicPacketKey<C> {
    cipher: C,
    iv: SecretBytes<NONCE_LEN>,
    confidentiality_limit: u64,
    integrity_limit: u64,
}

impl<C> QuicPacketKey<C>
where
    C: AeadInOut<NonceSize = U12, TagSize = AeadU16> + Send + Sync,
{
    fn encrypt_with_nonce(
        &self,
        nonce: &SecretBytes<NONCE_LEN>,
        header: &[u8],
        payload: &mut [u8],
    ) -> Result<Tag, RustlsError> {
        let tag = self
            .cipher
            .encrypt_inout_detached(nonce.expose_secret().into(), header, payload.into())
            .map_err(|_| RustlsError::EncryptError)?;
        // `C::TagSize = U16` guarantees `tag.as_slice().len() == 16` at compile time.
        Ok(Tag::from(tag.as_slice()))
    }

    fn decrypt_with_nonce<'a>(
        &self,
        nonce: &SecretBytes<NONCE_LEN>,
        header: &[u8],
        payload: &'a mut [u8],
    ) -> Result<&'a [u8], RustlsError> {
        if payload.len() < TAG_LEN {
            return Err(RustlsError::DecryptError);
        }
        let plain_len = payload.len() - TAG_LEN;
        let (ciphertext, tag_slice) = payload.split_at_mut(plain_len);
        let tag = (&*tag_slice)
            .try_into()
            .map_err(|_| RustlsError::DecryptError)?;
        self.cipher
            .decrypt_inout_detached(nonce.expose_secret().into(), header, ciphertext.into(), tag)
            .map_err(|_| RustlsError::DecryptError)?;
        Ok(&payload[..plain_len])
    }
}

impl<C> PacketKey for QuicPacketKey<C>
where
    C: AeadInOut<NonceSize = U12, TagSize = AeadU16> + Send + Sync,
{
    fn encrypt_in_place(
        &self,
        packet_number: u64,
        header: &[u8],
        payload: &mut [u8],
    ) -> Result<Tag, RustlsError> {
        let nonce = derive_zeroizing_nonce(&self.iv, None, packet_number);
        self.encrypt_with_nonce(&nonce, header, payload)
    }

    fn encrypt_in_place_for_path(
        &self,
        path_id: u32,
        packet_number: u64,
        header: &[u8],
        payload: &mut [u8],
    ) -> Result<Tag, RustlsError> {
        let nonce = derive_zeroizing_nonce(&self.iv, Some(path_id), packet_number);
        self.encrypt_with_nonce(&nonce, header, payload)
    }

    fn decrypt_in_place<'a>(
        &self,
        packet_number: u64,
        header: &[u8],
        payload: &'a mut [u8],
    ) -> Result<&'a [u8], RustlsError> {
        let nonce = derive_zeroizing_nonce(&self.iv, None, packet_number);
        self.decrypt_with_nonce(&nonce, header, payload)
    }

    fn decrypt_in_place_for_path<'a>(
        &self,
        path_id: u32,
        packet_number: u64,
        header: &[u8],
        payload: &'a mut [u8],
    ) -> Result<&'a [u8], RustlsError> {
        let nonce = derive_zeroizing_nonce(&self.iv, Some(path_id), packet_number);
        self.decrypt_with_nonce(&nonce, header, payload)
    }

    fn tag_len(&self) -> usize {
        TAG_LEN
    }

    fn confidentiality_limit(&self) -> u64 {
        self.confidentiality_limit
    }

    fn integrity_limit(&self) -> u64 {
        self.integrity_limit
    }
}

/// Applies RFC 9001 §5.4.1 QUIC header protection atomically.
///
/// All length checks (`packet_number.len()` and `pn_len`) succeed before `*first` or
/// `packet_number` is mutated.
fn apply_header_protection(
    mask: &SecretBytes<HP_MASK_LEN>,
    first: &mut u8,
    packet_number: &mut [u8],
    unmask: bool,
) -> Result<(), RustlsError> {
    const LONG_HEADER_FORM: u8 = 0x80;

    if packet_number.is_empty() || packet_number.len() > 4 {
        return Err(RustlsError::General(
            "invalid QUIC packet number buffer length".into(),
        ));
    }

    let first_mask = mask.expose_secret()[0];
    let pn_mask = &mask.expose_secret()[1..];

    let bits = if *first & LONG_HEADER_FORM == LONG_HEADER_FORM {
        0x0f // Long header: 4 bits protected
    } else {
        0x1f // Short header: 5 bits protected
    };

    let first_plain = if unmask {
        *first ^ (first_mask & bits)
    } else {
        *first
    };
    let pn_len = usize::from(first_plain & 0x03) + 1;
    if packet_number.len() < pn_len {
        return Err(RustlsError::General(
            "QUIC packet number buffer shorter than decoded packet number length".into(),
        ));
    }

    // Infallible mutation phase (all preconditions checked above).
    *first ^= first_mask & bits;
    for (dst, &m) in packet_number.iter_mut().zip(pn_mask.iter()).take(pn_len) {
        *dst ^= m;
    }

    Ok(())
}

struct AesHeaderProtectionKey<C> {
    cipher: C,
}

impl<C> AesHeaderProtectionKey<C>
where
    C: BlockCipherEncrypt + BlockSizeUser<BlockSize = U16> + Send + Sync,
{
    fn derive_mask(&self, sample: &[u8]) -> Result<SecretBytes<HP_MASK_LEN>, RustlsError> {
        let sample_arr: [u8; SAMPLE_LEN] = sample.try_into().map_err(|_| {
            RustlsError::General("QUIC header protection sample must be 16 bytes".into())
        })?;
        let mut block = sample_arr.into();
        self.cipher.encrypt_block(&mut block);
        let mut mask = SecretBytes::new([0u8; HP_MASK_LEN]);
        mask.expose_secret_mut()
            .copy_from_slice(&block.as_slice()[..HP_MASK_LEN]);
        block.as_mut_slice().zeroize();
        Ok(mask)
    }
}

impl<C> HeaderProtectionKey for AesHeaderProtectionKey<C>
where
    C: BlockCipherEncrypt + BlockSizeUser<BlockSize = U16> + Send + Sync,
{
    fn encrypt_in_place(
        &self,
        sample: &[u8],
        first: &mut u8,
        packet_number: &mut [u8],
    ) -> Result<(), RustlsError> {
        let mask = self.derive_mask(sample)?;
        apply_header_protection(&mask, first, packet_number, false)
    }

    fn decrypt_in_place(
        &self,
        sample: &[u8],
        first: &mut u8,
        packet_number: &mut [u8],
    ) -> Result<(), RustlsError> {
        let mask = self.derive_mask(sample)?;
        apply_header_protection(&mask, first, packet_number, true)
    }

    fn sample_len(&self) -> usize {
        SAMPLE_LEN
    }
}

struct ChaCha20HeaderProtectionKey {
    key: SecretBytes<32>,
}

impl ChaCha20HeaderProtectionKey {
    /// RFC 9001 §5.4.4 `ChaCha20` header protection mask derivation using `ChaChaCore` directly so
    /// wire-controlled `counter == u32::MAX` (`sample[0..4] == [0xFF; 4]`) succeeds cleanly.
    fn derive_mask(&self, sample: &[u8]) -> Result<SecretBytes<HP_MASK_LEN>, RustlsError> {
        let sample_arr: [u8; SAMPLE_LEN] = sample.try_into().map_err(|_| {
            RustlsError::General("QUIC header protection sample must be 16 bytes".into())
        })?;
        let counter =
            u32::from_le_bytes([sample_arr[0], sample_arr[1], sample_arr[2], sample_arr[3]]);
        let nonce_arr: [u8; 12] = [
            sample_arr[4],
            sample_arr[5],
            sample_arr[6],
            sample_arr[7],
            sample_arr[8],
            sample_arr[9],
            sample_arr[10],
            sample_arr[11],
            sample_arr[12],
            sample_arr[13],
            sample_arr[14],
            sample_arr[15],
        ];
        let mut core = ChaChaCore::<R20, variants::Ietf>::new(
            self.key.expose_secret().into(),
            (&nonce_arr).into(),
        );
        core.set_block_pos(counter);
        let mut block = [0u8; 64].into();
        core.write_keystream_block(&mut block);

        let mut mask = SecretBytes::new([0u8; HP_MASK_LEN]);
        mask.expose_secret_mut()
            .copy_from_slice(&block.as_slice()[..HP_MASK_LEN]);
        block.as_mut_slice().zeroize();
        Ok(mask)
    }
}

impl HeaderProtectionKey for ChaCha20HeaderProtectionKey {
    fn encrypt_in_place(
        &self,
        sample: &[u8],
        first: &mut u8,
        packet_number: &mut [u8],
    ) -> Result<(), RustlsError> {
        let mask = self.derive_mask(sample)?;
        apply_header_protection(&mask, first, packet_number, false)
    }

    fn decrypt_in_place(
        &self,
        sample: &[u8],
        first: &mut u8,
        packet_number: &mut [u8],
    ) -> Result<(), RustlsError> {
        let mask = self.derive_mask(sample)?;
        apply_header_protection(&mask, first, packet_number, true)
    }

    fn sample_len(&self) -> usize {
        SAMPLE_LEN
    }
}

/// Fail-closed packet key returned only if an invalid key length is passed to `packet_key`.
struct InvalidPacketKey;

impl PacketKey for InvalidPacketKey {
    fn encrypt_in_place(
        &self,
        _packet_number: u64,
        _header: &[u8],
        _payload: &mut [u8],
    ) -> Result<Tag, RustlsError> {
        Err(RustlsError::EncryptError)
    }

    fn encrypt_in_place_for_path(
        &self,
        _path_id: u32,
        _packet_number: u64,
        _header: &[u8],
        _payload: &mut [u8],
    ) -> Result<Tag, RustlsError> {
        Err(RustlsError::EncryptError)
    }

    fn decrypt_in_place<'a>(
        &self,
        _packet_number: u64,
        _header: &[u8],
        _payload: &'a mut [u8],
    ) -> Result<&'a [u8], RustlsError> {
        Err(RustlsError::DecryptError)
    }

    fn decrypt_in_place_for_path<'a>(
        &self,
        _path_id: u32,
        _packet_number: u64,
        _header: &[u8],
        _payload: &'a mut [u8],
    ) -> Result<&'a [u8], RustlsError> {
        Err(RustlsError::DecryptError)
    }

    fn tag_len(&self) -> usize {
        TAG_LEN
    }

    fn confidentiality_limit(&self) -> u64 {
        0
    }

    fn integrity_limit(&self) -> u64 {
        0
    }
}

/// Fail-closed header protection key returned only if an invalid key length is passed.
struct InvalidHeaderProtectionKey;

impl HeaderProtectionKey for InvalidHeaderProtectionKey {
    fn encrypt_in_place(
        &self,
        _sample: &[u8],
        _first: &mut u8,
        _packet_number: &mut [u8],
    ) -> Result<(), RustlsError> {
        Err(RustlsError::EncryptError)
    }

    fn decrypt_in_place(
        &self,
        _sample: &[u8],
        _first: &mut u8,
        _packet_number: &mut [u8],
    ) -> Result<(), RustlsError> {
        Err(RustlsError::DecryptError)
    }

    fn sample_len(&self) -> usize {
        SAMPLE_LEN
    }
}

/// Re-export of `rustls::quic::Keys` for convenient QUIC Initial key derivation with
/// [`QUIC_INITIAL_SUITE`].
pub type QuicKeys = quic::Keys;

#[cfg(test)]
#[allow(clippy::expect_used)]
mod tests {
    use rustls::crypto::cipher::Iv;
    use rustls::crypto::tls13::OkmBlock;
    use rustls::quic::PacketKey;

    use super::{AeadKeyInit, Aes128Gcm, QuicPacketKey};
    use crate::aead::TLS13_AES_128_GCM_SHA256_INNER;

    fn hkdf_expand_label(secret: &[u8], label: &[u8], out: &mut [u8]) {
        let okm = OkmBlock::new(secret);
        let expander = TLS13_AES_128_GCM_SHA256_INNER
            .hkdf_provider
            .expander_for_okm(&okm);
        let len_be = u16::try_from(out.len())
            .expect("label output fits u16")
            .to_be_bytes();
        let full_label_len = u8::try_from(6 + label.len()).expect("label len fits u8");
        let info: &[&[u8]] = &[&len_be, &[full_label_len], b"tls13 ", label, &[0]];
        expander.expand_slice(info, out).expect("hkdf expand label");
    }

    #[test]
    fn multipath_quic_picoquic_aes128_kat() {
        // Multipath QUIC reference vector from picoquic / rustls QUIC test suite.
        const MP_SECRET: &[u8; 32] = &[
            0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23,
            24, 35, 26, 27, 28, 29, 30, 31,
        ];
        const PAYLOAD: &[u8] = b"The quick brown fox jumps over the lazy dog";
        const HEADER: &[u8] = b"This is a test";
        const EXPECTED: &[u8] = &[
            123, 139, 232, 52, 136, 25, 201, 143, 250, 89, 87, 39, 37, 63, 0, 210, 220, 227, 186,
            140, 183, 251, 13, 203, 6, 116, 204, 100, 166, 64, 43, 185, 174, 85, 212, 163, 242,
            141, 24, 166, 62, 228, 187, 137, 248, 31, 152, 126, 240, 151, 79, 51, 253, 130, 43,
            114, 173, 234, 254,
        ];

        let mut key_bytes = [0u8; 16];
        let mut iv_bytes = [0u8; 12];
        hkdf_expand_label(MP_SECRET, b"quic key", &mut key_bytes);
        hkdf_expand_label(MP_SECRET, b"quic iv", &mut iv_bytes);

        let packet = QuicPacketKey {
            cipher: Aes128Gcm::new_from_slice(&key_bytes).expect("16-byte AES-128 key"),
            iv: super::zeroizing_iv(&Iv::from(iv_bytes)),
            confidentiality_limit: 1 << 23,
            integrity_limit: 1 << 52,
        };

        let mut buf = PAYLOAD.to_vec();
        let tag = packet
            .encrypt_in_place_for_path(2, 12345, HEADER, &mut buf)
            .expect("multipath encrypt");
        buf.extend_from_slice(tag.as_ref());
        assert_eq!(buf.as_slice(), EXPECTED);

        // Wrong path_id must fail decryption.
        let mut wrong_path = buf.clone();
        assert!(
            packet
                .decrypt_in_place_for_path(3, 12345, HEADER, &mut wrong_path)
                .is_err()
        );

        let dec = packet
            .decrypt_in_place_for_path(2, 12345, HEADER, &mut buf)
            .expect("multipath decrypt");
        assert_eq!(dec, PAYLOAD);
    }

    #[test]
    fn zeroizing_nonce_matches_rustls_nonce_bit_for_bit() {
        use rustls::crypto::cipher::Nonce;

        let raw_iv = [
            0x01, 0x23, 0x45, 0x67, 0x89, 0xAB, 0xCD, 0xEF, 0xFE, 0xDC, 0xBA, 0x98,
        ];
        let iv = Iv::from(raw_iv);
        let z_iv = super::zeroizing_iv(&iv);

        for pn in [0u64, 1, 654_360_564, u64::MAX] {
            let expected = Nonce::new(&iv, pn);
            let actual = super::derive_zeroizing_nonce(&z_iv, None, pn);
            assert_eq!(actual.expose_secret(), &expected.0);

            for path_id in [0u32, 1, 2, 0xDEAD_BEEF, u32::MAX] {
                let expected_mp = Nonce::for_path(path_id, &iv, pn);
                let actual_mp = super::derive_zeroizing_nonce(&z_iv, Some(path_id), pn);
                assert_eq!(actual_mp.expose_secret(), &expected_mp.0);
            }
        }
    }

    #[test]
    fn invalid_quic_keys_fail_closed_and_limits_match_rfc9001() {
        use rustls::crypto::cipher::AeadKey;
        use rustls::{Error as RustlsError, Side, quic::Version};

        // 32-byte AeadKey passed to AES-128-GCM must produce fail-closed Invalid* keys with 0 limits.
        let invalid_pk =
            super::QUIC_AES_128_GCM.packet_key(AeadKey::from([0xAA; 32]), Iv::from([0xBB; 12]));
        assert_eq!(invalid_pk.confidentiality_limit(), 0);
        assert_eq!(invalid_pk.integrity_limit(), 0);
        let mut buf = [0u8; 32];
        assert!(matches!(
            invalid_pk.encrypt_in_place(1, b"hdr", &mut buf),
            Err(RustlsError::EncryptError)
        ));
        assert!(matches!(
            invalid_pk.encrypt_in_place_for_path(2, 1, b"hdr", &mut buf),
            Err(RustlsError::EncryptError)
        ));
        assert!(matches!(
            invalid_pk.decrypt_in_place(1, b"hdr", &mut buf),
            Err(RustlsError::DecryptError)
        ));
        assert!(matches!(
            invalid_pk.decrypt_in_place_for_path(2, 1, b"hdr", &mut buf),
            Err(RustlsError::DecryptError)
        ));

        let invalid_hp = super::QUIC_AES_128_GCM.header_protection_key(AeadKey::from([0xCC; 32]));
        let mut first = 0x41u8;
        let mut pn = [0x01, 0x02];
        assert!(matches!(
            invalid_hp.encrypt_in_place(&[0u8; 16], &mut first, &mut pn),
            Err(RustlsError::EncryptError)
        ));
        assert!(matches!(
            invalid_hp.decrypt_in_place(&[0u8; 16], &mut first, &mut pn),
            Err(RustlsError::DecryptError)
        ));

        // Exact RFC 9001 Section 6.6 / Appendix B limits on valid packet keys.
        let aes128 = super::QUIC_INITIAL_SUITE
            .keys(b"limits-cid", Side::Client, Version::V1)
            .local
            .packet;
        assert_eq!(aes128.confidentiality_limit(), 1 << 23);
        assert_eq!(aes128.integrity_limit(), 1 << 52);

        let aes256 =
            super::QUIC_AES_256_GCM.packet_key(AeadKey::from([0x11; 32]), Iv::from([0x22; 12]));
        assert_eq!(aes256.confidentiality_limit(), 1 << 23);
        assert_eq!(aes256.integrity_limit(), 1 << 52);

        let chacha = super::QUIC_CHACHA20_POLY1305
            .packet_key(AeadKey::from([0x33; 32]), Iv::from([0x44; 12]));
        assert_eq!(chacha.confidentiality_limit(), u64::MAX);
        assert_eq!(chacha.integrity_limit(), 1 << 36);
    }
}
