//! Key material shared by the QUIC unit tests and RFC integration tests.

use quantaegis_core::SecretBytes;
use rustls::crypto::cipher::{AeadKey, Iv, NONCE_LEN};
use rustls::crypto::tls13::{Hkdf, OkmBlock, expand};
use zeroize::Zeroizing;

/// Compare derived bytes without formatting either value on failure.
#[track_caller]
pub(crate) fn assert_matches<const N: usize>(actual: &SecretBytes<N>, expected: [u8; N]) {
    assert!(actual.ct_eq(&SecretBytes::new(expected)).into_bool());
}

/// Expand a public test vector with the exact TLS 1.3 output length and empty context.
pub(crate) fn expand_label<const N: usize>(
    hkdf: &dyn Hkdf,
    secret: &[u8],
    label: &[u8],
) -> SecretBytes<N> {
    let expander = hkdf.expander_for_okm(&OkmBlock::new(secret));
    let len = u16::try_from(N)
        .expect("HKDF length fits u16")
        .to_be_bytes();
    let label_len = u8::try_from(6 + label.len()).expect("TLS label length fits u8");
    let info: &[&[u8]] = &[&len, &[label_len], b"tls13 ", label, &[0]];
    SecretBytes::new(expand::<_, N>(expander.as_ref(), info))
}

pub(crate) fn random_key() -> AeadKey {
    let mut bytes = Zeroizing::<[u8; 32]>::default();
    getrandom::fill(bytes.as_mut()).expect("OS randomness for QUIC test key");
    AeadKey::from(*bytes)
}

pub(crate) fn random_iv() -> Iv {
    let mut bytes = Zeroizing::<[u8; NONCE_LEN]>::default();
    getrandom::fill(bytes.as_mut()).expect("OS randomness for QUIC test IV");
    Iv::from(*bytes)
}
