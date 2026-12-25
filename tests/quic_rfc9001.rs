//! M4 QUIC tests: RFC 9001 (v1), RFC 9369 (v2), multipath QUIC KATs, `ChaCha20` `u32::MAX`
//! counter edge case, atomic header protection rejections, and multi-packet PQC QUIC handshakes.

#![allow(clippy::expect_used)]

use std::sync::Arc;

use quantaegis_ml_dsa::MlDsa65;
use quantaegis_rustls::aead::{
    TLS13_AES_128_GCM_SHA256, TLS13_AES_256_GCM_SHA384, TLS13_CHACHA20_POLY1305_SHA256,
};
use quantaegis_rustls::quic::{QUIC_AES_256_GCM, QUIC_CHACHA20_POLY1305};
use quantaegis_rustls::{
    OsSecureRandom, QUIC_INITIAL_SUITE, TlsPolicy, capabilities, client_config_with_roots,
    client_config_with_roots_and_client_auth, provider_with_policy, quic_client_config_with_roots,
    quic_client_config_with_roots_and_client_auth, quic_server_config_with_client_auth,
    quic_server_config_with_single_cert, server_config_with_client_auth,
    server_config_with_single_cert, verify_quic_connection_policy,
};
use rustls::crypto::cipher::{AeadKey, Iv};
use rustls::crypto::tls13::{Hkdf, OkmBlock};
use rustls::crypto::{CryptoProvider, SupportedKxGroup};
use rustls::quic::{
    ClientConnection as QuicClientConnection, Connection as QuicConnection, KeyChange, Keys,
    ServerConnection as QuicServerConnection, Space, Version,
};
use rustls::{
    CipherSuite, ClientConfig, Error as RustlsError, NamedGroup, PeerMisbehaved, RootCertStore,
    Side,
};
use rustls_pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName};

// ---------------------------------------------------------------------------
// 1. Official RFC 9001 (QUIC v1), RFC 9369 (QUIC v2), Key Update & Multipath KATs
// ---------------------------------------------------------------------------

fn hkdf_expand_label(hkdf: &dyn Hkdf, secret: &[u8], label: &[u8], out: &mut [u8]) {
    let okm = OkmBlock::new(secret);
    let expander = hkdf.expander_for_okm(&okm);
    let len_be = u16::try_from(out.len())
        .expect("HKDF output len fits u16")
        .to_be_bytes();
    let full_label_len = u8::try_from(6 + label.len()).expect("label len fits u8");
    let info: &[&[u8]] = &[&len_be, &[full_label_len], b"tls13 ", label, &[0]];
    expander.expand_slice(info, out).expect("hkdf expand label");
}

fn quic_labels(version: Version) -> (&'static [u8], &'static [u8], &'static [u8]) {
    match version {
        Version::V1 => (b"quic key", b"quic iv", b"quic hp"),
        Version::V2 => (b"quicv2 key", b"quicv2 iv", b"quicv2 hp"),
        _ => unreachable!("only QUIC v1/v2 tested"),
    }
}

fn run_chacha_short_packet_kat(version: Version, expected: &[u8]) {
    const PN: u64 = 654_360_564;
    const SECRET: &[u8] = &[
        0x9a, 0xc3, 0x12, 0xa7, 0xf8, 0x77, 0x46, 0x8e, 0xbe, 0x69, 0x42, 0x27, 0x48, 0xad, 0x00,
        0xa1, 0x54, 0x43, 0xf1, 0x82, 0x03, 0xa0, 0x7d, 0x60, 0x60, 0xf6, 0x88, 0xf3, 0x0f, 0x21,
        0x63, 0x2b,
    ];
    const PLAIN: &[u8] = &[0x42, 0x00, 0xbf, 0xf4, 0x01];

    let suite = TLS13_CHACHA20_POLY1305_SHA256
        .tls13()
        .expect("TLS 1.3 ChaCha20 suite");
    let (key_label, iv_label, hp_label) = quic_labels(version);
    let mut key_bytes = [0u8; 32];
    let mut iv_bytes = [0u8; 12];
    let mut hp_bytes = [0u8; 32];
    hkdf_expand_label(suite.hkdf_provider, SECRET, key_label, &mut key_bytes);
    hkdf_expand_label(suite.hkdf_provider, SECRET, iv_label, &mut iv_bytes);
    hkdf_expand_label(suite.hkdf_provider, SECRET, hp_label, &mut hp_bytes);

    let quic_alg = suite.quic.expect("quic enabled");
    let packet = quic_alg.packet_key(AeadKey::from(key_bytes), Iv::from(iv_bytes));
    let hpk = quic_alg.header_protection_key(AeadKey::from(hp_bytes));

    let mut buf = PLAIN.to_vec();
    let (header, payload) = buf.split_at_mut(4);
    let tag = packet
        .encrypt_in_place(PN, header, payload)
        .expect("encrypt_in_place");
    buf.extend_from_slice(tag.as_ref());

    let pn_offset = 1;
    let (header, sample_buf) = buf.split_at_mut(pn_offset + 4);
    let (first, rest) = header.split_at_mut(1);
    let sample = &sample_buf[..hpk.sample_len()];
    hpk.encrypt_in_place(sample, &mut first[0], rest)
        .expect("hp encrypt");
    assert_eq!(buf.as_slice(), expected);

    let (header, sample_buf) = buf.split_at_mut(pn_offset + 4);
    let (first, rest) = header.split_at_mut(1);
    let sample = &sample_buf[..hpk.sample_len()];
    hpk.decrypt_in_place(sample, &mut first[0], rest)
        .expect("hp decrypt");

    let (header, payload_tag) = buf.split_at_mut(4);
    let plain = packet
        .decrypt_in_place(PN, header, payload_tag)
        .expect("decrypt_in_place");
    assert_eq!(plain, &PLAIN[4..]);
}

#[test]
fn rfc9001_v1_and_rfc9369_v2_chacha20_short_header_kats() {
    // RFC 9001 Appendix A.5 (QUIC v1)
    run_chacha_short_packet_kat(
        Version::V1,
        &[
            0x4c, 0xfe, 0x41, 0x89, 0x65, 0x5e, 0x5c, 0xd5, 0x5c, 0x41, 0xf6, 0x90, 0x80, 0x57,
            0x5d, 0x79, 0x99, 0xc2, 0x5a, 0x5b, 0xfb,
        ],
    );
    // RFC 9369 (QUIC v2)
    run_chacha_short_packet_kat(
        Version::V2,
        &[
            0x55, 0x58, 0xb1, 0xc6, 0x0a, 0xe7, 0xb6, 0xb9, 0x32, 0xbc, 0x27, 0xd7, 0x86, 0xf4,
            0xbc, 0x2b, 0xb2, 0x0f, 0x21, 0x62, 0xba,
        ],
    );
}

#[test]
fn rfc9369_v2_aes128_initial_packet_kat() {
    let icid = [0x83, 0x94, 0xc8, 0xf0, 0x3e, 0x51, 0x57, 0x08];
    let server = Keys::initial(
        Version::V2,
        QUIC_INITIAL_SUITE.suite,
        QUIC_INITIAL_SUITE.quic,
        &icid,
        Side::Server,
    );
    let mut server_payload = [
        0x02, 0x00, 0x00, 0x00, 0x00, 0x06, 0x00, 0x40, 0x5a, 0x02, 0x00, 0x00, 0x56, 0x03, 0x03,
        0xee, 0xfc, 0xe7, 0xf7, 0xb3, 0x7b, 0xa1, 0xd1, 0x63, 0x2e, 0x96, 0x67, 0x78, 0x25, 0xdd,
        0xf7, 0x39, 0x88, 0xcf, 0xc7, 0x98, 0x25, 0xdf, 0x56, 0x6d, 0xc5, 0x43, 0x0b, 0x9a, 0x04,
        0x5a, 0x12, 0x00, 0x13, 0x01, 0x00, 0x00, 0x2e, 0x00, 0x33, 0x00, 0x24, 0x00, 0x1d, 0x00,
        0x20, 0x9d, 0x3c, 0x94, 0x0d, 0x89, 0x69, 0x0b, 0x84, 0xd0, 0x8a, 0x60, 0x99, 0x3c, 0x14,
        0x4e, 0xca, 0x68, 0x4d, 0x10, 0x81, 0x28, 0x7c, 0x83, 0x4d, 0x53, 0x11, 0xbc, 0xf3, 0x2b,
        0xb9, 0xda, 0x1a, 0x00, 0x2b, 0x00, 0x02, 0x03, 0x04,
    ];
    let mut server_header = [
        0xd1, 0x6b, 0x33, 0x43, 0xcf, 0x00, 0x08, 0xf0, 0x67, 0xa5, 0x50, 0x2a, 0x42, 0x62, 0xb5,
        0x00, 0x40, 0x75, 0x00, 0x01,
    ];
    let orig_payload = server_payload;
    let tag = server
        .local
        .packet
        .encrypt_in_place(1, &server_header, &mut server_payload)
        .expect("initial encrypt");
    let (first, rest) = server_header.split_at_mut(1);
    let rest_len = rest.len();
    server
        .local
        .header
        .encrypt_in_place(
            &server_payload[2..18],
            &mut first[0],
            &mut rest[rest_len - 2..],
        )
        .expect("initial hp encrypt");
    let mut server_packet = server_header.to_vec();
    server_packet.extend_from_slice(&server_payload);
    server_packet.extend_from_slice(tag.as_ref());

    let expected_server_packet = [
        0xdc, 0x6b, 0x33, 0x43, 0xcf, 0x00, 0x08, 0xf0, 0x67, 0xa5, 0x50, 0x2a, 0x42, 0x62, 0xb5,
        0x00, 0x40, 0x75, 0xd9, 0x2f, 0xaa, 0xf1, 0x6f, 0x05, 0xd8, 0xa4, 0x39, 0x8c, 0x47, 0x08,
        0x96, 0x98, 0xba, 0xee, 0xa2, 0x6b, 0x91, 0xeb, 0x76, 0x1d, 0x9b, 0x89, 0x23, 0x7b, 0xbf,
        0x87, 0x26, 0x30, 0x17, 0x91, 0x53, 0x58, 0x23, 0x00, 0x35, 0xf7, 0xfd, 0x39, 0x45, 0xd8,
        0x89, 0x65, 0xcf, 0x17, 0xf9, 0xaf, 0x6e, 0x16, 0x88, 0x6c, 0x61, 0xbf, 0xc7, 0x03, 0x10,
        0x6f, 0xba, 0xf3, 0xcb, 0x4c, 0xfa, 0x52, 0x38, 0x2d, 0xd1, 0x6a, 0x39, 0x3e, 0x42, 0x75,
        0x75, 0x07, 0x69, 0x80, 0x75, 0xb2, 0xc9, 0x84, 0xc7, 0x07, 0xf0, 0xa0, 0x81, 0x2d, 0x8c,
        0xd5, 0xa6, 0x88, 0x1e, 0xaf, 0x21, 0xce, 0xda, 0x98, 0xf4, 0xbd, 0x23, 0xf6, 0xfe, 0x1a,
        0x3e, 0x2c, 0x43, 0xed, 0xd9, 0xce, 0x7c, 0xa8, 0x4b, 0xed, 0x85, 0x21, 0xe2, 0xe1, 0x40,
    ];
    assert_eq!(server_packet.as_slice(), expected_server_packet.as_slice());

    // Client-side Long-Header unmasking using a realistic 4-byte wire slice (`packet[18..22]`)
    // where `pn_len == 2`: trailing ciphertext bytes `packet[20..22]` MUST remain untouched.
    let client = Keys::initial(
        Version::V2,
        QUIC_INITIAL_SUITE.suite,
        QUIC_INITIAL_SUITE.quic,
        &icid,
        Side::Client,
    );
    let orig_trailing_ct = [server_packet[20], server_packet[21]];
    let sample = server_packet[22..38].to_vec();
    let (first_slice, rest) = server_packet.split_at_mut(1);
    client
        .remote
        .header
        .decrypt_in_place(&sample, &mut first_slice[0], &mut rest[17..21])
        .expect("long-header hp decrypt with 4-byte wire pn slice");
    assert_eq!(first_slice[0], 0xd1);
    assert_eq!(&server_packet[18..20], &[0x00, 0x01]);
    assert_eq!(
        [server_packet[20], server_packet[21]],
        orig_trailing_ct,
        "bytes past pn_len must not be modified during unmasking"
    );
    let (hdr, ct_tag) = server_packet.split_at_mut(20);
    let dec = client
        .remote
        .packet
        .decrypt_in_place(1, hdr, ct_tag)
        .expect("long-header initial payload decrypt");
    assert_eq!(dec, orig_payload.as_slice());
}

#[test]
fn rfc9001_key_update_and_multipath_roundtrip() {
    // RFC 9001 key update HKDF-Expand-Label("quic ku") KAT.
    let client_secret = [
        0xb8, 0x76, 0x77, 0x08, 0xf8, 0x77, 0x23, 0x58, 0xa6, 0xea, 0x9f, 0xc4, 0x3e, 0x4a, 0xdd,
        0x2c, 0x96, 0x1b, 0x3f, 0x52, 0x87, 0xa6, 0xd1, 0x46, 0x7e, 0xe0, 0xae, 0xab, 0x33, 0x72,
        0x4d, 0xbf,
    ];
    let server_secret = [
        0x42, 0xdc, 0x97, 0x21, 0x40, 0xe0, 0xf2, 0xe3, 0x98, 0x45, 0xb7, 0x67, 0x61, 0x34, 0x39,
        0xdc, 0x67, 0x58, 0xca, 0x43, 0x25, 0x9b, 0x87, 0x85, 0x06, 0x82, 0x4e, 0xb1, 0xe4, 0x38,
        0xd8, 0x55,
    ];
    let mut next_client = [0u8; 32];
    let mut next_server = [0u8; 32];
    hkdf_expand_label(
        QUIC_INITIAL_SUITE.suite.hkdf_provider,
        &client_secret,
        b"quic ku",
        &mut next_client,
    );
    hkdf_expand_label(
        QUIC_INITIAL_SUITE.suite.hkdf_provider,
        &server_secret,
        b"quic ku",
        &mut next_server,
    );
    assert_eq!(
        next_client,
        [
            0x42, 0xca, 0xc8, 0xc9, 0x1c, 0xd5, 0xeb, 0x40, 0x68, 0x2e, 0x43, 0x2e, 0xdf, 0x2d,
            0x2b, 0xe9, 0xf4, 0x1a, 0x52, 0xca, 0x6b, 0x22, 0xd8, 0xe6, 0xcd, 0xb1, 0xe8, 0xac,
            0xa9, 0x06, 0x1f, 0xce,
        ]
    );
    assert_eq!(
        next_server,
        [
            0xeb, 0x7f, 0x5e, 0x2a, 0x12, 0x3f, 0x40, 0x7d, 0xb4, 0x99, 0xe3, 0x61, 0xca, 0xe5,
            0x90, 0xd4, 0xd9, 0x92, 0xe1, 0x4b, 0x7a, 0xce, 0x03, 0xc2, 0x44, 0xe0, 0x42, 0x21,
            0x15, 0xb6, 0xd3, 0x8a,
        ]
    );

    // Multipath QUIC path-id isolation check across AES-128-GCM, AES-256-GCM, and ChaCha20-Poly1305
    // (exact picoquic KAT is covered in src/quic.rs unit tests).
    let aes128_mp = QUIC_INITIAL_SUITE
        .keys(b"multipath-cid", Side::Client, Version::V1)
        .local
        .packet;
    let aes256_mp =
        QUIC_AES_256_GCM.packet_key(AeadKey::from([0x51u8; 32]), Iv::from([0x12u8; 12]));
    let chacha_mp =
        QUIC_CHACHA20_POLY1305.packet_key(AeadKey::from([0x62u8; 32]), Iv::from([0x34u8; 12]));

    for pk in [aes128_mp, aes256_mp, chacha_mp] {
        let mut buf = b"The quick brown fox jumps over the lazy dog".to_vec();
        let tag = pk
            .encrypt_in_place_for_path(2, 12345, b"This is a test", &mut buf)
            .expect("multipath encrypt");
        buf.extend_from_slice(tag.as_ref());

        let mut wrong_path = buf.clone();
        assert!(matches!(
            pk.decrypt_in_place_for_path(3, 12345, b"This is a test", &mut wrong_path),
            Err(RustlsError::DecryptError)
        ));
        let dec = pk
            .decrypt_in_place_for_path(2, 12345, b"This is a test", &mut buf)
            .expect("multipath decrypt");
        assert_eq!(dec, b"The quick brown fox jumps over the lazy dog");
    }
}

// ---------------------------------------------------------------------------
// 2. ChaCha20 u32::MAX counter edge case & Header/Packet negative tests
// ---------------------------------------------------------------------------

#[test]
fn chacha20_header_protection_handles_u32_max_counter_and_atomic_errors() {
    let key = AeadKey::from([0x42u8; 32]);
    let hpk = QUIC_CHACHA20_POLY1305.header_protection_key(key);

    // Wire-controlled sample[0..4] == [0xFF; 4] => counter == u32::MAX (Carbon M4 guardrail).
    let max_counter_sample = [
        0xFF, 0xFF, 0xFF, 0xFF, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0A, 0x0B,
        0x0C,
    ];
    let mut first = 0x43u8; // short header, 4-byte PN
    let mut pn = [0x11u8, 0x22, 0x33, 0x44];
    hpk.encrypt_in_place(&max_counter_sample, &mut first, &mut pn)
        .expect("u32::MAX ChaCha20 counter must succeed");
    assert_ne!((first, pn), (0x43, [0x11, 0x22, 0x33, 0x44]));
    hpk.decrypt_in_place(&max_counter_sample, &mut first, &mut pn)
        .expect("u32::MAX ChaCha20 decrypt must succeed");
    assert_eq!((first, pn), (0x43, [0x11, 0x22, 0x33, 0x44]));

    // Atomicity checks: invalid sample len, invalid pn buffer len, and pn.len() < pn_len
    // must return Err WITHOUT mutating `first` or `pn`.
    let aes128_initial_hp = QUIC_INITIAL_SUITE
        .keys(b"atomic-hp-cid", Side::Client, Version::V1)
        .local
        .header;
    for hp in [
        aes128_initial_hp,
        QUIC_AES_256_GCM.header_protection_key(AeadKey::from([0x22u8; 32])),
        QUIC_CHACHA20_POLY1305.header_protection_key(AeadKey::from([0x33u8; 32])),
    ] {
        for bad_sample_len in [0usize, 15, 17] {
            let mut f = 0x41u8;
            let mut p = [0xAAu8, 0xBB];
            assert!(
                hp.encrypt_in_place(&vec![0u8; bad_sample_len], &mut f, &mut p)
                    .is_err()
            );
            assert_eq!((f, p), (0x41, [0xAA, 0xBB]));
            assert!(
                hp.decrypt_in_place(&vec![0u8; bad_sample_len], &mut f, &mut p)
                    .is_err()
            );
            assert_eq!((f, p), (0x41, [0xAA, 0xBB]));
        }

        // first & 0x03 == 3 => pn_len = 4, but buffer only has 2 bytes -> atomic Err
        let mut f = 0x43u8;
        let mut short_pn = [0xAAu8, 0xBB];
        assert!(
            hp.encrypt_in_place(&[0x55u8; 16], &mut f, &mut short_pn)
                .is_err()
        );
        assert_eq!((f, short_pn), (0x43, [0xAA, 0xBB]));

        // Decrypt path: craft a protected header byte whose unmasked pn_len == 4, then pass
        // a 2-byte pn buffer -> MUST fail atomically without modifying `f` or `short_pn`.
        let mut protected_f = 0x43u8;
        let mut dummy_pn = [0u8; 4];
        hp.encrypt_in_place(&[0x55u8; 16], &mut protected_f, &mut dummy_pn)
            .expect("setup protected header");
        let saved_f = protected_f;
        let mut short_dec_pn = [0xCCu8, 0xDD];
        assert!(
            hp.decrypt_in_place(&[0x55u8; 16], &mut protected_f, &mut short_dec_pn)
                .is_err()
        );
        assert_eq!((protected_f, short_dec_pn), (saved_f, [0xCC, 0xDD]));

        // Empty or 5-byte pn buffer -> atomic Err on both encrypt and decrypt
        let mut f = 0x40u8;
        let mut empty_pn = [];
        assert!(
            hp.encrypt_in_place(&[0x55u8; 16], &mut f, &mut empty_pn)
                .is_err()
        );
        assert_eq!(f, 0x40);
        assert!(
            hp.decrypt_in_place(&[0x55u8; 16], &mut f, &mut empty_pn)
                .is_err()
        );
        assert_eq!(f, 0x40);
        let mut long_pn = [1u8, 2, 3, 4, 5];
        assert!(
            hp.encrypt_in_place(&[0x55u8; 16], &mut f, &mut long_pn)
                .is_err()
        );
        assert_eq!((f, long_pn), (0x40, [1, 2, 3, 4, 5]));
        assert!(
            hp.decrypt_in_place(&[0x55u8; 16], &mut f, &mut long_pn)
                .is_err()
        );
        assert_eq!((f, long_pn), (0x40, [1, 2, 3, 4, 5]));
    }
}

#[test]
fn quic_packet_decryption_rejects_short_and_tampered_packets() {
    let aes128_pk = QUIC_INITIAL_SUITE
        .keys(b"tamper-test-cid", Side::Client, Version::V1)
        .local
        .packet;
    let aes256_pk = TLS13_AES_256_GCM_SHA384
        .tls13()
        .expect("tls13")
        .quic
        .expect("quic")
        .packet_key(AeadKey::from([0x77u8; 32]), Iv::from([0x11u8; 12]));
    let chacha_pk = TLS13_CHACHA20_POLY1305_SHA256
        .tls13()
        .expect("tls13")
        .quic
        .expect("quic")
        .packet_key(AeadKey::from([0x88u8; 32]), Iv::from([0x22u8; 12]));

    for pk in [aes256_pk, chacha_pk, aes128_pk] {
        assert_eq!(pk.tag_len(), 16);

        // Payload shorter than 16-byte tag -> DecryptError
        let mut short = vec![0u8; 15];
        assert!(matches!(
            pk.decrypt_in_place(1, b"hdr", &mut short),
            Err(RustlsError::DecryptError)
        ));

        // Encrypt then tamper with ciphertext, tag, and header AAD
        let mut buf = b"secret-quic-frame".to_vec();
        let tag = pk.encrypt_in_place(42, b"hdr", &mut buf).expect("encrypt");
        buf.extend_from_slice(tag.as_ref());

        let mut bad_ct = buf.clone();
        bad_ct[0] ^= 0x01;
        assert!(matches!(
            pk.decrypt_in_place(42, b"hdr", &mut bad_ct),
            Err(RustlsError::DecryptError)
        ));

        let mut bad_tag = buf.clone();
        let last = bad_tag.len() - 1;
        bad_tag[last] ^= 0x80;
        assert!(matches!(
            pk.decrypt_in_place(42, b"hdr", &mut bad_tag),
            Err(RustlsError::DecryptError)
        ));

        let mut bad_aad = buf.clone();
        assert!(matches!(
            pk.decrypt_in_place(42, b"HDR", &mut bad_aad),
            Err(RustlsError::DecryptError)
        ));

        let mut good = buf;
        let plain = pk.decrypt_in_place(42, b"hdr", &mut good).expect("decrypt");
        assert_eq!(plain, b"secret-quic-frame");
    }
}

// ---------------------------------------------------------------------------
// 3. Full multi-packet PQC QUIC v1 & v2 handshakes (using read_hs_in_space)
// ---------------------------------------------------------------------------

const OID_ML_DSA_65: &[u8] = &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x12];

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

fn der_seq(parts: &[&[u8]]) -> Vec<u8> {
    let mut body = Vec::new();
    for p in parts {
        body.extend_from_slice(p);
    }
    der_tlv(0x30, &body)
}

fn der_bit_string(bytes: &[u8]) -> Vec<u8> {
    let mut body = Vec::with_capacity(bytes.len() + 1);
    body.push(0x00);
    body.extend_from_slice(bytes);
    der_tlv(0x03, &body)
}

#[allow(clippy::too_many_lines)]
fn build_mldsa65_test_pki() -> (
    RootCertStore,
    Vec<CertificateDer<'static>>,
    PrivateKeyDer<'static>,
) {
    let mut ca_seed = [0u8; 32];
    let mut leaf_seed = [0u8; 32];
    OsSecureRandom::fill_bytes(&mut ca_seed).expect("rng");
    OsSecureRandom::fill_bytes(&mut leaf_seed).expect("rng");
    let (ca_pub, ca_secret) = MlDsa65::from_seed(&ca_seed);
    let (leaf_pub, _leaf_secret) = MlDsa65::from_seed(&leaf_seed);

    let alg = der_seq(&[&der_tlv(0x06, OID_ML_DSA_65)]);
    let validity = der_seq(&[
        &der_tlv(0x17, b"250101000000Z"),
        &der_tlv(0x17, b"350101000000Z"),
    ]);
    let name = |cn: &str| {
        der_seq(&[&der_tlv(
            0x31,
            &der_seq(&[
                &der_tlv(0x06, &[0x55, 0x04, 0x03]),
                &der_tlv(0x0C, cn.as_bytes()),
            ]),
        )])
    };
    let ext = |oid: &[u8], crit: bool, val: &[u8]| {
        let o = der_tlv(0x06, oid);
        let v = der_tlv(0x04, val);
        if crit {
            der_seq(&[&o, &der_tlv(0x01, &[0xFF]), &v])
        } else {
            der_seq(&[&o, &v])
        }
    };

    let ca_exts = der_tlv(
        0xA3,
        &der_seq(&[
            &ext(
                &[0x55, 0x1D, 0x13],
                true,
                &der_seq(&[&der_tlv(0x01, &[0xFF])]),
            ),
            &ext(&[0x55, 0x1D, 0x0F], true, &der_tlv(0x03, &[0x01, 0x06])),
        ]),
    );
    let ca_tbs = der_seq(&[
        &der_tlv(0xA0, &der_tlv(0x02, &[0x02])),
        &der_tlv(0x02, &[1]),
        &alg,
        &name("QUIC ML-DSA-65 CA"),
        &validity,
        &name("QUIC ML-DSA-65 CA"),
        &der_seq(&[&alg, &der_bit_string(ca_pub.as_bytes())]),
        &ca_exts,
    ]);
    let mut rng = OsSecureRandom;
    let ca_sig = ca_secret.sign(&ca_tbs, &[], &mut rng).expect("ca sign");
    let ca_cert = CertificateDer::from(der_seq(&[
        &ca_tbs,
        &alg,
        &der_bit_string(ca_sig.as_bytes()),
    ]));

    let leaf_exts = der_tlv(
        0xA3,
        &der_seq(&[
            &ext(&[0x55, 0x1D, 0x13], true, &der_seq(&[])),
            &ext(&[0x55, 0x1D, 0x0F], true, &der_tlv(0x03, &[0x07, 0x80])),
            &ext(
                &[0x55, 0x1D, 0x25],
                false,
                &der_seq(&[&der_tlv(
                    0x06,
                    &[0x2B, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x01],
                )]),
            ),
            &ext(
                &[0x55, 0x1D, 0x11],
                false,
                &der_seq(&[&der_tlv(0x82, b"localhost")]),
            ),
        ]),
    );
    let leaf_tbs = der_seq(&[
        &der_tlv(0xA0, &der_tlv(0x02, &[0x02])),
        &der_tlv(0x02, &[2]),
        &alg,
        &name("QUIC ML-DSA-65 CA"),
        &validity,
        &name("localhost"),
        &der_seq(&[&alg, &der_bit_string(leaf_pub.as_bytes())]),
        &leaf_exts,
    ]);
    let leaf_sig = ca_secret.sign(&leaf_tbs, &[], &mut rng).expect("leaf sign");
    let leaf_cert = CertificateDer::from(der_seq(&[
        &leaf_tbs,
        &alg,
        &der_bit_string(leaf_sig.as_bytes()),
    ]));

    let pkcs8 = der_seq(&[
        &der_tlv(0x02, &[0x00]),
        &alg,
        &der_tlv(0x04, &der_tlv(0x80, &leaf_seed)),
    ]);

    let mut roots = RootCertStore::empty();
    roots.add(ca_cert).expect("add root");
    (
        roots,
        vec![leaf_cert],
        PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(pkcs8)),
    )
}

#[allow(clippy::too_many_lines)]
fn run_quic_handshake_and_1rtt(
    version: Version,
    quic_policy: &TlsPolicy,
    roots: RootCertStore,
    chain: Vec<CertificateDer<'static>>,
    key: PrivateKeyDer<'static>,
) {
    let client_cfg =
        Arc::new(quic_client_config_with_roots(quic_policy, roots).expect("quic client cfg"));
    let server_cfg = Arc::new(
        quic_server_config_with_single_cert(quic_policy, chain, key).expect("quic server cfg"),
    );
    // Verify non-deprecated quic_initial_suite() and check_quic() succeed.
    let _ = client_cfg.check_quic().expect("client check_quic");
    let _ = server_cfg
        .quic_initial_suite()
        .expect("server quic_initial_suite");

    let mut client = QuicClientConnection::new(
        client_cfg,
        version,
        ServerName::try_from("localhost").expect("dns"),
        b"client-transport-params".to_vec(),
    )
    .expect("quic client conn");
    let mut server =
        QuicServerConnection::new(server_cfg, version, b"server-transport-params".to_vec())
            .expect("quic server conn");

    let mut c_space = Space::Initial;
    let mut s_space = Space::Initial;
    let mut c_1rtt = None;
    let mut s_1rtt = None;

    for _ in 0..32 {
        let mut progressed = false;

        let mut c_buf = Vec::new();
        let c_kc = client.write_hs(&mut c_buf);
        if !c_buf.is_empty() {
            progressed = true;
            // Fragment PQC CRYPTO payloads across realistic 1,200-byte QUIC packets.
            for chunk in c_buf.chunks(1100) {
                server
                    .read_hs_in_space(chunk, c_space)
                    .expect("server read_hs_in_space");
            }
        }
        match c_kc {
            Some(KeyChange::Handshake { .. }) => {
                progressed = true;
                c_space = Space::Handshake;
            }
            Some(KeyChange::OneRtt { keys, next }) => {
                progressed = true;
                c_1rtt = Some((keys, next));
            }
            None => {}
        }

        let mut s_buf = Vec::new();
        let s_kc = server.write_hs(&mut s_buf);
        if !s_buf.is_empty() {
            progressed = true;
            for chunk in s_buf.chunks(1100) {
                client
                    .read_hs_in_space(chunk, s_space)
                    .expect("client read_hs_in_space");
            }
        }
        match s_kc {
            Some(KeyChange::Handshake { .. }) => {
                progressed = true;
                s_space = Space::Handshake;
            }
            Some(KeyChange::OneRtt { keys, next }) => {
                progressed = true;
                s_1rtt = Some((keys, next));
            }
            None => {}
        }

        if !client.is_handshaking() && !server.is_handshaking() && !progressed {
            break;
        }
    }

    assert!(!client.is_handshaking() && !server.is_handshaking());
    assert_eq!(
        client
            .negotiated_key_exchange_group()
            .map(SupportedKxGroup::name),
        Some(NamedGroup::X25519MLKEM768)
    );
    assert_eq!(
        client.negotiated_cipher_suite().map(|s| s.suite()),
        Some(CipherSuite::TLS13_AES_256_GCM_SHA384)
    );
    assert_eq!(
        client.quic_transport_parameters(),
        Some(&b"server-transport-params"[..])
    );
    assert_eq!(
        server.quic_transport_parameters(),
        Some(&b"client-transport-params"[..])
    );

    // Exchange a protected 1-RTT QUIC packet (packet AEAD + header protection) and verify key update.
    let (c_keys, mut c_next) = c_1rtt.expect("client 1-RTT keys");
    let (s_keys, mut s_next) = s_1rtt.expect("server 1-RTT keys");
    verify_1rtt_roundtrip(&c_keys, &s_keys);

    let c_upd = c_next.next_packet_keys();
    let s_upd = s_next.next_packet_keys();
    let mut upd_payload = b"post-key-update-frame".to_vec();
    let upd_tag = c_upd
        .local
        .encrypt_in_place(8, b"upd-hdr", &mut upd_payload)
        .expect("updated encrypt");
    upd_payload.extend_from_slice(upd_tag.as_ref());
    let dec = s_upd
        .remote
        .decrypt_in_place(8, b"upd-hdr", &mut upd_payload)
        .expect("updated decrypt");
    assert_eq!(dec, b"post-key-update-frame");
}

fn verify_1rtt_roundtrip(c_keys: &Keys, s_keys: &Keys) {
    let mut payload = b"pqc-quic-1rtt-hello".to_vec();
    let mut header = [0x41u8, 0x00, 0x07]; // short header, 2-byte PN = 7
    let tag = c_keys
        .local
        .packet
        .encrypt_in_place(7, &header, &mut payload)
        .expect("client 1rtt encrypt");
    payload.extend_from_slice(tag.as_ref());
    let (first, pn_slice) = header.split_at_mut(1);
    c_keys
        .local
        .header
        .encrypt_in_place(&payload[..16], &mut first[0], pn_slice)
        .expect("client 1rtt hp encrypt");

    let (first, pn_slice) = header.split_at_mut(1);
    s_keys
        .remote
        .header
        .decrypt_in_place(&payload[..16], &mut first[0], pn_slice)
        .expect("server 1rtt hp decrypt");
    assert_eq!(header, [0x41, 0x00, 0x07]);
    let plain = s_keys
        .remote
        .packet
        .decrypt_in_place(7, &header, &mut payload)
        .expect("server 1rtt decrypt");
    assert_eq!(plain, b"pqc-quic-1rtt-hello");
}

#[test]
fn quic_v1_and_v2_pqc_strict_multipacket_handshake_and_1rtt_exchange() {
    let (roots, chain, key) = build_mldsa65_test_pki();

    // TCP-TLS PqcStrict (without .for_quic()) MUST fail closed for QUIC configs.
    assert!(
        !capabilities(&TlsPolicy::pqc_strict())
            .expect("caps")
            .quic_compatible
    );
    assert!(quic_client_config_with_roots(&TlsPolicy::pqc_strict(), roots.clone()).is_err());
    assert!(
        quic_server_config_with_single_cert(
            &TlsPolicy::pqc_strict(),
            chain.clone(),
            key.clone_key()
        )
        .is_err()
    );

    let quic_policy = TlsPolicy::pqc_strict().for_quic();
    let caps = capabilities(&quic_policy).expect("quic pqc_strict caps");
    assert!(caps.quic_compatible);
    assert!(!caps.classical_authentication);

    for version in [Version::V1, Version::V2] {
        run_quic_handshake_and_1rtt(
            version,
            &quic_policy,
            roots.clone(),
            chain.clone(),
            key.clone_key(),
        );
    }
}

#[test]
fn quic_read_hs_in_space_rejects_cross_epoch_fragment() {
    let (roots, chain, key) = build_mldsa65_test_pki();
    let quic_policy = TlsPolicy::pqc_strict().for_quic();
    let client_cfg =
        Arc::new(quic_client_config_with_roots(&quic_policy, roots).expect("quic client"));
    let server_cfg = Arc::new(
        quic_server_config_with_single_cert(&quic_policy, chain, key).expect("quic server"),
    );

    let mut client = QuicClientConnection::new(
        client_cfg,
        Version::V1,
        ServerName::try_from("localhost").expect("dns"),
        vec![],
    )
    .expect("client");
    let mut server = QuicServerConnection::new(server_cfg, Version::V1, vec![]).expect("server");

    let mut client_hello = Vec::new();
    let _ = client.write_hs(&mut client_hello);
    assert!(client_hello.len() > 20);

    // Feed half of ClientHello in Space::Initial, then switch to Space::Handshake -> MUST abort.
    server
        .read_hs_in_space(&client_hello[..10], Space::Initial)
        .expect("partial initial accepted");
    let err = server
        .read_hs_in_space(&client_hello[10..], Space::Handshake)
        .expect_err("cross-epoch handshake fragment must fail");
    assert!(matches!(
        err,
        RustlsError::PeerMisbehaved(PeerMisbehaved::KeyEpochWithPendingFragment)
    ));
}

#[test]
fn quic_policy_boundaries_prevent_tcp_leak_and_aes128_downgrade() {
    let (roots, chain, key) = build_mldsa65_test_pki();
    let quic_policy = TlsPolicy::pqc_strict().for_quic();

    // HIGH-2: TCP-TLS builders MUST reject `.for_quic()` policies.
    assert!(client_config_with_roots(&quic_policy, roots.clone()).is_err());
    assert!(
        client_config_with_roots_and_client_auth(
            &quic_policy,
            roots.clone(),
            chain.clone(),
            key.clone_key()
        )
        .is_err()
    );
    assert!(server_config_with_single_cert(&quic_policy, chain.clone(), key.clone_key()).is_err());
    assert!(
        server_config_with_client_auth(&quic_policy, roots.clone(), chain.clone(), key.clone_key())
            .is_err()
    );

    // HIGH-1: Malicious QUIC client offering ONLY TLS_AES_128_GCM_SHA256 MUST be rejected
    // in-handshake by a `PqcStrict.for_quic()` server (no silent 1-RTT downgrade).
    let aes128_only_provider = Arc::new(CryptoProvider {
        cipher_suites: vec![TLS13_AES_128_GCM_SHA256],
        ..provider_with_policy(&quic_policy).expect("pqc_strict quic provider")
    });
    let malicious_client_cfg = Arc::new(
        ClientConfig::builder_with_provider(aes128_only_provider)
            .with_protocol_versions(&[&rustls::version::TLS13])
            .expect("tls13")
            .with_root_certificates(roots.clone())
            .with_no_client_auth(),
    );
    let strict_server_cfg = Arc::new(
        quic_server_config_with_single_cert(&quic_policy, chain.clone(), key.clone_key())
            .expect("quic server"),
    );

    let mut client = QuicClientConnection::new(
        malicious_client_cfg,
        Version::V1,
        ServerName::try_from("localhost").expect("dns"),
        vec![],
    )
    .expect("client");
    let mut server =
        QuicServerConnection::new(strict_server_cfg, Version::V1, vec![]).expect("srv");

    let mut ch = Vec::new();
    let _ = client.write_hs(&mut ch);
    assert!(server.read_hs_in_space(&ch, Space::Initial).is_err());

    // Post-handshake policy helper rejects AES-128-GCM under strict `.for_quic()` policies.
    assert!(
        quic_policy
            .verify_negotiated_cipher_suite(CipherSuite::TLS13_AES_128_GCM_SHA256)
            .is_err()
    );
    assert!(
        quic_policy
            .verify_negotiated_cipher_suite(CipherSuite::TLS13_AES_256_GCM_SHA384)
            .is_ok()
    );
    assert!(
        quic_policy
            .verify_negotiated_cipher_suite(CipherSuite::TLS13_CHACHA20_POLY1305_SHA256)
            .is_ok()
    );
}

#[allow(clippy::too_many_lines)]
#[test]
fn quic_mtls_and_alpn_negotiation_under_pqc_strict() {
    let (roots, server_chain, server_key) = build_mldsa65_test_pki();
    // Reuse the same ML-DSA-65 CA to issue a client auth certificate (EKU clientAuth).
    let (client_roots, client_chain, client_key) = build_mldsa65_client_auth_pki();

    let quic_policy = TlsPolicy::pqc_strict().for_quic();

    // Positive mTLS QUIC v1 + ALPN "h3"
    let mut client_cfg = quic_client_config_with_roots_and_client_auth(
        &quic_policy,
        roots.clone(),
        client_chain,
        client_key,
    )
    .expect("quic mtls client");
    client_cfg.alpn_protocols = vec![b"h3".to_vec()];
    let mut server_cfg = quic_server_config_with_client_auth(
        &quic_policy,
        client_roots.clone(),
        server_chain.clone(),
        server_key.clone_key(),
    )
    .expect("quic mtls server");
    server_cfg.alpn_protocols = vec![b"h3".to_vec()];

    let mut client = QuicClientConnection::new(
        Arc::new(client_cfg),
        Version::V1,
        ServerName::try_from("localhost").expect("dns"),
        vec![],
    )
    .expect("client");
    let mut server =
        QuicServerConnection::new(Arc::new(server_cfg), Version::V1, vec![]).expect("server");

    let mut c_space = Space::Initial;
    let mut s_space = Space::Initial;
    for _ in 0..32 {
        let mut progressed = false;
        let mut c_buf = Vec::new();
        let c_kc = client.write_hs(&mut c_buf);
        if !c_buf.is_empty() {
            progressed = true;
            server
                .read_hs_in_space(&c_buf, c_space)
                .expect("srv read mtls");
        }
        if matches!(c_kc, Some(KeyChange::Handshake { .. })) {
            progressed = true;
            c_space = Space::Handshake;
        }
        let mut s_buf = Vec::new();
        let s_kc = server.write_hs(&mut s_buf);
        if !s_buf.is_empty() {
            progressed = true;
            client
                .read_hs_in_space(&s_buf, s_space)
                .expect("cli read mtls");
        }
        if matches!(s_kc, Some(KeyChange::Handshake { .. })) {
            progressed = true;
            s_space = Space::Handshake;
        }
        if !client.is_handshaking() && !server.is_handshaking() && !progressed {
            break;
        }
    }

    assert!(!client.is_handshaking() && !server.is_handshaking());
    assert_eq!(client.alpn_protocol(), Some(&b"h3"[..]));
    assert_eq!(server.alpn_protocol(), Some(&b"h3"[..]));
    assert!(server.peer_certificates().is_some_and(|c| !c.is_empty()));
    verify_quic_connection_policy(&quic_policy, &QuicConnection::Client(client))
        .expect("client quic policy check");
    verify_quic_connection_policy(&quic_policy, &QuicConnection::Server(server))
        .expect("server quic policy check");

    // Negative: ALPN mismatch must fail with NoApplicationProtocol.
    let mut bad_alpn_client =
        quic_client_config_with_roots(&quic_policy, roots).expect("client cfg");
    bad_alpn_client.alpn_protocols = vec![b"hq-interop".to_vec()];
    let mut h3_server = quic_server_config_with_single_cert(&quic_policy, server_chain, server_key)
        .expect("server cfg");
    h3_server.alpn_protocols = vec![b"h3".to_vec()];
    let mut c2 = QuicClientConnection::new(
        Arc::new(bad_alpn_client),
        Version::V1,
        ServerName::try_from("localhost").expect("dns"),
        vec![],
    )
    .expect("c2");
    let mut s2 = QuicServerConnection::new(Arc::new(h3_server), Version::V1, vec![]).expect("s2");
    let mut ch = Vec::new();
    let _ = c2.write_hs(&mut ch);
    assert!(matches!(
        s2.read_hs_in_space(&ch, Space::Initial),
        Err(RustlsError::NoApplicationProtocol)
    ));
}

#[allow(clippy::too_many_lines)]
fn build_mldsa65_client_auth_pki() -> (
    RootCertStore,
    Vec<CertificateDer<'static>>,
    PrivateKeyDer<'static>,
) {
    let mut ca_seed = [0u8; 32];
    let mut cli_seed = [0u8; 32];
    OsSecureRandom::fill_bytes(&mut ca_seed).expect("rng");
    OsSecureRandom::fill_bytes(&mut cli_seed).expect("rng");
    let (ca_pub, ca_secret) = MlDsa65::from_seed(&ca_seed);
    let (cli_pub, _cli_secret) = MlDsa65::from_seed(&cli_seed);

    let alg = der_seq(&[&der_tlv(0x06, OID_ML_DSA_65)]);
    let validity = der_seq(&[
        &der_tlv(0x17, b"250101000000Z"),
        &der_tlv(0x17, b"350101000000Z"),
    ]);
    let name = |cn: &str| {
        der_seq(&[&der_tlv(
            0x31,
            &der_seq(&[
                &der_tlv(0x06, &[0x55, 0x04, 0x03]),
                &der_tlv(0x0C, cn.as_bytes()),
            ]),
        )])
    };
    let ext = |oid: &[u8], crit: bool, val: &[u8]| {
        let o = der_tlv(0x06, oid);
        let v = der_tlv(0x04, val);
        if crit {
            der_seq(&[&o, &der_tlv(0x01, &[0xFF]), &v])
        } else {
            der_seq(&[&o, &v])
        }
    };

    let ca_exts = der_tlv(
        0xA3,
        &der_seq(&[
            &ext(
                &[0x55, 0x1D, 0x13],
                true,
                &der_seq(&[&der_tlv(0x01, &[0xFF])]),
            ),
            &ext(&[0x55, 0x1D, 0x0F], true, &der_tlv(0x03, &[0x01, 0x06])),
        ]),
    );
    let ca_tbs = der_seq(&[
        &der_tlv(0xA0, &der_tlv(0x02, &[0x02])),
        &der_tlv(0x02, &[1]),
        &alg,
        &name("QUIC Client ML-DSA-65 CA"),
        &validity,
        &name("QUIC Client ML-DSA-65 CA"),
        &der_seq(&[&alg, &der_bit_string(ca_pub.as_bytes())]),
        &ca_exts,
    ]);
    let mut rng = OsSecureRandom;
    let ca_sig = ca_secret.sign(&ca_tbs, &[], &mut rng).expect("ca sign");
    let ca_cert = CertificateDer::from(der_seq(&[
        &ca_tbs,
        &alg,
        &der_bit_string(ca_sig.as_bytes()),
    ]));

    // EKU id-kp-clientAuth (1.3.6.1.5.5.7.3.2)
    let cli_exts = der_tlv(
        0xA3,
        &der_seq(&[
            &ext(&[0x55, 0x1D, 0x13], true, &der_seq(&[])),
            &ext(&[0x55, 0x1D, 0x0F], true, &der_tlv(0x03, &[0x07, 0x80])),
            &ext(
                &[0x55, 0x1D, 0x25],
                false,
                &der_seq(&[&der_tlv(
                    0x06,
                    &[0x2B, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x02],
                )]),
            ),
        ]),
    );
    let cli_tbs = der_seq(&[
        &der_tlv(0xA0, &der_tlv(0x02, &[0x02])),
        &der_tlv(0x02, &[2]),
        &alg,
        &name("QUIC Client ML-DSA-65 CA"),
        &validity,
        &name("quic-client"),
        &der_seq(&[&alg, &der_bit_string(cli_pub.as_bytes())]),
        &cli_exts,
    ]);
    let cli_sig = ca_secret.sign(&cli_tbs, &[], &mut rng).expect("cli sign");
    let cli_cert = CertificateDer::from(der_seq(&[
        &cli_tbs,
        &alg,
        &der_bit_string(cli_sig.as_bytes()),
    ]));

    let pkcs8 = der_seq(&[
        &der_tlv(0x02, &[0x00]),
        &alg,
        &der_tlv(0x04, &der_tlv(0x80, &cli_seed)),
    ]);
    let mut roots = RootCertStore::empty();
    roots.add(ca_cert).expect("add root");
    (
        roots,
        vec![cli_cert],
        PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(pkcs8)),
    )
}
