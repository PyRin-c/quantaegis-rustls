//! M5 deterministic adversarial fuzz-smoke harness (runs on every platform under `cargo test`
//! without requiring `libfuzzer-sys` / nightly).
//!
//! Exercises the exact same 4 attack surfaces covered by `fuzz/fuzz_targets/`:
//! 1. Key exchange peer shares (`X25519MLKEM768`, `MLKEM768`, `MLKEM1024`, `X25519`)
//! 2. RFC 9881 PKCS#8 / SEC1 / PKCS#1 private key decoding (`QuantAegisKeyProvider` & `PqcOnlyKeyProvider`)
//! 3. ML-DSA-44/65/87 `WebPKI` signature verification
//! 4. QUIC header protection (atomicity on error + `u32::MAX` counter) and packet decryption

#![allow(clippy::expect_used)]

#[path = "support/quic_fuzz.rs"]
mod quic_fuzz;

use quantaegis_rustls::key_provider::{PqcOnlyKeyProvider, QuantAegisKeyProvider};
use quantaegis_rustls::kx::{
    MLKEM768, MLKEM1024, SECP256R1, SECP256R1MLKEM768, SECP384R1, SECP384R1MLKEM1024, X25519,
    X25519MLKEM768,
};
use quantaegis_rustls::signature::ALL_SUPPORTED_ALGORITHMS;
use rustls::crypto::KeyProvider;
use rustls_pki_types::{PrivateKeyDer, PrivatePkcs1KeyDer, PrivatePkcs8KeyDer, PrivateSec1KeyDer};

struct XorShift64(u64);

impl XorShift64 {
    fn next_u64(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        self.0 = x;
        x
    }

    fn fill(&mut self, buf: &mut [u8]) {
        for chunk in buf.chunks_mut(8) {
            let bytes = self.next_u64().to_le_bytes();
            chunk.copy_from_slice(&bytes[..chunk.len()]);
        }
    }
}

#[test]
fn fuzz_smoke_kx_peer_shares_never_panic() {
    let mut prng = XorShift64(0x9E37_79B9_7F4A_7C15);
    let interesting_lens = [
        0usize, 1, 31, 32, 33, 64, 65, 66, 96, 97, 98, 1087, 1088, 1089, 1119, 1120, 1121, 1152,
        1153, 1154, 1183, 1184, 1185, 1215, 1216, 1217, 1248, 1249, 1250, 1567, 1568, 1569, 1664,
        1665, 1666, 2048,
    ];

    for &len in &interesting_lens {
        let mut share = vec![0u8; len];
        // All-zero, all-0xFF, and deterministic pseudo-random shares.
        for mode in 0..3u8 {
            match mode {
                0 => share.fill(0x00),
                1 => share.fill(0xFF),
                _ => prng.fill(&mut share),
            }
            for group in [
                X25519MLKEM768,
                SECP256R1MLKEM768,
                SECP384R1MLKEM1024,
                MLKEM768,
                MLKEM1024,
                X25519,
                SECP256R1,
                SECP384R1,
            ] {
                let _ = group.start_and_complete(&share);
                let active = group.start().expect("local start");
                let _ = active.complete(&share);
            }
        }
    }
}

#[test]
fn fuzz_smoke_pkcs8_and_private_key_decoders_never_panic() {
    let mut prng = XorShift64(0xD1B5_4A32_D192_ED03);
    // Seed corpus: truncated ASN.1 SEQUENCE headers, huge length fields, malformed ML-DSA OIDs.
    let corpus: &[&[u8]] = &[
        b"",
        b"\x30",
        b"\x30\x84\x7F\xFF\xFF\xFF",
        b"\x30\x82\xFF\xFF\x02\x01\x00",
        b"\x30\x0F\x02\x01\x00\x30\x0B\x06\x09\x60\x86\x48\x01\x65\x03\x04\x03\x12",
        b"\x30\x0F\x02\x01\x01\x30\x0B\x06\x09\x60\x86\x48\x01\x65\x03\x04\x03\x12",
    ];

    let providers: [&dyn KeyProvider; 2] = [&QuantAegisKeyProvider, &PqcOnlyKeyProvider];
    for &seed in corpus {
        for provider in providers {
            assert!(
                provider
                    .load_private_key(PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(
                        seed.to_vec()
                    )))
                    .is_err()
            );
            assert!(
                provider
                    .load_private_key(PrivateKeyDer::Sec1(PrivateSec1KeyDer::from(seed.to_vec())))
                    .is_err()
            );
            assert!(
                provider
                    .load_private_key(PrivateKeyDer::Pkcs1(PrivatePkcs1KeyDer::from(
                        seed.to_vec()
                    )))
                    .is_err()
            );
        }
    }

    for i in 0..256usize {
        let len = (i * 19) % 512;
        let mut buf = vec![0u8; len];
        prng.fill(&mut buf);
        for provider in providers {
            let _ = provider
                .load_private_key(PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(buf.clone())));
            let _ = provider
                .load_private_key(PrivateKeyDer::Sec1(PrivateSec1KeyDer::from(buf.clone())));
        }
    }
}

#[test]
fn fuzz_smoke_signature_verifiers_reject_malformed_inputs() {
    let mut prng = XorShift64(0x94D0_49BB_1331_11EB);
    for len in [0usize, 1, 32, 65, 97, 270, 526, 1312, 1952, 2592] {
        let mut pk = vec![0u8; len];
        let mut sig = vec![0u8; len.saturating_add(64)];
        prng.fill(&mut pk);
        prng.fill(&mut sig);
        for alg in ALL_SUPPORTED_ALGORITHMS.all {
            assert!(alg.verify_signature(&pk, b"fuzz-smoke-msg", &sig).is_err());
        }
    }
}

#[test]
fn quic_fuzz_keys_replay_for_the_same_input_prefix() {
    let mut prng = XorShift64(0xBF58_476D_1CE4_E5B9);
    let prefix = prng.next_u64().to_be_bytes();
    let replay = quic_fuzz::keys(prefix);
    let other = quic_fuzz::keys(prng.next_u64().to_be_bytes());
    for ((sender, receiver), different) in quic_fuzz::keys(prefix).iter().zip(replay).zip(other) {
        let mut buf = b"replay".to_vec();
        let tag = sender
            .packet
            .encrypt_in_place(1, b"hdr", &mut buf)
            .expect("seal");
        buf.extend_from_slice(tag.as_ref());
        assert!(
            different
                .packet
                .decrypt_in_place(1, b"hdr", &mut buf.clone())
                .is_err()
        );

        let mut first = 0x43;
        let mut pn = [0, 0, 0, 1];
        let sample = &buf[..sender.header.sample_len()];
        sender
            .header
            .encrypt_in_place(sample, &mut first, &mut pn)
            .expect("mask");
        receiver
            .header
            .decrypt_in_place(sample, &mut first, &mut pn)
            .expect("unmask");
        assert_eq!((first, pn), (0x43, [0, 0, 0, 1]));
        let plain = receiver
            .packet
            .decrypt_in_place(1, b"hdr", &mut buf)
            .expect("open");
        assert_eq!(plain, b"replay");
    }
}

#[test]
fn fuzz_smoke_quic_header_protection_atomicity_and_packet_decrypt() {
    let mut prng = XorShift64(0xBF58_476D_1CE4_E5B9);
    let keys = quic_fuzz::keys(prng.next_u64().to_be_bytes());

    for i in 0..256usize {
        let sample_len = i % 20;
        let pn_len = (i / 20) % 6;
        let mut sample = vec![0u8; sample_len];
        prng.fill(&mut sample);
        if i % 17 == 0 && sample.len() >= 4 {
            // Periodically inject wire-controlled ChaCha20 counter == u32::MAX.
            sample[..4].fill(0xFF);
        }
        let first_orig = u8::try_from(i & 0xFF).expect("u8 mask");
        let mut pn_orig = vec![0u8; pn_len];
        prng.fill(&mut pn_orig);

        for key in &keys {
            let hp = &key.header;
            let mut first = first_orig;
            let mut pn = pn_orig.clone();
            if hp.encrypt_in_place(&sample, &mut first, &mut pn).is_err() {
                assert_eq!(first, first_orig);
                assert_eq!(pn, pn_orig);
            }
            let mut first_d = first_orig;
            let mut pn_d = pn_orig.clone();
            if hp
                .decrypt_in_place(&sample, &mut first_d, &mut pn_d)
                .is_err()
            {
                assert_eq!(first_d, first_orig);
                assert_eq!(pn_d, pn_orig);
            }
        }

        let mut ct = vec![0u8; i % 64];
        prng.fill(&mut ct);
        for key in &keys {
            let pk = &key.packet;
            let mut a = ct.clone();
            assert!(pk.decrypt_in_place(i as u64, &sample, &mut a).is_err());
            let mut b = ct.clone();
            assert!(
                pk.decrypt_in_place_for_path(
                    u32::try_from(i).expect("u32"),
                    i as u64,
                    &sample,
                    &mut b
                )
                .is_err()
            );
        }
    }
}
