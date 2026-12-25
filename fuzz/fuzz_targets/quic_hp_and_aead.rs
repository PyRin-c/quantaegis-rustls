#![no_main]

use libfuzzer_sys::fuzz_target;
use quantaegis_rustls::QUIC_INITIAL_SUITE;
use quantaegis_rustls::quic::{QUIC_AES_256_GCM, QUIC_CHACHA20_POLY1305};
use rustls::Side;
use rustls::crypto::cipher::{AeadKey, Iv};
use rustls::quic::Version;

fuzz_target!(|data: &[u8]| {
    if data.len() < 8 {
        return;
    }
    let first_orig = data[0];
    let pn_len_sel = usize::from(data[1] % 6);
    let sample_len_sel = usize::from(data[2] % 24);
    let path_id = u32::from_be_bytes([data[3], data[4], data[5], data[6]]);
    let pn_num = u64::from(data[7]);
    let rest = &data[8..];

    let sample = &rest[..sample_len_sel.min(rest.len())];
    let pn_src = &rest[sample.len()..];
    let pn_slice_len = pn_len_sel.min(pn_src.len());

    let init = QUIC_INITIAL_SUITE.keys(b"fuzz-cid", Side::Client, Version::V1);
    let hp_keys = [
        init.local.header,
        QUIC_AES_256_GCM.header_protection_key(AeadKey::from([0x11u8; 32])),
        QUIC_CHACHA20_POLY1305.header_protection_key(AeadKey::from([0x22u8; 32])),
    ];

    for hp in &hp_keys {
        let mut first = first_orig;
        let mut pn = pn_src[..pn_slice_len].to_vec();
        let orig_pn = pn.clone();
        if hp.encrypt_in_place(sample, &mut first, &mut pn).is_err() {
            assert_eq!(first, first_orig, "atomic HP encrypt invariant violated");
            assert_eq!(pn, orig_pn, "atomic HP encrypt pn invariant violated");
        }

        let mut first_dec = first_orig;
        let mut pn_dec = orig_pn.clone();
        if hp
            .decrypt_in_place(sample, &mut first_dec, &mut pn_dec)
            .is_err()
        {
            assert_eq!(
                first_dec, first_orig,
                "atomic HP decrypt invariant violated"
            );
            assert_eq!(pn_dec, orig_pn, "atomic HP decrypt pn invariant violated");
        }
    }

    let pkt_keys = [
        init.local.packet,
        QUIC_AES_256_GCM.packet_key(AeadKey::from([0x33u8; 32]), Iv::from([0x44u8; 12])),
        QUIC_CHACHA20_POLY1305.packet_key(AeadKey::from([0x55u8; 32]), Iv::from([0x66u8; 12])),
    ];
    for pk in &pkt_keys {
        let mut buf = rest.to_vec();
        let _ = pk.decrypt_in_place(pn_num, sample, &mut buf);
        let mut mp_buf = rest.to_vec();
        let _ = pk.decrypt_in_place_for_path(path_id, pn_num, sample, &mut mp_buf);
    }
});
