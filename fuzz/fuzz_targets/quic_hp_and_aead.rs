#![no_main]

#[path = "../../tests/support/quic_fuzz.rs"]
mod quic_fuzz;

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let Some((prefix, rest)) = data.split_first_chunk::<8>() else {
        return;
    };
    let first_orig = prefix[0];
    let pn_len_sel = usize::from(prefix[1] % 6);
    let sample_len_sel = usize::from(prefix[2] % 24);
    let path_id = u32::from_be_bytes([prefix[3], prefix[4], prefix[5], prefix[6]]);
    let pn_num = u64::from(prefix[7]);

    let sample = &rest[..sample_len_sel.min(rest.len())];
    let pn_src = &rest[sample.len()..];
    let pn_slice_len = pn_len_sel.min(pn_src.len());

    let keys = quic_fuzz::keys(*prefix);
    for key in &keys {
        let hp = &key.header;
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

    for key in &keys {
        let pk = &key.packet;
        let mut buf = rest.to_vec();
        let _ = pk.decrypt_in_place(pn_num, sample, &mut buf);
        let mut mp_buf = rest.to_vec();
        let _ = pk.decrypt_in_place_for_path(path_id, pn_num, sample, &mut mp_buf);
    }
});
