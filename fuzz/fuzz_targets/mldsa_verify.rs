#![no_main]

use libfuzzer_sys::fuzz_target;
use quantaegis_rustls::signature::{ML_DSA_44, ML_DSA_65, ML_DSA_87};

fuzz_target!(|data: &[u8]| {
    if data.len() < 4 {
        return;
    }
    let pk_len = usize::from(u16::from_be_bytes([data[0], data[1]]));
    let msg_len = usize::from(u16::from_be_bytes([data[2], data[3]]));
    let rest = &data[4..];
    let pk_end = pk_len.min(rest.len());
    let pk = &rest[..pk_end];
    let after_pk = &rest[pk_end..];
    let msg_end = msg_len.min(after_pk.len());
    let msg = &after_pk[..msg_end];
    let sig = &after_pk[msg_end..];

    for alg in [ML_DSA_44, ML_DSA_65, ML_DSA_87] {
        let _ = alg.verify_signature(pk, msg, sig);
    }
});
