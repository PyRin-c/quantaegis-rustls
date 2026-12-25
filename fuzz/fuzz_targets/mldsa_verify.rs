#![no_main]

use libfuzzer_sys::fuzz_target;
use quantaegis_rustls::signature::ALL_SUPPORTED_ALGORITHMS;

fuzz_target!(|data: &[u8]| {
    if data.len() < 5 {
        return;
    }
    // Select one WebPKI verifier (ML-DSA-44/65/87, Ed25519, ECDSA P-256/P-384, or
    // RSA-PSS / RSA-PKCS#1 v1.5) per fuzz iteration to avoid 9x redundant RSA work.
    let alg =
        ALL_SUPPORTED_ALGORITHMS.all[usize::from(data[0]) % ALL_SUPPORTED_ALGORITHMS.all.len()];
    let pk_len = usize::from(u16::from_be_bytes([data[1], data[2]]));
    let msg_len = usize::from(u16::from_be_bytes([data[3], data[4]]));
    let rest = &data[5..];
    let pk_end = pk_len.min(rest.len());
    let pk = &rest[..pk_end];
    let after_pk = &rest[pk_end..];
    let msg_end = msg_len.min(after_pk.len());
    let msg = &after_pk[..msg_end];
    let sig = &after_pk[msg_end..];

    let _ = alg.verify_signature(pk, msg, sig);
});
