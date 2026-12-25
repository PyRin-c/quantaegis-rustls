#![no_main]

use libfuzzer_sys::fuzz_target;
use quantaegis_rustls::kx::{
    MLKEM768, MLKEM768_SERVER_SHARE_LEN, MLKEM1024, MLKEM1024_SERVER_SHARE_LEN, SECP256R1,
    SECP256R1_SHARE_LEN, SECP256R1MLKEM768, SECP256R1MLKEM768_SERVER_SHARE_LEN, SECP384R1,
    SECP384R1_SHARE_LEN, SECP384R1MLKEM1024, SECP384R1MLKEM1024_SERVER_SHARE_LEN, X25519,
    X25519_SHARE_LEN, X25519MLKEM768, X25519MLKEM768_SERVER_SHARE_LEN,
};
use rustls::crypto::SupportedKxGroup;

fuzz_target!(|data: &[u8]| {
    // Attacker-controlled peer shares must never panic or trigger unbounded allocation.
    let groups: &[(&'static dyn SupportedKxGroup, usize, Option<usize>)] = &[
        (
            X25519MLKEM768,
            X25519MLKEM768_SERVER_SHARE_LEN,
            Some(X25519_SHARE_LEN),
        ),
        (
            SECP256R1MLKEM768,
            SECP256R1MLKEM768_SERVER_SHARE_LEN,
            Some(SECP256R1_SHARE_LEN),
        ),
        (
            SECP384R1MLKEM1024,
            SECP384R1MLKEM1024_SERVER_SHARE_LEN,
            Some(SECP384R1_SHARE_LEN),
        ),
        (MLKEM768, MLKEM768_SERVER_SHARE_LEN, None),
        (MLKEM1024, MLKEM1024_SERVER_SHARE_LEN, None),
        (X25519, X25519_SHARE_LEN, None),
        (SECP256R1, SECP256R1_SHARE_LEN, None),
        (SECP384R1, SECP384R1_SHARE_LEN, None),
    ];

    for &(group, server_share_len, component_len) in groups {
        // Server-side share parsing rejects mismatched lengths cheaply before keygen.
        let _ = group.start_and_complete(data);

        // Gate client-side `start()` to matching or near-matching lengths so libFuzzer
        // does not spend CPU on redundant keygen for trivial short/oversized inputs.
        if data.len().abs_diff(server_share_len) <= 4
            && let Ok(active) = group.start()
        {
            let _ = active.complete(data);
        }
        if let Some(comp_len) = component_len
            && data.len().abs_diff(comp_len) <= 4
            && let Ok(active) = group.start()
        {
            let _ = active.complete_hybrid_component(data);
        }
    }
});
