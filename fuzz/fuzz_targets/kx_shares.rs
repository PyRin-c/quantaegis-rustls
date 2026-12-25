#![no_main]

use libfuzzer_sys::fuzz_target;
use quantaegis_rustls::kx::{
    MLKEM768, MLKEM1024, SECP256R1, SECP256R1MLKEM768, SECP384R1, SECP384R1MLKEM1024, X25519,
    X25519MLKEM768,
};

fuzz_target!(|data: &[u8]| {
    // Attacker-controlled peer shares must never panic or trigger unbounded allocation.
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
        let _ = group.start_and_complete(data);
        if let Ok(active) = group.start() {
            let _ = active.complete(data);
        }
    }
});
