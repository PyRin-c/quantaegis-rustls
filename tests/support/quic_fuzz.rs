//! Reproducible packet and header keys for the QUIC fuzz target and smoke tests.

use quantaegis_rustls::QUIC_INITIAL_SUITE;
use quantaegis_rustls::quic::{QUIC_AES_256_GCM, QUIC_CHACHA20_POLY1305};
use rustls::Side;
use rustls::crypto::tls13::expand;
use rustls::quic::{Algorithm, DirectionalKeys, Version};

pub(crate) fn keys(seed: [u8; 8]) -> [DirectionalKeys; 3] {
    // The seed is public corpus data. Separate the two synthetic 1-RTT suites and
    // their key purposes while keeping the same input replayable on every run.
    let hkdf = QUIC_INITIAL_SUITE
        .suite
        .hkdf_provider
        .extract_from_secret(None, &seed);
    let derive = |alg: &dyn Algorithm, suite: &[u8]| DirectionalKeys {
        header: alg.header_protection_key(expand(hkdf.as_ref(), &[suite, b" hp"])),
        packet: alg.packet_key(
            expand(hkdf.as_ref(), &[suite, b" key"]),
            expand(hkdf.as_ref(), &[suite, b" iv"]),
        ),
    };
    [
        QUIC_INITIAL_SUITE
            .keys(&seed, Side::Client, Version::V1)
            .local,
        derive(QUIC_AES_256_GCM, b"aes256"),
        derive(QUIC_CHACHA20_POLY1305, b"chacha20"),
    ]
}
