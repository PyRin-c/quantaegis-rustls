#![no_main]

use libfuzzer_sys::fuzz_target;
use quantaegis_rustls::key_provider::{PqcOnlyKeyProvider, QuantAegisKeyProvider};
use rustls::crypto::KeyProvider;
use rustls_pki_types::{PrivateKeyDer, PrivatePkcs1KeyDer, PrivatePkcs8KeyDer, PrivateSec1KeyDer};

fuzz_target!(|data: &[u8]| {
    for provider in [
        &QuantAegisKeyProvider as &dyn KeyProvider,
        &PqcOnlyKeyProvider as &dyn KeyProvider,
    ] {
        let _ = provider.load_private_key(PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(
            data.to_vec(),
        )));
        let _ = provider.load_private_key(PrivateKeyDer::Sec1(PrivateSec1KeyDer::from(
            data.to_vec(),
        )));
        let _ = provider.load_private_key(PrivateKeyDer::Pkcs1(PrivatePkcs1KeyDer::from(
            data.to_vec(),
        )));
    }
});
