//! RFC 10024 and FIPS 203 positive & negative tests for `quantaegis_rustls::kx`.

#![allow(clippy::expect_used)]

use quantaegis_core::Kem;
use quantaegis_ml_kem::{MlKem768, ml_kem_768};
use quantaegis_rustls::kx::{
    MLKEM768, MLKEM1024, SECP256R1, SECP256R1_SHARE_LEN, SECP256R1MLKEM768,
    SECP256R1MLKEM768_CLIENT_SHARE_LEN, SECP256R1MLKEM768_SERVER_SHARE_LEN,
    SECP256R1MLKEM768_SHARED_SECRET_LEN, SECP384R1, SECP384R1_SHARE_LEN, SECP384R1MLKEM1024,
    SECP384R1MLKEM1024_CLIENT_SHARE_LEN, SECP384R1MLKEM1024_SERVER_SHARE_LEN,
    SECP384R1MLKEM1024_SHARED_SECRET_LEN, X25519, X25519MLKEM768, X25519MLKEM768_CLIENT_SHARE_LEN,
    X25519MLKEM768_SERVER_SHARE_LEN, X25519MLKEM768_SHARED_SECRET_LEN, kx_groups_for_policy,
};
use quantaegis_rustls::{CertificatePolicy, Error, OsSecureRandom, TlsPolicy};
use rustls::crypto::SupportedKxGroup;
use rustls::{Error as RustlsError, NamedGroup, PeerMisbehaved, ProtocolVersion};

/// RFC 7748 low-order Curve25519 points (including non-canonical p and p+1 encodings) that must
/// produce a non-contributory shared secret and be rejected.
const LOW_ORDER_X25519_POINTS: [[u8; 32]; 7] = [
    // 0 (order 1)
    [0x00; 32],
    // 1 (order 1)
    [
        0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00,
    ],
    // 325606250916557431795983626356110631294008115727848805560023387167927233504 (order 8)
    [
        0xe0, 0xeb, 0x7a, 0x7c, 0x3b, 0x41, 0xb8, 0xae, 0x16, 0x56, 0xe3, 0xfa, 0xf1, 0x9f, 0xc4,
        0x6a, 0xda, 0x09, 0x8d, 0xeb, 0x9c, 0x32, 0xb1, 0xfd, 0x86, 0x62, 0x05, 0x16, 0x5f, 0x49,
        0xb8, 0x00,
    ],
    // 39382357235489614581723060781553021112529911719440698176882885853963445705823 (order 8)
    [
        0x5f, 0x9c, 0x95, 0xbc, 0xa3, 0x50, 0x8c, 0x24, 0xb1, 0xd0, 0xb1, 0x55, 0x9c, 0x83, 0xef,
        0x5b, 0x04, 0x44, 0x5c, 0xc4, 0x58, 0x1c, 0x8e, 0x86, 0xd8, 0x22, 0x4e, 0xdd, 0xd0, 0x9f,
        0x11, 0x57,
    ],
    // p - 1 (order 2)
    [
        0xec, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        0xff, 0x7f,
    ],
    // p (= 0 mod p)
    [
        0xed, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        0xff, 0x7f,
    ],
    // p + 1 (= 1 mod p)
    [
        0xee, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        0xff, 0x7f,
    ],
];

fn assert_invalid_key_share<T>(res: &Result<T, RustlsError>) {
    assert!(matches!(
        res,
        Err(RustlsError::PeerMisbehaved(PeerMisbehaved::InvalidKeyShare))
    ));
}

#[test]
fn x25519mlkem768_roundtrip_and_rfc10024_wire_contract() {
    assert_eq!(X25519MLKEM768.name(), NamedGroup::X25519MLKEM768);
    assert!(!X25519MLKEM768.fips());
    assert!(X25519MLKEM768.ffdhe_group().is_none());
    assert!(X25519MLKEM768.usable_for_version(ProtocolVersion::TLSv1_3));
    assert!(!X25519MLKEM768.usable_for_version(ProtocolVersion::TLSv1_2));

    let client = X25519MLKEM768.start().expect("client start succeeds");
    assert_eq!(client.group(), NamedGroup::X25519MLKEM768);
    assert!(client.ffdhe_group().is_none());
    assert_eq!(client.pub_key().len(), X25519MLKEM768_CLIENT_SHARE_LEN);
    assert_eq!(client.pub_key().len(), 1216);

    let server = X25519MLKEM768
        .start_and_complete(client.pub_key())
        .expect("server start_and_complete succeeds");
    assert_eq!(server.group, NamedGroup::X25519MLKEM768);
    assert_eq!(server.pub_key.len(), X25519MLKEM768_SERVER_SHARE_LEN);
    assert_eq!(server.pub_key.len(), 1120);
    assert_eq!(
        server.secret.secret_bytes().len(),
        X25519MLKEM768_SHARED_SECRET_LEN
    );

    let client_secret = client
        .complete(&server.pub_key)
        .expect("client complete succeeds");
    assert_eq!(
        client_secret.secret_bytes().len(),
        X25519MLKEM768_SHARED_SECRET_LEN
    );
    assert_eq!(client_secret.secret_bytes(), server.secret.secret_bytes());
}

#[test]
fn x25519mlkem768_exact_concatenation_order_is_mlkem_then_x25519() {
    let client = X25519MLKEM768.start().expect("client start succeeds");
    let client_share = client.pub_key();
    assert_eq!(client_share.len(), 1216);

    // RFC 10024: client share is ML-KEM-768 ek (1184 B) || X25519 pk (32 B).
    let (ek_bytes, cl_pk_bytes) = client_share.split_at(1184);
    assert_eq!(
        client.hybrid_component(),
        Some((NamedGroup::X25519, cl_pk_bytes))
    );

    // Independently execute ML-KEM-768 encaps and X25519 DH as a peer server.
    let ek = ml_kem_768::EncapsulationKey::from_bytes(ek_bytes).expect("valid ML-KEM-768 ek");
    let mut rng = OsSecureRandom;
    let (ct, expected_mlkem_ss) = MlKem768::encaps(&ek, &mut rng).expect("ML-KEM encaps succeeds");

    let x25519_server = X25519
        .start_and_complete(cl_pk_bytes)
        .expect("X25519 server succeeds");

    // RFC 10024: server share is ML-KEM-768 ct (1088 B) || X25519 pk (32 B).
    let mut server_share = Vec::with_capacity(1120);
    server_share.extend_from_slice(ct.as_bytes());
    server_share.extend_from_slice(&x25519_server.pub_key);

    let client_secret = client
        .complete(&server_share)
        .expect("client complete succeeds");
    let ss = client_secret.secret_bytes();
    assert_eq!(ss.len(), 64);
    // RFC 10024: shared secret is raw concatenation ML-KEM-768 ss (32 B) || X25519 ss (32 B).
    assert_eq!(&ss[..32], expected_mlkem_ss.expose_secret());
    assert_eq!(&ss[32..], x25519_server.secret.secret_bytes());
}

#[test]
fn x25519mlkem768_hybrid_component_classical_reuse_and_rejections() {
    let client = X25519MLKEM768.start().expect("client start succeeds");
    let (group, classical_client_share) = client
        .hybrid_component()
        .expect("hybrid_component exposes X25519 share");
    assert_eq!(group, NamedGroup::X25519);
    assert_eq!(classical_client_share.len(), 32);

    let classical_server = X25519
        .start_and_complete(classical_client_share)
        .expect("classical X25519 server succeeds");
    let client_classical_secret = client
        .complete_hybrid_component(&classical_server.pub_key)
        .expect("complete_hybrid_component succeeds");

    assert_eq!(
        client_classical_secret.secret_bytes(),
        classical_server.secret.secret_bytes()
    );

    // Negative: malformed lengths and low-order points on complete_hybrid_component
    for bad_len in [0usize, 31, 33] {
        let client = X25519MLKEM768.start().expect("client start succeeds");
        assert_invalid_key_share(&client.complete_hybrid_component(&vec![0x42u8; bad_len]));
    }
    for low_order in LOW_ORDER_X25519_POINTS {
        let client = X25519MLKEM768.start().expect("client start succeeds");
        assert_invalid_key_share(&client.complete_hybrid_component(&low_order));
    }
}

#[test]
fn pure_mlkem_and_classical_x25519_roundtrips() {
    for (kx, expected_group, client_len, server_len, secret_len) in [
        (X25519, NamedGroup::X25519, 32, 32, 32),
        (MLKEM768, NamedGroup::MLKEM768, 1184, 1088, 32),
        (MLKEM1024, NamedGroup::MLKEM1024, 1568, 1568, 32),
    ] {
        assert_eq!(kx.name(), expected_group);
        assert!(!kx.fips());
        assert!(kx.ffdhe_group().is_none());
        assert!(kx.usable_for_version(ProtocolVersion::TLSv1_3));
        assert!(!kx.usable_for_version(ProtocolVersion::TLSv1_2));

        let client = kx.start().expect("start succeeds");
        assert_eq!(client.pub_key().len(), client_len);

        let server = kx
            .start_and_complete(client.pub_key())
            .expect("start_and_complete succeeds");
        assert_eq!(server.group, expected_group);
        assert_eq!(server.pub_key.len(), server_len);
        assert_eq!(server.secret.secret_bytes().len(), secret_len);

        let client_secret = client.complete(&server.pub_key).expect("complete succeeds");
        assert_eq!(client_secret.secret_bytes(), server.secret.secret_bytes());
    }
}

#[test]
fn rejects_invalid_share_lengths_without_panicking() {
    for bad_len in [0usize, 1, 31, 33, 1088, 1184, 1215, 1217] {
        let share = vec![0x42u8; bad_len];
        assert_invalid_key_share(&X25519MLKEM768.start_and_complete(&share));
    }

    for bad_len in [0usize, 1, 32, 1088, 1119, 1121, 1216] {
        let client = X25519MLKEM768.start().expect("start succeeds");
        let share = vec![0x42u8; bad_len];
        assert_invalid_key_share(&client.complete(&share));
    }

    for bad_len in [0usize, 31, 33] {
        let share = vec![0x42u8; bad_len];
        assert_invalid_key_share(&X25519.start_and_complete(&share));
        let client = X25519.start().expect("start succeeds");
        assert_invalid_key_share(&client.complete(&share));
    }

    // Pure ML-KEM-768 and ML-KEM-1024 client + server malformed lengths
    for bad_len in [0usize, 1183, 1185] {
        assert_invalid_key_share(&MLKEM768.start_and_complete(&vec![0u8; bad_len]));
    }
    for bad_len in [0usize, 1087, 1089] {
        let client = MLKEM768.start().expect("MLKEM768 start");
        assert_invalid_key_share(&client.complete(&vec![0u8; bad_len]));
    }
    for bad_len in [0usize, 1567, 1569] {
        assert_invalid_key_share(&MLKEM1024.start_and_complete(&vec![0u8; bad_len]));
        let client = MLKEM1024.start().expect("MLKEM1024 start");
        assert_invalid_key_share(&client.complete(&vec![0u8; bad_len]));
    }
}

#[test]
fn rejects_fips203_out_of_range_mlkem_encapsulation_keys() {
    // 0xFF bytes decode every 12-bit coefficient as 4095 >= q (3329), violating FIPS 203 §7.2.
    assert_invalid_key_share(&MLKEM768.start_and_complete(&vec![0xFFu8; 1184]));
    assert_invalid_key_share(&MLKEM1024.start_and_complete(&vec![0xFFu8; 1568]));

    let valid_client = X25519MLKEM768.start().expect("start succeeds");
    let mut bad_hybrid_client_share = valid_client.pub_key().to_vec();
    bad_hybrid_client_share[..1184].fill(0xFF);
    assert_invalid_key_share(&X25519MLKEM768.start_and_complete(&bad_hybrid_client_share));
}

#[test]
fn rejects_all_zero_and_low_order_x25519_points() {
    let valid_client = X25519MLKEM768.start().expect("start succeeds");
    let valid_server = X25519MLKEM768
        .start_and_complete(valid_client.pub_key())
        .expect("valid server share");

    for low_order in LOW_ORDER_X25519_POINTS {
        // Direct X25519
        assert_invalid_key_share(&X25519.start_and_complete(&low_order));
        let x_client = X25519.start().expect("X25519 start");
        assert_invalid_key_share(&x_client.complete(&low_order));

        // Hybrid client share with low-order X25519 half
        let mut bad_client_share = valid_client.pub_key().to_vec();
        bad_client_share[1184..].copy_from_slice(&low_order);
        assert_invalid_key_share(&X25519MLKEM768.start_and_complete(&bad_client_share));

        // Hybrid server share with low-order X25519 half
        let client_for_bad_server = X25519MLKEM768.start().expect("start succeeds");
        let mut bad_server_share = valid_server.pub_key.clone();
        bad_server_share[1088..].copy_from_slice(&low_order);
        assert_invalid_key_share(&client_for_bad_server.complete(&bad_server_share));
    }
}

#[test]
fn preserves_mlkem_implicit_rejection_on_tampered_ciphertext() {
    let client = X25519MLKEM768.start().expect("start succeeds");
    let server = X25519MLKEM768
        .start_and_complete(client.pub_key())
        .expect("server succeeds");

    let mut tampered_server_share = server.pub_key.clone();
    tampered_server_share[0] ^= 0x01;

    // FIPS 203 implicit rejection returns a pseudorandom ML-KEM secret rather than an error,
    // preventing decryption-failure oracles; the hybrid secrets must diverge in the PQ half.
    let client_secret = client
        .complete(&tampered_server_share)
        .expect("implicit rejection yields pseudorandom secret");
    assert_eq!(client_secret.secret_bytes().len(), 64);
    assert_ne!(
        &client_secret.secret_bytes()[..32],
        &server.secret.secret_bytes()[..32]
    );
    assert_eq!(
        &client_secret.secret_bytes()[32..],
        &server.secret.secret_bytes()[32..]
    );
}

#[test]
fn policy_filters_key_exchange_groups_without_downgrade() {
    let compat: Vec<NamedGroup> = kx_groups_for_policy(&TlsPolicy::compatible())
        .expect("compatible valid")
        .into_iter()
        .map(SupportedKxGroup::name)
        .collect();
    assert_eq!(
        compat,
        vec![
            NamedGroup::X25519MLKEM768,
            NamedGroup::secp256r1MLKEM768,
            NamedGroup::secp384r1MLKEM1024,
            NamedGroup::X25519,
            NamedGroup::secp256r1,
            NamedGroup::secp384r1,
        ]
    );

    let hybrid: Vec<NamedGroup> = kx_groups_for_policy(&TlsPolicy::hybrid_required())
        .expect("hybrid_required valid")
        .into_iter()
        .map(SupportedKxGroup::name)
        .collect();
    assert_eq!(
        hybrid,
        vec![
            NamedGroup::X25519MLKEM768,
            NamedGroup::secp256r1MLKEM768,
            NamedGroup::secp384r1MLKEM1024,
        ]
    );

    let strict: Vec<NamedGroup> = kx_groups_for_policy(&TlsPolicy::pqc_strict())
        .expect("pqc_strict valid")
        .into_iter()
        .map(SupportedKxGroup::name)
        .collect();
    assert_eq!(
        strict,
        vec![
            NamedGroup::X25519MLKEM768,
            NamedGroup::secp384r1MLKEM1024,
            NamedGroup::secp256r1MLKEM768,
            NamedGroup::MLKEM1024,
            NamedGroup::MLKEM768,
        ]
    );

    let invalid = TlsPolicy::pqc_strict().with_certificates(CertificatePolicy::AllowClassical);
    assert!(matches!(
        kx_groups_for_policy(&invalid),
        Err(Error::InvalidPolicy(_))
    ));
}

#[allow(clippy::too_many_lines)]
#[test]
fn secp256r1mlkem768_and_secp384r1mlkem1024_wire_contract_and_negative_checks() {
    // 1. secp256r1MLKEM768: Classical || PQ ordering (65 + 1184 = 1249 client, 65 + 1088 = 1153 server, 64 B secret)
    assert_eq!(SECP256R1MLKEM768.name(), NamedGroup::secp256r1MLKEM768);
    assert!(SECP256R1MLKEM768.usable_for_version(ProtocolVersion::TLSv1_3));
    assert!(!SECP256R1MLKEM768.usable_for_version(ProtocolVersion::TLSv1_2));

    let client = SECP256R1MLKEM768.start().expect("p256+mlkem768 start");
    assert_eq!(client.pub_key().len(), SECP256R1MLKEM768_CLIENT_SHARE_LEN);
    assert_eq!(client.pub_key()[0], 0x04); // classical secp256r1 uncompressed point FIRST
    let (comp_group, comp_share) = client.hybrid_component().expect("classical component");
    assert_eq!(comp_group, NamedGroup::secp256r1);
    assert_eq!(comp_share.len(), SECP256R1_SHARE_LEN);
    assert_eq!(comp_share, &client.pub_key()[..SECP256R1_SHARE_LEN]);

    let server = SECP256R1MLKEM768
        .start_and_complete(client.pub_key())
        .expect("p256+mlkem768 server");
    assert_eq!(server.pub_key.len(), SECP256R1MLKEM768_SERVER_SHARE_LEN);
    assert_eq!(server.pub_key[0], 0x04);
    assert_eq!(
        server.secret.secret_bytes().len(),
        SECP256R1MLKEM768_SHARED_SECRET_LEN
    );
    let client_ss = client
        .complete(&server.pub_key)
        .expect("p256+mlkem768 client");
    assert_eq!(client_ss.secret_bytes(), server.secret.secret_bytes());

    // 2. secp384r1MLKEM1024: Classical || PQ ordering (97 + 1568 = 1665 client & server, 80 B secret)
    assert_eq!(SECP384R1MLKEM1024.name(), NamedGroup::secp384r1MLKEM1024);
    let client384 = SECP384R1MLKEM1024.start().expect("p384+mlkem1024 start");
    assert_eq!(
        client384.pub_key().len(),
        SECP384R1MLKEM1024_CLIENT_SHARE_LEN
    );
    assert_eq!(client384.pub_key()[0], 0x04);
    let (comp384_group, comp384_share) = client384
        .hybrid_component()
        .expect("p384 classical component");
    assert_eq!(comp384_group, NamedGroup::secp384r1);
    assert_eq!(comp384_share.len(), SECP384R1_SHARE_LEN);
    assert_eq!(comp384_share, &client384.pub_key()[..SECP384R1_SHARE_LEN]);

    let server384 = SECP384R1MLKEM1024
        .start_and_complete(client384.pub_key())
        .expect("p384+mlkem1024 server");
    assert_eq!(server384.pub_key.len(), SECP384R1MLKEM1024_SERVER_SHARE_LEN);
    assert_eq!(server384.pub_key[0], 0x04);
    assert_eq!(
        server384.secret.secret_bytes().len(),
        SECP384R1MLKEM1024_SHARED_SECRET_LEN
    );
    let client384_ss = client384
        .complete(&server384.pub_key)
        .expect("p384+mlkem1024 client");
    assert_eq!(client384_ss.secret_bytes(), server384.secret.secret_bytes());

    // 3. Classical secp256r1 & secp384r1 reject compressed points, identity, and off-curve shares.
    for (group, uncompressed_len) in [
        (SECP256R1, SECP256R1_SHARE_LEN),
        (SECP384R1, SECP384R1_SHARE_LEN),
    ] {
        // Compressed point (0x02 || X) must be rejected per RFC 8446 §4.2.8.2.
        let mut compressed = vec![0x02u8; 1 + (uncompressed_len - 1) / 2];
        compressed[1] = 0x01;
        assert!(matches!(
            group.start_and_complete(&compressed),
            Err(RustlsError::PeerMisbehaved(PeerMisbehaved::InvalidKeyShare))
        ));
        // Point at infinity / all-zero 0x00 and off-curve 0x04 || 0..0 must be rejected.
        assert!(matches!(
            group.start_and_complete(&[0x00]),
            Err(RustlsError::PeerMisbehaved(PeerMisbehaved::InvalidKeyShare))
        ));
        let mut off_curve = vec![0x00u8; uncompressed_len];
        off_curve[0] = 0x04;
        assert!(matches!(
            group.start_and_complete(&off_curve),
            Err(RustlsError::PeerMisbehaved(PeerMisbehaved::InvalidKeyShare))
        ));
        // Wrong prefix tag with full uncompressed length (65 / 97 bytes) must be rejected.
        for bad_tag in [0x02u8, 0x03, 0x05] {
            let mut wrong_tag = vec![0x11u8; uncompressed_len];
            wrong_tag[0] = bad_tag;
            assert!(matches!(
                group.start_and_complete(&wrong_tag),
                Err(RustlsError::PeerMisbehaved(PeerMisbehaved::InvalidKeyShare))
            ));
        }
        // Non-canonical X >= p (all 0xFF coordinates) must be rejected.
        let mut non_canonical = vec![0xFFu8; uncompressed_len];
        non_canonical[0] = 0x04;
        assert!(matches!(
            group.start_and_complete(&non_canonical),
            Err(RustlsError::PeerMisbehaved(PeerMisbehaved::InvalidKeyShare))
        ));
    }

    // 4. Independent component-order decomposition KATs confirming `Classical || PQ`
    //    shared-secret concatenation for BOTH SECP256R1MLKEM768 and SECP384R1MLKEM1024.
    let mut rng = OsSecureRandom;
    let (ek768, dk768) = MlKem768::keygen(&mut rng).expect("mlkem768 keygen");
    let p256_client = SECP256R1.start().expect("p256 start");
    let mut p256_hybrid_client_share = Vec::with_capacity(SECP256R1MLKEM768_CLIENT_SHARE_LEN);
    p256_hybrid_client_share.extend_from_slice(p256_client.pub_key());
    p256_hybrid_client_share.extend_from_slice(ek768.as_bytes());
    let p256_srv = SECP256R1MLKEM768
        .start_and_complete(&p256_hybrid_client_share)
        .expect("p256 hybrid server");
    let (srv_p256_pub, srv_ct768_bytes) = p256_srv.pub_key.split_at(SECP256R1_SHARE_LEN);
    let expected_p256_ss = p256_client.complete(srv_p256_pub).expect("p256 complete");
    let srv_ct768 = ml_kem_768::Ciphertext::from_bytes(srv_ct768_bytes).expect("valid mlkem768 ct");
    let expected_mlkem768_ss = MlKem768::decaps(&dk768, &srv_ct768).expect("mlkem768 decaps");
    assert_eq!(
        &p256_srv.secret.secret_bytes()[..32],
        expected_p256_ss.secret_bytes(),
        "SECP256R1MLKEM768 shared secret MUST place secp256r1 first"
    );
    assert_eq!(
        &p256_srv.secret.secret_bytes()[32..],
        expected_mlkem768_ss.expose_secret(),
        "SECP256R1MLKEM768 shared secret MUST place ML-KEM-768 second"
    );

    let (ek1024, dk1024) =
        quantaegis_ml_kem::MlKem1024::keygen(&mut rng).expect("mlkem1024 keygen");
    let p384_client = SECP384R1.start().expect("p384 start");
    let mut p384_hybrid_client_share = Vec::with_capacity(SECP384R1MLKEM1024_CLIENT_SHARE_LEN);
    p384_hybrid_client_share.extend_from_slice(p384_client.pub_key());
    p384_hybrid_client_share.extend_from_slice(ek1024.as_bytes());
    let p384_srv = SECP384R1MLKEM1024
        .start_and_complete(&p384_hybrid_client_share)
        .expect("p384 hybrid server");
    let (srv_p384_pub, srv_ct1024_bytes) = p384_srv.pub_key.split_at(SECP384R1_SHARE_LEN);
    let expected_p384_ss = p384_client.complete(srv_p384_pub).expect("p384 complete");
    let srv_ct1024 = quantaegis_ml_kem::ml_kem_1024::Ciphertext::from_bytes(srv_ct1024_bytes)
        .expect("valid mlkem1024 ct");
    let expected_mlkem1024_ss =
        quantaegis_ml_kem::MlKem1024::decaps(&dk1024, &srv_ct1024).expect("mlkem1024 decaps");
    assert_eq!(
        &p384_srv.secret.secret_bytes()[..48],
        expected_p384_ss.secret_bytes(),
        "SECP384R1MLKEM1024 shared secret MUST place secp384r1 first"
    );
    assert_eq!(
        &p384_srv.secret.secret_bytes()[48..],
        expected_mlkem1024_ss.expose_secret(),
        "SECP384R1MLKEM1024 shared secret MUST place ML-KEM-1024 second"
    );
}
