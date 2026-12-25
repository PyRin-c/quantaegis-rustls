//! M3 Pure-Rust integration tests for ML-DSA-44/65/87 authentication, RFC 9881 PKCS#8
//! (`seed`, `expandedKey`, `both`, negative ASN.1), mTLS, and `PqcStrict` enforcement.

#![allow(clippy::expect_used)]

use std::io::{Read, Write};
use std::sync::Arc;

use quantaegis_ml_dsa::{MlDsa44, MlDsa65, MlDsa87};
use quantaegis_rustls::{
    CertificatePolicy, Error, OsSecureRandom, ResumptionPolicy, TlsPolicy, TlsProfile,
    capabilities, client_config_with_roots, client_config_with_roots_and_client_auth,
    provider_with_policy, server_config_with_client_auth, server_config_with_single_cert,
};
use rustls::crypto::SupportedKxGroup;
use rustls::{
    CipherSuite, ClientConnection, Error as RustlsError, InconsistentKeys, NamedGroup,
    ProtocolVersion, RootCertStore, ServerConnection, SignatureScheme,
};
use rustls_pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName};

// ---------------------------------------------------------------------------
// Minimal Pure-Rust DER / RFC 5280 X.509 v3 / RFC 9881 PKCS#8 test helpers
// ---------------------------------------------------------------------------

const OID_ML_DSA_44: &[u8] = &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x11];
const OID_ML_DSA_65: &[u8] = &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x12];
const OID_ML_DSA_87: &[u8] = &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x13];

fn der_tlv(tag: u8, value: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(value.len() + 6);
    out.push(tag);
    let len = value.len();
    if len < 128 {
        out.push(u8::try_from(len).expect("len < 128"));
    } else if len <= 0xFF {
        out.push(0x81);
        out.push(u8::try_from(len).expect("len <= 255"));
    } else if len <= 0xFFFF {
        out.push(0x82);
        let bytes = u16::try_from(len).expect("len <= 65535").to_be_bytes();
        out.extend_from_slice(&bytes);
    } else {
        out.push(0x83);
        let bytes = u32::try_from(len).expect("len fits u32").to_be_bytes();
        out.extend_from_slice(&bytes[1..]);
    }
    out.extend_from_slice(value);
    out
}

fn der_seq(parts: &[&[u8]]) -> Vec<u8> {
    let mut body = Vec::new();
    for part in parts {
        body.extend_from_slice(part);
    }
    der_tlv(0x30, &body)
}

fn der_bit_string(bytes: &[u8]) -> Vec<u8> {
    let mut body = Vec::with_capacity(bytes.len() + 1);
    body.push(0x00);
    body.extend_from_slice(bytes);
    der_tlv(0x03, &body)
}

fn der_alg_id(oid: &[u8]) -> Vec<u8> {
    let oid_tlv = der_tlv(0x06, oid);
    der_seq(&[&oid_tlv])
}

fn der_name_cn(cn: &str) -> Vec<u8> {
    // SEQUENCE { SET { SEQUENCE { OID(2.5.4.3), UTF8String(cn) } } }
    let oid_cn = der_tlv(0x06, &[0x55, 0x04, 0x03]);
    let val = der_tlv(0x0C, cn.as_bytes());
    let atv = der_seq(&[&oid_cn, &val]);
    let rdn = der_tlv(0x31, &atv);
    der_seq(&[&rdn])
}

fn der_validity() -> Vec<u8> {
    // UTCTime: 2025-01-01 to 2035-01-01
    let not_before = der_tlv(0x17, b"250101000000Z");
    let not_after = der_tlv(0x17, b"350101000000Z");
    der_seq(&[&not_before, &not_after])
}

fn der_ext(oid: &[u8], critical: bool, value: &[u8]) -> Vec<u8> {
    let oid_tlv = der_tlv(0x06, oid);
    let val_tlv = der_tlv(0x04, value);
    if critical {
        let crit = der_tlv(0x01, &[0xFF]);
        der_seq(&[&oid_tlv, &crit, &val_tlv])
    } else {
        der_seq(&[&oid_tlv, &val_tlv])
    }
}

fn der_extensions(is_ca: bool, dns_name: Option<&str>) -> Vec<u8> {
    let mut exts = Vec::new();
    // basicConstraints (2.5.29.19)
    let bc_val = if is_ca {
        let ca_true = der_tlv(0x01, &[0xFF]);
        der_seq(&[&ca_true])
    } else {
        der_seq(&[])
    };
    exts.push(der_ext(&[0x55, 0x1D, 0x13], true, &bc_val));

    // keyUsage (2.5.29.15)
    let ku_val = if is_ca {
        // keyCertSign (bit 5) + cRLSign (bit 6) -> 0x06, 1 unused bit
        der_tlv(0x03, &[0x01, 0x06])
    } else {
        // digitalSignature (bit 0) -> 0x80, 7 unused bits
        der_tlv(0x03, &[0x07, 0x80])
    };
    exts.push(der_ext(&[0x55, 0x1D, 0x0F], true, &ku_val));

    if !is_ca {
        // extKeyUsage (2.5.29.37): serverAuth (1.3.6.1.5.5.7.3.1) + clientAuth (1.3.6.1.5.5.7.3.2)
        let server_auth = der_tlv(0x06, &[0x2B, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x01]);
        let client_auth = der_tlv(0x06, &[0x2B, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x02]);
        let eku_seq = der_seq(&[&server_auth, &client_auth]);
        exts.push(der_ext(&[0x55, 0x1D, 0x25], false, &eku_seq));
    }

    if let Some(dns) = dns_name {
        // subjectAltName (2.5.29.17): dNSName [2] IMPLICIT IA5String
        let dname = der_tlv(0x82, dns.as_bytes());
        let san_seq = der_seq(&[&dname]);
        exts.push(der_ext(&[0x55, 0x1D, 0x11], false, &san_seq));
    }

    let refs: Vec<&[u8]> = exts.iter().map(Vec::as_slice).collect();
    let seq = der_seq(&refs);
    der_tlv(0xA3, &seq)
}

#[derive(Clone, Copy)]
enum MlDsaKind {
    Dsa44,
    Dsa65,
    Dsa87,
}

impl MlDsaKind {
    fn oid(self) -> &'static [u8] {
        match self {
            Self::Dsa44 => OID_ML_DSA_44,
            Self::Dsa65 => OID_ML_DSA_65,
            Self::Dsa87 => OID_ML_DSA_87,
        }
    }
}

struct MlDsaTestKey {
    kind: MlDsaKind,
    seed: [u8; 32],
    vk_bytes: Vec<u8>,
    sk_bytes: Vec<u8>,
}

impl MlDsaTestKey {
    fn generate(kind: MlDsaKind) -> Self {
        let mut seed = [0u8; 32];
        OsSecureRandom::fill_bytes(&mut seed).expect("OS RNG");
        let (vk_bytes, sk_bytes) = match kind {
            MlDsaKind::Dsa44 => {
                let (vk, sk) = MlDsa44::from_seed(&seed);
                (vk.as_bytes().to_vec(), sk.expose_bytes().to_vec())
            }
            MlDsaKind::Dsa65 => {
                let (vk, sk) = MlDsa65::from_seed(&seed);
                (vk.as_bytes().to_vec(), sk.expose_bytes().to_vec())
            }
            MlDsaKind::Dsa87 => {
                let (vk, sk) = MlDsa87::from_seed(&seed);
                (vk.as_bytes().to_vec(), sk.expose_bytes().to_vec())
            }
        };
        Self {
            kind,
            seed,
            vk_bytes,
            sk_bytes,
        }
    }

    fn sign_pure(&self, msg: &[u8]) -> Vec<u8> {
        let mut rng = OsSecureRandom;
        match self.kind {
            MlDsaKind::Dsa44 => {
                let (_, sk) = MlDsa44::from_seed(&self.seed);
                sk.sign(msg, &[], &mut rng)
                    .expect("sign 44")
                    .as_bytes()
                    .to_vec()
            }
            MlDsaKind::Dsa65 => {
                let (_, sk) = MlDsa65::from_seed(&self.seed);
                sk.sign(msg, &[], &mut rng)
                    .expect("sign 65")
                    .as_bytes()
                    .to_vec()
            }
            MlDsaKind::Dsa87 => {
                let (_, sk) = MlDsa87::from_seed(&self.seed);
                sk.sign(msg, &[], &mut rng)
                    .expect("sign 87")
                    .as_bytes()
                    .to_vec()
            }
        }
    }

    fn pkcs8_seed_der(&self) -> PrivateKeyDer<'static> {
        let version = der_tlv(0x02, &[0x00]);
        let alg = der_alg_id(self.kind.oid());
        let seed_choice = der_tlv(0x80, &self.seed);
        let pk_octet = der_tlv(0x04, &seed_choice);
        PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(der_seq(&[
            &version, &alg, &pk_octet,
        ])))
    }

    fn pkcs8_expanded_der(&self) -> PrivateKeyDer<'static> {
        let version = der_tlv(0x02, &[0x00]);
        let alg = der_alg_id(self.kind.oid());
        let exp_choice = der_tlv(0x04, &self.sk_bytes);
        let pk_octet = der_tlv(0x04, &exp_choice);
        PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(der_seq(&[
            &version, &alg, &pk_octet,
        ])))
    }

    fn pkcs8_both_der(&self) -> PrivateKeyDer<'static> {
        let version = der_tlv(0x02, &[0x00]);
        let alg = der_alg_id(self.kind.oid());
        let s_tlv = der_tlv(0x04, &self.seed);
        let e_tlv = der_tlv(0x04, &self.sk_bytes);
        let both_choice = der_seq(&[&s_tlv, &e_tlv]);
        let pk_octet = der_tlv(0x04, &both_choice);
        PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(der_seq(&[
            &version, &alg, &pk_octet,
        ])))
    }

    fn pkcs8_v2_seed_der(&self) -> PrivateKeyDer<'static> {
        let version = der_tlv(0x02, &[0x01]);
        let alg = der_alg_id(self.kind.oid());
        let seed_choice = der_tlv(0x80, &self.seed);
        let pk_octet = der_tlv(0x04, &seed_choice);
        let mut pub_body = Vec::with_capacity(self.vk_bytes.len() + 1);
        pub_body.push(0x00);
        pub_body.extend_from_slice(&self.vk_bytes);
        let pub_field = der_tlv(0x81, &pub_body);
        PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(der_seq(&[
            &version, &alg, &pk_octet, &pub_field,
        ])))
    }
}

fn build_mldsa_cert(
    serial: u8,
    issuer_cn: &str,
    subject_cn: &str,
    is_ca: bool,
    dns_name: Option<&str>,
    subject_key: &MlDsaTestKey,
    issuer_key: &MlDsaTestKey,
) -> CertificateDer<'static> {
    let version = der_tlv(0xA0, &der_tlv(0x02, &[0x02])); // v3
    let serial_tlv = der_tlv(0x02, &[serial]);
    let sig_alg = der_alg_id(issuer_key.kind.oid());
    let issuer = der_name_cn(issuer_cn);
    let validity = der_validity();
    let subject = der_name_cn(subject_cn);
    let spki_alg = der_alg_id(subject_key.kind.oid());
    let spki_pk = der_bit_string(&subject_key.vk_bytes);
    let spki = der_seq(&[&spki_alg, &spki_pk]);
    let extensions = der_extensions(is_ca, dns_name);

    let tbs = der_seq(&[
        &version,
        &serial_tlv,
        &sig_alg,
        &issuer,
        &validity,
        &subject,
        &spki,
        &extensions,
    ]);
    let sig_bytes = issuer_key.sign_pure(&tbs);
    let sig_bs = der_bit_string(&sig_bytes);
    CertificateDer::from(der_seq(&[&tbs, &sig_alg, &sig_bs]))
}

struct MlDsaPki {
    roots: RootCertStore,
    leaf_cert: CertificateDer<'static>,
    leaf_key: MlDsaTestKey,
}

fn generate_mldsa_pki(kind: MlDsaKind, ca_cn: &str, dns_name: &str) -> MlDsaPki {
    let ca_key = MlDsaTestKey::generate(kind);
    let ca_cert = build_mldsa_cert(1, ca_cn, ca_cn, true, None, &ca_key, &ca_key);

    let leaf_key = MlDsaTestKey::generate(kind);
    let leaf_cert = build_mldsa_cert(
        2,
        ca_cn,
        dns_name,
        false,
        Some(dns_name),
        &leaf_key,
        &ca_key,
    );

    let mut roots = RootCertStore::empty();
    roots.add(ca_cert).expect("add ML-DSA root");

    MlDsaPki {
        roots,
        leaf_cert,
        leaf_key,
    }
}

fn run_handshake(
    client: &mut ClientConnection,
    server: &mut ServerConnection,
) -> Result<(), RustlsError> {
    for _ in 0..16 {
        let mut progressed = false;
        if client.wants_write() {
            let mut buf = Vec::new();
            client.write_tls(&mut buf).expect("c write");
            if !buf.is_empty() {
                progressed = true;
                let mut cur = buf.as_slice();
                while !cur.is_empty() {
                    let n = server.read_tls(&mut cur).expect("s read");
                    server.process_new_packets()?;
                    if n == 0 {
                        break;
                    }
                }
            }
        }
        if server.wants_write() {
            let mut buf = Vec::new();
            server.write_tls(&mut buf).expect("s write");
            if !buf.is_empty() {
                progressed = true;
                let mut cur = buf.as_slice();
                while !cur.is_empty() {
                    let n = client.read_tls(&mut cur).expect("c read");
                    client.process_new_packets()?;
                    if n == 0 {
                        break;
                    }
                }
            }
        }
        if !client.is_handshaking() && !server.is_handshaking() && !progressed {
            return Ok(());
        }
        if !progressed {
            break;
        }
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Positive M3 tests: PqcStrict (ML-DSA-65 / ML-DSA-87), RFC 9881 formats, mTLS
// ---------------------------------------------------------------------------

#[test]
fn pqc_strict_tls13_handshake_with_mldsa65_and_mldsa87_all_pkcs8_forms() {
    for (kind, label) in [
        (MlDsaKind::Dsa65, "ML-DSA-65"),
        (MlDsaKind::Dsa87, "ML-DSA-87"),
    ] {
        let pki = generate_mldsa_pki(kind, &format!("QuantAegis {label} CA"), "localhost");
        let strict = TlsPolicy::pqc_strict();

        for (fmt_name, key_der) in [
            ("seed", pki.leaf_key.pkcs8_seed_der()),
            ("expandedKey", pki.leaf_key.pkcs8_expanded_der()),
            ("both", pki.leaf_key.pkcs8_both_der()),
            ("v2-seed-with-pub", pki.leaf_key.pkcs8_v2_seed_der()),
        ] {
            let client_cfg = Arc::new(
                client_config_with_roots(&strict, pki.roots.clone()).expect("pqc_strict client"),
            );
            let server_cfg = Arc::new(
                server_config_with_single_cert(&strict, vec![pki.leaf_cert.clone()], key_der)
                    .expect("pqc_strict server"),
            );

            let mut client =
                ClientConnection::new(client_cfg, ServerName::try_from("localhost").expect("dns"))
                    .expect("client");
            let mut server = ServerConnection::new(server_cfg).expect("server");
            run_handshake(&mut client, &mut server).expect("PqcStrict ML-DSA handshake succeeds");

            assert_eq!(
                client.protocol_version(),
                Some(ProtocolVersion::TLSv1_3),
                "{label}/{fmt_name}"
            );
            assert_eq!(
                client
                    .negotiated_key_exchange_group()
                    .map(SupportedKxGroup::name),
                Some(NamedGroup::X25519MLKEM768),
                "{label}/{fmt_name}"
            );
            assert_eq!(
                client.negotiated_cipher_suite().map(|s| s.suite()),
                Some(CipherSuite::TLS13_AES_256_GCM_SHA384),
                "{label}/{fmt_name}"
            );

            client
                .writer()
                .write_all(b"full-pqc-payload")
                .expect("client write");
            let mut wire = Vec::new();
            client.write_tls(&mut wire).expect("write_tls");
            let mut cur = wire.as_slice();
            server.read_tls(&mut cur).expect("read_tls");
            server.process_new_packets().expect("process");
            let mut got = [0u8; 16];
            server.reader().read_exact(&mut got).expect("read_exact");
            assert_eq!(&got, b"full-pqc-payload");
        }
    }
}

#[test]
fn pqc_strict_full_post_quantum_mtls_and_negative_client_auth() {
    let server_pki = generate_mldsa_pki(MlDsaKind::Dsa65, "Server ML-DSA-65 CA", "localhost");
    let client_pki = generate_mldsa_pki(MlDsaKind::Dsa65, "Client ML-DSA-65 CA", "client.local");
    let untrusted_client_pki =
        generate_mldsa_pki(MlDsaKind::Dsa65, "Untrusted Client CA", "client.local");
    let strict = TlsPolicy::pqc_strict();

    // 1. Valid ML-DSA-65 mTLS handshake under PqcStrict succeeds and exposes peer client cert.
    let server_cfg = Arc::new(
        server_config_with_client_auth(
            &strict,
            client_pki.roots.clone(),
            vec![server_pki.leaf_cert.clone()],
            server_pki.leaf_key.pkcs8_seed_der(),
        )
        .expect("mTLS server"),
    );
    let client_cfg = Arc::new(
        client_config_with_roots_and_client_auth(
            &strict,
            server_pki.roots.clone(),
            vec![client_pki.leaf_cert.clone()],
            client_pki.leaf_key.pkcs8_both_der(),
        )
        .expect("mTLS client"),
    );

    let mut client =
        ClientConnection::new(client_cfg, ServerName::try_from("localhost").expect("dns"))
            .expect("client");
    let mut server = ServerConnection::new(Arc::clone(&server_cfg)).expect("server");
    run_handshake(&mut client, &mut server).expect("PqcStrict mTLS succeeds");
    assert_eq!(server.peer_certificates().map(<[_]>::len), Some(1));

    // 2. Untrusted client CA MUST fail mTLS verification.
    let bad_client_cfg = Arc::new(
        client_config_with_roots_and_client_auth(
            &strict,
            server_pki.roots,
            vec![untrusted_client_pki.leaf_cert],
            untrusted_client_pki.leaf_key.pkcs8_seed_der(),
        )
        .expect("untrusted client cfg"),
    );
    let mut client = ClientConnection::new(
        bad_client_cfg,
        ServerName::try_from("localhost").expect("dns"),
    )
    .expect("client");
    let mut server = ServerConnection::new(server_cfg).expect("server");
    assert!(run_handshake(&mut client, &mut server).is_err());
}

#[test]
fn mldsa44_allowed_in_compatible_and_rejected_in_pqc_strict() {
    let pki = generate_mldsa_pki(MlDsaKind::Dsa44, "ML-DSA-44 CA", "localhost");
    let compat = TlsPolicy::compatible();
    let strict = TlsPolicy::pqc_strict();

    // Compatible accepts ML-DSA-44.
    let client_cfg =
        Arc::new(client_config_with_roots(&compat, pki.roots.clone()).expect("client"));
    let server_cfg = Arc::new(
        server_config_with_single_cert(
            &compat,
            vec![pki.leaf_cert.clone()],
            pki.leaf_key.pkcs8_seed_der(),
        )
        .expect("server"),
    );
    let mut client =
        ClientConnection::new(client_cfg, ServerName::try_from("localhost").expect("dns"))
            .expect("client");
    let mut server = ServerConnection::new(Arc::clone(&server_cfg)).expect("server");
    run_handshake(&mut client, &mut server).expect("ML-DSA-44 succeeds under Compatible");

    // PqcStrict rejects ML-DSA-44 private keys at load time (Category 3+ required).
    assert!(
        server_config_with_single_cert(&strict, vec![pki.leaf_cert], pki.leaf_key.pkcs8_seed_der())
            .is_err()
    );

    // PqcStrict client rejects a Compatible server presenting an ML-DSA-44 cert.
    let strict_client =
        Arc::new(client_config_with_roots(&strict, pki.roots).expect("strict client"));
    let mut client = ClientConnection::new(
        strict_client,
        ServerName::try_from("localhost").expect("dns"),
    )
    .expect("client");
    let mut server = ServerConnection::new(server_cfg).expect("server");
    assert!(run_handshake(&mut client, &mut server).is_err());
}

#[test]
fn rfc9881_negative_pkcs8_decoding_and_spki_mismatch_detection() {
    let pki = generate_mldsa_pki(MlDsaKind::Dsa65, "Neg ML-DSA-65 CA", "localhost");
    let other_key = MlDsaTestKey::generate(MlDsaKind::Dsa65);
    let strict = TlsPolicy::pqc_strict();

    // 1. Mismatched ML-DSA certificate / private key caught immediately via SigningKey::public_key().
    let mismatch =
        server_config_with_single_cert(&strict, vec![pki.leaf_cert], other_key.pkcs8_seed_der());
    assert!(matches!(
        mismatch,
        Err(Error::TlsConfig(RustlsError::InconsistentKeys(
            InconsistentKeys::KeyMismatch
        )))
    ));

    let kp = provider_with_policy(&strict)
        .expect("strict provider")
        .key_provider;

    // 2. RFC 9881: AlgorithmIdentifier with forbidden NULL parameter MUST be rejected.
    let version = der_tlv(0x02, &[0x00]);
    let oid_tlv = der_tlv(0x06, OID_ML_DSA_65);
    let null_tlv = der_tlv(0x05, &[]);
    let bad_alg = der_seq(&[&oid_tlv, &null_tlv]);
    let seed_choice = der_tlv(0x80, &pki.leaf_key.seed);
    let pk_octet = der_tlv(0x04, &seed_choice);
    let der_with_null = der_seq(&[&version, &bad_alg, &pk_octet]);
    assert!(
        kp.load_private_key(PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(
            der_with_null
        )))
        .is_err()
    );

    // 3. RFC 9881 `both` with tampered expandedKey MUST fail constant-time consistency check.
    let good_alg = der_alg_id(OID_ML_DSA_65);
    let mut bad_expanded = pki.leaf_key.sk_bytes.clone();
    bad_expanded[0] ^= 0x01;
    let s_tlv = der_tlv(0x04, &pki.leaf_key.seed);
    let e_tlv = der_tlv(0x04, &bad_expanded);
    let bad_both = der_seq(&[&s_tlv, &e_tlv]);
    let bad_both_der = der_seq(&[&version, &good_alg, &der_tlv(0x04, &bad_both)]);
    assert!(
        kp.load_private_key(PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(bad_both_der)))
            .is_err()
    );

    // 4. RFC 5958 v2 without [1] publicKey MUST be rejected.
    let v2 = der_tlv(0x02, &[0x01]);
    let bad_v2_der = der_seq(&[&v2, &good_alg, &pk_octet]);
    assert!(
        kp.load_private_key(PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(bad_v2_der)))
            .is_err()
    );

    // 5. capabilities() for PqcStrict reports full PQC auth truthfully.
    let caps = capabilities(&strict).expect("pqc_strict caps");
    assert_eq!(caps.profile, TlsProfile::PqcStrict);
    assert!(!caps.classical_authentication);
    assert_eq!(
        caps.signature_schemes,
        vec![SignatureScheme::ML_DSA_65, SignatureScheme::ML_DSA_87]
    );
    assert_eq!(caps.resumption, ResumptionPolicy::Disabled);

    // HybridRequired + PostQuantumOnly also uses PQC-only auth while keeping hybrid-only KX.
    let hybrid_pqc =
        TlsPolicy::hybrid_required().with_certificates(CertificatePolicy::PostQuantumOnly);
    let hybrid_pqc_caps = capabilities(&hybrid_pqc).expect("hybrid+pqc caps");
    assert!(!hybrid_pqc_caps.classical_authentication);
    assert_eq!(
        hybrid_pqc_caps.kx_groups,
        vec![
            NamedGroup::X25519MLKEM768,
            NamedGroup::secp256r1MLKEM768,
            NamedGroup::secp384r1MLKEM1024,
        ]
    );
}
