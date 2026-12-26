//! Integration and negative tests for:
//! - Custom `ResolvesServerCert` (SNI multi-host) TCP and QUIC server builders
//! - Thread-local zeroized ML-DSA signing workspace reuse across parameter sets
//! - Opt-in Pure-Rust RSA server signing (`feature = "rsa-signing"`)
//! - Opt-in safe TLS 1.2 ECDHE + AEAD fallback (`feature = "tls12"`)

#![allow(clippy::expect_used)]

use std::collections::HashMap;
use std::io::{Read, Write};
use std::sync::Arc;

use ed25519_dalek::Signer as _;
use quantaegis_ml_dsa::{MlDsa44, MlDsa65, MlDsa87, ml_dsa_44, ml_dsa_65, ml_dsa_87};
use quantaegis_rustls::key_provider::QuantAegisKeyProvider;
use quantaegis_rustls::{
    OsSecureRandom, TlsPolicy, client_config_with_roots, provider_with_policy,
    quic_server_config_with_cert_resolver, server_config_with_cert_resolver,
    server_config_with_single_cert,
};
use rcgen::{
    CertificateParams, PKCS_ED25519, PublicKeyData, SignatureAlgorithm,
    SigningKey as RcgenSigningKey,
};
use rustls::crypto::KeyProvider;
use rustls::server::{ClientHello, ResolvesServerCert};
use rustls::sign::CertifiedKey;
use rustls::{
    CipherSuite, ClientConnection, NamedGroup, ProtocolVersion, RootCertStore, ServerConnection,
};
use rustls_pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName};

struct PureEd25519Key {
    signing: ed25519_dalek::SigningKey,
    public_raw: [u8; 32],
}

impl PureEd25519Key {
    fn generate() -> Self {
        let mut seed = [0u8; 32];
        OsSecureRandom::fill_bytes(&mut seed).expect("OS RNG succeeds");
        let signing = ed25519_dalek::SigningKey::from_bytes(&seed);
        let public_raw = signing.verifying_key().to_bytes();
        Self {
            signing,
            public_raw,
        }
    }

    fn private_key_der(&self) -> PrivateKeyDer<'static> {
        const ED25519_PKCS8_PREFIX: [u8; 16] = [
            0x30, 0x2e, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x04, 0x22,
            0x04, 0x20,
        ];
        let mut der = Vec::with_capacity(48);
        der.extend_from_slice(&ED25519_PKCS8_PREFIX);
        der.extend_from_slice(&self.signing.to_bytes());
        PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(der))
    }
}

impl PublicKeyData for PureEd25519Key {
    fn der_bytes(&self) -> &[u8] {
        &self.public_raw
    }

    fn algorithm(&self) -> &'static SignatureAlgorithm {
        &PKCS_ED25519
    }
}

impl RcgenSigningKey for PureEd25519Key {
    fn sign(&self, msg: &[u8]) -> Result<Vec<u8>, rcgen::Error> {
        Ok(self.signing.sign(msg).to_bytes().to_vec())
    }
}

#[derive(Debug)]
struct SniMapResolver {
    certs: HashMap<String, Arc<CertifiedKey>>,
}

impl ResolvesServerCert for SniMapResolver {
    fn resolve(&self, client_hello: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        let sni = client_hello.server_name()?;
        self.certs.get(sni).cloned()
    }
}

fn generate_ed25519_cert(host: &str) -> (CertificateDer<'static>, PrivateKeyDer<'static>) {
    let key = PureEd25519Key::generate();
    let mut params = CertificateParams::new(vec![host.to_string()]).expect("cert params");
    params.serial_number = Some(rcgen::SerialNumber::from(1u64));
    let cert = params.self_signed(&key).expect("self signed");
    (cert.der().clone(), key.private_key_der())
}

fn complete_tls_handshake(
    client: &mut ClientConnection,
    server: &mut ServerConnection,
) -> Result<(), rustls::Error> {
    let mut c2s = Vec::new();
    let mut s2c = Vec::new();

    for _ in 0..32 {
        c2s.clear();
        let _ = client.write_tls(&mut c2s);
        if !c2s.is_empty() {
            let mut slice = c2s.as_slice();
            while !slice.is_empty() {
                let n = server.read_tls(&mut slice).unwrap_or(0);
                if n == 0 {
                    break;
                }
                server.process_new_packets()?;
            }
        }

        s2c.clear();
        let _ = server.write_tls(&mut s2c);
        if !s2c.is_empty() {
            let mut slice = s2c.as_slice();
            while !slice.is_empty() {
                let n = client.read_tls(&mut slice).unwrap_or(0);
                if n == 0 {
                    break;
                }
                client.process_new_packets()?;
            }
        }

        if !client.is_handshaking() && !server.is_handshaking() {
            return Ok(());
        }
    }
    Err(rustls::Error::General("handshake did not converge".into()))
}

fn exchange_app_data(client: &mut ClientConnection, server: &mut ServerConnection, payload: &[u8]) {
    client.writer().write_all(payload).expect("client write");
    let mut wire = Vec::new();
    client.write_tls(&mut wire).expect("client write_tls");
    let mut slice = wire.as_slice();
    server.read_tls(&mut slice).expect("server read_tls");
    server.process_new_packets().expect("server process");

    let mut received = vec![0u8; payload.len()];
    server
        .reader()
        .read_exact(&mut received)
        .expect("server read_exact");
    assert_eq!(received, payload);

    let reply = b"ack-from-server";
    server.writer().write_all(reply).expect("server write");
    wire.clear();
    server.write_tls(&mut wire).expect("server write_tls");
    let mut slice = wire.as_slice();
    client.read_tls(&mut slice).expect("client read_tls");
    client.process_new_packets().expect("client process");

    let mut client_recv = vec![0u8; reply.len()];
    client
        .reader()
        .read_exact(&mut client_recv)
        .expect("client read_exact");
    assert_eq!(client_recv, reply);
}

#[test]
fn sni_cert_resolver_selects_distinct_certificates_and_rejects_unknown_sni() {
    let policy = TlsPolicy::hybrid_required();
    let provider = provider_with_policy(&policy).expect("provider");

    let (alpha_cert, alpha_key) = generate_ed25519_cert("alpha.example");
    let (beta_cert, beta_key) = generate_ed25519_cert("beta.example");

    let alpha_ck = Arc::new(CertifiedKey::new(
        vec![alpha_cert.clone()],
        provider
            .key_provider
            .load_private_key(alpha_key)
            .expect("alpha key"),
    ));
    let beta_ck = Arc::new(CertifiedKey::new(
        vec![beta_cert.clone()],
        provider
            .key_provider
            .load_private_key(beta_key)
            .expect("beta key"),
    ));

    let mut map = HashMap::new();
    map.insert("alpha.example".to_string(), alpha_ck);
    map.insert("beta.example".to_string(), beta_ck);
    let resolver = Arc::new(SniMapResolver { certs: map });

    let server_cfg = Arc::new(
        server_config_with_cert_resolver(&policy, resolver).expect("server_config_with_resolver"),
    );

    let mut roots = RootCertStore::empty();
    roots.add(alpha_cert).expect("add alpha");
    roots.add(beta_cert).expect("add beta");
    let client_cfg = Arc::new(client_config_with_roots(&policy, roots).expect("client cfg"));

    for host in ["alpha.example", "beta.example"] {
        let mut client = ClientConnection::new(
            Arc::clone(&client_cfg),
            ServerName::try_from(host).expect("sni"),
        )
        .expect("client conn");
        let mut server = ServerConnection::new(Arc::clone(&server_cfg)).expect("server conn");
        complete_tls_handshake(&mut client, &mut server).expect("handshake");
        assert_eq!(client.protocol_version(), Some(ProtocolVersion::TLSv1_3));
        assert_eq!(
            client
                .negotiated_key_exchange_group()
                .map(rustls::crypto::SupportedKxGroup::name),
            Some(NamedGroup::X25519MLKEM768)
        );
        exchange_app_data(&mut client, &mut server, host.as_bytes());
    }

    // Unknown SNI must fail closed.
    let mut unknown_client = ClientConnection::new(
        Arc::clone(&client_cfg),
        ServerName::try_from("unknown.example").expect("sni"),
    )
    .expect("client conn");
    let mut server = ServerConnection::new(Arc::clone(&server_cfg)).expect("server conn");
    assert!(complete_tls_handshake(&mut unknown_client, &mut server).is_err());
}

#[test]
fn pqc_strict_cert_resolver_rejects_classical_and_mldsa44_keys_fail_closed() {
    let compat_provider = provider_with_policy(&TlsPolicy::compatible()).expect("compat");
    let (ed_cert, ed_key) = generate_ed25519_cert("sneaky-ed.example");
    let ed_ck = Arc::new(CertifiedKey::new(
        vec![ed_cert.clone()],
        compat_provider
            .key_provider
            .load_private_key(ed_key)
            .expect("ed key"),
    ));

    let (mldsa44_ca, mldsa44_leaf, mldsa44_key) = generate_mldsa44_pki("sneaky-mldsa44.example");
    let mldsa44_certified = Arc::new(CertifiedKey::new(
        vec![mldsa44_leaf],
        compat_provider
            .key_provider
            .load_private_key(mldsa44_key)
            .expect("mldsa44 key"),
    ));

    let mut map = HashMap::new();
    map.insert("sneaky-ed.example".to_string(), ed_ck);
    map.insert("sneaky-mldsa44.example".to_string(), mldsa44_certified);
    let resolver: Arc<dyn ResolvesServerCert> = Arc::new(SniMapResolver { certs: map });

    let strict_server_cfg = Arc::new(
        server_config_with_cert_resolver(&TlsPolicy::pqc_strict(), Arc::clone(&resolver))
            .expect("strict server cfg"),
    );

    let mut roots = RootCertStore::empty();
    roots.add(ed_cert).expect("root");
    roots.add(mldsa44_ca).expect("mldsa44 ca");
    let client_cfg =
        Arc::new(client_config_with_roots(&TlsPolicy::compatible(), roots).expect("client cfg"));

    for host in ["sneaky-ed.example", "sneaky-mldsa44.example"] {
        let mut client = ClientConnection::new(
            Arc::clone(&client_cfg),
            ServerName::try_from(host).expect("sni"),
        )
        .expect("client");
        let mut server = ServerConnection::new(Arc::clone(&strict_server_cfg)).expect("server");
        assert!(
            complete_tls_handshake(&mut client, &mut server).is_err(),
            "PqcStrict PolicyEnforcingCertResolver must reject {host}"
        );
    }

    // Control check: the exact same ML-DSA-44 resolver entry succeeds under Compatible policy.
    let compat_server_cfg = Arc::new(
        server_config_with_cert_resolver(&TlsPolicy::compatible(), resolver)
            .expect("compat server cfg"),
    );
    let mut client = ClientConnection::new(
        client_cfg,
        ServerName::try_from("sneaky-mldsa44.example").expect("sni"),
    )
    .expect("client");
    let mut server = ServerConnection::new(compat_server_cfg).expect("server");
    complete_tls_handshake(&mut client, &mut server)
        .expect("ML-DSA-44 succeeds under Compatible policy");
    exchange_app_data(&mut client, &mut server, b"mldsa44-compatible-ok");
}

#[test]
fn compatible_for_quic_is_rejected_by_tcp_builders_and_accepted_for_quic() {
    let quic_compat = TlsPolicy::compatible().for_quic();
    assert!(quic_compat.is_quic());

    let (cert, key) = generate_ed25519_cert("quic-compat.example");
    let mut roots = RootCertStore::empty();
    roots.add(cert.clone()).expect("root");

    assert!(client_config_with_roots(&quic_compat, roots).is_err());
    assert!(
        server_config_with_single_cert(&quic_compat, vec![cert.clone()], key.clone_key()).is_err()
    );

    let provider = provider_with_policy(&quic_compat).expect("provider");
    let ck = Arc::new(CertifiedKey::new(
        vec![cert],
        provider
            .key_provider
            .load_private_key(key)
            .expect("load key"),
    ));
    let mut map = HashMap::new();
    map.insert("quic-compat.example".to_string(), ck);
    let resolver: Arc<dyn ResolvesServerCert> = Arc::new(SniMapResolver { certs: map });

    assert!(server_config_with_cert_resolver(&quic_compat, Arc::clone(&resolver)).is_err());
    assert!(quic_server_config_with_cert_resolver(&quic_compat, resolver).is_ok());
}

#[test]
fn quic_cert_resolver_preserves_in_handshake_256bit_enforcement() {
    let policy = TlsPolicy::hybrid_required().for_quic();
    let provider = provider_with_policy(&policy).expect("provider");
    let (cert, key) = generate_ed25519_cert("quic-sni.example");

    let ck = Arc::new(CertifiedKey::new(
        vec![cert.clone()],
        provider
            .key_provider
            .load_private_key(key)
            .expect("load key"),
    ));
    let mut map = HashMap::new();
    map.insert("quic-sni.example".to_string(), ck);
    let resolver = Arc::new(SniMapResolver { certs: map });

    let server_cfg = Arc::new(
        quic_server_config_with_cert_resolver(&policy, resolver).expect("quic server config"),
    );

    // Build a malicious client offering ONLY TLS_AES_128_GCM_SHA256.
    let mut aes128_provider = provider_with_policy(&TlsPolicy::compatible()).expect("compat");
    aes128_provider
        .cipher_suites
        .retain(|s| s.suite() == CipherSuite::TLS13_AES_128_GCM_SHA256);

    let mut roots = RootCertStore::empty();
    roots.add(cert).expect("add cert");
    let client_cfg = Arc::new(
        rustls::ClientConfig::builder_with_provider(Arc::new(aes128_provider))
            .with_protocol_versions(&[&rustls::version::TLS13])
            .expect("tls13")
            .with_root_certificates(roots)
            .with_no_client_auth(),
    );

    let mut client = rustls::quic::ClientConnection::new(
        client_cfg,
        rustls::quic::Version::V1,
        ServerName::try_from("quic-sni.example").expect("sni"),
        vec![1, 2, 3, 4],
    )
    .expect("quic client");
    let mut server = rustls::quic::ServerConnection::new(
        server_cfg,
        rustls::quic::Version::V1,
        vec![5, 6, 7, 8],
    )
    .expect("quic server");

    let mut buf = Vec::new();
    let _ = client.write_hs(&mut buf);
    assert!(
        server
            .read_hs_in_space(&buf, rustls::quic::Space::Initial)
            .is_err()
    );
}

#[test]
fn mldsa_thread_local_workspace_reuses_safely_across_parameter_sets() {
    let mut seed = [0u8; 32];
    OsSecureRandom::fill_bytes(&mut seed).expect("seed");

    let pkcs8_44 = pkcs8_wrap_mldsa_seed(
        &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x11],
        &seed,
    );
    let pkcs8_65 = pkcs8_wrap_mldsa_seed(
        &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x12],
        &seed,
    );
    let pkcs8_87 = pkcs8_wrap_mldsa_seed(
        &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x13],
        &seed,
    );

    let loaded_44 = QuantAegisKeyProvider
        .load_private_key(PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(pkcs8_44)))
        .expect("load 44");
    let loaded_65 = QuantAegisKeyProvider
        .load_private_key(PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(pkcs8_65)))
        .expect("load 65");
    let loaded_87 = QuantAegisKeyProvider
        .load_private_key(PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(pkcs8_87)))
        .expect("load 87");

    let signer_44 = loaded_44
        .choose_scheme(&[rustls::SignatureScheme::ML_DSA_44])
        .expect("signer 44");
    let signer_65 = loaded_65
        .choose_scheme(&[rustls::SignatureScheme::ML_DSA_65])
        .expect("signer 65");
    let signer_87 = loaded_87
        .choose_scheme(&[rustls::SignatureScheme::ML_DSA_87])
        .expect("signer 87");

    let (vk_44, _) = MlDsa44::from_seed(&seed);
    let (vk_65, _) = MlDsa65::from_seed(&seed);
    let (vk_87, _) = MlDsa87::from_seed(&seed);

    // Grow and reuse across all three parameter sets on the same thread and verify signatures.
    let sig_44_a = signer_44.sign(b"m1").expect("sign 44");
    assert_eq!(sig_44_a.len(), ml_dsa_44::SIG_LEN);
    let parsed_44_a = ml_dsa_44::Signature::from_bytes(&sig_44_a).expect("parse 44 sig");
    assert!(vk_44.verify(b"m1", &[], &parsed_44_a).is_ok());

    let sig_87 = signer_87.sign(b"m2").expect("sign 87");
    assert_eq!(sig_87.len(), ml_dsa_87::SIG_LEN);
    let parsed_87 = ml_dsa_87::Signature::from_bytes(&sig_87).expect("parse 87 sig");
    assert!(vk_87.verify(b"m2", &[], &parsed_87).is_ok());

    let sig_65 = signer_65.sign(b"m3").expect("sign 65");
    assert_eq!(sig_65.len(), ml_dsa_65::SIG_LEN);
    let parsed_65 = ml_dsa_65::Signature::from_bytes(&sig_65).expect("parse 65 sig");
    assert!(vk_65.verify(b"m3", &[], &parsed_65).is_ok());

    let sig_44_b = signer_44.sign(b"m4").expect("sign 44 again");
    assert_eq!(sig_44_b.len(), ml_dsa_44::SIG_LEN);
    let parsed_44_b = ml_dsa_44::Signature::from_bytes(&sig_44_b).expect("parse 44 sig 2");
    assert!(vk_44.verify(b"m4", &[], &parsed_44_b).is_ok());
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

#[allow(clippy::too_many_lines)]
fn generate_mldsa44_pki(
    host: &str,
) -> (
    CertificateDer<'static>,
    CertificateDer<'static>,
    PrivateKeyDer<'static>,
) {
    const OID_ML_DSA_44: &[u8] = &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x11];

    fn make_cert(
        serial: u8,
        issuer_cn: &str,
        subject_cn: &str,
        is_ca: bool,
        dns_name: Option<&str>,
        subject_vk: &[u8],
        issuer_sk: &ml_dsa_44::SigningKey,
    ) -> CertificateDer<'static> {
        let oid_tlv = der_tlv(0x06, OID_ML_DSA_44);
        let alg_id = der_seq(&[&oid_tlv]);
        let version = der_tlv(0xA0, &der_tlv(0x02, &[0x02]));
        let serial_tlv = der_tlv(0x02, &[serial]);

        let name = |cn: &str| {
            let oid_cn = der_tlv(0x06, &[0x55, 0x04, 0x03]);
            let val = der_tlv(0x0C, cn.as_bytes());
            let atv = der_seq(&[&oid_cn, &val]);
            let rdn = der_tlv(0x31, &atv);
            der_seq(&[&rdn])
        };

        let not_before = der_tlv(0x17, b"250101000000Z");
        let not_after = der_tlv(0x17, b"350101000000Z");
        let validity = der_seq(&[&not_before, &not_after]);
        let spki_pk = der_bit_string(subject_vk);
        let spki = der_seq(&[&alg_id, &spki_pk]);

        let ext = |oid: &[u8], critical: bool, value: &[u8]| {
            let oid_t = der_tlv(0x06, oid);
            let val_t = der_tlv(0x04, value);
            if critical {
                let crit = der_tlv(0x01, &[0xFF]);
                der_seq(&[&oid_t, &crit, &val_t])
            } else {
                der_seq(&[&oid_t, &val_t])
            }
        };

        let mut exts = Vec::new();
        let bc_val = if is_ca {
            let ca_true = der_tlv(0x01, &[0xFF]);
            der_seq(&[&ca_true])
        } else {
            der_seq(&[])
        };
        exts.push(ext(&[0x55, 0x1D, 0x13], true, &bc_val));
        let ku_val = if is_ca {
            der_tlv(0x03, &[0x01, 0x06])
        } else {
            der_tlv(0x03, &[0x07, 0x80])
        };
        exts.push(ext(&[0x55, 0x1D, 0x0F], true, &ku_val));
        if !is_ca {
            let server_auth = der_tlv(0x06, &[0x2B, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x01]);
            let eku_seq = der_seq(&[&server_auth]);
            exts.push(ext(&[0x55, 0x1D, 0x25], false, &eku_seq));
        }
        if let Some(dns) = dns_name {
            let dname = der_tlv(0x82, dns.as_bytes());
            let san_seq = der_seq(&[&dname]);
            exts.push(ext(&[0x55, 0x1D, 0x11], false, &san_seq));
        }
        let ext_refs: Vec<&[u8]> = exts.iter().map(Vec::as_slice).collect();
        let extensions = der_tlv(0xA3, &der_seq(&ext_refs));

        let issuer = name(issuer_cn);
        let subject = name(subject_cn);
        let tbs = der_seq(&[
            &version,
            &serial_tlv,
            &alg_id,
            &issuer,
            &validity,
            &subject,
            &spki,
            &extensions,
        ]);
        let mut rng = OsSecureRandom;
        let sig = issuer_sk.sign(&tbs, &[], &mut rng).expect("sign mldsa44");
        let sig_bits = der_bit_string(sig.as_bytes());
        CertificateDer::from(der_seq(&[&tbs, &alg_id, &sig_bits]))
    }

    let mut ca_seed = [0u8; 32];
    let mut leaf_seed = [0u8; 32];
    OsSecureRandom::fill_bytes(&mut ca_seed).expect("ca seed");
    OsSecureRandom::fill_bytes(&mut leaf_seed).expect("leaf seed");
    let (ca_verifying, ca_signing) = MlDsa44::from_seed(&ca_seed);
    let (leaf_verifying, _) = MlDsa44::from_seed(&leaf_seed);

    let ca_cert = make_cert(
        1,
        "Test ML-DSA-44 Root",
        "Test ML-DSA-44 Root",
        true,
        None,
        ca_verifying.as_bytes(),
        &ca_signing,
    );
    let leaf_cert = make_cert(
        2,
        "Test ML-DSA-44 Root",
        host,
        false,
        Some(host),
        leaf_verifying.as_bytes(),
        &ca_signing,
    );
    let leaf_key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(pkcs8_wrap_mldsa_seed(
        OID_ML_DSA_44,
        &leaf_seed,
    )));
    (ca_cert, leaf_cert, leaf_key)
}

fn der_tlv(tag: u8, value: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(value.len() + 6);
    out.push(tag);
    let len = value.len();
    if len < 128 {
        out.push(u8::try_from(len).expect("len < 128"));
    } else if len <= 0xFF {
        out.push(0x81);
        out.push(u8::try_from(len).expect("len <= 255"));
    } else {
        out.push(0x82);
        out.extend_from_slice(&u16::try_from(len).expect("len <= 65535").to_be_bytes());
    }
    out.extend_from_slice(value);
    out
}

fn pkcs8_wrap_mldsa_seed(oid_bytes: &[u8], seed: &[u8; 32]) -> Vec<u8> {
    let version = der_tlv(0x02, &[0x00]);
    let oid = der_tlv(0x06, oid_bytes);
    let alg_id = der_tlv(0x30, &oid);
    let seed_choice = der_tlv(0x80, seed);
    let private_key_oct = der_tlv(0x04, &seed_choice);
    let mut seq = Vec::new();
    seq.extend_from_slice(&version);
    seq.extend_from_slice(&alg_id);
    seq.extend_from_slice(&private_key_oct);
    der_tlv(0x30, &seq)
}

#[cfg(feature = "rsa-signing")]
struct PureRsa2048Key {
    private: rsa::PrivateKey,
    public_pkcs1_der: Vec<u8>,
}

#[cfg(feature = "rsa-signing")]
impl PureRsa2048Key {
    fn generate() -> Self {
        use rsa::pkcs1::EncodeRsaPublicKey as _;

        let mut rng = OsSecureRandom;
        let private = rsa::PrivateKey::new(&mut rng, 2048).expect("rsa 2048 keygen");
        let public = rsa::PublicKey::from(&private);
        let public_pkcs1_der = public.to_pkcs1_der().expect("rsa pkcs1 pub").into_vec();
        Self {
            private,
            public_pkcs1_der,
        }
    }

    fn pkcs8_der(&self) -> PrivateKeyDer<'static> {
        use rsa::pkcs8::EncodePrivateKey as _;

        PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(
            self.private
                .to_pkcs8_der()
                .expect("rsa pkcs8")
                .as_bytes()
                .to_vec(),
        ))
    }

    fn pkcs1_der(&self) -> PrivateKeyDer<'static> {
        use rsa::pkcs1::EncodeRsaPrivateKey as _;
        use rustls_pki_types::PrivatePkcs1KeyDer;

        PrivateKeyDer::Pkcs1(PrivatePkcs1KeyDer::from(
            self.private
                .to_pkcs1_der()
                .expect("rsa pkcs1")
                .as_bytes()
                .to_vec(),
        ))
    }
}

#[cfg(feature = "rsa-signing")]
impl PublicKeyData for PureRsa2048Key {
    fn der_bytes(&self) -> &[u8] {
        &self.public_pkcs1_der
    }

    fn algorithm(&self) -> &'static SignatureAlgorithm {
        &rcgen::PKCS_RSA_SHA256
    }
}

#[cfg(feature = "rsa-signing")]
impl RcgenSigningKey for PureRsa2048Key {
    fn sign(&self, msg: &[u8]) -> Result<Vec<u8>, rcgen::Error> {
        use rsa::signature::{RandomizedSigner as _, SignatureEncoding as _};

        let mut rng = OsSecureRandom;
        let signer = rsa::pkcs1v15::SigningKey::<rsa::sha2::Sha256>::new(self.private.clone());
        let sig = signer
            .try_sign_with_rng(&mut rng, msg)
            .map_err(|_| rcgen::Error::KeyGenerationUnavailable)?;
        Ok(sig.to_vec())
    }
}

#[cfg(feature = "rsa-signing")]
mod rsa_signing_tests {
    use super::*;
    use quantaegis_rustls::{Error, server_config_with_single_cert};
    use rsa::pkcs8::EncodePrivateKey;

    #[test]
    fn opt_in_rsa_signing_tls13_hybrid_handshake_and_negative_guards() {
        let rsa_key = PureRsa2048Key::generate();
        let mut params =
            CertificateParams::new(vec!["rsa-tls13.example".to_string()]).expect("params");
        params.serial_number = Some(rcgen::SerialNumber::from(2u64));
        let cert = params.self_signed(&rsa_key).expect("self signed rsa");
        let cert_der = cert.der().clone();

        // 1. Default Compatible without `.with_rsa_signing(true)` still rejects RSA keys.
        assert!(
            server_config_with_single_cert(
                &TlsPolicy::compatible(),
                vec![cert_der.clone()],
                rsa_key.pkcs8_der(),
            )
            .is_err()
        );

        // 2. PqcStrict with `.with_rsa_signing(true)` MUST fail policy validation.
        assert!(matches!(
            TlsPolicy::pqc_strict().with_rsa_signing(true).validate(),
            Err(Error::InvalidPolicy(_))
        ));

        // 3. Oversized DER (> 8 KiB) and weak 1024-bit RSA key MUST be rejected before use.
        let rsa_policy = TlsPolicy::compatible().with_rsa_signing(true);
        let rsa_provider = provider_with_policy(&rsa_policy).expect("rsa provider");
        let oversized_der = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(vec![0x30u8; 16_384]));
        assert!(
            rsa_provider
                .key_provider
                .load_private_key(oversized_der)
                .is_err()
        );

        let mut rng = OsSecureRandom;
        let weak_1024 = rsa::PrivateKey::new(&mut rng, 1024).expect("1024 keygen");
        let weak_pkcs8 = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(
            weak_1024
                .to_pkcs8_der()
                .expect("weak pkcs8")
                .as_bytes()
                .to_vec(),
        ));
        assert!(
            rsa_provider
                .key_provider
                .load_private_key(weak_pkcs8)
                .is_err()
        );

        // 4. Both PKCS#8 and PKCS#1 2048-bit RSA server keys complete TLS 1.3 + X25519MLKEM768.
        let mut roots = RootCertStore::empty();
        roots.add(cert_der.clone()).expect("add rsa root");
        let client_cfg =
            Arc::new(client_config_with_roots(&TlsPolicy::compatible(), roots).expect("client"));

        for key in [rsa_key.pkcs8_der(), rsa_key.pkcs1_der()] {
            let server_cfg = Arc::new(
                server_config_with_single_cert(&rsa_policy, vec![cert_der.clone()], key)
                    .expect("rsa server config"),
            );
            let mut client = ClientConnection::new(
                Arc::clone(&client_cfg),
                ServerName::try_from("rsa-tls13.example").expect("sni"),
            )
            .expect("client");
            let mut server = ServerConnection::new(server_cfg).expect("server");
            complete_tls_handshake(&mut client, &mut server).expect("rsa tls13 handshake");
            assert_eq!(client.protocol_version(), Some(ProtocolVersion::TLSv1_3));
            assert_eq!(
                client
                    .negotiated_key_exchange_group()
                    .map(rustls::crypto::SupportedKxGroup::name),
                Some(NamedGroup::X25519MLKEM768)
            );
            exchange_app_data(&mut client, &mut server, b"hello-over-rsa-pqc-tls13");
        }
    }
}

#[cfg(feature = "tls12")]
mod tls12_tests {
    use super::*;
    use pkcs8::EncodePrivateKey as _;
    use quantaegis_rustls::tls12::{
        TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256, TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384,
        TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256,
    };
    use quantaegis_rustls::{Error, server_config_with_single_cert};
    use rcgen::{PKCS_ECDSA_P256_SHA256, PKCS_ECDSA_P384_SHA384};

    struct PureP256Key {
        secret: p256::SecretKey,
        signing: p256::ecdsa::SigningKey,
        public_sec1: Vec<u8>,
    }

    impl PureP256Key {
        fn generate() -> Self {
            let mut seed = [0u8; 32];
            loop {
                OsSecureRandom::fill_bytes(&mut seed).expect("OS RNG");
                if let Ok(secret) = p256::SecretKey::from_slice(&seed) {
                    let signing = p256::ecdsa::SigningKey::from(&secret);
                    let public_sec1 = signing
                        .verifying_key()
                        .to_sec1_point(false)
                        .as_bytes()
                        .to_vec();
                    return Self {
                        secret,
                        signing,
                        public_sec1,
                    };
                }
            }
        }

        fn pkcs8_der(&self) -> PrivateKeyDer<'static> {
            let doc = self.secret.to_pkcs8_der().expect("P-256 PKCS#8");
            PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(doc.as_bytes().to_vec()))
        }
    }

    impl PublicKeyData for PureP256Key {
        fn der_bytes(&self) -> &[u8] {
            &self.public_sec1
        }

        fn algorithm(&self) -> &'static SignatureAlgorithm {
            &PKCS_ECDSA_P256_SHA256
        }
    }

    impl RcgenSigningKey for PureP256Key {
        fn sign(&self, msg: &[u8]) -> Result<Vec<u8>, rcgen::Error> {
            let sig: p256::ecdsa::DerSignature = self.signing.sign(msg);
            Ok(sig.as_bytes().to_vec())
        }
    }

    struct PureP384Key {
        secret: p384::SecretKey,
        signing: p384::ecdsa::SigningKey,
        public_sec1: Vec<u8>,
    }

    impl PureP384Key {
        fn generate() -> Self {
            let mut seed = [0u8; 48];
            loop {
                OsSecureRandom::fill_bytes(&mut seed).expect("OS RNG");
                if let Ok(secret) = p384::SecretKey::from_slice(&seed) {
                    let signing = p384::ecdsa::SigningKey::from(&secret);
                    let public_sec1 = signing
                        .verifying_key()
                        .to_sec1_point(false)
                        .as_bytes()
                        .to_vec();
                    return Self {
                        secret,
                        signing,
                        public_sec1,
                    };
                }
            }
        }

        fn pkcs8_der(&self) -> PrivateKeyDer<'static> {
            let doc = self.secret.to_pkcs8_der().expect("P-384 PKCS#8");
            PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(doc.as_bytes().to_vec()))
        }
    }

    impl PublicKeyData for PureP384Key {
        fn der_bytes(&self) -> &[u8] {
            &self.public_sec1
        }

        fn algorithm(&self) -> &'static SignatureAlgorithm {
            &PKCS_ECDSA_P384_SHA384
        }
    }

    impl RcgenSigningKey for PureP384Key {
        fn sign(&self, msg: &[u8]) -> Result<Vec<u8>, rcgen::Error> {
            let sig: p384::ecdsa::DerSignature = self.signing.sign(msg);
            Ok(sig.as_bytes().to_vec())
        }
    }

    #[test]
    fn tls12_policy_boundaries_fail_closed() {
        assert!(matches!(
            TlsPolicy::hybrid_required()
                .with_tls12_compatible(true)
                .validate(),
            Err(Error::InvalidPolicy(_))
        ));
        assert!(matches!(
            TlsPolicy::pqc_strict()
                .with_tls12_compatible(true)
                .validate(),
            Err(Error::InvalidPolicy(_))
        ));
        assert!(matches!(
            TlsPolicy::compatible()
                .with_tls12_compatible(true)
                .with_certificates(quantaegis_rustls::CertificatePolicy::PostQuantumOnly)
                .validate(),
            Err(Error::InvalidPolicy(_))
        ));
        assert!(matches!(
            TlsPolicy::compatible()
                .with_tls12_compatible(true)
                .for_quic()
                .validate(),
            Err(Error::InvalidPolicy(_))
        ));

        let tls12_compat = TlsPolicy::compatible().with_tls12_compatible(true);
        let caps = quantaegis_rustls::capabilities(&tls12_compat).expect("caps");
        assert!(
            !caps.quic_compatible,
            "TLS 1.2-enabled policy must report quic_compatible == false"
        );

        let tls12_256 =
            tls12_compat.with_cipher_suites(quantaegis_rustls::CipherSuitePolicy::Require256Bit);
        assert!(
            tls12_256
                .verify_negotiated_cipher_suite(
                    CipherSuite::TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384
                )
                .is_ok()
        );
        assert!(
            tls12_256
                .verify_negotiated_cipher_suite(
                    CipherSuite::TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256
                )
                .is_err()
        );
    }

    #[test]
    fn tls12_ecdsa_all_three_aead_suites_and_tls13_preference_and_tamper_rejection() {
        let (cert, key) = generate_ed25519_cert("tls12-ecdsa.example");
        let server_policy = TlsPolicy::compatible().with_tls12_compatible(true);
        let server_cfg = Arc::new(
            server_config_with_single_cert(&server_policy, vec![cert.clone()], key)
                .expect("tls12+13 server"),
        );

        let mut roots = RootCertStore::empty();
        roots.add(cert).expect("add root");

        // 1. A TLS 1.3-capable client MUST still negotiate TLS 1.3 + X25519MLKEM768.
        let modern_client_cfg = Arc::new(
            client_config_with_roots(&server_policy, roots.clone()).expect("modern client"),
        );
        let mut modern_client = ClientConnection::new(
            modern_client_cfg,
            ServerName::try_from("tls12-ecdsa.example").expect("sni"),
        )
        .expect("client");
        let mut server = ServerConnection::new(Arc::clone(&server_cfg)).expect("server");
        complete_tls_handshake(&mut modern_client, &mut server).expect("tls13 preferred");
        assert_eq!(
            modern_client.protocol_version(),
            Some(ProtocolVersion::TLSv1_3)
        );
        assert_eq!(
            modern_client
                .negotiated_key_exchange_group()
                .map(rustls::crypto::SupportedKxGroup::name),
            Some(NamedGroup::X25519MLKEM768)
        );

        // 2. Force each of the three safe ECDHE+AEAD TLS 1.2 suites individually.
        for expected_suite in [
            TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384,
            TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256,
            TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
        ] {
            let mut prov = provider_with_policy(&server_policy).expect("prov");
            prov.cipher_suites = vec![expected_suite];
            let legacy_client_cfg = Arc::new(
                rustls::ClientConfig::builder_with_provider(Arc::new(prov))
                    .with_protocol_versions(&[&rustls::version::TLS12])
                    .expect("tls12")
                    .with_root_certificates(roots.clone())
                    .with_no_client_auth(),
            );

            let mut client = ClientConnection::new(
                legacy_client_cfg,
                ServerName::try_from("tls12-ecdsa.example").expect("sni"),
            )
            .expect("client");
            let mut server = ServerConnection::new(Arc::clone(&server_cfg)).expect("server");
            complete_tls_handshake(&mut client, &mut server).expect("tls12 handshake");
            assert_eq!(client.protocol_version(), Some(ProtocolVersion::TLSv1_2));
            assert_eq!(
                client.negotiated_cipher_suite().map(|s| s.suite()),
                Some(expected_suite.suite())
            );
            exchange_app_data(&mut client, &mut server, b"hello-over-safe-tls12-ecdsa");

            // Tampering with an encrypted TLS 1.2 application record MUST yield DecryptError.
            client
                .writer()
                .write_all(b"tamper-me-tls12")
                .expect("write");
            let mut wire = Vec::new();
            client.write_tls(&mut wire).expect("write_tls");
            let last_idx = wire.len() - 1;
            wire[last_idx] ^= 0x80;
            let mut slice = wire.as_slice();
            server.read_tls(&mut slice).expect("read_tls");
            assert!(matches!(
                server.process_new_packets(),
                Err(rustls::Error::DecryptError)
            ));
        }
    }

    #[test]
    fn tls12_p256_and_p384_ecdsa_all_three_aead_suites_complete_handshake() {
        let p256_key = PureP256Key::generate();
        let mut p256_params =
            CertificateParams::new(vec!["tls12-p256.example".to_string()]).expect("p256 params");
        p256_params.serial_number = Some(rcgen::SerialNumber::from(4u64));
        let p256_cert = p256_params.self_signed(&p256_key).expect("p256 cert");

        let p384_key = PureP384Key::generate();
        let mut p384_params =
            CertificateParams::new(vec!["tls12-p384.example".to_string()]).expect("p384 params");
        p384_params.serial_number = Some(rcgen::SerialNumber::from(5u64));
        let p384_cert = p384_params.self_signed(&p384_key).expect("p384 cert");

        let server_policy = TlsPolicy::compatible().with_tls12_compatible(true);

        for (host, cert_der, key_der) in [
            (
                "tls12-p256.example",
                p256_cert.der().clone(),
                p256_key.pkcs8_der(),
            ),
            (
                "tls12-p384.example",
                p384_cert.der().clone(),
                p384_key.pkcs8_der(),
            ),
        ] {
            let server_cfg = Arc::new(
                server_config_with_single_cert(&server_policy, vec![cert_der.clone()], key_der)
                    .expect("ecdsa tls12 server"),
            );
            let mut roots = RootCertStore::empty();
            roots.add(cert_der).expect("add root");

            for expected_suite in [
                TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384,
                TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256,
                TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
            ] {
                let mut prov = provider_with_policy(&server_policy).expect("prov");
                prov.cipher_suites = vec![expected_suite];
                let legacy_client_cfg = Arc::new(
                    rustls::ClientConfig::builder_with_provider(Arc::new(prov))
                        .with_protocol_versions(&[&rustls::version::TLS12])
                        .expect("tls12")
                        .with_root_certificates(roots.clone())
                        .with_no_client_auth(),
                );

                let mut client = ClientConnection::new(
                    legacy_client_cfg,
                    ServerName::try_from(host).expect("sni"),
                )
                .expect("client");
                let mut server = ServerConnection::new(Arc::clone(&server_cfg)).expect("server");
                complete_tls_handshake(&mut client, &mut server).expect("ecdsa tls12 handshake");
                assert_eq!(client.protocol_version(), Some(ProtocolVersion::TLSv1_2));
                assert_eq!(
                    client.negotiated_cipher_suite().map(|s| s.suite()),
                    Some(expected_suite.suite())
                );
                exchange_app_data(&mut client, &mut server, host.as_bytes());
            }
        }
    }

    #[cfg(feature = "rsa-signing")]
    #[test]
    fn tls12_rsa_all_three_aead_suites_complete_handshake() {
        use quantaegis_rustls::tls12::{
            TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256, TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384,
            TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256,
        };

        let rsa_key = PureRsa2048Key::generate();
        let mut params = CertificateParams::new(vec!["tls12-rsa.example".to_string()]).expect("p");
        params.serial_number = Some(rcgen::SerialNumber::from(3u64));
        let cert = params.self_signed(&rsa_key).expect("cert");

        let server_policy = TlsPolicy::compatible()
            .with_tls12_compatible(true)
            .with_rsa_signing(true);
        let server_cfg = Arc::new(
            server_config_with_single_cert(
                &server_policy,
                vec![cert.der().clone()],
                rsa_key.pkcs8_der(),
            )
            .expect("rsa tls12 server"),
        );

        let mut roots = RootCertStore::empty();
        roots.add(cert.der().clone()).expect("add root");

        for expected_suite in [
            TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384,
            TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256,
            TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
        ] {
            let mut prov = provider_with_policy(&server_policy).expect("prov");
            prov.cipher_suites = vec![expected_suite];
            let legacy_client_cfg = Arc::new(
                rustls::ClientConfig::builder_with_provider(Arc::new(prov))
                    .with_protocol_versions(&[&rustls::version::TLS12])
                    .expect("tls12")
                    .with_root_certificates(roots.clone())
                    .with_no_client_auth(),
            );

            let mut client = ClientConnection::new(
                legacy_client_cfg,
                ServerName::try_from("tls12-rsa.example").expect("sni"),
            )
            .expect("client");
            let mut server = ServerConnection::new(Arc::clone(&server_cfg)).expect("server");
            complete_tls_handshake(&mut client, &mut server).expect("tls12 rsa handshake");
            assert_eq!(client.protocol_version(), Some(ProtocolVersion::TLSv1_2));
            assert_eq!(
                client.negotiated_cipher_suite().map(|s| s.suite()),
                Some(expected_suite.suite())
            );
            exchange_app_data(&mut client, &mut server, b"hello-over-safe-tls12-rsa");
        }
    }
}
