//! Strict bidirectional TLS 1.3 interoperability tests between `quantaegis-rustls`
//! (Policy B Pure-Rust) and upstream reference `rustls 0.23.49` (`aws_lc_rs` provider).

use std::io::{Read, Write};
use std::sync::Arc;

use quantaegis_rustls::aead::{
    TLS13_AES_128_GCM_SHA256, TLS13_AES_256_GCM_SHA384, TLS13_CHACHA20_POLY1305_SHA256,
};
use quantaegis_rustls::kx::{SECP256R1MLKEM768, SECP384R1MLKEM1024};
use quantaegis_rustls::{
    TlsPolicy, client_config_with_roots, provider, server_config_with_single_cert,
};
use rcgen::{
    BasicConstraints, CertificateParams, DnType, IsCa, Issuer, KeyPair, PKCS_ECDSA_P256_SHA256,
    PKCS_ECDSA_P384_SHA384, PKCS_ED25519, PKCS_RSA_SHA256, SignatureAlgorithm,
};
use rustls::crypto::{CryptoProvider, SupportedKxGroup, aws_lc_rs};
use rustls::{
    CertificateError, CipherSuite, ClientConfig, ClientConnection, Error as RustlsError,
    NamedGroup, ProtocolVersion, RootCertStore, ServerConfig, ServerConnection,
};
use rustls_pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName};

struct PkiBundle {
    roots: RootCertStore,
    chain: Vec<CertificateDer<'static>>,
    key: PrivateKeyDer<'static>,
}

fn make_pki(alg: &'static SignatureAlgorithm, ca_cn: &str, dns_name: &str) -> PkiBundle {
    let ca_key = KeyPair::generate_for(alg).expect("ca keygen");
    let mut ca_params = CertificateParams::new(Vec::<String>::new()).expect("ca params");
    ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    ca_params.distinguished_name.push(DnType::CommonName, ca_cn);
    let ca_cert = ca_params.self_signed(&ca_key).expect("ca self-sign");
    let ca_issuer = Issuer::new(ca_params, ca_key);

    let int_key = KeyPair::generate_for(alg).expect("int keygen");
    let mut int_params = CertificateParams::new(Vec::<String>::new()).expect("int params");
    int_params.is_ca = IsCa::Ca(BasicConstraints::Constrained(0));
    int_params
        .distinguished_name
        .push(DnType::CommonName, format!("{ca_cn} Intermediate"));
    let int_cert = int_params
        .signed_by(&int_key, &ca_issuer)
        .expect("int sign");
    let int_issuer = Issuer::new(int_params, int_key);

    let leaf_key = KeyPair::generate_for(alg).expect("leaf keygen");
    let mut leaf_params = CertificateParams::new(vec![dns_name.to_owned()]).expect("leaf params");
    leaf_params
        .distinguished_name
        .push(DnType::CommonName, dns_name);
    let leaf_cert = leaf_params
        .signed_by(&leaf_key, &int_issuer)
        .expect("leaf sign");

    let mut roots = RootCertStore::empty();
    roots.add(ca_cert.der().clone()).expect("add root");

    PkiBundle {
        roots,
        chain: vec![leaf_cert.der().clone(), int_cert.der().clone()],
        key: PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(leaf_key.serialize_der())),
    }
}

fn pump_c_to_s(
    client: &mut ClientConnection,
    server: &mut ServerConnection,
) -> Result<usize, RustlsError> {
    let mut buf = Vec::new();
    client.write_tls(&mut buf).expect("client write_tls");
    if buf.is_empty() {
        return Ok(0);
    }
    let mut cur = buf.as_slice();
    while !cur.is_empty() {
        let n = server.read_tls(&mut cur).expect("server read_tls");
        server.process_new_packets()?;
        if n == 0 {
            break;
        }
    }
    Ok(buf.len())
}

fn pump_s_to_c(
    server: &mut ServerConnection,
    client: &mut ClientConnection,
) -> Result<usize, RustlsError> {
    let mut buf = Vec::new();
    server.write_tls(&mut buf).expect("server write_tls");
    if buf.is_empty() {
        return Ok(0);
    }
    let mut cur = buf.as_slice();
    while !cur.is_empty() {
        let n = client.read_tls(&mut cur).expect("client read_tls");
        client.process_new_packets()?;
        if n == 0 {
            break;
        }
    }
    Ok(buf.len())
}

fn run_handshake(
    client: &mut ClientConnection,
    server: &mut ServerConnection,
) -> Result<(), RustlsError> {
    for _ in 0..16 {
        let mut progressed = false;
        if client.wants_write() {
            progressed |= pump_c_to_s(client, server)? > 0;
        }
        if server.wants_write() {
            progressed |= pump_s_to_c(server, client)? > 0;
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

fn verify_bidirectional_stream(
    client: &mut ClientConnection,
    server: &mut ServerConnection,
    payload: &[u8],
) {
    client.writer().write_all(payload).expect("c write");
    let mut wire = Vec::new();
    while client.wants_write() {
        client.write_tls(&mut wire).expect("c write_tls");
    }
    let mut received = Vec::with_capacity(payload.len());
    let mut cur = wire.as_slice();
    let mut tmp = [0u8; 4096];
    while !cur.is_empty() || received.len() < payload.len() {
        if !cur.is_empty() {
            let _ = server.read_tls(&mut cur).expect("s read_tls");
            server.process_new_packets().expect("s process");
        }
        loop {
            match server.reader().read(&mut tmp) {
                Ok(0) => break,
                Ok(n) => received.extend_from_slice(&tmp[..n]),
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => break,
                Err(e) => panic!("s read err: {e}"),
            }
        }
    }
    assert_eq!(received, payload);

    server.writer().write_all(payload).expect("s write");
    let mut s_wire = Vec::new();
    while server.wants_write() {
        server.write_tls(&mut s_wire).expect("s write_tls");
    }
    let mut c_received = Vec::with_capacity(payload.len());
    let mut s_cur = s_wire.as_slice();
    while !s_cur.is_empty() || c_received.len() < payload.len() {
        if !s_cur.is_empty() {
            let _ = client.read_tls(&mut s_cur).expect("c read_tls");
            client.process_new_packets().expect("c process");
        }
        loop {
            match client.reader().read(&mut tmp) {
                Ok(0) => break,
                Ok(n) => c_received.extend_from_slice(&tmp[..n]),
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => break,
                Err(e) => panic!("c read err: {e}"),
            }
        }
    }
    assert_eq!(c_received, payload);
}

#[test]
fn bidirectional_x25519mlkem768_interop_with_aws_lc_rs_across_cert_types() {
    let payload: Vec<u8> = (0..40_000usize).map(|i| (i % 251) as u8).collect();

    for (label, alg) in [
        ("Ed25519", &PKCS_ED25519),
        ("ECDSA-P256", &PKCS_ECDSA_P256_SHA256),
        ("ECDSA-P384", &PKCS_ECDSA_P384_SHA384),
    ] {
        let pki = make_pki(alg, &format!("Interop {label} CA"), "localhost");
        let aws_provider = Arc::new(aws_lc_rs::default_provider());

        // Direction 1: quantaegis-rustls (HybridRequired) client -> aws_lc_rs server
        let qa_client_cfg = Arc::new(
            client_config_with_roots(&TlsPolicy::hybrid_required(), pki.roots.clone())
                .expect("qa client"),
        );
        let aws_server_cfg = Arc::new(
            ServerConfig::builder_with_provider(Arc::clone(&aws_provider))
                .with_protocol_versions(&[&rustls::version::TLS13])
                .expect("tls13")
                .with_no_client_auth()
                .with_single_cert(pki.chain.clone(), pki.key.clone_key())
                .expect("aws server"),
        );
        let mut client = ClientConnection::new(
            qa_client_cfg,
            ServerName::try_from("localhost").expect("dns"),
        )
        .expect("client");
        let mut server = ServerConnection::new(aws_server_cfg).expect("server");
        run_handshake(&mut client, &mut server).expect("QA client -> aws_lc_rs server failed");
        assert_eq!(client.protocol_version(), Some(ProtocolVersion::TLSv1_3));
        assert_eq!(
            client
                .negotiated_key_exchange_group()
                .map(SupportedKxGroup::name),
            Some(NamedGroup::X25519MLKEM768),
            "{label}: QA client -> aws server KX"
        );
        assert_eq!(
            server
                .negotiated_key_exchange_group()
                .map(SupportedKxGroup::name),
            Some(NamedGroup::X25519MLKEM768),
            "{label}: aws server observed KX"
        );
        verify_bidirectional_stream(&mut client, &mut server, &payload);

        // Direction 2: aws_lc_rs client -> quantaegis-rustls (HybridRequired) server
        let aws_client_cfg = Arc::new(
            ClientConfig::builder_with_provider(aws_provider)
                .with_protocol_versions(&[&rustls::version::TLS13])
                .expect("tls13")
                .with_root_certificates(pki.roots)
                .with_no_client_auth(),
        );
        let qa_server_cfg = Arc::new(
            server_config_with_single_cert(&TlsPolicy::hybrid_required(), pki.chain, pki.key)
                .expect("qa server"),
        );
        let mut client = ClientConnection::new(
            aws_client_cfg,
            ServerName::try_from("localhost").expect("dns"),
        )
        .expect("client");
        let mut server = ServerConnection::new(qa_server_cfg).expect("server");
        run_handshake(&mut client, &mut server).expect("aws_lc_rs client -> QA server failed");
        assert_eq!(
            client
                .negotiated_key_exchange_group()
                .map(SupportedKxGroup::name),
            Some(NamedGroup::X25519MLKEM768),
            "{label}: aws client -> QA server KX"
        );
        assert_eq!(
            server
                .negotiated_key_exchange_group()
                .map(SupportedKxGroup::name),
            Some(NamedGroup::X25519MLKEM768),
            "{label}: QA server observed KX"
        );
        verify_bidirectional_stream(&mut client, &mut server, &payload);
    }
}

#[test]
fn bidirectional_all_three_tls13_cipher_suites_against_aws_lc_rs() {
    let pki = make_pki(
        &PKCS_ECDSA_P256_SHA256,
        "CipherSuite Interop CA",
        "localhost",
    );
    for (qa_suite, expected) in [
        (
            TLS13_AES_256_GCM_SHA384,
            CipherSuite::TLS13_AES_256_GCM_SHA384,
        ),
        (
            TLS13_CHACHA20_POLY1305_SHA256,
            CipherSuite::TLS13_CHACHA20_POLY1305_SHA256,
        ),
        (
            TLS13_AES_128_GCM_SHA256,
            CipherSuite::TLS13_AES_128_GCM_SHA256,
        ),
    ] {
        let qa_provider = Arc::new(CryptoProvider {
            cipher_suites: vec![qa_suite],
            ..provider()
        });
        let aws_provider = Arc::new(aws_lc_rs::default_provider());

        let qa_client_cfg = Arc::new(
            ClientConfig::builder_with_provider(qa_provider)
                .with_protocol_versions(&[&rustls::version::TLS13])
                .expect("tls13")
                .with_root_certificates(pki.roots.clone())
                .with_no_client_auth(),
        );
        let aws_server_cfg = Arc::new(
            ServerConfig::builder_with_provider(aws_provider)
                .with_protocol_versions(&[&rustls::version::TLS13])
                .expect("tls13")
                .with_no_client_auth()
                .with_single_cert(pki.chain.clone(), pki.key.clone_key())
                .expect("aws server"),
        );

        let mut client = ClientConnection::new(
            qa_client_cfg,
            ServerName::try_from("localhost").expect("dns"),
        )
        .expect("client");
        let mut server = ServerConnection::new(aws_server_cfg).expect("server");
        run_handshake(&mut client, &mut server).expect("suite interop failed");
        assert_eq!(
            client.negotiated_cipher_suite().map(|s| s.suite()),
            Some(expected)
        );
        assert_eq!(
            server
                .negotiated_key_exchange_group()
                .map(SupportedKxGroup::name),
            Some(NamedGroup::X25519MLKEM768)
        );
        verify_bidirectional_stream(&mut client, &mut server, b"cipher-suite-aws-interop");
    }
}

#[test]
fn strict_negative_interop_with_aws_lc_rs() {
    let pki = make_pki(&PKCS_ED25519, "Trusted Negative CA", "localhost");
    let untrusted = make_pki(&PKCS_ED25519, "Untrusted Negative CA", "localhost");

    // 1. HybridRequired QA client MUST reject X25519-only aws_lc_rs server.
    let aws_x25519_provider = Arc::new(CryptoProvider {
        kx_groups: vec![aws_lc_rs::kx_group::X25519],
        ..aws_lc_rs::default_provider()
    });
    let aws_classical_server = Arc::new(
        ServerConfig::builder_with_provider(Arc::clone(&aws_x25519_provider))
            .with_protocol_versions(&[&rustls::version::TLS13])
            .expect("tls13")
            .with_no_client_auth()
            .with_single_cert(pki.chain.clone(), pki.key.clone_key())
            .expect("aws classical server"),
    );
    let qa_hybrid_client = Arc::new(
        client_config_with_roots(&TlsPolicy::hybrid_required(), pki.roots.clone())
            .expect("qa hybrid client"),
    );
    let mut client = ClientConnection::new(
        qa_hybrid_client,
        ServerName::try_from("localhost").expect("dns"),
    )
    .expect("client");
    let mut server = ServerConnection::new(Arc::clone(&aws_classical_server)).expect("server");
    assert!(run_handshake(&mut client, &mut server).is_err());

    // 2. Compatible QA client MUST interoperate with X25519-only aws_lc_rs server via X25519.
    let qa_compat_client = Arc::new(
        client_config_with_roots(&TlsPolicy::compatible(), pki.roots.clone())
            .expect("qa compat client"),
    );
    let mut client = ClientConnection::new(
        qa_compat_client,
        ServerName::try_from("localhost").expect("dns"),
    )
    .expect("client");
    let mut server = ServerConnection::new(aws_classical_server).expect("server");
    run_handshake(&mut client, &mut server).expect("compatible fallback to aws_lc_rs X25519");
    assert_eq!(
        client
            .negotiated_key_exchange_group()
            .map(SupportedKxGroup::name),
        Some(NamedGroup::X25519)
    );

    // 3. Untrusted CA from aws_lc_rs server rejected by QA client with UnknownIssuer.
    let aws_server = Arc::new(
        ServerConfig::builder_with_provider(Arc::new(aws_lc_rs::default_provider()))
            .with_protocol_versions(&[&rustls::version::TLS13])
            .expect("tls13")
            .with_no_client_auth()
            .with_single_cert(pki.chain, pki.key)
            .expect("aws server"),
    );
    let qa_untrusted_client = Arc::new(
        client_config_with_roots(&TlsPolicy::hybrid_required(), untrusted.roots)
            .expect("qa untrusted client"),
    );
    let mut client = ClientConnection::new(
        qa_untrusted_client,
        ServerName::try_from("localhost").expect("dns"),
    )
    .expect("client");
    let mut server = ServerConnection::new(aws_server).expect("server");
    let err = run_handshake(&mut client, &mut server).expect_err("untrusted CA must fail");
    assert!(matches!(
        err,
        RustlsError::InvalidCertificate(CertificateError::UnknownIssuer)
    ));
}

#[test]
fn bidirectional_secp256r1mlkem768_and_secp384r1mlkem1024_interop_with_aws_lc_rs() {
    let pki = make_pki(&PKCS_ED25519, "NIST Hybrid Interop CA", "localhost");
    let payload = b"nist-hybrid-rfc10024-interop-payload";

    for (qa_kx, aws_kx, expected_group) in [
        (
            SECP256R1MLKEM768,
            aws_lc_rs::kx_group::SECP256R1MLKEM768,
            NamedGroup::secp256r1MLKEM768,
        ),
        (
            SECP384R1MLKEM1024,
            aws_lc_rs::kx_group::SECP384R1MLKEM1024,
            NamedGroup::secp384r1MLKEM1024,
        ),
    ] {
        let qa_prov = Arc::new(CryptoProvider {
            kx_groups: vec![qa_kx],
            ..provider()
        });
        let aws_prov = Arc::new(CryptoProvider {
            kx_groups: vec![aws_kx],
            ..aws_lc_rs::default_provider()
        });

        // Direction 1: QA client -> aws_lc_rs server
        let qa_cli = Arc::new(
            ClientConfig::builder_with_provider(Arc::clone(&qa_prov))
                .with_protocol_versions(&[&rustls::version::TLS13])
                .expect("tls13")
                .with_root_certificates(pki.roots.clone())
                .with_no_client_auth(),
        );
        let aws_srv = Arc::new(
            ServerConfig::builder_with_provider(Arc::clone(&aws_prov))
                .with_protocol_versions(&[&rustls::version::TLS13])
                .expect("tls13")
                .with_no_client_auth()
                .with_single_cert(pki.chain.clone(), pki.key.clone_key())
                .expect("aws srv"),
        );
        let mut client =
            ClientConnection::new(qa_cli, ServerName::try_from("localhost").expect("dns"))
                .expect("cli");
        let mut server = ServerConnection::new(aws_srv).expect("srv");
        run_handshake(&mut client, &mut server).expect("QA client -> aws server hybrid");
        assert_eq!(
            client
                .negotiated_key_exchange_group()
                .map(SupportedKxGroup::name),
            Some(expected_group)
        );
        verify_bidirectional_stream(&mut client, &mut server, payload);

        // Direction 2: aws_lc_rs client -> QA server
        let aws_cli = Arc::new(
            ClientConfig::builder_with_provider(aws_prov)
                .with_protocol_versions(&[&rustls::version::TLS13])
                .expect("tls13")
                .with_root_certificates(pki.roots.clone())
                .with_no_client_auth(),
        );
        let qa_srv = Arc::new(
            ServerConfig::builder_with_provider(qa_prov)
                .with_protocol_versions(&[&rustls::version::TLS13])
                .expect("tls13")
                .with_no_client_auth()
                .with_single_cert(pki.chain.clone(), pki.key.clone_key())
                .expect("qa srv"),
        );
        let mut client =
            ClientConnection::new(aws_cli, ServerName::try_from("localhost").expect("dns"))
                .expect("cli");
        let mut server = ServerConnection::new(qa_srv).expect("srv");
        run_handshake(&mut client, &mut server).expect("aws client -> QA server hybrid");
        assert_eq!(
            server
                .negotiated_key_exchange_group()
                .map(SupportedKxGroup::name),
            Some(expected_group)
        );
        verify_bidirectional_stream(&mut client, &mut server, payload);
    }
}

#[test]
fn quantaegis_client_verifies_aws_lc_rs_rsa_server_and_pqc_strict_rejects_it() {
    // Public WebPKI scenario: RSA-2048 server cert signed by an RSA CA (PKCS#1 v1.5 in X.509 +
    // RSA-PSS in TLS 1.3 CertificateVerify) negotiated with X25519MLKEM768.
    let rsa_pki = make_pki(&PKCS_RSA_SHA256, "Public WebPKI RSA CA", "localhost");
    let aws_server_cfg = Arc::new(
        ServerConfig::builder_with_provider(Arc::new(aws_lc_rs::default_provider()))
            .with_protocol_versions(&[&rustls::version::TLS13])
            .expect("tls13")
            .with_no_client_auth()
            .with_single_cert(rsa_pki.chain, rsa_pki.key)
            .expect("aws rsa server"),
    );

    // 1. HybridRequired (AllowClassical) client MUST verify RSA chain + RSA-PSS CertificateVerify.
    let qa_hybrid_cli = Arc::new(
        client_config_with_roots(&TlsPolicy::hybrid_required(), rsa_pki.roots.clone())
            .expect("qa hybrid client"),
    );
    let mut client = ClientConnection::new(
        qa_hybrid_cli,
        ServerName::try_from("localhost").expect("dns"),
    )
    .expect("cli");
    let mut server = ServerConnection::new(Arc::clone(&aws_server_cfg)).expect("srv");
    run_handshake(&mut client, &mut server).expect("QA HybridRequired -> RSA server must succeed");
    assert_eq!(
        client
            .negotiated_key_exchange_group()
            .map(SupportedKxGroup::name),
        Some(NamedGroup::X25519MLKEM768)
    );
    verify_bidirectional_stream(&mut client, &mut server, b"public-webpki-rsa-verified");

    // 2. PqcStrict (PostQuantumOnly) client MUST reject the RSA server fail-closed.
    let qa_strict_cli = Arc::new(
        client_config_with_roots(&TlsPolicy::pqc_strict(), rsa_pki.roots)
            .expect("qa strict client"),
    );
    let mut strict_client = ClientConnection::new(
        qa_strict_cli,
        ServerName::try_from("localhost").expect("dns"),
    )
    .expect("strict cli");
    let mut server2 = ServerConnection::new(aws_server_cfg).expect("srv2");
    assert!(
        run_handshake(&mut strict_client, &mut server2).is_err(),
        "PqcStrict client MUST reject RSA server"
    );
}
