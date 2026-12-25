//! Strict bidirectional QUIC v1 & v2 interoperability tests between `quantaegis-rustls`
//! (Policy B Pure-Rust) and upstream reference `rustls 0.23.49` (`aws_lc_rs` provider),
//! including `X25519MLKEM768` + 1-RTT packet & header protection across all 3 cipher suites.

use std::sync::Arc;

use quantaegis_rustls::aead::{TLS13_AES_128_GCM_SHA256, TLS13_CHACHA20_POLY1305_SHA256};
use quantaegis_rustls::{
    TlsPolicy, provider, quic_client_config_with_roots, quic_server_config_with_single_cert,
};
use rcgen::{BasicConstraints, CertificateParams, DnType, IsCa, Issuer, KeyPair, PKCS_ED25519};
use rustls::crypto::{CryptoProvider, SupportedKxGroup, aws_lc_rs};
use rustls::quic::{
    ClientConnection as QuicClientConnection, KeyChange, Keys,
    ServerConnection as QuicServerConnection, Space, Version,
};
use rustls::{CipherSuite, ClientConfig, NamedGroup, RootCertStore, ServerConfig};
use rustls_pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName};

fn make_ed25519_pki() -> (
    RootCertStore,
    Vec<CertificateDer<'static>>,
    PrivateKeyDer<'static>,
) {
    let ca_key = KeyPair::generate_for(&PKCS_ED25519).expect("ca key");
    let mut ca_params = CertificateParams::new(Vec::<String>::new()).expect("ca params");
    ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    ca_params
        .distinguished_name
        .push(DnType::CommonName, "QUIC Interop CA");
    let ca_cert = ca_params.self_signed(&ca_key).expect("ca cert");
    let ca_issuer = Issuer::new(ca_params, ca_key);

    let leaf_key = KeyPair::generate_for(&PKCS_ED25519).expect("leaf key");
    let mut leaf_params = CertificateParams::new(vec!["localhost".to_owned()]).expect("leaf");
    leaf_params
        .distinguished_name
        .push(DnType::CommonName, "localhost");
    let leaf_cert = leaf_params
        .signed_by(&leaf_key, &ca_issuer)
        .expect("leaf cert");

    let mut roots = RootCertStore::empty();
    roots.add(ca_cert.der().clone()).expect("add root");
    (
        roots,
        vec![leaf_cert.der().clone()],
        PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(leaf_key.serialize_der())),
    )
}

fn drive_quic_handshake_and_verify_1rtt(
    client_cfg: Arc<ClientConfig>,
    server_cfg: Arc<ServerConfig>,
    version: Version,
    expected_suite: CipherSuite,
) {
    let mut client = QuicClientConnection::new(
        client_cfg,
        version,
        ServerName::try_from("localhost").expect("dns"),
        b"qa-client-tp".to_vec(),
    )
    .expect("quic client");
    let mut server =
        QuicServerConnection::new(server_cfg, version, b"qa-server-tp".to_vec()).expect("quic srv");

    let mut c_space = Space::Initial;
    let mut s_space = Space::Initial;
    let mut c_1rtt: Option<Keys> = None;
    let mut s_1rtt: Option<Keys> = None;

    for _ in 0..32 {
        let mut progressed = false;

        let mut c_buf = Vec::new();
        let c_kc = client.write_hs(&mut c_buf);
        if !c_buf.is_empty() {
            progressed = true;
            for chunk in c_buf.chunks(1100) {
                server
                    .read_hs_in_space(chunk, c_space)
                    .expect("server read_hs_in_space");
            }
        }
        match c_kc {
            Some(KeyChange::Handshake { .. }) => {
                progressed = true;
                c_space = Space::Handshake;
            }
            Some(KeyChange::OneRtt { keys, .. }) => {
                progressed = true;
                c_1rtt = Some(keys);
            }
            None => {}
        }

        let mut s_buf = Vec::new();
        let s_kc = server.write_hs(&mut s_buf);
        if !s_buf.is_empty() {
            progressed = true;
            for chunk in s_buf.chunks(1100) {
                client
                    .read_hs_in_space(chunk, s_space)
                    .expect("client read_hs_in_space");
            }
        }
        match s_kc {
            Some(KeyChange::Handshake { .. }) => {
                progressed = true;
                s_space = Space::Handshake;
            }
            Some(KeyChange::OneRtt { keys, .. }) => {
                progressed = true;
                s_1rtt = Some(keys);
            }
            None => {}
        }

        if !client.is_handshaking() && !server.is_handshaking() && !progressed {
            break;
        }
    }

    assert!(!client.is_handshaking() && !server.is_handshaking());
    assert_eq!(
        client
            .negotiated_key_exchange_group()
            .map(SupportedKxGroup::name),
        Some(NamedGroup::X25519MLKEM768)
    );
    assert_eq!(
        server
            .negotiated_key_exchange_group()
            .map(SupportedKxGroup::name),
        Some(NamedGroup::X25519MLKEM768)
    );
    assert_eq!(
        client.negotiated_cipher_suite().map(|s| s.suite()),
        Some(expected_suite)
    );

    let c_keys = c_1rtt.expect("client 1-RTT keys");
    let s_keys = s_1rtt.expect("server 1-RTT keys");

    // Client -> Server 1-RTT packet AEAD + header protection across independent providers
    let mut payload = b"client-to-server-quic-1rtt-payload".to_vec();
    let mut header = [0x42u8, 0x00, 0x00, 0x2A]; // short header, 3-byte PN = 42
    let tag = c_keys
        .local
        .packet
        .encrypt_in_place(42, &header, &mut payload)
        .expect("c encrypt");
    payload.extend_from_slice(tag.as_ref());
    let (first, pn) = header.split_at_mut(1);
    c_keys
        .local
        .header
        .encrypt_in_place(&payload[..16], &mut first[0], pn)
        .expect("c hp encrypt");

    let (first, pn) = header.split_at_mut(1);
    s_keys
        .remote
        .header
        .decrypt_in_place(&payload[..16], &mut first[0], pn)
        .expect("s hp decrypt");
    assert_eq!(header, [0x42, 0x00, 0x00, 0x2A]);
    let dec = s_keys
        .remote
        .packet
        .decrypt_in_place(42, &header, &mut payload)
        .expect("s decrypt");
    assert_eq!(dec, b"client-to-server-quic-1rtt-payload");

    // Server -> Client 1-RTT packet AEAD + header protection
    let mut s_payload = b"server-to-client-quic-1rtt-payload".to_vec();
    let mut s_header = [0x43u8, 0x00, 0x00, 0x00, 0x63]; // 4-byte PN = 99
    let s_tag = s_keys
        .local
        .packet
        .encrypt_in_place(99, &s_header, &mut s_payload)
        .expect("s encrypt");
    s_payload.extend_from_slice(s_tag.as_ref());
    let (first, pn) = s_header.split_at_mut(1);
    s_keys
        .local
        .header
        .encrypt_in_place(&s_payload[..16], &mut first[0], pn)
        .expect("s hp encrypt");

    let (first, pn) = s_header.split_at_mut(1);
    c_keys
        .remote
        .header
        .decrypt_in_place(&s_payload[..16], &mut first[0], pn)
        .expect("c hp decrypt");
    assert_eq!(s_header, [0x43, 0x00, 0x00, 0x00, 0x63]);
    let c_dec = c_keys
        .remote
        .packet
        .decrypt_in_place(99, &s_header, &mut s_payload)
        .expect("c decrypt");
    assert_eq!(c_dec, b"server-to-client-quic-1rtt-payload");
}

#[test]
fn bidirectional_quic_v1_and_v2_interop_with_aws_lc_rs() {
    let (roots, chain, key) = make_ed25519_pki();
    let aws_provider = Arc::new(aws_lc_rs::default_provider());
    let qa_policy = TlsPolicy::hybrid_required().for_quic();

    for version in [Version::V1, Version::V2] {
        // Direction 1: quantaegis-rustls QUIC client -> aws_lc_rs QUIC server
        let qa_client = Arc::new(
            quic_client_config_with_roots(&qa_policy, roots.clone()).expect("qa quic client"),
        );
        let aws_server = Arc::new(
            ServerConfig::builder_with_provider(Arc::clone(&aws_provider))
                .with_protocol_versions(&[&rustls::version::TLS13])
                .expect("tls13")
                .with_no_client_auth()
                .with_single_cert(chain.clone(), key.clone_key())
                .expect("aws server"),
        );
        drive_quic_handshake_and_verify_1rtt(
            qa_client,
            aws_server,
            version,
            CipherSuite::TLS13_AES_256_GCM_SHA384,
        );

        // Direction 2: aws_lc_rs QUIC client -> quantaegis-rustls QUIC server
        let aws_client = Arc::new(
            ClientConfig::builder_with_provider(Arc::clone(&aws_provider))
                .with_protocol_versions(&[&rustls::version::TLS13])
                .expect("tls13")
                .with_root_certificates(roots.clone())
                .with_no_client_auth(),
        );
        let qa_server = Arc::new(
            quic_server_config_with_single_cert(&qa_policy, chain.clone(), key.clone_key())
                .expect("qa quic server"),
        );
        drive_quic_handshake_and_verify_1rtt(
            aws_client,
            qa_server,
            version,
            CipherSuite::TLS13_AES_256_GCM_SHA384,
        );
    }

    // Exercise ChaCha20-Poly1305 and AES-128-GCM 1-RTT QUIC suites against aws_lc_rs too.
    for (qa_suites, expected) in [
        (
            vec![TLS13_CHACHA20_POLY1305_SHA256, TLS13_AES_128_GCM_SHA256],
            CipherSuite::TLS13_CHACHA20_POLY1305_SHA256,
        ),
        (
            vec![TLS13_AES_128_GCM_SHA256],
            CipherSuite::TLS13_AES_128_GCM_SHA256,
        ),
    ] {
        let qa_provider = Arc::new(CryptoProvider {
            cipher_suites: qa_suites,
            ..provider()
        });
        let qa_client = Arc::new(
            ClientConfig::builder_with_provider(qa_provider)
                .with_protocol_versions(&[&rustls::version::TLS13])
                .expect("tls13")
                .with_root_certificates(roots.clone())
                .with_no_client_auth(),
        );
        let aws_server = Arc::new(
            ServerConfig::builder_with_provider(Arc::clone(&aws_provider))
                .with_protocol_versions(&[&rustls::version::TLS13])
                .expect("tls13")
                .with_no_client_auth()
                .with_single_cert(chain.clone(), key.clone_key())
                .expect("aws server"),
        );
        drive_quic_handshake_and_verify_1rtt(qa_client, aws_server, Version::V1, expected);
    }
}
