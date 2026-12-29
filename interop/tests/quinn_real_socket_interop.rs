//! Real UDP socket `quinn` QUIC interoperability tests:
//! 1. Bidirectional `quinn` UDP QUIC between `quantaegis-rustls` (`HybridRequired.for_quic()`)
//!    and reference `rustls 0.23.49` (`aws_lc_rs`) with `X25519MLKEM768` + `TLS_AES_256_GCM_SHA384`
//!    + ALPN `h3` over real loopback UDP sockets (IPv4 and IPv6 loopback).
//! 2. Full Post-Quantum `quinn` UDP QUIC under `PqcStrict.for_quic()` (ML-DSA-65 cert +
//!    `X25519MLKEM768` + `TLS_AES_256_GCM_SHA384`) proving multi-packet PQC QUIC handshakes
//!    and bidirectional streams work end to end over real UDP datagrams.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use quantaegis_ml_dsa::MlDsa65;
use quantaegis_rustls::{
    OsSecureRandom, TlsPolicy, quic_client_config_with_roots, quic_server_config_with_single_cert,
};
use quinn::crypto::rustls::{HandshakeData, QuicClientConfig, QuicServerConfig};
use quinn::{ClientConfig as QuinnClientConfig, Endpoint, ServerConfig as QuinnServerConfig};
use rcgen::{BasicConstraints, CertificateParams, DnType, IsCa, Issuer, KeyPair, PKCS_ED25519};
use rustls::crypto::aws_lc_rs;
use rustls::{ClientConfig, RootCertStore, ServerConfig};
use rustls_pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};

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
        .push(DnType::CommonName, "Quinn Interop CA");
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

const OID_ML_DSA_65: &[u8] = &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x12];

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

fn der_seq(parts: &[&[u8]]) -> Vec<u8> {
    let mut body = Vec::new();
    for p in parts {
        body.extend_from_slice(p);
    }
    der_tlv(0x30, &body)
}

fn der_bit_string(bytes: &[u8]) -> Vec<u8> {
    let mut body = Vec::with_capacity(bytes.len() + 1);
    body.push(0x00);
    body.extend_from_slice(bytes);
    der_tlv(0x03, &body)
}

fn make_mldsa65_pki() -> (
    RootCertStore,
    Vec<CertificateDer<'static>>,
    PrivateKeyDer<'static>,
) {
    let mut ca_seed = [0u8; 32];
    let mut leaf_seed = [0u8; 32];
    OsSecureRandom::fill_bytes(&mut ca_seed).expect("rng");
    OsSecureRandom::fill_bytes(&mut leaf_seed).expect("rng");
    let (ca_pub, ca_secret) = MlDsa65::from_seed(&ca_seed);
    let (leaf_pub, _leaf_secret) = MlDsa65::from_seed(&leaf_seed);

    let alg = der_seq(&[&der_tlv(0x06, OID_ML_DSA_65)]);
    let validity = der_seq(&[
        &der_tlv(0x17, b"250101000000Z"),
        &der_tlv(0x17, b"350101000000Z"),
    ]);
    let name = |cn: &str| {
        der_seq(&[&der_tlv(
            0x31,
            &der_seq(&[
                &der_tlv(0x06, &[0x55, 0x04, 0x03]),
                &der_tlv(0x0C, cn.as_bytes()),
            ]),
        )])
    };
    let ext = |oid: &[u8], crit: bool, val: &[u8]| {
        let o = der_tlv(0x06, oid);
        let v = der_tlv(0x04, val);
        if crit {
            der_seq(&[&o, &der_tlv(0x01, &[0xFF]), &v])
        } else {
            der_seq(&[&o, &v])
        }
    };

    let ca_exts = der_tlv(
        0xA3,
        &der_seq(&[
            &ext(
                &[0x55, 0x1D, 0x13],
                true,
                &der_seq(&[&der_tlv(0x01, &[0xFF])]),
            ),
            &ext(&[0x55, 0x1D, 0x0F], true, &der_tlv(0x03, &[0x01, 0x06])),
        ]),
    );
    let ca_tbs = der_seq(&[
        &der_tlv(0xA0, &der_tlv(0x02, &[0x02])),
        &der_tlv(0x02, &[1]),
        &alg,
        &name("Quinn ML-DSA-65 CA"),
        &validity,
        &name("Quinn ML-DSA-65 CA"),
        &der_seq(&[&alg, &der_bit_string(ca_pub.as_bytes())]),
        &ca_exts,
    ]);
    let mut rng = OsSecureRandom;
    let ca_sig = ca_secret.sign(&ca_tbs, &[], &mut rng).expect("ca sign");
    let ca_cert = CertificateDer::from(der_seq(&[
        &ca_tbs,
        &alg,
        &der_bit_string(ca_sig.as_bytes()),
    ]));

    let leaf_exts = der_tlv(
        0xA3,
        &der_seq(&[
            &ext(&[0x55, 0x1D, 0x13], true, &der_seq(&[])),
            &ext(&[0x55, 0x1D, 0x0F], true, &der_tlv(0x03, &[0x07, 0x80])),
            &ext(
                &[0x55, 0x1D, 0x25],
                false,
                &der_seq(&[&der_tlv(
                    0x06,
                    &[0x2B, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x01],
                )]),
            ),
            &ext(
                &[0x55, 0x1D, 0x11],
                false,
                &der_seq(&[&der_tlv(0x82, b"localhost")]),
            ),
        ]),
    );
    let leaf_tbs = der_seq(&[
        &der_tlv(0xA0, &der_tlv(0x02, &[0x02])),
        &der_tlv(0x02, &[2]),
        &alg,
        &name("Quinn ML-DSA-65 CA"),
        &validity,
        &name("localhost"),
        &der_seq(&[&alg, &der_bit_string(leaf_pub.as_bytes())]),
        &leaf_exts,
    ]);
    let leaf_sig = ca_secret.sign(&leaf_tbs, &[], &mut rng).expect("leaf sign");
    let leaf_cert = CertificateDer::from(der_seq(&[
        &leaf_tbs,
        &alg,
        &der_bit_string(leaf_sig.as_bytes()),
    ]));

    let pkcs8 = der_seq(&[
        &der_tlv(0x02, &[0x00]),
        &alg,
        &der_tlv(0x04, &der_tlv(0x80, &leaf_seed)),
    ]);

    let mut roots = RootCertStore::empty();
    roots.add(ca_cert).expect("add root");
    (
        roots,
        vec![leaf_cert],
        PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(pkcs8)),
    )
}

fn check_handshake(conn: &quinn::Connection, expected_sni: Option<&str>) {
    let data = conn
        .handshake_data()
        .expect("handshake metadata")
        .downcast::<HandshakeData>()
        .expect("rustls handshake data");
    assert_eq!(data.protocol.as_deref(), Some(b"h3".as_slice()));
    assert_eq!(data.server_name.as_deref(), expected_sni);
}

async fn run_quinn_echo_exchange(client_tls: ClientConfig, server_tls: ServerConfig, ip: IpAddr) {
    tokio::time::timeout(
        Duration::from_secs(20),
        exchange(client_tls, server_tls, ip),
    )
    .await
    .expect("QUIC exchange timed out");
}

async fn exchange(client_tls: ClientConfig, server_tls: ServerConfig, ip: IpAddr) {
    const SIZES: [usize; 3] = [1, 1200, 32_768];
    let quic_server_cfg =
        QuicServerConfig::try_from(server_tls).expect("QuicServerConfig from rustls ServerConfig");
    let quic_client_cfg =
        QuicClientConfig::try_from(client_tls).expect("QuicClientConfig from rustls ClientConfig");

    let loopback = SocketAddr::new(ip, 0);
    let server_endpoint = Endpoint::server(
        QuinnServerConfig::with_crypto(Arc::new(quic_server_cfg)),
        loopback,
    )
    .expect("bind quinn server");
    let server_addr = server_endpoint.local_addr().expect("server local_addr");

    // Endpoint::client requests dual stack, which cannot bind ::1 on Windows.
    let mut client_endpoint = Endpoint::new(
        quinn::EndpointConfig::default(),
        None,
        std::net::UdpSocket::bind(loopback).expect("bind loopback client"),
        Arc::new(quinn::TokioRuntime),
    )
    .expect("quinn client");
    client_endpoint.set_default_client_config(QuinnClientConfig::new(Arc::new(quic_client_cfg)));

    let server_task = tokio::spawn(async move {
        let incoming = server_endpoint.accept().await.expect("incoming conn");
        let conn = incoming.await.expect("server handshake");
        check_handshake(&conn, Some("localhost"));
        for _ in SIZES {
            let (mut send, mut recv) = conn.accept_bi().await.expect("accept_bi");
            let req = recv
                .read_to_end(64 * 1024)
                .await
                .expect("server read_to_end");
            send.write_all(&req).await.expect("server write_all");
            send.finish().expect("server finish");
        }
        conn.closed().await;
    });

    let conn = client_endpoint
        .connect(server_addr, "localhost")
        .expect("quinn connect")
        .await
        .expect("client handshake");

    check_handshake(&conn, None);
    let mut replies = Vec::new();
    for size in SIZES {
        let payload: Vec<_> = (0..=255u8).cycle().take(size).collect();
        let (mut send, recv) = conn.open_bi().await.expect("open_bi");
        send.write_all(&payload).await.expect("client write_all");
        send.finish().expect("client finish");
        replies.push((recv, payload));
    }
    // Read in reverse order so stream association is checked independently of arrival order.
    for (mut recv, payload) in replies.into_iter().rev() {
        let resp = recv
            .read_to_end(64 * 1024)
            .await
            .expect("client read_to_end");
        assert!(resp == payload);
    }

    conn.close(0u32.into(), b"done");
    client_endpoint.wait_idle().await;
    server_task.await.expect("server task join");
}

#[tokio::test(flavor = "current_thread")]
async fn quinn_real_udp_bidirectional_interop_with_aws_lc_rs() {
    bidirectional_exchange(Ipv4Addr::LOCALHOST.into()).await;
}

#[tokio::test(flavor = "current_thread")]
async fn quinn_ipv6_bidirectional_interop_with_aws_lc_rs() {
    bidirectional_exchange(Ipv6Addr::LOCALHOST.into()).await;
}

async fn bidirectional_exchange(ip: IpAddr) {
    let (roots, chain, key) = make_ed25519_pki();
    let aws_provider = Arc::new(aws_lc_rs::default_provider());
    let qa_policy = TlsPolicy::hybrid_required().for_quic();

    // Direction 1: quantaegis-rustls quinn client -> aws_lc_rs quinn server over UDP
    let mut qa_client =
        quic_client_config_with_roots(&qa_policy, roots.clone()).expect("qa quic client");
    qa_client.alpn_protocols = vec![b"h3".to_vec()];
    let mut aws_server = ServerConfig::builder_with_provider(Arc::clone(&aws_provider))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .expect("tls13")
        .with_no_client_auth()
        .with_single_cert(chain.clone(), key.clone_key())
        .expect("aws server");
    aws_server.alpn_protocols = vec![b"h3".to_vec()];
    run_quinn_echo_exchange(qa_client, aws_server, ip).await;

    // Direction 2: aws_lc_rs quinn client -> quantaegis-rustls quinn server over UDP
    let mut aws_client = ClientConfig::builder_with_provider(aws_provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .expect("tls13")
        .with_root_certificates(roots)
        .with_no_client_auth();
    aws_client.alpn_protocols = vec![b"h3".to_vec()];
    let mut qa_server =
        quic_server_config_with_single_cert(&qa_policy, chain, key).expect("qa quic server");
    qa_server.alpn_protocols = vec![b"h3".to_vec()];
    run_quinn_echo_exchange(aws_client, qa_server, ip).await;
}

#[tokio::test(flavor = "current_thread")]
async fn quinn_real_udp_pqc_strict_mldsa65_handshake_and_streams() {
    let (roots, chain, key) = make_mldsa65_pki();
    let pqc_policy = TlsPolicy::pqc_strict().for_quic();

    let mut client_cfg = quic_client_config_with_roots(&pqc_policy, roots).expect("pqc client");
    client_cfg.alpn_protocols = vec![b"h3".to_vec()];
    let mut server_cfg =
        quic_server_config_with_single_cert(&pqc_policy, chain, key).expect("pqc server");
    server_cfg.alpn_protocols = vec![b"h3".to_vec()];

    run_quinn_echo_exchange(client_cfg, server_cfg, Ipv4Addr::LOCALHOST.into()).await;
}
