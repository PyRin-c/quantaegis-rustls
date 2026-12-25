//! End-to-end demonstration of `quantaegis-rustls` Policy-B Pure-Rust post-quantum TLS 1.3
//! (`PqcStrict`: `X25519MLKEM768` + `ML-DSA-65` + `TLS_AES_256_GCM_SHA384`) over loopback TCP
//! and QUIC v1 (`PqcStrict.for_quic()`).
//!
//! Run with:
//! ```bash
//! cargo run --example pqc_tls_demo
//! ```

#![allow(clippy::expect_used, clippy::too_many_lines)]

use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::Arc;
use std::thread;

use quantaegis_core::SecretBytes;
use quantaegis_ml_dsa::MlDsa65;
use quantaegis_rustls::{
    OsSecureRandom, TlsPolicy, capabilities, client_config_with_roots,
    quic_client_config_with_roots, quic_server_config_with_single_cert,
    server_config_with_single_cert, verify_quic_connection_policy,
};
use rustls::crypto::SupportedKxGroup;
use rustls::quic::{
    ClientConnection as QuicClientConnection, Connection as QuicConnection, KeyChange,
    ServerConnection as QuicServerConnection, Space, Version,
};
use rustls::{ClientConnection, RootCertStore, ServerConnection, Stream};
use rustls_pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName};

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

fn generate_ephemeral_mldsa65_pki() -> (
    RootCertStore,
    Vec<CertificateDer<'static>>,
    PrivateKeyDer<'static>,
) {
    let mut ca_seed = SecretBytes::new([0u8; 32]);
    let mut leaf_seed = SecretBytes::new([0u8; 32]);
    OsSecureRandom::fill_bytes(ca_seed.expose_secret_mut()).expect("OS CSPRNG");
    OsSecureRandom::fill_bytes(leaf_seed.expose_secret_mut()).expect("OS CSPRNG");
    let (ca_pub, ca_secret) = MlDsa65::from_seed(ca_seed.expose_secret());
    let (leaf_pub, _leaf_secret) = MlDsa65::from_seed(leaf_seed.expose_secret());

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
        &name("QuantAegis Demo ML-DSA-65 CA"),
        &validity,
        &name("QuantAegis Demo ML-DSA-65 CA"),
        &der_seq(&[&alg, &der_bit_string(ca_pub.as_bytes())]),
        &ca_exts,
    ]);
    let mut rng = OsSecureRandom;
    let ca_sig = ca_secret.sign(&ca_tbs, &[], &mut rng).expect("CA sign");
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
        &name("QuantAegis Demo ML-DSA-65 CA"),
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
        &der_tlv(0x04, &der_tlv(0x80, leaf_seed.expose_secret())),
    ]);

    let mut roots = RootCertStore::empty();
    roots.add(ca_cert).expect("add demo root");
    (
        roots,
        vec![leaf_cert],
        PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(pkcs8)),
    )
}

fn main() {
    println!("=== quantaegis-rustls Pure-Rust Post-Quantum TLS 1.3 & QUIC Demo ===\n");

    for (label, policy) in [
        ("Compatible", TlsPolicy::compatible()),
        ("HybridRequired", TlsPolicy::hybrid_required()),
        ("PqcStrict (TCP-TLS)", TlsPolicy::pqc_strict()),
        ("PqcStrict (QUIC)", TlsPolicy::pqc_strict().for_quic()),
    ] {
        let caps = capabilities(&policy).expect("policy capabilities");
        println!(
            "[{label}] kx={:?} suites={:?} classical_auth={} quic_compatible={}",
            caps.kx_groups, caps.cipher_suites, caps.classical_authentication, caps.quic_compatible
        );
    }

    let (roots, chain, key) = generate_ephemeral_mldsa65_pki();

    // 1. Loopback TCP TLS 1.3 handshake under PqcStrict (ML-DSA-65 + X25519MLKEM768)
    let tcp_policy = TlsPolicy::pqc_strict();
    let server_cfg = Arc::new(
        server_config_with_single_cert(&tcp_policy, chain.clone(), key.clone_key())
            .expect("PqcStrict TCP server config"),
    );
    let client_cfg = Arc::new(
        client_config_with_roots(&tcp_policy, roots.clone()).expect("PqcStrict TCP client config"),
    );

    let listener = TcpListener::bind("127.0.0.1:0").expect("bind loopback");
    let addr = listener.local_addr().expect("local addr");

    let srv_thread = thread::spawn(move || {
        let (mut tcp, _) = listener.accept().expect("accept");
        let mut conn = ServerConnection::new(server_cfg).expect("server conn");
        let mut tls = Stream::new(&mut conn, &mut tcp);
        let mut req = [0u8; 64];
        let n = tls.read(&mut req).expect("server read");
        assert_eq!(&req[..n], b"ping-pqc-tls13");
        tls.write_all(b"pong-pqc-tls13").expect("server write");
        tls.flush().expect("server flush");
    });

    let mut tcp = TcpStream::connect(addr).expect("connect loopback");
    let mut conn =
        ClientConnection::new(client_cfg, ServerName::try_from("localhost").expect("dns"))
            .expect("client conn");
    let mut tls = Stream::new(&mut conn, &mut tcp);
    tls.write_all(b"ping-pqc-tls13").expect("client write");
    tls.flush().expect("client flush");
    let mut resp = [0u8; 64];
    let n = tls.read(&mut resp).expect("client read");
    assert_eq!(&resp[..n], b"pong-pqc-tls13");
    println!(
        "\n[TCP TLS 1.3 PqcStrict] OK: kx={:?}, suite={:?}, msg={:?}",
        conn.negotiated_key_exchange_group()
            .map(SupportedKxGroup::name),
        conn.negotiated_cipher_suite().map(|s| s.suite()),
        std::str::from_utf8(&resp[..n]).expect("utf8")
    );
    srv_thread.join().expect("server thread");

    // 2. QUIC v1 handshake under PqcStrict.for_quic() with ALPN "h3"
    let quic_policy = TlsPolicy::pqc_strict().for_quic();
    let mut q_cli_cfg = quic_client_config_with_roots(&quic_policy, roots).expect("quic client");
    q_cli_cfg.alpn_protocols = vec![b"h3".to_vec()];
    let mut q_srv_cfg =
        quic_server_config_with_single_cert(&quic_policy, chain, key).expect("quic server");
    q_srv_cfg.alpn_protocols = vec![b"h3".to_vec()];

    let mut q_client = QuicClientConnection::new(
        Arc::new(q_cli_cfg),
        Version::V1,
        ServerName::try_from("localhost").expect("dns"),
        b"demo-tp".to_vec(),
    )
    .expect("quic client conn");
    let mut q_server =
        QuicServerConnection::new(Arc::new(q_srv_cfg), Version::V1, b"demo-tp".to_vec())
            .expect("quic server conn");

    let mut c_space = Space::Initial;
    let mut s_space = Space::Initial;
    for _ in 0..32 {
        let mut progressed = false;
        let mut c_buf = Vec::new();
        let c_kc = q_client.write_hs(&mut c_buf);
        if !c_buf.is_empty() {
            progressed = true;
            q_server
                .read_hs_in_space(&c_buf, c_space)
                .expect("srv read_hs_in_space");
        }
        if matches!(c_kc, Some(KeyChange::Handshake { .. })) {
            progressed = true;
            c_space = Space::Handshake;
        }
        let mut s_buf = Vec::new();
        let s_kc = q_server.write_hs(&mut s_buf);
        if !s_buf.is_empty() {
            progressed = true;
            q_client
                .read_hs_in_space(&s_buf, s_space)
                .expect("cli read_hs_in_space");
        }
        if matches!(s_kc, Some(KeyChange::Handshake { .. })) {
            progressed = true;
            s_space = Space::Handshake;
        }
        if !q_client.is_handshaking() && !q_server.is_handshaking() && !progressed {
            break;
        }
    }

    let negotiated_kx = q_client
        .negotiated_key_exchange_group()
        .map(SupportedKxGroup::name);
    let negotiated_suite = q_client.negotiated_cipher_suite().map(|s| s.suite());
    let negotiated_alpn = q_client.alpn_protocol().map(<[u8]>::to_vec);
    verify_quic_connection_policy(&quic_policy, &QuicConnection::Client(q_client))
        .expect("client QUIC policy verified");
    verify_quic_connection_policy(&quic_policy, &QuicConnection::Server(q_server))
        .expect("server QUIC policy verified");
    println!(
        "[QUIC v1 PqcStrict]     OK: kx={negotiated_kx:?}, suite={negotiated_suite:?}, alpn={:?}",
        negotiated_alpn.as_deref().map(String::from_utf8_lossy)
    );
}
