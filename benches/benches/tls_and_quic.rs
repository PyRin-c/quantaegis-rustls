//! Isolated Criterion benchmark suite comparing `quantaegis-rustls` (Policy B Pure-Rust)
//! side by side against reference `rustls 0.23.49` (`aws_lc_rs`) under identical key exchange,
//! cipher suites, certificates, and payload sizes.

use std::hint::black_box;
use std::io::{Read, Write};
use std::sync::Arc;

use criterion::{BenchmarkId, Criterion, Throughput, criterion_group, criterion_main};
use quantaegis_rustls::aead::{TLS13_AES_256_GCM_SHA384, TLS13_CHACHA20_POLY1305_SHA256};
use quantaegis_rustls::kx::X25519MLKEM768;
use quantaegis_rustls::quic::{QUIC_AES_256_GCM, QUIC_CHACHA20_POLY1305};
use quantaegis_rustls::{
    OsSecureRandom, TlsPolicy, client_config_with_roots, server_config_with_single_cert,
};
use rcgen::{BasicConstraints, CertificateParams, DnType, IsCa, Issuer, KeyPair, PKCS_ED25519};
use rustls::crypto::cipher::{AeadKey, Iv, NONCE_LEN};
use rustls::crypto::{CryptoProvider, SupportedKxGroup, aws_lc_rs};
use rustls::quic::{Algorithm, PacketKey};
use rustls::{ClientConfig, ClientConnection, RootCertStore, ServerConfig, ServerConnection};
use rustls_pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName};
use zeroize::Zeroizing;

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
        .push(DnType::CommonName, "Bench CA");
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

fn drive_tls_handshake(client_cfg: Arc<ClientConfig>, server_cfg: Arc<ServerConfig>) {
    let mut client =
        ClientConnection::new(client_cfg, ServerName::try_from("localhost").expect("dns"))
            .expect("client");
    let mut server = ServerConnection::new(server_cfg).expect("server");
    let mut buf = Vec::with_capacity(4096);

    while client.is_handshaking() || server.is_handshaking() {
        buf.clear();
        if client.wants_write() {
            client.write_tls(&mut buf).expect("c write");
            if !buf.is_empty() {
                server.read_tls(&mut buf.as_slice()).expect("s read");
                server.process_new_packets().expect("s process");
            }
        }
        buf.clear();
        if server.wants_write() {
            server.write_tls(&mut buf).expect("s write");
            if !buf.is_empty() {
                client.read_tls(&mut buf.as_slice()).expect("c read");
                client.process_new_packets().expect("c process");
            }
        }
    }

    client.writer().write_all(b"ping").expect("write");
    buf.clear();
    client.write_tls(&mut buf).expect("c app write");
    server.read_tls(&mut buf.as_slice()).expect("s app read");
    server.process_new_packets().expect("s app process");
    let mut out = [0u8; 4];
    server.reader().read_exact(&mut out).expect("read");
    black_box(out);
}

fn bench_kx_x25519mlkem768(c: &mut Criterion) {
    let mut group = c.benchmark_group("kx/x25519mlkem768_full");

    group.bench_function("quantaegis_rustls", |b| {
        b.iter(|| {
            let cli = X25519MLKEM768.start().expect("start");
            let srv = X25519MLKEM768
                .start_and_complete(cli.pub_key())
                .expect("server");
            let ss = cli.complete(&srv.pub_key).expect("complete");
            black_box(ss.secret_bytes().len());
        });
    });

    let aws_group: &'static dyn SupportedKxGroup = aws_lc_rs::kx_group::X25519MLKEM768;
    group.bench_function("rustls_aws_lc_rs", |b| {
        b.iter(|| {
            let cli = aws_group.start().expect("start");
            let srv = aws_group.start_and_complete(cli.pub_key()).expect("server");
            let ss = cli.complete(&srv.pub_key).expect("complete");
            black_box(ss.secret_bytes().len());
        });
    });

    group.finish();
}

fn bench_tls13_handshakes(c: &mut Criterion) {
    let (roots, chain, key) = make_ed25519_pki();
    let qa_policy = TlsPolicy::hybrid_required();
    let qa_cli = Arc::new(client_config_with_roots(&qa_policy, roots.clone()).expect("qa cli"));
    let qa_srv = Arc::new(
        server_config_with_single_cert(&qa_policy, chain.clone(), key.clone_key()).expect("qa srv"),
    );

    let aws_prov = Arc::new(CryptoProvider {
        kx_groups: vec![aws_lc_rs::kx_group::X25519MLKEM768],
        cipher_suites: vec![aws_lc_rs::cipher_suite::TLS13_AES_256_GCM_SHA384],
        ..aws_lc_rs::default_provider()
    });
    let mut aws_cli_cfg = ClientConfig::builder_with_provider(Arc::clone(&aws_prov))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .expect("tls13")
        .with_root_certificates(roots)
        .with_no_client_auth();
    aws_cli_cfg.resumption = rustls::client::Resumption::disabled();
    let aws_cli = Arc::new(aws_cli_cfg);

    let mut aws_srv_cfg = ServerConfig::builder_with_provider(aws_prov)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .expect("tls13")
        .with_no_client_auth()
        .with_single_cert(chain, key)
        .expect("aws srv");
    aws_srv_cfg.send_tls13_tickets = 0;
    let aws_srv = Arc::new(aws_srv_cfg);

    let mut group = c.benchmark_group("tls13/handshake_x25519mlkem768_ed25519_aes256");
    group.bench_function("quantaegis_rustls", |b| {
        b.iter(|| drive_tls_handshake(Arc::clone(&qa_cli), Arc::clone(&qa_srv)));
    });
    group.bench_function("rustls_aws_lc_rs", |b| {
        b.iter(|| drive_tls_handshake(Arc::clone(&aws_cli), Arc::clone(&aws_srv)));
    });
    group.finish();
}

fn bench_packet_key(alg: &dyn Algorithm) -> Box<dyn PacketKey> {
    let mut key = Zeroizing::<[u8; 32]>::default();
    let mut iv = Zeroizing::<[u8; NONCE_LEN]>::default();
    OsSecureRandom::fill_bytes(key.as_mut()).expect("benchmark key");
    OsSecureRandom::fill_bytes(iv.as_mut()).expect("benchmark IV");
    alg.packet_key(AeadKey::from(*key), Iv::from(*iv))
}

fn bench_quic_1rtt_aead(c: &mut Criterion) {
    let mut group = c.benchmark_group("quic/1rtt_encrypt_decrypt");
    for &size in &[1200usize, 16_384] {
        group.throughput(Throughput::Bytes(size as u64));

        for (label, qa_alg, aws_suite) in [
            (
                "aes256gcm",
                QUIC_AES_256_GCM,
                aws_lc_rs::cipher_suite::TLS13_AES_256_GCM_SHA384,
            ),
            (
                "chacha20poly1305",
                QUIC_CHACHA20_POLY1305,
                aws_lc_rs::cipher_suite::TLS13_CHACHA20_POLY1305_SHA256,
            ),
        ] {
            let aws_alg = aws_suite.tls13().expect("tls13").quic.expect("quic");
            for (provider, alg) in [("quantaegis", qa_alg), ("aws_lc_rs", aws_alg)] {
                // Keep key setup outside the timed loop and the packet counter across samples.
                let pk = bench_packet_key(alg);
                let mut pn = 1u64;
                let mut buf = vec![0xA5u8; size + 16];
                group.bench_with_input(
                    BenchmarkId::new(format!("{provider}_{label}"), size),
                    &size,
                    |b, &sz| {
                        b.iter(|| {
                            let tag = pk
                                .encrypt_in_place(pn, b"quic-hdr", &mut buf[..sz])
                                .expect("enc");
                            buf[sz..sz + 16].copy_from_slice(tag.as_ref());
                            let pt = pk
                                .decrypt_in_place(pn, b"quic-hdr", &mut buf[..sz + 16])
                                .expect("dec");
                            black_box(pt.len());
                            pn += 1;
                        });
                    },
                );
            }
        }
    }
    group.finish();

    // Ensure TLS 1.3 suite constants are referenced cleanly for future record benchmarks.
    black_box((
        TLS13_AES_256_GCM_SHA384.suite(),
        TLS13_CHACHA20_POLY1305_SHA256.suite(),
    ));
}

criterion_group!(
    benches,
    bench_kx_x25519mlkem768,
    bench_tls13_handshakes,
    bench_quic_1rtt_aead
);
criterion_main!(benches);
