//! Strict bidirectional TLS 1.3 interoperability tests between `quantaegis-rustls`
//! and Go stdlib (`crypto/tls`, Go 1.25+) over localhost TCP.

use std::fs;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::{Arc, OnceLock};
use std::thread;
use std::time::Duration;

use quantaegis_rustls::{
    TlsPolicy, client_config_with_roots, client_config_with_roots_and_client_auth,
    server_config_with_single_cert,
};
use rcgen::{
    BasicConstraints, CertificateParams, DnType, IsCa, Issuer, KeyPair, PKCS_ECDSA_P256_SHA256,
    PKCS_ED25519, SignatureAlgorithm,
};
use rustls::crypto::SupportedKxGroup;
use rustls::{
    ClientConnection, NamedGroup, ProtocolVersion, RootCertStore, ServerConnection, StreamOwned,
};
use rustls_pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName};

static GO_PEER_BIN: OnceLock<PathBuf> = OnceLock::new();

fn build_go_peer() -> &'static Path {
    GO_PEER_BIN
        .get_or_init(|| {
            let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
            let go_dir = manifest_dir.join("peers").join("go_tls_peer");
            let out_bin = manifest_dir.join("target").join(if cfg!(windows) {
                "go_tls_peer.exe"
            } else {
                "go_tls_peer"
            });
            let status = Command::new("go")
                .arg("build")
                .arg("-o")
                .arg(&out_bin)
                .arg(".")
                .current_dir(&go_dir)
                .status()
                .expect("failed to invoke `go build` (Go 1.25+ required)");
            assert!(status.success(), "`go build` failed with status {status}");
            out_bin
        })
        .as_path()
}

struct TempPkiFiles {
    dir: PathBuf,
    ca_pem_path: PathBuf,
    cert_pem_path: PathBuf,
    key_pem_path: PathBuf,
    roots: RootCertStore,
    chain: Vec<CertificateDer<'static>>,
    key: PrivateKeyDer<'static>,
}

impl Drop for TempPkiFiles {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.dir);
    }
}

fn write_test_pki(tag: &str, alg: &'static SignatureAlgorithm) -> TempPkiFiles {
    let dir =
        std::env::temp_dir().join(format!("qa_rustls_go_interop_{tag}_{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).expect("create temp dir");

    let ca_key = KeyPair::generate_for(alg).expect("ca keygen");
    let mut ca_params = CertificateParams::new(Vec::<String>::new()).expect("ca params");
    ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    ca_params
        .distinguished_name
        .push(DnType::CommonName, format!("Go Interop {tag} CA"));
    let ca_cert = ca_params.self_signed(&ca_key).expect("ca self-sign");
    let ca_issuer = Issuer::new(ca_params, ca_key);

    let leaf_key = KeyPair::generate_for(alg).expect("leaf keygen");
    let mut leaf_params = CertificateParams::new(vec!["localhost".to_owned()]).expect("leaf");
    leaf_params
        .distinguished_name
        .push(DnType::CommonName, "localhost");
    let leaf_cert = leaf_params
        .signed_by(&leaf_key, &ca_issuer)
        .expect("leaf sign");

    let ca_pem_path = dir.join("ca.pem");
    let cert_pem_path = dir.join("server.pem");
    let key_pem_path = dir.join("server.key");
    fs::write(&ca_pem_path, ca_cert.pem()).expect("write ca");
    fs::write(&cert_pem_path, leaf_cert.pem()).expect("write cert");
    fs::write(&key_pem_path, leaf_key.serialize_pem()).expect("write key");

    let mut roots = RootCertStore::empty();
    roots.add(ca_cert.der().clone()).expect("add root");

    TempPkiFiles {
        dir,
        ca_pem_path,
        cert_pem_path,
        key_pem_path,
        roots,
        chain: vec![leaf_cert.der().clone()],
        key: PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(leaf_key.serialize_der())),
    }
}

#[test]
fn go_stdlib_bidirectional_x25519mlkem768_interop() {
    let go_bin = build_go_peer();

    for (label, alg) in [
        ("ed25519", &PKCS_ED25519),
        ("p256", &PKCS_ECDSA_P256_SHA256),
    ] {
        let pki = write_test_pki(label, alg);

        // Direction 1: quantaegis-rustls (HybridRequired) client -> Go 1.27 server
        let mut child = Command::new(go_bin)
            .args([
                "-mode",
                "server",
                "-addr",
                "127.0.0.1:0",
                "-curves",
                "hybrid",
                "-cert",
            ])
            .arg(&pki.cert_pem_path)
            .arg("-key")
            .arg(&pki.key_pem_path)
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn go server");

        let mut stdout = BufReader::new(child.stdout.take().expect("go stdout"));
        let mut ready_line = String::new();
        stdout.read_line(&mut ready_line).expect("read READY");
        let addr = ready_line
            .trim()
            .strip_prefix("READY ")
            .expect("expected READY <addr>")
            .to_owned();

        let client_cfg = Arc::new(
            client_config_with_roots(&TlsPolicy::hybrid_required(), pki.roots.clone())
                .expect("qa client cfg"),
        );
        let tcp = TcpStream::connect(&addr).expect("connect to go server");
        let conn =
            ClientConnection::new(client_cfg, ServerName::try_from("localhost").expect("dns"))
                .expect("client conn");
        let mut tls = StreamOwned::new(conn, tcp);
        tls.write_all(b"ping-from-quantaegis").expect("write");
        tls.flush().expect("flush");
        let mut reply = vec![0u8; 64];
        let n = tls.read(&mut reply).expect("read reply");
        assert_eq!(&reply[..n], b"go-echo:ping-from-quantaegis");
        assert_eq!(tls.conn.protocol_version(), Some(ProtocolVersion::TLSv1_3));
        assert_eq!(
            tls.conn
                .negotiated_key_exchange_group()
                .map(SupportedKxGroup::name),
            Some(NamedGroup::X25519MLKEM768)
        );
        drop(tls);

        let mut hs_line = String::new();
        stdout.read_line(&mut hs_line).expect("read HANDSHAKE");
        let status = child.wait().expect("wait go server");
        assert!(status.success(), "go server exited with {status}");
        assert!(
            hs_line.contains("version=0x0304") && hs_line.contains("curve=X25519MLKEM768"),
            "{label}: unexpected Go server handshake line: {hs_line}"
        );

        // Direction 2: Go 1.27 client -> quantaegis-rustls (HybridRequired) server
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind qa server");
        let server_addr = listener.local_addr().expect("local_addr");
        let server_cfg = Arc::new(
            server_config_with_single_cert(
                &TlsPolicy::hybrid_required(),
                pki.chain.clone(),
                pki.key.clone_key(),
            )
            .expect("qa server cfg"),
        );

        let server_thread = thread::spawn(move || {
            let (tcp, _) = listener.accept().expect("accept");
            let conn = ServerConnection::new(server_cfg).expect("server conn");
            let mut tls = StreamOwned::new(conn, tcp);
            let mut buf = [0u8; 64];
            let n = tls.read(&mut buf).expect("read from go client");
            assert_eq!(&buf[..n], b"hello-from-go");
            tls.write_all(b"qa-echo:hello-from-go")
                .expect("write to go client");
            tls.flush().expect("flush");
            assert_eq!(tls.conn.protocol_version(), Some(ProtocolVersion::TLSv1_3));
            assert_eq!(
                tls.conn
                    .negotiated_key_exchange_group()
                    .map(SupportedKxGroup::name),
                Some(NamedGroup::X25519MLKEM768)
            );
        });

        let out = Command::new(go_bin)
            .args([
                "-mode",
                "client",
                "-addr",
                &server_addr.to_string(),
                "-curves",
                "hybrid",
                "-server-name",
                "localhost",
                "-ca",
            ])
            .arg(&pki.ca_pem_path)
            .output()
            .expect("run go client");
        server_thread.join().expect("qa server thread panicked");
        let out_str = String::from_utf8_lossy(&out.stdout);
        let err_str = String::from_utf8_lossy(&out.stderr);
        assert!(
            out.status.success(),
            "go client failed: stdout={out_str} stderr={err_str}"
        );
        assert!(
            out_str.contains("version=0x0304")
                && out_str.contains("curve=X25519MLKEM768")
                && out_str.contains("REPLY qa-echo:hello-from-go"),
            "{label}: unexpected Go client output: {out_str}"
        );
    }
}

#[test]
fn go_https_mtls_keep_alive_with_multirecord_body() {
    let server = write_test_pki("https_server", &PKCS_ECDSA_P256_SHA256);
    let client = write_test_pki("https_client", &PKCS_ED25519);
    let mut config = client_config_with_roots_and_client_auth(
        &TlsPolicy::hybrid_required(),
        server.roots.clone(),
        client.chain.clone(),
        client.key.clone_key(),
    )
    .expect("mTLS client");
    config.alpn_protocols = vec![b"http/1.1".to_vec()];
    let mut child = Command::new(build_go_peer())
        .args(["-mode", "server", "-cert"])
        .arg(&server.cert_pem_path)
        .arg("-key")
        .arg(&server.key_pem_path)
        .arg("-https-client-ca")
        .arg(&client.ca_pem_path)
        .stdout(Stdio::piped())
        .spawn()
        .expect("start Go HTTPS peer");
    let mut output = BufReader::new(child.stdout.take().expect("Go stdout"));
    let mut ready = String::new();
    output.read_line(&mut ready).expect("Go address");
    let addr: std::net::SocketAddr = ready
        .trim()
        .strip_prefix("READY ")
        .expect("READY")
        .parse()
        .expect("address");
    let timeout = Duration::from_secs(15);
    let tcp = TcpStream::connect_timeout(&addr, timeout).expect("connect");
    tcp.set_read_timeout(Some(timeout)).expect("read timeout");
    tcp.set_write_timeout(Some(timeout)).expect("write timeout");
    let conn = ClientConnection::new(
        Arc::new(config),
        ServerName::try_from("localhost").expect("SNI"),
    )
    .expect("client");
    let mut tls = BufReader::new(StreamOwned::new(conn, tcp));
    for size in [13, 65_537] {
        let body: Vec<_> = (0..=255u8).cycle().take(size).collect();
        let writer = tls.get_mut();
        write!(
            writer,
            "POST /echo HTTP/1.1\r\nHost: localhost\r\nContent-Length: {size}\r\n\r\n"
        )
        .expect("request");
        writer.write_all(&body).expect("body");
        writer.flush().expect("flush");
        let mut line = String::new();
        tls.read_line(&mut line).expect("response");
        assert_eq!(line, "HTTP/1.1 200 OK\r\n");
        let mut length = None;
        loop {
            line.clear();
            assert_ne!(tls.read_line(&mut line).expect("headers"), 0);
            if line == "\r\n" {
                break;
            }
            if let Some(len) = line.strip_prefix("Content-Length: ") {
                length = len.trim().parse::<usize>().ok();
            }
        }
        assert_eq!(length, Some(size));
        let mut reply = vec![0; size];
        tls.read_exact(&mut reply).expect("response body");
        assert!(reply == body);
    }
    let conn = &tls.get_ref().conn;
    assert_eq!(conn.protocol_version(), Some(ProtocolVersion::TLSv1_3));
    assert_eq!(conn.alpn_protocol(), Some(b"http/1.1".as_slice()));
    assert_eq!(
        conn.negotiated_key_exchange_group()
            .map(SupportedKxGroup::name),
        Some(NamedGroup::X25519MLKEM768)
    );
    assert!(child.wait().expect("wait for Go").success());
}

#[test]
fn go_stdlib_negative_no_downgrade_and_untrusted_ca() {
    let go_bin = build_go_peer();
    let pki = write_test_pki("neg_trusted", &PKCS_ECDSA_P256_SHA256);
    let untrusted = write_test_pki("neg_untrusted", &PKCS_ECDSA_P256_SHA256);

    // 1. Go X25519-only client MUST be rejected by HybridRequired QA server.
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
    let addr = listener.local_addr().expect("addr");
    let server_cfg = Arc::new(
        server_config_with_single_cert(
            &TlsPolicy::hybrid_required(),
            pki.chain.clone(),
            pki.key.clone_key(),
        )
        .expect("qa server"),
    );
    let handle = thread::spawn(move || {
        let (tcp, _) = listener.accept().expect("accept");
        let conn = ServerConnection::new(server_cfg).expect("server conn");
        let mut tls = StreamOwned::new(conn, tcp);
        let mut buf = [0u8; 16];
        assert!(tls.read(&mut buf).is_err());
    });
    let out = Command::new(go_bin)
        .args([
            "-mode",
            "client",
            "-addr",
            &addr.to_string(),
            "-curves",
            "x25519",
            "-server-name",
            "localhost",
            "-ca",
        ])
        .arg(&pki.ca_pem_path)
        .output()
        .expect("run go x25519 client");
    handle.join().expect("server thread");
    assert!(
        !out.status.success(),
        "Go X25519-only client must fail against HybridRequired QA server"
    );

    // 2. Go client with untrusted CA MUST fail against QA server.
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
    let addr = listener.local_addr().expect("addr");
    let server_cfg = Arc::new(
        server_config_with_single_cert(
            &TlsPolicy::hybrid_required(),
            pki.chain.clone(),
            pki.key.clone_key(),
        )
        .expect("qa server"),
    );
    let handle = thread::spawn(move || {
        let (tcp, _) = listener.accept().expect("accept");
        let conn = ServerConnection::new(server_cfg).expect("server conn");
        let mut tls = StreamOwned::new(conn, tcp);
        let mut buf = [0u8; 16];
        let _ = tls.read(&mut buf);
    });
    let out = Command::new(go_bin)
        .args([
            "-mode",
            "client",
            "-addr",
            &addr.to_string(),
            "-curves",
            "hybrid",
            "-server-name",
            "localhost",
            "-ca",
        ])
        .arg(&untrusted.ca_pem_path)
        .output()
        .expect("run go untrusted client");
    handle.join().expect("server thread");
    assert!(
        !out.status.success(),
        "Go client with untrusted CA must fail certificate verification"
    );
}
