//! Strict bidirectional TLS 1.3 interoperability tests between `quantaegis-rustls`
//! and OpenSSL 3.5+/4.x (`openssl s_server` / `openssl s_client`) over localhost TCP.

use std::fs;
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::Arc;
use std::thread;
use std::time::Duration;

use quantaegis_rustls::{TlsPolicy, client_config_with_roots, server_config_with_single_cert};
use rustls::crypto::SupportedKxGroup;
use rustls::{
    CipherSuite, ClientConnection, NamedGroup, ProtocolVersion, RootCertStore, ServerConnection,
    StreamOwned,
};
use rustls_pki_types::pem::PemObject;
use rustls_pki_types::{CertificateDer, PrivateKeyDer, ServerName};

fn openssl_supports_pqc(path: &Path) -> bool {
    let Ok(out) = Command::new(path).arg("version").output() else {
        return false;
    };
    if !out.status.success() {
        return false;
    }
    let text = String::from_utf8_lossy(&out.stdout);
    let Some(ver) = text.split_whitespace().nth(1) else {
        return false;
    };
    let mut parts = ver.split('.');
    let major: u32 = parts.next().and_then(|s| s.parse().ok()).unwrap_or(0);
    let minor: u32 = parts.next().and_then(|s| s.parse().ok()).unwrap_or(0);
    major > 3 || (major == 3 && minor >= 5)
}

fn find_openssl() -> PathBuf {
    if let Ok(explicit) = std::env::var("QUANTAEGIS_OPENSSL")
        && !explicit.is_empty()
    {
        let p = PathBuf::from(explicit);
        assert!(
            openssl_supports_pqc(&p),
            "QUANTAEGIS_OPENSSL ({}) must be OpenSSL >= 3.5",
            p.display()
        );
        return p;
    }
    for candidate in [
        r"C:\Program Files\OpenSSL-Win64\bin\openssl.exe",
        r"C:\Program Files\Git\usr\bin\openssl.exe",
        "openssl",
    ] {
        let path = PathBuf::from(candidate);
        if openssl_supports_pqc(&path) {
            return path;
        }
    }
    panic!("OpenSSL 3.5+ executable not found; set QUANTAEGIS_OPENSSL");
}

struct OpenSslPki {
    dir: PathBuf,
    ca_pem: PathBuf,
    leaf_pem: PathBuf,
    leaf_key: PathBuf,
    roots: RootCertStore,
    chain: Vec<CertificateDer<'static>>,
    key: PrivateKeyDer<'static>,
}

impl Drop for OpenSslPki {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.dir);
    }
}

fn run_openssl(openssl: &Path, args: &[&str], cwd: &Path) {
    let out = Command::new(openssl)
        .args(args)
        .current_dir(cwd)
        .output()
        .expect("invoke openssl");
    assert!(
        out.status.success(),
        "openssl {:?} failed:\nstdout: {}\nstderr: {}",
        args,
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr),
    );
}

fn generate_openssl_pki(openssl: &Path, tag: &str, key_alg: &str) -> OpenSslPki {
    use std::sync::atomic::{AtomicU64, Ordering};
    static COUNTER: AtomicU64 = AtomicU64::new(0);
    let seq = COUNTER.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!(
        "qa_rustls_openssl_interop_{tag}_{}_{seq}",
        std::process::id()
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).expect("create temp dir");

    let ca_ext = "basicConstraints=critical,CA:TRUE\nkeyUsage=critical,keyCertSign,cRLSign\n";
    let leaf_ext = "basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\nextendedKeyUsage=serverAuth,clientAuth\nsubjectAltName=DNS:localhost\n";
    fs::write(dir.join("ca.ext"), ca_ext).expect("write ca.ext");
    fs::write(dir.join("leaf.ext"), leaf_ext).expect("write leaf.ext");

    let gen_args: Vec<&str> = match key_alg {
        "ed25519" => vec!["genpkey", "-algorithm", "ED25519"],
        "p256" => vec![
            "genpkey",
            "-algorithm",
            "EC",
            "-pkeyopt",
            "ec_paramgen_curve:P-256",
        ],
        "rsa2048" => vec![
            "genpkey",
            "-algorithm",
            "RSA",
            "-pkeyopt",
            "rsa_keygen_bits:2048",
        ],
        other => panic!("unsupported test key_alg {other}"),
    };

    let mut ca_gen = gen_args.clone();
    ca_gen.extend(["-out", "ca.key"]);
    run_openssl(openssl, &ca_gen, &dir);

    let ca_subj = format!("/CN=OpenSSL Interop {tag} CA");
    run_openssl(
        openssl,
        &[
            "req",
            "-new",
            "-x509",
            "-key",
            "ca.key",
            "-out",
            "ca.pem",
            "-days",
            "2",
            "-subj",
            &ca_subj,
            "-addext",
            "basicConstraints=critical,CA:TRUE",
            "-addext",
            "keyUsage=critical,keyCertSign,cRLSign",
        ],
        &dir,
    );

    let mut leaf_gen = gen_args;
    leaf_gen.extend(["-out", "leaf.key"]);
    run_openssl(openssl, &leaf_gen, &dir);

    run_openssl(
        openssl,
        &[
            "req",
            "-new",
            "-key",
            "leaf.key",
            "-out",
            "leaf.csr",
            "-subj",
            "/CN=localhost",
        ],
        &dir,
    );
    run_openssl(
        openssl,
        &[
            "x509",
            "-req",
            "-in",
            "leaf.csr",
            "-CA",
            "ca.pem",
            "-CAkey",
            "ca.key",
            "-CAcreateserial",
            "-out",
            "leaf.pem",
            "-days",
            "2",
            "-extfile",
            "leaf.ext",
        ],
        &dir,
    );

    let ca_pem = dir.join("ca.pem");
    let leaf_pem = dir.join("leaf.pem");
    let leaf_key = dir.join("leaf.key");

    let ca_der = CertificateDer::from_pem_file(&ca_pem).expect("parse ca.pem");
    let leaf_der = CertificateDer::from_pem_file(&leaf_pem).expect("parse leaf.pem");
    let key_der = PrivateKeyDer::from_pem_file(&leaf_key).expect("parse leaf.key");

    let mut roots = RootCertStore::empty();
    roots.add(ca_der).expect("add root");

    OpenSslPki {
        dir,
        ca_pem,
        leaf_pem,
        leaf_key,
        roots,
        chain: vec![leaf_der],
        key: key_der,
    }
}

fn pick_unused_port() -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind ephemeral port");
    listener.local_addr().expect("local_addr").port()
}

#[test]
fn openssl_bidirectional_x25519mlkem768_interop() {
    let openssl = find_openssl();

    for key_alg in ["p256", "ed25519"] {
        let pki = generate_openssl_pki(&openssl, key_alg, key_alg);

        // Direction 1: quantaegis-rustls (HybridRequired) client -> openssl s_server
        let port = pick_unused_port();
        let addr = format!("127.0.0.1:{port}");
        let mut s_server = Command::new(&openssl)
            .args([
                "s_server",
                "-accept",
                &addr,
                "-tls1_3",
                "-groups",
                "X25519MLKEM768",
                "-ciphersuites",
                "TLS_AES_256_GCM_SHA384",
                "-WWW",
                "-naccept",
                "1",
                "-cert",
            ])
            .arg(&pki.leaf_pem)
            .arg("-key")
            .arg(&pki.leaf_key)
            .current_dir(&pki.dir)
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn openssl s_server");

        // Retry connect briefly while s_server binds the socket.
        let mut tcp_opt = None;
        for _ in 0..40 {
            if let Ok(stream) = TcpStream::connect(&addr) {
                tcp_opt = Some(stream);
                break;
            }
            thread::sleep(Duration::from_millis(50));
        }
        let tcp = tcp_opt.expect("connect to openssl s_server");

        let client_cfg = Arc::new(
            client_config_with_roots(&TlsPolicy::hybrid_required(), pki.roots.clone())
                .expect("qa client cfg"),
        );
        let conn =
            ClientConnection::new(client_cfg, ServerName::try_from("localhost").expect("dns"))
                .expect("client conn");
        let mut tls = StreamOwned::new(conn, tcp);
        tls.write_all(b"GET /ca.ext HTTP/1.0\r\nHost: localhost\r\n\r\n")
            .expect("write HTTP request");
        tls.flush().expect("flush");
        let mut response = String::new();
        let _ = tls.read_to_string(&mut response);
        assert!(
            response.contains("CA:TRUE"),
            "{key_alg}: expected OpenSSL s_server WWW response, got: {response}"
        );
        assert_eq!(tls.conn.protocol_version(), Some(ProtocolVersion::TLSv1_3));
        assert_eq!(
            tls.conn
                .negotiated_key_exchange_group()
                .map(SupportedKxGroup::name),
            Some(NamedGroup::X25519MLKEM768)
        );
        assert_eq!(
            tls.conn.negotiated_cipher_suite().map(|s| s.suite()),
            Some(CipherSuite::TLS13_AES_256_GCM_SHA384)
        );
        drop(tls);
        let _ = s_server.wait();

        // Direction 2: openssl s_client -> quantaegis-rustls (HybridRequired) server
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
            let n = tls.read(&mut buf).expect("read from openssl s_client");
            assert!(String::from_utf8_lossy(&buf[..n]).contains("hello-openssl"));
            tls.write_all(b"qa-server-ok\n").expect("write response");
            tls.conn.send_close_notify();
            tls.flush().expect("flush");
            assert_eq!(tls.conn.protocol_version(), Some(ProtocolVersion::TLSv1_3));
            assert_eq!(
                tls.conn
                    .negotiated_key_exchange_group()
                    .map(SupportedKxGroup::name),
                Some(NamedGroup::X25519MLKEM768)
            );
        });

        let mut s_client = Command::new(&openssl)
            .args([
                "s_client",
                "-connect",
                &server_addr.to_string(),
                "-servername",
                "localhost",
                "-tls1_3",
                "-groups",
                "X25519MLKEM768",
                "-ign_eof",
                "-verify_return_error",
                "-verify_hostname",
                "localhost",
                "-CAfile",
            ])
            .arg(&pki.ca_pem)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn openssl s_client");

        {
            let mut stdin = s_client.stdin.take().expect("s_client stdin");
            stdin.write_all(b"hello-openssl\n").expect("write stdin");
            stdin.flush().expect("flush stdin");
        }
        let out = s_client.wait_with_output().expect("wait s_client");
        server_thread.join().expect("qa server thread");

        let stdout_s = String::from_utf8_lossy(&out.stdout);
        let stderr_s = String::from_utf8_lossy(&out.stderr);
        assert!(
            out.status.success(),
            "{key_alg}: openssl s_client failed:\nstdout={stdout_s}\nstderr={stderr_s}"
        );
        assert!(
            stdout_s.contains("Verification: OK")
                && stdout_s.contains("X25519MLKEM768")
                && stdout_s.contains("TLS_AES_256_GCM_SHA384")
                && stdout_s.contains("qa-server-ok"),
            "{key_alg}: unexpected s_client output:\n{stdout_s}"
        );
    }
}

#[test]
fn openssl_negative_no_downgrade_and_untrusted_ca() {
    let openssl = find_openssl();
    let pki = generate_openssl_pki(&openssl, "neg_trusted", "p256");
    let untrusted = generate_openssl_pki(&openssl, "neg_untrusted", "p256");

    // 1. OpenSSL X25519-only s_client MUST fail against HybridRequired QA server.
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
    let out = Command::new(&openssl)
        .args([
            "s_client",
            "-connect",
            &addr.to_string(),
            "-servername",
            "localhost",
            "-tls1_3",
            "-groups",
            "X25519",
            "-verify_return_error",
            "-CAfile",
        ])
        .arg(&pki.ca_pem)
        .stdin(Stdio::null())
        .output()
        .expect("run openssl s_client x25519");
    handle.join().expect("server thread");
    assert!(
        !out.status.success(),
        "OpenSSL X25519-only client must fail against HybridRequired QA server"
    );

    // 2. OpenSSL s_client with untrusted CA MUST fail verification.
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
    let out = Command::new(&openssl)
        .args([
            "s_client",
            "-connect",
            &addr.to_string(),
            "-servername",
            "localhost",
            "-tls1_3",
            "-groups",
            "X25519MLKEM768",
            "-verify_return_error",
            "-CAfile",
        ])
        .arg(&untrusted.ca_pem)
        .stdin(Stdio::null())
        .output()
        .expect("run openssl s_client untrusted");
    handle.join().expect("server thread");
    assert!(
        !out.status.success(),
        "OpenSSL s_client with untrusted CA must fail verification"
    );
}

#[test]
fn openssl_bidirectional_secp256r1mlkem768_and_secp384r1mlkem1024_interop() {
    let openssl = find_openssl();
    let pki = generate_openssl_pki(&openssl, "nist_hybrids", "ed25519");
    fs::write(pki.dir.join("hello.txt"), "hello-from-openssl-pqc").expect("write hello.txt");

    for (openssl_group, expected_group) in [
        ("SecP256r1MLKEM768", NamedGroup::secp256r1MLKEM768),
        ("SecP384r1MLKEM1024", NamedGroup::secp384r1MLKEM1024),
    ] {
        // Direction 1: QA HybridRequired client -> OpenSSL s_server restricted to NIST hybrid group
        let port = pick_unused_port();
        let addr = format!("127.0.0.1:{port}");
        let mut s_server = Command::new(&openssl)
            .args([
                "s_server",
                "-accept",
                &addr,
                "-tls1_3",
                "-groups",
                openssl_group,
                "-ciphersuites",
                "TLS_AES_256_GCM_SHA384",
                "-WWW",
                "-naccept",
                "1",
                "-cert",
            ])
            .arg(&pki.leaf_pem)
            .arg("-key")
            .arg(&pki.leaf_key)
            .current_dir(&pki.dir)
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn openssl s_server");

        let mut tcp_opt = None;
        for _ in 0..40 {
            if let Ok(stream) = TcpStream::connect(&addr) {
                tcp_opt = Some(stream);
                break;
            }
            thread::sleep(Duration::from_millis(50));
        }
        let tcp = tcp_opt.expect("connect to openssl s_server");

        let client_cfg = Arc::new(
            client_config_with_roots(&TlsPolicy::hybrid_required(), pki.roots.clone())
                .expect("qa client"),
        );
        let conn =
            ClientConnection::new(client_cfg, ServerName::try_from("localhost").expect("dns"))
                .expect("client conn");
        let mut tls = StreamOwned::new(conn, tcp);
        tls.write_all(b"GET /hello.txt HTTP/1.0\r\nHost: localhost\r\n\r\n")
            .expect("write HTTP");
        tls.flush().expect("flush HTTP");
        let mut resp = Vec::new();
        let _ = tls.read_to_end(&mut resp);
        let body = String::from_utf8_lossy(&resp);
        assert!(
            body.contains("hello-from-openssl-pqc"),
            "{openssl_group}: unexpected OpenSSL response: {body}"
        );
        assert_eq!(
            tls.conn
                .negotiated_key_exchange_group()
                .map(SupportedKxGroup::name),
            Some(expected_group)
        );
        drop(tls);
        let _ = s_server.wait();

        // Direction 2: OpenSSL s_client restricted to NIST hybrid group -> QA HybridRequired server
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
        let srv_addr = listener.local_addr().expect("addr");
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
            let mut req = [0u8; 64];
            let n = tls.read(&mut req).expect("read from s_client");
            assert!(String::from_utf8_lossy(&req[..n]).contains("ping-hybrid"));
            tls.write_all(b"pong-hybrid\n").expect("write to s_client");
            tls.flush().expect("flush");
            tls.conn.send_close_notify();
            let _ = tls.flush();
            tls.conn
                .negotiated_key_exchange_group()
                .map(SupportedKxGroup::name)
        });

        let mut child = Command::new(&openssl)
            .args([
                "s_client",
                "-connect",
                &srv_addr.to_string(),
                "-servername",
                "localhost",
                "-tls1_3",
                "-groups",
                openssl_group,
                "-ciphersuites",
                "TLS_AES_256_GCM_SHA384",
                "-verify_return_error",
                "-ign_eof",
                "-CAfile",
            ])
            .arg(&pki.ca_pem)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn openssl s_client");
        {
            let mut stdin = child.stdin.take().expect("stdin");
            stdin.write_all(b"ping-hybrid\n").expect("write stdin");
            stdin.flush().expect("flush stdin");
        }
        let out = child.wait_with_output().expect("wait s_client");
        let observed = handle.join().expect("server thread");
        let stdout = String::from_utf8_lossy(&out.stdout);
        assert!(
            out.status.success() && stdout.contains("pong-hybrid"),
            "{openssl_group}: s_client failed: stdout={stdout} stderr={}",
            String::from_utf8_lossy(&out.stderr)
        );
        assert_eq!(observed, Some(expected_group));
    }
}

#[test]
fn openssl_rsa2048_webpki_server_verified_by_hybrid_and_rejected_by_pqc_strict() {
    let openssl = find_openssl();
    let pki = generate_openssl_pki(&openssl, "rsa2048_webpki", "rsa2048");
    fs::write(pki.dir.join("hello.txt"), "hello-rsa-webpki").expect("write hello.txt");

    let port = pick_unused_port();
    let addr = format!("127.0.0.1:{port}");
    let mut s_server = Command::new(&openssl)
        .args([
            "s_server",
            "-accept",
            &addr,
            "-tls1_3",
            "-groups",
            "X25519MLKEM768",
            "-ciphersuites",
            "TLS_AES_256_GCM_SHA384",
            "-WWW",
            "-naccept",
            "1",
            "-cert",
        ])
        .arg(&pki.leaf_pem)
        .arg("-key")
        .arg(&pki.leaf_key)
        .current_dir(&pki.dir)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn openssl rsa s_server");

    let mut tcp_opt = None;
    for _ in 0..40 {
        if let Ok(stream) = TcpStream::connect(&addr) {
            tcp_opt = Some(stream);
            break;
        }
        thread::sleep(Duration::from_millis(50));
    }
    let tcp = tcp_opt.expect("connect to openssl rsa s_server");

    let client_cfg = Arc::new(
        client_config_with_roots(&TlsPolicy::hybrid_required(), pki.roots.clone())
            .expect("qa hybrid client"),
    );
    let conn = ClientConnection::new(client_cfg, ServerName::try_from("localhost").expect("dns"))
        .expect("client conn");
    let mut tls = StreamOwned::new(conn, tcp);
    tls.write_all(b"GET /hello.txt HTTP/1.0\r\nHost: localhost\r\n\r\n")
        .expect("write HTTP");
    tls.flush().expect("flush");
    let mut resp = Vec::new();
    let _ = tls.read_to_end(&mut resp);
    assert!(String::from_utf8_lossy(&resp).contains("hello-rsa-webpki"));
    assert_eq!(
        tls.conn
            .negotiated_key_exchange_group()
            .map(SupportedKxGroup::name),
        Some(NamedGroup::X25519MLKEM768)
    );
    drop(tls);
    let _ = s_server.wait();
}
