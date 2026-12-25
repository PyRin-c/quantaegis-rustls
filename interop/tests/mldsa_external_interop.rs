//! Strict bidirectional ML-DSA-65 / ML-DSA-87 + `X25519MLKEM768` (`PqcStrict`) external
//! interoperability tests against OpenSSL 3.6+/4.x and reference `rustls` (`aws_lc_rs`).

use std::fs;
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::Arc;
use std::thread;
use std::time::Duration;

use quantaegis_rustls::{TlsPolicy, client_config_with_roots, server_config_with_single_cert};
use rustls::crypto::{SupportedKxGroup, aws_lc_rs};
use rustls::{
    CipherSuite, ClientConfig, ClientConnection, NamedGroup, ProtocolVersion, RootCertStore,
    ServerConfig, ServerConnection, StreamOwned,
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

struct OpenSslMlDsaPki {
    dir: PathBuf,
    ca_pem: PathBuf,
    leaf_pem: PathBuf,
    leaf_key: PathBuf,
    roots: RootCertStore,
    chain: Vec<CertificateDer<'static>>,
    key: PrivateKeyDer<'static>,
}

impl Drop for OpenSslMlDsaPki {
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

fn generate_openssl_mldsa_pki(openssl: &Path, alg: &str, tag: &str) -> OpenSslMlDsaPki {
    let dir = std::env::temp_dir().join(format!(
        "qa_rustls_openssl_mldsa_{tag}_{}",
        std::process::id()
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).expect("create temp dir");

    let leaf_ext = "basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\nextendedKeyUsage=serverAuth,clientAuth\nsubjectAltName=DNS:localhost\n";
    fs::write(dir.join("leaf.ext"), leaf_ext).expect("write leaf.ext");

    run_openssl(
        openssl,
        &["genpkey", "-algorithm", alg, "-out", "ca.key"],
        &dir,
    );
    let ca_subj = format!("/CN=OpenSSL {alg} Interop {tag} CA");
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

    run_openssl(
        openssl,
        &["genpkey", "-algorithm", alg, "-out", "leaf.key"],
        &dir,
    );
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

    OpenSslMlDsaPki {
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
fn openssl_bidirectional_mldsa65_and_mldsa87_pqc_strict_interop() {
    let openssl = find_openssl();
    let strict = TlsPolicy::pqc_strict();

    for alg in ["ML-DSA-65", "ML-DSA-87"] {
        let pki = generate_openssl_mldsa_pki(&openssl, alg, alg);

        // Direction 1: quantaegis-rustls (PqcStrict) client -> openssl s_server (ML-DSA cert + X25519MLKEM768)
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
            .expect("spawn openssl s_server ML-DSA");

        let mut tcp_opt = None;
        for _ in 0..40 {
            if let Ok(stream) = TcpStream::connect(&addr) {
                tcp_opt = Some(stream);
                break;
            }
            thread::sleep(Duration::from_millis(50));
        }
        let tcp = tcp_opt.expect("connect to openssl ML-DSA s_server");

        let client_cfg = Arc::new(
            client_config_with_roots(&strict, pki.roots.clone()).expect("pqc_strict client"),
        );
        let conn =
            ClientConnection::new(client_cfg, ServerName::try_from("localhost").expect("dns"))
                .expect("client conn");
        let mut tls = StreamOwned::new(conn, tcp);
        tls.write_all(b"GET /leaf.ext HTTP/1.0\r\nHost: localhost\r\n\r\n")
            .expect("write request");
        tls.flush().expect("flush");
        let mut response = String::new();
        let _ = tls.read_to_string(&mut response);
        assert!(
            response.contains("DNS:localhost"),
            "{alg}: expected OpenSSL ML-DSA s_server response, got: {response}"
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

        // Direction 2: openssl s_client -> quantaegis-rustls (PqcStrict) server using OpenSSL's ML-DSA key
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind qa pqc server");
        let server_addr = listener.local_addr().expect("local_addr");
        let server_cfg = Arc::new(
            server_config_with_single_cert(&strict, pki.chain.clone(), pki.key.clone_key())
                .expect("qa pqc_strict server"),
        );
        let server_thread = thread::spawn(move || {
            let (tcp, _) = listener.accept().expect("accept");
            let conn = ServerConnection::new(server_cfg).expect("server conn");
            let mut tls = StreamOwned::new(conn, tcp);
            let mut buf = [0u8; 64];
            let n = tls
                .read(&mut buf)
                .expect("read from openssl ML-DSA s_client");
            assert!(String::from_utf8_lossy(&buf[..n]).contains("hello-mldsa"));
            tls.write_all(b"qa-mldsa-ok\n").expect("write response");
            tls.conn.send_close_notify();
            tls.flush().expect("flush");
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
            .expect("spawn openssl ML-DSA s_client");

        {
            let mut stdin = s_client.stdin.take().expect("stdin");
            stdin.write_all(b"hello-mldsa\n").expect("write stdin");
            stdin.flush().expect("flush stdin");
        }
        let out = s_client.wait_with_output().expect("wait s_client");
        server_thread.join().expect("qa server thread");

        let stdout_s = String::from_utf8_lossy(&out.stdout);
        let stderr_s = String::from_utf8_lossy(&out.stderr);
        assert!(
            out.status.success(),
            "{alg}: openssl ML-DSA s_client failed:\nstdout={stdout_s}\nstderr={stderr_s}"
        );
        assert!(
            stdout_s.contains("Verification: OK")
                && stdout_s.contains("X25519MLKEM768")
                && stdout_s.contains("qa-mldsa-ok"),
            "{alg}: unexpected ML-DSA s_client output:\n{stdout_s}"
        );
    }
}

#[test]
fn rustls_aws_lc_rs_bidirectional_mldsa65_interop() {
    let openssl = find_openssl();
    let pki = generate_openssl_mldsa_pki(&openssl, "ML-DSA-65", "aws_lc_rs_mldsa65");
    let strict = TlsPolicy::pqc_strict();
    let aws_provider = Arc::new(aws_lc_rs::default_provider());

    // Direction 1: quantaegis-rustls (PqcStrict) client -> rustls aws_lc_rs server (ML-DSA-65 cert)
    let qa_client_cfg =
        Arc::new(client_config_with_roots(&strict, pki.roots.clone()).expect("qa client"));
    let aws_server_cfg = Arc::new(
        ServerConfig::builder_with_provider(Arc::clone(&aws_provider))
            .with_protocol_versions(&[&rustls::version::TLS13])
            .expect("tls13")
            .with_no_client_auth()
            .with_single_cert(pki.chain.clone(), pki.key.clone_key())
            .expect("aws ML-DSA server"),
    );

    let mut client = ClientConnection::new(
        qa_client_cfg,
        ServerName::try_from("localhost").expect("dns"),
    )
    .expect("client");
    let mut server = ServerConnection::new(aws_server_cfg).expect("server");
    pump_handshake(&mut client, &mut server);
    assert_eq!(
        client
            .negotiated_key_exchange_group()
            .map(SupportedKxGroup::name),
        Some(NamedGroup::X25519MLKEM768)
    );

    // Direction 2: rustls aws_lc_rs client -> quantaegis-rustls (PqcStrict) server (ML-DSA-65 cert)
    let aws_client_cfg = Arc::new(
        ClientConfig::builder_with_provider(aws_provider)
            .with_protocol_versions(&[&rustls::version::TLS13])
            .expect("tls13")
            .with_root_certificates(pki.roots.clone())
            .with_no_client_auth(),
    );
    let qa_server_cfg = Arc::new(
        server_config_with_single_cert(&strict, pki.chain.clone(), pki.key.clone_key())
            .expect("qa ML-DSA server"),
    );

    let mut client = ClientConnection::new(
        aws_client_cfg,
        ServerName::try_from("localhost").expect("dns"),
    )
    .expect("client");
    let mut server = ServerConnection::new(qa_server_cfg).expect("server");
    pump_handshake(&mut client, &mut server);
    assert_eq!(
        server
            .negotiated_key_exchange_group()
            .map(SupportedKxGroup::name),
        Some(NamedGroup::X25519MLKEM768)
    );
}

fn pump_handshake(client: &mut ClientConnection, server: &mut ServerConnection) {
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
                    server.process_new_packets().expect("s process");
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
                    client.process_new_packets().expect("c process");
                    if n == 0 {
                        break;
                    }
                }
            }
        }
        if !client.is_handshaking() && !server.is_handshaking() && !progressed {
            return;
        }
        if !progressed {
            break;
        }
    }
    assert!(!client.is_handshaking() && !server.is_handshaking());
}
