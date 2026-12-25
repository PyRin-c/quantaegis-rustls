//! Standalone TLS 1.3 handshake, cipher-suite, policy, and negative integration tests.
//!
//! Uses `rcgen` with `default-features = false` and Pure-Rust signing adapters (Ed25519,
//! ECDSA P-256, ECDSA P-384) so even test builds require zero `ring`, `aws-lc-rs`, or `openssl`.

#![allow(clippy::expect_used)]

use std::io::{Read, Write};
use std::sync::Arc;

use ed25519_dalek::Signer as _;
use pkcs8::EncodePrivateKey;
use quantaegis_rustls::aead::{
    TLS13_AES_128_GCM_SHA256, TLS13_AES_256_GCM_SHA384, TLS13_CHACHA20_POLY1305_SHA256,
};
use quantaegis_rustls::kx::X25519;
use quantaegis_rustls::{
    Error, OsSecureRandom, PolicyKeyShareSelector, ResumptionPolicy, TlsPolicy, TlsProfile,
    apply_policy_to_client_config, capabilities, client_config_with_roots, provider,
    server_config_with_single_cert,
};
use rcgen::{
    BasicConstraints, CertificateParams, DnType, IsCa, Issuer, PKCS_ECDSA_P256_SHA256,
    PKCS_ECDSA_P384_SHA384, PKCS_ED25519, PublicKeyData, SerialNumber, SignatureAlgorithm,
    SigningKey as RcgenSigningKey,
};
use rustls::crypto::{CryptoProvider, SupportedKxGroup};
use rustls::{
    CertificateError, CipherSuite, ClientConfig, ClientConnection, Error as RustlsError,
    InconsistentKeys, NamedGroup, ProtocolVersion, RootCertStore, ServerConfig, ServerConnection,
};
use rustls_pki_types::{
    CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, PrivateSec1KeyDer, ServerName,
};

// ---------------------------------------------------------------------------
// Pure-Rust rcgen SigningKey adapters (zero ring / aws-lc-rs / openssl)
// ---------------------------------------------------------------------------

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
        // RFC 8410 Ed25519 PKCS#8 v1 DER: fixed 16-byte header + 32-byte raw seed.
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

struct PureP256Key {
    secret: p256::SecretKey,
    signing: p256::ecdsa::SigningKey,
    public_sec1: Vec<u8>,
}

impl PureP256Key {
    fn generate() -> Self {
        let mut seed = [0u8; 32];
        loop {
            OsSecureRandom::fill_bytes(&mut seed).expect("OS RNG succeeds");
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
        let doc = self
            .secret
            .to_pkcs8_der()
            .expect("P-256 PKCS#8 encode succeeds");
        PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(doc.as_bytes().to_vec()))
    }

    fn sec1_der(&self) -> PrivateKeyDer<'static> {
        let doc = self
            .secret
            .to_sec1_der()
            .expect("P-256 SEC1 encode succeeds");
        PrivateKeyDer::Sec1(PrivateSec1KeyDer::from(doc.to_vec()))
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
            OsSecureRandom::fill_bytes(&mut seed).expect("OS RNG succeeds");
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
        let doc = self
            .secret
            .to_pkcs8_der()
            .expect("P-384 PKCS#8 encode succeeds");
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

struct TestPki {
    roots: RootCertStore,
    server_chain: Vec<CertificateDer<'static>>,
    server_key: PrivateKeyDer<'static>,
}

fn generate_ed25519_pki(ca_cn: &str, dns_name: &str) -> TestPki {
    let ca_key = PureEd25519Key::generate();
    let mut ca_params = CertificateParams::new(Vec::<String>::new()).expect("ca params");
    ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    ca_params.serial_number = Some(SerialNumber::from(1u64));
    ca_params.distinguished_name.push(DnType::CommonName, ca_cn);
    let ca_cert = ca_params.self_signed(&ca_key).expect("ca self-sign");
    let ca_issuer = Issuer::new(ca_params, ca_key);

    let leaf_key = PureEd25519Key::generate();
    let mut leaf_params = CertificateParams::new(vec![dns_name.to_owned()]).expect("leaf params");
    leaf_params.serial_number = Some(SerialNumber::from(2u64));
    leaf_params
        .distinguished_name
        .push(DnType::CommonName, dns_name);
    let leaf_cert = leaf_params
        .signed_by(&leaf_key, &ca_issuer)
        .expect("leaf sign");

    let mut roots = RootCertStore::empty();
    roots.add(ca_cert.der().clone()).expect("add root");

    TestPki {
        roots,
        server_chain: vec![leaf_cert.der().clone(), ca_cert.der().clone()],
        server_key: leaf_key.private_key_der(),
    }
}

fn generate_p256_chain_pki(dns_name: &str, use_sec1_key: bool) -> TestPki {
    let root_key = PureP256Key::generate();
    let mut root_params = CertificateParams::new(Vec::<String>::new()).expect("root params");
    root_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    root_params.serial_number = Some(SerialNumber::from(10u64));
    root_params
        .distinguished_name
        .push(DnType::CommonName, "QuantAegis Test P-256 Root CA");
    let root_cert = root_params.self_signed(&root_key).expect("root self-sign");
    let root_issuer = Issuer::new(root_params, root_key);

    let int_key = PureP256Key::generate();
    let mut int_params = CertificateParams::new(Vec::<String>::new()).expect("int params");
    int_params.is_ca = IsCa::Ca(BasicConstraints::Constrained(0));
    int_params.serial_number = Some(SerialNumber::from(11u64));
    int_params
        .distinguished_name
        .push(DnType::CommonName, "QuantAegis Test P-256 Intermediate CA");
    let int_cert = int_params
        .signed_by(&int_key, &root_issuer)
        .expect("int sign");
    let int_issuer = Issuer::new(int_params, int_key);

    let leaf_key = PureP256Key::generate();
    let mut leaf_params = CertificateParams::new(vec![dns_name.to_owned()]).expect("leaf params");
    leaf_params.serial_number = Some(SerialNumber::from(12u64));
    leaf_params
        .distinguished_name
        .push(DnType::CommonName, dns_name);
    let leaf_cert = leaf_params
        .signed_by(&leaf_key, &int_issuer)
        .expect("leaf sign");

    let mut roots = RootCertStore::empty();
    roots.add(root_cert.der().clone()).expect("add root");

    let server_key = if use_sec1_key {
        leaf_key.sec1_der()
    } else {
        leaf_key.pkcs8_der()
    };

    TestPki {
        roots,
        server_chain: vec![leaf_cert.der().clone(), int_cert.der().clone()],
        server_key,
    }
}

fn generate_p384_pki(dns_name: &str) -> TestPki {
    let ca_key = PureP384Key::generate();
    let mut ca_params = CertificateParams::new(Vec::<String>::new()).expect("ca params");
    ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    ca_params.serial_number = Some(SerialNumber::from(20u64));
    ca_params
        .distinguished_name
        .push(DnType::CommonName, "QuantAegis Test P-384 CA");
    let ca_cert = ca_params.self_signed(&ca_key).expect("ca self-sign");
    let ca_issuer = Issuer::new(ca_params, ca_key);

    let leaf_key = PureP384Key::generate();
    let mut leaf_params = CertificateParams::new(vec![dns_name.to_owned()]).expect("leaf params");
    leaf_params.serial_number = Some(SerialNumber::from(21u64));
    leaf_params
        .distinguished_name
        .push(DnType::CommonName, dns_name);
    let leaf_cert = leaf_params
        .signed_by(&leaf_key, &ca_issuer)
        .expect("leaf sign");

    let mut roots = RootCertStore::empty();
    roots.add(ca_cert.der().clone()).expect("add root");

    TestPki {
        roots,
        server_chain: vec![leaf_cert.der().clone()],
        server_key: leaf_key.pkcs8_der(),
    }
}

// ---------------------------------------------------------------------------
// In-memory TLS 1.3 handshake pump
// ---------------------------------------------------------------------------

fn transfer_client_to_server(
    client: &mut ClientConnection,
    server: &mut ServerConnection,
) -> Result<usize, RustlsError> {
    let mut buf = Vec::new();
    client.write_tls(&mut buf).expect("client write_tls");
    if buf.is_empty() {
        return Ok(0);
    }
    let mut cursor = buf.as_slice();
    while !cursor.is_empty() {
        let read = server.read_tls(&mut cursor).expect("server read_tls");
        server.process_new_packets()?;
        if read == 0 {
            break;
        }
    }
    Ok(buf.len())
}

fn transfer_server_to_client(
    server: &mut ServerConnection,
    client: &mut ClientConnection,
) -> Result<usize, RustlsError> {
    let mut buf = Vec::new();
    server.write_tls(&mut buf).expect("server write_tls");
    if buf.is_empty() {
        return Ok(0);
    }
    let mut cursor = buf.as_slice();
    while !cursor.is_empty() {
        let read = client.read_tls(&mut cursor).expect("client read_tls");
        client.process_new_packets()?;
        if read == 0 {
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
            progressed |= transfer_client_to_server(client, server)? > 0;
        }
        if server.wants_write() {
            progressed |= transfer_server_to_client(server, client)? > 0;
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

fn exchange_app_data(client: &mut ClientConnection, server: &mut ServerConnection, payload: &[u8]) {
    client
        .writer()
        .write_all(payload)
        .expect("client write app data");
    let mut wire = Vec::new();
    while client.wants_write() {
        client.write_tls(&mut wire).expect("client write_tls");
    }

    let mut received = Vec::with_capacity(payload.len());
    let mut cursor = wire.as_slice();
    let mut scratch = [0u8; 4096];
    while !cursor.is_empty() || received.len() < payload.len() {
        if !cursor.is_empty() {
            let _ = server.read_tls(&mut cursor).expect("server read_tls");
            server.process_new_packets().expect("server process");
        }
        loop {
            match server.reader().read(&mut scratch) {
                Ok(0) => break,
                Ok(n) => received.extend_from_slice(&scratch[..n]),
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => break,
                res => {
                    let _ = res.expect("unexpected server read error");
                }
            }
        }
    }
    assert_eq!(received, payload);

    server
        .writer()
        .write_all(b"server-ack")
        .expect("server write ack");
    while server.wants_write() {
        transfer_server_to_client(server, client).expect("s->c ack");
    }

    let mut ack = [0u8; 10];
    client
        .reader()
        .read_exact(&mut ack)
        .expect("client read ack");
    assert_eq!(&ack, b"server-ack");
}

// ---------------------------------------------------------------------------
// Positive TLS 1.3 handshake tests
// ---------------------------------------------------------------------------

#[test]
fn standalone_tls13_handshake_with_x25519mlkem768_across_ed25519_p256_p384() {
    let cases = [
        (
            "ed25519-pkcs8",
            generate_ed25519_pki("QuantAegis Ed25519 CA", "localhost"),
        ),
        (
            "p256-3cert-pkcs8",
            generate_p256_chain_pki("localhost", false),
        ),
        (
            "p256-3cert-sec1",
            generate_p256_chain_pki("localhost", true),
        ),
        ("p384-pkcs8", generate_p384_pki("localhost")),
    ];

    for (label, pki) in cases {
        let policy = TlsPolicy::compatible();
        let client_cfg =
            Arc::new(client_config_with_roots(&policy, pki.roots).expect("client config"));
        let server_cfg = Arc::new(
            server_config_with_single_cert(&policy, pki.server_chain, pki.server_key)
                .expect("server config"),
        );

        let server_name = ServerName::try_from("localhost").expect("valid DNS name");
        let mut client = ClientConnection::new(client_cfg, server_name).expect("client conn");
        let mut server = ServerConnection::new(server_cfg).expect("server conn");

        run_handshake(&mut client, &mut server).expect("TLS 1.3 handshake succeeds");

        assert_eq!(
            client.protocol_version(),
            Some(ProtocolVersion::TLSv1_3),
            "{label}: protocol version"
        );
        assert_eq!(
            client
                .negotiated_key_exchange_group()
                .map(SupportedKxGroup::name),
            Some(NamedGroup::X25519MLKEM768),
            "{label}: negotiated KX group"
        );
        assert_eq!(
            server
                .negotiated_key_exchange_group()
                .map(SupportedKxGroup::name),
            Some(NamedGroup::X25519MLKEM768),
            "{label}: server KX group"
        );
        assert_eq!(
            client.negotiated_cipher_suite().map(|s| s.suite()),
            Some(CipherSuite::TLS13_AES_256_GCM_SHA384),
            "{label}: negotiated cipher suite"
        );

        // Multi-record payload (> 32 KiB) exercises TLS 1.3 record framing & nonce increments.
        let large_payload: Vec<u8> = (0..40_000usize)
            .map(|i| u8::try_from(i % 251).expect("remainder fits u8"))
            .collect();
        exchange_app_data(&mut client, &mut server, &large_payload);
    }
}

#[test]
fn exercises_all_three_tls13_cipher_suites() {
    for (suite, expected) in [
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
        let pki = generate_ed25519_pki("QuantAegis CipherSuite CA", "localhost");
        let single_suite_provider = Arc::new(CryptoProvider {
            cipher_suites: vec![suite],
            ..provider()
        });

        let client_cfg = Arc::new(
            ClientConfig::builder_with_provider(Arc::clone(&single_suite_provider))
                .with_protocol_versions(&[&rustls::version::TLS13])
                .expect("TLS 1.3")
                .with_root_certificates(pki.roots)
                .with_no_client_auth(),
        );
        let server_cfg = Arc::new(
            ServerConfig::builder_with_provider(single_suite_provider)
                .with_protocol_versions(&[&rustls::version::TLS13])
                .expect("TLS 1.3")
                .with_no_client_auth()
                .with_single_cert(pki.server_chain, pki.server_key)
                .expect("server cert"),
        );

        let mut client =
            ClientConnection::new(client_cfg, ServerName::try_from("localhost").expect("dns"))
                .expect("client");
        let mut server = ServerConnection::new(server_cfg).expect("server");

        run_handshake(&mut client, &mut server).expect("handshake succeeds");
        assert_eq!(
            client.negotiated_cipher_suite().map(|s| s.suite()),
            Some(expected)
        );
        assert_eq!(
            client
                .negotiated_key_exchange_group()
                .map(SupportedKxGroup::name),
            Some(NamedGroup::X25519MLKEM768)
        );
        exchange_app_data(&mut client, &mut server, b"cipher-suite-roundtrip");
    }
}

// ---------------------------------------------------------------------------
// Policy enforcement & no-downgrade tests
// ---------------------------------------------------------------------------

#[test]
fn hybrid_required_succeeds_on_hybrid_and_rejects_classical_only_peers() {
    // 1. HybridRequired <-> HybridRequired succeeds and disables early data / tickets.
    let pki = generate_ed25519_pki("QuantAegis Hybrid CA", "localhost");
    let hybrid_policy = TlsPolicy::hybrid_required();
    let client_cfg = client_config_with_roots(&hybrid_policy, pki.roots.clone()).expect("client");
    let server_cfg = server_config_with_single_cert(
        &hybrid_policy,
        pki.server_chain.clone(),
        pki.server_key.clone_key(),
    )
    .expect("server");

    assert!(!client_cfg.enable_early_data);
    assert_eq!(server_cfg.max_early_data_size, 0);
    assert_eq!(server_cfg.send_tls13_tickets, 0);
    assert_eq!(server_cfg.max_tls13_tickets, 0);
    assert!(!server_cfg.ticketer.enabled());

    let mut client = ClientConnection::new(
        Arc::new(client_cfg),
        ServerName::try_from("localhost").expect("dns"),
    )
    .expect("client");
    let mut server = ServerConnection::new(Arc::new(server_cfg)).expect("server");
    run_handshake(&mut client, &mut server).expect("hybrid handshake succeeds");
    assert_eq!(
        client
            .negotiated_key_exchange_group()
            .map(SupportedKxGroup::name),
        Some(NamedGroup::X25519MLKEM768)
    );
    exchange_app_data(&mut client, &mut server, b"hybrid-only");

    // 2. HybridRequired client <-> X25519-only server MUST fail (no classical downgrade).
    let classical_only_provider = Arc::new(CryptoProvider {
        kx_groups: vec![X25519],
        ..provider()
    });
    let classical_server_cfg = Arc::new(
        ServerConfig::builder_with_provider(Arc::clone(&classical_only_provider))
            .with_protocol_versions(&[&rustls::version::TLS13])
            .expect("TLS 1.3")
            .with_no_client_auth()
            .with_single_cert(pki.server_chain.clone(), pki.server_key.clone_key())
            .expect("classical server"),
    );
    let hybrid_client_cfg = Arc::new(
        client_config_with_roots(&hybrid_policy, pki.roots.clone()).expect("hybrid client"),
    );
    let mut client = ClientConnection::new(
        hybrid_client_cfg,
        ServerName::try_from("localhost").expect("dns"),
    )
    .expect("client");
    let mut server = ServerConnection::new(classical_server_cfg).expect("server");
    assert!(run_handshake(&mut client, &mut server).is_err());

    // 3. Classical-only client <-> HybridRequired server MUST fail.
    let classical_client_cfg = Arc::new(
        ClientConfig::builder_with_provider(classical_only_provider)
            .with_protocol_versions(&[&rustls::version::TLS13])
            .expect("TLS 1.3")
            .with_root_certificates(pki.roots.clone())
            .with_no_client_auth(),
    );
    let hybrid_server_cfg = Arc::new(
        server_config_with_single_cert(
            &hybrid_policy,
            pki.server_chain.clone(),
            pki.server_key.clone_key(),
        )
        .expect("hybrid server"),
    );
    let mut client = ClientConnection::new(
        classical_client_cfg,
        ServerName::try_from("localhost").expect("dns"),
    )
    .expect("client");
    let mut server = ServerConnection::new(hybrid_server_cfg).expect("server");
    assert!(run_handshake(&mut client, &mut server).is_err());

    // 4. Compatible client <-> X25519-only server gracefully falls back via hybrid_component.
    let compat_client_cfg = Arc::new(
        client_config_with_roots(&TlsPolicy::compatible(), pki.roots).expect("compat client"),
    );
    let classical_server_cfg = Arc::new(
        ServerConfig::builder_with_provider(Arc::new(CryptoProvider {
            kx_groups: vec![X25519],
            ..provider()
        }))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .expect("TLS 1.3")
        .with_no_client_auth()
        .with_single_cert(pki.server_chain, pki.server_key)
        .expect("classical server"),
    );
    let mut client = ClientConnection::new(
        compat_client_cfg,
        ServerName::try_from("localhost").expect("dns"),
    )
    .expect("client");
    let mut server = ServerConnection::new(classical_server_cfg).expect("server");
    run_handshake(&mut client, &mut server).expect("compatible fallback succeeds");
    assert_eq!(
        client
            .negotiated_key_exchange_group()
            .map(SupportedKxGroup::name),
        Some(NamedGroup::X25519)
    );
}

#[test]
fn pqc_strict_rejects_classical_ed25519_keys_and_servers() {
    let pki = generate_ed25519_pki("QuantAegis Strict Classical CA", "localhost");
    let strict = TlsPolicy::pqc_strict();

    // PqcOnlyKeyProvider rejects classical Ed25519 private keys at load time.
    assert!(
        server_config_with_single_cert(
            &strict,
            pki.server_chain.clone(),
            pki.server_key.clone_key()
        )
        .is_err()
    );

    // PqcStrict client MUST reject a Compatible server presenting a classical Ed25519 cert.
    let compat_server = Arc::new(
        server_config_with_single_cert(&TlsPolicy::compatible(), pki.server_chain, pki.server_key)
            .expect("compat server"),
    );
    let strict_client = Arc::new(
        client_config_with_roots(&strict, pki.roots).expect("strict client config succeeds"),
    );
    let mut client = ClientConnection::new(
        strict_client,
        ServerName::try_from("localhost").expect("dns"),
    )
    .expect("client");
    let mut server = ServerConnection::new(compat_server).expect("server");
    assert!(run_handshake(&mut client, &mut server).is_err());

    let caps = capabilities(&strict).expect("pqc_strict caps");
    assert_eq!(caps.profile, TlsProfile::PqcStrict);
    assert!(!caps.classical_authentication);
    assert_eq!(caps.resumption, ResumptionPolicy::Disabled);
}

// ---------------------------------------------------------------------------
// Negative PKI, key-consistency, and AEAD tamper tests
// ---------------------------------------------------------------------------

#[test]
fn rejects_untrusted_ca_wrong_hostname_and_mismatched_server_key() {
    let pki = generate_ed25519_pki("QuantAegis Trusted CA", "localhost");
    let other_pki = generate_ed25519_pki("QuantAegis Untrusted CA", "localhost");
    let policy = TlsPolicy::compatible();

    // 1. Mismatched cert / private key fails immediately during ServerConfig construction
    //    because SigningKey::public_key() is implemented (Carbon M2-5).
    let mismatch =
        server_config_with_single_cert(&policy, pki.server_chain.clone(), other_pki.server_key);
    assert!(matches!(
        mismatch,
        Err(Error::TlsConfig(RustlsError::InconsistentKeys(
            InconsistentKeys::KeyMismatch
        )))
    ));

    let server_cfg = Arc::new(
        server_config_with_single_cert(&policy, pki.server_chain, pki.server_key).expect("server"),
    );

    // 2. Untrusted root CA rejected with UnknownIssuer.
    let untrusted_client_cfg =
        Arc::new(client_config_with_roots(&policy, other_pki.roots).expect("untrusted client"));
    let mut client = ClientConnection::new(
        untrusted_client_cfg,
        ServerName::try_from("localhost").expect("dns"),
    )
    .expect("client");
    let mut server = ServerConnection::new(Arc::clone(&server_cfg)).expect("server");
    let err = run_handshake(&mut client, &mut server).expect_err("untrusted CA must fail");
    assert!(matches!(
        err,
        RustlsError::InvalidCertificate(CertificateError::UnknownIssuer)
    ));

    // 3. Wrong hostname rejected with NotValidForNameContext.
    let trusted_client_cfg =
        Arc::new(client_config_with_roots(&policy, pki.roots).expect("trusted client"));
    let mut client = ClientConnection::new(
        trusted_client_cfg,
        ServerName::try_from("wrong.example").expect("dns"),
    )
    .expect("client");
    let mut server = ServerConnection::new(server_cfg).expect("server");
    let err = run_handshake(&mut client, &mut server).expect_err("wrong hostname must fail");
    assert!(matches!(
        err,
        RustlsError::InvalidCertificate(CertificateError::NotValidForNameContext { .. })
    ));
}

#[test]
fn rejects_tampered_tls13_application_record_with_decrypt_error() {
    let pki = generate_ed25519_pki("QuantAegis Tamper CA", "localhost");
    let policy = TlsPolicy::compatible();
    let client_cfg = Arc::new(client_config_with_roots(&policy, pki.roots).expect("client"));
    let server_cfg = Arc::new(
        server_config_with_single_cert(&policy, pki.server_chain, pki.server_key).expect("server"),
    );

    let mut client =
        ClientConnection::new(client_cfg, ServerName::try_from("localhost").expect("dns"))
            .expect("client");
    let mut server = ServerConnection::new(server_cfg).expect("server");
    run_handshake(&mut client, &mut server).expect("handshake succeeds");

    client
        .writer()
        .write_all(b"confidential message")
        .expect("write");
    let mut wire = Vec::new();
    client.write_tls(&mut wire).expect("write_tls");
    assert!(wire.len() > 10);

    // Flip a ciphertext bit inside the TLS 1.3 ApplicationData record body.
    let last_idx = wire.len() - 1;
    wire[last_idx] ^= 0x01;

    let mut cursor = wire.as_slice();
    server.read_tls(&mut cursor).expect("read_tls");
    let err = server
        .process_new_packets()
        .expect_err("tampered record must fail decryption");
    assert!(matches!(err, RustlsError::DecryptError));
}

#[test]
fn capabilities_and_policy_key_share_selector_report_truthful_metadata() {
    let compat_caps = capabilities(&TlsPolicy::compatible()).expect("compat caps");
    assert_eq!(compat_caps.profile, TlsProfile::Compatible);
    assert_eq!(
        compat_caps.kx_groups,
        vec![
            NamedGroup::X25519MLKEM768,
            NamedGroup::secp256r1MLKEM768,
            NamedGroup::secp384r1MLKEM1024,
            NamedGroup::X25519,
            NamedGroup::secp256r1,
            NamedGroup::secp384r1,
        ]
    );
    assert!(compat_caps.classical_authentication);
    assert_eq!(
        compat_caps.resumption,
        ResumptionPolicy::EnabledWithoutEarlyData
    );

    let hybrid_caps = capabilities(&TlsPolicy::hybrid_required()).expect("hybrid caps");
    assert_eq!(hybrid_caps.profile, TlsProfile::HybridRequired);
    assert_eq!(
        hybrid_caps.kx_groups,
        vec![
            NamedGroup::X25519MLKEM768,
            NamedGroup::secp256r1MLKEM768,
            NamedGroup::secp384r1MLKEM1024,
        ]
    );
    assert_eq!(
        hybrid_caps.cipher_suites,
        vec![
            CipherSuite::TLS13_AES_256_GCM_SHA384,
            CipherSuite::TLS13_CHACHA20_POLY1305_SHA256,
        ]
    );
    assert!(hybrid_caps.classical_authentication);
    assert_eq!(hybrid_caps.resumption, ResumptionPolicy::Disabled);

    // Verify PolicyKeyShareSelector classifies secp384r1MLKEM1024 as PQ/hybrid (Carbon M2-3).
    assert!(PolicyKeyShareSelector::is_post_quantum_or_hybrid(
        NamedGroup::X25519MLKEM768
    ));
    assert!(PolicyKeyShareSelector::is_post_quantum_or_hybrid(
        NamedGroup::secp384r1MLKEM1024
    ));
    assert!(!PolicyKeyShareSelector::is_post_quantum_or_hybrid(
        NamedGroup::X25519
    ));
}

#[test]
fn apply_policy_rejects_mismatched_provider() {
    let pki = generate_ed25519_pki("QuantAegis Policy Match CA", "localhost");
    let mut compat_cfg =
        client_config_with_roots(&TlsPolicy::compatible(), pki.roots).expect("compat");
    assert!(matches!(
        apply_policy_to_client_config(&TlsPolicy::pqc_strict(), &mut compat_cfg),
        Err(Error::InvalidPolicy(_))
    ));
}
