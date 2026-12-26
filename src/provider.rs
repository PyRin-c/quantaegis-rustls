//! Standalone Policy-B `rustls::crypto::CryptoProvider` assembly, policy-enforcing TLS,
//! mTLS, and QUIC config helpers, and secret-free capability inspection.

use std::sync::Arc;

use rustls::client::{KeyShareSelection, KeyShareSelector, Resumption};
use rustls::crypto::{CryptoProvider, KeyProvider, SupportedKxGroup};
use rustls::server::{
    ClientHello, NoServerSessionStorage, ProducesTickets, ResolvesServerCert, WebPkiClientVerifier,
};
use rustls::sign::CertifiedKey;
use rustls::{CipherSuite, ClientConfig, NamedGroup, RootCertStore, ServerConfig, SignatureScheme};
use rustls_pki_types::{CertificateDer, PrivateKeyDer};

use crate::Error;
use crate::aead::cipher_suites_for_policy;
#[cfg(feature = "rsa-signing")]
use crate::key_provider::QuantAegisRsaKeyProvider;
#[cfg(all(feature = "rsa-signing", feature = "tls12"))]
use crate::key_provider::QuantAegisRsaTls12KeyProvider;
use crate::key_provider::{PqcOnlyKeyProvider, QuantAegisKeyProvider};
use crate::kx::kx_groups_for_policy;
use crate::policy::{
    CertificatePolicy, CipherSuitePolicy, ResumptionPolicy, TlsPolicy, TlsProfile,
};
use crate::random::OsSecureRandom;
use crate::signature::{ALL_SUPPORTED_ALGORITHMS, signature_algorithms_for_policy};

/// Returns the default standalone Pure-Rust [`CryptoProvider`] using [`TlsPolicy::compatible`].
///
/// Never mutates the process-global default provider (`CryptoProvider::install_default`).
///
/// # Security & Configuration Warning
/// Prefer [`client_config_with_roots`], [`server_config_with_single_cert`], and the `quic_*`
/// helpers. If you call `ClientConfig::builder_with_provider` or
/// `ServerConfig::builder_with_provider` directly, you **must** also invoke
/// [`apply_policy_to_client_config`] / [`apply_policy_to_server_config`] before use so
/// [`PolicyKeyShareSelector`] (avoiding duplicate hybrid shares from `rustls 0.23.49`'s
/// `secp384r1MLKEM1024` classification), 0-RTT/resumption controls, and server cipher preference
/// are enforced.
pub fn provider() -> CryptoProvider {
    CryptoProvider {
        cipher_suites: vec![
            crate::aead::TLS13_AES_256_GCM_SHA384,
            crate::aead::TLS13_CHACHA20_POLY1305_SHA256,
            crate::aead::TLS13_AES_128_GCM_SHA256,
        ],
        kx_groups: vec![
            crate::kx::X25519MLKEM768,
            crate::kx::SECP256R1MLKEM768,
            crate::kx::SECP384R1MLKEM1024,
            crate::kx::X25519,
            crate::kx::SECP256R1,
            crate::kx::SECP384R1,
        ],
        signature_verification_algorithms: ALL_SUPPORTED_ALGORITHMS,
        secure_random: &OsSecureRandom,
        key_provider: &QuantAegisKeyProvider,
    }
}

/// Builds a standalone Pure-Rust [`CryptoProvider`] strictly filtered to `policy`.
///
/// Under [`CertificatePolicy::PostQuantumOnly`] (including [`TlsPolicy::pqc_strict`]), both
/// `signature_verification_algorithms` and `key_provider` exclude all classical algorithms and
/// Category-2 `ML-DSA-44`, enforcing Category 3+ post-quantum authentication end to end.
///
/// # Security & Configuration Warning
/// When passing the returned provider directly to `ClientConfig::builder_with_provider` or
/// `ServerConfig::builder_with_provider`, callers **must** subsequently call
/// [`apply_policy_to_client_config`] or [`apply_policy_to_server_config`] (otherwise `rustls`
/// defaults leave session resumption enabled and emit dual `X25519MLKEM768` +
/// `secp384r1MLKEM1024` `ClientHello` shares).
pub fn provider_with_policy(policy: &TlsPolicy) -> Result<CryptoProvider, Error> {
    policy.validate()?;

    let key_provider: &'static dyn KeyProvider = match policy.certificates() {
        CertificatePolicy::AllowClassical => {
            #[cfg(all(feature = "rsa-signing", feature = "tls12"))]
            if policy.rsa_signing() && policy.tls12_compatible() {
                &QuantAegisRsaTls12KeyProvider
            } else if policy.rsa_signing() {
                &QuantAegisRsaKeyProvider
            } else {
                &QuantAegisKeyProvider
            }
            #[cfg(all(feature = "rsa-signing", not(feature = "tls12")))]
            if policy.rsa_signing() {
                &QuantAegisRsaKeyProvider
            } else {
                &QuantAegisKeyProvider
            }
            #[cfg(not(feature = "rsa-signing"))]
            {
                &QuantAegisKeyProvider
            }
        }
        CertificatePolicy::PostQuantumOnly => &PqcOnlyKeyProvider,
    };

    Ok(CryptoProvider {
        cipher_suites: cipher_suites_for_policy(policy)?,
        kx_groups: kx_groups_for_policy(policy)?,
        signature_verification_algorithms: signature_algorithms_for_policy(policy)?,
        secure_random: &OsSecureRandom,
        key_provider,
    })
}

/// Applies non-provider TLS policy invariants (`enable_early_data`, `resumption`,
/// `require_ems` when `tls12` is compiled, and policy-aware `kx_selector`) to a finalized
/// [`ClientConfig`], after verifying that `config.crypto_provider()` does not permit algorithms
/// forbidden by `policy`.
pub fn apply_policy_to_client_config(
    policy: &TlsPolicy,
    config: &mut ClientConfig,
) -> Result<(), Error> {
    validate_provider_matches_policy(policy, config.crypto_provider())?;
    config.enable_early_data = false;
    config.kx_selector = &PolicyKeyShareSelector;
    #[cfg(feature = "tls12")]
    {
        // RFC 7627 / RFC 9325 §4.1: mandate Extended Master Secret on all TLS 1.2 handshakes.
        config.require_ems = true;
    }
    if matches!(policy.resumption(), ResumptionPolicy::Disabled) {
        config.resumption = Resumption::disabled();
    }
    Ok(())
}

/// Applies non-provider TLS policy invariants (`max_early_data_size`, `send_half_rtt_data`,
/// `ignore_client_order`, `require_ems`, `session_storage`, stateless `ticketer`,
/// `send_tls13_tickets`, `max_tls13_tickets`, and fail-closed `PolicyEnforcingCertResolver`
/// covering server signing-key policy compliance and QUIC 256-bit suite enforcement) to a
/// finalized [`ServerConfig`], after verifying that `config.crypto_provider()` does not permit
/// algorithms forbidden by `policy`.
///
/// # Note
/// Call this function at most once per [`ServerConfig`] (repeated calls wrap `config.cert_resolver`
/// in additional resolver layers). Prefer the full `server_config_*` and `quic_server_config_*`
/// builders whenever possible.
pub fn apply_policy_to_server_config(
    policy: &TlsPolicy,
    config: &mut ServerConfig,
) -> Result<(), Error> {
    validate_provider_matches_policy(policy, config.crypto_provider())?;
    config.max_early_data_size = 0;
    config.send_half_rtt_data = false;
    config.ignore_client_order = true;
    #[cfg(feature = "tls12")]
    {
        // RFC 7627 / RFC 9325 §4.1: mandate Extended Master Secret on all TLS 1.2 handshakes.
        config.require_ems = true;
    }

    let inner = Arc::clone(&config.cert_resolver);
    config.cert_resolver = Arc::new(PolicyEnforcingCertResolver {
        inner,
        require_256_bit_offer: matches!(
            policy.cipher_suites(),
            CipherSuitePolicy::Prefer256BitWithQuicInitialAes128
        ),
        pqc_category3_only: matches!(policy.certificates(), CertificatePolicy::PostQuantumOnly),
        allow_rsa_signing: policy.rsa_signing(),
    });

    if matches!(policy.resumption(), ResumptionPolicy::Disabled) {
        config.session_storage = Arc::new(NoServerSessionStorage {});
        config.ticketer = Arc::new(DisabledTicketer);
        config.send_tls13_tickets = 0;
        config.max_tls13_tickets = 0;
    }
    Ok(())
}

fn validate_provider_matches_policy(
    policy: &TlsPolicy,
    active: &CryptoProvider,
) -> Result<(), Error> {
    let expected = provider_with_policy(policy)?;

    let allowed_kx: Vec<NamedGroup> = expected.kx_groups.iter().map(|g| g.name()).collect();
    let allow_tls12_kx = policy.tls12_compatible();
    let has_pq_kx = active
        .kx_groups
        .iter()
        .any(|g| PolicyKeyShareSelector::is_post_quantum_or_hybrid(g.name()));
    if active.kx_groups.is_empty()
        || !has_pq_kx
        || active.kx_groups.iter().any(|g| {
            !allowed_kx.contains(&g.name())
                || (!allow_tls12_kx && g.usable_for_version(rustls::ProtocolVersion::TLSv1_2))
        })
    {
        return Err(Error::InvalidPolicy(
            "config CryptoProvider permits key exchange groups disallowed by TlsPolicy or omits PQ/hybrid groups",
        ));
    }

    let allowed_suites: Vec<CipherSuite> = expected
        .cipher_suites
        .iter()
        .map(rustls::SupportedCipherSuite::suite)
        .collect();
    let has_tls13_suite = active.cipher_suites.iter().any(|s| s.tls13().is_some());
    let unexpected_tls12_suite =
        !policy.tls12_compatible() && active.cipher_suites.iter().any(|s| s.tls13().is_none());
    if active.cipher_suites.is_empty()
        || !has_tls13_suite
        || unexpected_tls12_suite
        || active
            .cipher_suites
            .iter()
            .any(|s| !allowed_suites.contains(&s.suite()))
    {
        return Err(Error::InvalidPolicy(
            "config CryptoProvider permits cipher suites disallowed by TlsPolicy or omits TLS 1.3 suites",
        ));
    }

    let allowed_schemes = expected
        .signature_verification_algorithms
        .supported_schemes();
    let active_schemes = active.signature_verification_algorithms.supported_schemes();
    if active_schemes.is_empty()
        || active_schemes
            .iter()
            .any(|scheme| !allowed_schemes.contains(scheme))
    {
        return Err(Error::InvalidPolicy(
            "config CryptoProvider permits signature schemes disallowed by TlsPolicy",
        ));
    }

    let allowed_chain_algs: Vec<_> = expected
        .signature_verification_algorithms
        .all
        .iter()
        .map(|alg| (alg.public_key_alg_id(), alg.signature_alg_id()))
        .collect();
    let active_chain_algs = active.signature_verification_algorithms.all;
    if active_chain_algs.is_empty()
        || active_chain_algs.iter().any(|alg| {
            !allowed_chain_algs.contains(&(alg.public_key_alg_id(), alg.signature_alg_id()))
        })
    {
        return Err(Error::InvalidPolicy(
            "config CryptoProvider permits X.509 chain verification algorithms disallowed by TlsPolicy",
        ));
    }

    Ok(())
}

#[derive(Debug)]
struct PolicyEnforcingCertResolver {
    inner: Arc<dyn ResolvesServerCert>,
    require_256_bit_offer: bool,
    pqc_category3_only: bool,
    allow_rsa_signing: bool,
}

impl ResolvesServerCert for PolicyEnforcingCertResolver {
    fn resolve(&self, client_hello: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        if self.require_256_bit_offer {
            let offers_256_bit = client_hello.cipher_suites().iter().any(|cs| {
                matches!(
                    *cs,
                    CipherSuite::TLS13_AES_256_GCM_SHA384
                        | CipherSuite::TLS13_CHACHA20_POLY1305_SHA256
                )
            });
            if !offers_256_bit {
                return None;
            }
        }

        let ck = self.inner.resolve(client_hello)?;
        if self.pqc_category3_only {
            // Enforce Category 3+ ML-DSA-65 or ML-DSA-87 server signing keys even when a caller
            // supplies a custom `ResolvesServerCert` (which bypasses `KeyProvider`).
            ck.key
                .choose_scheme(&[SignatureScheme::ML_DSA_65, SignatureScheme::ML_DSA_87])?;
        } else if !self.allow_rsa_signing && ck.key.algorithm() == rustls::SignatureAlgorithm::RSA {
            return None;
        }
        Some(ck)
    }

    fn only_raw_public_keys(&self) -> bool {
        self.inner.only_raw_public_keys()
    }
}

#[derive(Debug)]
struct DisabledTicketer;

impl ProducesTickets for DisabledTicketer {
    fn enabled(&self) -> bool {
        false
    }

    fn lifetime(&self) -> u32 {
        0
    }

    fn encrypt(&self, _plain: &[u8]) -> Option<Vec<u8>> {
        None
    }

    fn decrypt(&self, _cipher: &[u8]) -> Option<Vec<u8>> {
        None
    }
}

fn reject_quic_only_policy_for_tcp_tls(policy: &TlsPolicy) -> Result<(), Error> {
    if policy.is_quic() {
        return Err(Error::InvalidPolicy(
            "TlsPolicy::for_quic() / Prefer256BitWithQuicInitialAes128 is only valid for QUIC; use quic_*_config_* helpers or a non-QUIC TlsPolicy for TCP-TLS",
        ));
    }
    Ok(())
}

static TLS13_ONLY_VERSIONS: &[&rustls::SupportedProtocolVersion] = &[&rustls::version::TLS13];
#[cfg(feature = "tls12")]
static TLS13_AND_TLS12_VERSIONS: &[&rustls::SupportedProtocolVersion] =
    &[&rustls::version::TLS13, &rustls::version::TLS12];

fn protocol_versions_for_policy(
    policy: &TlsPolicy,
) -> &'static [&'static rustls::SupportedProtocolVersion] {
    #[cfg(feature = "tls12")]
    if policy.tls12_compatible() {
        return TLS13_AND_TLS12_VERSIONS;
    }
    let _ = policy;
    TLS13_ONLY_VERSIONS
}

fn reject_tls12_for_quic(policy: &TlsPolicy) -> Result<(), Error> {
    if policy.tls12_compatible() {
        return Err(Error::InvalidPolicy(
            "QUIC requires TLS 1.3 only; disable tls12_compatible for QUIC configs",
        ));
    }
    Ok(())
}

fn build_client_config_with_roots(
    policy: &TlsPolicy,
    roots: impl Into<Arc<RootCertStore>>,
) -> Result<ClientConfig, Error> {
    let provider = Arc::new(provider_with_policy(policy)?);
    let mut config = ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(protocol_versions_for_policy(policy))?
        .with_root_certificates(roots)
        .with_no_client_auth();
    apply_policy_to_client_config(policy, &mut config)?;
    Ok(config)
}

fn build_client_config_with_roots_and_client_auth(
    policy: &TlsPolicy,
    roots: impl Into<Arc<RootCertStore>>,
    client_cert_chain: Vec<CertificateDer<'static>>,
    client_key_der: PrivateKeyDer<'static>,
) -> Result<ClientConfig, Error> {
    let provider = Arc::new(provider_with_policy(policy)?);
    let mut config = ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(protocol_versions_for_policy(policy))?
        .with_root_certificates(roots)
        .with_client_auth_cert(client_cert_chain, client_key_der)?;
    apply_policy_to_client_config(policy, &mut config)?;
    Ok(config)
}

fn build_server_config_with_single_cert(
    policy: &TlsPolicy,
    cert_chain: Vec<CertificateDer<'static>>,
    key_der: PrivateKeyDer<'static>,
) -> Result<ServerConfig, Error> {
    let provider = Arc::new(provider_with_policy(policy)?);
    let mut config = ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(protocol_versions_for_policy(policy))?
        .with_no_client_auth()
        .with_single_cert(cert_chain, key_der)?;
    apply_policy_to_server_config(policy, &mut config)?;
    Ok(config)
}

fn build_client_verifier(
    client_roots: Arc<RootCertStore>,
    provider: Arc<CryptoProvider>,
) -> Result<Arc<dyn rustls::server::danger::ClientCertVerifier>, Error> {
    WebPkiClientVerifier::builder_with_provider(client_roots, provider)
        .build()
        .map_err(|err| match err {
            rustls::server::VerifierBuilderError::NoRootAnchors => {
                Error::InvalidPolicy("client certificate root store contains no root anchors")
            }
            rustls::server::VerifierBuilderError::InvalidCrl(inner) => {
                Error::TlsConfig(rustls::Error::InvalidCertRevocationList(inner))
            }
            _ => Error::InvalidPolicy("failed to build WebPKI client certificate verifier"),
        })
}

fn build_server_config_with_client_auth(
    policy: &TlsPolicy,
    client_roots: impl Into<Arc<RootCertStore>>,
    cert_chain: Vec<CertificateDer<'static>>,
    key_der: PrivateKeyDer<'static>,
) -> Result<ServerConfig, Error> {
    let provider = Arc::new(provider_with_policy(policy)?);
    let client_verifier = build_client_verifier(client_roots.into(), Arc::clone(&provider))?;

    let mut config = ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(protocol_versions_for_policy(policy))?
        .with_client_cert_verifier(client_verifier)
        .with_single_cert(cert_chain, key_der)?;
    apply_policy_to_server_config(policy, &mut config)?;
    Ok(config)
}

fn build_server_config_with_cert_resolver(
    policy: &TlsPolicy,
    cert_resolver: Arc<dyn ResolvesServerCert>,
) -> Result<ServerConfig, Error> {
    let provider = Arc::new(provider_with_policy(policy)?);
    let mut config = ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(protocol_versions_for_policy(policy))?
        .with_no_client_auth()
        .with_cert_resolver(cert_resolver);
    apply_policy_to_server_config(policy, &mut config)?;
    Ok(config)
}

fn build_server_config_with_cert_resolver_and_client_auth(
    policy: &TlsPolicy,
    client_roots: impl Into<Arc<RootCertStore>>,
    cert_resolver: Arc<dyn ResolvesServerCert>,
) -> Result<ServerConfig, Error> {
    let provider = Arc::new(provider_with_policy(policy)?);
    let client_verifier = build_client_verifier(client_roots.into(), Arc::clone(&provider))?;

    let mut config = ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(protocol_versions_for_policy(policy))?
        .with_client_cert_verifier(client_verifier)
        .with_cert_resolver(cert_resolver);
    apply_policy_to_server_config(policy, &mut config)?;
    Ok(config)
}

/// Builds a TCP TLS [`ClientConfig`] configured with `policy` and `roots` (no client auth).
///
/// Negotiates TLS 1.3 only by default; enables safe ECDHE+AEAD TLS 1.2 fallback only when both
/// the `tls12` Cargo feature and `TlsPolicy::with_tls12_compatible(true)` are enabled.
/// Rejects QUIC-marked policies (`TlsPolicy::for_quic()` /
/// [`CipherSuitePolicy::Prefer256BitWithQuicInitialAes128`]) so strict TCP-TLS configurations
/// never silently permit `TLS_AES_128_GCM_SHA256`.
pub fn client_config_with_roots(
    policy: &TlsPolicy,
    roots: impl Into<Arc<RootCertStore>>,
) -> Result<ClientConfig, Error> {
    reject_quic_only_policy_for_tcp_tls(policy)?;
    build_client_config_with_roots(policy, roots)
}

/// Builds a TCP TLS mTLS [`ClientConfig`] configured with `policy`, server `roots`, and
/// a client certificate chain + private key.
///
/// Negotiates TLS 1.3 only by default (plus opt-in safe TLS 1.2 when enabled on `policy`).
/// Rejects QUIC-marked policies (`TlsPolicy::for_quic()`).
pub fn client_config_with_roots_and_client_auth(
    policy: &TlsPolicy,
    roots: impl Into<Arc<RootCertStore>>,
    client_cert_chain: Vec<CertificateDer<'static>>,
    client_key_der: PrivateKeyDer<'static>,
) -> Result<ClientConfig, Error> {
    reject_quic_only_policy_for_tcp_tls(policy)?;
    build_client_config_with_roots_and_client_auth(policy, roots, client_cert_chain, client_key_der)
}

/// Builds a TCP TLS [`ServerConfig`] configured with `policy`, `cert_chain`, and
/// `key_der` (no client auth).
///
/// Negotiates TLS 1.3 only by default (plus opt-in safe TLS 1.2 when enabled on `policy`).
/// Rejects QUIC-marked policies (`TlsPolicy::for_quic()`).
pub fn server_config_with_single_cert(
    policy: &TlsPolicy,
    cert_chain: Vec<CertificateDer<'static>>,
    key_der: PrivateKeyDer<'static>,
) -> Result<ServerConfig, Error> {
    reject_quic_only_policy_for_tcp_tls(policy)?;
    build_server_config_with_single_cert(policy, cert_chain, key_der)
}

/// Builds a TCP TLS mTLS [`ServerConfig`] configured with `policy`, mandatory client
/// certificate verification against `client_roots`, and the server certificate chain + private key.
///
/// Client certificates are verified under the same policy-filtered provider (so under
/// [`TlsPolicy::pqc_strict`], classical client certificates are rejected automatically).
/// Negotiates TLS 1.3 only by default (plus opt-in safe TLS 1.2 when enabled on `policy`).
/// Rejects QUIC-marked policies (`TlsPolicy::for_quic()`).
pub fn server_config_with_client_auth(
    policy: &TlsPolicy,
    client_roots: impl Into<Arc<RootCertStore>>,
    cert_chain: Vec<CertificateDer<'static>>,
    key_der: PrivateKeyDer<'static>,
) -> Result<ServerConfig, Error> {
    reject_quic_only_policy_for_tcp_tls(policy)?;
    build_server_config_with_client_auth(policy, client_roots, cert_chain, key_der)
}

/// Builds a TCP TLS [`ServerConfig`] using a custom [`ResolvesServerCert`] (for multi-host SNI
/// and dynamic certificate rotation) with all `policy` invariants enforced.
///
/// When constructing [`CertifiedKey`] entries for `cert_resolver`, load private keys using
/// `provider_with_policy(&policy)?.key_provider` so key-loading rules (including opt-in
/// `rsa-signing` / `tls12` signature schemes and `PqcStrict` constraints) match `policy`.
///
/// Rejects QUIC-marked policies (`TlsPolicy::for_quic()`).
/// Do not overwrite `config.cert_resolver` after this function returns; perform dynamic updates
/// inside your [`ResolvesServerCert`] implementation.
pub fn server_config_with_cert_resolver(
    policy: &TlsPolicy,
    cert_resolver: Arc<dyn ResolvesServerCert>,
) -> Result<ServerConfig, Error> {
    reject_quic_only_policy_for_tcp_tls(policy)?;
    build_server_config_with_cert_resolver(policy, cert_resolver)
}

/// Builds a TCP TLS mTLS [`ServerConfig`] using mandatory client certificate verification against
/// `client_roots` and a custom [`ResolvesServerCert`] for multi-host SNI / dynamic certificate
/// rotation.
///
/// Load private keys for `cert_resolver` via `provider_with_policy(&policy)?.key_provider`.
/// Rejects QUIC-marked policies (`TlsPolicy::for_quic()`).
pub fn server_config_with_cert_resolver_and_client_auth(
    policy: &TlsPolicy,
    client_roots: impl Into<Arc<RootCertStore>>,
    cert_resolver: Arc<dyn ResolvesServerCert>,
) -> Result<ServerConfig, Error> {
    reject_quic_only_policy_for_tcp_tls(policy)?;
    build_server_config_with_cert_resolver_and_client_auth(policy, client_roots, cert_resolver)
}

/// Builds a QUIC-validated TLS 1.3 [`ClientConfig`] configured with `policy` and `roots`
/// (no client auth).
///
/// Requires a QUIC-compatible policy (e.g., [`TlsPolicy::compatible`],
/// `TlsPolicy::hybrid_required().for_quic()`, or `TlsPolicy::pqc_strict().for_quic()`) and
/// verifies QUIC readiness via [`ClientConfig::check_quic`].
///
/// # Security Notes (RFC 9001)
/// - Configure `config.alpn_protocols` (e.g., `vec![b"h3".to_vec()]`) per RFC 9001 §8.1 before
///   connecting to standard QUIC peers.
/// - Because `rustls 0.23` shares `CryptoProvider::cipher_suites` between RFC 9001 §5.2 Initial
///   packets and 1-RTT negotiation, call [`verify_quic_connection_policy`] (or
///   [`TlsPolicy::verify_negotiated_cipher_suite`]) after handshake completion to reject peer
///   servers that select `TLS_AES_128_GCM_SHA256` under a 256-bit `.for_quic()` policy.
/// - **Transport Wrapper Caveat (`quinn 0.11`)**: `quinn 0.11`'s `QuicClientConfig` wraps
///   `rustls::quic::Connection` privately without exposing `negotiated_cipher_suite()` in
///   `HandshakeData`, and enabling `quinn/rustls-aws-lc-rs` or `quinn/rustls-ring` re-introduces
///   a native backend for Retry tag verification. For Policy-B strict 256-bit client enforcement
///   over `quinn`, inspect the negotiated suite via a custom `quinn_proto::crypto::Session`
///   wrapper or verify at the transport boundary.
pub fn quic_client_config_with_roots(
    policy: &TlsPolicy,
    roots: impl Into<Arc<RootCertStore>>,
) -> Result<ClientConfig, Error> {
    reject_tls12_for_quic(policy)?;
    let config = build_client_config_with_roots(policy, roots)?;
    let _initial = config.check_quic()?;
    Ok(config)
}

/// Builds a QUIC-validated TLS 1.3 mTLS [`ClientConfig`] configured with `policy`, server `roots`,
/// and a client certificate chain + private key.
///
/// See [`quic_client_config_with_roots`] for RFC 9001 §8.1 ALPN and post-handshake
/// [`verify_quic_connection_policy`] verification guidance.
pub fn quic_client_config_with_roots_and_client_auth(
    policy: &TlsPolicy,
    roots: impl Into<Arc<RootCertStore>>,
    client_cert_chain: Vec<CertificateDer<'static>>,
    client_key_der: PrivateKeyDer<'static>,
) -> Result<ClientConfig, Error> {
    reject_tls12_for_quic(policy)?;
    let config = build_client_config_with_roots_and_client_auth(
        policy,
        roots,
        client_cert_chain,
        client_key_der,
    )?;
    let _initial = config.check_quic()?;
    Ok(config)
}

/// Builds a QUIC-validated TLS 1.3 [`ServerConfig`] configured with `policy`, `cert_chain`, and
/// `key_der` (no client auth).
///
/// Enforces `ignore_client_order = true`, `send_half_rtt_data = false`, and (under
/// [`CipherSuitePolicy::Prefer256BitWithQuicInitialAes128`]) rejects `ClientHello` messages that
/// omit all 256-bit cipher suites so 1-RTT traffic cannot be downgraded to `TLS_AES_128_GCM_SHA256`.
/// Verifies QUIC readiness via [`ServerConfig::quic_initial_suite`].
///
/// Configure `config.alpn_protocols` (e.g., `vec![b"h3".to_vec()]`) per RFC 9001 §8.1 before
/// accepting connections from standard QUIC peers.
pub fn quic_server_config_with_single_cert(
    policy: &TlsPolicy,
    cert_chain: Vec<CertificateDer<'static>>,
    key_der: PrivateKeyDer<'static>,
) -> Result<ServerConfig, Error> {
    reject_tls12_for_quic(policy)?;
    let config = build_server_config_with_single_cert(policy, cert_chain, key_der)?;
    let _initial = config.quic_initial_suite()?;
    Ok(config)
}

/// Builds a QUIC-validated TLS 1.3 mTLS [`ServerConfig`] configured with `policy`, mandatory
/// client certificate verification against `client_roots`, and the server certificate chain + key.
///
/// # Security Notes (RFC 9001 §4.4 & §8.1)
/// - **Do NOT transmit 1-RTT server application data until `!conn.is_handshaking()`**. Under
///   `rustls 0.23`, `ServerConnection::write_hs` emits `KeyChange::OneRtt` after Server `Finished`
///   and *before* client `Certificate` / `CertificateVerify` / `Finished` are verified.
/// - Configure `config.alpn_protocols` per RFC 9001 §8.1 before accepting connections.
pub fn quic_server_config_with_client_auth(
    policy: &TlsPolicy,
    client_roots: impl Into<Arc<RootCertStore>>,
    cert_chain: Vec<CertificateDer<'static>>,
    key_der: PrivateKeyDer<'static>,
) -> Result<ServerConfig, Error> {
    reject_tls12_for_quic(policy)?;
    let config = build_server_config_with_client_auth(policy, client_roots, cert_chain, key_der)?;
    let _initial = config.quic_initial_suite()?;
    Ok(config)
}

/// Builds a QUIC-validated TLS 1.3 [`ServerConfig`] using a custom [`ResolvesServerCert`] for
/// multi-host SNI and dynamic certificate rotation.
///
/// Load private keys for `cert_resolver` via `provider_with_policy(&policy)?.key_provider`.
/// Wraps `cert_resolver` with in-handshake 256-bit suite enforcement automatically under
/// [`CipherSuitePolicy::Prefer256BitWithQuicInitialAes128`]. Do not overwrite
/// `config.cert_resolver` after this function returns.
pub fn quic_server_config_with_cert_resolver(
    policy: &TlsPolicy,
    cert_resolver: Arc<dyn ResolvesServerCert>,
) -> Result<ServerConfig, Error> {
    reject_tls12_for_quic(policy)?;
    let config = build_server_config_with_cert_resolver(policy, cert_resolver)?;
    let _initial = config.quic_initial_suite()?;
    Ok(config)
}

/// Builds a QUIC-validated TLS 1.3 mTLS [`ServerConfig`] using mandatory client certificate
/// verification against `client_roots` and a custom [`ResolvesServerCert`].
///
/// See [`quic_server_config_with_client_auth`] for RFC 9001 §4.4 1-RTT ordering requirements.
pub fn quic_server_config_with_cert_resolver_and_client_auth(
    policy: &TlsPolicy,
    client_roots: impl Into<Arc<RootCertStore>>,
    cert_resolver: Arc<dyn ResolvesServerCert>,
) -> Result<ServerConfig, Error> {
    reject_tls12_for_quic(policy)?;
    let config = build_server_config_with_cert_resolver_and_client_auth(
        policy,
        client_roots,
        cert_resolver,
    )?;
    let _initial = config.quic_initial_suite()?;
    Ok(config)
}

/// Verifies post-handshake QUIC connection parameters against `policy`.
///
/// Fails closed if the handshake is still incomplete, if no cipher suite was negotiated, or if
/// the negotiated 1-RTT cipher suite violates [`TlsPolicy::verify_negotiated_cipher_suite`]
/// (e.g., a peer server selecting `TLS_AES_128_GCM_SHA256` under
/// `TlsPolicy::pqc_strict().for_quic()`).
pub fn verify_quic_connection_policy(
    policy: &TlsPolicy,
    conn: &rustls::quic::Connection,
) -> Result<(), Error> {
    policy.validate()?;
    if conn.is_handshaking() {
        return Err(Error::InvalidPolicy(
            "QUIC handshake is not yet complete; cannot verify negotiated policy",
        ));
    }
    let suite = conn
        .negotiated_cipher_suite()
        .ok_or(Error::InvalidPolicy(
            "QUIC connection has no negotiated cipher suite",
        ))?
        .suite();
    policy.verify_negotiated_cipher_suite(suite)
}

/// Secret-free diagnostic summary of the effective cryptographic configuration for a [`TlsPolicy`].
#[derive(Clone, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub struct Capabilities {
    /// Active base policy profile.
    pub profile: TlsProfile,
    /// Ordered key exchange groups that will be offered/accepted.
    pub kx_groups: Vec<NamedGroup>,
    /// Ordered cipher suites that will be offered/accepted (TLS 1.3 by default, plus safe TLS 1.2
    /// suites when opted in).
    pub cipher_suites: Vec<CipherSuite>,
    /// Ordered handshake signature verification schemes.
    pub signature_schemes: Vec<SignatureScheme>,
    /// Whether classical PKI certificates remain permitted (never mislabeled as full PQC auth).
    pub classical_authentication: bool,
    /// Whether this configuration satisfies `rustls 0.23` / RFC 9001 §5.2 QUIC Initial packet
    /// protection requirements (`TLS_AES_128_GCM_SHA256` enabled with QUIC AEAD/HP support).
    pub quic_compatible: bool,
    /// Active session resumption policy.
    pub resumption: ResumptionPolicy,
}

/// Returns a secret-free [`Capabilities`] report describing what `policy` activates.
pub fn capabilities(policy: &TlsPolicy) -> Result<Capabilities, Error> {
    let prov = provider_with_policy(policy)?;
    let quic_compatible = !policy.tls12_compatible()
        && prov.cipher_suites.iter().any(|s| {
            s.suite() == CipherSuite::TLS13_AES_128_GCM_SHA256
                && s.tls13().is_some_and(|t| t.quic.is_some())
        });
    Ok(Capabilities {
        profile: policy.profile(),
        kx_groups: prov.kx_groups.iter().map(|group| group.name()).collect(),
        cipher_suites: prov
            .cipher_suites
            .iter()
            .map(rustls::SupportedCipherSuite::suite)
            .collect(),
        signature_schemes: prov.signature_verification_algorithms.supported_schemes(),
        classical_authentication: matches!(
            policy.certificates(),
            CertificatePolicy::AllowClassical
        ),
        quic_compatible,
        resumption: policy.resumption(),
    })
}

/// Policy-aware [`KeyShareSelector`] that classifies PQ/hybrid groups explicitly rather than
/// relying on `rustls 0.23.49`'s `NamedGroup::post_quantum_secure()` (which omits
/// `secp384r1MLKEM1024`).
#[derive(Debug)]
pub struct PolicyKeyShareSelector;

impl PolicyKeyShareSelector {
    /// Returns `true` if `group` is a post-quantum or PQ/T hybrid named group.
    pub const fn is_post_quantum_or_hybrid(group: NamedGroup) -> bool {
        matches!(
            group,
            NamedGroup::X25519MLKEM768
                | NamedGroup::secp256r1MLKEM768
                | NamedGroup::secp384r1MLKEM1024
                | NamedGroup::MLKEM768
                | NamedGroup::MLKEM1024
        )
    }
}

impl KeyShareSelector for PolicyKeyShareSelector {
    fn select_key_shares(
        &self,
        hint: Option<usize>,
        supported: &[&'static dyn SupportedKxGroup],
    ) -> KeyShareSelection {
        let mut selection = KeyShareSelection::new();
        if let Some(hint) = hint {
            selection.insert(hint);
            // If a cached hint selects a classical group while a PQ/hybrid group is supported,
            // continue offering the preferred PQ/hybrid share alongside it so classical fallback
            // is never sticky when servers upgrade to post-quantum key exchange.
            if let Some(hint_group) = supported.get(hint)
                && !Self::is_post_quantum_or_hybrid(hint_group.name())
                && let Some(pq_idx) = supported
                    .iter()
                    .position(|&g| Self::is_post_quantum_or_hybrid(g.name()))
            {
                selection.insert(pq_idx);
            }
            return selection;
        }

        if let Some(pq_idx) = supported
            .iter()
            .position(|&g| Self::is_post_quantum_or_hybrid(g.name()))
        {
            selection.insert(pq_idx);
        }
        if let Some(cl_idx) = supported
            .iter()
            .position(|&g| !Self::is_post_quantum_or_hybrid(g.name()))
        {
            selection.insert(cl_idx);
        }
        selection
    }
}
