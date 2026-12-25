//! Standalone Policy-B `rustls::crypto::CryptoProvider` assembly, policy-enforcing TLS 1.3
//! and mTLS config helpers, and secret-free capability inspection.

use std::sync::Arc;

use rustls::client::{KeyShareSelection, KeyShareSelector, Resumption};
use rustls::crypto::{CryptoProvider, KeyProvider, SupportedKxGroup};
use rustls::server::{NoServerSessionStorage, WebPkiClientVerifier};
use rustls::{CipherSuite, ClientConfig, NamedGroup, RootCertStore, ServerConfig, SignatureScheme};
use rustls_pki_types::{CertificateDer, PrivateKeyDer};

use crate::Error;
use crate::aead::cipher_suites_for_policy;
use crate::key_provider::{PqcOnlyKeyProvider, QuantAegisKeyProvider};
use crate::kx::kx_groups_for_policy;
use crate::policy::{CertificatePolicy, ResumptionPolicy, TlsPolicy, TlsProfile};
use crate::random::OsSecureRandom;
use crate::signature::{ALL_SUPPORTED_ALGORITHMS, signature_algorithms_for_policy};

/// Returns the default standalone Pure-Rust [`CryptoProvider`] using [`TlsPolicy::compatible`].
///
/// Never mutates the process-global default provider (`CryptoProvider::install_default`).
/// Pass the returned provider explicitly via `builder_with_provider(...)` or use
/// [`client_config_with_roots`] / [`server_config_with_single_cert`].
pub fn provider() -> CryptoProvider {
    CryptoProvider {
        cipher_suites: vec![
            crate::aead::TLS13_AES_256_GCM_SHA384,
            crate::aead::TLS13_CHACHA20_POLY1305_SHA256,
            crate::aead::TLS13_AES_128_GCM_SHA256,
        ],
        kx_groups: vec![crate::kx::X25519MLKEM768, crate::kx::X25519],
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
pub fn provider_with_policy(policy: &TlsPolicy) -> Result<CryptoProvider, Error> {
    policy.validate()?;

    let key_provider: &'static dyn KeyProvider = match policy.certificates() {
        CertificatePolicy::AllowClassical => &QuantAegisKeyProvider,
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

/// Applies non-provider TLS 1.3 policy invariants (`enable_early_data`, `resumption`, and
/// policy-aware `kx_selector`) to a finalized [`ClientConfig`].
pub fn apply_policy_to_client_config(
    policy: &TlsPolicy,
    config: &mut ClientConfig,
) -> Result<(), Error> {
    policy.validate()?;
    config.enable_early_data = false;
    config.kx_selector = &PolicyKeyShareSelector;
    if matches!(policy.resumption(), ResumptionPolicy::Disabled) {
        config.resumption = Resumption::disabled();
    }
    Ok(())
}

/// Applies non-provider TLS 1.3 policy invariants (`max_early_data_size`, `session_storage`, and
/// `send_tls13_tickets`) to a finalized [`ServerConfig`].
pub fn apply_policy_to_server_config(
    policy: &TlsPolicy,
    config: &mut ServerConfig,
) -> Result<(), Error> {
    policy.validate()?;
    config.max_early_data_size = 0;
    if matches!(policy.resumption(), ResumptionPolicy::Disabled) {
        config.session_storage = Arc::new(NoServerSessionStorage {});
        config.send_tls13_tickets = 0;
    }
    Ok(())
}

/// Builds a TLS 1.3-only [`ClientConfig`] configured with `policy` and `roots` (no client auth).
pub fn client_config_with_roots(
    policy: &TlsPolicy,
    roots: impl Into<Arc<RootCertStore>>,
) -> Result<ClientConfig, Error> {
    let provider = Arc::new(provider_with_policy(policy)?);
    let mut config = ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])?
        .with_root_certificates(roots)
        .with_no_client_auth();
    apply_policy_to_client_config(policy, &mut config)?;
    Ok(config)
}

/// Builds a TLS 1.3-only mTLS [`ClientConfig`] configured with `policy`, server `roots`, and a
/// client certificate chain + private key.
pub fn client_config_with_roots_and_client_auth(
    policy: &TlsPolicy,
    roots: impl Into<Arc<RootCertStore>>,
    client_cert_chain: Vec<CertificateDer<'static>>,
    client_key_der: PrivateKeyDer<'static>,
) -> Result<ClientConfig, Error> {
    let provider = Arc::new(provider_with_policy(policy)?);
    let mut config = ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])?
        .with_root_certificates(roots)
        .with_client_auth_cert(client_cert_chain, client_key_der)?;
    apply_policy_to_client_config(policy, &mut config)?;
    Ok(config)
}

/// Builds a TLS 1.3-only [`ServerConfig`] configured with `policy`, `cert_chain`, and `key_der`
/// (no client auth).
pub fn server_config_with_single_cert(
    policy: &TlsPolicy,
    cert_chain: Vec<CertificateDer<'static>>,
    key_der: PrivateKeyDer<'static>,
) -> Result<ServerConfig, Error> {
    let provider = Arc::new(provider_with_policy(policy)?);
    let mut config = ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])?
        .with_no_client_auth()
        .with_single_cert(cert_chain, key_der)?;
    apply_policy_to_server_config(policy, &mut config)?;
    Ok(config)
}

/// Builds a TLS 1.3-only mTLS [`ServerConfig`] configured with `policy`, mandatory client
/// certificate verification against `client_roots`, and the server certificate chain + private key.
///
/// Client certificates are verified under the same policy-filtered provider (so under
/// [`TlsPolicy::pqc_strict`], classical client certificates are rejected automatically).
pub fn server_config_with_client_auth(
    policy: &TlsPolicy,
    client_roots: impl Into<Arc<RootCertStore>>,
    cert_chain: Vec<CertificateDer<'static>>,
    key_der: PrivateKeyDer<'static>,
) -> Result<ServerConfig, Error> {
    let provider = Arc::new(provider_with_policy(policy)?);
    let client_verifier =
        WebPkiClientVerifier::builder_with_provider(client_roots.into(), Arc::clone(&provider))
            .build()
            .map_err(|_| {
                Error::InvalidPolicy("failed to build WebPKI client certificate verifier")
            })?;

    let mut config = ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])?
        .with_client_cert_verifier(client_verifier)
        .with_single_cert(cert_chain, key_der)?;
    apply_policy_to_server_config(policy, &mut config)?;
    Ok(config)
}

/// Secret-free diagnostic summary of the effective cryptographic configuration for a [`TlsPolicy`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Capabilities {
    /// Active base policy profile.
    pub profile: TlsProfile,
    /// Ordered TLS 1.3 key exchange groups that will be offered/accepted.
    pub kx_groups: Vec<NamedGroup>,
    /// Ordered TLS 1.3 cipher suites that will be offered/accepted.
    pub cipher_suites: Vec<CipherSuite>,
    /// Ordered TLS 1.3 handshake signature verification schemes.
    pub signature_schemes: Vec<SignatureScheme>,
    /// Whether classical PKI certificates remain permitted (never mislabeled as full PQC auth).
    pub classical_authentication: bool,
    /// Active session resumption policy.
    pub resumption: ResumptionPolicy,
}

/// Returns a secret-free [`Capabilities`] report describing what `policy` activates.
pub fn capabilities(policy: &TlsPolicy) -> Result<Capabilities, Error> {
    let prov = provider_with_policy(policy)?;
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
        if let Some(hint) = hint {
            return KeyShareSelection::new().with(hint);
        }

        let mut selection = KeyShareSelection::new();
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
