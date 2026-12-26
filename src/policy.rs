//! Explicit TLS and QUIC security policy profiles.
//!
//! Unlike `quantaegis-sdk::SecurityPolicy` (which governs offline KEM/envelope/signature
//! operations), [`TlsPolicy`] separates TLS-specific dimensions: key exchange, cipher suites,
//! certificate/handshake authentication, session resumption, transport mode (TCP-TLS vs QUIC),
//! and explicitly opt-in classical migration features.

use rustls::CipherSuite;

use crate::Error;

/// Named TLS 1.3 security policy profiles.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
#[non_exhaustive]
pub enum TlsProfile {
    /// Prioritizes PQ/T hybrid key exchange (`X25519MLKEM768`) while permitting explicitly
    /// approved classical fallbacks for general interoperability.
    #[default]
    Compatible,
    /// Requires PQ/T hybrid key exchange (forbids classical-only key exchange).
    /// Classical certificates remain separately configurable so callers never confuse hybrid
    /// key agreement with full post-quantum authentication.
    HybridRequired,
    /// Requires approved Category 3+ post-quantum or PQ/T hybrid key exchange and post-quantum
    /// authentication (`ML-DSA-65` / `ML-DSA-87`), with no classical fallback and no AES-128-GCM.
    PqcStrict,
}

/// Permitted TLS 1.3 key exchange mode.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum KeyExchangePolicy {
    /// Prefer PQ/T hybrid groups while permitting explicitly approved classical groups.
    HybridPreferredWithClassical,
    /// Allow only PQ/T hybrid key exchange groups (no classical-only or pure-PQ groups).
    HybridOnly,
    /// Allow only approved Category 3+ post-quantum or PQ/T hybrid key exchange groups.
    PostQuantumOrHybridOnly,
}

/// Permitted certificate and handshake authentication mode.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum CertificatePolicy {
    /// Allow explicitly approved classical PKI certificates (and PQC once enabled).
    AllowClassical,
    /// Require post-quantum (ML-DSA) authentication and certificate chains only.
    PostQuantumOnly,
}

/// Permitted TLS 1.3 AEAD cipher suite strength.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum CipherSuitePolicy {
    /// Prefer 256-bit suites while permitting `TLS_AES_128_GCM_SHA256` for compatibility.
    AllowAes128Gcm,
    /// Restrict to 256-bit TLS 1.3 suites (`TLS_AES_256_GCM_SHA384` and
    /// `TLS_CHACHA20_POLY1305_SHA256`). Incompatible with `rustls 0.23` QUIC because
    /// RFC 9001 §5.2 requires `TLS_AES_128_GCM_SHA256` in `CryptoProvider::cipher_suites` for
    /// Initial packets.
    Require256Bit,
    /// Explicit QUIC opt-in for strict profiles: prioritizes 256-bit suites first and includes
    /// `TLS_AES_128_GCM_SHA256` at lowest priority as required by `rustls 0.23` / RFC 9001 §5.2
    /// for QUIC Initial packet protection.
    ///
    /// Note: Because `rustls 0.23` shares `CryptoProvider::cipher_suites` between Initial packet
    /// derivation and 1-RTT handshake negotiation, callers requiring 256-bit 1-RTT suites on QUIC
    /// should use [`crate::quic_server_config_with_single_cert`] (which sets
    /// `ignore_client_order = true`) and verify `conn.negotiated_cipher_suite()` post-handshake.
    Prefer256BitWithQuicInitialAes128,
}

/// TLS 1.3 session resumption control.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum ResumptionPolicy {
    /// Disable session resumption (fail-closed default for strict policies).
    Disabled,
    /// Permit standard TLS 1.3 session resumption (0-RTT remains disabled).
    EnabledWithoutEarlyData,
}

/// Validated TLS security policy configuration.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct TlsPolicy {
    profile: TlsProfile,
    key_exchange: KeyExchangePolicy,
    certificates: CertificatePolicy,
    cipher_suites: CipherSuitePolicy,
    resumption: ResumptionPolicy,
    rsa_signing: bool,
    tls12_compatible: bool,
    quic_mode: bool,
}

impl Default for TlsPolicy {
    fn default() -> Self {
        Self::compatible()
    }
}

impl TlsPolicy {
    /// Returns the default [`TlsProfile::Compatible`] policy.
    pub const fn compatible() -> Self {
        Self {
            profile: TlsProfile::Compatible,
            key_exchange: KeyExchangePolicy::HybridPreferredWithClassical,
            certificates: CertificatePolicy::AllowClassical,
            cipher_suites: CipherSuitePolicy::AllowAes128Gcm,
            resumption: ResumptionPolicy::EnabledWithoutEarlyData,
            rsa_signing: false,
            tls12_compatible: false,
            quic_mode: false,
        }
    }

    /// Returns a [`TlsProfile::HybridRequired`] policy.
    ///
    /// Classical-only key exchange is forbidden. Session resumption and 0-RTT are disabled by
    /// default until policy-bound ticket validation is verified.
    pub const fn hybrid_required() -> Self {
        Self {
            profile: TlsProfile::HybridRequired,
            key_exchange: KeyExchangePolicy::HybridOnly,
            certificates: CertificatePolicy::AllowClassical,
            cipher_suites: CipherSuitePolicy::Require256Bit,
            resumption: ResumptionPolicy::Disabled,
            rsa_signing: false,
            tls12_compatible: false,
            quic_mode: false,
        }
    }

    /// Returns a [`TlsProfile::PqcStrict`] policy.
    ///
    /// Forbids classical-only key exchange, classical certificates, AES-128-GCM, 0-RTT, and
    /// unverified session resumption.
    pub const fn pqc_strict() -> Self {
        Self {
            profile: TlsProfile::PqcStrict,
            key_exchange: KeyExchangePolicy::PostQuantumOrHybridOnly,
            certificates: CertificatePolicy::PostQuantumOnly,
            cipher_suites: CipherSuitePolicy::Require256Bit,
            resumption: ResumptionPolicy::Disabled,
            rsa_signing: false,
            tls12_compatible: false,
            quic_mode: false,
        }
    }

    /// Returns the base [`TlsProfile`].
    pub const fn profile(&self) -> TlsProfile {
        self.profile
    }

    /// Returns the configured [`KeyExchangePolicy`].
    pub const fn key_exchange(&self) -> KeyExchangePolicy {
        self.key_exchange
    }

    /// Returns the configured [`CertificatePolicy`].
    pub const fn certificates(&self) -> CertificatePolicy {
        self.certificates
    }

    /// Returns the configured [`CipherSuitePolicy`].
    pub const fn cipher_suites(&self) -> CipherSuitePolicy {
        self.cipher_suites
    }

    /// Returns the configured [`ResumptionPolicy`].
    pub const fn resumption(&self) -> ResumptionPolicy {
        self.resumption
    }

    /// Returns whether opt-in Pure-Rust RSA server/client private-key signing (`2048..=4096` bits)
    /// is enabled for classical migration under [`CertificatePolicy::AllowClassical`].
    pub const fn rsa_signing(&self) -> bool {
        self.rsa_signing
    }

    /// Returns whether opt-in safe TLS 1.2 fallback (`ECDHE` + `AEAD` only) is enabled under
    /// [`TlsProfile::Compatible`].
    pub const fn tls12_compatible(&self) -> bool {
        self.tls12_compatible
    }

    /// Returns whether this policy has been marked for QUIC transport via [`Self::for_quic`] or
    /// [`CipherSuitePolicy::Prefer256BitWithQuicInitialAes128`].
    ///
    /// QUIC-marked policies are rejected by TCP-TLS builders (`client_config_*` /
    /// `server_config_*`) and must be used with `quic_*_config_*` helpers.
    pub const fn is_quic(&self) -> bool {
        self.quic_mode
            || matches!(
                self.cipher_suites,
                CipherSuitePolicy::Prefer256BitWithQuicInitialAes128
            )
    }

    /// Explicitly enables or disables opt-in Pure-Rust RSA private-key loading and signing
    /// (`2048..=4096`-bit keys with RSA blinding).
    ///
    /// Rejected during [`Self::validate`] unless [`CertificatePolicy::AllowClassical`] is active
    /// (always forbidden under [`TlsProfile::PqcStrict`]).
    #[cfg(feature = "rsa-signing")]
    #[must_use]
    pub const fn with_rsa_signing(mut self, enabled: bool) -> Self {
        self.rsa_signing = enabled;
        self
    }

    /// Explicitly enables or disables opt-in safe TLS 1.2 fallback (`ECDHE` + `AEAD` only;
    /// forbids CBC, SHA-1, RC4, 3DES, and static RSA key exchange) for legacy client migration.
    ///
    /// Rejected during [`Self::validate`] unless [`TlsProfile::Compatible`] is active and QUIC
    /// mode is not selected.
    #[cfg(feature = "tls12")]
    #[must_use]
    pub const fn with_tls12_compatible(mut self, enabled: bool) -> Self {
        self.tls12_compatible = enabled;
        self
    }

    /// Configures the certificate authentication policy.
    ///
    /// Rejected during [`Self::validate`] if incompatible with [`TlsProfile::PqcStrict`].
    #[must_use]
    pub const fn with_certificates(mut self, certificates: CertificatePolicy) -> Self {
        self.certificates = certificates;
        self
    }

    /// Marks this policy for QUIC transport and adapts [`CipherSuitePolicy::Require256Bit`] to
    /// [`CipherSuitePolicy::Prefer256BitWithQuicInitialAes128`] (required by RFC 9001 §5.2 and
    /// `rustls 0.23` for QUIC Initial packets) while preserving all key-exchange, authentication,
    /// and resumption invariants.
    ///
    /// Call `.for_quic()` **after** any [`Self::with_cipher_suites`] override; policies marked for
    /// QUIC are rejected by TCP-TLS builders (`client_config_*` / `server_config_*`) and are
    /// incompatible with `with_tls12_compatible(true)`.
    #[must_use]
    pub const fn for_quic(mut self) -> Self {
        self.quic_mode = true;
        if matches!(self.cipher_suites, CipherSuitePolicy::Require256Bit) {
            self.cipher_suites = CipherSuitePolicy::Prefer256BitWithQuicInitialAes128;
        }
        self
    }

    /// Configures the cipher suite policy.
    ///
    /// Rejected during [`Self::validate`] if incompatible with [`TlsProfile::PqcStrict`].
    #[must_use]
    pub const fn with_cipher_suites(mut self, cipher_suites: CipherSuitePolicy) -> Self {
        self.cipher_suites = cipher_suites;
        self
    }

    /// Configures the TLS 1.3 session resumption policy.
    ///
    /// Allows [`TlsProfile::Compatible`] callers to disable resumption explicitly; rejected
    /// during [`Self::validate`] if enabling resumption under [`TlsProfile::HybridRequired`] or
    /// [`TlsProfile::PqcStrict`].
    #[must_use]
    pub const fn with_resumption(mut self, resumption: ResumptionPolicy) -> Self {
        self.resumption = resumption;
        self
    }

    /// Verifies that a post-handshake negotiated TLS 1.3 / QUIC 1-RTT [`CipherSuite`] satisfies
    /// this policy's cipher suite strength requirement.
    ///
    /// Under [`CipherSuitePolicy::Require256Bit`] and
    /// [`CipherSuitePolicy::Prefer256BitWithQuicInitialAes128`], rejects
    /// `TLS_AES_128_GCM_SHA256` (fail-closed defense against 1-RTT QUIC downgrade by a peer
    /// server).
    pub const fn verify_negotiated_cipher_suite(&self, suite: CipherSuite) -> Result<(), Error> {
        match self.cipher_suites {
            CipherSuitePolicy::AllowAes128Gcm => Ok(()),
            CipherSuitePolicy::Prefer256BitWithQuicInitialAes128 => {
                if matches!(
                    suite,
                    CipherSuite::TLS13_AES_256_GCM_SHA384
                        | CipherSuite::TLS13_CHACHA20_POLY1305_SHA256
                ) {
                    Ok(())
                } else {
                    Err(Error::InvalidPolicy(
                        "negotiated 1-RTT cipher suite violates 256-bit TlsPolicy requirement",
                    ))
                }
            }
            CipherSuitePolicy::Require256Bit => {
                let is_tls13_256 = matches!(
                    suite,
                    CipherSuite::TLS13_AES_256_GCM_SHA384
                        | CipherSuite::TLS13_CHACHA20_POLY1305_SHA256
                );
                let is_tls12_256 = self.tls12_compatible
                    && matches!(
                        suite,
                        CipherSuite::TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384
                            | CipherSuite::TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256
                            | CipherSuite::TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384
                            | CipherSuite::TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256
                    );
                if is_tls13_256 || is_tls12_256 {
                    Ok(())
                } else {
                    Err(Error::InvalidPolicy(
                        "negotiated cipher suite violates 256-bit TlsPolicy requirement",
                    ))
                }
            }
        }
    }

    /// Validates that all policy dimensions are internally consistent and fail-closed.
    pub const fn validate(&self) -> Result<(), Error> {
        if self.quic_mode && matches!(self.cipher_suites, CipherSuitePolicy::Require256Bit) {
            return Err(Error::InvalidPolicy(
                "QUIC policies cannot use CipherSuitePolicy::Require256Bit (call .for_quic() after configuring cipher suites)",
            ));
        }
        if self.rsa_signing && !matches!(self.certificates, CertificatePolicy::AllowClassical) {
            return Err(Error::InvalidPolicy(
                "RSA private-key signing requires CertificatePolicy::AllowClassical",
            ));
        }
        if self.tls12_compatible {
            if !matches!(self.profile, TlsProfile::Compatible) {
                return Err(Error::InvalidPolicy(
                    "safe TLS 1.2 fallback is only permitted under TlsProfile::Compatible",
                ));
            }
            if !matches!(
                self.key_exchange,
                KeyExchangePolicy::HybridPreferredWithClassical
            ) {
                return Err(Error::InvalidPolicy(
                    "safe TLS 1.2 fallback requires classical ECDHE compatibility",
                ));
            }
            if !matches!(self.certificates, CertificatePolicy::AllowClassical) {
                return Err(Error::InvalidPolicy(
                    "safe TLS 1.2 fallback requires CertificatePolicy::AllowClassical",
                ));
            }
            if self.quic_mode
                || matches!(
                    self.cipher_suites,
                    CipherSuitePolicy::Prefer256BitWithQuicInitialAes128
                )
            {
                return Err(Error::InvalidPolicy(
                    "TLS 1.2 fallback is incompatible with QUIC policies",
                ));
            }
        }
        match self.profile {
            TlsProfile::Compatible => Ok(()),
            TlsProfile::HybridRequired => {
                if !matches!(self.key_exchange, KeyExchangePolicy::HybridOnly) {
                    return Err(Error::InvalidPolicy(
                        "HybridRequired requires KeyExchangePolicy::HybridOnly",
                    ));
                }
                if !matches!(self.resumption, ResumptionPolicy::Disabled) {
                    return Err(Error::InvalidPolicy(
                        "HybridRequired requires ResumptionPolicy::Disabled until policy-bound tickets are verified",
                    ));
                }
                Ok(())
            }
            TlsProfile::PqcStrict => {
                if self.rsa_signing {
                    return Err(Error::InvalidPolicy(
                        "PqcStrict forbids RSA private-key signing",
                    ));
                }
                if matches!(
                    self.key_exchange,
                    KeyExchangePolicy::HybridPreferredWithClassical
                ) {
                    return Err(Error::InvalidPolicy(
                        "PqcStrict forbids classical-only key exchange",
                    ));
                }
                if !matches!(self.certificates, CertificatePolicy::PostQuantumOnly) {
                    return Err(Error::InvalidPolicy(
                        "PqcStrict requires post-quantum certificates",
                    ));
                }
                if matches!(self.cipher_suites, CipherSuitePolicy::AllowAes128Gcm) {
                    return Err(Error::InvalidPolicy(
                        "PqcStrict forbids general AES-128-GCM (use .for_quic() only for explicit RFC 9001 Initial packet support)",
                    ));
                }
                if !matches!(self.resumption, ResumptionPolicy::Disabled) {
                    return Err(Error::InvalidPolicy(
                        "PqcStrict requires ResumptionPolicy::Disabled until policy-bound tickets are verified",
                    ));
                }
                Ok(())
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn built_in_profiles_are_valid() {
        assert_eq!(TlsPolicy::compatible().validate(), Ok(()));
        assert_eq!(TlsPolicy::hybrid_required().validate(), Ok(()));
        assert_eq!(TlsPolicy::pqc_strict().validate(), Ok(()));
    }

    #[test]
    fn contradictory_strict_policies_are_rejected() {
        let bad_certs =
            TlsPolicy::pqc_strict().with_certificates(CertificatePolicy::AllowClassical);
        assert!(matches!(bad_certs.validate(), Err(Error::InvalidPolicy(_))));

        let bad_aes = TlsPolicy::pqc_strict().with_cipher_suites(CipherSuitePolicy::AllowAes128Gcm);
        assert!(matches!(bad_aes.validate(), Err(Error::InvalidPolicy(_))));

        assert_eq!(
            TlsPolicy::compatible()
                .with_resumption(ResumptionPolicy::Disabled)
                .validate(),
            Ok(())
        );
        let bad_res_hybrid =
            TlsPolicy::hybrid_required().with_resumption(ResumptionPolicy::EnabledWithoutEarlyData);
        assert!(matches!(
            bad_res_hybrid.validate(),
            Err(Error::InvalidPolicy(_))
        ));
        let bad_res_strict =
            TlsPolicy::pqc_strict().with_resumption(ResumptionPolicy::EnabledWithoutEarlyData);
        assert!(matches!(
            bad_res_strict.validate(),
            Err(Error::InvalidPolicy(_))
        ));

        // QUIC marker and cipher suite policy must remain consistent regardless of builder order.
        let quic_compat = TlsPolicy::compatible().for_quic();
        assert!(quic_compat.is_quic());
        assert_eq!(quic_compat.validate(), Ok(()));

        let diverged_quic = TlsPolicy::pqc_strict()
            .for_quic()
            .with_cipher_suites(CipherSuitePolicy::Require256Bit);
        assert!(diverged_quic.is_quic());
        assert!(matches!(
            diverged_quic.validate(),
            Err(Error::InvalidPolicy(_))
        ));
    }
}
