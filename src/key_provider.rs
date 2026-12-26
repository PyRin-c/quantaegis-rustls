//! Pure-Rust `KeyProvider`, `SigningKey`, and `Signer` implementations.
//!
//! Supports:
//! - **ML-DSA-44 / ML-DSA-65 / ML-DSA-87** (RFC 9881 PKCS#8 `seed`, `expandedKey`, and `both`)
//!   backed by `quantaegis-ml-dsa` with workspace signing (`sign_into_with_workspace`).
//! - **Ed25519** (PKCS#8) and **ECDSA P-256 / P-384** (PKCS#8 and SEC1).
//!
//! [`QuantAegisKeyProvider`] accepts all supported keys (used under
//! [`crate::CertificatePolicy::AllowClassical`]), while [`PqcOnlyKeyProvider`] accepts only
//! Category 3+ post-quantum signing keys (`ML-DSA-65` and `ML-DSA-87`, used under
//! [`crate::CertificatePolicy::PostQuantumOnly`]).

mod rfc9881;

use core::cell::RefCell;
use core::fmt;
use std::sync::Arc;

use ed25519_dalek::Signer as _;
use p256::ecdsa::signature::RandomizedSigner as _;
use pkcs8::DecodePrivateKey;
use quantaegis_ml_dsa::{ml_dsa_44, ml_dsa_65, ml_dsa_87};
use rustls::crypto::{GetRandomFailed, KeyProvider};
use rustls::sign::{Signer, SigningKey, public_key_to_spki};
use rustls::{Error as RustlsError, SignatureAlgorithm, SignatureScheme};
use rustls_pki_types::{AlgorithmIdentifier, PrivateKeyDer, SubjectPublicKeyInfoDer, alg_id};
use zeroize::Zeroize;

use crate::random::OsSecureRandom;
use rfc9881::{ParsedMlDsaKey, decode_mldsa_pkcs8_der};

/// Pure-Rust `rustls::crypto::KeyProvider` accepting ML-DSA-44/65/87, Ed25519, and ECDSA P-256/P-384.
#[derive(Debug)]
pub struct QuantAegisKeyProvider;

impl KeyProvider for QuantAegisKeyProvider {
    fn load_private_key(
        &self,
        key_der: PrivateKeyDer<'static>,
    ) -> Result<Arc<dyn SigningKey>, RustlsError> {
        match &key_der {
            PrivateKeyDer::Pkcs8(pkcs8_der) => {
                load_standard_pkcs8(pkcs8_der.secret_pkcs8_der()).ok_or_else(|| {
                    RustlsError::General(
                        "unsupported or invalid PKCS#8 private key (expected ML-DSA-44/65/87, Ed25519, ECDSA P-256, or ECDSA P-384)"
                            .into(),
                    )
                })
            }
            PrivateKeyDer::Sec1(sec1_der) => {
                let bytes = sec1_der.secret_sec1_der();
                if let Ok(secret) = p256::SecretKey::from_sec1_der(bytes) {
                    let signing = p256::ecdsa::SigningKey::from(secret);
                    return Ok(Arc::new(EcdsaP256SigningKey(Arc::new(signing))));
                }
                if let Ok(secret) = p384::SecretKey::from_sec1_der(bytes) {
                    let signing = p384::ecdsa::SigningKey::from(secret);
                    return Ok(Arc::new(EcdsaP384SigningKey(Arc::new(signing))));
                }
                Err(RustlsError::General(
                    "unsupported or invalid SEC1 private key (expected ECDSA P-256 or ECDSA P-384)"
                        .into(),
                ))
            }
            _ => Err(RustlsError::General(
                "unsupported private key encoding (expected PKCS#8 or SEC1)".into(),
            )),
        }
    }

    fn fips(&self) -> bool {
        false
    }
}

/// Pure-Rust `rustls::crypto::KeyProvider` accepting ML-DSA-44/65/87, Ed25519, ECDSA P-256/P-384,
/// and opt-in Pure-Rust RSA (`2048..=4096` bits, DER capped at 8192 bytes before parsing) signing
/// keys for TLS 1.3 (`RSA-PSS` only) under [`crate::CertificatePolicy::AllowClassical`].
///
/// Never selected under [`crate::CertificatePolicy::PostQuantumOnly`] /
/// [`crate::TlsProfile::PqcStrict`].
#[cfg(feature = "rsa-signing")]
#[derive(Debug)]
pub struct QuantAegisRsaKeyProvider;

#[cfg(feature = "rsa-signing")]
impl KeyProvider for QuantAegisRsaKeyProvider {
    fn load_private_key(
        &self,
        key_der: PrivateKeyDer<'static>,
    ) -> Result<Arc<dyn SigningKey>, RustlsError> {
        load_private_key_with_rsa(key_der, false)
    }

    fn fips(&self) -> bool {
        false
    }
}

/// Pure-Rust `rustls::crypto::KeyProvider` accepting ML-DSA-44/65/87, Ed25519, ECDSA P-256/P-384,
/// and opt-in Pure-Rust RSA (`2048..=4096` bits, DER capped at 8192 bytes before parsing) signing
/// keys for TLS 1.3 + safe TLS 1.2 (`RSA-PSS` and `RSA-PKCS#1 v1.5` SHA-256/384/512; SHA-1
/// forbidden).
#[cfg(all(feature = "rsa-signing", feature = "tls12"))]
#[derive(Debug)]
pub struct QuantAegisRsaTls12KeyProvider;

#[cfg(all(feature = "rsa-signing", feature = "tls12"))]
impl KeyProvider for QuantAegisRsaTls12KeyProvider {
    fn load_private_key(
        &self,
        key_der: PrivateKeyDer<'static>,
    ) -> Result<Arc<dyn SigningKey>, RustlsError> {
        load_private_key_with_rsa(key_der, true)
    }

    fn fips(&self) -> bool {
        false
    }
}

#[cfg(feature = "rsa-signing")]
fn load_private_key_with_rsa(
    key_der: PrivateKeyDer<'static>,
    allow_tls12_pkcs1: bool,
) -> Result<Arc<dyn SigningKey>, RustlsError> {
    match &key_der {
        PrivateKeyDer::Pkcs8(pkcs8_der) => {
            let bytes = pkcs8_der.secret_pkcs8_der();
            if let Some(key) = load_standard_pkcs8(bytes) {
                return Ok(key);
            }
            if let Ok(rsa_key) = parse_and_validate_rsa_pkcs8(bytes) {
                return Ok(Arc::new(RsaSigningKey {
                    key: Arc::new(rsa_key),
                    allow_tls12_pkcs1,
                }));
            }
            Err(RustlsError::General(
                "unsupported or invalid PKCS#8 private key (expected ML-DSA-44/65/87, Ed25519, ECDSA P-256/P-384, or 2048..=4096-bit RSA)"
                    .into(),
            ))
        }
        PrivateKeyDer::Pkcs1(pkcs1_der) => {
            let rsa_key = parse_and_validate_rsa_pkcs1(pkcs1_der.secret_pkcs1_der())?;
            Ok(Arc::new(RsaSigningKey {
                key: Arc::new(rsa_key),
                allow_tls12_pkcs1,
            }))
        }
        PrivateKeyDer::Sec1(_) => QuantAegisKeyProvider.load_private_key(key_der),
        _ => Err(RustlsError::General(
            "unsupported private key encoding (expected PKCS#8, PKCS#1, or SEC1)".into(),
        )),
    }
}

fn load_standard_pkcs8(bytes: &[u8]) -> Option<Arc<dyn SigningKey>> {
    if let Some(mldsa) = decode_mldsa_pkcs8_der(bytes) {
        return Some(mldsa_to_signing_key(mldsa));
    }
    if let Ok(key) = ed25519_dalek::SigningKey::from_pkcs8_der(bytes) {
        return Some(Arc::new(Ed25519SigningKey(Arc::new(key))));
    }
    if let Ok(secret) = p256::SecretKey::from_pkcs8_der(bytes) {
        let signing = p256::ecdsa::SigningKey::from(secret);
        return Some(Arc::new(EcdsaP256SigningKey(Arc::new(signing))));
    }
    if let Ok(secret) = p384::SecretKey::from_pkcs8_der(bytes) {
        let signing = p384::ecdsa::SigningKey::from(secret);
        return Some(Arc::new(EcdsaP384SigningKey(Arc::new(signing))));
    }
    None
}

#[cfg(feature = "rsa-signing")]
const MIN_RSA_SIGNING_BITS: usize = 2048;
#[cfg(feature = "rsa-signing")]
const MAX_RSA_SIGNING_BITS: usize = 4096;
/// Upper bound on RSA private-key DER input size (a 4096-bit PKCS#8/PKCS#1 key is ~2.4 KiB)
/// enforced *before* big-integer allocation to prevent CPU/memory `DoS` on oversized DER inputs.
#[cfg(feature = "rsa-signing")]
const MAX_RSA_PRIVATE_KEY_DER_LEN: usize = 8192;

#[cfg(feature = "rsa-signing")]
fn validate_rsa_private_key(key: &rsa::PrivateKey) -> Result<(), RustlsError> {
    use rsa::traits::PublicKeyParts as _;

    // Reuse `rsa 0.10`'s strict size & exponent validation (2048..=4096-bit odd modulus,
    // odd public exponent 3 <= e <= (1 << 33) - 1). `PrivateKey::from_components` already runs
    // full mathematical key validation during DER decoding.
    rsa::PublicKey::new_with_size_limits(
        key.n().as_ref().clone(),
        key.e().clone(),
        MIN_RSA_SIGNING_BITS..=MAX_RSA_SIGNING_BITS,
    )
    .map_err(|_| {
        RustlsError::General(
            "RSA signing key modulus or public exponent outside permitted 2048..=4096-bit bounds"
                .into(),
        )
    })?;
    Ok(())
}

#[cfg(feature = "rsa-signing")]
fn parse_and_validate_rsa_pkcs8(bytes: &[u8]) -> Result<rsa::PrivateKey, RustlsError> {
    if bytes.is_empty() || bytes.len() > MAX_RSA_PRIVATE_KEY_DER_LEN {
        return Err(RustlsError::General(
            "RSA PKCS#8 private key DER length outside permitted bounds".into(),
        ));
    }
    let key = rsa::PrivateKey::from_pkcs8_der(bytes)
        .map_err(|_| RustlsError::General("invalid PKCS#8 RSA private key".into()))?;
    validate_rsa_private_key(&key)?;
    Ok(key)
}

#[cfg(feature = "rsa-signing")]
fn parse_and_validate_rsa_pkcs1(bytes: &[u8]) -> Result<rsa::PrivateKey, RustlsError> {
    use rsa::pkcs1::DecodeRsaPrivateKey as _;

    if bytes.is_empty() || bytes.len() > MAX_RSA_PRIVATE_KEY_DER_LEN {
        return Err(RustlsError::General(
            "RSA PKCS#1 private key DER length outside permitted bounds".into(),
        ));
    }
    let key = rsa::PrivateKey::from_pkcs1_der(bytes)
        .map_err(|_| RustlsError::General("invalid PKCS#1 RSA private key".into()))?;
    validate_rsa_private_key(&key)?;
    Ok(key)
}

#[cfg(feature = "rsa-signing")]
struct RsaSigningKey {
    key: Arc<rsa::PrivateKey>,
    allow_tls12_pkcs1: bool,
}

#[cfg(feature = "rsa-signing")]
impl fmt::Debug for RsaSigningKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RsaSigningKey")
            .field("algorithm", &SignatureAlgorithm::RSA)
            .field("allow_tls12_pkcs1", &self.allow_tls12_pkcs1)
            .finish_non_exhaustive()
    }
}

#[cfg(feature = "rsa-signing")]
impl SigningKey for RsaSigningKey {
    fn choose_scheme(&self, offered: &[SignatureScheme]) -> Option<Box<dyn Signer>> {
        // Prefer RFC 8446 RSASSA-PSS schemes; permit SHA-256/384/512 PKCS#1 v1.5 only when
        // opt-in TLS 1.2 support is enabled on the active policy and offered by the peer.
        // SHA-1 is never selected.
        let preferred: &[SignatureScheme] = if self.allow_tls12_pkcs1 {
            #[cfg(feature = "tls12")]
            {
                &[
                    SignatureScheme::RSA_PSS_SHA256,
                    SignatureScheme::RSA_PSS_SHA384,
                    SignatureScheme::RSA_PSS_SHA512,
                    SignatureScheme::RSA_PKCS1_SHA256,
                    SignatureScheme::RSA_PKCS1_SHA384,
                    SignatureScheme::RSA_PKCS1_SHA512,
                ]
            }
            #[cfg(not(feature = "tls12"))]
            {
                &[
                    SignatureScheme::RSA_PSS_SHA256,
                    SignatureScheme::RSA_PSS_SHA384,
                    SignatureScheme::RSA_PSS_SHA512,
                ]
            }
        } else {
            &[
                SignatureScheme::RSA_PSS_SHA256,
                SignatureScheme::RSA_PSS_SHA384,
                SignatureScheme::RSA_PSS_SHA512,
            ]
        };

        preferred
            .iter()
            .copied()
            .find(|scheme| offered.contains(scheme))
            .map(|scheme| {
                Box::new(RsaSigner {
                    key: Arc::clone(&self.key),
                    scheme,
                    allow_tls12_pkcs1: self.allow_tls12_pkcs1,
                }) as Box<dyn Signer>
            })
    }

    fn public_key(&self) -> Option<SubjectPublicKeyInfoDer<'_>> {
        use rsa::pkcs8::EncodePublicKey as _;

        let pub_key = rsa::PublicKey::from(&*self.key);
        let spki = pub_key.to_public_key_der().ok()?;
        Some(SubjectPublicKeyInfoDer::from(spki.into_vec()))
    }

    fn algorithm(&self) -> SignatureAlgorithm {
        SignatureAlgorithm::RSA
    }
}

#[cfg(feature = "rsa-signing")]
struct RsaSigner {
    key: Arc<rsa::PrivateKey>,
    scheme: SignatureScheme,
    allow_tls12_pkcs1: bool,
}

#[cfg(feature = "rsa-signing")]
impl fmt::Debug for RsaSigner {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RsaSigner")
            .field("scheme", &self.scheme)
            .finish_non_exhaustive()
    }
}

#[cfg(feature = "rsa-signing")]
impl Signer for RsaSigner {
    fn sign(&self, message: &[u8]) -> Result<Vec<u8>, RustlsError> {
        // Sign directly via `&self.key` with OS-RNG RSA blinding (zero per-handshake private-key
        // deep cloning).
        let mut rng = OsSecureRandom;
        let sig_bytes = match self.scheme {
            SignatureScheme::RSA_PSS_SHA256 => self
                .key
                .pss_sign_with_rng::<rsa::sha2::Sha256, _>(&mut rng, message),
            SignatureScheme::RSA_PSS_SHA384 => self
                .key
                .pss_sign_with_rng::<rsa::sha2::Sha384, _>(&mut rng, message),
            SignatureScheme::RSA_PSS_SHA512 => self
                .key
                .pss_sign_with_rng::<rsa::sha2::Sha512, _>(&mut rng, message),
            #[cfg(feature = "tls12")]
            SignatureScheme::RSA_PKCS1_SHA256 if self.allow_tls12_pkcs1 => {
                self.key
                    .pkcs1v15_sign_with_rng::<rsa::sha2::Sha256, _>(&mut rng, message)
            }
            #[cfg(feature = "tls12")]
            SignatureScheme::RSA_PKCS1_SHA384 if self.allow_tls12_pkcs1 => {
                self.key
                    .pkcs1v15_sign_with_rng::<rsa::sha2::Sha384, _>(&mut rng, message)
            }
            #[cfg(feature = "tls12")]
            SignatureScheme::RSA_PKCS1_SHA512 if self.allow_tls12_pkcs1 => {
                self.key
                    .pkcs1v15_sign_with_rng::<rsa::sha2::Sha512, _>(&mut rng, message)
            }
            _ => {
                let _ = self.allow_tls12_pkcs1;
                return Err(RustlsError::General(
                    "unsupported RSA signature scheme requested".into(),
                ));
            }
        }
        .map_err(|_| RustlsError::General("RSA signing failed".into()))?;
        Ok(sig_bytes)
    }

    fn scheme(&self) -> SignatureScheme {
        self.scheme
    }
}

thread_local! {
    static MLDSA_SIGN_WORKSPACE: RefCell<Vec<u32>> = const { RefCell::new(Vec::new()) };
}

/// Runs `f` with a zeroized-on-exit `u32` workspace slice of length `words`, reusing a
/// thread-local buffer to avoid per-handshake 16–57 KiB heap allocations during ML-DSA signing.
fn with_mldsa_signing_workspace<T>(words: usize, f: impl FnOnce(&mut [u32]) -> T) -> T {
    struct ZeroizeOnDrop<'a>(&'a mut [u32]);
    impl Drop for ZeroizeOnDrop<'_> {
        fn drop(&mut self) {
            self.0.zeroize();
        }
    }

    MLDSA_SIGN_WORKSPACE.with(|cell| {
        if let Ok(mut buf) = cell.try_borrow_mut() {
            if buf.len() < words {
                buf.resize(words, 0);
            }
            let guard = ZeroizeOnDrop(&mut buf[..words]);
            f(guard.0)
        } else {
            let mut fallback = vec![0u32; words];
            let guard = ZeroizeOnDrop(&mut fallback[..words]);
            f(guard.0)
        }
    })
}

/// Strict post-quantum `rustls::crypto::KeyProvider` accepting only Category 3+ ML-DSA keys
/// (`ML-DSA-65` and `ML-DSA-87` in RFC 9881 PKCS#8 format).
///
/// Rejects classical keys (`Ed25519`, `ECDSA`, `RSA`) and Category-2 `ML-DSA-44` at load time.
#[derive(Debug)]
pub struct PqcOnlyKeyProvider;

impl KeyProvider for PqcOnlyKeyProvider {
    fn load_private_key(
        &self,
        key_der: PrivateKeyDer<'static>,
    ) -> Result<Arc<dyn SigningKey>, RustlsError> {
        let PrivateKeyDer::Pkcs8(pkcs8_der) = &key_der else {
            return Err(RustlsError::General(
                "PqcOnlyKeyProvider requires RFC 9881 PKCS#8 ML-DSA-65 or ML-DSA-87 private key"
                    .into(),
            ));
        };
        match decode_mldsa_pkcs8_der(pkcs8_der.secret_pkcs8_der()) {
            Some(parsed @ (ParsedMlDsaKey::MlDsa65 { .. } | ParsedMlDsaKey::MlDsa87 { .. })) => {
                Ok(mldsa_to_signing_key(parsed))
            }
            Some(ParsedMlDsaKey::MlDsa44 { .. }) => Err(RustlsError::General(
                "ML-DSA-44 is disallowed under PostQuantumOnly (Category 3+ ML-DSA-65/87 required)"
                    .into(),
            )),
            None => Err(RustlsError::General(
                "rejected non-PQC or malformed private key under PostQuantumOnly policy".into(),
            )),
        }
    }

    fn fips(&self) -> bool {
        false
    }
}

fn mldsa_to_signing_key(parsed: ParsedMlDsaKey) -> Arc<dyn SigningKey> {
    match parsed {
        ParsedMlDsaKey::MlDsa44 { sk, vk } => Arc::new(MlDsa44SigningKey { sk, vk }),
        ParsedMlDsaKey::MlDsa65 { sk, vk } => Arc::new(MlDsa65SigningKey { sk, vk }),
        ParsedMlDsaKey::MlDsa87 { sk, vk } => Arc::new(MlDsa87SigningKey { sk, vk }),
    }
}

macro_rules! define_ml_dsa_signing_key {
    (
        key_struct: $key_struct:ident,
        signer_struct: $signer_struct:ident,
        param_mod: $param_mod:ident,
        scheme: $scheme:expr,
        alg_id: $alg_id:expr,
    ) => {
        struct $key_struct {
            sk: Arc<$param_mod::SigningKey>,
            vk: Option<Box<$param_mod::VerifyingKey>>,
        }

        impl fmt::Debug for $key_struct {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.debug_struct(stringify!($key_struct))
                    .field("scheme", &$scheme)
                    .finish_non_exhaustive()
            }
        }

        impl SigningKey for $key_struct {
            fn choose_scheme(&self, offered: &[SignatureScheme]) -> Option<Box<dyn Signer>> {
                offered
                    .contains(&$scheme)
                    .then(|| Box::new($signer_struct(Arc::clone(&self.sk))) as Box<dyn Signer>)
            }

            /// Returns the SPKI public key when known (`seed`, `both`, or PKCS#8 v2 `[1] publicKey`).
            ///
            /// For PKCS#8 v1 (`version = 0`) `expandedKey`-only keys where no public key is
            /// embedded, returns `None`; prefer `seed`, `both`, or PKCS#8 v2 for load-time SPKI
            /// mismatch and pairwise consistency validation.
            fn public_key(&self) -> Option<SubjectPublicKeyInfoDer<'_>> {
                let alg: AlgorithmIdentifier = $alg_id;
                self.vk
                    .as_ref()
                    .map(|vk| public_key_to_spki(&alg, vk.as_bytes()))
            }

            fn algorithm(&self) -> SignatureAlgorithm {
                SignatureAlgorithm::Unknown(0)
            }
        }

        struct $signer_struct(Arc<$param_mod::SigningKey>);

        impl fmt::Debug for $signer_struct {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.debug_struct(stringify!($signer_struct))
                    .field("scheme", &$scheme)
                    .finish_non_exhaustive()
            }
        }

        impl Signer for $signer_struct {
            fn sign(&self, message: &[u8]) -> Result<Vec<u8>, RustlsError> {
                let mut rng = OsSecureRandom;
                let mut sig = vec![0u8; $param_mod::SIG_LEN];
                // draft-ietf-tls-mldsa: Pure ML-DSA with empty context string.
                with_mldsa_signing_workspace($param_mod::SIGNING_WORKSPACE_WORDS, |workspace| {
                    self.0
                        .sign_into_with_workspace(message, &[], &mut rng, &mut sig, workspace)
                })
                .map_err(|err| match err {
                    quantaegis_core::Error::RngFailure => RustlsError::from(GetRandomFailed),
                    _ => RustlsError::General("ML-DSA signing failed".into()),
                })?;
                Ok(sig)
            }

            fn scheme(&self) -> SignatureScheme {
                $scheme
            }
        }
    };
}

define_ml_dsa_signing_key! {
    key_struct: MlDsa44SigningKey,
    signer_struct: MlDsa44Signer,
    param_mod: ml_dsa_44,
    scheme: SignatureScheme::ML_DSA_44,
    alg_id: alg_id::ML_DSA_44,
}

define_ml_dsa_signing_key! {
    key_struct: MlDsa65SigningKey,
    signer_struct: MlDsa65Signer,
    param_mod: ml_dsa_65,
    scheme: SignatureScheme::ML_DSA_65,
    alg_id: alg_id::ML_DSA_65,
}

define_ml_dsa_signing_key! {
    key_struct: MlDsa87SigningKey,
    signer_struct: MlDsa87Signer,
    param_mod: ml_dsa_87,
    scheme: SignatureScheme::ML_DSA_87,
    alg_id: alg_id::ML_DSA_87,
}

struct Ed25519SigningKey(Arc<ed25519_dalek::SigningKey>);

impl fmt::Debug for Ed25519SigningKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Ed25519SigningKey")
            .field("algorithm", &SignatureAlgorithm::ED25519)
            .finish_non_exhaustive()
    }
}

impl SigningKey for Ed25519SigningKey {
    fn choose_scheme(&self, offered: &[SignatureScheme]) -> Option<Box<dyn Signer>> {
        offered
            .contains(&SignatureScheme::ED25519)
            .then(|| Box::new(Ed25519Signer(Arc::clone(&self.0))) as Box<dyn Signer>)
    }

    fn public_key(&self) -> Option<SubjectPublicKeyInfoDer<'_>> {
        let vk = self.0.verifying_key();
        Some(public_key_to_spki(&alg_id::ED25519, vk.as_bytes()))
    }

    fn algorithm(&self) -> SignatureAlgorithm {
        SignatureAlgorithm::ED25519
    }
}

struct Ed25519Signer(Arc<ed25519_dalek::SigningKey>);

impl fmt::Debug for Ed25519Signer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Ed25519Signer")
            .field("scheme", &SignatureScheme::ED25519)
            .finish_non_exhaustive()
    }
}

impl Signer for Ed25519Signer {
    fn sign(&self, message: &[u8]) -> Result<Vec<u8>, RustlsError> {
        let sig = self.0.sign(message);
        Ok(sig.to_bytes().to_vec())
    }

    fn scheme(&self) -> SignatureScheme {
        SignatureScheme::ED25519
    }
}

struct EcdsaP256SigningKey(Arc<p256::ecdsa::SigningKey>);

impl fmt::Debug for EcdsaP256SigningKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("EcdsaP256SigningKey")
            .field("algorithm", &SignatureAlgorithm::ECDSA)
            .finish_non_exhaustive()
    }
}

impl SigningKey for EcdsaP256SigningKey {
    fn choose_scheme(&self, offered: &[SignatureScheme]) -> Option<Box<dyn Signer>> {
        offered
            .contains(&SignatureScheme::ECDSA_NISTP256_SHA256)
            .then(|| Box::new(EcdsaP256Signer(Arc::clone(&self.0))) as Box<dyn Signer>)
    }

    fn public_key(&self) -> Option<SubjectPublicKeyInfoDer<'_>> {
        let point = self.0.verifying_key().to_sec1_point(false);
        Some(public_key_to_spki(&alg_id::ECDSA_P256, point.as_bytes()))
    }

    fn algorithm(&self) -> SignatureAlgorithm {
        SignatureAlgorithm::ECDSA
    }
}

struct EcdsaP256Signer(Arc<p256::ecdsa::SigningKey>);

impl fmt::Debug for EcdsaP256Signer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("EcdsaP256Signer")
            .field("scheme", &SignatureScheme::ECDSA_NISTP256_SHA256)
            .finish_non_exhaustive()
    }
}

impl Signer for EcdsaP256Signer {
    fn sign(&self, message: &[u8]) -> Result<Vec<u8>, RustlsError> {
        let mut rng = OsSecureRandom;
        let sig: p256::ecdsa::DerSignature = self
            .0
            .try_sign_with_rng(&mut rng, message)
            .map_err(|_| RustlsError::from(GetRandomFailed))?;
        Ok(sig.as_bytes().to_vec())
    }

    fn scheme(&self) -> SignatureScheme {
        SignatureScheme::ECDSA_NISTP256_SHA256
    }
}

struct EcdsaP384SigningKey(Arc<p384::ecdsa::SigningKey>);

impl fmt::Debug for EcdsaP384SigningKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("EcdsaP384SigningKey")
            .field("algorithm", &SignatureAlgorithm::ECDSA)
            .finish_non_exhaustive()
    }
}

impl SigningKey for EcdsaP384SigningKey {
    fn choose_scheme(&self, offered: &[SignatureScheme]) -> Option<Box<dyn Signer>> {
        offered
            .contains(&SignatureScheme::ECDSA_NISTP384_SHA384)
            .then(|| Box::new(EcdsaP384Signer(Arc::clone(&self.0))) as Box<dyn Signer>)
    }

    fn public_key(&self) -> Option<SubjectPublicKeyInfoDer<'_>> {
        let point = self.0.verifying_key().to_sec1_point(false);
        Some(public_key_to_spki(&alg_id::ECDSA_P384, point.as_bytes()))
    }

    fn algorithm(&self) -> SignatureAlgorithm {
        SignatureAlgorithm::ECDSA
    }
}

struct EcdsaP384Signer(Arc<p384::ecdsa::SigningKey>);

impl fmt::Debug for EcdsaP384Signer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("EcdsaP384Signer")
            .field("scheme", &SignatureScheme::ECDSA_NISTP384_SHA384)
            .finish_non_exhaustive()
    }
}

impl Signer for EcdsaP384Signer {
    fn sign(&self, message: &[u8]) -> Result<Vec<u8>, RustlsError> {
        let mut rng = OsSecureRandom;
        let sig: p384::ecdsa::DerSignature = self
            .0
            .try_sign_with_rng(&mut rng, message)
            .map_err(|_| RustlsError::from(GetRandomFailed))?;
        Ok(sig.as_bytes().to_vec())
    }

    fn scheme(&self) -> SignatureScheme {
        SignatureScheme::ECDSA_NISTP384_SHA384
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mldsa_workspace_retains_capacity_zeroizes_on_return_and_handles_nested_borrow() {
        let big = ml_dsa_87::SIGNING_WORKSPACE_WORDS;
        let small = ml_dsa_44::SIGNING_WORKSPACE_WORDS;

        // 1. Grow thread-local buffer to ML-DSA-87 size and verify zeroization on normal exit.
        let (ptr_big, cap_big) = with_mldsa_signing_workspace(big, |ws| {
            ws.fill(0xA5A5_5A5A);
            (ws.as_ptr(), ws.len())
        });
        assert_eq!(cap_big, big);
        MLDSA_SIGN_WORKSPACE.with(|cell| {
            let buf = cell.borrow();
            assert!(buf.capacity() >= big);
            assert!(buf.iter().all(|&w| w == 0));
        });

        // 2. Subsequent smaller request reuses the exact same backing allocation and zeroizes on
        //    early error return.
        let early: Result<*const u32, &'static str> = with_mldsa_signing_workspace(small, |ws| {
            assert_eq!(ws.as_ptr(), ptr_big);
            ws.fill(0xDEAD_BEEF);
            Err("simulated early error")
        });
        assert!(early.is_err());
        MLDSA_SIGN_WORKSPACE.with(|cell| {
            let buf = cell.borrow();
            assert_eq!(buf.as_ptr(), ptr_big);
            assert!(buf.iter().all(|&w| w == 0));
        });

        // 3. Nested re-entrant borrow falls back cleanly to a separate zeroized allocation.
        let nested_distinct = with_mldsa_signing_workspace(small, |outer| {
            outer.fill(0x1111_2222);
            let outer_ptr = outer.as_ptr();
            with_mldsa_signing_workspace(small, |inner| {
                inner.fill(0x3333_4444);
                inner.as_ptr() != outer_ptr
            })
        });
        assert!(nested_distinct);
        MLDSA_SIGN_WORKSPACE.with(|cell| {
            let buf = cell.borrow();
            assert!(buf.iter().all(|&w| w == 0));
        });
    }
}
