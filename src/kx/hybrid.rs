//! RFC 10024 PQ/T hybrid TLS 1.3 key exchange composition.
//!
//! Combines a post-quantum KEM group and a classical ECDHE group via strict byte concatenation
//! as specified by RFC 10024 (no extra KDF/combiner step; TLS 1.3 HKDF consumes the concatenated
//! shared secret directly).

use rustls::crypto::{ActiveKeyExchange, CompletedKeyExchange, SharedSecret, SupportedKxGroup};
use rustls::ffdhe_groups::FfdheGroup;
use rustls::{Error as RustlsError, NamedGroup, ProtocolVersion};

use crate::kx::INVALID_KEY_SHARE;

/// RFC 10024 hybrid key exchange group combining a post-quantum KEM and a classical group.
#[derive(Debug)]
pub(crate) struct Hybrid {
    pub(crate) classical: &'static dyn SupportedKxGroup,
    pub(crate) post_quantum: &'static dyn SupportedKxGroup,
    pub(crate) name: NamedGroup,
    pub(crate) layout: Layout,
}

impl SupportedKxGroup for Hybrid {
    fn start(&self) -> Result<Box<dyn ActiveKeyExchange>, RustlsError> {
        let classical = self.classical.start()?;
        let post_quantum = self.post_quantum.start()?;

        let combined_pub_key = self
            .layout
            .concat(post_quantum.pub_key(), classical.pub_key());

        Ok(Box::new(ActiveHybrid {
            classical,
            post_quantum,
            name: self.name,
            layout: self.layout,
            combined_pub_key,
        }))
    }

    fn start_and_complete(&self, client_share: &[u8]) -> Result<CompletedKeyExchange, RustlsError> {
        let (post_quantum_share, classical_share) = self
            .layout
            .split_received_client_share(client_share)
            .ok_or(INVALID_KEY_SHARE)?;

        // Validate and encapsulate PQ share first so malformed FIPS 203 encapsulation keys are
        // rejected before consuming CSPRNG + classical Curve25519 work.
        let pq = self.post_quantum.start_and_complete(post_quantum_share)?;
        let cl = self.classical.start_and_complete(classical_share)?;

        let combined_pub_key = self.layout.concat(&pq.pub_key, &cl.pub_key);
        let secret = self
            .layout
            .concat_exact(pq.secret.secret_bytes(), cl.secret.secret_bytes());

        Ok(CompletedKeyExchange {
            group: self.name,
            pub_key: combined_pub_key,
            secret: SharedSecret::from(secret),
        })
    }

    fn ffdhe_group(&self) -> Option<FfdheGroup<'static>> {
        None
    }

    fn name(&self) -> NamedGroup {
        self.name
    }

    fn fips(&self) -> bool {
        false
    }

    fn usable_for_version(&self, version: ProtocolVersion) -> bool {
        version == ProtocolVersion::TLSv1_3
    }
}

struct ActiveHybrid {
    classical: Box<dyn ActiveKeyExchange>,
    post_quantum: Box<dyn ActiveKeyExchange>,
    name: NamedGroup,
    layout: Layout,
    combined_pub_key: Vec<u8>,
}

impl ActiveKeyExchange for ActiveHybrid {
    fn complete(self: Box<Self>, peer_pub_key: &[u8]) -> Result<SharedSecret, RustlsError> {
        let (post_quantum_share, classical_share) = self
            .layout
            .split_received_server_share(peer_pub_key)
            .ok_or(INVALID_KEY_SHARE)?;

        let cl = self.classical.complete(classical_share)?;
        let pq = self.post_quantum.complete(post_quantum_share)?;

        let secret = self
            .layout
            .concat_exact(pq.secret_bytes(), cl.secret_bytes());

        Ok(SharedSecret::from(secret))
    }

    /// Exposes the classical component key share for `rustls` `ClientHello` key-share reuse when
    /// the policy explicitly permits the classical group alongside the hybrid group.
    fn hybrid_component(&self) -> Option<(NamedGroup, &[u8])> {
        Some((self.classical.group(), self.classical.pub_key()))
    }

    fn complete_hybrid_component(
        self: Box<Self>,
        peer_pub_key: &[u8],
    ) -> Result<SharedSecret, RustlsError> {
        self.classical.complete(peer_pub_key)
    }

    fn pub_key(&self) -> &[u8] {
        &self.combined_pub_key
    }

    fn ffdhe_group(&self) -> Option<FfdheGroup<'static>> {
        None
    }

    fn group(&self) -> NamedGroup {
        self.name
    }
}

/// Wire ordering and component lengths for an RFC 10024 hybrid group.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Layout {
    pub(crate) classical_share_len: usize,
    pub(crate) post_quantum_client_share_len: usize,
    pub(crate) post_quantum_server_share_len: usize,
    /// `true` for `X25519MLKEM768` (`PQ || Classical`); `false` for `secp256r1MLKEM768` and
    /// `secp384r1MLKEM1024` (`Classical || PQ`).
    pub(crate) post_quantum_first: bool,
}

impl Layout {
    fn split_received_client_share<'a>(&self, share: &'a [u8]) -> Option<(&'a [u8], &'a [u8])> {
        self.split(share, self.post_quantum_client_share_len)
    }

    fn split_received_server_share<'a>(&self, share: &'a [u8]) -> Option<(&'a [u8], &'a [u8])> {
        self.split(share, self.post_quantum_server_share_len)
    }

    fn split<'a>(
        &self,
        share: &'a [u8],
        post_quantum_share_len: usize,
    ) -> Option<(&'a [u8], &'a [u8])> {
        if share.len() != self.classical_share_len + post_quantum_share_len {
            return None;
        }

        Some(if self.post_quantum_first {
            let (pq, classical) = share.split_at(post_quantum_share_len);
            (pq, classical)
        } else {
            let (classical, pq) = share.split_at(self.classical_share_len);
            (pq, classical)
        })
    }

    fn concat(&self, post_quantum: &[u8], classical: &[u8]) -> Vec<u8> {
        self.concat_exact(post_quantum, classical)
    }

    /// Concatenates into a single exact-capacity `Vec<u8>` so secret bytes never trigger
    /// reallocation and leave an unwiped copy behind.
    fn concat_exact(&self, post_quantum: &[u8], classical: &[u8]) -> Vec<u8> {
        let mut out = Vec::with_capacity(post_quantum.len() + classical.len());
        if self.post_quantum_first {
            out.extend_from_slice(post_quantum);
            out.extend_from_slice(classical);
        } else {
            out.extend_from_slice(classical);
            out.extend_from_slice(post_quantum);
        }
        out
    }
}
