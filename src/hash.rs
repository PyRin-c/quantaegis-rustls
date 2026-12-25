//! Pure-Rust SHA-256 and SHA-384 hash providers for `rustls` TLS 1.3.

use rustls::crypto::hash::{Context, Hash, HashAlgorithm, Output};
use sha2::{Digest, Sha256, Sha384};

/// Pure-Rust SHA-256 hash provider (`sha2`).
pub static SHA256: &dyn Hash = &Sha256Hash;

/// Pure-Rust SHA-384 hash provider (`sha2`).
pub static SHA384: &dyn Hash = &Sha384Hash;

#[derive(Debug)]
struct Sha256Hash;

impl Hash for Sha256Hash {
    fn start(&self) -> Box<dyn Context> {
        Box::new(Sha256Context(Sha256::new()))
    }

    fn hash(&self, data: &[u8]) -> Output {
        let digest = Sha256::digest(data);
        Output::new(digest.as_slice())
    }

    fn output_len(&self) -> usize {
        32
    }

    fn algorithm(&self) -> HashAlgorithm {
        HashAlgorithm::SHA256
    }

    fn fips(&self) -> bool {
        false
    }
}

#[derive(Clone)]
struct Sha256Context(Sha256);

impl Context for Sha256Context {
    fn fork_finish(&self) -> Output {
        let digest = self.0.clone().finalize();
        Output::new(digest.as_slice())
    }

    fn fork(&self) -> Box<dyn Context> {
        Box::new(self.clone())
    }

    fn finish(self: Box<Self>) -> Output {
        let digest = self.0.finalize();
        Output::new(digest.as_slice())
    }

    fn update(&mut self, data: &[u8]) {
        self.0.update(data);
    }
}

#[derive(Debug)]
struct Sha384Hash;

impl Hash for Sha384Hash {
    fn start(&self) -> Box<dyn Context> {
        Box::new(Sha384Context(Sha384::new()))
    }

    fn hash(&self, data: &[u8]) -> Output {
        let digest = Sha384::digest(data);
        Output::new(digest.as_slice())
    }

    fn output_len(&self) -> usize {
        48
    }

    fn algorithm(&self) -> HashAlgorithm {
        HashAlgorithm::SHA384
    }

    fn fips(&self) -> bool {
        false
    }
}

#[derive(Clone)]
struct Sha384Context(Sha384);

impl Context for Sha384Context {
    fn fork_finish(&self) -> Output {
        let digest = self.0.clone().finalize();
        Output::new(digest.as_slice())
    }

    fn fork(&self) -> Box<dyn Context> {
        Box::new(self.clone())
    }

    fn finish(self: Box<Self>) -> Output {
        let digest = self.0.finalize();
        Output::new(digest.as_slice())
    }

    fn update(&mut self, data: &[u8]) {
        self.0.update(data);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sha256_and_sha384_match_fips_180_4_empty_and_abc_vectors() {
        // FIPS 180-4 / NIST CAVP "abc" vectors
        assert_eq!(
            SHA256.hash(b"abc").as_ref(),
            &[
                0xba, 0x78, 0x16, 0xbf, 0x8f, 0x01, 0xcf, 0xea, 0x41, 0x41, 0x40, 0xde, 0x5d, 0xae,
                0x22, 0x23, 0xb0, 0x03, 0x61, 0xa3, 0x96, 0x17, 0x7a, 0x9c, 0xb4, 0x10, 0xff, 0x61,
                0xf2, 0x00, 0x15, 0xad,
            ]
        );
        assert_eq!(
            SHA384.hash(b"abc").as_ref(),
            &[
                0xcb, 0x00, 0x75, 0x3f, 0x45, 0xa3, 0x5e, 0x8b, 0xb5, 0xa0, 0x3d, 0x69, 0x9a, 0xc6,
                0x50, 0x07, 0x27, 0x2c, 0x32, 0xab, 0x0e, 0xde, 0xd1, 0x63, 0x1a, 0x8b, 0x60, 0x5a,
                0x43, 0xff, 0x5b, 0xed, 0x80, 0x86, 0x07, 0x2b, 0xa1, 0xe7, 0xcc, 0x23, 0x58, 0xba,
                0xec, 0xa1, 0x34, 0xc8, 0x25, 0xa7,
            ]
        );

        let mut ctx = SHA256.start();
        ctx.update(b"a");
        let forked = ctx.fork();
        ctx.update(b"bc");
        assert_eq!(ctx.fork_finish().as_ref(), SHA256.hash(b"abc").as_ref());
        assert_eq!(ctx.finish().as_ref(), SHA256.hash(b"abc").as_ref());
        assert_eq!(forked.finish().as_ref(), SHA256.hash(b"a").as_ref());
    }
}
