//! Authentication strategies for OSPF (RFC 2328 section D, RFC 5709 HMAC-SHA,
//! RFC 7166 v3 auth trailer).
//!
//! - [`NullAuth`] - no authentication (AuType 0).
//! - [`SimplePassword`] - cleartext 8-byte password (AuType 1, RFC 2328 section
//!   D.2).
//! - [`CryptoAuth`] - cryptographic auth with HMAC-SHA-1 / HMAC-SHA-256
//!   (AuType 2, RFC 2328 section D.3 + RFC 5709). The MAC is carried in an
//!   authentication trailer appended after the OSPF body.

pub mod crypto;
pub mod v3_auth;

pub use crypto::{CryptoAlgorithm, CryptoAuth};
pub use v3_auth::V3Auth;

use core::fmt;

/// OSPFv2 AuType (RFC 2328 section D.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u16)]
pub enum AuType {
    Null = 0,
    SimplePassword = 1,
    /// MD5 crypto (RFC 2328 section D.3).
    Md5 = 2,
}

impl AuType {
    pub fn from_u16(v: u16) -> Self {
        match v {
            1 => Self::SimplePassword,
            2 => Self::Md5,
            _ => Self::Null,
        }
    }
}

/// Auth trait - let the embedder verify/insert auth data per packet.
pub trait Auth: fmt::Debug + Send + Sync {
    /// Verify the auth fields of a received packet header.
    fn verify(&self, header: &[u8], body: &[u8]) -> bool;
    /// Produce the au_type field value.
    fn au_type(&self) -> AuType;
    /// Mutate outgoing header bytes with auth data (MD5 digest, password, etc.).
    fn sign(&self, header: &mut [u8], body: &[u8]);
}

#[derive(Debug, Default)]
pub struct NullAuth;

impl Auth for NullAuth {
    fn verify(&self, _header: &[u8], _body: &[u8]) -> bool {
        true
    }
    fn au_type(&self) -> AuType {
        AuType::Null
    }
    fn sign(&self, _header: &mut [u8], _body: &[u8]) {}
}

#[derive(Debug, Clone)]
pub struct SimplePassword {
    pub password: [u8; 8],
}

impl SimplePassword {
    /// Build a SimplePassword from a variable-length secret. RFC 2328
    /// section D.2 fixes the auth_data field at 8 bytes, so the secret is
    /// zero-padded when shorter and truncated when longer - the same
    /// convention FRR's `area XY authentication message-digest` and
    /// BIRD's `password` directive apply. Empty input produces an
    /// all-zero password (a weak but wire-valid configuration; the
    /// embedder is expected to validate policy on top).
    pub fn new(secret: &[u8]) -> Self {
        let mut password = [0u8; 8];
        let len = secret.len().min(8);
        password[..len].copy_from_slice(&secret[..len]);
        Self { password }
    }
}

impl Auth for SimplePassword {
    fn verify(&self, header: &[u8], _body: &[u8]) -> bool {
        // The 8-byte auth_data field is at offsets 16..24 of the header.
        if header.len() < 24 {
            return false;
        }
        // The password travels in cleartext (RFC 2328 section D.2 spells no
        // timing requirement), but it still compares in constant time
        // like every other auth secret: the local secret is no more
        // public for being sent in clear than a digest is.
        lr_core::util::ct::constant_time_eq(&header[16..24], &self.password)
    }
    fn au_type(&self) -> AuType {
        AuType::SimplePassword
    }
    fn sign(&self, header: &mut [u8], _body: &[u8]) {
        if header.len() < 24 {
            return;
        }
        header[16..24].copy_from_slice(&self.password);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn new_pads_short_secret_with_zeros() {
        let auth = SimplePassword::new(b"hello");
        assert_eq!(&auth.password, b"hello\0\0\0");
    }

    #[test]
    fn new_truncates_long_secret_to_eight_bytes() {
        let auth = SimplePassword::new(b"abcdefghijklmnop");
        assert_eq!(&auth.password, b"abcdefgh");
    }

    #[test]
    fn new_empty_secret_is_all_zeros() {
        let auth = SimplePassword::new(b"");
        assert_eq!(&auth.password, &[0u8; 8]);
    }

    #[test]
    fn new_eight_byte_secret_round_trips_unchanged() {
        let auth = SimplePassword::new(b"12345678");
        assert_eq!(&auth.password, b"12345678");
    }

    #[test]
    fn sign_writes_password_into_header_auth_data_field() {
        let auth = SimplePassword::new(b"secret12");
        let mut header = vec![0u8; 24];
        auth.sign(&mut header, &[]);
        assert_eq!(&header[16..24], b"secret12");
    }

    #[test]
    fn verify_accepts_signed_header_and_rejects_mismatch() {
        let auth = SimplePassword::new(b"secret12");
        let mut header = vec![0u8; 24];
        auth.sign(&mut header, &[]);
        assert!(auth.verify(&header, &[]));
        header[16] ^= 0xff;
        assert!(!auth.verify(&header, &[]));
    }

    #[test]
    fn verify_rejects_short_header() {
        let auth = SimplePassword::new(b"secret12");
        assert!(!auth.verify(&[0u8; 16], &[]));
    }

    #[test]
    fn au_type_is_simple_password() {
        assert_eq!(SimplePassword::new(b"x").au_type(), AuType::SimplePassword);
    }
}
