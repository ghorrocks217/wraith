//! Cryptographic primitives used by Wraith.
//!
//! This crate provides Ed25519 signing keys, signature verification,
//! and identity fingerprints.

use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use sha2::{Digest, Sha256};
use std::fmt;

const SECRET_KEY_LENGTH: usize = 32;
const PUBLIC_KEY_LENGTH: usize = 32;
const SIGNATURE_LENGTH: usize = 64;

/// Errors produced by Wraith cryptographic operations.
#[derive(Debug)]
pub enum CryptoError {
    RandomnessUnavailable(getrandom::Error),
    InvalidPublicKey,
}

impl fmt::Display for CryptoError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::RandomnessUnavailable(error) => {
                write!(f, "secure randomness unavailable: {error}")
            }
            Self::InvalidPublicKey => {
                write!(f, "invalid Ed25519 public key")
            }
        }
    }
}

impl std::error::Error for CryptoError {}

/// An Ed25519 public verification key.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct PublicKey {
    bytes: [u8; PUBLIC_KEY_LENGTH],
}

impl PublicKey {
    /// Construct a public key from its raw bytes.
    pub fn from_bytes(bytes: [u8; PUBLIC_KEY_LENGTH]) -> Result<Self, CryptoError> {
        VerifyingKey::from_bytes(&bytes).map_err(|_| CryptoError::InvalidPublicKey)?;

        Ok(Self { bytes })
    }

    /// Return the raw public key bytes.
    pub fn to_bytes(self) -> [u8; PUBLIC_KEY_LENGTH] {
        self.bytes
    }

    /// Verify a signature against a message.
    pub fn verify(&self, message: &[u8], signature: &[u8; SIGNATURE_LENGTH]) -> bool {
        let Ok(key) = VerifyingKey::from_bytes(&self.bytes) else {
            return false;
        };

        let signature = Signature::from_bytes(signature);

        key.verify(message, &signature).is_ok()
    }

    /// Generate a stable fingerprint for this public key.
    pub fn fingerprint(&self) -> String {
        let mut hasher = Sha256::new();

        hasher.update(b"WRAITH-IDENTITY-KEY-V1\0");
        hasher.update(self.bytes);

        let digest = hasher.finalize();

        digest[..20]
            .chunks(4)
            .map(|chunk| {
                chunk
                    .iter()
                    .map(|byte| format!("{byte:02x}"))
                    .collect::<String>()
            })
            .collect::<Vec<_>>()
            .join(":")
    }
}

impl fmt::Debug for PublicKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_tuple("PublicKey")
            .field(&self.fingerprint())
            .finish()
    }
}

/// An Ed25519 signing keypair.
///
/// The private key is never included in Debug output.
pub struct IdentityKeypair {
    signing_key: SigningKey,
}

impl IdentityKeypair {
    /// Generate a new keypair using the operating system RNG.
    pub fn generate() -> Result<Self, CryptoError> {
        let mut secret = [0u8; SECRET_KEY_LENGTH];

        getrandom::fill(&mut secret).map_err(CryptoError::RandomnessUnavailable)?;

        let signing_key = SigningKey::from_bytes(&secret);

        zeroize::Zeroize::zeroize(&mut secret);

        Ok(Self { signing_key })
    }

    /// Restore a keypair from an existing 32-byte secret key.
    pub fn from_secret_key(mut secret: [u8; 32]) -> Self {
        let signing_key = SigningKey::from_bytes(&secret);
        zeroize::Zeroize::zeroize(&mut secret);

        Self { signing_key }
    }

    /// Return the public verification key.
    pub fn public_key(&self) -> PublicKey {
        PublicKey {
            bytes: self.signing_key.verifying_key().to_bytes(),
        }
    }

    /// Sign a message.
    pub fn sign(&self, message: &[u8]) -> [u8; SIGNATURE_LENGTH] {
        self.signing_key.sign(message).to_bytes()
    }

    /// Export the private key bytes.
    ///
    /// WARNING: These bytes are highly sensitive.
    /// Never log them or transmit them.
    /// They must only be stored inside the encrypted keystore.
    pub fn export_secret_key(&self) -> [u8; SECRET_KEY_LENGTH] {
        self.signing_key.to_bytes()
    }
}

impl fmt::Debug for IdentityKeypair {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("IdentityKeypair")
            .field("public_key", &self.public_key())
            .field("private_key", &"[REDACTED]")
            .finish()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn generates_unique_keypairs() {
        let first = IdentityKeypair::generate().unwrap();
        let second = IdentityKeypair::generate().unwrap();

        assert_ne!(first.public_key(), second.public_key());
    }

    #[test]
    fn signs_and_verifies_messages() {
        let identity = IdentityKeypair::generate().unwrap();
        let public_key = identity.public_key();

        let message = b"Wraith identity verification test";
        let signature = identity.sign(message);

        assert!(public_key.verify(message, &signature));
    }

    #[test]
    fn rejects_modified_messages() {
        let identity = IdentityKeypair::generate().unwrap();
        let public_key = identity.public_key();

        let signature = identity.sign(b"original message");

        assert!(!public_key.verify(b"modified message", &signature));
    }

    #[test]
    fn rejects_modified_signatures() {
        let identity = IdentityKeypair::generate().unwrap();
        let public_key = identity.public_key();

        let mut signature = identity.sign(b"test message");
        signature[0] ^= 1;

        assert!(!public_key.verify(b"test message", &signature));
    }

    #[test]
    fn fingerprints_are_stable() {
        let identity = IdentityKeypair::generate().unwrap();
        let public_key = identity.public_key();

        assert_eq!(public_key.fingerprint(), public_key.fingerprint());
    }

    #[test]
    fn public_key_survives_serialization() {
        let identity = IdentityKeypair::generate().unwrap();
        let original = identity.public_key();

        let restored = PublicKey::from_bytes(original.to_bytes()).unwrap();

        assert_eq!(original, restored);
    }

    #[test]
    fn debug_does_not_expose_private_key() {
        let identity = IdentityKeypair::generate().unwrap();
        let output = format!("{identity:?}");

        assert!(output.contains("[REDACTED]"));
    }
}
