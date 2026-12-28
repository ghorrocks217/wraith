//! Wraith identity management.
//!
//! This crate provides permanent and disposable identities,
//! public identity documents, and document validation.

use serde::{Deserialize, Serialize};
use std::fmt;

use wraith_crypto::{CryptoError, IdentityKeypair, PublicKey};

/// Current public identity document format version.
pub const IDENTITY_DOCUMENT_VERSION: u16 = 1;

/// The intended lifetime and purpose of an identity.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum IdentityType {
    /// A long-term identity intended for ongoing use.
    Permanent,

    /// An independent identity intended for temporary use.
    Disposable,
}

/// Public information that can be shared with other Wraith users.
///
/// This document contains no private key material.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct IdentityDocument {
    /// Identity document format version.
    pub version: u16,

    /// Identity lifetime classification.
    pub identity_type: IdentityType,

    /// Ed25519 public verification key.
    pub public_key: [u8; 32],

    /// Human-readable fingerprint of the public key.
    pub fingerprint: String,
}

/// A locally held Wraith identity.
///
/// The private signing key remains inside this structure.
pub struct Identity {
    identity_type: IdentityType,
    keypair: IdentityKeypair,
}

/// Errors produced by identity operations.
#[derive(Debug)]
pub enum IdentityError {
    Crypto(CryptoError),
    Serialization(postcard::Error),
    UnsupportedVersion(u16),
    InvalidPublicKey,
    FingerprintMismatch,
}

impl fmt::Display for IdentityError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Crypto(error) => write!(f, "cryptographic error: {error}"),
            Self::Serialization(error) => {
                write!(f, "identity serialization error: {error}")
            }
            Self::UnsupportedVersion(version) => {
                write!(f, "unsupported identity document version: {version}")
            }
            Self::InvalidPublicKey => {
                write!(f, "identity contains an invalid public key")
            }
            Self::FingerprintMismatch => {
                write!(f, "identity fingerprint does not match its public key")
            }
        }
    }
}

impl std::error::Error for IdentityError {}

impl From<CryptoError> for IdentityError {
    fn from(error: CryptoError) -> Self {
        Self::Crypto(error)
    }
}

impl From<postcard::Error> for IdentityError {
    fn from(error: postcard::Error) -> Self {
        Self::Serialization(error)
    }
}

impl Identity {
    /// Generate a new independent identity.
    pub fn generate(identity_type: IdentityType) -> Result<Self, IdentityError> {
        let keypair = IdentityKeypair::generate()?;

        Ok(Self {
            identity_type,
            keypair,
        })
    }

    /// Restore an identity from its private signing key.
    pub fn restore(identity_type: IdentityType, secret_key: [u8; 32]) -> Self {
        Self {
            identity_type,
            keypair: IdentityKeypair::from_secret_key(secret_key),
        }
    }

    /// Export private signing key bytes for encrypted persistence.
    ///
    /// The caller is responsible for protecting and zeroizing the returned bytes.
    pub fn export_secret_key(&self) -> [u8; 32] {
        self.keypair.export_secret_key()
    }

    /// Return the identity type.
    pub fn identity_type(&self) -> IdentityType {
        self.identity_type
    }

    /// Return the public verification key.
    pub fn public_key(&self) -> PublicKey {
        self.keypair.public_key()
    }

    /// Return the identity fingerprint.
    pub fn fingerprint(&self) -> String {
        self.public_key().fingerprint()
    }

    /// Sign a message using this identity.
    pub fn sign(&self, message: &[u8]) -> [u8; 64] {
        self.keypair.sign(message)
    }

    /// Create a shareable public identity document.
    pub fn public_document(&self) -> IdentityDocument {
        let public_key = self.public_key();

        IdentityDocument {
            version: IDENTITY_DOCUMENT_VERSION,
            identity_type: self.identity_type,
            public_key: public_key.to_bytes(),
            fingerprint: public_key.fingerprint(),
        }
    }
}

impl IdentityDocument {
    /// Validate the document's version, public key, and fingerprint.
    pub fn validate(&self) -> Result<PublicKey, IdentityError> {
        if self.version != IDENTITY_DOCUMENT_VERSION {
            return Err(IdentityError::UnsupportedVersion(self.version));
        }

        let public_key =
            PublicKey::from_bytes(self.public_key).map_err(|_| IdentityError::InvalidPublicKey)?;

        if public_key.fingerprint() != self.fingerprint {
            return Err(IdentityError::FingerprintMismatch);
        }

        Ok(public_key)
    }

    /// Serialize the document into a compact binary representation.
    pub fn to_bytes(&self) -> Result<Vec<u8>, IdentityError> {
        self.validate()?;
        Ok(postcard::to_allocvec(self)?)
    }

    /// Deserialize and validate a public identity document.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, IdentityError> {
        let document: Self = postcard::from_bytes(bytes)?;
        document.validate()?;
        Ok(document)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn generates_permanent_identity() {
        let identity = Identity::generate(IdentityType::Permanent).unwrap();

        assert_eq!(identity.identity_type(), IdentityType::Permanent);
    }

    #[test]
    fn generates_disposable_identity() {
        let identity = Identity::generate(IdentityType::Disposable).unwrap();

        assert_eq!(identity.identity_type(), IdentityType::Disposable);
    }

    #[test]
    fn identities_have_independent_keys() {
        let permanent = Identity::generate(IdentityType::Permanent).unwrap();
        let disposable = Identity::generate(IdentityType::Disposable).unwrap();

        assert_ne!(permanent.public_key(), disposable.public_key());
    }

    #[test]
    fn creates_valid_public_document() {
        let identity = Identity::generate(IdentityType::Permanent).unwrap();
        let document = identity.public_document();

        assert!(document.validate().is_ok());
        assert_eq!(document.identity_type, IdentityType::Permanent);
    }

    #[test]
    fn public_document_round_trips() {
        let identity = Identity::generate(IdentityType::Permanent).unwrap();
        let original = identity.public_document();

        let encoded = original.to_bytes().unwrap();
        let decoded = IdentityDocument::from_bytes(&encoded).unwrap();

        assert_eq!(original, decoded);
    }

    #[test]
    fn rejects_modified_fingerprint() {
        let identity = Identity::generate(IdentityType::Permanent).unwrap();
        let mut document = identity.public_document();

        document.fingerprint = "invalid-fingerprint".to_owned();

        assert!(matches!(
            document.validate(),
            Err(IdentityError::FingerprintMismatch)
        ));
    }

    #[test]
    fn rejects_unsupported_version() {
        let identity = Identity::generate(IdentityType::Permanent).unwrap();
        let mut document = identity.public_document();

        document.version = 999;

        assert!(matches!(
            document.validate(),
            Err(IdentityError::UnsupportedVersion(999))
        ));
    }

    #[test]
    fn identity_signatures_can_be_verified() {
        let identity = Identity::generate(IdentityType::Permanent).unwrap();
        let document = identity.public_document();
        let public_key = document.validate().unwrap();

        let message = b"Wraith identity test";
        let signature = identity.sign(message);

        assert!(public_key.verify(message, &signature));
    }

    #[test]
    fn rejects_corrupted_serialized_document() {
        assert!(IdentityDocument::from_bytes(&[0xFF, 0xFF, 0xFF]).is_err());
    }
}
