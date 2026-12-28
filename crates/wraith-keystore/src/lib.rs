//! Encrypted local storage for Wraith secrets.
//!
//! Uses Argon2id for password-based key derivation and
//! XChaCha20-Poly1305 for authenticated encryption.

use argon2::{Algorithm, Argon2, Params, Version};
use chacha20poly1305::{
    XChaCha20Poly1305, XNonce,
    aead::{Aead, KeyInit, Payload},
};
use serde::{Deserialize, Serialize};
use std::fmt;
use zeroize::Zeroizing;

const FORMAT_MAGIC: [u8; 8] = *b"WRAITHKS";
const FORMAT_VERSION: u16 = 1;

const SALT_LENGTH: usize = 16;
const NONCE_LENGTH: usize = 24;
const KEY_LENGTH: usize = 32;

const ARGON2_MEMORY_KIB: u32 = 19 * 1024;
const ARGON2_ITERATIONS: u32 = 2;
const ARGON2_LANES: u32 = 1;

const MAX_PLAINTEXT_SIZE: usize = 16 * 1024 * 1024;
const MAX_VAULT_SIZE: usize = MAX_PLAINTEXT_SIZE + 4096;
const MAX_PASSPHRASE_SIZE: usize = 1024;
const MAX_AAD_SIZE: usize = 64 * 1024;

const ASSOCIATED_DATA: &[u8] = b"WRAITH-KEYSTORE-V1";

/// Errors produced by keystore operations.
#[derive(Debug)]
pub enum KeystoreError {
    RandomnessUnavailable(getrandom::Error),
    KeyDerivationFailed,
    EncryptionFailed,
    DecryptionFailed,
    Serialization(postcard::Error),
    InvalidFormat,
    UnsupportedVersion(u16),
    EmptyPassphrase,
    PassphraseTooLong,
    InputTooLarge,
}

impl fmt::Display for KeystoreError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::RandomnessUnavailable(error) => {
                write!(f, "secure randomness unavailable: {error}")
            }
            Self::KeyDerivationFailed => {
                write!(f, "password-based key derivation failed")
            }
            Self::EncryptionFailed => write!(f, "encryption failed"),
            Self::DecryptionFailed => {
                write!(
                    f,
                    "decryption failed: incorrect password or corrupted vault"
                )
            }
            Self::Serialization(error) => {
                write!(f, "vault serialization failed: {error}")
            }
            Self::InvalidFormat => write!(f, "invalid keystore format"),
            Self::UnsupportedVersion(version) => {
                write!(f, "unsupported keystore version: {version}")
            }
            Self::EmptyPassphrase => write!(f, "passphrase cannot be empty"),
            Self::PassphraseTooLong => write!(f, "passphrase is too long"),
            Self::InputTooLarge => write!(f, "vault data exceeds the size limit"),
        }
    }
}

impl std::error::Error for KeystoreError {}

impl From<postcard::Error> for KeystoreError {
    fn from(error: postcard::Error) -> Self {
        Self::Serialization(error)
    }
}

/// Serialized encrypted vault envelope.
///
/// This structure contains no plaintext secret material.
#[derive(Debug, Serialize, Deserialize)]
struct VaultEnvelope {
    magic: [u8; 8],
    version: u16,
    salt: [u8; SALT_LENGTH],
    nonce: [u8; NONCE_LENGTH],
    ciphertext: Vec<u8>,
}

/// Password-protected storage operations.
pub struct Keystore;

impl Keystore {
    /// Encrypt secret data into a portable vault.
    pub fn encrypt(passphrase: &[u8], plaintext: &[u8]) -> Result<Vec<u8>, KeystoreError> {
        Self::encrypt_with_aad(passphrase, plaintext, ASSOCIATED_DATA)
    }

    /// Encrypt secret data while authenticating caller-provided metadata.
    pub fn encrypt_with_aad(
        passphrase: &[u8],
        plaintext: &[u8],
        associated_data: &[u8],
    ) -> Result<Vec<u8>, KeystoreError> {
        validate_passphrase(passphrase)?;

        if plaintext.len() > MAX_PLAINTEXT_SIZE || associated_data.len() > MAX_AAD_SIZE {
            return Err(KeystoreError::InputTooLarge);
        }

        let mut salt = [0u8; SALT_LENGTH];
        let mut nonce = [0u8; NONCE_LENGTH];

        getrandom::fill(&mut salt).map_err(KeystoreError::RandomnessUnavailable)?;

        getrandom::fill(&mut nonce).map_err(KeystoreError::RandomnessUnavailable)?;

        let key = derive_key(passphrase, &salt)?;

        let cipher = XChaCha20Poly1305::new_from_slice(&key[..])
            .map_err(|_| KeystoreError::EncryptionFailed)?;

        let xnonce = XNonce::try_from(&nonce[..]).map_err(|_| KeystoreError::EncryptionFailed)?;

        let ciphertext = cipher
            .encrypt(
                &xnonce,
                Payload {
                    msg: plaintext,
                    aad: associated_data,
                },
            )
            .map_err(|_| KeystoreError::EncryptionFailed)?;

        let envelope = VaultEnvelope {
            magic: FORMAT_MAGIC,
            version: FORMAT_VERSION,
            salt,
            nonce,
            ciphertext,
        };

        Ok(postcard::to_allocvec(&envelope)?)
    }

    /// Decrypt a vault using its passphrase.
    pub fn decrypt(passphrase: &[u8], vault: &[u8]) -> Result<Vec<u8>, KeystoreError> {
        Self::decrypt_with_aad(passphrase, vault, ASSOCIATED_DATA)
    }

    /// Decrypt a vault while verifying caller-provided metadata.
    pub fn decrypt_with_aad(
        passphrase: &[u8],
        vault: &[u8],
        associated_data: &[u8],
    ) -> Result<Vec<u8>, KeystoreError> {
        validate_passphrase(passphrase)?;

        if vault.len() > MAX_VAULT_SIZE || associated_data.len() > MAX_AAD_SIZE {
            return Err(KeystoreError::InputTooLarge);
        }

        let envelope: VaultEnvelope = postcard::from_bytes(vault)?;

        if envelope.magic != FORMAT_MAGIC {
            return Err(KeystoreError::InvalidFormat);
        }

        if envelope.version != FORMAT_VERSION {
            return Err(KeystoreError::UnsupportedVersion(envelope.version));
        }

        if envelope.ciphertext.len() < 16 || envelope.ciphertext.len() > MAX_PLAINTEXT_SIZE + 16 {
            return Err(KeystoreError::InvalidFormat);
        }

        let key = derive_key(passphrase, &envelope.salt)?;

        let cipher = XChaCha20Poly1305::new_from_slice(&key[..])
            .map_err(|_| KeystoreError::DecryptionFailed)?;

        let xnonce =
            XNonce::try_from(&envelope.nonce[..]).map_err(|_| KeystoreError::DecryptionFailed)?;

        cipher
            .decrypt(
                &xnonce,
                Payload {
                    msg: &envelope.ciphertext,
                    aad: associated_data,
                },
            )
            .map_err(|_| KeystoreError::DecryptionFailed)
    }
}

fn validate_passphrase(passphrase: &[u8]) -> Result<(), KeystoreError> {
    if passphrase.is_empty() {
        return Err(KeystoreError::EmptyPassphrase);
    }

    if passphrase.len() > MAX_PASSPHRASE_SIZE {
        return Err(KeystoreError::PassphraseTooLong);
    }

    Ok(())
}

fn derive_key(
    passphrase: &[u8],
    salt: &[u8; SALT_LENGTH],
) -> Result<Zeroizing<[u8; KEY_LENGTH]>, KeystoreError> {
    let params = Params::new(
        ARGON2_MEMORY_KIB,
        ARGON2_ITERATIONS,
        ARGON2_LANES,
        Some(KEY_LENGTH),
    )
    .map_err(|_| KeystoreError::KeyDerivationFailed)?;

    let argon2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);

    let mut key = Zeroizing::new([0u8; KEY_LENGTH]);

    argon2
        .hash_password_into(passphrase, salt, &mut key[..])
        .map_err(|_| KeystoreError::KeyDerivationFailed)?;

    Ok(key)
}

#[cfg(test)]
mod tests {
    use super::*;

    const PASSWORD: &[u8] = b"correct horse battery staple";

    #[test]
    fn encrypts_and_decrypts_data() {
        let secret = b"this is private Wraith data";

        let vault = Keystore::encrypt(PASSWORD, secret).unwrap();
        let decrypted = Keystore::decrypt(PASSWORD, &vault).unwrap();

        assert_eq!(decrypted, secret);
    }

    #[test]
    fn rejects_incorrect_password() {
        let vault = Keystore::encrypt(PASSWORD, b"secret").unwrap();

        let result = Keystore::decrypt(b"wrong password", &vault);

        assert!(matches!(result, Err(KeystoreError::DecryptionFailed)));
    }

    #[test]
    fn rejects_tampered_ciphertext() {
        let mut vault = Keystore::encrypt(PASSWORD, b"secret").unwrap();

        let last = vault.len() - 1;
        vault[last] ^= 1;

        assert!(matches!(
            Keystore::decrypt(PASSWORD, &vault),
            Err(KeystoreError::DecryptionFailed)
        ));
    }

    #[test]
    fn uses_unique_salts_and_nonces() {
        let first = Keystore::encrypt(PASSWORD, b"same secret").unwrap();
        let second = Keystore::encrypt(PASSWORD, b"same secret").unwrap();

        assert_ne!(first, second);
    }

    #[test]
    fn rejects_empty_password() {
        assert!(matches!(
            Keystore::encrypt(b"", b"secret"),
            Err(KeystoreError::EmptyPassphrase)
        ));
    }

    #[test]
    fn rejects_oversized_plaintext() {
        let oversized = vec![0u8; MAX_PLAINTEXT_SIZE + 1];

        assert!(matches!(
            Keystore::encrypt(PASSWORD, &oversized),
            Err(KeystoreError::InputTooLarge)
        ));
    }

    #[test]
    fn rejects_invalid_vault_data() {
        assert!(Keystore::decrypt(PASSWORD, b"not a vault").is_err());
    }

    #[test]
    fn encrypts_and_decrypts_with_custom_associated_data() {
        let secret = b"private identity key";
        let metadata = b"WRAITH-IDENTITY-METADATA-V2";

        let vault = Keystore::encrypt_with_aad(PASSWORD, secret, metadata).unwrap();

        let decrypted = Keystore::decrypt_with_aad(PASSWORD, &vault, metadata).unwrap();

        assert_eq!(decrypted, secret);
    }

    #[test]
    fn rejects_modified_associated_data() {
        let secret = b"private identity key";
        let metadata = b"identity-name=primary";

        let vault = Keystore::encrypt_with_aad(PASSWORD, secret, metadata).unwrap();

        let result = Keystore::decrypt_with_aad(PASSWORD, &vault, b"identity-name=modified");

        assert!(matches!(result, Err(KeystoreError::DecryptionFailed)));
    }

    #[test]
    fn rejects_oversized_associated_data() {
        let metadata = vec![0u8; MAX_AAD_SIZE + 1];

        assert!(matches!(
            Keystore::encrypt_with_aad(PASSWORD, b"secret", &metadata,),
            Err(KeystoreError::InputTooLarge)
        ));
    }
}
