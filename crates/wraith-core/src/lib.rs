//! Wraith application core.
//!
//! Coordinates identity management and authenticated encrypted persistence.

use serde::{Deserialize, Serialize};
use std::{
    fmt,
    fs::{self, File, OpenOptions},
    io::{Read, Write},
    path::{Path, PathBuf},
    sync::atomic::{AtomicU64, Ordering},
};
use zeroize::{Zeroize, Zeroizing};

use wraith_identity::{Identity, IdentityDocument, IdentityError, IdentityType};
use wraith_keystore::{Keystore, KeystoreError};

const MAX_RECORD_SIZE: u64 = 17 * 1024 * 1024;
const STORAGE_VERSION: u16 = 2;
const IDENTITY_AAD_DOMAIN: &[u8] = b"WRAITH-IDENTITY-RECORD-V2\0";

static TEMP_COUNTER: AtomicU64 = AtomicU64::new(0);

/// Current authenticated identity record.
///
/// The metadata fields are authenticated as associated data for the vault.
#[derive(Serialize, Deserialize)]
struct IdentityRecord {
    document: IdentityDocument,
    display_name: String,
    created_at: u64,
    vault: Vec<u8>,
    storage_version: u16,
}

/// Original version 1 record format.
///
/// Its metadata was not authenticated by the original storage implementation.
#[derive(Serialize, Deserialize)]
struct LegacyIdentityRecord {
    document: IdentityDocument,
    display_name: String,
    created_at: u64,
    vault: Vec<u8>,
}

enum StoredRecord {
    Current(IdentityRecord),
    Legacy(LegacyIdentityRecord),
}

/// Public metadata for a locally stored identity.
///
/// Metadata returned by listing operations is an unverified preview.
/// It becomes authenticated only after successfully unlocking the identity.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IdentityMetadata {
    pub document: IdentityDocument,
    pub display_name: String,
    pub created_at: u64,
}

#[derive(Serialize, Deserialize)]
struct SecretPayload {
    secret_key: [u8; 32],
}

/// Errors produced by Wraith Core.
#[derive(Debug)]
pub enum CoreError {
    Io(std::io::Error),
    Identity(IdentityError),
    Keystore(KeystoreError),
    Serialization(postcard::Error),
    InvalidFingerprint,
    CorruptRecord,
    IdentityMismatch,
    InvalidDisplayName,
    UnsupportedStorageVersion(u16),
}

impl fmt::Display for CoreError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(error) => write!(f, "filesystem error: {error}"),
            Self::Identity(error) => write!(f, "identity error: {error}"),
            Self::Keystore(error) => write!(f, "keystore error: {error}"),
            Self::Serialization(error) => write!(f, "serialization error: {error}"),
            Self::InvalidDisplayName => write!(f, "invalid identity display name"),
            Self::InvalidFingerprint => write!(f, "invalid identity fingerprint"),
            Self::CorruptRecord => write!(f, "identity record is corrupted"),
            Self::IdentityMismatch => {
                write!(f, "restored identity does not match its public document")
            }
            Self::UnsupportedStorageVersion(version) => {
                write!(f, "unsupported identity storage version: {version}")
            }
        }
    }
}

impl std::error::Error for CoreError {}

impl From<std::io::Error> for CoreError {
    fn from(error: std::io::Error) -> Self {
        Self::Io(error)
    }
}

impl From<IdentityError> for CoreError {
    fn from(error: IdentityError) -> Self {
        Self::Identity(error)
    }
}

impl From<KeystoreError> for CoreError {
    fn from(error: KeystoreError) -> Self {
        Self::Keystore(error)
    }
}

impl From<postcard::Error> for CoreError {
    fn from(error: postcard::Error) -> Self {
        Self::Serialization(error)
    }
}

/// Manages Wraith identities and their encrypted local storage.
pub struct IdentityManager {
    directory: PathBuf,
}

impl IdentityManager {
    /// Open or create an identity storage directory.
    pub fn new(directory: impl AsRef<Path>) -> Result<Self, CoreError> {
        let directory = directory.as_ref().to_path_buf();

        fs::create_dir_all(&directory)?;

        let metadata = fs::symlink_metadata(&directory)?;

        if !metadata.file_type().is_dir() {
            return Err(CoreError::CorruptRecord);
        }

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&directory, fs::Permissions::from_mode(0o700))?;
        }

        Ok(Self { directory })
    }

    /// Generate and save a new identity.
    pub fn create_identity(
        &self,
        identity_type: IdentityType,
        passphrase: &[u8],
    ) -> Result<IdentityDocument, CoreError> {
        let identity = Identity::generate(identity_type)?;
        self.save_identity(&identity, passphrase)
    }

    /// Generate and save a disposable identity.
    pub fn create_disposable_identity(
        &self,
        passphrase: &[u8],
    ) -> Result<IdentityDocument, CoreError> {
        self.create_identity(IdentityType::Disposable, passphrase)
    }

    /// Encrypt and save an existing identity.
    pub fn save_identity(
        &self,
        identity: &Identity,
        passphrase: &[u8],
    ) -> Result<IdentityDocument, CoreError> {
        let document = identity.public_document();
        document.validate()?;

        let record = create_current_record(
            document.clone(),
            default_display_name(document.identity_type).to_string(),
            current_timestamp()?,
            identity.export_secret_key(),
            passphrase,
        )?;

        self.write_identity_record(&record)?;

        Ok(document)
    }

    /// Load and decrypt an identity using its fingerprint.
    ///
    /// Legacy version 1 records are migrated after successful decryption.
    pub fn load_identity(
        &self,
        fingerprint: &str,
        passphrase: &[u8],
    ) -> Result<Identity, CoreError> {
        let path = self.identity_path(fingerprint)?;
        let encoded = read_record(&path)?;

        let stored = decode_record(&encoded)?;

        let (document, display_name, created_at, plaintext, needs_migration) = match stored {
            StoredRecord::Current(record) => {
                if record.storage_version != STORAGE_VERSION {
                    return Err(CoreError::UnsupportedStorageVersion(record.storage_version));
                }

                validate_record_document(&record.document, fingerprint)?;

                let aad = identity_associated_data(
                    &record.document,
                    &record.display_name,
                    record.created_at,
                    record.storage_version,
                )?;

                let plaintext =
                    Zeroizing::new(Keystore::decrypt_with_aad(passphrase, &record.vault, &aad)?);

                (
                    record.document,
                    record.display_name,
                    record.created_at,
                    plaintext,
                    false,
                )
            }
            StoredRecord::Legacy(record) => {
                validate_record_document(&record.document, fingerprint)?;

                // Version 1 used fixed associated data. Its metadata was
                // not authenticated, so migration binds the metadata
                // currently present in the legacy record.
                let plaintext = Zeroizing::new(Keystore::decrypt(passphrase, &record.vault)?);

                (
                    record.document,
                    record.display_name,
                    record.created_at,
                    plaintext,
                    true,
                )
            }
        };

        let mut payload: SecretPayload = postcard::from_bytes(&plaintext)?;
        let secret_key = std::mem::take(&mut payload.secret_key);
        payload.secret_key.zeroize();

        let identity = Identity::restore(document.identity_type, secret_key);

        if identity.public_document() != document {
            return Err(CoreError::IdentityMismatch);
        }

        if needs_migration {
            let migrated = create_current_record(
                document,
                display_name,
                created_at,
                identity.export_secret_key(),
                passphrase,
            )?;

            self.write_identity_record(&migrated)?;
        }

        Ok(identity)
    }

    /// List public identity documents stored locally.
    ///
    /// This operation does not authenticate metadata.
    pub fn list_identities(&self) -> Result<Vec<IdentityDocument>, CoreError> {
        let mut identities = Vec::new();

        for entry in fs::read_dir(&self.directory)? {
            let path = entry?.path();

            if path
                .extension()
                .is_none_or(|extension| extension != "wraith")
            {
                continue;
            }

            let encoded = read_record(&path)?;
            let stored = decode_record(&encoded)?;
            let document = stored_document(&stored);

            document.validate()?;

            if path != self.identity_path(&document.fingerprint)? {
                return Err(CoreError::CorruptRecord);
            }

            identities.push(document.clone());
        }

        identities.sort_by(|a, b| a.fingerprint.cmp(&b.fingerprint));

        Ok(identities)
    }

    /// List public metadata without decrypting private keys.
    ///
    /// Returned names and timestamps are unverified until the corresponding
    /// identity has been successfully unlocked.
    pub fn list_identity_metadata(&self) -> Result<Vec<IdentityMetadata>, CoreError> {
        let mut identities = Vec::new();

        for entry in fs::read_dir(&self.directory)? {
            let path = entry?.path();

            if path
                .extension()
                .is_none_or(|extension| extension != "wraith")
            {
                continue;
            }

            let encoded = read_record(&path)?;
            let stored = decode_record(&encoded)?;

            let (document, display_name, created_at) = match stored {
                StoredRecord::Current(record) => {
                    (record.document, record.display_name, record.created_at)
                }
                StoredRecord::Legacy(record) => {
                    (record.document, record.display_name, record.created_at)
                }
            };

            document.validate()?;

            validate_display_name(&display_name)?;

            if path != self.identity_path(&document.fingerprint)? {
                return Err(CoreError::CorruptRecord);
            }

            identities.push(IdentityMetadata {
                document,
                display_name,
                created_at,
            });
        }

        identities.sort_by(|a, b| a.display_name.cmp(&b.display_name));

        Ok(identities)
    }

    /// Rename an identity without changing its cryptographic keys.
    ///
    /// The existing vault must be unlocked and re-encrypted because the
    /// display name is authenticated as associated data.
    pub fn rename_identity(
        &self,
        fingerprint: &str,
        new_name: &str,
        passphrase: &[u8],
    ) -> Result<(), CoreError> {
        let name = new_name.trim();

        validate_display_name(name)?;

        let identity = self.load_identity(fingerprint, passphrase)?;
        let path = self.identity_path(fingerprint)?;
        let encoded = read_record(&path)?;
        let stored = decode_record(&encoded)?;

        let (document, created_at) = match stored {
            StoredRecord::Current(record) => (record.document, record.created_at),
            StoredRecord::Legacy(record) => (record.document, record.created_at),
        };

        let updated = create_current_record(
            document,
            name.to_string(),
            created_at,
            identity.export_secret_key(),
            passphrase,
        )?;

        self.write_identity_record(&updated)
    }

    /// Set the default identity.
    pub fn set_default_identity(&self, fingerprint: &str) -> Result<(), CoreError> {
        let path = self.identity_path(fingerprint)?;
        let encoded = read_record(&path)?;
        let stored = decode_record(&encoded)?;
        let document = stored_document(&stored);

        validate_record_document(document, fingerprint)?;

        write_atomic(
            &self.directory.join("default-identity"),
            fingerprint.as_bytes(),
        )?;

        Ok(())
    }

    /// Return the default identity fingerprint, if one is configured.
    pub fn default_identity(&self) -> Result<Option<String>, CoreError> {
        let path = self.directory.join("default-identity");

        let encoded = match read_record(&path) {
            Ok(value) => value,
            Err(CoreError::Io(error)) if error.kind() == std::io::ErrorKind::NotFound => {
                return Ok(None);
            }
            Err(error) => return Err(error),
        };

        if encoded.len() > 64 {
            return Err(CoreError::CorruptRecord);
        }

        let fingerprint = std::str::from_utf8(&encoded)
            .map_err(|_| CoreError::CorruptRecord)?
            .trim();
        let identity_path = self.identity_path(fingerprint)?;
        let encoded = read_record(&identity_path)?;
        let stored = decode_record(&encoded)?;
        let document = stored_document(&stored);

        validate_record_document(document, fingerprint)?;

        Ok(Some(fingerprint.to_string()))
    }

    /// Remove disposable identities older than the specified age.
    ///
    /// The supplied passphrase must unlock each candidate. Records using the
    /// legacy format are migrated but are not deleted during that same run,
    /// because their historical metadata was not authenticated.
    ///
    /// Returns the number of identities removed.
    pub fn cleanup_disposable_identities(
        &self,
        older_than_seconds: u64,
        passphrase: &[u8],
    ) -> Result<usize, CoreError> {
        let now = current_timestamp()?;
        let identities = self.list_identity_metadata()?;
        let mut removed = 0;

        for metadata in identities {
            if metadata.document.identity_type != IdentityType::Disposable {
                continue;
            }

            let age = now.saturating_sub(metadata.created_at);

            if age < older_than_seconds {
                continue;
            }

            let path = self.identity_path(&metadata.document.fingerprint)?;
            let encoded = read_record(&path)?;
            let stored = decode_record(&encoded)?;

            // Do not make deletion decisions using legacy metadata.
            if !matches!(stored, StoredRecord::Current(_)) {
                continue;
            }

            // This authenticates the document and metadata before deletion.
            self.load_identity(&metadata.document.fingerprint, passphrase)?;

            self.delete_identity(&metadata.document.fingerprint)?;
            removed += 1;
        }

        Ok(removed)
    }

    /// Delete an identity record from local storage.
    ///
    /// This does not guarantee secure erasure from SSDs, backups, or
    /// filesystem snapshots.
    pub fn delete_identity(&self, fingerprint: &str) -> Result<(), CoreError> {
        let path = self.identity_path(fingerprint)?;

        let is_default = self.default_identity()?.as_deref() == Some(fingerprint);

        fs::remove_file(&path)?;

        if is_default {
            let default_path = self.directory.join("default-identity");

            match fs::remove_file(default_path) {
                Ok(()) => {}
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
                Err(error) => return Err(CoreError::Io(error)),
            }
        }

        Ok(())
    }

    fn write_identity_record(&self, record: &IdentityRecord) -> Result<(), CoreError> {
        let encoded = postcard::to_allocvec(record)?;
        let path = self.identity_path(&record.document.fingerprint)?;
        write_atomic(&path, &encoded)
    }

    fn identity_path(&self, fingerprint: &str) -> Result<PathBuf, CoreError> {
        let compact: String = fingerprint
            .chars()
            .filter(|character| *character != ':')
            .collect();

        if compact.len() != 40 || !compact.bytes().all(|byte| byte.is_ascii_hexdigit()) {
            return Err(CoreError::InvalidFingerprint);
        }

        Ok(self.directory.join(format!("{compact}.wraith")))
    }
}

fn create_current_record(
    document: IdentityDocument,
    display_name: String,
    created_at: u64,
    secret_key: [u8; 32],
    passphrase: &[u8],
) -> Result<IdentityRecord, CoreError> {
    validate_display_name(&display_name)?;

    let secret_key = Zeroizing::new(secret_key);

    let mut payload = SecretPayload {
        secret_key: *secret_key,
    };

    let plaintext = Zeroizing::new(postcard::to_allocvec(&payload)?);
    payload.secret_key.zeroize();

    let aad = identity_associated_data(&document, &display_name, created_at, STORAGE_VERSION)?;

    let vault = Keystore::encrypt_with_aad(passphrase, &plaintext, &aad)?;

    Ok(IdentityRecord {
        document,
        display_name,
        created_at,
        vault,
        storage_version: STORAGE_VERSION,
    })
}

fn identity_associated_data(
    document: &IdentityDocument,
    display_name: &str,
    created_at: u64,
    storage_version: u16,
) -> Result<Vec<u8>, CoreError> {
    let fields = postcard::to_allocvec(&(storage_version, document, display_name, created_at))?;

    let mut aad = Vec::with_capacity(IDENTITY_AAD_DOMAIN.len() + fields.len());
    aad.extend_from_slice(IDENTITY_AAD_DOMAIN);
    aad.extend_from_slice(&fields);

    Ok(aad)
}

fn validate_display_name(name: &str) -> Result<(), CoreError> {
    if name.is_empty() || name.len() > 64 || name.chars().any(char::is_control) {
        return Err(CoreError::InvalidDisplayName);
    }

    Ok(())
}

fn validate_record_document(
    document: &IdentityDocument,
    fingerprint: &str,
) -> Result<(), CoreError> {
    document.validate()?;

    if document.fingerprint != fingerprint {
        return Err(CoreError::CorruptRecord);
    }

    Ok(())
}

fn decode_record(encoded: &[u8]) -> Result<StoredRecord, CoreError> {
    if let Ok(record) = postcard::from_bytes::<IdentityRecord>(encoded) {
        return Ok(StoredRecord::Current(record));
    }

    if let Ok(record) = postcard::from_bytes::<LegacyIdentityRecord>(encoded) {
        return Ok(StoredRecord::Legacy(record));
    }

    Err(CoreError::CorruptRecord)
}

fn stored_document(stored: &StoredRecord) -> &IdentityDocument {
    match stored {
        StoredRecord::Current(record) => &record.document,
        StoredRecord::Legacy(record) => &record.document,
    }
}

fn read_record(path: &Path) -> Result<Vec<u8>, CoreError> {
    let mut options = OpenOptions::new();
    options.read(true);

    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC);
    }

    let file = options.open(path)?;
    let metadata = file.metadata()?;

    if !metadata.is_file() || metadata.len() > MAX_RECORD_SIZE {
        return Err(CoreError::CorruptRecord);
    }

    let mut contents = Vec::with_capacity(metadata.len() as usize);
    file.take(MAX_RECORD_SIZE + 1).read_to_end(&mut contents)?;

    if contents.len() as u64 > MAX_RECORD_SIZE {
        return Err(CoreError::CorruptRecord);
    }

    Ok(contents)
}

fn write_atomic(path: &Path, contents: &[u8]) -> Result<(), CoreError> {
    let parent = path.parent().ok_or(CoreError::CorruptRecord)?;
    let file_name = path
        .file_name()
        .ok_or(CoreError::CorruptRecord)?
        .to_string_lossy();

    let counter = TEMP_COUNTER.fetch_add(1, Ordering::Relaxed);

    let temporary =
        path.with_file_name(format!(".{file_name}.tmp-{}-{counter}", std::process::id()));

    let result = (|| -> Result<(), CoreError> {
        let mut options = OpenOptions::new();
        options.write(true).create_new(true);

        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
            options.custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC);
        }

        let mut file = options.open(&temporary)?;

        file.write_all(contents)?;
        file.sync_all()?;
        drop(file);

        fs::rename(&temporary, path)?;

        // Persist the directory entry update, not just the file contents.
        sync_directory(parent)?;

        Ok(())
    })();

    if result.is_err() {
        let _ = fs::remove_file(&temporary);
    }

    result
}

#[cfg(unix)]
fn sync_directory(path: &Path) -> Result<(), CoreError> {
    File::open(path)?.sync_all()?;
    Ok(())
}

#[cfg(not(unix))]
fn sync_directory(_path: &Path) -> Result<(), CoreError> {
    // Directory syncing is not uniformly supported across platforms.
    Ok(())
}

fn current_timestamp() -> Result<u64, CoreError> {
    use std::time::{SystemTime, UNIX_EPOCH};

    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_secs())
        .map_err(|_| CoreError::CorruptRecord)
}

fn default_display_name(identity_type: IdentityType) -> &'static str {
    match identity_type {
        IdentityType::Permanent => "Permanent Identity",
        IdentityType::Disposable => "Disposable Identity",
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU64, Ordering};

    static TEST_COUNTER: AtomicU64 = AtomicU64::new(0);

    fn test_manager() -> (IdentityManager, PathBuf) {
        let directory = std::env::temp_dir().join(format!(
            "wraith-core-test-{}-{}",
            std::process::id(),
            TEST_COUNTER.fetch_add(1, Ordering::Relaxed),
        ));

        let manager = IdentityManager::new(&directory).unwrap();
        (manager, directory)
    }

    const PASSWORD: &[u8] = b"test-password-for-wraith";

    #[test]
    fn creates_and_loads_permanent_identity() {
        let (manager, directory) = test_manager();

        let document = manager
            .create_identity(IdentityType::Permanent, PASSWORD)
            .unwrap();

        let restored = manager
            .load_identity(&document.fingerprint, PASSWORD)
            .unwrap();

        assert_eq!(restored.public_document(), document);

        fs::remove_dir_all(directory).unwrap();
    }

    #[test]
    fn creates_disposable_identity() {
        let (manager, directory) = test_manager();

        let document = manager.create_disposable_identity(PASSWORD).unwrap();

        assert_eq!(document.identity_type, IdentityType::Disposable);

        fs::remove_dir_all(directory).unwrap();
    }

    #[test]
    fn lists_saved_identities() {
        let (manager, directory) = test_manager();

        let first = manager
            .create_identity(IdentityType::Permanent, PASSWORD)
            .unwrap();

        let second = manager.create_disposable_identity(PASSWORD).unwrap();

        let identities = manager.list_identities().unwrap();

        assert_eq!(identities.len(), 2);
        assert!(identities.contains(&first));
        assert!(identities.contains(&second));

        fs::remove_dir_all(directory).unwrap();
    }

    #[test]
    fn rejects_incorrect_password() {
        let (manager, directory) = test_manager();

        let document = manager
            .create_identity(IdentityType::Permanent, PASSWORD)
            .unwrap();

        assert!(
            manager
                .load_identity(&document.fingerprint, b"wrong-password")
                .is_err()
        );

        fs::remove_dir_all(directory).unwrap();
    }

    #[test]
    fn deletes_saved_identity() {
        let (manager, directory) = test_manager();

        let document = manager
            .create_identity(IdentityType::Permanent, PASSWORD)
            .unwrap();

        manager.delete_identity(&document.fingerprint).unwrap();

        assert!(manager.list_identities().unwrap().is_empty());

        fs::remove_dir_all(directory).unwrap();
    }

    #[test]
    fn rejects_invalid_fingerprints() {
        let (manager, directory) = test_manager();

        assert!(matches!(
            manager.load_identity("../invalid", PASSWORD),
            Err(CoreError::InvalidFingerprint)
        ));

        fs::remove_dir_all(directory).unwrap();
    }

    #[test]
    fn renames_identity_without_changing_fingerprint() {
        let (manager, directory) = test_manager();

        let document = manager
            .create_identity(IdentityType::Permanent, PASSWORD)
            .unwrap();

        manager
            .rename_identity(&document.fingerprint, "My Main Identity", PASSWORD)
            .unwrap();

        let metadata = manager.list_identity_metadata().unwrap();

        assert_eq!(metadata.len(), 1);
        assert_eq!(metadata[0].display_name, "My Main Identity");
        assert_eq!(metadata[0].document.fingerprint, document.fingerprint);

        let restored = manager
            .load_identity(&document.fingerprint, PASSWORD)
            .unwrap();

        assert_eq!(restored.public_document(), document);

        fs::remove_dir_all(directory).unwrap();
    }

    #[test]
    fn rejects_rename_with_incorrect_password() {
        let (manager, directory) = test_manager();

        let document = manager
            .create_identity(IdentityType::Permanent, PASSWORD)
            .unwrap();

        assert!(
            manager
                .rename_identity(&document.fingerprint, "Renamed", b"wrong-password")
                .is_err()
        );

        fs::remove_dir_all(directory).unwrap();
    }

    #[test]
    fn rejects_invalid_display_names() {
        let (manager, directory) = test_manager();

        let document = manager
            .create_identity(IdentityType::Permanent, PASSWORD)
            .unwrap();

        assert!(
            manager
                .rename_identity(&document.fingerprint, "", PASSWORD)
                .is_err()
        );

        assert!(
            manager
                .rename_identity(&document.fingerprint, "   ", PASSWORD)
                .is_err()
        );

        fs::remove_dir_all(directory).unwrap();
    }

    #[test]
    fn rejects_tampered_display_name() {
        let (manager, directory) = test_manager();

        let document = manager
            .create_identity(IdentityType::Permanent, PASSWORD)
            .unwrap();

        let path = manager.identity_path(&document.fingerprint).unwrap();
        let encoded = read_record(&path).unwrap();
        let mut record: IdentityRecord = postcard::from_bytes(&encoded).unwrap();

        record.display_name = "Tampered Name".to_string();

        let modified = postcard::to_allocvec(&record).unwrap();
        write_atomic(&path, &modified).unwrap();

        assert!(
            manager
                .load_identity(&document.fingerprint, PASSWORD)
                .is_err()
        );

        fs::remove_dir_all(directory).unwrap();
    }

    #[test]
    fn rejects_tampered_creation_timestamp() {
        let (manager, directory) = test_manager();

        let document = manager
            .create_identity(IdentityType::Permanent, PASSWORD)
            .unwrap();

        let path = manager.identity_path(&document.fingerprint).unwrap();
        let encoded = read_record(&path).unwrap();
        let mut record: IdentityRecord = postcard::from_bytes(&encoded).unwrap();

        record.created_at = record.created_at.saturating_add(1000);

        let modified = postcard::to_allocvec(&record).unwrap();
        write_atomic(&path, &modified).unwrap();

        assert!(
            manager
                .load_identity(&document.fingerprint, PASSWORD)
                .is_err()
        );

        fs::remove_dir_all(directory).unwrap();
    }

    #[test]
    fn sets_and_reads_default_identity() {
        let (manager, directory) = test_manager();

        let document = manager
            .create_identity(IdentityType::Permanent, PASSWORD)
            .unwrap();

        assert_eq!(manager.default_identity().unwrap(), None);

        manager.set_default_identity(&document.fingerprint).unwrap();

        assert_eq!(
            manager.default_identity().unwrap(),
            Some(document.fingerprint)
        );

        fs::remove_dir_all(directory).unwrap();
    }

    #[test]
    fn deleting_default_identity_clears_default() {
        let (manager, directory) = test_manager();

        let document = manager
            .create_identity(IdentityType::Permanent, PASSWORD)
            .unwrap();

        manager.set_default_identity(&document.fingerprint).unwrap();
        manager.delete_identity(&document.fingerprint).unwrap();

        assert_eq!(manager.default_identity().unwrap(), None);

        fs::remove_dir_all(directory).unwrap();
    }

    #[test]
    fn disposable_cleanup_preserves_permanent_identities() {
        let (manager, directory) = test_manager();

        let permanent = manager
            .create_identity(IdentityType::Permanent, PASSWORD)
            .unwrap();

        let disposable = manager.create_disposable_identity(PASSWORD).unwrap();

        let removed = manager.cleanup_disposable_identities(0, PASSWORD).unwrap();

        assert_eq!(removed, 1);

        let identities = manager.list_identities().unwrap();

        assert!(identities.contains(&permanent));
        assert!(!identities.contains(&disposable));

        fs::remove_dir_all(directory).unwrap();
    }

    #[test]
    fn migrates_legacy_identity_record() {
        let (manager, directory) = test_manager();

        let identity = Identity::generate(IdentityType::Permanent).unwrap();
        let document = identity.public_document();

        let mut payload = SecretPayload {
            secret_key: identity.export_secret_key(),
        };

        let plaintext = Zeroizing::new(postcard::to_allocvec(&payload).unwrap());
        payload.secret_key.zeroize();

        let legacy = LegacyIdentityRecord {
            document: document.clone(),
            display_name: "Legacy Identity".to_string(),
            created_at: 1_700_000_000,
            vault: Keystore::encrypt(PASSWORD, &plaintext).unwrap(),
        };

        let encoded = postcard::to_allocvec(&legacy).unwrap();
        let path = manager.identity_path(&document.fingerprint).unwrap();

        write_atomic(&path, &encoded).unwrap();

        let restored = manager
            .load_identity(&document.fingerprint, PASSWORD)
            .unwrap();

        assert_eq!(restored.public_document(), document);

        let migrated =
            postcard::from_bytes::<IdentityRecord>(&read_record(&path).unwrap()).unwrap();

        assert_eq!(migrated.storage_version, STORAGE_VERSION);
        assert_eq!(migrated.display_name, "Legacy Identity");
        assert_eq!(migrated.created_at, 1_700_000_000);

        fs::remove_dir_all(directory).unwrap();
    }

    #[test]
    fn read_record_rejects_oversized_file() {
        let (manager, directory) = test_manager();
        let path = directory.join("oversized.wraith");

        let contents = vec![0u8; MAX_RECORD_SIZE as usize + 1];
        fs::write(&path, contents).unwrap();

        assert!(read_record(&path).is_err());

        fs::remove_dir_all(directory).unwrap();
        drop(manager);
    }

    #[cfg(unix)]
    #[test]
    fn read_record_rejects_symlink() {
        use std::os::unix::fs::symlink;

        let (manager, directory) = test_manager();

        let target = directory.join("real-record");
        let link = directory.join("linked-record");

        fs::write(&target, b"test data").unwrap();
        symlink(&target, &link).unwrap();

        assert!(read_record(&link).is_err());

        fs::remove_dir_all(directory).unwrap();
        drop(manager);
    }

    #[cfg(unix)]
    #[test]
    fn identity_manager_rejects_symlink_directory() {
        use std::os::unix::fs::symlink;

        let base = std::env::temp_dir().join(format!(
            "wraith-symlink-dir-test-{}-{}",
            std::process::id(),
            TEST_COUNTER.fetch_add(1, Ordering::Relaxed),
        ));

        let target = base.with_extension("target");
        let link = base.with_extension("link");

        fs::create_dir_all(&target).unwrap();
        symlink(&target, &link).unwrap();

        assert!(IdentityManager::new(&link).is_err());

        fs::remove_file(&link).unwrap();
        fs::remove_dir_all(&target).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn default_identity_rejects_symlink() {
        use std::os::unix::fs::symlink;

        let (manager, directory) = test_manager();

        let target = directory.join("real-default");
        let link = directory.join("default-identity");

        fs::write(&target, b"not-a-real-identity").unwrap();
        symlink(&target, &link).unwrap();

        assert!(manager.default_identity().is_err());

        fs::remove_dir_all(directory).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn write_atomic_creates_private_file() {
        use std::os::unix::fs::PermissionsExt;

        let (manager, directory) = test_manager();
        let path = directory.join("private.wraith");

        write_atomic(&path, b"private data").unwrap();

        let metadata = fs::metadata(&path).unwrap();
        let permissions = metadata.permissions().mode() & 0o777;

        assert_eq!(permissions, 0o600);

        fs::remove_dir_all(directory).unwrap();
        drop(manager);
    }

    #[test]
    fn write_atomic_replaces_existing_file() {
        let (manager, directory) = test_manager();
        let path = directory.join("replace.wraith");

        fs::write(&path, b"old contents").unwrap();

        write_atomic(&path, b"new contents").unwrap();

        assert_eq!(fs::read(&path).unwrap(), b"new contents");

        fs::remove_dir_all(directory).unwrap();
        drop(manager);
    }

    #[test]
    fn identity_manager_rejects_file_as_directory() {
        let base = std::env::temp_dir().join(format!(
            "wraith-file-dir-test-{}-{}",
            std::process::id(),
            TEST_COUNTER.fetch_add(1, Ordering::Relaxed),
        ));

        fs::write(&base, b"not a directory").unwrap();

        assert!(IdentityManager::new(&base).is_err());

        fs::remove_file(base).unwrap();
    }
}
