//! The on-disk store: one folder per account holding sealed records.
//!
//! Every `.sbx` record starts with a plaintext header (the key-stretching suite,
//! a salt and the identity it belongs to) followed by what
//! [`sealbook_crypto::local_seal`] made of the contents. The identity is also
//! the record's additional data, so a file copied from another account, another
//! device or another record name does not open.
//!
//! A write goes to a temporary file in the same folder, is synced, and is renamed
//! over the old one, so a crash leaves the old record or the new one, never half
//! of either. Leftover temporary files are ignored and swept on open.
//!
//! The records sit in a generation folder (`g0`, `g1`, ...) that the plaintext
//! `current` file names. Changing the password writes every record again into the
//! next generation and then swaps `current` in one rename, so a crash leaves the
//! old password working on the old records or the new one on the new, never a mix.

use std::fs::{self, File, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use fd_lock::{RwLock, RwLockWriteGuard};
use sealbook_crypto::{local_open, local_seal, needs_hardware, CryptoError};
use serde::{Deserialize, Serialize};
use uuid::Uuid;
use zeroize::Zeroizing;

use crate::hardware::{storage_key, Hardware, Key, NewKey};

const MAGIC: &[u8; 4] = b"SBX1";
pub(crate) const SALT_LEN: usize = 16;
const TEMP_SUFFIX: &str = ".tmp";
const CURRENT_FILE: &str = "current";
/// What loads the security chip's key for a generation. Not sealed: it is no use
/// on another device.
const HARDWARE_KEY_FILE: &str = "hardware.key";
/// Holds loose files on their way out of a new generation folder.
const CARRIED_DIR: &str = "carried";

pub const DEVICE_RECORD: &str = "device.sbx";
pub const VAULT_RECORD: &str = "vault.sbx";
pub const OUTBOX_RECORD: &str = "outbox.sbx";
/// Forms left open when the vault locked or the app quit, for the next unlock.
pub const DRAFTS_RECORD: &str = "drafts.sbx";
/// The host's settings for this device. Sealed so that nothing without the
/// password can turn off a protection such as the auto-lock.
pub const DEVICE_SETTINGS_RECORD: &str = "device-settings.sbx";
/// Edits made while a rotation, revoke or phrase change holds the outbox back.
pub const OUTBOX_LOCKED_RECORD: &str = "outbox-locked.sbx";
/// The server certificate a person chose to trust, as DER. Sealed so that
/// nothing without the password can swap it for another.
pub const PIN_RECORD: &str = "pin.sbx";

#[derive(Debug, thiserror::Error)]
pub enum StoreError {
    #[error("{what}: {source}")]
    Io {
        what: String,
        #[source]
        source: std::io::Error,
    },
    #[error("another Sealbook window already has this account open")]
    Locked,
    #[error("the password does not open this account's saved data")]
    WrongPassword,
    #[error("{0} is damaged or belongs to another account")]
    Corrupt(String),
    #[error("this copy of the account can only be opened on the device that saved it")]
    OtherDevice,
    #[error("this device's security chip did not answer: {0}")]
    Hardware(String),
    #[error("{0}")]
    Crypto(#[from] CryptoError),
}

impl StoreError {
    pub(crate) fn io(what: impl Into<String>, source: std::io::Error) -> Self {
        Self::Io {
            what: what.into(),
            source,
        }
    }
}

/// What a record is bound to. Stored in the clear in each header and
/// authenticated as additional data.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Identity {
    pub server: String,
    pub username: String,
    pub account_id: Uuid,
    pub collection_id: Uuid,
    pub device_id: Uuid,
}

impl Identity {
    fn context(&self) -> Vec<u8> {
        serde_json::to_vec(self).expect("an identity serialises")
    }
}

/// A line of `accounts.json`, which prefills the sign-in form. It holds nothing
/// secret.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AccountEntry {
    pub account_id: Uuid,
    pub server: String,
    pub username: String,
}

/// Where accounts live: the platform's per-user data directory for Sealbook.
pub fn default_data_root() -> Option<PathBuf> {
    directories::ProjectDirs::from("app", "sealbook", "Sealbook")
        .map(|dirs| dirs.data_dir().to_path_buf())
}

// The records are sealed, but a copy of them is enough to guess the password
// offline, so other users of this computer get no access. On Windows this
// relies on the permissions of the per-user data folder.

/// Creates `dir` and any missing parents for this user only. A folder that
/// already exists keeps its permissions.
pub fn create_private_dir(dir: &Path) -> std::io::Result<()> {
    let mut builder = fs::DirBuilder::new();
    builder.recursive(true);
    #[cfg(unix)]
    std::os::unix::fs::DirBuilderExt::mode(&mut builder, 0o700);
    builder.create(dir)
}

/// Closes an existing folder, and so everything in it, to other users. Only for
/// folders Sealbook owns.
pub fn restrict_dir(dir: &Path) -> std::io::Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(dir, fs::Permissions::from_mode(0o700))?;
    }
    #[cfg(not(unix))]
    let _ = dir;
    Ok(())
}

/// The property list `"com.apple.backupd"`, as macOS itself writes it for a file
/// or folder left out of backups.
#[cfg(target_os = "macos")]
const BACKUP_EXCLUSION: &[u8] = b"bplist00\x5f\x10\x11com.apple.backupd\x08\
    \0\0\0\0\0\0\x01\x01\0\0\0\0\0\0\0\x01\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\x1c";

/// Asks Time Machine to leave out `dir` and everything in it. Other systems have
/// no such mark. The error is for a volume that cannot hold one.
pub(crate) fn exclude_from_backups(dir: &Path) -> std::io::Result<()> {
    #[cfg(target_os = "macos")]
    rustix::fs::setxattr(
        dir,
        "com.apple.metadata:com_apple_backup_excludeItem",
        BACKUP_EXCLUSION,
        rustix::fs::XattrFlags::empty(),
    )?;
    #[cfg(not(target_os = "macos"))]
    let _ = dir;
    Ok(())
}

pub fn read_accounts(root: &Path) -> Vec<AccountEntry> {
    fs::read(root.join("accounts.json"))
        .ok()
        .and_then(|bytes| serde_json::from_slice(&bytes).ok())
        .unwrap_or_default()
}

pub fn remember_account(root: &Path, entry: AccountEntry) -> Result<(), StoreError> {
    let mut accounts = read_accounts(root);
    accounts.retain(|known| known.account_id != entry.account_id);
    accounts.insert(0, entry);
    create_private_dir(root).map_err(|e| StoreError::io("create the data folder", e))?;
    write_atomic(
        &root.join("accounts.json"),
        &serde_json::to_vec_pretty(&accounts).expect("accounts serialise"),
    )
}

pub fn forget_account(root: &Path, account_id: Uuid) -> Result<(), StoreError> {
    let mut accounts = read_accounts(root);
    accounts.retain(|known| known.account_id != account_id);
    write_atomic(
        &root.join("accounts.json"),
        &serde_json::to_vec_pretty(&accounts).expect("accounts serialise"),
    )
}

/// [`fs::write`] for a file only this user can read.
pub fn write_private(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    create_private_file(path)?.write_all(bytes)
}

fn private_options() -> OpenOptions {
    let mut options = OpenOptions::new();
    options.write(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
    options
}

/// [`File::create`] for a file only this user can read.
pub(crate) fn create_private_file(path: &Path) -> std::io::Result<File> {
    let file = private_options().create(true).truncate(true).open(path)?;
    // The mode above only applies to a new file, and a crash can leave one
    // behind. A file system that refuses must not stop the write.
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = file.set_permissions(fs::Permissions::from_mode(0o600));
    }
    Ok(file)
}

static TEMP_COUNTER: AtomicU64 = AtomicU64::new(0);

pub(crate) fn write_atomic(path: &Path, bytes: &[u8]) -> Result<(), StoreError> {
    let name = path
        .file_name()
        .map(|name| name.to_string_lossy().into_owned())
        .unwrap_or_default();
    let temp = path.with_file_name(format!(
        "{name}.{}.{}{TEMP_SUFFIX}",
        std::process::id(),
        TEMP_COUNTER.fetch_add(1, Ordering::Relaxed)
    ));
    let written = (|| {
        let mut file = create_private_file(&temp)?;
        file.write_all(bytes)?;
        file.sync_all()?;
        drop(file);
        fs::rename(&temp, path)
    })();
    if let Err(error) = written {
        let _ = fs::remove_file(&temp);
        return Err(StoreError::io(format!("write {name}"), error));
    }
    #[cfg(unix)]
    if let Some(parent) = path.parent() {
        if let Ok(dir) = File::open(parent) {
            let _ = dir.sync_all();
        }
    }
    Ok(())
}

/// The account folder's lock, held for as long as the store is open: one
/// process per account.
struct ProcessLock {
    // Declared before the lock so the guard drops first. The guard borrows the
    // heap allocation `lock` points at, which does not move while the box lives.
    guard: Option<RwLockWriteGuard<'static, File>>,
    lock: *mut RwLock<File>,
}

// SAFETY: the raw pointer is only dereferenced in `new` and `drop`, and the lock
// it points to is `Send` (`File`).
unsafe impl Send for ProcessLock {}

impl ProcessLock {
    /// A lock that holds nothing, for the staged copy a rekey builds while the
    /// real one is still held.
    fn none() -> Self {
        Self {
            guard: None,
            lock: std::ptr::null_mut(),
        }
    }

    fn new(path: &Path) -> Result<Self, StoreError> {
        let file = private_options()
            .create(true)
            .truncate(false)
            .open(path)
            .map_err(|e| StoreError::io("open the account lock", e))?;
        let lock = Box::into_raw(Box::new(RwLock::new(file)));
        // SAFETY: `lock` was just allocated and is freed only in `drop`, after the
        // guard taken here has been dropped.
        match unsafe { &mut *lock }.try_write() {
            Ok(guard) => Ok(Self {
                guard: Some(guard),
                lock,
            }),
            Err(error) => {
                // SAFETY: no guard exists, so nothing borrows the allocation.
                drop(unsafe { Box::from_raw(lock) });
                if error.kind() == std::io::ErrorKind::WouldBlock {
                    Err(StoreError::Locked)
                } else {
                    Err(StoreError::io("lock the account", error))
                }
            }
        }
    }
}

impl Drop for ProcessLock {
    fn drop(&mut self) {
        self.guard.take();
        if !self.lock.is_null() {
            // SAFETY: allocated in `new`, and the guard that borrowed it is gone.
            drop(unsafe { Box::from_raw(self.lock) });
        }
    }
}

/// A record file's plaintext header and the sealed bytes after it.
struct Parsed<'a> {
    suite: &'a str,
    salt: [u8; SALT_LEN],
    identity: Identity,
    sealed: &'a [u8],
}

fn encode(suite: &str, salt: &[u8; SALT_LEN], identity: &Identity, sealed: &[u8]) -> Vec<u8> {
    let identity = serde_json::to_vec(identity).expect("an identity serialises");
    let mut out = Vec::with_capacity(sealed.len() + identity.len() + 32);
    out.extend_from_slice(MAGIC);
    out.push(suite.len() as u8);
    out.extend_from_slice(suite.as_bytes());
    out.extend_from_slice(salt);
    out.extend_from_slice(&(identity.len() as u32).to_be_bytes());
    out.extend_from_slice(&identity);
    out.extend_from_slice(sealed);
    out
}

fn parse<'a>(name: &str, bytes: &'a [u8]) -> Result<Parsed<'a>, StoreError> {
    let corrupt = || StoreError::Corrupt(name.to_string());
    let rest = bytes.strip_prefix(MAGIC).ok_or_else(corrupt)?;
    let (&suite_len, rest) = rest.split_first().ok_or_else(corrupt)?;
    let suite_len = usize::from(suite_len);
    if rest.len() < suite_len + SALT_LEN + 4 {
        return Err(corrupt());
    }
    let suite = std::str::from_utf8(&rest[..suite_len]).map_err(|_| corrupt())?;
    let salt: [u8; SALT_LEN] = rest[suite_len..suite_len + SALT_LEN]
        .try_into()
        .map_err(|_| corrupt())?;
    let rest = &rest[suite_len + SALT_LEN..];
    let identity_len = u32::from_be_bytes(rest[..4].try_into().map_err(|_| corrupt())?) as usize;
    let rest = &rest[4..];
    if rest.len() < identity_len {
        return Err(corrupt());
    }
    let identity = serde_json::from_slice(&rest[..identity_len]).map_err(|_| corrupt())?;
    Ok(Parsed {
        suite,
        salt,
        identity,
        sealed: &rest[identity_len..],
    })
}

pub(crate) fn random_salt() -> [u8; SALT_LEN] {
    *Uuid::new_v4().as_bytes()
}

/// Seals and opens loose files under the account's key.
#[derive(Clone)]
pub struct BlobSealer {
    key: Key,
    context: Vec<u8>,
}

impl BlobSealer {
    pub fn seal(&self, name: &str, bytes: &[u8]) -> Result<Vec<u8>, StoreError> {
        Ok(local_seal(&self.key, name, &self.context, bytes)?)
    }

    pub fn open(&self, name: &str, sealed: &[u8]) -> Result<Vec<u8>, StoreError> {
        Ok(local_open(&self.key, name, &self.context, sealed)?)
    }
}

/// One account's folder, open and locked.
pub struct Store {
    dir: PathBuf,
    generation: u64,
    identity: Identity,
    password_key: Key,
    suite: String,
    salt: [u8; SALT_LEN],
    hardware: Hardware,
    /// From this generation's [`HARDWARE_KEY_FILE`], when `suite` needs it.
    hardware_key: Option<Vec<u8>>,
    _lock: ProcessLock,
}

impl Store {
    /// The account's folder under `root`.
    pub fn account_dir(root: &Path, account_id: Uuid) -> PathBuf {
        root.join(account_id.to_string())
    }

    fn generation_dir(&self) -> PathBuf {
        self.dir.join(format!("g{}", self.generation))
    }

    /// Creates the account's folder, takes its lock and seals a first
    /// `device.sbx` holding `device` under `password`, and under `hardware` too if
    /// it works.
    pub fn create(
        root: &Path,
        identity: Identity,
        password: &str,
        device: &[u8],
        hardware: Hardware,
    ) -> Result<Self, StoreError> {
        let dir = Self::account_dir(root, identity.account_id);
        create_private_dir(&dir).map_err(|e| StoreError::io("create the account folder", e))?;
        let lock = ProcessLock::new(&dir.join("lock"))?;
        let made = NewKey::new_or_password_only(password, &hardware)?;
        let store = Self {
            dir,
            generation: 0,
            identity,
            password_key: made.key,
            suite: made.suite.to_string(),
            salt: made.salt,
            hardware,
            hardware_key: made.hardware_key,
            _lock: lock,
        };
        create_private_dir(&store.generation_dir())
            .map_err(|e| StoreError::io("create the record folder", e))?;
        store.write_hardware_key()?;
        store.write(DEVICE_RECORD, device)?;
        write_atomic(&store.dir.join(CURRENT_FILE), b"0")?;
        Ok(store)
    }

    /// Opens an existing account folder and returns it with the device record.
    ///
    /// `expected` names the account the caller means: a `device.sbx` made for
    /// another server, user or account is refused before any key is derived.
    pub fn open(
        root: &Path,
        expected: &AccountEntry,
        password: &str,
        hardware: Hardware,
    ) -> Result<(Self, Vec<u8>), StoreError> {
        let dir = Self::account_dir(root, expected.account_id);
        let lock = ProcessLock::new(&dir.join("lock"))?;
        // For folders made by older versions. A file system that refuses must
        // not lock the user out.
        let _ = restrict_dir(&dir);
        let generation = fs::read_to_string(dir.join(CURRENT_FILE))
            .map_err(|e| StoreError::io(format!("read {CURRENT_FILE}"), e))?
            .trim()
            .parse::<u64>()
            .map_err(|_| StoreError::Corrupt(CURRENT_FILE.to_string()))?;
        sweep_leftovers(&dir, generation);
        let folder = dir.join(format!("g{generation}"));
        // Left by a crash straight after `protect` swapped the folders.
        carry_out(&folder, &dir);
        let bytes = fs::read(folder.join(DEVICE_RECORD))
            .map_err(|e| StoreError::io(format!("read {DEVICE_RECORD}"), e))?;
        let parsed = parse(DEVICE_RECORD, &bytes)?;
        let identity = parsed.identity.clone();
        // Not the username: a rename seals the records before it can update
        // `accounts.json`, so the two differ if it stops in between.
        if identity.account_id != expected.account_id || identity.server != expected.server {
            return Err(StoreError::Corrupt(DEVICE_RECORD.to_string()));
        }
        let hardware_key = if needs_hardware(parsed.suite) {
            Some(
                fs::read(folder.join(HARDWARE_KEY_FILE))
                    .map_err(|e| StoreError::io(format!("read {HARDWARE_KEY_FILE}"), e))?,
            )
        } else {
            None
        };
        let key = storage_key(
            password,
            &parsed.salt,
            parsed.suite,
            &hardware,
            hardware_key.as_deref(),
        )?;
        let device = local_open(&key, DEVICE_RECORD, &identity.context(), parsed.sealed)
            .map_err(|_| StoreError::WrongPassword)?;
        let store = Self {
            dir,
            generation,
            identity,
            password_key: key,
            suite: parsed.suite.to_string(),
            salt: parsed.salt,
            hardware,
            hardware_key,
            _lock: lock,
        };
        Ok((store, device))
    }

    /// A check of a typed password against the one this store is sealed under,
    /// with no server round trip. It stretches the password, so run it off the
    /// async runtime's threads.
    pub fn password_check(&self) -> impl FnOnce(&str) -> bool + Send + 'static {
        let key = self.password_key.clone();
        let salt = self.salt;
        let suite = self.suite.clone();
        let hardware = self.hardware.clone();
        let hardware_key = self.hardware_key.clone();
        move |password| {
            storage_key(password, &salt, &suite, &hardware, hardware_key.as_deref())
                .is_ok_and(|typed| *typed == *key)
        }
    }

    pub fn identity(&self) -> &Identity {
        &self.identity
    }

    /// The account's folder, for what the store does not hold itself (the
    /// attachment cache and its sweep stamp, `prefs.json`).
    pub fn path(&self) -> &Path {
        &self.dir
    }

    /// Seals `bytes` as record `name` under the current key and writes it
    /// atomically.
    pub fn write(&self, name: &str, bytes: &[u8]) -> Result<(), StoreError> {
        let sealed = local_seal(&self.password_key, name, &self.identity.context(), bytes)?;
        write_atomic(
            &self.generation_dir().join(name),
            &encode(&self.suite, &self.salt, &self.identity, &sealed),
        )
    }

    /// Deletes record `name`; nothing happens when it is not there.
    pub fn remove(&self, name: &str) -> Result<(), StoreError> {
        match fs::remove_file(self.generation_dir().join(name)) {
            Ok(()) => Ok(()),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(error) => Err(StoreError::io(format!("remove {name}"), error)),
        }
    }

    /// The record's contents, or `None` when it has not been written.
    pub fn read(&self, name: &str) -> Result<Option<Vec<u8>>, StoreError> {
        let bytes = match fs::read(self.generation_dir().join(name)) {
            Ok(bytes) => bytes,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(error) => return Err(StoreError::io(format!("read {name}"), error)),
        };
        let parsed = parse(name, &bytes)?;
        if parsed.identity != self.identity
            || parsed.salt != self.salt
            || parsed.suite != self.suite
        {
            return Err(StoreError::Corrupt(name.to_string()));
        }
        local_open(
            &self.password_key,
            name,
            &self.identity.context(),
            parsed.sealed,
        )
        .map(Some)
        .map_err(|_| StoreError::Corrupt(name.to_string()))
    }

    /// Seals the device record and every record in `names` that exists under
    /// `password` with a fresh salt.
    ///
    /// Everything goes into the next generation folder first, and the swap of
    /// `current` is the one step that commits, so a crash at any point leaves
    /// one whole generation that opens with one password.
    pub fn rekey(&mut self, password: &str, names: &[&str]) -> Result<(), StoreError> {
        let identity = self.identity.clone();
        self.reseal(self.next_key(password)?, identity, names, &[])
    }

    /// A key to take over from the current one, and never a weaker one: an account
    /// that needs the chip goes on needing it.
    fn next_key(&self, password: &str) -> Result<NewKey, StoreError> {
        if needs_hardware(&self.suite) {
            NewKey::new(password, &self.hardware)
        } else {
            NewKey::new_or_password_only(password, &self.hardware)
        }
    }

    /// Whether [`Self::protect`] has anything to do.
    pub fn can_protect(&self) -> bool {
        self.hardware.is_some() && !needs_hardware(&self.suite)
    }

    /// Moves an account that only the password protects to this device's security
    /// chip as well, or leaves it as it was. `loose` names the files that sit in
    /// the account's folder under [`Self::blob_sealer`] and would stop opening.
    pub fn protect(
        &mut self,
        password: &str,
        names: &[&str],
        loose: &[&str],
    ) -> Result<(), StoreError> {
        let made = NewKey::new(password, &self.hardware)?;
        self.reseal(made, self.identity.clone(), names, loose)
    }

    /// As [`Store::rekey`], also binding the records to a new username.
    pub fn rename(
        &mut self,
        password: &str,
        username: &str,
        names: &[&str],
    ) -> Result<(), StoreError> {
        let identity = Identity {
            username: username.to_string(),
            ..self.identity.clone()
        };
        self.reseal(self.next_key(password)?, identity, names, &[])
    }

    fn write_hardware_key(&self) -> Result<(), StoreError> {
        match &self.hardware_key {
            Some(key) => write_atomic(&self.generation_dir().join(HARDWARE_KEY_FILE), key),
            None => Ok(()),
        }
    }

    fn reseal(
        &mut self,
        made: NewKey,
        identity: Identity,
        names: &[&str],
        loose: &[&str],
    ) -> Result<(), StoreError> {
        let mut records = Vec::new();
        for name in std::iter::once(&DEVICE_RECORD).chain(names) {
            if let Some(contents) = self.read(name)? {
                records.push((*name, Zeroizing::new(contents)));
            }
        }
        let next = Self {
            dir: self.dir.clone(),
            generation: self.generation + 1,
            identity,
            password_key: made.key,
            suite: made.suite.to_string(),
            salt: made.salt,
            hardware: self.hardware.clone(),
            hardware_key: made.hardware_key,
            _lock: ProcessLock::none(),
        };
        let folder = next.generation_dir();
        let _ = fs::remove_dir_all(&folder);
        create_private_dir(&folder).map_err(|e| StoreError::io("create the record folder", e))?;
        next.write_hardware_key()?;
        for (name, contents) in &records {
            next.write(name, contents)?;
        }
        self.stage_loose(&next, loose)?;
        write_atomic(
            &self.dir.join(CURRENT_FILE),
            next.generation.to_string().as_bytes(),
        )?;
        let old = self.generation_dir();
        self.generation = next.generation;
        self.identity = next.identity;
        self.password_key = next.password_key;
        self.suite = next.suite;
        self.salt = next.salt;
        self.hardware_key = next.hardware_key;
        carry_out(&folder, &self.dir);
        let _ = fs::remove_dir_all(old);
        Ok(())
    }

    /// Seals the loose files again for `next`, inside its folder, so that they
    /// change over with everything else.
    fn stage_loose(&self, next: &Self, loose: &[&str]) -> Result<(), StoreError> {
        let staged = next.generation_dir().join(CARRIED_DIR);
        for name in loose {
            let sealed = match fs::read(self.dir.join(name)) {
                Ok(sealed) => sealed,
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => continue,
                Err(error) => return Err(StoreError::io(format!("read {name}"), error)),
            };
            // One that does not open now is already lost to its owner.
            let Ok(contents) = self.blob_sealer().open(name, &sealed).map(Zeroizing::new) else {
                continue;
            };
            create_private_dir(&staged)
                .map_err(|e| StoreError::io("create the record folder", e))?;
            write_atomic(
                &staged.join(name),
                &next.blob_sealer().seal(name, &contents)?,
            )?;
        }
        Ok(())
    }

    /// A sealer for files that live outside the generation folder, such as the
    /// attachment cache. It holds a copy of the current key, so it stops opening
    /// anything after [`Store::rekey`], which for a cache is a miss and not a loss.
    pub fn blob_sealer(&self) -> BlobSealer {
        BlobSealer {
            key: self.password_key.clone(),
            context: self.identity.context(),
        }
    }

    /// Removes the account's folder and its line in `accounts.json`.
    pub fn delete(self, root: &Path) -> Result<(), StoreError> {
        let account_id = self.identity.account_id;
        let dir = self.dir.clone();
        drop(self);
        fs::remove_dir_all(&dir).map_err(|e| StoreError::io("delete the account folder", e))?;
        forget_account(root, account_id)
    }
}

/// Puts the files [`Store::stage_loose`] made in their place. One that will not
/// move is tried again when the account is next opened.
fn carry_out(folder: &Path, dir: &Path) {
    let staged = folder.join(CARRIED_DIR);
    let Ok(entries) = fs::read_dir(&staged) else {
        return;
    };
    for entry in entries.flatten() {
        let _ = fs::rename(entry.path(), dir.join(entry.file_name()));
    }
    let _ = fs::remove_dir(staged);
}

/// Clears what a crash can leave: temporary files, and generation folders other
/// than the current one.
fn sweep_leftovers(dir: &Path, current: u64) {
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    let keep = format!("g{current}");
    for entry in entries.flatten() {
        let name = entry.file_name().to_string_lossy().into_owned();
        let path = entry.path();
        if name.ends_with(TEMP_SUFFIX) {
            let _ = fs::remove_file(&path);
        } else if name.starts_with('g') && name != keep && path.is_dir() {
            let _ = fs::remove_dir_all(&path);
        }
    }
    let Ok(entries) = fs::read_dir(dir.join(keep)) else {
        return;
    };
    for entry in entries.flatten() {
        if entry.file_name().to_string_lossy().ends_with(TEMP_SUFFIX) {
            let _ = fs::remove_file(entry.path());
        }
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use sealbook_crypto::{LOCAL_STORAGE_HARDWARE_KDF, LOCAL_STORAGE_KDF};

    use super::*;
    use crate::hardware::fake::FakeChip;
    use crate::hardware::HardwareKey;

    /// Compared with the system's own mark, as a folder for temporary files may
    /// be left out of backups with none.
    #[cfg(target_os = "macos")]
    #[test]
    fn a_folder_kept_out_of_backups_is_marked_as_time_machine_marks_one() {
        let run = |program: &str, args: &[&str], dir: &Path| {
            let out = std::process::Command::new(program)
                .args(args)
                .arg(dir)
                .output()
                .unwrap();
            assert!(out.status.success(), "{out:?}");
            out.stdout
        };
        let mark = |dir: &Path| {
            let name = "com.apple.metadata:com_apple_backup_excludeItem";
            run("/usr/bin/xattr", &["-px", name], dir)
        };
        let (ours, theirs) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
        exclude_from_backups(ours.path()).unwrap();
        run("/usr/bin/tmutil", &["addexclusion"], theirs.path());
        assert_eq!(mark(ours.path()), mark(theirs.path()));
    }

    fn identity() -> Identity {
        Identity {
            server: "http://localhost".into(),
            username: "ada".into(),
            account_id: Uuid::from_u128(1),
            collection_id: Uuid::from_u128(2),
            device_id: Uuid::from_u128(3),
        }
    }

    fn entry(identity: &Identity) -> AccountEntry {
        AccountEntry {
            account_id: identity.account_id,
            server: identity.server.clone(),
            username: identity.username.clone(),
        }
    }

    #[test]
    fn a_record_survives_closing_and_reopening_with_the_password() {
        let root = tempfile::tempdir().unwrap();
        let identity = identity();
        let store = Store::create(root.path(), identity.clone(), "pw", b"device", None).unwrap();
        store.write(VAULT_RECORD, b"vault bytes").unwrap();
        drop(store);

        let (store, device) = Store::open(root.path(), &entry(&identity), "pw", None).unwrap();
        assert_eq!(device, b"device");
        assert_eq!(store.read(VAULT_RECORD).unwrap().unwrap(), b"vault bytes");
        assert_eq!(store.read(OUTBOX_RECORD).unwrap(), None);
    }

    #[test]
    fn the_wrong_password_is_told_apart_from_a_damaged_file() {
        let root = tempfile::tempdir().unwrap();
        let identity = identity();
        drop(Store::create(root.path(), identity.clone(), "pw", b"device", None).unwrap());
        assert!(matches!(
            Store::open(root.path(), &entry(&identity), "nope", None),
            Err(StoreError::WrongPassword)
        ));
        let path = Store::account_dir(root.path(), identity.account_id)
            .join("g0")
            .join(DEVICE_RECORD);
        fs::write(&path, b"garbage").unwrap();
        assert!(matches!(
            Store::open(root.path(), &entry(&identity), "pw", None),
            Err(StoreError::Corrupt(_))
        ));
    }

    #[test]
    fn a_record_copied_over_another_is_refused() {
        let root = tempfile::tempdir().unwrap();
        let identity = identity();
        let store = Store::create(root.path(), identity.clone(), "pw", b"device", None).unwrap();
        store.write(VAULT_RECORD, b"the vault").unwrap();
        store.write(OUTBOX_RECORD, b"the outbox").unwrap();
        fs::copy(
            store.path().join("g0").join(VAULT_RECORD),
            store.path().join("g0").join(OUTBOX_RECORD),
        )
        .unwrap();
        assert!(matches!(
            store.read(OUTBOX_RECORD),
            Err(StoreError::Corrupt(_))
        ));
    }

    #[test]
    fn a_record_from_another_account_is_refused() {
        let root = tempfile::tempdir().unwrap();
        let ours = identity();
        let theirs = Identity {
            account_id: Uuid::from_u128(9),
            ..identity()
        };
        let store = Store::create(root.path(), ours, "pw", b"device", None).unwrap();
        let other = Store::create(root.path(), theirs, "pw", b"device", None).unwrap();
        other.write(VAULT_RECORD, b"someone else's").unwrap();
        fs::copy(
            other.path().join("g0").join(VAULT_RECORD),
            store.path().join("g0").join(VAULT_RECORD),
        )
        .unwrap();
        assert!(matches!(
            store.read(VAULT_RECORD),
            Err(StoreError::Corrupt(_))
        ));
    }

    #[test]
    fn a_device_record_for_another_server_is_refused() {
        let root = tempfile::tempdir().unwrap();
        let identity = identity();
        drop(Store::create(root.path(), identity.clone(), "pw", b"device", None).unwrap());
        let mut asked = entry(&identity);
        asked.server = "https://elsewhere".into();
        assert!(matches!(
            Store::open(root.path(), &asked, "pw", None),
            Err(StoreError::Corrupt(_))
        ));
    }

    #[test]
    fn a_leftover_temporary_file_is_ignored_and_swept() {
        let root = tempfile::tempdir().unwrap();
        let identity = identity();
        let store = Store::create(root.path(), identity.clone(), "pw", b"device", None).unwrap();
        store.write(VAULT_RECORD, b"good").unwrap();
        let leftover = store.path().join("g0").join("vault.sbx.99.0.tmp");
        fs::write(&leftover, b"half a write").unwrap();
        drop(store);

        let (store, _) = Store::open(root.path(), &entry(&identity), "pw", None).unwrap();
        assert_eq!(store.read(VAULT_RECORD).unwrap().unwrap(), b"good");
        assert!(!leftover.exists());
    }

    #[test]
    fn a_second_open_of_the_same_account_is_refused_until_the_first_closes() {
        let root = tempfile::tempdir().unwrap();
        let identity = identity();
        let first = Store::create(root.path(), identity.clone(), "pw", b"device", None).unwrap();
        assert!(matches!(
            Store::open(root.path(), &entry(&identity), "pw", None),
            Err(StoreError::Locked)
        ));
        drop(first);
        assert!(Store::open(root.path(), &entry(&identity), "pw", None).is_ok());
    }

    #[test]
    fn rekeying_moves_every_record_to_the_new_password() {
        let root = tempfile::tempdir().unwrap();
        let identity = identity();
        let mut store =
            Store::create(root.path(), identity.clone(), "old", b"device", None).unwrap();
        store.write(VAULT_RECORD, b"vault").unwrap();
        store.write(OUTBOX_RECORD, b"outbox").unwrap();
        store.rekey("new", &[VAULT_RECORD, OUTBOX_RECORD]).unwrap();
        drop(store);

        assert!(matches!(
            Store::open(root.path(), &entry(&identity), "old", None),
            Err(StoreError::WrongPassword)
        ));
        let (store, device) = Store::open(root.path(), &entry(&identity), "new", None).unwrap();
        assert_eq!(device, b"device");
        assert_eq!(store.read(VAULT_RECORD).unwrap().unwrap(), b"vault");
        assert_eq!(store.read(OUTBOX_RECORD).unwrap().unwrap(), b"outbox");
    }

    #[test]
    fn renaming_binds_the_records_to_the_new_name_and_opens_under_a_stale_entry() {
        let root = tempfile::tempdir().unwrap();
        let identity = identity();
        let mut store =
            Store::create(root.path(), identity.clone(), "pw", b"device", None).unwrap();
        store.write(VAULT_RECORD, b"vault").unwrap();
        store.rename("pw", "grace", &[VAULT_RECORD]).unwrap();
        assert_eq!(store.read(VAULT_RECORD).unwrap().unwrap(), b"vault");
        drop(store);

        let (store, _) = Store::open(root.path(), &entry(&identity), "pw", None).unwrap();
        assert_eq!(store.identity().username, "grace");
        assert_eq!(store.read(VAULT_RECORD).unwrap().unwrap(), b"vault");
    }

    #[test]
    fn a_rekey_cut_short_before_the_swap_leaves_the_old_password_working() {
        let root = tempfile::tempdir().unwrap();
        let identity = identity();
        let store = Store::create(root.path(), identity.clone(), "old", b"device", None).unwrap();
        store.write(VAULT_RECORD, b"vault").unwrap();
        // A crash after some of the next generation was written, before `current`
        // moved: the pointer still names g0.
        let partial = store.path().join("g1");
        fs::create_dir_all(&partial).unwrap();
        fs::write(partial.join(DEVICE_RECORD), b"half of the new generation").unwrap();
        drop(store);

        let (store, device) = Store::open(root.path(), &entry(&identity), "old", None).unwrap();
        assert_eq!(device, b"device");
        assert_eq!(store.read(VAULT_RECORD).unwrap().unwrap(), b"vault");
        assert!(!partial.exists());
    }

    #[test]
    fn an_old_generation_left_by_a_crash_after_the_swap_is_swept() {
        let root = tempfile::tempdir().unwrap();
        let identity = identity();
        let mut store =
            Store::create(root.path(), identity.clone(), "old", b"device", None).unwrap();
        store.rekey("new", &[]).unwrap();
        let stale = store.path().join("g0");
        fs::create_dir_all(&stale).unwrap();
        fs::write(stale.join("device.sbx"), b"stale").unwrap();
        drop(store);
        let (store, device) = Store::open(root.path(), &entry(&identity), "new", None).unwrap();
        assert_eq!(device, b"device");
        assert!(!store.path().join("g0").exists());
    }

    const EVERYTHING: [&str; 2] = [VAULT_RECORD, OUTBOX_RECORD];

    fn suite_on_disk(store: &Store) -> String {
        let bytes = fs::read(store.generation_dir().join(DEVICE_RECORD)).unwrap();
        parse(DEVICE_RECORD, &bytes).unwrap().suite.to_string()
    }

    fn protected(root: &Path, chip: &Arc<FakeChip>) -> Store {
        let store = Store::create(root, identity(), "pw", b"device", Some(chip.clone())).unwrap();
        store.write(VAULT_RECORD, b"vault").unwrap();
        assert_eq!(suite_on_disk(&store), LOCAL_STORAGE_HARDWARE_KDF);
        store
    }

    #[test]
    fn a_protected_account_opens_only_with_its_own_chip() {
        let root = tempfile::tempdir().unwrap();
        let chip = FakeChip::new(1);
        drop(protected(root.path(), &chip));
        let open = |password: &str, hardware: Hardware| {
            Store::open(root.path(), &entry(&identity()), password, hardware)
        };

        let (store, device) = open("pw", Some(chip.clone())).unwrap();
        assert_eq!(device, b"device");
        assert_eq!(store.read(VAULT_RECORD).unwrap().unwrap(), b"vault");
        assert!(store.password_check()("pw"));
        assert!(!store.password_check()("nope"));
        assert!(!store.can_protect());
        drop(store);

        assert!(matches!(
            open("nope", Some(chip.clone())),
            Err(StoreError::WrongPassword)
        ));
        for elsewhere in [None, Some(FakeChip::new(2) as Arc<dyn HardwareKey>)] {
            assert!(matches!(
                open("pw", elsewhere),
                Err(StoreError::OtherDevice)
            ));
        }
        chip.broken.store(true, Ordering::Relaxed);
        assert!(matches!(
            open("pw", Some(chip.clone())),
            Err(StoreError::Hardware(_))
        ));
        chip.broken.store(false, Ordering::Relaxed);
        assert!(open("pw", Some(chip)).is_ok());
    }

    #[test]
    fn protecting_an_older_account_keeps_every_record_and_loose_file() {
        let root = tempfile::tempdir().unwrap();
        let account = entry(&identity());
        let store = Store::create(root.path(), identity(), "pw", b"device", None).unwrap();
        store.write(VAULT_RECORD, b"vault").unwrap();
        store.write(OUTBOX_RECORD, b"outbox").unwrap();
        let queue = store.path().join("queue.sbx");
        fs::write(
            &queue,
            store.blob_sealer().seal("queue.sbx", b"uploads").unwrap(),
        )
        .unwrap();
        fs::write(store.path().join("junk.sbx"), b"junk").unwrap();
        assert!(!store.can_protect(), "there is no chip");
        drop(store);

        let chip = FakeChip::new(1);
        let hardware: Hardware = Some(chip.clone());
        let (mut store, _) = Store::open(root.path(), &account, "pw", hardware.clone()).unwrap();
        assert!(store.can_protect());
        store
            .protect("pw", &EVERYTHING, &["queue.sbx", "junk.sbx", "absent.sbx"])
            .unwrap();
        assert!(!store.can_protect());
        let check = |store: &Store| {
            assert_eq!(suite_on_disk(store), LOCAL_STORAGE_HARDWARE_KDF);
            assert_eq!(store.read(VAULT_RECORD).unwrap().unwrap(), b"vault");
            assert_eq!(store.read(OUTBOX_RECORD).unwrap().unwrap(), b"outbox");
            let sealed = fs::read(&queue).unwrap();
            assert_eq!(
                store.blob_sealer().open("queue.sbx", &sealed).unwrap(),
                b"uploads"
            );
        };
        check(&store);
        assert!(!store.path().join("g0").exists());
        assert!(!store.generation_dir().join(CARRIED_DIR).exists());
        drop(store);

        let (store, device) = Store::open(root.path(), &account, "pw", hardware).unwrap();
        assert_eq!(device, b"device");
        check(&store);
    }

    #[test]
    fn protecting_that_fails_leaves_the_account_as_it_was() {
        let root = tempfile::tempdir().unwrap();
        let account = entry(&identity());
        drop(Store::create(root.path(), identity(), "pw", b"device", None).unwrap());
        let chip = FakeChip::new(1);
        chip.broken.store(true, Ordering::Relaxed);
        let (mut store, _) = Store::open(root.path(), &account, "pw", Some(chip)).unwrap();
        assert!(matches!(
            store.protect("pw", &EVERYTHING, &[]),
            Err(StoreError::Hardware(_))
        ));
        assert_eq!(suite_on_disk(&store), LOCAL_STORAGE_KDF);
        store.write(VAULT_RECORD, b"vault").unwrap();
        drop(store);
        assert!(Store::open(root.path(), &account, "pw", None).is_ok());
    }

    #[test]
    fn a_crash_while_protecting_loses_nothing_on_either_side_of_the_swap() {
        let root = tempfile::tempdir().unwrap();
        let account = entry(&identity());
        let hardware: Hardware = Some(FakeChip::new(1));
        let store = Store::create(root.path(), identity(), "pw", b"device", None).unwrap();
        let queue = store.path().join("queue.sbx");
        let sealed = store.blob_sealer().seal("queue.sbx", b"uploads").unwrap();
        fs::write(&queue, &sealed).unwrap();

        // Before: the new folder is there and `current` still names the old one.
        let staged = store.path().join("g1").join(CARRIED_DIR);
        fs::create_dir_all(&staged).unwrap();
        fs::write(staged.join("queue.sbx"), b"sealed for g1").unwrap();
        drop(store);
        let (mut store, _) = Store::open(root.path(), &account, "pw", hardware.clone()).unwrap();
        assert_eq!(fs::read(&queue).unwrap(), sealed);

        // After: `current` names the new folder and the file has not moved out.
        store.protect("pw", &[], &["queue.sbx"]).unwrap();
        let staged = store.generation_dir().join(CARRIED_DIR);
        fs::create_dir_all(&staged).unwrap();
        fs::rename(&queue, staged.join("queue.sbx")).unwrap();
        fs::write(&queue, &sealed).unwrap();
        drop(store);
        let (store, _) = Store::open(root.path(), &account, "pw", hardware).unwrap();
        assert_eq!(
            store
                .blob_sealer()
                .open("queue.sbx", &fs::read(&queue).unwrap())
                .unwrap(),
            b"uploads"
        );
    }

    #[test]
    fn a_new_password_or_name_keeps_the_chip_and_never_drops_it() {
        let root = tempfile::tempdir().unwrap();
        let chip = FakeChip::new(1);
        let mut store = protected(root.path(), &chip);
        let first = store.hardware_key.clone();
        store.rekey("new", &EVERYTHING).unwrap();
        assert_ne!(store.hardware_key, first);
        store.rename("new", "grace", &EVERYTHING).unwrap();
        assert_eq!(suite_on_disk(&store), LOCAL_STORAGE_HARDWARE_KDF);

        chip.broken.store(true, Ordering::Relaxed);
        assert!(matches!(
            store.rekey("newer", &EVERYTHING),
            Err(StoreError::Hardware(_))
        ));
        chip.broken.store(false, Ordering::Relaxed);
        drop(store);
        let (store, _) = Store::open(root.path(), &entry(&identity()), "new", Some(chip)).unwrap();
        assert_eq!(store.identity().username, "grace");
        assert_eq!(store.read(VAULT_RECORD).unwrap().unwrap(), b"vault");
    }

    #[test]
    fn a_chip_that_fails_does_not_stop_a_new_account_or_password() {
        let root = tempfile::tempdir().unwrap();
        let chip = FakeChip::new(1);
        chip.broken.store(true, Ordering::Relaxed);
        let mut store =
            Store::create(root.path(), identity(), "pw", b"device", Some(chip.clone())).unwrap();
        assert_eq!(suite_on_disk(&store), LOCAL_STORAGE_KDF);
        assert!(store.can_protect());
        store.rekey("new", &[]).unwrap();
        assert_eq!(suite_on_disk(&store), LOCAL_STORAGE_KDF);
        chip.broken.store(false, Ordering::Relaxed);
        store.rekey("newer", &[]).unwrap();
        assert_eq!(suite_on_disk(&store), LOCAL_STORAGE_HARDWARE_KDF);
    }

    #[cfg(unix)]
    fn mode(path: &Path) -> u32 {
        use std::os::unix::fs::PermissionsExt;
        fs::metadata(path).unwrap().permissions().mode() & 0o777
    }

    #[cfg(unix)]
    #[test]
    fn what_the_store_writes_is_closed_to_other_users() {
        let temp = tempfile::tempdir().unwrap();
        // Not there yet: `tempdir` itself is already private.
        let root = temp.path().join("data");
        let identity = identity();
        let mut store = Store::create(&root, identity.clone(), "pw", b"device", None).unwrap();
        store.write(VAULT_RECORD, b"vault").unwrap();
        remember_account(&root, entry(&identity)).unwrap();

        let account = store.path().to_path_buf();
        for dir in [&root, &account, &account.join("g0")] {
            assert_eq!(mode(dir), 0o700, "{}", dir.display());
        }
        for file in [
            root.join("accounts.json"),
            account.join("lock"),
            account.join(CURRENT_FILE),
            account.join("g0").join(DEVICE_RECORD),
            account.join("g0").join(VAULT_RECORD),
        ] {
            assert_eq!(mode(&file), 0o600, "{}", file.display());
        }

        store.rekey("new", &[VAULT_RECORD]).unwrap();
        assert_eq!(mode(&account.join("g1")), 0o700);
        assert_eq!(mode(&account.join("g1").join(VAULT_RECORD)), 0o600);
    }

    #[cfg(unix)]
    #[test]
    fn opening_closes_an_account_folder_an_older_version_left_open() {
        use std::os::unix::fs::PermissionsExt;
        let root = tempfile::tempdir().unwrap();
        let identity = identity();
        let store = Store::create(root.path(), identity.clone(), "pw", b"device", None).unwrap();
        let account = store.path().to_path_buf();
        drop(store);
        fs::set_permissions(&account, fs::Permissions::from_mode(0o755)).unwrap();

        Store::open(root.path(), &entry(&identity), "pw", None).unwrap();
        assert_eq!(mode(&account), 0o700);
    }

    #[test]
    fn a_private_write_replaces_a_leftover_file() {
        let root = tempfile::tempdir().unwrap();
        let path = root.path().join("staged");
        fs::write(&path, b"a longer leftover").unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).unwrap();
        }
        write_private(&path, b"new").unwrap();
        assert_eq!(fs::read(&path).unwrap(), b"new");
        #[cfg(unix)]
        assert_eq!(mode(&path), 0o600);
    }

    #[test]
    fn the_accounts_index_remembers_and_forgets() {
        let root = tempfile::tempdir().unwrap();
        let identity = identity();
        assert!(read_accounts(root.path()).is_empty());
        remember_account(root.path(), entry(&identity)).unwrap();
        remember_account(root.path(), entry(&identity)).unwrap();
        assert_eq!(read_accounts(root.path()), vec![entry(&identity)]);
        forget_account(root.path(), identity.account_id).unwrap();
        assert!(read_accounts(root.path()).is_empty());
    }
}
