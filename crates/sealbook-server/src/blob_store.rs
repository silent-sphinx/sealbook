//! Attachment chunk files on disk.
//!
//! Each chunk is one immutable file under a random name that says nothing about
//! whose it is, sealed under its attachment's blob key. The database keeps the
//! name and the wrapped key; the master key that unwraps them lives in a file
//! of its own. Nothing a client sends ever becomes part of a path.

use std::collections::HashSet;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use anyhow::{bail, Context};
use rand::RngCore;
use sqlx::{Pool, Sqlite};
use zeroize::Zeroize;

use sealbook_crypto::{
    ct_eq, open_blob, seal_blob, unwrap_blob_key, wrap_blob_key, BlobKey, BlobOwner, StorageKey,
    BLOB_ID_LEN, BLOB_OVERHEAD, NONCE_LEN, STORAGE_KEY_LEN,
};
use sealbook_protocol::{ATTACHMENT_CHUNK_SIZE, ATTACHMENT_CHUNK_TAG_LEN};

/// Which master key a wrap was made under, so that a later key rotation can
/// tell the rewrapped rows from the rest.
pub(crate) const STORAGE_KEY_ID: i64 = 1;
const DEFAULT_MIN_FREE_BYTES: u64 = 1 << 30;
const DEFAULT_SNAPSHOT_INTERVAL: Duration = Duration::from_secs(24 * 60 * 60);
const MIN_GC_GRACE: Duration = Duration::from_secs(48 * 60 * 60);
/// Age past which a file no row points at is taken to be a write that never
/// finished.
pub(crate) const ORPHAN_AGE: Duration = Duration::from_secs(60 * 60);
const MAX_BLOB_LEN: usize =
    BLOB_OVERHEAD + NONCE_LEN + ATTACHMENT_CHUNK_SIZE + ATTACHMENT_CHUNK_TAG_LEN;
const TMP_DIR: &str = "tmp";
const STORE_ID_FILE: &str = "store-id";
const META_STORE_ID: &str = "blob_store_id";
const META_KEY_CHECK: &str = "smk_check";

/// Where attachment files, the storage master key and database snapshots live.
#[derive(Clone, Debug)]
pub struct StorageConfig {
    pub data_dir: PathBuf,
    pub blob_dir: PathBuf,
    pub key_file: PathBuf,
    /// New attachments are refused below this, so uploads cannot fill the
    /// volume the database is on.
    pub min_free_bytes: u64,
    /// How often a consistent copy of the database is written for backups.
    /// Zero disables it.
    pub snapshot_interval: Duration,
    /// Refuse a master key kept inside the data directory, where a copy of the
    /// volume would carry it along with everything it protects.
    pub require_external_key: bool,
}

impl StorageConfig {
    /// The layout used when nothing is configured: everything beside the
    /// database.
    pub fn beside(db_path: &str) -> Self {
        let data_dir = Path::new(db_path)
            .parent()
            .filter(|parent| !parent.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."))
            .to_path_buf();
        Self::under(data_dir)
    }

    fn under(data_dir: PathBuf) -> Self {
        Self {
            blob_dir: data_dir.join("blobs"),
            key_file: data_dir.join("keys").join("storage.key"),
            data_dir,
            min_free_bytes: DEFAULT_MIN_FREE_BYTES,
            snapshot_interval: DEFAULT_SNAPSHOT_INTERVAL,
            require_external_key: false,
        }
    }

    pub fn from_env(db_path: &str) -> anyhow::Result<Self> {
        fn number(name: &str, default: u64) -> anyhow::Result<u64> {
            match std::env::var(name) {
                Ok(value) => value
                    .trim()
                    .parse()
                    .with_context(|| format!("{name} must be a whole number")),
                Err(_) => Ok(default),
            }
        }
        let mut config = match std::env::var_os("SEALBOOK_DATA_DIR") {
            Some(dir) => Self::under(dir.into()),
            None => Self::beside(db_path),
        };
        if let Some(dir) = std::env::var_os("SEALBOOK_BLOB_DIR") {
            config.blob_dir = dir.into();
        }
        if let Some(file) = std::env::var_os("SEALBOOK_STORAGE_KEY_FILE") {
            config.key_file = file.into();
        }
        config.min_free_bytes = number("SEALBOOK_MIN_FREE_BYTES", DEFAULT_MIN_FREE_BYTES)?;
        config.snapshot_interval = Duration::from_secs(number(
            "SEALBOOK_SNAPSHOT_INTERVAL",
            DEFAULT_SNAPSHOT_INTERVAL.as_secs(),
        )?);
        let colocated = crate::settings::flag("SEALBOOK_STORAGE_KEY_COLOCATED")?;
        config.require_external_key = crate::is_production()? && !colocated;
        Ok(config)
    }

    pub(crate) fn snapshot_dir(&self) -> PathBuf {
        self.data_dir.join("snapshot")
    }

    /// How long a deleted attachment's files are kept. Longer than the gap
    /// between snapshots, so a backup of the latest snapshot finds every file
    /// the snapshot names.
    pub(crate) fn gc_grace(&self) -> Duration {
        MIN_GC_GRACE.max(self.snapshot_interval * 2)
    }
}

pub(crate) struct BlobStore {
    root: PathBuf,
    master: StorageKey,
    min_free_bytes: u64,
}

impl std::fmt::Debug for BlobStore {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("BlobStore")
            .field("root", &self.root)
            .finish_non_exhaustive()
    }
}

impl BlobStore {
    /// Checks everything that can be checked without the database, so that a
    /// bad setting stops the server before a migration has changed anything.
    pub(crate) fn preflight(config: &StorageConfig) -> anyhow::Result<()> {
        create_private_dir_all(&config.blob_dir)?;
        create_private_child(&config.blob_dir, TMP_DIR)?;
        check_layout(&config.blob_dir)?;
        if config.require_external_key {
            refuse_colocated_key(config)?;
        }
        if config.key_file.exists() {
            read_key(&config.key_file)?;
        }
        Ok(())
    }

    /// Loads the master key, or creates it for a database that has nothing
    /// wrapped yet, and ties the blob directory to this database.
    pub(crate) async fn open(config: &StorageConfig, db: &Pool<Sqlite>) -> anyhow::Result<Self> {
        Self::preflight(config)?;
        bind_to_database(&config.blob_dir, db).await?;

        let wrapped: bool = sqlx::query_scalar(
            "SELECT EXISTS (SELECT 1 FROM attachments WHERE storage_wrap IS NOT NULL)",
        )
        .fetch_one(db)
        .await?;
        let master = if config.key_file.exists() {
            read_key(&config.key_file)?
        } else if wrapped {
            bail!(
                "no storage key at {}: this database holds attachments sealed under one. \
                 Restore the key file; a new key cannot open them",
                config.key_file.display()
            );
        } else {
            create_key(&config.key_file)?
        };
        let check = master.check_value()?;
        if wrapped {
            let stored = meta(db, META_KEY_CHECK).await?;
            if !stored.is_some_and(|stored| ct_eq(&stored, &check)) {
                bail!(
                    "the storage key at {} is not the one this database's attachments \
                     were sealed under",
                    config.key_file.display()
                );
            }
        }
        set_meta(db, META_KEY_CHECK, &check).await?;

        Ok(Self {
            root: config.blob_dir.clone(),
            master,
            min_free_bytes: config.min_free_bytes,
        })
    }

    pub(crate) fn new_key(&self, owner: &BlobOwner) -> anyhow::Result<Vec<u8>> {
        Ok(wrap_blob_key(&self.master, &BlobKey::generate(), owner)?)
    }

    fn unwrap(&self, wrap: &[u8], owner: &BlobOwner) -> anyhow::Result<BlobKey> {
        unwrap_blob_key(&self.master, wrap, owner).context("unwrap a blob key")
    }

    fn path(&self, name: &str) -> PathBuf {
        self.root.join(&name[..2]).join(&name[2..4]).join(name)
    }

    /// Seals `plaintext` into a new file and returns its name. The file is
    /// durable when this returns, so the row naming it can be committed.
    pub(crate) fn write(
        &self,
        wrap: &[u8],
        owner: &BlobOwner,
        chunk_index: u32,
        plaintext: &[u8],
    ) -> anyhow::Result<String> {
        let mut id = [0u8; BLOB_ID_LEN];
        rand::thread_rng().fill_bytes(&mut id);
        let name = hex::encode(id);
        let sealed = seal_blob(
            &self.unwrap(wrap, owner)?,
            owner,
            &id,
            chunk_index,
            plaintext,
        )?;

        let first = create_private_child(&self.root, &name[..2])?;
        let shard = create_private_child(&first, &name[2..4])?;
        let temporary = self.root.join(TMP_DIR).join(&name);
        let written = (|| -> io::Result<()> {
            let mut file = new_private_file(&temporary)?;
            file.write_all(&sealed)?;
            // A fixed time, so the file system does not record when each chunk
            // arrived and so which ones were uploaded together.
            file.set_times(
                fs::FileTimes::new()
                    .set_accessed(UNIX_EPOCH)
                    .set_modified(UNIX_EPOCH),
            )?;
            file.sync_all()?;
            fs::rename(&temporary, self.path(&name))?;
            sync_dir(&shard)
        })();
        if let Err(error) = written {
            let _ = fs::remove_file(&temporary);
            return Err(error).context("write an attachment file");
        }
        Ok(name)
    }

    pub(crate) fn read(
        &self,
        wrap: &[u8],
        owner: &BlobOwner,
        chunk_index: u32,
        name: &str,
    ) -> anyhow::Result<Vec<u8>> {
        let id = parse_name(name).context("a malformed attachment file name")?;
        let mut options = OpenOptions::new();
        options.read(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.custom_flags(rustix::fs::OFlags::NOFOLLOW.bits() as i32);
        }
        let mut sealed = Vec::new();
        options
            .open(self.path(name))
            .context("open an attachment file")?
            .take(MAX_BLOB_LEN as u64 + 1)
            .read_to_end(&mut sealed)?;
        if sealed.len() > MAX_BLOB_LEN {
            bail!("an attachment file is larger than any chunk");
        }
        open_blob(&self.unwrap(wrap, owner)?, owner, &id, chunk_index, &sealed)
            .context("an attachment file does not match its record")
    }

    /// Removes a file. One that is already gone is not an error.
    pub(crate) fn remove(&self, name: &str) -> io::Result<()> {
        if parse_name(name).is_none() {
            return Ok(());
        }
        match fs::remove_file(self.path(name)) {
            Err(error) if error.kind() != io::ErrorKind::NotFound => Err(error),
            _ => Ok(()),
        }
    }

    pub(crate) fn free_space(&self) -> io::Result<u64> {
        free_space(&self.root)
    }

    /// Whether the volume can take `reserved` more bytes and still keep its
    /// floor of free space.
    pub(crate) fn has_room(&self, reserved: u64) -> io::Result<bool> {
        Ok(self.free_space()? >= self.min_free_bytes.saturating_add(reserved))
    }

    /// As [`Self::has_room`] for a rotation, which may use half of the floor. The
    /// rest is for the database to write it with.
    pub(crate) fn has_room_for_rotation(&self, reserved: u64) -> io::Result<bool> {
        Ok(self.free_space()? >= (self.min_free_bytes / 2).saturating_add(reserved))
    }

    /// A file for a request body that is still arriving. It has no name once
    /// this returns, so it is gone when closed, even by a crash.
    pub(crate) fn unnamed_file(&self) -> io::Result<File> {
        let path = self
            .root
            .join(TMP_DIR)
            .join(uuid::Uuid::new_v4().to_string());
        let file = new_private_file(&path)?;
        fs::remove_file(&path)?;
        Ok(file)
    }

    pub(crate) fn min_free_bytes(&self) -> u64 {
        self.min_free_bytes
    }

    /// Unlinks the files of attachments deleted at least `grace` ago. Their
    /// keys went with their rows, so they have been unreadable since then.
    pub(crate) async fn collect_garbage(
        &self,
        db: &Pool<Sqlite>,
        grace: Duration,
    ) -> anyhow::Result<u64> {
        let cutoff = crate::now().saturating_sub(grace.as_secs() as i64);
        let names: Vec<String> =
            sqlx::query_scalar("SELECT blob_id FROM blob_gc WHERE queued_at <= ?")
                .bind(cutoff)
                .fetch_all(db)
                .await?;
        let mut removed = 0;
        for name in names {
            if let Err(error) = self.remove(&name) {
                tracing::warn!(%error, "removing a deleted attachment file failed; will retry");
                continue;
            }
            sqlx::query("DELETE FROM blob_gc WHERE blob_id = ?")
                .bind(&name)
                .execute(db)
                .await?;
            removed += 1;
        }
        Ok(removed)
    }

    /// Removes files no row points at, left by a crash between writing a file
    /// and committing its row.
    pub(crate) async fn remove_orphans(
        &self,
        db: &Pool<Sqlite>,
        min_age: Duration,
    ) -> anyhow::Result<u64> {
        // Listed before the rows are read, so a file committed in between is
        // found among them rather than taken for an orphan.
        let files = self.files()?;
        let known: HashSet<String> = sqlx::query_scalar(
            "SELECT blob_id FROM attachment_chunks WHERE blob_id IS NOT NULL
             UNION SELECT blob_id FROM blob_gc",
        )
        .fetch_all(db)
        .await?
        .into_iter()
        .collect();
        let mut removed = 0;
        for (name, path) in files {
            if !known.contains(&name) && older_than(&path, min_age) {
                fs::remove_file(path)?;
                removed += 1;
            }
        }
        Ok(removed)
    }

    /// How many chunks of committed attachments have no file.
    pub(crate) async fn missing_files(&self, db: &Pool<Sqlite>) -> anyhow::Result<usize> {
        let names: Vec<String> = sqlx::query_scalar(
            "SELECT c.blob_id FROM attachment_chunks c
             JOIN attachments a ON a.account_id = c.account_id
                AND a.collection_id = c.collection_id
                AND a.attachment_id = c.attachment_id
             WHERE a.state = 'committed' AND c.blob_id IS NOT NULL",
        )
        .fetch_all(db)
        .await?;
        Ok(names
            .iter()
            .filter(|name| parse_name(name).is_none() || !self.path(name).is_file())
            .count())
    }

    /// Opens every chunk of every committed attachment, returning how many
    /// there are and how many did not open.
    pub(crate) async fn verify_files(&self, db: &Pool<Sqlite>) -> anyhow::Result<(usize, usize)> {
        let rows: Vec<(String, String, String, i64, String, Vec<u8>)> = sqlx::query_as(
            "SELECT c.account_id, c.collection_id, c.attachment_id, c.chunk_index,
                    c.blob_id, a.storage_wrap
             FROM attachment_chunks c
             JOIN attachments a ON a.account_id = c.account_id
                AND a.collection_id = c.collection_id
                AND a.attachment_id = c.attachment_id
             WHERE a.state = 'committed'",
        )
        .fetch_all(db)
        .await?;
        let failed = rows
            .iter()
            .filter(
                |(account_id, collection_id, attachment_id, index, name, wrap)| {
                    let owner = BlobOwner {
                        account_id,
                        collection_id,
                        attachment_id,
                    };
                    parse_name(name).is_none()
                        || self.read(wrap, &owner, *index as u32, name).is_err()
                },
            )
            .count();
        Ok((rows.len(), failed))
    }

    /// Every chunk file and unfinished write, as `(name, path)`.
    fn files(&self) -> io::Result<Vec<(String, PathBuf)>> {
        let mut found = Vec::new();
        for first in shard_dirs(&self.root)? {
            for second in shard_dirs(&first)? {
                collect_files(&second, &mut found)?;
            }
        }
        collect_files(&self.root.join(TMP_DIR), &mut found)?;
        Ok(found)
    }
}

fn collect_files(dir: &Path, into: &mut Vec<(String, PathBuf)>) -> io::Result<()> {
    for entry in fs::read_dir(dir)? {
        let entry = entry?;
        let Ok(name) = entry.file_name().into_string() else {
            continue;
        };
        // Only names this server makes, so nothing else is ever deleted.
        if parse_name(&name).is_some() && entry.file_type()?.is_file() {
            into.push((name, entry.path()));
        }
    }
    Ok(())
}

fn is_lower_hex(text: &str) -> bool {
    text.bytes()
        .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

fn parse_name(name: &str) -> Option<[u8; BLOB_ID_LEN]> {
    if !is_lower_hex(name) {
        return None;
    }
    hex::decode(name).ok()?.try_into().ok()
}

fn shard_dirs(parent: &Path) -> io::Result<Vec<PathBuf>> {
    let mut dirs = Vec::new();
    for entry in fs::read_dir(parent)? {
        let entry = entry?;
        let name = entry.file_name();
        if name
            .to_str()
            .is_some_and(|name| name.len() == 2 && is_lower_hex(name))
        {
            dirs.push(entry.path());
        }
    }
    Ok(dirs)
}

/// Refuses a blob tree that could send a write somewhere else.
fn check_layout(root: &Path) -> anyhow::Result<()> {
    check_private_dir(root)?;
    check_private_dir(&root.join(TMP_DIR))?;
    for first in shard_dirs(root)? {
        check_private_dir(&first)?;
        for second in shard_dirs(&first)? {
            check_private_dir(&second)?;
        }
    }
    Ok(())
}

fn check_private_dir(dir: &Path) -> anyhow::Result<()> {
    let metadata =
        fs::symlink_metadata(dir).with_context(|| format!("inspect {}", dir.display()))?;
    if !metadata.is_dir() {
        bail!(
            "{} must be a directory, not a link or a file",
            dir.display()
        );
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if metadata.uid() != rustix::process::geteuid().as_raw() {
            bail!("{} is not owned by the server's user", dir.display());
        }
        if metadata.mode() & 0o777 != 0o700 {
            bail!("{} must have mode 0700", dir.display());
        }
    }
    Ok(())
}

/// Creates one directory, private from the start, or checks the one there.
fn create_private_child(parent: &Path, name: &str) -> anyhow::Result<PathBuf> {
    let dir = parent.join(name);
    match fs::create_dir(&dir) {
        Ok(()) => {
            set_mode(&dir, 0o700)?;
            sync_dir(parent)?;
        }
        Err(error) if error.kind() == io::ErrorKind::AlreadyExists => check_private_dir(&dir)?,
        Err(error) => return Err(error).with_context(|| format!("create {}", dir.display())),
    }
    Ok(dir)
}

/// Like [`create_private_child`], creating any missing parents first.
pub(crate) fn create_private_dir_all(dir: &Path) -> anyhow::Result<()> {
    if fs::symlink_metadata(dir).is_err() {
        fs::create_dir_all(dir).with_context(|| format!("create {}", dir.display()))?;
        set_mode(dir, 0o700)?;
    }
    check_private_dir(dir)
}

pub(crate) fn set_mode(path: &Path, mode: u32) -> io::Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(path, fs::Permissions::from_mode(mode))?;
    }
    #[cfg(not(unix))]
    let _ = (path, mode);
    Ok(())
}

pub(crate) fn sync_dir(dir: &Path) -> io::Result<()> {
    #[cfg(unix)]
    File::open(dir)?.sync_all()?;
    #[cfg(not(unix))]
    let _ = dir;
    Ok(())
}

fn new_private_file(path: &Path) -> io::Result<File> {
    let mut options = OpenOptions::new();
    options.read(true).write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    options.open(path)
}

/// Age by the inode change time: the modification time is deliberately fixed.
fn older_than(path: &Path, age: Duration) -> bool {
    let Ok(metadata) = fs::symlink_metadata(path) else {
        return false;
    };
    #[cfg(unix)]
    let changed = {
        use std::os::unix::fs::MetadataExt;
        UNIX_EPOCH + Duration::from_secs(metadata.ctime().max(0) as u64)
    };
    #[cfg(not(unix))]
    let changed = metadata.created().unwrap_or(UNIX_EPOCH);
    SystemTime::now()
        .duration_since(changed)
        .is_ok_and(|elapsed| elapsed >= age)
}

fn free_space(path: &Path) -> io::Result<u64> {
    #[cfg(unix)]
    {
        let stat = rustix::fs::statvfs(path)?;
        Ok(stat.f_bavail.saturating_mul(stat.f_frsize))
    }
    #[cfg(not(unix))]
    {
        let _ = path;
        Ok(u64::MAX)
    }
}

fn refuse_colocated_key(config: &StorageConfig) -> anyhow::Result<()> {
    // Compared as resolved paths, so a link into the data directory does not
    // pass for a location outside it.
    let key = resolve(&config.key_file)?;
    for dir in [&config.data_dir, &config.blob_dir] {
        if key.starts_with(resolve(dir)?) {
            bail!(
                "the storage key {} is inside {}, so a copy of that directory would carry \
                 the key with the data it protects. Point SEALBOOK_STORAGE_KEY_FILE \
                 somewhere else, such as a Docker secret, or set \
                 SEALBOOK_STORAGE_KEY_COLOCATED=1 to accept this",
                config.key_file.display(),
                dir.display()
            );
        }
    }
    Ok(())
}

/// Canonicalises as much of `path` as exists.
fn resolve(path: &Path) -> io::Result<PathBuf> {
    let absolute = std::path::absolute(path)?;
    let mut existing = absolute.as_path();
    let mut rest = Vec::new();
    while !existing.exists() {
        let (Some(parent), Some(name)) = (existing.parent(), existing.file_name()) else {
            break;
        };
        rest.push(name.to_owned());
        existing = parent;
    }
    let mut resolved = existing.canonicalize()?;
    resolved.extend(rest.into_iter().rev());
    Ok(resolved)
}

/// Refuses a secret file that other users can read or change. Group read is
/// allowed: it is how a secret owned by root is commonly shared with a server
/// that does not run as root.
pub(crate) fn check_key_mode(
    name: &str,
    path: &Path,
    metadata: &fs::Metadata,
) -> anyhow::Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let mode = metadata.mode() & 0o777;
        if mode & 0o027 != 0 {
            bail!(
                "the {name} {} has mode {mode:04o}, which lets other users read or \
                 change it. Run chmod 400 on it, or set the mode where the secret is defined",
                path.display()
            );
        }
    }
    #[cfg(not(unix))]
    let _ = (name, path, metadata);
    Ok(())
}

/// The key file is 64 hex characters, so that it can be kept in a password
/// manager and typed back.
fn read_key(path: &Path) -> anyhow::Result<StorageKey> {
    let reading = || format!("read the storage key {}", path.display());
    let mut file = File::open(path).with_context(reading)?;
    let metadata = file.metadata().with_context(reading)?;
    check_key_mode("storage key", path, &metadata)?;
    // Sized up front, so that growing it does not leave copies of the key behind.
    let mut text = Vec::with_capacity(metadata.len() as usize + 1);
    file.read_to_end(&mut text).with_context(reading)?;
    let mut bytes = [0u8; STORAGE_KEY_LEN];
    let decoded = hex::decode_to_slice(text.trim_ascii(), &mut bytes);
    text.zeroize();
    let key = decoded.map(|()| StorageKey::from_bytes(bytes));
    bytes.zeroize();
    key.map_err(|_| {
        anyhow::anyhow!(
            "the storage key {} must be {} hexadecimal characters",
            path.display(),
            STORAGE_KEY_LEN * 2
        )
    })
}

fn create_key(path: &Path) -> anyhow::Result<StorageKey> {
    let key = StorageKey::generate();
    if let Some(parent) = path
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty() && !parent.exists())
    {
        fs::create_dir_all(parent)?;
        set_mode(parent, 0o700)?;
    }
    let mut text = hex::encode(key.as_bytes());
    text.push('\n');
    let written = new_private_file(path).and_then(|mut file| {
        file.write_all(text.as_bytes())?;
        file.sync_all()
    });
    text.zeroize();
    written.with_context(|| format!("create the storage key {}", path.display()))?;
    if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
        sync_dir(parent)?;
    }
    tracing::warn!(
        path = %path.display(),
        "created a new storage key; keep a copy somewhere safe, attachments cannot be \
         recovered without it"
    );
    Ok(key)
}

/// Ties the blob directory to one database. Without this, starting against an
/// empty or wrong database would make every file look orphaned and be deleted.
async fn bind_to_database(root: &Path, db: &Pool<Sqlite>) -> anyhow::Result<()> {
    let recorded = meta(db, META_STORE_ID).await?.map(hex::encode);
    let marker = root.join(STORE_ID_FILE);
    let present = match fs::read_to_string(&marker) {
        Ok(text) => Some(text.trim().to_string()),
        Err(error) if error.kind() == io::ErrorKind::NotFound => None,
        Err(error) => return Err(error).context("read the blob directory's id"),
    };
    let mismatch = || {
        anyhow::anyhow!(
            "{} holds the attachment files of another database. Check SEALBOOK_DB and \
             SEALBOOK_BLOB_DIR; nothing has been deleted",
            root.display()
        )
    };
    match (&recorded, &present) {
        (Some(recorded), Some(present)) if recorded == present => return Ok(()),
        (_, Some(_)) => return Err(mismatch()),
        (_, None) => {}
    }
    for first in shard_dirs(root)? {
        for second in shard_dirs(&first)? {
            if fs::read_dir(second)?.next().is_some() {
                return Err(mismatch());
            }
        }
    }
    let id = match recorded {
        Some(id) => id,
        None => {
            let mut id = [0u8; 16];
            rand::thread_rng().fill_bytes(&mut id);
            set_meta(db, META_STORE_ID, &id).await?;
            hex::encode(id)
        }
    };
    let mut file = new_private_file(&marker)?;
    file.write_all(id.as_bytes())?;
    file.sync_all()?;
    sync_dir(root)?;
    Ok(())
}

async fn meta(db: &Pool<Sqlite>, key: &str) -> Result<Option<Vec<u8>>, sqlx::Error> {
    sqlx::query_scalar("SELECT v FROM meta WHERE k = ?")
        .bind(key)
        .fetch_optional(db)
        .await
}

async fn set_meta(db: &Pool<Sqlite>, key: &str, value: &[u8]) -> Result<(), sqlx::Error> {
    sqlx::query("INSERT OR REPLACE INTO meta (k, v) VALUES (?, ?)")
        .bind(key)
        .bind(value)
        .execute(db)
        .await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::db::{checkpoint_wal, migrate, open_db};

    struct Fixture {
        dir: PathBuf,
        config: StorageConfig,
        db: Pool<Sqlite>,
        blobs: BlobStore,
    }

    impl Drop for Fixture {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.dir);
        }
    }

    const OWNER: BlobOwner<'static> = BlobOwner {
        account_id: "acct",
        collection_id: "coll",
        attachment_id: "att",
    };

    fn temp_dir() -> PathBuf {
        let dir = std::env::temp_dir().join(format!("sealbook-blobs-{}", uuid::Uuid::new_v4()));
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    async fn database(dir: &Path, name: &str) -> Pool<Sqlite> {
        open_db(dir.join(name).to_str().unwrap()).await.unwrap()
    }

    async fn fixture() -> Fixture {
        let dir = temp_dir();
        let config = StorageConfig::beside(dir.join("sealbook.db").to_str().unwrap());
        let db = database(&dir, "sealbook.db").await;
        let blobs = migrate(&db, &config).await.unwrap();
        Fixture {
            dir,
            config,
            db,
            blobs,
        }
    }

    /// An account with one attachment of one chunk, returning the file's name
    /// and the wrapped key.
    async fn attachment(f: &Fixture, state: &str) -> (String, Vec<u8>) {
        let wrap = f.blobs.new_key(&OWNER).unwrap();
        let name = f.blobs.write(&wrap, &OWNER, 0, b"chunk").unwrap();
        for statement in [
            "INSERT INTO accounts (id, username, opaque_record, created_at)
             VALUES ('acct', 'acct', X'', 0)",
            "INSERT INTO collections (id, account_id, kind, created_at)
             VALUES ('coll', 'acct', 'vault', 0)",
        ] {
            sqlx::query(statement).execute(&f.db).await.unwrap();
        }
        sqlx::query(
            "INSERT INTO attachments
             (account_id, collection_id, attachment_id, state, chunk_size, chunk_count,
              total_ciphertext_size, created_at, storage_wrap, storage_key_id)
             VALUES ('acct', 'coll', 'att', ?, 5, 1, 5, 0, ?, 1)",
        )
        .bind(state)
        .bind(&wrap)
        .execute(&f.db)
        .await
        .unwrap();
        sqlx::query(
            "INSERT INTO attachment_chunks
             (account_id, collection_id, attachment_id, chunk_index, blob_id, ciphertext_size)
             VALUES ('acct', 'coll', 'att', 0, ?, 5)",
        )
        .bind(&name)
        .execute(&f.db)
        .await
        .unwrap();
        (name, wrap)
    }

    async fn queued(db: &Pool<Sqlite>) -> Vec<String> {
        sqlx::query_scalar("SELECT blob_id FROM blob_gc")
            .fetch_all(db)
            .await
            .unwrap()
    }

    #[tokio::test]
    async fn every_way_of_deleting_an_attachment_queues_its_file() {
        for delete in [
            "DELETE FROM attachments",
            "DELETE FROM collections",
            "DELETE FROM accounts",
        ] {
            let f = fixture().await;
            let (name, _) = attachment(&f, "committed").await;
            sqlx::query(delete).execute(&f.db).await.unwrap();
            assert_eq!(queued(&f.db).await, vec![name], "{delete}");
            let (account, size): (String, i64) =
                sqlx::query_as("SELECT account_id, ciphertext_size FROM blob_gc")
                    .fetch_one(&f.db)
                    .await
                    .unwrap();
            assert_eq!((account.as_str(), size), ("acct", 5), "{delete}");
        }
        let f = fixture().await;
        let (name, _) = attachment(&f, "pending").await;
        crate::attachments::sweep_pending_attachments(&f.db)
            .await
            .unwrap();
        assert_eq!(queued(&f.db).await, vec![name]);
    }

    #[tokio::test]
    async fn an_upload_still_receiving_chunks_is_not_swept_for_its_age() {
        let f = fixture().await;
        attachment(&f, "pending").await;
        let now = crate::now();
        sqlx::query("UPDATE attachments SET created_at = 1, last_activity_at = ?")
            .bind(now)
            .execute(&f.db)
            .await
            .unwrap();
        let swept = crate::attachments::sweep_pending_attachments(&f.db)
            .await
            .unwrap();
        assert_eq!(swept, 0, "an old upload with recent activity was swept");

        sqlx::query("UPDATE attachments SET last_activity_at = 1")
            .execute(&f.db)
            .await
            .unwrap();
        let swept = crate::attachments::sweep_pending_attachments(&f.db)
            .await
            .unwrap();
        assert_eq!(swept, 1, "an idle upload was kept");
    }

    #[tokio::test]
    async fn a_deleted_file_is_kept_for_the_grace_period_and_no_longer() {
        let f = fixture().await;
        let (name, _) = attachment(&f, "committed").await;
        sqlx::query("DELETE FROM attachments")
            .execute(&f.db)
            .await
            .unwrap();

        let hour = Duration::from_secs(3600);
        assert_eq!(f.blobs.collect_garbage(&f.db, hour).await.unwrap(), 0);
        assert!(f.blobs.path(&name).is_file());
        assert_eq!(
            f.blobs
                .collect_garbage(&f.db, Duration::ZERO)
                .await
                .unwrap(),
            1
        );
        assert!(!f.blobs.path(&name).exists());
        assert!(queued(&f.db).await.is_empty());
    }

    #[tokio::test]
    async fn a_deleted_key_leaves_every_database_file() {
        let f = fixture().await;
        let (_, wrap) = attachment(&f, "committed").await;
        sqlx::query("DELETE FROM attachments")
            .execute(&f.db)
            .await
            .unwrap();
        checkpoint_wal(&f.db).await.unwrap();
        for suffix in ["", "-wal"] {
            let bytes = fs::read(f.dir.join(format!("sealbook.db{suffix}"))).unwrap_or_default();
            assert!(!bytes.windows(wrap.len()).any(|window| window == wrap));
        }
    }

    #[tokio::test]
    async fn only_old_files_no_row_names_are_orphans() {
        let f = fixture().await;
        let (named, wrap) = attachment(&f, "committed").await;
        let orphan = f.blobs.write(&wrap, &OWNER, 1, b"unfinished").unwrap();
        let stale = f
            .config
            .blob_dir
            .join(TMP_DIR)
            .join("00".repeat(BLOB_ID_LEN));
        fs::write(&stale, b"partial").unwrap();

        assert_eq!(
            f.blobs.remove_orphans(&f.db, ORPHAN_AGE).await.unwrap(),
            0,
            "a write that may still be in progress is left alone"
        );
        assert_eq!(
            f.blobs.remove_orphans(&f.db, Duration::ZERO).await.unwrap(),
            2
        );
        assert!(f.blobs.path(&named).is_file());
        assert!(!f.blobs.path(&orphan).exists() && !stale.exists());

        assert_eq!(f.blobs.missing_files(&f.db).await.unwrap(), 0);
        assert_eq!(f.blobs.verify_files(&f.db).await.unwrap(), (1, 0));
        fs::remove_file(f.blobs.path(&named)).unwrap();
        assert_eq!(f.blobs.missing_files(&f.db).await.unwrap(), 1);
        assert_eq!(f.blobs.verify_files(&f.db).await.unwrap(), (1, 1));
    }

    #[tokio::test]
    async fn another_database_cannot_take_over_the_blob_directory() {
        let f = fixture().await;
        let (name, _) = attachment(&f, "committed").await;
        let other = database(&f.dir, "other.db").await;
        let error = migrate(&other, &f.config).await.expect_err("refused");
        assert!(error.to_string().contains("another database"), "{error}");
        assert!(f.blobs.path(&name).is_file());

        // The same holds if the marker was lost and only the files remain.
        fs::remove_file(f.config.blob_dir.join(STORE_ID_FILE)).unwrap();
        let fresh = database(&f.dir, "fresh.db").await;
        assert!(migrate(&fresh, &f.config).await.is_err());
    }

    #[tokio::test]
    async fn a_missing_or_different_key_is_never_replaced() {
        let f = fixture().await;
        attachment(&f, "committed").await;
        let original = fs::read(&f.config.key_file).unwrap();
        assert_eq!(original.trim_ascii().len(), STORAGE_KEY_LEN * 2);

        fs::remove_file(&f.config.key_file).unwrap();
        let error = BlobStore::open(&f.config, &f.db)
            .await
            .expect_err("missing");
        assert!(error.to_string().contains("no storage key"), "{error}");
        assert!(!f.config.key_file.exists());

        fs::write(&f.config.key_file, "11".repeat(STORAGE_KEY_LEN)).unwrap();
        set_mode(&f.config.key_file, 0o600).unwrap();
        let error = BlobStore::open(&f.config, &f.db).await.expect_err("wrong");
        assert!(error.to_string().contains("not the one"), "{error}");

        fs::write(&f.config.key_file, "short").unwrap();
        assert!(BlobStore::preflight(&f.config).is_err());

        fs::write(&f.config.key_file, original).unwrap();
        BlobStore::open(&f.config, &f.db).await.unwrap();
    }

    #[test]
    fn a_key_inside_the_data_directory_can_be_refused() {
        let dir = temp_dir();
        let data = dir.join("data");
        fs::create_dir_all(&data).unwrap();
        let mut config = StorageConfig::beside(data.join("sealbook.db").to_str().unwrap());
        config.require_external_key = true;
        let error = BlobStore::preflight(&config).expect_err("colocated");
        assert!(error.to_string().contains("is inside"), "{error}");

        config.key_file = dir.join("secrets").join("storage.key");
        BlobStore::preflight(&config).unwrap();
        let _ = fs::remove_dir_all(dir);
    }

    #[cfg(unix)]
    #[test]
    fn a_redirected_or_open_blob_directory_is_refused() {
        let dir = temp_dir();
        let config = StorageConfig::beside(dir.join("sealbook.db").to_str().unwrap());
        BlobStore::preflight(&config).unwrap();

        let shard = config.blob_dir.join("ab");
        std::os::unix::fs::symlink(&dir, &shard).unwrap();
        assert!(BlobStore::preflight(&config).is_err(), "a linked shard");
        fs::remove_file(&shard).unwrap();

        set_mode(&config.blob_dir, 0o755).unwrap();
        assert!(BlobStore::preflight(&config).is_err(), "a readable root");
        let _ = fs::remove_dir_all(dir);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn a_storage_key_other_users_can_reach_is_refused() {
        let f = fixture().await;
        for mode in [0o644, 0o604, 0o602, 0o620] {
            set_mode(&f.config.key_file, mode).unwrap();
            let error = BlobStore::preflight(&f.config).expect_err("an open key");
            assert!(error.to_string().contains("chmod"), "{mode:o}: {error}");
            assert!(BlobStore::open(&f.config, &f.db).await.is_err(), "{mode:o}");
        }
        for mode in [0o400, 0o600, 0o440] {
            set_mode(&f.config.key_file, mode).unwrap();
            BlobStore::open(&f.config, &f.db).await.unwrap();
        }

        let link = f.dir.join("linked.key");
        std::os::unix::fs::symlink(&f.config.key_file, &link).unwrap();
        let mut linked = f.config.clone();
        linked.key_file = link;
        BlobStore::preflight(&linked).unwrap();
        set_mode(&f.config.key_file, 0o644).unwrap();
        assert!(
            BlobStore::preflight(&linked).is_err(),
            "an open key, linked"
        );
    }

    #[test]
    fn deleted_files_outlive_the_gap_between_snapshots() {
        let mut config = StorageConfig::beside("sealbook.db");
        assert_eq!(config.gc_grace(), MIN_GC_GRACE);
        config.snapshot_interval = Duration::from_secs(7 * 86_400);
        assert!(config.gc_grace() > config.snapshot_interval);
    }
}
