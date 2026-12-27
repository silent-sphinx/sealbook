//! Database lifecycle: opening the pool, the schema migrations, and the
//! one-time server secrets that are generated on first start.

use std::fs::OpenOptions;
use std::path::Path;
use std::time::Duration;

use anyhow::Context;
use rand::RngCore;
use sqlx::sqlite::{SqliteConnectOptions, SqliteJournalMode, SqlitePoolOptions, SqliteSynchronous};
use sqlx::{Connection, Pool, Row, Sqlite, SqliteConnection};

use sealbook_crypto::opaque::{
    deserialize_server_setup, dummy_server_record, new_server_setup, serialize_server_setup,
    OpaqueServerSetup,
};
use sealbook_crypto::BlobOwner;
use sealbook_crypto::{
    dummy_phrase_recovery_public, generate_device_hpke, DeviceHpkePublic, DeviceSigningPublic,
    DECOY_KEY_LEN, ED25519_PUBLIC_KEY_LEN, MLDSA65_PUBLIC_KEY_LEN,
};

use crate::blob_store::{
    create_private_dir_all, set_mode, sync_dir, BlobStore, StorageConfig, STORAGE_KEY_ID,
};

/// Chunks moved to disk per transaction, which bounds the memory the move
/// holds and the write-ahead log it grows.
const MOVE_BATCH: i64 = 8;

pub(crate) async fn open_db(path: &str) -> anyhow::Result<Pool<Sqlite>> {
    let db_path = Path::new(path);
    if let Some(parent) = db_path
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
    {
        std::fs::create_dir_all(parent)?;
    }
    if !db_path.exists() {
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(db_path)?;
        }
        #[cfg(not(unix))]
        {
            OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(db_path)?;
        }
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(db_path, std::fs::Permissions::from_mode(0o600))?;
    }
    let options = SqliteConnectOptions::new()
        .filename(path)
        .create_if_missing(true)
        .journal_mode(SqliteJournalMode::Wal)
        .synchronous(SqliteSynchronous::Full)
        .busy_timeout(Duration::from_secs(5))
        .foreign_keys(true)
        // Later deletes overwrite the freed content in place instead of leaving
        // it in a free page.
        .pragma("secure_delete", "ON");
    SqlitePoolOptions::new()
        .max_connections(5)
        .connect_with(options)
        .await
        .with_context(|| format!("open sqlite {path}"))
}

/// Opens `path`, brings it to `SCHEMA_VERSION`, and returns a pool for serving
/// with the attachment store that goes with it.
pub(crate) async fn open_migrated(
    path: &str,
    storage: &StorageConfig,
) -> anyhow::Result<(Pool<Sqlite>, BlobStore)> {
    BlobStore::preflight(storage)?;
    let migrating = open_db(path).await?;
    let result = migrate(&migrating, storage).await;
    migrating.close().await;
    let blobs = result?;
    let db = open_db(path).await?;
    scrub_deleted_key_material(&db).await;
    Ok((db, blobs))
}

const SCRUB_PENDING: &str = "scrub_pending";

/// Rewrites the database file when a migration has deleted key material, so the
/// deleted bytes are not left in free pages or in the WAL.
///
/// The flag is committed with the deletes, so a crash cannot leave the rows gone
/// and the scrub forgotten. A failure keeps the flag and the server keeps
/// serving: the rows are already unreachable through the database, and the next
/// start tries again.
async fn scrub_deleted_key_material(db: &Pool<Sqlite>) {
    let pending = match sqlx::query_scalar::<_, i64>("SELECT COUNT(*) FROM meta WHERE k = ?")
        .bind(SCRUB_PENDING)
        .fetch_one(db)
        .await
    {
        Ok(count) => count > 0,
        Err(error) => {
            tracing::error!(%error, "could not read the scrub flag; deleted key material may still be on disk");
            return;
        }
    };
    if !pending {
        return;
    }
    let started = std::time::Instant::now();
    match scrub(db).await {
        Ok(()) => {
            tracing::info!(
                elapsed_ms = started.elapsed().as_millis() as u64,
                "scrubbed deleted key material from the database file"
            );
        }
        Err(error) => {
            tracing::error!(%error, "could not scrub the database file: deleted key material is still on disk; it will be retried at the next start");
        }
    }
}

async fn scrub(db: &Pool<Sqlite>) -> anyhow::Result<()> {
    // One connection throughout: the pragma and the VACUUM must not interleave
    // with another connection's checkpoint.
    let mut conn = db.acquire().await?;
    truncate_wal(&mut conn).await?;
    sqlx::query("VACUUM").execute(&mut *conn).await?;
    // VACUUM in WAL mode writes its result into the WAL, so the old pages stay in
    // the main file until this checkpoint overwrites them.
    truncate_wal(&mut conn).await?;
    sqlx::query("DELETE FROM meta WHERE k = ?")
        .bind(SCRUB_PENDING)
        .execute(&mut *conn)
        .await?;
    Ok(())
}

/// `wal_checkpoint(TRUNCATE)` reports a reader that held it back as a result row,
/// not an error, so the row is what decides whether it finished.
async fn truncate_wal(conn: &mut sqlx::SqliteConnection) -> anyhow::Result<()> {
    let (busy, _, _): (i64, i64, i64) = sqlx::query_as("PRAGMA wal_checkpoint(TRUNCATE)")
        .fetch_one(&mut *conn)
        .await?;
    if busy != 0 {
        anyhow::bail!("another connection holds the write-ahead log open");
    }
    Ok(())
}

/// Schema version this build expects.
///
/// Stored in SQLite's `user_version` header field, which is transactional, so a
/// migration and the version bump that records it commit together or not at all.
/// Bump this and add a step to `migrate` when the schema changes.
pub(crate) const SCHEMA_VERSION: i64 = 8;

/// Brings the database up to `SCHEMA_VERSION`.
///
/// Each step runs at most once per database, in order, so a database at any
/// earlier version is carried forward one step at a time. A database from a
/// newer build is refused rather than opened hopefully, since this build would
/// silently ignore columns it does not know about.
pub(crate) async fn migrate(
    db: &Pool<Sqlite>,
    storage: &StorageConfig,
) -> anyhow::Result<BlobStore> {
    let version = schema_version(db).await?;
    if version > SCHEMA_VERSION {
        anyhow::bail!(
            "database is at schema version {version} but this build of \
             sealbook-server understands only {SCHEMA_VERSION}; run a newer build \
             against it rather than downgrading"
        );
    }
    if version >= SCHEMA_VERSION {
        tracing::info!(version, "database schema up to date");
        return BlobStore::open(storage, db).await;
    }
    if version < 1 {
        migrate_to_v1(db).await?;
    }
    if version < 2 {
        migrate_to_v2(db).await?;
    }
    if version < 3 {
        migrate_to_v3(db).await?;
    }
    if version < 4 {
        migrate_to_v4(db).await?;
    }
    let blobs = BlobStore::open(storage, db).await?;
    if version < 5 {
        move_chunks_to_disk(db, &blobs).await?;
        migrate_to_v5(db).await?;
    }
    if version < 6 {
        migrate_to_v6(db).await?;
    }
    if version < 7 {
        migrate_to_v7(db).await?;
    }
    migrate_to_v8(db).await?;
    Ok(blobs)
}

/// Logs what the database already holds.
///
/// The one startup line that distinguishes a fresh database from the wrong one:
/// the path alone does not, since a mistyped `SEALBOOK_DB` is created silently
/// rather than refused.
pub(crate) async fn log_contents(db: &Pool<Sqlite>) -> anyhow::Result<()> {
    async fn count(db: &Pool<Sqlite>, query: &'static str) -> anyhow::Result<i64> {
        Ok(sqlx::query_scalar::<_, i64>(query).fetch_one(db).await?)
    }
    tracing::info!(
        attachments = count(db, "SELECT COUNT(*) FROM attachments").await?,
        accounts = count(db, "SELECT COUNT(*) FROM accounts").await?,
        devices = count(db, "SELECT COUNT(*) FROM devices").await?,
        objects = count(db, "SELECT COUNT(*) FROM objects WHERE tombstone = 0").await?,
        sessions = count(db, "SELECT COUNT(*) FROM sessions").await?,
        "database contents"
    );
    Ok(())
}

/// Accounts the next protocol version cannot migrate in place. Both lists hold
/// account ids only, never usernames, so they are safe to log.
#[derive(Debug, Default, PartialEq, Eq)]
pub(crate) struct PreUpgradeReport {
    /// Accounts whose collection has no manifest, so a verified read of it is
    /// impossible.
    pub(crate) without_manifest: Vec<String>,
    /// Accounts with a live device that holds no key wrap. Wraps are replaced
    /// at each rotation, so a wrap that exists is a wrap at the current epoch.
    pub(crate) devices_without_wrap: Vec<String>,
}

impl PreUpgradeReport {
    pub(crate) fn is_clean(&self) -> bool {
        self.without_manifest.is_empty() && self.devices_without_wrap.is_empty()
    }
}

pub(crate) async fn pre_upgrade_report(db: &Pool<Sqlite>) -> Result<PreUpgradeReport, sqlx::Error> {
    let without_manifest = sqlx::query_scalar::<_, String>(
        "SELECT c.account_id FROM collections c
         WHERE NOT EXISTS (SELECT 1 FROM manifests m WHERE m.collection_id = c.id)
         ORDER BY c.account_id",
    )
    .fetch_all(db)
    .await?;
    let devices_without_wrap = sqlx::query_scalar::<_, String>(
        "SELECT DISTINCT d.account_id FROM devices d
         JOIN collections c ON c.account_id = d.account_id
         WHERE d.revoked_at IS NULL
           AND NOT EXISTS (
               SELECT 1 FROM key_wraps w
               WHERE w.collection_id = c.id
                 AND w.recipient_kind = 'device'
                 AND w.recipient_id = d.id)
         ORDER BY d.account_id",
    )
    .fetch_all(db)
    .await?;
    Ok(PreUpgradeReport {
        without_manifest,
        devices_without_wrap,
    })
}

/// Logs what a v1 client could still repair before the operator upgrades.
/// Both counts are expected to be zero.
pub(crate) async fn log_pre_upgrade_report(db: &Pool<Sqlite>) -> anyhow::Result<()> {
    let report = pre_upgrade_report(db).await?;
    if report.is_clean() {
        tracing::info!(
            collections_without_manifest = 0,
            accounts_with_unwrapped_device = 0,
            "pre-upgrade check clean"
        );
    } else {
        tracing::warn!(
            collections_without_manifest = report.without_manifest.len(),
            accounts_without_manifest = ?report.without_manifest,
            accounts_with_unwrapped_device = report.devices_without_wrap.len(),
            accounts_with_unwrapped_device_ids = ?report.devices_without_wrap,
            "pre-upgrade check found accounts the next version cannot migrate; fix them before upgrading"
        );
    }
    Ok(())
}

pub(crate) async fn schema_version(db: &Pool<Sqlite>) -> anyhow::Result<i64> {
    Ok(sqlx::query_scalar::<_, i64>("PRAGMA user_version")
        .fetch_one(db)
        .await?)
}

/// The schema, as one step.
///
/// Sealbook has had exactly one released protocol, so there is no earlier shape to
/// upgrade from and no back-fill to run: a database is either current or brand new.
async fn migrate_to_v1(db: &Pool<Sqlite>) -> anyhow::Result<()> {
    let mut tx = db.begin().await?;
    {
        let db = &mut *tx;
        sqlx::query(
            "CREATE TABLE IF NOT EXISTS meta (
                k TEXT PRIMARY KEY,
                v BLOB NOT NULL
            )",
        )
        .execute(&mut *db)
        .await?;
        sqlx::query(
            "CREATE TABLE IF NOT EXISTS accounts (
                id TEXT PRIMARY KEY,
                username TEXT NOT NULL UNIQUE,
                opaque_record BLOB NOT NULL,
                kdf_salt BLOB NOT NULL,
                created_at INTEGER NOT NULL,
                phrase_mldsa_pk BLOB,
                phrase_ed25519_pk BLOB,
                phrase_lookup_id BLOB,
                phrase_scheme TEXT,
                -- When a recovery enrolled a device and left the collection key
                -- unrotated: 0 for none, otherwise the time it was recorded.
                -- Recovery cannot rotate on the server's side, because only a
                -- client can re-encrypt, so the obligation is written down here
                -- and the account is held to it.
                recovery_pending INTEGER NOT NULL DEFAULT 0
            )",
        )
        .execute(&mut *db)
        .await?;
        sqlx::query(
            "CREATE TABLE IF NOT EXISTS devices (
                id TEXT PRIMARY KEY,
                account_id TEXT NOT NULL,
                mldsa_pk BLOB NOT NULL,
                ed25519_pk BLOB NOT NULL,
                xwing_hpke_pk BLOB NOT NULL,
                created_at INTEGER NOT NULL,
                revoked_at INTEGER,
                FOREIGN KEY (account_id) REFERENCES accounts (id) ON DELETE CASCADE
            )",
        )
        .execute(&mut *db)
        .await?;
        sqlx::query(
            "CREATE TABLE IF NOT EXISTS sessions (
                token_hash BLOB PRIMARY KEY,
                account_id TEXT NOT NULL,
                device_id TEXT NOT NULL,
                expires_at INTEGER NOT NULL,
                created_at INTEGER NOT NULL DEFAULT 0,
                FOREIGN KEY (account_id) REFERENCES accounts (id) ON DELETE CASCADE,
                FOREIGN KEY (device_id) REFERENCES devices (id) ON DELETE CASCADE
            )",
        )
        .execute(&mut *db)
        .await?;
        sqlx::query(
            "CREATE TABLE IF NOT EXISTS collections (
                id TEXT PRIMARY KEY,
                account_id TEXT NOT NULL UNIQUE,
                kind TEXT NOT NULL,
                created_at INTEGER NOT NULL,
                key_epoch INTEGER NOT NULL DEFAULT 1,
                FOREIGN KEY (account_id) REFERENCES accounts (id) ON DELETE CASCADE
            )",
        )
        .execute(&mut *db)
        .await?;
        sqlx::query(
            "CREATE TABLE IF NOT EXISTS key_wraps (
                collection_id TEXT NOT NULL,
                recipient_kind TEXT NOT NULL,
                recipient_id TEXT NOT NULL,
                hpke_enc BLOB NOT NULL,
                wrapped_ck BLOB NOT NULL,
                ciphersuite TEXT NOT NULL,
                PRIMARY KEY (collection_id, recipient_kind, recipient_id),
                FOREIGN KEY (collection_id) REFERENCES collections (id) ON DELETE CASCADE
            )",
        )
        .execute(&mut *db)
        .await?;
        sqlx::query(
            "CREATE TABLE IF NOT EXISTS objects (
                id TEXT NOT NULL,
                collection_id TEXT NOT NULL,
                account_id TEXT NOT NULL,
                revision INTEGER NOT NULL,
                tombstone INTEGER NOT NULL DEFAULT 0,
                ciphertext BLOB NOT NULL,
                nonce BLOB NOT NULL,
                padded_size INTEGER NOT NULL,
                content_type TEXT NOT NULL,
                content_digest BLOB NOT NULL DEFAULT X'',
                PRIMARY KEY (account_id, collection_id, id),
                FOREIGN KEY (account_id) REFERENCES accounts (id) ON DELETE CASCADE,
                FOREIGN KEY (collection_id) REFERENCES collections (id) ON DELETE CASCADE
            )",
        )
        .execute(&mut *db)
        .await?;
        sqlx::query(
            "CREATE TABLE IF NOT EXISTS object_revisions (
                account_id TEXT NOT NULL,
                revision INTEGER NOT NULL,
                collection_id TEXT NOT NULL,
                object_id TEXT NOT NULL,
                tombstone INTEGER NOT NULL,
                ciphertext BLOB NOT NULL DEFAULT X'',
                nonce BLOB NOT NULL DEFAULT X'',
                padded_size INTEGER NOT NULL DEFAULT 0,
                content_type TEXT NOT NULL DEFAULT 'application/vnd.sealbook.sealed',
                content_digest BLOB NOT NULL DEFAULT X'',
                created_at INTEGER NOT NULL DEFAULT 0,
                PRIMARY KEY (account_id, revision),
                FOREIGN KEY (account_id) REFERENCES accounts (id) ON DELETE CASCADE
            )",
        )
        .execute(&mut *db)
        .await?;
        sqlx::query(
            "CREATE TABLE IF NOT EXISTS revision_seq (
                account_id TEXT PRIMARY KEY,
                next_revision INTEGER NOT NULL,
                object_count INTEGER NOT NULL DEFAULT 0,
                byte_total INTEGER NOT NULL DEFAULT 0,
                -- Of `object_count`, how many are tombstones. A tombstone holds a
                -- row and a manifest entry but is not an object the account still
                -- has, so the quota counts the difference.
                tombstone_count INTEGER NOT NULL DEFAULT 0,
                FOREIGN KEY (account_id) REFERENCES accounts (id) ON DELETE CASCADE
            )",
        )
        .execute(&mut *db)
        .await?;
        sqlx::query(
            "CREATE TABLE IF NOT EXISTS manifests (
                collection_id TEXT PRIMARY KEY,
                manifest_seq INTEGER NOT NULL,
                key_epoch INTEGER NOT NULL,
                latest_revision INTEGER NOT NULL,
                object_count INTEGER NOT NULL,
                digest BLOB NOT NULL,
                device_id TEXT NOT NULL,
                mldsa_sig BLOB NOT NULL,
                ed25519_sig BLOB NOT NULL,
                updated_at INTEGER NOT NULL,
                FOREIGN KEY (collection_id) REFERENCES collections (id) ON DELETE CASCADE
            )",
        )
        .execute(&mut *db)
        .await?;
        // The per-bucket state behind the manifest digest.
        //
        // The digest is a two-level tree — one digest per bucket of object ids,
        // hashed into a root — so a write rebuilds the one bucket it touched and
        // then the root. Flat over every entry it could only be recomputed by
        // re-reading the collection, which would make the server's per-write check
        // a full pass and a first full sync quadratic.
        sqlx::query(
            "CREATE TABLE IF NOT EXISTS manifest_digest_state (
                collection_id TEXT PRIMARY KEY,
                -- 256 digests of 32 bytes, bucket 0 first. All-zero means empty.
                buckets BLOB NOT NULL,
                object_count INTEGER NOT NULL,
                -- Keyed by collection alone. An `account_id` here would be a
                -- second referencing column needing a second index to keep the
                -- account cascade off a table scan, and it would buy nothing: the
                -- row already goes when its collection does.
                FOREIGN KEY (collection_id) REFERENCES collections (id) ON DELETE CASCADE
            )",
        )
        .execute(&mut *db)
        .await?;

        // The signed device roster history. Only ever appended to, and read back
        // by clients, which verify it; the server cannot write one of its own.
        sqlx::query(
            "CREATE TABLE IF NOT EXISTS device_rosters (
                collection_id TEXT NOT NULL,
                roster_seq INTEGER NOT NULL,
                body TEXT NOT NULL,
                PRIMARY KEY (collection_id, roster_seq),
                FOREIGN KEY (collection_id) REFERENCES collections (id) ON DELETE CASCADE
            )",
        )
        .execute(&mut *db)
        .await?;

        // The retention sweep scans created_at, which nothing else indexes.
        // The change feed pages on (account_id, revision), which is already
        // `object_revisions`' primary key, so the implicit index serves it and an
        // explicit copy would only be a second b-tree to maintain.
        for statement in [
            "CREATE INDEX IF NOT EXISTS object_revisions_created_at
                 ON object_revisions (created_at)",
            // Covers both scans every PUT runs: the account's `padded_size` for the
            // quota check and the collection's `content_digest` for the manifest.
            //
            // `revision` sits ahead of `id` so the same index also orders the
            // snapshot walk. Without that the walk sorts the whole collection,
            // ciphertexts and all, through a temp b-tree on every page it serves,
            // rather than reading just the page it was asked for.
            "CREATE INDEX IF NOT EXISTS objects_account_meta
                 ON objects (account_id, collection_id, revision, id, tombstone,
                             padded_size, content_digest)",
            "CREATE INDEX IF NOT EXISTS sessions_expires_at ON sessions (expires_at)",
            "CREATE INDEX IF NOT EXISTS devices_account ON devices (account_id)",
            // One index per referencing column, because the two cascades into
            // `sessions` arrive from opposite directions: `accounts` knows only an
            // account id, `devices` only a device id, and a composite can lead on
            // just one of them. A `FOREIGN KEY ... ON DELETE CASCADE` is only as
            // fast as the child's index on the referencing column, so without
            // these, deleting one account scanned every session in the database.
            // `sessions_account` also serves the account-wide session delete that
            // a password change, a rename and a recovery each run.
            "CREATE INDEX IF NOT EXISTS sessions_account ON sessions (account_id)",
            "CREATE INDEX IF NOT EXISTS sessions_device ON sessions (device_id)",
            // `objects`' primary key leads on `account_id`, so the cascade from
            // `collections`, which knows only a collection id, could not use it.
            "CREATE INDEX IF NOT EXISTS objects_collection ON objects (collection_id)",
            // Rebuilding one manifest bucket is a range scan over the ids sharing
            // a first byte, so this is ordered by `id` and carries everything the
            // digest commits to. `objects_account_meta` is ordered by `revision`,
            // for the snapshot walk, and cannot serve both.
            "CREATE INDEX IF NOT EXISTS objects_manifest
                 ON objects (account_id, collection_id, id, revision, tombstone,
                             content_digest)",
        ] {
            sqlx::query(statement).execute(&mut *db).await?;
        }

        sqlx::query("PRAGMA user_version = 1")
            .execute(&mut *db)
            .await?;
    }
    tx.commit().await?;
    tracing::info!(version = 1, "database schema created");
    Ok(())
}

/// Adds the attachment tables.
///
/// Attachments are a storage path of their own, deliberately apart from the
/// sealed-object set: their chunk ciphertext is never committed to a manifest,
/// never re-encrypted on key rotation, and never pulled by the eager change
/// feed. So, unlike `objects`, these tables keep no revision log and no
/// tombstones — deleting an attachment physically removes its rows in one
/// transaction, because nothing audits an id that used to exist.
async fn migrate_to_v2(db: &Pool<Sqlite>) -> anyhow::Result<()> {
    let mut tx = db.begin().await?;
    {
        let db = &mut *tx;
        sqlx::query(
            "CREATE TABLE IF NOT EXISTS attachments (
                account_id TEXT NOT NULL,
                collection_id TEXT NOT NULL,
                attachment_id TEXT NOT NULL,
                state TEXT NOT NULL,
                chunk_size INTEGER NOT NULL,
                chunk_count INTEGER NOT NULL,
                total_plaintext_size INTEGER NOT NULL,
                total_ciphertext_size INTEGER NOT NULL,
                created_at INTEGER NOT NULL,
                committed_at INTEGER,
                PRIMARY KEY (account_id, collection_id, attachment_id),
                FOREIGN KEY (account_id) REFERENCES accounts (id) ON DELETE CASCADE,
                FOREIGN KEY (collection_id) REFERENCES collections (id) ON DELETE CASCADE
            )",
        )
        .execute(&mut *db)
        .await?;
        sqlx::query(
            "CREATE TABLE IF NOT EXISTS attachment_chunks (
                account_id TEXT NOT NULL,
                collection_id TEXT NOT NULL,
                attachment_id TEXT NOT NULL,
                chunk_index INTEGER NOT NULL,
                nonce BLOB NOT NULL,
                ciphertext BLOB NOT NULL,
                PRIMARY KEY (account_id, collection_id, attachment_id, chunk_index),
                FOREIGN KEY (account_id, collection_id, attachment_id)
                    REFERENCES attachments (account_id, collection_id, attachment_id)
                    ON DELETE CASCADE
            )",
        )
        .execute(&mut *db)
        .await?;
        sqlx::query(
            "CREATE TABLE IF NOT EXISTS attachment_totals (
                account_id TEXT PRIMARY KEY,
                attachment_bytes INTEGER NOT NULL DEFAULT 0,
                attachment_count INTEGER NOT NULL DEFAULT 0,
                FOREIGN KEY (account_id) REFERENCES accounts (id) ON DELETE CASCADE
            )",
        )
        .execute(&mut *db)
        .await?;
        for statement in [
            // The account cascade and the per-account quota recompute both seek on
            // the primary key, which leads on `account_id`. The collection cascade
            // knows only a collection id, so without this it scanned the table —
            // the same reason `objects_collection` exists.
            "CREATE INDEX IF NOT EXISTS attachments_collection ON attachments (collection_id)",
            // The pending-upload sweep scans by age.
            "CREATE INDEX IF NOT EXISTS attachments_created_at ON attachments (created_at)",
        ] {
            sqlx::query(statement).execute(&mut *db).await?;
        }
        sqlx::query("PRAGMA user_version = 2")
            .execute(&mut *db)
            .await?;
    }
    tx.commit().await?;
    tracing::info!(version = 2, "database schema upgraded");
    Ok(())
}

/// Protocol v2: the recovery wrap, the KDF salt and the plaintext attachment size
/// leave the schema, and every account owes one key rotation.
///
/// The deletes and the flag that asks for the scrub commit together, so the file
/// is rewritten at this start or, if that fails, at the next one.
async fn migrate_to_v3(db: &Pool<Sqlite>) -> anyhow::Result<()> {
    // Counted before anything changes, and never fatal: an account a v1 client
    // could still have repaired is reported, then migrated like the rest.
    log_pre_upgrade_report(db).await?;
    let mut tx = db.begin().await?;
    {
        let db = &mut *tx;
        sqlx::query("DELETE FROM key_wraps WHERE recipient_kind = 'recovery'")
            .execute(&mut *db)
            .await?;
        sqlx::query("ALTER TABLE accounts DROP COLUMN kdf_salt")
            .execute(&mut *db)
            .await?;
        sqlx::query("ALTER TABLE accounts ADD COLUMN rotation_owed TEXT")
            .execute(&mut *db)
            .await?;
        sqlx::query(
            "UPDATE accounts
             SET rotation_owed = CASE WHEN recovery_pending != 0 THEN 'recovery' ELSE 'upgrade' END",
        )
        .execute(&mut *db)
        .await?;
        sqlx::query("ALTER TABLE accounts DROP COLUMN recovery_pending")
            .execute(&mut *db)
            .await?;
        sqlx::query("ALTER TABLE attachments DROP COLUMN total_plaintext_size")
            .execute(&mut *db)
            .await?;
        sqlx::query("INSERT OR REPLACE INTO meta (k, v) VALUES (?, 1)")
            .bind(SCRUB_PENDING)
            .execute(&mut *db)
            .await?;
        sqlx::query("PRAGMA user_version = 3")
            .execute(&mut *db)
            .await?;
    }
    tx.commit().await?;
    tracing::info!(version = 3, "database schema upgraded");
    Ok(())
}

/// Prepares for attachment chunks to live in files: the columns that name a
/// file and wrap its key, and a queue of files whose rows are gone.
///
/// The trigger fills the queue on every path that removes a chunk row,
/// including the cascades from deleting an attachment, collection or account.
async fn migrate_to_v4(db: &Pool<Sqlite>) -> anyhow::Result<()> {
    let mut tx = db.begin().await?;
    for statement in [
        "ALTER TABLE attachments ADD COLUMN storage_wrap BLOB",
        "ALTER TABLE attachments ADD COLUMN storage_key_id INTEGER",
        "ALTER TABLE attachments ADD COLUMN upload_secret_hash BLOB",
        "ALTER TABLE attachment_chunks ADD COLUMN blob_id TEXT",
        "ALTER TABLE attachment_chunks ADD COLUMN ciphertext_size INTEGER",
        "CREATE TABLE blob_gc (blob_id TEXT PRIMARY KEY, queued_at INTEGER NOT NULL)",
        "CREATE TRIGGER attachment_chunks_queue_blob AFTER DELETE ON attachment_chunks
         WHEN OLD.blob_id IS NOT NULL
         BEGIN
             INSERT OR IGNORE INTO blob_gc (blob_id, queued_at)
             VALUES (OLD.blob_id, CAST(strftime('%s', 'now') AS INTEGER));
         END",
        "PRAGMA user_version = 4",
    ] {
        sqlx::query(statement).execute(&mut *tx).await?;
    }
    tx.commit().await?;
    tracing::info!(version = 4, "database schema upgraded");
    Ok(())
}

/// Moves chunk ciphertext still held in the database into files.
///
/// Resumable: each batch is written to disk before the rows are pointed at it,
/// so stopping part way leaves at most some files no row names.
async fn move_chunks_to_disk(db: &Pool<Sqlite>, blobs: &BlobStore) -> anyhow::Result<()> {
    let (chunks, bytes): (i64, i64) = sqlx::query_as(
        "SELECT COUNT(*), COALESCE(SUM(LENGTH(nonce) + LENGTH(ciphertext)), 0)
         FROM attachment_chunks WHERE blob_id IS NULL",
    )
    .fetch_one(db)
    .await?;
    if chunks > 0 {
        let bytes = bytes as u64;
        let needed = (bytes + bytes / 20).saturating_add(blobs.min_free_bytes());
        let free = blobs.free_space()?;
        if free < needed {
            anyhow::bail!(
                "moving attachments to files needs {needed} bytes free in the blob \
                 directory, which has {free}; free some space and start again"
            );
        }
        tracing::info!(chunks, "moving attachment chunks out of the database");
    }
    wrap_keys_for_existing_attachments(db, blobs).await?;
    let mut moved = 0;
    loop {
        let batch = move_chunk_batch(db, blobs, MOVE_BATCH).await?;
        if batch == 0 {
            break;
        }
        moved += batch;
        checkpoint_wal(db).await?;
        tracing::info!(moved, chunks, "attachment chunks moved");
    }
    Ok(())
}

async fn wrap_keys_for_existing_attachments(
    db: &Pool<Sqlite>,
    blobs: &BlobStore,
) -> anyhow::Result<()> {
    let rows: Vec<(String, String, String)> = sqlx::query_as(
        "SELECT account_id, collection_id, attachment_id FROM attachments
         WHERE storage_wrap IS NULL",
    )
    .fetch_all(db)
    .await?;
    let mut tx = db.begin().await?;
    for (account_id, collection_id, attachment_id) in rows {
        let wrap = blobs.new_key(&BlobOwner {
            account_id: &account_id,
            collection_id: &collection_id,
            attachment_id: &attachment_id,
        })?;
        sqlx::query(
            "UPDATE attachments SET storage_wrap = ?, storage_key_id = ?
             WHERE account_id = ? AND collection_id = ? AND attachment_id = ?",
        )
        .bind(wrap)
        .bind(STORAGE_KEY_ID)
        .bind(account_id)
        .bind(collection_id)
        .bind(attachment_id)
        .execute(&mut *tx)
        .await?;
    }
    tx.commit().await?;
    Ok(())
}

async fn move_chunk_batch(
    db: &Pool<Sqlite>,
    blobs: &BlobStore,
    limit: i64,
) -> anyhow::Result<usize> {
    let rows = sqlx::query(
        "SELECT c.account_id, c.collection_id, c.attachment_id, c.chunk_index,
                c.nonce, c.ciphertext, a.storage_wrap
         FROM attachment_chunks c
         JOIN attachments a ON a.account_id = c.account_id
            AND a.collection_id = c.collection_id
            AND a.attachment_id = c.attachment_id
         WHERE c.blob_id IS NULL
         LIMIT ?",
    )
    .bind(limit)
    .fetch_all(db)
    .await?;
    let mut tx = db.begin().await?;
    for row in &rows {
        let account_id: String = row.get("account_id");
        let collection_id: String = row.get("collection_id");
        let attachment_id: String = row.get("attachment_id");
        let index: i64 = row.get("chunk_index");
        let ciphertext: Vec<u8> = row.get("ciphertext");
        let mut payload: Vec<u8> = row.get("nonce");
        payload.extend_from_slice(&ciphertext);
        let name = blobs.write(
            &row.get::<Vec<u8>, _>("storage_wrap"),
            &BlobOwner {
                account_id: &account_id,
                collection_id: &collection_id,
                attachment_id: &attachment_id,
            },
            index as u32,
            &payload,
        )?;
        sqlx::query(
            "UPDATE attachment_chunks
             SET blob_id = ?, ciphertext_size = ?, nonce = X'', ciphertext = X''
             WHERE account_id = ? AND collection_id = ? AND attachment_id = ?
                AND chunk_index = ?",
        )
        .bind(name)
        .bind(ciphertext.len() as i64)
        .bind(account_id)
        .bind(collection_id)
        .bind(attachment_id)
        .bind(index)
        .execute(&mut *tx)
        .await?;
    }
    tx.commit().await?;
    Ok(rows.len())
}

/// Removes the inline chunk columns once every chunk is a file, and asks for
/// the scrub so the old ciphertext does not linger in free pages.
async fn migrate_to_v5(db: &Pool<Sqlite>) -> anyhow::Result<()> {
    let mut tx = db.begin().await?;
    let unmoved: i64 = sqlx::query_scalar(
        "SELECT (SELECT COUNT(*) FROM attachment_chunks WHERE blob_id IS NULL)
              + (SELECT COUNT(*) FROM attachments WHERE storage_wrap IS NULL)",
    )
    .fetch_one(&mut *tx)
    .await?;
    if unmoved != 0 {
        anyhow::bail!("{unmoved} attachment rows were not moved to files; nothing was dropped");
    }
    for statement in [
        "ALTER TABLE attachment_chunks DROP COLUMN nonce",
        "ALTER TABLE attachment_chunks DROP COLUMN ciphertext",
    ] {
        sqlx::query(statement).execute(&mut *tx).await?;
    }
    sqlx::query("INSERT OR REPLACE INTO meta (k, v) VALUES (?, 1)")
        .bind(SCRUB_PENDING)
        .execute(&mut *tx)
        .await?;
    sqlx::query("PRAGMA user_version = 5")
        .execute(&mut *tx)
        .await?;
    tx.commit().await?;
    tracing::info!(version = 5, "database schema upgraded");
    Ok(())
}

/// Records the oldest orphan sweep each account may still run: see
/// `ATTACHMENT_SWEEP_HEADER`.
async fn migrate_to_v6(db: &Pool<Sqlite>) -> anyhow::Result<()> {
    let mut tx = db.begin().await?;
    sqlx::query(
        "ALTER TABLE accounts ADD COLUMN attachment_sweep_floor INTEGER NOT NULL DEFAULT 1",
    )
    .execute(&mut *tx)
    .await?;
    sqlx::query("PRAGMA user_version = 6")
        .execute(&mut *tx)
        .await?;
    tx.commit().await?;
    tracing::info!(version = 6, "database schema upgraded");
    Ok(())
}

/// Records when a pending upload last received a chunk, so a large upload that
/// is still moving is not reclaimed for its age. `NULL` reads as `created_at`.
async fn migrate_to_v7(db: &Pool<Sqlite>) -> anyhow::Result<()> {
    let mut tx = db.begin().await?;
    sqlx::query("ALTER TABLE attachments ADD COLUMN last_activity_at INTEGER")
        .execute(&mut *tx)
        .await?;
    sqlx::query("PRAGMA user_version = 7")
        .execute(&mut *tx)
        .await?;
    tx.commit().await?;
    tracing::info!(version = 7, "database schema upgraded");
    Ok(())
}

/// Records whose a deleted file was and its size, so that files kept for the
/// grace period count for something. Files already queued stay uncounted.
async fn migrate_to_v8(db: &Pool<Sqlite>) -> anyhow::Result<()> {
    let mut tx = db.begin().await?;
    for statement in [
        "ALTER TABLE blob_gc ADD COLUMN account_id TEXT",
        "ALTER TABLE blob_gc ADD COLUMN ciphertext_size INTEGER NOT NULL DEFAULT 0",
        "CREATE INDEX blob_gc_account ON blob_gc (account_id, ciphertext_size)",
        "DROP TRIGGER attachment_chunks_queue_blob",
        "CREATE TRIGGER attachment_chunks_queue_blob AFTER DELETE ON attachment_chunks
         WHEN OLD.blob_id IS NOT NULL
         BEGIN
             INSERT OR IGNORE INTO blob_gc (blob_id, queued_at, account_id, ciphertext_size)
             VALUES (OLD.blob_id, CAST(strftime('%s', 'now') AS INTEGER),
                     OLD.account_id, COALESCE(OLD.ciphertext_size, 0));
         END",
        "PRAGMA user_version = 8",
    ] {
        sqlx::query(statement).execute(&mut *tx).await?;
    }
    tx.commit().await?;
    tracing::info!(version = 8, "database schema upgraded");
    Ok(())
}

/// Writes a self-contained copy of the database to `dir/sealbook.db`, which a
/// file-level backup can copy while the server runs. The live file cannot be:
/// committed pages may still be in its write-ahead log.
///
/// `VACUUM INTO` copies live pages only, so deleted rows are not carried along.
pub(crate) async fn snapshot_database(db: &Pool<Sqlite>, dir: &Path) -> anyhow::Result<()> {
    create_private_dir_all(dir)?;
    let partial = dir.join("sealbook.db.tmp");
    match std::fs::remove_file(&partial) {
        Err(error) if error.kind() != std::io::ErrorKind::NotFound => return Err(error.into()),
        _ => {}
    }
    sqlx::query("VACUUM INTO ?")
        .bind(
            partial
                .to_str()
                .context("the snapshot path is not valid UTF-8")?,
        )
        .execute(db)
        .await?;
    set_mode(&partial, 0o600)?;
    // The copy inherits WAL mode, which would grow sidecar files beside it the
    // first time anything read it.
    let mut copy = SqliteConnection::connect_with(
        &SqliteConnectOptions::new()
            .filename(&partial)
            .journal_mode(SqliteJournalMode::Delete),
    )
    .await?;
    let check: String = sqlx::query_scalar("PRAGMA quick_check")
        .fetch_one(&mut copy)
        .await?;
    copy.close().await?;
    if check != "ok" {
        anyhow::bail!("the database snapshot failed its integrity check: {check}");
    }
    std::fs::File::open(&partial)?.sync_all()?;
    std::fs::rename(&partial, dir.join("sealbook.db"))?;
    sync_dir(dir)?;
    Ok(())
}

/// Logs how many accounts still owe the upgrade rotation, and warns while a scrub
/// is outstanding.
pub(crate) async fn log_migration_state(db: &Pool<Sqlite>) -> anyhow::Result<()> {
    let owing_upgrade: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM accounts WHERE rotation_owed = 'upgrade'")
            .fetch_one(db)
            .await?;
    let scrub_pending: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM meta WHERE k = ?")
        .bind(SCRUB_PENDING)
        .fetch_one(db)
        .await?;
    tracing::info!(
        accounts_owing_upgrade_rotation = owing_upgrade,
        "migration state"
    );
    if scrub_pending > 0 {
        tracing::warn!("the database file has not been scrubbed of deleted key material");
    }
    Ok(())
}

/// Refuses to start on a corrupt database.
///
/// `quick_check` by default: it finds the corruption that matters — a damaged
/// page, a broken index — without the full row-by-row pass, which is O(database)
/// and was making startup time grow with the vault. Set
/// `SEALBOOK_FULL_INTEGRITY_CHECK=1` to do the exhaustive one, which is worth it
/// after a crash or a restore.
/// Folds the WAL back into the database file and truncates it. Run after a job
/// that deletes a lot, so the deleted rows do not linger in a large WAL that a
/// plain file copy of the data directory would carry. A reader holding the WAL
/// open makes the checkpoint partial, which is reported by the pragma's result
/// rather than as an error, so only a real failure is returned.
pub(crate) async fn checkpoint_wal(db: &Pool<Sqlite>) -> Result<(), sqlx::Error> {
    sqlx::query("PRAGMA wal_checkpoint(TRUNCATE)")
        .execute(db)
        .await?;
    Ok(())
}

pub(crate) async fn verify_db_integrity(db: &Pool<Sqlite>, full: bool) -> anyhow::Result<()> {
    let pragma = if full {
        "PRAGMA integrity_check"
    } else {
        "PRAGMA quick_check"
    };
    let result: String = sqlx::query_scalar(pragma).fetch_one(db).await?;
    if result != "ok" {
        anyhow::bail!("sqlite {pragma} failed: {result}");
    }
    Ok(())
}

pub(crate) async fn load_or_create_setup(db: &Pool<Sqlite>) -> anyhow::Result<OpaqueServerSetup> {
    let row = sqlx::query("SELECT v FROM meta WHERE k = 'opaque_setup'")
        .fetch_optional(db)
        .await?;
    if let Some(row) = row {
        let bytes: Vec<u8> = row.get("v");
        return Ok(deserialize_server_setup(&bytes)?);
    }
    let setup = new_server_setup();
    let bytes = serialize_server_setup(&setup);
    sqlx::query("INSERT INTO meta (k, v) VALUES ('opaque_setup', ?)")
        .bind(&bytes)
        .execute(db)
        .await?;
    Ok(setup)
}

pub(crate) async fn load_or_create_dummy(
    db: &Pool<Sqlite>,
    setup: &OpaqueServerSetup,
) -> anyhow::Result<Vec<u8>> {
    let row = sqlx::query("SELECT v FROM meta WHERE k = 'opaque_dummy'")
        .fetch_optional(db)
        .await?;
    if let Some(row) = row {
        let bytes: Vec<u8> = row.get("v");
        return Ok(bytes);
    }
    let dummy = dummy_server_record(setup)?;
    sqlx::query("INSERT INTO meta (k, v) VALUES ('opaque_dummy', ?)")
        .bind(&dummy)
        .execute(db)
        .await?;
    Ok(dummy)
}

pub(crate) async fn load_or_create_dummy_hpke(
    db: &Pool<Sqlite>,
) -> anyhow::Result<DeviceHpkePublic> {
    let row = sqlx::query("SELECT v FROM meta WHERE k = 'dummy_hpke_pk'")
        .fetch_optional(db)
        .await?;
    if let Some(row) = row {
        let bytes: Vec<u8> = row.get("v");
        return Ok(DeviceHpkePublic(bytes));
    }
    let (_sk, pk) = generate_device_hpke()?;
    sqlx::query("INSERT INTO meta (k, v) VALUES ('dummy_hpke_pk', ?)")
        .bind(&pk.0)
        .execute(db)
        .await?;
    Ok(pk)
}

/// The key the decoys served by `recover/start` and `pair/join` are derived from.
///
/// Persisted rather than generated per start, because a decoy that changed when
/// the server restarted would tell a caller polling across a restart which of
/// its lookups were decoys.
pub(crate) async fn load_or_create_decoy_key(
    db: &Pool<Sqlite>,
) -> anyhow::Result<[u8; DECOY_KEY_LEN]> {
    let row = sqlx::query("SELECT v FROM meta WHERE k = 'recovery_decoy_key'")
        .fetch_optional(db)
        .await?;
    let bytes: Vec<u8> = match row {
        Some(row) => row.get("v"),
        None => {
            let mut key = [0u8; DECOY_KEY_LEN];
            rand::thread_rng().fill_bytes(&mut key);
            sqlx::query("INSERT INTO meta (k, v) VALUES ('recovery_decoy_key', ?)")
                .bind(key.as_slice())
                .execute(db)
                .await?;
            key.to_vec()
        }
    };
    bytes
        .try_into()
        .map_err(|_| anyhow::anyhow!("stored recovery decoy key has the wrong length"))
}

/// A stable recovery public key for accounts that do not exist, so that a
/// recovery attempt against an unknown username does the same verification work
/// as one against a real account.
pub(crate) async fn load_or_create_dummy_phrase_pk(
    db: &Pool<Sqlite>,
) -> anyhow::Result<DeviceSigningPublic> {
    let row = sqlx::query("SELECT v FROM meta WHERE k = 'dummy_phrase_recovery_pk'")
        .fetch_optional(db)
        .await?;
    let bytes: Vec<u8> = match row {
        Some(row) => row.get("v"),
        None => {
            let public = dummy_phrase_recovery_public()?;
            let mut bytes = public.mldsa_pk.clone();
            bytes.extend_from_slice(&public.ed25519_pk);
            sqlx::query("INSERT INTO meta (k, v) VALUES ('dummy_phrase_recovery_pk', ?)")
                .bind(&bytes)
                .execute(db)
                .await?;
            bytes
        }
    };
    if bytes.len() != MLDSA65_PUBLIC_KEY_LEN + ED25519_PUBLIC_KEY_LEN {
        anyhow::bail!("stored dummy phrase recovery key has the wrong length");
    }
    let (mldsa_pk, ed25519_pk) = bytes.split_at(MLDSA65_PUBLIC_KEY_LEN);
    Ok(DeviceSigningPublic {
        mldsa_pk: mldsa_pk.to_vec(),
        ed25519_pk: ed25519_pk.to_vec(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn storage(path: &str) -> StorageConfig {
        StorageConfig {
            min_free_bytes: 0,
            ..StorageConfig::beside(path)
        }
    }

    fn storage_in(dir: &Path) -> StorageConfig {
        storage(dir.join("sealbook.db").to_str().unwrap())
    }

    async fn temp_db() -> (std::path::PathBuf, Pool<Sqlite>) {
        let dir = std::env::temp_dir().join(format!("sealbook-db-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("sealbook.db");
        let db = open_db(path.to_str().unwrap()).await.unwrap();
        (dir, db)
    }

    #[tokio::test]
    async fn the_pre_upgrade_report_names_accounts_with_no_manifest_or_wrap() {
        let (dir, db) = temp_db().await;
        migrate(&db, &storage_in(&dir)).await.unwrap();
        for (account, device) in [("good", "d-good"), ("bad", "d-bad")] {
            sqlx::query(
                "INSERT INTO accounts (id, username, opaque_record, created_at)
                 VALUES (?, ?, X'', 0)",
            )
            .bind(account)
            .bind(account)
            .execute(&db)
            .await
            .unwrap();
            sqlx::query(
                "INSERT INTO devices (id, account_id, mldsa_pk, ed25519_pk, xwing_hpke_pk, created_at)
                 VALUES (?, ?, X'', X'', X'', 0)",
            )
            .bind(device)
            .bind(account)
            .execute(&db)
            .await
            .unwrap();
            sqlx::query(
                "INSERT INTO collections (id, account_id, kind, created_at)
                 VALUES (?, ?, 'vault', 0)",
            )
            .bind(format!("c-{account}"))
            .bind(account)
            .execute(&db)
            .await
            .unwrap();
        }
        sqlx::query(
            "INSERT INTO key_wraps (collection_id, recipient_kind, recipient_id, hpke_enc, wrapped_ck, ciphersuite)
             VALUES ('c-good', 'device', 'd-good', X'', X'', 'x')",
        )
        .execute(&db)
        .await
        .unwrap();
        sqlx::query(
            "INSERT INTO manifests (collection_id, manifest_seq, key_epoch, latest_revision, object_count,
                 digest, device_id, mldsa_sig, ed25519_sig, updated_at)
             VALUES ('c-good', 1, 1, 0, 0, X'', 'd-good', X'', X'', 0)",
        )
        .execute(&db)
        .await
        .unwrap();

        let report = pre_upgrade_report(&db).await.unwrap();
        assert_eq!(report.without_manifest, vec!["bad".to_string()]);
        assert_eq!(report.devices_without_wrap, vec!["bad".to_string()]);

        sqlx::query("UPDATE devices SET revoked_at = 1 WHERE id = 'd-bad'")
            .execute(&db)
            .await
            .unwrap();
        let report = pre_upgrade_report(&db).await.unwrap();
        assert!(
            report.devices_without_wrap.is_empty(),
            "a revoked device needs no wrap"
        );
        db.close().await;
        let _ = std::fs::remove_dir_all(dir);
    }

    #[tokio::test]
    async fn migration_records_its_version() {
        let (dir, db) = temp_db().await;
        assert_eq!(schema_version(&db).await.unwrap(), 0, "a new file is at 0");
        migrate(&db, &storage_in(&dir)).await.unwrap();
        assert_eq!(schema_version(&db).await.unwrap(), SCHEMA_VERSION);
        db.close().await;
        let _ = std::fs::remove_dir_all(dir);
    }

    #[tokio::test]
    async fn migrating_an_already_current_database_changes_nothing() {
        let (dir, db) = temp_db().await;
        migrate(&db, &storage_in(&dir)).await.unwrap();
        // The object hangs off a real account and collection, because the schema
        // now enforces that it must.
        sqlx::query(
            "INSERT INTO accounts (id, username, opaque_record, created_at)
             VALUES ('account', 'account', X'', 0)",
        )
        .execute(&db)
        .await
        .unwrap();
        sqlx::query(
            "INSERT INTO collections (id, account_id, kind, created_at)
             VALUES ('collection', 'account', 'vault', 0)",
        )
        .execute(&db)
        .await
        .unwrap();
        sqlx::query(
            "INSERT INTO objects
             (id, collection_id, account_id, revision, tombstone, ciphertext, nonce,
              padded_size, content_type, content_digest)
             VALUES ('object-one', 'collection', 'account', 1, 0, X'00', X'01', 256,
                     'application/vnd.sealbook.sealed', X'02')",
        )
        .execute(&db)
        .await
        .unwrap();

        // Starting again must not touch what is already there. Before the schema was
        // versioned, every start re-read and re-wrote the whole objects table.
        migrate(&db, &storage_in(&dir)).await.unwrap();

        let rows: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM objects")
            .fetch_one(&db)
            .await
            .unwrap();
        assert_eq!(rows, 1);
        assert_eq!(schema_version(&db).await.unwrap(), SCHEMA_VERSION);

        db.close().await;
        let _ = std::fs::remove_dir_all(dir);
    }

    const SALT: [u8; 16] = [0x5c; 16];
    const RECOVERY_WRAP: [u8; 48] = [0xa7; 48];

    async fn columns(db: &Pool<Sqlite>, table: &str) -> Vec<String> {
        sqlx::query_scalar::<_, String>(sqlx::AssertSqlSafe(format!(
            "SELECT name FROM pragma_table_info('{table}')"
        )))
        .fetch_all(db)
        .await
        .unwrap()
    }

    /// A file-backed database at schema version 2, holding a recovery wrap, a pending
    /// recovery on one account, a plain second account and an attachment.
    async fn v2_database_with_recovery_material() -> (std::path::PathBuf, String) {
        let (dir, db) = temp_db().await;
        migrate_to_v1(&db).await.unwrap();
        migrate_to_v2(&db).await.unwrap();
        for (account, pending) in [("recovering", 77_i64), ("plain", 0)] {
            sqlx::query(
                "INSERT INTO accounts (id, username, opaque_record, kdf_salt, created_at, recovery_pending)
                 VALUES (?, ?, X'00', ?, 0, ?)",
            )
            .bind(account)
            .bind(account)
            .bind(SALT.as_slice())
            .bind(pending)
            .execute(&db)
            .await
            .unwrap();
            sqlx::query(
                "INSERT INTO collections (id, account_id, kind, created_at)
                 VALUES (?, ?, 'vault', 0)",
            )
            .bind(format!("c-{account}"))
            .bind(account)
            .execute(&db)
            .await
            .unwrap();
            sqlx::query(
                "INSERT INTO key_wraps (collection_id, recipient_kind, recipient_id, hpke_enc, wrapped_ck, ciphersuite)
                 VALUES (?, 'recovery', ?, X'01', ?, 'old')",
            )
            .bind(format!("c-{account}"))
            .bind(account)
            .bind(RECOVERY_WRAP.as_slice())
            .execute(&db)
            .await
            .unwrap();
            sqlx::query(
                "INSERT INTO key_wraps (collection_id, recipient_kind, recipient_id, hpke_enc, wrapped_ck, ciphersuite)
                 VALUES (?, 'phrase', ?, X'02', X'03', 'keep')",
            )
            .bind(format!("c-{account}"))
            .bind(account)
            .execute(&db)
            .await
            .unwrap();
        }
        sqlx::query(
            "INSERT INTO attachments
             (account_id, collection_id, attachment_id, state, chunk_size, chunk_count,
              total_plaintext_size, total_ciphertext_size, created_at)
             VALUES ('plain', 'c-plain', 'a', 'committed', 10, 1, 10, 26, 0)",
        )
        .execute(&db)
        .await
        .unwrap();
        db.close().await;
        let path = dir.join("sealbook.db").to_str().unwrap().to_string();
        (dir, path)
    }

    fn raw_bytes_of_every_database_file(path: &str) -> Vec<u8> {
        let mut all = Vec::new();
        for suffix in ["", "-wal", "-shm"] {
            if let Ok(bytes) = std::fs::read(format!("{path}{suffix}")) {
                all.extend(bytes);
            }
        }
        all
    }

    fn contains(haystack: &[u8], needle: &[u8]) -> bool {
        haystack
            .windows(needle.len())
            .any(|window| window == needle)
    }

    #[tokio::test]
    async fn a_v2_database_migrates_to_the_current_version() {
        let (dir, path) = v2_database_with_recovery_material().await;
        let db = open_migrated(&path, &storage(&path)).await.unwrap().0;

        assert_eq!(schema_version(&db).await.unwrap(), SCHEMA_VERSION);
        let recovery_wraps: i64 =
            sqlx::query_scalar("SELECT COUNT(*) FROM key_wraps WHERE recipient_kind = 'recovery'")
                .fetch_one(&db)
                .await
                .unwrap();
        assert_eq!(recovery_wraps, 0);
        let phrase_wraps: i64 =
            sqlx::query_scalar("SELECT COUNT(*) FROM key_wraps WHERE recipient_kind = 'phrase'")
                .fetch_one(&db)
                .await
                .unwrap();
        assert_eq!(phrase_wraps, 2, "only the recovery wraps go");
        let accounts = columns(&db, "accounts").await;
        assert!(!accounts.contains(&"kdf_salt".to_string()));
        assert!(!accounts.contains(&"recovery_pending".to_string()));
        assert!(accounts.contains(&"rotation_owed".to_string()));
        assert!(!columns(&db, "attachments")
            .await
            .contains(&"total_plaintext_size".to_string()));
        let owed: Vec<(String, String)> =
            sqlx::query_as("SELECT id, rotation_owed FROM accounts ORDER BY id")
                .fetch_all(&db)
                .await
                .unwrap();
        assert_eq!(
            owed,
            vec![
                ("plain".to_string(), "upgrade".to_string()),
                ("recovering".to_string(), "recovery".to_string()),
            ]
        );
        db.close().await;
        let _ = std::fs::remove_dir_all(dir);
    }

    #[tokio::test]
    async fn deleted_recovery_material_is_gone_from_every_database_file() {
        let (dir, path) = v2_database_with_recovery_material().await;
        let before = raw_bytes_of_every_database_file(&path);
        assert!(
            contains(&before, &RECOVERY_WRAP) && contains(&before, &SALT),
            "the fixture must hold the bytes, or this test proves nothing"
        );

        let db = open_migrated(&path, &storage(&path)).await.unwrap().0;
        // Read while the pool is still open, so the -wal and -shm files are as the
        // server leaves them.
        let after = raw_bytes_of_every_database_file(&path);
        assert!(
            !contains(&after, &RECOVERY_WRAP),
            "recovery wrap left on disk"
        );
        assert!(!contains(&after, &SALT), "kdf salt left on disk");
        let pending: i64 =
            sqlx::query_scalar("SELECT COUNT(*) FROM meta WHERE k = 'scrub_pending'")
                .fetch_one(&db)
                .await
                .unwrap();
        assert_eq!(pending, 0, "the flag is cleared once the scrub succeeds");
        db.close().await;
        let after_close = raw_bytes_of_every_database_file(&path);
        assert!(!contains(&after_close, &RECOVERY_WRAP));
        assert!(!contains(&after_close, &SALT));
        let _ = std::fs::remove_dir_all(dir);
    }

    #[tokio::test]
    async fn migrating_twice_is_a_no_op() {
        let (dir, path) = v2_database_with_recovery_material().await;
        let db = open_migrated(&path, &storage(&path)).await.unwrap().0;
        sqlx::query("UPDATE accounts SET rotation_owed = NULL WHERE id = 'plain'")
            .execute(&db)
            .await
            .unwrap();
        db.close().await;

        let db = open_migrated(&path, &storage(&path)).await.unwrap().0;
        let owed: Option<String> =
            sqlx::query_scalar("SELECT rotation_owed FROM accounts WHERE id = 'plain'")
                .fetch_one(&db)
                .await
                .unwrap();
        assert_eq!(owed, None, "a second start must not re-impose the debt");
        assert_eq!(schema_version(&db).await.unwrap(), SCHEMA_VERSION);
        db.close().await;
        let _ = std::fs::remove_dir_all(dir);
    }

    #[tokio::test]
    async fn a_pending_scrub_runs_at_open_and_clears_the_flag() {
        let (dir, path) = v2_database_with_recovery_material().await;
        let db = open_migrated(&path, &storage(&path)).await.unwrap().0;
        // Leave secret bytes behind the way a build without secure_delete would,
        // then ask for the scrub.
        sqlx::query("PRAGMA secure_delete = OFF")
            .execute(&db)
            .await
            .unwrap();
        sqlx::query("INSERT INTO meta (k, v) VALUES ('leftover', ?)")
            .bind(RECOVERY_WRAP.as_slice())
            .execute(&db)
            .await
            .unwrap();
        sqlx::query("DELETE FROM meta WHERE k = 'leftover'")
            .execute(&db)
            .await
            .unwrap();
        sqlx::query("INSERT INTO meta (k, v) VALUES ('scrub_pending', 1)")
            .execute(&db)
            .await
            .unwrap();
        db.close().await;

        let db = open_migrated(&path, &storage(&path)).await.unwrap().0;
        let pending: i64 =
            sqlx::query_scalar("SELECT COUNT(*) FROM meta WHERE k = 'scrub_pending'")
                .fetch_one(&db)
                .await
                .unwrap();
        assert_eq!(pending, 0);
        assert!(!contains(
            &raw_bytes_of_every_database_file(&path),
            &RECOVERY_WRAP
        ));
        db.close().await;
        let _ = std::fs::remove_dir_all(dir);
    }

    #[tokio::test]
    async fn a_failed_scrub_keeps_the_flag_and_the_server_still_opens() {
        let (dir, path) = v2_database_with_recovery_material().await;
        let db = open_migrated(&path, &storage(&path)).await.unwrap().0;
        sqlx::query("INSERT INTO meta (k, v) VALUES ('scrub_pending', 1)")
            .execute(&db)
            .await
            .unwrap();
        // A reader on an older snapshot stops the checkpoint from truncating the
        // log, so the scrub cannot finish.
        let mut reader = db.acquire().await.unwrap();
        sqlx::query("BEGIN").execute(&mut *reader).await.unwrap();
        sqlx::query("SELECT COUNT(*) FROM meta")
            .fetch_one(&mut *reader)
            .await
            .unwrap();
        sqlx::query("INSERT INTO meta (k, v) VALUES ('after-reader', 1)")
            .execute(&db)
            .await
            .unwrap();

        let second = open_migrated(&path, &storage(&path)).await.unwrap().0;
        let pending: i64 =
            sqlx::query_scalar("SELECT COUNT(*) FROM meta WHERE k = 'scrub_pending'")
                .fetch_one(&second)
                .await
                .unwrap();
        assert_eq!(
            pending, 1,
            "a failed scrub must be retried at the next start"
        );
        second.close().await;

        sqlx::query("ROLLBACK").execute(&mut *reader).await.unwrap();
        drop(reader);
        db.close().await;
        let _ = std::fs::remove_dir_all(dir);
    }

    #[tokio::test]
    async fn a_database_from_a_newer_build_is_refused() {
        let (dir, db) = temp_db().await;
        migrate(&db, &storage_in(&dir)).await.unwrap();
        sqlx::query(sqlx::AssertSqlSafe(format!(
            "PRAGMA user_version = {}",
            SCHEMA_VERSION + 1
        )))
        .execute(&db)
        .await
        .unwrap();

        let error = migrate(&db, &storage_in(&dir))
            .await
            .expect_err("should refuse to open");
        assert!(
            error.to_string().contains("newer"),
            "unhelpful error: {error}"
        );

        db.close().await;
        let _ = std::fs::remove_dir_all(dir);
    }

    /// Every index the hot paths rely on. Without them the change feed and the
    /// revision sweep are full scans of the biggest table there is.
    #[tokio::test]
    async fn the_schema_carries_the_indexes_the_hot_queries_need() {
        let (dir, db) = temp_db().await;
        migrate(&db, &storage_in(&dir)).await.unwrap();
        let indexes: Vec<String> =
            sqlx::query_scalar("SELECT name FROM sqlite_master WHERE type = 'index'")
                .fetch_all(&db)
                .await
                .unwrap();
        for expected in [
            "object_revisions_created_at",
            "objects_account_meta",
            "sessions_expires_at",
            "devices_account",
            "sessions_account",
            "sessions_device",
            "objects_collection",
            "objects_manifest",
        ] {
            assert!(
                indexes.iter().any(|name| name == expected),
                "missing index {expected}; have {indexes:?}"
            );
        }
        db.close().await;
        let _ = std::fs::remove_dir_all(dir);
    }

    /// Every read a PUT makes over `objects` must be answerable from an index
    /// alone, and the manifest read must be a *range* over one bucket rather than
    /// the whole collection — that bucket read is what replaced the full pass the
    /// digest used to need on every write.
    #[tokio::test]
    async fn the_per_write_scans_of_objects_never_touch_a_table_row() {
        let dir = std::env::temp_dir().join(format!("sealbook-db-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("sealbook.db");
        let db = open_migrated(path.to_str().unwrap(), &storage_in(&dir))
            .await
            .unwrap()
            .0;

        // What the write path actually runs: the replaced object's size and
        // tombstone flag, and the one bucket whose digest changed.
        let replaced = "SELECT padded_size, tombstone FROM objects
             WHERE account_id = 'a' AND collection_id = 'c' AND id = 'o'";
        let bucket = "SELECT id, revision, tombstone, content_digest FROM objects
             WHERE account_id = 'a' AND collection_id = 'c'
               AND id >= 'ab' AND id < 'abg'";
        // Still used, by the rotation that re-derives the counters.
        let totals = "SELECT COUNT(*), COALESCE(SUM(padded_size), 0),
                 COALESCE(SUM(tombstone), 0)
             FROM objects WHERE account_id = 'a'";

        for (label, query) in [
            ("replaced object", replaced),
            ("bucket digest", bucket),
            ("rotation totals", totals),
        ] {
            let plan: Vec<String> =
                sqlx::query(sqlx::AssertSqlSafe(format!("EXPLAIN QUERY PLAN {query}")))
                    .fetch_all(&db)
                    .await
                    .unwrap()
                    .iter()
                    .map(|row| row.get::<String, _>("detail"))
                    .collect();
            assert!(
                plan.iter().any(|step| step.contains("COVERING INDEX")
                    || step.contains("USING INDEX sqlite_autoindex_objects_1")),
                "the {label} read is not index-only: {plan:?}"
            );
            assert!(
                !plan.iter().any(|step| step.contains("SCAN")),
                "the {label} read scans: {plan:?}"
            );
        }

        // The bucket read must seek on the id range, not filter the collection.
        let plan: Vec<String> =
            sqlx::query(sqlx::AssertSqlSafe(format!("EXPLAIN QUERY PLAN {bucket}")))
                .fetch_all(&db)
                .await
                .unwrap()
                .iter()
                .map(|row| row.get::<String, _>("detail"))
                .collect();
        assert!(
            plan.iter()
                .any(|step| step.contains("id>?") || step.contains("id<?")),
            "the bucket digest read does not seek on the id range: {plan:?}"
        );

        db.close().await;
        let _ = std::fs::remove_dir_all(dir);
    }

    /// The walk selects `ciphertext`, so a sort means spooling every object in the
    /// collection through a temp b-tree to hand back one page, on every page.
    #[tokio::test]
    async fn the_snapshot_walk_reads_its_page_in_revision_order() {
        let dir = std::env::temp_dir().join(format!("sealbook-db-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("sealbook.db");
        let db = open_migrated(path.to_str().unwrap(), &storage_in(&dir))
            .await
            .unwrap()
            .0;

        let plan: Vec<String> = sqlx::query(
            "EXPLAIN QUERY PLAN
             SELECT id AS object_id, revision, tombstone, nonce, ciphertext,
                    padded_size, content_type
             FROM objects
             WHERE account_id = 'a' AND collection_id = 'c' AND revision > 0
             ORDER BY revision ASC
             LIMIT 51",
        )
        .fetch_all(&db)
        .await
        .unwrap()
        .iter()
        .map(|row| row.get::<String, _>("detail"))
        .collect();

        assert!(
            !plan.iter().any(|step| step.contains("TEMP B-TREE")),
            "the snapshot walk sorts the collection to serve one page: {plan:?}"
        );
        assert!(
            plan.iter()
                .any(|step| step.contains("objects_account_meta") && step.contains("revision>")),
            "the snapshot walk does not seek on revision: {plan:?}"
        );

        db.close().await;
        let _ = std::fs::remove_dir_all(dir);
    }

    /// The change feed must still seek, now that no explicit index duplicates
    /// `object_revisions`' primary key.
    #[tokio::test]
    async fn the_change_feed_seeks_on_the_primary_key() {
        let dir = std::env::temp_dir().join(format!("sealbook-db-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("sealbook.db");
        let db = open_migrated(path.to_str().unwrap(), &storage_in(&dir))
            .await
            .unwrap()
            .0;

        let feed = "SELECT r.object_id, r.revision, r.tombstone, r.nonce, r.ciphertext,
                    r.padded_size, r.content_type
             FROM object_revisions r
             WHERE r.account_id = 'a' AND r.collection_id = 'c' AND r.revision > 3
             ORDER BY r.revision ASC
             LIMIT 51";
        let floor = "SELECT MIN(revision) FROM object_revisions WHERE account_id = 'a'";

        for (label, query) in [("change feed", feed), ("resync floor", floor)] {
            let plan: Vec<String> =
                sqlx::query(sqlx::AssertSqlSafe(format!("EXPLAIN QUERY PLAN {query}")))
                    .fetch_all(&db)
                    .await
                    .unwrap()
                    .iter()
                    .map(|row| row.get::<String, _>("detail"))
                    .collect();
            assert!(
                plan.iter().any(|step| step.contains("SEARCH")
                    && step.contains("sqlite_autoindex_object_revisions_1")),
                "the {label} no longer seeks on the primary key: {plan:?}"
            );
            assert!(
                !plan.iter().any(|step| step.contains("TEMP B-TREE")),
                "the {label} sorts: {plan:?}"
            );
        }

        db.close().await;
        let _ = std::fs::remove_dir_all(dir);
    }

    /// Both foreign-key cascades have to seek. Without an index on the
    /// referencing column, deleting one account scans every session and every
    /// object in the database, not just that account's.
    #[tokio::test]
    async fn the_cascading_deletes_never_scan_a_child_table() {
        let dir = std::env::temp_dir().join(format!("sealbook-db-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("sealbook.db");
        let db = open_migrated(path.to_str().unwrap(), &storage_in(&dir))
            .await
            .unwrap()
            .0;

        for (label, query) in [
            ("the account cascade", "DELETE FROM accounts WHERE id = 'a'"),
            (
                "the collection cascade",
                "DELETE FROM collections WHERE id = 'c'",
            ),
            ("the device cascade", "DELETE FROM devices WHERE id = 'd'"),
            (
                "an account's session revoke",
                "DELETE FROM sessions WHERE account_id = 'a'",
            ),
        ] {
            let plan: Vec<String> =
                sqlx::query(sqlx::AssertSqlSafe(format!("EXPLAIN QUERY PLAN {query}")))
                    .fetch_all(&db)
                    .await
                    .unwrap()
                    .iter()
                    .map(|row| row.get::<String, _>("detail"))
                    .collect();
            assert!(
                !plan.iter().any(|step| step.contains("SCAN")),
                "{label} scans a child table: {plan:?}"
            );
        }

        db.close().await;
        let _ = std::fs::remove_dir_all(dir);
    }

    /// The write paths take the write lock before they read, so two writers
    /// serialise instead of one of them failing after it has already read.
    ///
    /// A deferred `BEGIN` takes its read snapshot on the first `SELECT` and asks
    /// for the write lock only at the first write. If another connection commits
    /// in between, that write returns `SQLITE_BUSY_SNAPSHOT`, which the busy
    /// handler is never consulted about — so `busy_timeout` cannot absorb it and
    /// the request fails. Both halves are asserted here, because the contrast is
    /// the whole reason the write paths pass `BEGIN IMMEDIATE`.
    #[tokio::test]
    async fn writers_serialise_on_an_immediate_transaction() {
        let dir = std::env::temp_dir().join(format!("sealbook-db-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("sealbook.db");
        let db = open_migrated(path.to_str().unwrap(), &storage_in(&dir))
            .await
            .unwrap()
            .0;
        sqlx::query(
            "INSERT INTO accounts (id, username, opaque_record, created_at)
             VALUES ('account', 'account', X'', 0)",
        )
        .execute(&db)
        .await
        .unwrap();
        sqlx::query("INSERT INTO revision_seq (account_id, next_revision) VALUES ('account', 1)")
            .execute(&db)
            .await
            .unwrap();

        // What the deferred transaction the handlers used to open would do.
        let mut deferred = db.begin().await.unwrap();
        let read: i64 =
            sqlx::query_scalar("SELECT next_revision FROM revision_seq WHERE account_id = ?")
                .bind("account")
                .fetch_one(&mut *deferred)
                .await
                .unwrap();
        assert_eq!(read, 1);
        sqlx::query("UPDATE revision_seq SET next_revision = 2 WHERE account_id = 'account'")
            .execute(&db)
            .await
            .unwrap();
        let conflict =
            sqlx::query("UPDATE revision_seq SET next_revision = 2 WHERE account_id = 'account'")
                .execute(&mut *deferred)
                .await;
        assert!(
            conflict.is_err(),
            "a deferred writer that read a stale revision must not be able to write it"
        );
        drop(deferred);

        // What they do now: the second writer waits for the lock, then reads the
        // revision the first one committed rather than a stale one.
        let mut first = db.begin_with("BEGIN IMMEDIATE").await.unwrap();
        let second = tokio::spawn({
            let db = db.clone();
            async move {
                let mut tx = db.begin_with("BEGIN IMMEDIATE").await.expect("begin");
                let seen: i64 = sqlx::query_scalar(
                    "SELECT next_revision FROM revision_seq WHERE account_id = ?",
                )
                .bind("account")
                .fetch_one(&mut *tx)
                .await
                .expect("read");
                sqlx::query("UPDATE revision_seq SET next_revision = ? WHERE account_id = ?")
                    .bind(seen + 1)
                    .bind("account")
                    .execute(&mut *tx)
                    .await
                    .expect("write");
                tx.commit().await.expect("commit");
                seen
            }
        });
        // Long enough that the spawned writer is waiting on the lock, not racing
        // to take it first.
        tokio::time::sleep(Duration::from_millis(100)).await;
        sqlx::query("UPDATE revision_seq SET next_revision = 10 WHERE account_id = 'account'")
            .execute(&mut *first)
            .await
            .unwrap();
        first.commit().await.unwrap();

        let seen = second.await.unwrap();
        assert_eq!(seen, 10, "the second writer read a stale revision");
        let final_revision: i64 =
            sqlx::query_scalar("SELECT next_revision FROM revision_seq WHERE account_id = ?")
                .bind("account")
                .fetch_one(&db)
                .await
                .unwrap();
        assert_eq!(final_revision, 11, "the second write was lost");

        db.close().await;
        let _ = std::fs::remove_dir_all(dir);
    }

    #[tokio::test]
    async fn the_schema_carries_every_table_the_server_writes_to() {
        let (dir, db) = temp_db().await;
        migrate(&db, &storage_in(&dir)).await.unwrap();
        let tables: Vec<String> =
            sqlx::query_scalar("SELECT name FROM sqlite_master WHERE type = 'table'")
                .fetch_all(&db)
                .await
                .unwrap();
        for expected in [
            "meta",
            "accounts",
            "devices",
            "sessions",
            "collections",
            "key_wraps",
            "objects",
            "object_revisions",
            "revision_seq",
            "manifests",
            "manifest_digest_state",
            "attachments",
            "attachment_chunks",
            "attachment_totals",
            "blob_gc",
        ] {
            assert!(
                tables.iter().any(|name| name == expected),
                "missing table {expected}; have {tables:?}"
            );
        }
        db.close().await;
        let _ = std::fs::remove_dir_all(dir);
    }

    /// A database at schema version 3 holding one committed two-chunk
    /// attachment, its chunks inline.
    async fn v3_database_with_inline_chunks() -> (std::path::PathBuf, String) {
        let (dir, db) = temp_db().await;
        migrate_to_v1(&db).await.unwrap();
        migrate_to_v2(&db).await.unwrap();
        migrate_to_v3(&db).await.unwrap();
        for statement in [
            "INSERT INTO accounts (id, username, opaque_record, created_at)
             VALUES ('acct', 'acct', X'', 0)",
            "INSERT INTO collections (id, account_id, kind, created_at)
             VALUES ('coll', 'acct', 'vault', 0)",
            "INSERT INTO attachments
             (account_id, collection_id, attachment_id, state, chunk_size, chunk_count,
              total_ciphertext_size, created_at, committed_at)
             VALUES ('acct', 'coll', 'att', 'committed', 65536, 2, 8192, 0, 0)",
        ] {
            sqlx::query(statement).execute(&db).await.unwrap();
        }
        for index in 0..2u8 {
            sqlx::query(
                "INSERT INTO attachment_chunks
                 (account_id, collection_id, attachment_id, chunk_index, nonce, ciphertext)
                 VALUES ('acct', 'coll', 'att', ?, ?, ?)",
            )
            .bind(i64::from(index))
            .bind(vec![index; 24])
            .bind(inline_ciphertext(index))
            .execute(&db)
            .await
            .unwrap();
        }
        db.close().await;
        let path = dir.join("sealbook.db").to_str().unwrap().to_string();
        (dir, path)
    }

    fn inline_ciphertext(index: u8) -> Vec<u8> {
        (0..4096u32)
            .map(|i| (i % 251) as u8 ^ (index + 1))
            .collect()
    }

    async fn assert_chunks_moved_intact(db: &Pool<Sqlite>, blobs: &BlobStore) {
        let rows: Vec<(i64, String, i64, Vec<u8>)> = sqlx::query_as(
            "SELECT c.chunk_index, c.blob_id, c.ciphertext_size, a.storage_wrap
             FROM attachment_chunks c JOIN attachments a USING (attachment_id)
             ORDER BY c.chunk_index",
        )
        .fetch_all(db)
        .await
        .unwrap();
        assert_eq!(rows.len(), 2);
        let owner = BlobOwner {
            account_id: "acct",
            collection_id: "coll",
            attachment_id: "att",
        };
        for (index, name, size, wrap) in rows {
            let payload = blobs.read(&wrap, &owner, index as u32, &name).unwrap();
            assert_eq!(payload[..24], vec![index as u8; 24]);
            assert_eq!(payload[24..], inline_ciphertext(index as u8));
            assert_eq!(size, 4096);
        }
        let columns = columns(db, "attachment_chunks").await;
        assert!(!columns.contains(&"nonce".to_string()));
        assert!(!columns.contains(&"ciphertext".to_string()));
    }

    #[tokio::test]
    async fn inline_chunks_move_to_files_and_leave_the_database() {
        let (dir, path) = v3_database_with_inline_chunks().await;
        let needle = inline_ciphertext(0)[..64].to_vec();
        assert!(contains(&raw_bytes_of_every_database_file(&path), &needle));

        let (db, blobs) = open_migrated(&path, &storage(&path)).await.unwrap();
        assert_eq!(schema_version(&db).await.unwrap(), SCHEMA_VERSION);
        assert_chunks_moved_intact(&db, &blobs).await;
        assert!(
            !contains(&raw_bytes_of_every_database_file(&path), &needle),
            "old ciphertext left in the database files"
        );
        let pending: i64 =
            sqlx::query_scalar("SELECT COUNT(*) FROM meta WHERE k = 'scrub_pending'")
                .fetch_one(&db)
                .await
                .unwrap();
        assert_eq!(pending, 0);
        db.close().await;
        let _ = std::fs::remove_dir_all(dir);
    }

    #[tokio::test]
    async fn a_move_stopped_part_way_finishes_at_the_next_start() {
        let (dir, path) = v3_database_with_inline_chunks().await;
        let config = storage(&path);
        {
            let db = open_db(&path).await.unwrap();
            migrate_to_v4(&db).await.unwrap();
            let blobs = BlobStore::open(&config, &db).await.unwrap();
            wrap_keys_for_existing_attachments(&db, &blobs)
                .await
                .unwrap();
            assert_eq!(move_chunk_batch(&db, &blobs, 1).await.unwrap(), 1);
            db.close().await;
        }
        let (db, blobs) = open_migrated(&path, &config).await.unwrap();
        assert_chunks_moved_intact(&db, &blobs).await;
        db.close().await;
        let _ = std::fs::remove_dir_all(dir);
    }

    #[tokio::test]
    async fn a_move_without_room_keeps_the_chunks_where_they_were() {
        let (dir, path) = v3_database_with_inline_chunks().await;
        let config = StorageConfig {
            min_free_bytes: u64::MAX,
            ..storage(&path)
        };
        let error = open_migrated(&path, &config).await.expect_err("no room");
        assert!(error.to_string().contains("bytes free"), "{error}");

        let db = open_db(&path).await.unwrap();
        let inline: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM attachment_chunks
             WHERE blob_id IS NULL AND LENGTH(ciphertext) = 4096",
        )
        .fetch_one(&db)
        .await
        .unwrap();
        assert_eq!(inline, 2);
        db.close().await;
        let _ = std::fs::remove_dir_all(dir);
    }

    #[tokio::test]
    async fn a_snapshot_is_one_self_contained_file() {
        let (dir, path) = v3_database_with_inline_chunks().await;
        let (db, _) = open_migrated(&path, &storage(&path)).await.unwrap();
        let target = dir.join("snapshot");
        snapshot_database(&db, &target).await.unwrap();
        // Replacing an earlier snapshot works the same way.
        snapshot_database(&db, &target).await.unwrap();
        db.close().await;

        let names: Vec<_> = std::fs::read_dir(&target)
            .unwrap()
            .map(|entry| entry.unwrap().file_name())
            .collect();
        assert_eq!(names, vec!["sealbook.db"]);
        let copy = open_db(target.join("sealbook.db").to_str().unwrap())
            .await
            .unwrap();
        let chunks: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM attachment_chunks")
            .fetch_one(&copy)
            .await
            .unwrap();
        assert_eq!(chunks, 2);
        copy.close().await;
        let _ = std::fs::remove_dir_all(dir);
    }
}
