use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::atomic::AtomicU64;
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use anyhow::Context;
use axum::extract::DefaultBodyLimit;
use axum::http::StatusCode;
use axum::middleware::{from_fn, from_fn_with_state};
use axum::routing::{delete, get, post, put};
use axum::{Json, Router};
use sqlx::{Pool, Sqlite};
use tokio::sync::Mutex;
use tracing::info;
use uuid::Uuid;

use sealbook_crypto::opaque::{OpaqueServerLogin, OpaqueServerSetup};
use sealbook_crypto::{DeviceHpkePublic, DeviceSigningPublic, DECOY_KEY_LEN};
use sealbook_protocol::{DevicePublicKeys, DualSignatureBody, ErrorBody};

pub mod healthcheck;
mod manifest;
mod rate_limit;
pub mod tls;

mod account;
mod attachments;
mod auth;
mod blob_store;
mod client_ip;
mod connections;
mod db;
mod decoy;
mod devices;
mod download;
mod http;
mod landing;
mod large_body;
mod objects;
mod pairing;
mod recovery;
mod roster;
mod session;
mod settings;
mod validate;

pub use blob_store::StorageConfig;

use account::*;
use attachments::*;
use auth::*;
use blob_store::{BlobStore, ORPHAN_AGE};
use client_ip::TrustedProxies;
use connections::ConnectionLimit;
use db::*;
use devices::*;
use http::*;
use large_body::{Gate, Policy};
use objects::*;
use pairing::*;
use rate_limit::{network, RateLimiter};
use recovery::*;
use session::*;
use tower_http::timeout::TimeoutLayer;

/// A login challenge that has been issued but not yet opened by the device.
struct PendingChallenge {
    username: String,
    device_id: Uuid,
    challenge: [u8; 32],
    created: Instant,
}

struct PendingLogin {
    state: OpaqueServerLogin,
    /// The password record this login was started against. A password change or a
    /// recovery replaces it, and a login begun before that must not finish after.
    opaque_record: Vec<u8>,
    created: Instant,
    username: String,
    device_id: Uuid,
    challenge: [u8; 32],
}

struct PendingPair {
    username: String,
    account_id: Option<String>,
    /// The address this handshake was started from, so that making room in a
    /// full table can take it from whoever is using the most of it.
    source: IpAddr,
    device: DevicePublicKeys,
    enrollment_signature: DualSignatureBody,
    /// The code's first three words: what the approving device looks this up by.
    nameplate: String,
    /// The CPace session id and the two shares, relayed as they are. The server
    /// never holds the code's secret words, so it cannot finish either run.
    sid: Vec<u8>,
    joiner_share: Vec<u8>,
    approver_share: Option<Vec<u8>>,
    /// The device that answered with `approver_share`, the only one that may
    /// approve: the run's keys are on it and nowhere else.
    responder: Option<String>,
    /// Sealed by the joining device for the approving one.
    hello: Option<Vec<u8>>,
    /// Sealed by the approving device for the joining one, with the approval.
    sealed_pin: Option<Vec<u8>>,
    created: Instant,
    approved: bool,
}

struct PendingRecovery {
    username: String,
    challenge: [u8; 32],
    created: Instant,
}

struct PendingPasswordChange {
    account_id: String,
    device_id: String,
    challenge: [u8; 32],
    created: Instant,
}

/// A challenge issued for an account mutation, pending its signed request.
struct PendingAccountOp {
    purpose: OpPurpose,
    account_id: String,
    device_id: String,
    challenge: [u8; 32],
    created: Instant,
}

/// Which route issued a pending challenge. Each route has its own rate limit,
/// so a challenge is only redeemable by the operations its route meters.
#[derive(Clone, Copy, PartialEq, Eq)]
enum OpPurpose {
    Account,
    Attachment,
}

/// Per-account storage ceilings, so one account cannot fill the volume.
///
/// Enforced on writes only: a rotation replaces objects rather than adding them,
/// and refusing one would leave a revoked device holding a key that still works.
#[derive(Clone, Copy, Debug)]
pub struct Limits {
    pub max_objects: i64,
    pub max_bytes: i64,
    /// Largest rotation request body this server will accept, and therefore the
    /// real ceiling on a vault's size — see `rotation_body_estimate`.
    pub max_rotation_body: usize,
    /// How many rotations may be in flight at once. Multiplies
    /// `rotation_peak_bytes`, so it is part of the memory budget rather than a
    /// throughput setting.
    pub max_concurrent_rotations: usize,
    /// Total attachment ciphertext bytes an account may store.
    ///
    /// Deliberately separate from `max_bytes`: attachments are never carried by
    /// a rotation body and never pulled by the eager change feed, so they do not
    /// enter the rotation budget that `max_bytes` is bound to. Folding them in
    /// would either refuse legitimate object writes or let an unrotated,
    /// unbounded photo store defeat the rotation invariant.
    pub max_attachment_bytes: i64,
    /// How many attachments an account may store.
    pub max_attachment_count: i64,
}

impl Default for Limits {
    fn default() -> Self {
        // The three settings below are one budget, not three choices. A rotation
        // carries the whole vault in one body, buffered and parsed whole, so the
        // vault quota sets the body size and the body size times the concurrency
        // sets the server's peak memory. They are sized for the smallest machine
        // someone would self-host on — a single-board computer or a small VPS —
        // and `the_default_limits_fit_a_small_machine` holds them to it. The
        // README says how to raise them together for a larger one.
        Self {
            max_objects: 50_000,
            // Enough for notes, which are the first content type that is
            // routinely large: at the 8 MiB per-object ceiling this is 8 objects
            // deep, and hitting the quota blocks *every* write, contacts
            // included, not just the oversized one. A vault at both ceilings at
            // once still fits one rotation body, which
            // `the_default_quota_can_be_rotated` checks.
            max_bytes: 64 * 1024 * 1024,
            // Tracks `max_bytes`: the estimate for a vault at both ceilings is
            // roughly 104 MiB, and `rotatable_bytes_ceiling` must stay above
            // `max_bytes` or writes are refused before the quota is reached.
            max_rotation_body: 128 * 1024 * 1024,
            // One, because this multiplies the figure above. A second concurrent
            // rotation doubles the server's peak memory to buy throughput on the
            // rarest request it serves.
            max_concurrent_rotations: 1,
            // No ceiling: a drive holds whatever its owner puts in it, and the
            // free-space floor on the volume is what stops a disk filling. A
            // server shared by several accounts should set both, and starting
            // one without them says so. Unlike object storage this is pure
            // disk: it is never buffered whole in memory, so it does not feed
            // the rotation budget and can be set independently.
            max_attachment_bytes: i64::MAX,
            max_attachment_count: i64::MAX,
        }
    }
}

impl Limits {
    fn from_env() -> anyhow::Result<Self> {
        let defaults = Self::default();
        Ok(Self {
            max_objects: settings::positive("SEALBOOK_MAX_OBJECTS", defaults.max_objects)?,
            max_bytes: settings::positive("SEALBOOK_MAX_BYTES", defaults.max_bytes)?,
            max_rotation_body: settings::positive(
                "SEALBOOK_MAX_ROTATION_BODY",
                defaults.max_rotation_body as i64,
            )? as usize,
            max_concurrent_rotations: settings::positive(
                "SEALBOOK_MAX_CONCURRENT_ROTATIONS",
                defaults.max_concurrent_rotations as i64,
            )? as usize,
            max_attachment_bytes: settings::positive(
                "SEALBOOK_MAX_ATTACHMENT_BYTES",
                defaults.max_attachment_bytes,
            )?,
            max_attachment_count: settings::positive(
                "SEALBOOK_MAX_ATTACHMENT_COUNT",
                defaults.max_attachment_count,
            )?,
        })
    }

    /// Whether a vault of this shape could still be rotated.
    ///
    /// Checked on every write, so that a vault can never grow into a state where
    /// revoking a device is impossible.
    fn rotation_fits(&self, objects: i64, padded_bytes: i64, tombstones: i64) -> bool {
        rotation_body_estimate(objects, padded_bytes, tombstones) <= self.max_rotation_body as i64
    }

    /// Rough peak memory of the whole server while it rotates and does little
    /// else.
    ///
    /// A body is buffered whole and then parsed whole, and the parsed ciphertexts
    /// are base64-decoded, so three quarters of the body exists a second time
    /// while the request is in flight. Logged at startup, because this is the
    /// number that decides whether the machine survives a revocation and it was
    /// previously only derivable from three separate settings.
    pub(crate) fn rotation_peak_bytes(&self) -> usize {
        self.max_concurrent_rotations
            .saturating_mul(
                self.max_rotation_body
                    .saturating_add(self.max_rotation_body / 4 * 3),
            )
            .saturating_add(REST_OF_SERVER_BYTES)
    }

    /// The largest vault, in padded bytes, that can still be rotated. Logged at
    /// startup so an operator sees the effective ceiling rather than inferring it.
    fn rotatable_bytes_ceiling(&self) -> i64 {
        let retirements = self
            .max_objects
            .saturating_mul(ROTATION_PER_RETIREMENT_OVERHEAD);
        let budget = (self.max_rotation_body as i64)
            .saturating_sub(ROTATION_ENVELOPE)
            .saturating_sub(retirements);
        (budget.max(0) * 3 / 4).saturating_sub(16)
    }
}

/// What the server holds during a rotation besides the bodies, such as database
/// caches and memory earlier requests freed but the allocator kept. Measured in
/// total at 75 to 193 MB, without growing with the vault.
const REST_OF_SERVER_BYTES: usize = 192 * 1024 * 1024;

/// Fixed cost of a rotation body: the new key wraps for every device, the phrase
/// recovery record, and the signed manifest. Generous, so it covers a fully
/// populated device list.
const ROTATION_ENVELOPE: i64 = 128 * 1024;

/// JSON scaffolding per rotated object: the field names, the object id, nonce,
/// revision, padded size, content type and tombstone flag. Rounded up.
const ROTATION_PER_OBJECT_OVERHEAD: i64 = 320;

/// Bytes per tombstone a rotation retires: one quoted UUID and a comma in
/// `drop_tombstones`. Rounded up from 39.
const ROTATION_PER_RETIREMENT_OVERHEAD: i64 = 48;

/// Bytes of JSON a rotation request would carry for a vault of this shape.
///
/// A rotation re-encrypts the entire vault in one request body, so a vault that
/// has outgrown `max_rotation_body` cannot be rotated — and a rotation that
/// cannot be sent means a revoked device keeps a collection key that still opens
/// everything it ever synced. That is the failure this projection exists to stop:
/// checking it on every write turns a silently failed revocation later into a
/// refused write now.
///
/// Deliberately an over-estimate. Each object's ciphertext is its padded
/// plaintext plus a 16-byte AEAD tag, which base64url expands by four thirds.
/// `tombstones` is counted because a rotation also names every tombstone it
/// retires, and a vault at the tombstone ceiling carries as many of those ids as
/// it has objects.
pub(crate) fn rotation_body_estimate(objects: i64, padded_bytes: i64, tombstones: i64) -> i64 {
    let ciphertext = padded_bytes.saturating_add(objects.saturating_mul(16));
    let encoded = ciphertext.saturating_mul(4).saturating_add(2) / 3;
    ROTATION_ENVELOPE
        .saturating_add(objects.saturating_mul(ROTATION_PER_OBJECT_OVERHEAD))
        .saturating_add(tombstones.saturating_mul(ROTATION_PER_RETIREMENT_OVERHEAD))
        .saturating_add(encoded)
}

struct AppState {
    db: Pool<Sqlite>,
    blobs: Arc<BlobStore>,
    /// Bytes set aside for the request bodies arriving on disk.
    disk_reserved: AtomicU64,
    storage: StorageConfig,
    limits: Limits,
    opaque: OpaqueServerSetup,
    dummy_record: Vec<u8>,
    dummy_hpke_pk: DeviceHpkePublic,
    decoy_key: [u8; DECOY_KEY_LEN],
    dummy_phrase_recovery_pk: DeviceSigningPublic,
    pending_challenges: Mutex<HashMap<Uuid, PendingChallenge>>,
    pending_logins: Mutex<HashMap<Uuid, PendingLogin>>,
    pending_pairs: Mutex<HashMap<Uuid, PendingPair>>,
    pending_recoveries: Mutex<HashMap<Uuid, PendingRecovery>>,
    pending_password_changes: Mutex<HashMap<Uuid, PendingPasswordChange>>,
    pending_account_ops: Mutex<HashMap<Uuid, PendingAccountOp>>,
    limiter: RateLimiter,
    trusted_proxies: TrustedProxies,
    registration: Registration,
    downloads: download::Downloads,
    revision_logs: RevisionLogs,
    /// Apart from `downloads`, so that slow file downloads do not hold up a sync.
    vault_reads: download::Downloads,
}

type Shared = Arc<AppState>;

/// Whether this server will create new accounts.
///
/// Open was the only behaviour, and for a server that is usually one household
/// it is the most surprising default on offer: anyone who can reach the port
/// could create an account. The README warned about it, which is not the same as
/// being able to do something about it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Registration {
    Open,
    Closed,
}

impl Registration {
    /// Reads `SEALBOOK_DISABLE_REGISTRATION`.
    ///
    /// Refuses a value it does not recognise rather than falling back, because
    /// the fallback is the permissive one: an operator who misspells this would
    /// otherwise be told nothing and left serving an open server.
    pub fn from_env() -> anyhow::Result<Self> {
        match settings::read("SEALBOOK_DISABLE_REGISTRATION")? {
            Some(value) => Self::parse(&value),
            None => Ok(Self::Open),
        }
    }

    fn parse(value: &str) -> anyhow::Result<Self> {
        match value.to_ascii_lowercase().as_str() {
            "1" | "true" | "yes" | "on" => Ok(Self::Closed),
            "0" | "false" | "no" | "off" => Ok(Self::Open),
            other => anyhow::bail!(
                "unknown SEALBOOK_DISABLE_REGISTRATION={other}; expected 1, true, yes or on \
                 to close registration, or 0, false, no or off to leave it open"
            ),
        }
    }

    pub fn is_open(&self) -> bool {
        matches!(self, Self::Open)
    }
}

pub async fn app(db_path: &str) -> anyhow::Result<Router> {
    app_with(db_path, Limits::from_env()?, Registration::from_env()?).await
}

/// Builds the app with explicit storage limits, rather than reading the
/// environment. Tests use this so that one test's quota cannot affect another's.
pub async fn app_with_limits(db_path: &str, limits: Limits) -> anyhow::Result<Router> {
    app_with(db_path, limits, Registration::Open).await
}

/// Builds the app with every policy given explicitly.
///
/// Tests take this rather than setting `SEALBOOK_DISABLE_REGISTRATION`, which
/// the whole process shares and so every other test running beside them would
/// see.
pub async fn app_with(
    db_path: &str,
    limits: Limits,
    registration: Registration,
) -> anyhow::Result<Router> {
    let storage = StorageConfig::from_env(db_path)?;
    app_with_storage(db_path, limits, registration, storage).await
}

/// Like [`app_with`], with the attachment storage given too.
pub async fn app_with_storage(
    db_path: &str,
    limits: Limits,
    registration: Registration,
    storage: StorageConfig,
) -> anyhow::Result<Router> {
    // Before the database is opened, so that a mistake here changes nothing.
    let trusted_proxies = TrustedProxies::from_env()?;
    let retention = revision_retention()?;
    let full_check = settings::flag("SEALBOOK_FULL_INTEGRITY_CHECK")?;
    let (db, blobs) = open_migrated(db_path, &storage).await?;
    verify_db_integrity(&db, full_check).await?;
    db::log_contents(&db).await?;
    db::log_migration_state(&db).await?;
    report_missing_files(&blobs, &db).await;
    report_unlimited_attachments(&db, &limits).await;
    let opaque = load_or_create_setup(&db).await?;
    let dummy_record = load_or_create_dummy(&db, &opaque).await?;
    let dummy_hpke_pk = load_or_create_dummy_hpke(&db).await?;
    let decoy_key = load_or_create_decoy_key(&db).await?;
    let dummy_phrase_recovery_pk = load_or_create_dummy_phrase_pk(&db).await?;
    let state = Arc::new(AppState {
        db,
        blobs: Arc::new(blobs),
        disk_reserved: AtomicU64::new(0),
        storage,
        limits,
        opaque,
        dummy_record,
        dummy_hpke_pk,
        decoy_key,
        dummy_phrase_recovery_pk,
        pending_challenges: Mutex::new(HashMap::new()),
        pending_logins: Mutex::new(HashMap::new()),
        pending_pairs: Mutex::new(HashMap::new()),
        pending_recoveries: Mutex::new(HashMap::new()),
        pending_password_changes: Mutex::new(HashMap::new()),
        pending_account_ops: Mutex::new(HashMap::new()),
        limiter: RateLimiter::new(),
        trusted_proxies,
        registration,
        downloads: download::Downloads::new(),
        vault_reads: download::Downloads::new(),
        revision_logs: RevisionLogs::default(),
    });
    spawn_session_sweeper(state.clone(), retention);
    Ok(router(state.clone()).with_state(state))
}

/// Checks a restored backup: the database is sound, the storage key is the one
/// it was written under, and every committed attachment file opens. Returns how
/// many chunks were checked.
pub async fn verify_storage(db_path: &str) -> anyhow::Result<usize> {
    let storage = StorageConfig::from_env(db_path)?;
    // Either would otherwise be created, and an empty database would pass.
    for required in [Path::new(db_path), storage.key_file.as_path()] {
        if !required.is_file() {
            anyhow::bail!("{} does not exist", required.display());
        }
    }
    let (db, blobs) = open_migrated(db_path, &storage).await?;
    verify_db_integrity(&db, settings::flag("SEALBOOK_FULL_INTEGRITY_CHECK")?).await?;
    let (checked, failed) = blobs.verify_files(&db).await?;
    db.close().await;
    if failed > 0 {
        anyhow::bail!("{failed} of {checked} attachment chunks are missing or do not open");
    }
    Ok(checked)
}

/// Says so when accounts share a server that sets no attachment quota: the
/// free-space floor protects the machine, not one account from another.
async fn report_unlimited_attachments(db: &Pool<Sqlite>, limits: &Limits) {
    if limits.max_attachment_bytes != i64::MAX && limits.max_attachment_count != i64::MAX {
        return;
    }
    let accounts: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM accounts")
        .fetch_one(db)
        .await
        .unwrap_or(0);
    if accounts > 1 {
        tracing::warn!(
            accounts,
            "attachments have no quota and this server has several accounts, so one can fill \
             the disk for all; set SEALBOOK_MAX_ATTACHMENT_BYTES and SEALBOOK_MAX_ATTACHMENT_COUNT"
        );
    }
}

async fn report_missing_files(blobs: &BlobStore, db: &Pool<Sqlite>) {
    match blobs.missing_files(db).await {
        Ok(0) => {}
        Ok(chunks) => tracing::error!(
            chunks,
            "committed attachments have missing files; restore the blob directory from a backup"
        ),
        Err(error) => tracing::warn!(%error, "checking the attachment files failed"),
    }
}

/// Whether the last snapshot is old enough to replace.
fn snapshot_due(storage: &StorageConfig) -> bool {
    if storage.snapshot_interval.is_zero() {
        return false;
    }
    std::fs::metadata(storage.snapshot_dir().join("sealbook.db"))
        .and_then(|metadata| metadata.modified())
        .map_or(true, |written| {
            written
                .elapsed()
                .is_ok_and(|age| age >= storage.snapshot_interval)
        })
}

/// Interval between sweeps of the sessions table.
const SESSION_SWEEP_INTERVAL: Duration = Duration::from_secs(900);
const RECONCILE_INTERVAL: Duration = Duration::from_secs(24 * 60 * 60);

/// Deletes sessions whose expiry has passed.
///
/// Expiry is already enforced when a token is presented, so this is purely
/// housekeeping: without it, every session a user simply walked away from stays
/// in the table forever.
pub(crate) async fn sweep_expired_sessions(db: &Pool<Sqlite>) -> Result<u64, sqlx::Error> {
    let deleted = sqlx::query("DELETE FROM sessions WHERE expires_at < ?")
        .bind(now())
        .execute(db)
        .await?
        .rows_affected();
    Ok(deleted)
}

/// How long a superseded object revision is kept.
///
/// The change feed replays revisions so a client can catch up incrementally, so
/// the log has to outlive any gap a client might realistically have. Beyond that
/// it is dead weight: every write and every rotation appends another full copy of
/// the ciphertext, nothing read it, and the storage quota counts only the live
/// `objects` table — so a long-lived vault's disk use was unbounded and invisible.
///
/// A client that has been away longer than this is not stranded: `changes` says so
/// and serves the full current state instead, which is complete because tombstones
/// live in `objects` rather than only in the log.
fn revision_retention() -> anyhow::Result<Duration> {
    const DEFAULT_DAYS: i64 = 30;
    let days = settings::positive("SEALBOOK_REVISION_RETENTION_DAYS", DEFAULT_DAYS)?;
    Ok(Duration::from_secs((days as u64).saturating_mul(86_400)))
}

/// Rows deleted per statement by the retention sweeps.
///
/// One unbounded `DELETE` holds the write lock for as long as it takes and grows
/// the WAL by everything it touches, which on the first sweep after a backlog
/// means blocking every write in the process. Batching gives other writers the
/// lock back between statements.
const PRUNE_BATCH: i64 = 2_000;

/// Bytes charged per retained revision on top of its padded size: the AEAD tag,
/// the row header, the ids and the index entry. Deliberately an over-estimate,
/// like `rotation_body_estimate`.
const REVISION_ROW_OVERHEAD: i64 = 64;

/// Deletes superseded object revisions older than the retention window.
///
/// The newest revision of each account is kept whatever its age, so that a
/// caught-up client still gets an empty incremental answer rather than being sent
/// round a full resync every time it polls an idle vault.
pub async fn prune_old_revisions(
    db: &Pool<Sqlite>,
    retention: Duration,
) -> Result<u64, sqlx::Error> {
    let cutoff = now().saturating_sub(retention.as_secs() as i64);
    let mut total = 0;
    loop {
        let deleted = sqlx::query(
            "DELETE FROM object_revisions WHERE rowid IN (
                 SELECT r.rowid FROM object_revisions r
                 WHERE r.created_at < ?
                   AND r.revision < COALESCE(
                       (SELECT s.next_revision - 1 FROM revision_seq s
                         WHERE s.account_id = r.account_id),
                       0)
                 LIMIT ?)",
        )
        .bind(cutoff)
        .bind(PRUNE_BATCH)
        .execute(db)
        .await?
        .rows_affected();
        total += deleted;
        if deleted < PRUNE_BATCH as u64 {
            return Ok(total);
        }
    }
}

/// Deletes an account's oldest retained revisions once its log outgrows `budget`.
///
/// The storage quota counts only the live `objects` table, so before this the
/// revision log was bounded by the retention window and the write rate and by
/// nothing else: at the rates the limiter permits, one account within its byte
/// quota could append terabytes a day and every byte stayed for thirty days. Age was
/// capping how long a revision lived, not how many there were.
///
/// Dropping the oldest first raises an away client's chance of being told to
/// resync, which is a supported answer and the same one the age sweep already
/// produces. The newest revision of each account is kept regardless, so a
/// caught-up client is never sent round a resync by this.
pub async fn prune_oversized_revision_logs(
    db: &Pool<Sqlite>,
    budget: i64,
) -> Result<u64, sqlx::Error> {
    let mut total = 0;
    loop {
        // The running total is per account, newest revision first, so `running`
        // is what the log would cost if it were kept back to this row. Every row
        // past the budget goes, oldest first.
        //
        // Both correlated references are qualified: unqualified, `account_id`
        // inside the subquery resolves against `revision_seq` itself, which
        // silently compares every row to one arbitrary account's watermark.
        let deleted = sqlx::query(
            "DELETE FROM object_revisions WHERE rowid IN (
                 SELECT r.rowid FROM (
                     SELECT rowid AS rowid, account_id AS account_id,
                            revision AS revision,
                            SUM(padded_size + ?) OVER (
                                PARTITION BY account_id ORDER BY revision DESC
                                ROWS BETWEEN UNBOUNDED PRECEDING AND CURRENT ROW
                            ) AS running
                     FROM object_revisions) AS r
                 WHERE r.running > ?
                   AND r.revision < COALESCE(
                       (SELECT s.next_revision - 1 FROM revision_seq s
                         WHERE s.account_id = r.account_id),
                       0)
                 ORDER BY r.running DESC
                 LIMIT ?)",
        )
        .bind(REVISION_ROW_OVERHEAD)
        .bind(budget)
        .bind(PRUNE_BATCH)
        .execute(db)
        .await?
        .rows_affected();
        total += deleted;
        if deleted < PRUNE_BATCH as u64 {
            return Ok(total);
        }
    }
}

/// Bytes each account has added to its revision log since a write last trimmed it.
///
/// The sweep alone let a log grow for as long as the write rate allowed between
/// two passes, enough to fill a disk. Finding a log's size means reading all of
/// it, so a write does that only once its account has added a quarter of the
/// budget, which is then the most a log can be over by, plus one request.
///
/// Kept in memory because a restart begins with a sweep.
#[derive(Default)]
struct RevisionLogs {
    added: std::sync::Mutex<HashMap<String, i64>>,
}

impl RevisionLogs {
    fn added(&self) -> std::sync::MutexGuard<'_, HashMap<String, i64>> {
        self.added
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// Counts what a write has just logged and trims the log if it is due.
    ///
    /// Returns the bytes to give to `settle` once the transaction commits. Until
    /// then they stay counted, so a commit that fails does not put off the next
    /// trim.
    async fn charge(
        &self,
        tx: &mut sqlx::Transaction<'_, Sqlite>,
        account_id: &str,
        bytes: i64,
        budget: i64,
    ) -> Result<i64, sqlx::Error> {
        let added = {
            let mut accounts = self.added();
            let added = accounts.entry(account_id.to_string()).or_default();
            *added += bytes;
            *added
        };
        if added <= budget / 4 {
            return Ok(0);
        }
        sqlx::query(
            "DELETE FROM object_revisions
             WHERE account_id = ?1
               AND revision < (SELECT next_revision - 1 FROM revision_seq WHERE account_id = ?1)
               AND revision <= (
                   SELECT MAX(revision) FROM (
                       SELECT revision,
                              SUM(padded_size + ?2) OVER (
                                  ORDER BY revision DESC
                                  ROWS BETWEEN UNBOUNDED PRECEDING AND CURRENT ROW
                              ) AS running
                       FROM object_revisions WHERE account_id = ?1)
                   WHERE running > ?3)",
        )
        .bind(account_id)
        .bind(REVISION_ROW_OVERHEAD)
        .bind(budget)
        .execute(&mut **tx)
        .await?;
        Ok(added)
    }

    fn settle(&self, account_id: &str, trimmed: i64) {
        let mut accounts = self.added();
        if let Some(added) = accounts.get_mut(account_id) {
            *added -= trimmed;
            if *added <= 0 {
                accounts.remove(account_id);
            }
        }
    }
}

fn spawn_session_sweeper(state: Shared, retention: Duration) {
    tokio::spawn(async move {
        info!(
            revision_retention_days = retention.as_secs() / 86_400,
            sweep_interval_secs = SESSION_SWEEP_INTERVAL.as_secs(),
            "housekeeping; a client away longer than the retention window resyncs in full"
        );
        let mut reconciled: Option<Instant> = None;
        loop {
            match sweep_expired_sessions(&state.db).await {
                Ok(deleted) if deleted > 0 => {
                    info!(deleted, "swept expired sessions");
                }
                Ok(_) => {}
                Err(error) => {
                    tracing::warn!(%error, "sweeping expired sessions failed");
                }
            }
            match prune_old_revisions(&state.db, retention).await {
                Ok(deleted) if deleted > 0 => {
                    info!(deleted, "pruned superseded object revisions");
                }
                Ok(_) => {}
                Err(error) => {
                    tracing::warn!(%error, "pruning object revisions failed");
                }
            }
            // The log gets the same byte budget as the live vault, so an account's
            // total footprint stays within about twice its quota. Writes hold it
            // near that between sweeps: see `RevisionLogs`.
            match prune_oversized_revision_logs(&state.db, state.limits.max_bytes).await {
                Ok(deleted) if deleted > 0 => {
                    info!(deleted, "pruned revision logs past their byte budget");
                }
                Ok(_) => {}
                Err(error) => {
                    tracing::warn!(%error, "pruning oversized revision logs failed");
                }
            }
            match attachments::sweep_pending_attachments(&state.db).await {
                Ok(deleted) if deleted > 0 => {
                    info!(deleted, "swept abandoned pending attachments");
                }
                Ok(_) => {}
                Err(error) => {
                    tracing::warn!(%error, "sweeping pending attachments failed");
                }
            }
            match state
                .blobs
                .collect_garbage(&state.db, state.storage.gc_grace())
                .await
            {
                Ok(removed) if removed > 0 => info!(removed, "removed deleted attachment files"),
                Ok(_) => {}
                Err(error) => tracing::warn!(%error, "removing deleted attachment files failed"),
            }
            // Every sweep, not only after a prune: a deleted attachment's key
            // stays readable in the log until it is truncated.
            if let Err(error) = db::checkpoint_wal(&state.db).await {
                tracing::warn!(%error, "checkpointing the WAL failed");
            }
            if reconciled.is_none_or(|at| at.elapsed() >= RECONCILE_INTERVAL) {
                match state.blobs.remove_orphans(&state.db, ORPHAN_AGE).await {
                    Ok(removed) if removed > 0 => info!(removed, "removed orphaned files"),
                    Ok(_) => {}
                    Err(error) => tracing::warn!(%error, "removing orphaned files failed"),
                }
                // Startup has just reported them, so only later passes do.
                if reconciled.is_some() {
                    report_missing_files(&state.blobs, &state.db).await;
                }
                reconciled = Some(Instant::now());
            }
            if snapshot_due(&state.storage) {
                let dir = state.storage.snapshot_dir();
                if let Err(error) = db::snapshot_database(&state.db, &dir).await {
                    tracing::warn!(error = %format!("{error:#}"), "the database snapshot failed");
                }
            }
            tokio::time::sleep(SESSION_SWEEP_INTERVAL).await;
        }
    });
}

/// Whether the server is running in production mode, which tightens defaults
/// that are deliberately permissive during development.
pub(crate) fn is_production() -> anyhow::Result<bool> {
    match settings::read("SEALBOOK_ENV")? {
        Some(value) => parse_environment(&value),
        None => Ok(false),
    }
}

fn parse_environment(value: &str) -> anyhow::Result<bool> {
    match value.to_ascii_lowercase().as_str() {
        "production" => Ok(true),
        "development" => Ok(false),
        _ => anyhow::bail!("unknown SEALBOOK_ENV={value}; expected production or development"),
    }
}

/// Writes the certificate where a pinning client can find it.
///
/// Exported only where asked: writing it into the working directory on every
/// start is surprising and scatters stale copies that clients then pin to. A
/// development copy that no longer matches is replaced, since a stale pin fails
/// as a name mismatch rather than as the mismatch it is.
fn export_certificate(cert_pem: &str, production: bool) -> anyhow::Result<()> {
    if let Some(export) = std::env::var_os("SEALBOOK_CERT_EXPORT") {
        let export = Path::new(&export);
        std::fs::write(export, cert_pem).with_context(|| format!("write {}", export.display()))?;
        info!(path = %export.display(), "exported server certificate");
    } else if !production {
        // Development convenience: the CLI pins ./cert.pem by default.
        let cwd_cert = Path::new("cert.pem");
        let stale = std::fs::read_to_string(cwd_cert)
            .map(|existing| existing != cert_pem)
            .unwrap_or(true);
        if stale {
            std::fs::write(cwd_cert, cert_pem)?;
        }
        info!(
            path = %logged_path(cwd_cert),
            "development certificate on disk; this is what the CLI pins by default"
        );
    }
    Ok(())
}

/// An absolute path for the log, falling back to the path as given.
///
/// Every path the server takes may be relative, so the log would otherwise name
/// a file whose location depends on where the process was started from.
fn logged_path(path: impl AsRef<Path>) -> String {
    let path = path.as_ref();
    std::path::absolute(path)
        .unwrap_or_else(|_| path.to_path_buf())
        .display()
        .to_string()
}

pub async fn serve(db_path: &str, bind: &str) -> anyhow::Result<()> {
    tls::install_crypto_provider();
    let tls_dir = std::env::var("SEALBOOK_TLS_DIR").unwrap_or_else(|_| "tls".into());
    let production = is_production()?;
    info!(
        version = env!("CARGO_PKG_VERSION"),
        env = if production {
            "production"
        } else {
            "development"
        },
        "starting sealbook-server; set SEALBOOK_ENV=production to tighten defaults"
    );
    // Both are created if missing, so a mistyped path starts a server on an empty
    // database rather than failing. Naming them makes that visible on the first run.
    info!(
        database = %logged_path(db_path),
        tls_dir = %logged_path(&tls_dir),
        "state locations"
    );
    let storage = StorageConfig::from_env(db_path)?;
    info!(
        blob_dir = %logged_path(&storage.blob_dir),
        storage_key = %logged_path(&storage.key_file),
        "attachment storage"
    );
    let tls_mode = tls::TlsMode::from_env(production)?;
    let tls_sans = tls::TlsSans::from_env()?;
    let material = tls::load_for_mode(Path::new(&tls_dir), tls_mode, &tls_sans)?;
    let pq_supported = tls::preferred_kx_is_pq();
    info!(
        pq_required = true,
        pq_supported,
        tls_mode = tls_mode.as_str(),
        "TLS PQ policy initialized"
    );
    // A pinning client needs the certificate itself, not just a promise that one
    // exists, so make the fingerprint available to compare against.
    if tls_mode.clients_pin() {
        info!(
            fingerprint = %tls::fingerprint(&material.cert_der),
            "clients must pin this certificate (sha256)"
        );
    }
    // A client verifies the name in its URL against the certificate even when it
    // has pinned it, so the covered set has to be visible rather than inferred
    // from a failed handshake.
    if tls_mode.generates_certificate() {
        info!(
            names = %tls_sans.names().join(", "),
            "certificate covers these names; add yours with SEALBOOK_TLS_SANS"
        );
    }
    if let Some(not_after) = material.not_after {
        tls::report_expiry(not_after, tls_mode);
    }
    // The rotation budget is the real ceiling on a vault, so say what it works out
    // to rather than leaving an operator to infer it from three separate numbers.
    let limits = Limits::from_env()?;
    info!(
        max_objects = limits.max_objects,
        max_bytes = limits.max_bytes,
        max_rotation_body = limits.max_rotation_body,
        rotatable_bytes = limits.rotatable_bytes_ceiling(),
        "storage limits"
    );
    // The one figure that decides whether a revocation kills the machine, rather
    // than leaving it to be derived from the three settings above.
    info!(
        max_concurrent_rotations = limits.max_concurrent_rotations,
        rotation_peak_bytes = limits.rotation_peak_bytes(),
        "estimated peak memory of the server during a key rotation; other requests at the \
         same time need more"
    );
    if limits.max_bytes > limits.rotatable_bytes_ceiling() {
        tracing::warn!(
            max_bytes = limits.max_bytes,
            rotatable_bytes = limits.rotatable_bytes_ceiling(),
            "SEALBOOK_MAX_BYTES is larger than one key rotation can carry, so writes will be \
             refused before the quota is reached; raise SEALBOOK_MAX_ROTATION_BODY to match, \
             remembering that it is buffered in memory"
        );
    }

    // Read here as well as in `app`, like the storage limits above, so that a
    // misspelled value fails before the listener is bound and so an operator can
    // see from the log which way it was read.
    let registration = Registration::from_env()?;
    info!(
        open = registration.is_open(),
        "account registration; close it with SEALBOOK_DISABLE_REGISTRATION=1"
    );

    let trusted_proxies = TrustedProxies::from_env()?;
    let trusted_proxy_count = trusted_proxies.len();
    // Rate limits are keyed on the peer address, which behind a proxy is the
    // proxy for every request. Saying the deployment has one while leaving the
    // header untrusted is the combination that silently shares one bucket.
    if tls_mode == tls::TlsMode::Proxy && trusted_proxy_count == 0 {
        tracing::warn!(
            "SEALBOOK_TLS_MODE=proxy but SEALBOOK_TRUSTED_PROXIES is unset; every request \
             will be attributed to the proxy and the whole deployment will share one rate \
             limit and one connection limit"
        );
    }
    export_certificate(&material.cert_pem, production)?;
    if trusted_proxy_count > 0 {
        info!(
            count = trusted_proxy_count,
            "trusting X-Forwarded-For from configured proxies"
        );
    }
    let app = app(db_path).await?;
    let addr: SocketAddr = bind.parse().context("bind address")?;
    info!("sealbook listening on https://{bind} (TLS 1.3, X25519MLKEM768 preferred)");
    let handle = axum_server::Handle::new();
    tokio::spawn(shutdown_on_signal(handle.clone()));
    let tls_config =
        axum_server::tls_rustls::RustlsConfig::from_config(material.server_config.clone());
    if let Some(not_after) = material
        .not_after
        .filter(|_| tls_mode.generates_certificate())
    {
        tls::spawn_renewal(
            tls_config.clone(),
            PathBuf::from(&tls_dir),
            tls_mode,
            tls_sans,
            not_after,
            move |cert_pem| {
                if let Err(error) = export_certificate(cert_pem, production) {
                    tracing::warn!(%error, "exporting the replaced certificate failed");
                }
            },
        );
    }
    let connection_limit = ConnectionLimit::new(trusted_proxies);
    let server = axum_server::bind_rustls(addr, tls_config)
        .map(|tls| tls.acceptor(connection_limit))
        .handle(handle);
    limit_connections(server, HEADER_TIMEOUT)
        .serve(app.into_make_service_with_connect_info::<SocketAddr>())
        .await?;
    info!("shutdown complete");
    Ok(())
}

/// Most of a reply held for a connection that is slow to take it. The default
/// is about 400 KiB.
const MAX_SEND_BUFFER: usize = 64 * 1024;

/// How long a connection may take to send the head of its next request, which
/// is also how long it may sit idle between two.
const HEADER_TIMEOUT: Duration = Duration::from_secs(30);

/// HTTP/1.1 only. Over HTTP/2 nothing limits how long a connection stays idle,
/// and no client loses by it: the TLS handshake never offered HTTP/2.
fn limit_connections<A>(
    server: axum_server::Server<SocketAddr, A>,
    header_timeout: Duration,
) -> axum_server::Server<SocketAddr, A> {
    let mut server = server.http1_only();
    server
        .http_builder()
        .http1()
        .max_buf_size(MAX_SEND_BUFFER)
        .header_read_timeout(header_timeout);
    server
}

/// How long in-flight requests get to finish once a shutdown signal arrives.
///
/// Long enough for a key rotation to commit, since that is the one request that
/// carries real work; short enough that a container stop does not hang.
const SHUTDOWN_GRACE: Duration = Duration::from_secs(20);

/// Stops accepting connections on SIGTERM or ctrl-c, then drains.
///
/// Without this the process is killed mid-request on every `docker stop`, restart
/// and redeploy. SQLite's WAL and `synchronous=Full` mean that does not corrupt
/// the database, but it does abort whatever a client was in the middle of.
async fn shutdown_on_signal(handle: axum_server::Handle<SocketAddr>) {
    wait_for_shutdown_signal().await;
    info!(
        grace_seconds = SHUTDOWN_GRACE.as_secs(),
        "shutdown signal received, draining"
    );
    handle.graceful_shutdown(Some(SHUTDOWN_GRACE));
}

#[cfg(unix)]
async fn wait_for_shutdown_signal() {
    use tokio::signal::unix::{signal, SignalKind};
    match signal(SignalKind::terminate()) {
        Ok(mut terminate) => {
            tokio::select! {
                _ = tokio::signal::ctrl_c() => {}
                _ = terminate.recv() => {}
            }
        }
        Err(error) => {
            // Falling through to an immediate shutdown would be worse than not
            // handling SIGTERM at all, so wait on ctrl-c alone.
            tracing::warn!(%error, "cannot listen for SIGTERM; only ctrl-c will drain");
            let _ = tokio::signal::ctrl_c().await;
        }
    }
}

#[cfg(not(unix))]
async fn wait_for_shutdown_signal() {
    let _ = tokio::signal::ctrl_c().await;
}

/// Largest request body accepted on a route that has no override.
///
/// Everything except object writes and key rotation is small and fixed-shape,
/// so a tight limit here is free.
const MAX_BODY: usize = 256 * 1024;

/// Largest request body for a single object write.
///
/// One object is at most `MAX_PADDED_OBJECT_SIZE` of padded plaintext plus a
/// 16-byte tag, which base64url expands by a third: 8 MiB becomes 11,184,832
/// bytes. The write also carries a signed `ManifestBody`, whose ML-DSA-65
/// signature is another few KiB once encoded. Twelve MiB covers both with about
/// a tenth to spare, and `the_object_body_limit_covers_a_maximum_object` holds
/// the two constants together.
///
/// Times `OBJECT_SLOTS`, this is what object writes can cost in buffered bodies.
const MAX_OBJECT_BODY: usize = 12 * 1024 * 1024;

/// Object writes the server, and one account, may have in flight.
const OBJECT_SLOTS: usize = 8;
const OBJECT_SLOTS_PER_ACCOUNT: usize = 2;

/// Attachment chunks the server, and one account, may have in flight.
const CHUNK_SLOTS: usize = 12;
const CHUNK_SLOTS_PER_ACCOUNT: usize = 4;

/// How long a small, fixed-shape request gets before it is abandoned.
///
/// Everything but an object write and a rotation is a handful of kilobytes and a
/// few queries, so anything still running after this is a client that has stalled
/// or a query that has gone wrong. Without a timeout anywhere, a stalled request
/// holds a connection and a database handle until the process restarts.
const SMALL_TIMEOUT: Duration = Duration::from_secs(30);

/// An object write is up to `MAX_OBJECT_BODY`, which takes a while on a slow
/// uplink. Still generous at 12 MiB: it only requires 100 KB/s to finish.
const OBJECT_TIMEOUT: Duration = Duration::from_secs(120);

/// A rotation carries the whole vault and may queue behind another, so it gets
/// the most patience. Still bounded: a rotation that has not finished by now is
/// not going to.
const ROTATION_TIMEOUT: Duration = Duration::from_secs(600);

/// Largest attachment chunk upload.
///
/// It carries one sealed chunk as raw bytes — plaintext up to
/// `ATTACHMENT_CHUNK_SIZE` plus the AEAD tag, with no base64 expansion since the
/// body is octet-stream, not JSON. The small slack covers the tag and framing.
const MAX_ATTACHMENT_BODY: usize = sealbook_protocol::ATTACHMENT_CHUNK_SIZE + 64 * 1024;

/// What a client of the retired protocol is told, in the same error shape it
/// already parses, so the person sees why instead of a bare not-found.
async fn retired_protocol() -> (StatusCode, Json<ErrorBody>) {
    err(StatusCode::GONE, sealbook_protocol::RETIRED_ROUTE_MESSAGE)
}

fn router(state: Shared) -> Router<Shared> {
    // The three route groups differ in how much they may carry and how long they
    // may take, so each gets its own budget rather than one number that has to be
    // generous enough for a rotation and therefore useless for everything else.
    let small = Router::new()
        .route("/", get(landing::landing))
        .route("/logo.png", get(landing::logo))
        .route("/health", get(|| async { "ok" }))
        .route("/health/crypto", get(crypto_profile))
        .route(
            &format!("{}/{{*rest}}", sealbook_protocol::RETIRED_ROUTE_PREFIX),
            axum::routing::any(retired_protocol),
        )
        .route("/v2/opaque/register/start", post(register_start))
        .route("/v2/opaque/register/finish", post(register_finish))
        .route("/v2/opaque/login/challenge", post(login_challenge))
        .route("/v2/opaque/login/start", post(login_start))
        .route("/v2/opaque/login/finish", post(login_finish))
        .route("/v2/collections/{id}/changes", get(changes))
        .route("/v2/collections/{id}/keys", get(collection_keys))
        .route("/v2/collections/{id}/manifest", get(collection_manifest))
        .route(
            "/v2/collections/{id}/manifest/buckets",
            get(collection_manifest_buckets),
        )
        .route(
            "/v2/collections/{id}/roster",
            get(roster::collection_roster),
        )
        .route("/v2/pair/join", post(pair_join))
        .route("/v2/pair/{id}", get(pair_status))
        .route("/v2/pair/{id}/respond", post(pair_respond))
        .route("/v2/pair/{id}/confirm", post(pair_confirm))
        .route("/v2/pair/{id}/approve", post(pair_approve))
        .route("/v2/pair/{id}/cancel", post(pair_cancel))
        .route("/v2/recover/start", post(recover_start))
        .route("/v2/recover/finish", post(recover_finish))
        .route("/v2/account/challenge", post(account_challenge))
        .route("/v2/account/username", post(change_username))
        .route("/v2/account/password/start", post(change_password_start))
        .route("/v2/account/password", post(change_password))
        .route("/v2/session", delete(revoke_session))
        .route("/v2/session/end", post(end_sessions))
        .route("/v2/account", delete(delete_account))
        .layer(DefaultBodyLimit::max(MAX_BODY))
        .layer(TimeoutLayer::with_status_code(
            StatusCode::REQUEST_TIMEOUT,
            SMALL_TIMEOUT,
        ));

    let objects = Router::new()
        .route("/v2/collections/{id}/objects", put(put_object))
        .route("/v2/collections/{id}/objects/batch", put(put_objects))
        .layer(DefaultBodyLimit::max(MAX_OBJECT_BODY))
        .layer(from_fn_with_state(
            Gate::new(
                state.clone(),
                Policy {
                    needs_recent_session: false,
                    max_body: MAX_OBJECT_BODY,
                    uses_disk_floor: false,
                    time_limit: OBJECT_TIMEOUT,
                    slots: OBJECT_SLOTS,
                    slots_per_account: OBJECT_SLOTS_PER_ACCOUNT,
                },
            ),
            large_body::admit,
        ));

    // A rotation carries the entire vault re-encrypted under the new collection
    // key, because only a client can do that work (see `rotate`). The body limit
    // is the operator's, not a constant, and `put_object` refuses any write that
    // would push the vault past what fits — so a rotation is never the request
    // that discovers the vault has grown too large.
    //
    // A request waits for its slot before its body is buffered rather than after.
    // That is what bounds peak memory: at most `max_concurrent_rotations` bodies
    // are in memory at once, however many clients ask at the same time. Until a
    // body has wholly arrived it is kept on disk and holds no slot, and an account
    // sends one at a time, so it cannot keep another from revoking a device.
    let rotation = Router::new()
        .route("/v2/collections/{id}/rotate", post(rotate))
        .layer(DefaultBodyLimit::max(state.limits.max_rotation_body))
        .layer(from_fn_with_state(
            Gate::new(
                state.clone(),
                Policy {
                    needs_recent_session: true,
                    max_body: state.limits.max_rotation_body,
                    uses_disk_floor: true,
                    time_limit: ROTATION_TIMEOUT,
                    slots: state.limits.max_concurrent_rotations.max(1),
                    slots_per_account: 1,
                },
            ),
            large_body::admit,
        ));

    // Attachments are their own path: large raw-byte chunk bodies, but no
    // manifest, no rotation, and a lazy per-chunk fetch rather than the eager
    // change feed. They get the object timeout, since a chunk may be slow on a
    // poor uplink, and only the upload gets a chunk-sized body limit.
    let chunk_upload = put(upload_chunk)
        .layer(DefaultBodyLimit::max(MAX_ATTACHMENT_BODY))
        .layer(from_fn_with_state(
            Gate::new(
                state.clone(),
                Policy {
                    needs_recent_session: false,
                    max_body: MAX_ATTACHMENT_BODY,
                    uses_disk_floor: false,
                    time_limit: OBJECT_TIMEOUT,
                    slots: CHUNK_SLOTS,
                    slots_per_account: CHUNK_SLOTS_PER_ACCOUNT,
                },
            ),
            large_body::admit,
        ));
    let attachments = Router::new()
        .route("/v2/attachments/challenge", post(attachment_challenge))
        .route(
            "/v2/collections/{id}/attachments",
            post(create_attachment).get(list_attachments),
        )
        .route(
            "/v2/collections/{id}/attachments/usage",
            get(attachment_usage),
        )
        .route(
            "/v2/collections/{id}/attachments/{attachment_id}",
            get(get_attachment_meta).delete(delete_attachment),
        )
        .route(
            "/v2/collections/{id}/attachments/{attachment_id}/commit",
            post(commit_attachment),
        )
        .route(
            "/v2/collections/{id}/attachments/{attachment_id}/chunks/{index}",
            get(download_chunk),
        )
        .layer(DefaultBodyLimit::max(MAX_BODY))
        .layer(TimeoutLayer::with_status_code(
            StatusCode::REQUEST_TIMEOUT,
            OBJECT_TIMEOUT,
        ))
        // After the layers above, so the upload keeps its own limits.
        .route(
            "/v2/collections/{id}/attachments/{attachment_id}/chunks/{index}",
            chunk_upload,
        );

    small
        .merge(objects)
        .merge(rotation)
        .merge(attachments)
        .layer(from_fn(security_headers))
}

/// Most entries a pending-handshake table holds, for the tables whose entries
/// are a challenge and a name. `pending_pairs` has its own, much smaller cap:
/// see `MAX_PENDING_PAIRS`.
const MAX_PENDING: usize = 10_000;

/// Most entries `pending_pairs` holds.
///
/// `pair_join` needs no session and its entries are large: a device's three
/// public keys and an ML-DSA enrollment signature, about 6.5 KB each. Under the
/// shared cap an anonymous caller could hold roughly 65 MB, which on the machine
/// the defaults are sized for is not a rounding error. 512 bounds the table at
/// a few megabytes and is far more pairings than a server like this has in
/// flight at once.
const MAX_PENDING_PAIRS: usize = 512;

/// How long a pending pairing lives before it has to be started again.
const PAIR_TTL: Duration = Duration::from_secs(180);

/// `admit` for `pending_pairs`, which makes room by network rather than by age.
///
/// A smaller cap is reached sooner, so taking the globally oldest entry would
/// have made displacing someone else's pairing cheaper than it was before the
/// cap came down. Instead the entry comes from whichever network holds the most
/// of the table, oldest of those first: a flood displaces its own handshakes,
/// and a pairing from somewhere else survives it. When every network holds one
/// entry there is nothing to choose between them and this is the age-ordered
/// eviction it replaced.
fn admit_pair(pending: &mut HashMap<Uuid, PendingPair>) {
    pending.retain(|_, entry| entry.created.elapsed() < PAIR_TTL);
    while pending.len() >= MAX_PENDING_PAIRS {
        let mut held: HashMap<IpAddr, usize> = HashMap::new();
        for entry in pending.values() {
            *held.entry(network(entry.source)).or_default() += 1;
        }
        let Some(busiest) = held
            .into_iter()
            .max_by_key(|(_, count)| *count)
            .map(|(network, _)| network)
        else {
            break;
        };
        let Some(oldest) = pending
            .iter()
            .filter(|(_, entry)| network(entry.source) == busiest)
            .min_by_key(|(_, entry)| entry.created)
            .map(|(key, _)| *key)
        else {
            break;
        };
        pending.remove(&oldest);
    }
}

/// Expires stale entries and, if the table is still full, drops the oldest to
/// make room for the newcomer.
///
/// These tables used to refuse the newcomer once full. The cap is global, so that
/// turned a flood of handshakes into a lockout for every other user of the server
/// — a `429` on login for people who had done nothing. Evicting the oldest keeps
/// the cost with whoever is displaced, and a displaced handshake only has to start
/// again.
pub(crate) fn admit<K, V>(
    pending: &mut HashMap<K, V>,
    ttl: Duration,
    created: impl Fn(&V) -> Instant,
) where
    K: std::hash::Hash + Eq + Clone,
{
    pending.retain(|_, entry| created(entry).elapsed() < ttl);
    while pending.len() >= MAX_PENDING {
        let Some(oldest) = pending
            .iter()
            .min_by_key(|(_, entry)| created(entry))
            .map(|(key, _)| key.clone())
        else {
            break;
        };
        pending.remove(&oldest);
    }
}

fn now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or(Duration::ZERO)
        .as_secs() as i64
}

fn err(status: StatusCode, msg: impl Into<String>) -> (StatusCode, Json<ErrorBody>) {
    (status, Json(ErrorBody { error: msg.into() }))
}

/// Most read requests one account may make per minute on any one route.
///
/// Sized so a full sync of a vault at the object quota is a fraction of the
/// budget: pages are `DEFAULT_CHANGES_LIMIT` objects, so 50,000 objects is 100
/// requests, and the byte ceiling adds pages only for a vault of large objects.
const READS_PER_MINUTE: usize = 600;

/// Meters an authenticated read.
///
/// The write routes were metered per account and the read routes were not, which
/// left one session token able to make the server read and serialise the whole
/// vault as often as it liked. Keyed per route rather than shared, so polling a
/// cheap endpoint cannot exhaust the budget a sync needs.
pub(crate) async fn require_read_budget(
    state: &AppState,
    endpoint: &str,
    account_id: &str,
) -> Result<(), (StatusCode, Json<ErrorBody>)> {
    if state
        .limiter
        .allow_account(
            endpoint,
            account_id,
            READS_PER_MINUTE,
            Duration::from_secs(60),
        )
        .await
    {
        return Ok(());
    }
    Err(err(StatusCode::TOO_MANY_REQUESTS, "rate limited"))
}

/// Room to hold one reply whose size grows with the vault. Waited for before a
/// database connection is taken, so that a waiting request holds up no other.
pub(crate) async fn vault_read_slot(
    state: &AppState,
    account_id: &str,
) -> Result<download::Slot, (StatusCode, Json<ErrorBody>)> {
    state
        .vault_reads
        .slot(account_id)
        .await
        .ok_or_else(|| err(StatusCode::INTERNAL_SERVER_ERROR, "slots"))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The default quota has to be one that can actually be rotated. It was not:
    /// a 1 GiB vault needed roughly a 1.4 GiB rotation body against a 32 MiB
    /// limit, so an account near its quota failed every revocation with `413` and
    /// the revoked device kept a working collection key.
    #[test]
    fn the_default_quota_can_be_rotated() {
        let limits = Limits::default();
        // Both ceilings at once *and* a full set of tombstones to retire, which
        // is the largest rotation body an account can produce.
        assert!(
            limits.rotation_fits(limits.max_objects, limits.max_bytes, limits.max_objects),
            "a vault at the default quota must still fit in one rotation: \
             {} bytes needed, {} allowed",
            rotation_body_estimate(limits.max_objects, limits.max_bytes, limits.max_objects),
            limits.max_rotation_body
        );
        // And the object quota is reachable rather than decorative: the smallest
        // legal object is 256 padded bytes.
        let smallest = limits.max_objects * sealbook_protocol::MIN_PADDED_OBJECT_SIZE as i64;
        assert!(
            limits.rotation_fits(limits.max_objects, smallest, limits.max_objects),
            "max_objects must be reachable with minimum-size objects"
        );
        // The byte quota has to be reachable too, or writes are refused before
        // the account ever gets near it. Retiring tombstones costs body bytes,
        // so this is the invariant that narrows as `max_objects` grows.
        assert!(
            limits.max_bytes <= limits.rotatable_bytes_ceiling(),
            "the byte quota {} is above the rotatable ceiling {}",
            limits.max_bytes,
            limits.rotatable_bytes_ceiling()
        );
    }

    /// Peak memory the default limits are sized to fit.
    ///
    /// The smallest machine someone self-hosts on is a single-board computer or
    /// a small VPS, so a rotation has to leave room for the rest of the system on
    /// a 1 GiB machine: 256 MiB for the bodies. The defaults did not: a 256 MiB
    /// body limit times two concurrent rotations, each parsed beside its buffer,
    /// projected to about 896 MiB.
    const SMALL_MACHINE_BUDGET: usize = 256 * 1024 * 1024 + REST_OF_SERVER_BYTES;

    #[test]
    fn the_default_limits_fit_a_small_machine() {
        let limits = Limits::default();
        assert!(
            limits.rotation_peak_bytes() <= SMALL_MACHINE_BUDGET,
            "a rotation projects {} bytes of peak memory, over the {} \
             the defaults are meant to fit",
            limits.rotation_peak_bytes(),
            SMALL_MACHINE_BUDGET
        );
        // The projection has to be the one an operator is told at startup, so
        // the buffered body and the parse beside it are both in it.
        assert!(
            limits.rotation_peak_bytes() - REST_OF_SERVER_BYTES > limits.max_rotation_body,
            "the projection must count the parsed body as well as the buffer"
        );
    }

    /// A 60 MiB vault, whose rotation body is 80 MiB, was measured to take the
    /// whole server to 341 MB. An operator sizes a memory limit from this figure,
    /// so it must not come out below what the server really uses.
    #[test]
    fn the_peak_projection_covers_a_measured_rotation() {
        let measured = Limits {
            max_rotation_body: 80 * 1024 * 1024,
            ..Limits::default()
        };
        assert!(measured.rotation_peak_bytes() >= 341_000_000);
    }

    /// Raising the body limit for a larger machine must move the projection with
    /// it, since that is the whole reason the figure is logged.
    #[test]
    fn the_peak_projection_follows_both_settings() {
        let small = Limits::default();
        let bigger = Limits {
            max_rotation_body: small.max_rotation_body * 2,
            ..small
        };
        let concurrent = Limits {
            max_concurrent_rotations: small.max_concurrent_rotations + 1,
            ..small
        };
        assert_eq!(
            bigger.rotation_peak_bytes() - REST_OF_SERVER_BYTES,
            (small.rotation_peak_bytes() - REST_OF_SERVER_BYTES) * 2
        );
        assert!(concurrent.rotation_peak_bytes() > small.rotation_peak_bytes());
    }

    fn pending_pair(source: IpAddr, age: Duration) -> PendingPair {
        PendingPair {
            username: "alice".into(),
            account_id: None,
            source,
            device: DevicePublicKeys {
                device_id: Uuid::new_v4(),
                mldsa_pk: Vec::new(),
                ed25519_pk: Vec::new(),
                xwing_hpke_pk: Vec::new(),
            },
            enrollment_signature: DualSignatureBody {
                mldsa: Vec::new(),
                ed25519: Vec::new(),
            },
            nameplate: Uuid::new_v4().to_string(),
            sid: Vec::new(),
            joiner_share: Vec::new(),
            approver_share: None,
            responder: None,
            hello: None,
            sealed_pin: None,
            created: Instant::now()
                .checked_sub(age)
                .expect("the monotonic clock must be older than the test's ages"),
            approved: false,
        }
    }

    /// The table is a hundred times heavier per entry than the others and needs
    /// no session to fill, so it has its own cap.
    #[test]
    fn the_pairing_table_is_capped_well_below_the_shared_one() {
        const { assert!(MAX_PENDING_PAIRS < MAX_PENDING / 10) };
        let flooder: IpAddr = "203.0.113.9".parse().unwrap();
        let mut pending: HashMap<Uuid, PendingPair> = (0..MAX_PENDING_PAIRS + 50)
            .map(|index| {
                (
                    Uuid::new_v4(),
                    pending_pair(flooder, Duration::from_secs(index as u64 % 60)),
                )
            })
            .collect();

        admit_pair(&mut pending);
        assert!(
            pending.len() < MAX_PENDING_PAIRS,
            "the table has to leave room for the newcomer, held {}",
            pending.len()
        );
    }

    /// The smaller cap is reached sooner, so evicting the globally oldest entry
    /// would have made displacing someone else's pairing cheaper than it was
    /// before. Room comes from whoever holds the most of the table instead.
    #[test]
    fn a_flood_displaces_its_own_pairings_and_not_someone_else_s() {
        let flooder: IpAddr = "203.0.113.9".parse().unwrap();
        let household: IpAddr = "192.168.1.40".parse().unwrap();

        let mut pending: HashMap<Uuid, PendingPair> = HashMap::new();
        // The one entry that matters, and deliberately the oldest in the table:
        // age alone would have chosen it.
        let victim = Uuid::new_v4();
        pending.insert(victim, pending_pair(household, Duration::from_secs(120)));
        for index in 0..MAX_PENDING_PAIRS {
            pending.insert(
                Uuid::new_v4(),
                pending_pair(flooder, Duration::from_secs(index as u64 % 60)),
            );
        }

        admit_pair(&mut pending);
        assert!(
            pending.contains_key(&victim),
            "a flood took someone else's pairing"
        );
        assert!(pending.len() < MAX_PENDING_PAIRS);
    }

    /// One network is routinely given a whole IPv6 /48, so a flood that takes a
    /// new address for each pairing still counts as one source.
    #[test]
    fn a_flood_across_one_ipv6_network_displaces_only_itself() {
        let household: IpAddr = "2001:db8:2::1".parse().unwrap();
        let mut pending: HashMap<Uuid, PendingPair> = HashMap::new();
        // Two, so that by address alone this household holds the most.
        let victims = [Uuid::new_v4(), Uuid::new_v4()];
        for victim in victims {
            pending.insert(victim, pending_pair(household, Duration::from_secs(120)));
        }
        for index in 0..MAX_PENDING_PAIRS {
            let source = format!("2001:db8:1:{index:x}::1").parse().unwrap();
            pending.insert(
                Uuid::new_v4(),
                pending_pair(source, Duration::from_secs(index as u64 % 60)),
            );
        }

        admit_pair(&mut pending);
        assert!(
            victims.iter().all(|victim| pending.contains_key(victim)),
            "a flood took someone else's pairing"
        );
        assert!(pending.len() < MAX_PENDING_PAIRS);
    }

    /// Expiry still comes first: a table of stale entries makes room without
    /// evicting anything live.
    #[test]
    fn expired_pairings_are_dropped_before_anything_is_evicted() {
        let source: IpAddr = "203.0.113.9".parse().unwrap();
        let mut pending: HashMap<Uuid, PendingPair> = (0..MAX_PENDING_PAIRS)
            .map(|_| (Uuid::new_v4(), pending_pair(source, PAIR_TTL * 2)))
            .collect();
        let fresh = Uuid::new_v4();
        pending.insert(fresh, pending_pair(source, Duration::from_secs(1)));

        admit_pair(&mut pending);
        assert_eq!(pending.len(), 1);
        assert!(pending.contains_key(&fresh));
    }

    #[test]
    fn registration_reads_the_spellings_an_operator_would_write() {
        for value in ["1", "true", "TRUE", "yes", "on"] {
            assert_eq!(
                Registration::parse(value).unwrap(),
                Registration::Closed,
                "parsing {value}"
            );
        }
        for value in ["0", "false", "no", "off"] {
            assert_eq!(
                Registration::parse(value).unwrap(),
                Registration::Open,
                "parsing {value}"
            );
        }
    }

    /// The fallback is the permissive one, so a typo must not reach it: an
    /// operator who misspells this would otherwise be left serving an open
    /// server having been told nothing.
    #[test]
    fn a_misspelled_registration_setting_is_refused() {
        let error = Registration::parse("disabled").unwrap_err().to_string();
        assert!(error.contains("SEALBOOK_DISABLE_REGISTRATION"), "{error}");
        assert!(error.contains("true"), "{error}");
    }

    /// Anything unrecognised used to mean development, which relaxes defaults.
    #[test]
    fn a_misspelled_environment_is_refused() {
        assert!(parse_environment("Production").unwrap());
        assert!(!parse_environment("development").unwrap());
        for value in ["prodution", "prod", "1"] {
            let error = parse_environment(value).unwrap_err().to_string();
            assert!(error.contains("SEALBOOK_ENV"), "{error}");
        }
    }

    #[test]
    fn a_vault_past_the_rotation_budget_does_not_fit() {
        let limits = Limits::default();
        assert!(!limits.rotation_fits(limits.max_objects, limits.max_bytes * 4, 0));
    }

    /// The pairing `MAX_OBJECT_BODY` claims in prose, checked. Nothing held these
    /// two together before, which is how the ceiling once sat at 16 MiB behind a
    /// 256 KiB route limit.
    #[test]
    fn the_object_body_limit_covers_a_maximum_object() {
        let encoded = (sealbook_protocol::MAX_PADDED_OBJECT_SIZE + 16).div_ceil(3) * 4;
        assert!(
            MAX_OBJECT_BODY > encoded + 64 * 1024,
            "a maximum object encodes to {encoded} bytes, which {MAX_OBJECT_BODY} \
             does not cover with room for a signed manifest"
        );
    }

    /// The other half of the same pairing: a client fills a batch up to
    /// `MAX_BATCH_BYTES`, so that has to encode inside the route limit too, or a
    /// full batch is a request this server hangs up on.
    #[test]
    fn the_object_body_limit_covers_a_full_batch() {
        let encoded = (sealbook_protocol::MAX_BATCH_BYTES + 16 * 256).div_ceil(3) * 4;
        assert!(
            MAX_OBJECT_BODY > encoded + 64 * 1024,
            "a full batch encodes to {encoded} bytes, which {MAX_OBJECT_BODY} \
             does not cover with room for a signed manifest"
        );
    }

    /// Base64 is four bytes out for every three in, so the estimate has to be
    /// above the raw ciphertext or the check it guards is worthless.
    #[test]
    fn the_rotation_estimate_covers_base64_expansion() {
        let raw = 3 * 1024 * 1024;
        let estimate = rotation_body_estimate(1, raw, 0);
        assert!(
            estimate > raw * 4 / 3,
            "estimate {estimate} does not cover {raw} bytes of base64"
        );
    }

    #[tokio::test]
    async fn a_full_pending_table_evicts_the_oldest_rather_than_the_newcomer() {
        #[derive(Debug)]
        struct Entry {
            created: Instant,
            tag: usize,
        }
        let mut pending: HashMap<usize, Entry> = HashMap::new();
        // Fill past capacity, oldest first.
        let base = Instant::now();
        for tag in 0..MAX_PENDING + 16 {
            admit(&mut pending, Duration::from_secs(120), |entry| {
                entry.created
            });
            pending.insert(
                tag,
                Entry {
                    created: base + Duration::from_millis(tag as u64),
                    tag,
                },
            );
        }
        assert!(pending.len() <= MAX_PENDING);
        // The newest arrivals survived; something old was displaced instead of the
        // newcomer being turned away, which is what used to happen and which
        // returned `429` to every other user of the server.
        let newest = MAX_PENDING + 15;
        assert!(
            pending.contains_key(&newest),
            "the newest entry must have been admitted"
        );
        assert!(
            pending.values().all(|entry| entry.tag > 0),
            "the oldest entries should have been the ones evicted"
        );
    }

    #[cfg(test)]
    async fn seed_account(db: &Pool<Sqlite>, account: &str, device: &str, collection: &str) {
        sqlx::query(
            "INSERT INTO accounts (id, username, opaque_record, created_at)
             VALUES (?, ?, X'', 0)",
        )
        .bind(account)
        .bind(account)
        .execute(db)
        .await
        .unwrap();
        sqlx::query(
            "INSERT INTO devices (id, account_id, mldsa_pk, ed25519_pk, xwing_hpke_pk, created_at)
             VALUES (?, ?, X'', X'', X'', 0)",
        )
        .bind(device)
        .bind(account)
        .execute(db)
        .await
        .unwrap();
        sqlx::query(
            "INSERT INTO collections (id, account_id, kind, created_at) VALUES (?, ?, 'vault', 0)",
        )
        .bind(collection)
        .bind(account)
        .execute(db)
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn pruning_caps_a_revision_log_that_outgrows_its_byte_budget() {
        let dir = std::env::temp_dir().join(format!("sealbook-budget-{}", Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let db_file = dir.join("sealbook.db");
        let db_path = db_file.to_str().unwrap().to_string();
        let _ = app(&db_path).await.unwrap();
        let db = sqlx::SqlitePool::connect(&format!("sqlite://{}", db_file.display()))
            .await
            .unwrap();

        seed_account(&db, "one", "device-one", "collection-one").await;
        seed_account(&db, "two", "device-two", "collection-two").await;
        for account in ["one", "two"] {
            sqlx::query("INSERT INTO revision_seq (account_id, next_revision) VALUES (?, 6)")
                .bind(account)
                .execute(&db)
                .await
                .unwrap();
            // Five revisions of 1,000 padded bytes each, all brand new, so the age
            // sweep would keep every one of them.
            for revision in 1..=5 {
                sqlx::query(
                    "INSERT INTO object_revisions
                     (account_id, revision, collection_id, object_id, tombstone,
                      padded_size, created_at)
                     VALUES (?, ?, 'collection', 'object', 0, 1000, ?)",
                )
                .bind(account)
                .bind(revision)
                .bind(now())
                .execute(&db)
                .await
                .unwrap();
            }
        }

        // Room for two rows of 1,000 + 64 bytes, not three.
        let deleted = prune_oversized_revision_logs(&db, 2 * (1000 + 64))
            .await
            .unwrap();
        assert_eq!(deleted, 6, "three rows per account should have gone");

        for account in ["one", "two"] {
            let kept: Vec<i64> = sqlx::query_scalar(
                "SELECT revision FROM object_revisions WHERE account_id = ?
                 ORDER BY revision",
            )
            .bind(account)
            .fetch_all(&db)
            .await
            .unwrap();
            assert_eq!(
                kept,
                vec![4, 5],
                "account {account} kept the wrong revisions"
            );
        }

        db.close().await;
        let _ = std::fs::remove_dir_all(dir);
    }

    /// A budget smaller than a single revision must still not take the newest one,
    /// or a caught-up client is sent round a resync on every poll.
    #[tokio::test]
    async fn the_byte_budget_never_drops_an_account_s_newest_revision() {
        let dir = std::env::temp_dir().join(format!("sealbook-budget-min-{}", Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let db_file = dir.join("sealbook.db");
        let db_path = db_file.to_str().unwrap().to_string();
        let _ = app(&db_path).await.unwrap();
        let db = sqlx::SqlitePool::connect(&format!("sqlite://{}", db_file.display()))
            .await
            .unwrap();

        seed_account(&db, "account", "device", "collection").await;
        sqlx::query("INSERT INTO revision_seq (account_id, next_revision) VALUES ('account', 3)")
            .execute(&db)
            .await
            .unwrap();
        for revision in 1..=2 {
            sqlx::query(
                "INSERT INTO object_revisions
                 (account_id, revision, collection_id, object_id, tombstone,
                  padded_size, created_at)
                 VALUES ('account', ?, 'collection', 'object', 0, 4096, ?)",
            )
            .bind(revision)
            .bind(now())
            .execute(&db)
            .await
            .unwrap();
        }

        prune_oversized_revision_logs(&db, 1).await.unwrap();

        let kept: Vec<i64> =
            sqlx::query_scalar("SELECT revision FROM object_revisions ORDER BY revision")
                .fetch_all(&db)
                .await
                .unwrap();
        assert_eq!(kept, vec![2], "the newest revision must survive any budget");

        db.close().await;
        let _ = std::fs::remove_dir_all(dir);
    }

    #[tokio::test]
    async fn pruning_drops_aged_revisions_but_keeps_the_newest() {
        let dir = std::env::temp_dir().join(format!("sealbook-prune-{}", Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let db_file = dir.join("sealbook.db");
        let db_path = db_file.to_str().unwrap().to_string();
        let _ = app(&db_path).await.unwrap();
        let db = sqlx::SqlitePool::connect(&format!("sqlite://{}", db_file.display()))
            .await
            .unwrap();

        seed_account(&db, "account", "device", "collection").await;
        sqlx::query("INSERT INTO revision_seq (account_id, next_revision) VALUES ('account', 4)")
            .execute(&db)
            .await
            .unwrap();
        // Revisions 1 and 2 are old and superseded; 3 is the newest the account has
        // assigned, so it survives whatever its age.
        for (revision, created) in [(1, 0), (2, 0), (3, 0)] {
            sqlx::query(
                "INSERT INTO object_revisions
                 (account_id, revision, collection_id, object_id, tombstone, created_at)
                 VALUES ('account', ?, 'collection', 'object', 0, ?)",
            )
            .bind(revision)
            .bind(created)
            .execute(&db)
            .await
            .unwrap();
        }

        let deleted = prune_old_revisions(&db, Duration::from_secs(86_400))
            .await
            .unwrap();
        assert_eq!(deleted, 2, "only the superseded revisions should go");
        let remaining: Vec<i64> =
            sqlx::query_scalar("SELECT revision FROM object_revisions ORDER BY revision")
                .fetch_all(&db)
                .await
                .unwrap();
        assert_eq!(
            remaining,
            vec![3],
            "the newest revision must survive, so a caught-up client is not sent \
             round a full resync on every poll"
        );

        // A fresh revision inside the window is left alone.
        sqlx::query(
            "INSERT INTO object_revisions
             (account_id, revision, collection_id, object_id, tombstone, created_at)
             VALUES ('account', 4, 'collection', 'object', 0, ?)",
        )
        .bind(now())
        .execute(&db)
        .await
        .unwrap();
        sqlx::query("UPDATE revision_seq SET next_revision = 6 WHERE account_id = 'account'")
            .execute(&db)
            .await
            .unwrap();
        assert_eq!(
            prune_old_revisions(&db, Duration::from_secs(86_400))
                .await
                .unwrap(),
            1,
            "revision 3 is now superseded and aged out; 4 is still fresh"
        );

        db.close().await;
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn the_sweeper_removes_only_expired_sessions() {
        let dir = std::env::temp_dir().join(format!("sealbook-sweep-{}", Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let db_file = dir.join("sealbook.db");
        let db_path = db_file.to_str().unwrap().to_string();

        // app() builds the schema; then talk to the same file directly.
        let _ = app(&db_path).await.unwrap();
        let db = sqlx::SqlitePool::connect(&format!("sqlite://{}", db_file.display()))
            .await
            .unwrap();

        seed_account(&db, "account", "device", "collection").await;
        for (token, expires) in [
            (b"live".as_slice(), now() + 3600),
            (b"dead".as_slice(), now() - 1),
        ] {
            sqlx::query(
                "INSERT INTO sessions (token_hash, account_id, device_id, expires_at, created_at)
                 VALUES (?, 'account', 'device', ?, 0)",
            )
            .bind(token)
            .bind(expires)
            .execute(&db)
            .await
            .unwrap();
        }

        let deleted = sweep_expired_sessions(&db).await.unwrap();
        assert_eq!(deleted, 1, "only the expired session should go");

        let remaining: Vec<Vec<u8>> = sqlx::query_scalar("SELECT token_hash FROM sessions")
            .fetch_all(&db)
            .await
            .unwrap();
        assert_eq!(remaining, vec![b"live".to_vec()]);

        db.close().await;
        let _ = std::fs::remove_dir_all(&dir);
    }
}

#[cfg(test)]
mod connection_tests {
    use axum::body::Bytes;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpStream;
    use tokio::time::{sleep, timeout};

    use super::*;

    const LIMIT: Duration = Duration::from_millis(500);
    const CLOSED_BY: Duration = Duration::from_secs(5);

    async fn connect() -> TcpStream {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let app = Router::new()
            .route("/", get(|| async { "ok" }))
            .route("/", post(|body: Bytes| async move { body }));
        let server = limit_connections(axum_server::from_tcp(listener).unwrap(), LIMIT);
        tokio::spawn(server.serve(app.into_make_service()));
        TcpStream::connect(addr).await.unwrap()
    }

    /// Through TLS, as the limit applies before the handshake.
    #[tokio::test]
    async fn a_connection_over_the_limit_is_closed_and_a_place_is_given_back() {
        let material = tls::generate_self_signed().unwrap();
        let config = axum_server::tls_rustls::RustlsConfig::from_config(material.server_config);
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let limit = ConnectionLimit::with_limits(10, 1, TrustedProxies::default());
        let server = axum_server::from_tcp_rustls(listener, config)
            .unwrap()
            .map(|tls| tls.acceptor(limit));
        let app = Router::new().route("/", get(|| async { "ok" }));
        tokio::spawn(limit_connections(server, CLOSED_BY * 2).serve(app.into_make_service()));

        let held = TcpStream::connect(addr).await.unwrap();
        until_closed(&mut TcpStream::connect(addr).await.unwrap()).await;
        drop(held);

        let client = reqwest::Client::builder()
            .use_preconfigured_tls(
                sealbook_client::pq_tls_config(sealbook_client::TrustAnchors::Pinned(
                    material.cert_der,
                ))
                .unwrap(),
            )
            .build()
            .unwrap();
        let answered = timeout(CLOSED_BY, async {
            // The server may not have noticed yet that the first one has gone.
            while client.get(format!("https://{addr}/")).send().await.is_err() {
                sleep(LIMIT / 10).await;
            }
        });
        answered.await.expect("the freed place is used again");
    }

    /// Whatever the server sends before it closes the connection.
    async fn until_closed(stream: &mut TcpStream) -> String {
        let mut answer = Vec::new();
        // A reset is a close too.
        let _ = timeout(CLOSED_BY, stream.read_to_end(&mut answer))
            .await
            .expect("the server closes the connection");
        String::from_utf8_lossy(&answer).into_owned()
    }

    #[tokio::test]
    async fn a_connection_that_sends_nothing_is_closed() {
        until_closed(&mut connect().await).await;
    }

    #[tokio::test]
    async fn a_request_head_sent_too_slowly_is_cut_off() {
        let (mut reader, mut writer) = connect().await.into_split();
        writer.write_all(b"GET / HTTP/1.1\r\nX: ").await.unwrap();
        let dribble = tokio::spawn(async move {
            while writer.write_all(b"x").await.is_ok() {
                sleep(LIMIT / 10).await;
            }
        });
        let mut answer = Vec::new();
        let _ = timeout(CLOSED_BY, reader.read_to_end(&mut answer))
            .await
            .expect("the server closes the connection");
        dribble.abort();
    }

    #[tokio::test]
    async fn a_connection_left_idle_after_a_request_is_closed() {
        let mut stream = connect().await;
        stream
            .write_all(b"GET / HTTP/1.1\r\nHost: x\r\n\r\n")
            .await
            .unwrap();
        assert!(until_closed(&mut stream).await.starts_with("HTTP/1.1 200"));
    }

    /// Over HTTP/2 a connection could stay open for good after one request.
    #[tokio::test]
    async fn http2_is_not_spoken() {
        let mut stream = connect().await;
        let empty_settings = [0, 0, 0, 4, 0, 0, 0, 0, 0];
        stream
            .write_all(b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n")
            .await
            .unwrap();
        stream.write_all(&empty_settings).await.unwrap();
        until_closed(&mut stream).await;
    }

    #[tokio::test]
    async fn a_body_may_take_longer_than_the_head() {
        let mut stream = connect().await;
        stream
            .write_all(b"POST / HTTP/1.1\r\nHost: x\r\nContent-Length: 4\r\n\r\nab")
            .await
            .unwrap();
        sleep(LIMIT * 2).await;
        stream.write_all(b"cd").await.unwrap();
        assert!(until_closed(&mut stream).await.ends_with("abcd"));
    }
}
