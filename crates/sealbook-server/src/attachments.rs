//! Binary attachment storage: chunked upload, lazy download, and the quota and
//! sweep that bound it.
//!
//! Attachments sit apart from the sealed-object store on purpose. Their
//! ciphertext is chunked into files (see `blob_store`), never committed to a
//! manifest, never re-encrypted by a key rotation, and never pulled by the eager
//! `/changes` feed. The owning note carries only a small reference — the
//! attachment key, a content hash, the chunking parameters — inside its ordinary
//! sealed JSON. That split is what lets a multi-hundred-megabyte photo store
//! exist without every sync decrypting it and every device revocation resending
//! it.
//!
//! Every query is keyed on the session's account, so another account's id and an
//! unknown one look the same. Because nothing audits an attachment id that used
//! to exist, these tables keep no revision log and no tombstones: a delete
//! physically removes the rows, and with them the key the files were sealed
//! under. The quota lives in `attachment_totals`, reserved at create time from
//! the declared size (an upper bound) and reconciled to the actual stored bytes
//! at commit.

use axum::body::Bytes;
use axum::extract::{Path as AxumPath, Query, State};
use axum::http::{header, HeaderMap, StatusCode};
use axum::response::Response;
use axum::Json;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use rand::RngCore;
use serde::Deserialize;
use sha2::{Digest, Sha256};
use sqlx::Row;
use uuid::Uuid;

use sealbook_crypto::{attachment_op_payload, ct_eq, BlobOwner, NONCE_LEN};
use sealbook_protocol::{
    AccountChallengeResponse, AttachmentListEntry, AttachmentMetaResponse, AttachmentOpAuth,
    AttachmentUsageResponse, CommitAttachmentResponse, CreateAttachmentRequest,
    CreateAttachmentResponse, ErrorBody, ListAttachmentsResponse, ATTACHMENT_CHUNK_SIZE,
    ATTACHMENT_CHUNK_TAG_LEN, ATTACHMENT_STATE_COMMITTED, ATTACHMENT_STATE_PENDING,
    ATTACHMENT_SWEEP_HEADER, ATTACHMENT_SWEEP_VERSION, ATTACHMENT_UPLOAD_HEADER,
    MAX_ATTACHMENT_SIZE, MAX_PADDED_ATTACHMENT_SIZE,
};

use crate::account::authorise_account_op;
use crate::blob_store::STORAGE_KEY_ID;
use crate::session::require_session;
use crate::*;

/// Header carrying a chunk's base64url nonce, since the chunk body itself is the
/// raw ciphertext.
const NONCE_HEADER: &str = "x-sealbook-nonce";

/// Attachment operations an account may run per minute. Generous: a large photo
/// is tens of chunk PUTs, and a client may upload several at once.
const ATTACHMENT_OPS_PER_MINUTE: usize = 6_000;
/// Signed-operation challenges per account per five minutes. A file takes two
/// and its thumbnail two more, so this must cover a folder of small files.
const ATTACHMENT_CHALLENGES_PER_WINDOW: usize = 3_000;

/// Smallest chunk size a multi-chunk attachment may declare. Clients always use
/// `ATTACHMENT_CHUNK_SIZE`, so this only turns away deliberately tiny chunks.
const MIN_ATTACHMENT_CHUNK_SIZE: usize = 64 * 1024;

/// Longest a `pending` attachment lives without receiving a chunk before the
/// sweep reclaims it.
///
/// An upload that was interrupted leaves chunks and reserved quota behind; this
/// is the abandoned-multipart cleanup. It counts from the last chunk, not from
/// the create, so a multi-gigabyte upload on a slow link is never cut off while
/// it is still moving.
const PENDING_TTL_SECS: i64 = 24 * 60 * 60;

/// Uploads one account may have pending at once. Activity keeps an upload alive,
/// so without a cap a stolen session could hold the whole disk reserved by
/// trickling a chunk into each of many.
const MAX_PENDING_UPLOADS: i64 = 16;

/// Most attachment ids one listing page returns.
const LIST_PAGE_LIMIT: usize = 500;

const UPLOAD_SECRET_LEN: usize = 32;

/// A fresh upload secret as the client will present it, and the hash kept.
fn new_upload_secret() -> (String, Vec<u8>) {
    let mut secret = [0u8; UPLOAD_SECRET_LEN];
    rand::thread_rng().fill_bytes(&mut secret);
    (
        URL_SAFE_NO_PAD.encode(secret),
        Sha256::digest(secret).to_vec(),
    )
}

/// The hash of the upload secret a request carries.
fn presented_secret_hash(headers: &HeaderMap) -> Option<Vec<u8>> {
    let secret = headers.get(ATTACHMENT_UPLOAD_HEADER)?.to_str().ok()?;
    let secret = URL_SAFE_NO_PAD.decode(secret).ok()?;
    Some(Sha256::digest(secret).to_vec())
}

fn out_of_storage() -> (StatusCode, Json<ErrorBody>) {
    err(
        StatusCode::INSUFFICIENT_STORAGE,
        "the server is out of attachment storage",
    )
}

fn storage_error(error: impl std::fmt::Display) -> (StatusCode, Json<ErrorBody>) {
    tracing::error!(%error, "the attachment store failed");
    err(StatusCode::INTERNAL_SERVER_ERROR, "attachment storage")
}

/// The orphan sweep a request says its client runs, 1 when it says nothing.
fn sweep_version(headers: &HeaderMap) -> i64 {
    headers
        .get(ATTACHMENT_SWEEP_HEADER)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.parse().ok())
        .unwrap_or(1)
}

/// Raises the account's sweep floor to `version`. It never goes down, so an
/// older client cannot reopen the listing to itself. Capped at the version this
/// build knows, so a stray header cannot lock every client out.
async fn raise_sweep_floor<'e>(
    db: impl sqlx::Executor<'e, Database = Sqlite>,
    account_id: &str,
    version: i64,
) -> Result<(), (StatusCode, Json<ErrorBody>)> {
    let version = version.min(ATTACHMENT_SWEEP_VERSION);
    sqlx::query(
        "UPDATE accounts SET attachment_sweep_floor = ?
         WHERE id = ? AND attachment_sweep_floor < ?",
    )
    .bind(version)
    .bind(account_id)
    .bind(version)
    .execute(db)
    .await
    .map_err(|_| err(StatusCode::INTERNAL_SERVER_ERROR, "db"))?;
    Ok(())
}

/// Whether the session owns the collection, as a plain existence check. Unlike
/// the object path this needs no key epoch: attachment ciphertext is sealed under
/// its own key, outside the collection-key epoch entirely.
async fn owns_collection(
    tx: &mut sqlx::Transaction<'_, Sqlite>,
    account_id: &str,
    collection_id: Uuid,
) -> Result<(), (StatusCode, Json<ErrorBody>)> {
    let found: Option<i64> =
        sqlx::query_scalar("SELECT 1 FROM collections WHERE id = ? AND account_id = ?")
            .bind(collection_id.to_string())
            .bind(account_id)
            .fetch_optional(&mut **tx)
            .await
            .map_err(|_| err(StatusCode::INTERNAL_SERVER_ERROR, "db"))?;
    found
        .map(|_| ())
        .ok_or_else(|| err(StatusCode::NOT_FOUND, "collection"))
}

async fn rate_limit(state: &Shared, account_id: &str) -> Result<(), (StatusCode, Json<ErrorBody>)> {
    if !state
        .limiter
        .allow_account(
            "attachments",
            account_id,
            ATTACHMENT_OPS_PER_MINUTE,
            Duration::from_secs(60),
        )
        .await
    {
        return Err(err(StatusCode::TOO_MANY_REQUESTS, "rate limited"));
    }
    Ok(())
}

/// Issues a nonce for an attachment create, commit or delete.
///
/// These three change what the account stores, so a bearer token alone is not
/// enough: the device signs the operation over this challenge, as it does for an
/// account change. Chunk uploads stay on the token, because a chunk can only
/// land in an attachment the signed create reserved, is sealed under a key the
/// server never sees, and is checked against the content hash in the note.
pub(crate) async fn attachment_challenge(
    State(state): State<Shared>,
    headers: HeaderMap,
) -> Result<Json<AccountChallengeResponse>, (StatusCode, Json<ErrorBody>)> {
    let session = require_session(&state, &headers).await?;
    if !state
        .limiter
        .allow_account(
            "attachment-op",
            &session.account_id,
            ATTACHMENT_CHALLENGES_PER_WINDOW,
            std::time::Duration::from_secs(300),
        )
        .await
    {
        return Err(err(StatusCode::TOO_MANY_REQUESTS, "rate limited"));
    }
    let challenge = sealbook_crypto::generate_login_challenge();
    let challenge_id = Uuid::new_v4();
    let mut pending = state.pending_account_ops.lock().await;
    admit(&mut pending, std::time::Duration::from_secs(120), |entry| {
        entry.created
    });
    pending.insert(
        challenge_id,
        PendingAccountOp {
            purpose: OpPurpose::Attachment,
            account_id: session.account_id,
            device_id: session.device_id,
            challenge,
            created: std::time::Instant::now(),
        },
    );
    Ok(Json(AccountChallengeResponse {
        challenge_id,
        challenge: challenge.to_vec(),
    }))
}

/// Checks the device signature on a create, commit or delete.
async fn authorise_attachment_op(
    state: &AppState,
    session: &crate::session::Session,
    op: &str,
    collection_id: Uuid,
    attachment_id: Uuid,
    chunking: (u32, u32),
    auth: &AttachmentOpAuth,
) -> Result<(), (StatusCode, Json<ErrorBody>)> {
    crate::recovery::require_rotation_not_owed(state, &session.account_id).await?;
    authorise_account_op(
        state,
        session,
        OpPurpose::Attachment,
        op,
        auth.challenge_id,
        &auth.challenge,
        &attachment_op_payload(collection_id, attachment_id, chunking.0, chunking.1),
        &auth.signature,
    )
    .await
}

pub(crate) async fn create_attachment(
    State(state): State<Shared>,
    AxumPath(collection_id): AxumPath<Uuid>,
    headers: HeaderMap,
    Json(body): Json<CreateAttachmentRequest>,
) -> Result<Json<CreateAttachmentResponse>, (StatusCode, Json<ErrorBody>)> {
    let session = require_session(&state, &headers).await?;
    rate_limit(&state, &session.account_id).await?;
    authorise_attachment_op(
        &state,
        &session,
        "attachment-create",
        collection_id,
        body.attachment_id,
        (body.chunk_size, body.chunk_count),
        &body.auth,
    )
    .await?;

    if body.chunk_size == 0 || body.chunk_count == 0 {
        return Err(err(StatusCode::BAD_REQUEST, "empty attachment"));
    }
    // Only the final chunk may be short, so every chunk before it is a full one.
    // The server never sees the plaintext size; this is the bound it can enforce.
    if (body.chunk_count as u64 - 1) * body.chunk_size as u64 >= MAX_PADDED_ATTACHMENT_SIZE {
        return Err(err(StatusCode::PAYLOAD_TOO_LARGE, "attachment too large"));
    }
    if body.chunk_size as usize > ATTACHMENT_CHUNK_SIZE {
        return Err(err(StatusCode::BAD_REQUEST, "chunk size too large"));
    }
    // Each chunk is a database row whose keys and index cost far more than its
    // ciphertext counts against the quota, so tiny chunks would stretch the quota
    // into millions of rows. A single chunk is exempt: it is one row regardless.
    if body.chunk_count > 1 && (body.chunk_size as usize) < MIN_ATTACHMENT_CHUNK_SIZE {
        return Err(err(StatusCode::BAD_REQUEST, "chunk size too small"));
    }
    // The floor alone for now: a re-declare of an upload already reserved needs
    // no room beyond what it holds, and only a new one is checked for its size.
    if !state.blobs.has_room(0).map_err(storage_error)? {
        return Err(out_of_storage());
    }
    // An upper-bound reservation: every chunk at full size plus its AEAD tag. The
    // final, shorter chunk makes this a slight over-estimate, reconciled at commit.
    let reserved =
        body.chunk_count as i64 * (body.chunk_size as i64 + ATTACHMENT_CHUNK_TAG_LEN as i64);

    let mut tx = state
        .db
        .begin_with("BEGIN IMMEDIATE")
        .await
        .map_err(|_| err(StatusCode::INTERNAL_SERVER_ERROR, "db"))?;
    require_live_session(&mut tx, &session).await?;
    owns_collection(&mut tx, &session.account_id, collection_id).await?;
    raise_sweep_floor(&mut *tx, &session.account_id, sweep_version(&headers)).await?;

    let existing: Option<String> = sqlx::query_scalar(
        "SELECT state FROM attachments
         WHERE account_id = ? AND collection_id = ? AND attachment_id = ?",
    )
    .bind(&session.account_id)
    .bind(collection_id.to_string())
    .bind(body.attachment_id.to_string())
    .fetch_optional(&mut *tx)
    .await
    .map_err(|_| err(StatusCode::INTERNAL_SERVER_ERROR, "db"))?;
    // A re-declare of the same id charges nothing more, which is what lets an
    // interrupted upload resume. The new secret retires the old one, and only a
    // device that can sign the create gets it.
    if let Some(state_str) = existing {
        let mut upload_secret = None;
        if state_str == ATTACHMENT_STATE_PENDING {
            let (secret, hash) = new_upload_secret();
            sqlx::query(
                "UPDATE attachments SET upload_secret_hash = ?, last_activity_at = ?
                 WHERE account_id = ? AND collection_id = ? AND attachment_id = ?",
            )
            .bind(hash)
            .bind(now())
            .bind(&session.account_id)
            .bind(collection_id.to_string())
            .bind(body.attachment_id.to_string())
            .execute(&mut *tx)
            .await
            .map_err(|_| err(StatusCode::INTERNAL_SERVER_ERROR, "db"))?;
            upload_secret = Some(secret);
        }
        tx.commit()
            .await
            .map_err(|_| err(StatusCode::INTERNAL_SERVER_ERROR, "db"))?;
        return Ok(Json(CreateAttachmentResponse {
            attachment_id: body.attachment_id,
            state: state_str,
            upload_secret,
        }));
    }

    let (bytes, count): (i64, i64) = sqlx::query_as(
        "SELECT attachment_bytes, attachment_count FROM attachment_totals WHERE account_id = ?",
    )
    .bind(&session.account_id)
    .fetch_optional(&mut *tx)
    .await
    .map_err(|_| err(StatusCode::INTERNAL_SERVER_ERROR, "db"))?
    .unwrap_or((0, 0));
    if bytes.saturating_add(reserved) > state.limits.max_attachment_bytes
        || count.saturating_add(1) > state.limits.max_attachment_count
    {
        return Err(err(
            StatusCode::INSUFFICIENT_STORAGE,
            "account attachment quota exceeded",
        ));
    }
    // Deleting frees the quota at once, but the file stays for the grace period.
    // Those files get an allowance of the same size again, so that uploading and
    // deleting in turn cannot fill the disk.
    let deleted: i64 = sqlx::query_scalar(
        "SELECT COALESCE(SUM(ciphertext_size), 0) FROM blob_gc WHERE account_id = ?",
    )
    .bind(&session.account_id)
    .fetch_one(&mut *tx)
    .await
    .map_err(|_| err(StatusCode::INTERNAL_SERVER_ERROR, "db"))?;
    if bytes.saturating_add(deleted).saturating_add(reserved)
        > state.limits.max_attachment_bytes.saturating_mul(2)
    {
        return Err(err(
            StatusCode::INSUFFICIENT_STORAGE,
            "account attachment quota exceeded: recently deleted files still take up space \
             and are removed after a few days",
        ));
    }

    let (pending, promised): (i64, i64) = sqlx::query_as(
        "SELECT COUNT(*),
                COALESCE(SUM(a.total_ciphertext_size - COALESCE(
                    (SELECT SUM(c.ciphertext_size) FROM attachment_chunks c
                     WHERE c.account_id = a.account_id
                        AND c.collection_id = a.collection_id
                        AND c.attachment_id = a.attachment_id), 0)), 0)
         FROM attachments a WHERE a.account_id = ? AND a.state = ?",
    )
    .bind(&session.account_id)
    .bind(ATTACHMENT_STATE_PENDING)
    .fetch_one(&mut *tx)
    .await
    .map_err(|_| err(StatusCode::INTERNAL_SERVER_ERROR, "db"))?;
    // What this account's unfinished uploads have yet to send is spoken for.
    // Other accounts' are left out, or one could turn everyone away by reserving
    // space it never fills; the check on each chunk covers those.
    if !state
        .blobs
        .has_room(reserved.saturating_add(promised) as u64)
        .map_err(storage_error)?
    {
        return Err(out_of_storage());
    }
    if pending >= MAX_PENDING_UPLOADS {
        return Err(err(
            StatusCode::TOO_MANY_REQUESTS,
            "too many uploads in progress; finish or cancel one first",
        ));
    }

    let wrap = state
        .blobs
        .new_key(&BlobOwner {
            account_id: &session.account_id,
            collection_id: &collection_id.to_string(),
            attachment_id: &body.attachment_id.to_string(),
        })
        .map_err(storage_error)?;
    let (upload_secret, upload_secret_hash) = new_upload_secret();

    sqlx::query(
        "INSERT INTO attachments
         (account_id, collection_id, attachment_id, state, chunk_size, chunk_count,
          total_ciphertext_size, created_at, committed_at,
          storage_wrap, storage_key_id, upload_secret_hash, last_activity_at)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, NULL, ?, ?, ?, ?)",
    )
    .bind(&session.account_id)
    .bind(collection_id.to_string())
    .bind(body.attachment_id.to_string())
    .bind(ATTACHMENT_STATE_PENDING)
    .bind(body.chunk_size as i64)
    .bind(body.chunk_count as i64)
    .bind(reserved)
    .bind(now())
    .bind(wrap)
    .bind(STORAGE_KEY_ID)
    .bind(upload_secret_hash)
    .bind(now())
    .execute(&mut *tx)
    .await
    .map_err(|_| err(StatusCode::INTERNAL_SERVER_ERROR, "db"))?;

    bump_totals(&mut tx, &session.account_id, reserved, 1).await?;

    tx.commit()
        .await
        .map_err(|_| err(StatusCode::INTERNAL_SERVER_ERROR, "db"))?;
    Ok(Json(CreateAttachmentResponse {
        attachment_id: body.attachment_id,
        state: ATTACHMENT_STATE_PENDING.to_string(),
        upload_secret: Some(upload_secret),
    }))
}

/// Applies a signed delta to an account's attachment totals, creating the row on
/// first use and clamping at zero so a reconciliation can never drive it negative.
async fn bump_totals(
    tx: &mut sqlx::Transaction<'_, Sqlite>,
    account_id: &str,
    bytes_delta: i64,
    count_delta: i64,
) -> Result<(), (StatusCode, Json<ErrorBody>)> {
    // Numbered params so the raw delta reaches the UPDATE clause. Clamping in the
    // VALUES list would make `excluded` carry the clamped value, and a negative
    // delta (a delete or a downward reconcile) would then add zero instead of
    // subtracting. The MAX(0, ..) on the stored column still floors the result.
    sqlx::query(
        "INSERT INTO attachment_totals (account_id, attachment_bytes, attachment_count)
         VALUES (?1, MAX(0, ?2), MAX(0, ?3))
         ON CONFLICT(account_id) DO UPDATE SET
            attachment_bytes = MAX(0, attachment_bytes + ?2),
            attachment_count = MAX(0, attachment_count + ?3)",
    )
    .bind(account_id)
    .bind(bytes_delta)
    .bind(count_delta)
    .execute(&mut **tx)
    .await
    .map_err(|_| err(StatusCode::INTERNAL_SERVER_ERROR, "db"))?;
    Ok(())
}

/// State, chunk size, chunk count, wrapped blob key and upload secret hash.
type UploadRow = (String, i64, i64, Vec<u8>, Option<Vec<u8>>);

pub(crate) async fn upload_chunk(
    State(state): State<Shared>,
    AxumPath((collection_id, attachment_id, index)): AxumPath<(Uuid, Uuid, u32)>,
    headers: HeaderMap,
    body: Bytes,
) -> Result<StatusCode, (StatusCode, Json<ErrorBody>)> {
    let session = require_session(&state, &headers).await?;
    rate_limit(&state, &session.account_id).await?;
    crate::recovery::require_rotation_not_owed(&state, &session.account_id).await?;

    let nonce = headers
        .get(NONCE_HEADER)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| URL_SAFE_NO_PAD.decode(value).ok())
        .ok_or_else(|| err(StatusCode::BAD_REQUEST, "missing or malformed nonce header"))?;
    if nonce.len() != NONCE_LEN {
        return Err(err(StatusCode::BAD_REQUEST, "wrong nonce length"));
    }

    let row: Option<UploadRow> = sqlx::query_as(
        "SELECT state, chunk_size, chunk_count, storage_wrap, upload_secret_hash
         FROM attachments
         WHERE account_id = ? AND collection_id = ? AND attachment_id = ?",
    )
    .bind(&session.account_id)
    .bind(collection_id.to_string())
    .bind(attachment_id.to_string())
    .fetch_optional(&state.db)
    .await
    .map_err(|_| err(StatusCode::INTERNAL_SERVER_ERROR, "db"))?;
    let (state_str, chunk_size, chunk_count, wrap, secret_hash) =
        row.ok_or_else(|| err(StatusCode::NOT_FOUND, "attachment"))?;
    if state_str != ATTACHMENT_STATE_PENDING {
        return Err(err(StatusCode::CONFLICT, "attachment already committed"));
    }
    // Not 401: the session is fine, and a client would answer 401 by signing in
    // again.
    let secret_hash = presented_secret_hash(&headers)
        .zip(secret_hash)
        .filter(|(presented, stored)| ct_eq(presented, stored))
        .map(|(presented, _)| presented)
        .ok_or_else(|| err(StatusCode::FORBIDDEN, "missing or wrong upload secret"))?;
    if index as i64 >= chunk_count {
        return Err(err(StatusCode::BAD_REQUEST, "chunk index out of range"));
    }
    // One sealed chunk is at most its plaintext plus the AEAD tag. A larger body
    // than the declared chunking allows is a client bug or an attempt to smuggle
    // bytes past the reservation.
    let full = chunk_size + ATTACHMENT_CHUNK_TAG_LEN as i64;
    if body.len() as i64 > full {
        return Err(err(StatusCode::BAD_REQUEST, "chunk larger than declared"));
    }
    // Every chunk but the last is exactly one full chunk, so a chunk's length
    // does not say where in the file it sits.
    if (index as i64) + 1 < chunk_count && body.len() as i64 != full {
        return Err(err(
            StatusCode::BAD_REQUEST,
            "every chunk but the last must be a full chunk",
        ));
    }
    if body.is_empty() {
        return Err(err(StatusCode::BAD_REQUEST, "empty chunk"));
    }

    if !state
        .blobs
        .has_room(body.len() as u64)
        .map_err(storage_error)?
    {
        return Err(out_of_storage());
    }

    let mut payload = nonce;
    payload.extend_from_slice(&body);
    let owner = ChunkOwner {
        session,
        collection_id,
        attachment_id,
        index,
    };
    // In a task of its own, because a caller that hangs up cancels this one, and
    // between the file and its row that would leave a file nothing counts.
    tokio::spawn(store_chunk(
        state,
        owner,
        wrap,
        secret_hash,
        payload,
        body.len() as i64,
    ))
    .await
    .map_err(storage_error)?
}

struct ChunkOwner {
    session: Session,
    collection_id: Uuid,
    attachment_id: Uuid,
    index: u32,
}

/// Writes a chunk's file and then its row.
async fn store_chunk(
    state: Shared,
    owner: ChunkOwner,
    wrap: Vec<u8>,
    secret_hash: Vec<u8>,
    payload: Vec<u8>,
    size: i64,
) -> Result<StatusCode, (StatusCode, Json<ErrorBody>)> {
    let ChunkOwner {
        session,
        collection_id,
        attachment_id,
        index,
    } = owner;
    // Written before the write lock is taken, so that a slow disk does not hold
    // up every other writer.
    let name = {
        let blobs = state.blobs.clone();
        let account_id = session.account_id.clone();
        let wrap = wrap.clone();
        tokio::task::spawn_blocking(move || {
            let owner = BlobOwner {
                account_id: &account_id,
                collection_id: &collection_id.to_string(),
                attachment_id: &attachment_id.to_string(),
            };
            blobs.write(&wrap, &owner, index, &payload)
        })
        .await
        .map_err(storage_error)?
        .map_err(|error| storage_error(format!("{error:#}")))?
    };

    let chunk = PendingChunk {
        session: &session,
        collection_id,
        attachment_id,
        index,
        wrap: &wrap,
        secret_hash: &secret_hash,
        name: &name,
        size,
    };
    // The file a retry replaces was never served and no backup needs it, so it
    // goes now rather than waiting out the grace period.
    let (unused, outcome) = match record_chunk(&state.db, &chunk).await {
        Ok(replaced) => (replaced, Ok(StatusCode::NO_CONTENT)),
        Err(error) => (Some(name.clone()), Err(error)),
    };
    if let Some(unused) = unused {
        if let Err(error) = state.blobs.remove(&unused) {
            tracing::warn!(%error, "removing an unused attachment file failed");
        }
    }
    outcome
}

struct PendingChunk<'a> {
    session: &'a Session,
    collection_id: Uuid,
    attachment_id: Uuid,
    index: u32,
    wrap: &'a [u8],
    secret_hash: &'a [u8],
    name: &'a str,
    size: i64,
}

/// Points a chunk row at its new file, returning the name of the one it
/// replaced. The session and the upload are checked again under the write lock:
/// the device may have been revoked, or the upload committed, deleted or
/// re-declared, while the file was being written.
async fn record_chunk(
    db: &Pool<Sqlite>,
    chunk: &PendingChunk<'_>,
) -> Result<Option<String>, (StatusCode, Json<ErrorBody>)> {
    let db_error = |_| err(StatusCode::INTERNAL_SERVER_ERROR, "db");
    let collection_id = chunk.collection_id.to_string();
    let attachment_id = chunk.attachment_id.to_string();
    let mut tx = db.begin_with("BEGIN IMMEDIATE").await.map_err(db_error)?;
    require_live_session(&mut tx, chunk.session).await?;

    let current: Option<i64> = sqlx::query_scalar(
        "SELECT 1 FROM attachments
         WHERE account_id = ? AND collection_id = ? AND attachment_id = ?
            AND state = ? AND storage_wrap = ? AND upload_secret_hash = ?",
    )
    .bind(&chunk.session.account_id)
    .bind(&collection_id)
    .bind(&attachment_id)
    .bind(ATTACHMENT_STATE_PENDING)
    .bind(chunk.wrap)
    .bind(chunk.secret_hash)
    .fetch_optional(&mut *tx)
    .await
    .map_err(db_error)?;
    if current.is_none() {
        return Err(err(
            StatusCode::CONFLICT,
            "the upload changed while the chunk was arriving",
        ));
    }

    let replaced: Option<String> = sqlx::query_scalar(
        "SELECT blob_id FROM attachment_chunks
         WHERE account_id = ? AND collection_id = ? AND attachment_id = ? AND chunk_index = ?",
    )
    .bind(&chunk.session.account_id)
    .bind(&collection_id)
    .bind(&attachment_id)
    .bind(chunk.index as i64)
    .fetch_optional(&mut *tx)
    .await
    .map_err(db_error)?;

    // Overwrite-safe, so a retry after a dropped connection simply re-sends.
    sqlx::query(
        "INSERT INTO attachment_chunks
         (account_id, collection_id, attachment_id, chunk_index, blob_id, ciphertext_size)
         VALUES (?, ?, ?, ?, ?, ?)
         ON CONFLICT(account_id, collection_id, attachment_id, chunk_index) DO UPDATE SET
            blob_id = excluded.blob_id,
            ciphertext_size = excluded.ciphertext_size",
    )
    .bind(&chunk.session.account_id)
    .bind(&collection_id)
    .bind(&attachment_id)
    .bind(chunk.index as i64)
    .bind(chunk.name)
    .bind(chunk.size)
    .execute(&mut *tx)
    .await
    .map_err(db_error)?;

    sqlx::query(
        "UPDATE attachments SET last_activity_at = ?
         WHERE account_id = ? AND collection_id = ? AND attachment_id = ?",
    )
    .bind(now())
    .bind(&chunk.session.account_id)
    .bind(&collection_id)
    .bind(&attachment_id)
    .execute(&mut *tx)
    .await
    .map_err(db_error)?;

    tx.commit().await.map_err(db_error)?;
    Ok(replaced)
}

pub(crate) async fn commit_attachment(
    State(state): State<Shared>,
    AxumPath((collection_id, attachment_id)): AxumPath<(Uuid, Uuid)>,
    headers: HeaderMap,
    Json(auth): Json<AttachmentOpAuth>,
) -> Result<Json<CommitAttachmentResponse>, (StatusCode, Json<ErrorBody>)> {
    let session = require_session(&state, &headers).await?;
    rate_limit(&state, &session.account_id).await?;
    authorise_attachment_op(
        &state,
        &session,
        "attachment-commit",
        collection_id,
        attachment_id,
        (0, 0),
        &auth,
    )
    .await?;

    let mut tx = state
        .db
        .begin_with("BEGIN IMMEDIATE")
        .await
        .map_err(|_| err(StatusCode::INTERNAL_SERVER_ERROR, "db"))?;
    require_live_session(&mut tx, &session).await?;

    let row: Option<(String, i64, i64)> = sqlx::query_as(
        "SELECT state, chunk_count, total_ciphertext_size FROM attachments
         WHERE account_id = ? AND collection_id = ? AND attachment_id = ?",
    )
    .bind(&session.account_id)
    .bind(collection_id.to_string())
    .bind(attachment_id.to_string())
    .fetch_optional(&mut *tx)
    .await
    .map_err(|_| err(StatusCode::INTERNAL_SERVER_ERROR, "db"))?;
    let (state_str, chunk_count, reserved) =
        row.ok_or_else(|| err(StatusCode::NOT_FOUND, "attachment"))?;
    if state_str == ATTACHMENT_STATE_COMMITTED {
        // Committing twice is idempotent: the first commit already did the work.
        tx.commit()
            .await
            .map_err(|_| err(StatusCode::INTERNAL_SERVER_ERROR, "db"))?;
        return Ok(Json(CommitAttachmentResponse {
            attachment_id,
            state: ATTACHMENT_STATE_COMMITTED.to_string(),
        }));
    }

    // The server cannot read plaintext, so completeness is all it can enforce:
    // every declared chunk index must be present. Content integrity is the
    // client's rolled-up hash, checked on download.
    let (present, actual): (i64, i64) = sqlx::query_as(
        "SELECT COUNT(*), COALESCE(SUM(ciphertext_size), 0) FROM attachment_chunks
         WHERE account_id = ? AND collection_id = ? AND attachment_id = ?",
    )
    .bind(&session.account_id)
    .bind(collection_id.to_string())
    .bind(attachment_id.to_string())
    .fetch_one(&mut *tx)
    .await
    .map_err(|_| err(StatusCode::INTERNAL_SERVER_ERROR, "db"))?;
    if present != chunk_count {
        return Err(err(StatusCode::CONFLICT, "attachment is missing chunks"));
    }

    sqlx::query(
        "UPDATE attachments
         SET state = ?, total_ciphertext_size = ?, committed_at = ?, upload_secret_hash = NULL
         WHERE account_id = ? AND collection_id = ? AND attachment_id = ?",
    )
    .bind(ATTACHMENT_STATE_COMMITTED)
    .bind(actual)
    .bind(now())
    .bind(&session.account_id)
    .bind(collection_id.to_string())
    .bind(attachment_id.to_string())
    .execute(&mut *tx)
    .await
    .map_err(|_| err(StatusCode::INTERNAL_SERVER_ERROR, "db"))?;

    // Reconcile the reservation to the bytes actually stored (the final chunk is
    // usually shorter than a full one).
    bump_totals(&mut tx, &session.account_id, actual - reserved, 0).await?;

    tx.commit()
        .await
        .map_err(|_| err(StatusCode::INTERNAL_SERVER_ERROR, "db"))?;
    Ok(Json(CommitAttachmentResponse {
        attachment_id,
        state: ATTACHMENT_STATE_COMMITTED.to_string(),
    }))
}

pub(crate) async fn get_attachment_meta(
    State(state): State<Shared>,
    AxumPath((collection_id, attachment_id)): AxumPath<(Uuid, Uuid)>,
    headers: HeaderMap,
) -> Result<Response, (StatusCode, Json<ErrorBody>)> {
    let session = require_session(&state, &headers).await?;
    require_read_budget(&state, "attachment-meta", &session.account_id).await?;
    let slot = vault_read_slot(&state, &session.account_id).await?;

    let row: Option<(String, i64, i64, i64, i64)> = sqlx::query_as(
        "SELECT state, chunk_size, chunk_count, total_ciphertext_size, created_at
         FROM attachments
         WHERE account_id = ? AND collection_id = ? AND attachment_id = ?",
    )
    .bind(&session.account_id)
    .bind(collection_id.to_string())
    .bind(attachment_id.to_string())
    .fetch_optional(&state.db)
    .await
    .map_err(|_| err(StatusCode::INTERNAL_SERVER_ERROR, "db"))?;
    let (state_str, chunk_size, chunk_count, total_ciphertext_size, created_at) =
        row.ok_or_else(|| err(StatusCode::NOT_FOUND, "attachment"))?;
    // What a resumed upload need not send again. Only the owner's session gets
    // here, and a committed attachment has nothing left to send.
    let received_chunks: Vec<u32> = if state_str == ATTACHMENT_STATE_PENDING {
        sqlx::query_scalar::<_, i64>(
            "SELECT chunk_index FROM attachment_chunks
             WHERE account_id = ? AND collection_id = ? AND attachment_id = ?
             ORDER BY chunk_index",
        )
        .bind(&session.account_id)
        .bind(collection_id.to_string())
        .bind(attachment_id.to_string())
        .fetch_all(&state.db)
        .await
        .map_err(|_| err(StatusCode::INTERNAL_SERVER_ERROR, "db"))?
        .into_iter()
        .filter_map(|index| u32::try_from(index).ok())
        .collect()
    } else {
        Vec::new()
    };
    crate::download::json(
        AttachmentMetaResponse {
            attachment_id,
            state: state_str,
            chunk_size: chunk_size as u32,
            chunk_count: chunk_count as u32,
            total_ciphertext_size: total_ciphertext_size as u64,
            created_at,
            received_chunks,
        },
        slot,
    )
}

/// What the account stores and what it may. A limit that is not set is left out.
pub(crate) async fn attachment_usage(
    State(state): State<Shared>,
    AxumPath(collection_id): AxumPath<Uuid>,
    headers: HeaderMap,
) -> Result<Json<AttachmentUsageResponse>, (StatusCode, Json<ErrorBody>)> {
    let session = require_session(&state, &headers).await?;
    require_read_budget(&state, "attachment-usage", &session.account_id).await?;
    let mut tx = state
        .db
        .begin()
        .await
        .map_err(|_| err(StatusCode::INTERNAL_SERVER_ERROR, "db"))?;
    owns_collection(&mut tx, &session.account_id, collection_id).await?;
    let (bytes, count): (i64, i64) = sqlx::query_as(
        "SELECT attachment_bytes, attachment_count FROM attachment_totals WHERE account_id = ?",
    )
    .bind(&session.account_id)
    .fetch_optional(&mut *tx)
    .await
    .map_err(|_| err(StatusCode::INTERNAL_SERVER_ERROR, "db"))?
    .unwrap_or((0, 0));
    // The unset limit is `i64::MAX`, which the usage line reads as no limit.
    let limit = |max: i64| (max != i64::MAX).then_some(max as u64);
    Ok(Json(AttachmentUsageResponse {
        bytes: bytes as u64,
        count: count as u64,
        max_bytes: limit(state.limits.max_attachment_bytes),
        max_count: limit(state.limits.max_attachment_count),
        max_file_size: MAX_ATTACHMENT_SIZE,
    }))
}

pub(crate) async fn download_chunk(
    State(state): State<Shared>,
    AxumPath((collection_id, attachment_id, index)): AxumPath<(Uuid, Uuid, u32)>,
    headers: HeaderMap,
) -> Result<Response, (StatusCode, Json<ErrorBody>)> {
    let session = require_session(&state, &headers).await?;
    require_read_budget(&state, "attachment-chunk", &session.account_id).await?;

    // Only a committed attachment is served, so a second device never sees a
    // half-uploaded one mid-write. This join of state and chunk also means an
    // id the session does not own is simply not found.
    let row: Option<(String, Vec<u8>)> = sqlx::query_as(
        "SELECT c.blob_id, a.storage_wrap
         FROM attachment_chunks c
         JOIN attachments a ON a.account_id = c.account_id
            AND a.collection_id = c.collection_id
            AND a.attachment_id = c.attachment_id
         WHERE c.account_id = ? AND c.collection_id = ? AND c.attachment_id = ?
            AND c.chunk_index = ? AND a.state = ?",
    )
    .bind(&session.account_id)
    .bind(collection_id.to_string())
    .bind(attachment_id.to_string())
    .bind(index as i64)
    .bind(ATTACHMENT_STATE_COMMITTED)
    .fetch_optional(&state.db)
    .await
    .map_err(|_| err(StatusCode::INTERNAL_SERVER_ERROR, "db"))?;
    let (name, wrap) = row.ok_or_else(|| err(StatusCode::NOT_FOUND, "chunk"))?;

    // A missing or altered file is a server fault, not a 404: it must not look
    // like an attachment that was never there.
    let slot = state
        .downloads
        .slot(&session.account_id)
        .await
        .ok_or_else(|| err(StatusCode::INTERNAL_SERVER_ERROR, "slots"))?;
    let blobs = state.blobs.clone();
    let account_id = session.account_id;
    // The slot goes into the task, which carries on if the request is dropped.
    let (payload, slot) = tokio::task::spawn_blocking(move || {
        let owner = BlobOwner {
            account_id: &account_id,
            collection_id: &collection_id.to_string(),
            attachment_id: &attachment_id.to_string(),
        };
        (blobs.read(&wrap, &owner, index, &name), slot)
    })
    .await
    .map_err(storage_error)?;
    let mut payload = payload.map_err(|error| storage_error(format!("{error:#}")))?;
    if payload.len() < NONCE_LEN {
        return Err(storage_error("an attachment file is too short"));
    }
    let ciphertext = payload.split_off(NONCE_LEN);

    Response::builder()
        .status(StatusCode::OK)
        .header(header::CONTENT_TYPE, "application/octet-stream")
        .header(NONCE_HEADER, URL_SAFE_NO_PAD.encode(&payload))
        .body(crate::download::body(ciphertext, slot))
        .map_err(|_| err(StatusCode::INTERNAL_SERVER_ERROR, "response"))
}

pub(crate) async fn delete_attachment(
    State(state): State<Shared>,
    AxumPath((collection_id, attachment_id)): AxumPath<(Uuid, Uuid)>,
    headers: HeaderMap,
    Json(auth): Json<AttachmentOpAuth>,
) -> Result<StatusCode, (StatusCode, Json<ErrorBody>)> {
    let session = require_session(&state, &headers).await?;
    rate_limit(&state, &session.account_id).await?;
    authorise_attachment_op(
        &state,
        &session,
        "attachment-delete",
        collection_id,
        attachment_id,
        (0, 0),
        &auth,
    )
    .await?;

    let mut tx = state
        .db
        .begin_with("BEGIN IMMEDIATE")
        .await
        .map_err(|_| err(StatusCode::INTERNAL_SERVER_ERROR, "db"))?;
    require_live_session(&mut tx, &session).await?;

    let reserved: Option<i64> = sqlx::query_scalar(
        "SELECT total_ciphertext_size FROM attachments
         WHERE account_id = ? AND collection_id = ? AND attachment_id = ?",
    )
    .bind(&session.account_id)
    .bind(collection_id.to_string())
    .bind(attachment_id.to_string())
    .fetch_optional(&mut *tx)
    .await
    .map_err(|_| err(StatusCode::INTERNAL_SERVER_ERROR, "db"))?;

    // Idempotent: deleting an absent attachment is a success, so a client that
    // retries after a dropped response is not stuck.
    let Some(reserved) = reserved else {
        tx.commit()
            .await
            .map_err(|_| err(StatusCode::INTERNAL_SERVER_ERROR, "db"))?;
        return Ok(StatusCode::NO_CONTENT);
    };

    // The chunk rows go by the foreign-key cascade when the attachment row does.
    sqlx::query(
        "DELETE FROM attachments
         WHERE account_id = ? AND collection_id = ? AND attachment_id = ?",
    )
    .bind(&session.account_id)
    .bind(collection_id.to_string())
    .bind(attachment_id.to_string())
    .execute(&mut *tx)
    .await
    .map_err(|_| err(StatusCode::INTERNAL_SERVER_ERROR, "db"))?;

    bump_totals(&mut tx, &session.account_id, -reserved, -1).await?;

    tx.commit()
        .await
        .map_err(|_| err(StatusCode::INTERNAL_SERVER_ERROR, "db"))?;
    Ok(StatusCode::NO_CONTENT)
}

#[derive(Debug, Deserialize)]
pub(crate) struct ListQuery {
    after: Option<Uuid>,
}

pub(crate) async fn list_attachments(
    State(state): State<Shared>,
    AxumPath(collection_id): AxumPath<Uuid>,
    Query(query): Query<ListQuery>,
    headers: HeaderMap,
) -> Result<Json<ListAttachmentsResponse>, (StatusCode, Json<ErrorBody>)> {
    let session = require_session(&state, &headers).await?;
    require_read_budget(&state, "attachment-list", &session.account_id).await?;

    // The listing is only for sweeping. A client whose sweep reads fewer kinds
    // than another on this account would delete files the other still uses.
    let version = sweep_version(&headers);
    let floor: i64 = sqlx::query_scalar("SELECT attachment_sweep_floor FROM accounts WHERE id = ?")
        .bind(&session.account_id)
        .fetch_one(&state.db)
        .await
        .map_err(|_| err(StatusCode::INTERNAL_SERVER_ERROR, "db"))?;
    if version < floor {
        return Err(err(
            StatusCode::CONFLICT,
            "sweep-outdated: update this app before it can clean up attachments",
        ));
    }
    raise_sweep_floor(&state.db, &session.account_id, version).await?;

    // Ids and age only. The server is content-blind, so it cannot know which
    // attachments a note still references: the orphan sweep is the client's,
    // driven by cross-referencing this list against its decrypted notes.
    let after = query.after.map(|id| id.to_string()).unwrap_or_default();
    let rows = sqlx::query(
        "SELECT attachment_id, state, created_at FROM attachments
         WHERE account_id = ? AND collection_id = ? AND attachment_id > ?
         ORDER BY attachment_id ASC
         LIMIT ?",
    )
    .bind(&session.account_id)
    .bind(collection_id.to_string())
    .bind(after)
    .bind(LIST_PAGE_LIMIT as i64 + 1)
    .fetch_all(&state.db)
    .await
    .map_err(|_| err(StatusCode::INTERNAL_SERVER_ERROR, "db"))?;

    let mut attachments: Vec<AttachmentListEntry> = rows
        .iter()
        .filter_map(|row| {
            let id: String = row.get("attachment_id");
            Some(AttachmentListEntry {
                attachment_id: Uuid::parse_str(&id).ok()?,
                state: row.get("state"),
                created_at: row.get("created_at"),
            })
        })
        .collect();

    let next_after = if attachments.len() > LIST_PAGE_LIMIT {
        attachments.truncate(LIST_PAGE_LIMIT);
        attachments.last().map(|entry| entry.attachment_id)
    } else {
        None
    };

    Ok(Json(ListAttachmentsResponse {
        attachments,
        next_after,
    }))
}

/// Deletes `pending` attachments idle for longer than `PENDING_TTL_SECS`, releasing their
/// reserved quota. The reservation per account is recomputed from what remains
/// rather than decremented per row, so a crash mid-sweep cannot drift the total.
pub async fn sweep_pending_attachments(db: &Pool<Sqlite>) -> Result<u64, sqlx::Error> {
    let cutoff = now().saturating_sub(PENDING_TTL_SECS);
    let mut tx = db.begin_with("BEGIN IMMEDIATE").await?;

    // The accounts about to lose a pending attachment, so their totals can be
    // recomputed afterwards.
    let touched: Vec<String> = sqlx::query_scalar(
        "SELECT DISTINCT account_id FROM attachments
         WHERE state = ? AND COALESCE(last_activity_at, created_at) < ?",
    )
    .bind(ATTACHMENT_STATE_PENDING)
    .bind(cutoff)
    .fetch_all(&mut *tx)
    .await?;

    let deleted = sqlx::query(
        "DELETE FROM attachments
         WHERE state = ? AND COALESCE(last_activity_at, created_at) < ?",
    )
    .bind(ATTACHMENT_STATE_PENDING)
    .bind(cutoff)
    .execute(&mut *tx)
    .await?
    .rows_affected();

    for account_id in &touched {
        sqlx::query(
            "INSERT INTO attachment_totals (account_id, attachment_bytes, attachment_count)
             VALUES (
                ?,
                COALESCE((SELECT SUM(total_ciphertext_size) FROM attachments WHERE account_id = ?), 0),
                COALESCE((SELECT COUNT(*) FROM attachments WHERE account_id = ?), 0)
             )
             ON CONFLICT(account_id) DO UPDATE SET
                attachment_bytes = COALESCE(
                    (SELECT SUM(total_ciphertext_size) FROM attachments WHERE account_id = attachment_totals.account_id), 0),
                attachment_count = COALESCE(
                    (SELECT COUNT(*) FROM attachments WHERE account_id = attachment_totals.account_id), 0)",
        )
        .bind(account_id)
        .bind(account_id)
        .bind(account_id)
        .execute(&mut *tx)
        .await?;
    }

    tx.commit().await?;
    Ok(deleted)
}
