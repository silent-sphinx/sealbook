//! Bearer-token sessions: the guards every authenticated route calls, and
//! the routes that end one.

use std::net::SocketAddr;

use axum::extract::{ConnectInfo, State};
use axum::http::{header, HeaderMap, StatusCode};
use axum::Json;
use sha2::{Digest, Sha256};
use sqlx::Row;

use sealbook_protocol::{EndSessionsRequest, ErrorBody, SimpleStatusResponse, MAX_ENDED_SESSIONS};

use crate::rate_limit::IP_ATTEMPTS_PER_MINUTE;
use crate::*;

#[derive(Clone)]
pub(crate) struct Session {
    token_hash: Vec<u8>,
    pub(crate) account_id: String,
    pub(crate) device_id: String,
    pub(crate) created_at: i64,
}

pub(crate) async fn require_session(
    state: &AppState,
    headers: &HeaderMap,
) -> Result<Session, (StatusCode, Json<ErrorBody>)> {
    let value = headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .ok_or_else(|| err(StatusCode::UNAUTHORIZED, "missing token"))?;
    let token = value
        .strip_prefix("Bearer ")
        .ok_or_else(|| err(StatusCode::UNAUTHORIZED, "missing token"))?;
    let hash = Sha256::digest(token.as_bytes()).to_vec();
    let row = sqlx::query(
        "SELECT s.account_id, s.device_id, s.expires_at, s.created_at
         FROM sessions s
         JOIN devices d ON d.id = s.device_id AND d.account_id = s.account_id
         WHERE s.token_hash = ? AND d.revoked_at IS NULL",
    )
    .bind(&hash)
    .fetch_optional(&state.db)
    .await
    .map_err(|_| err(StatusCode::INTERNAL_SERVER_ERROR, "db"))?
    .ok_or_else(|| err(StatusCode::UNAUTHORIZED, "invalid token"))?;
    let expires_at: i64 = row.get("expires_at");
    if expires_at < now() {
        return Err(err(StatusCode::UNAUTHORIZED, "expired token"));
    }
    Ok(Session {
        token_hash: hash,
        account_id: row.get("account_id"),
        device_id: row.get("device_id"),
        created_at: row.get("created_at"),
    })
}

pub(crate) async fn require_recent_session(
    state: &AppState,
    headers: &HeaderMap,
) -> Result<Session, (StatusCode, Json<ErrorBody>)> {
    let session = require_session(state, headers).await?;
    if now().saturating_sub(session.created_at) > 300 {
        return Err(err(StatusCode::UNAUTHORIZED, "recent login required"));
    }
    Ok(session)
}

/// Checks again, under the write lock, that the session has not been ended.
///
/// The checks before a transaction can pass while a revocation, password change
/// or recovery holds the lock. Each of those deletes the sessions it ends, so
/// without this a request already waiting would still take effect after it.
pub(crate) async fn require_live_session(
    tx: &mut sqlx::Transaction<'_, Sqlite>,
    session: &Session,
) -> Result<(), (StatusCode, Json<ErrorBody>)> {
    sqlx::query(
        "SELECT 1 FROM sessions s
         JOIN devices d ON d.id = s.device_id AND d.account_id = s.account_id
         WHERE s.token_hash = ? AND d.revoked_at IS NULL",
    )
    .bind(&session.token_hash)
    .fetch_optional(&mut **tx)
    .await
    .map_err(|_| err(StatusCode::INTERNAL_SERVER_ERROR, "db"))?
    .ok_or_else(|| err(StatusCode::UNAUTHORIZED, "invalid token"))?;
    Ok(())
}

pub(crate) async fn revoke_session(
    State(state): State<Shared>,
    headers: HeaderMap,
) -> Result<Json<SimpleStatusResponse>, (StatusCode, Json<ErrorBody>)> {
    let session = require_session(&state, &headers).await?;
    let value = headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .ok_or_else(|| err(StatusCode::UNAUTHORIZED, "missing token"))?;
    let token = value
        .strip_prefix("Bearer ")
        .ok_or_else(|| err(StatusCode::UNAUTHORIZED, "missing token"))?;
    let token_hash = Sha256::digest(token.as_bytes()).to_vec();
    sqlx::query("DELETE FROM sessions WHERE token_hash = ? AND account_id = ? AND device_id = ?")
        .bind(token_hash)
        .bind(session.account_id)
        .bind(session.device_id)
        .execute(&state.db)
        .await
        .map_err(|_| err(StatusCode::INTERNAL_SERVER_ERROR, "db"))?;
    Ok(Json(SimpleStatusResponse {
        status: "ok".into(),
    }))
}

/// Ends sessions named by their token hashes, for a device that signed out while
/// it could not present the tokens. Knowing a hash takes having held its token, so
/// that is all the proof asked for. Hashes that match nothing are answered alike.
pub(crate) async fn end_sessions(
    State(state): State<Shared>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Json(body): Json<EndSessionsRequest>,
) -> Result<Json<SimpleStatusResponse>, (StatusCode, Json<ErrorBody>)> {
    let source = state.trusted_proxies.client_ip(addr.ip(), &headers);
    if !state
        .limiter
        .allow_ip("end-sessions", source, IP_ATTEMPTS_PER_MINUTE)
        .await
    {
        return Err(err(StatusCode::TOO_MANY_REQUESTS, "rate limited"));
    }
    if body.sessions.is_empty()
        || body.sessions.len() > MAX_ENDED_SESSIONS
        || body
            .sessions
            .iter()
            .any(|session| session.token_hash.len() != Sha256::output_size())
    {
        return Err(err(StatusCode::BAD_REQUEST, "invalid sessions"));
    }
    let mut query = sqlx::QueryBuilder::new("DELETE FROM sessions WHERE token_hash IN (");
    let mut hashes = query.separated(", ");
    for session in body.sessions {
        hashes.push_bind(session.token_hash);
    }
    query
        .push(")")
        .build()
        .execute(&state.db)
        .await
        .map_err(|_| err(StatusCode::INTERNAL_SERVER_ERROR, "db"))?;
    Ok(Json(SimpleStatusResponse {
        status: "ok".into(),
    }))
}
