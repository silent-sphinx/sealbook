//! Ending this device's sessions at the server once their tokens are out of reach.
//!
//! Tokens are sealed with the account, so signing out from the lock screen cannot
//! present them, and signing out offline has nobody to present them to. Their
//! hashes are kept beside the account instead. Those can end a session but not use
//! it, so they need no password. Signing out moves them to a list outside the
//! account's folder, which is sent until the server answers or they expire.

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use rustls_pki_types::CertificateDer;
use sealbook_client::SealbookClient;
use sealbook_protocol::SessionRef;
use serde::{Deserialize, Serialize};
use tokio::sync::Notify;

use crate::net::END_SESSION_LIMIT;
use crate::store::{create_private_dir, write_atomic, StoreError};

/// In the account's folder: a [`Sessions`].
const SESSIONS_FILE: &str = "sessions.json";
/// In the data folder: the [`Sessions`] of every account signed out of.
const ENDED_FILE: &str = "ended-sessions.json";
/// How long the server keeps a session.
const SESSION_SECONDS: i64 = 24 * 60 * 60;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
struct Kept {
    #[serde(flatten)]
    session: SessionRef,
    expires_at: i64,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
struct Sessions {
    server: String,
    /// The certificate trusted for `server`, as DER. The account's own copy is
    /// sealed so that it cannot be swapped. Swapping this one only gains the
    /// means to end sessions that were to be ended anyway.
    pinned: Option<Vec<u8>>,
    sessions: Vec<Kept>,
}

fn now() -> i64 {
    jiff::Timestamp::now().as_second()
}

fn read<T: serde::de::DeserializeOwned>(path: &Path) -> Option<T> {
    serde_json::from_slice(&fs::read(path).ok()?).ok()
}

fn write<T: Serialize>(path: &Path, value: &T) -> Result<(), StoreError> {
    write_atomic(
        path,
        &serde_json::to_vec(value).expect("sessions serialise"),
    )
}

/// Notes a session of the account in `dir`, and the certificate its server has now.
pub(crate) fn record(
    dir: &Path,
    server: &str,
    pinned: Option<CertificateDer<'static>>,
    session: Option<SessionRef>,
) -> Result<(), StoreError> {
    let path = dir.join(SESSIONS_FILE);
    let before = read::<Sessions>(&path).filter(|known| known.server == server);
    let mut after = Sessions {
        server: server.to_string(),
        pinned: pinned.map(|der| der.to_vec()),
        sessions: before
            .as_ref()
            .map(|known| known.sessions.clone())
            .unwrap_or_default(),
    };
    after.sessions.retain(|kept| kept.expires_at > now());
    if let Some(session) = session {
        if !after.sessions.iter().any(|kept| kept.session == session) {
            after.sessions.push(Kept {
                session,
                expires_at: now() + SESSION_SECONDS,
            });
        }
    }
    if before.as_ref() == Some(&after) {
        return Ok(());
    }
    write(&path, &after)
}

fn read_ended(root: &Path) -> Vec<Sessions> {
    let mut ended = read::<Vec<Sessions>>(&root.join(ENDED_FILE)).unwrap_or_default();
    for account in &mut ended {
        account.sessions.retain(|kept| kept.expires_at > now());
    }
    ended.retain(|account| !account.sessions.is_empty());
    ended
}

fn write_ended(root: &Path, ended: &[Sessions]) -> Result<(), StoreError> {
    let path = root.join(ENDED_FILE);
    if !ended.is_empty() {
        create_private_dir(root).map_err(|e| StoreError::io("create the data folder", e))?;
        return write(&path, &ended);
    }
    match fs::remove_file(&path) {
        Err(error) if error.kind() != std::io::ErrorKind::NotFound => {
            Err(StoreError::io(format!("remove {ENDED_FILE}"), error))
        }
        _ => Ok(()),
    }
}

/// Puts every session noted for the account in `dir` on the list to end.
pub(crate) fn end_all(root: &Path, dir: &Path) -> Result<(), StoreError> {
    let path = dir.join(SESSIONS_FILE);
    let Some(sessions) = read::<Sessions>(&path) else {
        return Ok(());
    };
    let mut ended = read_ended(root);
    ended.push(sessions);
    write_ended(root, &ended)?;
    fs::remove_file(&path).map_err(|e| StoreError::io(format!("remove {SESSIONS_FILE}"), e))
}

/// Puts one session on the list to end.
pub(crate) fn end_one(
    root: &Path,
    server: &str,
    pinned: Option<CertificateDer<'static>>,
    session: SessionRef,
) -> Result<(), StoreError> {
    let mut ended = read_ended(root);
    ended.push(Sessions {
        server: server.to_string(),
        pinned: pinned.map(|der| der.to_vec()),
        sessions: vec![Kept {
            session,
            expires_at: now() + SESSION_SECONDS,
        }],
    });
    write_ended(root, &ended)
}

/// Sends the list, when `added` says it grew and every `retry` until it is empty.
pub(crate) async fn run(root: PathBuf, added: Arc<Notify>, retry: Duration) {
    loop {
        for account in read_ended(&root) {
            send(&root, account).await;
        }
        if read_ended(&root).is_empty() {
            added.notified().await;
        } else {
            let _ = tokio::time::timeout(retry, added.notified()).await;
        }
    }
}

/// Any failure leaves the sessions on the list: they are sent again, or expire.
async fn send(root: &Path, account: Sessions) {
    let sessions: Vec<SessionRef> = account
        .sessions
        .iter()
        .map(|kept| kept.session.clone())
        .collect();
    let pinned = account.pinned.clone().map(CertificateDer::from);
    let sent = tokio::time::timeout(
        END_SESSION_LIMIT,
        SealbookClient::end_sessions(&account.server, pinned, &sessions),
    )
    .await;
    if !matches!(sent, Ok(Ok(()))) {
        return;
    }
    // Read again, since more may have been added meanwhile.
    let mut ended = read_ended(root);
    for other in &mut ended {
        if other.server == account.server {
            other
                .sessions
                .retain(|kept| !sessions.contains(&kept.session));
        }
    }
    ended.retain(|account| !account.sessions.is_empty());
    let _ = write_ended(root, &ended);
}

#[cfg(test)]
mod tests {
    use super::*;

    const SERVER: &str = "https://sealbook.example";

    fn session(byte: u8) -> SessionRef {
        SessionRef {
            token_hash: vec![byte; 32],
        }
    }

    #[test]
    fn a_session_is_noted_once_and_dropped_when_it_expires() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join(SESSIONS_FILE);
        record(dir.path(), SERVER, None, Some(session(1))).unwrap();
        record(dir.path(), SERVER, None, Some(session(1))).unwrap();
        let mut known: Sessions = read(&path).unwrap();
        assert_eq!(known.sessions.len(), 1);

        known.sessions[0].expires_at = now() - 1;
        write(&path, &known).unwrap();
        record(dir.path(), SERVER, None, Some(session(2))).unwrap();
        let known: Sessions = read(&path).unwrap();
        assert_eq!(known.sessions.len(), 1);
        assert_eq!(known.sessions[0].session, session(2));
    }

    #[test]
    fn a_certificate_trusted_later_replaces_the_one_noted() {
        let dir = tempfile::tempdir().unwrap();
        record(dir.path(), SERVER, None, Some(session(1))).unwrap();
        let der = CertificateDer::from(vec![9, 9]);
        record(dir.path(), SERVER, Some(der), None).unwrap();
        let known: Sessions = read(&dir.path().join(SESSIONS_FILE)).unwrap();
        assert_eq!(known.pinned, Some(vec![9, 9]));
        assert_eq!(known.sessions.len(), 1);
    }

    #[test]
    fn signing_out_moves_the_sessions_out_of_the_account_folder() {
        let root = tempfile::tempdir().unwrap();
        let dir = root.path().join("account");
        create_private_dir(&dir).unwrap();
        end_all(root.path(), &dir).unwrap();
        assert!(read_ended(root.path()).is_empty());

        record(&dir, SERVER, None, Some(session(1))).unwrap();
        end_all(root.path(), &dir).unwrap();
        end_one(root.path(), SERVER, None, session(2)).unwrap();
        assert!(!dir.join(SESSIONS_FILE).exists());
        assert_eq!(read_ended(root.path()).len(), 2);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let file = fs::metadata(root.path().join(ENDED_FILE)).unwrap();
            assert_eq!(file.permissions().mode() & 0o777, 0o600);
        }
    }

    #[test]
    fn an_expired_session_is_not_sent() {
        let root = tempfile::tempdir().unwrap();
        let ended = [Sessions {
            server: SERVER.into(),
            pinned: None,
            sessions: vec![Kept {
                session: session(1),
                expires_at: now() - 1,
            }],
        }];
        write(&root.path().join(ENDED_FILE), &ended).unwrap();
        assert!(read_ended(root.path()).is_empty());
    }
}
