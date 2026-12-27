//! The way out for large replies: attachment chunks and vault reads.
//!
//! A reply stays in memory until the caller reads it, and a time limit on the
//! handler ends when the reply starts. So each one holds a slot until it has
//! been handed to the connection, and is dropped if that takes too long.

use std::pin::Pin;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::task::{Context, Poll};
use std::time::Duration;

use axum::body::{Body, Bytes, HttpBody};
use axum::http::{header, StatusCode};
use axum::response::Response;
use axum::Json;
use http_body::{Frame, SizeHint};
use sealbook_protocol::ErrorBody;
use serde::Serialize;
use tokio::sync::{OwnedSemaphorePermit, Semaphore};
use tokio::task::AbortHandle;

use crate::err;
use crate::large_body::{transfer_time, AccountSlots, BODY_GRACE};

/// Replies the whole server holds in one pool, which bounds their memory.
const SLOTS: usize = 16;
const SLOTS_PER_ACCOUNT: usize = 4;

/// The most of a reply the connection takes at once. It is copied, so that
/// what a connection still buffers does not keep the whole reply alive.
const PIECE: usize = 64 * 1024;

pub(crate) struct Downloads {
    slots: Arc<Semaphore>,
    accounts: AccountSlots,
}

impl Downloads {
    pub(crate) fn new() -> Self {
        Self {
            slots: Arc::new(Semaphore::new(SLOTS)),
            accounts: AccountSlots::new(SLOTS_PER_ACCOUNT),
        }
    }

    /// Waits for room to hold one more reply. Taken before the reply is read
    /// from storage.
    pub(crate) async fn slot(&self, account_id: &str) -> Option<Slot> {
        // The account's own first, so that it waits behind itself.
        let account = self.accounts.get(account_id).acquire_owned().await.ok()?;
        let server = self.slots.clone().acquire_owned().await.ok()?;
        Some(Slot {
            _account: account,
            _server: server,
        })
    }
}

pub(crate) struct Slot {
    _account: OwnedSemaphorePermit,
    _server: OwnedSemaphorePermit,
}

/// A reply body holding `chunk` and `slot`, for no longer than a caller reading
/// at the slowest accepted speed would need.
pub(crate) fn body(chunk: Vec<u8>, slot: Slot) -> Body {
    let time_limit = BODY_GRACE + transfer_time(chunk.len());
    Body::new(Chunk::new(chunk.into(), slot, time_limit))
}

/// A JSON reply held the same way.
pub(crate) fn json<T: Serialize>(
    value: T,
    slot: Slot,
) -> Result<Response, (StatusCode, Json<ErrorBody>)> {
    let encoded = serde_json::to_vec(&value)
        .map_err(|_| err(StatusCode::INTERNAL_SERVER_ERROR, "response"))?;
    Response::builder()
        .header(header::CONTENT_TYPE, "application/json")
        .body(body(encoded, slot))
        .map_err(|_| err(StatusCode::INTERNAL_SERVER_ERROR, "response"))
}

struct Held {
    rest: Bytes,
    _slot: Slot,
}

struct Chunk {
    /// Emptied by the last piece or by the time limit, whichever comes first.
    held: Arc<Mutex<Option<Held>>>,
    unsent: usize,
    expiry: AbortHandle,
}

fn lock(held: &Mutex<Option<Held>>) -> MutexGuard<'_, Option<Held>> {
    held.lock().unwrap_or_else(PoisonError::into_inner)
}

impl Chunk {
    fn new(rest: Bytes, slot: Slot, time_limit: Duration) -> Self {
        let unsent = rest.len();
        let held = Arc::new(Mutex::new(Some(Held { rest, _slot: slot })));
        // A connection that has stopped reading stops asking for pieces, so the
        // limit cannot be left to `poll_frame`.
        let expiring = held.clone();
        let expiry = tokio::spawn(async move {
            tokio::time::sleep(time_limit).await;
            lock(&expiring).take();
        })
        .abort_handle();
        Self {
            held,
            unsent,
            expiry,
        }
    }
}

impl HttpBody for Chunk {
    type Data = Bytes;
    type Error = std::io::Error;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        _: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, Self::Error>>> {
        if self.unsent == 0 {
            return Poll::Ready(None);
        }
        let mut held = lock(&self.held);
        let Some(chunk) = held.as_mut() else {
            return Poll::Ready(Some(Err(std::io::ErrorKind::TimedOut.into())));
        };
        let length = chunk.rest.len().min(PIECE);
        let piece = Bytes::copy_from_slice(&chunk.rest.split_to(length));
        if chunk.rest.is_empty() {
            *held = None;
        }
        drop(held);
        self.unsent -= length;
        Poll::Ready(Some(Ok(Frame::data(piece))))
    }

    fn is_end_stream(&self) -> bool {
        self.unsent == 0
    }

    fn size_hint(&self) -> SizeHint {
        SizeHint::with_exact(self.unsent as u64)
    }
}

impl Drop for Chunk {
    fn drop(&mut self) {
        self.expiry.abort();
        lock(&self.held).take();
    }
}

#[cfg(test)]
mod tests {
    use std::future::poll_fn;

    use tokio::time::timeout;

    use super::*;

    async fn next(chunk: &mut Chunk) -> Option<Result<Bytes, std::io::Error>> {
        let frame = poll_fn(|cx| Pin::new(&mut *chunk).poll_frame(cx)).await?;
        Some(frame.map(|frame| frame.into_data().unwrap()))
    }

    /// Every slot of one account, the first of them held by the chunk returned.
    async fn full(
        downloads: &Downloads,
        length: usize,
        time_limit: Duration,
    ) -> (Chunk, Vec<Slot>) {
        let slot = downloads.slot("a").await.unwrap();
        let chunk = Chunk::new(vec![7u8; length].into(), slot, time_limit);
        let mut others = Vec::new();
        for _ in 1..SLOTS_PER_ACCOUNT {
            others.push(downloads.slot("a").await.unwrap());
        }
        (chunk, others)
    }

    async fn has_room(downloads: &Downloads) -> bool {
        timeout(Duration::from_millis(100), downloads.slot("a"))
            .await
            .is_ok()
    }

    #[tokio::test]
    async fn a_chunk_is_sent_in_pieces_and_then_gives_up_its_slot() {
        let downloads = Downloads::new();
        let (mut chunk, _others) = full(&downloads, PIECE + 1, Duration::from_secs(60)).await;
        assert_eq!(chunk.size_hint().exact(), Some(PIECE as u64 + 1));
        assert_eq!(next(&mut chunk).await.unwrap().unwrap().len(), PIECE);
        assert!(!has_room(&downloads).await);
        assert_eq!(next(&mut chunk).await.unwrap().unwrap().len(), 1);
        assert!(has_room(&downloads).await);
        assert!(chunk.is_end_stream());
        assert!(next(&mut chunk).await.is_none());
    }

    #[tokio::test]
    async fn a_chunk_nobody_reads_is_dropped() {
        let downloads = Downloads::new();
        let (mut chunk, _others) = full(&downloads, PIECE * 2, Duration::from_millis(50)).await;
        tokio::time::sleep(Duration::from_millis(200)).await;
        assert!(has_room(&downloads).await);
        assert!(next(&mut chunk).await.unwrap().is_err());
    }

    #[tokio::test]
    async fn a_reply_that_is_thrown_away_gives_up_its_slot() {
        let downloads = Downloads::new();
        let (chunk, _others) = full(&downloads, 10, Duration::from_secs(60)).await;
        drop(chunk);
        assert!(has_room(&downloads).await);
    }
}
