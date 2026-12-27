//! The way in for requests with large bodies.
//!
//! The extractors read a body whole before the handler can check who sent it,
//! so on these routes the session is checked first: otherwise anyone who can
//! reach the port could fill the memory, or hold the only rotation slot.
//!
//! A body then arrives on disk and only waits for a slot once it is whole, so
//! that accounts sending slowly do not hold up everyone else.

use std::collections::HashMap;
use std::future::poll_fn;
use std::io;
use std::pin::Pin;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, PoisonError, Weak};
use std::time::{Duration, Instant};

use axum::body::{Body, Bytes, HttpBody};
use axum::extract::{Request, State};
use axum::http::StatusCode;
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use axum::Json;
use tokio::fs::File;
use tokio::io::{AsyncReadExt, AsyncSeekExt, AsyncWrite, AsyncWriteExt};
use tokio::sync::Semaphore;
use tokio::time::timeout;

use sealbook_protocol::ErrorBody;

use crate::session::{require_recent_session, require_session};
use crate::{err, Shared};

/// A body may take this long, plus the time it needs at `MIN_BYTES_PER_SEC`, so
/// that one which stops arriving gives its slot back.
pub(crate) const BODY_GRACE: Duration = Duration::from_secs(30);
const MIN_BYTES_PER_SEC: u64 = 32 * 1024;

/// How long a refused body is read and thrown away. Closing the connection on a
/// client that is still sending can lose the answer that says why.
const REFUSED_BODY_TIME: Duration = Duration::from_secs(5);

/// How long `bytes` take at the slowest accepted speed.
pub(crate) fn transfer_time(bytes: usize) -> Duration {
    Duration::from_secs(bytes as u64 / MIN_BYTES_PER_SEC)
}

/// What one group of routes lets in.
pub(crate) struct Policy {
    pub(crate) needs_recent_session: bool,
    pub(crate) max_body: usize,
    /// Whether a body may wait on disk in space other requests must leave free.
    /// One that may not wait there holds a slot for as long as it takes to arrive.
    pub(crate) uses_disk_floor: bool,
    /// Waiting behind others for a slot does not count towards it.
    pub(crate) time_limit: Duration,
    /// Bodies held at once by the whole server, which bounds its memory.
    pub(crate) slots: usize,
    /// Bodies one account may hold or have queued for a slot.
    pub(crate) slots_per_account: usize,
}

pub(crate) struct Gate {
    state: Shared,
    policy: Policy,
    slots: Semaphore,
    accounts: AccountSlots,
}

/// Slots handed out per account. Entries nobody holds are forgotten.
pub(crate) struct AccountSlots {
    each: usize,
    accounts: Mutex<HashMap<String, Weak<Semaphore>>>,
}

impl AccountSlots {
    pub(crate) fn new(each: usize) -> Self {
        Self {
            each,
            accounts: Mutex::default(),
        }
    }

    pub(crate) fn get(&self, account_id: &str) -> Arc<Semaphore> {
        let mut accounts = self.accounts.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(slots) = accounts.get(account_id).and_then(Weak::upgrade) {
            return slots;
        }
        accounts.retain(|_, slots| slots.strong_count() > 0);
        let slots = Arc::new(Semaphore::new(self.each));
        accounts.insert(account_id.to_string(), Arc::downgrade(&slots));
        slots
    }
}

impl Gate {
    pub(crate) fn new(state: Shared, policy: Policy) -> Arc<Self> {
        Arc::new(Self {
            state,
            slots: Semaphore::new(policy.slots),
            accounts: AccountSlots::new(policy.slots_per_account),
            policy,
        })
    }

    /// Room on disk for a body, or `None` if the volume is too full. Counted
    /// against the bodies already arriving, which may not have been written yet.
    fn reserve_disk(&self, body: &Body) -> Option<DiskReservation<'_>> {
        let max = self.policy.max_body as u64;
        let bytes = body.size_hint().upper().unwrap_or(max).min(max);
        let before = self.state.disk_reserved.fetch_add(bytes, Ordering::Relaxed);
        let reservation = DiskReservation {
            total: &self.state.disk_reserved,
            bytes,
        };
        let blobs = &self.state.blobs;
        let has_room = if self.policy.uses_disk_floor {
            blobs.has_room_for_rotation(before + bytes)
        } else {
            blobs.has_room(before + bytes)
        };
        match has_room {
            Ok(true) => Some(reservation),
            Ok(false) => None,
            Err(error) => {
                tracing::warn!(%error, "checking the free space for a request failed");
                None
            }
        }
    }
}

struct DiskReservation<'a> {
    total: &'a AtomicU64,
    bytes: u64,
}

impl Drop for DiskReservation<'_> {
    fn drop(&mut self) {
        self.total.fetch_sub(self.bytes, Ordering::Relaxed);
    }
}

pub(crate) async fn admit(
    State(gate): State<Arc<Gate>>,
    request: Request,
    next: Next,
) -> Result<Response, (StatusCode, Json<ErrorBody>)> {
    let policy = &gate.policy;
    let (mut parts, body) = request.into_parts();
    let session = if policy.needs_recent_session {
        require_recent_session(&gate.state, &parts.headers).await
    } else {
        require_session(&gate.state, &parts.headers).await
    };
    let session = match session {
        Ok(session) => session,
        Err(refusal) => {
            let _ = timeout(REFUSED_BODY_TIME, discard(body, policy.max_body)).await;
            return Err(refusal);
        }
    };

    // The account's own slot first, so that it waits behind itself and holds no
    // more than its share of the places everyone queues for.
    let account_slots = gate.accounts.get(&session.account_id);
    parts.extensions.insert(session);
    let closed = |_| err(StatusCode::INTERNAL_SERVER_ERROR, "slots");
    let _account_slot = account_slots.acquire().await.map_err(closed)?;

    // On a volume too full for this the body waits for its slot instead: a
    // slower queue is better than a device that cannot be revoked.
    let disk = gate.reserve_disk(&body);
    let arriving = if disk.is_some() {
        let file = gate.state.blobs.unnamed_file().map_err(disk_error)?;
        let mut file = File::from_std(file);
        timeout(
            policy.time_limit,
            receive(body, policy.max_body, BODY_GRACE, &mut file),
        )
        .await
        .unwrap_or_else(|_| Err(too_slow()))?;
        Arriving::OnDisk(file)
    } else {
        Arriving::FromClient(body)
    };
    let _slot = gate.slots.acquire().await.map_err(closed)?;

    timeout(policy.time_limit, async {
        let body = match arriving {
            Arriving::OnDisk(file) => load(file).await.map_err(disk_error)?,
            Arriving::FromClient(body) => read(body, policy.max_body, BODY_GRACE).await?,
        };
        drop(disk);
        let request = Request::from_parts(parts, Body::from(body));
        Ok(next.run(request).await.into_response())
    })
    .await
    .unwrap_or_else(|_| Err(too_slow()))
}

enum Arriving {
    OnDisk(File),
    FromClient(Body),
}

async fn load(mut file: File) -> io::Result<Bytes> {
    file.rewind().await?;
    let mut body = Vec::with_capacity(file.metadata().await?.len() as usize);
    file.read_to_end(&mut body).await?;
    Ok(body.into())
}

fn disk_error(error: io::Error) -> (StatusCode, Json<ErrorBody>) {
    tracing::error!(%error, "keeping a request body on disk failed");
    err(StatusCode::INTERNAL_SERVER_ERROR, "storage")
}

fn too_slow() -> (StatusCode, Json<ErrorBody>) {
    err(StatusCode::REQUEST_TIMEOUT, "the request took too long")
}

fn too_large() -> (StatusCode, Json<ErrorBody>) {
    err(StatusCode::PAYLOAD_TOO_LARGE, "the request is too large")
}

/// The next piece of a body, or `None` at its end.
async fn next_piece(body: &mut Body) -> Result<Option<Bytes>, (StatusCode, Json<ErrorBody>)> {
    loop {
        match poll_fn(|cx| Pin::new(&mut *body).poll_frame(cx)).await {
            None => return Ok(None),
            Some(Ok(frame)) => {
                if let Ok(piece) = frame.into_data() {
                    return Ok(Some(piece));
                }
            }
            Some(Err(_)) => return Err(err(StatusCode::BAD_REQUEST, "the request was cut off")),
        }
    }
}

async fn read(
    body: Body,
    max: usize,
    grace: Duration,
) -> Result<Bytes, (StatusCode, Json<ErrorBody>)> {
    let declared = body.size_hint().lower().min(max as u64);
    let mut received = Vec::with_capacity(declared as usize);
    receive(body, max, grace, &mut received).await?;
    Ok(received.into())
}

async fn receive(
    mut body: Body,
    max: usize,
    grace: Duration,
    into: &mut (impl AsyncWrite + Unpin),
) -> Result<(), (StatusCode, Json<ErrorBody>)> {
    if body.size_hint().lower() > max as u64 {
        return Err(too_large());
    }
    let started = Instant::now();
    let mut received = 0;
    loop {
        let allowed = grace + transfer_time(received);
        let left = allowed.saturating_sub(started.elapsed());
        let piece = timeout(left, next_piece(&mut body))
            .await
            .map_err(|_| too_slow())??;
        let Some(piece) = piece else {
            return into.flush().await.map_err(disk_error);
        };
        received += piece.len();
        if received > max {
            return Err(too_large());
        }
        into.write_all(&piece).await.map_err(disk_error)?;
    }
}

async fn discard(mut body: Body, max: usize) {
    let mut left = max;
    while let Ok(Some(piece)) = next_piece(&mut body).await {
        match left.checked_sub(piece.len()) {
            Some(rest) => left = rest,
            None => return,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A body that sends `pieces` and then neither ends nor sends more.
    struct Stalls(Vec<&'static [u8]>);

    impl HttpBody for Stalls {
        type Data = Bytes;
        type Error = std::convert::Infallible;

        fn poll_frame(
            mut self: Pin<&mut Self>,
            _: &mut std::task::Context<'_>,
        ) -> std::task::Poll<Option<Result<http_body::Frame<Bytes>, Self::Error>>> {
            match self.0.pop() {
                Some(piece) => std::task::Poll::Ready(Some(Ok(http_body::Frame::data(
                    Bytes::from_static(piece),
                )))),
                None => std::task::Poll::Pending,
            }
        }
    }

    #[tokio::test]
    async fn a_body_that_stops_arriving_is_given_up_on() {
        let refused = read(
            Body::new(Stalls(vec![b"{", b"{"])),
            1024,
            Duration::from_millis(50),
        );
        let refused = timeout(Duration::from_secs(5), refused).await.unwrap();
        assert_eq!(refused.unwrap_err().0, StatusCode::REQUEST_TIMEOUT);
    }

    #[tokio::test]
    async fn a_body_over_the_limit_is_refused_with_or_without_a_declared_length() {
        let declared = read(Body::from(vec![0u8; 11]), 10, BODY_GRACE).await;
        assert_eq!(declared.unwrap_err().0, StatusCode::PAYLOAD_TOO_LARGE);
        let undeclared = read(Body::new(Stalls(vec![b"123456", b"12345"])), 10, BODY_GRACE).await;
        assert_eq!(undeclared.unwrap_err().0, StatusCode::PAYLOAD_TOO_LARGE);
        let fits = read(Body::from(vec![7u8; 10]), 10, BODY_GRACE).await;
        assert_eq!(fits.unwrap(), vec![7u8; 10]);
    }
}
