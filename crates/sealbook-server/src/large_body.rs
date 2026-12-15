//! The way in for requests with large bodies.
//!
//! The extractors read a body whole before the handler can check who sent it,
//! so on these routes the session is checked first: otherwise anyone who can
//! reach the port could fill the memory, or hold the only rotation slot.

use std::collections::HashMap;
use std::future::poll_fn;
use std::pin::Pin;
use std::sync::{Arc, Mutex, PoisonError, Weak};
use std::time::{Duration, Instant};

use axum::body::{Body, Bytes, HttpBody};
use axum::extract::{Request, State};
use axum::http::StatusCode;
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use axum::Json;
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
    /// Counted from when the request gets its slot, so waiting behind others
    /// does not use it up.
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
}

pub(crate) async fn admit(
    State(gate): State<Arc<Gate>>,
    request: Request,
    next: Next,
) -> Result<Response, (StatusCode, Json<ErrorBody>)> {
    let policy = &gate.policy;
    let (parts, body) = request.into_parts();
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
    let closed = |_| err(StatusCode::INTERNAL_SERVER_ERROR, "slots");
    let _account_slot = account_slots.acquire().await.map_err(closed)?;
    let _slot = gate.slots.acquire().await.map_err(closed)?;

    timeout(policy.time_limit, async {
        let body = read(body, policy.max_body, BODY_GRACE).await?;
        let request = Request::from_parts(parts, Body::from(body));
        Ok(next.run(request).await.into_response())
    })
    .await
    .unwrap_or_else(|_| Err(too_slow()))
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
    mut body: Body,
    max: usize,
    grace: Duration,
) -> Result<Bytes, (StatusCode, Json<ErrorBody>)> {
    let declared = body.size_hint().lower();
    if declared > max as u64 {
        return Err(too_large());
    }
    let started = Instant::now();
    let mut received = Vec::with_capacity(declared as usize);
    loop {
        let allowed = grace + transfer_time(received.len());
        let left = allowed.saturating_sub(started.elapsed());
        let piece = timeout(left, next_piece(&mut body))
            .await
            .map_err(|_| too_slow())??;
        let Some(piece) = piece else {
            return Ok(received.into());
        };
        if received.len() + piece.len() > max {
            return Err(too_large());
        }
        received.extend_from_slice(&piece);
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
