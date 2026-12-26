//! How many connections the server, and one address, may hold open.
//!
//! Each costs memory and a file descriptor before anyone has signed in, so the
//! limits apply before the TLS handshake. The one per address keeps a single
//! caller from taking every place.

use std::io;
use std::net::IpAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};

use axum_server::accept::Accept;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::TcpStream;
use tokio::sync::{OwnedSemaphorePermit, Semaphore};

use crate::client_ip::{normalize, TrustedProxies};
use crate::large_body::AccountSlots;
use crate::rate_limit::network;

const MAX_CONNECTIONS: usize = 1024;
/// Generous, as a household or an office can share one address.
const MAX_CONNECTIONS_PER_SOURCE: usize = 256;

/// Closes a connection over either limit as soon as it is accepted.
#[derive(Clone)]
pub(crate) struct ConnectionLimit(Arc<Slots>);

struct Slots {
    server: Arc<Semaphore>,
    sources: AccountSlots,
    proxies: TrustedProxies,
}

impl ConnectionLimit {
    pub(crate) fn new(proxies: TrustedProxies) -> Self {
        Self::with_limits(MAX_CONNECTIONS, MAX_CONNECTIONS_PER_SOURCE, proxies)
    }

    pub(crate) fn with_limits(server: usize, per_source: usize, proxies: TrustedProxies) -> Self {
        Self(Arc::new(Slots {
            server: Arc::new(Semaphore::new(server)),
            sources: AccountSlots::new(per_source),
            proxies,
        }))
    }

    /// A place for a connection from `peer`, or `None` if there is none left. A
    /// trusted proxy carries everyone's connections, so only the server's own
    /// limit applies to it.
    fn admit(&self, peer: IpAddr) -> Option<Permits> {
        let peer = normalize(peer);
        let source = if self.0.proxies.trusts(peer) {
            None
        } else {
            let slots = self.0.sources.get(&network(peer).to_string());
            Some(slots.try_acquire_owned().ok()?)
        };
        let server = self.0.server.clone().try_acquire_owned().ok()?;
        Some(Permits {
            _server: server,
            _source: source,
        })
    }
}

impl<S> Accept<TcpStream, S> for ConnectionLimit {
    type Stream = Admitted;
    type Service = S;
    type Future = std::future::Ready<io::Result<(Admitted, S)>>;

    fn accept(&self, stream: TcpStream, service: S) -> Self::Future {
        std::future::ready(stream.peer_addr().and_then(|peer| {
            let permits = self
                .admit(peer.ip())
                .ok_or_else(|| io::Error::other("too many connections"))?;
            Ok((
                Admitted {
                    stream,
                    _permits: permits,
                },
                service,
            ))
        }))
    }
}

struct Permits {
    _server: OwnedSemaphorePermit,
    _source: Option<OwnedSemaphorePermit>,
}

/// A connection that gives its place back when it is dropped.
pub(crate) struct Admitted {
    stream: TcpStream,
    _permits: Permits,
}

impl AsyncRead for Admitted {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_read(cx, buf)
    }
}

impl AsyncWrite for Admitted {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.stream).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_shutdown(cx)
    }

    fn poll_write_vectored(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.stream).poll_write_vectored(cx, bufs)
    }

    fn is_write_vectored(&self) -> bool {
        self.stream.is_write_vectored()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ip(text: &str) -> IpAddr {
        text.parse().unwrap()
    }

    #[test]
    fn one_address_cannot_take_every_place() {
        let limit = ConnectionLimit::with_limits(10, 2, TrustedProxies::default());
        let first = limit.admit(ip("203.0.113.1")).expect("a place");
        let _second = limit.admit(ip("::ffff:203.0.113.1")).expect("a place");
        assert!(limit.admit(ip("203.0.113.1")).is_none());
        assert!(limit.admit(ip("203.0.113.2")).is_some());
        drop(first);
        assert!(limit.admit(ip("203.0.113.1")).is_some());
    }

    #[test]
    fn an_ipv6_network_counts_as_one_address() {
        let limit = ConnectionLimit::with_limits(10, 1, TrustedProxies::default());
        let _held = limit.admit(ip("2001:db8:1::1")).expect("a place");
        assert!(limit.admit(ip("2001:db8:1:ffff::2")).is_none());
        assert!(limit.admit(ip("2001:db8:2::1")).is_some());
    }

    #[test]
    fn a_trusted_proxy_is_held_to_the_servers_limit_only() {
        let proxies = TrustedProxies::parse("10.0.0.2").unwrap();
        let limit = ConnectionLimit::with_limits(3, 1, proxies);
        let held: Vec<_> = (0..3).map(|_| limit.admit(ip("10.0.0.2"))).collect();
        assert!(held.iter().all(Option::is_some));
        assert!(limit.admit(ip("10.0.0.2")).is_none());
        assert!(limit.admit(ip("203.0.113.1")).is_none());
    }
}
