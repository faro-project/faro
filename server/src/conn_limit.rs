//! Connection admission and stall limits for the listener (#240).
//!
//! * [`Gate`] caps how many connections are admitted at once, in total and
//!   per client address, and **never waits**: a connection over a cap is
//!   closed at once, so a few idle or slow clients can't make everyone
//!   else's connections queue behind them. Addresses are keyed like the
//!   rate limiter's (an IPv4 address, or an IPv6 /64,
//!   [`crate::ratelimit::client_key`]). Loopback and private peers are not
//!   capped per address when [`Gate::new`] is told so: they are a reverse
//!   proxy, a tunnel, or Docker's gateway (which every IPv6 client of a
//!   published port appears to come from), and one cap would then be
//!   everyone's.
//! * [`WriteStallGuard`] fails a connection whose writes have made no
//!   progress for a while (a client that stopped reading its responses),
//!   which nothing in hyper times out.

use crate::ratelimit::client_key;
use std::collections::HashMap;
use std::future::Future;
use std::io;
use std::net::IpAddr;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::sync::{OwnedSemaphorePermit, Semaphore};

/// Connections in progress per address key.
type Counts = Arc<Mutex<HashMap<String, usize>>>;

/// Admits connections up to a total and a per-address cap.
#[derive(Debug)]
pub struct Gate {
    total: Arc<Semaphore>,
    per_address: Option<usize>,
    exempt_local: bool,
    counts: Counts,
}

/// A connection's permit, shared with its requests: a WebSocket keeps a
/// clone so the connection's places stay taken until it closes.
#[derive(Clone, Debug)]
pub struct Held(pub Arc<Permit>);

/// One admitted connection; dropping it frees its places.
#[derive(Debug)]
pub struct Permit {
    _total: OwnedSemaphorePermit,
    address: Option<(Counts, String)>,
}

impl Drop for Permit {
    fn drop(&mut self) {
        if let Some((counts, key)) = self.address.take() {
            let mut c = match counts.lock() {
                Ok(c) => c,
                Err(p) => p.into_inner(),
            };
            if let Some(n) = c.get_mut(&key) {
                *n = n.saturating_sub(1);
                if *n == 0 {
                    c.remove(&key);
                }
            }
        }
    }
}

/// Whether a peer is a loopback, private, link-local or shared-address
/// (CGNAT, Tailscale) address: never a client on the open internet.
pub fn is_local(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            let [a, b, ..] = v4.octets();
            v4.is_loopback()
                || v4.is_private()
                || v4.is_link_local()
                || v4.is_unspecified()
                || (a == 100 && (64..128).contains(&b))
        }
        IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
            Some(v4) => is_local(IpAddr::V4(v4)),
            None => {
                let first = v6.segments()[0];
                v6.is_loopback()
                    || v6.is_unspecified()
                    || (first & 0xfe00) == 0xfc00
                    || (first & 0xffc0) == 0xfe80
            }
        },
    }
}

impl Gate {
    /// At most `total` connections at once, and `per_address` from one
    /// address (`None`: no per-address cap). With `exempt_local`, loopback
    /// and private peers ([`is_local`]) have no per-address cap.
    pub fn new(total: usize, per_address: Option<usize>, exempt_local: bool) -> Gate {
        Gate {
            total: Arc::new(Semaphore::new(total)),
            per_address,
            exempt_local,
            counts: Arc::default(),
        }
    }

    /// Admit a connection from `ip`, or `None` if a cap is reached.
    pub fn try_admit(&self, ip: IpAddr) -> Option<Permit> {
        let total = self.total.clone().try_acquire_owned().ok()?;
        let Some(cap) = self
            .per_address
            .filter(|_| !(self.exempt_local && is_local(ip)))
        else {
            return Some(Permit {
                _total: total,
                address: None,
            });
        };
        let key = client_key(ip);
        let mut counts = match self.counts.lock() {
            Ok(c) => c,
            Err(p) => p.into_inner(),
        };
        let n = counts.entry(key.clone()).or_insert(0);
        if *n >= cap {
            return None;
        }
        *n += 1;
        drop(counts);
        Some(Permit {
            _total: total,
            address: Some((self.counts.clone(), key)),
        })
    }
}

/// Wraps a connection's IO so that a write (or flush) that makes no
/// progress for `limit` fails with `TimedOut`, closing the connection.
pub struct WriteStallGuard<IO> {
    io: IO,
    limit: Duration,
    stalled: Option<Pin<Box<tokio::time::Sleep>>>,
}

impl<IO> WriteStallGuard<IO> {
    pub fn new(io: IO, limit: Duration) -> Self {
        WriteStallGuard {
            io,
            limit,
            stalled: None,
        }
    }

    /// After a write or flush attempt: clear the stall clock on progress,
    /// or start or check it while blocked.
    fn judge<T>(&mut self, cx: &mut Context<'_>, r: Poll<io::Result<T>>) -> Poll<io::Result<T>> {
        if r.is_ready() {
            self.stalled = None;
            return r;
        }
        let limit = self.limit;
        let sleep = self
            .stalled
            .get_or_insert_with(|| Box::pin(tokio::time::sleep(limit)));
        if sleep.as_mut().poll(cx).is_ready() {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "the client stopped reading",
            )));
        }
        Poll::Pending
    }
}

impl<IO: AsyncRead + Unpin> AsyncRead for WriteStallGuard<IO> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().io).poll_read(cx, buf)
    }
}

impl<IO: AsyncWrite + Unpin> AsyncWrite for WriteStallGuard<IO> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        let r = Pin::new(&mut this.io).poll_write(cx, buf);
        this.judge(cx, r)
    }

    fn poll_write_vectored(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        let r = Pin::new(&mut this.io).poll_write_vectored(cx, bufs);
        this.judge(cx, r)
    }

    fn is_write_vectored(&self) -> bool {
        self.io.is_write_vectored()
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        let r = Pin::new(&mut this.io).poll_flush(cx);
        this.judge(cx, r)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().io).poll_shutdown(cx)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    #[test]
    fn local_peers_are_recognised() {
        for local in [
            "127.0.0.1",
            "10.1.2.3",
            "172.17.0.1",
            "192.168.1.9",
            "169.254.0.1",
            "100.100.1.1",
            "::1",
            "fd00::1",
            "fe80::1",
            "::ffff:172.17.0.1",
        ] {
            assert!(is_local(ip(local)), "{local}");
        }
        for public in ["8.8.8.8", "100.128.0.1", "172.32.0.1", "2001:db8::1"] {
            assert!(!is_local(ip(public)), "{public}");
        }
    }

    #[test]
    fn one_address_cannot_take_every_place() {
        let g = Gate::new(10, Some(2), true);
        let a = [
            g.try_admit(ip("203.0.113.5")),
            g.try_admit(ip("203.0.113.5")),
        ];
        assert!(a.iter().all(Option::is_some));
        assert!(g.try_admit(ip("203.0.113.5")).is_none(), "per-address cap");
        // The same IPv6 /64 is one address.
        let b = [
            g.try_admit(ip("2001:db8:1:2::1")),
            g.try_admit(ip("2001:db8:1:2::2")),
        ];
        assert!(b.iter().all(Option::is_some));
        assert!(g.try_admit(ip("2001:db8:1:2:ffff::9")).is_none());
        // Another address still gets in, and a freed place can be reused.
        assert!(g.try_admit(ip("198.51.100.7")).is_some());
        drop(a);
        assert!(g.try_admit(ip("203.0.113.5")).is_some());
    }

    #[test]
    fn the_total_cap_refuses_at_once_and_local_peers_share_only_it() {
        let g = Gate::new(3, Some(1), true);
        let held: Vec<_> = (0..3).map(|_| g.try_admit(ip("172.17.0.1"))).collect();
        assert!(held.iter().all(Option::is_some), "no per-address cap");
        assert!(g.try_admit(ip("198.51.100.7")).is_none(), "total cap");
        drop(held);
        assert!(g.try_admit(ip("198.51.100.7")).is_some());
        let strict = Gate::new(3, Some(1), false);
        let _one = strict.try_admit(ip("127.0.0.1")).unwrap();
        assert!(strict.try_admit(ip("127.0.0.1")).is_none());
    }

    #[tokio::test(start_paused = true)]
    async fn a_client_that_stops_reading_is_cut_off() {
        use tokio::io::AsyncWriteExt;
        // A pipe whose reader never reads: writes block once it is full.
        let (client, server) = tokio::io::duplex(64);
        let mut guarded = WriteStallGuard::new(server, Duration::from_secs(60));
        let big = vec![0u8; 4096];
        let r = guarded.write_all(&big).await;
        assert_eq!(r.unwrap_err().kind(), io::ErrorKind::TimedOut);
        drop(client);
    }
}
