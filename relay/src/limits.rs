//! In-memory rate limits (docs/ALLY-APP-PLAN.md §4.5) and the client
//! address rule.
//!
//! The token buckets are the server's (`server/src/ratelimit.rs`): each
//! table holds at most [`HARD_CAP`] keys, idle buckets are pruned at most
//! once per [`PRUNE_INTERVAL_MS`], and a full table of busy buckets refuses
//! new keys rather than resetting anyone's limit.
//!
//! There are two tables, so a flood from many addresses can't evict the
//! buckets of real handles and instances, and the reverse:
//!
//! - **clients**: per network address, for work done before anything is
//!   authenticated (`POST /v1/handles`, and reading and checking a send).
//! - **senders**: per handle and per instance key, spent only after a
//!   send's signature has been checked, so an unsigned flood can't lock a
//!   real instance out.
//!
//! In memory means per process: run one relay process, or accept that each
//! process keeps its own counts.

use axum::http::HeaderMap;
use std::collections::HashMap;
use std::net::{IpAddr, Ipv6Addr, SocketAddr};
use std::sync::Mutex;

/// Above this many tracked keys, idle (full) buckets are pruned.
const PRUNE_THRESHOLD: usize = 10_000;
/// At most one prune per table this often.
const PRUNE_INTERVAL_MS: i64 = 10_000;
/// Hard cap on tracked keys per table; a new key beyond it is refused.
pub const HARD_CAP: usize = 100_000;
/// What a refused new key is told to wait while the table is full.
const FULL_RETRY_SECS: u64 = 60;

/// A bucket policy: `capacity` requests, refilled evenly over `period_ms`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Limit {
    pub capacity: u32,
    pub period_ms: i64,
}

impl Limit {
    pub fn per_minute(n: u32) -> Self {
        Limit {
            capacity: n,
            period_ms: 60_000,
        }
    }

    pub fn per_hour(n: u32) -> Self {
        Limit {
            capacity: n,
            period_ms: 3_600_000,
        }
    }

    fn refill_per_ms(self) -> f64 {
        f64::from(self.capacity) / self.period_ms.max(1) as f64
    }
}

#[derive(Debug, Clone, Copy)]
struct Bucket {
    tokens: f64,
    updated_ms: i64,
}

#[derive(Debug, Default)]
struct Table {
    buckets: HashMap<String, Bucket>,
    last_prune_ms: Option<i64>,
}

impl Table {
    fn check(&mut self, key: &str, limit: Limit, now_ms: i64) -> Result<(), u64> {
        let rate = limit.refill_per_ms();
        let cap = f64::from(limit.capacity);
        if !self.buckets.contains_key(key) && self.buckets.len() >= PRUNE_THRESHOLD {
            let due = self
                .last_prune_ms
                .is_none_or(|t| now_ms.saturating_sub(t) >= PRUNE_INTERVAL_MS);
            if due {
                self.last_prune_ms = Some(now_ms);
                self.buckets
                    .retain(|_, b| b.tokens + (now_ms - b.updated_ms).max(0) as f64 * rate < cap);
            }
            if self.buckets.len() >= HARD_CAP {
                return Err(FULL_RETRY_SECS);
            }
        }
        let b = self.buckets.entry(key.to_owned()).or_insert(Bucket {
            tokens: cap,
            updated_ms: now_ms,
        });
        let elapsed = (now_ms - b.updated_ms).max(0) as f64;
        b.tokens = (b.tokens + elapsed * rate).min(cap);
        b.updated_ms = now_ms.max(b.updated_ms);
        if b.tokens >= 1.0 {
            b.tokens -= 1.0;
            Ok(())
        } else if rate <= 0.0 {
            Err(FULL_RETRY_SECS)
        } else {
            let wait_ms = ((1.0 - b.tokens) / rate).ceil();
            Err(((wait_ms / 1000.0).ceil() as u64).max(1))
        }
    }
}

/// The relay's buckets.
#[derive(Debug, Default)]
pub struct RateLimiter {
    clients: Mutex<Table>,
    senders: Mutex<Table>,
}

fn with_table(m: &Mutex<Table>, f: impl FnOnce(&mut Table) -> Result<(), u64>) -> Result<(), u64> {
    // A poisoned lock means a panic elsewhere while holding it. Fail
    // closed: the relay is not worth keeping open without its limits.
    match m.lock() {
        Ok(mut t) => f(&mut t),
        Err(_) => Err(FULL_RETRY_SECS),
    }
}

impl RateLimiter {
    pub fn new() -> Self {
        Self::default()
    }

    /// Take one token from a network address's bucket. On refusal, the
    /// seconds until one is available.
    pub fn check_client(&self, key: &str, limit: Limit, now_ms: i64) -> Result<(), u64> {
        with_table(&self.clients, |t| t.check(key, limit, now_ms))
    }

    /// Take one token from a handle's or an instance's bucket.
    pub fn check_sender(&self, key: &str, limit: Limit, now_ms: i64) -> Result<(), u64> {
        with_table(&self.senders, |t| t.check(key, limit, now_ms))
    }

    #[doc(hidden)]
    pub fn sender_keys(&self) -> usize {
        self.senders.lock().map(|t| t.buckets.len()).unwrap_or(0)
    }
}

/// The rate-limit identity of a client address: an IPv4 address, or the /64
/// an IPv6 address is in (IPv4-mapped IPv6 counts as IPv4).
pub fn client_key(ip: IpAddr) -> String {
    match ip {
        IpAddr::V4(v4) => v4.to_string(),
        IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
            Some(v4) => v4.to_string(),
            None => {
                let net = u128::from(v6) & !((1u128 << 64) - 1);
                format!("{}/64", Ipv6Addr::from(net))
            }
        },
    }
}

/// Loopback, private, link-local, CGNAT or unspecified: an address a proxy
/// in front of the relay can have. The server's rule
/// (`server/src/conn_limit.rs`).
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

/// The client address used for rate limiting. The server's rule
/// (`server/src/ratelimit.rs`):
///
/// - Without `behind_proxy`, the TCP peer, whatever the headers say.
/// - With it, the **rightmost** `X-Forwarded-For` entry, which is the
///   address the proxy saw (entries further left are the client's own),
///   but only from a peer that can be the proxy ([`is_local`]). A request
///   straight from a public address is keyed by that address.
/// - A rightmost entry that doesn't parse never falls back to one further
///   left: the proxy's own address is used instead.
pub fn client_ip(
    headers: &HeaderMap,
    peer: Option<SocketAddr>,
    behind_proxy: bool,
) -> Option<IpAddr> {
    let peer = peer.map(|p| p.ip());
    if !behind_proxy {
        return peer;
    }
    let Some(proxy) = peer.filter(|p| is_local(*p)) else {
        return peer;
    };
    let forwarded = headers
        .get_all("x-forwarded-for")
        .iter()
        .next_back()
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.rsplit(',').next())
        .and_then(|s| s.trim().parse::<IpAddr>().ok());
    forwarded.or(Some(proxy))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bucket_allows_burst_then_refills() {
        let rl = RateLimiter::new();
        let lim = Limit::per_minute(3);
        for _ in 0..3 {
            rl.check_client("k", lim, 0).unwrap();
        }
        assert_eq!(rl.check_client("k", lim, 0), Err(20));
        rl.check_client("other", lim, 0).unwrap();
        assert!(rl.check_client("k", lim, 19_000).is_err());
        rl.check_client("k", lim, 20_000).unwrap();
        for _ in 0..3 {
            rl.check_client("k", lim, 10_000_000).unwrap();
        }
        assert!(rl.check_client("k", lim, 10_000_000).is_err());
    }

    #[test]
    fn tables_are_separate() {
        let rl = RateLimiter::new();
        let lim = Limit::per_minute(1);
        rl.check_client("k", lim, 0).unwrap();
        rl.check_sender("k", lim, 0).unwrap();
        assert!(rl.check_client("k", lim, 0).is_err());
        assert!(rl.check_sender("k", lim, 0).is_err());
    }

    #[test]
    fn clock_going_backwards_does_not_mint_tokens() {
        let rl = RateLimiter::new();
        let lim = Limit::per_minute(1);
        rl.check_sender("k", lim, 100_000).unwrap();
        assert!(rl.check_sender("k", lim, 0).is_err());
        assert!(rl.check_sender("k", lim, 100_000).is_err());
    }

    #[test]
    fn a_zero_limit_refuses() {
        let rl = RateLimiter::new();
        assert!(rl.check_client("k", Limit::per_minute(0), 0).is_err());
    }

    #[test]
    fn idle_buckets_are_forgotten() {
        let rl = RateLimiter::new();
        let lim = Limit::per_minute(6);
        for i in 0..PRUNE_THRESHOLD {
            rl.check_sender(&format!("h{i}"), lim, 0).unwrap();
        }
        assert_eq!(rl.sender_keys(), PRUNE_THRESHOLD);
        rl.check_sender("new", lim, 60_000).unwrap();
        assert_eq!(rl.sender_keys(), 1);
    }

    #[test]
    fn a_full_table_refuses_new_keys_without_resetting_anyone() {
        let rl = RateLimiter::new();
        let lim = Limit::per_hour(5);
        for i in 0..HARD_CAP {
            rl.check_sender(&format!("h{i}"), lim, 1).unwrap();
        }
        assert_eq!(rl.check_sender("new", lim, 2), Err(FULL_RETRY_SECS));
        for _ in 0..4 {
            rl.check_sender("h0", lim, 2).unwrap();
        }
        assert!(rl.check_sender("h0", lim, 2).is_err());
        // The other table is untouched.
        rl.check_client("new", lim, 2).unwrap();
    }

    #[test]
    fn ipv6_clients_share_a_bucket_per_64() {
        let a: IpAddr = "2001:db8:1:2::1".parse().unwrap();
        let b: IpAddr = "2001:db8:1:2:ffff:ffff:ffff:ffff".parse().unwrap();
        let c: IpAddr = "2001:db8:1:3::1".parse().unwrap();
        assert_eq!(client_key(a), client_key(b));
        assert_ne!(client_key(a), client_key(c));
        assert_eq!(client_key("::ffff:10.1.2.3".parse().unwrap()), "10.1.2.3");
    }

    #[test]
    fn forwarded_for_only_trusted_behind_proxy_from_a_local_peer() {
        let mut h = HeaderMap::new();
        h.insert("x-forwarded-for", "6.6.6.6, 198.51.100.1".parse().unwrap());
        let local = Some(SocketAddr::from(([127, 0, 0, 1], 5000)));
        let public = Some(SocketAddr::from(([203, 0, 113, 9], 5000)));
        assert_eq!(
            client_ip(&h, local, false),
            Some(IpAddr::from([127, 0, 0, 1]))
        );
        assert_eq!(
            client_ip(&h, local, true),
            Some(IpAddr::from([198, 51, 100, 1]))
        );
        assert_eq!(
            client_ip(&h, public, true),
            Some(IpAddr::from([203, 0, 113, 9]))
        );
        for proxy in [
            [172, 17, 0, 1],
            [10, 0, 0, 2],
            [192, 168, 1, 5],
            [100, 64, 0, 1],
        ] {
            let peer = Some(SocketAddr::from((proxy, 5000)));
            assert_eq!(
                client_ip(&h, peer, true),
                Some(IpAddr::from([198, 51, 100, 1]))
            );
        }
        let mut garbage = HeaderMap::new();
        garbage.insert("x-forwarded-for", "6.6.6.6, nope".parse().unwrap());
        assert_eq!(
            client_ip(&garbage, local, true),
            Some(IpAddr::from([127, 0, 0, 1]))
        );
        assert_eq!(client_ip(&h, None, true), None);
    }
}
