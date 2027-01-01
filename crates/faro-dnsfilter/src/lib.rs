//! # faro-dnsfilter
//!
//! The on-device DNS filter engine: everything Faro does with a DNS query
//! except the I/O. It has two entry points, which make the same decision
//! and count the same way:
//!
//! * [`Engine::handle_packet`] takes a raw IP packet, for a packet tunnel:
//!   the iPhone's (IOS.md §7), which reads packets from
//!   `NEPacketTunnelFlow`, and Android's `VpnService` (BLOCKING.md §10).
//! * [`Engine::handle_dns`] takes a bare DNS message, with no IP or UDP
//!   header, for a resolver on the computer itself (BLOCKING.md §8.1),
//!   which reads them from its UDP and TCP sockets on `127.0.0.1:53` and
//!   `[::1]:53`. A message read over TCP comes without its two-byte
//!   length: the caller strips it ([`framer`] says why).
//!
//! The caller does what the [`Action`] says:
//!
//! ```text
//! packet ─▶ parse (IP, UDP) ─┬▶ DNS question ─▶ Filter::decide ─┬▶ Block: NXDOMAIN, counted
//! message ───────────────────┘        │                          └▶ Allow: the message to send upstream,
//!                                     └▶ anything else: drop               then wrap the answer
//! ```
//!
//! For a packet the `NXDOMAIN` is a packet back to the sender and the
//! answer goes back through [`ReplyTo::wrap`]. For a message the
//! `NXDOMAIN` is a message, and the answer goes back through
//! [`MessageReplyTo::wrap`], unchanged.
//!
//! No I/O, no threads and no clock: the caller passes the time and whether
//! the screen is on. The crate has no unsafe code.
//!
//! A [`FramedSession`] puts the pieces together the way they run: it
//! forwards allowed queries under ids of its own, checks every answer with
//! [`Engine::check_answer`] before it goes back, and says when an answer
//! needs fetching again over TCP. The caller only moves bytes. A
//! [`Framer`](framer::Framer) says how queries arrive and replies leave:
//! [`Session`] for a packet tunnel, [`MessageSession`] for a resolver
//! (see [`framer`]).
//!
//! ## What gets an answer
//!
//! A resolver's message is dropped only when it is malformed (the last
//! case below). In a packet tunnel, only UDP to port 53 is handled.
//! Everything else that enters the tunnel is dropped without an answer
//! ([`Action::Drop`]):
//!
//! * **TCP**, including DNS over TCP to the tunnel's DNS address. Clients
//!   retry over UDP. Faro's own `NXDOMAIN` replies are small and never
//!   truncated, so a blocked name never needs TCP. An upstream answer that
//!   comes back truncated (`TC` set) would make the client retry over TCP,
//!   so the client never sees one: [`Session`] has the tunnel fetch the
//!   whole answer from the same resolver over TCP, checks it like any
//!   other, and sends it back over UDP, in IP fragments if it is larger
//!   than the tunnel's MTU ([`packet::build_udp_fragments`]).
//! * **Traffic to the routed resolver addresses** ([`resolvers`]) other than
//!   UDP 53: DNS over HTTPS, TLS or QUIC. Clients fall back to system DNS.
//! * **Malformed packets** of any kind ([`Reject`]), without panicking.
//!   Every read is bounds-checked and nothing is allocated before a packet
//!   has parsed.
//!
//! ## Privacy (IOS.md §4)
//!
//! * The decision is made here, from the signed bundle and the member's
//!   lists. Nothing is looked up anywhere else.
//! * **Allowed names are never recorded.** The [`Counters`] and the
//!   [`BurstDetector`] only take a [`BlockCategory`], which only a blocked
//!   verdict has. The tests check it, as `faro-detect`'s privacy tests do
//!   for frames, through both entry points. A forwarded query is held in
//!   memory only until its answer comes back or it times out
//!   ([`session`]).
//!
//! ## Aliases
//!
//! A name is not only what it is called: `innocent.example CNAME
//! blocked.example` would resolve a blocked name under an allowed one. So
//! every answer to an allowed name is checked before it goes back
//! ([`Engine::check_answer`]): each CNAME and DNAME target, and the target
//! of each SVCB and HTTPS record ([`dns::answer_targets`]), goes through
//! [`Filter::decide`]. If any is blocked, the client gets the same
//! `NXDOMAIN` as for a blocked name, and the lookup is counted as a block
//! of the target (never of the allowed name it was asked under). An answer
//! that can't be read that far gets `SERVFAIL`: one the filter can't check
//! never reaches the client. Answers for the instance host are not
//! checked, so the device can always reach its instance.

#![forbid(unsafe_code)]

pub mod burst;
pub mod counters;
pub mod dev;
pub mod dns;
pub mod failover;
pub mod filter;
pub mod framer;
pub mod packet;
pub mod resolvers;
pub mod session;
pub mod tunnel;

#[cfg(test)]
mod answer_tests;
#[cfg(test)]
mod failover_sweep;
#[cfg(test)]
mod failover_tests;
#[cfg(test)]
mod message_tests;
#[cfg(test)]
mod privacy_tests;
#[cfg(test)]
mod tests;

pub use burst::{BurstCandidate, BurstDetector, BurstThresholds};
pub use counters::{BlockedSummary, Counters, HostCount};
pub use dns::{DnsError, DnsName, DnsQuery};
pub use failover::Failover;
pub use filter::{
    BlockCategory, BlockReason, ConfigError, Filter, FilterConfig, FilterOptions, Verdict,
    ALWAYS_BLOCKED, ALWAYS_BLOCKED_VERSION,
};
pub use framer::{IpFramer, MessageFramer, MessageReply};
pub use packet::{BuildError, PacketError};
pub use resolvers::{is_resolver_addr, RESOLVER_ADDRS, RESOLVER_LIST_VERSION};
pub use session::{FramedSession, FramedStep, MessageSession, MessageStep, Session, Skipped, Step};

use std::net::SocketAddr;

/// The DNS port.
pub const DNS_PORT: u16 = 53;

/// Why a packet or message was dropped. A message (no IP or UDP header)
/// is only ever dropped for [`Reject::Dns`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum Reject {
    #[error("packet: {0}")]
    Packet(#[from] PacketError),
    #[error("UDP to port {0}, not 53")]
    NotDnsPort(u16),
    #[error("DNS: {0}")]
    Dns(#[from] DnsError),
    #[error("reply: {0}")]
    Build(#[from] BuildError),
}

/// A DNS query read from a packet.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Query<'a> {
    /// The app or system resolver that asked.
    pub client: SocketAddr,
    /// The address it asked (the tunnel's DNS address, or a routed resolver).
    pub server: SocketAddr,
    pub dns: DnsQuery<'a>,
}

/// Parse a raw IP packet as a DNS query.
pub fn parse_packet(packet: &[u8]) -> Result<Query<'_>, Reject> {
    let d = packet::parse_udp(packet)?;
    if d.dst.port() != DNS_PORT {
        return Err(Reject::NotDnsPort(d.dst.port()));
    }
    let dns = dns::parse_query(d.payload)?;
    Ok(Query {
        client: d.src,
        server: d.dst,
        dns,
    })
}

impl<'a> Query<'a> {
    /// The `NXDOMAIN` reply as a packet from the server back to the client.
    pub fn nxdomain_packet(&self) -> Result<Vec<u8>, BuildError> {
        packet::build_udp(self.server, self.client, &self.dns.nxdomain())
    }

    /// The DNS message to send upstream, unchanged.
    pub fn upstream_payload(&self) -> &'a [u8] {
        self.dns.message()
    }

    /// Where the upstream answer goes.
    pub fn reply_to(&self) -> ReplyTo {
        ReplyTo {
            client: self.client,
            server: self.server,
            id: self.dns.id,
        }
    }
}

/// Why an upstream answer could not be wrapped.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum WrapError {
    #[error("not a DNS response to this query's id")]
    NotTheResponse,
    #[error(transparent)]
    Build(#[from] BuildError),
}

/// The addresses of a forwarded query, kept until its answer comes back.
/// Holds no name.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct ReplyTo {
    client: SocketAddr,
    server: SocketAddr,
    id: u16,
}

impl ReplyTo {
    /// The query's DNS id, to match the upstream answer by.
    pub fn id(&self) -> u16 {
        self.id
    }

    pub fn client(&self) -> SocketAddr {
        self.client
    }

    pub fn server(&self) -> SocketAddr {
        self.server
    }

    /// Wrap the upstream answer, unchanged, into a packet from the address
    /// the client asked back to the client. Refuses anything that is not a
    /// DNS response with the query's id.
    pub fn wrap(&self, response: &[u8]) -> Result<Vec<u8>, WrapError> {
        if !dns::is_response_to(response, self.id) {
            return Err(WrapError::NotTheResponse);
        }
        Ok(packet::build_udp(self.server, self.client, response)?)
    }
}

/// What a forwarded DNS message ([`Engine::handle_dns`]) keeps until its
/// answer comes back: its id. Where the answer goes is the caller's to
/// know. Holds no name.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct MessageReplyTo {
    id: u16,
}

impl MessageReplyTo {
    /// The query's DNS id, to match the upstream answer by.
    pub fn id(&self) -> u16 {
        self.id
    }

    /// The upstream answer, unchanged, to send back to the client. Refuses
    /// anything that is not a DNS response with the query's id, or larger
    /// than one UDP datagram ([`framer::MAX_MESSAGE_REPLY`]).
    pub fn wrap(&self, response: &[u8]) -> Result<Vec<u8>, WrapError> {
        if !dns::is_response_to(response, self.id) {
            return Err(WrapError::NotTheResponse);
        }
        if response.len() > framer::MAX_MESSAGE_REPLY {
            return Err(WrapError::Build(BuildError::TooLarge));
        }
        Ok(response.to_vec())
    }
}

/// What to do with a packet or a message. `R` is what a forwarded query
/// keeps to address its answer: a [`ReplyTo`] for a packet
/// ([`Engine::handle_packet`]), a [`MessageReplyTo`] for a message
/// ([`Engine::handle_dns`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Action<'a, R = ReplyTo> {
    /// Send this back to the client: the `NXDOMAIN` for a blocked name, as
    /// a packet to write to the tunnel, or as a message.
    Reply(Vec<u8>),
    /// Send `payload` to the upstream resolver, and the answer back through
    /// [`ReplyTo::wrap`] or [`MessageReplyTo::wrap`].
    Forward { payload: &'a [u8], reply_to: R },
    /// Send nothing back.
    Drop(Reject),
}

/// The result of [`Engine::handle_packet`] or [`Engine::handle_dns`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Handled<'a, R = ReplyTo> {
    pub action: Action<'a, R>,
    /// Set when this lookup completed a burst.
    pub burst: Option<BurstCandidate>,
}

impl<R> Handled<'_, R> {
    fn dropped(r: Reject) -> Self {
        Handled {
            action: Action::Drop(r),
            burst: None,
        }
    }
}

/// The decision about one query, already counted.
enum Judged {
    Allow,
    /// Blocked, counted, and seen by the burst detector.
    Block(Option<BurstCandidate>),
}

/// What [`Engine::check_answer`] found in an upstream answer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AnswerCheck {
    /// Nothing it points to is blocked: send it back.
    Pass,
    /// It points to a blocked name: answer `NXDOMAIN` instead. Counted.
    Blocked {
        category: BlockCategory,
        /// Set when this lookup completed a burst.
        burst: Option<BurstCandidate>,
    },
    /// It can't be read far enough to check: answer `SERVFAIL` instead.
    Unreadable(DnsError),
}

/// The filter, the counters and the burst detector, for one tunnel or
/// resolver.
#[derive(Debug, Clone)]
pub struct Engine {
    filter: Filter,
    counters: Counters,
    burst: BurstDetector,
}

impl Engine {
    pub fn new(filter: Filter) -> Self {
        Engine {
            filter,
            counters: Counters::new(),
            burst: BurstDetector::new(),
        }
    }

    /// Start from counters saved by an earlier run.
    pub fn with_counters(filter: Filter, counters: Counters) -> Self {
        Engine {
            counters,
            ..Engine::new(filter)
        }
    }

    /// Use other burst thresholds (development builds only, see [`dev`]).
    /// The window held so far is dropped.
    pub fn set_burst_thresholds(&mut self, t: BurstThresholds) {
        if self.burst.thresholds() != t {
            self.burst = BurstDetector::with_thresholds(t);
        }
    }

    /// Swap in a new filter (the member changed their choices, or a newer
    /// bundle arrived). The counters are kept.
    pub fn set_filter(&mut self, filter: Filter) {
        self.filter = filter;
    }

    pub fn filter(&self) -> &Filter {
        &self.filter
    }

    pub fn counters(&self) -> &Counters {
        &self.counters
    }

    /// The counters, to move buckets between flushes (the iPhone's tunnel,
    /// `faro-mobile`'s `DnsFilter::flush_summaries`).
    pub fn counters_mut(&mut self) -> &mut Counters {
        &mut self.counters
    }

    /// The counter buckets that ended by `now_ms`, left in place.
    pub fn closed(&self, now_ms: i64) -> Vec<BlockedSummary> {
        self.counters.closed(now_ms)
    }

    /// Drop every counter bucket that starts at or before `start`.
    pub fn forget_through(&mut self, start: i64) {
        self.counters.forget_through(start);
    }

    /// Remove and return the counter buckets that ended by `now_ms`.
    pub fn take_closed(&mut self, now_ms: i64) -> Vec<BlockedSummary> {
        self.counters.take_closed(now_ms)
    }

    /// Decide about one packet from the tunnel. `now_ms` is the wall clock
    /// in Unix milliseconds, `screen_on` whether the screen is on.
    pub fn handle_packet<'a>(
        &mut self,
        packet: &'a [u8],
        now_ms: i64,
        screen_on: bool,
    ) -> Handled<'a> {
        let query = match parse_packet(packet) {
            Ok(q) => q,
            Err(e) => return Handled::dropped(e),
        };
        match self.judge(&query.dns, now_ms, screen_on) {
            Judged::Allow => Handled {
                action: Action::Forward {
                    payload: query.upstream_payload(),
                    reply_to: query.reply_to(),
                },
                burst: None,
            },
            Judged::Block(burst) => {
                let action = match query.nxdomain_packet() {
                    Ok(p) => Action::Reply(p),
                    Err(e) => Action::Drop(Reject::Build(e)),
                };
                Handled { action, burst }
            }
        }
    }

    /// Decide about one bare DNS message (no IP or UDP header): a query a
    /// resolver read from a UDP socket, or from a TCP connection with its
    /// two-byte length already stripped. Decided, counted and fed to the
    /// burst detector exactly as [`Engine::handle_packet`] does. A blocked
    /// name gets the `NXDOMAIN` message ([`DnsQuery::nxdomain`]); an
    /// allowed one is forwarded byte for byte. `now_ms` is the wall clock
    /// in Unix milliseconds, `screen_on` whether the screen is on.
    pub fn handle_dns<'a>(
        &mut self,
        payload: &'a [u8],
        now_ms: i64,
        screen_on: bool,
    ) -> Handled<'a, MessageReplyTo> {
        let query = match dns::parse_query(payload) {
            Ok(q) => q,
            Err(e) => return Handled::dropped(Reject::Dns(e)),
        };
        match self.judge(&query, now_ms, screen_on) {
            Judged::Allow => Handled {
                action: Action::Forward {
                    payload: query.message(),
                    reply_to: MessageReplyTo { id: query.id },
                },
                burst: None,
            },
            Judged::Block(burst) => Handled {
                action: Action::Reply(query.nxdomain()),
                burst,
            },
        }
    }

    /// The decision about a parsed query, for both entry points. A blocked
    /// one is counted and seen by the burst detector; an allowed one is
    /// never recorded anywhere.
    fn judge(&mut self, query: &DnsQuery<'_>, now_ms: i64, screen_on: bool) -> Judged {
        let name = query.name.as_str();
        match self.filter.decide(name, query.qtype) {
            Verdict::Allow => Judged::Allow,
            Verdict::Block { category, .. } => {
                Judged::Block(self.record_block(name, category, now_ms, screen_on))
            }
        }
    }

    /// Count a blocked lookup of `name` and show it to the burst detector.
    /// The only place either is written.
    fn record_block(
        &mut self,
        name: &str,
        category: BlockCategory,
        now_ms: i64,
        screen_on: bool,
    ) -> Option<BurstCandidate> {
        self.counters.record(now_ms, name, category);
        self.burst.observe(now_ms, name, category, screen_on)
    }

    /// Check an upstream answer to an allowed query for `question` (the
    /// name that was asked) before it goes back to the client: every name
    /// it points to must be allowed too (see "Aliases" in the crate
    /// documentation). The first blocked target is counted, under its own
    /// name. Answers for the instance host pass unchecked.
    pub fn check_answer(
        &mut self,
        question: &DnsName,
        answer: &[u8],
        now_ms: i64,
        screen_on: bool,
    ) -> AnswerCheck {
        if self.filter.is_instance_host(question.as_str()) {
            return AnswerCheck::Pass;
        }
        let filter = &self.filter;
        let found = dns::answer_targets(answer, |target| {
            match filter.decide(target.as_str(), dns::qtype::CNAME) {
                Verdict::Block { category, .. } => Some((*target, category)),
                Verdict::Allow => None,
            }
        });
        match found {
            Ok(None) => AnswerCheck::Pass,
            Ok(Some((target, category))) => {
                let burst = self.record_block(target.as_str(), category, now_ms, screen_on);
                AnswerCheck::Blocked { category, burst }
            }
            Err(e) => AnswerCheck::Unreadable(e),
        }
    }
}
