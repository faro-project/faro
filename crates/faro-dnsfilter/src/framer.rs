//! How a [`FramedSession`](crate::session::FramedSession)'s queries arrive
//! and its replies leave: what the session keeps to address a reply, how
//! it builds one, and which upstream resolvers it accepts. Everything else
//! (ids, the question check, the TCP refetch, failover, timeouts, the
//! answer check) is the session's and the same for every framer.
//!
//! | Framer | Used by | Queries | Replies | Upstreams refused |
//! |---|---|---|---|---|
//! | [`IpFramer`] | The iPhone's and Android's packet tunnels | Raw IP packets ([`Engine::handle_packet`](crate::Engine::handle_packet)) | IP packets, in fragments when larger than [`tunnel::MTU`] | [`tunnel::upstream_addr`] |
//! | [`MessageFramer`] | A computer's resolver on `127.0.0.1:53` and `[::1]:53`, UDP and TCP | Bare DNS messages ([`Engine::handle_dns`](crate::Engine::handle_dns)) | One [`MessageReply`] for the client it names | [`message_upstream_addr`]: also `0.0.0.0/8` and `::/96` |
//!
//! ## DNS over TCP from a client
//!
//! A [`MessageFramer`] session takes whole messages only. **The caller
//! strips the two-byte length** in front of each query read from a TCP
//! connection, and puts it back in front of each reply it writes there,
//! the same contract as [`FramedStep::SendTcp`](crate::session::FramedStep::SendTcp)
//! has for upstream TCP. Reading a length and then that many bytes,
//! possibly over several reads, is I/O, and the crate does none. The
//! client token `C` is the caller's own (a UDP peer address, a TCP
//! connection's id) and tells it where a reply goes; the session never
//! reads it.
//!
//! A truncated upstream answer is fetched again over TCP, as on the
//! iPhone, so a UDP client gets the whole answer in one datagram rather
//! than `TC`. Replies are at most [`MAX_MESSAGE_REPLY`] bytes, which fits
//! one UDP datagram over IPv4 or IPv6; a larger answer gets `SERVFAIL`.
//! The caller's UDP sockets must be able to send that much: a Mac's send
//! at most `net.inet.udp.maxdgram` bytes (9216 by default) unless
//! `SO_SNDBUF` is raised.

use crate::packet::{self, build_udp, build_udp_fragments, BuildError};
use crate::{tunnel, ReplyTo};
use std::fmt;
use std::marker::PhantomData;
use std::net::{IpAddr, SocketAddr};

/// What a [`FramedSession`](crate::session::FramedSession) needs from the
/// transport it serves. Faro uses the two below: [`IpFramer`] and
/// [`MessageFramer`].
pub trait Framer {
    /// What a query in flight keeps to address its reply. It must hold no
    /// name: the session's `Debug` output shows it.
    type ReplyTo: fmt::Debug;
    /// What [`FramedStep::Reply`](crate::session::FramedStep::Reply)
    /// carries back to the client.
    type Reply;

    /// `addr` in the form queries are forwarded to, or `None` if it must
    /// never be an upstream resolver (it would loop, or can't be one).
    fn upstream_addr(&self, addr: SocketAddr) -> Option<SocketAddr>;

    /// The DNS id the client used, to put back in its answer.
    fn client_id(&self, to: &Self::ReplyTo) -> u16;

    /// Called once when the session starts, with a random value from its
    /// seed.
    fn seed(&mut self, _random: u64) {}

    /// An upstream answer that passed the check, with the client's id back
    /// in place, for the client.
    fn answer(&mut self, to: &Self::ReplyTo, msg: &[u8]) -> Result<Self::Reply, BuildError>;

    /// Faro's own `NXDOMAIN` or `SERVFAIL` (the question only) for the
    /// client.
    fn error(&mut self, to: &Self::ReplyTo, msg: &[u8]) -> Result<Self::Reply, BuildError> {
        self.answer(to, msg)
    }
}

/// Raw IP packets, as a packet tunnel reads and writes them: the iPhone's
/// `NEPacketTunnelFlow` and Android's `VpnService`.
#[derive(Default)]
pub struct IpFramer {
    frag_ident: u32,
}

impl fmt::Debug for IpFramer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("IpFramer")
    }
}

impl Framer for IpFramer {
    type ReplyTo = ReplyTo;
    /// Packets to write to the tunnel, in order.
    type Reply = Vec<Vec<u8>>;

    /// [`tunnel::upstream_addr`].
    fn upstream_addr(&self, addr: SocketAddr) -> Option<SocketAddr> {
        tunnel::upstream_addr(addr)
    }

    fn client_id(&self, to: &ReplyTo) -> u16 {
        to.id()
    }

    /// The first IP fragment identification.
    fn seed(&mut self, random: u64) {
        self.frag_ident = random as u32;
    }

    /// From the address the client asked, in fragments when larger than
    /// [`tunnel::MTU`].
    fn answer(&mut self, to: &ReplyTo, msg: &[u8]) -> Result<Vec<Vec<u8>>, BuildError> {
        self.frag_ident = self.frag_ident.wrapping_add(1);
        build_udp_fragments(to.server(), to.client(), msg, tunnel::MTU, self.frag_ident)
    }

    /// One packet: an error reply is always smaller than the MTU.
    fn error(&mut self, to: &ReplyTo, msg: &[u8]) -> Result<Vec<Vec<u8>>, BuildError> {
        build_udp(to.server(), to.client(), msg).map(|p| vec![p])
    }
}

/// Largest reply a [`MessageFramer`] session gives: the largest UDP
/// payload over IPv4, so every reply fits one datagram to any client.
pub const MAX_MESSAGE_REPLY: usize = packet::MAX_PAYLOAD_V4;

/// Bare DNS messages, as a resolver's UDP and TCP sockets read and write
/// them (TCP without the two-byte length: see the module documentation).
/// `C` is the caller's token for the client a reply goes to.
pub struct MessageFramer<C> {
    client: PhantomData<fn() -> C>,
    /// [`MessageFramer::with_loopback_upstreams`].
    loopback: bool,
}

impl<C> Default for MessageFramer<C> {
    fn default() -> Self {
        MessageFramer {
            client: PhantomData,
            loopback: false,
        }
    }
}

impl<C> MessageFramer<C> {
    /// A framer that also takes loopback upstreams (`127.0.0.1:5300`), for
    /// a test or a tool whose upstream runs on the same computer on another
    /// port. A resolver the computer's DNS points at must never use it: it
    /// could forward to itself.
    pub fn with_loopback_upstreams() -> Self {
        MessageFramer {
            client: PhantomData,
            loopback: true,
        }
    }
}

impl<C> fmt::Debug for MessageFramer<C> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("MessageFramer")
    }
}

/// A reply for a client of a [`MessageFramer`] session: write `message` to
/// `client` (over TCP, with its length in front).
#[derive(Clone, PartialEq, Eq)]
pub struct MessageReply<C> {
    pub client: C,
    pub message: Vec<u8>,
}

impl<C: fmt::Debug> fmt::Debug for MessageReply<C> {
    /// The size only: an answer holds an allowed name.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "MessageReply({:?}, {} bytes)",
            self.client,
            self.message.len()
        )
    }
}

impl<C: Clone + fmt::Debug> Framer for MessageFramer<C> {
    /// The caller's client token, and the client's id.
    type ReplyTo = (C, crate::MessageReplyTo);
    type Reply = MessageReply<C>;

    /// [`message_upstream_addr`], or with
    /// [`MessageFramer::with_loopback_upstreams`] a loopback address too.
    fn upstream_addr(&self, addr: SocketAddr) -> Option<SocketAddr> {
        if self.loopback && addr.ip().is_loopback() && addr.port() != 0 {
            return Some(addr);
        }
        message_upstream_addr(addr)
    }

    fn client_id(&self, to: &Self::ReplyTo) -> u16 {
        to.1.id()
    }

    /// The message as it is, if it fits [`MAX_MESSAGE_REPLY`].
    fn answer(&mut self, to: &Self::ReplyTo, msg: &[u8]) -> Result<MessageReply<C>, BuildError> {
        if msg.len() > MAX_MESSAGE_REPLY {
            return Err(BuildError::TooLarge);
        }
        Ok(MessageReply {
            client: to.0.clone(),
            message: msg.to_vec(),
        })
    }
}

/// An upstream resolver for a resolver that runs on the computer itself,
/// in the form queries are forwarded to, or `None`. Everything
/// [`tunnel::upstream_addr`] refuses (loopback, where the resolver itself
/// listens, among them), and also `0.0.0.0/8` and the IPv4-compatible
/// `::/96`, which some systems route to the computer itself. So the
/// resolver never forwards to itself, whatever the system reports as its
/// DNS servers once they point at Faro.
pub fn message_upstream_addr(addr: SocketAddr) -> Option<SocketAddr> {
    let a = tunnel::upstream_addr(addr)?;
    let local = match a.ip() {
        IpAddr::V4(v4) => v4.octets()[0] == 0,
        IpAddr::V6(v6) => v6.segments()[..6] == [0; 6],
    };
    (!local).then_some(a)
}
