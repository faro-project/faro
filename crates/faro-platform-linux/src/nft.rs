//! The encrypted-DNS firewall on Linux (BLOCKING.md §10a, §8.3): one nftables
//! table of Faro's own that counts and drops TCP and UDP to ports 443 and 853
//! on the well-known encrypted-DNS resolvers.
//!
//! ```text
//! table inet faro {
//!     flags owner
//!     counter dropped { … }
//!     set addresses4 { type ipv4_addr; elements = { 1.1.1.1, … } }
//!     set addresses6 { type ipv6_addr; elements = { … } }
//!     set ports { type inet_service; elements = { 443, 853 } }
//!     chain output { type filter hook output priority filter; policy accept;
//!         ip daddr @addresses4 tcp dport @ports counter name "dropped" drop
//!         … the same for udp, and both for IPv6
//!     }
//!     chain forward { … the same: containers and virtual machines on this computer }
//! }
//! ```
//!
//! - **Beside other firewalls.** ufw and firewalld rebuild tables of their
//!   own. A drop in any table is final, so an accept in another one doesn't
//!   undo it, whatever its priority.
//! - **Owned** ([`OWNED`], Linux 5.12 and later). The table belongs to the
//!   netlink socket that made it, which [`NftFirewall`] keeps open: nobody
//!   else can change or delete it, also not `nft flush ruleset` or another
//!   socket of this process, and the kernel deletes it when the socket is
//!   closed, so also when the service is killed. Like WFP's dynamic session
//!   on Windows, a crash leaves no rule behind.
//! - **Not owned** ([`UNOWNED`]), where the kernel refuses the flag. The same
//!   table, which others can delete and which outlives a crash.
//!   [`DohFirewall::dropped`] notices when it is gone or changed,
//!   [`DohFirewall::install`] and [`DohFirewall::remove`] delete one that an
//!   earlier run left.
//! - **All or nothing.** The table is made, or replaced, in one transaction.
//!   There is no moment at which half of it is in force.
//!
//! What is sent is written by hand: no `nft` program (an owned table would be
//! gone when it ends) and no library. The messages are put together, and
//! tested, on every OS.

use faro_platform::dns::firewall::FirewallSpec;

use crate::netlink::{attribute, attribute_bytes, attributes, message_bytes, nested_bytes};

/// The table's name, in the family `inet` (IPv4 and IPv6).
pub const TABLE: &str = "faro";
/// What [`DohFirewall::install`] returns for a table that is gone when its
/// process is.
///
/// [`DohFirewall::install`]: faro_platform::dns::DohFirewall::install
pub const OWNED: &str = "owned";
/// And for one that stays until somebody deletes it.
pub const UNOWNED: &str = "unowned";

const COUNTER: &str = "dropped";
const V4: &str = "addresses4";
const V6: &str = "addresses6";
const PORTS: &str = "ports";
/// Each chain is named after the hook it is on: its number in inet tables.
const CHAINS: [(&str, u32); 2] = [("output", 3), ("forward", 2)];

/// `NFT_TABLE_F_OWNER`.
const OWNER_FLAG: u32 = 2;

/// Linux' `nf_tables.h` and `nfnetlink.h`.
mod nl {
    /// Of a message's type, the upper half: nf_tables.
    pub const SUBSYSTEM: u16 = 10;
    pub const BATCH_BEGIN: u16 = 16;
    pub const BATCH_END: u16 = 17;
    pub const NEW_TABLE: u16 = 0;
    pub const GET_TABLE: u16 = 1;
    pub const DEL_TABLE: u16 = 2;
    pub const NEW_CHAIN: u16 = 3;
    pub const GET_CHAIN: u16 = 4;
    pub const NEW_RULE: u16 = 6;
    pub const GET_RULE: u16 = 7;
    pub const NEW_SET: u16 = 9;
    pub const NEW_ELEMENTS: u16 = 12;
    pub const GET_ELEMENTS: u16 = 13;
    pub const NEW_OBJECT: u16 = 18;
    pub const GET_OBJECT: u16 = 19;

    pub const REQUEST: u16 = 1;
    pub const ACK: u16 = 4;
    pub const EXCL: u16 = 0x200;
    pub const CREATE: u16 = 0x400;
    pub const APPEND: u16 = 0x800;

    pub const FAMILY_INET: u8 = 1;
    /// What `meta nfproto` gives: the two families of an inet table.
    pub const NFPROTO_IPV4: u8 = 2;
    pub const NFPROTO_IPV6: u8 = 10;

    /// The register the expressions hand a value on in.
    pub const REGISTER: u32 = 1;
    /// The register of the verdict.
    pub const VERDICT: u32 = 0;
}

/// How many addresses go into one message; an attribute's length is 16 bits.
const PER_MESSAGE: usize = 1000;

/// One order of a transaction.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Order {
    kind: u16,
    flags: u16,
    body: Vec<u8>,
}

fn text(kind: u16, value: &str) -> Vec<u8> {
    attribute_bytes(kind, &[value.as_bytes(), &[0]].concat())
}

/// Numbers in nf_tables' attributes are big endian, whatever the computer.
fn number(kind: u16, value: u32) -> Vec<u8> {
    attribute_bytes(kind, &value.to_be_bytes())
}

/// What every message begins with: family, version, and a number that only
/// the messages around a batch use.
fn header(family: u8, resource: u16) -> Vec<u8> {
    let r = resource.to_be_bytes();
    vec![family, 0, r[0], r[1]]
}

fn order(kind: u16, flags: u16, parts: &[Vec<u8>]) -> Order {
    let mut body = header(nl::FAMILY_INET, 0);
    // Every order names the table, in the attribute 1.
    body.extend(text(1, TABLE));
    body.extend(parts.concat());
    Order { kind, flags, body }
}

fn delete_table() -> Order {
    order(nl::DEL_TABLE, 0, &[])
}

/// The orders that make the table for `spec`, the table itself first. `flags`
/// are the table's.
fn make_table(spec: &FirewallSpec, flags: u32) -> Vec<Order> {
    let mut out = vec![
        order(nl::NEW_TABLE, nl::CREATE | nl::EXCL, &[number(2, flags)]),
        // Name, kind 1 (a counter), and no numbers to begin with.
        order(
            nl::NEW_OBJECT,
            nl::CREATE | nl::EXCL,
            &[text(2, COUNTER), number(3, 1), nested_bytes(4, &[])],
        ),
    ];
    // nft's own numbers for the types, which it lists the sets by.
    let (ipv4_addr, ipv6_addr, inet_service) = (7, 8, 13);
    let v4: Vec<Vec<u8>> = spec.v4.iter().map(|a| a.octets().to_vec()).collect();
    let v6: Vec<Vec<u8>> = spec.v6.iter().map(|a| a.octets().to_vec()).collect();
    let ports: Vec<Vec<u8>> = spec
        .ports
        .iter()
        .map(|p| p.to_be_bytes().to_vec())
        .collect();
    let sets = [
        (V4, ipv4_addr, 4, v4),
        (V6, ipv6_addr, 16, v6),
        (PORTS, inet_service, 2, ports),
    ];
    for (id, (name, kind, len, keys)) in (1..).zip(sets) {
        // A computer's list may have addresses of one family only.
        if keys.is_empty() {
            continue;
        }
        out.push(order(
            nl::NEW_SET,
            nl::CREATE | nl::EXCL,
            &[
                text(2, name),
                number(3, 0),
                number(4, kind),
                number(5, len),
                number(10, id),
            ],
        ));
        for keys in keys.chunks(PER_MESSAGE) {
            let elements: Vec<Vec<u8>> = keys
                .iter()
                .map(|k| nested_bytes(1, &[nested_bytes(1, &[attribute_bytes(1, k)])]))
                .collect();
            out.push(order(
                nl::NEW_ELEMENTS,
                nl::CREATE,
                &[text(2, name), nested_bytes(3, &elements), number(4, id)],
            ));
        }
    }
    for (name, hook) in CHAINS {
        out.push(order(
            nl::NEW_CHAIN,
            nl::CREATE | nl::EXCL,
            &[
                text(3, name),
                // The hook, at priority 0.
                nested_bytes(4, &[number(1, hook), number(2, 0)]),
                // Policy: accept.
                number(5, 1),
                text(7, "filter"),
            ],
        ));
    }
    for (chain, _) in CHAINS {
        for protocol in &spec.protocols {
            if !spec.v4.is_empty() {
                // Where the destination is in an IPv4 header, and its length.
                out.push(rule(chain, nl::NFPROTO_IPV4, (16, 4), V4, *protocol));
            }
            if !spec.v6.is_empty() {
                out.push(rule(chain, nl::NFPROTO_IPV6, (24, 16), V6, *protocol));
            }
        }
    }
    out
}

/// "Of this family, to one of the addresses in `set`, over this protocol, to
/// one of the ports: count it and drop it."
fn rule(chain: &str, family: u8, address: (u32, u32), set: &str, protocol: u8) -> Order {
    let expression =
        |name: &str, parts: &[Vec<u8>]| nested_bytes(1, &[text(1, name), nested_bytes(2, parts)]);
    // What the packet has: `meta` 15 is its family, 16 its protocol.
    let meta = |key| expression("meta", &[number(1, nl::REGISTER), number(2, key)]);
    let is = |value: u8| {
        expression(
            "cmp",
            &[
                number(1, nl::REGISTER),
                number(2, 0),
                nested_bytes(3, &[attribute_bytes(1, &[value])]),
            ],
        )
    };
    // From its network header (1) or its transport header (2).
    let payload = |base, (offset, len)| {
        expression(
            "payload",
            &[
                number(1, nl::REGISTER),
                number(2, base),
                number(3, offset),
                number(4, len),
            ],
        )
    };
    let is_in = |set| expression("lookup", &[text(1, set), number(2, nl::REGISTER)]);
    let expressions = [
        meta(15),
        is(family),
        payload(1, address),
        is_in(set),
        meta(16),
        is(protocol),
        // TCP and UDP both have the destination's port here.
        payload(2, (2, 2)),
        is_in(PORTS),
        expression("objref", &[number(1, 1), text(2, COUNTER)]),
        // The verdict 0: drop.
        expression(
            "immediate",
            &[
                number(1, nl::VERDICT),
                nested_bytes(2, &[nested_bytes(2, &[number(1, 0)])]),
            ],
        ),
    ];
    order(
        nl::NEW_RULE,
        nl::CREATE | nl::APPEND,
        &[text(2, chain), nested_bytes(4, &expressions)],
    )
}

/// `orders` as one transaction, the messages numbered from `first`: the
/// batch's beginning has that number, and the order `n` has `first + 1 + n`.
/// The kernel says a word to the last one when all is done, and to any that
/// it refuses.
fn batch(orders: &[Order], first: u32) -> Vec<u8> {
    let around = |kind, number| {
        message_bytes(
            kind,
            nl::REQUEST,
            number,
            // Family 0, and the subsystem the batch is for.
            &header(0, nl::SUBSYSTEM),
        )
    };
    let mut out = around(nl::BATCH_BEGIN, first);
    let mut at = first;
    for (n, o) in orders.iter().enumerate() {
        at = at.wrapping_add(1);
        let last = if n + 1 == orders.len() { nl::ACK } else { 0 };
        out.extend(message_bytes(
            (nl::SUBSYSTEM << 8) | o.kind,
            nl::REQUEST | o.flags | last,
            at,
            &o.body,
        ));
    }
    out.extend(around(nl::BATCH_END, at.wrapping_add(1)));
    out
}

/// The attributes of a message from nf_tables, after its header.
fn body(message: &[u8]) -> &[u8] {
    message.get(4..).unwrap_or_default()
}

/// Whether a message is about Faro's table, by the attribute 1.
fn is_ours(message: &[u8]) -> bool {
    attribute(body(message), 1).is_some_and(|v| v.strip_suffix(&[0]) == Some(TABLE.as_bytes()))
}

fn be32(bytes: &[u8]) -> Option<u32> {
    Some(u32::from_be_bytes(bytes.try_into().ok()?))
}

/// How many packets the counter in this message has counted.
fn packets(message: &[u8]) -> Option<u64> {
    let counter = attribute(body(message), 4)?;
    Some(u64::from_be_bytes(attribute(counter, 2)?.try_into().ok()?))
}

/// The keys in a message that lists a set's elements.
fn keys(message: &[u8]) -> Vec<Vec<u8>> {
    let elements = attribute(body(message), 3).unwrap_or_default();
    attributes(elements)
        .filter_map(|(_, element)| Some(attribute(attribute(element, 1)?, 1)?.to_vec()))
        .collect()
}

/// What Faro's table is made of, as the kernel lists it, but for the number in
/// its counter. As long as it stays the same nobody has touched the table.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Contents {
    flags: u32,
    /// Each chain and each rule, whole, with the number ("handle") the kernel
    /// gave it.
    chains: Vec<Vec<u8>>,
    rules: Vec<Vec<u8>>,
    /// The members of each set, in order: the kernel's own order may change.
    sets: Vec<Vec<Vec<u8>>>,
}

impl Contents {
    /// Whether all of `spec` is in it.
    fn is_all_of(&self, spec: &FirewallSpec) -> bool {
        let sizes = [spec.v4.len(), spec.v6.len(), spec.ports.len()];
        let families = sizes[..2].iter().filter(|n| **n > 0).count();
        self.chains.len() == CHAINS.len()
            && self.rules.len() == CHAINS.len() * families * spec.protocols.len()
            && self
                .sets
                .iter()
                .map(Vec::len)
                .eq(sizes.into_iter().filter(|n| *n > 0))
    }
}

#[cfg(target_os = "linux")]
pub use imp::NftFirewall;

#[cfg(target_os = "linux")]
mod imp {
    use super::*;
    use crate::netlink::{code, Answer, Socket};
    use faro_platform::dns::firewall::PROTOCOLS;
    use faro_platform::dns::{DnsError, DohFirewall, FirewallState};
    use std::io;
    use std::net::IpAddr;
    use std::sync::{Mutex, MutexGuard};

    /// Faro's table, and the socket that owns it. Dropping it removes the
    /// table.
    ///
    /// The socket is opened by the thread that calls
    /// [`DohFirewall::install`], in that thread's network namespace.
    #[derive(Debug)]
    pub struct NftFirewall {
        held: Mutex<Option<Held>>,
        /// The flags to ask for first.
        wanted: u32,
    }

    /// The table while it is in force.
    #[derive(Debug)]
    struct Held {
        socket: Socket,
        contents: Contents,
        /// Which sets there are.
        sets: Vec<&'static str>,
    }

    impl Default for NftFirewall {
        fn default() -> Self {
            Self::new()
        }
    }

    impl NftFirewall {
        /// Changes nothing yet.
        pub fn new() -> Self {
            NftFirewall {
                held: Mutex::new(None),
                wanted: OWNER_FLAG,
            }
        }

        /// For tests only: as on a kernel before 5.12, which refuses the
        /// owner flag. It asks for a flag that no kernel knows as well, so
        /// that this one refuses too.
        #[doc(hidden)]
        pub fn on_an_old_kernel() -> Self {
            NftFirewall {
                held: Mutex::new(None),
                wanted: OWNER_FLAG | 1 << 30,
            }
        }

        fn held(&self) -> MutexGuard<'_, Option<Held>> {
            self.held.lock().unwrap_or_else(|e| e.into_inner())
        }
    }

    impl DohFirewall for NftFirewall {
        /// If the kernel refuses, or can't be asked, the table that this
        /// object installed before stays in force. Only a new one that was
        /// made and then can't be read back is removed, and the old one is
        /// gone by then.
        fn install(&self, addrs: &[IpAddr], ports: &[u16]) -> Result<FirewallState, DnsError> {
            let spec = FirewallSpec::new(addrs, ports, &PROTOCOLS);
            if spec.is_empty() {
                return Err(DnsError::Os(
                    "no addresses or ports for the firewall to drop".into(),
                ));
            }
            let mut held = self.held();
            // Its own table is replaced on its own socket: another one may
            // not touch it. It stays in `held` until the new one is there, so
            // whatever fails before that leaves it in force.
            let mut fresh = None;
            let socket = match held.as_mut() {
                Some(h) => &mut h.socket,
                None => fresh.insert(open().map_err(refused)?),
            };
            let old = table(socket).map_err(refused)?.is_some();
            let mut orders: Vec<Order> = old.then(delete_table).into_iter().collect();
            let at = orders.len();
            let mut made = Err(Refusal::default());
            for flags in [self.wanted, 0] {
                orders.truncate(at);
                orders.extend(make_table(&spec, flags));
                made = send(socket, &orders);
                // Only the table itself refused, and only for its flags.
                if !matches!(&made, Err(r) if r.order == Some(at) && no_such_thing(&r.error)) {
                    break;
                }
            }
            if let Err(r) = made {
                // Nothing was changed.
                if old && r.order == Some(0) && is(&r.error, libc::EPERM) {
                    return Err(DnsError::NotPermitted(
                        "the nftables table inet faro belongs to another running program".into(),
                    ));
                }
                return Err(refused(r.error));
            }
            let sets: Vec<&'static str> = [
                (V4, spec.v4.is_empty()),
                (V6, spec.v6.is_empty()),
                (PORTS, false),
            ]
            .into_iter()
            .filter_map(|(name, empty)| (!empty).then_some(name))
            .collect();
            let contents = match contents(socket, &sets) {
                Ok(Some(c)) if c.is_all_of(&spec) => c,
                other => {
                    // The old table is gone, and nobody can say what the new
                    // one does. The keeper tries again. (An unowned one would
                    // stay when the socket is closed.)
                    let _ = send(socket, &[delete_table()]);
                    *held = None;
                    return Err(match other {
                        Err(e) => refused(e),
                        Ok(_) => DnsError::Os("the nftables table is not as it was made".into()),
                    });
                }
            };
            let owned = contents.flags & OWNER_FLAG != 0;
            tracing::info!(
                owned,
                rules = contents.rules.len(),
                "the encrypted-DNS firewall is in place"
            );
            let socket = held.take().map(|h| h.socket).or(fresh);
            *held = socket.map(|socket| Held {
                socket,
                contents,
                sets,
            });
            Ok(FirewallState(if owned { OWNED } else { UNOWNED }.into()))
        }

        /// Succeeds when there is nothing to remove, and where nothing can
        /// have been installed: without nf_tables, or without the right to
        /// change it (unless `state` says that there is an unowned table).
        /// Another program's owned table is left to it: nobody else can
        /// remove it, and it is gone when that program is.
        fn remove(&self, state: Option<&FirewallState>) -> Result<(), DnsError> {
            let mut held = self.held();
            let ours = held.is_some();
            let left_behind = state.is_some_and(|s| s.0 == UNOWNED);
            let opened = match held.take() {
                Some(h) => Ok(h.socket),
                None => open(),
            };
            let found = opened.and_then(|mut socket| {
                let there = table(&mut socket)?.is_some();
                Ok(there.then_some(socket))
            });
            let mut socket = match found {
                Ok(Some(socket)) => socket,
                Ok(None) => return Ok(()),
                Err(e) if no_such_thing(&e) => return Ok(()),
                Err(e) if is(&e, libc::EPERM) && !ours && !left_behind => return Ok(()),
                Err(e) => return Err(refused(e)),
            };
            // There is a table, so from here on no error says that there is
            // nothing to remove, but the one that says just that.
            let Err(Refusal { error, .. }) = send(&mut socket, &[delete_table()]) else {
                return Ok(());
            };
            if is(&error, libc::ENOENT) {
                // Somebody else was quicker.
                return Ok(());
            }
            if is(&error, libc::EPERM) {
                // Another program's, or it was: that one may have ended since,
                // and its table with it.
                return match table(&mut socket).map_err(refused)? {
                    None => Ok(()),
                    Some(t) if t.flags & OWNER_FLAG != 0 => {
                        tracing::warn!(
                            "the nftables table inet faro belongs to another running program"
                        );
                        Ok(())
                    }
                    Some(_) => Err(refused(error)),
                };
            }
            Err(DnsError::Os(format!(
                "the nftables table inet faro is still there: {error}"
            )))
        }

        /// `None` also for a table that this object didn't install: one left
        /// by an earlier run may drop what an older list said, so it is to be
        /// replaced. The number may be smaller than before, since any
        /// program with the right to can set a counter back to 0.
        fn dropped(&self) -> Result<Option<u64>, DnsError> {
            let mut held = self.held();
            let Some(h) = held.as_mut() else {
                return Ok(None);
            };
            let now = contents(&mut h.socket, &h.sets).map_err(refused)?;
            if now.as_ref() != Some(&h.contents) {
                return Ok(None);
            }
            counted(&mut h.socket).map_err(refused)
        }
    }

    impl Drop for NftFirewall {
        fn drop(&mut self) {
            // Closing the socket does it for an owned table, but no sooner
            // than the last copy of it is closed: a program this process is
            // just starting holds one for a moment.
            let ours = self.held().is_some();
            if ours {
                if let Err(e) = self.remove(None) {
                    tracing::warn!(error = %e, "cannot remove the encrypted-DNS firewall");
                }
            }
        }
    }

    /// An order that wasn't carried out, and why. Nothing of its batch was.
    #[derive(Debug)]
    struct Refusal {
        /// Which one. `None`: the batch as a whole.
        order: Option<usize>,
        error: io::Error,
    }

    impl Default for Refusal {
        fn default() -> Self {
            io::Error::from(io::ErrorKind::Other).into()
        }
    }

    impl From<io::Error> for Refusal {
        fn from(error: io::Error) -> Self {
            Refusal { order: None, error }
        }
    }

    fn open() -> io::Result<Socket> {
        Socket::open(libc::NETLINK_NETFILTER)
    }

    fn is(e: &io::Error, code: i32) -> bool {
        e.raw_os_error() == Some(code)
    }

    /// The kernel doesn't know what was asked for: the table's flag, or
    /// nf_tables itself, which the question for the table finds out first.
    fn no_such_thing(e: &io::Error) -> bool {
        [
            libc::EINVAL,
            libc::EOPNOTSUPP,
            libc::EAFNOSUPPORT,
            libc::EPROTONOSUPPORT,
            libc::ECONNREFUSED,
        ]
        .into_iter()
        .any(|code| is(e, code))
    }

    fn refused(e: io::Error) -> DnsError {
        if e.kind() == io::ErrorKind::PermissionDenied {
            DnsError::NotPermitted(format!("nftables: {e}"))
        } else if no_such_thing(&e) {
            DnsError::Unsupported(format!("this kernel has no nftables: {e}"))
        } else {
            DnsError::Os(format!("nftables: {e}"))
        }
    }

    /// Have `orders` carried out, all of them or none.
    fn send(socket: &mut Socket, orders: &[Order]) -> Result<(), Refusal> {
        let first = socket.next_number();
        for _ in 0..=orders.len() {
            socket.next_number();
        }
        socket.send(&batch(orders, first))?;
        // The kernel goes through all of them, and tells of each it refuses,
        // in their order; only if there is none does the last one's word say
        // that it is done. If it fails after that, it says so of the
        // beginning.
        let last = u32::try_from(orders.len()).unwrap_or(u32::MAX);
        let mut done = false;
        let mut at = None;
        while !done {
            socket
                .receive(|m| {
                    let n = m.number.wrapping_sub(first);
                    if n > last || i32::from(m.kind) != libc::NLMSG_ERROR {
                        return Ok(());
                    }
                    at = usize::try_from(n).ok().and_then(|n| n.checked_sub(1));
                    code(m.body)?;
                    done |= n == last;
                    Ok(())
                })
                .map_err(|error| Refusal { order: at, error })?;
        }
        Ok(())
    }

    fn get(socket: &mut Socket, kind: u16, all: bool, parts: &[Vec<u8>]) -> io::Result<Answer> {
        let question = order(kind, 0, parts);
        socket.ask((nl::SUBSYSTEM << 8) | question.kind, all, 0, &question.body)
    }

    /// `None` where the kernel says that there is no such thing.
    fn found<T>(answer: io::Result<T>) -> io::Result<Option<T>> {
        match answer {
            Ok(a) => Ok(Some(a)),
            Err(e) if is(&e, libc::ENOENT) => Ok(None),
            Err(e) => Err(e),
        }
    }

    struct Table {
        flags: u32,
    }

    fn table(socket: &mut Socket) -> io::Result<Option<Table>> {
        let Some(answer) = found(get(socket, nl::GET_TABLE, false, &[]))? else {
            return Ok(None);
        };
        let flags = answer
            .messages
            .first()
            .and_then(|m| be32(attribute(body(m), 2)?))
            .ok_or(io::ErrorKind::InvalidData)?;
        Ok(Some(Table { flags }))
    }

    /// What the table is made of. `None` if it, or one of `sets`, isn't there.
    fn contents(socket: &mut Socket, sets: &[&str]) -> io::Result<Option<Contents>> {
        // Another program's change in the middle of a list spoils it, also
        // one to a table of its own.
        for _ in 0..10 {
            let mut spoilt = false;
            let mut list = |kind, parts: &[Vec<u8>]| {
                let answer = found(get(socket, kind, true, parts))?;
                spoilt |= answer.as_ref().is_some_and(|a| a.changed_meanwhile);
                // Some kernels list every table's.
                io::Result::Ok(answer.map(|a| {
                    let ours = a.messages.into_iter().filter(|m| is_ours(m));
                    ours.collect::<Vec<_>>()
                }))
            };
            let whole = |list: Vec<Vec<u8>>| list.iter().map(|m| body(m).to_vec()).collect();
            let Some(chains) = list(nl::GET_CHAIN, &[])? else {
                return Ok(None);
            };
            let Some(rules) = list(nl::GET_RULE, &[])? else {
                return Ok(None);
            };
            let mut members = Vec::new();
            for set in sets {
                let Some(some) = list(nl::GET_ELEMENTS, &[text(2, set)])? else {
                    return Ok(None);
                };
                let mut all: Vec<Vec<u8>> = some.iter().flat_map(|m| keys(m)).collect();
                all.sort_unstable();
                members.push(all);
            }
            let Some(table) = table(socket)? else {
                return Ok(None);
            };
            if !spoilt {
                return Ok(Some(Contents {
                    flags: table.flags,
                    chains: whole(chains),
                    rules: whole(rules),
                    sets: members,
                }));
            }
        }
        Err(io::Error::other(
            "the firewall was being changed each time it was read",
        ))
    }

    fn counted(socket: &mut Socket) -> io::Result<Option<u64>> {
        // Name and kind, as it was made.
        let parts = [text(2, COUNTER), number(3, 1)];
        let Some(answer) = found(get(socket, nl::GET_OBJECT, false, &parts))? else {
            return Ok(None);
        };
        let count = answer.messages.first().and_then(|m| packets(m));
        Ok(Some(count.ok_or(io::ErrorKind::InvalidData)?))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::netlink::u32_at;
    use faro_platform::dns::firewall::PROTOCOLS;
    use faro_platform::dns::DOH_PORTS;
    use std::net::Ipv6Addr;

    fn spec(addrs: &[&str]) -> FirewallSpec {
        let addrs: Vec<_> = addrs.iter().map(|a| a.parse().unwrap()).collect();
        FirewallSpec::new(&addrs, &DOH_PORTS, &PROTOCOLS)
    }

    /// The bytes that the kernel took on Linux 6.18, 6.8 and 5.15, and that
    /// `nft` then listed as the table in this module's description
    /// (tests/nft_netns.rs, which looks at the listing again).
    #[cfg(target_endian = "little")]
    #[test]
    fn the_whole_batch() {
        let orders = make_table(&spec(&["9.9.9.9", "2620:fe::fe"]), OWNER_FLAG);
        let hex: Vec<String> = batch(&orders, 1)
            .chunks(32)
            .map(|line| line.iter().map(|b| format!("{b:02x}")).collect())
            .collect();
        // (By lines: a checkout on Windows may end them its own way.)
        let golden: Vec<&str> = include_str!("nft/golden.hex").lines().collect();
        assert_eq!(hex, golden);
    }

    #[test]
    fn the_messages_are_numbered_and_the_last_order_is_answered() {
        let orders = make_table(&spec(&["9.9.9.9"]), 0);
        let bytes = batch(&orders, 7);
        let mut left = &bytes[..];
        let mut seen = Vec::new();
        while let Some(len) = u32_at(left, 0) {
            let half = |at: usize| u16::from_ne_bytes([left[at], left[at + 1]]);
            seen.push((half(4), half(6) & nl::ACK != 0, u32_at(left, 8).unwrap()));
            left = &left[(len as usize).next_multiple_of(4)..];
        }
        assert_eq!(seen.len(), orders.len() + 2);
        assert_eq!(seen[0], (nl::BATCH_BEGIN, false, 7));
        assert_eq!(seen[1].0, 10 << 8 | nl::NEW_TABLE);
        let end = 7 + orders.len() as u32;
        assert_eq!(seen[orders.len()], (10 << 8 | nl::NEW_RULE, true, end));
        assert_eq!(seen[orders.len() + 1], (nl::BATCH_END, false, end + 1));
        assert_eq!(seen.iter().filter(|m| m.1).count(), 1);
    }

    /// No set without members, and no rule that would ask for one.
    #[test]
    fn only_the_families_there_are() {
        let count = |spec: &FirewallSpec, kind| {
            let orders = make_table(spec, 0);
            orders.iter().filter(|o| o.kind == kind).count()
        };
        let both = spec(&["9.9.9.9", "2620:fe::fe"]);
        let one = spec(&["2620:fe::fe"]);
        assert_eq!(
            (count(&both, nl::NEW_SET), count(&both, nl::NEW_RULE)),
            (3, 8)
        );
        assert_eq!(
            (count(&one, nl::NEW_SET), count(&one, nl::NEW_RULE)),
            (2, 4)
        );
        // The product's own list fits, and a much longer one is split.
        let long: Vec<_> = (0..2500u32)
            .map(|n| Ipv6Addr::from(u128::from(n) + (0x2001 << 112)).into())
            .collect();
        let long = FirewallSpec::new(&long, &DOH_PORTS, &PROTOCOLS);
        assert_eq!(count(&long, nl::NEW_ELEMENTS), 3 + 1);
    }

    #[test]
    fn what_the_kernel_says_is_read() {
        let message = |parts: &[Vec<u8>]| [header(1, 9), text(1, TABLE), parts.concat()].concat();
        let counter = nested_bytes(
            4,
            &[
                attribute_bytes(1, &356u64.to_be_bytes()),
                attribute_bytes(2, &8u64.to_be_bytes()),
            ],
        );
        let m = message(&[text(2, COUNTER), counter]);
        assert!(is_ours(&m));
        assert_eq!(packets(&m), Some(8));
        assert_eq!(packets(&message(&[])), None);
        let other = [header(1, 0), text(1, "faro2")].concat();
        assert!(!is_ours(&other) && !is_ours(&[]));
        // The elements as this module writes them.
        let orders = make_table(&spec(&["9.9.9.9", "1.1.1.1"]), 0);
        let elements = orders.iter().find(|o| o.kind == nl::NEW_ELEMENTS).unwrap();
        assert_eq!(keys(&elements.body), [[9, 9, 9, 9], [1, 1, 1, 1]]);
    }

    #[test]
    fn a_table_with_something_missing_is_not_whole() {
        let both = spec(&["9.9.9.9", "1.1.1.1", "2620:fe::fe"]);
        let sets = |v4: usize| vec![vec![vec![0]; v4], vec![vec![0]; 1], vec![vec![0]; 2]];
        let whole = Contents {
            flags: 0,
            chains: vec![vec![]; 2],
            rules: vec![vec![]; 8],
            sets: sets(2),
        };
        assert!(whole.is_all_of(&both));
        let less = |change: fn(&mut Contents)| {
            let mut c = whole.clone();
            change(&mut c);
            c.is_all_of(&both)
        };
        assert!(!less(|c| drop(c.chains.pop())));
        assert!(!less(|c| drop(c.rules.pop())));
        assert!(!less(|c| drop(c.sets.pop())));
        assert!(!less(|c| drop(c.sets[0].pop())));
        assert!(!whole.is_all_of(&spec(&["9.9.9.9", "1.1.1.1"])));
    }

    /// Without the right to change the firewall, and nothing installed, the
    /// uninstaller's restore must still succeed.
    #[cfg(target_os = "linux")]
    #[test]
    fn an_ordinary_user_has_nothing_to_remove_and_can_install_nothing() {
        use faro_platform::dns::{DnsError, DohFirewall, FirewallState};
        use std::io::Write as _;
        // With the right to, whoever has it, this would change the computer's
        // own firewall. (CAP_NET_ADMIN is number 12.)
        let status = std::fs::read_to_string("/proc/thread-self/status").unwrap();
        let effective = status.lines().find_map(|l| l.strip_prefix("CapEff:"));
        let effective = u64::from_str_radix(effective.unwrap().trim(), 16).unwrap();
        if effective & (1 << 12) != 0 {
            // Not `eprintln!`, which cargo keeps to itself.
            let _ =
                std::io::stderr().write_all(b"skipped: only for who may not change the firewall\n");
            return;
        }
        let firewall = NftFirewall::new();
        assert_eq!(firewall.dropped(), Ok(None));
        assert_eq!(firewall.remove(None), Ok(()));
        assert_eq!(firewall.remove(Some(&FirewallState(OWNED.into()))), Ok(()));
        let left = firewall.remove(Some(&FirewallState(UNOWNED.into())));
        assert!(matches!(left, Err(DnsError::NotPermitted(_))), "{left:?}");
        let ip = ["192.0.2.1".parse().unwrap()];
        let made = firewall.install(&ip, &DOH_PORTS);
        assert!(matches!(made, Err(DnsError::NotPermitted(_))), "{made:?}");
        // Refused before anything is asked of the kernel.
        let none = firewall.install(&["127.0.0.1".parse().unwrap()], &DOH_PORTS);
        assert!(matches!(none, Err(DnsError::Os(_))), "{none:?}");
    }
}
