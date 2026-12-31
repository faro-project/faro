//! The resolver's entry point: [`Engine::handle_dns`] on bare DNS
//! messages, and the [`MessageSession`] over them (ids, the question
//! check, the TCP refetch, failover, the upstream check, and replies to
//! the right client).
//!
//! The packet path is the reference: the same query as a message and as a
//! packet must get the same decision, the same reply bytes and the same
//! counts.

use crate::dns::{self, qtype, DnsError};
use crate::framer::{message_upstream_addr, MAX_MESSAGE_REPLY};
use crate::packet::parse_udp;
use crate::session::{
    Skipped, MAX_PENDING, MAX_QUERY, MAX_UPSTREAMS, TCP_TIMEOUT_MS, UDP_TIMEOUT_MS,
};
use crate::tests::{addr, ask, engine_for as engine, response, rr, v4_packet, wire, PTR_Q};
use crate::*;
use faro_detect::Category;
use std::net::SocketAddr;

const T0: i64 = 1_800_000_000_000;
const UPSTREAM: &str = "192.168.1.1:53";

/// The resolver's token for a client, as #317 might shape it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Client {
    Udp(SocketAddr),
    Tcp(u64),
}

fn udp_client() -> Client {
    Client::Udp(addr("127.0.0.1:53000"))
}

fn config() -> FilterConfig {
    FilterConfig {
        categories: [Category::Gambling].into(),
        allow: vec!["ok.porn.test".into()],
        block: vec!["news.test".into()],
        instance_host: Some("faro.example.org".into()),
    }
}

// ---- Engine::handle_dns ----

/// Names that cover every rule: bundle categories, the member's lists,
/// the always-blocked list, the instance host, and allowed names.
const NAMES: &[&str] = &[
    "a.porn.test",
    "www.example.com",
    "cdn.adult.test",
    "x.xxx",
    "www.bet.co.uk",
    "casino.test",
    "ok.porn.test",
    "x.news.test",
    "faro.example.org",
    "dns.google",
    "mask.icloud.com",
    "www.wikipedia.org",
    "gore.test",
    "_dns.resolver.arpa",
];

#[test]
fn a_message_is_decided_counted_and_answered_as_its_packet_is() {
    let mut by_packet = engine(config());
    let mut by_message = engine(config());
    let (mut bursts_p, mut bursts_m) = (vec![], vec![]);
    // Twice over, a second apart, screen on: enough for a burst.
    for (i, name) in NAMES.iter().chain(NAMES).enumerate() {
        let now = T0 + i as i64 * 1000;
        let msg = ask(name);
        let packet = v4_packet(&msg);
        let hp = by_packet.handle_packet(&packet, now, true);
        let hm = by_message.handle_dns(&msg, now, true);
        assert_eq!(hp.burst, hm.burst, "{name}");
        bursts_p.extend(hp.burst);
        bursts_m.extend(hm.burst);
        match (hp.action, hm.action) {
            (Action::Reply(p), Action::Reply(m)) => {
                assert_eq!(parse_udp(&p).unwrap().payload, &m[..], "{name}");
                assert_eq!(m, dns::parse_query(&msg).unwrap().nxdomain());
                assert_eq!(m[3] & 0x0f, 3);
            }
            (
                Action::Forward {
                    payload: pp,
                    reply_to: rp,
                },
                Action::Forward {
                    payload: pm,
                    reply_to: rm,
                },
            ) => {
                assert_eq!(pp, pm, "{name}");
                assert_eq!(pm, &msg[..], "forwarded byte for byte");
                assert_eq!(rp.id(), rm.id());
            }
            (p, m) => panic!("{name}: {p:?} as a packet, {m:?} as a message"),
        }
    }
    assert_eq!(by_packet.counters(), by_message.counters());
    assert!(!by_message.counters().is_empty());
    assert_eq!(bursts_p, bursts_m);
    assert!(!bursts_m.is_empty(), "the run makes a burst");
}

#[test]
fn the_tunnel_fixture_as_a_message() {
    // V4_QUERY's DNS payload: www.Example.com with an EDNS OPT record.
    let packet = crate::tests::hex(crate::tests::V4_QUERY);
    let msg = parse_udp(&packet).unwrap().payload.to_vec();
    let mut e = engine(FilterConfig::default());
    let h = e.handle_dns(&msg, T0, true);
    let Action::Reply(r) = h.action else {
        panic!("not blocked");
    };
    // The NXDOMAIN of tests.rs's V4_NXDOMAIN fixture, without its headers.
    assert_eq!(
        r,
        crate::tests::hex(
            "abcd8183 00010000 00000000
             03777777 07457861 6d706c65 03636f6d 00 0001 0001"
        )
    );
    assert_eq!(e.counters().summaries()[0].hosts[0].host, "www.example.com");
}

#[test]
fn malformed_messages_are_dropped_and_never_counted() {
    let mut e = engine(FilterConfig::default());
    let good = ask("a.porn.test");
    let drop = |e: &mut Engine, m: &[u8]| match e.handle_dns(m, T0, true) {
        Handled {
            action: Action::Drop(Reject::Dns(err)),
            burst: None,
        } => err,
        other => panic!("{other:?}"),
    };
    for i in 0..good.len() {
        assert_eq!(drop(&mut e, &good[..i]), DnsError::Truncated, "{i} bytes");
    }
    let mut response = good.clone();
    response[2] |= 0x80;
    assert_eq!(drop(&mut e, &response), DnsError::NotAQuery);
    let mut two = good.clone();
    two[5] = 2;
    assert_eq!(drop(&mut e, &two), DnsError::QuestionCount(2));
    let mut pointer = good[..12].to_vec();
    pointer.extend_from_slice(&[0xc0, 0x0c, 0, 1, 0, 1]);
    assert_eq!(drop(&mut e, &pointer), DnsError::CompressionPointer);
    // A whole packet is not a message: its IP header is no DNS header.
    assert!(matches!(
        e.handle_dns(&v4_packet(&good), T0, true).action,
        Action::Drop(Reject::Dns(_))
    ));
    // A TCP message with its length still in front is no query either
    // (here its id becomes the flags, with an opcode other than QUERY).
    let framed = [&(good.len() as u16).to_be_bytes()[..], &good].concat();
    assert!(matches!(
        e.handle_dns(&framed, T0, true).action,
        Action::Drop(_)
    ));
    assert!(e.counters().is_empty());
}

#[test]
fn a_message_reply_to_wraps_only_its_answer() {
    let mut e = engine(FilterConfig::default());
    let q = ask("www.wikipedia.org");
    let Action::Forward { reply_to, .. } = e.handle_dns(&q, T0, true).action else {
        panic!("not forwarded");
    };
    assert_eq!(reply_to.id(), 0x7777);
    let a = response(&q, &[rr(PTR_Q, qtype::A, &[93, 184, 216, 34])]);
    assert_eq!(reply_to.wrap(&a).unwrap(), a);
    assert_eq!(reply_to.wrap(&q), Err(WrapError::NotTheResponse));
    assert_eq!(reply_to.wrap(&a[..11]), Err(WrapError::NotTheResponse));
    let mut other = a.clone();
    other[1] ^= 1;
    assert_eq!(reply_to.wrap(&other), Err(WrapError::NotTheResponse));
    let mut big = a.clone();
    big.resize(MAX_MESSAGE_REPLY, 0);
    assert!(reply_to.wrap(&big).is_ok());
    big.push(0);
    assert_eq!(
        reply_to.wrap(&big),
        Err(WrapError::Build(BuildError::TooLarge))
    );
}

// ---- MessageSession ----

fn session() -> MessageSession<Client> {
    let mut s = MessageSession::new(engine(config()), 42);
    s.set_upstreams([addr(UPSTREAM)]);
    s
}

/// Send `name` from `client`; return the upstream id and payload.
fn forward(s: &mut MessageSession<Client>, client: Client, name: &str) -> (u16, Vec<u8>) {
    match s.query(client, &ask(name), T0, true) {
        FramedStep::Send { server, payload } => {
            assert_eq!(Some(server), s.preferred_upstream());
            (u16::from_be_bytes([payload[0], payload[1]]), payload)
        }
        other => panic!("not forwarded: {other:?}"),
    }
}

fn reply(step: MessageStep<Client>) -> MessageReply<Client> {
    match step {
        FramedStep::Reply(r) => r,
        other => panic!("no reply: {other:?}"),
    }
}

#[test]
fn a_forwarded_message_gets_an_id_of_its_own_and_its_answer_goes_to_its_client() {
    let mut s = session();
    let client = Client::Tcp(7);
    let (_, payload) = forward(&mut s, client, "www.wikipedia.org");
    let asked = ask("www.wikipedia.org");
    assert_eq!(&payload[2..], &asked[2..], "only the id changes");
    let answer = response(&payload, &[rr(PTR_Q, qtype::A, &[93, 184, 216, 34])]);
    let r = reply(s.answer(addr(UPSTREAM), &answer, false, T0 + 5, true));
    assert_eq!(r.client, client);
    assert_eq!(&r.message[..2], &asked[..2], "the client's id");
    assert_eq!(&r.message[2..], &answer[2..]);
    assert_eq!(s.pending(), 0);
    assert_eq!(
        s.answer(addr(UPSTREAM), &answer, false, T0 + 6, true),
        FramedStep::Nothing(Skipped::NotPending)
    );
    assert!(s.engine().counters().is_empty());
}

#[test]
fn two_clients_with_the_same_id_get_their_own_answers() {
    let mut s = session();
    let (a, b) = (udp_client(), Client::Udp(addr("[::1]:53000")));
    let (id1, p1) = forward(&mut s, a, "one.test");
    let (id2, p2) = forward(&mut s, b, "two.test");
    assert_ne!(id1, id2);
    for (p, client, name) in [(p2, b, "two.test"), (p1, a, "one.test")] {
        let r = reply(s.answer(addr(UPSTREAM), &response(&p, &[]), false, T0, true));
        assert_eq!(r.client, client);
        assert_eq!(r.message, response(&ask(name), &[]));
    }
}

#[test]
fn a_blocked_name_gets_nxdomain_at_once_and_is_counted() {
    let mut s = session();
    let r = reply(s.query(udp_client(), &ask("www.bet.co.uk"), T0, true));
    assert_eq!(r.client, udp_client());
    assert_eq!(
        r.message,
        dns::parse_query(&ask("www.bet.co.uk")).unwrap().nxdomain()
    );
    assert_eq!(s.pending(), 0);
    assert_eq!(
        s.engine().counters().summaries()[0].hosts[0].host,
        "www.bet.co.uk"
    );
    assert!(matches!(
        s.query(udp_client(), b"\x00\x01", T0, true),
        FramedStep::Nothing(Skipped::Dropped(Reject::Dns(DnsError::Truncated)))
    ));
}

#[test]
fn bursts_are_collected_from_messages() {
    let mut s = session();
    for (i, n) in [
        "a.porn.test",
        "b.porn.test",
        "example.com",
        "www.example.com",
        "cdn.adult.test",
        "x.xxx",
    ]
    .iter()
    .enumerate()
    {
        let step = s.query(udp_client(), &ask(n), T0 + i as i64 * 1000, true);
        assert!(matches!(step, FramedStep::Reply(_)));
    }
    let bursts = s.take_bursts();
    assert_eq!(bursts.len(), 1);
    assert_eq!(
        bursts[0].to_string(),
        "dns:adult ×6, 6 hosts, 1 min, screen on"
    );
}

#[test]
fn without_an_upstream_allowed_names_fail_fast() {
    let mut s: MessageSession<Client> = MessageSession::new(engine(config()), 1);
    let r = reply(s.query(udp_client(), &ask("www.a.test"), T0, true));
    assert_eq!(r.message[3] & 0x0f, 2);
    assert_eq!(&r.message[..2], &[0x77, 0x77]);
    let r = reply(s.query(udp_client(), &ask("porn.test"), T0, true));
    assert_eq!(r.message[3] & 0x0f, 3);
    // A query larger than any real one is answered, not held.
    let mut s = session();
    let mut big = ask("big.test");
    big.resize(MAX_QUERY + 1, 0);
    let r = reply(s.query(udp_client(), &big, T0, true));
    assert_eq!(r.message[3] & 0x0f, 2);
    assert_eq!(s.pending(), 0);
}

#[test]
fn a_blocked_alias_gets_nxdomain_and_an_unreadable_answer_servfail() {
    let mut s = session();
    let (_, payload) = forward(&mut s, udp_client(), "innocent.test");
    let a = response(&payload, &[rr(PTR_Q, qtype::CNAME, &wire("x.porn.test"))]);
    let r = reply(s.answer(addr(UPSTREAM), &a, false, T0, true));
    assert_eq!(
        r.message,
        dns::parse_query(&ask("innocent.test")).unwrap().nxdomain()
    );
    assert_eq!(
        s.engine().counters().summaries()[0].hosts[0].host,
        "x.porn.test"
    );
    let (_, payload) = forward(&mut s, udp_client(), "innocent.test");
    let a = response(&payload, &[rr(PTR_Q, qtype::CNAME, &[0xc0, 0xff])]);
    let r = reply(s.answer(addr(UPSTREAM), &a, false, T0, true));
    assert_eq!(
        r.message,
        dns::parse_query(&ask("innocent.test")).unwrap().servfail()
    );
}

#[test]
fn a_blocked_alias_is_counted_once_and_named_only_if_adult_or_gambling() {
    for (target, category, named) in [
        ("x.porn.test", "adult", true),
        ("casino.test", "gambling", true),
        ("www.news.test", "member_list", false),
        ("dns.google", "encrypted_dns", false),
        ("mask.icloud.com", "private_relay", false),
    ] {
        let mut s = session();
        let (_, payload) = forward(&mut s, udp_client(), "innocent.test");
        let a = response(&payload, &[rr(PTR_Q, qtype::CNAME, &wire(target))]);
        let r = reply(s.answer(addr(UPSTREAM), &a, false, T0, true));
        assert_eq!(r.message[3] & 0x0f, 3, "{target}");
        let summaries = s.engine().counters().summaries();
        assert_eq!(summaries.len(), 1, "{target}");
        let counts: Vec<_> = summaries[0].by_category.clone().into_iter().collect();
        assert_eq!(counts, [(category.to_owned(), 1)], "{target}");
        let hosts: Vec<&str> = summaries[0].hosts.iter().map(|h| &h.host[..]).collect();
        assert_eq!(hosts, if named { vec![target] } else { vec![] });
        assert_eq!(summaries[0].other_hosts, 0);
    }
}

#[test]
fn a_truncated_answer_is_fetched_again_over_tcp_and_sent_whole() {
    let mut s = session();
    let client = udp_client();
    let (id, payload) = forward(&mut s, client, "big.test");
    let mut tc = response(&payload, &[]);
    tc[2] |= 0x02;
    let FramedStep::SendTcp {
        server,
        id: tcp_id,
        payload: again,
    } = s.answer(addr(UPSTREAM), &tc, false, T0, true)
    else {
        panic!("not retried over TCP");
    };
    assert_eq!((server, tcp_id, &again), (addr(UPSTREAM), id, &payload));
    assert_eq!(
        s.answer(addr(UPSTREAM), &tc, false, T0, true),
        FramedStep::Nothing(Skipped::AwaitingTcp)
    );
    // Far larger than a tunnel's MTU: one message all the same.
    let records: Vec<Vec<u8>> = (0..300)
        .map(|i| {
            rr(
                PTR_Q,
                16,
                &[vec![60u8], vec![b'a' + (i % 26) as u8; 60]].concat(),
            )
        })
        .collect();
    let full = response(&payload, &records);
    assert!(full.len() > 20_000);
    let r = reply(s.answer(addr(UPSTREAM), &full, true, T0 + TCP_TIMEOUT_MS - 1, true));
    assert_eq!(r.client, client);
    assert_eq!(&r.message[..2], &[0x77, 0x77]);
    assert_eq!(&r.message[2..], &full[2..]);
    assert_eq!(s.pending(), 0);
}

#[test]
fn an_answer_too_large_for_a_datagram_gets_servfail() {
    let mut s = session();
    let (_, payload) = forward(&mut s, udp_client(), "huge.test");
    let mut tc = response(&payload, &[]);
    tc[2] |= 0x02;
    assert!(matches!(
        s.answer(addr(UPSTREAM), &tc, false, T0, true),
        FramedStep::SendTcp { .. }
    ));
    // One TXT record that takes the answer just past the limit, as only
    // TCP can carry.
    let head = response(&payload, &[rr(PTR_Q, 16, &[])]).len();
    let rdata = vec![0u8; MAX_MESSAGE_REPLY + 1 - head];
    let full = response(&payload, &[rr(PTR_Q, 16, &rdata)]);
    assert_eq!(full.len(), MAX_MESSAGE_REPLY + 1);
    let r = reply(s.answer(addr(UPSTREAM), &full, true, T0, true));
    assert_eq!(
        r.message,
        dns::parse_query(&ask("huge.test")).unwrap().servfail()
    );
    // One byte less passes.
    let (_, payload) = forward(&mut s, udp_client(), "huge.test");
    let full = response(&payload, &[rr(PTR_Q, 16, &rdata[1..])]);
    let r = reply(s.answer(addr(UPSTREAM), &full, false, T0, true));
    assert_eq!(r.message.len(), MAX_MESSAGE_REPLY);
}

#[test]
fn a_failed_send_gets_servfail() {
    let mut s = session();
    let (id, _) = forward(&mut s, Client::Tcp(3), "a.test");
    let r = reply(s.failed(id, T0 + 1));
    assert_eq!(r.client, Client::Tcp(3));
    assert_eq!(r.message[3] & 0x0f, 2);
    assert_eq!(
        s.failed(id, T0 + 2),
        FramedStep::Nothing(Skipped::NotPending)
    );
}

#[test]
fn a_query_that_cant_be_sent_goes_to_the_next_resolver_at_once() {
    let mut s = session();
    let all = ["[2001:db8::53]:53", "10.77.0.1:53", UPSTREAM].map(addr);
    s.set_upstreams(all);
    let id_of = |p: &[u8]| u16::from_be_bytes([p[0], p[1]]);
    let (mut id, first) = forward(&mut s, udp_client(), "a.test");
    let (other, _) = forward(&mut s, Client::Tcp(3), "b.test");
    for next in &all[1..] {
        let FramedStep::Send { server, payload } = s.failed(id, T0) else {
            panic!("given up");
        };
        assert_eq!(server, *next);
        assert_eq!(payload[2..], first[2..], "the same question");
        assert_ne!(id_of(&payload), id, "a late failure means nothing");
        assert_eq!(s.failed(id, T0), FramedStep::Nothing(Skipped::NotPending));
        id = id_of(&payload);
    }
    // The other one, sent before that was known, doesn't push on from the one
    // that works; new ones go there.
    let FramedStep::Send { server, .. } = s.failed(other, T0) else {
        panic!("given up");
    };
    assert_eq!(server, all[2]);
    forward(&mut s, udp_client(), "c.test");
    assert_eq!(s.preferred_upstream(), Some(all[2]));
    assert_eq!(s.pending(), 3);
    // None can be reached: each has it once, and the client hears.
    let mut s = session();
    s.set_upstreams(all);
    let (mut id, _) = forward(&mut s, udp_client(), "a.test");
    let mut sent = 1;
    let r = loop {
        match s.failed(id, T0) {
            FramedStep::Send { payload, .. } => {
                sent += 1;
                id = id_of(&payload);
            }
            step => break reply(step),
        }
    };
    assert_eq!((sent, r.message[3] & 0x0f), (3, 2));
    assert_eq!(&r.message[..2], &[0x77, 0x77]);
    assert_eq!(s.pending(), 0);
}

/// Each query sent there comes back as a new one, so fast that none is ever
/// overdue.
#[test]
fn a_resolver_that_leads_back_here_is_left() {
    let next = addr(UPSTREAM);
    let mut s = session();
    s.set_upstreams([addr("100.100.100.100:53"), next]);
    let mut rounds = 0;
    // Four a millisecond, so all within a fraction of the time limit.
    let mut round = |s: &mut MessageSession<Client>| {
        let step = s.query(udp_client(), &ask("a.test"), T0 + rounds / 4, true);
        rounds += 1;
        assert!(matches!(step, FramedStep::Send { .. }), "{step:?}");
    };
    for _ in 0..MAX_PENDING {
        round(&mut s);
        assert_ne!(s.preferred_upstream(), Some(next));
    }
    // The rest of the circle doesn't push on from the one that works.
    for _ in 0..MAX_PENDING - 1 {
        round(&mut s);
        assert_eq!(s.preferred_upstream(), Some(next));
    }
    // With only one there is nowhere to go.
    let mut s = session();
    for _ in 0..MAX_PENDING + 10 {
        round(&mut s);
        assert_eq!(s.preferred_upstream(), Some(next));
    }
}

#[test]
fn overdue_queries_are_given_up_and_the_next_resolver_preferred() {
    let mut s = session();
    s.set_upstreams([addr(UPSTREAM), addr("192.168.1.2:53")]);
    let (_, p) = forward(&mut s, udp_client(), "a.test");
    assert_eq!(s.expire(T0 + UDP_TIMEOUT_MS + 1), 1);
    assert_eq!(s.preferred_upstream(), Some(addr("192.168.1.2:53")));
    assert_eq!(
        s.answer(addr(UPSTREAM), &response(&p, &[]), false, T0 + 5_000, true),
        FramedStep::Nothing(Skipped::NotPending)
    );
}

#[test]
fn the_resolver_never_forwards_to_itself() {
    let mut s: MessageSession<Client> = MessageSession::new(engine(config()), 1);
    let kept = s
        .set_upstreams(
            [
                // The resolver's own addresses, and others that reach the
                // computer itself.
                "127.0.0.1:53",
                "127.0.0.53:53",
                "[::1]:53",
                "[::ffff:127.0.0.1]:53",
                "[::127.0.0.1]:53",
                "0.0.0.0:53",
                "0.1.2.3:53",
                "[::]:53",
                // The tunnel's addresses.
                "198.18.0.53:53",
                "[2001:2::53]:53",
                "198.18.0.1:53",
                // Not resolvers.
                "224.0.0.251:53",
                "[ff02::fb]:53",
                "255.255.255.255:53",
                "192.168.1.1:0",
                // Kept.
                "192.168.1.1:53",
                "[::ffff:192.168.1.1]:53",
                "[fe80::1%4]:53",
                "[2001:db8::1]:53",
                "8.8.8.8:53",
            ]
            .map(addr),
        )
        .to_vec();
    assert_eq!(
        kept,
        vec![
            addr("192.168.1.1:53"),
            addr("[fe80::1%4]:53"),
            addr("[2001:db8::1]:53"),
            addr("8.8.8.8:53"),
        ]
    );
    assert_eq!(message_upstream_addr(addr("[::1]:53")), None);
    let many: Vec<SocketAddr> = (1..=20).map(|i| addr(&format!("10.0.0.{i}:53"))).collect();
    assert_eq!(s.set_upstreams(many).len(), MAX_UPSTREAMS);
    // With only itself to forward to, allowed names fail rather than loop.
    s.set_upstreams([addr("127.0.0.1:53"), addr("[::1]:53")]);
    assert!(s.upstreams().is_empty());
    let r = reply(s.query(udp_client(), &ask("www.a.test"), T0, true));
    assert_eq!(r.message[3] & 0x0f, 2);
}

#[test]
fn the_message_session_shows_no_name() {
    let mut s = session();
    let (_, payload) = forward(&mut s, udp_client(), "secretmarker.test");
    let shown = format!("{s:?}");
    assert!(!shown.contains("secretmarker"), "{shown}");
    let send: MessageStep<Client> = FramedStep::Send {
        server: addr(UPSTREAM),
        payload: payload.clone(),
    };
    assert!(!format!("{send:?}").contains("secretmarker"));
    let r = s.answer(addr(UPSTREAM), &response(&payload, &[]), false, T0, true);
    let shown = format!("{r:?}");
    assert!(matches!(r, FramedStep::Reply(_)));
    assert!(!shown.contains("secretmarker"), "{shown}");
    assert!(shown.contains("bytes"), "{shown}");
}

#[test]
fn loopback_upstreams_only_when_asked_for() {
    let lo = addr("127.0.0.1:5300");
    let mut s: MessageSession<Client> = MessageSession::new(engine(config()), 7);
    assert!(s.set_upstreams([lo]).is_empty(), "never by default");
    let mut t: MessageSession<Client> = MessageSession::with_framer(
        engine(config()),
        MessageFramer::with_loopback_upstreams(),
        7,
    );
    assert_eq!(t.set_upstreams([lo, addr("127.0.0.1:0")]), &[lo]);
}
