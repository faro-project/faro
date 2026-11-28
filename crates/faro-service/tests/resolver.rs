//! The computer's resolver (runtime/dns) on a high port on `127.0.0.1`,
//! forwarding to a fake upstream on another: real sockets, UDP and TCP, no
//! system DNS touched (BLOCKING.md §8.1).
//!
//! * a blocked name gets `NXDOMAIN` and is reported to layer 2;
//! * an allowed name is forwarded to the upstream, and its answer comes back;
//! * an answer whose CNAME points at a blocked name is blocked;
//! * a list change takes effect;
//! * before a list only the always-blocked names are blocked, `adult`
//!   included in the bundle or not.

use faro_core::clock::SystemClock;
use faro_detect::{Category, DomainCategorizerBuilder};
use faro_dnsfilter::FilterConfig;
use faro_service::{EffectiveFilter, StandaloneResolver};
use std::net::SocketAddr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpStream, UdpSocket};
use tokio::sync::watch;

fn free_port() -> u16 {
    let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let u = std::net::UdpSocket::bind(l.local_addr().unwrap());
    let port = l.local_addr().unwrap().port();
    drop(u);
    port
}

fn encode_name(name: &str) -> Vec<u8> {
    let mut out = Vec::new();
    for label in name.split('.') {
        out.push(label.len() as u8);
        out.extend_from_slice(label.as_bytes());
    }
    out.push(0);
    out
}

fn query(id: u16, name: &str) -> Vec<u8> {
    let mut q = id.to_be_bytes().to_vec();
    q.extend_from_slice(&[0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0]);
    q.extend(encode_name(name));
    q.extend_from_slice(&[0, 1, 0, 1]);
    q
}

/// The question's name, from a query.
fn qname(msg: &[u8]) -> String {
    let mut i = 12;
    let mut labels = Vec::new();
    while msg[i] != 0 {
        let n = msg[i] as usize;
        labels.push(String::from_utf8_lossy(&msg[i + 1..i + 1 + n]).into_owned());
        i += n + 1;
    }
    labels.join(".")
}

/// The answer the fake upstream gives: `alias.example` is a CNAME to
/// `cdn.blocked.example`; every other name has `A 192.0.2.1`.
fn answer(q: &[u8]) -> Vec<u8> {
    let name = qname(q);
    let qend = 12 + encode_name(&name).len() + 4;
    let mut a = q[..qend].to_vec();
    a[2] = 0x81;
    a[3] = 0x80;
    a[6] = 0;
    a[7] = 1;
    a.extend_from_slice(&[0xc0, 0x0c]);
    if name == "alias.example" {
        let target = encode_name("cdn.blocked.example");
        a.extend_from_slice(&[0, 5, 0, 1, 0, 0, 0, 60]);
        a.extend_from_slice(&(target.len() as u16).to_be_bytes());
        a.extend(target);
    } else {
        a.extend_from_slice(&[0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 192, 0, 2, 1]);
    }
    a
}

/// A fake upstream on UDP; counts the queries it answers.
async fn upstream() -> (SocketAddr, Arc<AtomicUsize>) {
    let s = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let addr = s.local_addr().unwrap();
    let seen = Arc::new(AtomicUsize::new(0));
    let n = seen.clone();
    tokio::spawn(async move {
        let mut buf = vec![0u8; 4096];
        while let Ok((len, from)) = s.recv_from(&mut buf).await {
            n.fetch_add(1, Ordering::SeqCst);
            let _ = s.send_to(&answer(&buf[..len]), from).await;
        }
    });
    (addr, seen)
}

async fn ask_udp(resolver: SocketAddr, id: u16, name: &str) -> Vec<u8> {
    let s = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    s.send_to(&query(id, name), resolver).await.unwrap();
    let mut buf = vec![0u8; 65_535];
    let (n, _) = tokio::time::timeout(Duration::from_secs(5), s.recv_from(&mut buf))
        .await
        .expect("an answer within 5 s")
        .unwrap();
    buf.truncate(n);
    buf
}

async fn ask_tcp(resolver: SocketAddr, id: u16, name: &str) -> Vec<u8> {
    let mut s = TcpStream::connect(resolver).await.unwrap();
    let q = query(id, name);
    let mut frame = (q.len() as u16).to_be_bytes().to_vec();
    frame.extend(q);
    s.write_all(&frame).await.unwrap();
    let mut len = [0u8; 2];
    tokio::time::timeout(Duration::from_secs(5), s.read_exact(&mut len))
        .await
        .expect("an answer within 5 s")
        .unwrap();
    let mut msg = vec![0u8; u16::from_be_bytes(len) as usize];
    s.read_exact(&mut msg).await.unwrap();
    msg
}

fn rcode(msg: &[u8]) -> u8 {
    msg[3] & 0x0f
}

fn answers(msg: &[u8]) -> u16 {
    u16::from_be_bytes([msg[6], msg[7]])
}

fn list(version: u64, block: &[&str]) -> EffectiveFilter {
    EffectiveFilter {
        config: FilterConfig {
            block: block.iter().map(|s| (*s).to_owned()).collect(),
            ..FilterConfig::default()
        },
        list_version: Some(version),
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_resolver_blocks_forwards_checks_aliases_and_follows_the_list() {
    let (up, seen) = upstream().await;
    let mut b = DomainCategorizerBuilder::new();
    b.add_domain("porn.test", Category::Adult).unwrap();
    let (list_tx, list_rx) = watch::channel(EffectiveFilter::default());
    let listen: SocketAddr = format!("127.0.0.1:{}", free_port()).parse().unwrap();
    let mut r = StandaloneResolver::spawn(
        vec![listen],
        vec![up],
        list_rx,
        Some(b.build().unwrap()),
        Arc::new(SystemClock::new()),
    );
    assert_eq!(r.bound().await, Some(vec![listen]));

    // Before a list: forwarded, `adult` too; only the always-blocked names
    // are blocked, and layer 1 isn't running for the bypass check.
    let a = ask_udp(listen, 1, "porn.test").await;
    assert_eq!((rcode(&a), answers(&a)), (0, 1));
    assert_eq!(rcode(&ask_udp(listen, 2, "dns.google").await), 3);
    assert!(!r.running());

    // The first list.
    list_tx.send_replace(list(1, &["blocked.example"]));
    r.wait_generation(2).await;
    assert!(r.running());

    // 1. A blocked name gets NXDOMAIN, over UDP and TCP, and layer 2 hears.
    let before = seen.load(Ordering::SeqCst);
    let a = ask_udp(listen, 3, "www.blocked.example").await;
    assert_eq!(rcode(&a), 3);
    assert_eq!(u16::from_be_bytes([a[0], a[1]]), 3, "the client's id");
    assert_eq!(rcode(&ask_tcp(listen, 4, "blocked.example").await), 3);
    assert_eq!(seen.load(Ordering::SeqCst), before, "never sent upstream");
    let blocked = r.blocked_names();
    assert!(blocked.contains(&"www.blocked.example".to_owned()));
    assert!(blocked.contains(&"blocked.example".to_owned()));

    // 2. An allowed name is forwarded to the upstream and answered.
    let a = ask_udp(listen, 5, "fine.example").await;
    assert_eq!((rcode(&a), answers(&a)), (0, 1));
    assert_eq!(u16::from_be_bytes([a[0], a[1]]), 5);
    assert_eq!(&a[a.len() - 4..], &[192, 0, 2, 1]);
    let a = ask_tcp(listen, 6, "fine.example").await;
    assert_eq!((rcode(&a), answers(&a)), (0, 1));
    assert!(seen.load(Ordering::SeqCst) >= before + 2);
    assert!(
        !r.blocked_names().iter().any(|n| n == "fine.example"),
        "allowed names never reported"
    );

    // 3. A CNAME to a blocked name is blocked.
    let a = ask_udp(listen, 7, "alias.example").await;
    assert_eq!(rcode(&a), 3);
    assert_eq!(answers(&a), 0);

    // 4. A list change takes effect: newly blocked, and unblocked again.
    assert_eq!(rcode(&ask_udp(listen, 8, "later.example").await), 0);
    list_tx.send_replace(list(2, &["blocked.example", "later.example"]));
    r.wait_generation(3).await;
    assert_eq!(rcode(&ask_udp(listen, 9, "later.example").await), 3);
    list_tx.send_replace(list(3, &[]));
    r.wait_generation(4).await;
    assert_eq!(rcode(&ask_udp(listen, 10, "www.blocked.example").await), 0);

    r.stop().await;
}

#[tokio::test]
async fn a_port_another_program_holds_is_reported_as_not_listening() {
    let held = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let listen = held.local_addr().unwrap();
    let (_tx, rx) = watch::channel(list(1, &["blocked.example"]));
    let mut r = StandaloneResolver::spawn(
        vec![listen],
        Vec::new(),
        rx,
        None,
        Arc::new(SystemClock::new()),
    );
    assert_eq!(r.bound().await, None);
    assert!(!r.running());
    r.stop().await;
}
