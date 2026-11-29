//! The real listener: `server::run` over TCP, uptime bookkeeping and
//! graceful shutdown.

mod common;

use common::*;
use sqlx::Row;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

async fn http_get(addr: std::net::SocketAddr, path: &str) -> String {
    let mut s = tokio::net::TcpStream::connect(addr).await.unwrap();
    s.write_all(
        format!("GET {path} HTTP/1.1\r\nHost: test\r\nConnection: close\r\n\r\n").as_bytes(),
    )
    .await
    .unwrap();
    let mut out = String::new();
    s.read_to_string(&mut out).await.unwrap();
    out
}

#[tokio::test]
async fn serves_over_tcp_and_records_uptime() {
    let t = TestApp::new().await;
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (stop_tx, stop_rx) = tokio::sync::oneshot::channel::<()>();
    let server = tokio::spawn(faro_server::server::run(t.state.clone(), listener, async {
        let _ = stop_rx.await;
    }));

    let resp = http_get(addr, "/.well-known/faro").await;
    assert!(resp.starts_with("HTTP/1.1 200"), "{resp}");
    assert!(resp.contains(t.state.instance_id().as_str()));
    // hyper adds a Date header, which devices use to detect clock skew (§3.6).
    assert!(resp.to_ascii_lowercase().contains("\r\ndate: "));

    // While running, the uptime row is open.
    let open = count(
        &t.state,
        "SELECT COUNT(*) FROM instance_uptime WHERE stopped_at IS NULL",
    )
    .await;
    assert_eq!(open, 1);

    stop_tx.send(()).unwrap();
    server.await.unwrap().unwrap();

    // `run` closed the pool on the way out; reopen to inspect.
    let db = faro_server::db::Db::connect(&t.state.config().database_url())
        .await
        .unwrap();
    let row = sqlx::query("SELECT started_at, stopped_at FROM instance_uptime")
        .fetch_one(db.pool())
        .await
        .unwrap();
    let started: i64 = row.try_get("started_at").unwrap();
    let stopped: Option<i64> = row.try_get("stopped_at").unwrap();
    assert!(stopped.is_some_and(|s| s >= started), "clean stop recorded");
}

/// Read until the server closes the connection; `None` if it hasn't within
/// `within`.
async fn read_until_closed(
    s: &mut tokio::net::TcpStream,
    within: std::time::Duration,
) -> Option<String> {
    let mut out = Vec::new();
    match tokio::time::timeout(within, s.read_to_end(&mut out)).await {
        Ok(_) => Some(String::from_utf8_lossy(&out).into_owned()),
        Err(_) => None,
    }
}

#[tokio::test]
async fn idle_and_slow_connections_are_closed_and_the_count_is_capped() {
    // #240: connections were served with no timer, so nothing timed out
    // after the handshake.
    let t = TestApp::new().await;
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let limits = faro_server::server::ConnLimits {
        header_timeout: std::time::Duration::from_millis(500),
        max_connections: 3,
        ..Default::default()
    };
    let (stop_tx, stop_rx) = tokio::sync::oneshot::channel::<()>();
    let server = tokio::spawn(faro_server::server::run_with(
        t.state.clone(),
        listener,
        None,
        limits,
        async {
            let _ = stop_rx.await;
        },
    ));
    let soon = std::time::Duration::from_secs(5);
    // Sends nothing at all.
    let mut silent = tokio::net::TcpStream::connect(addr).await.unwrap();
    // Sends half a request line and stops.
    let mut slow = tokio::net::TcpStream::connect(addr).await.unwrap();
    slow.write_all(b"GET /.well-known/faro HTTP/1.1\r\nHo")
        .await
        .unwrap();
    // A third fills the cap; a fourth is closed at once.
    let mut third = tokio::net::TcpStream::connect(addr).await.unwrap();
    tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    let mut over = tokio::net::TcpStream::connect(addr).await.unwrap();
    let refused = read_until_closed(&mut over, std::time::Duration::from_millis(400)).await;
    assert_eq!(refused.as_deref(), Some(""), "over the cap");
    for (what, s) in [("silent", &mut silent), ("slow", &mut slow)] {
        let r = read_until_closed(s, soon).await;
        assert!(r.is_some(), "{what} connection left open");
        assert!(!r.unwrap().contains("200 OK"), "{what}");
    }
    assert!(read_until_closed(&mut third, soon).await.is_some());
    // A keep-alive connection that goes quiet after a request is closed too.
    let mut keep = tokio::net::TcpStream::connect(addr).await.unwrap();
    keep.write_all(b"GET /.well-known/faro HTTP/1.1\r\nHost: test\r\n\r\n")
        .await
        .unwrap();
    let r = read_until_closed(&mut keep, soon)
        .await
        .expect("idle keep-alive closed");
    assert!(r.starts_with("HTTP/1.1 200"), "{r}");
    // With places free again, ordinary requests work.
    let resp = http_get(addr, "/.well-known/faro").await;
    assert!(resp.starts_with("HTTP/1.1 200"), "{resp}");
    stop_tx.send(()).unwrap();
    server.await.unwrap().unwrap();
}
