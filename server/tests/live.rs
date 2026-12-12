//! Live hints over a WebSocket (`GET /v1/live`), served by the real
//! listener (`server::run_with`), which must let a connection upgrade.

mod common;

use common::*;
use faro_proto::UserId;
use std::net::SocketAddr;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio_tungstenite::tungstenite::client::IntoClientRequest;
use tokio_tungstenite::tungstenite::http::HeaderValue;
use tokio_tungstenite::tungstenite::Message;
use tokio_tungstenite::WebSocketStream;

type Ws = WebSocketStream<TcpStream>;

struct Served {
    t: TestApp,
    addr: SocketAddr,
    stop: Option<tokio::sync::oneshot::Sender<()>>,
}

impl Drop for Served {
    fn drop(&mut self) {
        if let Some(s) = self.stop.take() {
            let _ = s.send(());
        }
    }
}

async fn served(limits: faro_server::server::ConnLimits) -> Served {
    let t = TestApp::new().await;
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (stop, stopped) = tokio::sync::oneshot::channel::<()>();
    tokio::spawn(faro_server::server::run_with(
        t.state.clone(),
        listener,
        None,
        limits,
        async {
            let _ = stopped.await;
        },
    ));
    Served {
        t,
        addr,
        stop: Some(stop),
    }
}

/// Open `/v1/live` with a browser session sent from `origin`.
async fn connect(
    s: &Served,
    session: Option<&str>,
    origin: &str,
) -> Result<Ws, tokio_tungstenite::tungstenite::Error> {
    let mut req = format!("ws://{}/v1/live", s.addr)
        .into_client_request()
        .unwrap();
    let h = req.headers_mut();
    h.insert("origin", HeaderValue::from_str(origin).unwrap());
    if let Some(session) = session {
        h.insert(
            "cookie",
            HeaderValue::from_str(&format!("{COOKIE}={session}")).unwrap(),
        );
    }
    let tcp = TcpStream::connect(s.addr).await.unwrap();
    tokio_tungstenite::client_async(req, tcp)
        .await
        .map(|(ws, _)| ws)
}

async fn open(s: &Served, session: &str) -> Ws {
    let origin = s.t.state.config().public_url.clone();
    let mut ws = connect(s, Some(session), &origin).await.expect("upgrade");
    assert_eq!(next(&mut ws).await, serde_json::json!({"type": "ready"}));
    ws
}

/// The next message, as JSON; pings are skipped.
async fn next(ws: &mut Ws) -> serde_json::Value {
    use futures_util::StreamExt;
    loop {
        let m = tokio::time::timeout(Duration::from_secs(5), ws.next())
            .await
            .expect("a message within 5 s")
            .expect("open")
            .expect("readable");
        match m {
            Message::Text(t) => return serde_json::from_str(t.as_str()).expect("json"),
            Message::Ping(_) | Message::Pong(_) => continue,
            other => panic!("unexpected {other:?}"),
        }
    }
}

/// Nothing arrives for a moment.
async fn quiet(ws: &mut Ws) {
    use futures_util::StreamExt;
    if let Ok(Some(Ok(Message::Text(t)))) =
        tokio::time::timeout(Duration::from_millis(300), ws.next()).await
    {
        panic!("unexpected message {t}");
    }
}

fn feed(member: &UserId) -> serde_json::Value {
    serde_json::json!({"type": "feed", "member_id": member.as_str()})
}

#[tokio::test]
async fn people_hear_only_the_feeds_they_read_and_link_changes() {
    let s = served(Default::default()).await;
    let t = &s.t;
    let _ = t.setup_admin("admin@example.org").await;
    let (member, member_session) = t.sign_in("sam@example.org").await;
    let keys = t.create_member_keys(&member, &member_session).await;
    let ally = t
        .link_ally(&member, &keys, &member_session, "alex@example.org")
        .await;
    let (_, stranger_session) = t.sign_in("someone@example.org").await;

    let mut as_member = open(&s, &member_session).await;
    let mut as_ally = open(&s, &ally.session).await;
    let mut as_stranger = open(&s, &stranger_session).await;

    t.state.live().feed(&member);
    assert_eq!(next(&mut as_member).await, feed(&member));
    assert_eq!(next(&mut as_ally).await, feed(&member));
    quiet(&mut as_stranger).await;

    // An inbox hint reaches only the person it names.
    t.state.live().inbox([&ally.id]);
    assert_eq!(
        next(&mut as_ally).await,
        serde_json::json!({"type": "inbox"})
    );
    quiet(&mut as_member).await;

    // The member removes the ally: the ally's page reloads its lists and
    // hears no more of the member's activity.
    let r = t
        .remove_ally(&member, &keys, &member_session, &ally.id)
        .await;
    assert!(r.status.is_success(), "{:?}", r.body);
    assert_eq!(
        next(&mut as_ally).await,
        serde_json::json!({"type": "resync"})
    );
    assert_eq!(
        next(&mut as_member).await,
        serde_json::json!({"type": "resync"})
    );
    t.state.live().feed(&member);
    assert_eq!(next(&mut as_member).await, feed(&member));
    quiet(&mut as_ally).await;
}

#[tokio::test]
async fn a_socket_needs_a_session_and_the_instances_own_page() {
    let s = served(Default::default()).await;
    let (_, session) = s.t.sign_in("sam@example.org").await;
    let origin = s.t.state.config().public_url.clone();

    let status = |e: tokio_tungstenite::tungstenite::Error| match e {
        tokio_tungstenite::tungstenite::Error::Http(r) => r.status().as_u16(),
        other => panic!("not refused over HTTP: {other:?}"),
    };
    let Err(e) = connect(&s, None, &origin).await else {
        panic!("upgraded without a session");
    };
    assert_eq!(status(e), 401);
    let Err(e) = connect(&s, Some(&session), "https://elsewhere.example").await else {
        panic!("upgraded from another site");
    };
    assert_eq!(status(e), 403);
}

#[tokio::test]
async fn an_open_socket_keeps_its_connection_counted() {
    let s = served(faro_server::server::ConnLimits {
        max_connections: 1,
        ..Default::default()
    })
    .await;
    let (_, session) = s.t.sign_in("sam@example.org").await;
    let ws = open(&s, &session).await;

    // The socket holds the only place: another connection is closed at once.
    let mut other = TcpStream::connect(s.addr).await.unwrap();
    let _ = other
        .write_all(b"GET /.well-known/faro HTTP/1.1\r\nHost: test\r\nConnection: close\r\n\r\n")
        .await;
    let mut out = Vec::new();
    let _ = tokio::time::timeout(Duration::from_secs(2), other.read_to_end(&mut out)).await;
    assert!(out.is_empty(), "{}", String::from_utf8_lossy(&out));

    // Closing the socket frees it.
    drop(ws);
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    loop {
        let mut c = TcpStream::connect(s.addr).await.unwrap();
        c.write_all(b"GET /.well-known/faro HTTP/1.1\r\nHost: test\r\nConnection: close\r\n\r\n")
            .await
            .unwrap();
        let mut out = String::new();
        let _ = c.read_to_string(&mut out).await;
        if out.starts_with("HTTP/1.1 200") {
            break;
        }
        assert!(tokio::time::Instant::now() < deadline, "place never freed");
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}
