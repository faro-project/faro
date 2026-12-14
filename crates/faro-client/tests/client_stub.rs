//! `InstanceClient` against a raw HTTP stub: the per-endpoint response
//! caps (by `Content-Length` and while streaming), redirects never being
//! followed, and the clock offset learned from the `Date` header (#257).

use faro_client::client::{limits, ClientError, ClientOptions, DeviceCredentials, InstanceClient};
use faro_client::link::parse_instance_url;
use faro_core::ManualClock;
use faro_crypto::SigningKey;
use faro_proto::api::auth_headers;
use faro_proto::DeviceId;
use std::sync::{Arc, Mutex};
use std::time::{Duration, UNIX_EPOCH};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

/// The device's wall clock in these tests (a whole second, as `Date` is).
const NOW_MS: i64 = 1_800_000_000_000;

type Script = dyn Fn(usize) -> Vec<u8> + Send + Sync;

/// Serves the `n`th request (from 0) with `script(n)`'s raw bytes and
/// closes the connection. Returns the base URL and each request's head.
async fn serve(
    script: impl Fn(usize) -> Vec<u8> + Send + Sync + 'static,
) -> (String, Arc<Mutex<Vec<String>>>) {
    let script: Arc<Script> = Arc::new(script);
    let seen: Arc<Mutex<Vec<String>>> = Arc::default();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let log = seen.clone();
    tokio::spawn(async move {
        loop {
            let (mut sock, _) = listener.accept().await.unwrap();
            let mut head = Vec::new();
            let mut buf = [0u8; 1024];
            while !head.windows(4).any(|w| w == b"\r\n\r\n") {
                let n = sock.read(&mut buf).await.unwrap();
                if n == 0 {
                    break;
                }
                head.extend_from_slice(&buf[..n]);
            }
            let n = {
                let mut log = log.lock().unwrap();
                log.push(String::from_utf8_lossy(&head).into_owned());
                log.len() - 1
            };
            let _ = sock.write_all(&script(n)).await;
            let _ = sock.shutdown().await;
        }
    });
    (format!("http://{addr}/"), seen)
}

fn client(base: &str) -> InstanceClient {
    InstanceClient::new(
        parse_instance_url(base).unwrap(),
        Arc::new(ManualClock::new(NOW_MS, 0)),
        &ClientOptions::default(),
    )
    .unwrap()
    .with_device(DeviceCredentials::new(
        DeviceId::new("dev_test"),
        "token",
        Arc::new(SigningKey::generate()),
    ))
}

fn http_date(ms: i64) -> String {
    httpdate::fmt_http_date(UNIX_EPOCH + Duration::from_millis(ms as u64))
}

fn response(status: &str, extra: &str, body: &[u8]) -> Vec<u8> {
    let mut r = format!(
        "HTTP/1.1 {status}\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n{extra}\r\n",
        body.len()
    )
    .into_bytes();
    r.extend_from_slice(body);
    r
}

/// The value of header `name` in a logged request head.
fn header<'a>(head: &'a str, name: &str) -> Option<&'a str> {
    head.lines().find_map(|l| {
        let (k, v) = l.split_once(':')?;
        k.trim().eq_ignore_ascii_case(name).then(|| v.trim())
    })
}

#[tokio::test]
async fn a_body_over_its_cap_is_refused_by_its_length() {
    let big = vec![b' '; limits::WELL_KNOWN + 1];
    let (base, _) = serve(move |_| response("200 OK", "", &big)).await;
    let e = client(&base).well_known().await.unwrap_err();
    assert!(
        matches!(e, ClientError::TooLarge { limit } if limit == limits::WELL_KNOWN),
        "{e:?}"
    );
}

/// No `Content-Length`: the running total is checked chunk by chunk.
#[tokio::test]
async fn a_streamed_body_over_its_cap_is_refused() {
    let (base, _) = serve(|_| {
        let mut r = b"HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ntransfer-encoding: chunked\r\nconnection: close\r\n\r\n".to_vec();
        let chunk = vec![b' '; 4096];
        for _ in 0..5 {
            r.extend_from_slice(format!("{:x}\r\n", chunk.len()).as_bytes());
            r.extend_from_slice(&chunk);
            r.extend_from_slice(b"\r\n");
        }
        r.extend_from_slice(b"0\r\n\r\n");
        r
    })
    .await;
    let e = client(&base).well_known().await.unwrap_err();
    assert!(
        matches!(e, ClientError::TooLarge { limit } if limit == limits::WELL_KNOWN),
        "{e:?}"
    );
}

/// A redirect is an answer, never followed: following it would carry the
/// device token to wherever it points.
#[tokio::test]
async fn redirects_are_not_followed() {
    let (base, seen) = serve(|_| {
        response(
            "302 Found",
            "location: http://127.0.0.1:9/elsewhere\r\n",
            b"",
        )
    })
    .await;
    let e = client(&base).device_self().await.unwrap_err();
    assert_eq!(e.status(), Some(reqwest::StatusCode::FOUND), "{e:?}");
    assert_eq!(seen.lock().unwrap().len(), 1, "one request, no second hop");
}

/// A `Date` more than a minute off sets the offset that corrects request
/// timestamps; one within a minute clears it.
#[tokio::test]
async fn the_date_header_corrects_request_timestamps() {
    let ahead = 10 * 60 * 1000;
    let (base, seen) = serve(move |n| {
        let date = match n {
            0 => NOW_MS + ahead,
            _ => NOW_MS + 30_000,
        };
        response(
            "404 Not Found",
            &format!("date: {}\r\n", http_date(date)),
            br#"{"error":"not_found","message":""}"#,
        )
    })
    .await;
    let c = client(&base);
    assert_eq!(c.clock_offset_ms(), 0);
    let _ = c.device_self().await.unwrap_err();
    assert_eq!(c.clock_offset_ms(), ahead);
    assert_eq!(c.corrected_wall_ms(), NOW_MS + ahead);
    // The next request is stamped with the instance's time, then the small
    // offset in its answer is left uncorrected.
    let _ = c.device_self().await.unwrap_err();
    assert_eq!(c.clock_offset_ms(), 0);
    let seen = seen.lock().unwrap();
    let ts = |i: usize| -> i64 {
        header(&seen[i], auth_headers::TIMESTAMP)
            .unwrap()
            .parse()
            .unwrap()
    };
    assert_eq!(ts(0), NOW_MS);
    assert_eq!(ts(1), NOW_MS + ahead);
}

/// A device call refused for its timestamp (`401 clock_skew`) whose answer
/// teaches the offset is sent once more, corrected, within the same call;
/// a phone whose clock is 20 minutes off is not refused for it.
#[tokio::test]
async fn a_refused_timestamp_is_sent_again_corrected() {
    for off in [20 * 60 * 1000, -20 * 60 * 1000] {
        let (base, seen) = serve(move |n| match n {
            0 => response(
                "401 Unauthorized",
                &format!("date: {}\r\n", http_date(NOW_MS + off)),
                br#"{"error":"clock_skew","message":"request timestamp is too far from server time"}"#,
            ),
            _ => response(
                "404 Not Found",
                &format!("date: {}\r\n", http_date(NOW_MS + off)),
                br#"{"error":"not_found","message":""}"#,
            ),
        })
        .await;
        let c = client(&base);
        let e = c.device_self().await.unwrap_err();
        assert_eq!(e.status(), Some(reqwest::StatusCode::NOT_FOUND), "{e:?}");
        let seen = seen.lock().unwrap();
        assert_eq!(seen.len(), 2, "one call, sent twice");
        let ts = |i: usize| -> i64 {
            header(&seen[i], auth_headers::TIMESTAMP)
                .unwrap()
                .parse()
                .unwrap()
        };
        assert_eq!((ts(0), ts(1)), (NOW_MS, NOW_MS + off));
        assert_eq!(c.device_clock_skew(), Some(-off));
    }
}

/// Refused again although corrected (or with no `Date` to learn from): the
/// refusal is the answer, after at most one more send.
#[tokio::test]
async fn a_refused_timestamp_is_sent_again_only_once() {
    let off = 20 * 60 * 1000;
    let (base, seen) = serve(move |n| {
        response(
            "401 Unauthorized",
            // A `Date` that moves on each answer: still never a third send.
            &format!("date: {}\r\n", http_date(NOW_MS + off * (n as i64 + 1))),
            br#"{"error":"clock_skew","message":""}"#,
        )
    })
    .await;
    let e = client(&base).device_self().await.unwrap_err();
    assert!(e.is_clock_skew(), "{e:?}");
    assert_eq!(seen.lock().unwrap().len(), 2);

    let (base, seen) = serve(|_| {
        response(
            "401 Unauthorized",
            "",
            br#"{"error":"clock_skew","message":""}"#,
        )
    })
    .await;
    let c = client(&base);
    let e = c.device_self().await.unwrap_err();
    assert!(e.is_clock_skew(), "{e:?}");
    assert_eq!(
        seen.lock().unwrap().len(),
        1,
        "nothing learned, nothing resent"
    );
    assert_eq!(c.device_clock_skew(), None);
}

/// The person is told only beyond `ClockGuard`'s threshold, the one at
/// which allies are told; requests are corrected well below it.
#[test]
fn the_person_is_told_from_the_clock_guard_threshold() {
    use faro_client::client::device_clock_skew;
    let limit = faro_core::clock::ClockGuardConfig::default().server_threshold_ms;
    assert_eq!(device_clock_skew(0), None);
    assert_eq!(device_clock_skew(limit), None);
    assert_eq!(device_clock_skew(-limit), None);
    // The instance is ahead: the device is slow.
    assert_eq!(device_clock_skew(limit + 1), Some(-limit - 1));
    assert_eq!(device_clock_skew(-limit - 1), Some(limit + 1));
    assert_eq!(device_clock_skew(i64::MIN), Some(i64::MAX));
}
