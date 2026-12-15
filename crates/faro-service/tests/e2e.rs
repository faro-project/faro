//! End-to-end: the real instance (in-process `faro-server` over TCP), the
//! real service (`faro_service::Service` with a synthetic screen), and the
//! member's and ally's browsers simulated with faro-crypto
//! (ARCHITECTURE.md §10 "E2E"). See `e2e_support` for how the pieces are
//! wired and how time is driven.
//!
//! Every scenario starts from the same onboarding (§7): admin setup, the
//! member signs in by magic link and uploads keys and manifest v1, invites
//! an ally who accepts with their key, and approves them with an
//! endorsement and manifest v2. Then a device is enrolled with a code and
//! endorsed with `min_manifest = v2`.
//!
//! Not covered here: the server in Postgres mode (the harness is SQLite
//! only) and the Playwright-driven ally web app, which does not exist yet;
//! this suite plays the ally's browser with faro-crypto instead. The
//! instance's background workers are driven explicitly rather than run
//! (see `e2e_support`).

mod e2e_support;

use axum::http::StatusCode;
use e2e_support::*;
use faro_crypto::CryptoError;
use faro_platform::synthetic::Scene;
use faro_platform::PermissionState;
use faro_proto::api::DeviceState;
use faro_proto::body::{EventBody, GoodbyeReason, Rating, TamperSignal};
use faro_proto::{EventHeader, EventKind, Urgency};
use faro_service::client::Retired;
use faro_service::{GoodbyeError, GoodbyeOutcome, Phase};
use std::time::Duration;

/// Inject a distinct active-tamper signal (the service suppresses an
/// identical signal repeated within a minute, so each call names its own
/// component).
fn integrity_failure(dev: &Device, component: &str) {
    let component = component.to_owned();
    dev.script.with(|s| {
        s.tamper.push(TamperSignal::IntegrityFailure { component });
    });
}

/// 1. Onboarding → enrollment → endorsement → bootstrap → a High flag with a
///    blurred thumbnail reaches the ally: urgent in the feed, a content-free
///    immediate email, and a body only the member and the ally can open,
///    with no raw pixels anywhere in it or in anything persisted.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn happy_path_flag_reaches_the_ally_blurred_and_urgent() {
    let w = World::new().await;
    let v2 = w.manifest().await;
    assert_eq!(v2.body.version, 2);

    let mut dev = w.enroll_device().await;
    // A structured synthetic screen (blocks of distinct colours), so the
    // pixel probe below has distinctive runs to look for.
    dev.script.with(|s| s.scene = Scene::Pattern(0x00FA_120E));
    dev.start(explicit_classifier());
    dev.wait("awaiting endorsement", |s| {
        s.phase == Phase::AwaitingEndorsement
    })
    .await;
    // Pending: it heartbeats but seals and uploads nothing.
    assert!(w.stored_seqs(&dev).await.is_empty());
    assert_eq!(dev.status().events_committed, 0);

    let anchor = w.endorse(&dev).await;
    assert_eq!(anchor, v2.body.reference());
    let st = dev
        .wait("bootstrapped", |s| {
            s.phase == Phase::Running && s.manifest.is_some()
        })
        .await;
    assert_eq!(st.manifest, Some(v2.body.reference()));
    assert!(dev.dir.endorsement().expect("read").is_some());

    // The start-up capture comes 1-3 s (device time) after start; the
    // scripted classifier makes it a High rating.
    dev.drive_until("a flag", |s| s.flags >= 1).await;
    dev.upload_all().await;

    // ---- the ally's feed: the flag, urgent --------------------------------
    let feed = w.feed_events(&w.ally.session).await;
    let flag = feed
        .iter()
        .find(|e| e.kind == EventKind::Flag)
        .expect("the flag is in the ally's feed")
        .clone();
    assert_eq!(flag.device_id, dev.enrollment.device_id);
    assert_eq!(flag.urgency, Urgency::Urgent, "effective urgency");
    let blob_id = flag.blob_id.clone().expect("a flag has a body");
    // The member sees exactly what allies see (§12 transparency).
    let member_feed = w.feed_events(&w.member_session).await;
    assert!(member_feed.iter().any(|e| e.seq == flag.seq));

    // ---- an immediate, content-free email to the ally ---------------------
    w.t.notify_now().await;
    let mails = w.t.alert_mail_to(ALLY_EMAIL);
    assert!(!mails.is_empty(), "the ally was emailed at once");
    for m in &mails {
        assert!(m.subject.starts_with("Urgent:"), "{:?}", m.subject);
        assert!(m.text.contains(&format!("on {DEVICE_NAME}")));
        assert_content_free(m, &[]);
    }

    // ---- the ally downloads and decrypts the body --------------------------
    let r = w.blob(&w.ally.session, &blob_id).await;
    assert_eq!(r.status, StatusCode::OK, "{:?}", r.body);
    let item: faro_proto::EncryptedItem = serde_json::from_slice(&r.raw).expect("EncryptedItem");
    // Sealed to the member and exactly the manifest's ally.
    let mut expected = vec![w.member.clone(), w.ally.id.clone()];
    expected.sort();
    assert_eq!(envelope_recipients(&item), expected);
    // The ciphertext is the one the signed header commits to.
    let (_, effective, header_json, _) =
        server::stored_event(w.state(), &dev.enrollment.device_id, flag.seq as i64)
            .await
            .expect("stored event");
    assert_eq!(effective, "urgent");
    let header: EventHeader = serde_json::from_str(&header_json).expect("header");
    assert_eq!(header.body_hash, item.body_hash());
    assert_eq!(header.kind, EventKind::Flag);

    let plain = open_event(&item, &dev, flag.seq, &w.ally.id, &w.ally.keys.enc)
        .expect("the ally can open the flag");
    // The member can open it too; the AAD pins it to this seq.
    assert!(open_event(&item, &dev, flag.seq, &w.member, &w.member_keys.enc).is_ok());
    assert!(matches!(
        open_event(&item, &dev, flag.seq + 1, &w.ally.id, &w.ally.keys.enc),
        Err(CryptoError::Decrypt)
    ));

    // No unblurred pixels: neither the body JSON nor the downloaded blob
    // contains any 8-pixel run of the raw frame the device captured.
    let probe = PixelProbe::capture(&dev.script);
    assert!(!probe.found_in(&plain), "raw pixels in the decrypted body");
    assert!(!probe.found_in(&r.raw), "raw pixels in the blob");

    let body: EventBody = serde_json::from_slice(&plain).expect("EventBody JSON");
    let EventBody::Flag(f) = body else {
        panic!("expected a flag body, got {body:?}");
    };
    assert_eq!(f.rating, Rating::High);
    assert!(!f.reasons.is_empty());
    let thumb = f
        .thumbnail
        .expect("a High flag carries a blurred thumbnail");
    assert_eq!(thumb.transform, faro_detect::THUMBNAIL_TRANSFORM);
    assert!(!probe.found_in(&thumb.png), "raw pixels inside the PNG");
    let img = image::load_from_memory_with_format(&thumb.png, image::ImageFormat::Png)
        .expect("the thumbnail is a PNG");
    assert!(img.width() <= 320, "thumbnail is {} px wide", img.width());
    assert_eq!((img.width(), img.height()), (thumb.width, thumb.height));
    let thumb_bytes = img.to_rgba8().into_raw().len();
    assert!(
        thumb_bytes * 4 < probe.frame_bytes,
        "the thumbnail ({thumb_bytes} B) is a small fraction of the frame ({} B)",
        probe.frame_bytes
    );

    // ---- nothing persisted holds raw pixels --------------------------------
    dev.shutdown().await;
    probe.assert_absent_under(&dev.state_dir);
    probe.assert_absent_under(w.t.dir.path());
}

/// 2. The member removes the ally with manifest v3; the device refreshes,
///    and the next event has no envelope for the removed ally, who also
///    gets 404 for it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn removed_ally_gets_nothing_sealed_after_the_device_accepts_v3() {
    let w = World::new().await;
    let mut dev = w.active_device(quiet_classifier()).await;

    // Before the removal: sealed to member + ally.
    integrity_failure(&dev, "e2e-before-removal");
    dev.wait("first tamper", |s| s.tamper_events >= 1).await;
    let before_seq = dev.upload_all().await;
    let before = w.event_item(&w.ally.session, &dev, before_seq).await;
    assert!(envelope_recipients(&before).contains(&w.ally.id));
    assert!(open_event(&before, &dev, before_seq, &w.ally.id, &w.ally.keys.enc).is_ok());

    // The member removes the ally (their browser signs v3 without them).
    let v3 = w.remove_ally().await;
    assert!(v3.body.allies.is_empty());
    dev.handle().refresh_manifest_now();
    let st = dev
        .wait("manifest v3", |s| s.manifest == Some(v3.body.reference()))
        .await;
    assert!(st.manifest_warning.is_none());

    integrity_failure(&dev, "e2e-after-removal");
    dev.wait("second tamper", |s| s.tamper_events >= 2).await;
    let after_seq = dev.upload_all().await;
    assert!(after_seq > before_seq);

    // Device side: the new body is wrapped to the member only.
    let after = w.event_item(&w.member_session, &dev, after_seq).await;
    assert_eq!(envelope_recipients(&after), vec![w.member.clone()]);
    assert!(matches!(
        open_event(&after, &dev, after_seq, &w.ally.id, &w.ally.keys.enc),
        Err(CryptoError::NoEnvelope)
    ));
    let body: EventBody = serde_json::from_slice(
        &open_event(&after, &dev, after_seq, &w.member, &w.member_keys.enc)
            .expect("the member opens it"),
    )
    .expect("EventBody");
    assert!(matches!(
        body,
        EventBody::Tamper { signal: TamperSignal::IntegrityFailure { ref component }, .. }
            if component == "e2e-after-removal"
    ));

    // Instance side: the removed ally can't fetch it (or the feed).
    let blob = w
        .feed_event(&w.member_session, &dev, after_seq)
        .await
        .blob_id
        .expect("body");
    let r = w.blob(&w.ally.session, &blob).await;
    assert_eq!(r.status, StatusCode::NOT_FOUND);
    let r = w.t.feed(&w.member, &w.ally.session).await;
    assert_eq!(r.status, StatusCode::NOT_FOUND);

    dev.shutdown().await;
}

/// 3. Screen-recording permission revoked on the device → an urgent tamper
///    event → an urgent alert email to the ally.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn revoked_permission_is_an_urgent_tamper_alert_for_the_ally() {
    let w = World::new().await;
    let mut dev = w.active_device(quiet_classifier()).await;
    // One successful capture first: the service has seen the permission
    // granted (a revocation is a transition from granted).
    dev.drive_until("a capture", |s| s.captures >= 1).await;
    assert_eq!(dev.status().tamper_events, 0);
    w.t.notify_now().await;
    let mails_before = w.t.alert_mail_to(ALLY_EMAIL).len();

    dev.script.with(|s| s.permission = PermissionState::Denied);
    dev.wait("tamper event", |s| s.tamper_events >= 1).await;
    let seq = dev.upload_all().await;

    let ev = w.feed_event(&w.ally.session, &dev, seq).await;
    assert_eq!(ev.kind, EventKind::Tamper);
    assert_eq!(ev.urgency, Urgency::Urgent);
    let item = w.event_item(&w.ally.session, &dev, seq).await;
    let body: EventBody = serde_json::from_slice(
        &open_event(&item, &dev, seq, &w.ally.id, &w.ally.keys.enc).expect("ally opens it"),
    )
    .expect("EventBody");
    assert_eq!(
        body,
        EventBody::Tamper {
            signal: TamperSignal::PermissionRevoked {
                permission: "screen_recording".into(),
                never_granted: false,
            },
            account: None,
        }
    );
    let alerts = w.alerts().await;
    assert!(
        alerts
            .iter()
            .any(|(kind, urgency, _)| kind == "tamper" && urgency == "urgent"),
        "{alerts:?}"
    );

    w.t.notify_now().await;
    let mails = w.t.alert_mail_to(ALLY_EMAIL);
    assert!(
        mails.len() > mails_before,
        "an alert email went to the ally"
    );
    for m in &mails[mails_before..] {
        assert!(m.subject.starts_with("Urgent:"), "{:?}", m.subject);
        assert_content_free(m, &[]);
    }

    // The captures it makes fail are not reported again as
    // `capture_failing`: one signal, naming the cause.
    drive_failures(&dev, failure_threshold() + 1).await;
    assert_eq!(
        tamper_signals(&w, &dev).await,
        vec![TamperSignal::PermissionRevoked {
            permission: "screen_recording".into(),
            never_granted: false,
        }]
    );

    dev.shutdown().await;
}

/// Consecutive failed captures before the service reports them.
fn failure_threshold() -> u64 {
    u64::from(faro_service::config::CaptureConfig::default().capture_failure_threshold)
}

/// Drive the device until `n` captures have failed in all, one at a time
/// (after a success the schedule spaces them out more than one
/// `drive_until` allows for all of them).
async fn drive_failures(dev: &Device, n: u64) {
    loop {
        let failed = dev.status().capture_failures;
        if failed >= n {
            return;
        }
        dev.drive_until("another failed capture", |s| s.capture_failures > failed)
            .await;
    }
}

/// Every tamper signal of `dev`, as the ally decrypts them, in `seq` order.
async fn tamper_signals(w: &World, dev: &Device) -> Vec<TamperSignal> {
    dev.upload_all().await;
    let mut out = Vec::new();
    let mut events = w.feed_events(&w.ally.session).await;
    events.sort_by_key(|e| e.seq);
    for e in events {
        if e.device_id != dev.enrollment.device_id || e.kind != EventKind::Tamper {
            continue;
        }
        let item = w.event_item(&w.ally.session, dev, e.seq).await;
        let body: EventBody = serde_json::from_slice(
            &open_event(&item, dev, e.seq, &w.ally.id, &w.ally.keys.enc).expect("ally opens it"),
        )
        .expect("EventBody");
        match body {
            EventBody::Tamper { signal, .. } => out.push(signal),
            other => panic!("not a tamper body: {other:?}"),
        }
    }
    out
}

/// Wait until an ally can read `want` among `dev`'s tamper signals. One look
/// after [`Device::upload_all`] is not enough where the instance refuses the
/// first events of a chain it is ahead of: its `acked_through` covers their
/// seqs before what they said has been written again.
async fn await_signal(w: &World, dev: &Device, want: &TamperSignal) -> Vec<TamperSignal> {
    let deadline = std::time::Instant::now() + Duration::from_secs(30);
    loop {
        let signals = tamper_signals(w, dev).await;
        if signals.contains(want) {
            return signals;
        }
        assert!(
            std::time::Instant::now() < deadline,
            "{want:?} never arrived: {signals:?}"
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

/// Every `tamper` and `resumed` body of `dev`, as the ally decrypts them,
/// in `seq` order: what went off and what came back.
async fn off_and_on(w: &World, dev: &Device) -> Vec<EventBody> {
    dev.upload_all().await;
    let mut out = Vec::new();
    let mut events = w.feed_events(&w.ally.session).await;
    events.sort_by_key(|e| e.seq);
    for e in events {
        if e.device_id != dev.enrollment.device_id
            || !matches!(e.kind, EventKind::Tamper | EventKind::Resumed)
        {
            continue;
        }
        if e.kind == EventKind::Resumed {
            assert_eq!(e.urgency, Urgency::Normal, "back on is never urgent");
        }
        let item = w.event_item(&w.ally.session, dev, e.seq).await;
        out.push(
            serde_json::from_slice(
                &open_event(&item, dev, e.seq, &w.ally.id, &w.ally.keys.enc)
                    .expect("ally opens it"),
            )
            .expect("EventBody"),
        );
    }
    out
}

fn back_on(signal: &str, permission: Option<&str>) -> EventBody {
    EventBody::Restored {
        signal: signal.into(),
        permission: permission.map(Into::into),
        account: None,
    }
}

/// 3b'. Screen Recording turned back on after it was reported off is a
///      `restored` event, after the `tamper` event and once.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn screen_recording_back_on_is_a_restored_event() {
    let w = World::new().await;
    let mut dev = w.active_device(quiet_classifier()).await;
    dev.drive_until("a capture", |s| s.captures >= 1).await;
    dev.script.with(|s| s.permission = PermissionState::Denied);
    dev.wait("tamper event", |s| s.tamper_events >= 1).await;
    let captures = dev.status().captures;
    dev.script.with(|s| s.permission = PermissionState::Granted);
    dev.drive_until("a capture again", |s| s.captures > captures)
        .await;
    dev.drive_until("more captures", |s| s.captures > captures + 2)
        .await;
    assert_eq!(
        off_and_on(&w, &dev).await,
        vec![
            EventBody::Tamper {
                signal: TamperSignal::PermissionRevoked {
                    permission: "screen_recording".into(),
                    never_granted: false,
                },
                account: None,
            },
            back_on("permission_revoked", Some("screen_recording")),
        ]
    );
    dev.shutdown().await;
}

/// 3b''. A Screen Recording that was never granted, then granted, is back
///       on too, and the failed captures add no `capture_failing`.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn screen_recording_granted_at_last_is_a_restored_event() {
    let w = World::new().await;
    let mut dev = w.enroll_device().await;
    dev.script.with(|s| s.permission = PermissionState::Denied);
    dev.start(quiet_classifier());
    dev.wait("awaiting endorsement", |s| {
        s.phase == Phase::AwaitingEndorsement
    })
    .await;
    w.endorse(&dev).await;
    dev.wait("running", |s| s.phase == Phase::Running).await;
    drive_failures(&dev, failure_threshold() + 1).await;
    dev.script.with(|s| s.permission = PermissionState::Granted);
    dev.drive_until("a capture", |s| s.captures >= 1).await;
    drive_captures(&dev, 6).await;
    assert_eq!(
        off_and_on(&w, &dev).await,
        vec![
            EventBody::Tamper {
                signal: TamperSignal::PermissionRevoked {
                    permission: "screen_recording".into(),
                    never_granted: true,
                },
                account: None,
            },
            back_on("permission_revoked", Some("screen_recording")),
        ]
    );
    dev.shutdown().await;
}

/// Drive the device until `n` more captures have worked, one at a time.
async fn drive_captures(dev: &Device, n: u64) {
    let start = dev.status().captures;
    loop {
        let done = dev.status().captures;
        if done >= start + n {
            return;
        }
        dev.drive_until("another capture", |s| s.captures > done)
            .await;
    }
}

/// 3b'''. Captures working again after `capture_failing` is a `restored`
///        event, once the failures have left the window.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn captures_working_again_is_a_restored_event() {
    let w = World::new().await;
    let mut dev = w.active_device(quiet_classifier()).await;
    dev.drive_until("a capture", |s| s.captures >= 1).await;
    dev.script.with(|s| s.fail_capture = true);
    drive_failures(&dev, failure_threshold() + 1).await;
    dev.script.with(|s| s.fail_capture = false);
    drive_captures(&dev, 6).await;
    let got = off_and_on(&w, &dev).await;
    assert!(
        matches!(
            got.as_slice(),
            [
                EventBody::Tamper {
                    signal: TamperSignal::CaptureFailing { .. },
                    ..
                },
                b,
            ] if *b == back_on("capture_failing", None)
        ),
        "{got:?}"
    );
    dev.shutdown().await;
}

/// 3b''''. A platform that says a condition it raised has ended (Android's
///         web filter on again) gets a `restored` event for it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_platform_can_say_the_filter_is_back_on() {
    let w = World::new().await;
    let mut dev = w.active_device(quiet_classifier()).await;
    let off = TamperSignal::FilterOff {
        cause: faro_proto::body::FilterOffCause::VpnDisconnected,
    };
    dev.script.with(|s| s.tamper.push(off.clone()));
    dev.wait("tamper event", |s| s.tamper_events >= 1).await;
    dev.script.with(|s| s.restored.push(off.clone()));
    drive_captures(&dev, 2).await;
    assert_eq!(
        off_and_on(&w, &dev).await,
        vec![EventBody::tamper(off), back_on("filter_off", None)]
    );
    dev.shutdown().await;
}

/// 3a. A computer where Faro never had Screen Recording (a new install, or
///     a reinstall that dropped the grant) is reported as exactly that once
///     the captures keep failing, not as `capture_failing`, and only once.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn screen_recording_never_granted_is_named_once() {
    let w = World::new().await;
    let mut dev = w.enroll_device().await;
    dev.script.with(|s| s.permission = PermissionState::Denied);
    dev.start(quiet_classifier());
    dev.wait("awaiting endorsement", |s| {
        s.phase == Phase::AwaitingEndorsement
    })
    .await;
    w.endorse(&dev).await;
    dev.wait("running", |s| s.phase == Phase::Running).await;

    drive_failures(&dev, failure_threshold() + 3).await;
    assert_eq!(dev.status().captures, 0);
    assert_eq!(
        tamper_signals(&w, &dev).await,
        vec![TamperSignal::PermissionRevoked {
            permission: "screen_recording".into(),
            never_granted: true,
        }]
    );
    dev.shutdown().await;
}

/// 3a (#191). A `permission_revoked` the source forwards (an agent's word)
///     doesn't count as the service having told allies: it used to mark
///     Screen Recording as reported, so the real "never granted" report at
///     the failure threshold was never sent.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_forwarded_permission_revoked_does_not_silence_the_real_one() {
    let w = World::new().await;
    let mut dev = w.enroll_device().await;
    let forwarded = TamperSignal::PermissionRevoked {
        permission: "screen_recording".into(),
        never_granted: false,
    };
    dev.script.with(|s| {
        s.permission = PermissionState::Denied;
        s.tamper.push(forwarded.clone());
    });
    dev.start(quiet_classifier());
    dev.wait("awaiting endorsement", |s| {
        s.phase == Phase::AwaitingEndorsement
    })
    .await;
    w.endorse(&dev).await;
    dev.wait("running", |s| s.phase == Phase::Running).await;

    drive_failures(&dev, failure_threshold() + 3).await;
    assert_eq!(
        tamper_signals(&w, &dev).await,
        vec![
            forwarded,
            TamperSignal::PermissionRevoked {
                permission: "screen_recording".into(),
                never_granted: true,
            }
        ]
    );
    dev.shutdown().await;
}

/// 3a'. Captures failing for any other reason are still `capture_failing`.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn other_capture_failures_are_capture_failing() {
    let w = World::new().await;
    let mut dev = w.active_device(quiet_classifier()).await;
    dev.drive_until("a capture", |s| s.captures >= 1).await;
    dev.script.with(|s| s.fail_capture = true);
    drive_failures(&dev, failure_threshold() + 1).await;
    assert_eq!(
        tamper_signals(&w, &dev).await,
        vec![TamperSignal::CaptureFailing {
            consecutive_failures: u32::try_from(failure_threshold()).unwrap(),
        }]
    );
    dev.shutdown().await;
}

/// A capture that fails with this platform error is one a window kept
/// out of (Android's `FLAG_SECURE`).
struct HiddenScreen;

impl faro_platform::ScreenCapture for HiddenScreen {
    fn capture_all_displays(&mut self) -> faro_platform::Result<Vec<faro_platform::Frame>> {
        Err(faro_platform::PlatformError::Unavailable(
            faro_service::source::HIDDEN_FROM_CAPTURE.into(),
        ))
    }
    fn permission_state(&self) -> PermissionState {
        PermissionState::Granted
    }
}

/// 3a''. Captures a secure window refuses (Android) count as failed, but
///       never as `capture_failing`: the platform reports the window
///       itself (one cause, one signal).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn hidden_captures_are_not_capture_failing() {
    let w = World::new().await;
    let mut dev = w.enroll_device().await;
    let mut platform = dev.script.platform();
    platform.capture = Box::new(HiddenScreen);
    let source = faro_service::InProcessFrameSource::new(platform, Duration::from_millis(10));
    dev.start_with(quiet_classifier(), Box::new(source));
    dev.wait("awaiting endorsement", |s| {
        s.phase == Phase::AwaitingEndorsement
    })
    .await;
    w.endorse(&dev).await;
    dev.wait("running", |s| s.phase == Phase::Running).await;
    drive_failures(&dev, failure_threshold() + 2).await;
    let s = dev.status();
    assert_eq!(s.capture.consecutive_failures, 0, "{:?}", s.capture);
    assert!(tamper_signals(&w, &dev).await.is_empty());
    dev.shutdown().await;
}

/// 3a'''. A source whose captures need another permission (Android's
///        accessibility service) has it named in `permission_revoked`.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_capture_permission_is_the_sources() {
    let w = World::new().await;
    let mut dev = w.enroll_device().await;
    dev.script.with(|s| s.permission = PermissionState::Denied);
    let source =
        faro_service::InProcessFrameSource::new(dev.script.platform(), Duration::from_millis(10))
            .with_capture_permission("accessibility_service");
    dev.start_with(quiet_classifier(), Box::new(source));
    dev.wait("awaiting endorsement", |s| {
        s.phase == Phase::AwaitingEndorsement
    })
    .await;
    w.endorse(&dev).await;
    dev.wait("running", |s| s.phase == Phase::Running).await;
    drive_failures(&dev, failure_threshold() + 2).await;
    assert_eq!(
        tamper_signals(&w, &dev).await,
        vec![TamperSignal::PermissionRevoked {
            permission: "accessibility_service".into(),
            never_granted: true,
        }]
    );
    dev.shutdown().await;
}

/// 3b. An image model that doesn't match its manifest (someone replaced the
///     weights) is never loaded: the service runs on context signals and
///     reports it as an urgent `integrity_failure` once it is active. The
///     component is a fixed string, never text from the manifest.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_altered_image_model_is_an_urgent_tamper_alert() {
    let w = World::new().await;
    let mut dev = w.enroll_device().await;
    let models = tempfile::tempdir().unwrap();
    let mut manifest: serde_json::Value = serde_json::from_str(include_str!(
        "../../faro-detect/models/opennsfw/manifest.json"
    ))
    .unwrap();
    // Weights that aren't the pinned ones, and a manifest name an ally
    // must never see.
    std::fs::write(models.path().join("opennsfw-int8.onnx"), b"not the model").unwrap();
    manifest["name"] = "attacker text".into();
    let path = models.path().join("manifest.json");
    std::fs::write(&path, serde_json::to_vec(&manifest).unwrap()).unwrap();
    dev.model_manifest = Some(path);

    dev.start(quiet_classifier());
    dev.wait("awaiting endorsement", |s| {
        s.phase == Phase::AwaitingEndorsement
    })
    .await;
    assert_eq!(dev.status().tamper_events, 0, "reported once running");
    w.endorse(&dev).await;
    dev.wait("tamper event", |s| s.tamper_events >= 1).await;
    let seq = dev.upload_all().await;

    let ev = w.feed_event(&w.ally.session, &dev, seq).await;
    assert_eq!(ev.kind, EventKind::Tamper);
    assert_eq!(ev.urgency, Urgency::Urgent);
    let item = w.event_item(&w.ally.session, &dev, seq).await;
    let body: EventBody = serde_json::from_slice(
        &open_event(&item, &dev, seq, &w.ally.id, &w.ally.keys.enc).expect("ally opens it"),
    )
    .expect("EventBody");
    assert_eq!(
        body,
        EventBody::Tamper {
            signal: TamperSignal::IntegrityFailure {
                component: faro_service::model::MODEL_CHANGED.into()
            },
            account: None,
        }
    );
    dev.shutdown().await;
}

/// 4. The instance goes down while the device records events: they queue
///    in the outbox, and once it is back they are all uploaded in order,
///    with no chain-gap (or any other chain) alert.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn events_recorded_offline_arrive_in_order_without_a_gap() {
    let mut w = World::new().await;
    let mut dev = w.active_device(quiet_classifier()).await;
    let synced = dev.upload_all().await;

    w.stop_server().await;
    const OFFLINE: usize = 5;
    for i in 0..OFFLINE {
        integrity_failure(&dev, &format!("e2e-offline-{i}"));
    }
    let st = dev
        .wait("offline tamper events", |s| {
            s.tamper_events >= OFFLINE as u64
        })
        .await;
    let last = st.last_seq.expect("committed");
    assert!(last >= synced + OFFLINE as u64);
    // Urgent events poke the uploader at once; it can't reach the instance.
    dev.handle().upload_now();
    dev.handle().heartbeat_now();
    let st = dev.status();
    assert!(st.acked_through.is_some_and(|a| a < last), "{st:?}");
    let held = w.stored_seqs(&dev).await;
    assert_eq!(held.last().copied(), Some(synced as i64), "nothing arrived");

    w.start_server().await;
    dev.handle().upload_now();
    dev.wait("queue drained", |s| {
        s.acked_through.is_some_and(|a| a >= last)
    })
    .await;

    let held = w.stored_seqs(&dev).await;
    let expected: Vec<i64> = (0..=last as i64).collect();
    assert_eq!(held, expected, "a contiguous chain from genesis");
    // The offline events are the injected ones, in the order they happened.
    let mut seen = Vec::new();
    for seq in synced + 1..=last {
        let item = w.event_item(&w.ally.session, &dev, seq).await;
        let body: EventBody = serde_json::from_slice(
            &open_event(&item, &dev, seq, &w.ally.id, &w.ally.keys.enc).expect("ally opens it"),
        )
        .expect("EventBody");
        if let EventBody::Tamper {
            signal: TamperSignal::IntegrityFailure { component },
            ..
        } = body
        {
            seen.push(component);
        }
    }
    let injected: Vec<String> = (0..OFFLINE).map(|i| format!("e2e-offline-{i}")).collect();
    assert_eq!(seen, injected);
    let alerts = w.alerts().await;
    for bad in [
        "chain_gap",
        "invalid_signature",
        "missed_checkin",
        "upload_stalled",
    ] {
        assert!(
            alerts.iter().all(|(kind, _, _)| kind != bad),
            "unexpected {bad}: {alerts:?}"
        );
    }

    dev.shutdown().await;
}

/// 5. A malicious instance rolls the stored manifest back to v2 (re-adding
///    the removed ally) after the device accepted v3: the device refuses
///    it, warns, keeps sealing to v3, and still does after a restart.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn rolled_back_manifest_is_refused_and_the_removed_ally_stays_out() {
    let w = World::new().await;
    let mut dev = w.active_device(quiet_classifier()).await;
    let v2 = w.manifest().await;
    let v3 = w.remove_ally().await;
    dev.handle().refresh_manifest_now();
    dev.wait("manifest v3", |s| s.manifest == Some(v3.body.reference()))
        .await;

    // The instance's operator edits SQLite: v3 disappears, so the
    // (genuinely member-signed) v2 that lists the ally is "latest" again.
    let deleted = sqlx::query("DELETE FROM member_manifests WHERE member_id = $1 AND version = $2")
        .bind(w.member.as_str())
        .bind(3i64)
        .execute(w.state().db().pool())
        .await
        .expect("edit the database")
        .rows_affected();
    assert_eq!(deleted, 1);
    assert_eq!(w.manifest().await.body.reference(), v2.body.reference());

    dev.handle().refresh_manifest_now();
    let st = dev
        .wait("rollback refused", |s| s.manifest_warning.is_some())
        .await;
    let warning = st.manifest_warning.clone().unwrap_or_default();
    assert!(warning.contains("rollback"), "{warning}");
    assert_eq!(st.manifest, Some(v3.body.reference()), "keeps v3");

    integrity_failure(&dev, "e2e-after-rollback");
    dev.wait("tamper", |s| s.tamper_events >= 1).await;
    let seq = dev.upload_all().await;
    let item = w.event_item(&w.member_session, &dev, seq).await;
    assert_eq!(envelope_recipients(&item), vec![w.member.clone()]);
    assert!(matches!(
        open_event(&item, &dev, seq, &w.ally.id, &w.ally.keys.enc),
        Err(CryptoError::NoEnvelope)
    ));

    // The checkpoint is durable: a restarted service, still served v2,
    // seals its boot event (and everything after) to v3.
    dev.shutdown().await;
    dev.start(quiet_classifier());
    let st = dev
        .wait("restarted with a manifest and a warning", |s| {
            s.phase == Phase::Running
                && s.manifest.is_some()
                && s.last_seq.is_some()
                && s.manifest_warning.is_some()
        })
        .await;
    assert_eq!(st.manifest, Some(v3.body.reference()));
    assert!(st.manifest_warning.is_some_and(|m| m.contains("rollback")));
    let boot_seq = dev.upload_all().await;
    // `boot` has urgency none, so it is not in the feed; the member's
    // browser can still fetch its body by id.
    let (_, _, header_json, blob) =
        server::stored_event(w.state(), &dev.enrollment.device_id, boot_seq as i64)
            .await
            .expect("boot event stored");
    let header: EventHeader = serde_json::from_str(&header_json).expect("header");
    assert_eq!(header.kind, EventKind::Boot);
    let r = w
        .blob(&w.member_session, &blob.expect("boot has a body"))
        .await;
    assert_eq!(r.status, StatusCode::OK);
    let item: faro_proto::EncryptedItem = serde_json::from_slice(&r.raw).expect("item");
    assert_eq!(envelope_recipients(&item), vec![w.member.clone()]);

    integrity_failure(&dev, "e2e-after-restart");
    dev.wait("tamper after restart", |s| s.tamper_events >= 1)
        .await;
    let seq = dev.upload_all().await;
    let item = w.event_item(&w.member_session, &dev, seq).await;
    assert_eq!(envelope_recipients(&item), vec![w.member.clone()]);
    assert!(open_event(&item, &dev, seq, &w.ally.id, &w.ally.keys.enc).is_err());

    dev.shutdown().await;
}

/// 6. The device goes silent (its connection to the instance is cut while
///    it keeps running) → once the server clock passes the liveness grace
///    period, an urgent missed check-in, emailed to the ally.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_silent_device_raises_a_missed_checkin_after_the_grace_period() {
    let w = World::new().await;
    let mut dev = w.active_device(quiet_classifier()).await;
    dev.upload_all().await;
    // The service hands its state to the heartbeat task asynchronously, so a
    // heartbeat sent straight after start can still carry the initial
    // `idle`. Send until one says `active`.
    for _ in 0..100 {
        let sent = dev.status().heartbeats_sent;
        dev.handle().heartbeat_now();
        dev.wait("a heartbeat", |s| s.heartbeats_sent > sent).await;
        if dev.status().last_heartbeat_state == Some(DeviceState::Active) {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert_eq!(
        dev.status().last_heartbeat_state,
        Some(DeviceState::Active),
        "an active heartbeat"
    );
    let r = w.t.get("/v1/me/devices", Some(&w.member_session)).await;
    let listed = r.body.as_array().expect("devices")[0].clone();
    assert_eq!(listed["status"], "active");
    assert!(listed["last_seen_at_ms"].is_i64(), "{listed}");

    w.gate.cut();
    let sent = dev.status().heartbeats_sent;
    dev.handle().heartbeat_now();

    let grace_ms =
        i64::try_from(w.state().settings().liveness.grace_secs).expect("grace fits") * 1000;
    // Just inside the grace period: nothing.
    w.t.clock.advance_ms(grace_ms - 60_000);
    let s = faro_server::liveness::run_once(w.state(), w.started_ms)
        .await
        .expect("liveness pass");
    assert_eq!(s.missed, 0);
    assert!(w
        .alerts()
        .await
        .iter()
        .all(|(k, _, _)| k != "missed_checkin"));

    // Past it: one urgent missed check-in naming the last known state.
    w.t.clock.advance_ms(120_000);
    let s = faro_server::liveness::run_once(w.state(), w.started_ms)
        .await
        .expect("liveness pass");
    assert_eq!(s.missed, 1);
    let alerts = w.alerts().await;
    let missed: Vec<_> = alerts
        .iter()
        .filter(|(k, _, _)| k == "missed_checkin")
        .collect();
    assert_eq!(missed.len(), 1, "{alerts:?}");
    assert_eq!(missed[0].1, "urgent");
    let detail = missed[0].2.clone().unwrap_or_default();
    assert!(detail.starts_with("last_state=active;"), "{detail}");

    w.t.notify_now().await;
    let mails = w.t.alert_mail_to(ALLY_EMAIL);
    let last = mails.last().expect("the ally was emailed");
    assert!(last.subject.starts_with("Urgent:"), "{:?}", last.subject);
    assert_content_free(last, &["missed", "silent"]);

    // The device never got through while cut off.
    assert_eq!(dev.status().heartbeats_sent, sent);
    dev.shutdown().await;
}

/// 7. The enrollment link pins the member key (`m`): an instance answering
///    with any other "member" key (to sign manifests that add its own ally)
///    is refused before anything is persisted.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn enrollment_refuses_a_member_key_other_than_the_links() {
    let w = World::new().await;
    // Stand-in for a substituted key: the link names a key the instance's
    // answer (the genuine member key) does not match.
    let wrong = "0123456789abcdef".to_owned();
    assert_ne!(wrong, w.member_key_id());
    match w.try_enroll(Some(wrong.clone())).await {
        Err(faro_service::enroll::EnrollError::MemberKeyMismatch { expected, got }) => {
            assert_eq!(expected, wrong);
            assert_eq!(got, w.member_key_id());
        }
        Err(other) => panic!("unexpected error {other}"),
        Ok(_) => panic!("enrolled despite a member key mismatch"),
    }
    // The genuine key from the member's browser enrolls (and every other
    // scenario enrolls this way too).
    let dev = w.enroll_device().await;
    assert_eq!(
        faro_service::enroll::key_fingerprint(&dev.enrollment.member_sign_pubkey),
        w.member_key_id()
    );
}

/// 8. Screen recording revoked while the service was stopped (before a
///    reboot, say) is still an urgent tamper event at the next start.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn permission_revoked_while_stopped_is_tamper_at_next_start() {
    let w = World::new().await;
    let mut dev = w.active_device(quiet_classifier()).await;
    dev.drive_until("a capture", |s| s.captures >= 1).await;
    dev.shutdown().await;

    dev.script.with(|s| s.permission = PermissionState::Denied);
    dev.start(quiet_classifier());
    dev.wait("tamper at start", |s| s.tamper_events >= 1).await;
    let seq = dev.upload_all().await;
    let ev = w.feed_event(&w.ally.session, &dev, seq).await;
    assert_eq!(ev.kind, EventKind::Tamper);
    assert_eq!(ev.urgency, Urgency::Urgent);
    let item = w.event_item(&w.ally.session, &dev, seq).await;
    let body: EventBody = serde_json::from_slice(
        &open_event(&item, &dev, seq, &w.ally.id, &w.ally.keys.enc).expect("ally opens it"),
    )
    .expect("EventBody");
    assert_eq!(
        body,
        EventBody::Tamper {
            signal: TamperSignal::PermissionRevoked {
                permission: "screen_recording".into(),
                never_granted: false,
            },
            account: None,
        }
    );
    dev.shutdown().await;
}

/// 9. Report-day rollover: crossing local midnight seals the finished day
///    `[start, midnight)` and starts the next period exactly at midnight.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn midnight_rollover_seals_the_day_and_starts_the_next() {
    use faro_core::Clock;
    use faro_service::runtime::journal::{day_start, DAY_MS};
    const MIN: i64 = 60_000;

    let w = World::new().await;
    // The instance names a zone this build doesn't know, so the device
    // keeps the fixed offset chosen below: no real zone has a midnight a
    // chosen number of seconds away.
    let mut settings = w.t.state.settings();
    settings.time_zone = "Test/Fixed_Offset".to_owned();
    w.t.state.set_settings(settings);
    let mut dev = w.enroll_device().await;
    // Choose the report UTC offset so local midnight is about 75 s of
    // device time away (well inside the harness's drive budget).
    let now = dev.clock.wall_ms();
    let mut off_min = ((DAY_MS - 75_000 - now).rem_euclid(DAY_MS) + MIN / 2) / MIN;
    if off_min > 12 * 60 {
        off_min -= 24 * 60;
    }
    dev.utc_offset_minutes = i32::try_from(off_min).expect("offset fits");
    let midnight = day_start(now, dev.utc_offset_minutes) + DAY_MS;
    assert!(
        (30_000..=120_000).contains(&(midnight - now)),
        "{}",
        midnight - now
    );

    dev.start(quiet_classifier());
    dev.wait("awaiting endorsement", |s| {
        s.phase == Phase::AwaitingEndorsement
    })
    .await;
    w.endorse(&dev).await;
    dev.wait("running", |s| {
        s.phase == Phase::Running && s.last_seq.is_some()
    })
    .await;
    // Most of the way in 1 s steps (quicker than the harness's 50 ms ones),
    // then the last stretch with the harness.
    while dev.clock.wall_ms() < midnight - 2_000 {
        dev.clock.advance(1_000);
        tokio::time::sleep(std::time::Duration::from_millis(3)).await;
    }
    dev.drive_until("the day's report", |s| s.reports_queued >= 1)
        .await;
    assert!(dev.clock.wall_ms() >= midnight);
    // A little of the new day, then a partial report for it at shutdown.
    dev.clock.advance(5_000);
    dev.shutdown().await;

    use sqlx::Row;
    let rows = sqlx::query(
        "SELECT period_start_ms, period_end_ms FROM reports WHERE device_id = $1 ORDER BY period_start_ms",
    )
    .bind(dev.enrollment.device_id.as_str())
    .fetch_all(w.t.state.db().pool())
    .await
    .expect("query reports");
    let periods: Vec<(i64, i64)> = rows
        .iter()
        .map(|r| {
            (
                r.try_get("period_start_ms").expect("start"),
                r.try_get("period_end_ms").expect("end"),
            )
        })
        .collect();
    assert_eq!(periods.len(), 2, "{periods:?}");
    assert!(periods[0].0 < midnight, "{periods:?}");
    assert_eq!(periods[0].1, midnight, "the day ends at midnight");
    assert_eq!(periods[1].0, midnight, "the next period starts at midnight");
    assert!(periods[1].1 > midnight);
}

/// 10. Uninstall (§3.7): with the service stopped, `goodbye` seals an urgent
///     `goodbye` to the ally, who is alerted by email. The device is retired:
///     its silence afterwards is not a missed check-in. While the service
///     runs, `goodbye` refuses (two writers would fork the chain).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn uninstall_goodbye_alerts_the_ally_and_retires_the_device() {
    let w = World::new().await;
    let mut dev = w.active_device(quiet_classifier()).await;
    dev.upload_all().await;

    let refused = dev.goodbye(Duration::ZERO).await;
    assert!(
        matches!(refused, Err(GoodbyeError::ServiceRunning { .. })),
        "{refused:?}"
    );

    dev.shutdown().await;
    let before = w.stored_seqs(&dev).await;
    w.t.notify_now().await;
    let mails_before = w.t.alert_mail_to(ALLY_EMAIL).len();

    let seq = match dev.goodbye(Duration::from_secs(1)).await {
        Ok(GoodbyeOutcome::Delivered { seq }) => seq,
        other => panic!("goodbye not delivered: {other:?}"),
    };
    let stored = w.stored_seqs(&dev).await;
    assert_eq!(
        i64::try_from(seq).expect("seq fits"),
        *stored.last().expect("stored"),
        "the goodbye is the last event"
    );
    assert_eq!(stored.len(), before.len() + 1, "{before:?} -> {stored:?}");

    let ev = w.feed_event(&w.ally.session, &dev, seq).await;
    assert_eq!(ev.kind, EventKind::Goodbye);
    assert_eq!(ev.urgency, Urgency::Urgent);
    let item = w.event_item(&w.ally.session, &dev, seq).await;
    let body: EventBody = serde_json::from_slice(
        &open_event(&item, &dev, seq, &w.ally.id, &w.ally.keys.enc).expect("ally opens it"),
    )
    .expect("EventBody");
    assert_eq!(
        body,
        EventBody::Goodbye {
            reason: GoodbyeReason::Uninstalled
        }
    );
    let alerts = w.alerts().await;
    assert!(
        alerts
            .iter()
            .any(|(kind, urgency, _)| kind == "goodbye" && urgency == "urgent"),
        "{alerts:?}"
    );
    w.t.notify_now().await;
    let mails = w.t.alert_mail_to(ALLY_EMAIL);
    assert!(mails.len() > mails_before, "the ally was emailed");
    for m in &mails[mails_before..] {
        assert!(m.subject.starts_with("Urgent:"), "{:?}", m.subject);
        assert_content_free(m, &[]);
    }

    // Long past the grace period: the goodbye was the alert.
    let grace_ms =
        i64::try_from(w.state().settings().liveness.grace_secs).expect("grace fits") * 1000;
    w.t.clock.advance_ms(grace_ms + 3_600_000);
    let s = faro_server::liveness::run_once(w.state(), w.started_ms)
        .await
        .expect("liveness pass");
    assert_eq!(s.missed, 0, "a retired device is not judged");
}

/// The outbox files in `dir` (the database and its journal).
fn outbox_files(dir: &std::path::Path) -> Vec<std::path::PathBuf> {
    std::fs::read_dir(dir)
        .expect("state dir")
        .flatten()
        .map(|e| e.path())
        .filter(|p| {
            p.file_name()
                .is_some_and(|n| n.to_string_lossy().starts_with("outbox.sqlite3"))
        })
        .collect()
}

/// 10a. After the state directory was put back to an older copy, the
///      goodbye is written at a seq the instance already holds another
///      event at, and refused. It is written again past the instance's head
///      and delivered (it used to end as `Queued`, and allies saw only a
///      missed check-in).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_goodbye_refused_at_a_held_seq_is_written_again() {
    let w = World::new().await;
    let mut dev = w.active_device(quiet_classifier()).await;
    dev.upload_all().await;
    dev.shutdown().await;
    let saved = tempfile::tempdir().expect("tempdir");
    for f in outbox_files(&dev.state_dir) {
        std::fs::copy(&f, saved.path().join(f.file_name().expect("name"))).expect("copy");
    }
    // More events the instance takes (a boot and a shutdown).
    dev.start(quiet_classifier());
    dev.wait("running", |s| {
        s.phase == Phase::Running && s.last_seq.is_some()
    })
    .await;
    dev.upload_all().await;
    dev.shutdown().await;
    let held = *w.stored_seqs(&dev).await.last().expect("stored");
    // The older copy comes back.
    for f in outbox_files(&dev.state_dir) {
        std::fs::remove_file(f).expect("remove");
    }
    for f in outbox_files(saved.path()) {
        std::fs::copy(&f, dev.state_dir.join(f.file_name().expect("name"))).expect("restore");
    }

    let seq = match dev.goodbye(Duration::from_secs(5)).await {
        Ok(GoodbyeOutcome::Delivered { seq }) => seq,
        other => panic!("goodbye not delivered: {other:?}"),
    };
    assert!(
        i64::try_from(seq).expect("fits") > held,
        "{seq} after {held}"
    );
    assert_eq!(
        w.feed_event(&w.ally.session, &dev, seq).await.kind,
        EventKind::Goodbye
    );
}

/// The event log lost from an approved computer: the service starts a new
/// one, and says so itself with an urgent `integrity_failure`, whatever the
/// instance adds when the chain moves past its head.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_lost_event_log_is_reported_not_silently_restarted() {
    let w = World::new().await;
    let mut dev = w.active_device(quiet_classifier()).await;
    dev.upload_all().await;
    dev.shutdown().await;
    for f in outbox_files(&dev.state_dir) {
        std::fs::remove_file(f).expect("remove");
    }
    dev.start(quiet_classifier());
    dev.wait("running again", |s| {
        s.phase == Phase::Running && s.tamper_events >= 1
    })
    .await;
    await_signal(
        &w,
        &dev,
        &TamperSignal::IntegrityFailure {
            component: faro_service::runtime::OUTBOX_MISSING.into(),
        },
    )
    .await;
    dev.shutdown().await;
}

/// What a computer says while the instance is out of reach, on a chain the
/// instance is ahead of (its event log was put back to an older copy, or
/// lost): the `tamper` event is written at a seq the instance holds another
/// event at, and refused there as a rewrite. It is written again past the
/// instance's head (it used to be dropped, and allies heard only what the
/// instance says about the chain). A lost log's own "event log missing"
/// takes this path whenever it is written before the first heartbeat's
/// answer.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_tamper_event_refused_at_a_held_seq_is_written_again() {
    let mut w = World::new().await;
    let mut dev = w.active_device(quiet_classifier()).await;
    dev.upload_all().await;
    dev.shutdown().await;
    let saved = tempfile::tempdir().expect("tempdir");
    for f in outbox_files(&dev.state_dir) {
        std::fs::copy(&f, saved.path().join(f.file_name().expect("name"))).expect("copy");
    }
    // More events the instance takes (a boot and a shutdown).
    dev.start(quiet_classifier());
    dev.wait("running", |s| {
        s.phase == Phase::Running && s.last_seq.is_some()
    })
    .await;
    dev.upload_all().await;
    dev.shutdown().await;
    let held = *w.stored_seqs(&dev).await.last().expect("stored");
    // The older copy comes back, and the computer starts out of reach.
    for f in outbox_files(&dev.state_dir) {
        std::fs::remove_file(f).expect("remove");
    }
    for f in outbox_files(saved.path()) {
        std::fs::copy(&f, dev.state_dir.join(f.file_name().expect("name"))).expect("restore");
    }
    w.stop_server().await;
    let said = TamperSignal::IntegrityFailure {
        component: "test: said while out of reach".into(),
    };
    dev.script.with(|s| s.tamper.push(said.clone()));
    dev.start(quiet_classifier());
    let st = dev
        .wait("the signal is written", |s| {
            s.phase == Phase::Running && s.tamper_events >= 1
        })
        .await;
    // Where the instance already holds another event: what this is about.
    let written = i64::try_from(st.last_seq.expect("committed")).expect("fits");
    assert!(written <= held, "{written} after {held}");

    w.start_server().await;
    let signals = await_signal(&w, &dev, &said).await;
    assert_eq!(
        signals.iter().filter(|s| **s == said).count(),
        1,
        "{signals:?}"
    );
    dev.shutdown().await;
}

/// 11. `goodbye` while the instance is unreachable writes nothing, so the
///     uninstaller can back out and restart the service with an unchanged
///     chain. A device its member never approved has nobody to tell.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn goodbye_writes_nothing_when_it_cannot_be_delivered() {
    let w = World::new().await;
    let pending = w.enroll_device().await;
    assert_eq!(
        pending.goodbye(Duration::ZERO).await.expect("goodbye"),
        GoodbyeOutcome::NotActivated
    );

    let mut dev = w.active_device(quiet_classifier()).await;
    dev.shutdown().await;
    let head = || {
        let o = faro_core::Outbox::open(
            dev.dir.path(),
            &dev.enrollment.instance_id,
            &dev.enrollment.device_id,
        )
        .expect("outbox");
        o.head().expect("head").next_seq
    };
    let next = head();

    w.gate.cut();
    let r = dev.goodbye(Duration::ZERO).await;
    assert!(matches!(r, Err(GoodbyeError::Unreachable(_))), "{r:?}");
    assert_eq!(head(), next, "nothing was written");

    // The service starts again on the same chain (the lock was released).
    dev.start(quiet_classifier());
    dev.wait("running again", |s| s.phase == Phase::Running)
        .await;
    dev.shutdown().await;
}

/// Records the packages the service asks it to install. With `reject`,
/// the package signature check rejects every package.
#[derive(Debug, Default)]
struct RecordingInstaller {
    calls: std::sync::Mutex<Vec<(String, Vec<u8>)>>,
    checked: std::sync::Mutex<Vec<String>>,
    reject: Option<String>,
}

impl faro_service::update::install::Installer for RecordingInstaller {
    fn check_package(
        &self,
        _package: &std::path::Path,
        target: &faro_update::TargetInfo,
        _installed: &faro_update::Version,
    ) -> Result<(), faro_service::update::signature::PackageCheckError> {
        self.checked.lock().unwrap().push(target.name.clone());
        match &self.reject {
            Some(r) => Err(faro_service::update::signature::PackageCheckError::Rejected(r.clone())),
            None => Ok(()),
        }
    }

    fn install(
        &self,
        package: &std::path::Path,
        target: &faro_update::TargetInfo,
    ) -> Result<(), faro_service::update::install::InstallError> {
        let bytes = std::fs::read(package).expect("package on disk");
        self.calls
            .lock()
            .unwrap()
            .push((target.name.clone(), bytes));
        Ok(())
    }
}

const UPDATE_PKG: &str = "client/macos/aarch64/Faro-99.0.0.pkg";

/// An instance whose mirror holds release 99.0.0, and the project root that
/// signed it.
async fn world_with_an_update() -> (World, Vec<u8>) {
    use faro_update::testing::{Artifact, ToyProject, DAY_MS};
    use faro_update::TargetKind;
    let now = faro_core::Clock::wall_ms(&faro_core::SystemClock::new());
    let project_dir = tempfile::tempdir().unwrap();
    let mut project = ToyProject::new(now + 365 * DAY_MS);
    let root_file = project_dir.path().join("root.json");
    std::fs::write(&root_file, project.first_root()).unwrap();
    let release = project_dir.path().join("release");
    project
        .publish(
            &release,
            &[Artifact::new(
                UPDATE_PKG,
                TargetKind::Client,
                "macos",
                "aarch64",
                "99.0.0",
                b"new faro",
            )],
            now + 7 * DAY_MS,
        )
        .unwrap();

    let w = World::with_server_config(move |c| c.updates.root = Some(root_file)).await;
    w.state()
        .updates()
        .expect("mirror configured")
        .refresh_from(
            &faro_server::updates::upstream::Upstream::Dir(release),
            now,
            &faro_update::Channel::stable(),
            faro_server::updates::Prefetch::All,
        )
        .await
        .unwrap();
    (w, project.first_root())
}

fn update_overrides(
    root: Vec<u8>,
    installer: std::sync::Arc<RecordingInstaller>,
) -> faro_service::UpdateOverrides {
    faro_service::UpdateOverrides {
        root: Some(root),
        installer: Some(installer),
        spec: Some(faro_service::update::ClientSpec {
            platform: "macos".into(),
            arch: "aarch64".into(),
            os_version: None,
            installed: faro_update::Version::new(1, 0, 0),
        }),
        first_check: Some(Duration::ZERO),
        ..Default::default()
    }
}

/// Wait up to 30 s for `f`.
async fn within_30s(what: &str, f: impl Fn() -> bool) {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(30);
    while !f() {
        assert!(
            tokio::time::Instant::now() < deadline,
            "{what}: not within 30 s"
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

/// The running service checks its instance's mirror on its own, verifies
/// the release against the project root it ships with, and hands the
/// package to the installer. It does this before its member has endorsed
/// it, too: a computer waiting for activation still gets fixes.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_service_installs_an_update_from_its_instance() {
    let (w, root) = world_with_an_update().await;
    let mut dev = w.enroll_device().await;
    let installer = std::sync::Arc::new(RecordingInstaller::default());
    dev.updates = update_overrides(root, installer.clone());
    dev.start(quiet_classifier());
    dev.wait("awaiting endorsement", |s| {
        s.phase == Phase::AwaitingEndorsement
    })
    .await;
    within_30s("an install", || !installer.calls.lock().unwrap().is_empty()).await;
    assert_eq!(
        *installer.calls.lock().unwrap(),
        vec![(UPDATE_PKG.to_owned(), b"new faro".to_vec())]
    );
    assert_eq!(*installer.checked.lock().unwrap(), [UPDATE_PKG]);
    dev.shutdown().await;
}

/// A project-signed package that fails its own signature check (the
/// update keys leaked) is not installed, and allies get a tamper-class
/// integrity failure. It was rejected before activation; the event is
/// written once the device is active.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_rejected_update_package_is_reported_as_tamper() {
    let (w, root) = world_with_an_update().await;
    let mut dev = w.enroll_device().await;
    let installer = std::sync::Arc::new(RecordingInstaller {
        reject: Some("signed by team ZZZZZ99999, not ABCDE12345".into()),
        ..RecordingInstaller::default()
    });
    dev.updates = update_overrides(root, installer.clone());
    dev.start(quiet_classifier());
    dev.wait("awaiting endorsement", |s| {
        s.phase == Phase::AwaitingEndorsement
    })
    .await;
    within_30s("a package check", || {
        !installer.checked.lock().unwrap().is_empty()
    })
    .await;

    w.endorse(&dev).await;
    dev.wait("the tamper event", |s| {
        s.phase == Phase::Running && s.tamper_events >= 1
    })
    .await;
    let last = dev.upload_all().await;
    let mut found = Vec::new();
    for seq in 1..=last {
        let item = w.event_item(&w.member_session, &dev, seq).await;
        let body: EventBody = serde_json::from_slice(
            &open_event(&item, &dev, seq, &w.member, &w.member_keys.enc).expect("member opens"),
        )
        .expect("EventBody");
        if let EventBody::Tamper {
            signal: TamperSignal::IntegrityFailure { component },
            ..
        } = body
        {
            found.push(component);
        }
    }
    assert_eq!(
        found,
        ["update package 99.0.0: signed by team ZZZZZ99999, not ABCDE12345"]
    );
    assert!(
        installer.calls.lock().unwrap().is_empty(),
        "never installed"
    );
    dev.shutdown().await;
}

/// Stands in for ONNX Runtime: a classifier with the verified manifest
/// that finds nothing.
#[derive(Debug, Default)]
struct StandInRuntime;

struct StandIn(faro_detect::ModelInfo);

impl faro_detect::Classifier for StandIn {
    fn info(&self) -> &faro_detect::ModelInfo {
        &self.0
    }
    fn classify(
        &mut self,
        _frame: &faro_platform::Frame,
    ) -> Result<faro_detect::ImageScores, faro_detect::DetectError> {
        Ok(faro_detect::ImageScores::empty())
    }
}

impl faro_service::model::ModelRuntime for StandInRuntime {
    fn open(
        &self,
        model: faro_detect::VerifiedModel,
    ) -> Result<Box<dyn faro_detect::Classifier>, faro_detect::DetectError> {
        Ok(Box::new(StandIn(model.info().clone())))
    }
}

/// A model and a domain list published by the project reach the running
/// service through the real instance's mirror, and the detector switches
/// to them without a restart. The notices are written next to the others.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_service_switches_to_a_model_and_domain_list_from_its_instance() {
    use faro_update::testing::{Artifact, ToyProject, DAY_MS};
    use faro_update::TargetKind;
    let now = faro_core::Clock::wall_ms(&faro_core::SystemClock::new());
    let project_dir = tempfile::tempdir().unwrap();
    let mut project = ToyProject::new(now + 365 * DAY_MS);
    let root_file = project_dir.path().join("root.json");
    std::fs::write(&root_file, project.first_root()).unwrap();

    let weights = b"model weights".to_vec();
    let info = faro_detect::ModelInfo {
        name: "channel".into(),
        version: "2.0.0".into(),
        file: "channel.onnx".into(),
        input_size: faro_detect::InputSize {
            width: 8,
            height: 8,
        },
        resize: Default::default(),
        labels: vec!["nsfw".into()],
        mean: [0.0; 3],
        std: [1.0; 3],
        channel_order: faro_detect::ChannelOrder::Rgb,
        layout: faro_detect::TensorLayout::Nchw,
        input_scale: 1.0,
        output: faro_detect::OutputActivation::Probabilities,
        license: "CC0-1.0".into(),
        license_text: None,
        attribution: None,
        blake3: blake3::hash(&weights).to_hex().to_string(),
    };
    let model =
        faro_update::bundle::bundle_bytes(&serde_json::to_vec(&info).unwrap(), &weights).unwrap();
    let mut b = faro_detect::DomainCategorizerBuilder::new();
    b.add_domain("adult.test", faro_detect::Category::Adult)
        .unwrap();
    let list = b.build().unwrap().to_bytes();
    let manifest = serde_json::json!({
        "format": faro_detect::DOMAINS_MANIFEST_FORMAT,
        "notice": "Test list.",
        "version": "1.0.0",
        "bundle": {"file": "domains.bin", "bytes": list.len(),
                   "blake3": blake3::hash(&list).to_hex().to_string()},
        "domains": 1,
        "unapproved_included": false,
        "sources": [{"name": "test", "category": "adult", "format": "domains",
                     "license": "CC0-1.0", "approved": true, "origin": "test.txt",
                     "blake3": "0".repeat(64), "lines": 1, "domains": 1, "skipped": 0}],
        "license_texts": {},
    });
    let list =
        faro_update::bundle::bundle_bytes(&serde_json::to_vec(&manifest).unwrap(), &list).unwrap();
    let release = project_dir.path().join("release");
    project
        .publish(
            &release,
            &[
                Artifact::new(
                    "model/any/channel-2.0.0-stable.data",
                    TargetKind::Model,
                    "any",
                    "any",
                    "2.0.0",
                    &model,
                ),
                Artifact::new(
                    "blocklist/any/domains-1.0.0-stable.data",
                    TargetKind::Blocklist,
                    "any",
                    "any",
                    "1.0.0",
                    &list,
                ),
            ],
            now + 7 * DAY_MS,
        )
        .unwrap();
    let w = World::with_server_config(move |c| c.updates.root = Some(root_file)).await;
    w.state()
        .updates()
        .expect("mirror configured")
        .refresh_from(
            &faro_server::updates::upstream::Upstream::Dir(release),
            now,
            &faro_update::Channel::stable(),
            faro_server::updates::Prefetch::Selected,
        )
        .await
        .unwrap();

    let mut dev = w.enroll_device().await;
    let notices = project_dir.path().join("notices");
    dev.updates = faro_service::UpdateOverrides {
        model_runtime: Some(std::sync::Arc::new(StandInRuntime)),
        notices_dir: Some(notices.clone()),
        ..update_overrides(
            project.first_root(),
            std::sync::Arc::new(RecordingInstaller::default()),
        )
    };
    dev.start(quiet_classifier());
    dev.wait("awaiting endorsement", |s| {
        s.phase == Phase::AwaitingEndorsement
    })
    .await;
    assert_eq!(dev.status().model.as_deref(), Some("null 0"));
    w.endorse(&dev).await;
    dev.wait("the switch", |s| {
        s.phase == Phase::Running
            && s.model.as_deref() == Some("channel 2.0.0")
            && s.blocklist.as_deref() == Some("domains 1.0.0")
    })
    .await;
    let notice =
        std::fs::read_to_string(notices.join(faro_service::update::artifacts::MODEL_NOTICE))
            .unwrap();
    assert!(notice.contains("Image model channel 2.0.0"), "{notice}");
    assert!(notices
        .join(faro_service::update::artifacts::BLOCKLIST_NOTICE)
        .exists());
    dev.shutdown().await;
}

/// 12. A computer the instance already retired has nothing left to tell:
///     its member removed it (allies got `device_removed`), or the account
///     it reported to was deleted (allies got `account_deleted`). `goodbye`
///     writes nothing and reports that allies know, so the uninstaller goes
///     ahead instead of backing out.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn goodbye_from_a_retired_device_writes_nothing_and_lets_the_uninstall_go_on() {
    let w = World::new().await;
    let mut removed = w.active_device(quiet_classifier()).await;
    let mut deleted = w.active_device(quiet_classifier()).await;
    removed.shutdown().await;
    deleted.shutdown().await;
    let head = |dev: &Device| {
        faro_core::Outbox::open(
            dev.dir.path(),
            &dev.enrollment.instance_id,
            &dev.enrollment.device_id,
        )
        .expect("outbox")
        .head()
        .expect("head")
        .next_seq
    };

    // The member removes one computer in the web app.
    let r =
        w.t.call(
            axum::http::Method::DELETE,
            &format!("/v1/me/devices/{}", removed.enrollment.device_id),
            None,
            Some(&w.member_session),
        )
        .await;
    assert_eq!(r.status, StatusCode::NO_CONTENT, "{:?}", r.body);
    let next = head(&removed);
    assert_eq!(
        removed.goodbye(Duration::ZERO).await.expect("goodbye"),
        GoodbyeOutcome::AlreadyRetired(Retired::DeviceRemoved)
    );
    assert_eq!(head(&removed), next, "nothing was written");

    // The member deletes their account; once it is purged, the other
    // computer is refused too.
    let r =
        w.t.call(
            axum::http::Method::DELETE,
            "/v1/me",
            Some(serde_json::json!({ "confirm_email": MEMBER_EMAIL })),
            Some(&w.member_session),
        )
        .await;
    assert_eq!(r.status, StatusCode::ACCEPTED, "{:?}", r.body);
    // Skip the hold (the server tests cover it and the notice gate).
    sqlx::query("UPDATE users SET deletion_purge_after = $1 WHERE id = $2")
        .bind(w.t.clock_ms())
        .bind(w.member.as_str())
        .execute(w.state().db().pool())
        .await
        .expect("end the hold");
    assert!(faro_server::deletion::purge(w.state(), &w.member)
        .await
        .expect("purge"));
    let next = head(&deleted);
    assert_eq!(
        deleted.goodbye(Duration::ZERO).await.expect("goodbye"),
        GoodbyeOutcome::AlreadyRetired(Retired::AccountDeleted)
    );
    assert_eq!(head(&deleted), next, "nothing was written");
}

/// 13. A problem report (`faro-service diagnose`) from an active device
///     names its instance and says what the status says, and holds none of
///     the device's secrets or the accounts' email addresses.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_problem_report_names_the_instance_and_holds_no_secret() {
    use faro_core::clock::Clock;
    use faro_service::diagnose::{collect, Sources};
    let w = World::new().await;
    let mut dev = w.active_device(quiet_classifier()).await;
    let config = faro_service::Config {
        state_dir: dev.state_dir.clone(),
        ..Default::default()
    };
    let sources = Sources {
        config_file: dev.state_dir.join("service.toml"),
        service_log: None,
        agent_logs: Vec::new(),
        agent_log_notes: String::new(),
        lines: 100,
        listings: vec![dev.state_dir.clone()],
        system: false,
        agent_uid: None,
    };
    let report = collect(&config, &sources, dev.clock.wall_ms());
    let instance = url::Url::parse(&dev.enrollment.instance_url).expect("instance URL");
    let status = report.file("status.txt").expect("status.txt").contents();
    assert_eq!(
        report.instance_host.as_deref(),
        instance.host_str(),
        "status.txt:\n{status}"
    );
    assert!(
        status.contains(&format!("({})", dev.enrollment.instance_url)),
        "the instance's address stays:\n{status}"
    );
    assert!(
        status.contains(&dev.enrollment.device_id.to_string()),
        "{status}"
    );
    assert!(status.contains(&dev.fingerprint()), "{status}");

    let all = report.full_text();
    let key = dev
        .dir
        .read_secret(faro_service::state::DEVICE_KEY_FILE)
        .expect("read the key")
        .expect("a device key");
    // The key in the encodings Faro writes bytes in, and the token the
    // device signs in with.
    for (what, encoded) in [
        ("hex", hex::encode(&key[..])),
        ("base64url", faro_proto::encoding::b64_encode(&key[..])),
        ("device token", dev.enrollment.device_token.clone()),
    ] {
        assert!(
            !all.contains(&encoded),
            "the {what} of the device key or token is in the report"
        );
    }
    for email in [MEMBER_EMAIL, ALLY_EMAIL, ADMIN_EMAIL] {
        assert!(!all.contains(email), "{email} is in the report");
    }
    // #255: the computer's name goes too, on a Mac as on Windows.
    assert!(
        !all.contains(DEVICE_NAME),
        "the device name is in the report"
    );
    let files = report.file("files.txt").expect("files.txt").contents();
    assert!(files.contains("outbox.sqlite3"), "{files}");
    dev.shutdown().await;
}

/// #255: the wall clock set back while the service runs is urgent
/// `clock_manipulation` for allies, with the jump in it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn setting_the_clock_back_is_clock_manipulation() {
    let w = World::new().await;
    let mut dev = w.active_device(quiet_classifier()).await;
    let before = dev.status().tamper_events;
    dev.clock.jump_wall(-2 * 3_600_000);
    dev.drive_until("the jump reported", |s| s.tamper_events > before)
        .await;
    let signals = tamper_signals(&w, &dev).await;
    assert!(
        signals.iter().any(|s| matches!(
            s,
            TamperSignal::ClockManipulation { wall_delta_ms, .. } if *wall_delta_ms < -3_000_000
        )),
        "{signals:?}"
    );
    dev.shutdown().await;
}

/// #255: an `update-root.json` that doesn't load turns updates off and is
/// reported as an urgent `integrity_failure`; it no longer stops the
/// service from starting.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_unusable_update_root_turns_updates_off_not_the_service() {
    let w = World::new().await;
    let mut dev = w.enroll_device().await;
    dev.updates.root = Some(b"{ not a signed root".to_vec());
    dev.start(quiet_classifier());
    let st = dev
        .wait("awaiting endorsement", |s| {
            s.phase == Phase::AwaitingEndorsement
        })
        .await;
    assert!(!st.updates.enabled, "{st:?}");
    assert!(
        st.updates
            .disabled_reason
            .as_deref()
            .is_some_and(|r| r.contains("root of trust")),
        "{st:?}"
    );
    w.endorse(&dev).await;
    dev.wait("the root reported", |s| {
        s.phase == Phase::Running && s.tamper_events >= 1
    })
    .await;
    assert_eq!(
        tamper_signals(&w, &dev).await,
        vec![TamperSignal::IntegrityFailure {
            component: faro_service::runtime::UPDATE_ROOT_UNUSABLE.into()
        }]
    );
    dev.shutdown().await;
}
