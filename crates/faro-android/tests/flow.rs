//! Enrollment, approval, the embedded runtime and urgent signals against the
//! real instance (docs/ANDROID.md §8, §10).

mod support;

use faro_android::{
    AndroidTamper, ApprovalState, FaroAndroidError, LeaveOutcome, PermissionState, ReachOutResult,
};
use faro_proto::body::{EventBody, TamperSignal};
use faro_proto::{EventKind, Urgency};
use std::sync::Arc;
use support::{
    blocking, eventually, explicit, phone_core, phone_core_clocked, phone_core_with, FakePhone,
    World, WrongClock, DEVICE_NAME,
};

/// Enroll a phone with a link naming the member key and approve it.
async fn approved(
    w: &World,
    dir: &std::path::Path,
    phone: Arc<FakePhone>,
    classifier: Option<fn() -> Box<dyn faro_detect::Classifier>>,
) -> (Arc<faro_android::FaroAndroid>, String) {
    let core = phone_core(dir, phone, classifier);
    let link = w.link(Some(&w.member_key_id())).await;
    let c = core.clone();
    let enrolled = blocking(move || {
        c.preview_enrollment(link.clone())?;
        c.enroll(link, DEVICE_NAME.into())
    })
    .await
    .expect("enrolled");
    w.endorse(&enrolled.device_id, &enrolled.device_fingerprint)
        .await;
    let c = core.clone();
    assert_eq!(
        blocking(move || c.poll_approval()).await.unwrap(),
        ApprovalState::Active
    );
    (core, enrolled.device_id)
}

/// `link` with the secret the member's browser would add (`s`).
fn with_secret(w: &World, link: &str) -> String {
    let now = faro_core::Clock::wall_ms(&faro_core::SystemClock::new());
    let s = faro_crypto::make_link_secret(
        &w.member_keys.seed,
        faro_crypto::LinkPurpose::Enroll,
        &w.t.instance_id(),
        &w.member,
        now + 600_000,
        now,
    )
    .unwrap();
    format!("{link}&s={}", *s.to_text())
}

/// A link with a secret (`s`) sends a link proof, and the status then asks
/// for no comparison, also after the app restarts and while the runtime
/// waits. Without one, the member is told to compare.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_link_secret_makes_the_phone_send_a_proof() {
    let w = World::new().await;
    for sent in [true, false] {
        let tmp = tempfile::tempdir().unwrap();
        let phone = FakePhone::new();
        let core = phone_core(tmp.path(), phone.clone(), Some(explicit));
        let mut link = w.link(Some(&w.member_key_id())).await;
        if sent {
            link = with_secret(&w, &link);
        }
        let c = core.clone();
        let enrolled = blocking(move || {
            c.preview_enrollment(link.clone())?;
            c.enroll(link, DEVICE_NAME.into())
        })
        .await
        .expect("enrolls");
        assert_eq!(enrolled.link_proof_sent, sent);
        let check = |core: &faro_android::FaroAndroid| {
            let s = core.status();
            assert_eq!(s.headline, "Waiting for approval in the web app");
            let d = s.detail.unwrap();
            assert_eq!(d.contains("choose Approve"), sent, "{d}");
            assert_eq!(d.contains("the same key fingerprint"), !sent, "{d}");
        };
        check(&core);
        drop(core);
        let core = phone_core(tmp.path(), phone, Some(explicit));
        check(&core);
        core.start().unwrap();
        tokio::time::sleep(std::time::Duration::from_millis(500)).await;
        check(&core);
        let c = core.clone();
        blocking(move || c.stop()).await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn enrolls_as_android_monitors_and_uploads_urgent_tamper() {
    support::init_logging();
    let w = World::new().await;
    let tmp = tempfile::tempdir().unwrap();
    let phone = FakePhone::new();
    let core = phone_core(tmp.path(), phone.clone(), Some(explicit));

    // Not enrolled yet.
    let s = core.status();
    assert!(!s.enrolled && !s.active, "{s:?}");
    assert!(matches!(core.start(), Err(FaroAndroidError::State(_))));

    // Preview: the instance, and the member key the link names.
    let link = w.link(Some(&w.member_key_id())).await;
    let (c, l) = (core.clone(), link.clone());
    let preview = blocking(move || c.preview_enrollment(l)).await.unwrap();
    assert_eq!(preview.instance_url, w.url());
    assert!(!preview.instance_name.is_empty());
    assert_eq!(preview.member_fingerprint, Some(w.member_key_id()));

    // Enroll: registered as `android`, waiting for approval.
    let c = core.clone();
    let enrolled = blocking(move || c.enroll(link, DEVICE_NAME.into()))
        .await
        .unwrap();
    let c = core.clone();
    assert_eq!(
        blocking(move || c.poll_approval()).await.unwrap(),
        ApprovalState::Pending
    );
    let s = core.status();
    assert!(s.enrolled && !s.active, "{s:?}");
    assert_eq!(s.headline, "Waiting for approval in the web app");

    // The member approves (checking platform and fingerprint).
    w.endorse(&enrolled.device_id, &enrolled.device_fingerprint)
        .await;
    let c = core.clone();
    assert_eq!(
        blocking(move || c.poll_approval()).await.unwrap(),
        ApprovalState::Active
    );
    assert!(core.status().active);

    // Start (twice: idempotent). Frames flow, are classified and flagged,
    // and the events upload.
    core.start().unwrap();
    core.start().unwrap();
    let dev = enrolled.device_id.clone();
    let events = eventually("a flag on the instance", async || {
        let ev = w.events(&dev).await;
        ev.iter().any(|e| e.1 == EventKind::Flag).then_some(ev)
    })
    .await;
    assert_eq!(
        w.stored_kinds(&dev).await.first().map(|k| k.1.as_str()),
        Some("boot"),
        "{events:?}"
    );
    assert!(phone.with(|s| s.captured) >= 1);
    let flag = events.iter().find(|e| e.1 == EventKind::Flag).unwrap();
    match &flag.3 {
        EventBody::Flag(f) => {
            // The reduced origin is the only address that reaches a body.
            let url = f.browser.as_ref().and_then(|b| b.url.as_deref());
            assert_eq!(
                f.app.as_ref().map(|a| a.id.as_str()),
                Some("com.android.chrome")
            );
            assert_eq!(f.window_title, None);
            assert_eq!(url, Some("https://example.org/"), "{f:?}");
        }
        other => panic!("not a flag body: {other:?}"),
    }
    let s = core.status();
    assert_eq!(s.headline, "Monitoring", "{s:?}");
    assert!(s.active && s.problem.is_none());
    // The login notice went to the phone (§12).
    eventually("the notice", async || {
        (!phone.with(|s| s.notices.is_empty())).then_some(())
    })
    .await;

    // The device admin disable request: recorded and uploaded before
    // `report_tamper_now` returns, as an urgent tamper event.
    let c = core.clone();
    blocking(move || c.report_tamper_now(AndroidTamper::DeviceAdminDisableRequested)).await;
    let events = w.events(&dev).await;
    let tamper: Vec<_> = events.iter().filter(|e| e.1 == EventKind::Tamper).collect();
    assert_eq!(tamper.len(), 1, "{events:?}");
    assert_eq!(tamper[0].2, Urgency::Urgent);
    assert!(
        matches!(
            &tamper[0].3,
            EventBody::Tamper { signal: TamperSignal::PermissionRevoked { permission, never_granted: false }, .. }
                if permission == "device_admin"
        ),
        "{:?}",
        tamper[0].3
    );
    let stored = w.stored_seqs(&dev).await;
    assert_eq!(
        stored,
        (0..stored.len() as i64).collect::<Vec<_>>(),
        "an unbroken chain"
    );
    let kinds = w.alert_kinds().await;
    assert!(
        !kinds
            .iter()
            .any(|k| k == "chain_gap" || k == "invalid_signature"),
        "{kinds:?}"
    );

    // Context signals are for the report, never events.
    phone.with(|s| {
        s.tamper.push(AndroidTamper::BatteryOptimizationOn);
        s.tamper.push(AndroidTamper::UsbDebuggingOn);
    });
    eventually("the context polled", async || {
        phone.with(|s| s.tamper.is_empty()).then_some(())
    })
    .await;

    // Graceful stop: a shutdown event reaches the instance. Stopping again
    // does nothing.
    core.stop();
    core.stop();
    eventually("the shutdown event", async || {
        w.stored_kinds(&dev)
            .await
            .iter()
            .any(|k| k.1 == "shutdown")
            .then_some(())
    })
    .await;
    let events = w.events(&dev).await;
    assert_eq!(
        events.iter().filter(|e| e.1 == EventKind::Tamper).count(),
        1,
        "context signals are not tamper events: {events:?}"
    );

    // Start again after the stop: the runtime comes back on the same chain.
    core.start().unwrap();
    eventually("a second boot", async || {
        (w.stored_kinds(&dev)
            .await
            .iter()
            .filter(|k| k.1 == "boot")
            .count()
            >= 2)
            .then_some(())
    })
    .await;
    core.stop();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn accessibility_turned_off_is_one_urgent_permission_revoked() {
    support::init_logging();
    let w = World::new().await;
    let tmp = tempfile::tempdir().unwrap();
    let phone = FakePhone::new();
    let (core, dev) = approved(&w, tmp.path(), phone.clone(), None).await;
    core.start().unwrap();
    eventually("the runtime running", async || {
        (core.service_status()?.phase == faro_service::Phase::Running).then_some(())
    })
    .await;
    // Granted seen first, then off: the permission flips and Kotlin also
    // reports the edge. One signal, not two.
    eventually("the permission seen granted", async || {
        core.service_status()?
            .permissions
            .screen_recording
            .is_some()
            .then_some(())
    })
    .await;
    phone.with(|s| {
        s.permission = PermissionState::Denied;
        s.tamper.push(AndroidTamper::AccessibilityDisabled);
    });
    let revoked = eventually("permission_revoked on the instance", async || {
        let ev = w.events(&dev).await;
        let t: Vec<_> = ev
            .into_iter()
            .filter(|e| e.1 == EventKind::Tamper)
            .collect();
        (!t.is_empty()).then_some(t)
    })
    .await;
    assert!(matches!(
        &revoked[0].3,
        EventBody::Tamper { signal: TamperSignal::PermissionRevoked { permission, .. }, .. }
            if permission == "accessibility_service"
    ));
    assert_eq!(revoked[0].2, Urgency::Urgent);
    let s = eventually("the status says so", async || {
        let s = core.status();
        (s.problem.as_deref() == Some("accessibility_off")).then_some(s)
    })
    .await;
    assert_eq!(s.headline, "Accessibility is off");
    // Give a duplicate the time to arrive; none does.
    tokio::time::sleep(std::time::Duration::from_secs(2)).await;
    let c = core.clone();
    blocking(move || c.report_tamper_now(AndroidTamper::AccessibilityDisabled)).await;
    let n = w
        .events(&dev)
        .await
        .iter()
        .filter(|e| e.1 == EventKind::Tamper)
        .count();
    assert_eq!(n, 1, "one cause, one signal");
    core.stop();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn refuses_instances_too_old_for_android() {
    support::init_logging();
    let w = World::new().await;
    // The real instance's discovery document, claiming an older version.
    let wk = w.t.get("/.well-known/faro", None).await.body;
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (tx, rx) = std::sync::mpsc::channel::<String>();
    let versions = Arc::new(std::sync::Mutex::new(rx));
    let app = axum::Router::new().route(
        "/.well-known/faro",
        axum::routing::get(move || {
            let mut wk = wk.clone();
            let v = versions.lock().unwrap().try_recv().unwrap_or_default();
            wk["server_version"] = v.into();
            async move { axum::Json(wk) }
        }),
    );
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    let tmp = tempfile::tempdir().unwrap();
    let core = phone_core(tmp.path(), FakePhone::new(), None);
    let link = format!("http://{addr}/ ABCD-EFGH");
    for old in ["0.1.0-alpha.3", "0.0.9", "not a version", ""] {
        tx.send(old.to_owned()).unwrap();
        let (c, l) = (core.clone(), link.clone());
        let r = blocking(move || c.preview_enrollment(l)).await;
        match r {
            Err(FaroAndroidError::Instance(m)) => assert!(m.contains("too old"), "{m}"),
            other => panic!("{old}: {other:?}"),
        }
    }
    for ok in ["0.1.0-beta.1", "0.1.0", "1.2.3"] {
        tx.send(ok.to_owned()).unwrap();
        let (c, l) = (core.clone(), link.clone());
        let p = blocking(move || c.preview_enrollment(l)).await.unwrap();
        assert_eq!(p.member_fingerprint, None);
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn enroll_needs_the_preview_and_refuses_bad_input() {
    support::init_logging();
    let w = World::new().await;
    let tmp = tempfile::tempdir().unwrap();
    let core = phone_core(tmp.path(), FakePhone::new(), None);
    let link = w.link(None).await;
    let c = core.clone();
    let (no_preview, bad_link, bad_name) = blocking(move || {
        let a = c.enroll(link.clone(), DEVICE_NAME.into());
        let b = c.preview_enrollment("https://example.org/enroll".into());
        c.preview_enrollment(link.clone()).unwrap();
        let d = c.enroll(link, " padded ".into());
        (a, b, d)
    })
    .await;
    assert!(
        matches!(no_preview, Err(FaroAndroidError::Invalid(_))),
        "{no_preview:?}"
    );
    assert!(
        matches!(bad_link, Err(FaroAndroidError::Invalid(_))),
        "{bad_link:?}"
    );
    assert!(
        matches!(bad_name, Err(FaroAndroidError::Invalid(_))),
        "{bad_name:?}"
    );
    // A member key the link names but the instance doesn't have.
    let link = w.link(Some("0123456789abcdef")).await;
    let c = core.clone();
    let r = blocking(move || {
        c.preview_enrollment(link.clone())?;
        c.enroll(link, DEVICE_NAME.into())
    })
    .await;
    assert!(matches!(r, Err(FaroAndroidError::Integrity(_))), "{r:?}");
    assert!(!core.status().enrolled, "nothing is stored");
    // Enrolled once, not twice.
    let tmp2 = tempfile::tempdir().unwrap();
    let (core, _) = approved(&w, tmp2.path(), FakePhone::new(), None).await;
    let link = w.link(None).await;
    let c = core.clone();
    let again = blocking(move || {
        c.preview_enrollment(link.clone())?;
        c.enroll(link, DEVICE_NAME.into())
    })
    .await;
    assert!(
        matches!(again, Err(FaroAndroidError::State(_))),
        "{again:?}"
    );
}

/// An app built with the image model, whose model isn't in its data
/// directory (deleted, or never copied): an urgent `integrity_failure`.
/// A build without a model (the other tests) raises nothing.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_packaged_model_that_is_missing_is_an_urgent_integrity_failure() {
    support::init_logging();
    let w = World::new().await;
    let tmp = tempfile::tempdir().unwrap();
    let core = phone_core_with(tmp.path(), FakePhone::new(), None, true, false);
    let link = w.link(Some(&w.member_key_id())).await;
    let c = core.clone();
    let enrolled = blocking(move || {
        c.preview_enrollment(link.clone())?;
        c.enroll(link, DEVICE_NAME.into())
    })
    .await
    .expect("enrolled");
    w.endorse(&enrolled.device_id, &enrolled.device_fingerprint)
        .await;
    let c = core.clone();
    assert_eq!(
        blocking(move || c.poll_approval()).await.unwrap(),
        ApprovalState::Active
    );
    core.start().unwrap();
    let dev = enrolled.device_id.clone();
    let events = eventually("an integrity failure", async || {
        let ev = w.events(&dev).await;
        ev.iter().any(|e| e.1 == EventKind::Tamper).then_some(ev)
    })
    .await;
    let tamper = events.iter().find(|e| e.1 == EventKind::Tamper).unwrap();
    assert_eq!(tamper.2, Urgency::Urgent);
    assert!(
        matches!(
            &tamper.3,
            EventBody::Tamper {
                signal: TamperSignal::IntegrityFailure { .. },
                ..
            }
        ),
        "{:?}",
        tamper.3
    );
    core.stop();
}

/// An app built with the domain list, whose list is missing from its data
/// directory, or there but unloadable: one urgent `integrity_failure`
/// naming it, as a desktop package and an iPhone report it (#214).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_packaged_domain_list_missing_or_unusable_is_an_urgent_integrity_failure() {
    support::init_logging();
    let w = World::new().await;
    for (case, component) in [
        ("missing", "domain list (missing)"),
        ("unusable", "domain list (cannot load)"),
    ] {
        let tmp = tempfile::tempdir().unwrap();
        if case == "unusable" {
            let manifest = tmp.path().join(faro_android::android::DOMAINS_MANIFEST);
            std::fs::create_dir_all(manifest.parent().unwrap()).unwrap();
            std::fs::write(&manifest, b"{ not a manifest").unwrap();
        }
        let core = phone_core_with(tmp.path(), FakePhone::new(), None, false, true);
        let link = w.link(Some(&w.member_key_id())).await;
        let c = core.clone();
        let enrolled = blocking(move || {
            c.preview_enrollment(link.clone())?;
            c.enroll(link, DEVICE_NAME.into())
        })
        .await
        .expect("enrolled");
        w.endorse(&enrolled.device_id, &enrolled.device_fingerprint)
            .await;
        let c = core.clone();
        assert_eq!(
            blocking(move || c.poll_approval()).await.unwrap(),
            ApprovalState::Active
        );
        core.start().unwrap();
        let dev = enrolled.device_id.clone();
        let events = eventually("an integrity failure", async || {
            let ev = w.events(&dev).await;
            ev.iter().any(|e| e.1 == EventKind::Tamper).then_some(ev)
        })
        .await;
        let tamper: Vec<_> = events.iter().filter(|e| e.1 == EventKind::Tamper).collect();
        assert_eq!(tamper.len(), 1, "{case}: {events:?}");
        assert_eq!(tamper[0].2, Urgency::Urgent);
        assert!(
            matches!(
                &tamper[0].3,
                EventBody::Tamper {
                    signal: TamperSignal::IntegrityFailure { component: c },
                    ..
                } if c == component
            ),
            "{case}: {:?}",
            tamper[0].3
        );
        core.stop();
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn reaching_out_tells_the_allies_once_per_tap_and_stops_at_three_an_hour() {
    support::init_logging();
    let w = World::new().await;
    let tmp = tempfile::tempdir().unwrap();
    let phone = FakePhone::new();

    // Not enrolled: an error, nothing to open.
    let core = phone_core(tmp.path(), phone.clone(), None);
    let c = core.clone();
    assert!(matches!(
        blocking(move || c.reach_out()).await,
        Err(FaroAndroidError::State(_))
    ));
    assert!(matches!(
        core.web_reach_out_link(),
        Err(FaroAndroidError::State(_))
    ));

    // Enrolled, not yet approved: the instance says so, and sends nothing.
    let link = w.link(Some(&w.member_key_id())).await;
    let c = core.clone();
    let enrolled = blocking(move || {
        c.preview_enrollment(link.clone())?;
        c.enroll(link, DEVICE_NAME.into())
    })
    .await
    .unwrap();
    let c = core.clone();
    assert_eq!(
        blocking(move || c.reach_out()).await.unwrap(),
        ReachOutResult::NotApproved
    );
    assert_eq!(
        core.web_reach_out_link().unwrap(),
        format!("{}?reach-out", w.url())
    );

    // Approved: each tap is one request, three in an hour, then TooMany.
    w.endorse(&enrolled.device_id, &enrolled.device_fingerprint)
        .await;
    let c = core.clone();
    assert_eq!(
        blocking(move || c.poll_approval()).await.unwrap(),
        ApprovalState::Active
    );
    for _ in 0..3 {
        let c = core.clone();
        assert_eq!(
            blocking(move || c.reach_out()).await.unwrap(),
            ReachOutResult::Sent { recipients: 1 }
        );
    }
    let c = core.clone();
    assert_eq!(
        blocking(move || c.reach_out()).await.unwrap(),
        ReachOutResult::TooMany
    );
}

/// The member removes `device_id` in the web app (or refuses it while it
/// waits for approval: the same call).
async fn remove(w: &World, device_id: &str) {
    let r =
        w.t.call(
            axum::http::Method::DELETE,
            &format!("/v1/me/devices/{device_id}"),
            None,
            Some(&w.member_session),
        )
        .await;
    assert_eq!(r.status, axum::http::StatusCode::NO_CONTENT, "{:?}", r.body);
}

/// Preview and enroll with a fresh link.
async fn enroll(w: &World, core: &Arc<faro_android::FaroAndroid>) -> faro_android::EnrolledDevice {
    let link = w.link(Some(&w.member_key_id())).await;
    let c = core.clone();
    blocking(move || {
        c.preview_enrollment(link.clone())?;
        c.enroll(link, DEVICE_NAME.into())
    })
    .await
    .expect("enrolled")
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_removed_or_refused_phone_can_be_enrolled_again() {
    support::init_logging();
    let w = World::new().await;
    let tmp = tempfile::tempdir().unwrap();
    let phone = FakePhone::new();

    // Approved and running, then removed in the web app: the runtime is
    // refused and stops, and the enrollment is cleared.
    let (core, first) = approved(&w, tmp.path(), phone.clone(), None).await;
    core.start().unwrap();
    eventually("the first boot", async || {
        (!w.stored_kinds(&first).await.is_empty()).then_some(())
    })
    .await;
    remove(&w, &first).await;
    // Its next upload is refused (any event will do; heartbeats come at
    // most once a minute).
    let c = core.clone();
    blocking(move || c.report_tamper_now(AndroidTamper::DeviceAdminDisableRequested)).await;
    let s = eventually("the removal", async || {
        let s = core.status();
        (s.problem.as_deref() == Some("removed")).then_some(s)
    })
    .await;
    assert!(!s.active, "{s:?}");
    let dir = core.state_dir().to_owned();
    // The mark is written last: the enrollment record goes first, then the
    // other files, so waiting for the record alone races with the rest.
    eventually("the enrollment cleared", async || {
        dir.join(faro_android::android::RETIRED_FILE)
            .exists()
            .then_some(())
    })
    .await;
    assert!(!core.status().enrolled);
    assert!(!dir.join("enrollment.json").exists());
    assert!(!dir.join("device.key").exists());
    assert!(matches!(core.start(), Err(FaroAndroidError::State(_))));
    // Still shown as removed after the app restarts.
    drop(core);
    let core = phone_core(tmp.path(), phone.clone(), None);
    let s = core.status();
    assert_eq!(s.problem.as_deref(), Some("removed"));
    assert!(!s.enrolled);

    // Enrolled again with a new code and a new key.
    let second = enroll(&w, &core).await;
    assert_ne!(second.device_id, first);
    let s = core.status();
    assert!(s.enrolled && s.problem.is_none(), "{s:?}");
    assert!(!dir.join(faro_android::android::RETIRED_FILE).exists());

    // Refused while it waits for approval: cleared too, and it can enroll
    // a third time.
    remove(&w, &second.device_id).await;
    for _ in 0..2 {
        let c = core.clone();
        assert_eq!(
            blocking(move || c.poll_approval()).await.unwrap(),
            ApprovalState::Refused
        );
    }
    assert!(!core.status().enrolled);
    let third = enroll(&w, &core).await;
    w.endorse(&third.device_id, &third.device_fingerprint).await;
    let c = core.clone();
    assert_eq!(
        blocking(move || c.poll_approval()).await.unwrap(),
        ApprovalState::Active
    );
    core.start().unwrap();
    eventually("the third enrollment's boot", async || {
        w.stored_kinds(&third.device_id)
            .await
            .iter()
            .any(|k| k.1 == "boot")
            .then_some(())
    })
    .await;
    core.stop();
}

/// Leave Faro on purpose: monitoring stops, the allies get one urgent
/// goodbye, the enrollment is cleared and stays cleared after a restart,
/// and the phone can be enrolled again (#216).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn leaving_says_goodbye_and_clears_the_enrollment() {
    support::init_logging();
    let w = World::new().await;
    let tmp = tempfile::tempdir().unwrap();
    let phone = FakePhone::new();

    // Not enrolled: nothing to leave.
    let core = phone_core(tmp.path(), phone.clone(), None);
    let c = core.clone();
    assert_eq!(
        blocking(move || c.leave()).await.unwrap(),
        LeaveOutcome::NotEnrolled
    );
    drop(core);

    let (core, dev) = approved(&w, tmp.path(), phone.clone(), None).await;
    core.start().unwrap();
    eventually("the boot", async || {
        (!w.stored_kinds(&dev).await.is_empty()).then_some(())
    })
    .await;
    let c = core.clone();
    assert_eq!(
        blocking(move || c.leave()).await.unwrap(),
        LeaveOutcome::Told
    );
    let events = w.events(&dev).await;
    let goodbyes: Vec<_> = events
        .iter()
        .filter(|e| e.1 == EventKind::Goodbye)
        .collect();
    assert_eq!(goodbyes.len(), 1, "{events:?}");
    assert_eq!(goodbyes[0].2, Urgency::Urgent);
    let s = core.status();
    assert_eq!(s.problem.as_deref(), Some("left"), "{s:?}");
    assert!(!s.enrolled && !s.active);
    assert!(!core.state_dir().join("enrollment.json").exists());
    assert!(matches!(core.start(), Err(FaroAndroidError::State(_))));
    // Nothing follows the goodbye.
    let after = w.stored_seqs(&dev).await.len();
    tokio::time::sleep(std::time::Duration::from_millis(1500)).await;
    assert_eq!(w.stored_seqs(&dev).await.len(), after);
    drop(core);
    let core = phone_core(tmp.path(), phone.clone(), None);
    assert_eq!(core.status().problem.as_deref(), Some("left"));

    // Enrolled again, then left before approval: nobody to tell.
    enroll(&w, &core).await;
    assert!(core.status().enrolled);
    let c = core.clone();
    assert_eq!(
        blocking(move || c.leave()).await.unwrap(),
        LeaveOutcome::NotApproved
    );
    assert!(!core.status().enrolled);
}

/// PARITY.md §5 (RPT-4): the report is built from what the app gathered
/// and the core's own log, with the phone's name, people's names and every
/// host but the instance's taken out. Nothing is written by building it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_problem_report_is_redacted_and_names_only_the_instance() {
    let w = World::new().await;
    let dir = tempfile::tempdir().unwrap();
    let (core, _) = approved(&w, dir.path(), FakePhone::new(), None).await;

    // A log line, as the core would have written it on a phone.
    let mut log = faro_platform::corelog::open(dir.path()).unwrap();
    std::io::Write::write_all(
        &mut log,
        format!(
            "2026-12-12T10:00:00Z  INFO faro_service: heartbeat ok device={DEVICE_NAME}\n\
             2026-12-12T10:00:01Z  WARN faro_service: upload failed host=tracker.example.net\n"
        )
        .as_bytes(),
    )
    .unwrap();
    drop(log);

    let before: Vec<_> = walk(dir.path());
    let c = core.clone();
    let report = blocking(move || {
        c.problem_report(faro_android::ReportFacts {
            app_version: "0.6.1-beta.1".into(),
            status: format!("Monitoring is on\nThis phone: {DEVICE_NAME}\nMember: Sam Rivera"),
            permissions: "accessibility: on\ndevice admin: on".into(),
            system: "Android 16 (API 36)\nmodel: Pixel 7".into(),
            tamper: String::new(),
            private_people: vec!["Sam Rivera".into()],
        })
    })
    .await
    .expect("a report");
    assert_eq!(walk(dir.path()), before, "building a report writes nothing");

    assert!(report.file_name.starts_with("faro-report-") && report.file_name.ends_with(".zip"));
    let text = &report.full_text;
    assert!(text.contains("heartbeat ok"), "{text}");
    assert!(text.contains("accessibility: on"));
    assert!(text.contains("Pixel 7"));
    assert!(text.contains("core: "), "the core's own status is in it");
    for private in [DEVICE_NAME, "Rivera", "tracker.example.net"] {
        assert!(
            !text.contains(private),
            "{private} is still in the report:\n{text}"
        );
    }
    assert!(report.summary.contains("logs/faro-core.log"));

    // The zip holds the same files.
    let files = faro_platform::zipw::read_stored(&report.zip).expect("a readable zip");
    let names: Vec<&str> = files.iter().map(|(n, _)| n.as_str()).collect();
    for name in [
        "README.txt",
        "status.txt",
        "permissions.txt",
        "system.txt",
        "tamper.txt",
    ] {
        assert!(
            names.iter().any(|n| n.ends_with(name)),
            "{name} missing from {names:?}"
        );
    }
    for (name, bytes) in &files {
        let s = String::from_utf8_lossy(bytes);
        assert!(!s.contains(DEVICE_NAME) && !s.contains("Rivera"), "{name}");
    }
}

fn walk(dir: &std::path::Path) -> Vec<(std::path::PathBuf, u64)> {
    let mut out = Vec::new();
    let mut todo = vec![dir.to_path_buf()];
    while let Some(d) = todo.pop() {
        for e in std::fs::read_dir(&d).unwrap().flatten() {
            let p = e.path();
            if p.is_dir() {
                todo.push(p);
            } else {
                // Sizes change under a running core (its outbox, its lock);
                // which files exist is what must not change.
                out.push((p, 0));
            }
        }
    }
    out.sort();
    out
}

/// A phone whose clock is 20 minutes slow, or fast, is approved and runs:
/// the instance refuses requests stamped that far off (`401 clock_skew`),
/// but the core stamps them with the instance's time, learned from its
/// `Date` header. Before, a poll made a new client that forgot what the
/// last one learned, so every poll was refused and the phone waited for
/// approval for good. The status says the clock is wrong, how far and which
/// way, from the waiting screen on; the allies are told once it runs.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_phone_whose_clock_is_wrong_is_approved_runs_and_is_told() {
    support::init_logging();
    let w = World::new().await;
    for (off, words) in [
        (-20 * 60_000, "about 20 minutes slow"),
        (20 * 60_000, "about 20 minutes fast"),
    ] {
        let tmp = tempfile::tempdir().unwrap();
        let phone = FakePhone::new();
        let core = phone_core_clocked(
            tmp.path(),
            phone.clone(),
            Some(explicit),
            WrongClock::new(off),
        );
        let link = w.link(Some(&w.member_key_id())).await;
        let c = core.clone();
        let enrolled = blocking(move || {
            c.preview_enrollment(link.clone())?;
            c.enroll(link, DEVICE_NAME.into())
        })
        .await
        .expect("enrolled");
        // Waiting: every poll gets an answer, and the screen says why the
        // clock matters.
        for _ in 0..3 {
            let c = core.clone();
            assert_eq!(
                blocking(move || c.poll_approval()).await.unwrap(),
                ApprovalState::Pending
            );
        }
        let s = core.status();
        assert_eq!(s.headline, "Waiting for approval in the web app");
        let warning = s.clock_warning.expect("the clock is wrong");
        assert!(
            warning.starts_with(&format!("This phone's clock is {words}.")),
            "{warning}"
        );
        assert!(
            warning.contains("switch on the automatic date and time"),
            "{warning}"
        );

        // The app restarted while waiting: a core that has learned nothing
        // yet. Its first poll is refused for the clock, learns, and is sent
        // again within the same call.
        drop(core);
        let core = phone_core_clocked(
            tmp.path(),
            phone.clone(),
            Some(explicit),
            WrongClock::new(off),
        );
        assert!(core.status().clock_warning.is_none(), "nothing learned yet");
        w.endorse(&enrolled.device_id, &enrolled.device_fingerprint)
            .await;
        let c = core.clone();
        assert_eq!(
            blocking(move || c.poll_approval()).await.unwrap(),
            ApprovalState::Active
        );
        assert!(core.status().clock_warning.is_some());

        // Running: events reach the instance, the status still says so, and
        // the allies are told the clock is wrong.
        core.start().unwrap();
        let dev = enrolled.device_id.clone();
        let events = eventually("a flag on the instance", async || {
            let ev = w.events(&dev).await;
            ev.iter().any(|e| e.1 == EventKind::Flag).then_some(ev)
        })
        .await;
        let clock = events.iter().find(|e| {
            matches!(
                &e.3,
                EventBody::Tamper {
                    signal: TamperSignal::ClockManipulation { .. },
                    ..
                }
            )
        });
        assert!(clock.is_some(), "{events:?}");
        let s = core.status();
        assert!(s.active && s.problem.is_none(), "{s:?}");
        assert!(
            s.clock_warning
                .as_deref()
                .is_some_and(|w| w.contains(words)),
            "{s:?}"
        );
        core.stop();
    }
}
