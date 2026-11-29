//! The recipient manifest the instance serves at each upload (PROTOCOL.md
//! §5.1): one the phone refuses is kept for the member to see until one is
//! accepted again, and one that can't be fetched or read holds nothing
//! back.

mod support;

use faro_mobile::Tamper;
use support::{approved_phone, blocking, Phone, World};

async fn latest_version_row(w: &World) -> (i64, String) {
    sqlx::query_as(
        "SELECT version, manifest_json FROM member_manifests WHERE member_id = $1
         ORDER BY version DESC LIMIT 1",
    )
    .bind(w.member.as_str())
    .fetch_one(w.t.state.db().pool())
    .await
    .expect("latest manifest")
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_refused_manifest_is_shown_and_uploads_go_on() {
    let w = World::new().await;
    let phone = Phone::new();
    let (core, device) = approved_phone(&w, &phone).await;
    let v3 = w.remove_ally().await;
    let c = core.clone();
    let up = blocking(move || c.upload_pending().unwrap()).await;
    assert_eq!(up.manifest_version, Some(v3.body.version));
    assert!(up.warnings.is_empty(), "{:?}", up.warnings);
    let (v3_version, v3_json) = latest_version_row(&w).await;

    // The instance rolls the list back to the one before.
    sqlx::query("DELETE FROM member_manifests WHERE member_id = $1 AND version = $2")
        .bind(w.member.as_str())
        .bind(v3_version)
        .execute(w.t.state.db().pool())
        .await
        .unwrap();
    let c = core.clone();
    let (up, status, allies) = blocking(move || {
        c.record_tamper(Tamper::SettingsCleared).unwrap();
        let up = c.upload_pending().unwrap();
        (up, c.status().unwrap(), c.allies().unwrap())
    })
    .await;
    assert_eq!(
        up.pending_events, 0,
        "the event went out: {:?}",
        up.warnings
    );
    assert_eq!(up.manifest_version, Some(v3.body.version), "kept");
    assert!(
        up.warnings
            .iter()
            .any(|w| w.starts_with("recipient manifest refused")),
        "{:?}",
        up.warnings
    );
    let shown = status.manifest_warning.expect("the member is shown it");
    assert!(status.manifest_warning_at_ms.is_some());
    assert_eq!(allies.manifest_warning.as_deref(), Some(shown.as_str()));
    assert_eq!(allies.manifest_version, v3.body.version);

    // A process started later still sees it: it is stored, not in memory.
    let c = phone.core();
    let later = blocking(move || c.status().unwrap()).await;
    assert_eq!(later.manifest_warning.as_deref(), Some(shown.as_str()));

    // The instance serves the member's list again: the warning goes.
    sqlx::query(
        "INSERT INTO member_manifests (member_id, version, hash, manifest_json, received_at)
         VALUES ($1, $2, $3, $4, 0)",
    )
    .bind(w.member.as_str())
    .bind(v3_version)
    .bind(v3.body.reference().hash.to_prefixed_hex())
    .bind(v3_json)
    .execute(w.t.state.db().pool())
    .await
    .unwrap();
    let c = core.clone();
    let (up, status) = blocking(move || (c.upload_pending().unwrap(), c.status().unwrap())).await;
    assert!(up.warnings.is_empty(), "{:?}", up.warnings);
    assert_eq!(status.manifest_warning, None);
    assert_eq!(w.stored_seqs(&device).await.len(), 1);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_manifest_that_cant_be_read_holds_nothing_back() {
    let w = World::new().await;
    let phone = Phone::new();
    let (core, device) = approved_phone(&w, &phone).await;
    let version = latest_version_row(&w).await.0;
    sqlx::query(
        "UPDATE member_manifests SET manifest_json = '{\"not\": \"a manifest\"}'
         WHERE member_id = $1 AND version = $2",
    )
    .bind(w.member.as_str())
    .bind(version)
    .execute(w.t.state.db().pool())
    .await
    .unwrap();
    let c = core.clone();
    let (up, status) = blocking(move || {
        c.record_tamper(Tamper::SettingsCleared).unwrap();
        (c.upload_pending().unwrap(), c.status().unwrap())
    })
    .await;
    assert_eq!(up.pending_events, 0, "{:?}", up.warnings);
    assert!(
        up.warnings
            .iter()
            .any(|w| w.starts_with("recipient manifest not fetched")),
        "{:?}",
        up.warnings
    );
    assert_eq!(status.manifest_warning, None, "not a refusal");
    assert_eq!(w.stored_seqs(&device).await, [0]);
}
