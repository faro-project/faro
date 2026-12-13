//! The poll, the notification words, and push from the phone to Apple's
//! stand-in and back.

mod support;

use faro_ally::{Event, PushState};
use faro_proto::{EventKind, Urgency};
use std::sync::atomic::Ordering;
use support::*;

#[tokio::test]
async fn the_poll_counts_and_notifies_once() {
    let mut inst = instance(None).await;
    let app = App::desktop();
    let core = app.core();
    let id = signed_in(&core, &inst).await;

    // Nothing new since signing in.
    let s = core.summary_refresh().await;
    assert_eq!(s.len(), 1);
    assert!(s[0].ok);
    assert_eq!(s[0].account, id);
    let sam = s[0]
        .members
        .iter()
        .find(|m| !m.is_self)
        .expect("Sam is listed");
    assert_eq!((sam.urgent, sam.normal), (0, 0));
    assert!(app.events.notifications().is_empty());

    // A normal item counts and doesn't notify.
    inst.raise(EventKind::Flag, Urgency::Normal).await;
    let s = core.summary_refresh().await;
    assert_eq!(s[0].members.iter().find(|m| !m.is_self).unwrap().normal, 1);
    assert!(app.events.notifications().is_empty());

    // An urgent one notifies, with the email's words and nothing more.
    inst.raise(EventKind::Flag, Urgency::Urgent).await;
    app.events.clear();
    let s = core.summary_refresh().await;
    let sam = s[0].members.iter().find(|m| !m.is_self).unwrap().clone();
    assert_eq!((sam.urgent, sam.normal), (1, 1));
    let notes = app.events.notifications();
    assert_eq!(notes.len(), 1, "{notes:?}");
    let n = &notes[0];
    assert_eq!(n.account, id);
    assert_eq!(n.member_id, inst.member.as_str());
    assert_eq!(n.title, "Faro Ally");
    assert!(n
        .body
        .starts_with(&format!("Urgent: new alert for {} on ", sam.display_name)));
    assert!(n.body.ends_with(". Open Faro Ally to view."), "{}", n.body);
    assert!(
        !n.body.contains("secret") && !n.body.contains("https://"),
        "{}",
        n.body
    );
    assert!(matches!(
        app.events.all().last(),
        Some(Event::SummaryChanged(_))
    ));
    // The same words the email carries, with the app's name for the web's.
    let mail = inst.t.alert_mail_to(ALLY_EMAIL);
    assert!(
        mail.iter().any(|m| m
            .text
            .contains(&n.body.replace("Open Faro Ally to view.", ""))),
        "{:?} vs {}",
        mail.iter().map(|m| &m.text).collect::<Vec<_>>(),
        n.body
    );

    // Polling again says nothing new; `summary` needs no network.
    app.events.clear();
    core.summary_refresh().await;
    assert!(app.events.notifications().is_empty());
    assert_eq!(core.summary(), s);

    // A second urgent item: one more notification, counting both.
    inst.raise(EventKind::Flag, Urgency::Urgent).await;
    core.summary_refresh().await;
    let notes = app.events.notifications();
    assert_eq!(notes.len(), 1);
    assert_eq!(
        notes[0].body,
        format!(
            "Urgent: 2 new alerts for {}. Open Faro Ally to view.",
            sam.display_name
        )
    );

    // The person looks: counts start again, here and after a restart.
    core.summary_seen(&id).unwrap();
    let sam_now = core.summary()[0]
        .members
        .iter()
        .find(|m| !m.is_self)
        .unwrap()
        .clone();
    assert_eq!((sam_now.urgent, sam_now.normal), (0, 0));
    drop(core);
    let core = app.core();
    app.events.clear();
    let s = core.summary_refresh().await;
    let sam_now = s[0].members.iter().find(|m| !m.is_self).unwrap();
    assert_eq!((sam_now.urgent, sam_now.normal), (0, 0));
    assert!(app.events.notifications().is_empty());

    // Notifications off for the account: still counted, never shown.
    let a = core.account_set_notifications(&id, false).unwrap();
    assert!(!a.notifications);
    inst.raise(EventKind::Flag, Urgency::Urgent).await;
    let s = core.summary_refresh().await;
    assert_eq!(s[0].members.iter().find(|m| !m.is_self).unwrap().urgent, 1);
    assert!(app.events.notifications().is_empty());
    // Turning them back on doesn't replay what was missed.
    core.account_set_notifications(&id, true).unwrap();
    core.summary_refresh().await;
    assert!(app.events.notifications().is_empty());
}

#[tokio::test]
async fn a_failed_poll_keeps_the_last_counts() {
    let mut inst = instance(None).await;
    let app = App::desktop();
    let core = app.core();
    let id = signed_in(&core, &inst).await;
    inst.raise(EventKind::Flag, Urgency::Normal).await;
    assert!(core.summary_refresh().await[0].ok);
    drop(core);

    // The instance can't be reached.
    let gone = app.accounts_json().replace(&inst.url, "http://127.0.0.1:1");
    std::fs::write(app.dir.join("accounts.json"), gone).unwrap();
    let core = app.core();
    let s = core.summary_refresh().await;
    assert_eq!(s.len(), 1);
    assert!(!s[0].ok);
    // Unreachable is not "changed": the account is still usable.
    let a = &core.accounts_list().accounts[0];
    assert_eq!(a.problem, None);
    assert!(a.signed_in);
    assert_eq!(a.id, id);
}

#[tokio::test]
async fn a_computer_has_no_push() {
    let relay = relay().await;
    let inst = instance(Some(&relay.url)).await;
    let app = App::desktop();
    let core = app.core();
    let id = signed_in(&core, &inst).await;
    assert_eq!(
        core.accounts_list().accounts[0].push,
        PushState::Unavailable
    );
    assert_eq!(
        core.push_enable(&id).await.unwrap_err().code,
        "push_unavailable"
    );
    assert_eq!(inst.registrations().await, 0);
}

#[tokio::test]
async fn push_is_off_unless_the_instance_uses_this_apps_relay() {
    let relay = relay().await;
    let other_relay = relay_other().await;
    // No relay at all, and a relay that isn't the app's.
    for inst in [instance(None).await, instance(Some(&other_relay)).await] {
        let app = App::phone(&relay.url);
        let core = app.core();
        let id = signed_in(&core, &inst).await;
        assert_eq!(
            core.accounts_list().accounts[0].push,
            PushState::Unavailable
        );
        assert_eq!(
            core.push_enable(&id).await.unwrap_err().code,
            "push_unavailable"
        );
        // The person was never asked, and the relay never heard of it.
        assert_eq!(app.tokens.prompts.load(Ordering::SeqCst), 0);
        assert_eq!(inst.registrations().await, 0);
    }
}

async fn relay_other() -> String {
    relay().await.url
}

/// Signing in again as the same person (to confirm it's them) ends the old
/// session, and its push registration with it. Push stays on in the app,
/// and the next poll registers the phone for the new session.
#[tokio::test]
async fn push_stays_on_when_the_same_person_signs_in_again() {
    let relay = relay().await;
    let inst = instance(Some(&relay.url)).await;
    let app = App::phone(&relay.url);
    let core = app.core();
    let id = signed_in(&core, &inst).await;
    assert_eq!(core.push_enable(&id).await.unwrap().push, PushState::On);
    assert_eq!(inst.registrations().await, 1);
    let prompts = app.tokens.prompts.load(Ordering::SeqCst);

    core.signin_start(&id, ALLY_EMAIL).await.unwrap();
    let token = inst.mailed_token(ALLY_EMAIL).await;
    let a = core.signin_finish(&inst.pasted(&token)).await.unwrap();
    assert_eq!(a.push, PushState::On);
    assert_eq!(inst.app_sessions().await, 1);

    core.summary_refresh().await;
    assert_eq!(inst.registrations().await, 1);
    assert_eq!(core.accounts_list().accounts[0].push, PushState::On);
    // Without asking the person again.
    assert_eq!(app.tokens.prompts.load(Ordering::SeqCst), prompts);
}

#[tokio::test]
async fn push_from_the_phone_to_apple_and_back() {
    let relay = relay().await;
    let mut inst = instance(Some(&relay.url)).await;
    let app = App::phone(&relay.url);
    let core = app.core();
    let probe = core.instance_probe(&inst.url).await.unwrap();
    assert!(probe.push_relay);
    let id = signed_in(&core, &inst).await;

    // Off until the person turns it on.
    assert_eq!(core.accounts_list().accounts[0].push, PushState::Off);
    assert_eq!(inst.registrations().await, 0);
    inst.raise(EventKind::Flag, Urgency::Urgent).await;
    assert!(relay.apns.sent().is_empty());

    // The person says no to the system's question: nothing is registered.
    app.tokens.allow.store(false, Ordering::SeqCst);
    assert_eq!(
        core.push_enable(&id).await.unwrap_err().code,
        "permission_denied"
    );
    assert_eq!(inst.registrations().await, 0);
    app.tokens.allow.store(true, Ordering::SeqCst);

    let a = core.push_enable(&id).await.unwrap();
    assert_eq!(a.push, PushState::On);
    assert_eq!(inst.registrations().await, 1);
    // The instance holds a handle, never the phone's push address.
    let dump = sqlite_dump(&inst).await;
    assert!(dump.contains("fph1."), "{dump}");
    assert!(!dump.contains(APNS_TOKEN), "{dump}");
    // And the app keeps neither on disk.
    let disk = app.everything_on_disk();
    assert!(
        !disk.contains(APNS_TOKEN) && !disk.contains("fph1."),
        "{disk}"
    );

    // Sam's device raises something urgent: Apple's stand-in is asked to
    // show the fixed sentence on Pat's phone, once.
    inst.raise(EventKind::Flag, Urgency::Urgent).await;
    let sent = relay.apns.sent();
    assert_eq!(sent.len(), 1, "{sent:?}");
    assert_eq!(sent[0].target.token, APNS_TOKEN);
    assert!(sent[0].urgent);
    assert_eq!(
        faro_proto::push::fixed_text(true).1,
        "New urgent alert. Open Faro Ally to view."
    );
    inst.t.notify_now().await;
    assert_eq!(relay.apns.sent().len(), 1);

    // The system gives the phone a new push address: the next refresh
    // re-registers without asking the person anything.
    let prompts = app.tokens.prompts.load(Ordering::SeqCst);
    let new_token = APNS_TOKEN.replace("00fc", "11fc");
    *app.tokens.token.lock().unwrap() = new_token.clone();
    core.summary_refresh().await;
    assert_eq!(app.tokens.prompts.load(Ordering::SeqCst), prompts);
    assert_eq!(inst.registrations().await, 1);
    inst.raise(EventKind::Flag, Urgency::Urgent).await;
    assert_eq!(relay.apns.sent().last().unwrap().target.token, new_token);

    // The instance lost the registration (Apple said the address was gone):
    // the next refresh puts it back.
    sqlx::query("DELETE FROM push_registrations")
        .execute(inst.t.state.db().pool())
        .await
        .unwrap();
    core.summary_refresh().await;
    assert_eq!(inst.registrations().await, 1);

    // A handle a week old is replaced.
    let before = sqlite_dump(&inst).await;
    app.advance(8 * 24 * 3600 * 1000);
    core.summary_refresh().await;
    assert_ne!(sqlite_dump(&inst).await, before);

    // Off again: the instance forgets the handle, and nothing more is sent.
    let n = relay.apns.sent().len();
    let a = core.push_disable(&id).await.unwrap();
    assert_eq!(a.push, PushState::Off);
    assert_eq!(inst.registrations().await, 0);
    inst.raise(EventKind::Flag, Urgency::Urgent).await;
    assert_eq!(relay.apns.sent().len(), n);

    // Signing out ends push with the session.
    core.push_enable(&id).await.unwrap();
    assert_eq!(inst.registrations().await, 1);
    core.account_sign_out(&id).await.unwrap();
    assert_eq!(inst.registrations().await, 0);
    assert_eq!(core.accounts_list().accounts[0].push, PushState::Off);
}

/// The phone keeps a push address only while an account uses it. When the
/// last one turns push off the phone is told to give the address up (on
/// Android that deletes the FCM token), and it is told again at each
/// refresh, so a deletion that failed is retried.
#[tokio::test]
async fn the_phone_gives_its_push_address_up_when_no_account_uses_push() {
    let relay = relay().await;
    let inst = instance(Some(&relay.url)).await;
    let app = App::phone(&relay.url);
    let core = app.core();
    let id = signed_in(&core, &inst).await;
    let forgets = || app.tokens.forgets.load(Ordering::SeqCst);
    let handed_out = || app.tokens.handed_out.load(Ordering::SeqCst);

    // Before anyone turned push on, the phone was never asked for one.
    core.summary_refresh().await;
    assert_eq!(handed_out(), 0);

    // While an account uses push, the address is kept.
    core.push_enable(&id).await.unwrap();
    let kept = forgets();
    core.summary_refresh().await;
    assert_eq!(forgets(), kept);

    // Off for the only account: given up at once.
    core.push_disable(&id).await.unwrap();
    assert_eq!(forgets(), kept + 1);
    // The next refresh says so again, and doesn't ask for a new address.
    let asked = handed_out();
    core.summary_refresh().await;
    assert!(forgets() > kept + 1);
    assert_eq!(handed_out(), asked);

    // Signing out ends push as well: the refresh after it gives the
    // address up.
    core.push_enable(&id).await.unwrap();
    let kept = forgets();
    core.account_sign_out(&id).await.unwrap();
    core.summary_refresh().await;
    assert!(forgets() > kept);
}

/// Android wakes the app when it makes the push address, which is while
/// push is being turned on, and the wake refreshes. No account has push yet
/// at that moment, and the address must still be kept: giving it up there
/// deletes the address that is about to be registered, and the first push
/// to it finds it gone.
#[tokio::test]
async fn a_refresh_while_push_is_being_turned_on_keeps_the_address() {
    let relay = relay().await;
    let inst = instance(Some(&relay.url)).await;
    let app = App::phone(&relay.url);
    let core = app.core();
    let id = signed_in(&core, &inst).await;
    let forgets = || app.tokens.forgets.load(Ordering::SeqCst);

    app.tokens.hold.store(true, Ordering::SeqCst);
    let wake = async {
        // The phone has made the address; turning push on isn't done.
        while app.tokens.handed_out.load(Ordering::SeqCst) == 0 {
            tokio::time::sleep(std::time::Duration::from_millis(5)).await;
        }
        core.summary_refresh().await;
        let during = forgets();
        app.tokens.hold.store(false, Ordering::SeqCst);
        app.tokens.release.notify_one();
        during
    };
    let (enabled, during) = tokio::join!(core.push_enable(&id), wake);
    enabled.unwrap();
    assert_eq!(during, 0, "the address was given up while being registered");

    // Afterwards the account uses push, so it is kept as before.
    core.summary_refresh().await;
    assert_eq!(forgets(), 0);

    // And a refresh still gives it up once nothing uses it.
    core.push_disable(&id).await.unwrap();
    let before = forgets();
    core.summary_refresh().await;
    assert!(forgets() > before);
}

/// Every push registration row, as text.
async fn sqlite_dump(inst: &Instance) -> String {
    use sqlx::Row;
    sqlx::query("SELECT handle FROM push_registrations")
        .fetch_all(inst.t.state.db().pool())
        .await
        .unwrap()
        .iter()
        .map(|r| r.try_get::<String, _>(0).unwrap())
        .collect::<Vec<_>>()
        .join("\n")
}

#[tokio::test]
async fn a_relay_that_cannot_be_reached_turns_nothing_on() {
    let relay = relay().await;
    let inst = instance(Some("http://127.0.0.1:1")).await;
    // The app was built for the relay the instance names, but it is down.
    let app = App::phone("http://127.0.0.1:1");
    let core = app.core();
    let id = signed_in(&core, &inst).await;
    assert_eq!(core.accounts_list().accounts[0].push, PushState::Off);
    assert_eq!(
        core.push_enable(&id).await.unwrap_err().code,
        "relay_unreachable"
    );
    assert_eq!(core.accounts_list().accounts[0].push, PushState::Off);
    assert_eq!(inst.registrations().await, 0);
    drop(relay);
}

#[tokio::test]
async fn a_computer_hears_of_a_new_item_at_once() {
    let mut inst = instance(None).await;
    let app = App::desktop();
    let core = app.core();
    let id = signed_in(&core, &inst).await;
    core.summary_refresh().await;
    let live = {
        let core = core.clone();
        tokio::spawn(async move { core.live_run().await })
    };
    let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(5);
    while inst.t.state.live().open() == 0 {
        assert!(tokio::time::Instant::now() < deadline, "no live connection");
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }

    // No poll is run here: the hint brings the notification.
    app.events.clear();
    inst.raise(EventKind::Flag, Urgency::Urgent).await;
    let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(5);
    while app.events.notifications().is_empty() {
        assert!(tokio::time::Instant::now() < deadline, "no notification");
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    }
    let hints: Vec<_> = app
        .events
        .all()
        .into_iter()
        .filter_map(|e| match e {
            Event::Live(h) => Some(h),
            _ => None,
        })
        .collect();
    assert!(
        hints.iter().any(|h| h.account == id
            && h.kind == "feed"
            && h.member_id.as_deref() == Some(inst.member.as_str())),
        "{hints:?}"
    );
    live.abort();
}

#[tokio::test]
async fn a_notification_carries_a_link_that_opens_the_member() {
    let mut inst = instance(None).await;
    let app = App::desktop();
    let core = app.core();
    let id = signed_in(&core, &inst).await;
    core.summary_refresh().await;

    inst.raise(EventKind::Flag, Urgency::Urgent).await;
    app.events.clear();
    core.summary_refresh().await;
    let notes = app.events.notifications();
    assert_eq!(notes.len(), 1);
    let link = notes[0].link.clone();
    assert!(link.starts_with("faro-ally://open?"), "{link}");
    assert!(!link.contains("secret"), "{link}");

    // This run's own link, for the account that is open: no question asked.
    core.handle_link(&link).await;
    match core.take_pending_link() {
        Some(faro_ally::PendingLink::Open {
            account,
            member_id,
            confirm,
            ..
        }) => {
            assert_eq!(account, id);
            assert_eq!(member_id, inst.member.as_str());
            assert!(!confirm);
        }
        other => panic!("{other:?}"),
    }
    assert_eq!(core.take_pending_link(), None);

    // The same link with another nonce (from an earlier run, or made up by
    // someone): the person is asked first.
    let stale = link.replace(
        link.split("n=").nth(1).unwrap(),
        "00000000000000000000000000000000",
    );
    core.handle_link(&stale).await;
    assert!(matches!(
        core.take_pending_link(),
        Some(faro_ally::PendingLink::Open { confirm: true, .. })
    ));

    // A member this account doesn't list, or an instance the app doesn't
    // have: nothing happens.
    let nobody = link.replace(inst.member.as_str(), "usr_nobody");
    core.handle_link(&nobody).await;
    assert_eq!(core.take_pending_link(), None);
    let elsewhere = link.replace("i=", "i=https%3A%2F%2Fother.example%2F&x=");
    core.handle_link(&elsewhere).await;
    assert_eq!(core.take_pending_link(), None);
}
