//! The words of "Reach out to my allies…" on the status menu (GROUPS.md
//! §8.3): one tap tells the member's allies they're struggling.
//!
//! The flow, the same on macOS and Windows:
//!
//! 1. The menu item ([`MENU_ITEM`]) is enabled only while the agent is
//!    connected to the service ([`available`]), which means the computer
//!    is enrolled and approved, and no reach out is on its way.
//! 2. Choosing it asks first ([`CONFIRM`]): an urgent alert must not go out
//!    on a stray click. **Reach out** (the default button) sends it;
//!    **Choose who, or write a message…** opens the web app's Reach out
//!    dialog ([`web_reach_out_url`]) and sends nothing; **Cancel** does
//!    nothing.
//! 3. The agent asks the service (`AgentMsg::ReachOut`), which sends it to
//!    the instance once and never retries it, and answers with what
//!    happened (`ServiceMsg::ReachOutResult`). The person is told
//!    ([`told`]).
//!
//! The reach out carries no message: the computer holds no member keys.
//! Everything here is pure, so the words are tested here; the dialogs are
//! the platforms' (`faro_platform_macos::ui`, `faro_platform_windows::ui`).

use faro_ipc::status::ServicePhase;
use faro_ipc::WireReachOutOutcome;

use crate::status_menu::{web_app_url, Fix, Seen};

/// The menu item.
pub const MENU_ITEM: &str = "Reach out to my allies\u{2026}";

/// The question asked before anything is sent.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Confirm {
    pub title: &'static str,
    pub body: &'static str,
    /// The default button: sends the reach out.
    pub send: &'static str,
    /// Opens the web app's Reach out dialog; sends nothing.
    pub choose: &'static str,
    pub cancel: &'static str,
}

/// See [`Confirm`].
pub const CONFIRM: Confirm = Confirm {
    title: "Reach out to your allies?",
    body: "They'll get an urgent alert right away that you're reaching out. It carries no \
           message. They can answer in the Faro web app.",
    send: "Reach out",
    choose: "Choose who, or write a message\u{2026}",
    cancel: "Cancel",
};

/// The answer dialog's button that only closes it.
pub const OK: &str = "OK";
/// The answer dialog's button that opens the web app.
pub const OPEN_WEB_APP: &str = "Open the web app";

/// The menu item's state.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ReachOutItem {
    /// It can be chosen: the service is connected.
    pub enabled: bool,
    /// What **Choose who, or write a message…** opens, if the instance's
    /// address is known.
    pub choose_url: Option<String>,
}

/// Whether a reach out can be asked for: only while the service is
/// connected and running. The service opens the agent's socket only once
/// the computer is enrolled and approved, so connected means both.
pub fn available(seen: &Seen) -> bool {
    match seen {
        Seen::Connected(m) => {
            !matches!(m.phase, ServicePhase::ShuttingDown | ServicePhase::Stopped)
        }
        Seen::Starting | Seen::NotConnected(_) => false,
    }
}

/// The menu item for `seen`.
pub fn item(seen: &Seen) -> ReachOutItem {
    let url = match seen {
        Seen::Connected(m) => m.instance_url.as_str(),
        _ => "",
    };
    ReachOutItem {
        enabled: available(seen),
        choose_url: web_reach_out_url(url),
    }
}

/// The web app's Reach out dialog (`{instance}/?reach-out`, as
/// `faro_client::reach_out::web_reach_out_url` makes it), where the member
/// can choose who and write a message; `None` if the address isn't a web
/// address ([`web_app_url`]).
pub fn web_reach_out_url(instance_url: &str) -> Option<String> {
    web_app_url(instance_url, "?reach-out")
}

/// What happened to a reach out, as the person is told it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Answer {
    /// The service's answer.
    Outcome(WireReachOutOutcome),
    /// The connection to the service was lost before its answer came (or
    /// it never came), so the agent can't tell whether it was sent. Never
    /// "nothing was sent": the service may have sent it.
    Lost,
}

impl From<WireReachOutOutcome> for Answer {
    fn from(o: WireReachOutOutcome) -> Self {
        Answer::Outcome(o)
    }
}

/// What the person is told when the answer comes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Told {
    /// The dialog's heading.
    pub title: String,
    /// What to do next.
    pub body: String,
    /// Shown as a warning: nothing was sent, or it may not have been.
    pub warning: bool,
    /// The button that opens the web app (the label and the page), if the
    /// instance's address is known.
    pub open: Option<Fix>,
}

/// What to tell the person about `answer`. `instance_url` is the instance
/// the agent last heard of, for the button that opens the web app.
pub fn told(answer: Answer, instance_url: &str) -> Told {
    use WireReachOutOutcome as O;
    // The home page shows the reach out and who answered; the Reach out
    // dialog is for sending one from the web app instead.
    let (title, body, warning, page): (String, &str, bool, &str) = match answer {
        Answer::Outcome(O::Sent { recipients: 0 } | O::NoAllies) => (
            "You don't have any allies yet, so there's nobody to tell.".into(),
            "You can reach out to a group in the web app.",
            false,
            "?reach-out",
        ),
        Answer::Outcome(O::Sent { recipients: 1 }) => (
            "Sent. Your ally was told you're reaching out.".into(),
            "You'll see who answers in the web app.",
            false,
            "",
        ),
        Answer::Outcome(O::Sent { recipients }) => (
            format!("Sent. Your {recipients} allies were told you're reaching out."),
            "You'll see who answers in the web app.",
            false,
            "",
        ),
        Answer::Outcome(O::TooMany) => (
            "You've reached out 3 times in the last hour, the most Faro sends at once.".into(),
            "Try again later, or open the web app to see who answered.",
            false,
            "",
        ),
        Answer::Outcome(O::NotApproved) => (
            "This computer isn't approved yet, so it can't reach out for you.".into(),
            "Reach out from the web app instead.",
            true,
            "?reach-out",
        ),
        Answer::Outcome(O::NotAllowed) => (
            "Faro can't reach out for your account from this computer.".into(),
            "Open the web app to see why.",
            true,
            "",
        ),
        Answer::Outcome(O::Unreachable) => (
            "Couldn't reach your Faro instance. Nothing was sent.".into(),
            "Try again, or reach out from the web app.",
            true,
            "?reach-out",
        ),
        Answer::Lost => (
            "Faro lost touch with its service before it heard back, so it can't tell whether \
             your allies were told."
                .into(),
            "Open the web app to see whether your reach out was sent before you try again.",
            true,
            "",
        ),
    };
    Told {
        title,
        body: body.to_owned(),
        warning,
        open: web_app_url(instance_url, page).map(|url| Fix {
            label: OPEN_WEB_APP.to_owned(),
            url,
        }),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::status_menu::Enrollment;
    use faro_ipc::MemberStatus;

    const URL: &str = "https://faro.example.org/";

    fn whole(t: &Told) -> String {
        format!("{} {}", t.title, t.body)
    }

    #[test]
    fn the_question_offers_the_web_app_and_a_way_out() {
        assert_eq!(MENU_ITEM, "Reach out to my allies\u{2026}");
        assert_eq!(CONFIRM.title, "Reach out to your allies?");
        assert_eq!(
            CONFIRM.body,
            "They'll get an urgent alert right away that you're reaching out. It carries no \
             message. They can answer in the Faro web app."
        );
        assert_eq!(
            (CONFIRM.send, CONFIRM.choose, CONFIRM.cancel),
            (
                "Reach out",
                "Choose who, or write a message\u{2026}",
                "Cancel"
            )
        );
    }

    #[test]
    fn every_answer_is_told() {
        use WireReachOutOutcome as O;
        for (answer, words, warning, url) in [
            (
                O::Sent { recipients: 2 },
                "Sent. Your 2 allies were told you're reaching out. You'll see who answers in \
                 the web app.",
                false,
                "https://faro.example.org/",
            ),
            (
                O::Sent { recipients: 1 },
                "Sent. Your ally was told you're reaching out. You'll see who answers in the \
                 web app.",
                false,
                "https://faro.example.org/",
            ),
            (
                O::NoAllies,
                "You don't have any allies yet, so there's nobody to tell. You can reach out \
                 to a group in the web app.",
                false,
                "https://faro.example.org/?reach-out",
            ),
            (
                O::TooMany,
                "You've reached out 3 times in the last hour, the most Faro sends at once. Try \
                 again later, or open the web app to see who answered.",
                false,
                "https://faro.example.org/",
            ),
            (
                O::NotApproved,
                "This computer isn't approved yet, so it can't reach out for you. Reach out \
                 from the web app instead.",
                true,
                "https://faro.example.org/?reach-out",
            ),
            (
                O::NotAllowed,
                "Faro can't reach out for your account from this computer. Open the web app \
                 to see why.",
                true,
                "https://faro.example.org/",
            ),
            (
                O::Unreachable,
                "Couldn't reach your Faro instance. Nothing was sent. Try again, or reach out \
                 from the web app.",
                true,
                "https://faro.example.org/?reach-out",
            ),
        ] {
            let t = told(answer.into(), URL);
            assert_eq!(whole(&t), words, "{answer:?}");
            assert_eq!(t.warning, warning, "{answer:?}");
            let open = t.open.unwrap();
            assert_eq!(open.label, OPEN_WEB_APP);
            assert_eq!(open.url, url, "{answer:?}");
        }
        // The service never says it told nobody, but if it did, that's
        // having no allies.
        assert_eq!(
            told(O::Sent { recipients: 0 }.into(), URL),
            told(O::NoAllies.into(), URL)
        );
        assert_eq!(
            told(O::Sent { recipients: 40 }.into(), URL).title,
            "Sent. Your 40 allies were told you're reaching out."
        );
    }

    #[test]
    fn a_lost_answer_never_says_nothing_was_sent() {
        let t = told(Answer::Lost, URL);
        assert!(t.warning);
        assert!(t.title.contains("can't tell whether"), "{}", t.title);
        assert!(!whole(&t).contains("Nothing was sent"));
        assert_eq!(t.open.unwrap().url, "https://faro.example.org/");
    }

    #[test]
    fn without_an_address_there_is_no_web_app_button() {
        for bad in ["", "file:///etc/passwd", "javascript:alert(1)"] {
            assert_eq!(told(Answer::Lost, bad).open, None, "{bad:?}");
            assert_eq!(web_reach_out_url(bad), None, "{bad:?}");
        }
    }

    #[test]
    fn the_item_is_enabled_only_while_connected() {
        let running = MemberStatus {
            phase: ServicePhase::Running,
            instance_url: URL.into(),
            ..MemberStatus::default()
        };
        let i = item(&Seen::Connected(running.clone()));
        assert!(i.enabled);
        assert_eq!(
            i.choose_url.as_deref(),
            Some("https://faro.example.org/?reach-out")
        );
        for phase in [ServicePhase::ShuttingDown, ServicePhase::Stopped] {
            let s = Seen::Connected(MemberStatus {
                phase,
                ..running.clone()
            });
            assert!(!item(&s).enabled, "{phase:?}");
        }
        for s in [
            Seen::Starting,
            Seen::NotConnected(Enrollment::NotEnrolled),
            Seen::NotConnected(Enrollment::NoService),
            Seen::NotConnected(Enrollment::AwaitingApproval {
                name: "x".into(),
                url: URL.into(),
                link_proof_sent: false,
            }),
            Seen::NotConnected(Enrollment::Approved {
                name: "x".into(),
                url: URL.into(),
            }),
        ] {
            assert_eq!(item(&s), ReachOutItem::default(), "{s:?}");
        }
    }

    /// The same page `faro_client` (the iPhone and Android apps) opens.
    #[test]
    fn the_web_link_matches_the_clients() {
        for base in [
            "https://faro.example.org",
            "https://faro.example.org/",
            "https://h.example/faro",
            "https://h.example/faro/",
            "http://127.0.0.1:8080/",
        ] {
            let ours = web_reach_out_url(base).unwrap();
            let theirs = faro_client::reach_out::web_reach_out_url(&url::Url::parse(base).unwrap());
            assert_eq!(ours, theirs.as_str(), "{base}");
        }
    }
}
