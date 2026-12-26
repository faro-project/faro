//! Enrolling the computer from the agent, without Terminal (issue #62).
//!
//! Opening a `faro://enroll` link, or "Enroll this computer…" in the menu,
//! runs [`run_flow`] on a worker thread:
//!
//! 1. **Link.** From the link, or from a window with two fields (the link,
//!    or the instance address and the code). An opened link may come from
//!    any web page, so its host is shown first ([`link_screen`]), and the
//!    service looks nothing up until the person continues (#255: otherwise
//!    a page could make the root service fetch an address of its choosing).
//! 2. **Confirm.** The service looks the instance up (`Preview`); the person
//!    sees its name and address and the accounts that will be monitored,
//!    with the same sentences as `faro-service enroll`, and confirms.
//! 3. **Approve.** The agent creates an empty macOS authorization and sends
//!    it with `Enroll`. The service, as root, asks an administrator for
//!    their name and password in the system's own dialog, and enrolls only
//!    if they approve. The agent can't enroll by itself.
//! 4. **Result.** How the computer gets approved: with a link proof sent
//!    (PROTOCOL.md §5.3), by the page that made the link or with one click;
//!    otherwise after comparing the device key's fingerprint in the web app.
//!    And either "member key matched the link" or the member key's safety
//!    code, as the CLI shows; or what went wrong.
//!
//! The words on every screen come from the pure functions here, so they are
//! tested; the screens themselves are behind [`EnrollUi`] (AppKit in the
//! binary), and the authorization behind [`Authorizer`].

use faro_ipc::{EnrollDone, EnrollPreview, EnrollStatus, EnrollTarget, FailureKind};

/// A screen's title and text.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Screen {
    pub title: String,
    pub body: String,
}

impl Screen {
    fn new(title: impl Into<String>, body: impl Into<String>) -> Self {
        Screen {
            title: title.into(),
            body: body.into(),
        }
    }
}

/// The words of the window that asks for the link.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PasteScreen {
    pub title: String,
    pub body: String,
    pub first_label: String,
    pub first_placeholder: String,
    pub second_label: String,
    pub second_placeholder: String,
    pub ok: String,
    pub cancel: String,
}

/// Buttons of the confirm screen.
pub const ENROLL_BUTTON: &str = "Enroll";
pub const CANCEL_BUTTON: &str = "Cancel";
/// The button of [`link_screen`].
pub const CONTINUE_BUTTON: &str = "Continue";

/// The host an opened `faro://enroll?i=…` link names (its `i`, with
/// `https://` when it has no scheme), for [`link_screen`]. The service
/// checks the link again.
pub fn link_host(link: &str) -> Option<String> {
    let u = url::Url::parse(link.trim()).ok()?;
    let (_, i) = u.query_pairs().find(|(k, _)| k == "i")?;
    let i = if i.contains("://") {
        i.into_owned()
    } else {
        format!("https://{i}")
    };
    let host: String = url::Url::parse(&i)
        .ok()?
        .host_str()?
        .chars()
        .filter(|c| !c.is_control())
        .collect();
    (!host.is_empty()).then_some(host)
}

/// Before an opened link is looked up: the host it names, and that nothing
/// happens unless the person continues.
pub fn link_screen(host: Option<&str>) -> Screen {
    let body = match host {
        Some(h) => format!(
            "The link you opened names the Faro instance at {h}.\n\nContinue only if you \
             meant to enroll this computer there. Faro then looks the instance up and shows \
             you its name before anything changes."
        ),
        None => "The link you opened doesn't name a Faro address. Continue only if you meant \
                 to enroll this computer."
            .to_owned(),
    };
    Screen::new("Enroll this computer?", body)
}

/// The window that asks for the link, or the address and the code.
pub fn paste_screen() -> PasteScreen {
    PasteScreen {
        title: "Enroll this computer".into(),
        body: "Paste the enrollment link from the Computers page of your Faro web app. \
               Or type your Faro address and the code shown there."
            .into(),
        first_label: "Enrollment link or Faro address".into(),
        first_placeholder: "faro://enroll?\u{2026}  or  faro.example.org".into(),
        second_label: "Code (not needed with a link)".into(),
        second_placeholder: "ABCD-1234".into(),
        ok: "Continue".into(),
        cancel: CANCEL_BUTTON.into(),
    }
}

/// Turn the two fields into a target, or say what is missing. A link in
/// the first field wins; an address without a scheme gets `https://`. The
/// service checks everything again.
pub fn target_from_fields(first: &str, second: &str) -> Result<EnrollTarget, Screen> {
    let first = first.trim();
    let second = second.trim();
    if first.is_empty() {
        return Err(Screen::new(
            "Paste the link first",
            "Copy the enrollment link from the Computers page of your Faro web app and \
             paste it into the first field.",
        ));
    }
    if first
        .get(..5)
        .is_some_and(|p| p.eq_ignore_ascii_case("faro:"))
    {
        return Ok(EnrollTarget::Link(first.to_owned()));
    }
    if second.is_empty() {
        return Err(Screen::new(
            "Type the code too",
            "With a Faro address, also type the code the web app shows next to it.",
        ));
    }
    let instance = if first.contains("://") {
        first.to_owned()
    } else {
        format!("https://{first}")
    };
    Ok(EnrollTarget::Manual {
        instance,
        code: second.to_owned(),
    })
}

/// What `faro-service enroll` prints about the accounts
/// (`faro_service::accounts::enrollment_notice`), one sentence per line.
pub fn accounts_notice(accounts: Option<&[String]>, guest_enabled: bool) -> Vec<String> {
    let mut out = vec![
        "Faro will monitor every account on this computer, including accounts created later."
            .to_owned(),
    ];
    if let Some(names) = accounts.filter(|a| !a.is_empty()) {
        out.push(format!("Accounts: {}", names.join(", ")));
    }
    if guest_enabled {
        out.push(
            "The guest account is turned on, so anyone can use this computer without a \
             password. Consider turning it off (System Settings > Users & Groups)."
                .to_owned(),
        );
    }
    out.push("Everyone who uses this computer is told it is monitored when they log in.".into());
    out.push(
        "If websites are blocked, they are blocked for every account on this computer, and unblocking one waits first."
            .into(),
    );
    out
}

/// Confirm the instance before asking for approval.
pub fn confirm_screen(p: &EnrollPreview) -> Screen {
    let mut body = format!(
        "Address: {}\nThis computer will be called \u{201c}{}\u{201d}.\n\n",
        p.instance_url, p.device_name
    );
    body.push_str(&accounts_notice(p.accounts.as_deref(), p.guest_enabled).join("\n"));
    body.push_str(if cfg!(windows) {
        "\n\nOnly continue if this is your Faro instance. Next, an administrator of this \
         computer approves in the Windows prompt, and then answers a second box, \
         \"Faro: allow enrollment?\"."
    } else {
        "\n\nOnly continue if this is your Faro instance. Next, an administrator of this \
         computer types their name and password to approve."
    });
    Screen::new(
        format!(
            "Enroll this computer with \u{201c}{}\u{201d}?",
            p.instance_name
        ),
        body,
    )
}

/// After enrolling: how the computer gets approved in the web app. With a
/// link proof sent, no comparison is needed, but the computer can't tell
/// whether the page that made the link is still open, nor whether the web app
/// takes the proof, so the fingerprint is still there, last.
pub fn enrolled_screen(d: &EnrollDone) -> Screen {
    let member = if d.member_key_checked {
        "Your member key matched the link.".to_owned()
    } else {
        format!(
            "Also check that the web app shows this member key fingerprint: {}. If it shows a \
             different one, don't approve, and remove this computer in the web app.",
            d.member_fingerprint
        )
    };
    if d.link_proof_sent {
        return Screen::new(
            "This computer is enrolled",
            format!(
                "If the Faro page you made the link on is still open, it approves this computer \
                 by itself within a few seconds. Otherwise, open Computers in your Faro web app \
                 and choose Approve.\n\n{member}\n\nMonitoring starts once it is approved.\n\nIf \
                 the web app asks for a fingerprint, it is: {}",
                d.device_fingerprint
            ),
        );
    }
    Screen::new(
        "This computer is enrolled",
        format!(
            "Last step: approve it in your Faro web app, on the Computers page. Before you \
             approve, check that the web app shows this device key fingerprint for the new \
             computer:\n\n{}\n\n{member}\n\nMonitoring starts once you approve.",
            d.device_fingerprint
        ),
    )
}

/// The menu item on an enrolled computer.
pub fn already_enrolled_screen(s: &EnrollStatus) -> Screen {
    let with = match (&s.instance_name, &s.instance_url) {
        (Some(n), Some(u)) => format!(" with \u{201c}{n}\u{201d} ({u})"),
        (Some(n), None) => format!(" with \u{201c}{n}\u{201d}"),
        _ => String::new(),
    };
    let next = if s.endorsed {
        "It is approved and monitored."
    } else {
        "It is waiting for approval in your Faro web app, on the Computers page."
    };
    Screen::new(
        "This computer is already enrolled",
        format!("This computer is enrolled{with}. {next}"),
    )
}

/// The service didn't answer.
pub fn no_service_screen(detail: &str) -> Screen {
    with_detail(
        Screen::new(
            "Faro isn't answering",
            "The Faro service on this computer isn't answering. Restart the computer and \
             try again.",
        ),
        detail,
    )
}

/// Something went wrong before or while enrolling.
/// How an administrator enrolls the computer without the agent: macOS
/// `sudo` in Terminal; Windows an administrator terminal (the `&` is
/// PowerShell's call operator, needed to run a quoted path).
pub const ENROLL_COMMAND: &str = if cfg!(windows) {
    "& \"C:\\Program Files\\Faro\\faro-service.exe\" enroll --link '\u{2026}'"
} else {
    "sudo /Library/Faro/bin/faro-service enroll --link '\u{2026}'"
};
/// Where [`ENROLL_COMMAND`] is typed.
const ENROLL_COMMAND_WHERE: &str = if cfg!(windows) {
    "in Terminal (Admin)"
} else {
    "in Terminal"
};

/// The administrator's approval didn't happen (the UAC prompt was
/// cancelled, or the helper couldn't record it): nothing was sent to the
/// service, so this is not one of the service's failures.
pub fn not_approved_screen(detail: &str) -> Screen {
    with_detail(
        Screen::new(
            "Enrolling needs an administrator",
            "Nothing was changed. Choose Enroll again, and have an administrator of this \
             computer approve it.",
        ),
        detail,
    )
}

pub fn failure_screen(kind: FailureKind, detail: &str) -> Screen {
    let s = match kind {
        FailureKind::BadInput => Screen::new(
            "That link or code doesn't look right",
            "Copy the enrollment link again from the Computers page of your Faro web app, \
             or check the address and the code.",
        ),
        FailureKind::Unreachable => Screen::new(
            "Faro can't reach your instance",
            "Check that this computer is online and that the address is right, then try \
             again.",
        ),
        FailureKind::NotFaro => Screen::new(
            "That isn't a Faro instance this computer can use",
            "Check the address. If it is right, the instance may need a newer version of \
             Faro.",
        ),
        FailureKind::WrongCode => Screen::new(
            "The code didn't work",
            "Each code works once and expires. If you didn't use it yourself, someone else \
             may have: open Computers in your Faro web app and remove any device you don't \
             recognise. Then make a new one there and try again.",
        ),
        FailureKind::AlreadyEnrolled => {
            Screen::new("This computer is already enrolled", "Nothing was changed.")
        }
        FailureKind::NotApproved => Screen::new(
            "Not approved",
            "An administrator of this computer has to type their name and password to \
             approve. Nothing was changed. Try again when one can.",
        ),
        FailureKind::InstanceChanged => Screen::new(
            "The instance changed",
            "The instance answered differently from the one you confirmed. Nothing was \
             changed. Try again and check the name.",
        ),
        FailureKind::MemberKeyMismatch => Screen::new(
            "Enrollment stopped to keep you safe",
            "The instance answered with a member key that doesn't match your link, so it \
             may be trying to read your reports. Nothing was saved on this computer. If \
             the computer shows up in your web app, remove it, and tell whoever runs your \
             instance.",
        ),
        FailureKind::Busy => Screen::new(
            "Enrollment is already in progress",
            "Finish the other enrollment first.",
        ),
        FailureKind::Unavailable => Screen::new(
            "This computer can't be enrolled from here",
            format!(
                "Ask an administrator to enroll it {ENROLL_COMMAND_WHERE} with:\n{ENROLL_COMMAND}"
            ),
        ),
        FailureKind::Failed => Screen::new("Enrollment didn't work", "Please try again."),
    };
    with_detail(s, detail)
}

fn with_detail(mut s: Screen, detail: &str) -> Screen {
    let detail = detail.trim();
    if !detail.is_empty() {
        s.body.push_str("\n\nDetails: ");
        s.body.push_str(detail);
    }
    s
}

#[cfg(any(unix, windows))]
pub use flow::{enrollment_status, run_flow, Authorizer, EnrollUi, ANSWER_TIMEOUT, ENROLL_TIMEOUT};

#[cfg(any(unix, windows))]
mod flow {
    use super::*;
    use crate::ServiceTrust;
    use faro_ipc::ClientStream as UnixStream;
    use faro_ipc::{
        EnrollClientConnection, EnrollRequest, EnrollResponse, IpcClient, IpcError,
        AUTHORIZATION_LEN,
    };
    use std::any::Any;
    use std::path::Path;
    use std::time::Duration;

    /// How long `Status` and `Preview` may take (the service's network
    /// timeout is 30 s).
    pub const ANSWER_TIMEOUT: Duration = Duration::from_secs(90);
    /// How long `Enroll` may take: up to 5 minutes for an administrator,
    /// then the network.
    pub const ENROLL_TIMEOUT: Duration = Duration::from_secs(8 * 60);

    /// The screens. Every call blocks until the person answers.
    pub trait EnrollUi {
        /// The two fields, or `None` if cancelled.
        fn ask_target(&self, screen: &PasteScreen) -> Option<(String, String)>;
        /// `true` for `ok`.
        fn confirm(&self, screen: &Screen, ok: &str, cancel: &str) -> bool;
        /// A message; `problem` shows it as a warning.
        fn show(&self, screen: &Screen, problem: bool);
    }

    /// Creates the authorization sent with `Enroll`.
    pub trait Authorizer {
        /// The authorization's external form, and a value that keeps it
        /// alive: dropping it frees the authorization and destroys its
        /// rights.
        ///
        /// `instance_name` and `instance_url` are what the service showed
        /// the person in the preview they just confirmed. Windows passes
        /// them to the elevated approver, which shows them and binds the
        /// approval to them; macOS ignores them (its service shows the
        /// prompt itself).
        fn create(
            &self,
            instance_name: &str,
            instance_url: &str,
        ) -> Result<(Box<dyn Any>, [u8; AUTHORIZATION_LEN]), String>;
    }

    async fn ask(
        socket: &Path,
        trust: ServiceTrust,
        req: &EnrollRequest,
        timeout: Duration,
    ) -> Result<EnrollResponse, IpcError> {
        let verifier = trust.verifier();
        let mut conn: EnrollClientConnection<UnixStream> =
            IpcClient::connect_verified_typed(socket, &*verifier).await?;
        conn.send(req).await?;
        conn.recv_timeout(timeout, "the service's answer").await
    }

    /// Ask the service whether the computer is enrolled (`Status`, which
    /// changes nothing), for the status menu while the agent has no session
    /// connection. `Err` with a short reason when the service doesn't
    /// answer.
    pub async fn enrollment_status(
        socket: &Path,
        trust: ServiceTrust,
        timeout: Duration,
    ) -> Result<EnrollStatus, String> {
        let asked =
            tokio::time::timeout(timeout, ask(socket, trust, &EnrollRequest::Status, timeout));
        match asked.await {
            Ok(Ok(EnrollResponse::Status(s))) => Ok(s),
            Ok(Ok(EnrollResponse::Failed { kind, .. })) => Err(format!("refused ({kind:?})")),
            Ok(Ok(other)) => Err(format!("unexpected answer {}", other.kind())),
            Ok(Err(e)) => Err(e.to_string()),
            Err(_) => Err("no answer in time".to_owned()),
        }
    }

    /// Run the whole flow (see the module docs), blocking. `link` is the
    /// opened `faro:` link, or `None` from the menu. `socket` is the enroll
    /// socket (`faro_ipc::resolve_enroll_socket`), and `trust` who must be
    /// listening on it.
    pub fn run_flow(
        ui: &dyn EnrollUi,
        auth: &dyn Authorizer,
        socket: &Path,
        trust: ServiceTrust,
        link: Option<String>,
    ) {
        let rt = match tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
        {
            Ok(rt) => rt,
            Err(e) => {
                ui.show(&no_service_screen(&e.to_string()), true);
                return;
            }
        };
        let ask = |req: &EnrollRequest, timeout| rt.block_on(ask(socket, trust, req, timeout));
        let unexpected = |r: &EnrollResponse| {
            failure_screen(
                FailureKind::Failed,
                &format!("unexpected answer {}", r.kind()),
            )
        };

        let target = match link {
            Some(l) => {
                // Opened from anywhere: nothing is looked up until the
                // person has seen the host and continued.
                if !ui.confirm(
                    &link_screen(link_host(&l).as_deref()),
                    CONTINUE_BUTTON,
                    CANCEL_BUTTON,
                ) {
                    return;
                }
                EnrollTarget::Link(l)
            }
            None => {
                match ask(&EnrollRequest::Status, ANSWER_TIMEOUT) {
                    Ok(EnrollResponse::Status(s)) if s.enrolled => {
                        ui.show(&already_enrolled_screen(&s), false);
                        return;
                    }
                    Ok(EnrollResponse::Status(_)) => {}
                    Ok(EnrollResponse::Failed { kind, detail }) => {
                        ui.show(&failure_screen(kind, &detail), true);
                        return;
                    }
                    Ok(other) => {
                        ui.show(&unexpected(&other), true);
                        return;
                    }
                    Err(e) => {
                        ui.show(&no_service_screen(&e.to_string()), true);
                        return;
                    }
                }
                let paste = paste_screen();
                loop {
                    let Some((first, second)) = ui.ask_target(&paste) else {
                        return;
                    };
                    match target_from_fields(&first, &second) {
                        Ok(t) => break t,
                        Err(screen) => ui.show(&screen, true),
                    }
                }
            }
        };

        let preview = match ask(&EnrollRequest::Preview(target.clone()), ANSWER_TIMEOUT) {
            Ok(EnrollResponse::Preview(p)) => p,
            Ok(EnrollResponse::Failed { kind, detail }) => {
                ui.show(&failure_screen(kind, &detail), true);
                return;
            }
            Ok(other) => {
                ui.show(&unexpected(&other), true);
                return;
            }
            Err(e) => {
                ui.show(&no_service_screen(&e.to_string()), true);
                return;
            }
        };
        if !ui.confirm(&confirm_screen(&preview), ENROLL_BUTTON, CANCEL_BUTTON) {
            return;
        }

        let (hold, authorization) = match auth.create(&preview.instance_name, &preview.instance_url)
        {
            Ok(a) => a,
            Err(e) => {
                ui.show(&not_approved_screen(&e), true);
                return;
            }
        };
        let req = EnrollRequest::Enroll {
            target,
            confirmed_instance: preview.instance_id.clone(),
            confirmed_identity: preview.identity_key,
            authorization,
        };
        let answer = ask(&req, ENROLL_TIMEOUT);
        // Free the authorization (destroying any right in it) as soon as
        // the service has answered.
        drop(hold);
        match answer {
            Ok(EnrollResponse::Enrolled(done)) => ui.show(&enrolled_screen(&done), false),
            Ok(EnrollResponse::Failed { kind, detail }) => {
                ui.show(&failure_screen(kind, &detail), true)
            }
            Ok(other) => ui.show(&unexpected(&other), true),
            Err(e) => ui.show(&no_service_screen(&e.to_string()), true),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// #259: a cancelled UAC prompt showed the macOS `sudo` command.
    #[test]
    fn screens_name_this_platforms_command() {
        let by_hand = failure_screen(FailureKind::Unavailable, "");
        assert!(by_hand.body.contains(ENROLL_COMMAND));
        assert_eq!(by_hand.body.contains("sudo"), !cfg!(windows));
        let declined = not_approved_screen("the administrator approval was cancelled");
        assert!(!declined.body.contains("sudo") && !declined.body.contains("Terminal"));
        assert!(declined.body.contains("cancelled"));
    }

    fn preview() -> EnrollPreview {
        EnrollPreview {
            instance_name: "Sam's Faro".into(),
            instance_url: "https://faro.example.org/".into(),
            instance_id: "inst_a".into(),
            identity_key: [1; 32],
            device_name: "Laptop".into(),
            accounts: Some(vec!["alex".into(), "sam".into()]),
            guest_enabled: true,
            member_key_in_link: true,
        }
    }

    #[test]
    fn an_opened_link_shows_its_host_first() {
        let host = link_host("faro://enroll?i=https%3A%2F%2Ffaro.example.org%2F&c=ABCD-1234");
        assert_eq!(host.as_deref(), Some("faro.example.org"));
        assert_eq!(
            link_host("faro://enroll?c=x&i=faro.example.org").as_deref(),
            Some("faro.example.org")
        );
        assert_eq!(link_host("faro://enroll?c=x"), None);
        assert_eq!(link_host("not a link"), None);
        let s = link_screen(host.as_deref());
        assert!(s.body.contains("at faro.example.org."), "{}", s.body);
        assert!(link_screen(None).body.contains("doesn't name"));
    }

    #[test]
    fn fields_become_a_target() {
        assert_eq!(
            target_from_fields(" faro://enroll?i=x&c=y ", "ignored"),
            Ok(EnrollTarget::Link("faro://enroll?i=x&c=y".into()))
        );
        assert_eq!(
            target_from_fields("FARO://enroll?i=x&c=y", ""),
            Ok(EnrollTarget::Link("FARO://enroll?i=x&c=y".into()))
        );
        assert_eq!(
            target_from_fields("faro.example.org", " abcd-1234 "),
            Ok(EnrollTarget::Manual {
                instance: "https://faro.example.org".into(),
                code: "abcd-1234".into()
            })
        );
        assert_eq!(
            target_from_fields("http://localhost:8080", "ABCD-1234"),
            Ok(EnrollTarget::Manual {
                instance: "http://localhost:8080".into(),
                code: "ABCD-1234".into()
            })
        );
        assert!(target_from_fields("", "ABCD-1234").is_err());
        assert!(target_from_fields("faro.example.org", " ").is_err());
    }

    #[test]
    fn confirm_names_the_instance_and_every_account() {
        let s = confirm_screen(&preview());
        assert_eq!(
            s.title,
            "Enroll this computer with \u{201c}Sam's Faro\u{201d}?"
        );
        assert!(s.body.contains("Address: https://faro.example.org/"));
        assert!(s.body.contains("\u{201c}Laptop\u{201d}"));
        assert!(s.body.contains("every account on this computer"));
        assert!(s.body.contains("Accounts: alex, sam"));
        assert!(s.body.contains("guest account is turned on"));
        assert!(s.body.contains("administrator"));

        let mut p = preview();
        p.accounts = None;
        p.guest_enabled = false;
        let s = confirm_screen(&p);
        assert!(!s.body.contains("Accounts:") && !s.body.contains("guest"));
        assert!(s.body.contains("every account on this computer"));
    }

    #[test]
    fn result_shows_the_fingerprints_like_the_cli() {
        let mut d = EnrollDone {
            device_fingerprint: "0123456789abcdef".into(),
            member_fingerprint: "fedcba9876543210".into(),
            member_key_checked: true,
            link_proof_sent: false,
        };
        let s = enrolled_screen(&d);
        assert!(s.body.starts_with("Last step: approve it"), "{}", s.body);
        assert!(s.body.contains("Before you approve, check"), "{}", s.body);
        assert!(s.body.contains("0123456789abcdef"));
        assert!(s.body.contains("member key matched the link"));
        assert!(!s.body.contains("fedcba9876543210"));
        d.member_key_checked = false;
        let s = enrolled_screen(&d);
        assert!(s.body.contains("fedcba9876543210"));
        assert!(s.body.contains("don't approve"));
    }

    #[test]
    fn with_a_link_proof_the_result_asks_for_no_comparison() {
        let mut d = EnrollDone {
            device_fingerprint: "0123456789abcdef".into(),
            member_fingerprint: "fedcba9876543210".into(),
            member_key_checked: true,
            link_proof_sent: true,
        };
        let s = enrolled_screen(&d);
        assert_eq!(s.title, "This computer is enrolled");
        assert_eq!(
            s.body,
            "If the Faro page you made the link on is still open, it approves this computer by \
             itself within a few seconds. Otherwise, open Computers in your Faro web app and \
             choose Approve.\n\nYour member key matched the link.\n\nMonitoring starts once it is \
             approved.\n\nIf the web app asks for a fingerprint, it is: 0123456789abcdef"
        );
        // The member key is a check of its own: a proof doesn't replace it.
        d.member_key_checked = false;
        let s = enrolled_screen(&d);
        assert!(s.body.contains("fedcba9876543210"), "{}", s.body);
        assert!(s.body.ends_with("0123456789abcdef"), "{}", s.body);
    }

    #[test]
    fn every_failure_has_words_and_keeps_the_detail() {
        use FailureKind::*;
        for kind in [
            BadInput,
            Unreachable,
            NotFaro,
            WrongCode,
            AlreadyEnrolled,
            NotApproved,
            InstanceChanged,
            MemberKeyMismatch,
            Busy,
            Unavailable,
            Failed,
        ] {
            let s = failure_screen(kind, "the detail");
            assert!(!s.title.is_empty() && !s.body.is_empty(), "{kind:?}");
            assert!(s.body.ends_with("Details: the detail"), "{kind:?}");
            assert!(!failure_screen(kind, " ").body.contains("Details"));
        }
        let wrong = failure_screen(WrongCode, "").body;
        assert!(wrong.contains("new one"));
        assert!(
            wrong.contains("remove any device you don't recognise"),
            "{wrong}"
        );
        assert!(failure_screen(NotApproved, "")
            .body
            .contains("Nothing was changed"));
    }

    #[test]
    fn already_enrolled_says_with_what() {
        let s = already_enrolled_screen(&EnrollStatus {
            enrolled: true,
            instance_name: Some("Sam's Faro".into()),
            instance_url: Some("https://faro.example.org/".into()),
            endorsed: false,
            link_proof_sent: false,
        });
        assert!(s
            .body
            .contains("\u{201c}Sam's Faro\u{201d} (https://faro.example.org/)"));
        assert!(s.body.contains("waiting for approval"));
    }
}
