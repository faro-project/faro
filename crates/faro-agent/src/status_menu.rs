//! The words of the menu-bar status menu (issue #89): what Faro is doing,
//! and what to do when something is wrong.
//!
//! The agent learns the state two ways:
//!
//! * **Connected** to the service: the service sends
//!   [`MemberStatus`] (`ServiceMsg::Status`), a view scoped to this
//!   session and this computer, after `Welcome` and whenever it changes.
//! * **Not connected**: the service only opens the agent's socket once the
//!   computer is enrolled and approved, so the agent asks the enroll
//!   socket's `Status` instead ([`Enrollment`]), which says whether the
//!   computer is enrolled and approved.
//!
//! [`status_menu`] and [`about`] turn that into text. They are pure
//! functions, so the text is tested here; the menu itself is AppKit
//! (`faro_platform_macos::ui`). Nothing here, and nothing on the menu,
//! changes what the service does: the menu has no way to stop monitoring,
//! pause or hide anything. The one thing it can ask the service for is a
//! reach out to the member's allies ([`crate::reach_out`]), enabled only
//! while the service is connected.
//!
//! **Website blocking** adds up to two lines under the status line
//! ([`StatusMenu::web`], BLOCKING.md §4 principle 7: never invisible): the
//! web filter ("Web filter: on, 12 sites", or off and why) and the unblocks
//! waiting ("1 unblock waiting (until tomorrow 21:04)"). They appear once
//! the computer has a block list, say it covers every account on the
//! computer (§18 D6) and never name a site. Like the status line they only
//! explain; none offers to change anything.

use faro_ipc::status::{clock_skew_words, instance_words as instance, CaptureState, ServicePhase};
use faro_ipc::{EnrollStatus, MemberStatus, WirePermissionState};
use faro_proto::body::FilterOffCause;

use crate::notice::SCREEN_RECORDING_OFF;
use crate::reach_out::{self, ReachOutItem};

/// What the agent knows of the service.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub enum Seen {
    /// Nothing yet: the agent has just started.
    #[default]
    Starting,
    /// The service's latest status for this session.
    Connected(MemberStatus),
    /// No session connection; what the enroll socket said.
    NotConnected(Enrollment),
}

/// The enroll socket's answer, when the agent can't connect to the service.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Enrollment {
    /// The computer is not enrolled: Faro monitors nothing.
    NotEnrolled,
    /// Enrolled, waiting for the member to approve it in the web app.
    /// `link_proof_sent`: the web app can do so without a comparison.
    AwaitingApproval {
        name: String,
        url: String,
        link_proof_sent: bool,
    },
    /// Enrolled and approved, but the agent's connection isn't up (the
    /// service is starting, or something is wrong).
    Approved { name: String, url: String },
    /// The service doesn't answer at all.
    NoService,
}

impl Enrollment {
    /// From the enroll socket's `Status`, or why it didn't answer.
    pub fn from_status(answer: Result<&EnrollStatus, &str>) -> Self {
        let Ok(s) = answer else {
            return Enrollment::NoService;
        };
        let name = s.instance_name.clone().unwrap_or_default();
        let url = s.instance_url.clone().unwrap_or_default();
        match (s.enrolled, s.endorsed) {
            (false, _) => Enrollment::NotEnrolled,
            (true, false) => Enrollment::AwaitingApproval {
                name,
                url,
                link_proof_sent: s.link_proof_sent,
            },
            (true, true) => Enrollment::Approved { name, url },
        }
    }
}

/// A menu item that fixes the problem: its title, and the URL it opens.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Fix {
    pub label: String,
    pub url: String,
}

/// The status part of the menu.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StatusMenu {
    /// The status line ("Monitoring", "Screen Recording is off").
    pub line: String,
    /// What it means and what to do, shown when the line is clicked.
    pub hint: Option<String>,
    /// The item that fixes it, if one can.
    pub fix: Option<Fix>,
    /// The instance's web app, for "Open Faro", if known.
    pub web_app: Option<String>,
    /// The line is a problem (shown as a warning).
    pub problem: bool,
    /// "Enroll this computer…" is offered: only for a computer that is not
    /// enrolled. Every other state (waiting for approval, approved and
    /// connected, the service missing, nothing known yet) hides it.
    pub enroll: bool,
    /// "Reach out to my allies…" ([`crate::reach_out`]).
    pub reach_out: ReachOutItem,
    /// Website blocking, under the status line: the web filter, then the
    /// unblocks waiting. Empty before the computer has a block list.
    pub web: Vec<WebLine>,
}

/// A line of the menu about website blocking. It always explains itself:
/// clicking it shows [`WebLine::hint`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WebLine {
    /// "Web filter: on, 12 sites".
    pub line: String,
    /// What it means and what to do.
    pub hint: String,
    /// The line is a problem (shown as a warning).
    pub problem: bool,
}

/// What the computer is called in the menu's words.
pub const COMPUTER: &str = if cfg!(windows) { "PC" } else { "Mac" };

/// Shown when the status line is clicked and nothing needs doing.
pub const NOTHING_TO_DO: &str = if cfg!(windows) {
    "Faro is working on this PC. There is nothing to do."
} else {
    "Faro is working on this Mac. There is nothing to do."
};

impl StatusMenu {
    /// What the line means and what to do, for when it is clicked.
    pub fn detail(&self) -> &str {
        self.hint.as_deref().unwrap_or(NOTHING_TO_DO)
    }
}

/// The About window's title.
pub const ABOUT_TITLE: &str = "About Faro";
/// Where the package installs the third-party notices
/// (`faro_platform_macos::pkg_layout::NOTICES_DIR`, on Windows
/// `faro_platform_windows::layout::NOTICES_DIR`).
pub const NOTICES_DIR: &str = if cfg!(windows) {
    r"C:\Program Files\Faro\notices"
} else {
    "/Library/Faro/notices"
};

/// The System Settings pane for Accessibility (macOS; Windows has no such
/// permission).
pub const ACCESSIBILITY_SETTINGS: &str =
    "x-apple.systempreferences:com.apple.preference.security?Privacy_Accessibility";

pub use faro_ipc::status::FAILING_AFTER;

/// The status menu for `seen`. `now_ms` and `utc_offset_secs` (local time
/// minus UTC) only format a pause's end.
pub fn status_menu(seen: &Seen, now_ms: i64, utc_offset_secs: i64) -> StatusMenu {
    let mut menu = match seen {
        Seen::Starting => plain("Connecting to the Faro service\u{2026}", None),
        Seen::Connected(m) => connected(m, now_ms, utc_offset_secs),
        Seen::NotConnected(e) => not_connected(e),
    };
    menu.reach_out = reach_out::item(seen);
    menu
}

fn plain(line: &str, hint: Option<String>) -> StatusMenu {
    StatusMenu {
        line: line.to_owned(),
        hint,
        fix: None,
        web_app: None,
        problem: false,
        enroll: false,
        reach_out: ReachOutItem::default(),
        web: Vec::new(),
    }
}

fn problem(line: impl Into<String>, hint: impl Into<String>) -> StatusMenu {
    StatusMenu {
        line: line.into(),
        hint: Some(hint.into()),
        fix: None,
        web_app: None,
        problem: true,
        enroll: false,
        reach_out: ReachOutItem::default(),
        web: Vec::new(),
    }
}

fn connected(m: &MemberStatus, now_ms: i64, offset: i64) -> StatusMenu {
    let name = instance(&m.instance_name);
    let stopping = matches!(m.phase, ServicePhase::ShuttingDown | ServicePhase::Stopped)
        || m.capture == Some(CaptureState::Stopped);
    let mut menu = if stopping {
        plain(
            "Faro is stopping",
            Some(format!(
                "The Faro service is stopping, for an update or a restart. It starts \
                     again by itself. If this lasts more than a few minutes, restart the \
                     {COMPUTER}."
            )),
        )
    } else if m.identity_mismatch {
        problem(
            format!("Faro stopped sending to {name}"),
            format!(
                "{name} doesn't have the identity this {COMPUTER} was enrolled with, so \
                 Faro sends it nothing. Your allies will see that this {COMPUTER} stopped \
                 checking in. Tell whoever runs your instance."
            ),
        )
    } else if m.screen_recording == Some(WirePermissionState::Denied) && cfg!(windows) {
        // Windows has no Screen Recording permission, so this is not
        // expected; still, never leave the member without words.
        problem(
            "Faro can't see the screen",
            "Faro can't see the screen, and your allies are told. Restart the PC. If it \
             still says so, tell whoever runs your instance.",
        )
    } else if m.screen_recording == Some(WirePermissionState::Denied) {
        StatusMenu {
            fix: Some(Fix {
                label: "Open Screen Recording Settings\u{2026}".to_owned(),
                url: SCREEN_RECORDING_OFF.url.to_owned(),
            }),
            ..problem(
                "Screen Recording is off",
                "Faro can't see the screen, and your allies are told. Open System Settings \
                 \u{2192} Privacy & Security \u{2192} Screen & System Audio Recording and switch \
                 on Faro Agent. If Faro Agent is not in the list, or it is on but this \
                 message stays (after Faro was reinstalled, for example), remove it with \
                 the \u{2212} button if it is there, then click + and add \"Faro Agent\" \
                 from the Faro folder on the startup disk.",
            )
        }
    } else if m.captures_failing() {
        problem(
            "Faro can't take screenshots",
            format!(
                "Screenshots keep failing on this {COMPUTER}, and your allies are told if \
                 this goes on. Restart the {COMPUTER}. If it still says so, tell whoever \
                 runs your instance."
            ),
        )
    } else if m.unreachable_since_ms.is_some() {
        problem(
            format!("Can't reach {name}"),
            format!(
                "Check that this {COMPUTER} is online. Faro keeps monitoring and keeps what \
                 it records on this {COMPUTER}, encrypted, and sends it once {name} answers. \
                 If this lasts, your allies see that this {COMPUTER} stopped checking in."
            ),
        )
    } else if m.capture == Some(CaptureState::Paused) {
        let line = match m.paused_until_ms {
            Some(until) => format!("Paused until {}", clock_time(until, now_ms, offset)),
            None => "Paused".to_owned(),
        };
        let hint = if m.paused_until_ms.is_some() {
            "Monitoring is paused, and your allies were told. It starts again by itself."
        } else {
            "Monitoring is paused, and your allies were told."
        };
        plain(&line, Some(hint.to_owned()))
    } else if m.capture == Some(CaptureState::NotStarted) {
        plain("Starting\u{2026}", None)
    } else if let Some(skew) = m.clock_skew_ms {
        problem(
            format!("This {COMPUTER}'s clock is wrong"),
            clock_hint(skew, &name),
        )
    } else if m.accessibility == Some(false) && cfg!(not(windows)) {
        StatusMenu {
            fix: Some(Fix {
                label: "Open Accessibility Settings\u{2026}".to_owned(),
                url: ACCESSIBILITY_SETTINGS.to_owned(),
            }),
            ..plain(
                "Monitoring",
                Some(
                    "Accessibility is off for Faro Agent, so Faro can't tell which website \
                     a browser shows. Open System Settings \u{2192} Privacy & Security \u{2192} \
                     Accessibility and switch on Faro Agent."
                        .to_owned(),
                ),
            )
        }
    } else if m.updates_failing {
        plain(
            "Monitoring",
            Some(
                "Faro couldn't check for updates. It tries again later. If this lasts, \
                 tell whoever runs your instance."
                    .to_owned(),
            ),
        )
    } else {
        plain("Monitoring", None)
    };
    menu.web_app = web_app_url(&m.instance_url, "");
    if !stopping {
        menu.web = web_lines(m, now_ms, offset);
    }
    menu
}

/// What the line says when the computer's clock is `skew_ms` off the
/// instance's (`MemberStatus::clock_skew_ms`). Monitoring goes on: the
/// service stamps its requests with the instance's time.
fn clock_hint(skew_ms: i64, name: &str) -> String {
    let settings = if cfg!(windows) {
        "Open Settings \u{2192} Time & language \u{2192} Date & time and switch on Set time \
         automatically."
    } else {
        "Open System Settings \u{2192} General \u{2192} Date & Time and switch on Set time and \
         date automatically."
    };
    format!(
        "This {COMPUTER}'s clock is {}. Faro keeps monitoring and allows for it when it talks \
         to {name}, but your allies will see that the clock is wrong, and other programs may \
         go wrong too. {settings}",
        clock_skew_words(skew_ms)
    )
}

/// "12 sites", "12 sites and 2 categories", "1 category": what the block
/// list blocks, in counts only. Never a site.
pub fn blocked_words(sites: u32, categories: u32) -> String {
    let n = |n: u32, one: &str, many: &str| format!("{n} {}", if n == 1 { one } else { many });
    match (sites, categories) {
        (0, 0) => "nothing yet".to_owned(),
        (s, 0) => n(s, "site", "sites"),
        (0, c) => n(c, "category", "categories"),
        (s, c) => format!(
            "{} and {}",
            n(s, "site", "sites"),
            n(c, "category", "categories")
        ),
    }
}

/// "24 hours", "1 hour".
fn hours(h: u32) -> String {
    format!("{h} hour{}", if h == 1 { "" } else { "s" })
}

/// The web filter line, then the unblocks waiting, for a computer that has
/// a block list; none without one (a member who blocks nothing sees nothing,
/// BLOCKING.md §18 P3).
fn web_lines(m: &MemberStatus, now_ms: i64, offset: i64) -> Vec<WebLine> {
    if m.block_list_version.is_none() {
        return Vec::new();
    }
    let mut out = vec![filter_line(m)];
    out.extend(unblocks_line(m, now_ms, offset));
    out
}

fn filter_line(m: &MemberStatus) -> WebLine {
    let delay = if m.unblock_delay_hours == 0 {
        String::new()
    } else {
        format!(
            " Taking a site off the list waits {} first.",
            hours(m.unblock_delay_hours)
        )
    };
    if m.filter_running {
        let hint = format!(
            "Faro blocks the sites on its block list on this {COMPUTER}, for every account on it, in every browser and app.{delay} Your allies are told when one is asked for."
        );
        return WebLine {
            line: format!(
                "Web filter: on, {}",
                blocked_words(m.sites_blocked, m.categories_blocked)
            ),
            hint,
            problem: false,
        };
    }
    let (line, hint) = match m.filter_off_cause {
        None => (
            "Web filter: starting".to_owned(),
            format!(
                "Faro is getting its web filter ready on this {COMPUTER}. That takes a moment \
                 after the {COMPUTER} starts or joins a network. If it lasts more than a few \
                 minutes, restart the {COMPUTER}, and if it still says so, tell whoever runs \
                 your instance."
            ),
        ),
        Some(FilterOffCause::DnsChanged) => (
            "Web filter: off, the network settings changed".to_owned(),
            format!(
                "Something changed this {COMPUTER}'s DNS settings, so its lookups no longer go \
                 through Faro's web filter. Faro keeps putting them back, and your allies are \
                 told. If you didn't change them, a VPN or network program may have. Tell \
                 whoever runs your instance if this stays."
            ),
        ),
        Some(FilterOffCause::EncryptedDns) => (
            "Web filter: off, encrypted DNS is on".to_owned(),
            format!(
                "Encrypted DNS (DNS over HTTPS) is switched on for this {COMPUTER}, in the \
                 network settings or in a browser, so lookups go around Faro's web filter. \
                 Your allies are told. Switch encrypted DNS off to bring the filter back."
            ),
        ),
        Some(FilterOffCause::ResolverDown) => (
            "Web filter: off, another program is in the way".to_owned(),
            format!(
                "Another program is using the network port Faro's web filter needs (port 53), \
                 so the filter can't start. Faro put this {COMPUTER}'s DNS back on its own \
                 servers so the internet keeps working, and your allies are told. Close that \
                 program, or restart the {COMPUTER}."
            ),
        ),
        Some(FilterOffCause::OtherVpn) => (
            "Web filter: off, a VPN is handling DNS".to_owned(),
            format!(
                "A VPN on this {COMPUTER} has taken over its DNS lookups, so they go around \
                 Faro's web filter. Your allies are told. Switching that VPN off brings the \
                 filter back."
            ),
        ),
        Some(_) => (
            "Web filter: off".to_owned(),
            format!(
                "Faro's web filter is off on this {COMPUTER}, and your allies are told. \
                 Restart the {COMPUTER}. If it still says so, tell whoever runs your instance."
            ),
        ),
    };
    WebLine {
        line,
        hint,
        // Starting up is no alarm; every reported cause is.
        problem: m.filter_off_cause.is_some(),
    }
}

/// "1 unblock waiting (until tomorrow 21:04)": what waits for the delay,
/// never what it unblocks. `None` when nothing waits.
fn unblocks_line(m: &MemberStatus, now_ms: i64, offset: i64) -> Option<WebLine> {
    let n = m.unblocks_waiting_ms.len();
    let soonest = *m.unblocks_waiting_ms.iter().min()?;
    let (word, these) = if n == 1 {
        ("unblock", "A site is")
    } else {
        ("unblocks", "Some sites are")
    };
    let when = if m.unblock_clock_paused {
        "on hold".to_owned()
    } else {
        let at = now_ms.saturating_add(i64::try_from(soonest).unwrap_or(i64::MAX));
        let next = if n == 1 { "" } else { "next " };
        format!("{next}until {}", when_words(at, now_ms, offset))
    };
    let hint = if m.unblock_clock_paused {
        format!(
            "{these} waiting to be unblocked, and your allies were told. The wait is on hold \
             until this {COMPUTER} reaches your instance again, and nothing is unblocked \
             before then."
        )
    } else {
        format!(
            "{these} waiting to be unblocked, and your allies were told. {} stays blocked \
             until its wait is over, whatever this {COMPUTER}'s clock says.",
            if n == 1 { "It" } else { "Each one" }
        )
    };
    Some(WebLine {
        line: format!("{n} {word} waiting ({when})"),
        hint,
        problem: false,
    })
}

/// [`clock_time`], with "tomorrow" for the next day.
fn when_words(at_ms: i64, now_ms: i64, utc_offset_secs: i64) -> String {
    let day = |ms: i64| (ms.div_euclid(1000) + utc_offset_secs).div_euclid(86_400);
    let time = clock_time(at_ms, now_ms, utc_offset_secs);
    if day(at_ms) - day(now_ms) == 1 {
        let hm = time.rsplit(' ').next().unwrap_or(&time);
        format!("tomorrow {hm}")
    } else {
        time
    }
}

fn not_connected(e: &Enrollment) -> StatusMenu {
    match e {
        Enrollment::NotEnrolled => StatusMenu {
            enroll: true,
            ..plain(
                "Not enrolled",
                Some(format!(
                    "Faro monitors nothing on this {COMPUTER} yet. To enroll it, create an \
                     enrollment code on the Computers page of your Faro web app, then choose \
                     Enroll this computer\u{2026} in this menu and paste the link."
                )),
            )
        },
        Enrollment::AwaitingApproval {
            name,
            url,
            link_proof_sent,
        } => {
            let computers = web_app_url(url, "computers");
            let how = if *link_proof_sent {
                format!(
                    "If the Faro page you made the link on is still open, it approves this \
                     {COMPUTER} by itself within a few seconds. Otherwise, open the Computers \
                     page of the web app and choose Approve. If it asks for a fingerprint, \
                     compare it with the one this {COMPUTER} showed. Monitoring starts once the \
                     computer is approved."
                )
            } else {
                format!(
                    "Open the Computers page of the web app, check that it shows the same code \
                     this {COMPUTER} showed, and approve the computer. Monitoring starts then."
                )
            };
            StatusMenu {
                fix: computers.clone().map(|url| Fix {
                    label: "Open the Computers Page\u{2026}".to_owned(),
                    url,
                }),
                web_app: web_app_url(url, ""),
                ..plain(
                    "Waiting for approval in the web app",
                    Some(format!(
                        "This {COMPUTER} is enrolled with {}. {how}",
                        instance(name)
                    )),
                )
            }
        }
        Enrollment::Approved { url, .. } => StatusMenu {
            web_app: web_app_url(url, ""),
            ..plain(
                "Connecting to the Faro service\u{2026}",
                Some(format!(
                    "If this lasts more than a few minutes, log out and back in, or restart \
                     the {COMPUTER}. Your allies are told if this account goes unmonitored."
                )),
            )
        },
        Enrollment::NoService => problem(
            "The Faro service isn't running",
            format!(
                "Restart the {COMPUTER}. If it still says so, tell whoever runs your instance."
            ),
        ),
    }
}

/// The page `page` of the web app at `instance_url`, if that is an
/// `https://` (or `http://`) address with nothing odd in it. The address
/// comes from the service, which took it from the enrollment, but the menu
/// opens it with the system's default handler, so it is checked anyway.
pub fn web_app_url(instance_url: &str, page: &str) -> Option<String> {
    let url = instance_url;
    let lower = url.to_ascii_lowercase();
    let rest = lower
        .strip_prefix("https://")
        .or_else(|| lower.strip_prefix("http://"))?;
    let host_end = rest.find('/').unwrap_or(rest.len());
    if host_end == 0
        || url.len() > 2048
        || url
            .chars()
            .any(|c| c.is_whitespace() || c.is_control() || matches!(c, '"' | '<' | '>' | '\\'))
    {
        return None;
    }
    let base = url.trim_end_matches('/');
    Some(if page.is_empty() {
        format!("{base}/")
    } else {
        format!("{base}/{page}")
    })
}

/// The About window: its title and text.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct About {
    pub title: String,
    pub body: String,
}

/// The About window for this agent (`agent_version`) and what it knows of
/// the service.
pub fn about(agent_version: &str, seen: &Seen) -> About {
    let mut lines = vec![format!("Faro Agent {agent_version}")];
    let (name, url) = match seen {
        Seen::Connected(m) => {
            if !m.service_version.is_empty() {
                lines.push(format!("Faro service {}", m.service_version));
            }
            (m.instance_name.as_str(), m.instance_url.as_str())
        }
        Seen::NotConnected(
            Enrollment::AwaitingApproval { name, url, .. } | Enrollment::Approved { name, url },
        ) => (name.as_str(), url.as_str()),
        _ => ("", ""),
    };
    match (name.trim().is_empty(), url.trim().is_empty()) {
        (false, false) => lines.push(format!("Instance: {name} ({url})")),
        (false, true) => lines.push(format!("Instance: {name}")),
        (true, false) => lines.push(format!("Instance: {url}")),
        (true, true) => lines.push("Instance: not enrolled".to_owned()),
    }
    lines.push(String::new());
    lines.push(
        "Faro is free software under the GNU AGPL, version 3 or later. It includes third-party \
         software, whose licences and notices are in "
            .to_owned()
            + NOTICES_DIR
            + ".",
    );
    About {
        title: ABOUT_TITLE.to_owned(),
        body: lines.join("\n"),
    }
}

/// The command that makes a problem report (`faro-service diagnose`,
/// DEVELOPMENT.md "Problem reports").
///
/// macOS: `sudo` in Terminal. Windows: in an administrator terminal (the
/// `&` is PowerShell's call operator, needed to run a quoted path).
pub const DIAGNOSE_COMMAND: &str = if cfg!(windows) {
    r#"& "C:\Program Files\Faro\faro-service.exe" diagnose"#
} else {
    "sudo /Library/Faro/bin/faro-service diagnose"
};

/// The "Report a problem…" window: how to make a report, and a button that
/// copies [`DIAGNOSE_COMMAND`]. It only explains: the agent asks the
/// service for nothing.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReportProblem {
    pub title: String,
    pub body: String,
    /// The button that copies `command`.
    pub copy: String,
    pub command: String,
}

/// The "Report a problem…" window.
pub fn report_problem() -> ReportProblem {
    let steps = if cfg!(windows) {
        format!(
            "1. Right-click Start and choose Terminal (Admin) or Windows PowerShell \
             (Admin).\n\
             2. Paste this command and press Enter:\n    {DIAGNOSE_COMMAND}\n\
             3. Approve the administrator prompt.\n"
        )
    } else {
        format!(
            "1. Open Terminal (in Applications \u{2192} Utilities).\n\
             2. Paste this command and press Return:\n    {DIAGNOSE_COMMAND}\n\
             3. Type an administrator's password when asked.\n"
        )
    };
    ReportProblem {
        title: "Report a problem".to_owned(),
        body: format!(
            "To get help, make a problem report: one file with what Faro is doing on this \
             {COMPUTER} and its recent logs, with private details such as web addresses and \
             window titles taken out.\n\n\
             {steps}\
             4. Faro lists what is in the report before it writes anything. Type s to read \
             all of it, y to write it, or n to stop.\n\n\
             The report is saved on your Desktop as faro-report-\u{2026}.zip. Send it to \
             whoever helps you with Faro, and say what went wrong and when."
        ),
        copy: "Copy Command".to_owned(),
        command: DIAGNOSE_COMMAND.to_owned(),
    }
}

/// `at_ms` as a local clock time ("15:40"), with the day when it isn't
/// today ("Tue 15:40", or "3 Dec 15:40" a week or more away).
pub fn clock_time(at_ms: i64, now_ms: i64, utc_offset_secs: i64) -> String {
    let local = |ms: i64| ms.div_euclid(1000) + utc_offset_secs;
    let (at, now) = (local(at_ms), local(now_ms));
    let (day, secs) = (at.div_euclid(86_400), at.rem_euclid(86_400));
    let time = format!("{:02}:{:02}", secs / 3600, secs % 3600 / 60);
    let days_away = day - now.div_euclid(86_400);
    if days_away == 0 {
        time
    } else if (1..7).contains(&days_away) {
        const WEEKDAYS: [&str; 7] = ["Thu", "Fri", "Sat", "Sun", "Mon", "Tue", "Wed"];
        // 1970-01-01 was a Thursday.
        format!("{} {time}", WEEKDAYS[day.rem_euclid(7) as usize])
    } else {
        const MONTHS: [&str; 12] = [
            "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
        ];
        let (_, month, dom) = civil_from_days(day);
        format!("{dom} {} {time}", MONTHS[(month - 1) as usize])
    }
}

/// (year, month 1–12, day 1–31) of a day count since 1970-01-01
/// (Howard Hinnant's `civil_from_days`).
fn civil_from_days(z: i64) -> (i64, i64, i64) {
    let z = z + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = yoe + era * 400 + i64::from(m <= 2);
    (y, m, d)
}

/// The local time's offset from UTC at `at_ms`, in seconds.
#[cfg(windows)]
pub fn local_utc_offset_secs(at_ms: i64) -> i64 {
    use windows::Win32::Foundation::{FILETIME, SYSTEMTIME};
    use windows::Win32::System::Time::{
        FileTimeToSystemTime, SystemTimeToFileTime, SystemTimeToTzSpecificLocalTime,
    };
    // FILETIME counts 100 ns from 1601; the Unix epoch is 11 644 473 600 s later.
    let ticks = (at_ms.saturating_add(11_644_473_600_000)).saturating_mul(10_000);
    let Ok(ticks) = u64::try_from(ticks) else {
        return 0;
    };
    let ft = FILETIME {
        dwLowDateTime: ticks as u32,
        dwHighDateTime: (ticks >> 32) as u32,
    };
    let mut utc = SYSTEMTIME::default();
    let mut local = SYSTEMTIME::default();
    // SAFETY: every pointer is valid for the call.
    let ok = unsafe {
        FileTimeToSystemTime(&ft, &mut utc).is_ok()
            && SystemTimeToTzSpecificLocalTime(None, &utc, &mut local).is_ok()
    };
    if !ok {
        return 0;
    }
    // Reading the local wall-clock fields as if they were UTC gives the
    // local time's FILETIME; the difference is the offset.
    let mut local_as_utc = FILETIME::default();
    // SAFETY: both pointers are valid for the call.
    if unsafe { SystemTimeToFileTime(&local, &mut local_as_utc) }.is_err() {
        return 0;
    }
    let ticks = |f: &FILETIME| (u64::from(f.dwHighDateTime) << 32) | u64::from(f.dwLowDateTime);
    (ticks(&local_as_utc) as i64 - ticks(&ft) as i64) / 10_000_000
}

#[cfg(unix)]
pub fn local_utc_offset_secs(at_ms: i64) -> i64 {
    let t: libc::time_t = (at_ms.div_euclid(1000)) as libc::time_t;
    // SAFETY: `tm` is plain data that `localtime_r` fills in; both
    // pointers are valid for the call.
    unsafe {
        let mut tm: libc::tm = std::mem::zeroed();
        if libc::localtime_r(&t, &mut tm).is_null() {
            return 0;
        }
        tm.tm_gmtoff
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn running() -> MemberStatus {
        MemberStatus {
            service_version: "0.1.0-beta.1".into(),
            phase: ServicePhase::Running,
            instance_name: "Sam's Faro".into(),
            instance_url: "https://faro.example.org/".into(),
            capture: Some(CaptureState::Active),
            screen_recording: Some(WirePermissionState::Granted),
            accessibility: Some(true),
            ..MemberStatus::default()
        }
    }

    fn menu(m: MemberStatus) -> StatusMenu {
        status_menu(&Seen::Connected(m), 0, 0)
    }

    #[test]
    fn monitoring() {
        let s = menu(running());
        assert_eq!(s.line, "Monitoring");
        assert_eq!(s.hint, None);
        assert_eq!(s.fix, None);
        assert!(!s.problem);
        assert_eq!(s.web_app.as_deref(), Some("https://faro.example.org/"));
        assert!(s.reach_out.enabled);
        assert_eq!(
            s.reach_out.choose_url.as_deref(),
            Some("https://faro.example.org/?reach-out")
        );
        // Idle, locked or another session at the screen: still monitoring.
        for capture in [
            Some(CaptureState::Idle),
            Some(CaptureState::Locked),
            Some(CaptureState::Asleep),
            None,
        ] {
            assert_eq!(
                menu(MemberStatus {
                    capture,
                    ..running()
                })
                .line,
                "Monitoring"
            );
        }
    }

    #[test]
    fn a_wrong_clock_says_how_far_which_way_and_what_to_do() {
        let s = menu(MemberStatus {
            clock_skew_ms: Some(-20 * 60_000),
            ..running()
        });
        assert_eq!(s.line, format!("This {COMPUTER}'s clock is wrong"));
        assert!(s.problem && s.fix.is_none());
        let settings = if cfg!(windows) {
            "Open Settings \u{2192} Time & language \u{2192} Date & time and switch on Set time \
             automatically."
        } else {
            "Open System Settings \u{2192} General \u{2192} Date & Time and switch on Set time \
             and date automatically."
        };
        assert_eq!(
            s.detail(),
            format!(
                "This {COMPUTER}'s clock is about 20 minutes slow. Faro keeps monitoring and \
                 allows for it when it talks to \u{201c}Sam's Faro\u{201d}, but your allies will see \
                 that the clock is wrong, and other programs may go wrong too. {settings}"
            )
        );
        // Reaching out still works, and a bigger problem comes first.
        assert!(s.reach_out.enabled);
        let s = menu(MemberStatus {
            clock_skew_ms: Some(3_600_000),
            unreachable_since_ms: Some(1),
            ..running()
        });
        assert!(s.line.starts_with("Can't reach"), "{}", s.line);
    }

    #[cfg(windows)]
    #[test]
    fn windows_has_no_screen_recording_or_accessibility_settings() {
        let s = menu(MemberStatus {
            screen_recording: Some(WirePermissionState::Denied),
            ..running()
        });
        assert!(s.problem && s.fix.is_none());
        assert!(!s.detail().contains("System Settings"), "{}", s.detail());
        // Accessibility is a macOS permission: nothing to fix here.
        let s = menu(MemberStatus {
            accessibility: Some(false),
            ..running()
        });
        assert_eq!((s.line.as_str(), s.fix.is_none()), ("Monitoring", true));
    }

    #[cfg(not(windows))]
    #[test]
    fn screen_recording_off_links_to_its_settings() {
        let s = menu(MemberStatus {
            screen_recording: Some(WirePermissionState::Denied),
            consecutive_failures: 9,
            ..running()
        });
        assert_eq!(s.line, "Screen Recording is off");
        assert!(s.problem);
        assert!(s.hint.unwrap().contains("Screen & System Audio Recording"));
        let fix = s.fix.unwrap();
        assert_eq!(fix.url, SCREEN_RECORDING_OFF.url);
        assert!(fix.label.starts_with("Open Screen Recording Settings"));
    }

    #[test]
    fn failing_captures_and_an_unreachable_instance() {
        let s = menu(MemberStatus {
            consecutive_failures: FAILING_AFTER,
            ..running()
        });
        assert_eq!(s.line, "Faro can't take screenshots");
        assert!(s.problem);
        assert_eq!(
            menu(MemberStatus {
                consecutive_failures: FAILING_AFTER - 1,
                ..running()
            })
            .line,
            "Monitoring"
        );
        let s = menu(MemberStatus {
            unreachable_since_ms: Some(1),
            ..running()
        });
        assert_eq!(s.line, "Can't reach \u{201c}Sam's Faro\u{201d}");
        assert!(s.hint.unwrap().contains("online"));
        let s = menu(MemberStatus {
            unreachable_since_ms: Some(1),
            instance_name: String::new(),
            ..running()
        });
        assert_eq!(s.line, "Can't reach your Faro instance");
    }

    #[test]
    fn identity_mismatch_comes_first() {
        let s = menu(MemberStatus {
            identity_mismatch: true,
            unreachable_since_ms: Some(1),
            screen_recording: Some(WirePermissionState::Denied),
            ..running()
        });
        assert_eq!(s.line, "Faro stopped sending to \u{201c}Sam's Faro\u{201d}");
        assert!(s.hint.unwrap().contains("whoever runs your instance"));
    }

    #[test]
    fn paused_until() {
        // 2026-11-25 14:00 UTC.
        let now = 1_795_615_200_000;
        let until = now + 90 * 60 * 1000;
        let m = MemberStatus {
            capture: Some(CaptureState::Paused),
            paused_until_ms: Some(until),
            ..running()
        };
        let s = status_menu(&Seen::Connected(m.clone()), now, 0);
        assert_eq!(s.line, "Paused until 15:30");
        assert!(s.hint.unwrap().contains("allies were told"));
        assert!(!s.problem);
        // In UTC−5 it is 10:30 there.
        assert_eq!(
            status_menu(&Seen::Connected(m.clone()), now, -5 * 3600).line,
            "Paused until 10:30"
        );
        let open_ended = MemberStatus {
            paused_until_ms: None,
            ..m
        };
        assert_eq!(menu(open_ended).line, "Paused");
    }

    #[test]
    fn clock_times() {
        // 2026-11-25 (a Wednesday) 14:00 UTC.
        let now = 1_795_615_200_000;
        let h = 3_600_000;
        assert_eq!(clock_time(now, now, 0), "14:00");
        assert_eq!(clock_time(now + 11 * h, now, 0), "Thu 01:00");
        assert_eq!(clock_time(now + 6 * 24 * h, now, 0), "Tue 14:00");
        assert_eq!(clock_time(now + 8 * 24 * h, now, 0), "3 Dec 14:00");
        assert_eq!(civil_from_days(0), (1970, 1, 1));
        assert_eq!(civil_from_days(-1), (1969, 12, 31));
        assert_eq!(civil_from_days(20_517), (2026, 3, 5));
    }

    #[test]
    fn accessibility_and_updates_are_hints_under_monitoring() {
        #[cfg(not(windows))]
        {
            let s = menu(MemberStatus {
                accessibility: Some(false),
                ..running()
            });
            assert_eq!(s.line, "Monitoring");
            assert_eq!(s.fix.unwrap().url, ACCESSIBILITY_SETTINGS);
        }
        let s = menu(MemberStatus {
            updates_failing: true,
            ..running()
        });
        assert_eq!(s.line, "Monitoring");
        assert!(s.hint.unwrap().contains("updates"));
    }

    #[test]
    fn stopping_and_starting() {
        let s = menu(MemberStatus {
            phase: ServicePhase::ShuttingDown,
            ..running()
        });
        assert_eq!(s.line, "Faro is stopping");
        let s = menu(MemberStatus {
            capture: Some(CaptureState::NotStarted),
            ..running()
        });
        assert_eq!(s.line, "Starting\u{2026}");
        assert_eq!(
            status_menu(&Seen::Starting, 0, 0).line,
            "Connecting to the Faro service\u{2026}"
        );
    }

    fn enroll(enrolled: bool, endorsed: bool) -> EnrollStatus {
        EnrollStatus {
            enrolled,
            instance_name: enrolled.then(|| "Sam's Faro".into()),
            instance_url: enrolled.then(|| "https://faro.example.org".into()),
            endorsed,
            link_proof_sent: false,
        }
    }

    #[test]
    fn before_the_service_connects() {
        let e = |s: Result<&EnrollStatus, &str>| {
            status_menu(&Seen::NotConnected(Enrollment::from_status(s)), 0, 0)
        };
        let s = e(Ok(&enroll(false, false)));
        assert_eq!(s.line, "Not enrolled");
        assert!(s.hint.unwrap().contains("Enroll this computer"));
        assert_eq!(s.web_app, None);

        let s = e(Ok(&enroll(true, false)));
        assert_eq!(s.line, "Waiting for approval in the web app");
        let hint = s.hint.unwrap();
        assert!(hint.contains("\u{201c}Sam's Faro\u{201d}"));
        assert!(hint.contains("the same code"), "{hint}");
        let with_proof = EnrollStatus {
            link_proof_sent: true,
            ..enroll(true, false)
        };
        let p = e(Ok(&with_proof));
        assert_eq!(p.line, s.line);
        assert_eq!(p.fix, s.fix);
        let hint = p.hint.unwrap();
        assert!(hint.contains("approves this"), "{hint}");
        assert!(hint.contains("choose Approve"), "{hint}");
        assert!(!hint.contains("the same code"), "{hint}");
        assert_eq!(
            s.fix.unwrap().url,
            "https://faro.example.org/computers".to_owned()
        );
        assert_eq!(s.web_app.as_deref(), Some("https://faro.example.org/"));

        let s = e(Ok(&enroll(true, true)));
        assert_eq!(s.line, "Connecting to the Faro service\u{2026}");
        assert!(!s.problem);
        // Approved, but no service to ask: nothing to reach out with.
        assert!(!s.reach_out.enabled);

        let s = e(Err("connection refused"));
        assert_eq!(s.line, "The Faro service isn't running");
        assert!(s.problem);
    }

    /// "Enroll this computer…" is for a computer that is not enrolled, and
    /// for no other state: not while it waits for approval, not once it is
    /// approved or connected, not while the service is missing or unknown.
    #[test]
    fn enrolling_is_offered_only_to_a_computer_that_is_not_enrolled() {
        let offered = |seen: &Seen| status_menu(seen, 0, 0).enroll;
        let not_connected =
            |s: Result<&EnrollStatus, &str>| Seen::NotConnected(Enrollment::from_status(s));

        assert!(offered(&not_connected(Ok(&enroll(false, false)))));
        // Not enrolled, whatever the endorsement flag says.
        assert!(offered(&not_connected(Ok(&enroll(false, true)))));

        assert!(!offered(&Seen::Starting));
        assert!(!offered(&not_connected(Ok(&enroll(true, false)))));
        assert!(!offered(&not_connected(Ok(&enroll(true, true)))));
        assert!(!offered(&not_connected(Err("connection refused"))));

        // Connected: the computer is enrolled and approved, in every state
        // the status line can show.
        let states = [
            running(),
            MemberStatus {
                phase: ServicePhase::ShuttingDown,
                ..running()
            },
            MemberStatus {
                identity_mismatch: true,
                ..running()
            },
            MemberStatus {
                screen_recording: Some(WirePermissionState::Denied),
                ..running()
            },
            MemberStatus {
                unreachable_since_ms: Some(1),
                ..running()
            },
            MemberStatus {
                capture: Some(CaptureState::Paused),
                ..running()
            },
            MemberStatus {
                capture: Some(CaptureState::NotStarted),
                ..running()
            },
            MemberStatus::default(),
        ];
        for m in states {
            assert!(!offered(&Seen::Connected(m.clone())), "{m:?}");
        }
    }

    /// The words on each state's menu, for the maintainer's question: what
    /// does a computer in each state show instead of the enroll item?
    #[test]
    fn each_enrollment_state_says_where_it_stands() {
        let line = |seen: Seen| status_menu(&seen, 0, 0).line;
        let nc = |s: Result<&EnrollStatus, &str>| Seen::NotConnected(Enrollment::from_status(s));
        assert_eq!(line(nc(Ok(&enroll(false, false)))), "Not enrolled");
        assert_eq!(
            line(nc(Ok(&enroll(true, false)))),
            "Waiting for approval in the web app"
        );
        assert_eq!(
            line(nc(Ok(&enroll(true, true)))),
            "Connecting to the Faro service\u{2026}"
        );
        assert_eq!(line(nc(Err("no socket"))), "The Faro service isn't running");
        assert_eq!(line(Seen::Connected(running())), "Monitoring");
    }

    #[test]
    fn only_web_addresses_are_opened() {
        assert_eq!(
            web_app_url("https://faro.example.org", "computers").as_deref(),
            Some("https://faro.example.org/computers")
        );
        assert_eq!(
            web_app_url("http://127.0.0.1:8080/", "").as_deref(),
            Some("http://127.0.0.1:8080/")
        );
        for bad in [
            "",
            "file:///etc/passwd",
            "javascript:alert(1)",
            "x-apple.systempreferences:x",
            "https://",
            "https:///path",
            "https://a b.example",
            "https://a.example/\n",
        ] {
            assert_eq!(web_app_url(bad, ""), None, "{bad:?}");
        }
    }

    #[test]
    fn about_names_versions_instance_and_notices() {
        let a = about("0.1.0-beta.1", &Seen::Connected(running()));
        assert_eq!(a.title, "About Faro");
        assert!(a.body.contains("Faro Agent 0.1.0-beta.1"), "{}", a.body);
        assert!(a.body.contains("Faro service 0.1.0-beta.1"), "{}", a.body);
        assert!(
            a.body
                .contains("Instance: Sam's Faro (https://faro.example.org/)"),
            "{}",
            a.body
        );
        assert!(a.body.contains(NOTICES_DIR), "{}", a.body);
        let a = about("1", &Seen::NotConnected(Enrollment::NotEnrolled));
        assert!(a.body.contains("Instance: not enrolled"), "{}", a.body);
        #[cfg(target_os = "macos")]
        assert_eq!(NOTICES_DIR, faro_platform_macos::pkg_layout::NOTICES_DIR);
        #[cfg(windows)]
        assert_eq!(NOTICES_DIR, faro_platform_windows::layout::NOTICES_DIR);
    }

    #[test]
    fn report_a_problem_explains_the_command() {
        let r = report_problem();
        #[cfg(not(windows))]
        {
            assert_eq!(r.command, "sudo /Library/Faro/bin/faro-service diagnose");
            assert!(r.body.contains("Open Terminal"), "{}", r.body);
            assert!(r.body.contains("this Mac"), "{}", r.body);
            assert!(!r.body.contains("PowerShell"), "{}", r.body);
        }
        #[cfg(windows)]
        {
            assert_eq!(
                r.command,
                r#"& "C:\Program Files\Faro\faro-service.exe" diagnose"#
            );
            assert!(r.body.contains("Terminal (Admin)"), "{}", r.body);
            assert!(r.body.contains("Windows PowerShell (Admin)"), "{}", r.body);
            assert!(
                r.body.contains("Approve the administrator prompt"),
                "{}",
                r.body
            );
            assert!(r.body.contains("this PC"), "{}", r.body);
            assert!(
                !r.body.contains("Mac") && !r.body.contains("sudo"),
                "{}",
                r.body
            );
        }
        assert!(r.body.contains(&r.command), "{}", r.body);
        assert!(r.body.contains("Desktop"), "{}", r.body);
        assert!(r.body.contains("faro-report-"), "{}", r.body);
        assert!(
            r.body.contains("Type s to read all of it, y to write it"),
            "{}",
            r.body
        );
        assert_eq!(r.copy, "Copy Command");
    }

    #[test]
    fn the_words_name_this_computer_for_its_os() {
        let every_text = |seen: &Seen| {
            let m = status_menu(seen, 0, 0);
            format!(
                "{} {} {}",
                m.line,
                m.detail(),
                m.fix.as_ref().map_or("", |f| f.label.as_str())
            )
        };
        let states = [
            Seen::Connected(MemberStatus {
                phase: ServicePhase::Stopped,
                ..running()
            }),
            Seen::Connected(MemberStatus {
                identity_mismatch: true,
                ..running()
            }),
            Seen::Connected(MemberStatus {
                screen_recording: Some(WirePermissionState::Denied),
                ..running()
            }),
            Seen::Connected(MemberStatus {
                consecutive_failures: 9,
                ..running()
            }),
            Seen::Connected(MemberStatus {
                accessibility: Some(false),
                ..running()
            }),
            Seen::NotConnected(Enrollment::NotEnrolled),
            Seen::NotConnected(Enrollment::NoService),
            Seen::NotConnected(Enrollment::Approved {
                name: "x".into(),
                url: "https://faro.example.org".into(),
            }),
        ];
        for s in &states {
            let t = every_text(s);
            #[cfg(windows)]
            for word in [
                "Mac",
                "System Settings",
                "Privacy",
                "Accessibility",
                "Terminal enroll",
            ] {
                assert!(!t.contains(word), "{word:?} in {t:?}");
            }
            #[cfg(not(windows))]
            assert!(!t.contains("PC"), "{t:?}");
        }
        #[cfg(windows)]
        {
            let t = every_text(&Seen::NotConnected(Enrollment::NoService));
            assert!(t.contains("Restart the PC"), "{t}");
        }
    }

    #[test]
    fn every_line_explains_itself() {
        assert_eq!(menu(running()).detail(), NOTHING_TO_DO);
        let s = menu(MemberStatus {
            unreachable_since_ms: Some(1),
            ..running()
        });
        assert_eq!(Some(s.detail()), s.hint.as_deref());
        // Every website blocking line too: a hint, never empty.
        for m in blocking_states() {
            for w in menu(m).web {
                assert!(w.hint.len() > 40, "{:?} has no real hint", w.line);
                for t in [&w.line, &w.hint] {
                    assert!(!t.contains("  ") && t.trim() == t, "stray spaces in {t:?}");
                }
            }
        }
    }

    /// 2026-11-25 (a Wednesday) 14:00 UTC.
    const NOW: i64 = 1_795_615_200_000;
    const HOUR: i64 = 3_600_000;

    fn blocking() -> MemberStatus {
        MemberStatus {
            block_list_version: Some(3),
            sites_blocked: 12,
            unblock_delay_hours: 24,
            filter_running: true,
            ..running()
        }
    }

    /// Every way the website blocking lines can read.
    fn blocking_states() -> Vec<MemberStatus> {
        use FilterOffCause as C;
        let mut v = vec![
            blocking(),
            MemberStatus {
                categories_blocked: 2,
                unblocks_waiting_ms: vec![HOUR as u64],
                ..blocking()
            },
            MemberStatus {
                unblocks_waiting_ms: vec![HOUR as u64, 30 * HOUR as u64],
                unblock_clock_paused: true,
                ..blocking()
            },
            MemberStatus {
                filter_running: false,
                ..blocking()
            },
        ];
        for cause in [
            C::DnsChanged,
            C::EncryptedDns,
            C::ResolverDown,
            C::OtherVpn,
            C::VpnDisconnected,
            C::OnDemandOff,
            C::ProfileRemoved,
            C::Unknown,
        ] {
            v.push(MemberStatus {
                filter_running: false,
                filter_off_cause: Some(cause),
                ..blocking()
            });
        }
        v
    }

    #[test]
    fn no_block_list_no_web_lines() {
        // A member who blocks nothing sees nothing (BLOCKING.md §18 P3).
        assert!(menu(running()).web.is_empty());
        assert!(menu(MemberStatus {
            filter_off_cause: Some(FilterOffCause::DnsChanged),
            ..running()
        })
        .web
        .is_empty());
        assert!(status_menu(&Seen::Starting, 0, 0).web.is_empty());
        assert!(
            status_menu(&Seen::NotConnected(Enrollment::NoService), 0, 0)
                .web
                .is_empty()
        );
    }

    #[test]
    fn the_web_filter_line_counts_and_says_on() {
        let w = menu(blocking()).web;
        assert_eq!(w.len(), 1);
        assert_eq!(w[0].line, "Web filter: on, 12 sites");
        assert!(!w[0].problem);
        assert!(w[0].hint.contains("every account"), "{}", w[0].hint);
        assert!(w[0].hint.contains("24 hours"), "{}", w[0].hint);
        let line = |sites, categories| {
            menu(MemberStatus {
                sites_blocked: sites,
                categories_blocked: categories,
                ..blocking()
            })
            .web[0]
                .line
                .clone()
        };
        assert_eq!(line(1, 0), "Web filter: on, 1 site");
        assert_eq!(line(0, 1), "Web filter: on, 1 category");
        assert_eq!(line(12, 2), "Web filter: on, 12 sites and 2 categories");
        assert_eq!(line(0, 0), "Web filter: on, nothing yet");
        // The wait is named only when there is one.
        let none = menu(MemberStatus {
            unblock_delay_hours: 0,
            ..blocking()
        });
        assert!(!none.web[0].hint.contains("hour"), "{}", none.web[0].hint);
    }

    #[test]
    fn each_way_the_filter_is_off_is_said_in_words_with_a_hint() {
        use FilterOffCause as C;
        let off = |cause| {
            menu(MemberStatus {
                filter_running: false,
                filter_off_cause: cause,
                ..blocking()
            })
            .web
            .remove(0)
        };
        let expect = [
            (
                C::DnsChanged,
                "Web filter: off, the network settings changed",
                "putting them back",
            ),
            (
                C::EncryptedDns,
                "Web filter: off, encrypted DNS is on",
                "DNS over HTTPS",
            ),
            (
                C::ResolverDown,
                "Web filter: off, another program is in the way",
                "port 53",
            ),
            (C::OtherVpn, "Web filter: off, a VPN is handling DNS", "VPN"),
        ];
        for (cause, line, hint) in expect {
            let w = off(Some(cause));
            assert_eq!(w.line, line);
            assert!(w.problem, "{line}");
            assert!(w.hint.contains(hint), "{}", w.hint);
            assert!(
                w.hint.to_lowercase().contains("your allies are told"),
                "{}",
                w.hint
            );
        }
        // The causes only phones have are still said, without a guess.
        for cause in [
            C::VpnDisconnected,
            C::OnDemandOff,
            C::ProfileRemoved,
            C::Unknown,
        ] {
            let w = off(Some(cause));
            assert_eq!(w.line, "Web filter: off");
            assert!(w.problem);
        }
        // List in force, nothing running and nothing reported: not an
        // alarm, and not "on" either.
        let w = off(None);
        assert_eq!(w.line, "Web filter: starting");
        assert!(!w.problem);
    }

    #[test]
    fn unblocks_waiting_say_when_and_never_what() {
        let waiting = |ms: Vec<u64>, paused| {
            menu_at(
                MemberStatus {
                    unblocks_waiting_ms: ms,
                    unblock_clock_paused: paused,
                    ..blocking()
                },
                NOW,
            )
            .web
        };
        // Nothing waiting: only the filter line.
        assert_eq!(waiting(vec![], false).len(), 1);
        // From Wednesday 14:00.
        let w = waiting(vec![7 * HOUR as u64], false);
        assert_eq!(w[1].line, "1 unblock waiting (until 21:00)");
        let w = waiting(vec![(7 + 48) * HOUR as u64], false);
        assert_eq!(w[1].line, "1 unblock waiting (until Fri 21:00)");
        let w = waiting(vec![11 * HOUR as u64], false);
        assert_eq!(w[1].line, "1 unblock waiting (until tomorrow 01:00)");
        let w = waiting(vec![(7 + 24) * HOUR as u64], false);
        assert_eq!(w[1].line, "1 unblock waiting (until tomorrow 21:00)");
        // Several: the soonest, whatever the order.
        let w = waiting(vec![30 * HOUR as u64, 11 * HOUR as u64], false);
        assert_eq!(w[1].line, "2 unblocks waiting (next until tomorrow 01:00)");
        // The delay clock is paused: no time is promised.
        let w = waiting(vec![HOUR as u64], true);
        assert_eq!(w[1].line, "1 unblock waiting (on hold)");
        assert!(w[1].hint.contains("reaches your instance"), "{}", w[1].hint);
        assert!(!w[1].problem);
    }

    fn menu_at(m: MemberStatus, now_ms: i64) -> StatusMenu {
        status_menu(&Seen::Connected(m), now_ms, 0)
    }

    #[test]
    fn the_web_lines_follow_the_status_and_leave_it_alone() {
        // The status line is what it was without a list.
        for m in blocking_states() {
            let with = menu(m.clone());
            let without = menu(MemberStatus {
                block_list_version: None,
                ..m
            });
            assert_eq!(with.line, without.line);
            assert_eq!(with.hint, without.hint);
            assert_eq!(with.fix, without.fix);
        }
        // Not while Faro is stopping.
        let s = menu(MemberStatus {
            phase: ServicePhase::ShuttingDown,
            ..blocking()
        });
        assert_eq!(s.line, "Faro is stopping");
        assert!(s.web.is_empty());
    }

    #[test]
    fn the_web_lines_name_this_computer_for_its_os() {
        for m in blocking_states() {
            for w in menu(m).web {
                let t = format!("{} {}", w.line, w.hint);
                #[cfg(windows)]
                assert!(!t.contains("Mac"), "{t:?}");
                #[cfg(not(windows))]
                assert!(!t.contains("PC"), "{t:?}");
            }
        }
    }

    #[test]
    fn nothing_offers_to_stop_or_hide() {
        // The menu can open settings, the web app and the notices; nothing
        // in its words offers to pause, stop, quit or hide Faro.
        let mut texts = Vec::new();
        let states = [
            Seen::Starting,
            Seen::Connected(running()),
            Seen::Connected(MemberStatus {
                screen_recording: Some(WirePermissionState::Denied),
                ..running()
            }),
            Seen::Connected(MemberStatus {
                capture: Some(CaptureState::Paused),
                ..running()
            }),
            Seen::NotConnected(Enrollment::NotEnrolled),
            Seen::NotConnected(Enrollment::NoService),
        ];
        for s in &states {
            let m = status_menu(s, 0, 0);
            texts.push(m.line);
            texts.extend(m.fix.map(|f| f.label));
        }
        // The website blocking lines and their hints offer nothing either:
        // the filter can't be paused, stopped or hidden from the menu.
        for m in blocking_states() {
            for w in status_menu(&Seen::Connected(m), NOW, 0).web {
                texts.push(w.line);
                texts.push(w.hint);
            }
        }
        texts.push(reach_out::MENU_ITEM.to_owned());
        texts.push(reach_out::CONFIRM.send.to_owned());
        texts.push(reach_out::CONFIRM.choose.to_owned());
        for t in texts {
            let lower = t.to_lowercase();
            // "Switch encrypted DNS off" or "Switching that VPN off" is
            // advice about another program, never about Faro.
            for word in ["pause", "stop", "quit", "hide", "turn off", "disable"] {
                assert!(
                    !lower.contains(word)
                        || lower.starts_with("paused")
                        || lower.contains("is stopping"),
                    "{t:?} offers to {word}"
                );
            }
        }
    }
}
