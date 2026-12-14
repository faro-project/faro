//! What the agent's status menu and its windows say, shared by the macOS
//! menu-bar item and the Windows notification-area icon.
//!
//! These are plain data: the words come from `faro_agent` (its
//! `status_menu` and `reach_out` modules), and each OS crate's `ui` module
//! draws them (`faro_platform_macos::ui`, `faro_platform_windows::ui`, which
//! re-export everything here).

/// The menu's first line and the icon's tooltip, with the version running,
/// so a person can tell an ally or an administrator which one they have.
pub const MONITORED: &str = concat!(
    "This computer is monitored by Faro (",
    env!("CARGO_PKG_VERSION"),
    ")"
);

/// Shown by "Show the monitoring notice…" until the service has sent its
/// own notice, which names the instance and counts the allies.
pub const DEFAULT_NOTICE_BODY: &str = "Every account on this computer is monitored by Faro. \
     Screenshots are blurred on this computer and shared, encrypted, only with the member \
     and their allies. Switching to or creating another account does not turn monitoring off. \
     If websites are blocked, they are blocked for every account on this computer, and \
     unblocking one waits first.";

/// What the menu shows for "Show the monitoring notice…".
pub const SHOW_NOTICE: &str = "Show the monitoring notice\u{2026}";

/// What the menu shows for enrolling.
pub const ENROLL: &str = "Enroll this computer\u{2026}";

/// The menu item that opens the instance's web app.
pub const OPEN_FARO: &str = "Open Faro";

/// The menu item that shows the About window.
pub const ABOUT: &str = "About Faro\u{2026}";

/// The About window's button that shows the third-party notices.
pub const SHOW_NOTICES: &str = "Show Third-Party Notices";

/// The menu item that explains how to make a problem report.
pub const REPORT_PROBLEM: &str = "Report a problem\u{2026}";

/// The status line before the agent has told the UI anything.
pub const STATUS_STARTING: &str = "Connecting to the Faro service\u{2026}";

/// How many website blocking lines the menu has room for: the web filter,
/// and the unblocks waiting (docs/BLOCKING.md §4 principle 7).
pub const WEB_LINES: usize = 2;

/// The words of a notice that offers to open a page of the system's
/// settings (a System Settings pane on macOS, an `ms-settings:` page on
/// Windows).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SettingsNotice {
    pub title: String,
    pub body: String,
    /// The first button: opens `url`.
    pub open: String,
    /// The second button: only closes the notice.
    pub later: String,
    /// The page to open. Each OS crate refuses a scheme it doesn't expect
    /// (Windows opens only `ms-settings:` and `https:`).
    pub url: String,
}

/// A menu item that fixes a problem: its title and the URL it opens (a
/// page of the system's settings, the web app's Computers page).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StatusFix {
    pub label: String,
    pub url: String,
}

/// What the status menu shows. The words come from
/// `faro_agent::status_menu`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StatusMenu {
    /// The status line ("Monitoring").
    pub line: String,
    /// What it means and what to do, shown when the line is chosen.
    pub detail: String,
    /// Shown as a warning.
    pub problem: bool,
    /// The item that fixes it, if any.
    pub fix: Option<StatusFix>,
    /// "Open Faro" opens this; hidden without one.
    pub web_app: Option<String>,
    /// "Enroll this computer…" is offered: only while the computer is not
    /// enrolled. Hidden otherwise (and without an enroll handler on the OS
    /// crate's `SessionUi`).
    pub enroll: bool,
    /// The About window.
    pub about_title: String,
    pub about_body: String,
    /// "Report a problem…"; hidden without one.
    pub report: Option<ReportProblem>,
    /// "Reach out to my allies…"; hidden without one (and without a
    /// reach-out handler on the OS crate's `SessionUi`).
    pub reach_out: Option<ReachOutMenu>,
    /// Website blocking lines under the status line (at most
    /// [`WEB_LINES`]: the web filter, then the unblocks waiting); none
    /// while the computer has no block list.
    pub web: Vec<WebMenuLine>,
}

impl StatusMenu {
    /// What the menu shows before the agent has told the UI anything.
    pub fn starting() -> Self {
        StatusMenu {
            line: STATUS_STARTING.to_owned(),
            detail: String::new(),
            problem: false,
            fix: None,
            web_app: None,
            enroll: false,
            about_title: "About Faro".to_owned(),
            about_body: String::new(),
            report: None,
            reach_out: None,
            web: Vec::new(),
        }
    }
}

/// A website blocking line of the status menu: the line, and what it means
/// (shown when it is chosen).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WebMenuLine {
    pub line: String,
    pub detail: String,
    /// Shown as a warning.
    pub problem: bool,
}

/// The words and state of "Reach out to my allies…" and the question it
/// asks.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReachOutMenu {
    /// The menu item.
    pub label: String,
    /// It can be chosen (the service is connected).
    pub enabled: bool,
    /// The question.
    pub title: String,
    pub body: String,
    /// The default button: reach out.
    pub send: String,
    /// The second button: opens `choose_url`, sends nothing. Not offered
    /// without one.
    pub choose: String,
    pub cancel: String,
    pub choose_url: Option<String>,
}

/// What happened to a reach out.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReachOutResult {
    pub title: String,
    pub body: String,
    pub warning: bool,
    /// The first button: only closes it.
    pub ok: String,
    /// The second button, which opens the web app, if any.
    pub open: Option<StatusFix>,
}

/// The words of "Report a problem…": how to make a report, and the
/// command its first button copies.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReportProblem {
    pub title: String,
    pub body: String,
    /// The button that copies `command` to the clipboard.
    pub copy: String,
    pub command: String,
}

/// The words of a two-field window (the enrollment window's code and
/// instance).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TwoFields {
    pub title: String,
    pub body: String,
    pub first_label: String,
    pub first_placeholder: String,
    pub second_label: String,
    pub second_placeholder: String,
    pub ok: String,
    pub cancel: String,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_menu_starts_out_connecting_with_nothing_to_offer() {
        let m = StatusMenu::starting();
        assert_eq!(m.line, STATUS_STARTING);
        assert!(!m.problem);
        assert!(m.fix.is_none() && m.web_app.is_none() && m.report.is_none());
        assert!(!m.enroll);
        assert!(m.reach_out.is_none() && m.web.is_empty());
    }
}
