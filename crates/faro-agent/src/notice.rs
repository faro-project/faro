//! User-visible notices from the service (`ShowNotice`), e.g. the monthly
//! consent notice listing the member's current allies and the instance
//! operator (ARCHITECTURE.md §12), and the agent's own notice that Screen
//! Recording is off ([`SCREEN_RECORDING_OFF`]) and that an app hides a
//! window from it ([`window_hidden_notice`]).
//!
//! The agent hands them to a [`NoticeSink`]. On macOS the binary's sink
//! shows them in a window and keeps them in the menu-bar icon's menu
//! (`faro_platform_macos::ui`). Elsewhere, and in tests, the default
//! [`LogNotices`] only logs: there is no agent UI on other systems yet.

/// A notice with a button that opens a page of the system's settings.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SettingsNotice {
    pub title: &'static str,
    pub body: &'static str,
    /// The button that opens [`SettingsNotice::url`].
    pub open: &'static str,
    /// The button that only closes the notice.
    pub later: &'static str,
    pub url: &'static str,
}

/// Shown in a session where Faro has no Screen Recording permission
/// (ARCHITECTURE.md §3.7): once per agent run, and again if it goes off
/// after being granted. It is the member's side of the
/// `permission_revoked` alert their allies get.
pub const SCREEN_RECORDING_OFF: SettingsNotice = SettingsNotice {
    title: "Faro can't see the screen",
    body: "Screen Recording is off for Faro Agent, so Faro can't check this screen. \
           While it stays off, the member's allies are told that Faro can't see the screen.\n\n\
           To turn it on, open System Settings \u{2192} Privacy & Security \u{2192} \
           Screen & System Audio Recording and switch on Faro Agent. If Faro Agent is not in \
           the list, or it is on but Faro still can't see the screen (after Faro was \
           reinstalled, for example), remove it with the \u{2212} button if it is there, \
           then click + and add \"Faro Agent\" from the Faro folder on the startup disk.",
    open: "Open System Settings",
    later: "Later",
    url: "x-apple.systempreferences:com.apple.preference.security?Privacy_ScreenCapture",
};

/// The title and text shown when the agent reports
/// `window_hidden_from_capture` for `app` (ARCHITECTURE.md §3.7): the
/// member's side of the alert their allies get. The tracker in the
/// platform layer reports each app once, so this isn't shown on every poll.
pub fn window_hidden_notice(app: &str) -> (String, String) {
    (
        "Faro can't see one of your windows".to_owned(),
        format!(
            "\u{201c}{app}\u{201d} keeps one of its windows out of screenshots and screen \
             recordings, so Faro can't check what that window shows. The member's allies \
             are told which app it is.\n\n\
             If you don't need that window, close it. Some apps have a setting that hides \
             their windows from screen sharing; turning it off makes the window visible \
             to Faro again."
        ),
    )
}

/// Something that can show a notice to the session user.
pub trait NoticeSink: Send {
    fn show(&mut self, title: &str, body: &str);

    /// Show [`SCREEN_RECORDING_OFF`]. A UI adds the button that opens the
    /// settings page; by default only the title and the text are shown.
    fn screen_recording_off(&mut self) {
        self.show(SCREEN_RECORDING_OFF.title, SCREEN_RECORDING_OFF.body);
    }

    /// What the agent now knows of the service, for a status menu
    /// ([`crate::status_menu`]). Called when it changes. Without a menu
    /// there is nothing to show, so by default it is only logged.
    fn status(&mut self, seen: &crate::status_menu::Seen) {
        tracing::debug!(?seen, "service status");
    }

    /// What happened to the reach out the person asked for
    /// ([`crate::reach_out`]): exactly one call per request the agent
    /// took. A UI tells the person ([`crate::reach_out::told`]); by default
    /// it is only logged.
    fn reach_out_result(&mut self, answer: crate::reach_out::Answer) {
        tracing::info!(?answer, "reach out answered (no UI to tell the person)");
    }

    /// The person pressed **Reach out to my allies…** on the block screen:
    /// ask them, as the status menu's item does ([`crate::reach_out`]),
    /// and send it only if they confirm. Without a UI nothing can ask, so
    /// by default it is only logged and nothing is sent.
    fn ask_reach_out(&mut self) {
        tracing::info!("reach out pressed on the block screen (no UI to ask)");
    }
}

/// Logs notices. The title goes to `info` so it is visible in the unified
/// log; the body (which can name allies) only to `debug`.
#[derive(Debug, Default, Clone, Copy)]
pub struct LogNotices;

impl NoticeSink for LogNotices {
    fn show(&mut self, title: &str, body: &str) {
        tracing::info!(
            title,
            "service notice (no UI on this system; not shown on screen)"
        );
        tracing::debug!(title, body, "service notice body");
    }
}

impl<F> NoticeSink for F
where
    F: FnMut(&str, &str) + Send,
{
    fn show(&mut self, title: &str, body: &str) {
        self(title, body)
    }
}

/// Where an account records that it was told its computer now blocks
/// websites ([`first_list_notice`]): in the account's `Faro` folder next to
/// the marker that records the Screen Recording question on a Mac
/// (`faro_platform_macos::SCREEN_ACCESS_ASKED_IN_HOME`), and under
/// `%LOCALAPPDATA%` on Windows, where the agent's log is. `None` where the
/// agent has no such folder, and then the notice is shown once per run.
pub fn first_list_marker() -> Option<std::path::PathBuf> {
    use std::path::PathBuf;
    let dir = if cfg!(windows) {
        PathBuf::from(std::env::var_os("LOCALAPPDATA")?).join("Faro")
    } else if cfg!(target_os = "macos") {
        PathBuf::from(std::env::var_os("HOME")?).join("Library/Application Support/Faro")
    } else {
        return None;
    };
    dir.is_absolute()
        .then(|| dir.join("block-list-notice-shown"))
}

/// The notice shown the first time a block list applies to an account
/// (BLOCKING.md §4 principle 7, §18 D6): what is blocked (counts, never a
/// site), that it covers every account on the computer, and that unblocking
/// waits. `None` while nothing is blocked yet, and after the account has
/// been told once (the `marker` file). Each account is told, not only the
/// one whose member chose the list, because the filter applies to all of
/// them.
///
/// The marker is written before the notice is returned, so a crash can't
/// repeat it. If it can't be written the notice is still returned: a person
/// who isn't told is worse than one who is told twice.
pub fn first_list_notice(
    m: &faro_ipc::MemberStatus,
    marker: Option<&std::path::Path>,
) -> Option<(String, String)> {
    m.block_list_version?;
    if m.sites_blocked == 0 && m.categories_blocked == 0 {
        return None;
    }
    if let Some(marker) = marker {
        if marker.exists() {
            return None;
        }
        let written = marker
            .parent()
            .map_or(Ok(()), std::fs::create_dir_all)
            .and_then(|()| std::fs::write(marker, b""));
        if let Err(e) = written {
            tracing::warn!(error = %e, "cannot record that the block list notice was shown");
        }
    }
    let computer = crate::status_menu::COMPUTER;
    let wait = match m.unblock_delay_hours {
        0 => "Unblocking a site is asked for in the Faro web app, and your allies are told."
            .to_owned(),
        h => format!(
            "Unblocking a site waits {h} hour{} first, and your allies are told when one is \
             asked for.",
            if h == 1 { "" } else { "s" }
        ),
    };
    Some((
        format!("Faro now blocks websites on this {computer}"),
        format!(
            "Faro now blocks {} on this {computer}.\n\n\
             This applies to everyone who uses this {computer}, in every account, not only the one the list was \
             made for, because the network settings are shared. Faro decides on this \
             {computer}. Attempts to open a blocked site are counted and shown to your \
             allies; sites that aren't blocked are never recorded.\n\n\
             {wait} The menu always shows the web filter and anything that is waiting.",
            crate::status_menu::blocked_words(m.sites_blocked, m.categories_blocked)
        ),
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use faro_ipc::MemberStatus;

    fn with_list() -> MemberStatus {
        MemberStatus {
            block_list_version: Some(1),
            sites_blocked: 12,
            categories_blocked: 2,
            unblock_delay_hours: 24,
            ..MemberStatus::default()
        }
    }

    #[test]
    fn the_first_list_is_announced_once_per_account() {
        let dir = tempfile::tempdir().unwrap();
        let marker = dir.path().join("Faro/block-list-notice-shown");
        let (title, body) = first_list_notice(&with_list(), Some(&marker)).unwrap();
        assert!(title.starts_with("Faro now blocks websites"), "{title}");
        assert!(body.contains("12 sites and 2 categories"), "{body}");
        assert!(body.contains("in every account"), "{body}");
        assert!(body.contains("waits 24 hours"), "{body}");
        assert!(marker.exists());
        assert_eq!(first_list_notice(&with_list(), Some(&marker)), None);
    }

    #[test]
    fn nothing_is_said_before_something_is_blocked() {
        let dir = tempfile::tempdir().unwrap();
        let marker = dir.path().join("shown");
        assert_eq!(
            first_list_notice(&MemberStatus::default(), Some(&marker)),
            None
        );
        let empty = MemberStatus {
            block_list_version: Some(1),
            ..MemberStatus::default()
        };
        assert_eq!(first_list_notice(&empty, Some(&marker)), None);
        assert!(!marker.exists(), "an empty list doesn't use up the notice");
        assert!(first_list_notice(&with_list(), Some(&marker)).is_some());
    }

    #[test]
    fn a_marker_that_cannot_be_written_never_hides_the_notice() {
        let dir = tempfile::tempdir().unwrap();
        // A file where the marker's folder should be.
        let blocker = dir.path().join("Faro");
        std::fs::write(&blocker, b"").unwrap();
        let marker = blocker.join("shown");
        assert!(first_list_notice(&with_list(), Some(&marker)).is_some());
        assert!(first_list_notice(&with_list(), None).is_some());
    }

    #[test]
    fn the_notice_names_no_site_and_offers_no_way_out() {
        let (title, body) = first_list_notice(&with_list(), None).unwrap();
        let text = format!("{title} {body}").to_lowercase();
        for word in ["pause", "stop", "quit", "hide", "turn off", "disable"] {
            assert!(!text.contains(word), "{word:?} in {text:?}");
        }
        let (_, body) = first_list_notice(
            &MemberStatus {
                unblock_delay_hours: 0,
                ..with_list()
            },
            None,
        )
        .unwrap();
        assert!(body.contains("allies are told"), "{body}");
    }
}
