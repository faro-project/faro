//! Whose connection to the accessibility bus is the browser's in front.
//!
//! Any program of the member's can join that bus and say that it is Firefox.
//! The bus itself says which process a connection belongs to, and only two
//! kinds are the browser's:
//!
//! * **The very process that owns the window in front.** Also a Snap's, as
//!   far as is known: snapd's confinement lets it join directly (not run).
//! * **The proxy of a Flatpak.** Flatpak lets an app onto the session's buses
//!   only through `xdg-dbus-proxy`, so the bus names the proxy's process, and
//!   the proxy is a child of `flatpak run`, not of the browser. Both are in
//!   the control group that `flatpak run` made for that one start of the app,
//!   `app-flatpak-<app id>-<number>.scope`, so the two groups must be one and
//!   the same, and the proxy must be the system's own program.
//!
//! A control group below `user@<uid>.service` is the member's to arrange, so
//! the second is less than a proof: someone can start the system's proxy by
//! hand in the browser's group and have another program speak through it.
//! It takes as much as changing the browser itself (LINUX.md §16).
//!
//! # A page in a process of its own
//!
//! WebKitGTK shows a page as a tree of the page's own process, which its
//! window points to, through a proxy of its own. That connection counts when
//! the browser started its process, or when it is the proxy of the same
//! Flatpak app ([`is_part_of`]).

/// What is known of one process.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Process {
    pub pid: u32,
    /// `/proc/<pid>/cgroup`.
    pub cgroup: String,
    /// It runs the system's `xdg-dbus-proxy`.
    pub is_proxy: bool,
    /// The processes above it, nearest first.
    pub parents: Vec<u32>,
}

/// The control group of a Flatpak app's start that `cgroup`
/// (`/proc/<pid>/cgroup`) names, and the app's id.
pub fn flatpak_scope(cgroup: &str) -> Option<(&str, &str)> {
    crate::procfs::systemd_groups(cgroup).find_map(|path| {
        // A process can be in a group below the scope.
        let end = path.find(".scope").map(|i| i + ".scope".len())?;
        let scope = path.get(..end)?;
        if !matches!(path.as_bytes().get(end), None | Some(b'/')) {
            return None;
        }
        let name = scope.rsplit('/').next()?;
        let (app, number) = name
            .strip_prefix("app-flatpak-")?
            .strip_suffix(".scope")?
            .rsplit_once('-')?;
        let ok =
            !app.is_empty() && !number.is_empty() && number.bytes().all(|b| b.is_ascii_digit());
        ok.then_some((scope, app))
    })
}

/// Whether the connection of process `peer` is that of the browser with
/// process `browser`.
pub fn is_the_browser(peer: &Process, browser: &Process) -> bool {
    if peer.pid == browser.pid {
        return true;
    }
    let (a, b) = (flatpak_scope(&peer.cgroup), flatpak_scope(&browser.cgroup));
    peer.is_proxy && a.is_some() && a == b
}

/// Whether process `peer`, whose tree the browser's own window points to,
/// belongs to the browser: see the module docs.
pub fn is_part_of(peer: &Process, browser: &Process) -> bool {
    let app = |p: &Process| flatpak_scope(&p.cgroup).map(|(_, app)| app.to_owned());
    is_the_browser(peer, browser)
        || peer.parents.contains(&browser.pid)
        || (peer.is_proxy && app(peer).is_some() && app(peer) == app(browser))
}

#[cfg(target_os = "linux")]
impl Process {
    /// How far up its parents are looked for.
    const MAX_PARENTS: usize = 16;

    /// Process `pid`, as an ordinary user can see it.
    pub(super) fn read(pid: u32) -> Process {
        use crate::procfs;
        let runs_proxy = std::fs::read_link(format!("/proc/{pid}/exe"))
            .is_ok_and(|exe| exe.file_name().is_some_and(|n| n == "xdg-dbus-proxy"));
        let mut parents = Vec::new();
        let mut at = pid;
        while parents.len() < Self::MAX_PARENTS {
            match procfs::status(at).map(|s| s.ppid) {
                Some(parent) if parent > 1 => parents.push(parent),
                _ => break,
            }
            at = *parents.last().unwrap_or(&0);
        }
        Process {
            pid,
            cgroup: procfs::cgroup(pid).unwrap_or_default(),
            is_proxy: runs_proxy && procfs::runs_system_file(pid),
            parents,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const APPS: &str = "/user.slice/user-1000.slice/user@1000.service/app.slice/";

    fn process(pid: u32, group: &str, is_proxy: bool) -> Process {
        Process {
            pid,
            cgroup: format!("0::{APPS}{group}\n"),
            is_proxy,
            parents: Vec::new(),
        }
    }

    #[test]
    fn a_flatpaks_group_is_told_from_others() {
        let id = |group: &str| {
            flatpak_scope(&format!("0::{APPS}{group}\n")).map(|(_, app)| app.to_owned())
        };
        assert_eq!(
            id("app-flatpak-org.mozilla.firefox-4242.scope").as_deref(),
            Some("org.mozilla.firefox")
        );
        // An id with a dash in it, and a group below the scope.
        assert_eq!(
            id("app-flatpak-io.gitlab.librewolf-community-7.scope/a").as_deref(),
            Some("io.gitlab.librewolf-community")
        );
        for other in [
            "app-gnome-org.mozilla.firefox-4242.scope",
            "app-flatpak-org.mozilla.firefox.scope",
            "app-flatpak--4242.scope",
            "app-flatpak-org.mozilla.firefox-4242.service",
            "app-flatpak-org.mozilla.firefox-4242.scopes",
            "snap.firefox.firefox-5f8a.scope",
            "",
        ] {
            assert_eq!(id(other), None, "{other}");
        }
        // Both hierarchies; only systemd's counts.
        let hybrid = format!(
            "12:pids:/x/app-flatpak-a.b.C-1.scope\n1:name=systemd:{APPS}app-flatpak-d.e.F-2.scope\n0::/\n"
        );
        assert_eq!(flatpak_scope(&hybrid).map(|s| s.1), Some("d.e.F"));
        assert_eq!(flatpak_scope(""), None);
    }

    #[test]
    fn a_connection_is_the_browsers_own_or_its_flatpaks_proxy() {
        let group = "app-flatpak-org.mozilla.firefox-4242.scope";
        let browser = process(50, group, false);
        assert!(is_the_browser(&process(50, "x.scope", false), &browser));
        assert!(is_the_browser(&process(40, group, true), &browser));
        // Another program in the same group, which isn't the proxy.
        assert!(!is_the_browser(&process(41, group, false), &browser));
        // The proxy of another start, of another app, of none.
        for other in [
            "app-flatpak-org.mozilla.firefox-4243.scope",
            "app-flatpak-org.example.Fake-4242.scope",
            "app-org.gnome.Terminal.slice/vte-spawn-1.scope",
        ] {
            assert!(!is_the_browser(&process(40, other, true), &browser));
        }
        // One of the same name elsewhere in the tree.
        let elsewhere = Process {
            cgroup: format!("0::{APPS}mine.slice/{group}\n"),
            ..process(40, group, true)
        };
        assert!(!is_the_browser(&elsewhere, &browser));
        // A browser that is no Flatpak has no proxy, in whatever group.
        let plain = process(50, "app-gnome-firefox-50.scope", false);
        let proxy = process(40, "app-gnome-firefox-50.scope", true);
        assert!(!is_the_browser(&proxy, &plain));
        assert!(!is_the_browser(&Process::default(), &plain));
    }

    #[test]
    fn a_pages_process_belongs_to_the_browser_that_started_it() {
        let plain = process(50, "app-gnome-org.gnome.Epiphany-50.scope", false);
        let child = Process {
            parents: vec![61, 60, 50],
            ..process(62, "x.scope", true)
        };
        assert!(is_part_of(&child, &plain));
        assert!(!is_the_browser(&child, &plain));
        let stranger = Process {
            parents: vec![7],
            ..child
        };
        assert!(!is_part_of(&stranger, &plain));
        // In a Flatpak, the page is another start of the same app.
        let flatpak = process(50, "app-flatpak-org.gnome.Epiphany-50.scope", false);
        let page = process(62, "app-flatpak-org.gnome.Epiphany-61.scope", true);
        assert!(is_part_of(&page, &flatpak));
        assert!(!is_part_of(
            &Process {
                is_proxy: false,
                ..page
            },
            &flatpak
        ));
        let other = process(62, "app-flatpak-org.example.Fake-61.scope", true);
        assert!(!is_part_of(&other, &flatpak));
    }
}
