//! Whether a desktop file of the member's is why KWin refuses the agent
//! (docs/LINUX.md §6.3, §8.1).
//!
//! KWin lets a program see the screen when an installed desktop file says so,
//! and the member's own files count as well: one of the same name as Faro's
//! takes its place, and a second one that starts the agent may be the one
//! KWin finds. So the permission can be taken away without root. The agent
//! then goes on through the desktop's screen share, and allies are told that
//! the permission is off ([`PERMISSION`]).
//!
//! KWin also refuses for reasons that are nobody's doing: right after an
//! install it hasn't read the new file yet. So a refusal alone is only logged.
//! What is reported is a refusal while the package's file says what it should
//! and one of the member's stands in its way.

use std::path::{Path, PathBuf};

use super::proto::{RESTRICTED_KEY, SHOT_INTERFACE};
use crate::layout::{AGENT_PROGRAM, DESKTOP_FILE};

/// The `permission` of the `permission_revoked` signal.
pub const PERMISSION: &str = "kwin_screenshot";

/// The most of a desktop file read, the most of them, and how deep one may
/// lie, as in [`crate::xdg::apps`].
const MAX_BYTES: u64 = 256 * 1024;
const MAX_FILES: usize = 10_000;
const MAX_DEPTH: usize = 3;

/// Which files are looked at. The default is what the agent uses; tests use
/// others.
#[derive(Debug, Clone)]
pub struct Files {
    /// The one that lets the agent see the screen.
    pub desktop_file: PathBuf,
    /// The program it names.
    pub program: PathBuf,
    /// Where the member's own desktop files are.
    pub members: Vec<PathBuf>,
}

impl Default for Files {
    fn default() -> Self {
        Files {
            desktop_file: DESKTOP_FILE.into(),
            program: AGENT_PROGRAM.into(),
            members: members_dirs(|name| std::env::var_os(name).map(PathBuf::from)),
        }
    }
}

/// The member's directories for desktop files. `~/.local/share` also when
/// `XDG_DATA_HOME` names another: the agent's environment need not be KWin's.
fn members_dirs(var: impl Fn(&str) -> Option<PathBuf>) -> Vec<PathBuf> {
    let home = var("HOME").filter(|h| h.is_absolute());
    let own = home.map(|h| h.join(".local/share"));
    let data = var("XDG_DATA_HOME").filter(|d| d.is_absolute());
    let mut dirs = Vec::new();
    for data in data.into_iter().chain(own) {
        for at in ["applications", "flatpak/exports/share/applications"] {
            let dir = data.join(at);
            if !dirs.contains(&dir) {
                dirs.push(dir);
            }
        }
    }
    dirs
}

/// What takes the permission away.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InTheWay {
    /// A file of the same name, which replaces the package's.
    SameName,
    /// Another one that starts the agent.
    AnotherEntry,
}

/// What a desktop file says that matters to KWin.
#[derive(Debug, Default)]
struct Entry {
    program: Option<PathBuf>,
    allows: bool,
    deleted: bool,
}

impl Entry {
    fn parse(text: &str) -> Entry {
        let mut entry = Entry::default();
        let main = text
            .lines()
            .map(str::trim)
            .skip_while(|l| *l != "[Desktop Entry]")
            .skip(1)
            .take_while(|l| !l.starts_with('['));
        for (key, value) in main.filter_map(|l| l.split_once('=')) {
            let value = value.trim();
            match key.trim_end() {
                "Exec" => entry.program = first_word(value).map(PathBuf::from),
                "Hidden" => entry.deleted = value == "true",
                RESTRICTED_KEY => {
                    entry.allows = value.split([',', ';']).any(|i| i.trim() == SHOT_INTERFACE);
                }
                _ => {}
            }
        }
        entry
    }

    fn read(file: &Path) -> Option<Entry> {
        use std::io::Read as _;
        // Not a pipe, on which a read would wait.
        if !std::fs::metadata(file).ok()?.is_file() {
            return None;
        }
        let mut bytes = Vec::new();
        let read = std::fs::File::open(file)
            .and_then(|f| f.take(MAX_BYTES).read_to_end(&mut bytes))
            .is_ok();
        read.then(|| Entry::parse(&String::from_utf8_lossy(&bytes)))
    }

    /// Whether it starts `program`, by whatever links.
    fn starts(&self, program: &Path) -> bool {
        self.program.as_ref().is_some_and(|p| {
            p == program
                || matches!((p.canonicalize(), program.canonicalize()), (Ok(a), Ok(b)) if a == b)
        })
    }

    fn lets(&self, program: &Path) -> bool {
        self.allows && !self.deleted && self.starts(program)
    }
}

/// The program of an `Exec` line, which may be in quotes.
fn first_word(exec: &str) -> Option<&str> {
    match exec.strip_prefix('"') {
        Some(quoted) => quoted.split('"').next(),
        None => exec.split_whitespace().next(),
    }
}

impl Files {
    /// What of the member's takes away the permission the package's file
    /// gives. `None` when nothing does, or that file doesn't give it (which
    /// is the service's to notice, §8.1).
    pub fn in_the_way(&self) -> Option<InTheWay> {
        if !Entry::read(&self.desktop_file)?.lets(&self.program) {
            return None;
        }
        let name = self.desktop_file.file_name()?;
        for dir in &self.members {
            let own = dir.join(name);
            // One that can't be read takes its place, too.
            if std::fs::symlink_metadata(&own).is_ok()
                && !Entry::read(&own).is_some_and(|e| e.lets(&self.program))
            {
                return Some(InTheWay::SameName);
            }
        }
        let mut left = MAX_FILES;
        self.members
            .iter()
            .any(|dir| self.another_in(dir, MAX_DEPTH, &mut left))
            .then_some(InTheWay::AnotherEntry)
    }

    fn another_in(&self, dir: &Path, depth: usize, left: &mut usize) -> bool {
        let Ok(files) = std::fs::read_dir(dir) else {
            return false;
        };
        for path in files.flatten().map(|f| f.path()) {
            if *left == 0 {
                return false;
            }
            *left -= 1;
            let found = if path.is_dir() {
                depth > 1 && self.another_in(&path, depth - 1, left)
            } else {
                path.extension().is_some_and(|e| e == "desktop")
                    && Entry::read(&path)
                        .is_some_and(|e| !e.deleted && !e.allows && e.starts(&self.program))
            };
            if found {
                return true;
            }
        }
        false
    }
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;

    struct Home {
        dir: tempfile::TempDir,
        files: Files,
    }

    const LETS: &str = "[Desktop Entry]\nType=Application\nName=Faro\nExec=PROGRAM --x\n\
                        X-KDE-DBUS-Restricted-Interfaces=org.kde.KWin.ScreenShot2\n";

    impl Home {
        fn new() -> Home {
            let dir = tempfile::tempdir().unwrap();
            let at = |name: &str| dir.path().join(name);
            for d in ["system", "own/kde"] {
                std::fs::create_dir_all(at(d)).unwrap();
            }
            std::fs::write(at("agent"), "").unwrap();
            let files = Files {
                desktop_file: at("system/faro.desktop"),
                program: at("agent"),
                members: vec![at("missing"), at("own")],
            };
            let home = Home { dir, files };
            home.write("system/faro.desktop", LETS);
            home
        }

        fn write(&self, name: &str, text: &str) {
            let agent = self.files.program.to_str().unwrap();
            std::fs::write(self.dir.path().join(name), text.replace("PROGRAM", agent)).unwrap();
        }

        fn remove(&self, name: &str) {
            std::fs::remove_file(self.dir.path().join(name)).unwrap();
        }
    }

    #[test]
    fn a_file_of_the_same_name_takes_its_place() {
        let home = Home::new();
        assert_eq!(home.files.in_the_way(), None);
        for text in [
            "",
            "[Desktop Entry]\nHidden=true\n",
            &LETS.replace("ScreenShot2", "Other"),
            &LETS.replace("PROGRAM", "/bin/true"),
            &format!("{LETS}Hidden=true\n"),
        ] {
            home.write("own/faro.desktop", text);
            let found = home.files.in_the_way();
            assert_eq!(found, Some(InTheWay::SameName), "{text}");
        }
        // A copy of the package's changes nothing.
        home.write("own/faro.desktop", LETS);
        assert_eq!(home.files.in_the_way(), None);
        home.remove("own/faro.desktop");
        let own = home.dir.path().join("own/faro.desktop");
        std::os::unix::fs::symlink("/nonexistent", own).unwrap();
        assert_eq!(home.files.in_the_way(), Some(InTheWay::SameName));
    }

    #[test]
    fn a_second_entry_for_the_agent_is_found() {
        let home = Home::new();
        home.write("own/other.desktop", &LETS.replace("PROGRAM", "/bin/true"));
        home.write("own/notes.txt", "[Desktop Entry]\nExec=PROGRAM\n");
        home.write("own/lets.desktop", LETS);
        assert_eq!(home.files.in_the_way(), None);
        home.write(
            "own/kde/x.desktop",
            "[Desktop Entry]\nExec=\"PROGRAM\" -v\n",
        );
        assert_eq!(home.files.in_the_way(), Some(InTheWay::AnotherEntry));
        home.remove("own/kde/x.desktop");
        // Through a link.
        let link = home.dir.path().join("link");
        std::os::unix::fs::symlink(&home.files.program, &link).unwrap();
        let text = format!("[Desktop Entry]\nExec={}\n", link.display());
        home.write("own/x.desktop", &text);
        assert_eq!(home.files.in_the_way(), Some(InTheWay::AnotherEntry));
        // The package's own file is gone or says something else: not theirs.
        home.write("system/faro.desktop", "[Desktop Entry]\nExec=PROGRAM\n");
        assert_eq!(home.files.in_the_way(), None);
        home.remove("system/faro.desktop");
        assert_eq!(home.files.in_the_way(), None);
    }

    #[test]
    fn the_members_directories() {
        let dirs = members_dirs(|name| match name {
            "HOME" => Some("/home/a".into()),
            "XDG_DATA_HOME" => Some("/data".into()),
            _ => None,
        });
        let want = [
            "/data/applications",
            "/data/flatpak/exports/share/applications",
            "/home/a/.local/share/applications",
            "/home/a/.local/share/flatpak/exports/share/applications",
        ];
        assert_eq!(dirs, want.map(PathBuf::from));
        assert_eq!(members_dirs(|_| None), Vec::<PathBuf>::new());
    }
}
