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
//!
//! **Which one stands in its way** isn't judged by what it says. There are
//! many ways to word a file that KDE reads as "not this program" (`NotShowIn`,
//! a list with the wrong separator, a second `[Desktop Entry]`), and more with
//! each version of KDE. KWin has refused by then, so any file of the member's
//! that takes the place of Faro's, or starts the agent, and is not a plain
//! copy of the package's, counts.
//!
//! # Not seen
//!
//! * A file in another directory of the member's, where their session has
//!   KWin look by `XDG_DATA_HOME` or `XDG_DATA_DIRS`; or a session that takes
//!   `/usr/share` out of the latter. The service gives the agent neither
//!   variable (`crate::agent_env`), and KWin's own can't be read.
//! * The member's own menu files (`~/.config/menus`), which can leave Faro's
//!   entry, with every other, out of what KDE knows. Seen with KWin 5.27.
//! * A line that names the agent in a way only KDE understands (`\x2f` for a
//!   slash), in a file of another name.
//!
//! KWin's refusal is then only logged, and the desktop asks for the screen.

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
/// An agent the service started has only `HOME`.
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
    /// More than one when `Exec` is there again, or for a language.
    programs: Vec<PathBuf>,
    allows: bool,
    deleted: bool,
}

impl Entry {
    /// `[Desktop Entry]` may come in several pieces, which KDE puts together.
    fn parse(text: &str) -> Entry {
        let mut entry = Entry::default();
        let mut main = false;
        for line in text.lines().map(str::trim) {
            if line.starts_with('[') {
                main = line == "[Desktop Entry]";
            }
            let Some((key, value)) = line.split_once('=').filter(|_| main) else {
                continue;
            };
            let (key, value) = (key.trim_end(), value.trim());
            match key {
                "Hidden" => entry.deleted = value == "true",
                // KDE's lists have commas, not the semicolons of the others.
                RESTRICTED_KEY => {
                    entry.allows = value.split(',').any(|i| i.trim() == SHOT_INTERFACE);
                }
                _ if key.split('[').next() == Some("Exec") => {
                    entry.programs.push(first_word(value).into());
                }
                _ => {}
            }
        }
        entry
    }

    /// Whether it starts `program`, by whatever links.
    fn starts(&self, program: &Path) -> bool {
        self.programs.iter().any(|p| {
            p == program
                || matches!((p.canonicalize(), program.canonicalize()), (Ok(a), Ok(b)) if a == b)
        })
    }

    fn lets(&self, program: &Path) -> bool {
        self.allows && !self.deleted && self.starts(program)
    }
}

/// What a desktop file holds, as far as it is read.
fn read(file: &Path) -> Option<Vec<u8>> {
    use std::io::Read as _;
    // Not a pipe, on which a read would wait.
    if !std::fs::metadata(file).ok()?.is_file() {
        return None;
    }
    let mut bytes = Vec::new();
    std::fs::File::open(file)
        .and_then(|f| f.take(MAX_BYTES).read_to_end(&mut bytes))
        .ok()?;
    Some(bytes)
}

/// The program of an `Exec` line, any part of which may be in quotes.
fn first_word(exec: &str) -> String {
    let mut quoted = false;
    exec.chars()
        .take_while(|c| {
            quoted ^= *c == '"';
            quoted || !c.is_whitespace()
        })
        .filter(|c| *c != '"')
        .collect()
}

impl Files {
    /// What of the member's takes away the permission the package's file
    /// gives, now that KWin has refused. `None` when nothing does, or that
    /// file doesn't give it (which is the service's to notice, §8.1).
    pub fn in_the_way(&self) -> Option<InTheWay> {
        let packaged = read(&self.desktop_file)?;
        if !Entry::parse(&String::from_utf8_lossy(&packaged)).lets(&self.program) {
            return None;
        }
        let mut search = Search {
            name: self.desktop_file.file_name()?.to_str()?,
            packaged: &packaged,
            program: &self.program,
            left: MAX_FILES,
        };
        // One of the same name in any of them says more than another entry.
        let mut found = None;
        for dir in &self.members {
            match search.dir(dir, "", MAX_DEPTH) {
                Some(InTheWay::SameName) => return Some(InTheWay::SameName),
                other => found = found.or(other),
            }
        }
        found
    }
}

struct Search<'a> {
    /// Of the package's file, and what it holds.
    name: &'a str,
    packaged: &'a [u8],
    program: &'a Path,
    /// How many more files are looked at.
    left: usize,
}

impl Search<'_> {
    /// `before`: what the directory puts before the names in it. KDE takes
    /// `org/app.desktop` for `org-app.desktop`.
    fn dir(&mut self, dir: &Path, before: &str, depth: usize) -> Option<InTheWay> {
        // The plain place first, however many others there are.
        if before.is_empty() {
            let own = dir.join(self.name);
            // One that can't be read takes its place, too.
            if std::fs::symlink_metadata(&own).is_ok() && !self.is_a_copy(read(&own)) {
                return Some(InTheWay::SameName);
            }
        }
        let mut found = None;
        for file in std::fs::read_dir(dir).ok()?.flatten() {
            if self.left == 0 {
                break;
            }
            self.left -= 1;
            let (path, name) = (file.path(), file.file_name());
            let name = format!("{before}{}", name.to_string_lossy());
            let this = if path.is_dir() {
                (depth > 1)
                    .then(|| self.dir(&path, &format!("{name}-"), depth - 1))
                    .flatten()
            } else {
                self.file(&path, &name)
            };
            match this {
                Some(InTheWay::SameName) => return this,
                other => found = found.or(other),
            }
        }
        found
    }

    fn file(&self, path: &Path, name: &str) -> Option<InTheWay> {
        if name == self.name {
            return (!self.is_a_copy(read(path))).then_some(InTheWay::SameName);
        }
        if !name.ends_with(".desktop") {
            return None;
        }
        let bytes = read(path)?;
        let entry = Entry::parse(&String::from_utf8_lossy(&bytes));
        (!entry.deleted && entry.starts(self.program) && !self.is_a_copy(Some(bytes)))
            .then_some(InTheWay::AnotherEntry)
    }

    fn is_a_copy(&self, bytes: Option<Vec<u8>>) -> bool {
        bytes.is_some_and(|b| b == self.packaged)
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
            // What KDE reads otherwise than it looks (rigs/kde-capture.sh,
            // reworded).
            &format!("{LETS}NotShowIn=KDE;\n"),
            &format!("{LETS}OnlyShowIn=GNOME;\n"),
            &LETS.replace("ScreenShot2", "ScreenShot2;x"),
            &format!("{LETS}[X]\na=b\n[Desktop Entry]\n{RESTRICTED_KEY}=none\n"),
        ] {
            home.write("own/faro.desktop", text);
            let found = home.files.in_the_way();
            assert_eq!(found, Some(InTheWay::SameName), "{text}");
        }
        // A copy of the package's changes nothing.
        home.write("own/faro.desktop", LETS);
        assert_eq!(home.files.in_the_way(), None);
        home.remove("own/faro.desktop");
        // KDE takes a directory's name for the first part of a file's.
        home.write("own/kde/faro.desktop", "");
        assert_eq!(home.files.in_the_way(), None);
        let deep = Files {
            desktop_file: home.dir.path().join("system/kde-faro.desktop"),
            ..home.files.clone()
        };
        home.write("system/kde-faro.desktop", LETS);
        assert_eq!(deep.in_the_way(), Some(InTheWay::SameName));
        home.write("own/kde/faro.desktop", LETS);
        assert_eq!(deep.in_the_way(), None);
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
        for text in [
            "[Desktop Entry]\nExec=\"PROGRAM\" -v\n",
            "[Desktop Entry]\nExec=\"\"PROGRAM -v\n",
            "[Desktop Entry]\nExec=/bin/true\n[X]\n[Desktop Entry]\nExec=PROGRAM\n",
            "[Desktop Entry]\nExec=/bin/true\nExec[de]=PROGRAM\n",
            &LETS.replace("ScreenShot2", "ScreenShot2;x"),
        ] {
            home.write("own/kde/x.desktop", text);
            let found = home.files.in_the_way();
            assert_eq!(found, Some(InTheWay::AnotherEntry), "{text}");
        }
        home.write(
            "own/kde/x.desktop",
            "[Desktop Entry]\nHidden=true\nExec=PROGRAM\n",
        );
        assert_eq!(home.files.in_the_way(), None);
        home.write("own/kde/x.desktop", "[X]\nExec=PROGRAM\n");
        assert_eq!(home.files.in_the_way(), None);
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
