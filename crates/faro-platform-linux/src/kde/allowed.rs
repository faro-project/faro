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
//! each version of KDE. KWin has refused by then, so what counts is any file
//! of the member's that isn't a plain copy of the package's and
//!
//! * takes the place of Faro's, or
//! * mentions the agent's program anywhere, whatever stands around it, or
//!   starts it by a link, or by a name with a variable in it, which only KDE
//!   can fill in, or
//! * is too large to be read ([`MAX_BYTES`]).
//!
//! However many files there are, and however deep they lie, all are looked at.
//! A folder that takes long costs the captures nothing (`kde/mod.rs`).
//!
//! # Not seen
//!
//! * A file in another directory of the member's, where their session has
//!   KWin look by `XDG_DATA_HOME` or `XDG_DATA_DIRS`; or a session that takes
//!   `/usr/share` out of the latter. The service gives the agent neither
//!   variable (`crate::agent_env`), and KWin's own can't be read.
//! * The member's own menu files (`~/.config/menus`), which can leave Faro's
//!   entry, with every other, out of what KDE knows, or add entries from any
//!   other folder. The first was seen with KWin 5.27.
//! * A file that was changed or removed after KDE read it, for as long as KDE
//!   doesn't look again.
//! * A link to the agent whose path is given from another folder than `/` or
//!   the member's own.
//!
//! KWin's refusal is then only logged, and the desktop asks for the screen.

use std::collections::VecDeque;
use std::path::{Path, PathBuf};

use super::proto::{RESTRICTED_KEY, SHOT_INTERFACE};
use crate::layout::{AGENT_PROGRAM, DESKTOP_FILE};

/// The `permission` of the `permission_revoked` signal.
pub const PERMISSION: &str = "kwin_screenshot";

/// The largest desktop file read. An ordinary one has a few thousand bytes.
const MAX_BYTES: u64 = 16 * 1024 * 1024;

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
    /// The member's folder, where KWin is started: a program's name that
    /// isn't a whole path counts from there.
    pub home: PathBuf,
}

impl Default for Files {
    fn default() -> Self {
        Files {
            desktop_file: DESKTOP_FILE.into(),
            program: AGENT_PROGRAM.into(),
            members: members_dirs(|name| std::env::var_os(name).map(PathBuf::from)),
            home: std::env::var_os("HOME").unwrap_or("/".into()).into(),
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
        for at in [
            "applications",
            "flatpak/exports/share/applications",
            // Plasma 5's, for services: one may say that it is a program.
            "kservices5",
        ] {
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
    /// Another one that is about the agent, or can't be read for its size.
    AnotherEntry,
}

/// What the package's desktop file says that matters to KWin. Only for that
/// one, which is written plainly: the member's are judged by [`is_about`].
#[derive(Debug, Default)]
struct Entry {
    programs: Vec<PathBuf>,
    allows: bool,
    deleted: bool,
}

impl Entry {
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
            let value = value.trim();
            match key.trim_end() {
                "Hidden" => entry.deleted = value == "true",
                // KDE's lists have commas, not the semicolons of the others.
                RESTRICTED_KEY => {
                    entry.allows = value.split(',').any(|i| i.trim() == SHOT_INTERFACE);
                }
                "Exec" => entry.programs.push(first_word(value).into()),
                _ => {}
            }
        }
        entry
    }

    fn lets(&self, program: &Path) -> bool {
        self.allows && !self.deleted && self.programs.iter().any(|p| same_file(p, program))
    }
}

/// Whether both lead to one file, by whatever links.
fn same_file(a: &Path, b: &Path) -> bool {
    a == b || matches!((a.canonicalize(), b.canonicalize()), (Ok(a), Ok(b)) if a == b)
}

/// Whether a file of the member's with `text` has to do with `program`. No
/// heading, language or `Hidden` is looked at: KDE and Faro could take them
/// differently. A mention is the name of the program's file, as its folder
/// can be written in many ways.
fn is_about(text: &str, program: &Path, home: &Path) -> bool {
    let Some(name) = program.file_name().and_then(|n| n.to_str()) else {
        return false;
    };
    text.split('\n').map(unescape).any(|line| {
        if line.replace('"', "").contains(name) {
            return true;
        }
        let Some((key, value)) = line.split_once('=') else {
            return false;
        };
        if key.split('[').next().map(str::trim) != Some("Exec") {
            return false;
        }
        let word = first_word(value.trim_start());
        // A word that is a whole path takes the place of `home`.
        word.contains('$') || (!word.is_empty() && same_file(&home.join(word), program))
    })
}

/// A line of a desktop file with KDE's `\s`, `\x2f` and so on replaced.
fn unescape(line: &str) -> String {
    let mut out = String::with_capacity(line.len());
    let mut rest = line;
    while let Some((before, after)) = rest.split_once('\\') {
        out.push_str(before);
        let mut chars = after.chars();
        match chars.next() {
            Some('s' | 't' | 'n' | 'r') => out.push(' '),
            Some('x') => {
                let code = after.get(1..3).and_then(|h| u8::from_str_radix(h, 16).ok());
                if let Some(code) = code {
                    out.push(code.into());
                    chars = after[3..].chars();
                }
            }
            Some(other) => out.push(other),
            None => {}
        }
        rest = chars.as_str();
    }
    out + rest
}

/// What a desktop file holds: more than [`MAX_BYTES`] when it is too large.
fn read(file: &Path) -> Option<Vec<u8>> {
    use std::io::Read as _;
    // Not a pipe, on which a read would wait.
    if !std::fs::metadata(file).ok()?.is_file() {
        return None;
    }
    let mut bytes = Vec::new();
    std::fs::File::open(file)
        .and_then(|f| f.take(MAX_BYTES + 1).read_to_end(&mut bytes))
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
        let name = self.desktop_file.file_name()?.to_str()?;
        let is_a_copy = |bytes: &Option<Vec<u8>>| bytes.as_ref() == Some(&packaged);
        // The plain place first, however many others there are.
        for dir in &self.members {
            let own = dir.join(name);
            // One that can't be read takes its place, too.
            if std::fs::symlink_metadata(&own).is_ok() && !is_a_copy(&read(&own)) {
                return Some(InTheWay::SameName);
            }
        }
        // One of the same name in any of them says more than another entry.
        let mut found = None;
        // Each with what it puts before the names in it: KDE takes
        // `org/app.desktop` for `org-app.desktop`.
        let mut dirs: VecDeque<_> = self
            .members
            .iter()
            .map(|d| (d.clone(), String::new()))
            .collect();
        while let Some((dir, before)) = dirs.pop_front() {
            for file in std::fs::read_dir(dir).into_iter().flatten().flatten() {
                let this = format!("{before}{}", file.file_name().to_string_lossy());
                // KDE follows no link to a folder, so this ends.
                if file.file_type().is_ok_and(|t| t.is_dir()) {
                    dirs.push_back((file.path(), format!("{this}-")));
                    continue;
                }
                let same_name = this == name;
                if !this.ends_with(".desktop") || (found.is_some() && !same_name) {
                    continue;
                }
                let bytes = read(&file.path());
                if is_a_copy(&bytes) {
                    continue;
                }
                if same_name {
                    return Some(InTheWay::SameName);
                }
                if bytes.is_some_and(|b| {
                    b.len() as u64 > MAX_BYTES
                        || is_about(&String::from_utf8_lossy(&b), &self.program, &self.home)
                }) {
                    found = Some(InTheWay::AnotherEntry);
                }
            }
        }
        found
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
            std::fs::write(at("agent-of-faro"), "").unwrap();
            let files = Files {
                desktop_file: at("system/faro.desktop"),
                program: at("agent-of-faro"),
                members: vec![at("missing"), at("own")],
                home: dir.path().into(),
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
        home.write("own/broken.desktop", "[Desktop Entry]\nExec=\n=\nExec\n\\");
        home.write("own/notes.txt", "[Desktop Entry]\nExec=PROGRAM\n");
        home.write("own/lets.desktop", LETS);
        assert_eq!(home.files.in_the_way(), None);
        for text in [
            "[Desktop Entry]\nExec=\"PROGRAM\" -v\n",
            "[Desktop Entry]\nExec=\"\"PROGRAM -v\n",
            "[Desktop Entry]\nExec=/bin/true\n[X]\n[Desktop Entry]\nExec=PROGRAM\n",
            "[Desktop Entry]\nExec=/bin/true\nExec[de]=PROGRAM\n",
            &LETS.replace("ScreenShot2", "ScreenShot2;x"),
            // KDE 5.27 reads each of these as an entry for the agent. Here
            // no reading of Faro's own is asked for (rigs/kde-capture.sh).
            "[Desktop Entry]x\nExec=PROGRAM\n",
            "[Desktop Entry]\nHidden=true\nHidden[C]=false\nExec=PROGRAM\n",
            &format!("[Desktop Entry]\n#{}\nExec=PROGRAM\n", "x".repeat(300_000)),
            r"[Desktop Entry]
              E\x78ec=\s/usr/lib\x2ffaro/\x61gent-of-faro",
            "[Desktop Entry]\nExec[$e]=/usr/lib/faro/age${NOPE}nt\n",
            "[Desktop Entry]\nExec=../../../../usr/lib/faro/agent-of-faro\n",
        ] {
            home.write("own/kde/x.desktop", text);
            let found = home.files.in_the_way();
            assert_eq!(found, Some(InTheWay::AnotherEntry), "{text}");
        }
        home.remove("own/kde/x.desktop");
        // However deep, and however many others there are.
        let deep = "own/a/b/c/d/e/f/g";
        std::fs::create_dir_all(home.dir.path().join(deep)).unwrap();
        for n in 0..10_500 {
            home.write(&format!("own/a/{n}.txt"), "");
        }
        assert_eq!(home.files.in_the_way(), None);
        home.write(
            &format!("{deep}/x.desktop"),
            "[Desktop Entry]\nExec=PROGRAM\n",
        );
        assert_eq!(home.files.in_the_way(), Some(InTheWay::AnotherEntry));
        home.remove(&format!("{deep}/x.desktop"));
        // Too large to be read.
        let huge = std::fs::File::create(home.dir.path().join("own/x.desktop")).unwrap();
        huge.set_len(MAX_BYTES).unwrap();
        assert_eq!(home.files.in_the_way(), None);
        huge.set_len(1 << 40).unwrap();
        assert_eq!(home.files.in_the_way(), Some(InTheWay::AnotherEntry));
        home.remove("own/x.desktop");
        // A link to a folder is not followed, as KDE follows none.
        let own = home.dir.path().join("own");
        std::os::unix::fs::symlink(&own, own.join("again")).unwrap();
        assert_eq!(home.files.in_the_way(), None);
        // Through a link.
        let link = home.dir.path().join("link");
        std::os::unix::fs::symlink(&home.files.program, &link).unwrap();
        for program in [link.to_str().unwrap(), "link"] {
            home.write(
                "own/x.desktop",
                &format!("[Desktop Entry]\nExec={program}\n"),
            );
            let found = home.files.in_the_way();
            assert_eq!(found, Some(InTheWay::AnotherEntry), "{program}");
        }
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
            "/data/kservices5",
            "/home/a/.local/share/applications",
            "/home/a/.local/share/flatpak/exports/share/applications",
            "/home/a/.local/share/kservices5",
        ];
        assert_eq!(dirs, want.map(PathBuf::from));
        assert_eq!(members_dirs(|_| None), Vec::<PathBuf>::new());
    }
}
