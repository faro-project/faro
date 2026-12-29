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
//! * starts it by a link, or
//! * names a program that only KDE can work out: with a `$`, a quote that is
//!   never closed, or bytes that aren't UTF-8, or
//! * is too large to be read ([`MAX_BYTES`]).
//!
//! **"Starts it by a link"** means that the first word of an `Exec` line leads
//! to the agent. Faro reads that word as KDE and KWin do, by the sources and
//! compared with the libraries themselves (docs/LINUX.md §19): kconfig
//! replaces the escapes (`\s`, `\x2f`), then Qt's `QProcess::splitCommand`
//! splits the line, and KWin follows the first word to a file. Versions of KDE
//! differ in what they make of a line, and a file counts when one of them would
//! be led to the agent. KWin looks at nothing else: not at `TryExec`, not in
//! `PATH`, and not at what `env` or `sh -c` would start, so a link there takes
//! nothing away and doesn't count.
//!
//! **A link alone is enough.** Many of the system's own entries name a program
//! without its folder (`Exec=libreoffice %U`), and KWin, which a session starts
//! in the member's folder, takes that for a file there. So with a link to the
//! agent at `~/libreoffice` the system's entry becomes a second one for the
//! agent, and the member needs no desktop file. The entries in [`SYSTEM`] are
//! therefore read as well, for such names only. Plasma 5 also gives an entry
//! for a settings module without an `Exec` one of three programs
//! ([`MODULES`]), which are tried in any case.
//!
//! However many files there are, and however deep they lie, all are looked at,
//! KDE's own folders before Flatpak's. A folder that takes long costs the
//! captures nothing (`kde/mod.rs`). A member could make the search endless,
//! though, or have it fill the memory with a folder that goes on for ever. So
//! it stops after a minute ([`Files::limit`]), and it leaves a folder when too
//! many others in it are still to be looked at ([`MAX_WAITING`]): **what can't
//! be looked through counts**, as a file that is too large does.
//!
//! # What can be blamed wrongly
//!
//! The report says that KWin refuses, which is true. Which file is the reason
//! is a guess: when KWin refuses for another one (it hasn't read a new file
//! yet, or one of those below), any file that counts is taken for it. That can
//! be a harmless changed copy of Faro's, one that only mentions the agent, and
//! also one that **has nothing to do with it**: an entry of the member's whose
//! program has a `$`, an open quote or bytes that aren't UTF-8 in it, or a
//! file over 16 MiB. A link such as `~/vim` counts also where KWin runs in
//! another folder, and so does a folder that takes more than a minute for no
//! fault of the member's, on a disk or a server that hangs, or one with tens of
//! thousands of folders in it.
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
//!   doesn't look again; and a link that was changed or removed between KWin's
//!   look at it and Faro's.
//! * A link that leads KWin elsewhere than Faro: a path that isn't whole, when
//!   KWin was started in another folder than `/` or the member's own, and one
//!   through `/proc/self`, which is another place for each program.
//! * An entry of the system's that becomes one for the agent in another way: one
//!   outside [`SYSTEM`], and one that names a whole path, or one with a
//!   variable, in a place where the member can put a link.
//! * What a version of KDE makes of a line that is none of those compared or
//!   read: kconfig 5.115, 6.12, 6.29 and 6.30, Qt 5.15 and 6.11.
//!
//! KWin's refusal is then only logged, and the desktop asks for the screen.

use std::cell::Cell;
use std::collections::VecDeque;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use super::proto::{RESTRICTED_KEY, SHOT_INTERFACE};
use crate::layout::{AGENT_PROGRAM, DESKTOP_FILE};

/// The `permission` of the `permission_revoked` signal.
pub const PERMISSION: &str = "kwin_screenshot";

/// The largest desktop file read. An ordinary one has a few thousand bytes.
const MAX_BYTES: u64 = 16 * 1024 * 1024;

/// How much the folders that are still to be looked at may take, in bytes, for
/// each folder the search begins with. That is about 150,000 folders with
/// short names, and a couple of thousand with paths near the longest there
/// can be.
const MAX_WAITING: usize = 16 * 1024 * 1024;

/// Where the system's desktop files are: the directories every KDE session
/// looks in, and those of Flatpak and Snap. `kservices5` is Plasma
/// 5's, for services.
const SYSTEM: [&str; 6] = [
    "/usr/share/applications",
    "/usr/share/kservices5",
    "/usr/local/share/applications",
    "/usr/local/share/kservices5",
    "/var/lib/flatpak/exports/share/applications",
    "/var/lib/snapd/desktop/applications",
];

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
    /// Where the system's are.
    pub system: Vec<PathBuf>,
    /// The member's folder, where a session starts KWin: a program's name
    /// that isn't a whole path counts from there, or from `/`.
    pub home: PathBuf,
    /// How long the search may take. It then stops at the next file, folder or
    /// line, and what couldn't be looked through counts
    /// ([`InTheWay::Endless`]). An ordinary folder takes a small part of a
    /// second.
    pub limit: Duration,
}

impl Default for Files {
    fn default() -> Self {
        Files {
            desktop_file: DESKTOP_FILE.into(),
            program: AGENT_PROGRAM.into(),
            members: members_dirs(|name| std::env::var_os(name).map(PathBuf::from)),
            system: SYSTEM.map(PathBuf::from).into(),
            home: std::env::var_os("HOME").unwrap_or("/".into()).into(),
            limit: Duration::from_secs(60),
        }
    }
}

/// The member's directories for desktop files. `~/.local/share` also when
/// `XDG_DATA_HOME` names another: the agent's environment need not be KWin's.
/// An agent the service started has only `HOME`. KDE's own come first: it reads
/// Flatpak's only in a session that was told to.
fn members_dirs(var: impl Fn(&str) -> Option<PathBuf>) -> Vec<PathBuf> {
    let home = var("HOME").filter(|h| h.is_absolute());
    let own = home.map(|h| h.join(".local/share"));
    let data = var("XDG_DATA_HOME").filter(|d| d.is_absolute());
    let mut dirs = Vec::new();
    for at in [
        "applications",
        // Plasma 5's, for services: one may say that it is a program.
        "kservices5",
        "flatpak/exports/share/applications",
    ] {
        for data in data.iter().chain(&own) {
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
    /// A link to the agent by a name that an entry of the system's has for its
    /// program.
    Link,
    /// There is too much to look through, or a folder or file that doesn't
    /// answer.
    Endless,
}

/// What the package's desktop file says that matters to KWin. Only for that
/// one, which is written plainly: the member's are judged by [`Search::is_about`].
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
                "Exec" => entry
                    .programs
                    .push(first_word(value.as_bytes()).text.into()),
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

/// The programs Plasma 5 gives an entry for a settings module that names
/// none (kservice's `kservice.cpp`), without a folder.
const MODULES: [&str; 3] = ["kcmshell5", "kinfocenter", "systemsettings5"];

/// One search: what it looks for, and until when.
struct Search<'a> {
    program: &'a Path,
    /// Where `program` really is.
    real: Option<PathBuf>,
    home: &'a Path,
    until: Instant,
    /// A folder was left because of [`MAX_WAITING`].
    left_out: Cell<bool>,
}

impl<'a> Search<'a> {
    fn new(files: &'a Files) -> Search<'a> {
        Search {
            program: &files.program,
            real: files.program.canonicalize().ok(),
            home: &files.home,
            until: Instant::now() + files.limit,
            left_out: Cell::new(false),
        }
    }

    /// The desktop files in `dir` and the folders below it, until the time is
    /// over.
    fn entries(&self, dir: &Path) -> Entries<'_> {
        Entries {
            search: self,
            now: None,
            dirs: [(dir.to_owned(), String::new())].into(),
            waiting: 0,
        }
    }

    fn is_over(&self) -> bool {
        Instant::now() >= self.until
    }

    /// Whether `word` leads to the agent from `folder`. A whole path takes the
    /// place of the folder.
    fn leads(&self, word: &str, folder: &Path) -> bool {
        let path = folder.join(word);
        path == self.program || (self.real.is_some() && path.canonicalize().ok() == self.real)
    }

    /// [`Self::leads`] for a file of the member's: from their folder, or `/`.
    fn starts(&self, word: &str) -> bool {
        self.leads(word, self.home) || self.leads(word, Path::new("/"))
    }

    /// Whether the member's folder has a link to the agent by a name that one
    /// of the system's entries gives without a folder. A whole path there is
    /// not the member's doing.
    fn has_a_link(&self, system: &[PathBuf]) -> bool {
        if MODULES.iter().any(|m| self.leads(m, self.home)) {
            return true;
        }
        let named = |line: &[u8]| {
            words(line).is_some_and(|words| {
                words.iter().any(|w| {
                    !w.text.is_empty() && !w.text.starts_with('/') && self.leads(&w.text, self.home)
                })
            })
        };
        let mut entries = system.iter().flat_map(|dir| self.entries(dir));
        entries.any(|(_, file)| read(&file).is_some_and(|b| b.split(|b| *b == b'\n').any(named)))
    }

    /// Whether a file of the member's with `text` has to do with the agent. No
    /// heading, language or `Hidden` is looked at: KDE and Faro could take them
    /// differently. A mention is the name of the program's file, as its folder
    /// can be written in many ways. `false` when the time is over.
    fn is_about(&self, text: &[u8]) -> bool {
        let Some(name) = self.program.file_name() else {
            return false;
        };
        let name = name.as_encoded_bytes();
        for line in text.split(|b| *b == b'\n') {
            if self.is_over() {
                return false;
            }
            if self.line_is_about(line, name)
                // KDE 5 leaves out every carriage return, KDE 6 only the last.
                || (line.contains(&b'\r') && self.line_is_about(&without(line, b'\r'), name))
                // KDE 6 takes each part of a very long line for a line.
                || PARTS.iter().any(|n| {
                    line.len() > *n && line.chunks(*n).any(|part| self.line_is_about(part, name))
                })
            {
                return true;
            }
        }
        false
    }

    /// [`Self::is_about`] for one line, read in each way KDE has.
    fn line_is_about(&self, line: &[u8], name: &[u8]) -> bool {
        let mentions = |text: &[u8]| {
            let text = without(text, b'"');
            text.windows(name.len()).any(|w| w == name)
        };
        let equals = line.iter().position(|b| *b == b'=');
        let (key, value) = line.split_at(equals.unwrap_or(line.len()));
        let value = value.strip_prefix(b"=").unwrap_or_default();
        [key, value]
            .iter()
            .any(|part| readings(part).iter().any(|r| mentions(r)))
            || words(line).is_some_and(|words| {
                // An empty one is no program, whatever quote is open.
                let mut named = words.iter().filter(|w| !w.text.is_empty());
                named.any(|w| w.unclear() || self.starts(&w.text))
            })
    }
}

/// The first word of an `Exec` line, in each way KDE has to read it. `None`
/// for another line.
fn words(line: &[u8]) -> Option<Vec<Word>> {
    let equals = line.iter().position(|b| *b == b'=')?;
    let readings = is_exec(&line[..equals]).then(|| readings(&line[equals + 1..]))?;
    Some(readings.iter().map(|value| first_word(value)).collect())
}

/// The desktop files in a directory and those below it, each with the name KDE
/// gives it: `org-app.desktop` for `org/app.desktop`. A folder can go on for
/// ever, and may never have such a file in it, so the time and the memory are
/// looked at for everything in it, not only for what is given out.
struct Entries<'a> {
    search: &'a Search<'a>,
    now: Option<(std::fs::ReadDir, String)>,
    /// Each with what it puts before the names in it.
    dirs: VecDeque<(PathBuf, String)>,
    /// What `dirs` takes, in bytes.
    waiting: usize,
}

/// What a folder in [`Entries::dirs`] takes.
fn size((dir, before): &(PathBuf, String)) -> usize {
    size_of::<(PathBuf, String)>() + dir.as_os_str().len() + before.len()
}

impl Iterator for Entries<'_> {
    type Item = (String, PathBuf);

    fn next(&mut self) -> Option<Self::Item> {
        while !self.search.is_over() {
            let Some((files, before)) = &mut self.now else {
                let next = self.dirs.pop_front()?;
                self.waiting = self.waiting.saturating_sub(size(&next));
                let (dir, before) = next;
                self.now = std::fs::read_dir(dir).ok().map(|files| (files, before));
                continue;
            };
            let Some(file) = files.next() else {
                self.now = None;
                continue;
            };
            let Ok(file) = file else { continue };
            let name = format!("{before}{}", file.file_name().to_string_lossy());
            // KDE follows no link to a folder, so no folder comes twice.
            if file.file_type().is_ok_and(|t| t.is_dir()) {
                let dir = (file.path(), format!("{name}-"));
                self.waiting += size(&dir);
                if self.waiting > MAX_WAITING {
                    self.search.left_out.set(true);
                    self.now = None;
                    self.dirs = VecDeque::new();
                    return None;
                }
                self.dirs.push_back(dir);
            } else if name.ends_with(".desktop") {
                return Some((name, file.path()));
            }
        }
        None
    }
}

/// After how many bytes KDE 6 cuts a line: the 1.5 MiB of kconfig's
/// `kconfigini.cpp`, or one less, by the version of Qt.
const PARTS: [usize; 2] = [1_572_863, 1_572_864];

/// Whether KDE takes `key` for `Exec`, in some language or with an option
/// (`Exec[de]`, `Exec[$e]`). KDE replaces the escapes of a key twice, up to
/// some version 6.
fn is_exec(key: &[u8]) -> bool {
    let key = key.split(|b| *b == b'[').next().unwrap_or_default();
    let once = unescape(trim(key), false);
    let twice = unescape(trim(&once), false);
    [once, twice].iter().any(|k| as_text(trim(k)) == b"Exec")
}

/// What is left of `bytes` when KDE makes a text of them: without a byte
/// order mark at the start, and, in KDE 6, only as far as a NUL. KDE 5 keeps
/// the NUL, and then finds no file.
fn as_text(bytes: &[u8]) -> &[u8] {
    let bytes = bytes.strip_prefix(b"\xef\xbb\xbf").unwrap_or(bytes);
    bytes.split(|b| *b == 0).next().unwrap_or_default()
}

fn without(bytes: &[u8], unwanted: u8) -> Vec<u8> {
    bytes.iter().copied().filter(|b| *b != unwanted).collect()
}

/// Without the white space KDE 6 takes away at both ends. KDE 5 leaves `\v`
/// and `\f`, which matters only to a value: [`readings`].
fn trim(mut bytes: &[u8]) -> &[u8] {
    while let [b' ' | b'\t'..=b'\r', rest @ ..] = bytes {
        bytes = rest;
    }
    while let [rest @ .., b' ' | b'\t'..=b'\r'] = bytes {
        bytes = rest;
    }
    bytes
}

/// What the versions of KDE make of a value: kconfig 5.115, kconfig 6.12, and
/// kconfig 6.29, which gives up at an escape it doesn't know.
fn readings(raw: &[u8]) -> Vec<Vec<u8>> {
    let trimmed = trim(raw);
    if !trimmed.contains(&b'\\') {
        return vec![trimmed.to_vec()];
    }
    let mut readings = vec![unescape(trimmed, false), unescape(trimmed, true)];
    // KDE 5 leaves a `\v` or `\f` at the end, and takes it with the `\`.
    if trimmed.ends_with(b"\\") {
        readings.push(unescape(raw.trim_ascii_start(), false));
    }
    readings
}

/// A key or value with KDE's escapes replaced, as `printableToString` of
/// kconfig does it. `\,` and `\;` stay as they are, `\x` takes two digits and
/// is an `x` without them, and of any other the `\` stays and the character
/// goes. With `gives_up`, what follows such a one stays as it was written,
/// from the place on up to which the text has been replaced.
fn unescape(raw: &[u8], gives_up: bool) -> Vec<u8> {
    let mut out = Vec::with_capacity(raw.len());
    let mut rest = raw;
    while let [first, after @ ..] = rest {
        rest = after;
        if *first != b'\\' {
            out.push(*first);
            continue;
        }
        let [escape, after @ ..] = rest else {
            break;
        };
        rest = after;
        match escape {
            b's' => out.push(b' '),
            b't' => out.push(b'\t'),
            b'n' => out.push(b'\n'),
            b'r' => out.push(b'\r'),
            b'\\' => out.push(b'\\'),
            b',' | b';' => out.extend([b'\\', *escape]),
            b'x' => {
                let [high, low, after @ ..] = rest else {
                    out.push(b'x');
                    break;
                };
                rest = after;
                let digit = |b: u8| char::from(b).to_digit(16);
                out.push(match (digit(*high), digit(*low)) {
                    (Some(high), Some(low)) => (high * 16 + low) as u8,
                    _ => b'x',
                });
            }
            _ => {
                out.push(b'\\');
                if gives_up {
                    out.extend(&raw[out.len()..]);
                    break;
                }
            }
        }
    }
    out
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

/// The first word of an `Exec` value, which is all KWin looks at.
struct Word {
    text: String,
    /// A quote that was opened and never closed.
    open: bool,
}

impl Word {
    /// Whether Faro can't tell which file it names: there is a variable in
    /// it, which only KDE can fill in, a quote that has no end, or bytes that
    /// are no text, for which KDE puts a character of its own.
    fn unclear(&self) -> bool {
        self.open || self.text.contains(['$', char::REPLACEMENT_CHARACTER])
    }
}

/// Splits as KWin does, by Qt's `QProcess::splitCommand`: words are parted by
/// white space outside quotes, an empty one is none, and three quotes in a
/// row are a quote that belongs to the word. Nothing else has a meaning: no
/// `%f`, no `~`, no `PATH`, and what `env` or `sh -c` would start isn't
/// looked at.
fn first_word(value: &[u8]) -> Word {
    let mut text = String::new();
    let mut quoted = false;
    let mut quotes = 0;
    for c in String::from_utf8_lossy(as_text(value)).chars() {
        if c == '"' {
            quotes += 1;
            if quotes == 3 {
                quotes = 0;
                text.push(c);
            }
            continue;
        }
        quoted ^= quotes == 1;
        quotes = 0;
        if quoted || !c.is_whitespace() {
            text.push(c);
        } else if !text.is_empty() {
            return Word { text, open: false };
        }
    }
    let open = quoted ^ (quotes == 1);
    Word { text, open }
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
        let search = Search::new(self);
        // One of the same name in any of them says more than another entry.
        let mut found = search.has_a_link(&self.system).then_some(InTheWay::Link);
        for (this, file) in self.members.iter().flat_map(|dir| search.entries(dir)) {
            let same_name = this == name;
            if found.is_some() && !same_name {
                continue;
            }
            let bytes = read(&file);
            if is_a_copy(&bytes) {
                continue;
            }
            if same_name {
                return Some(InTheWay::SameName);
            }
            if bytes.is_some_and(|b| b.len() as u64 > MAX_BYTES || search.is_about(&b)) {
                found = Some(InTheWay::AnotherEntry);
            }
        }
        let endless = search.is_over() || search.left_out.get();
        found.or(endless.then_some(InTheWay::Endless))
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

    /// The longest path made here. These tests run on macOS too, which takes
    /// 1,023 bytes where Linux takes 4,095, and counts them after following
    /// `/var`, where its temporary folders are, to `/private/var`.
    const LONGEST: usize = 1_000;

    /// How long the names of [`folders`] are.
    const NAME: usize = 240;

    /// Makes a folder in `dir` for each number. All have long names, so that
    /// some thousands of them reach [`MAX_WAITING`].
    fn folders(dir: &Path, numbers: std::ops::Range<usize>) {
        for n in numbers {
            let folder = dir.join(format!("{n:0>NAME$}"));
            let length = folder.as_os_str().len();
            assert!(length <= LONGEST, "{length} bytes: {}", folder.display());
            std::fs::create_dir_all(folder).unwrap();
        }
    }

    impl Home {
        fn new() -> Home {
            let dir = tempfile::tempdir().unwrap();
            let at = |name: &str| dir.path().join(name);
            for d in ["system/kde", "own/kde"] {
                std::fs::create_dir_all(at(d)).unwrap();
            }
            std::fs::write(at("agent-of-faro"), "").unwrap();
            let files = Files {
                desktop_file: at("system/faro.desktop"),
                program: at("agent-of-faro"),
                members: vec![at("missing"), at("own")],
                system: vec![at("missing"), at("system")],
                home: dir.path().into(),
                limit: Duration::from_secs(60),
            };
            let home = Home { dir, files };
            home.write("system/faro.desktop", LETS);
            home
        }

        fn write(&self, name: &str, text: &str) {
            let agent = self.files.program.to_str().unwrap();
            std::fs::write(self.dir.path().join(name), text.replace("PROGRAM", agent)).unwrap();
        }

        fn link(&self, name: &str) {
            std::os::unix::fs::symlink(&self.files.program, self.dir.path().join(name)).unwrap();
        }

        fn remove(&self, name: &str) {
            std::fs::remove_file(self.dir.path().join(name)).unwrap();
        }

        /// A folder of the member's with a path so long that [`folders`] still
        /// has room in it, and in a folder four further down.
        fn deep(&self) -> PathBuf {
            let length = LONGEST - "/b/c/d/e/".len() - NAME;
            let mut deep = self.dir.path().join("own/kde");
            while deep.as_os_str().len() + 1 < length {
                let left = length - deep.as_os_str().len() - 1;
                deep.push("d".repeat(left.min(NAME)));
            }
            deep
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

    /// KDE's libraries gave each of these to KWin as a link to the agent, or
    /// as something Faro can't follow (docs/LINUX.md §19).
    #[test]
    fn a_link_is_found_however_the_line_is_written() {
        let home = Home::new();
        let at = home.dir.path().to_str().unwrap().to_owned();
        for name in [
            "plain", "q\"y", "t\ty", "é", "b\\y", "b\\,y", "b\\qy", "s y", "p%f", "~",
            // Each reached by one version's reading alone.
            "six\\zy", "five\\",
        ] {
            home.link(name);
        }
        let found = |line: &[u8]| {
            // `@` is the folder of the links.
            let mut text = b"[Desktop Entry]\nType=Application\n".to_vec();
            for byte in line {
                match byte {
                    b'@' => text.extend(at.as_bytes()),
                    byte => text.push(*byte),
                }
            }
            text.push(b'\n');
            std::fs::write(home.dir.path().join("own/x.desktop"), text).unwrap();
            home.files.in_the_way() == Some(InTheWay::AnotherEntry)
        };
        let shown = |line: &[u8]| String::from_utf8_lossy(&line[..line.len().min(80)]).into_owned();
        // KDE cuts a longer line into parts of this length, and takes each
        // for a line (kconfig 6.29 with Qt 6.11).
        let long = |more: usize| [&vec![b'#'; 1_572_863 + more][..], b"Exec=@/plain"].concat();
        let lines: &[&[u8]] = &[
            // The four that were missed.
            b"Exec=\"\" @/plain",
            b"Exec=@/q\"\"\"y",
            b"Exec=\"@/t\\ty\"",
            b"Exec=@/\\xc3\\xa9",
            // Quotes.
            b"Exec=\"@/s y\" -v",
            b"Exec=@/\"s y\" -v",
            b"Exec=\"\" \"\"@/pl\"\"ain",
            // Escapes, also ones that KDE doesn't know.
            b"Exec=\"@/s\\sy\"",
            b"Exec=\\s\\t\\n\\r@/plain\\n-v",
            b"Exec=@/b\\\\y",
            b"Exec=@/b\\,y",
            b"Exec=@/b\\zy",
            b"Exec=@/six\\zy",
            b"Exec=@/b\\\\qy",
            b"Exec=@/plain\\",
            b"Exec=@/plain \\q\\x",
            // What stands around it.
            b"  Exec  =  @/plain \t ",
            b"Exec=@/plain\r",
            b"\x0cExec\x0b=\x0b@/plain",
            b"Exec=@/five\\\x0c",
            "Exec=\u{a0}@/plain\u{3000}-v".as_bytes(),
            "Exec=\u{feff}@/plain".as_bytes(),
            "Exec= \x0c\u{feff}@/plain".as_bytes(),
            "\u{feff}Exec=@/plain".as_bytes(),
            // A carriage return: KDE 5 leaves out every one, KDE 6 the last.
            b"Exec=@/pl\rain",
            b"Exec=@/plain\r-v",
            // Plasma 6 reads as far as a NUL.
            b"Exec=@/plain\0junk",
            b"Exec=@/plain\\x00junk",
            b"Exec\0junk=@/plain",
            // The key.
            b"E\\x78ec=@/plain",
            b"E\\x5cx78ec=@/plain",
            b"Exec\\=@/plain",
            b"Exec[de]=@/plain",
            b"Exec[$i]=@/plain",
            b"Exec[de][$ie]=@/plain",
            b"Exec=/bin/true\n[Desktop Action a]\nExec=@/plain",
            // The rest of the line is not the program.
            b"Exec=@/plain %u",
            b"Exec=@/p%f",
            // From the member's own folder: KDE has no other meaning for `~`.
            b"Exec=plain",
            b"Exec=./plain",
            // Or from `/`.
            b"Exec=.@/plain",
            b"Exec=~",
            // What Faro can't follow.
            b"Exec=$HOME/bin/plain",
            b"Exec[$e]=$NOPE /bin/true",
            b"Exec[$e]=\\x24NOPE/bin/true",
            b"Exec=$(which plain)",
            b"Exec=\"/bin/true -v",
            b"Exec=/bin/\xff",
            b"Exec=/bin/\\xff",
            &long(0),
            &long(1),
            &[&b"Exec=@/plain "[..], &vec![b'x'; 3_000_000]].concat(),
        ];
        let missed: Vec<_> = lines
            .iter()
            .filter(|l| !found(l))
            .map(|l| shown(l))
            .collect();
        assert_eq!(missed, Vec::<String>::new());
        // KWin finds no link in these, and Faro blames none of them.
        let lines: &[&[u8]] = &[
            b"Exec=",
            b"Exec=\"\"",
            b"Exec=\"",
            b"Exec=/bin/true @/plain",
            b"Exec=/bin/true $HOME \"@/plain",
            b"Exec=env @/plain",
            b"Exec=sh -c \"@/plain\"",
            b"Exec=/bin/true\nTryExec=@/plain",
            b"Exec=/bin/true\nPath=@\nName=plain",
            b"Exec=@/plain%f",
            b"Exec=@/plainx",
            b"Exec=@/pl\\x6",
            b"Exec=@/s y -v",
            b"NoExec=@/plain",
            b"Exec",
            b"=@/plain",
            "Exec=/bin/é".as_bytes(),
            &long(2),
        ];
        let blamed: Vec<_> = lines
            .iter()
            .filter(|l| found(l))
            .map(|l| shown(l))
            .collect();
        assert_eq!(blamed, Vec::<String>::new());
    }

    /// The member has no desktop file at all in these.
    #[test]
    fn a_link_by_a_name_the_systems_entries_use() {
        let home = Home::new();
        home.write("system/office.desktop", "[Desktop Entry]\nExec=office %U\n");
        home.write(
            "system/kde/x.desktop",
            "[Desktop Entry]\nExec=\"a b\"/c -v\n",
        );
        home.write(
            "system/other.desktop",
            "[Desktop Entry]\nTryExec=tried\nExec=/bin/whole second\nExec[$e]=$X/y\n",
        );
        std::fs::create_dir(home.dir.path().join("a b")).unwrap();
        // What no entry names takes nothing away.
        for name in ["tried", "whole", "second", "y"] {
            home.link(name);
        }
        assert_eq!(home.files.in_the_way(), None);
        // The last three are Plasma 5's for settings modules without an `Exec`.
        for name in [
            "office",
            "a b/c",
            "kcmshell5",
            "kinfocenter",
            "systemsettings5",
        ] {
            home.link(name);
            assert_eq!(home.files.in_the_way(), Some(InTheWay::Link), "{name}");
            home.remove(name);
        }
        // A program of the member's own by such a name is not the agent.
        home.write("office", "");
        assert_eq!(home.files.in_the_way(), None);
        // A whole path that leads to the agent is the system's own doing.
        home.write("system/second.desktop", "[Desktop Entry]\nExec=PROGRAM\n");
        assert_eq!(home.files.in_the_way(), None);
        // One of the same name still says more.
        home.link("kcmshell5");
        home.write("own/kde/x.desktop", "");
        home.write("system/kde-x.desktop", LETS);
        let deep = Files {
            desktop_file: home.dir.path().join("system/kde-x.desktop"),
            ..home.files.clone()
        };
        assert_eq!(deep.in_the_way(), Some(InTheWay::SameName));
    }

    /// What can't be looked through in time counts.
    #[test]
    fn a_search_has_an_end() {
        let mut home = Home::new();
        let junk = home.dir.path().join("junk");
        std::fs::write(&junk, "Exec=\\qa\n".repeat(100_000)).unwrap();
        let link = |n: usize| {
            let link = home.dir.path().join(format!("own/kde/{n}.desktop"));
            std::os::unix::fs::symlink(&junk, link).unwrap();
        };
        link(0);
        assert_eq!(home.files.in_the_way(), None);
        // One file many times, which costs the member nothing.
        (1..2_000).for_each(link);
        home.files.limit = Duration::from_millis(300);
        let began = Instant::now();
        assert_eq!(home.files.in_the_way(), Some(InTheWay::Endless));
        assert!(began.elapsed() < Duration::from_secs(10));
        // One of the same name is looked for first.
        home.write("own/faro.desktop", "");
        assert_eq!(home.files.in_the_way(), Some(InTheWay::SameName));
    }

    /// Every step of the search looks at the time: a folder that never ends
    /// need not have a desktop file in it, nor a file more than one line that
    /// matters.
    #[test]
    fn each_step_of_a_search_ends_with_the_time() {
        let home = Home::new();
        home.write("system/office.desktop", "Exec=office\n");
        home.link("office");
        home.write("own/a.desktop", "");
        home.write("own/b.desktop", "");
        let own = home.dir.path().join("own");
        let mut search = Search::new(&home.files);
        assert!(search.is_about(b"agent-of-faro"));
        assert!(search.has_a_link(&home.files.system));
        assert_eq!(search.entries(&own).count(), 2);
        search.until = Instant::now();
        assert!(!search.is_about(b"agent-of-faro"));
        assert!(!search.has_a_link(&home.files.system));
        assert_eq!(search.entries(&own).count(), 0);

        // Also in the middle of a folder that gives nothing out.
        let many = home.dir.path().join("many");
        for n in 0..5_000 {
            std::fs::create_dir_all(many.join(n.to_string())).unwrap();
        }
        search.until = Instant::now() + Duration::from_millis(1);
        let mut entries = search.entries(&many);
        assert_eq!(entries.next(), None);
        assert!(entries.now.is_some() || !entries.dirs.is_empty());
    }

    /// Folders are remembered until it is their turn, which a folder without
    /// an end would fill the memory with, long before the time is over.
    #[test]
    fn a_search_remembers_only_so_many_folders() {
        let home = Home::new();
        let deep = home.deep();
        // Each takes about 2,000 bytes: its path, and the name KDE gives it.
        folders(&deep, 0..3_500);
        assert_eq!(home.files.in_the_way(), None);
        folders(&deep, 3_500..10_500);
        assert_eq!(home.files.in_the_way(), Some(InTheWay::Endless));
        // What was found says more.
        home.link("kcmshell5");
        assert_eq!(home.files.in_the_way(), Some(InTheWay::Link));
        // The member's other folders are still looked at.
        home.remove("kcmshell5");
        std::fs::create_dir(home.dir.path().join("own2")).unwrap();
        home.write("own2/x.desktop", "Exec=PROGRAM\n");
        let mut files = home.files.clone();
        files.members.push(home.dir.path().join("own2"));
        assert_eq!(files.in_the_way(), Some(InTheWay::AnotherEntry));
    }

    #[test]
    fn a_search_forgets_the_folders_it_has_looked_at() {
        let home = Home::new();
        let deep = home.deep();
        // Two lots of folders that together are over the limit, and each
        // alone is under it. The second is four folders further down, so the
        // first is looked at and forgotten before the second is found.
        for under in ["a", "b/c/d/e"] {
            folders(&deep.join(under), 0..5_000);
        }
        assert_eq!(home.files.in_the_way(), None);
        // Side by side they are too many at one time.
        folders(&deep.join("f"), 0..5_000);
        assert_eq!(home.files.in_the_way(), Some(InTheWay::Endless));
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
            "/home/a/.local/share/applications",
            "/data/kservices5",
            "/home/a/.local/share/kservices5",
            "/data/flatpak/exports/share/applications",
            "/home/a/.local/share/flatpak/exports/share/applications",
        ];
        assert_eq!(dirs, want.map(PathBuf::from));
        assert_eq!(members_dirs(|_| None), Vec::<PathBuf>::new());
    }
}
