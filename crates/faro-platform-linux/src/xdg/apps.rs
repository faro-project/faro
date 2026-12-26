//! What the installed desktop files call an app (LINUX.md §7.1).
//!
//! A window says who it is with a word: its app id on Wayland
//! (`org.gnome.Nautilus`), its `WM_CLASS` on X11 (`Google-chrome`). The app's
//! desktop file (`org.gnome.Nautilus.desktop`) is called after that word, or
//! names it as its `StartupWMClass`, and holds the name a person knows the
//! app by (`Files`).
//!
//! **Only the computer's own files are read** ([`SYSTEM_DIRS`]): those of its
//! packages, and of the Flatpaks and Snaps installed for everyone. The name
//! is what allies read. A desktop file in the member's own data directory
//! (`~/.local/share/applications`, or a Flatpak installed for them alone)
//! is theirs to write, so what it says is not taken from there; nor is
//! `XDG_DATA_DIRS` followed, which could lead there. Such an app goes by
//! what its window or its desktop says, as any app without a desktop file
//! does.
//!
//! The name is the file's plain `Name`, not a translation, so that one app
//! has one name whatever the session's language is.

use std::io::Read as _;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::SystemTime;

/// Where desktop files are looked for, the first that has one winning.
pub const SYSTEM_DIRS: [&str; 4] = [
    "/usr/local/share/applications",
    "/usr/share/applications",
    "/var/lib/flatpak/exports/share/applications",
    "/var/lib/snapd/desktop/applications",
];

/// The largest file read, and the most files: far above what any computer
/// has.
const MAX_BYTES: u64 = 256 * 1024;
const MAX_FILES: usize = 10_000;
/// How deep a file may lie: `kde4/okular.desktop` has the id
/// `kde4-okular`.
const MAX_DEPTH: usize = 3;

/// One app's desktop file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DesktopEntry {
    /// The file's name without `.desktop`.
    pub id: String,
    pub name: String,
    pub wm_class: Option<String>,
    /// Not in the menus: often a helper of the app that is.
    pub hidden_in_menus: bool,
}

impl DesktopEntry {
    /// From the text of `<id>.desktop`. `None` for one that isn't an app's
    /// (a link), counts as deleted, or has no name.
    pub fn parse(id: &str, text: &str) -> Option<DesktopEntry> {
        let main = text
            .lines()
            .map(str::trim)
            .skip_while(|l| *l != "[Desktop Entry]")
            .skip(1)
            .take_while(|l| !l.starts_with('['));
        let (mut name, mut kind, mut class) = (None, None, None);
        let (mut deleted, mut hidden_in_menus) = (false, false);
        for line in main {
            let Some((key, value)) = line.split_once('=') else {
                continue;
            };
            match key.trim_end() {
                "Name" => name = Some(unescape(value)),
                "Type" => kind = Some(unescape(value)),
                "StartupWMClass" => class = Some(unescape(value)),
                "Hidden" => deleted = value.trim() == "true",
                "NoDisplay" => hidden_in_menus = value.trim() == "true",
                _ => {}
            }
        }
        if deleted || kind.as_deref() != Some("Application") {
            return None;
        }
        Some(DesktopEntry {
            id: id.to_owned(),
            name: name.filter(|n| !n.is_empty())?,
            wm_class: class.filter(|c| !c.is_empty()),
            hidden_in_menus,
        })
    }
}

/// A desktop file's `\s`, `\n`, `\t`, `\r` and `\\`.
fn unescape(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    let mut chars = value.trim().chars();
    while let Some(c) = chars.next() {
        match c {
            '\\' => match chars.next() {
                Some('s' | 'n' | 't' | 'r') => out.push(' '),
                Some(other) => out.push(other),
                None => {}
            },
            c => out.push(c),
        }
    }
    out.trim().to_owned()
}

/// The apps the desktop files describe.
#[derive(Debug, Clone, Default)]
pub struct Apps(Vec<DesktopEntry>);

impl Apps {
    /// `entries` in the order of their directories: of two with one id, the
    /// first counts.
    pub fn new(entries: impl IntoIterator<Item = DesktopEntry>) -> Apps {
        let mut seen = std::collections::HashSet::new();
        let mut all: Vec<_> = entries
            .into_iter()
            .filter(|e| seen.insert(e.id.clone()))
            .collect();
        // Of several that fit a word, one a person starts comes first.
        all.sort_by_key(|e| e.hidden_in_menus);
        Apps(all)
    }

    /// The app that goes by one of `words`, the first word that fits
    /// winning. A file's own name comes before a `StartupWMClass`, and the
    /// same letters before the same but for their case (`Google-chrome`).
    pub fn find(&self, words: &[&str]) -> Option<&DesktopEntry> {
        words
            .iter()
            .map(|w| w.trim().trim_end_matches(".desktop"))
            .filter(|w| !w.is_empty())
            .find_map(|w| {
                let first = |fits: &dyn Fn(&DesktopEntry) -> bool| self.0.iter().find(|e| fits(e));
                let class = |e: &DesktopEntry, f: &dyn Fn(&str) -> bool| {
                    e.wm_class.as_deref().is_some_and(f)
                };
                first(&|e| e.id == w)
                    .or_else(|| first(&|e| e.id.eq_ignore_ascii_case(w)))
                    .or_else(|| first(&|e| class(e, &|c| c == w)))
                    .or_else(|| first(&|e| class(e, &|c| c.eq_ignore_ascii_case(w))))
                    // A Snap's: `code_code`, or `<snap>_<app>`.
                    .or_else(|| {
                        first(&|e| {
                            e.id.split_once('_').is_some_and(|(snap, app)| {
                                snap.eq_ignore_ascii_case(w) && app.eq_ignore_ascii_case(w)
                            })
                        })
                    })
            })
    }

    pub fn len(&self) -> usize {
        self.0.len()
    }

    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

/// The desktop files in some directories, read when first asked for and
/// again after a file came or went. Clones share what was read.
#[derive(Clone)]
pub struct DesktopFiles(Arc<Inner>);

struct Inner {
    dirs: Vec<PathBuf>,
    read: Mutex<Option<Read>>,
}

struct Read {
    changed: Vec<Option<SystemTime>>,
    apps: Arc<Apps>,
}

impl Default for DesktopFiles {
    /// The computer's own.
    fn default() -> Self {
        Self::in_dirs(SYSTEM_DIRS.iter().map(PathBuf::from))
    }
}

impl std::fmt::Debug for DesktopFiles {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_tuple("DesktopFiles").field(&self.0.dirs).finish()
    }
}

impl DesktopFiles {
    pub fn in_dirs(dirs: impl IntoIterator<Item = PathBuf>) -> DesktopFiles {
        DesktopFiles(Arc::new(Inner {
            dirs: dirs.into_iter().collect(),
            read: Mutex::new(None),
        }))
    }

    /// The apps installed now. It looks at each directory's time of change,
    /// and at the files only when one is new.
    pub fn apps(&self) -> Arc<Apps> {
        let changed: Vec<_> = self
            .0
            .dirs
            .iter()
            .map(|d| std::fs::metadata(d).and_then(|m| m.modified()).ok())
            .collect();
        let mut read = self.0.read.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(r) = read.as_ref().filter(|r| r.changed == changed) {
            return r.apps.clone();
        }
        let mut entries = Vec::new();
        for dir in &self.0.dirs {
            read_dir(dir, "", MAX_DEPTH, &mut entries);
        }
        let apps = Arc::new(Apps::new(entries));
        *read = Some(Read {
            changed,
            apps: apps.clone(),
        });
        apps
    }
}

fn read_dir(dir: &Path, prefix: &str, depth: usize, out: &mut Vec<DesktopEntry>) {
    let Ok(files) = std::fs::read_dir(dir) else {
        return;
    };
    let mut paths: Vec<PathBuf> = files.flatten().map(|f| f.path()).collect();
    // The directory's own order means nothing; the same files should give
    // the same name on every computer.
    paths.sort();
    for path in paths {
        if out.len() >= MAX_FILES {
            return;
        }
        let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
            continue;
        };
        // Flatpak's are links into the app's own files.
        let Ok(meta) = std::fs::metadata(&path) else {
            continue;
        };
        if meta.is_dir() {
            if depth > 1 {
                read_dir(&path, &format!("{prefix}{name}-"), depth - 1, out);
            }
        } else if let Some(id) = name.strip_suffix(".desktop").filter(|_| meta.is_file()) {
            let mut bytes = Vec::new();
            let read =
                std::fs::File::open(&path).and_then(|f| f.take(MAX_BYTES).read_to_end(&mut bytes));
            if read.is_ok() {
                let text = String::from_utf8_lossy(&bytes);
                out.extend(DesktopEntry::parse(&format!("{prefix}{id}"), &text));
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn entry(id: &str, name: &str, class: &str) -> DesktopEntry {
        let text =
            format!("[Desktop Entry]\nType=Application\nName={name}\nStartupWMClass={class}\n");
        DesktopEntry::parse(id, &text).expect("an app")
    }

    #[test]
    fn a_desktop_file_is_read() {
        let text = "# comment\n[Other]\nName=No\n[Desktop Entry]\nName[de]=Dateien\nName = Files\\sand more \n\
                    Type=Application\nStartupWMClass=\nNoDisplay=true\n[Desktop Action new]\nName=New Window\n";
        let e = DesktopEntry::parse("org.gnome.Nautilus", text).unwrap();
        assert_eq!(e.name, "Files and more");
        assert_eq!(e.wm_class, None);
        assert!(e.hidden_in_menus);
        for bad in [
            "",
            "[Desktop Entry]\nType=Application\n",
            "[Desktop Entry]\nType=Link\nName=A link\n",
            "[Desktop Entry]\nType=Application\nName=Gone\nHidden=true\n",
            "[Desktop Entry]\n[Desktop Action x]\nType=Application\nName=x\n",
        ] {
            assert_eq!(DesktopEntry::parse("x", bad), None, "{bad}");
        }
    }

    #[test]
    fn an_app_is_found_by_its_id_or_its_class() {
        let mut helper = entry("chrome-handler", "A handler", "Google-chrome");
        helper.hidden_in_menus = true;
        let apps = Apps::new([
            helper,
            entry("google-chrome", "Google Chrome", ""),
            entry("code_code", "Visual Studio Code", "Code"),
            entry("spotify_spotify", "Spotify", ""),
            entry("chrome", "Another", "org.example.Mail"),
            entry("org.example.Mail", "Mail", ""),
            entry("org.example.Mail", "An older one", ""),
            entry("org.example.Player", "Player", "player-window"),
        ]);
        let name = |words: &[&str]| apps.find(words).map(|e| e.name.as_str());
        assert_eq!(name(&["Google-chrome"]), Some("Google Chrome"));
        assert_eq!(name(&["code", "Code"]), Some("Visual Studio Code"));
        assert_eq!(name(&["spotify"]), Some("Spotify"));
        assert_eq!(name(&["org.example.Mail"]), Some("Mail"));
        assert_eq!(name(&["org.example.Mail.desktop"]), Some("Mail"));
        assert_eq!(name(&["player-window"]), Some("Player"));
        // The second word when the first says nothing.
        assert_eq!(name(&["", "unknown", "Player-Window"]), Some("Player"));
        assert_eq!(name(&[]), None);
        assert_eq!(name(&["", " "]), None);
    }

    #[test]
    fn the_files_are_read_again_only_when_a_directory_changed() {
        let dir = tempfile::tempdir().unwrap();
        let (first, second) = (dir.path().join("a"), dir.path().join("b"));
        std::fs::create_dir_all(first.join("kde4")).unwrap();
        std::fs::create_dir(&second).unwrap();
        let write = |path: PathBuf, name: &str| {
            let text = format!("[Desktop Entry]\nType=Application\nName={name}\n");
            std::fs::write(path, text).unwrap();
        };
        write(first.join("kde4/okular.desktop"), "Okular");
        write(first.join("mail.desktop"), "Mail");
        write(first.join("notes.txt"), "Notes");
        write(second.join("mail.desktop"), "Hidden by the first");
        let files = DesktopFiles::in_dirs([first, second.clone(), dir.path().join("none")]);
        let apps = files.apps();
        assert_eq!(apps.len(), 2);
        assert_eq!(apps.find(&["kde4-okular"]).unwrap().name, "Okular");
        assert_eq!(apps.find(&["mail"]).unwrap().name, "Mail");
        assert!(Arc::ptr_eq(&apps, &files.clone().apps()));

        let before = std::fs::metadata(&second).unwrap().modified().unwrap();
        while std::fs::metadata(&second).unwrap().modified().unwrap() == before {
            write(second.join("new.desktop"), "New");
            std::fs::remove_file(second.join("new.desktop")).unwrap();
        }
        write(second.join("new.desktop"), "New");
        assert_eq!(files.apps().find(&["new"]).unwrap().name, "New");
    }
}
