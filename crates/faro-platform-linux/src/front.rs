//! What the backends for the app in front share ([`crate::gnome`],
//! [`crate::kde::front`] and [`crate::x11::foreground`]): the window as the
//! desktop described it, how it becomes an app and a title, when neither is
//! told, and the worker thread that keeps the newest one on Wayland.
//!
//! # One app, one name (LINUX.md §7.1)
//!
//! Each desktop says something else about the same window. [`Focus::app`] is
//! the one place that makes an [`AppInfo`] of it:
//!
//! * **The id is the file name of the program** that owns the window
//!   (`/proc/<pid>/exe`: `firefox`, `chrome`, `soffice.bin`), as on Windows.
//!   A window can't choose that.
//! * **Except when that program only runs others** ([`is_runtime`]: Python,
//!   Java, Electron, Wine), where every app would have the same id. Then,
//!   and when the program can't be read, it is the name of the app's desktop
//!   file, or in small letters (X11 toolkits write the same word with a
//!   capital) the word the window goes by. That is the window's own word: a
//!   script can call itself anything, and so may take another app's id. The
//!   ids that lead to a finding can only be claimed, never shed, by a
//!   program that isn't one of these.
//! * **The name is the desktop file's** ([`crate::xdg::apps`]), found by that
//!   word. Without one it is what the desktop, or else the window, says.
//!
//! # Tor Browser
//!
//! It is a Firefox, and would be reported as one. The rule that makes a
//! finding of it (faro-detect's `ContextConfig`) knows it by the id it has
//! on a Mac, so it gets that id here too ([`TOR_BROWSER`]). It is recognised
//! by where its program lies (the archive's `tor-browser/Browser/`, which the
//! torbrowser-launcher package and the Flatpak unpack in the home folder, or
//! any place with `TorBrowser/Tor` beside the program), and for a Firefox
//! also by its window's word. The word can only add the finding: a Tor
//! Browser that calls its window something else is still recognised by its
//! place.
//!
//! # When nothing is told
//!
//! While the session is locked, or its lock screen or screen saver is up,
//! there is no app and no title, whatever the desktop goes on saying about
//! the window behind it; except behind a lock that the service has stopped
//! believing, because its pictures need them again
//! (`SessionFacts::hides_windows`). The same goes for a browser's address
//! ([`crate::atspi`]). The agent asks for the app and then for the title;
//! both answers come from one window ([`Pair`]).

use std::path::Path;

use faro_platform::AppInfo;

use crate::atspi::{Browser, Front};
use crate::x11::props::{clean, exe_name, MAX_APP_CHARS, MAX_TITLE_CHARS};
use crate::xdg::apps::Apps;

/// Tor Browser's id: a Mac's bundle identifier, which is what the default
/// rule in faro-detect's `context.rs` asks for.
pub const TOR_BROWSER: &str = "org.torproject.torbrowser";

/// What the desktop says about the window in front.
#[derive(Clone, Default, PartialEq, Eq)]
pub struct Focus {
    /// The word the window goes by: its app id, or its class.
    pub app_id: String,
    /// A second word for it: the class when `app_id` isn't it, on X11 the
    /// instance.
    pub also: String,
    /// What the desktop calls the app; empty where it doesn't say.
    pub app_name: String,
    pub title: String,
    pub pid: u32,
}

/// Never the title.
impl std::fmt::Debug for Focus {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Focus")
            .field("app_id", &self.app_id)
            .field("pid", &self.pid)
            .finish_non_exhaustive()
    }
}

/// The program that owns a window.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Program {
    /// Its file's name.
    pub name: String,
    /// It lies in a Tor Browser's folder.
    pub in_tor_browser: bool,
}

impl Program {
    /// The program at `exe`, as `/proc/<pid>/exe` names it. `is_dir` looks
    /// at the disk.
    pub fn at(exe: &Path, is_dir: impl Fn(&Path) -> bool) -> Option<Program> {
        let name = exe_name(exe)?;
        let folder = exe.parent();
        let called = |p: Option<&Path>| {
            p.and_then(Path::file_name)
                .map(|n| n.to_string_lossy().into_owned())
                .unwrap_or_default()
        };
        let in_archive = called(folder) == "Browser"
            && letters(&called(folder.and_then(Path::parent))).starts_with("torbrowser");
        Some(Program {
            name,
            in_tor_browser: in_archive || folder.is_some_and(|f| is_dir(&f.join("TorBrowser/Tor"))),
        })
    }

    /// The program of process `pid`; `None` when it can't be read.
    #[cfg(target_os = "linux")]
    pub(crate) fn of(pid: u32) -> Option<Program> {
        let exe = std::fs::read_link(format!("/proc/{pid}/exe")).ok()?;
        Program::at(&exe, Path::is_dir)
    }
}

/// `word` in small letters, without anything that isn't one.
fn letters(word: &str) -> String {
    word.chars()
        .filter(char::is_ascii_alphabetic)
        .map(|c| c.to_ascii_lowercase())
        .collect()
}

/// Whether `word` is what a Tor Browser window goes by: `Tor Browser` (the
/// archive's own start script and desktop file, and torbrowser-launcher's
/// desktop file), `Tor Browser Alpha`, `org.torproject.torbrowser-launcher`
/// (the Flatpak's id).
fn says_tor_browser(word: &str) -> bool {
    let word = letters(word);
    let word = word.strip_prefix("orgtorproject").unwrap_or(&word);
    word.starts_with("torbrowser")
}

/// Whether the program called `name` runs other people's programs, so that
/// its name says nothing about the app: an interpreter, a virtual machine,
/// Wine, or the dynamic loader started by hand. With or without a version:
/// `python3.12`, `electron28`.
pub fn is_runtime(name: &str) -> bool {
    const RUNTIMES: [&str; 32] = [
        "bash",
        "dash",
        "dotnet",
        "electron",
        "gjs",
        "gjs-console",
        "guile",
        "java",
        "javaw",
        "julia",
        "lua",
        "luajit",
        "mono",
        "mono-sgen",
        "node",
        "nodejs",
        "perl",
        "php",
        "pypy",
        "python",
        "pythonw",
        "qml",
        "qmlscene",
        "ruby",
        "sh",
        "tclsh",
        "wine",
        "wine64",
        "wine-preloader",
        "wine64-preloader",
        "wish",
        "zsh",
    ];
    let name = name.to_ascii_lowercase();
    let stem = name.trim_end_matches(|c: char| c.is_ascii_digit() || matches!(c, '.' | '-'));
    RUNTIMES.contains(&name.as_str())
        || RUNTIMES.contains(&stem)
        || name.starts_with("ld-linux")
        || name.starts_with("ld-musl")
}

impl Focus {
    /// Whether any window has the focus.
    pub fn is_window(&self) -> bool {
        !self.app_id.is_empty() || !self.also.is_empty() || !self.title.is_empty() || self.pid != 0
    }

    /// The app (module docs), given the `program` its process runs (`None`
    /// when that couldn't be read) and the installed `apps`. `None` when
    /// nothing says which app it is.
    pub fn app(&self, program: Option<&Program>, apps: &Apps) -> Option<AppInfo> {
        let [app_id, also, app_name] =
            [&self.app_id, &self.also, &self.app_name].map(|w| clean(w, MAX_APP_CHARS));
        // A window of a script can be called after the interpreter, whose own
        // desktop file (`python3.12.desktop`) isn't the app's.
        let words = [app_id.as_str(), also.as_str()].map(|w| if is_runtime(w) { "" } else { w });

        let is_firefox = program.is_none_or(|p| {
            let name = letters(&p.name);
            name.contains("firefox") || name.starts_with("torbrowser")
        });
        if program.is_some_and(|p| p.in_tor_browser)
            || (is_firefox && words.iter().any(|w| says_tor_browser(w)))
        {
            return Some(AppInfo {
                id: TOR_BROWSER.to_owned(),
                name: Some("Tor Browser".to_owned()),
            });
        }

        let entry = apps.find(&words);
        let word = words.into_iter().find(|w| !w.is_empty());
        let id = match program {
            Some(p) if !is_runtime(&p.name) => p.name.clone(),
            _ => entry
                .map(|e| clean(&e.id, MAX_APP_CHARS))
                .or_else(|| word.map(str::to_lowercase))
                .or_else(|| program.map(|p| p.name.clone()))?,
        };
        let name = entry
            .map(|e| clean(&e.name, MAX_APP_CHARS))
            .filter(|n| !n.is_empty())
            .or_else(|| Some(app_name).filter(|n| !n.is_empty()))
            .or_else(|| word.map(str::to_owned));
        Some(AppInfo { id, name })
    }

    /// The window's title, cleaned and cut as on the other agents.
    pub fn window_title(&self) -> Option<String> {
        let t = clean(&self.title, MAX_TITLE_CHARS);
        (!t.is_empty()).then_some(t)
    }
}

/// The browser whose window this is, for [`crate::atspi`]. `None` when it
/// isn't one whose address is read, and for Tor Browser, which has a finding
/// of its own.
pub fn browser(focus: &Focus, program: Option<&Program>, apps: &Apps) -> Option<Front> {
    let app = focus.app(program, apps)?;
    if focus.pid == 0 || app.id == TOR_BROWSER {
        return None;
    }
    let words = [focus.app_id.as_str(), focus.also.as_str()];
    let browser = Browser::of(program.map(|p| p.name.as_str()), &words)?;
    Some(Front {
        pid: focus.pid,
        browser,
        title: focus.title.clone(),
        // The desktop file's name, but not a mere app id.
        name: (apps.find(&words))
            .map(|e| clean(&e.name, MAX_APP_CHARS))
            .filter(|n| !n.is_empty())
            .unwrap_or_else(|| browser.name.to_owned()),
    })
}

/// What the browser in front shows ([`faro_platform::ForegroundInfo`]), and
/// nothing behind a lock, also one that comes up while it is asked.
#[cfg(target_os = "linux")]
pub(crate) fn browser_context(
    focus: Option<Focus>,
    facts: &crate::session::SessionFacts,
    apps: &Apps,
    addresses: &crate::atspi::Addresses,
) -> Option<faro_platform::BrowserContext> {
    let focus = focus.filter(|f| f.pid != 0 && !facts.hides_windows())?;
    let front = browser(&focus, Program::of(focus.pid).as_ref(), apps)?;
    let url = addresses
        .read(&front)
        .0
        .filter(|_| !facts.hides_windows())?;
    Some(faro_platform::BrowserContext {
        url: Some(url),
        title: None,
        incognito: false,
    })
}

#[cfg(target_os = "linux")]
pub use worker::FrontWindow;
#[cfg(target_os = "linux")]
pub(crate) use worker::{name_changes, owner_of, pause, Latest, Pair, Worker};

#[cfg(target_os = "linux")]
mod worker {
    use std::sync::{Arc, Mutex, PoisonError};
    use std::time::{Duration, Instant};

    use faro_platform::{AppInfo, BrowserContext, ForegroundInfo};
    use tokio::sync::watch;
    use zbus::names::{BusName, OwnedUniqueName};
    use zbus::MatchRule;

    use super::{Focus, Program};
    use crate::atspi::Addresses;
    use crate::session::SessionFacts;
    use crate::xdg::apps::DesktopFiles;

    /// How long the title of an app that was told is kept for the question
    /// that follows. The agent asks both at once, on one thread.
    const PAIR: Duration = Duration::from_millis(250);

    /// The title of the window whose app was told last, for the next
    /// question, so that the two belong to one window. Given out once.
    #[derive(Default)]
    pub(crate) struct Pair(Mutex<Option<(Instant, Option<String>)>>);

    impl Pair {
        pub(crate) fn keep(&self, title: Option<String>) {
            *self.0.lock().unwrap_or_else(PoisonError::into_inner) = Some((Instant::now(), title));
        }

        /// `None` when no app was told just now.
        pub(crate) fn take(&self) -> Option<Option<String>> {
            let kept = self.0.lock().unwrap_or_else(PoisonError::into_inner).take();
            kept.filter(|(at, _)| at.elapsed() < PAIR).map(|(_, t)| t)
        }
    }

    /// The newest word on the window in front; `None` while nobody who is
    /// believed says anything.
    #[derive(Clone, Default)]
    pub(crate) struct Latest(Arc<Mutex<Word>>);

    #[derive(Default)]
    struct Word {
        focus: Option<Focus>,
        /// The program of `focus`'s process, as it was when that process was
        /// first named. A program that ends is gone a moment before its
        /// window, which would go by its own word until then: perhaps
        /// another app's name.
        program: Option<(u32, Program)>,
    }

    impl Latest {
        pub(crate) fn set(&self, focus: Option<Focus>) {
            let pid = focus.as_ref().map_or(0, |f| f.pid);
            let known = |w: &Word| w.program.as_ref().is_some_and(|(p, _)| *p == pid);
            // Only the backend's own thread sets it, so this can't have
            // changed below; the disk isn't read while others wait.
            let is_known = known(&self.word());
            let program = (pid != 0 && !is_known).then(|| Program::of(pid)).flatten();
            let mut word = self.word();
            word.focus = focus;
            if !is_known {
                word.program = program.map(|p| (pid, p));
            }
        }

        fn word(&self) -> std::sync::MutexGuard<'_, Word> {
            self.0.lock().unwrap_or_else(PoisonError::into_inner)
        }

        fn get(&self) -> Option<Focus> {
            self.word().focus.clone()
        }

        /// The same with the program it was set with. Both at once: when one
        /// ends, the next window comes to the front right after it.
        fn get_with_program(&self) -> Option<(Focus, Option<Program>)> {
            let word = self.word();
            let program = word.program.as_ref().map(|(_, program)| program.clone());
            Some((word.focus.clone()?, program))
        }
    }

    /// The backend's thread, with a runtime of its own; told to stop and
    /// waited for when dropped.
    pub(crate) struct Worker {
        stop: watch::Sender<bool>,
        thread: Mutex<Option<std::thread::JoinHandle<()>>>,
    }

    impl Worker {
        /// Run `work` on a thread called `name`. It must end soon after
        /// the value it is given turns true.
        pub(crate) fn start<F>(
            name: &str,
            work: impl FnOnce(watch::Receiver<bool>) -> F + Send + 'static,
        ) -> Arc<Worker>
        where
            F: std::future::Future<Output = ()>,
        {
            let (stop, stopped) = watch::channel(false);
            let thread = std::thread::Builder::new()
                .name(name.into())
                .spawn(move || {
                    match tokio::runtime::Builder::new_current_thread()
                        .enable_all()
                        .build()
                    {
                        Ok(rt) => rt.block_on(work(stopped)),
                        Err(e) => {
                            tracing::error!(error = %e, "cannot start a runtime for a backend");
                        }
                    }
                })
                .map_err(|e| tracing::error!(error = %e, "cannot start a thread for a backend"))
                .ok();
            Arc::new(Worker {
                stop,
                thread: Mutex::new(thread),
            })
        }
    }

    impl Drop for Worker {
        fn drop(&mut self) {
            let _ = self.stop.send(true);
            let thread = self
                .thread
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .take();
            if let Some(t) = thread {
                let _ = t.join();
            }
        }
    }

    /// [`ForegroundInfo`] from what a backend's worker heard last.
    pub struct FrontWindow {
        latest: Latest,
        facts: SessionFacts,
        desktop_files: DesktopFiles,
        addresses: Addresses,
        pair: Pair,
        _worker: Arc<Worker>,
    }

    impl FrontWindow {
        pub(crate) fn new(
            latest: Latest,
            facts: SessionFacts,
            desktop_files: DesktopFiles,
            worker: Arc<Worker>,
        ) -> FrontWindow {
            FrontWindow {
                latest,
                facts,
                desktop_files,
                addresses: Addresses::default(),
                pair: Pair::default(),
                _worker: worker,
            }
        }

        /// Read browsers' addresses with `addresses`; without it there are
        /// none.
        pub fn with_addresses(mut self, addresses: Addresses) -> FrontWindow {
            self.addresses = addresses;
            self
        }

        /// The process of the window in front, for the probes.
        pub fn pid(&self) -> Option<u32> {
            self.latest.get().map(|f| f.pid).filter(|p| *p != 0)
        }
    }

    impl ForegroundInfo for FrontWindow {
        fn active_app(&self) -> Option<AppInfo> {
            let front = self
                .latest
                .get_with_program()
                .filter(|(f, _)| f.is_window() && !self.facts.hides_windows());
            self.pair
                .keep(front.as_ref().and_then(|(f, _)| f.window_title()));
            let (focus, kept) = front?;
            // What the process runs now; or ran, if it has just ended.
            let program = (focus.pid != 0)
                .then(|| Program::of(focus.pid).or(kept))
                .flatten();
            focus.app(program.as_ref(), &self.desktop_files.apps())
        }

        fn window_title(&self) -> Option<String> {
            let kept = self.pair.take();
            if self.facts.hides_windows() {
                return None;
            }
            kept.unwrap_or_else(|| self.latest.get()?.window_title())
        }

        fn browser(&self) -> Option<BrowserContext> {
            super::browser_context(
                self.latest.get(),
                &self.facts,
                &self.desktop_files.apps(),
                &self.addresses,
            )
        }
    }

    /// Sleeps `d`; true when the backend is being stopped.
    pub(crate) async fn pause(stopped: &mut watch::Receiver<bool>, d: Duration) -> bool {
        let stop = tokio::select! {
            () = tokio::time::sleep(d) => false,
            _ = stopped.wait_for(|s| *s) => true,
        };
        stop || *stopped.borrow()
    }

    /// The bus's word that `name` has a new owner, or none.
    pub(crate) fn name_changes(name: &str) -> Result<MatchRule<'static>, String> {
        Ok(MatchRule::builder()
            .msg_type(zbus::message::Type::Signal)
            .sender("org.freedesktop.DBus")
            .and_then(|b| b.interface("org.freedesktop.DBus"))
            .and_then(|b| b.member("NameOwnerChanged"))
            .and_then(|b| b.arg(0, name.to_owned()))
            .map_err(|e| format!("match rule: {e}"))?
            .build())
    }

    /// Who holds `name`, `None` when nobody does. An error when the bus
    /// didn't say, as when it is gone.
    pub(crate) async fn owner_of(
        bus: &zbus::fdo::DBusProxy<'_>,
        name: &str,
    ) -> Result<Option<OwnedUniqueName>, String> {
        let name = BusName::try_from(name).map_err(|e| e.to_string())?;
        match bus.get_name_owner(name).await {
            Ok(owner) => Ok(Some(owner)),
            Err(zbus::fdo::Error::NameHasNoOwner(_)) => Ok(None),
            Err(e) => Err(format!("session bus: {e}")),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::x11::props::WmClass;
    use crate::xdg::apps::DesktopEntry;

    fn focus(app_id: &str, app_name: &str, title: &str, pid: u32) -> Focus {
        Focus {
            app_id: app_id.into(),
            app_name: app_name.into(),
            title: title.into(),
            pid,
            ..Focus::default()
        }
    }

    fn at(path: &str) -> Option<Program> {
        (!path.is_empty()).then(|| Program::at(Path::new(path), |_| false).expect("a program"))
    }

    /// The desktop files of a computer.
    fn installed() -> Apps {
        let file = |id: &str, rest: &str| {
            let text = format!("[Desktop Entry]\nType=Application\n{rest}\n");
            DesktopEntry::parse(id, &text).expect("an app")
        };
        Apps::new([
            file("org.gnome.Nautilus", "Name=Files\nName[de]=Dateien"),
            file("org.kde.kate", "Name=Kate"),
            file(
                "firefox_firefox",
                "Name=Firefox Web Browser\nStartupWMClass=firefox",
            ),
            file("google-chrome", "Name=Google Chrome"),
            file(
                "libreoffice-calc",
                "Name=LibreOffice Calc\nStartupWMClass=libreoffice-calc",
            ),
            file("org.example.Diary", "Name=Diary"),
            file(
                "jetbrains-idea",
                "Name=IntelliJ IDEA\nStartupWMClass=jetbrains-idea",
            ),
            file("element-desktop", "Name=Element\nStartupWMClass=Element"),
        ])
    }

    /// What the three desktops say about the same window: GNOME (its app
    /// id or class, and the shell's name for the app), KDE (the class and
    /// the desktop file) and X11 (the two parts of its `WM_CLASS`).
    struct Case {
        program: &'static str,
        gnome: (&'static str, &'static str),
        kde: (&'static str, &'static str),
        x11: (&'static str, &'static str),
        app: (&'static str, &'static str),
    }

    #[test]
    fn an_app_is_the_same_on_every_desktop() {
        let cases = [
            // A desktop file, found by its own name.
            Case {
                program: "/usr/bin/nautilus",
                gnome: ("org.gnome.Nautilus", "Dateien"),
                kde: ("org.gnome.Nautilus", "org.gnome.Nautilus"),
                x11: ("org.gnome.Nautilus", "org.gnome.Nautilus"),
                app: ("nautilus", "Files"),
            },
            Case {
                program: "/usr/bin/kate",
                gnome: ("org.kde.kate", "Kate"),
                kde: ("kate", "org.kde.kate"),
                x11: ("kate", "org.kde.kate"),
                app: ("kate", "Kate"),
            },
            // By its StartupWMClass, from a Snap's directory.
            Case {
                program: "/snap/firefox/4848/usr/lib/firefox/firefox",
                gnome: ("firefox", "Firefox"),
                kde: ("firefox", "firefox_firefox"),
                x11: ("Navigator", "firefox"),
                app: ("firefox", "Firefox Web Browser"),
            },
            Case {
                program: "/opt/google/chrome/chrome",
                gnome: ("google-chrome", "Google Chrome"),
                kde: ("google-chrome", "google-chrome"),
                x11: ("google-chrome", "Google-chrome"),
                app: ("chrome", "Google Chrome"),
            },
            Case {
                program: "/usr/lib/libreoffice/program/soffice.bin",
                gnome: ("libreoffice-calc", ""),
                kde: ("libreoffice-calc", "libreoffice-calc"),
                x11: ("libreoffice", "libreoffice-calc"),
                app: ("soffice.bin", "LibreOffice Calc"),
            },
            // In an interpreter or a runtime.
            Case {
                program: "/usr/bin/python3.12",
                gnome: ("org.example.Diary", "Diary"),
                kde: ("org.example.Diary", "org.example.Diary"),
                x11: ("diary", "org.example.Diary"),
                app: ("org.example.Diary", "Diary"),
            },
            Case {
                program: "/opt/idea/jbr/bin/java",
                gnome: ("jetbrains-idea", ""),
                kde: ("jetbrains-idea", ""),
                x11: ("sun-awt-X11-XFramePeer", "jetbrains-idea"),
                app: ("jetbrains-idea", "IntelliJ IDEA"),
            },
            Case {
                program: "/usr/lib/electron28/electron",
                gnome: ("Element", "Element"),
                kde: ("Element", "element-desktop"),
                x11: ("element", "Element"),
                app: ("element-desktop", "Element"),
            },
            Case {
                program: "/usr/lib/wine/wine64-preloader",
                gnome: ("notepad.exe", ""),
                kde: ("notepad.exe", ""),
                x11: ("notepad.exe", "notepad.exe"),
                app: ("notepad.exe", "notepad.exe"),
            },
            // No desktop file knows it.
            Case {
                program: "/home/sam/bin/mygame",
                gnome: ("mygame", ""),
                kde: ("mygame", ""),
                x11: ("mygame", "Mygame"),
                app: ("mygame", "mygame"),
            },
            Case {
                program: "/usr/bin/python3.12",
                gnome: ("diary.py", ""),
                kde: ("diary.py", ""),
                x11: ("diary.py", "Diary.py"),
                app: ("diary.py", "diary.py"),
            },
            // A process that can't be read.
            Case {
                program: "",
                gnome: ("org.kde.kate", "Kate"),
                kde: ("kate", "org.kde.kate"),
                x11: ("kate", "org.kde.kate"),
                app: ("org.kde.kate", "Kate"),
            },
        ];
        let apps = installed();
        for c in cases {
            let program = at(c.program);
            let class = WmClass {
                instance: c.x11.0.into(),
                class: c.x11.1.into(),
            };
            let expected = AppInfo {
                id: c.app.0.into(),
                name: Some(c.app.1.into()),
            };
            let kde = crate::kde::front::focus(c.kde.0.into(), c.kde.1, String::new(), 0);
            for (on, focus) in [
                ("GNOME", focus(c.gnome.0, c.gnome.1, "", 0)),
                ("KDE", kde),
                ("X11", crate::x11::props::focus(None, Some(class), None, 0)),
            ] {
                let app = focus.app(program.as_ref(), &apps);
                assert_eq!(app.as_ref(), Some(&expected), "{} on {on}", c.program);
            }
        }
    }

    #[test]
    fn a_script_without_a_desktop_file_is_told_from_another() {
        let python = at("/usr/bin/python3");
        let none = Apps::default();
        // GTK writes the class of X11 with a capital, and not on Wayland.
        for word in ["diary.py", "Diary.py"] {
            let app = focus(word, "", "", 1).app(python.as_ref(), &none).unwrap();
            assert_eq!(app.id, "diary.py");
            assert_eq!(app.name.as_deref(), Some(word));
        }
        // One that goes by the interpreter's name, which has a desktop file.
        let file = "[Desktop Entry]\nType=Application\nName=Python (v3.12)\n";
        let files = Apps::new(DesktopEntry::parse("python3.12", file));
        let app = focus("python3.12", "", "", 1).app(python.as_ref(), &files);
        assert_eq!(app.map(|a| (a.id, a.name)), Some(("python3".into(), None)));
        // A window that says nothing about itself.
        let app = focus("", "", "x", 1).app(python.as_ref(), &none).unwrap();
        assert_eq!((app.id.as_str(), app.name), ("python3", None));
        assert_eq!(focus("", "", "Untitled", 0).app(None, &none), None);
        // What the shell calls an app of the member's own.
        let app = focus("steam_app_70", "A Game", "", 1).app(at("/x/game").as_ref(), &none);
        assert_eq!(app.unwrap().name.as_deref(), Some("A Game"));
    }

    #[test]
    fn a_window_cannot_choose_the_id_of_an_ordinary_program() {
        let app = focus("org.kde.kate", "Kate", "", 1)
            .app(at("/home/sam/bin/game").as_ref(), &installed())
            .unwrap();
        assert_eq!(app.id, "game");
    }

    #[test]
    fn runtimes_are_told_by_name() {
        for yes in [
            "python",
            "python3",
            "python3.12",
            "java",
            "electron",
            "electron28",
            "node",
            "nodejs",
            "wine",
            "wine64-preloader",
            "perl",
            "perl5.38.2",
            "gjs-console",
            "lua5.4",
            "ld-linux-x86-64.so.2",
            "ruby3.2",
            "bash",
        ] {
            assert!(is_runtime(yes), "{yes}");
        }
        for no in [
            "firefox",
            "javac-gui",
            "nodepad",
            "7zip",
            "",
            "3",
            "shotwell",
            "winecfg",
        ] {
            assert!(!is_runtime(no), "{no}");
        }
    }

    #[test]
    fn tor_browser_is_recognised_in_all_its_forms() {
        let id = |word: &str, path: &str| {
            let focus = focus(word, "", "", 1);
            focus.app(at(path).as_ref(), &installed()).unwrap().id
        };
        let launcher =
            "/home/sam/.local/share/torbrowser/tbb/x86_64/tor-browser/Browser/firefox.real";
        let flatpak = "/home/sam/.var/app/org.torproject.torbrowser-launcher/data/torbrowser/\
                       tbb/x86_64/tor-browser/Browser/firefox.real";
        for (word, path) in [
            // The archive, unpacked anywhere; with its own words and with
            // others.
            ("Tor Browser", "/home/sam/tor-browser/Browser/firefox.real"),
            (
                "Tor Browser",
                "/home/sam/Downloads/tor-browser_en-US/Browser/firefox",
            ),
            ("firefox", "/home/sam/tor-browser/Browser/firefox.real"),
            (
                "org.gnome.Calculator",
                "/opt/tor-browser-alpha/Browser/firefox",
            ),
            ("Tor Browser", launcher),
            ("org.torproject.torbrowser-launcher", flatpak),
            // Moved to a folder with another name: by its word.
            ("Tor Browser", "/home/sam/x/firefox.real"),
            ("tor-browser", "/usr/lib/x/firefox-bin"),
            ("Tor Browser Alpha", "/home/sam/x/firefox"),
            // A process that can't be read.
            ("Tor Browser", ""),
        ] {
            assert_eq!(id(word, path), TOR_BROWSER, "{word} {path}");
        }
        // Moved, and calling itself something else: by what lies beside it.
        let moved = Program::at(Path::new("/home/sam/x/fx"), |p| {
            p == Path::new("/home/sam/x/TorBrowser/Tor")
        });
        let app = focus("firefox", "", "", 1)
            .app(moved.as_ref(), &installed())
            .unwrap();
        assert_eq!(
            (app.id.as_str(), app.name.as_deref()),
            (TOR_BROWSER, Some("Tor Browser"))
        );

        // The launcher's own window is not the browser, nor is any other
        // program that says so, nor a plain Firefox.
        assert_eq!(
            id("torbrowser-launcher", "/usr/bin/python3.12"),
            "torbrowser-launcher"
        );
        assert_eq!(id("Tor Browser", "/usr/bin/gedit"), "gedit");
        assert_eq!(id("firefox", "/usr/lib/firefox/firefox"), "firefox");
        assert_eq!(id("firefox", "/home/sam/Browser/firefox"), "firefox");
    }

    #[test]
    fn a_browser_is_told_from_tor_browser_and_the_rest() {
        let found = |word: &str, path: &str, pid| {
            let program = at(path);
            let focus = focus(word, "", "a title", pid);
            browser(&focus, program.as_ref(), &installed()).map(|f| (f.browser.engine, f.name))
        };
        let firefox = |name: &str| Some((crate::atspi::Engine::Firefox, name.to_owned()));
        assert_eq!(
            found("firefox", "/snap/firefox/1/usr/lib/firefox/firefox", 1),
            firefox("Firefox Web Browser")
        );
        // Without a desktop file.
        assert_eq!(
            found("", "/usr/lib/firefox-esr/firefox-esr", 1),
            firefox("Firefox")
        );
        // A process that can't be read: by its word.
        assert_eq!(found("firefox", "", 1), firefox("Firefox Web Browser"));
        // Nobody's window: there is no connection to match.
        assert_eq!(found("firefox", "/usr/bin/firefox", 0), None);
        let tor = "/home/sam/tor-browser/Browser/firefox.real";
        assert_eq!(found("firefox", tor, 1), None);
        assert_eq!(found("Tor Browser", "/x/firefox", 1), None);
        assert_eq!(found("org.kde.kate", "/usr/bin/kate", 1), None);
    }

    #[test]
    fn texts_are_cleaned_and_cut() {
        let f = focus("a\nb", "", &"t".repeat(5000), 1);
        assert_eq!(f.app(None, &Apps::default()).unwrap().id, "a b");
        assert_eq!(f.window_title().unwrap().chars().count(), MAX_TITLE_CHARS);
        assert_eq!(focus("x", "", " \t ", 1).window_title(), None);
        assert!(!focus("", "", "", 0).is_window());
    }

    #[test]
    fn a_title_is_never_in_the_debug_text() {
        let text = format!("{:?}", focus("app", "App", "a private title", 7));
        assert!(!text.contains("private"), "{text}");
    }
}
