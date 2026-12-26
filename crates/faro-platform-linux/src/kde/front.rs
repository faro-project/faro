//! The app in front on KDE's Wayland session (docs/LINUX.md §7.1, task
//! T13): a small script the agent has KWin run, which tells the agent the
//! active window's class, desktop file name, title and process.
//!
//! * **The script** is `front.js`, part of the agent's own program. KWin
//!   loads a script from a file only (`org.kde.kwin.Scripting`), so the
//!   agent writes it to the session's runtime directory
//!   (`$XDG_RUNTIME_DIR`, in memory, the member's alone) and removes it as
//!   soon as KWin has read it. It holds no secret.
//! * **Which way the words go.** The script calls the agent, at the
//!   agent's own address on the bus (`:1.42`), written into the script
//!   when it is loaded. The agent takes no well-known name, which another
//!   program could take first and then be told in the agent's place.
//! * **Who is believed.** Only the bus connection that holds KWin's name
//!   and is the system's KWin ([`super::rules::is_program`]). A call from
//!   any other connection is refused and changes nothing.
//! * **KWin doesn't look at who loads a script** (5.27.11, from its source
//!   and by running it), so the agent does this itself, hidden as it is
//!   (§5.3 rule 3), with no helper.
//! * **A script that stops is noticed and loaded again.** It repeats
//!   itself every three seconds. After [`SILENCE`] without a word, or when
//!   KWin leaves the bus, there is no app in front until it speaks again;
//!   an old script is unloaded before a new one is loaded. This covers a
//!   restarted KWin, a script the member unloaded, another one under its
//!   name, and one left by an agent that was killed (which goes quiet by
//!   itself after a few unanswered calls).
//! * **The app** is named as on X11 and GNOME ([`crate::front`]), from its
//!   process, its desktop file's name and its class. None is told while the
//!   session is locked.
//! * **Titles are sensitive** and never logged here. KWin adds ` <2>` to
//!   the second of two windows with the same title.
//!
//! # Not done
//!
//! * **A member can have KWin say something else.** KWin runs any script
//!   any program of the member's gives it, on the same connection, and the
//!   agent can't tell two scripts apart. It is the same on every desktop
//!   whose session belongs to the member (§5.4), and why the script's file
//!   needs no more protection than it has.
//! * **A program that unloads the script again and again** keeps the app
//!   unknown most of the time, and only the agent's log says so.
//! * For a window under Xwayland the process is the one the window names.
//! * Plasma 6 renamed what the script uses. It asks which names there are,
//!   but has only run on KWin 5.27.11, headless (docs/LINUX.md §19).

use std::time::Duration;

pub use crate::front::Focus;
use crate::x11::props::desktop_id;

/// The script's name in KWin, one for each session.
pub const SCRIPT_NAME: &str = "faro-window-in-front";
/// KWin's scripts, on [`super::proto::BUS_NAME`].
pub const SCRIPTING_PATH: &str = "/Scripting";
pub const SCRIPTING_INTERFACE: &str = "org.kde.kwin.Scripting";
/// One loaded script.
pub const SCRIPT_INTERFACE: &str = "org.kde.kwin.Script";
/// What the script calls, on the agent's own connection.
pub const AGENT_PATH: &str = "/org/faro_project/KWinScript";
pub const AGENT_INTERFACE: &str = "org.faro_project.KWinScript1";

/// The script has stopped when it said nothing for this long: two of its
/// three-second beats missed.
pub const SILENCE: Duration = Duration::from_secs(8);

/// The script's text for the agent at `agent` on the bus; `load` comes
/// back with each call, so a call from an earlier load is told apart.
/// `None` for an address that isn't a bus's own kind of name.
pub fn script(agent: &str, load: u32) -> Option<String> {
    let plain = |c: char| c.is_ascii_alphanumeric() || matches!(c, ':' | '.' | '_' | '-');
    if !agent.starts_with(':') || !agent.chars().all(plain) {
        return None;
    }
    Some(
        include_str!("front.js")
            .replace("@AGENT@", agent)
            .replace("@LOAD@", &load.to_string())
            .replace("@PATH@", AGENT_PATH)
            .replace("@INTERFACE@", AGENT_INTERFACE),
    )
}

/// Where KWin may put the script it numbered `id`: Plasma 6, Plasma 5.
pub fn script_paths(id: i32) -> [String; 2] {
    [format!("/Scripting/Script{id}"), format!("/{id}")]
}

/// What the script said, as the window in front.
pub fn focus(class: String, desktop_file: &str, title: String, pid: &str) -> Focus {
    // Some apps give their desktop file's path.
    let desktop = desktop_id(desktop_file);
    Focus {
        app_id: if desktop.is_empty() {
            class.clone()
        } else {
            desktop.to_owned()
        },
        also: class,
        // KWin has no name of its own for the app.
        app_name: String::new(),
        title,
        pid: pid.parse().unwrap_or(0),
    }
}

#[cfg(target_os = "linux")]
pub use backend::{agent_foreground, Options};

#[cfg(target_os = "linux")]
mod backend {
    use std::io::Write as _;
    use std::os::unix::fs::OpenOptionsExt as _;
    use std::path::{Path, PathBuf};
    use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

    use futures_util::StreamExt;
    use tokio::sync::watch;
    use zbus::message::Header;
    use zbus::MessageStream;

    use super::*;
    use crate::front::{name_changes, pause, FrontWindow, Latest, Worker};
    use crate::kde::{client, proto, KWIN_PROGRAMS};
    use crate::session::SessionFacts;
    use crate::xdg::apps::DesktopFiles;

    /// How the backend is set up. [`Default`] is what the agent uses.
    pub struct Options {
        /// A bus to use in place of the session bus (tests).
        pub bus_address: Option<String>,
        /// The files KWin may run from.
        pub kwin_programs: Vec<PathBuf>,
        /// Where the script's file is put for KWin to read; without one
        /// there is no app in front.
        pub runtime_dir: Option<PathBuf>,
        /// See [`SILENCE`].
        pub silence: Duration,
        /// How long a script that was started may take to say its first
        /// word; three times that at the second try. KWin 5 answers `run`
        /// after the script ran, so the word is there by then.
        pub first_word: Duration,
        /// How long to wait after a script that couldn't be started; twice
        /// as long after each further one, up to a minute.
        pub again_after: Duration,
        /// Whether the session is locked.
        pub facts: SessionFacts,
        /// Where an app's name comes from.
        pub desktop_files: DesktopFiles,
    }

    impl Default for Options {
        fn default() -> Self {
            Options {
                bus_address: None,
                kwin_programs: KWIN_PROGRAMS.iter().map(PathBuf::from).collect(),
                runtime_dir: std::env::var_os("XDG_RUNTIME_DIR").map(PathBuf::from),
                silence: SILENCE,
                first_word: Duration::from_secs(1),
                again_after: Duration::from_secs(1),
                facts: SessionFacts::default(),
                desktop_files: DesktopFiles::default(),
            }
        }
    }

    const LONGEST_WAIT: Duration = Duration::from_secs(60);
    /// How long the worker waits for a session bus that isn't there.
    const BUS_AGAIN: Duration = Duration::from_secs(5);
    const CALL_TIMEOUT: Duration = Duration::from_secs(5);
    /// How long KWin may take to unload the script when the agent stops.
    const LAST_CALL_TIMEOUT: Duration = Duration::from_secs(1);

    /// Start following the window in front. The worker stops, and the
    /// script is unloaded, when the value is dropped.
    pub fn agent_foreground(options: Options) -> FrontWindow {
        let latest = Latest::default();
        let (facts, desktop_files) = (options.facts.clone(), options.desktop_files.clone());
        let worker = Worker::start("faro-kwin-front", {
            let latest = latest.clone();
            move |stopped| work(latest, options, stopped)
        });
        FrontWindow::new(latest, facts, desktop_files, worker)
    }

    /// Whose word is taken.
    struct Believed {
        /// KWin's connection.
        kwin: String,
        load: String,
        /// The number of the last call taken: calls are handled side by
        /// side, and an older one must not replace a newer.
        last: u64,
    }

    /// The object the script calls, and the one place that says what is in
    /// front.
    #[derive(Clone)]
    struct Listener {
        believed: Arc<Mutex<Option<Believed>>>,
        latest: Latest,
        heard: Arc<watch::Sender<()>>,
    }

    impl Listener {
        fn lock(&self) -> MutexGuard<'_, Option<Believed>> {
            self.believed.lock().unwrap_or_else(PoisonError::into_inner)
        }

        fn believe(&self, kwin: &str, load: u32) {
            *self.lock() = Some(Believed {
                kwin: kwin.to_owned(),
                load: load.to_string(),
                last: 0,
            });
        }

        /// Believe nobody; there is no app in front.
        fn forget(&self) {
            let mut believed = self.lock();
            *believed = None;
            self.latest.set(None);
        }

        fn hear(&self, sender: Option<&str>, load: &str, number: &str, focus: Focus) -> bool {
            let mut believed = self.lock();
            let Some(b) = believed.as_mut() else {
                return false;
            };
            if sender != Some(b.kwin.as_str()) || load != b.load {
                return false;
            }
            let Ok(number) = number.parse::<u64>() else {
                return false;
            };
            if number > b.last {
                b.last = number;
                self.latest.set(Some(focus));
                self.heard.send_replace(());
            }
            true
        }
    }

    #[zbus::interface(name = "org.faro_project.KWinScript1")]
    impl Listener {
        #[allow(clippy::too_many_arguments)]
        async fn window_in_front(
            &self,
            load: String,
            number: String,
            class: String,
            desktop_file: String,
            title: String,
            pid: String,
            #[zbus(header)] header: Header<'_>,
        ) -> zbus::fdo::Result<()> {
            let sender = header.sender().map(|s| s.as_str());
            let focus = focus(class, &desktop_file, title, &pid);
            if self.hear(sender, &load, &number, focus) {
                return Ok(());
            }
            tracing::debug!(sender, "a call for KWin's script that is not from it");
            Err(zbus::fdo::Error::AccessDenied(
                "only Faro's own KWin script is heard".into(),
            ))
        }
    }

    /// The script's file, removed when dropped.
    struct ScriptFile(PathBuf);

    impl ScriptFile {
        fn write(dir: &Path, text: &str) -> std::io::Result<ScriptFile> {
            let path = dir.join(format!("faro-kwin-{}.js", std::process::id()));
            // One an agent with this number left behind when it was killed.
            let _ = std::fs::remove_file(&path);
            let mut f = std::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(&path)?;
            let file = ScriptFile(path);
            f.write_all(text.as_bytes())?;
            Ok(file)
        }
    }

    impl Drop for ScriptFile {
        fn drop(&mut self) {
            let _ = std::fs::remove_file(&self.0);
        }
    }

    /// KWin's scripts, asked of its own connection.
    struct Scripting<'a> {
        conn: &'a zbus::Connection,
        kwin: &'a str,
    }

    impl Scripting<'_> {
        async fn call<B>(
            &self,
            path: &str,
            interface: &str,
            method: &str,
            body: &B,
        ) -> Result<zbus::Message, String>
        where
            B: zbus::export::serde::Serialize + zbus::zvariant::DynamicType + Sync,
        {
            let call = self
                .conn
                .call_method(Some(self.kwin), path, Some(interface), method, body);
            match tokio::time::timeout(CALL_TIMEOUT, call).await {
                Ok(Ok(m)) => Ok(m),
                Ok(Err(e)) => Err(format!("{method}: {e}")),
                Err(_) => Err(format!("{method}: no answer")),
            }
        }

        async fn scripting<B>(&self, method: &str, body: &B) -> Result<zbus::Message, String>
        where
            B: zbus::export::serde::Serialize + zbus::zvariant::DynamicType + Sync,
        {
            self.call(SCRIPTING_PATH, SCRIPTING_INTERFACE, method, body)
                .await
        }

        /// Unload the script. Whether there was one.
        async fn unload(&self) -> Result<bool, String> {
            self.scripting("unloadScript", &(SCRIPT_NAME,))
                .await?
                .body()
                .deserialize()
                .map_err(|e| format!("unloadScript: {e}"))
        }

        /// Load `file` under the script's name, in place of any script
        /// that has it. The number KWin gave it.
        async fn load(&self, file: &Path) -> Result<i32, String> {
            let file = file.to_str().ok_or("the runtime directory's name")?;
            for _ in 0..20 {
                if self.unload().await? {
                    tracing::debug!("unloaded an earlier KWin script");
                }
                let id: i32 = self
                    .scripting("loadScript", &(file, SCRIPT_NAME))
                    .await?
                    .body()
                    .deserialize()
                    .map_err(|e| format!("loadScript: {e}"))?;
                if id >= 0 {
                    return Ok(id);
                }
                // The name is still taken: KWin unloads a moment after it
                // says so.
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
            Err("loadScript: the earlier script doesn't go away".into())
        }

        /// Start script `id`. A failure isn't one yet: see [`speak`].
        async fn run(&self, id: i32) {
            for path in script_paths(id) {
                match self.call(&path, SCRIPT_INTERFACE, "run", &()).await {
                    Ok(_) => return,
                    Err(why) => tracing::debug!(%path, %why, "no KWin script to run there"),
                }
            }
        }
    }

    /// Whether a word came within `limit`.
    async fn word(heard: &mut watch::Receiver<()>, limit: Duration) -> bool {
        matches!(
            tokio::time::timeout(limit, heard.changed()).await,
            Ok(Ok(()))
        )
    }

    /// Load the script and wait for its first word. It can be cancelled at
    /// any point; the caller unloads.
    async fn speak(
        scripting: &Scripting<'_>,
        options: &Options,
        load: u32,
        heard: &mut watch::Receiver<()>,
    ) -> Result<(), String> {
        let agent = scripting
            .conn
            .unique_name()
            .ok_or("this program has no name on the bus")?;
        let text = script(agent.as_str(), load).ok_or("an unusable name on the bus")?;
        let dir = options
            .runtime_dir
            .as_deref()
            .ok_or("no XDG_RUNTIME_DIR to put the script in")?;
        let file = ScriptFile::write(dir, &text).map_err(|e| format!("the script's file: {e}"))?;
        let id = scripting.load(&file.0).await?;
        scripting.run(id).await;
        if word(heard, options.first_word).await {
            return Ok(());
        }
        // KWin 5 numbers a script by how many there are, so once one was
        // unloaded a new one can get a number that is in use, and the
        // object of that number is the other script. `start` runs every
        // loaded script that isn't running yet.
        tracing::debug!(id, "the KWin script is silent; asking KWin to start all");
        scripting.scripting("start", &()).await?;
        if word(heard, options.first_word * 3).await {
            return Ok(());
        }
        Err("the script was loaded and says nothing".into())
    }

    /// Wait until KWin's name leaves `kwin`; false when the bus is gone.
    async fn left(changes: &mut MessageStream, kwin: &str) -> bool {
        while let Some(Ok(msg)) = changes.next().await {
            let new = msg.body().deserialize::<(String, String, String)>();
            if !new.is_ok_and(|(_name, _old, new)| new == kwin) {
                return true;
            }
        }
        false
    }

    async fn work(latest: Latest, options: Options, mut stopped: watch::Receiver<bool>) {
        while !*stopped.borrow() {
            if let Err(why) = follow(&latest, &options, &mut stopped).await {
                tracing::debug!(%why, "the app in front: not following");
            }
            latest.set(None);
            if pause(&mut stopped, BUS_AGAIN).await {
                break;
            }
        }
    }

    /// Why one run of the script ended.
    enum End {
        Stopped,
        KwinLeft,
        BusGone,
        NotStarted(String),
        Silent,
    }

    /// One connection to the session bus, for as long as it lasts.
    async fn follow(
        latest: &Latest,
        options: &Options,
        stopped: &mut watch::Receiver<bool>,
    ) -> Result<(), String> {
        let conn = client::connect(options.bus_address.as_deref())
            .await
            .map_err(|e| e.to_string())?;
        let mut changes =
            MessageStream::for_match_rule(name_changes(proto::BUS_NAME)?, &conn, Some(8))
                .await
                .map_err(|e| format!("subscribing: {e}"))?;
        let (heard_tx, mut heard) = watch::channel(());
        let listener = Listener {
            believed: Arc::default(),
            latest: latest.clone(),
            heard: Arc::new(heard_tx),
        };
        conn.object_server()
            .at(AGENT_PATH, listener.clone())
            .await
            .map_err(|e| format!("the object the script calls: {e}"))?;

        let mut load = 0u32;
        let mut wait = options.again_after;
        loop {
            if *stopped.borrow() {
                return Ok(());
            }
            let kwin = match client::kwin(&conn, &options.kwin_programs).await {
                Ok(k) => k,
                Err(why) => {
                    tracing::debug!(%why, "the app in front: no KWin to ask");
                    tokio::select! {
                        alive = left(&mut changes, "") => {
                            if !alive {
                                return Err("the session bus is gone".into());
                            }
                        }
                        () = tokio::time::sleep(LONGEST_WAIT) => {}
                        _ = stopped.wait_for(|s| *s) => {}
                    }
                    continue;
                }
            };
            let scripting = Scripting {
                conn: &conn,
                kwin: kwin.as_str(),
            };
            load += 1;
            heard.mark_unchanged();
            listener.believe(&kwin, load);
            let end = tokio::select! {
                end = async {
                    if let Err(why) = speak(&scripting, options, load, &mut heard).await {
                        return End::NotStarted(why);
                    }
                    wait = options.again_after;
                    tracing::info!("following the window in front through a KWin script");
                    while word(&mut heard, options.silence).await {}
                    End::Silent
                } => end,
                alive = left(&mut changes, &kwin) => {
                    if alive { End::KwinLeft } else { End::BusGone }
                }
                _ = stopped.wait_for(|s| *s) => End::Stopped,
            };
            listener.forget();
            if !matches!(end, End::KwinLeft | End::BusGone) {
                let unloaded = tokio::time::timeout(LAST_CALL_TIMEOUT, scripting.unload()).await;
                tracing::debug!(?unloaded, "unloading the KWin script");
            }
            match end {
                End::Stopped => return Ok(()),
                End::BusGone => return Err("the session bus is gone".into()),
                End::KwinLeft => tracing::info!("KWin left the session bus"),
                End::Silent => {
                    tracing::warn!("the KWin script stopped, or was unloaded; loading it again");
                }
                End::NotStarted(why) => {
                    tracing::warn!(%why, "KWin doesn't run Faro's script: the app in front is not known");
                    // A new KWin is tried at once.
                    tokio::select! {
                        _ = left(&mut changes, &kwin) => {}
                        () = tokio::time::sleep(wait) => {}
                        _ = stopped.wait_for(|s| *s) => {}
                    }
                    wait = (wait * 2).min(LONGEST_WAIT);
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_script_is_filled_in() {
        let text = script(":1.42", 7).unwrap();
        assert!(text.contains(r#"var AGENT = ":1.42";"#));
        assert!(text.contains(r#"var LOAD = "7";"#));
        assert!(text.contains(AGENT_PATH) && text.contains(AGENT_INTERFACE));
        assert!(!text.contains('@'), "every blank is filled");
    }

    #[test]
    fn only_a_bus_address_goes_into_the_script() {
        for bad in [
            "",
            "org.example.App",
            ":1.4\"; evil(); \"",
            ":1.4\n",
            ":1.4\\",
        ] {
            assert_eq!(script(bad, 1), None, "{bad:?}");
        }
    }

    #[test]
    fn the_window_s_words_become_an_app() {
        let f = |class: &str, desktop: &str, pid: &str| {
            focus(class.into(), desktop, "a private title".into(), pid)
        };
        let kate = f("kate", "org.kde.kate", "812");
        assert_eq!(kate.pid, 812);
        assert_eq!(
            (kate.app_id.as_str(), kate.also.as_str()),
            ("org.kde.kate", "kate")
        );
        assert_eq!(f("xterm", "", "").app_id, "xterm");
        let path = f("app", "/usr/share/applications/org.example.App.desktop", "");
        assert_eq!(path.app_id, "org.example.App");
        // No number, no process.
        for pid in ["", "-1", "many", "99999999999"] {
            assert_eq!(f("x", "", pid).pid, 0, "{pid}");
        }
        assert!(!format!("{kate:?}").contains("private"));
        // Nothing in front.
        assert!(!focus(String::new(), "", String::new(), "").is_window());
    }
}
