//! What the two Wayland backends for the app in front share
//! ([`crate::gnome`] and [`crate::kde::front`]): the window as the
//! desktop described it, how it becomes an app and a title, and the
//! worker thread that keeps the newest one.

use faro_platform::AppInfo;

use crate::x11::props::{clean, MAX_APP_CHARS, MAX_TITLE_CHARS};

/// What the desktop says about the window in front.
#[derive(Clone, Default, PartialEq, Eq)]
pub struct Focus {
    pub app_id: String,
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

impl Focus {
    /// Whether any window has the focus.
    pub fn is_window(&self) -> bool {
        !self.app_id.is_empty() || !self.title.is_empty() || self.pid != 0
    }

    /// The app, given the name of the file its process runs (`None` when
    /// it couldn't be read).
    pub fn app(&self, exe: Option<&str>) -> Option<AppInfo> {
        let app_id = clean(&self.app_id, MAX_APP_CHARS);
        let app_name = clean(&self.app_name, MAX_APP_CHARS);
        let id = exe
            .filter(|e| !e.is_empty())
            .map(str::to_owned)
            .or_else(|| (!app_id.is_empty()).then(|| app_id.clone()))?;
        let name = [app_name, app_id].into_iter().find(|n| !n.is_empty());
        Some(AppInfo { id, name })
    }

    /// The window's title, cleaned and cut as on the other agents.
    pub fn window_title(&self) -> Option<String> {
        let t = clean(&self.title, MAX_TITLE_CHARS);
        (!t.is_empty()).then_some(t)
    }
}

#[cfg(target_os = "linux")]
pub use worker::FrontWindow;
#[cfg(target_os = "linux")]
pub(crate) use worker::{name_changes, owner_of, pause, Latest, Worker};

#[cfg(target_os = "linux")]
mod worker {
    use std::sync::{Arc, Mutex, PoisonError};
    use std::time::Duration;

    use faro_platform::{AppInfo, ForegroundInfo};
    use tokio::sync::watch;
    use zbus::names::{BusName, OwnedUniqueName};
    use zbus::MatchRule;

    use super::Focus;

    /// The newest word on the window in front; `None` while nobody who is
    /// believed says anything.
    #[derive(Clone, Default)]
    pub(crate) struct Latest(Arc<Mutex<Option<Focus>>>);

    impl Latest {
        pub(crate) fn set(&self, focus: Option<Focus>) {
            *self.0.lock().unwrap_or_else(PoisonError::into_inner) = focus;
        }

        fn get(&self) -> Option<Focus> {
            self.0
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .clone()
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
        _worker: Arc<Worker>,
    }

    impl FrontWindow {
        pub(crate) fn new(latest: Latest, worker: Arc<Worker>) -> FrontWindow {
            FrontWindow {
                latest,
                _worker: worker,
            }
        }

        /// The process of the window in front, for the probes.
        pub fn pid(&self) -> Option<u32> {
            self.latest.get().map(|f| f.pid).filter(|p| *p != 0)
        }
    }

    /// The name of the file `pid` runs.
    fn program(pid: u32) -> Option<String> {
        let exe = std::fs::read_link(format!("/proc/{pid}/exe")).ok()?;
        crate::x11::props::exe_name(&exe)
    }

    impl ForegroundInfo for FrontWindow {
        fn active_app(&self) -> Option<AppInfo> {
            let focus = self.latest.get()?;
            if !focus.is_window() {
                return None;
            }
            let exe = (focus.pid != 0).then(|| program(focus.pid)).flatten();
            focus.app(exe.as_deref())
        }

        fn window_title(&self) -> Option<String> {
            self.latest.get().as_ref().and_then(Focus::window_title)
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

    fn focus(app_id: &str, app_name: &str, title: &str, pid: u32) -> Focus {
        Focus {
            app_id: app_id.into(),
            app_name: app_name.into(),
            title: title.into(),
            pid,
        }
    }

    #[test]
    fn the_app_is_its_program_and_the_desktop_s_name_for_it() {
        let f = focus("org.gnome.Nautilus", "Files", "Documents", 41);
        let app = f.app(Some("nautilus")).unwrap();
        assert_eq!(
            (app.id.as_str(), app.name.as_deref()),
            ("nautilus", Some("Files"))
        );
        // No desktop file: the app id the window gave.
        let f = focus("zenity", "", "Shopping list", 41);
        let app = f.app(Some("zenity")).unwrap();
        assert_eq!(app.name.as_deref(), Some("zenity"));
        // A process that can't be read: the app id stands in.
        let app = focus("org.gnome.Nautilus", "Files", "", 0)
            .app(None)
            .unwrap();
        assert_eq!(app.id, "org.gnome.Nautilus");
        // A window that says nothing about itself is no app.
        assert_eq!(focus("", "", "Untitled", 0).app(None), None);
    }

    #[test]
    fn texts_are_cleaned_and_cut() {
        let f = focus("a\nb", "", &"t".repeat(5000), 1);
        assert_eq!(f.app(None).unwrap().id, "a b");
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
