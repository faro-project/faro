//! One desktop notification that says what the desktop's screen-share
//! dialog is for. The dialog itself only says that "faro-agent" wants to
//! see the screen, comes with no warning, and lets a person choose one
//! monitor of two. This stands in for a window of Faro's own (LINUX.md
//! task T16a).
//!
//! It is a help and nothing more: who can't be told is asked all the same,
//! and whatever goes wrong is only logged. Each kind is shown at most once
//! in [`AGAIN_AFTER`].

use std::collections::HashMap;
use std::time::{Duration, Instant};

use zbus::zvariant::Value;

pub const BUS_NAME: &str = "org.freedesktop.Notifications";
pub const OBJECT_PATH: &str = "/org/freedesktop/Notifications";

/// How long before the same thing is said again.
pub const AGAIN_AFTER: Duration = Duration::from_secs(60 * 60);
/// How long the desktop may take to show it. The dialog waits for this.
const LIMIT: Duration = Duration::from_secs(2);

/// What there is to say.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Notice {
    /// The dialog is about to show, for the first time or after a decline.
    Asking,
    /// It is showing although the share had been allowed.
    AskingAgain,
    /// The share leaves a monitor out.
    LeftOut,
}

impl Notice {
    const ALL: usize = 3;

    /// The heading and the text.
    pub fn words(self) -> (&'static str, &'static str) {
        match self {
            Notice::Asking => (
                "Share your screen with Faro",
                "Your desktop is about to ask what to share. Choose every screen, and let it \
                 remember your choice.",
            ),
            Notice::AskingAgain => (
                "Faro can no longer see your screen",
                "Your desktop is asking again what to share. Choose every screen, and let it \
                 remember your choice.",
            ),
            Notice::LeftOut => (
                "Faro can\u{2019}t see all of your screens",
                "One of your screens isn\u{2019}t shared with Faro. When your desktop next asks \
                 what to share, choose every screen.",
            ),
        }
    }
}

/// Shows notices on the session bus, as one notification that each new one
/// replaces.
pub struct Notices {
    bus_address: Option<String>,
    /// Held while a notice may be showing: GNOME takes a program's
    /// notifications away when it leaves the bus.
    conn: Option<zbus::Connection>,
    /// The desktop's number for the last one shown.
    shown: Option<(Notice, u32)>,
    last: [Option<Instant>; Notice::ALL],
}

impl Notices {
    pub fn new(bus_address: Option<String>) -> Notices {
        Notices {
            bus_address,
            conn: None,
            shown: None,
            last: [None; Notice::ALL],
        }
    }

    /// Show `notice`, unless it was shown lately.
    pub async fn show(&mut self, notice: Notice) {
        let last = &mut self.last[notice as usize];
        if last.is_some_and(|at| at.elapsed() < AGAIN_AFTER) {
            return;
        }
        *last = Some(Instant::now());
        match tokio::time::timeout(LIMIT, self.notify(notice)).await {
            Ok(Ok(id)) => self.shown = Some((notice, id)),
            Ok(Err(e)) => {
                tracing::info!(error = %e, ?notice, "the desktop shows no notifications");
                self.conn = None;
            }
            Err(_) => {
                tracing::info!(?notice, "the desktop didn't show a notification in time");
                self.conn = None;
            }
        }
    }

    /// The dialog was answered: nothing is asked any more.
    pub async fn answered(&mut self) {
        if let Some((Notice::Asking | Notice::AskingAgain, id)) = self.shown {
            self.shown = None;
            let gone = tokio::time::timeout(LIMIT, self.call("CloseNotification", &(id,))).await;
            if !matches!(gone, Ok(Ok(_))) {
                tracing::debug!("a notification couldn't be taken away");
            }
        }
        if self.shown.is_none() {
            self.conn = None;
        }
    }

    async fn notify(&mut self, notice: Notice) -> zbus::Result<u32> {
        let (heading, text) = notice.words();
        // Whose settings for notifications count: Faro's desktop file.
        let hints: HashMap<&str, Value<'_>> =
            HashMap::from([("desktop-entry", "org.faro-project.Faro".into())]);
        let replaces = self.shown.map_or(0, |(_, id)| id);
        let no_actions: Vec<&str> = Vec::new();
        let body = (
            "Faro",
            replaces,
            "video-display",
            heading,
            text,
            no_actions,
            hints,
            -1i32,
        );
        self.call("Notify", &body).await?.body().deserialize()
    }

    async fn call<B>(&mut self, method: &str, body: &B) -> zbus::Result<zbus::Message>
    where
        B: zbus::export::serde::Serialize + zbus::zvariant::DynamicType,
    {
        let conn = match &self.conn {
            Some(c) => c,
            None => {
                let builder = match self.bus_address.as_deref() {
                    None => zbus::connection::Builder::session()?,
                    Some(a) => zbus::connection::Builder::address(a)?,
                };
                self.conn.insert(builder.build().await?)
            }
        };
        conn.call_method(Some(BUS_NAME), OBJECT_PATH, Some(BUS_NAME), method, body)
            .await
    }
}
