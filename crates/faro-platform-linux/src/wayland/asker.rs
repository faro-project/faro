//! What a client asks about idleness, and what it makes of the answers: the
//! same for KWin ([`super::Watch`]) and for wlroots' compositors
//! ([`crate::wlroots`]). Which interface is asked, and why the question is
//! asked again and again, is in the module docs and in [`super::idle`].

use std::sync::Arc;
use std::time::{Duration, Instant};

use wayland_client::protocol::{wl_registry, wl_seat};
use wayland_client::{Connection, Dispatch, Proxy as _, QueueHandle};
use wayland_protocols::ext::idle_notify::v1::client::{
    ext_idle_notification_v1, ext_idle_notifier_v1,
};

use super::conn::{Client, Global, State};
use super::plasma::{org_kde_kwin_idle, org_kde_kwin_idle_timeout};
use super::watcher::Board;
use crate::session::IdleSource;

/// A client that asks.
pub(crate) trait Asks: Client {
    fn asker(&mut self) -> &mut Asker;
}

/// The interface that tells of idleness.
enum Notifier {
    Ext(ext_idle_notifier_v1::ExtIdleNotifierV1),
    Kde(org_kde_kwin_idle::OrgKdeKwinIdle),
}

/// A question to it.
#[derive(PartialEq)]
enum Note {
    Ext(ext_idle_notification_v1::ExtIdleNotificationV1),
    Kde(org_kde_kwin_idle_timeout::OrgKdeKwinIdleTimeout),
}

impl Note {
    fn close(self) {
        match self {
            Note::Ext(n) => n.destroy(),
            Note::Kde(n) => n.release(),
        }
    }
}

pub(crate) struct Asker {
    board: Arc<Board>,
    timeout: Duration,
    seat: Option<wl_seat::WlSeat>,
    ext: Option<ext_idle_notifier_v1::ExtIdleNotifierV1>,
    kde: Option<org_kde_kwin_idle::OrgKdeKwinIdle>,
    /// Which of the two is asked.
    notifier: Option<Notifier>,
    /// The question that is open, and the last that was answered: it is the
    /// one that hears of input.
    open: Option<Note>,
    answered: Option<Note>,
}

impl Asker {
    pub(crate) fn new(board: Arc<Board>, timeout: Duration) -> Asker {
        Asker {
            board,
            timeout,
            seat: None,
            ext: None,
            kde: None,
            notifier: None,
            open: None,
            answered: None,
        }
    }

    /// Takes `g` if it is one of the interfaces this needs.
    pub(crate) fn added<C: Asks>(
        &mut self,
        g: &Global<'_>,
        registry: &wl_registry::WlRegistry,
        qh: &QueueHandle<State<C>>,
    ) {
        match g.interface {
            "wl_seat" if self.seat.is_none() => {
                self.seat = Some(registry.bind(g.name, 1, qh, ()));
            }
            "ext_idle_notifier_v1" => {
                self.ext = Some(registry.bind(g.name, g.version.min(2), qh, ()));
            }
            "org_kde_kwin_idle" => {
                self.kde = Some(registry.bind(g.name, 1, qh, ()));
            }
            _ => {}
        }
    }

    /// Everything that is offered is known: which one will be asked.
    pub(crate) fn ready(&mut self) -> Option<IdleSource> {
        let (notifier, source) = match (self.ext.take(), self.kde.take()) {
            _ if self.seat.is_none() => (None, None),
            (Some(n), _) => (Some(Notifier::Ext(n)), Some(IdleSource::IdleNotify)),
            (None, Some(n)) => (Some(Notifier::Kde(n)), Some(IdleSource::KwinIdle)),
            (None, None) => (None, None),
        };
        self.notifier = notifier;
        self.board.with(|h| h.source = source);
        source
    }

    /// Ask, if it is time to. Only an answer makes another question due.
    pub(crate) fn turn<C: Asks>(&mut self, now: Instant, qh: &QueueHandle<State<C>>) {
        if self.notifier.is_some() && self.board.with(|h| h.idle.due(now)) {
            self.open = self.ask(qh);
        }
    }

    fn ask<C: Asks>(&self, qh: &QueueHandle<State<C>>) -> Option<Note> {
        let seat = self.seat.as_ref()?;
        let ms = u32::try_from(self.timeout.as_millis()).unwrap_or(u32::MAX);
        Some(match self.notifier.as_ref()? {
            Notifier::Ext(n) if n.version() >= 2 => {
                Note::Ext(n.get_input_idle_notification(ms, seat, qh, ()))
            }
            Notifier::Ext(n) => Note::Ext(n.get_idle_notification(ms, seat, qh, ())),
            Notifier::Kde(n) => Note::Kde(n.get_idle_timeout(seat, ms, qh, ())),
        })
    }

    fn idled(&mut self, note: &Note) {
        if self.open.as_ref() != Some(note) {
            return;
        }
        self.board.with(|h| h.idle.idled(Instant::now()));
        if let Some(old) = std::mem::replace(&mut self.answered, self.open.take()) {
            old.close();
        }
    }

    fn resumed(&mut self, note: &Note) {
        self.board.with(|h| h.idle.resumed());
        // It would answer again, beside the question that is open.
        if self.answered.as_ref() == Some(note) {
            if let Some(old) = self.answered.take() {
                old.close();
            }
        }
    }
}

impl<C: Asks> Dispatch<ext_idle_notification_v1::ExtIdleNotificationV1, ()> for State<C> {
    fn event(
        state: &mut Self,
        note: &ext_idle_notification_v1::ExtIdleNotificationV1,
        event: ext_idle_notification_v1::Event,
        (): &(),
        _: &Connection,
        _: &QueueHandle<Self>,
    ) {
        let note = Note::Ext(note.clone());
        match event {
            ext_idle_notification_v1::Event::Idled => state.client.asker().idled(&note),
            ext_idle_notification_v1::Event::Resumed => state.client.asker().resumed(&note),
            _ => {}
        }
    }
}

impl<C: Asks> Dispatch<org_kde_kwin_idle_timeout::OrgKdeKwinIdleTimeout, ()> for State<C> {
    fn event(
        state: &mut Self,
        note: &org_kde_kwin_idle_timeout::OrgKdeKwinIdleTimeout,
        event: org_kde_kwin_idle_timeout::Event,
        (): &(),
        _: &Connection,
        _: &QueueHandle<Self>,
    ) {
        let note = Note::Kde(note.clone());
        match event {
            org_kde_kwin_idle_timeout::Event::Idle => state.client.asker().idled(&note),
            org_kde_kwin_idle_timeout::Event::Resumed => state.client.asker().resumed(&note),
        }
    }
}

/// `silent!(trait; interface, ...)`: interfaces that say nothing, or nothing
/// that matters, to any client that is a `trait`.
macro_rules! silent {
    ($client:path; $($of:ty),* $(,)?) => {$(
        impl<C: $client> wayland_client::Dispatch<$of, ()> for $crate::wayland::conn::State<C> {
            fn event(
                _: &mut Self,
                _: &$of,
                _: <$of as wayland_client::Proxy>::Event,
                (): &(),
                _: &wayland_client::Connection,
                _: &wayland_client::QueueHandle<Self>,
            ) {
            }
        }
    )*};
}
silent!(
    Asks;
    wl_seat::WlSeat,
    ext_idle_notifier_v1::ExtIdleNotifierV1,
    org_kde_kwin_idle::OrgKdeKwinIdle,
);
