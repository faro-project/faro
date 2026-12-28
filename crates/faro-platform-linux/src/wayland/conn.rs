//! A connection to the session's compositor that is kept: made, checked,
//! read, and made again when the compositor starts again. What it is used
//! for is a [`Client`]'s business.
//!
//! * **Whom it talks to.** The socket is `WAYLAND_DISPLAY`, which the
//!   service set. The kernel names the process that listens there
//!   (`SO_PEERCRED`), and [`Client::believes`] decides about it before
//!   anything is asked.
//! * **Nothing waits.** Every wait has an end, so a compositor that hangs
//!   costs nothing but its answers. It is asked for a sign of life every
//!   [`PING`]; [`Client::answered`] hears each.
//! * **What was learnt goes with the connection:** each one gets a new
//!   client.

use std::future::Future;
use std::io::ErrorKind;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use tokio::io::unix::AsyncFd;
use tokio::io::Interest;
use tokio::sync::watch;
use wayland_client::backend::WaylandError;
use wayland_client::protocol::{wl_callback, wl_registry};
use wayland_client::{Connection, Dispatch, EventQueue, QueueHandle};

use crate::front::pause;

/// How often the compositor is asked for a sign of life.
pub const PING: Duration = Duration::from_secs(10);
/// How long to wait before another try to connect.
pub const RETRY: Duration = Duration::from_secs(2);
/// How long connecting, and deciding whom to believe, may take.
const CONNECT_LIMIT: Duration = Duration::from_secs(5);

/// Something a compositor offers.
pub struct Global<'a> {
    pub name: u32,
    pub interface: &'a str,
    pub version: u32,
}

/// What a connection is for. Its handlers for the objects it makes are
/// `impl Dispatch<.., ()> for State<Self>`.
pub trait Client: Sized + 'static {
    /// Whether process `peer` is a compositor to talk to; else why not.
    fn believes(&mut self, peer: u32) -> impl Future<Output = Result<(), String>>;

    fn added(
        &mut self,
        global: Global<'_>,
        registry: &wl_registry::WlRegistry,
        qh: &QueueHandle<State<Self>>,
    );

    fn removed(&mut self, name: u32);

    /// Everything that is offered now has been [`Self::added`].
    fn ready(&mut self, qh: &QueueHandle<State<Self>>);

    /// After each batch of events, and when the time it returned is over:
    /// how long until it wants to be called again.
    fn turn(&mut self, now: Instant, qh: &QueueHandle<State<Self>>) -> Duration;

    /// The compositor gave a sign of life.
    fn answered(&mut self, now: Instant);

    /// Ends when there is something else to do than to read what the
    /// compositor sends; [`Self::turn`] is called then. It is dropped and
    /// made again at each batch of events, and must lose nothing by that.
    fn woken(&mut self) -> impl Future<Output = ()> {
        std::future::pending()
    }
}

/// A client on its connection.
pub struct State<C> {
    pub client: C,
    ready: bool,
    pinged: Option<Instant>,
    /// Whether the last ping is still without an answer.
    waiting: bool,
}

/// The socket `WAYLAND_DISPLAY` means.
pub fn socket_from_env() -> Option<PathBuf> {
    let display = std::env::var_os("WAYLAND_DISPLAY").filter(|d| !d.is_empty())?;
    let dir = std::env::var_os("XDG_RUNTIME_DIR").map(PathBuf::from);
    socket_path(Path::new(&display), dir.as_deref())
}

fn socket_path(display: &Path, runtime_dir: Option<&Path>) -> Option<PathBuf> {
    // Joining an absolute path gives that path.
    let path = match runtime_dir {
        Some(dir) => dir.join(display),
        None => display.to_owned(),
    };
    path.is_absolute().then_some(path)
}

/// Keep a connection to the compositor at `socket` until told to stop, with
/// a client from `make` on each. The log hears once why there is none, and
/// `lost` each time.
pub async fn keep<C: Client>(
    socket: &Path,
    retry: Duration,
    mut stopped: watch::Receiver<bool>,
    mut make: impl FnMut() -> C,
    lost: impl Fn(&str),
) where
    State<C>: Dispatch<wl_registry::WlRegistry, ()> + Dispatch<wl_callback::WlCallback, ()>,
{
    let mut said: Option<String> = None;
    while !*stopped.borrow() {
        let mut client = make();
        let connected = tokio::select! {
            c = tokio::time::timeout(CONNECT_LIMIT, connect(socket, &mut client)) => {
                c.unwrap_or_else(|_| Err("no answer in time".into()))
            }
            _ = stopped.wait_for(|s| *s) => return,
        };
        let why = match connected {
            Ok(conn) => {
                said = None;
                tokio::select! {
                    why = serve(conn, client) => why,
                    _ = stopped.wait_for(|s| *s) => return,
                }
            }
            Err(why) => why,
        };
        lost(&why);
        if said.as_ref() != Some(&why) {
            tracing::warn!(%why, "no connection to the desktop's compositor; trying again");
            said = Some(why);
        }
        if pause(&mut stopped, retry).await {
            return;
        }
    }
}

async fn connect<C: Client>(socket: &Path, client: &mut C) -> Result<Connection, String> {
    let stream = tokio::net::UnixStream::connect(socket)
        .await
        .map_err(|e| format!("its socket: {e}"))?;
    let peer = stream
        .peer_cred()
        .ok()
        .and_then(|c| c.pid())
        .and_then(|p| u32::try_from(p).ok())
        .ok_or("the process at its socket is not known")?;
    client.believes(peer).await?;
    let stream = stream.into_std().map_err(|e| format!("its socket: {e}"))?;
    Connection::from_socket(stream).map_err(|e| format!("its socket: {e}"))
}

/// Read until the connection fails; why it did.
async fn serve<C: Client>(conn: Connection, client: C) -> String
where
    State<C>: Dispatch<wl_registry::WlRegistry, ()> + Dispatch<wl_callback::WlCallback, ()>,
{
    let mut queue = conn.new_event_queue();
    let mut state = State {
        client,
        ready: false,
        pinged: None,
        waiting: false,
    };
    conn.display().get_registry(&queue.handle(), ());
    loop {
        if let Err(why) = turn(&conn, &mut queue, &mut state).await {
            return why;
        }
    }
}

/// Handle what has come, send what follows from it, and wait for more.
async fn turn<C: Client>(
    conn: &Connection,
    queue: &mut EventQueue<State<C>>,
    state: &mut State<C>,
) -> Result<(), String>
where
    State<C>: Dispatch<wl_registry::WlRegistry, ()> + Dispatch<wl_callback::WlCallback, ()>,
{
    let failed = |e: WaylandError| match e {
        WaylandError::Io(e) => format!("the connection ended: {e}"),
        // The compositor's words, about a request of the agent's.
        WaylandError::Protocol(e) => format!("the compositor objected: {e}"),
    };
    queue
        .dispatch_pending(state)
        .map_err(|e| format!("the connection ended: {e}"))?;
    let qh = queue.handle();
    let now = Instant::now();
    if !state.waiting && state.pinged.is_none_or(|at| now - at >= PING) {
        conn.display().sync(&qh, ());
        state.pinged = Some(now);
        state.waiting = true;
    }
    let mut wake = PING;
    if state.ready {
        wake = wake.min(state.client.turn(now, &qh));
    }
    match conn.flush() {
        Ok(()) => {}
        // A compositor that doesn't read: tried again at the next turn.
        Err(WaylandError::Io(e)) if e.kind() == ErrorKind::WouldBlock => {}
        Err(e) => return Err(failed(e)),
    }
    let Some(guard) = queue.prepare_read() else {
        // More has come already.
        return Ok(());
    };
    let readable = {
        // SAFETY: the descriptor is the connection's, which `conn` and
        // `guard` keep open and unchanged for longer than `fd` lives.
        let fd =
            unsafe { AsyncFd::register_with_interest(guard.connection_fd(), Interest::READABLE) }
                .map_err(|e| format!("cannot wait for the compositor: {e}"))?;
        tokio::select! {
            come = tokio::time::timeout(wake, fd.readable()) => come.is_ok(),
            () = state.client.woken() => false,
        }
    };
    if readable {
        match guard.read() {
            Ok(_) => {}
            Err(WaylandError::Io(e)) if e.kind() == ErrorKind::WouldBlock => {}
            Err(e) => return Err(failed(e)),
        }
    }
    Ok(())
}

impl<C: Client> Dispatch<wl_registry::WlRegistry, ()> for State<C> {
    fn event(
        state: &mut Self,
        registry: &wl_registry::WlRegistry,
        event: wl_registry::Event,
        (): &(),
        _: &Connection,
        qh: &QueueHandle<Self>,
    ) {
        match event {
            wl_registry::Event::Global {
                name,
                interface,
                version,
            } => {
                let global = Global {
                    name,
                    interface: &interface,
                    version,
                };
                state.client.added(global, registry, qh);
            }
            wl_registry::Event::GlobalRemove { name } => state.client.removed(name),
            _ => {}
        }
    }
}

/// The answer to a ping. The first comes after the list of what is offered.
impl<C: Client> Dispatch<wl_callback::WlCallback, ()> for State<C> {
    fn event(
        state: &mut Self,
        _: &wl_callback::WlCallback,
        _: wl_callback::Event,
        (): &(),
        _: &Connection,
        qh: &QueueHandle<Self>,
    ) {
        state.waiting = false;
        state.client.answered(Instant::now());
        if !state.ready {
            state.ready = true;
            state.client.ready(qh);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_display_is_a_name_in_the_runtime_directory_or_a_path() {
        let dir = Some(Path::new("/run/user/1000"));
        let at = |d: &str, dir| socket_path(Path::new(d), dir);
        assert_eq!(
            at("wayland-0", dir),
            Some("/run/user/1000/wayland-0".into())
        );
        assert_eq!(at("/tmp/w", dir), Some("/tmp/w".into()));
        assert_eq!(at("/tmp/w", None), Some("/tmp/w".into()));
        assert_eq!(at("wayland-0", None), None);
    }
}
