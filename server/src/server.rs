//! The HTTP(S) listener, background workers and graceful shutdown.
//!
//! [`run`] serves plain HTTP: for `--dev`, or behind a TLS-terminating
//! reverse proxy / tunnel (`--behind-proxy`: Caddy, nginx, Traefik,
//! Cloudflare Tunnel, Tailscale Funnel). [`run_tls`] serves the same router
//! over built-in TLS ([`crate::tls`]: ACME or static certificates).
//!
//! Both lock the data directory (a second process on the same data refuses
//! to start, [`workers::InstanceLock`]), record this run in
//! `instance_uptime` ([`UptimeRun`]), start the
//! background workers ([`crate::workers`]) and, on shutdown, drain in-flight
//! requests, stop the workers, record the clean stop and close the pool.
//!
//! **Connection limits (#240).** Connections are served by hyper directly,
//! with a timer, so nothing can hold a connection open for free:
//! [`ConnLimits::header_timeout`] bounds how long a request's headers may
//! take, and the same timer closes a keep-alive connection that sends
//! nothing; a request body that sends nothing for
//! [`router::BODY_IDLE_TIMEOUT`] is cut off; a client that stops reading
//! its responses is cut off after [`ConnLimits::write_stall`]. At most
//! [`ConnLimits::max_connections`] are served at once, and with built-in
//! HTTPS (where clients connect directly) at most
//! [`ConnLimits::max_per_address`] from one address
//! ([`crate::conn_limit::Gate`]); a connection beyond a cap is closed at
//! once rather than queued. Behind a proxy every connection comes from the
//! proxy, so only the total applies there.

use crate::conn_limit::{Gate, Held, WriteStallGuard};
use crate::router;
use crate::state::AppState;
use crate::tls::{HandshakeLimits, TlsListener, TlsMode};
use crate::workers::{self, UptimeRun};
use axum::extract::ConnectInfo;
use axum::serve::Listener;
use hyper_util::rt::{TokioIo, TokioTimer};
use hyper_util::service::TowerToHyperService;
use std::future::Future;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;
use tokio::net::TcpListener;
use tokio_util::sync::CancellationToken;
use tower::ServiceExt;

pub use crate::workers::UPTIME_TICK;

/// How long workers get to finish their current pass on shutdown.
const WORKER_SHUTDOWN_TIMEOUT: Duration = Duration::from_secs(15);
/// How long in-flight requests get to finish on shutdown.
const DRAIN_TIMEOUT: Duration = Duration::from_secs(10);

/// The listener's connection limits (see the module docs).
#[derive(Debug, Clone, Copy)]
pub struct ConnLimits {
    /// A request's headers must arrive within this long, and a keep-alive
    /// connection that sends nothing is closed after it.
    pub header_timeout: Duration,
    /// A connection whose writes make no progress for this long (the
    /// client stopped reading) is closed.
    pub write_stall: Duration,
    /// Connections served at once.
    pub max_connections: usize,
    /// Connections from one address (IPv4, or IPv6 /64) with built-in
    /// HTTPS. Loopback and private peers share only the total. High, since
    /// a college's computers may all come from one NAT address; the
    /// timeouts are what keep a single client from holding many.
    pub max_per_address: usize,
    /// The TLS handshake limits (built-in HTTPS only).
    pub handshake: HandshakeLimits,
    /// Exempt loopback and private peers from the per-address caps (tests
    /// connect from loopback and turn this off).
    pub exempt_local: bool,
}

impl Default for ConnLimits {
    fn default() -> Self {
        ConnLimits {
            header_timeout: Duration::from_secs(30),
            write_stall: Duration::from_secs(60),
            max_connections: 4096,
            max_per_address: 1024,
            handshake: HandshakeLimits::default(),
            exempt_local: true,
        }
    }
}

#[derive(Debug, thiserror::Error)]
pub enum ServeError {
    #[error("cannot listen: {0}")]
    Io(#[from] std::io::Error),
    #[error("database error: {0}")]
    Db(#[from] sqlx::Error),
    #[error(transparent)]
    Tls(#[from] crate::tls::TlsError),
    #[error(transparent)]
    Lock(#[from] crate::workers::LockError),
}

/// Serve plain HTTP on `listener` until `shutdown` resolves.
pub async fn run(
    state: AppState,
    listener: TcpListener,
    shutdown: impl Future<Output = ()> + Send + 'static,
) -> Result<(), ServeError> {
    run_with(state, listener, None, ConnLimits::default(), shutdown).await
}

/// Serve HTTPS on `listener` with `mode` until `shutdown` resolves.
pub async fn run_tls(
    state: AppState,
    listener: TcpListener,
    mode: TlsMode,
    shutdown: impl Future<Output = ()> + Send + 'static,
) -> Result<(), ServeError> {
    run_with(state, listener, Some(mode), ConnLimits::default(), shutdown).await
}

/// [`run`] (`tls: None`) or [`run_tls`] with explicit limits.
pub async fn run_with(
    state: AppState,
    listener: TcpListener,
    tls: Option<TlsMode>,
    limits: ConnLimits,
    shutdown: impl Future<Output = ()> + Send + 'static,
) -> Result<(), ServeError> {
    // One process per data directory (see `workers::LOCK_FILE`); held
    // until this function returns.
    let _lock = workers::InstanceLock::acquire(&state.config().data_dir)?;
    let run = Arc::new(UptimeRun::start(&state).await?);
    let cancel = CancellationToken::new();
    let handles = workers::spawn_all(&state, run.clone(), &cancel).await;

    let app = router::build(state.clone());
    match tls {
        None => {
            if let Ok(addr) = listener.local_addr() {
                tracing::info!(%addr, "faro-server listening (http)");
            }
            let gate = Gate::new(limits.max_connections, None, limits.exempt_local);
            serve(listener, app, gate, limits, shutdown).await;
        }
        Some(mode) => {
            let tls = TlsListener::with_limits(listener, mode, limits.handshake)?;
            if let Ok(addr) = tls.local_addr() {
                tracing::info!(%addr, "faro-server listening (https)");
            }
            let gate = Gate::new(
                limits.max_connections,
                Some(limits.max_per_address),
                limits.exempt_local,
            );
            serve(tls, app, gate, limits, shutdown).await;
        }
    }

    workers::shutdown(&cancel, handles, WORKER_SHUTDOWN_TIMEOUT).await;
    if let Err(e) = run.stop(&state).await {
        tracing::warn!(error = %e, "could not record clean shutdown");
    }
    state.db().close().await;
    tracing::info!("faro-server stopped");
    Ok(())
}

/// Accept and serve connections until `shutdown` resolves, then let
/// in-flight requests finish (for at most [`DRAIN_TIMEOUT`]).
async fn serve<L>(
    mut listener: L,
    app: axum::Router,
    gate: Gate,
    limits: ConnLimits,
    shutdown: impl Future<Output = ()> + Send + 'static,
) where
    L: Listener<Addr = SocketAddr>,
{
    let mut http = hyper::server::conn::http1::Builder::new();
    http.timer(TokioTimer::new())
        .header_read_timeout(limits.header_timeout)
        .keep_alive(true);
    // Each connection holds a receiver; at shutdown a send asks them to
    // finish, and `closed()` resolves once every one has. (hyper-util's
    // `GracefulShutdown` does the same, but cannot watch an upgradeable
    // connection.)
    let (stop, stopping) = tokio::sync::watch::channel(());
    tokio::pin!(shutdown);
    loop {
        let (io, peer) = tokio::select! {
            conn = listener.accept() => conn,
            () = &mut shutdown => break,
        };
        let Some(permit) = gate.try_admit(peer.ip()) else {
            tracing::debug!("too many connections; connection closed");
            drop(io);
            continue;
        };
        let permit = Held(Arc::new(permit));
        // Rate limiting reads the peer from ConnectInfo, as with
        // `into_make_service_with_connect_info`. The permit rides along so
        // a WebSocket, which outlives this connection's HTTP side, still
        // counts against the limits while it is open.
        let held = permit.clone();
        let svc = app.clone().map_request(
            move |mut req: axum::extract::Request<hyper::body::Incoming>| {
                req.extensions_mut().insert(ConnectInfo(peer));
                req.extensions_mut().insert(held.clone());
                req.map(axum::body::Body::new)
            },
        );
        let io = TokioIo::new(WriteStallGuard::new(io, limits.write_stall));
        // `with_upgrades`: a WebSocket (`GET /v1/live`) takes the connection over.
        let conn = http
            .serve_connection(io, TowerToHyperService::new(svc))
            .with_upgrades();
        let mut stopping = stopping.clone();
        tokio::spawn(async move {
            let _permit = permit;
            tokio::pin!(conn);
            let ended = tokio::select! {
                r = conn.as_mut() => r,
                _ = stopping.changed() => {
                    conn.as_mut().graceful_shutdown();
                    conn.await
                }
            };
            if let Err(e) = ended {
                tracing::debug!(error = %e, "connection ended with an error");
            }
        });
    }
    drop(listener);
    drop(stopping);
    let _ = stop.send(());
    if tokio::time::timeout(DRAIN_TIMEOUT, stop.closed())
        .await
        .is_err()
    {
        tracing::warn!("some requests were still running at shutdown");
    }
}

/// Resolves on Ctrl-C or (on Unix) SIGTERM, which is what `docker stop` sends.
pub async fn shutdown_signal() {
    let ctrl_c = async {
        if tokio::signal::ctrl_c().await.is_err() {
            // No Ctrl-C handler available: never resolve this branch.
            std::future::pending::<()>().await;
        }
    };
    #[cfg(unix)]
    let term = async {
        match tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()) {
            Ok(mut s) => {
                s.recv().await;
            }
            Err(_) => std::future::pending::<()>().await,
        }
    };
    #[cfg(not(unix))]
    let term = std::future::pending::<()>();
    tokio::select! {
        () = ctrl_c => {},
        () = term => {},
    }
    tracing::info!("shutdown requested");
}
