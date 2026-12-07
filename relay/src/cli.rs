//! `faro-push-relay serve | gen-key | check-config | version`.
//!
//! - `serve` loads the configuration and every secret, and serves until
//!   SIGINT or SIGTERM.
//! - `gen-key` prints a fresh handle key (base64url of 32 random bytes) to
//!   stdout and nothing else, so it can go straight into a file.
//! - `check-config` loads the configuration and every secret, checks the
//!   keys can sign, and says what is configured. It doesn't contact Apple
//!   or Google.
//!
//! Secrets never go through `tracing`.

use crate::apns::ApnsSender;
use crate::config::{Config, ConfigError, Secrets};
use crate::fcm::{FcmSender, ServiceAccount};
use crate::handle::HandleKey;
use crate::sender::Sender;
use crate::state::{AppState, Clock, RelayParts, SystemClock};
use clap::{Parser, Subcommand};
use std::net::SocketAddr;
use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::Arc;

#[derive(Debug, Parser)]
#[command(
    name = "faro-push-relay",
    version,
    about = "The Faro project's push relay for Faro Ally"
)]
pub struct Cli {
    #[command(subcommand)]
    pub command: Command,
}

#[derive(Debug, Subcommand)]
pub enum Command {
    /// Run the relay.
    Serve {
        /// Path to relay.toml (optional; FARO_RELAY_* env vars override it).
        #[arg(long, env = "FARO_RELAY_CONFIG")]
        config: Option<PathBuf>,
    },
    /// Print a new handle key.
    GenKey,
    /// Load the configuration and secrets, and report what is configured.
    CheckConfig {
        /// Path to relay.toml (optional; FARO_RELAY_* env vars override it).
        #[arg(long, env = "FARO_RELAY_CONFIG")]
        config: Option<PathBuf>,
    },
    /// Print the version.
    Version,
}

#[derive(Debug, thiserror::Error)]
pub enum CliError {
    #[error(transparent)]
    Config(#[from] ConfigError),
    #[error("{0}")]
    Setup(String),
    #[error("cannot listen on {addr}: {source}")]
    Bind {
        addr: SocketAddr,
        #[source]
        source: std::io::Error,
    },
    #[error("server error: {0}")]
    Serve(std::io::Error),
    #[error("cannot start the runtime: {0}")]
    Runtime(std::io::Error),
}

/// The relay's senders, built from loaded secrets.
pub struct Built {
    pub state: AppState,
    pub apns: bool,
    pub fcm: bool,
}

/// Build the state `serve` runs with.
pub fn build(cfg: &Config, secrets: Secrets, clock: Arc<dyn Clock>) -> Result<Built, CliError> {
    let apns: Option<Arc<dyn Sender>> = match &secrets.apns {
        Some((settings, pem)) => Some(Arc::new(
            ApnsSender::new(settings.clone(), pem, clock.clone())
                .map_err(|e| CliError::Setup(e.to_string()))?,
        )),
        None => None,
    };
    let fcm: Option<Arc<dyn Sender>> = match &secrets.fcm {
        Some((json, urls)) => {
            let account =
                ServiceAccount::from_json(json).map_err(|e| CliError::Setup(e.to_string()))?;
            Some(Arc::new(
                FcmSender::new(&account, urls.clone(), clock.clone())
                    .map_err(|e| CliError::Setup(e.to_string()))?,
            ))
        }
        None => None,
    };
    let (has_apns, has_fcm) = (apns.is_some(), fcm.is_some());
    let state = AppState::new(RelayParts {
        handle_keys: secrets.handle_keys,
        apns,
        fcm,
        limits: cfg.limits,
        behind_proxy: cfg.behind_proxy,
        clock,
    });
    Ok(Built {
        state,
        apns: has_apns,
        fcm: has_fcm,
    })
}

fn load(path: Option<&std::path::Path>) -> Result<(Config, Built), CliError> {
    let (cfg, unknown) = Config::load(path, std::env::vars())?;
    for name in unknown {
        tracing::warn!(variable = %name, "unknown FARO_RELAY_ setting ignored");
    }
    let secrets = cfg.load_secrets()?;
    let built = build(&cfg, secrets, Arc::new(SystemClock))?;
    Ok((cfg, built))
}

fn init_tracing() {
    use tracing_subscriber::EnvFilter;
    let filter = EnvFilter::try_from_env("FARO_RELAY_LOG")
        .unwrap_or_else(|_| EnvFilter::new("info,hyper=warn,reqwest=warn,h2=warn"));
    let _ = tracing_subscriber::fmt()
        .with_env_filter(filter)
        .with_ansi(std::io::IsTerminal::is_terminal(&std::io::stderr()))
        .with_writer(std::io::stderr)
        .try_init();
}

async fn shutdown_signal() {
    let ctrl_c = async {
        let _ = tokio::signal::ctrl_c().await;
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
    tracing::info!("shutting down");
}

async fn serve(path: Option<PathBuf>) -> Result<(), CliError> {
    let (cfg, built) = load(path.as_deref())?;
    tracing::info!(
        listen = %cfg.listen,
        behind_proxy = cfg.behind_proxy,
        handle_keys = cfg.handle_keys.len(),
        apns = built.apns,
        fcm = built.fcm,
        "faro-push-relay starting"
    );
    if !built.apns && !built.fcm {
        tracing::warn!("neither APNs nor FCM is configured: every send will answer not_configured");
    }
    let listener = tokio::net::TcpListener::bind(cfg.listen)
        .await
        .map_err(|source| CliError::Bind {
            addr: cfg.listen,
            source,
        })?;
    axum::serve(
        listener,
        crate::app(built.state).into_make_service_with_connect_info::<SocketAddr>(),
    )
    .with_graceful_shutdown(shutdown_signal())
    .await
    .map_err(CliError::Serve)
}

fn check_config(path: Option<PathBuf>) -> Result<(), CliError> {
    let (cfg, built) = load(path.as_deref())?;
    println!("Configuration is valid.");
    println!("  listen:        {}", cfg.listen);
    println!("  behind_proxy:  {}", cfg.behind_proxy);
    let ids: Vec<String> = cfg.handle_keys.iter().map(|k| k.id.to_string()).collect();
    println!(
        "  handle keys:   {} (seals with {})",
        ids.join(", "),
        ids.first().map(String::as_str).unwrap_or("-")
    );
    println!(
        "  APNs:          {}",
        if built.apns {
            "configured"
        } else {
            "not configured"
        }
    );
    println!(
        "  FCM:           {}",
        if built.fcm {
            "configured"
        } else {
            "not configured"
        }
    );
    println!("Apple and Google were not contacted.");
    Ok(())
}

pub fn main() -> ExitCode {
    let cli = Cli::parse();
    let result = match cli.command {
        Command::Version => {
            println!("faro-push-relay {}", env!("CARGO_PKG_VERSION"));
            Ok(())
        }
        Command::GenKey => match HandleKey::generate_b64() {
            Ok(k) => {
                println!("{}", k.as_str());
                Ok(())
            }
            Err(e) => Err(CliError::Setup(e.to_string())),
        },
        Command::CheckConfig { config } => {
            init_tracing();
            check_config(config)
        }
        Command::Serve { config } => {
            init_tracing();
            tokio::runtime::Builder::new_multi_thread()
                .enable_all()
                .build()
                .map_err(CliError::Runtime)
                .and_then(|rt| rt.block_on(serve(config)))
        }
    };
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("faro-push-relay: {e}");
            ExitCode::FAILURE
        }
    }
}
