//! Command-line interface: `faro-server serve | init | backup | doctor |
//! updates | admin | version`.
//!
//! * `init` creates the data directory and the instance identity key,
//!   migrates the database, and prints a one-time setup token for the web
//!   setup wizard. Re-running it mints a fresh token (invalidating the old
//!   one) until an admin exists.
//! * `serve` does the same startup checks, prints a setup token on first run
//!   if none is outstanding (so `docker compose up` works without a separate
//!   `init`), and serves HTTP until SIGINT/SIGTERM.
//! * `backup --out FILE.tar` writes a consistent snapshot (database, identity
//!   key, config, blobs); see [`crate::backup`].
//! * `doctor` checks the configuration and environment; see [`crate::doctor`].
//! * `updates status` shows what the update mirror holds; `updates import
//!   --from DIR` loads a release by hand on an air-gapped instance. See
//!   [`crate::updates`].
//! * `admin grant --email ADDRESS` makes an existing account an admin: the
//!   way back in when nobody can sign in as an admin. Told to the person and
//!   every other admin like a change in the console; see [`crate::roles`].
//!   With `--create` (and optionally `--name`), an address with no account
//!   gets one first ([`crate::roles::create_admin`]).
//! * `version` prints the server and protocol versions.
//!
//! Secrets printed here (setup tokens) go to **stdout/stderr only**, never
//! through `tracing`, so they do not end up in structured log pipelines.

use crate::bootstrap;
use crate::clock::SystemClock;
use crate::config::{Config, ConfigError};
use crate::mailer::{LogMailer, Mailer, SmtpMailer};
use crate::server;
use clap::{Parser, Subcommand};
use faro_proto::keys::key_id;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::Arc;

#[derive(Debug, Parser)]
#[command(
    name = "faro-server",
    version,
    about = "Faro self-hosted instance server"
)]
pub struct Cli {
    #[command(subcommand)]
    pub command: Command,
}

#[derive(Debug, Subcommand)]
pub enum Command {
    /// Run the instance.
    Serve {
        /// Path to faro.toml (optional; FARO_* env vars override it).
        #[arg(long, env = "FARO_CONFIG")]
        config: Option<PathBuf>,
        /// Running behind a TLS-terminating reverse proxy or tunnel.
        #[arg(long)]
        behind_proxy: bool,
        /// Development mode: http:// allowed, no Secure cookies/HSTS, emails
        /// (including sign-in links) printed to stderr.
        #[arg(long)]
        dev: bool,
    },
    /// Create the data directory and identity key; print a setup token.
    Init {
        /// Path to faro.toml (optional; FARO_* env vars override it).
        #[arg(long, env = "FARO_CONFIG")]
        config: Option<PathBuf>,
        /// Development mode (see `serve --dev`).
        #[arg(long)]
        dev: bool,
    },
    /// Write a consistent backup tarball (database snapshot, identity key,
    /// config, blobs).
    Backup {
        /// Path to faro.toml (optional; FARO_* env vars override it).
        #[arg(long, env = "FARO_CONFIG")]
        config: Option<PathBuf>,
        /// Output file, e.g. faro-2026-11-24.tar. Must not exist.
        #[arg(long)]
        out: PathBuf,
        /// Development mode (see `serve --dev`).
        #[arg(long)]
        dev: bool,
    },
    /// Check the configuration and environment and print a report.
    Doctor {
        /// Path to faro.toml (optional; FARO_* env vars override it).
        #[arg(long, env = "FARO_CONFIG")]
        config: Option<PathBuf>,
        /// Check it as `serve --behind-proxy` runs it (the same as
        /// `behind_proxy = true` in the config).
        #[arg(long)]
        behind_proxy: bool,
        /// Development mode (see `serve --dev`).
        #[arg(long)]
        dev: bool,
        /// Do not connect to the SMTP server.
        #[arg(long)]
        no_smtp_check: bool,
    },
    /// Inspect or load the update mirror.
    Updates {
        #[command(subcommand)]
        action: UpdatesCommand,
    },
    /// Manage admins from the server itself.
    Admin {
        #[command(subcommand)]
        action: AdminCommand,
    },
    /// Print version information.
    Version,
}

#[derive(Debug, Subcommand)]
pub enum AdminCommand {
    /// Make an account an admin, for when nobody can sign in as an admin
    /// any more. The person and every other admin are emailed, by the
    /// running server (or when it next starts).
    Grant {
        /// Path to faro.toml (optional; FARO_* env vars override it).
        #[arg(long, env = "FARO_CONFIG")]
        config: Option<PathBuf>,
        /// Development mode (see `serve --dev`).
        #[arg(long)]
        dev: bool,
        /// The account's email address. Without --create, the account must
        /// exist (the person signed in once).
        #[arg(long)]
        email: String,
        /// If no account has this address, create one (a member, as at
        /// setup) and make it an admin. The person signs in with an email
        /// link as usual.
        #[arg(long)]
        create: bool,
        /// The new account's display name (with --create). By default, the
        /// part of the address before the @, as when someone signs up.
        #[arg(long, requires = "create")]
        name: Option<String>,
    },
}

#[derive(Debug, Subcommand)]
pub enum UpdatesCommand {
    /// Show what the mirror holds and how its latest refresh went.
    Status {
        /// Path to faro.toml (optional; FARO_* env vars override it).
        #[arg(long, env = "FARO_CONFIG")]
        config: Option<PathBuf>,
        /// Development mode (see `serve --dev`).
        #[arg(long)]
        dev: bool,
    },
    /// Load a signed release from a directory (an air-gapped instance). The
    /// directory has the upstream layout: timestamp.json, targets.json,
    /// roots/<n>.json and targets/<name>. A running server serves it within
    /// a minute.
    Import {
        /// Path to faro.toml (optional; FARO_* env vars override it).
        #[arg(long, env = "FARO_CONFIG")]
        config: Option<PathBuf>,
        /// Development mode (see `serve --dev`).
        #[arg(long)]
        dev: bool,
        /// The release directory.
        #[arg(long)]
        from: PathBuf,
    },
}

#[derive(Debug, thiserror::Error)]
pub enum CliError {
    #[error(transparent)]
    Config(#[from] ConfigError),
    #[error(transparent)]
    Bootstrap(#[from] bootstrap::BootstrapError),
    #[error(transparent)]
    Serve(#[from] server::ServeError),
    #[error("database error: {0}")]
    Db(#[from] sqlx::Error),
    #[error("cannot start async runtime: {0}")]
    Runtime(std::io::Error),
    #[error(transparent)]
    Mail(#[from] crate::mailer::MailError),
    #[error(transparent)]
    Tls(#[from] crate::tls::TlsError),
    #[error(transparent)]
    Backup(#[from] crate::backup::BackupError),
    #[error("doctor found problems")]
    DoctorFailed,
    #[error(
        "the update mirror is off: set updates.root (FARO_UPDATES_ROOT) to the project's \
         root of trust"
    )]
    UpdatesOff,
    #[error("update mirror: {0}")]
    Updates(Box<crate::updates::MirrorError>),
    #[error("{0}")]
    Refused(String),
    #[error(transparent)]
    App(Box<crate::error::AppError>),
    #[error("cannot listen on {addr}: {source}")]
    Listen {
        addr: std::net::SocketAddr,
        #[source]
        source: std::io::Error,
    },
}

// Error types are returned by value from most CLI functions. Clippy's
// `result_large_err` rejects them at 128 bytes, and `PathBuf`/`OsString` are
// larger on Windows than on macOS/Linux, so a type that passes here can fail
// only on Windows CI. These limits leave headroom so growth is caught on
// every platform. (macOS: ConfigError 48, CliError 80.)
const _: () = assert!(
    std::mem::size_of::<ConfigError>() <= 64,
    "ConfigError grew: box large fields (see result_large_err)"
);
const _: () = assert!(
    std::mem::size_of::<CliError>() <= 104,
    "CliError grew: box large fields (see result_large_err)"
);

/// Load the configuration: file (if any), then env, then CLI flags, then
/// validate once with everything applied.
pub fn load_config(
    path: Option<&Path>,
    env: impl IntoIterator<Item = (String, String)>,
    behind_proxy: bool,
    dev: bool,
) -> Result<Config, ConfigError> {
    let mut cfg = match path {
        Some(p) => {
            let text = std::fs::read_to_string(p).map_err(|source| ConfigError::Io {
                path: p.to_owned(),
                source,
            })?;
            Config::from_toml_str(&text, p)?
        }
        None => Config::default(),
    };
    for unknown in cfg.apply_env(env)? {
        // Names only; values can be secrets.
        eprintln!("warning: ignoring unknown environment variable {unknown}");
    }
    cfg.behind_proxy |= behind_proxy;
    cfg.dev |= dev;
    cfg.validate()?;
    if cfg.dev && cfg.public_url.starts_with("https://") && !cfg.dev_allow_https {
        return Err(ConfigError::Invalid(format!(
            "dev mode is on (dev = true, FARO_DEV or --dev) but public_url {:?} is https://. \
             Dev mode turns off the Secure cookie, the __Host- prefix and HSTS, and prints every \
             email, sign-in links included, to the log when SMTP is not set. Turn dev mode off, \
             or set dev_allow_https = true (FARO_DEV_ALLOW_HTTPS=true) if you mean it",
            cfg.public_url
        )));
    }
    Ok(cfg)
}

fn init_tracing() {
    use tracing_subscriber::EnvFilter;
    let filter = EnvFilter::try_from_env("FARO_LOG")
        .unwrap_or_else(|_| EnvFilter::new("info,sqlx=warn,tower_http=info"));
    // Ignore the error if a subscriber is already installed (tests).
    let _ = tracing_subscriber::fmt()
        .with_env_filter(filter)
        .with_writer(std::io::stderr)
        .try_init();
}

fn mailer_for(cfg: &Config) -> Result<Arc<dyn Mailer>, CliError> {
    if cfg.smtp.is_configured() {
        return Ok(Arc::new(SmtpMailer::from_config(&cfg.smtp)?));
    }
    if !cfg.dev {
        tracing::warn!(
            "SMTP is not configured: sign-in links and alerts cannot be emailed \
             (set [smtp] in faro.toml or FARO_SMTP_*)"
        );
    }
    Ok(Arc::new(LogMailer::new(cfg.dev)))
}

fn print_setup_token(cfg: &Config, token: &str) {
    let next = if crate::web::is_embedded() {
        format!(
            "Open {}/setup and paste it to create the admin account.",
            cfg.public_url
        )
    } else {
        "This build has no web app, so there is no setup page: create the admin account \
         with `curl` as described in docs/SELF-HOSTING.md (\"First run\")."
            .to_owned()
    };
    eprintln!("\nOne-time setup token (valid 24 hours, single use):\n\n    {token}\n\n{next}\n");
}

async fn run_init(cfg: Config) -> Result<(), CliError> {
    let mailer = mailer_for(&cfg)?;
    let state = bootstrap::open(cfg, mailer, Arc::new(SystemClock)).await?;
    let pk = state.identity().public();
    println!("Faro instance ready.");
    println!("  data dir:     {}", state.config().data_dir.display());
    println!("  instance id:  {}", state.instance_id());
    println!(
        "  identity key: {} (key id {})",
        pk.to_b64(),
        key_id(pk.as_bytes())
    );
    match bootstrap::issue_setup_token(&state).await? {
        Some(token) => print_setup_token(state.config(), &token),
        None => println!("This instance already has an admin; no setup token issued."),
    }
    state.db().close().await;
    Ok(())
}

async fn run_serve(cfg: Config) -> Result<(), CliError> {
    if cfg.uses_postgres() {
        tracing::warn!("Postgres database: {}", crate::db::POSTGRES_UNSUPPORTED);
    }
    if cfg.dev {
        tracing::warn!(
            "DEV MODE IS ON: cookies are not Secure, HSTS is off, and with SMTP unset every email, \
             sign-in links included, is printed to stderr. Never use this for a real instance"
        );
    }
    let listen = cfg.listen;
    let mailer = mailer_for(&cfg)?;
    let state = bootstrap::open(cfg, mailer, Arc::new(SystemClock)).await?;
    if let Some(token) = bootstrap::ensure_setup_token(&state).await? {
        print_setup_token(state.config(), &token);
    }
    let cancel = tokio_util::sync::CancellationToken::new();
    let tls = crate::tls::from_config(state.config(), cancel.clone())?;
    if tls.is_none() && !state.config().behind_proxy && !state.config().dev {
        tracing::warn!(
            "serving plain HTTP: configure [tls] (acme_domain or cert_path/key_path), \
             run behind a TLS-terminating proxy (--behind-proxy), or use --dev locally"
        );
    }
    let listener = tokio::net::TcpListener::bind(listen)
        .await
        .map_err(|source| CliError::Listen {
            addr: listen,
            source,
        })?;
    let result = match tls {
        Some((mode, acme_task)) => {
            let r = server::run_tls(state, listener, mode, server::shutdown_signal()).await;
            cancel.cancel();
            if let Some(t) = acme_task {
                let _ = t.await;
            }
            r
        }
        None => server::run(state, listener, server::shutdown_signal()).await,
    };
    result?;
    Ok(())
}

async fn run_backup(cfg: Config, config_path: Option<&Path>, out: &Path) -> Result<(), CliError> {
    let report = crate::backup::run(&cfg, config_path, out).await?;
    println!("Backup written to {}", report.path.display());
    println!(
        "  database: {}",
        if report.database_included {
            "included (SQLite snapshot)"
        } else {
            "NOT included (Postgres)"
        }
    );
    println!("  blobs:    {} files", report.blob_files);
    println!("  The archive contains the instance identity key: store it securely.");
    if let Some(g) = report.postgres_guidance {
        println!("\n{g}");
    }
    Ok(())
}

async fn run_doctor(cfg: Config, check_smtp: bool) -> Result<(), CliError> {
    let report = crate::doctor::run(&cfg, check_smtp).await;
    print!("{}", report.render());
    if report.has_failures() {
        return Err(CliError::DoctorFailed);
    }
    Ok(())
}

fn open_mirror_cli(cfg: &Config) -> Result<crate::updates::Mirror, CliError> {
    let root_path = cfg.updates.root.as_ref().ok_or(CliError::UpdatesOff)?;
    let root = std::fs::read(root_path).map_err(|source| {
        CliError::Bootstrap(bootstrap::BootstrapError::UpdateRoot {
            path: root_path.clone(),
            source,
        })
    })?;
    crate::updates::Mirror::open(cfg.data_dir.join(crate::updates::MIRROR_DIR), root, None)
        .map_err(|e| CliError::Updates(Box::new(e)))
}

fn print_mirror_status(s: &crate::updates::MirrorStatus) {
    let when = |ms: Option<i64>| {
        ms.and_then(|ms| time::OffsetDateTime::from_unix_timestamp(ms / 1000).ok())
            .and_then(|t| {
                t.format(&time::format_description::well_known::Rfc3339)
                    .ok()
            })
            .unwrap_or_else(|| "never".to_owned())
    };
    let ver = |v: Option<u64>| v.map_or_else(|| "-".to_owned(), |v| v.to_string());
    println!("  source:         {}", s.source.as_deref().unwrap_or("-"));
    println!("  last attempt:   {}", when(s.last_attempt_ms));
    println!("  last success:   {}", when(s.last_success_ms));
    if let Some(e) = &s.last_error {
        println!("  last error:     {e}");
    }
    println!("  root version:   {}", ver(s.root_version));
    println!(
        "  timestamp:      version {}, expires {}",
        ver(s.timestamp_version),
        when(s.timestamp_expires_ms)
    );
    println!(
        "  targets:        version {}, expires {}",
        ver(s.targets_version),
        when(s.targets_expires_ms)
    );
    println!("  cached artifacts ({}):", s.cached.len());
    for a in &s.cached {
        println!(
            "    {}  ({:?} {} {}/{}, {} bytes)",
            a.name, a.kind, a.version, a.platform, a.arch, a.length
        );
    }
    for f in &s.failed {
        println!("  not mirrored:   {f}");
    }
}

async fn run_updates(action: UpdatesCommand) -> Result<(), CliError> {
    match action {
        UpdatesCommand::Status { config, dev } => {
            let cfg = load_config(config.as_deref(), std::env::vars(), false, dev)?;
            if cfg.updates.root.is_none() {
                return Err(CliError::UpdatesOff);
            }
            let dir = cfg.data_dir.join(crate::updates::MIRROR_DIR);
            println!("Update mirror ({})", dir.display());
            println!(
                "  mode:           {}",
                match &cfg.updates.upstream {
                    Some(u) => format!("online, from {u}"),
                    None => "air-gapped (updates import)".to_owned(),
                }
            );
            print_mirror_status(&crate::updates::read_status(&dir));
            Ok(())
        }
        UpdatesCommand::Import { config, dev, from } => {
            let cfg = load_config(config.as_deref(), std::env::vars(), false, dev)?;
            let mirror = open_mirror_cli(&cfg)?;
            let now = crate::clock::Clock::now_ms(&SystemClock);
            let status = mirror
                .refresh_from(
                    &crate::updates::upstream::Upstream::Dir(from),
                    now,
                    &faro_update::Channel::stable(),
                    crate::updates::Prefetch::All,
                )
                .await
                .map_err(|e| CliError::Updates(Box::new(e)))?;
            println!("Release imported.");
            print_mirror_status(&status);
            Ok(())
        }
    }
}

/// `admin grant`: make the account with `email` an admin, creating it
/// first with `create` (module docs). `name` is the new account's display
/// name. Returns what to print. Running it again changes nothing.
pub async fn admin_grant(
    state: &crate::state::AppState,
    email: &str,
    create: bool,
    name: Option<&str>,
) -> Result<String, CliError> {
    use crate::db::repo::users;
    let email = crate::auth::normalize_email(email)
        .ok_or_else(|| CliError::Refused(format!("{email:?} is not an email address")))?;
    let Some(user) = users::by_email(state.db().pool(), &email).await? else {
        if !create {
            return Err(CliError::Refused(format!(
                "there is no account with the address {email}: the person must sign in once \
                 first, or add --create to create the account"
            )));
        }
        let display_name = match name {
            Some(n) => crate::auth::normalize_display_name(n).ok_or_else(|| {
                CliError::Refused("--name must be 1-64 printable characters".to_owned())
            })?,
            None => crate::api::auth::default_display_name(&email),
        };
        let r = crate::roles::create_admin(state, &email, &display_name)
            .await
            .map_err(|e| CliError::App(Box::new(e)))?;
        return Ok(format!(
            "Created an account for {email} ({display_name}) and made it an admin. Faro emails \
             the person how to sign in, and tells {} {} about the new admin (the person and every \
             other admin), from the running server or when it next starts. They sign in at {}/signin \
             with an email link.",
            r.told,
            if r.told == 1 { "person" } else { "people" },
            state.config().public_url
        ));
    };
    let unused = if name.is_some() {
        " The account already exists, so --name was not used."
    } else {
        ""
    };
    if user.roles.admin {
        return Ok(format!(
            "{email} is already an admin. Nothing changed.{unused}"
        ));
    }
    match crate::roles::set_admin(state, &user.id, true, crate::roles::By::CommandLine).await {
        Ok(r) => Ok(format!(
            "{email} is now an admin. Faro emails {} {} about it (the person and every other \
             admin), from the running server or when it next starts.",
            r.told,
            if r.told == 1 { "person" } else { "people" }
        )),
        Err(crate::error::AppError::Conflict { code, message }) => {
            Err(CliError::Refused(match code {
                "account_disabled" => format!(
                    "{email}'s account is disabled, so it can't be made an admin. Choose \
                     another account."
                ),
                "account_deleting" => format!(
                    "{email}'s account is being deleted, so it can't be made an admin. Choose \
                     another account."
                ),
                _ => message,
            }))
        }
        Err(e) => Err(CliError::App(Box::new(e))),
    }
}

async fn run_admin(action: AdminCommand) -> Result<(), CliError> {
    match action {
        AdminCommand::Grant {
            config,
            dev,
            email,
            create,
            name,
        } => {
            let cfg = load_config(config.as_deref(), std::env::vars(), false, dev)?;
            // Nothing is sent from here: the server's notifier sends the
            // notices this writes.
            let state =
                bootstrap::open(cfg, Arc::new(LogMailer::new(false)), Arc::new(SystemClock))
                    .await?;
            let result = admin_grant(&state, &email, create, name.as_deref()).await;
            state.db().close().await;
            println!("{}", result?);
            Ok(())
        }
    }
}

/// Entry point used by `main`.
pub fn main() -> ExitCode {
    let cli = Cli::parse();
    if let Command::Version = cli.command {
        println!(
            "faro-server {} (protocol {})",
            crate::SERVER_VERSION,
            faro_proto::api::PROTOCOL_VERSION
        );
        return ExitCode::SUCCESS;
    }
    init_tracing();
    let result = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .map_err(CliError::Runtime)
        .and_then(|rt| {
            rt.block_on(async {
                match cli.command {
                    Command::Serve {
                        config,
                        behind_proxy,
                        dev,
                    } => {
                        run_serve(load_config(
                            config.as_deref(),
                            std::env::vars(),
                            behind_proxy,
                            dev,
                        )?)
                        .await
                    }
                    Command::Init { config, dev } => {
                        run_init(load_config(
                            config.as_deref(),
                            std::env::vars(),
                            false,
                            dev,
                        )?)
                        .await
                    }
                    Command::Backup { config, out, dev } => {
                        let cfg = load_config(config.as_deref(), std::env::vars(), false, dev)?;
                        run_backup(cfg, config.as_deref(), &out).await
                    }
                    Command::Doctor {
                        config,
                        behind_proxy,
                        dev,
                        no_smtp_check,
                    } => {
                        let cfg =
                            load_config(config.as_deref(), std::env::vars(), behind_proxy, dev)?;
                        run_doctor(cfg, !no_smtp_check).await
                    }
                    Command::Updates { action } => run_updates(action).await,
                    Command::Admin { action } => run_admin(action).await,
                    Command::Version => Ok(()),
                }
            })
        });
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("error: {e}");
            ExitCode::FAILURE
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use clap::CommandFactory;

    #[test]
    fn cli_definition_is_valid() {
        Cli::command().debug_assert();
    }

    #[test]
    fn admin_grant_takes_an_email() {
        let cli = Cli::try_parse_from(["faro-server", "admin", "grant", "--email", "a@b.org"])
            .expect("parses");
        assert!(matches!(
            cli.command,
            Command::Admin {
                action: AdminCommand::Grant { email, .. }
            } if email == "a@b.org"
        ));
        assert!(Cli::try_parse_from(["faro-server", "admin", "grant"]).is_err());
        let cli = Cli::try_parse_from([
            "faro-server",
            "admin",
            "grant",
            "--email",
            "a@b.org",
            "--create",
            "--name",
            "Ann",
        ])
        .expect("parses");
        assert!(matches!(
            cli.command,
            Command::Admin {
                action: AdminCommand::Grant { create: true, name: Some(n), .. }
            } if n == "Ann"
        ));
        // --name only means something with --create.
        let r = Cli::try_parse_from([
            "faro-server",
            "admin",
            "grant",
            "--email",
            "a@b.org",
            "--name",
            "Ann",
        ]);
        assert!(r.is_err());
    }

    #[test]
    fn dev_mode_with_an_https_public_url_is_refused_unless_allowed() {
        let env = |extra: &[(&str, &str)]| {
            let mut v = vec![(
                "FARO_PUBLIC_URL".to_owned(),
                "https://faro.example.org".to_owned(),
            )];
            v.extend(
                extra
                    .iter()
                    .map(|(k, x)| ((*k).to_owned(), (*x).to_owned())),
            );
            v
        };
        let e = load_config(None, env(&[]), true, true).unwrap_err();
        assert!(e.to_string().contains("dev mode is on"), "{e}");
        assert!(load_config(None, env(&[("FARO_DEV", "true")]), true, false).is_err());
        assert!(load_config(None, env(&[]), true, false).is_ok());
        let ok = env(&[("FARO_DEV_ALLOW_HTTPS", "true")]);
        assert!(load_config(None, ok, true, true).is_ok());
    }

    #[test]
    fn doctor_takes_behind_proxy_like_serve() {
        // #242: a server started with --behind-proxy was reported as
        // `FAIL tls` by a doctor that couldn't be told the same.
        let cli = Cli::try_parse_from(["faro-server", "doctor", "--behind-proxy"]).expect("parses");
        assert!(matches!(
            cli.command,
            Command::Doctor {
                behind_proxy: true,
                ..
            }
        ));
    }

    #[test]
    fn flags_apply_before_validation() {
        // Defaults have an http:// public URL, which only --dev permits.
        assert!(load_config(None, Vec::new(), false, false).is_err());
        let cfg = load_config(None, Vec::new(), true, true).unwrap();
        assert!(cfg.dev && cfg.behind_proxy);
    }

    #[test]
    fn env_still_overrides_file() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("faro.toml");
        std::fs::write(&p, "public_url = \"https://a.example.org\"\n").unwrap();
        let cfg = load_config(
            Some(&p),
            vec![("FARO_PUBLIC_URL".into(), "https://b.example.org".into())],
            false,
            false,
        )
        .unwrap();
        assert_eq!(cfg.public_url, "https://b.example.org");
    }
}
