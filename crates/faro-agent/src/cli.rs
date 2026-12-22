//! The `faro-agent` command line, in the library so the service's
//! development spawner (`faro-service run --spawn-agent`) can be tested
//! against the exact arguments the agent accepts.
//!
//! ```text
//! faro-agent open-url "<faro: link>"                           # Windows: the `faro:` scheme's command
//! faro-agent request-approval <program> <args…>                # Windows, internal: the UAC launcher
//! faro-agent run [--socket PATH | env FARO_AGENT_SOCKET] [--session ID] [--user NAME]
//!                [--synthetic] [--trust-same-uid-service] [--no-ui]   # `dev` builds only
//!                [--block-screen-whole-screen] [--no-fast-browser-poll]   # `dev` builds only
//! ```

use clap::{Parser, Subcommand};
use std::path::PathBuf;

#[derive(Debug, Parser)]
#[command(name = "faro-agent", version, about = "Faro per-session agent")]
pub struct Cli {
    #[command(subcommand)]
    pub command: Command,
}

#[derive(Debug, Subcommand)]
pub enum Command {
    /// Connect to the Faro service and serve it until told to stop.
    Run(RunArgs),
    /// Windows: hand a `faro:` link to the agent running in this session
    /// and exit. This is what the `faro:` URL scheme runs.
    #[cfg(windows)]
    OpenUrl {
        /// The whole link, as the browser passed it.
        link: String,
    },
    /// Windows, internal: run the administrator-approval helper through UAC
    /// and end with its outcome. The agent starts this so the shell, which
    /// UAC goes through, never runs inside the agent's own process
    /// (`faro_platform_windows::ui::approval::request_admin_approval`).
    #[cfg(windows)]
    #[command(name = "request-approval", hide = true)]
    RequestApproval {
        /// The helper program, then its arguments.
        #[arg(trailing_var_arg = true, allow_hyphen_values = true, required = true)]
        args: Vec<String>,
    },
    /// Linux, internal: ask KWin for one picture of the screen on the
    /// agent's behalf (`faro_platform_linux::kde::helper`). The agent
    /// starts this, because KWin can't see which program the agent itself
    /// is.
    #[cfg(target_os = "linux")]
    #[command(name = "kwin-capture", hide = true)]
    KwinCapture,
    /// Linux, internal: hold the conversation with the desktop's
    /// screen-share portal on the agent's behalf
    /// (`faro_platform_linux::portal::helper`). The agent starts this,
    /// because the portal refuses a program it can't look into.
    #[cfg(target_os = "linux")]
    #[command(name = "portal-share", hide = true)]
    PortalShare,
}

/// `--session`: refused here rather than by the service at every connect.
fn session_id(s: &str) -> Result<String, String> {
    if faro_ipc::valid_session_id(s) {
        Ok(s.to_owned())
    } else {
        Err("a session id holds only letters, digits, `:`, `_` and `-`".into())
    }
}

#[derive(Debug, clap::Args)]
pub struct RunArgs {
    /// The service's Unix socket (Windows: its base named pipe).
    #[arg(long, env = "FARO_AGENT_SOCKET", default_value = crate::DEFAULT_SOCKET_PATH)]
    pub socket: PathBuf,

    /// Session identifier to announce (default: `uid:<uid>`): letters,
    /// digits, `:`, `_` and `-`, as the service accepts.
    #[arg(long, value_parser = session_id)]
    pub session: Option<String>,

    /// Login name to announce (default: from the user database).
    #[arg(long)]
    pub user: Option<String>,

    /// Capture a scripted fake screen instead of the real one.
    /// Development builds only (`--features dev`).
    #[cfg(feature = "dev")]
    #[arg(long)]
    pub synthetic: bool,

    /// Accept a service running as our own uid instead of root.
    /// Development builds only (`--features dev`).
    #[cfg(feature = "dev")]
    #[arg(long)]
    pub trust_same_uid_service: bool,

    /// Show no menu-bar/tray icon or notice window (macOS, Windows), e.g. to run outside
    /// a GUI session. Development builds only (`--features dev`): the icon
    /// is how everyone at the computer knows it is monitored (§12).
    #[cfg(feature = "dev")]
    #[arg(long)]
    pub no_ui: bool,

    /// Cover the whole display with the block screen instead of the
    /// browser window (spike K6's fallback). Development builds only.
    #[cfg(feature = "dev")]
    #[arg(long)]
    pub block_screen_whole_screen: bool,

    /// Read the browser's address bar only at the normal poll interval,
    /// not every 500 ms (spike K5's switch). Development builds only.
    #[cfg(feature = "dev")]
    #[arg(long)]
    pub no_fast_browser_poll: bool,
}

#[cfg(test)]
mod tests {
    use super::*;
    use clap::CommandFactory;

    #[test]
    fn cli_definition_is_consistent() {
        Cli::command().debug_assert();
        let c = Cli::try_parse_from(["faro-agent", "run", "--socket", "/tmp/a.sock"]).unwrap();
        #[allow(irrefutable_let_patterns)]
        let Command::Run(args) = c.command
        else {
            panic!("expected run");
        };
        assert_eq!(args.socket, PathBuf::from("/tmp/a.sock"));
        // The subcommand is required.
        assert!(Cli::try_parse_from(["faro-agent", "--socket", "/tmp/a.sock"]).is_err());
    }

    /// The agent starts its helpers by these names, with nothing else.
    #[cfg(target_os = "linux")]
    #[test]
    fn the_helpers_are_the_commands_the_agent_starts() {
        use faro_platform_linux::{kde, portal};
        let parse = |name: &str| Cli::try_parse_from(["faro-agent", name]).unwrap().command;
        assert!(matches!(
            parse(kde::helper::SUBCOMMAND),
            Command::KwinCapture
        ));
        assert!(matches!(
            parse(portal::helper::SUBCOMMAND),
            Command::PortalShare
        ));
    }

    #[cfg(windows)]
    #[test]
    fn open_url_takes_the_link() {
        let c = Cli::try_parse_from(["faro-agent", "open-url", "faro://enroll?code=x"]).unwrap();
        let Command::OpenUrl { link } = c.command else {
            panic!("expected open-url");
        };
        assert_eq!(link, "faro://enroll?code=x");
    }
}
