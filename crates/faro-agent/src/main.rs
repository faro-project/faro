//! `faro-agent`: the per-session agent binary. See the library docs for
//! what it does; this file only parses arguments, picks the platform layer,
//! sets up logging and signals, and runs [`faro_agent::Agent`]. On macOS
//! the main thread runs the menu-bar icon and notice window instead
//! (`faro_platform_macos::ui`), and the agent runs on a worker thread; on
//! Windows the same with the tray icon (`faro_platform_windows::ui`). The
//! Windows binary is a GUI-subsystem program (`WM_ENDSESSION` is only sent
//! to those), so it has no console of its own: see [`init_logging`].
//!
//! Windows also has `faro-agent open-url "<link>"`, which the `faro:`
//! scheme runs: it hands the link to the agent already running in the
//! session and exits; and the internal `faro-agent request-approval`, the
//! short-lived process that shows the UAC prompt for an administrator's
//! approval, so the shell never runs inside the agent.
//!
//! Linux has the internal `faro-agent kwin-capture`, the short-lived
//! process that asks KWin for a picture of the screen on KDE, and
//! `faro-agent portal-share`, which holds the conversation with the
//! desktop's screen-share portal while a share is open. Unlike the agent
//! they don't hide which program they are (`forbid_dumping` below),
//! because KWin and the portal look at that.
//!
//! launchd starts it as `faro-agent run` (see
//! `faro_platform_macos::LaunchdJob::agent`).

#![cfg_attr(windows, windows_subsystem = "windows")]

use std::process::ExitCode;

use clap::Parser;
use faro_agent::cli::{Cli, Command, RunArgs};

#[cfg(target_os = "macos")]
use faro_platform_macos::ui as platform_ui;
#[cfg(windows)]
use faro_platform_windows::ui as platform_ui;

fn main() -> ExitCode {
    let cli = Cli::parse();
    match cli.command {
        Command::Run(args) => {
            // Linux: before anything else, so no debugger the user starts
            // can attach and nothing can read or write the agent's memory
            // (LINUX.md §5.3 rule 3).
            #[cfg(target_os = "linux")]
            let dumpable = faro_platform_linux::integrity::forbid_dumping();
            init_logging(true);
            #[cfg(target_os = "linux")]
            if let Err(e) = dumpable {
                tracing::error!(error = %e, "cannot keep debuggers out of the agent");
            }
            #[cfg(windows)]
            lock_down();
            run(args)
        }
        #[cfg(target_os = "linux")]
        Command::KwinCapture => faro_platform_linux::kde::helper::run(),
        #[cfg(target_os = "linux")]
        Command::PortalShare => faro_platform_linux::portal::helper::run(),
        #[cfg(windows)]
        Command::OpenUrl { link } => {
            init_logging(false);
            open_url(&link)
        }
        #[cfg(windows)]
        Command::RequestApproval { args } => {
            init_logging(false);
            let code = faro_platform_windows::ui::approval::run_approval_launcher(&args);
            std::process::exit(code as i32)
        }
    }
}

/// Windows: keep other code out of the agent's process before any window
/// or COM object exists (`faro_platform_windows::harden`). A policy that
/// can't be set is logged and the agent runs on: it must not stop
/// monitoring over it.
#[cfg(windows)]
fn lock_down() {
    for e in faro_platform_windows::harden::lock_down_agent() {
        tracing::warn!(error = %e, "a process mitigation could not be turned on");
    }
}

/// `faro-agent open-url "<link>"`: what the `faro:` scheme runs. Hands the
/// link to the agent running in this session; if there is none, or it
/// doesn't take it, says so in a window (there is no console to print to).
/// The link carries a one-time code: never logged.
#[cfg(windows)]
fn open_url(link: &str) -> ExitCode {
    use faro_platform_windows::ui::{self, url};
    match url::forward_link(link, url::FORWARD_WAIT) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            ui::show_message("Faro can't open this link", &e.to_string(), true);
            ExitCode::FAILURE
        }
    }
}

/// Logs to stderr, or, for an agent with no terminal on stderr, to a
/// rotating file: macOS `~/Library/Logs/Faro/faro-agent.log` for the
/// packaged agent that launchd starts (`pkg_layout::agent_log`; 0600,
/// rotated at 5 MiB, three old files kept), Windows
/// `%LOCALAPPDATA%\Faro\Logs\faro-agent.log` (`layout::agent_log`)
/// whenever there is no usable stderr, which is how the GUI-subsystem
/// agent starts at login, and Linux `~/.local/state/faro/faro-agent.log`
/// for the installed agent, which the service starts with no stderr
/// (`faro_platform_linux::agent_log`). The agent writes the file itself because its
/// plist / Run entry is one global entry for every account. A development
/// run from a console on Windows attaches to the parent's console and logs
/// there. `file_ok` is false for the short-lived `open-url`, which must
/// not race the running agent for the file.
#[allow(unused_variables)]
fn init_logging(file_ok: bool) {
    use tracing_subscriber::EnvFilter;
    // Default to `info`: window titles, URLs and notice bodies are logged
    // only at `debug`, so a default log never contains them.
    let filter = EnvFilter::try_from_env("FARO_LOG").unwrap_or_else(|_| EnvFilter::new("info"));
    #[cfg(windows)]
    let console = attach_console();
    #[cfg(target_os = "macos")]
    let log = packaged_log();
    #[cfg(target_os = "linux")]
    let log = faro_platform_linux::agent_log::path();
    #[cfg(target_os = "linux")]
    use faro_platform_linux::agent_log::open as open_log;
    #[cfg(windows)]
    let log = if file_ok && !console {
        packaged_log()
    } else {
        None
    };
    #[cfg(any(target_os = "macos", target_os = "linux", windows))]
    if let Some(log) = log {
        match open_log(&log) {
            Ok(file) => {
                tracing_subscriber::fmt()
                    .with_env_filter(filter)
                    .with_ansi(false)
                    .with_writer(std::sync::Mutex::new(file))
                    .init();
                // Nobody sees the default hook's stderr output.
                let previous = std::panic::take_hook();
                std::panic::set_hook(Box::new(move |panic| {
                    tracing::error!(target: "panic", "{panic}");
                    previous(panic);
                }));
                return;
            }
            Err(e) => {
                tracing_subscriber::fmt()
                    .with_env_filter(filter)
                    .with_writer(std::io::stderr)
                    .init();
                tracing::error!(error = %e, "cannot open the log file; logging to stderr");
                return;
            }
        }
    }
    tracing_subscriber::fmt()
        .with_env_filter(filter)
        .with_writer(std::io::stderr)
        .init();
}

/// Windows: a GUI-subsystem process has no stderr. If it was started from
/// a console (development), attach to it and point stderr at it. Returns
/// whether stderr is usable afterwards (also when it was redirected to a
/// file or pipe).
#[cfg(windows)]
fn attach_console() -> bool {
    use std::os::windows::io::IntoRawHandle;
    use windows::Win32::Foundation::HANDLE;
    use windows::Win32::System::Console::{
        AttachConsole, GetStdHandle, SetStdHandle, ATTACH_PARENT_PROCESS, STD_ERROR_HANDLE,
    };
    // SAFETY: plain handle queries and a handle we own, handed to the
    // process's standard-error slot for good.
    unsafe {
        if GetStdHandle(STD_ERROR_HANDLE).is_ok_and(|h| !h.is_invalid() && !h.0.is_null()) {
            return true;
        }
        if AttachConsole(ATTACH_PARENT_PROCESS).is_err() {
            return false;
        }
        let Ok(out) = std::fs::OpenOptions::new().write(true).open("CONOUT$") else {
            return false;
        };
        SetStdHandle(STD_ERROR_HANDLE, HANDLE(out.into_raw_handle())).is_ok()
    }
}

/// The log file, for the packaged agent with no terminal on stderr and a
/// home directory to log in.
#[cfg(target_os = "macos")]
fn packaged_log() -> Option<std::path::PathBuf> {
    use faro_platform_macos::pkg_layout;
    use std::io::IsTerminal;
    let packaged = std::env::current_exe()
        .ok()
        .and_then(|p| p.canonicalize().ok())
        .is_some_and(|p| p == std::path::Path::new(pkg_layout::AGENT_PROGRAM));
    if !packaged || std::io::stderr().is_terminal() {
        return None;
    }
    let home = std::path::PathBuf::from(std::env::var_os("HOME")?);
    home.is_absolute().then(|| pkg_layout::agent_log(&home))
}

/// Windows: the log in `%LOCALAPPDATA%\Faro\Logs`, for an agent with no
/// stderr (see [`attach_console`]); the caller has checked that.
#[cfg(windows)]
fn packaged_log() -> Option<std::path::PathBuf> {
    let local = std::path::PathBuf::from(std::env::var_os("LOCALAPPDATA")?);
    local
        .is_absolute()
        .then(|| faro_platform_windows::layout::agent_log(&local))
}

/// Windows: open the log, creating its directory (inside the user's own
/// profile, so already private to them).
#[cfg(windows)]
fn open_log(log: &std::path::Path) -> std::io::Result<faro_platform::logfile::RotatingFile> {
    use faro_platform_windows::layout;
    if let Some(dir) = log.parent() {
        std::fs::create_dir_all(dir)?;
    }
    let rotation = faro_platform::logfile::Rotation {
        max_bytes: layout::LOG_MAX_BYTES,
        keep: layout::LOG_KEEP,
        mode: 0,
    };
    faro_platform::logfile::RotatingFile::open(log, rotation)
}

/// Open the agent's log, creating `~/Library/Logs/Faro` (0700) if needed.
#[cfg(target_os = "macos")]
fn open_log(log: &std::path::Path) -> std::io::Result<faro_platform::logfile::RotatingFile> {
    use faro_platform_macos::pkg_layout;
    use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
    let dir = log
        .parent()
        .ok_or_else(|| std::io::Error::other("no log directory"))?;
    if let Some(logs) = dir.parent() {
        std::fs::create_dir_all(logs)?; // ~/Library/Logs, normally there
    }
    match std::fs::DirBuilder::new()
        .mode(pkg_layout::AGENT_LOG_DIR_MODE)
        .create(dir)
    {
        Err(e) if e.kind() != std::io::ErrorKind::AlreadyExists => return Err(e),
        _ => {}
    }
    std::fs::set_permissions(
        dir,
        std::fs::Permissions::from_mode(pkg_layout::AGENT_LOG_DIR_MODE),
    )?;
    faro_platform::logfile::RotatingFile::open(log, pkg_layout::agent_log_rotation())
}

#[cfg(any(unix, windows))]
fn run(args: RunArgs) -> ExitCode {
    #[cfg(any(target_os = "macos", windows))]
    if ui_wanted(&args) {
        return run_with_ui(args);
    }
    exit_code(run_agent(args, faro_agent::LogNotices, None, None))
}

#[cfg(any(unix, windows))]
fn exit_code(ok: bool) -> ExitCode {
    if ok {
        ExitCode::SUCCESS
    } else {
        ExitCode::FAILURE
    }
}

#[cfg(any(target_os = "macos", windows))]
#[allow(unused_variables)] // `args` is only read in `dev` builds
fn ui_wanted(args: &RunArgs) -> bool {
    #[cfg(feature = "dev")]
    if args.no_ui {
        tracing::warn!("development mode: no menu-bar icon or notice window");
        return false;
    }
    true
}

/// macOS: AppKit takes the main thread for the menu-bar icon and the
/// notice window (`faro_platform_macos::ui`), and the agent runs on a
/// worker thread, which ends the process when the agent stops.
#[cfg(any(target_os = "macos", windows))]
fn run_with_ui(args: RunArgs) -> ExitCode {
    use platform_ui::{MainThreadMarker, SessionUi};
    use std::sync::Arc;

    let Some(mtm) = MainThreadMarker::new() else {
        tracing::error!("the agent's UI must start on the main thread");
        return ExitCode::FAILURE;
    };
    // AppKit's Quit (sent at logout) stops the agent the way SIGTERM does,
    // so it still says Goodbye.
    let quit = Arc::new(tokio::sync::Notify::new());
    let ui = {
        let quit = quit.clone();
        SessionUi::new(mtm, move || {
            tracing::info!("asked to quit");
            quit.notify_one();
        })
    };
    let mut notices = MacNotices {
        ui: ui.handle(),
        instance_url: String::new(),
        block_notice_done: false,
    };
    // The menu's About and "Report a problem…" are filled from the start;
    // the agent reports changes from here on.
    faro_agent::NoticeSink::status(&mut notices, &faro_agent::status_menu::Seen::Starting);
    offer_enrollment(&ui, &args);
    let reach_outs = offer_reach_out(&ui);
    let agent = std::thread::Builder::new()
        .name("faro-agent".to_owned())
        .spawn(move || {
            let ok = run_agent(args, notices, Some(quit), Some(reach_outs));
            std::process::exit(if ok { 0 } else { 1 });
        });
    if let Err(e) = agent {
        tracing::error!(error = %e, "could not start the agent thread");
        return ExitCode::FAILURE;
    }
    ui.run();
    // AppKit's loop doesn't return on its own; the agent thread exits.
    ExitCode::FAILURE
}

/// "Reach out to my allies…" (`faro_agent::reach_out`): the UI asks after
/// the person confirms, on the main thread, and the agent loop sends it
/// once and answers through [`MacNotices::reach_out_result`]. One request
/// can wait; the UI keeps the item disabled until it is answered, so a
/// full queue only happens if the agent loop is gone, and then the person
/// is told at once that nothing was sent.
#[cfg(any(target_os = "macos", windows))]
fn offer_reach_out(ui: &platform_ui::SessionUi) -> tokio::sync::mpsc::Receiver<()> {
    let (tx, rx) = tokio::sync::mpsc::channel(1);
    let handle = ui.handle();
    ui.on_reach_out(move || {
        tracing::info!("the person chose to reach out to their allies");
        if tx.try_send(()).is_err() {
            tracing::warn!("the agent loop can't take a reach out; nothing was sent");
            let told =
                faro_agent::reach_out::told(faro_ipc::WireReachOutOutcome::Unreachable.into(), "");
            handle.show_reach_out_result(reach_out_result(told));
        }
    });
    rx
}

/// The platform's answer dialog for `told`.
#[cfg(any(target_os = "macos", windows))]
fn reach_out_result(told: faro_agent::reach_out::Told) -> platform_ui::ReachOutResult {
    platform_ui::ReachOutResult {
        title: told.title,
        body: told.body,
        warning: told.warning,
        ok: faro_agent::reach_out::OK.to_owned(),
        open: told.open.map(|f| platform_ui::StatusFix {
            label: f.label,
            url: f.url,
        }),
    }
}

/// Notices in the menu-bar UI.
#[cfg(any(target_os = "macos", windows))]
struct MacNotices {
    ui: platform_ui::UiHandle,
    /// The account has been checked for the first block list notice
    /// ([`faro_agent::first_list_notice`]): once it was shown, or the
    /// account had been told before, there is nothing more to decide.
    block_notice_done: bool,
    /// The instance the service last named, for the reach-out answer's
    /// web app button.
    instance_url: String,
}

#[cfg(any(target_os = "macos", windows))]
impl faro_agent::NoticeSink for MacNotices {
    fn show(&mut self, title: &str, body: &str) {
        tracing::info!(title, "showing a service notice");
        tracing::debug!(title, body, "service notice body");
        self.ui.show_notice(title, body);
    }

    fn reach_out_result(&mut self, answer: faro_agent::reach_out::Answer) {
        tracing::info!(?answer, "showing the reach out's answer");
        let told = faro_agent::reach_out::told(answer, &self.instance_url);
        self.ui.show_reach_out_result(reach_out_result(told));
    }

    fn ask_reach_out(&mut self) {
        self.ui.ask_reach_out();
    }

    fn screen_recording_off(&mut self) {
        // The first time in an account, ask macOS: that is what puts Faro
        // Agent in the Screen Recording list (nothing else calls a capture
        // API while the permission is missing). macOS's own dialog is the
        // notice then; the next run, or the status menu, shows ours.
        #[cfg(target_os = "macos")]
        if let Some(home) = std::env::var_os("HOME").map(std::path::PathBuf::from) {
            if home.is_absolute() {
                if let Some(granted) =
                    faro_platform_macos::request_screen_capture_access_once(&home)
                {
                    tracing::info!(granted, "asked macOS for Screen Recording");
                    return;
                }
            }
        }
        let n = faro_agent::SCREEN_RECORDING_OFF;
        self.ui.show_settings_notice(platform_ui::SettingsNotice {
            title: n.title.to_owned(),
            body: n.body.to_owned(),
            open: n.open.to_owned(),
            later: n.later.to_owned(),
            url: n.url.to_owned(),
        });
    }

    fn status(&mut self, seen: &faro_agent::status_menu::Seen) {
        use faro_agent::reach_out;
        use faro_agent::status_menu::{
            about, local_utc_offset_secs, report_problem, status_menu, Seen,
        };
        use platform_ui::{ReachOutMenu, ReportProblem, StatusFix, StatusMenu};
        let now_ms = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| i64::try_from(d.as_millis()).unwrap_or(i64::MAX));
        let menu = status_menu(seen, now_ms, local_utc_offset_secs(now_ms));
        let about = about(faro_agent::AGENT_VERSION, seen);
        let report = report_problem();
        if let Seen::Connected(m) = seen {
            self.instance_url = m.instance_url.clone();
            // The first time a list applies in this account: what is
            // blocked, that it covers every account, that unblocking waits.
            let blocking =
                m.block_list_version.is_some() && (m.sites_blocked > 0 || m.categories_blocked > 0);
            if blocking && !self.block_notice_done {
                self.block_notice_done = true;
                let marker = faro_agent::first_list_marker();
                if let Some((title, body)) = faro_agent::first_list_notice(m, marker.as_deref()) {
                    tracing::info!("telling the person the computer now blocks websites");
                    self.ui.show_notice(&title, &body);
                }
            }
        }
        let confirm = reach_out::CONFIRM;
        // The status line is a state, never content: fine at `info`.
        tracing::info!(status = %menu.line, "status menu");
        self.ui.set_status(StatusMenu {
            detail: menu.detail().to_owned(),
            line: menu.line,
            problem: menu.problem,
            fix: menu.fix.map(|f| StatusFix {
                label: f.label,
                url: f.url,
            }),
            web_app: menu.web_app,
            enroll: menu.enroll,
            web: menu
                .web
                .into_iter()
                .map(|w| platform_ui::WebMenuLine {
                    line: w.line,
                    detail: w.hint,
                    problem: w.problem,
                })
                .collect(),
            about_title: about.title,
            about_body: about.body,
            report: Some(ReportProblem {
                title: report.title,
                body: report.body,
                copy: report.copy,
                command: report.command,
            }),
            reach_out: Some(ReachOutMenu {
                label: reach_out::MENU_ITEM.to_owned(),
                enabled: menu.reach_out.enabled,
                title: confirm.title.to_owned(),
                body: confirm.body.to_owned(),
                send: confirm.send.to_owned(),
                choose: confirm.choose.to_owned(),
                cancel: confirm.cancel.to_owned(),
                choose_url: menu.reach_out.choose_url,
            }),
        });
    }
}

/// `faro://enroll` links and "Enroll this computer…" (issue #62): each runs
/// `faro_agent::enroll::run_flow` on a worker thread, one at a time, which
/// reaches the UI through blocking calls on the main queue.
#[cfg(any(target_os = "macos", windows))]
fn offer_enrollment(ui: &platform_ui::SessionUi, args: &RunArgs) {
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::Arc;

    let handle = ui.handle();
    let base = args.socket.clone();
    let trust = service_trust(args);
    let open = Arc::new(AtomicBool::new(false));
    ui.on_enroll(move |link| {
        if open.swap(true, Ordering::SeqCst) {
            tracing::info!("an enrollment is already open");
            return;
        }
        // The link carries a one-time code: never logged.
        tracing::info!(from_link = link.is_some(), "starting enrollment");
        let (open2, base) = (open.clone(), base.clone());
        let spawned = std::thread::Builder::new()
            .name("faro-enroll".to_owned())
            .spawn(move || {
                let socket = match faro_ipc::current_account() {
                    Ok(account) => faro_ipc::resolve_enroll_socket(&base, account),
                    Err(_) => base.clone(),
                };
                faro_agent::enroll::run_flow(
                    &MacEnrollUi(handle),
                    &EnrollAuthorizer,
                    &socket,
                    trust,
                    link,
                );
                open2.store(false, Ordering::SeqCst);
            });
        if let Err(e) = spawned {
            tracing::error!(error = %e, "could not start the enrollment thread");
            open.store(false, Ordering::SeqCst);
        }
    });
}

#[cfg(any(target_os = "macos", windows))]
struct MacEnrollUi(platform_ui::UiHandle);

#[cfg(any(target_os = "macos", windows))]
impl faro_agent::enroll::EnrollUi for MacEnrollUi {
    fn ask_target(&self, s: &faro_agent::enroll::PasteScreen) -> Option<(String, String)> {
        self.0.ask_enroll_target(&platform_ui::TwoFields {
            title: s.title.clone(),
            body: s.body.clone(),
            first_label: s.first_label.clone(),
            first_placeholder: s.first_placeholder.clone(),
            second_label: s.second_label.clone(),
            second_placeholder: s.second_placeholder.clone(),
            ok: s.ok.clone(),
            cancel: s.cancel.clone(),
        })
    }

    fn confirm(&self, s: &faro_agent::enroll::Screen, ok: &str, cancel: &str) -> bool {
        self.0.confirm(&s.title, &s.body, ok, cancel)
    }

    fn show(&self, s: &faro_agent::enroll::Screen, problem: bool) {
        self.0.message(&s.title, &s.body, problem);
    }
}

/// How an administrator approves enrolling, per platform.
#[cfg(any(target_os = "macos", windows))]
struct EnrollAuthorizer;

/// Windows: an elevated administrator approves through UAC *before*
/// `Enroll`: the helper (`faro-service approve-enroll --request <hex>
/// --name <name> --url <url>`) shows the person the instance, and makes the
/// service record the approval bound to it, and the request id is sent as
/// the `authorization`. Blocks through the UAC prompt, so it runs on the
/// enrollment thread, never the UI thread.
#[cfg(windows)]
impl faro_agent::enroll::Authorizer for EnrollAuthorizer {
    fn create(
        &self,
        instance_name: &str,
        instance_url: &str,
    ) -> Result<(Box<dyn std::any::Any>, [u8; faro_ipc::AUTHORIZATION_LEN]), String> {
        use faro_platform_windows::layout;
        use platform_ui::approval::{
            request_admin_approval, ApprovalError, ApprovalRequest, ApprovalSubject,
        };
        let req = ApprovalRequest::generate().map_err(|e| e.to_string())?;
        let subject = ApprovalSubject {
            name: instance_name.to_owned(),
            url: instance_url.to_owned(),
        };
        match request_admin_approval(
            std::path::Path::new(layout::SERVICE_PROGRAM),
            &req,
            &subject,
        ) {
            Ok(()) => Ok((Box::new(()), *req.bytes())),
            Err(ApprovalError::Declined) => {
                Err("The administrator approval was cancelled.".to_owned())
            }
            Err(e) => Err(e.to_string()),
        }
    }
}

/// macOS: an empty authorization for the service to ask an administrator
/// with.
#[cfg(target_os = "macos")]
impl faro_agent::enroll::Authorizer for EnrollAuthorizer {
    fn create(
        &self,
        _instance_name: &str,
        _instance_url: &str,
    ) -> Result<(Box<dyn std::any::Any>, [u8; faro_ipc::AUTHORIZATION_LEN]), String> {
        use faro_platform_macos::authorization::Authorization;
        let auth = Authorization::new_empty().map_err(|e| e.to_string())?;
        let ext = auth.external_form().map_err(|e| e.to_string())?;
        Ok((Box::new(auth), ext))
    }
}

/// Who the agent accepts as the service: root, unless a `dev` build was
/// told to trust its own uid. Only the enrollment flow (macOS and Windows)
/// asks.
#[cfg(any(target_os = "macos", windows))]
#[allow(unused_variables)] // `args` is only read in `dev` builds
fn service_trust(args: &RunArgs) -> faro_agent::ServiceTrust {
    #[cfg(feature = "dev")]
    if args.trust_same_uid_service {
        return faro_agent::ServiceTrust::SameUid;
    }
    faro_agent::ServiceTrust::Root
}

/// Run the agent until it stops. `quit`, if given, stops it like SIGTERM;
/// `reach_outs`, if given, are the menu's confirmed reach outs.
#[cfg(any(unix, windows))]
fn run_agent(
    args: RunArgs,
    notices: impl faro_agent::NoticeSink + 'static,
    quit: Option<std::sync::Arc<tokio::sync::Notify>>,
    reach_outs: Option<tokio::sync::mpsc::Receiver<()>>,
) -> bool {
    use faro_agent::{Agent, AgentConfig, ExitReason};

    let mut config = AgentConfig::new(args.socket.clone());
    if let Some(s) = args.session.clone() {
        config.session = s;
    }
    if let Some(u) = args.user.clone() {
        config.user = u;
    }
    #[cfg(feature = "dev")]
    if args.trust_same_uid_service {
        tracing::warn!("development mode: trusting a service that runs as our own uid");
        config.service_trust = faro_agent::ServiceTrust::SameUid;
    }
    #[cfg(feature = "dev")]
    {
        if args.block_screen_whole_screen {
            tracing::warn!("development mode: the block screen covers the whole display");
            config.block_screen_placement = faro_platform::Placement::WholeScreen;
        }
        if args.no_fast_browser_poll {
            tracing::warn!("development mode: the address bar is read at the normal interval");
            config.browser_poll_interval = None;
        }
    }
    #[cfg(any(target_os = "macos", windows))]
    let placement = config.block_screen_placement;

    let (platform, accessibility) = match select_platform(&args) {
        Ok(p) => p,
        Err(msg) => {
            tracing::error!("{msg}");
            return false;
        }
    };
    let mut agent = Agent::new(config, platform).with_notice_sink(notices);
    // The screen-cast restore token (LINUX.md §6.5) and whether the service
    // believes the session's locks (§7.1): the platform and the loop that
    // talks to the service share one cell for each.
    #[cfg(target_os = "linux")]
    {
        agent = agent
            .with_screen_cast_tokens(screen_cast_tokens().clone())
            .with_lock_belief(lock_belief().clone());
    }
    if let Some(probe) = accessibility {
        agent = agent.with_accessibility_probe(probe);
    }
    if let Some(requests) = reach_outs {
        agent = agent.with_reach_out_requests(requests);
    }
    // The block screen is a window of the agent's own, so it needs the UI's
    // main-thread loop: `quit` is only given when that runs.
    #[cfg(target_os = "macos")]
    if quit.is_some() {
        agent = agent.with_block_screen(faro_platform_macos::MacBlockScreen::new(placement));
    }
    #[cfg(windows)]
    if quit.is_some() {
        match faro_platform_windows::WinBlockScreen::new(placement) {
            Ok(screen) => agent = agent.with_block_screen(screen),
            Err(e) => tracing::error!(error = %e, "the block screen is unavailable"),
        }
    }

    let runtime = match tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
    {
        Ok(rt) => rt,
        Err(e) => {
            tracing::error!(error = %e, "could not start the async runtime");
            return false;
        }
    };
    let result = runtime.block_on(async {
        let stop = match termination(quit) {
            Ok(stop) => stop,
            Err(e) => {
                tracing::error!(error = %e, "could not install signal handlers");
                return None;
            }
        };
        Some(agent.run(stop).await)
    });
    match result {
        Some(Ok(ExitReason::Shutdown(reason))) => {
            tracing::info!(?reason, "exiting at the service's request");
            true
        }
        Some(Ok(ExitReason::Stopped)) => {
            tracing::info!("exiting on signal");
            true
        }
        Some(Err(e)) => {
            tracing::error!(error = %e, "agent failed");
            false
        }
        None => false,
    }
}

/// Windows: completes on Ctrl+C / Ctrl+Break, the console closing or the
/// user logging off, or `quit` (the UI's `WM_ENDSESSION`, the real path
/// for a GUI-subsystem agent).
#[cfg(windows)]
fn termination(
    quit: Option<std::sync::Arc<tokio::sync::Notify>>,
) -> std::io::Result<impl std::future::Future<Output = ()>> {
    use tokio::signal::windows::{ctrl_break, ctrl_c, ctrl_close, ctrl_logoff, ctrl_shutdown};
    let mut c = ctrl_c()?;
    let mut brk = ctrl_break()?;
    let mut close = ctrl_close()?;
    let mut logoff = ctrl_logoff()?;
    let mut shutdown = ctrl_shutdown()?;
    Ok(async move {
        let quit = async {
            match quit {
                Some(q) => q.notified().await,
                None => std::future::pending().await,
            }
        };
        tokio::select! {
            _ = c.recv() => {}
            _ = brk.recv() => {}
            _ = close.recv() => {}
            _ = logoff.recv() => {}
            _ = shutdown.recv() => {}
            () = quit => {}
        }
    })
}

/// Completes on SIGTERM (launchd/systemd at logout), SIGINT, or `quit`.
#[cfg(unix)]
fn termination(
    quit: Option<std::sync::Arc<tokio::sync::Notify>>,
) -> std::io::Result<impl std::future::Future<Output = ()>> {
    use tokio::signal::unix::{signal, SignalKind};
    let mut term = signal(SignalKind::terminate())?;
    let mut int = signal(SignalKind::interrupt())?;
    Ok(async move {
        let quit = async {
            match quit {
                Some(q) => q.notified().await,
                None => std::future::pending().await,
            }
        };
        tokio::select! {
            _ = term.recv() => {}
            _ = int.recv() => {}
            () = quit => {}
        }
    })
}

#[cfg(any(unix, windows))]
type Platform = (
    faro_platform::AgentPlatform,
    Option<faro_agent::AccessibilityProbe>,
);

#[cfg(any(unix, windows))]
#[allow(unused_variables)] // `args` is only read in `dev` builds
fn select_platform(args: &RunArgs) -> Result<Platform, String> {
    #[cfg(feature = "dev")]
    if args.synthetic {
        tracing::warn!("development mode: capturing a synthetic screen, not the real one");
        return Ok((faro_platform::synthetic::Script::new().platform(), None));
    }
    native_platform()
}

#[cfg(target_os = "macos")]
fn native_platform() -> Result<Platform, String> {
    let probe: faro_agent::AccessibilityProbe =
        Box::new(|| Some(faro_platform_macos::accessibility_trusted()));
    Ok((
        faro_platform_macos::MacPlatform::agent_platform(),
        Some(probe),
    ))
}

#[cfg(windows)]
fn native_platform() -> Result<Platform, String> {
    Ok((faro_platform_windows::WinPlatform::agent_platform(), None))
}

/// Linux: the backends for the session kind the service gave the agent in
/// its environment (LINUX.md §5.2, §6). A desktop this build can't capture
/// gets an agent whose captures fail saying why, which the service reports
/// as `capture_failing` (LINUX.md §2): never an agent that looks fine and
/// sees nothing.
#[cfg(target_os = "linux")]
fn native_platform() -> Result<Platform, String> {
    let kind = faro_platform_linux::SessionKind::from_env();
    match &kind {
        Some(k) => tracing::info!(session_kind = %k, "graphical session"),
        None => tracing::warn!("no graphical session type in the environment"),
    }
    let addresses = faro_platform_linux::atspi::Addresses::default();
    let platform = faro_platform_linux::LinuxPlatform::agent_platform(
        kind.as_ref(),
        screen_cast_tokens(),
        lock_belief(),
        &addresses,
    );
    // The same reader that the platform was given: it is what switches the
    // session's accessibility on, and sees when it is switched off.
    let probe: faro_agent::AccessibilityProbe = Box::new(move || addresses.switched_on());
    Ok((platform, Some(probe)))
}

/// Linux: whether the service believes that the session is locked, as it
/// last said.
#[cfg(target_os = "linux")]
fn lock_belief() -> &'static faro_platform::LockBelief {
    static BELIEF: std::sync::OnceLock<faro_platform::LockBelief> = std::sync::OnceLock::new();
    BELIEF.get_or_init(faro_platform::LockBelief::default)
}

/// Linux: where the screen-cast restore token is kept while the agent
/// runs. The service sends what it holds for the account when the agent
/// connects; the portal backend reads it from here, and leaves each new
/// token here for the agent's loop to send back.
#[cfg(target_os = "linux")]
fn screen_cast_tokens() -> &'static faro_platform::RestoreTokens {
    static TOKENS: std::sync::OnceLock<faro_platform::RestoreTokens> = std::sync::OnceLock::new();
    TOKENS.get_or_init(faro_platform::RestoreTokens::new)
}

#[cfg(all(unix, not(any(target_os = "macos", target_os = "linux"))))]
fn native_platform() -> Result<Platform, String> {
    // Refusing is better than running an agent that captures nothing.
    Err("no platform layer for this operating system yet \
         (development builds can use `--synthetic` with `--features dev`)"
        .to_owned())
}
