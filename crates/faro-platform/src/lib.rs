//! # faro-platform
//!
//! The seam between Faro's portable core and each operating system
//! (ARCHITECTURE.md §3.2). Every OS crate (`faro-platform-macos`, `-windows`,
//! `-linux`) implements these traits; `synthetic` provides deterministic
//! implementations for tests and for the headless E2E client.
//!
//! The traits are split by *process*: capture, foreground, session state and
//! tamper polling run in the per-user **agent**; [`ServiceHost`] runs in the
//! privileged **service**.

#[cfg(any(target_os = "macos", target_os = "ios"))]
pub mod apple_boot_clock;
pub mod block_screen;
pub mod browser_hold;
pub mod browser_url;
pub mod corelog;
pub mod display_health;
pub mod dns;
pub mod frame;
pub mod hidden_windows;
pub mod lock_belief;
pub mod logfile;
pub mod redact;
pub mod report;
pub mod screen_cast;
pub mod session;
pub mod synthetic;
pub mod ui;
pub mod vm;
pub mod vpn;
pub mod zipw;

pub use block_screen::{
    Art, BlockScreen, BrowserWindow, Chosen, NoBlockScreen, Placement, ScreenRect, Words,
};
pub use display_health::{DisplayHealth, Round, DISPLAY_FAIL_AFTER};
pub use faro_proto::body::{AppInfo, BrowserContext, TamperSignal};
pub use frame::{fit_within, Frame, FrameError, PixelFormat, MAX_FRAME_SIDE};
pub use lock_belief::LockBelief;
pub use screen_cast::RestoreTokens;

/// OS permission state for screen capture (TCC on macOS, portal on Wayland).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum PermissionState {
    Granted,
    Denied,
    NotDetermined,
    /// The platform has no such permission (e.g. X11, Windows desktop duplication).
    NotRequired,
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum PlatformError {
    #[error("permission denied: {0}")]
    PermissionDenied(String),
    #[error("not available on this platform/session: {0}")]
    Unavailable(String),
    #[error("os error: {0}")]
    Os(String),
}

pub type Result<T> = std::result::Result<T, PlatformError>;

/// Grabs the current contents of every display.
pub trait ScreenCapture: Send {
    /// Capture all displays. Implementations should downscale to
    /// [`MAX_FRAME_SIDE`] as early as possible (ideally in the OS API).
    fn capture_all_displays(&mut self) -> Result<Vec<Frame>>;
    fn permission_state(&self) -> PermissionState;
}

/// The frontmost application and window.
pub trait ForegroundInfo: Send {
    fn active_app(&self) -> Option<AppInfo>;
    fn window_title(&self) -> Option<String>;
    /// The active tab, when the frontmost app is a browser the platform can
    /// read without an extension (the OS fallback in ARCHITECTURE.md §3.3).
    /// `None` when it is not a browser, the browser is not supported, or the
    /// tab can't be read. Implementations reduce the URL before returning
    /// it ([`browser_url::reduce_url`]). Sensitive: never log it.
    fn browser(&self) -> Option<BrowserContext> {
        None
    }
    /// The window of the browser in front, for the block screen
    /// (docs/BLOCKING.md §9): its process and where it is. `None` when no
    /// browser the platform can read is in front, or the window can't be
    /// found. Read together with [`Self::browser`].
    fn browser_window(&self) -> Option<BrowserWindow> {
        None
    }
}

/// A change in the interactive session, used to pause capture and to explain
/// gaps in the timeline (§3.4).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum SessionChange {
    Locked,
    Unlocked,
    DisplaySleep,
    DisplayWake,
    SystemSleep,
    SystemWake,
}

/// Idle / lock / sleep state of the interactive session.
pub trait SessionState: Send {
    fn idle_secs(&self) -> u64;
    fn is_locked(&self) -> bool;
    fn display_asleep(&self) -> bool {
        false
    }
    /// Drain session changes observed since the last call. Poll-based so
    /// implementations can bridge OS callbacks through a channel.
    fn poll_changes(&mut self) -> Vec<SessionChange> {
        Vec::new()
    }
}

/// Polls OS-specific tamper and context signals (§3.7).
pub trait TamperSignals: Send {
    fn poll(&mut self) -> Vec<TamperSignal>;
    /// Signals whose condition, raised earlier by [`Self::poll`], has ended
    /// since the last call (Android's web filter on again, a monitor that
    /// can be seen again). Only fields that name the condition matter (a
    /// `permission`, `one_display`); the rest are ignored. Called right
    /// after [`Self::poll`], and taken as later than what that gave.
    ///
    /// An agent also gives, once, a condition it finds not to hold when it
    /// starts, since the agent before it may have reported it. The service
    /// passes on only what was reported.
    fn poll_restored(&mut self) -> Vec<TamperSignal> {
        Vec::new()
    }
}

/// Opaque OS session identifier (Windows session id, macOS/Linux uid+seat).
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct SessionId(pub String);

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SessionInfo {
    pub id: SessionId,
    pub user: String,
    pub graphical: bool,
    pub active: bool,
}

/// Process id of a spawned agent.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct AgentPid(pub u32);

/// Service-side OS integration.
pub trait ServiceHost: Send {
    /// Register the service/daemon and per-user agent with the OS.
    fn install(&self) -> Result<()>;
    fn list_sessions(&self) -> Result<Vec<SessionInfo>>;
    /// Launch (or ask the OS to launch) the agent inside a user session.
    fn spawn_agent_in_session(&self, session: &SessionId) -> Result<AgentPid>;
}

/// One reading of the boot clock: the clock the unblock delay runs on
/// within one boot (BLOCKING.md §7 "Clock"; `faro_core::loosening::DelayClock`).
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct BootClockReading {
    /// Which boot `boot_ms` counts from. Two readings with the same id are
    /// from one boot. `None` when it can't be read, which the delay clock
    /// counts as a restart.
    pub boot_id: Option<String>,
    /// Milliseconds since boot, sleep included. The member can't set it.
    pub boot_ms: u64,
}

/// The system's boot clock, read in the service.
///
/// | OS | `boot_ms` | `boot_id` |
/// |---|---|---|
/// | macOS | `mach_continuous_time` (`faro_platform_macos::MacBootClock`, which is [`apple_boot_clock`]'s) | `kern.bootsessionuuid` |
/// | iOS | `mach_continuous_time` (`apple_boot_clock::AppleBootClock`, in `faro-mobile`) | `kern.bootsessionuuid`, if the sandbox lets it be read (not confirmed on a device) |
/// | Windows | `QueryInterruptTime` (`faro_platform_windows::WinBootClock`) | random per process: every service start counts as a possible restart |
/// | Android | `SystemClock.elapsedRealtime()`, read in Kotlin (#322) | `Settings.Global.BOOT_COUNT` |
///
/// Implementations must count sleep, must never let the member set the
/// clock, and must start the clock from zero at boot: then a boot id that
/// wrongly repeats can only make the delay clock credit less. Rust's
/// `Instant` is no good on macOS, where it stops during sleep.
pub trait BootClock: Send + Sync {
    /// Reads the boot id and the clock, in that order.
    fn read(&self) -> BootClockReading;
}

/// Everything the agent needs, bundled. OS crates provide a constructor.
pub struct AgentPlatform {
    pub capture: Box<dyn ScreenCapture>,
    pub foreground: Box<dyn ForegroundInfo>,
    pub session: Box<dyn SessionState>,
    pub tamper: Box<dyn TamperSignals>,
}
