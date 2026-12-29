//! Client self-update (ARCHITECTURE.md §3.8, PROTOCOL.md §8.2).
//!
//! The service asks *its instance* for updates and trusts only the
//! project. It holds the project's root of trust (shipped in the package,
//! `/Library/Faro/update-root.json` on macOS, `C:\Program
//! Files\Faro\update-root.json` on Windows) and a persisted
//! [`TrustedState`] (`update-trust.json` in the state directory), and on
//! each [`ClientUpdater::check`]:
//!
//! 1. asks `GET /v1/updates` whether the instance has a release and which
//!    channel its admin chose;
//! 2. walks root rotations, then verifies the timestamp and the targets it
//!    commits to (retrying once if the mirror switched release between the
//!    two requests);
//! 3. selects a client package for this platform, arch and OS version in
//!    that channel, **never older than or equal to the running version**:
//!    the instance can hold a computer back, never move it back;
//! 4. downloads it with streaming verification against the signed length
//!    and BLAKE3;
//! 5. has the platform [`Installer`] check the package itself, and only
//!    then installs it. On macOS that is Faro's Developer ID signature and
//!    notarization ([`signature`]), then the version inside the package,
//!    which must be the target's and above the running one
//!    ([`package_version`]). On Windows it is the MSI's Authenticode
//!    signer, its UpgradeCode and the full version it carries (`msi`).
//!
//! The trust state is saved after every verification step, `Ok` or `Err`
//! (a rejected document can still raise the observed-time mark that stops
//! a rolled-back clock from reviving expired metadata).
//!
//! **Failed installs.** Before starting an install the updater records it
//! as pending (`update-attempts.json`). The next service start compares its
//! own version with the pending one. If the install didn't take, that
//! package counts one failure, and after [`MAX_INSTALL_ATTEMPTS`] it is
//! skipped until the project publishes another. A failing package is
//! never retried in a loop.
//!
//! **Rejected packages.** A package that fails the package check with
//! positive evidence that it isn't what the metadata says (not Faro's, or
//! another version than the target's) is recorded in `rejected` in
//! `update-attempts.json` and never retried. The check that rejects it
//! returns [`Outcome::Rejected`], and later checks that select it again
//! return [`Outcome::PreviouslyRejected`] with the same reason, so the
//! service can raise a tamper-class integrity failure (once per start: a
//! report lost before activation is made again). Nothing is installed and no install is recorded as
//! pending. A check that can't conclude installs nothing and is tried
//! again at the next check.
//!
//! **Held back.** An instance that has no release to offer (`available:
//! false`, or no mirror) isn't a failed check: an instance may have no
//! mirror yet. But an instance can hold a computer back that way for
//! ever, so once it has offered nothing for [`STALE_AFTER_MS`] after the
//! last verified metadata expired (or since the first such check, if
//! none was ever verified), the check says [`Outcome::Stale`], which the
//! status reports as a failing check.
//!
//! **Who installs.** Only a packaged service run as root (macOS, and
//! Linux from `/usr/lib/faro` when a package database owns it) or as
//! LocalSystem (Windows, from `C:\Program Files\Faro`) has an installer
//! ([`install::platform_installer`]). Anywhere else (a development build)
//! the updater still checks and logs what is available, but installs
//! nothing. On Linux the package database is asked at each check until it
//! has answered: one that is busy makes that check fail, after the metadata
//! was verified, and the next one asks again ([`Package`]).

pub mod artifacts;
pub use faro_client::fetch;
pub mod install;
#[cfg(any(target_os = "linux", test))]
pub mod linux_pkg;
#[cfg(windows)]
pub mod msi;
pub mod package_version;
pub mod signature;

use crate::state::{StateDir, StateError};
use faro_core::clock::Clock;
use faro_proto::Hash32;
use faro_update::{
    Channel, Selection, TargetInfo, TargetKind, TrustedState, UpdateError, Updater, Version,
};
use fetch::{FetchError, UpdateFetcher};
use install::{InstallError, Installer};
use serde::{Deserialize, Serialize};
use signature::PackageCheckError;
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::{Arc, OnceLock};

/// The persisted [`TrustedState`].
pub const TRUST_FILE: &str = "update-trust.json";
/// Pending install and failure counts ([`Attempts`]).
pub const ATTEMPTS_FILE: &str = "update-attempts.json";
/// Downloaded packages, in the state directory.
pub const DOWNLOAD_DIR: &str = "updates";
/// The install's output, in the state directory: the `org.faro-project.update`
/// job's (`installer`) on macOS, `msiexec`'s verbose log on Windows.
pub const INSTALL_LOG: &str = "update-install.log";
/// Largest package accepted.
pub const MAX_PACKAGE_BYTES: u64 = 1 << 30;
/// Failed installs of one package before it is skipped.
pub const MAX_INSTALL_ATTEMPTS: u32 = 3;
/// A pending install younger than this may still be running.
pub const PENDING_GRACE_MS: i64 = 30 * 60 * 1000;
/// An instance with no release to offer for this long after the last
/// verified metadata expired is holding the computer back
/// ([`Outcome::Stale`]).
pub const STALE_AFTER_MS: i64 = 7 * 24 * 3600 * 1000;

#[derive(Debug, thiserror::Error)]
pub enum CheckError {
    #[error("the update root of trust is not a valid signed root: {0}")]
    BadRoot(#[source] UpdateError),
    #[error(transparent)]
    Fetch(#[from] FetchError),
    #[error("update metadata rejected: {0}")]
    Verify(#[from] UpdateError),
    #[error("the instance's mirror has no {0}")]
    Missing(&'static str),
    #[error(transparent)]
    State(#[from] StateError),
    #[error(transparent)]
    Install(#[from] InstallError),
    /// The package database didn't say how Faro was installed.
    #[error("cannot tell which package this service is from: {0}")]
    NoPackage(#[source] std::io::Error),
    /// The package's own check (its signature or the version inside it)
    /// couldn't conclude (never a rejection: that is
    /// [`Outcome::Rejected`]).
    #[error(transparent)]
    Package(PackageCheckError),
    #[error("cannot manage downloads in {path}: {source}")]
    Io {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },
}

/// What this computer is, for target selection.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClientSpec {
    /// `macos`, `windows` or `linux`. The client's own package may be listed
    /// under another one ([`Package::platform`]).
    pub platform: String,
    /// `aarch64`, `x86_64`, ...
    pub arch: String,
    /// The running OS version; `None` skips `min_os` checks.
    pub os_version: Option<Version>,
    /// The running client version.
    pub installed: Version,
}

impl ClientSpec {
    /// This computer and this build.
    pub fn this_machine() -> Self {
        ClientSpec {
            platform: std::env::consts::OS.to_owned(),
            arch: std::env::consts::ARCH.to_owned(),
            os_version: os_version(),
            installed: Version::parse(env!("CARGO_PKG_VERSION"))
                .unwrap_or_else(|_| Version::new(0, 0, 0)),
        }
    }
}

/// How Faro was installed on this computer. On Linux a package database
/// says it, which another program can keep busy, so the updater asks when it
/// needs to know ([`ClientUpdater::asking`]) and not once at start.
#[derive(Debug, Clone)]
pub struct Package {
    /// What the release lists this computer's packages under: the OS,
    /// except on Linux, where it is the package format (`linux-deb`,
    /// `linux-rpm`, `linux-pacman`; LINUX.md §12.1). A Linux service no
    /// package database owns says `linux`, which no client target uses, so
    /// it is offered none.
    pub platform: String,
    /// `None`: this service doesn't install updates.
    pub installer: Option<Arc<dyn Installer>>,
}

impl Package {
    /// This service's. An error when that can't be told now. It may take
    /// some seconds.
    pub fn this_service(state_dir: &Path) -> std::io::Result<Self> {
        #[cfg(target_os = "linux")]
        let platform = installed_format()?.map(|f| f.platform().to_owned());
        #[cfg(target_os = "linux")]
        let platform = platform.unwrap_or_else(|| std::env::consts::OS.to_owned());
        #[cfg(not(target_os = "linux"))]
        let platform = std::env::consts::OS.to_owned();
        Ok(Package {
            platform,
            installer: install::platform_installer(state_dir)?,
        })
    }
}

/// How the updater learns its [`Package`]. Called on a blocking thread.
pub type AskPackage = Arc<dyn Fn() -> std::io::Result<Package> + Send + Sync>;

/// Which package format this Linux service was installed from. Asked until
/// there is an answer, which is kept.
#[cfg(target_os = "linux")]
pub(crate) fn installed_format(
) -> std::io::Result<Option<faro_platform_linux::pkgfile::PackageFormat>> {
    static FORMAT: OnceLock<Option<faro_platform_linux::pkgfile::PackageFormat>> = OnceLock::new();
    if let Some(known) = FORMAT.get() {
        return Ok(*known);
    }
    let format = faro_platform_linux::install_cmd::installed_format(
        faro_platform_linux::layout::SERVICE_PROGRAM,
    )?;
    Ok(*FORMAT.get_or_init(|| format))
}

/// The macOS product version (`kern.osproductversion`, e.g. `14.6.1`).
#[cfg(target_os = "macos")]
fn os_version() -> Option<Version> {
    let name = c"kern.osproductversion";
    let mut buf = [0u8; 64];
    let mut len = buf.len();
    // SAFETY: `name` is NUL-terminated; `buf`/`len` describe a writable
    // buffer of `len` bytes; no new value is set.
    let rc = unsafe {
        libc::sysctlbyname(
            name.as_ptr(),
            buf.as_mut_ptr().cast(),
            &mut len,
            std::ptr::null_mut(),
            0,
        )
    };
    if rc != 0 {
        return None;
    }
    let s = std::str::from_utf8(&buf[..len.min(buf.len())]).ok()?;
    faro_update::metadata::parse_os_version(s.trim_end_matches('\0').trim())
}

/// The Windows version, `10.0.<build>`, from the registry values the
/// MSI's launch condition reads too (`CurrentBuildNumber`,
/// installers/windows/Faro.wxs), so a target's `min_os` (`10.0.19045`) and
/// the installer agree: an older Windows isn't offered a package that
/// would refuse to install.
#[cfg(windows)]
fn os_version() -> Option<Version> {
    use crate::diagnose::windows::{reg_dword, reg_string};
    const KEY: &str = r"SOFTWARE\Microsoft\Windows NT\CurrentVersion";
    windows_version(
        reg_dword(KEY, "CurrentMajorVersionNumber")?,
        reg_dword(KEY, "CurrentMinorVersionNumber")?,
        &reg_string(KEY, "CurrentBuildNumber")?,
    )
}

#[cfg(not(any(target_os = "macos", windows)))]
fn os_version() -> Option<Version> {
    None
}

/// `major.minor.build`; `None` if the build isn't a number.
#[cfg_attr(not(any(windows, test)), allow(dead_code))]
fn windows_version(major: u32, minor: u32, build: &str) -> Option<Version> {
    let build: u64 = build.trim().parse().ok()?;
    Some(Version::new(major.into(), minor.into(), build))
}

/// An install that was started and not yet confirmed.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Pending {
    pub name: String,
    pub version: String,
    pub blake3: Hash32,
    /// The version that was running when it started.
    pub from_version: String,
    pub started_ms: i64,
}

/// `update-attempts.json`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Attempts {
    pub pending: Option<Pending>,
    /// Failed installs by package BLAKE3 (`b3:…`).
    pub failures: BTreeMap<String, u32>,
    /// Packages the package check rejected, by BLAKE3, with the
    /// reason. Never retried.
    pub rejected: BTreeMap<String, String>,
    /// When a check first found no release to offer, if no metadata was
    /// ever verified since. Cleared when metadata verifies.
    pub unavailable_since_ms: Option<i64>,
}

/// The result of a check.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Outcome {
    /// The instance has no verified release to offer (its mirror is off or
    /// hasn't refreshed yet).
    Unavailable,
    /// The same, for more than [`STALE_AFTER_MS`] past `since_ms`: when
    /// the last verified metadata expired, or the first check that found
    /// nothing if none ever verified. The instance is holding this
    /// computer back.
    Stale { since_ms: i64 },
    /// Nothing newer for this computer in the instance's channel.
    UpToDate,
    /// A newer release exists, but this service can't install it (not a
    /// packaged install, or a platform that doesn't self-update).
    NotInstallable { version: Version },
    /// That package already failed [`MAX_INSTALL_ATTEMPTS`] times.
    GaveUp { version: Version },
    /// An install started less than [`PENDING_GRACE_MS`] ago.
    InstallPending { version: String },
    /// The install of `version` has started.
    Installing { version: Version },
    /// The package for `version` failed its package check just now (its
    /// signature, or the version inside it): not installed, and never
    /// retried. Report it as tamper.
    Rejected { version: Version, reason: String },
    /// That package was rejected by an earlier check, for `reason`.
    PreviouslyRejected { version: Version, reason: String },
}

/// What happened to the previous install, judged at service start.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Settled {
    /// Now running `version`.
    Installed { version: String },
    /// Still on the old version; that package has failed `failures` times.
    Failed { version: String, failures: u32 },
}

/// Checks the instance's mirror and installs client updates. See the
/// module docs.
pub struct ClientUpdater {
    dir: StateDir,
    root: Vec<u8>,
    fetch: UpdateFetcher,
    clock: Arc<dyn Clock>,
    spec: ClientSpec,
    package: OnceLock<Package>,
    ask: AskPackage,
    /// The channel the instance named at the last check (for the status).
    last_channel: std::sync::Mutex<Option<String>>,
}

impl std::fmt::Debug for ClientUpdater {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ClientUpdater")
            .field("dir", &self.dir)
            .field("fetch", &self.fetch)
            .field("spec", &self.spec)
            .field("package", &self.package)
            .finish_non_exhaustive()
    }
}

impl ClientUpdater {
    /// `root` is the project's root envelope. Fails if it isn't a validly
    /// self-signed root.
    pub fn new(
        dir: StateDir,
        root: Vec<u8>,
        fetch: UpdateFetcher,
        clock: Arc<dyn Clock>,
        spec: ClientSpec,
        installer: Option<Arc<dyn Installer>>,
    ) -> Result<Self, CheckError> {
        Updater::bootstrap(&root).map_err(CheckError::BadRoot)?;
        let package = Package {
            platform: spec.platform.clone(),
            installer,
        };
        Ok(ClientUpdater {
            dir,
            root,
            fetch,
            clock,
            spec,
            package: OnceLock::new(),
            ask: Arc::new(move || Ok(package.clone())),
            last_channel: std::sync::Mutex::new(None),
        })
    }

    /// Learn from `ask`, at a check, how Faro was installed, in place of
    /// what [`ClientUpdater::new`] was told. It is asked at every check until
    /// it answers.
    pub fn asking(mut self, ask: AskPackage) -> Self {
        self.ask = ask;
        self
    }

    async fn package(&self) -> Result<&Package, CheckError> {
        if let Some(known) = self.package.get() {
            return Ok(known);
        }
        let ask = self.ask.clone();
        let answer = tokio::task::spawn_blocking(move || ask())
            .await
            .unwrap_or_else(|e| Err(std::io::Error::other(e)))
            .map_err(CheckError::NoPackage)?;
        Ok(self.package.get_or_init(|| answer))
    }

    pub fn spec(&self) -> &ClientSpec {
        &self.spec
    }

    /// The clock checks are timed with.
    pub fn clock(&self) -> &Arc<dyn Clock> {
        &self.clock
    }

    /// The channel the instance named at the last check that reached its
    /// update information.
    pub fn last_channel(&self) -> Option<String> {
        self.last_channel.lock().ok()?.clone()
    }

    /// The recorded attempts.
    pub fn attempts(&self) -> Result<Attempts, CheckError> {
        Ok(self.dir.read_json(ATTEMPTS_FILE)?.unwrap_or_default())
    }

    fn save_attempts(&self, a: &Attempts) -> Result<(), CheckError> {
        Ok(self.dir.write_json(ATTEMPTS_FILE, a)?)
    }

    /// The trust state: stored, or the shipped root when there is none or
    /// the shipped root is newer (an upgrade brought a rotated root) or
    /// differs at the same version.
    fn load_trust(&self) -> Result<Updater, CheckError> {
        let stored: Option<TrustedState> = match self.dir.read_json(TRUST_FILE) {
            Ok(s) => s,
            Err(StateError::Corrupt { .. }) => {
                tracing::warn!("ignoring unreadable update trust state");
                None
            }
            Err(e) => return Err(e.into()),
        };
        fetch::trusted_updater(&self.root, stored).map_err(CheckError::BadRoot)
    }

    fn save_trust(&self, u: &Updater) -> Result<(), CheckError> {
        Ok(self.dir.write_json(TRUST_FILE, u.state())?)
    }

    /// At service start: judge the install recorded as pending, if any.
    /// Too recent to judge (it may still be running): left pending.
    pub fn settle_pending(&self) -> Result<Option<Settled>, CheckError> {
        let mut a = self.attempts()?;
        let Some(p) = a.pending.clone() else {
            return Ok(None);
        };
        let target = Version::parse(&p.version).ok();
        let now = self.clock.wall_ms();
        let settled = if target.as_ref().is_some_and(|t| self.spec.installed >= *t) {
            a.failures.remove(&p.blake3.to_prefixed_hex());
            tracing::info!(version = %p.version, from = %p.from_version, "update installed");
            Settled::Installed { version: p.version }
        } else if now.saturating_sub(p.started_ms) < PENDING_GRACE_MS && now >= p.started_ms {
            return Ok(None);
        } else {
            let n = a.failures.entry(p.blake3.to_prefixed_hex()).or_insert(0);
            *n += 1;
            tracing::warn!(
                version = %p.version,
                failures = *n,
                "the update did not install; still running {}",
                self.spec.installed
            );
            Settled::Failed {
                version: p.version,
                failures: *n,
            }
        };
        a.pending = None;
        self.save_attempts(&a)?;
        Ok(Some(settled))
    }

    /// One check; see the module docs.
    pub async fn check(&self) -> Result<Outcome, CheckError> {
        let package = self.package().await;
        if let Ok(Package {
            installer: Some(i), ..
        }) = package
        {
            i.cleanup();
        }
        self.settle_pending()?;
        if let Some(p) = self.attempts()?.pending {
            return Ok(Outcome::InstallPending { version: p.version });
        }

        let Some(info) = self.fetch.info().await?.filter(|i| i.available) else {
            return self.unavailable();
        };
        let channel = info.channel.parse::<Channel>().unwrap_or_else(|e| {
            tracing::warn!(error = %e, "the instance names an invalid channel; using stable");
            Channel::stable()
        });
        if let Ok(mut c) = self.last_channel.lock() {
            *c = Some(channel.to_string());
        }

        let mut u = self.load_trust()?;
        let verified = {
            let r = self.verify(&mut u).await;
            self.save_trust(&u)?;
            r?
        };
        let mut a = self.attempts()?;
        if a.unavailable_since_ms.take().is_some() {
            self.save_attempts(&a)?;
        }

        let Package {
            platform,
            installer,
        } = package?;
        let Some(target) = verified.select_with(&Selection {
            channel: &channel,
            kind: TargetKind::Client,
            platform,
            arch: &self.spec.arch,
            current_version: Some(&self.spec.installed),
            os_version: self.spec.os_version.as_ref(),
            allow_downgrade: false,
        }) else {
            return Ok(Outcome::UpToDate);
        };
        let version = target.custom.version.clone();
        let failures = self
            .attempts()?
            .failures
            .get(&target.blake3.to_prefixed_hex())
            .copied()
            .unwrap_or(0);
        if failures >= MAX_INSTALL_ATTEMPTS {
            return Ok(Outcome::GaveUp { version });
        }
        let Some(installer) = installer else {
            tracing::info!(%version, "an update is available; this service doesn't install updates");
            return Ok(Outcome::NotInstallable { version });
        };
        let key = target.blake3.to_prefixed_hex();
        if let Some(reason) = self.attempts()?.rejected.get(&key).cloned() {
            return Ok(Outcome::PreviouslyRejected { version, reason });
        }

        let package = self.download(&target).await?;
        let checked = {
            let (i, p, t) = (installer.clone(), package.clone(), target.clone());
            let installed = self.spec.installed.clone();
            tokio::task::spawn_blocking(move || i.check_package(&p, &t, &installed))
                .await
                .unwrap_or_else(|e| {
                    Err(PackageCheckError::Unconfirmed(format!(
                        "the check did not finish: {e}"
                    )))
                })
        };
        match checked {
            Ok(()) => {}
            Err(PackageCheckError::Rejected(reason)) => {
                tracing::error!(
                    %version,
                    %reason,
                    package = %package.display(),
                    "refusing the update package; kept for inspection"
                );
                let mut a = self.attempts()?;
                a.rejected.insert(key, reason.clone());
                self.save_attempts(&a)?;
                return Ok(Outcome::Rejected { version, reason });
            }
            Err(e) => return Err(CheckError::Package(e)),
        }
        let mut a = self.attempts()?;
        a.pending = Some(Pending {
            name: target.name.clone(),
            version: version.to_string(),
            blake3: target.blake3,
            from_version: self.spec.installed.to_string(),
            started_ms: self.clock.wall_ms(),
        });
        self.save_attempts(&a)?;
        tracing::info!(%version, from = %self.spec.installed, "installing update");
        if let Err(e) = installer.install(&package, &target) {
            a.pending = None;
            *a.failures.entry(key).or_insert(0) += 1;
            self.save_attempts(&a)?;
            return Err(e.into());
        }
        Ok(Outcome::Installing { version })
    }

    /// No release offered: [`Outcome::Unavailable`], or [`Outcome::Stale`]
    /// once that has lasted [`STALE_AFTER_MS`] past the last verified
    /// metadata's expiry (or past the first such check, if none ever
    /// verified).
    fn unavailable(&self) -> Result<Outcome, CheckError> {
        let now = self.clock.wall_ms();
        let since = match self.load_trust()?.state().timestamp() {
            Some(t) => t.expires_ms,
            None => {
                let mut a = self.attempts()?;
                match a.unavailable_since_ms {
                    Some(t) => t,
                    None => {
                        a.unavailable_since_ms = Some(now);
                        self.save_attempts(&a)?;
                        now
                    }
                }
            }
        };
        if now.saturating_sub(since) >= STALE_AFTER_MS {
            tracing::warn!(
                since_ms = since,
                "the instance has offered no update for a long time"
            );
            Ok(Outcome::Stale { since_ms: since })
        } else {
            Ok(Outcome::Unavailable)
        }
    }

    /// Roots, timestamp, targets ([`fetch::verify_metadata`]), saving the
    /// trust state after every step.
    async fn verify(&self, u: &mut Updater) -> Result<faro_update::VerifiedTargets, CheckError> {
        fetch::verify_metadata(
            &self.fetch,
            u,
            || self.clock.wall_ms(),
            |u| self.save_trust(u),
        )
        .await
        .map_err(|e| match e {
            fetch::MetadataError::Fetch(e) => CheckError::Fetch(e),
            fetch::MetadataError::Verify(e) => CheckError::Verify(e),
            fetch::MetadataError::Missing(what) => CheckError::Missing(what),
            fetch::MetadataError::Save(e) => e,
        })
    }

    /// The verified package on disk, downloading it unless an earlier
    /// download still verifies. Other downloads are removed.
    async fn download(&self, target: &TargetInfo) -> Result<PathBuf, CheckError> {
        let dir = self.dir.path().join(DOWNLOAD_DIR);
        let io = |path: &Path| {
            let path = path.to_owned();
            move |source| CheckError::Io { path, source }
        };
        create_private_dir(&dir).map_err(io(&dir))?;
        let file = dir.join(package_file_name(target));
        for entry in std::fs::read_dir(&dir).map_err(io(&dir))?.flatten() {
            if entry.path() != file {
                let _ = std::fs::remove_file(entry.path());
            }
        }
        if file.exists() {
            let (f, t) = (file.clone(), target.clone());
            let ok = tokio::task::spawn_blocking(move || {
                std::fs::File::open(&f).ok().is_some_and(|r| {
                    faro_update::verify_target_stream(
                        std::io::BufReader::new(r),
                        &t,
                        MAX_PACKAGE_BYTES,
                    )
                    .is_ok()
                })
            })
            .await
            .unwrap_or(false);
            if ok {
                return Ok(file);
            }
            let _ = std::fs::remove_file(&file);
        }
        let partial = file.with_extension("partial");
        let _ = std::fs::remove_file(&partial);
        tracing::info!(version = %target.custom.version, bytes = target.length, "downloading update");
        match self
            .fetch
            .artifact(target, MAX_PACKAGE_BYTES, &partial)
            .await
        {
            Ok(true) => {
                std::fs::rename(&partial, &file).map_err(io(&file))?;
                Ok(file)
            }
            Ok(false) => {
                let _ = std::fs::remove_file(&partial);
                Err(CheckError::Missing("package"))
            }
            Err(e) => {
                let _ = std::fs::remove_file(&partial);
                Err(e.into())
            }
        }
    }
}

/// `<blake3 hex>.<ext>`, keeping a safe extension from the target name
/// (`installer` cares about `.pkg`).
fn package_file_name(t: &TargetInfo) -> String {
    let hex = hex::encode(t.blake3.as_bytes());
    let ext = Path::new(&t.name)
        .extension()
        .and_then(|e| e.to_str())
        .filter(|e| (1..=8).contains(&e.len()) && e.bytes().all(|b| b.is_ascii_alphanumeric()));
    match ext {
        Some(e) => format!("{hex}.{e}"),
        None => hex,
    }
}

fn create_private_dir(dir: &Path) -> std::io::Result<()> {
    let mut b = std::fs::DirBuilder::new();
    b.recursive(true);
    #[cfg(unix)]
    std::os::unix::fs::DirBuilderExt::mode(&mut b, 0o700);
    b.create(dir)
}

#[cfg(test)]
mod tests {
    use super::*;
    use faro_update::metadata::parse_os_version;

    /// The registry's parts give a version that compares with a
    /// target's `min_os` as the MSI's launch condition does.
    #[test]
    fn windows_versions_compare_with_min_os() {
        let min = parse_os_version("10.0.19045").unwrap();
        assert!(windows_version(10, 0, "19044").unwrap() < min);
        assert!(windows_version(10, 0, "19045").unwrap() >= min);
        assert!(windows_version(10, 0, " 26100 ").unwrap() >= min);
        assert_eq!(
            windows_version(10, 0, "22631"),
            Some(Version::new(10, 0, 22631))
        );
        assert_eq!(windows_version(10, 0, ""), None);
        assert_eq!(windows_version(10, 0, "22H2"), None);
    }
}
