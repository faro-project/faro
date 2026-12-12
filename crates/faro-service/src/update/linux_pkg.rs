//! The Linux update package: checked, then installed with the
//! distribution's own tool (LINUX.md §12.1, §12.2; P3, P4).
//!
//! The Linux counterpart of [`super::signature`] and [`super::msi`]. The
//! update target is the package in an envelope signed with the project's
//! **Linux package key** (`faro_platform_linux::pkgfile`). Before the
//! install the service checks, in this order:
//!
//! 1. **The format this computer was installed from.** The release lists
//!    the platforms `linux-deb`, `linux-rpm` and `linux-pacman`
//!    ([`super::ClientSpec::this_machine`]); the envelope must say the same
//!    format.
//! 2. **Signed with the package key.** The public key is compiled in from
//!    `FARO_LINUX_PACKAGE_KEY` (64 hex digits, [`BUILD_KEY`]). It never
//!    comes from the update, its metadata, the mirror or the config file.
//! 3. **Faro's package, this architecture, the target's version.** Read
//!    from inside the package without running anything from it, and the
//!    target must be above the installed version
//!    ([`super::package_version::judge_version`]).
//!
//! **Outcomes**, as on the other computers: `Rejected` is positive
//! evidence (no envelope, another format, a bad signature, another
//! package, another version) and is reported as a tamper-class integrity
//! failure; `Unconfirmed` installs nothing and is tried again at the next
//! check. A package database in use (an `apt` run, `unattended-upgrades`)
//! is `Unconfirmed`, so it waits and doesn't count as a failed install.
//!
//! **Development builds.** A build with the `dev` feature and no key skips
//! step 2 (steps 1 and 3 still apply); a build with neither refuses every
//! package ([`BUILD_POLICY`]).
//!
//! **The install** ([`LinuxInstaller`], Linux only): the package is taken
//! out of the envelope again, its signature checked again (the file was
//! read once for the check; this is the copy the tool installs), and
//! written next to it as `faro-<version>.<ext>`. Then `systemd-run` starts
//! the one-shot unit `faro-update.service` running `apt-get install`,
//! `dnf install` or `pacman -U` on it, its output appended to
//! `update-install.log`. The package's own scripts stop and start
//! `faro-service`, which the transient unit outlives. Whether it worked is
//! seen as on the other computers: the version running after the next
//! start.

use super::package_version::judge_version;
use super::signature::PackageCheckError::{self, Rejected, Unconfirmed};
use faro_platform_linux::pkgfile::{self, PackageError, PackageFormat};
use faro_update::Version;

/// The package key this service was built with (`FARO_LINUX_PACKAGE_KEY`),
/// if any. An empty value counts as none.
pub const BUILD_KEY: Option<&str> = non_empty(option_env!("FARO_LINUX_PACKAGE_KEY"));

/// What this build requires of an update package, fixed at compile time.
pub const BUILD_POLICY: KeyPolicy = policy_for(BUILD_KEY, cfg!(feature = "dev"));

/// What an update package's signature must be.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeyPolicy {
    /// Signed with this package key (hex).
    Require { key: &'static str },
    /// No key and not a development build: nothing can be installed.
    RefuseAll,
    /// A development build without a key: no signature check. Only a
    /// build with the `dev` feature acts on it.
    Unchecked,
}

/// The policy for a build. A key always wins, also in a development
/// build. Without one, only the `dev` feature skips the check.
pub const fn policy_for(key: Option<&'static str>, dev: bool) -> KeyPolicy {
    match key {
        Some(key) => KeyPolicy::Require { key },
        None if dev => KeyPolicy::Unchecked,
        None => KeyPolicy::RefuseAll,
    }
}

const fn non_empty(v: Option<&'static str>) -> Option<&'static str> {
    match v {
        Some(s) if !s.is_empty() => Some(s),
        _ => None,
    }
}

fn judged(e: PackageError) -> PackageCheckError {
    match e {
        PackageError::Rejected(r) => Rejected(r),
        PackageError::Unconfirmed(r) => Unconfirmed(r),
    }
}

/// Check the envelope's signature against `policy`. `Ok(true)` when it
/// was verified, `Ok(false)` when a development build skipped it.
pub fn check_signature(
    policy: KeyPolicy,
    env: &pkgfile::Envelope<'_>,
) -> Result<bool, PackageCheckError> {
    let key = match policy {
        KeyPolicy::Require { key } => key,
        KeyPolicy::RefuseAll => {
            return Err(Unconfirmed(
                "this build has no Linux package key (FARO_LINUX_PACKAGE_KEY), so it can't check packages"
                    .into(),
            ))
        }
        KeyPolicy::Unchecked if cfg!(feature = "dev") => return Ok(false),
        KeyPolicy::Unchecked => {
            return Err(Unconfirmed(
                "only a development build may skip the signature check".into(),
            ))
        }
    };
    let key = pkgfile::parse_key(key).ok_or_else(|| {
        Unconfirmed("this build's Linux package key (FARO_LINUX_PACKAGE_KEY) is invalid".into())
    })?;
    pkgfile::verify_signature(env, &key).map_err(judged)?;
    Ok(true)
}

/// Steps 1 to 3 on the envelope's bytes: the format `installed_format`,
/// the signature under `policy`, then the package's name, `arch` and
/// version (`target`, above `installed`). Returns the opened envelope and
/// whether its signature was verified.
pub fn check_envelope<'a>(
    bytes: &'a [u8],
    policy: KeyPolicy,
    installed_format: PackageFormat,
    target: &Version,
    installed: &Version,
    arch: &str,
) -> Result<(pkgfile::Envelope<'a>, bool), PackageCheckError> {
    let env = pkgfile::open_envelope(bytes).map_err(judged)?;
    if env.format != installed_format {
        return Err(Rejected(format!(
            "the package is a {}, but this computer was installed from a {}",
            env.format.platform(),
            installed_format.platform()
        )));
    }
    let verified = check_signature(policy, &env)?;
    // Only once it is known to be Faro's: what the package says about
    // itself must be what the metadata says.
    let info = pkgfile::read_info(env.format, env.package).map_err(judged)?;
    pkgfile::check_info(env.format, &info, &target.to_string(), arch).map_err(judged)?;
    judge_version(target, target, installed)?;
    Ok((env, verified))
}

/// The file name the distribution's tool is given.
pub fn package_file_name(format: PackageFormat, target: &Version) -> String {
    // `target` is semver: digits, letters, `.`, `-` and `+` only, so the
    // name is safe on a command line and has no `/`.
    format!("faro-{target}.{}", format.extension())
}

/// Linux: install with the distribution's tool from a transient unit.
#[cfg(target_os = "linux")]
#[derive(Debug)]
pub struct LinuxInstaller {
    format: PackageFormat,
    log: std::path::PathBuf,
}

#[cfg(target_os = "linux")]
impl LinuxInstaller {
    pub fn new(state_dir: &std::path::Path, format: PackageFormat) -> Self {
        LinuxInstaller {
            format,
            log: state_dir.join(super::INSTALL_LOG),
        }
    }

    fn read(package: &std::path::Path) -> Result<Vec<u8>, PackageCheckError> {
        let len = std::fs::metadata(package)
            .map_err(|e| Unconfirmed(format!("cannot read the downloaded package: {e}")))?
            .len();
        if len > super::MAX_PACKAGE_BYTES {
            return Err(Rejected(
                "the package is larger than any Faro package".into(),
            ));
        }
        std::fs::read(package)
            .map_err(|e| Unconfirmed(format!("cannot read the downloaded package: {e}")))
    }
}

#[cfg(target_os = "linux")]
impl super::install::Installer for LinuxInstaller {
    fn check_package(
        &self,
        package: &std::path::Path,
        target: &faro_update::TargetInfo,
        installed: &Version,
    ) -> Result<(), PackageCheckError> {
        if faro_platform_linux::install_cmd::database_busy(self.format) {
            return Err(Unconfirmed(
                "the package database is in use; trying again at the next check".into(),
            ));
        }
        let bytes = Self::read(package)?;
        let (_, verified) = check_envelope(
            &bytes,
            BUILD_POLICY,
            self.format,
            &target.custom.version,
            installed,
            std::env::consts::ARCH,
        )?;
        if verified {
            tracing::info!(
                version = %target.custom.version,
                "the update package is signed with Faro's Linux package key and is the version the metadata says"
            );
        } else {
            tracing::warn!(
                version = %target.custom.version,
                "development build: installing the update package without checking its signature"
            );
        }
        Ok(())
    }

    fn install(
        &self,
        package: &std::path::Path,
        target: &faro_update::TargetInfo,
    ) -> Result<(), super::install::InstallError> {
        use super::install::InstallError;
        use faro_platform_linux::install_cmd;
        use std::io::Write;
        use std::os::unix::fs::OpenOptionsExt;

        let bytes = Self::read(package).map_err(|e| InstallError::Prepare(e.to_string()))?;
        let env =
            pkgfile::open_envelope(&bytes).map_err(|e| InstallError::Prepare(e.to_string()))?;
        if env.format != self.format {
            return Err(InstallError::Prepare("the package's format changed".into()));
        }
        check_signature(BUILD_POLICY, &env).map_err(|e| InstallError::Prepare(e.to_string()))?;
        let dir = package
            .parent()
            .ok_or_else(|| InstallError::Prepare("the package has no folder".into()))?;
        let out = dir.join(package_file_name(self.format, &target.custom.version));
        // A file left by an earlier attempt is replaced, never appended to
        // or followed.
        match std::fs::remove_file(&out) {
            Ok(()) => {}
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => return Err(InstallError::Prepare(format!("{}: {e}", out.display()))),
        }
        let mut f = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW)
            .open(&out)
            .map_err(|e| InstallError::Prepare(format!("{}: {e}", out.display())))?;
        f.write_all(env.package)
            .and_then(|()| f.sync_all())
            .map_err(|e| InstallError::Prepare(format!("{}: {e}", out.display())))?;
        drop(f);

        let out_str = out
            .to_str()
            .ok_or_else(|| InstallError::Prepare("the state folder's path isn't UTF-8".into()))?;
        let log = self
            .log
            .to_str()
            .ok_or_else(|| InstallError::Prepare("the state folder's path isn't UTF-8".into()))?;
        // apt-get reads a local file given by path only with `./` or `/`;
        // the path is absolute. It notes that `_apt` can't read the root-only
        // state folder and reads the file as root instead: expected.
        let tool = install_cmd::tool_command(self.format, out_str);
        let argv = install_cmd::systemd_run_command(&tool, log);
        tracing::info!(
            version = %target.custom.version,
            format = self.format.platform(),
            log = %self.log.display(),
            "starting the update install (systemd-run)"
        );
        let status = std::process::Command::new(&argv[0])
            .args(&argv[1..])
            .env_clear()
            .env(
                "PATH",
                "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
            )
            .env("LC_ALL", "C")
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::piped())
            .output()
            .map_err(|e| InstallError::Start(format!("systemd-run: {e}")))?;
        if !status.status.success() {
            // systemd-run's own message (a unit of that name still running,
            // no access to systemd): no package or user data in it.
            let why = String::from_utf8_lossy(&status.stderr);
            return Err(InstallError::Start(format!(
                "systemd-run failed ({}): {}",
                status.status,
                why.trim()
            )));
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::{Signer, SigningKey};

    fn v(s: &str) -> Version {
        Version::parse(s).unwrap()
    }

    /// A minimal `.deb`: an `ar` archive with an uncompressed
    /// `control.tar` (the reader's other formats are tested in
    /// `faro_platform_linux::pkgfile`).
    fn deb(version: &str, arch: &str) -> Vec<u8> {
        let control =
            format!("Package: faro\nVersion: {version}\nArchitecture: {arch}\nDescription: Faro\n");
        let mut tar = tar::Builder::new(Vec::new());
        let mut h = tar::Header::new_gnu();
        h.set_size(control.len() as u64);
        h.set_mode(0o644);
        h.set_cksum();
        tar.append_data(&mut h, "./control", control.as_bytes())
            .unwrap();
        let tar = tar.into_inner().unwrap();
        let mut ar = b"!<arch>\n".to_vec();
        for (name, data) in [
            ("debian-binary", b"2.0\n".to_vec()),
            ("control.tar", tar),
            ("data.tar", Vec::new()),
        ] {
            ar.extend_from_slice(
                format!(
                    "{:<16}{:<12}{:<6}{:<6}{:<8}{:<10}`\n",
                    name,
                    0,
                    0,
                    0,
                    "100644",
                    data.len()
                )
                .as_bytes(),
            );
            ar.extend_from_slice(&data);
            if !data.len().is_multiple_of(2) {
                ar.push(b'\n');
            }
        }
        ar
    }

    fn sealed(key: &SigningKey, format: PackageFormat, package: &[u8]) -> Vec<u8> {
        let msg = pkgfile::signed_message(format, blake3::hash(package).as_bytes());
        pkgfile::seal_envelope(format, &key.sign(&msg).to_bytes(), package)
    }

    fn key_hex(key: &SigningKey) -> &'static str {
        Box::leak(hex::encode(key.verifying_key().to_bytes()).into_boxed_str())
    }

    #[test]
    fn policy_follows_the_build() {
        assert_eq!(
            policy_for(Some("ab"), false),
            KeyPolicy::Require { key: "ab" }
        );
        assert_eq!(
            policy_for(Some("ab"), true),
            KeyPolicy::Require { key: "ab" }
        );
        assert_eq!(policy_for(None, true), KeyPolicy::Unchecked);
        assert_eq!(policy_for(None, false), KeyPolicy::RefuseAll);
    }

    #[test]
    fn a_signed_package_of_the_target_version_passes() {
        let key = SigningKey::from_bytes(&[7; 32]);
        let policy = KeyPolicy::Require { key: key_hex(&key) };
        let bytes = sealed(&key, PackageFormat::Deb, &deb("0.7.0~beta.1", "amd64"));
        let (env, verified) = check_envelope(
            &bytes,
            policy,
            PackageFormat::Deb,
            &v("0.7.0-beta.1"),
            &v("0.6.1-beta.1"),
            "x86_64",
        )
        .unwrap();
        assert!(verified);
        assert_eq!(env.format, PackageFormat::Deb);
    }

    #[test]
    fn evidence_of_tampering_is_rejected() {
        let key = SigningKey::from_bytes(&[7; 32]);
        let other = SigningKey::from_bytes(&[8; 32]);
        let policy = KeyPolicy::Require { key: key_hex(&key) };
        let check = |bytes: &[u8], format, target: &str| {
            check_envelope(bytes, policy, format, &v(target), &v("0.6.0"), "x86_64").map(|_| ())
        };
        let good = deb("0.7.0", "amd64");

        // Not an envelope at all: a bare package.
        assert!(matches!(
            check(&good, PackageFormat::Deb, "0.7.0"),
            Err(Rejected(_))
        ));
        // Another key.
        let wrong_key = sealed(&other, PackageFormat::Deb, &good);
        assert!(matches!(
            check(&wrong_key, PackageFormat::Deb, "0.7.0"),
            Err(Rejected(_))
        ));
        // Another format than this computer's.
        let as_rpm = sealed(&key, PackageFormat::Rpm, &good);
        assert!(matches!(
            check(&as_rpm, PackageFormat::Deb, "0.7.0"),
            Err(Rejected(_))
        ));
        // An old package Faro really signed, listed under a higher version.
        let old = sealed(&key, PackageFormat::Deb, &deb("0.6.0", "amd64"));
        assert!(matches!(
            check(&old, PackageFormat::Deb, "0.7.0"),
            Err(Rejected(_))
        ));
        // Another architecture.
        let arm = sealed(&key, PackageFormat::Deb, &deb("0.7.0", "arm64"));
        assert!(matches!(
            check(&arm, PackageFormat::Deb, "0.7.0"),
            Err(Rejected(_))
        ));
        // Not above the installed version.
        let same = sealed(&key, PackageFormat::Deb, &deb("0.6.0", "amd64"));
        assert!(matches!(
            check(&same, PackageFormat::Deb, "0.6.0"),
            Err(Rejected(_))
        ));
    }

    #[test]
    fn a_build_without_a_key_refuses_or_skips() {
        let key = SigningKey::from_bytes(&[7; 32]);
        let bytes = sealed(&key, PackageFormat::Deb, &deb("0.7.0", "amd64"));
        let env = pkgfile::open_envelope(&bytes).unwrap();
        assert!(matches!(
            check_signature(KeyPolicy::RefuseAll, &env),
            Err(Unconfirmed(_))
        ));
        let unchecked = check_signature(KeyPolicy::Unchecked, &env);
        if cfg!(feature = "dev") {
            assert!(!unchecked.unwrap());
        } else {
            assert!(matches!(unchecked, Err(Unconfirmed(_))));
        }
        assert!(matches!(
            check_signature(KeyPolicy::Require { key: "not hex" }, &env),
            Err(Unconfirmed(_))
        ));
    }

    #[test]
    fn package_file_names() {
        assert_eq!(
            package_file_name(PackageFormat::Pacman, &v("0.7.0-beta.1")),
            "faro-0.7.0-beta.1.pkg.tar.zst"
        );
        assert_eq!(
            package_file_name(PackageFormat::Deb, &v("1.0.0")),
            "faro-1.0.0.deb"
        );
    }
}
