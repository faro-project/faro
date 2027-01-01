//! Where the packages put things (installers/linux, docs/LINUX.md §13.2)
//! and the names the service, the agent, the packages and the docs agree
//! on. The Linux counterpart of `faro_platform_macos::pkg_layout` and
//! `faro_platform_windows::layout`. Compiled on every OS so tests and
//! release tooling can read the constants.

/// The programs' directory: root-owned, writable by nobody else, checked
/// by the service's integrity loop with every directory above it.
pub const PROGRAM_DIR: &str = "/usr/lib/faro";
/// The privileged service binary.
pub const SERVICE_PROGRAM: &str = "/usr/lib/faro/faro-service";
/// The session agent binary, the only program the service starts in a
/// session and accepts on an agent socket (LINUX.md §5.3).
pub const AGENT_PROGRAM: &str = "/usr/lib/faro/faro-agent";
/// The uninstaller the package's removal script runs (§13.4).
pub const UNINSTALL_PROGRAM: &str = "/usr/lib/faro/faro-uninstall";
/// A link to the service, for `status`, `enroll` and `diagnose`.
pub const SERVICE_LINK: &str = "/usr/bin/faro-service";

/// Read-only data the package installs.
pub const DATA_DIR: &str = "/usr/share/faro";
/// The project's update root of trust (§12).
pub const UPDATE_ROOT: &str = "/usr/share/faro/update-root.json";
/// The image model's manifest; the model file sits next to it.
pub const MODEL_MANIFEST: &str = "/usr/share/faro/models/opennsfw/manifest.json";
/// The domain category list's manifest; `domains.bin` sits next to it.
pub const DOMAINS_MANIFEST: &str = "/usr/share/faro/domains/domains.manifest.json";
/// Licences and attribution for third-party parts of the package.
pub const NOTICES_DIR: &str = "/usr/share/faro/notices";
/// The agent's PipeWire client configuration (§5.3).
pub const PIPEWIRE_CLIENT_CONF: &str = "/usr/share/faro/pipewire/client.conf";
/// Both copies of the GNOME Shell extension, `esm/` and `legacy/`, as the
/// packages install them. GNOME doesn't look here.
pub const GNOME_EXTENSION_SOURCE: &str = "/usr/share/faro/gnome-shell-extension";
/// The GNOME Shell extension (§7.1): the copy for this computer's GNOME,
/// which the service puts here ([`crate::gnome_install`]). No package
/// database knows of it.
pub const GNOME_EXTENSION_DIR: &str = "/usr/share/gnome-shell/extensions/faro@faro-project.org";
/// The GNOME Shell extension's uuid.
pub const GNOME_EXTENSION_UUID: &str = "faro@faro-project.org";
/// The app-grid entry, the `faro:` handler and KWin's restricted-interface
/// line.
pub const DESKTOP_FILE: &str = "/usr/share/applications/org.faro-project.Faro.desktop";
/// The polkit policy with the enrollment action.
pub const POLKIT_POLICY: &str = "/usr/share/polkit-1/actions/org.faro-project.policy";
/// The polkit action an administrator approves to enroll the computer
/// (§10.3).
pub const POLKIT_ENROLL_ACTION: &str = "org.faro-project.enroll";
/// The service's systemd unit.
pub const UNIT_FILE: &str = "/usr/lib/systemd/system/faro-service.service";
/// The unit's name.
pub const UNIT_NAME: &str = "faro-service.service";
/// Where systemd looks for units other than the package's directory, first
/// the ones that win. A unit of [`UNIT_NAME`] there takes the place of the
/// package's (a link to `/dev/null` masks it), and drop-ins there change it:
/// each is an `integrity_failure` (§8.1).
pub const UNIT_OVERRIDE_DIRS: &[&str] = &[
    // `systemctl set-property`.
    "/etc/systemd/system.control",
    "/run/systemd/system.control",
    "/run/systemd/transient",
    "/run/systemd/generator.early",
    "/etc/systemd/system",
    "/etc/systemd/system.attached",
    "/run/systemd/system",
    "/run/systemd/system.attached",
    "/run/systemd/generator",
    "/usr/local/lib/systemd/system",
    "/run/systemd/generator.late",
];
/// The package's own directory for units, where only distributions put
/// drop-ins for every service.
pub const UNIT_DIR: &str = "/usr/lib/systemd/system";
/// The directories in a unit directory whose drop-ins apply to
/// [`UNIT_NAME`]: its own, its prefix's, and every service's. The last is
/// the distribution's to use in [`UNIT_DIR`] (Fedora does), and nobody
/// else's.
pub const UNIT_DROPIN_DIRS: &[&str] = &[
    "faro-service.service.d",
    "faro-.service.d",
    ALL_SERVICES_DROPIN_DIR,
];
/// See [`UNIT_DROPIN_DIRS`].
pub const ALL_SERVICES_DROPIN_DIR: &str = "service.d";

/// The service's configuration, kept on upgrade.
pub const CONFIG_FILE: &str = "/etc/faro/service.toml";
/// The service's state directory (`StateDirectory=faro`, 0700 root).
pub const STATE_DIR: &str = "/var/lib/faro";
/// Per-account state: `/var/lib/faro/accounts/<uid>/` (the screen-cast
/// restore token, §6.5).
pub const ACCOUNTS_DIR: &str = "/var/lib/faro/accounts";
/// The sockets' directory (`RuntimeDirectory=faro`, 0755 root).
pub const RUNTIME_DIR: &str = "/run/faro";
/// The base agent socket; each account's is `agent.<uid>.sock` beside it.
pub const AGENT_SOCKET: &str = "/run/faro/agent.sock";

/// Which servers programs ask for names. Faro's own version takes its place
/// where no other program answers lookups (`crate::dns`, BLOCKING.md §10a).
pub const RESOLV_CONF: &str = "/etc/resolv.conf";
/// Which modules glibc asks for a name, before and beside `resolv.conf`.
pub const NSSWITCH_CONF: &str = "/etc/nsswitch.conf";
/// Faro's drop-in for NetworkManager. Read after a member's own
/// (`dns-servers.conf`), whose servers would count else.
pub const NM_DROPIN: &str = "/etc/NetworkManager/conf.d/zz-faro.conf";
/// Faro's drop-in for systemd-resolved. Read after a member's own
/// (`dns_servers.conf`), or its servers would only be added to them.
pub const RESOLVED_DROPIN: &str = "/etc/systemd/resolved.conf.d/zz-faro.conf";
/// The `resolv.conf`s that systemd-resolved offers: its own address, and the
/// servers it asks. It writes both again at each change of what it asks.
pub const RESOLVEDS_FILES: [&str; 2] = [
    "/run/systemd/resolve/stub-resolv.conf",
    "/run/systemd/resolve/resolv.conf",
];
/// In [`STATE_DIR`]: what `/etc/resolv.conf` was before Faro, as plain files
/// that a shell script can put back (`crate::dns::file`).
pub const DNS_ORIGINAL_DIR: &str = "dns-original";

/// Each account's agent log, relative to the home directory (§11).
pub const AGENT_LOG_IN_HOME: &str = ".local/state/faro/faro-agent.log";
/// A log is rotated before it grows past this.
pub const LOG_MAX_BYTES: u64 = 5 * 1024 * 1024;
/// Rotated files kept next to each log.
pub const LOG_KEEP: u32 = 3;

/// The URL scheme the agent handles (enrollment links from the web app).
pub const URL_SCHEME: &str = "faro";
/// The agent's well-known name on the session bus (`open-url`, §10.3).
pub const AGENT_BUS_NAME: &str = "org.faro-project.Agent";
/// The agent's D-Bus interface. Interface names can't hold a hyphen.
pub const AGENT_INTERFACE: &str = "org.faro_project.Agent1";
/// The GNOME Shell extension's D-Bus interface.
pub const SHELL_INTERFACE: &str = "org.faro_project.Shell1";

/// The agent log's rotation policy (owner-only, as on a Mac).
pub fn agent_log_rotation() -> faro_platform::logfile::Rotation {
    faro_platform::logfile::Rotation {
        max_bytes: LOG_MAX_BYTES,
        keep: LOG_KEEP,
        mode: 0o600,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn programs_live_in_the_program_directory() {
        for p in [SERVICE_PROGRAM, AGENT_PROGRAM, UNINSTALL_PROGRAM] {
            assert_eq!(
                std::path::Path::new(p).parent(),
                Some(std::path::Path::new(PROGRAM_DIR)),
                "{p}"
            );
        }
        for p in [
            UPDATE_ROOT,
            MODEL_MANIFEST,
            DOMAINS_MANIFEST,
            NOTICES_DIR,
            PIPEWIRE_CLIENT_CONF,
            GNOME_EXTENSION_SOURCE,
        ] {
            assert!(p.starts_with(DATA_DIR), "{p}");
        }
        assert!(AGENT_SOCKET.starts_with(RUNTIME_DIR));
        assert!(ACCOUNTS_DIR.starts_with(STATE_DIR));
        assert!(GNOME_EXTENSION_DIR.ends_with(GNOME_EXTENSION_UUID));
        assert!(!AGENT_INTERFACE.contains('-') && !SHELL_INTERFACE.contains('-'));
    }
}
