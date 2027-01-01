//! [`DnsOs`] on the computer itself: its files under a root folder, and the
//! programs that answer on its bus.

use super::listeners::{self, TABLES};
use super::plan::Services;
use super::resolved::{Domain, Link, State, Told};
use super::resolved_bus::{self, BusWatch};
use super::unheard::{Run, RUNS};
use super::watch::FileWatch;
use super::{bus, nm, nm_bus, nscd, DnsOs, Entry, LinuxSystemDns, What, WhatToWatch};
use faro_platform::dns::{DnsChanged, DnsWatch};
use std::collections::BTreeSet;
use std::ffi::{CStr, CString};
use std::io::{self, Read as _, Write as _};
use std::net::IpAddr;
use std::os::fd::AsRawFd as _;
use std::os::unix::ffi::OsStrExt as _;
use std::os::unix::fs::{
    DirBuilderExt as _, MetadataExt as _, OpenOptionsExt as _, PermissionsExt as _,
};
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Instant;

/// No file read here is longer. (A hosts file may be a long block list of its
/// owner's.)
const MOST_BYTES: u64 = 32 * 1024 * 1024;

/// It runs as the user that this belongs to.
const RESOLVEDS_FOLDER: &str = "/run/systemd/resolve";

/// Where glibc asks it.
const RESOLVEDS_SOCKET: &str = "/run/systemd/resolve/io.systemd.Resolve";
/// There where systemd runs the computer.
const SYSTEMD_RUNS: &str = "/run/systemd/system";

/// Which bus is asked.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub enum BusAt {
    /// None: only files and sockets say which programs run.
    #[default]
    Nowhere,
    /// The system bus.
    System,
    Address(String),
}

/// See [`DnsOs`].
#[derive(Debug)]
pub struct RealOs {
    root: PathBuf,
    bus: BusAt,
    started: Instant,
    ahead: Arc<AtomicU64>,
}

impl RealOs {
    /// This computer.
    pub fn new() -> RealOs {
        RealOs::under("/", BusAt::System)
    }

    /// The files under `root`, and another bus: for tests, which never touch
    /// the computer's own.
    pub fn under(root: impl Into<PathBuf>, bus: BusAt) -> RealOs {
        RealOs {
            root: root.into(),
            bus,
            started: Instant::now(),
            ahead: Arc::default(),
        }
    }

    /// For tests: the clock goes ahead by as many milliseconds as are added
    /// here.
    #[doc(hidden)]
    pub fn ahead(&self) -> Arc<AtomicU64> {
        self.ahead.clone()
    }

    /// The bus' address, `None` for the system's; an error where there is
    /// none.
    fn bus(&self) -> io::Result<Option<&str>> {
        match &self.bus {
            BusAt::Nowhere => Err(io::ErrorKind::NotFound.into()),
            BusAt::System => Ok(None),
            BusAt::Address(a) => Ok(Some(a)),
        }
    }

    /// The bus' address as the questions want it; `None` if none is to be
    /// asked.
    fn maybe_bus(&self) -> Option<Option<&str>> {
        self.bus().ok()
    }

    fn at(&self, path: &str) -> PathBuf {
        self.root.join(path.trim_start_matches('/'))
    }
}

impl Default for RealOs {
    fn default() -> Self {
        RealOs::new()
    }
}

impl LinuxSystemDns<RealOs> {
    /// This computer's DNS, with the service's state folder. Nothing is read
    /// or written yet.
    pub fn of_this_computer(state: &Path) -> Self {
        LinuxSystemDns::over(RealOs::new(), &state.to_string_lossy())
    }
}

fn gone_is_fine(r: io::Result<()>) -> io::Result<()> {
    match r {
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
        r => r,
    }
}

fn c_path(path: &Path) -> io::Result<CString> {
    Ok(CString::new(path.as_os_str().as_bytes())?)
}

/// `chattr +i` is on it.
fn immutable(path: &Path) -> bool {
    const IMMUTABLE: libc::c_long = 0x10;
    let Ok(f) = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)
    else {
        return false;
    };
    let mut flags: libc::c_long = 0;
    // SAFETY: the kernel writes no more than a long.
    let asked = unsafe { libc::ioctl(f.as_raw_fd(), libc::FS_IOC_GETFLAGS, &mut flags) };
    asked == 0 && flags & IMMUTABLE != 0
}

const LABEL: &CStr = c"security.selinux";

/// Give `to` the SELinux label of `from`, where there is one: a file made
/// under another name would get the label of any file in `/etc`, and the
/// network programs may not replace such a one. Best effort.
fn copy_label(from: &Path, to: &Path) {
    let (Ok(from), Ok(to)) = (c_path(from), c_path(to)) else {
        return;
    };
    let mut label = [0u8; 512];
    // SAFETY: strings that end with 0, and a buffer with its length.
    unsafe {
        let n = libc::lgetxattr(
            from.as_ptr(),
            LABEL.as_ptr(),
            label.as_mut_ptr().cast(),
            label.len(),
        );
        if let Ok(n @ 1..) = usize::try_from(n) {
            libc::lsetxattr(to.as_ptr(), LABEL.as_ptr(), label.as_ptr().cast(), n, 0);
        }
    }
}

/// Write the new one beside `path`, complete and on the disk.
fn make(new: &Path, what: &What, mode: u32, owner: Option<(u32, u32)>) -> io::Result<()> {
    match what {
        What::File(bytes) => {
            let mut f = std::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(new)?;
            f.write_all(bytes)?;
            give(new, owner);
            // After the owner, whose change takes some bits away.
            f.set_permissions(std::fs::Permissions::from_mode(mode & 0o7777))?;
        }
        What::Link(target) => {
            std::os::unix::fs::symlink(target, new)?;
            give(new, owner);
        }
    }
    Ok(())
}

/// The content matters more than whose it is: a failure is only noted.
fn give(path: &Path, owner: Option<(u32, u32)>) {
    let Some((uid, gid)) = owner else { return };
    if let Err(e) = std::os::unix::fs::lchown(path, Some(uid), Some(gid)) {
        tracing::warn!(error = %e, "dns: cannot give a file back to its owner");
    }
}

impl DnsOs for RealOs {
    fn entry(&self, path: &str) -> io::Result<Option<Entry>> {
        let at = self.at(path);
        let meta = match std::fs::symlink_metadata(&at) {
            Ok(m) => m,
            Err(e)
                if matches!(
                    e.kind(),
                    io::ErrorKind::NotFound | io::ErrorKind::NotADirectory
                ) =>
            {
                return Ok(None)
            }
            Err(e) => return Err(e),
        };
        let what = if meta.is_symlink() {
            let target = std::fs::read_link(&at)?;
            What::Link(target.into_os_string().into_string().map_err(|_| {
                io::Error::new(io::ErrorKind::InvalidData, "a link that isn't text")
            })?)
        } else if meta.is_file() {
            let f = std::fs::OpenOptions::new()
                .read(true)
                .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
                .open(&at)?;
            let mut bytes = Vec::new();
            f.take(MOST_BYTES + 1).read_to_end(&mut bytes)?;
            if bytes.len() as u64 > MOST_BYTES {
                return Err(io::ErrorKind::FileTooLarge.into());
            }
            What::File(bytes)
        } else if meta.is_dir() {
            return Err(io::ErrorKind::IsADirectory.into());
        } else {
            // A link to /dev/null says that nothing is wanted there.
            What::File(Vec::new())
        };
        Ok(Some(Entry {
            what,
            mode: meta.mode() & 0o7777,
            uid: meta.uid(),
            gid: meta.gid(),
        }))
    }

    fn files_in(&self, folder: &str) -> io::Result<Vec<String>> {
        let all = match std::fs::read_dir(self.at(folder)) {
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(Vec::new()),
            all => all?,
        };
        all.map(|e| Ok(format!("{folder}/{}", e?.file_name().to_string_lossy())))
            .collect()
    }

    fn put(&self, path: &str, what: &What, mode: u32, owner: Option<(u32, u32)>) -> io::Result<()> {
        let at = self.at(path);
        let (Some(folder), Some(name)) = (at.parent(), at.file_name()) else {
            return Err(io::ErrorKind::InvalidInput.into());
        };
        let new = folder.join(format!(".{}.faro-new", name.to_string_lossy()));
        // From a run that ended just here.
        gone_is_fine(std::fs::remove_file(&new))?;
        let made = make(&new, what, mode, owner).and_then(|()| {
            copy_label(&at, &new);
            if matches!(what, What::File(_)) {
                std::fs::File::open(&new)?.sync_all()?;
            }
            std::fs::rename(&new, &at)
        });
        if let Err(e) = made {
            let _ = std::fs::remove_file(&new);
            return Err(
                if e.kind() == io::ErrorKind::PermissionDenied && immutable(&at) {
                    io::Error::new(
                        e.kind(),
                        format!("{e}: it is marked immutable (`chattr -i` allows changes again)"),
                    )
                } else {
                    e
                },
            );
        }
        // The new name, too; without it only a power cut could bring the old
        // one back.
        let _ = std::fs::File::open(folder).and_then(|f| f.sync_all());
        Ok(())
    }

    fn remove(&self, path: &str) -> io::Result<()> {
        gone_is_fine(std::fs::remove_file(self.at(path)))
    }

    fn make_folder(&self, path: &str, mode: u32) -> io::Result<bool> {
        let at = self.at(path);
        if at.is_dir() {
            return Ok(false);
        }
        std::fs::DirBuilder::new()
            .recursive(true)
            .mode(mode)
            .create(at)?;
        Ok(true)
    }

    fn remove_folder(&self, path: &str) -> io::Result<()> {
        match std::fs::remove_dir(self.at(path)) {
            Err(e) if e.kind() == io::ErrorKind::DirectoryNotEmpty => Ok(()),
            r => gone_is_fine(r),
        }
    }

    fn changed_at(&self, path: &str) -> io::Result<Option<u64>> {
        match std::fs::symlink_metadata(self.at(path)) {
            Ok(m) => {
                // Not the time of the content, which anybody can set.
                let nanos = i128::from(m.ctime()) * 1_000_000_000 + i128::from(m.ctime_nsec());
                Ok(Some(u64::try_from(nanos).unwrap_or(0)))
            }
            Err(e)
                if matches!(
                    e.kind(),
                    io::ErrorKind::NotFound | io::ErrorKind::NotADirectory
                ) =>
            {
                Ok(None)
            }
            Err(e) => Err(e),
        }
    }

    fn services(&self) -> io::Result<Services> {
        let mut services = match &self.bus {
            BusAt::Nowhere => Services::default(),
            BusAt::System => bus::services(None)?,
            BusAt::Address(a) => bus::services(Some(a))?,
        };
        // Without a bus, or not on it yet.
        services.resolved |= if self.at(SYSTEMD_RUNS).is_dir() {
            // Not by connecting to it: systemd 258 and later would start it
            // for that. This link is there while the unit runs.
            std::fs::symlink_metadata(self.at(RUNS)).is_ok()
        } else {
            UnixStream::connect(self.at(RESOLVEDS_SOCKET)).is_ok()
        };
        Ok(services)
    }

    fn who_answers(&self, at: &[IpAddr]) -> io::Result<Vec<u32>> {
        // Of this thread's network.
        let read = |table: &str| {
            match std::fs::read_to_string(self.at(&format!("/proc/thread-self/net/{table}"))) {
                // No IPv6 here.
                Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(String::new()),
                r => r,
            }
        };
        let [udp, udp6, tcp, tcp6] = TABLES;
        let both = |v4, v6| Ok::<_, io::Error>(read(v4)? + &read(v6)?);
        Ok(listeners::users(
            &both(udp, udp6)?,
            &both(tcp, tcp6)?,
            at,
            53,
        ))
    }

    fn resolveds_user(&self) -> Option<u32> {
        // systemd makes the folder for that user before the first start. If a
        // socket of its own made it (258 and later), it is root's until then.
        let folder = std::fs::symlink_metadata(self.at(RESOLVEDS_FOLDER)).ok()?;
        Some(folder.uid()).filter(|user| *user != 0)
    }

    fn resolveds_run(&self) -> io::Result<Option<Run>> {
        // Without systemd: when it made its socket.
        let by_systemd = self.at(SYSTEMD_RUNS).is_dir();
        let note = if by_systemd { RUNS } else { RESOLVEDS_SOCKET };
        let Some(since) = self.changed_at(note)? else {
            return Ok(None);
        };
        let id = match std::fs::read_link(self.at(note)) {
            Ok(number) => number.to_string_lossy().into_owned(),
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(_) => since.to_string(),
        };
        Ok(Some(Run { id, since }))
    }

    fn resolveds_state_since(&self) -> io::Result<Option<u64>> {
        if !self.at(SYSTEMD_RUNS).is_dir() {
            return Ok(None);
        }
        resolved_bus::state_since(self.maybe_bus(), &self.root)
    }

    fn resolved_comes(&self) -> io::Result<bool> {
        self.bus().map_or(Ok(false), resolved_bus::comes)
    }

    fn link_name(&self, index: u32) -> Option<String> {
        resolved_bus::name_of(index)
    }

    fn vpns(&self, links: &[Link]) -> BTreeSet<u32> {
        resolved_bus::vpns_among(self.maybe_bus(), links)
    }

    fn own_addresses(&self) -> io::Result<Vec<IpAddr>> {
        let mut first: *mut libc::ifaddrs = std::ptr::null_mut();
        // SAFETY: glibc makes the list and says where it begins.
        if unsafe { libc::getifaddrs(&mut first) } != 0 {
            return Err(io::Error::last_os_error());
        }
        let mut all = Vec::new();
        let mut at = first;
        // SAFETY: a node of the list, which is there until it is freed below.
        while let Some(node) = unsafe { at.as_ref() } {
            at = node.ifa_next;
            // SAFETY: null, or an address of the family that it says.
            let ip = unsafe {
                match node.ifa_addr.as_ref().map(|a| i32::from(a.sa_family)) {
                    Some(libc::AF_INET) => {
                        let a = &*node.ifa_addr.cast::<libc::sockaddr_in>();
                        IpAddr::from(a.sin_addr.s_addr.to_ne_bytes())
                    }
                    Some(libc::AF_INET6) => {
                        let a = &*node.ifa_addr.cast::<libc::sockaddr_in6>();
                        IpAddr::from(a.sin6_addr.s6_addr)
                    }
                    _ => continue,
                }
            };
            all.push(ip);
        }
        // SAFETY: the list of the successful call, freed once.
        unsafe { libc::freeifaddrs(first) };
        Ok(all)
    }

    fn flush_caches(&self) -> io::Result<()> {
        let resolveds = self.bus().map_or(Ok(()), resolved_bus::flush);
        nscd::flush_names(&self.at(nscd::SOCKET)).and(resolveds)
    }

    fn has_way_out(&self) -> bool {
        // Of this thread's network. The routes to everywhere: a line with
        // nothing but zeros in the destination and its mask, and not the one
        // that only says "unreachable" (on the loopback interface).
        let read = |f: &str| std::fs::read_to_string(format!("/proc/thread-self/net/{f}"));
        let fields = |l: &str| l.split_whitespace().map(str::to_owned).collect::<Vec<_>>();
        let v4 = read("route").unwrap_or_default().lines().any(|l| {
            let f = fields(l);
            f.len() > 7 && f[1] == "00000000" && f[7] == "00000000"
        });
        v4 || read("ipv6_route").unwrap_or_default().lines().any(|l| {
            let f = fields(l);
            f.len() == 10 && f[0] == "0".repeat(32) && f[1] == "00" && f[9] != "lo"
        })
    }

    fn resolved(&self) -> io::Result<Option<State>> {
        self.bus().map_or(Ok(None), resolved_bus::state)
    }

    fn resolved_reads_again(&self, anew: bool) -> io::Result<Told> {
        resolved_bus::read_again(self.maybe_bus(), &self.root, anew)
    }

    fn set_link_domains(&self, link: u32, domains: &[Domain]) -> io::Result<()> {
        resolved_bus::set_link_domains(self.bus()?, link, domains)
    }

    fn network_manager(&self) -> io::Result<Option<nm::State>> {
        self.bus().map_or(Ok(None), nm_bus::state)
    }

    fn network_manager_reads_again(&self) -> io::Result<bool> {
        self.bus().map_or(Ok(false), nm_bus::read_again)
    }

    fn watch(&self, what: WhatToWatch, changed: DnsChanged) -> io::Result<Box<dyn DnsWatch>> {
        struct Both {
            _files: FileWatch,
            _signals: Option<BusWatch>,
        }
        impl DnsWatch for Both {}
        let signals = match &self.bus {
            BusAt::Nowhere => None,
            BusAt::System => Some(BusWatch::start(None, changed.clone())?),
            BusAt::Address(a) => Some(BusWatch::start(Some(a.clone()), changed.clone())?),
        };
        Ok(Box::new(Both {
            _files: FileWatch::start(self.root.clone(), what, changed)?,
            _signals: signals,
        }))
    }

    fn now_ms(&self) -> u64 {
        self.started.elapsed().as_millis() as u64 + self.ahead.load(Ordering::Relaxed)
    }
}
