//! Tells when a file that matters changed: inotify on the folders they are
//! in, because most are replaced by a new file under the same name, and some
//! come and go with their folder.
//!
//! * A folder that isn't there is waited for in the nearest one that is.
//! * Writing, replacing, making and removing count; reading a file doesn't.
//! * A burst of changes is one call. What to watch is asked again, and
//!   watched, *before* the call, so nothing that happens after is missed.
//! * One that can't be watched is left out, and the others go on.
//!
//! Signals over D-Bus, for the programs that keep their settings themselves,
//! will come beside this ([`super::DnsOs::watch`] gives back one value for
//! all).

use super::{Watched, WhatToWatch};
use faro_platform::dns::{DnsChanged, DnsWatch};
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::ffi::{CString, OsStr, OsString};
use std::io;
use std::os::fd::{AsRawFd as _, FromRawFd as _, OwnedFd};
use std::os::unix::ffi::OsStrExt as _;
use std::path::{Path, PathBuf};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

const MASK: u32 = libc::IN_CLOSE_WRITE
    | libc::IN_CREATE
    | libc::IN_DELETE
    | libc::IN_MOVED_FROM
    | libc::IN_MOVED_TO
    | libc::IN_DELETE_SELF
    | libc::IN_MOVE_SELF
    | libc::IN_ONLYDIR;
/// A burst is over when nothing comes for so long, or after [`LONGEST`].
const QUIET: Duration = Duration::from_millis(100);
const LONGEST: Duration = Duration::from_secs(1);

/// Which names in a folder matter.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Names {
    All,
    These(BTreeSet<OsString>),
}

/// A running watch. Ends with the value.
pub struct FileWatch {
    stop: OwnedFd,
    thread: Option<JoinHandle<()>>,
}

impl DnsWatch for FileWatch {}

impl FileWatch {
    /// Watch what `what` says, under `root`.
    pub fn start(root: PathBuf, what: WhatToWatch, changed: DnsChanged) -> io::Result<FileWatch> {
        // SAFETY: plain calls that give a new descriptor or -1.
        let (inotify, stop) = unsafe {
            (
                own(libc::inotify_init1(libc::IN_CLOEXEC | libc::IN_NONBLOCK))?,
                own(libc::eventfd(0, libc::EFD_CLOEXEC | libc::EFD_NONBLOCK))?,
            )
        };
        let theirs = stop.try_clone()?;
        let mut watching = Watching {
            root,
            what,
            inotify,
            folders: HashMap::new(),
            told: BTreeSet::new(),
        };
        // Before this returns, so that nothing after it is missed.
        watching.arm();
        let thread = std::thread::Builder::new()
            .name("faro-dns-watch".into())
            .spawn(move || watching.run(&theirs, &changed))?;
        Ok(FileWatch {
            stop,
            thread: Some(thread),
        })
    }
}

impl Drop for FileWatch {
    fn drop(&mut self) {
        let one = 1u64.to_ne_bytes();
        // SAFETY: eight bytes, as an eventfd wants them.
        unsafe { libc::write(self.stop.as_raw_fd(), one.as_ptr().cast(), one.len()) };
        if let Some(t) = self.thread.take() {
            // Not from within its own call.
            if t.thread().id() != std::thread::current().id() {
                let _ = t.join();
            }
        }
    }
}

/// # Safety
///
/// `fd` is a new descriptor that nobody else has, or -1.
unsafe fn own(fd: libc::c_int) -> io::Result<OwnedFd> {
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: the caller's word.
    Ok(unsafe { OwnedFd::from_raw_fd(fd) })
}

struct Watching {
    root: PathBuf,
    what: WhatToWatch,
    inotify: OwnedFd,
    folders: HashMap<libc::c_int, Names>,
    /// Said once that these can't be watched.
    told: BTreeSet<PathBuf>,
}

impl Watching {
    fn run(&mut self, stop: &OwnedFd, changed: &DnsChanged) {
        loop {
            if self.wait(stop, None) == Wait::Stop {
                return;
            }
            if !self.read() {
                continue;
            }
            let first = Instant::now();
            loop {
                let left = LONGEST.saturating_sub(first.elapsed());
                match self.wait(stop, Some(QUIET.min(left))) {
                    Wait::Stop => return,
                    Wait::Quiet => break,
                    Wait::Events => {
                        self.read();
                    }
                }
                if first.elapsed() >= LONGEST {
                    break;
                }
            }
            self.arm();
            changed();
        }
    }

    fn wait(&self, stop: &OwnedFd, limit: Option<Duration>) -> Wait {
        let end = limit.map(|l| Instant::now() + l);
        loop {
            let fd = |fd: &OwnedFd| libc::pollfd {
                fd: fd.as_raw_fd(),
                events: libc::POLLIN,
                revents: 0,
            };
            let mut fds = [fd(stop), fd(&self.inotify)];
            let ms = end.map_or(-1, |e| {
                e.saturating_duration_since(Instant::now()).as_millis() as libc::c_int
            });
            // SAFETY: two entries, and their number.
            let n = unsafe { libc::poll(fds.as_mut_ptr(), 2, ms) };
            if fds[0].revents != 0 {
                return Wait::Stop;
            }
            match n {
                0 => return Wait::Quiet,
                1.. => return Wait::Events,
                _ if io::Error::last_os_error().kind() == io::ErrorKind::Interrupted => {}
                _ => return Wait::Stop,
            }
        }
    }

    /// Take what is there. Whether any of it matters.
    fn read(&mut self) -> bool {
        const HEAD: usize = size_of::<libc::inotify_event>();
        let mut matters = false;
        let mut buf = [0u8; 16 * 1024];
        loop {
            // SAFETY: the buffer and its length.
            let n =
                unsafe { libc::read(self.inotify.as_raw_fd(), buf.as_mut_ptr().cast(), buf.len()) };
            let Ok(n @ 1..) = usize::try_from(n) else {
                return matters;
            };
            let mut rest = &buf[..n];
            while let Some((head, after)) = rest.split_at_checked(HEAD) {
                let number = |at: usize| {
                    u32::from_ne_bytes([head[at], head[at + 1], head[at + 2], head[at + 3]])
                };
                let (folder, mask, len) = (number(0) as libc::c_int, number(4), number(12));
                let Some((name, next)) = after.split_at_checked(len as usize) else {
                    break;
                };
                rest = next;
                let end = name.iter().position(|b| *b == 0).unwrap_or(name.len());
                matters |= self.matters(folder, mask, OsStr::from_bytes(&name[..end]));
            }
        }
    }

    fn matters(&mut self, folder: libc::c_int, mask: u32, name: &OsStr) -> bool {
        if mask & libc::IN_Q_OVERFLOW != 0 {
            return true;
        }
        if mask & libc::IN_IGNORED != 0 {
            // The folder is gone, or was let go here.
            return self.folders.remove(&folder).is_some();
        }
        match self.folders.get(&folder) {
            None => false,
            Some(_) if mask & (libc::IN_DELETE_SELF | libc::IN_MOVE_SELF) != 0 => true,
            Some(Names::All) => true,
            Some(Names::These(names)) => names.contains(name),
        }
    }

    /// Watch what matters now, and nothing else.
    fn arm(&mut self) {
        // A folder made between looking and watching is found by looking
        // again. (More rounds than that are a change under way, which the
        // folder that is watched will tell.)
        for _ in 0..8 {
            let wanted = self.wanted();
            let mut now = HashMap::new();
            for (folder, names) in &wanted {
                match self.add(folder) {
                    Ok(id) => {
                        // Two paths may be one folder.
                        let entry = now
                            .entry(id)
                            .or_insert_with(|| Names::These(BTreeSet::new()));
                        match (&mut *entry, names) {
                            (Names::These(all), Names::These(more)) => {
                                all.extend(more.iter().cloned());
                            }
                            _ => *entry = Names::All,
                        }
                    }
                    Err(e) if e.kind() == io::ErrorKind::NotFound => {}
                    Err(e) => {
                        if self.told.insert(folder.clone()) {
                            tracing::warn!(folder = %folder.display(), error = %e, "dns: a folder can't be watched; its files are checked every minute only");
                        }
                    }
                }
            }
            for id in self.folders.keys().filter(|id| !now.contains_key(id)) {
                // SAFETY: plain call. (It may be gone by itself.)
                unsafe { libc::inotify_rm_watch(self.inotify.as_raw_fd(), *id) };
            }
            self.folders = now;
            if self.wanted() == wanted {
                return;
            }
        }
    }

    fn add(&self, folder: &Path) -> io::Result<libc::c_int> {
        let path = CString::new(folder.as_os_str().as_bytes())?;
        // SAFETY: a string that ends with 0.
        match unsafe { libc::inotify_add_watch(self.inotify.as_raw_fd(), path.as_ptr(), MASK) } {
            -1 => Err(io::Error::last_os_error()),
            id => Ok(id),
        }
    }

    /// The folders that are there, and what matters in each.
    fn wanted(&self) -> BTreeMap<PathBuf, Names> {
        let Watched { files, folders } = (self.what)();
        let mut out: BTreeMap<PathBuf, Names> = BTreeMap::new();
        let mut one = |path: PathBuf, whole: bool| {
            if whole && path.is_dir() {
                out.insert(path, Names::All);
                return;
            }
            // The nearest folder that is there, and the way on from it.
            let mut at = path.as_path();
            while let (Some(parent), Some(name)) = (at.parent(), at.file_name()) {
                if parent.is_dir() {
                    if let Names::These(names) = out
                        .entry(parent.to_owned())
                        .or_insert_with(|| Names::These(BTreeSet::new()))
                    {
                        names.insert(name.to_owned());
                    }
                    return;
                }
                at = parent;
            }
        };
        let under = |p: &String| self.root.join(p.trim_start_matches('/'));
        for p in &folders {
            one(under(p), true);
        }
        for p in &files {
            one(under(p), false);
        }
        out
    }
}

#[derive(Debug, PartialEq, Eq)]
enum Wait {
    Stop,
    Quiet,
    Events,
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::mpsc::{channel, Receiver, RecvTimeoutError};
    use std::sync::{Arc, Mutex};

    const SOON: Duration = Duration::from_secs(5);
    const NEVER: Duration = Duration::from_millis(400);

    struct World {
        dir: tempfile::TempDir,
        what: Arc<Mutex<Watched>>,
        calls: Receiver<()>,
        _watch: FileWatch,
    }

    impl World {
        fn new(files: &[&str], folders: &[&str]) -> World {
            let dir = tempfile::tempdir().unwrap();
            for d in ["etc", "run"] {
                std::fs::create_dir(dir.path().join(d)).unwrap();
            }
            std::fs::write(dir.path().join("etc/resolv.conf"), "one").unwrap();
            let own = |all: &[&str]| all.iter().map(|s| (*s).to_owned()).collect();
            let what = Arc::new(Mutex::new(Watched {
                files: own(files),
                folders: own(folders),
            }));
            let (tx, calls) = channel();
            let asked = what.clone();
            let watch = FileWatch::start(
                dir.path().to_owned(),
                Box::new(move || asked.lock().unwrap().clone()),
                Arc::new(move || tx.send(()).unwrap()),
            )
            .unwrap();
            World {
                dir,
                what,
                calls,
                _watch: watch,
            }
        }

        fn at(&self, path: &str) -> PathBuf {
            self.dir.path().join(path)
        }

        /// One call for what `act` does, and no second.
        fn once(&self, what: &str, act: impl FnOnce()) {
            act();
            assert_eq!(self.calls.recv_timeout(SOON), Ok(()), "{what}");
            self.quiet(what);
        }

        fn quiet(&self, what: &str) {
            assert_eq!(
                self.calls.recv_timeout(NEVER),
                Err(RecvTimeoutError::Timeout),
                "{what}"
            );
        }
    }

    #[test]
    fn a_file_written_replaced_removed_or_made_is_one_call_each() {
        let w = World::new(&["/etc/resolv.conf"], &[]);
        let file = w.at("etc/resolv.conf");
        w.once("written", || std::fs::write(&file, "two").unwrap());
        w.once("replaced", || {
            std::fs::write(w.at("etc/new"), "three").unwrap();
            std::fs::rename(w.at("etc/new"), &file).unwrap();
        });
        w.once("written again after that", || {
            std::fs::write(&file, "four").unwrap()
        });
        w.once("removed", || std::fs::remove_file(&file).unwrap());
        w.once("made as a link", || {
            std::os::unix::fs::symlink("elsewhere", &file).unwrap();
        });
        w.once("a burst", || {
            for i in 0..50 {
                std::fs::remove_file(&file).unwrap();
                std::fs::write(&file, i.to_string()).unwrap();
            }
        });
    }

    #[test]
    fn reading_and_other_files_say_nothing() {
        let w = World::new(&["/etc/resolv.conf"], &[]);
        for _ in 0..3 {
            std::fs::read(w.at("etc/resolv.conf")).unwrap();
        }
        std::fs::read_dir(w.at("etc")).unwrap().count();
        std::fs::write(w.at("etc/other"), "x").unwrap();
        std::fs::write(w.at("run/resolv.conf"), "x").unwrap();
        w.quiet("reading, and others");
    }

    #[test]
    fn a_folder_that_comes_goes_and_comes_back() {
        let w = World::new(&["/run/a/b/resolv.conf"], &["/etc/x/conf.d"]);
        w.once("the way there", || {
            std::fs::create_dir(w.at("run/a")).unwrap()
        });
        w.once("further", || std::fs::create_dir(w.at("run/a/b")).unwrap());
        w.once("the file", || {
            std::fs::write(w.at("run/a/b/resolv.conf"), "x").unwrap()
        });
        std::fs::write(w.at("run/a/b/other"), "x").unwrap();
        w.quiet("another one there");
        w.once("all gone", || {
            std::fs::remove_dir_all(w.at("run/a")).unwrap()
        });
        w.once("all back at once", || {
            std::fs::create_dir_all(w.at("run/a/b")).unwrap();
            std::fs::write(w.at("run/a/b/resolv.conf"), "x").unwrap();
        });
        w.once("changed there", || {
            std::fs::write(w.at("run/a/b/resolv.conf"), "y").unwrap()
        });
        w.once("a folder of drop-ins", || {
            std::fs::create_dir_all(w.at("etc/x/conf.d")).unwrap();
        });
        w.once("any file in it", || {
            std::fs::write(w.at("etc/x/conf.d/90-any.conf"), "x").unwrap()
        });
        w.once("moved away", || {
            std::fs::rename(w.at("etc/x/conf.d"), w.at("etc/x/old")).unwrap();
        });
        w.once("another in its place", || {
            std::fs::create_dir(w.at("etc/x/conf.d")).unwrap();
        });
        w.once("a file in that", || {
            std::fs::write(w.at("etc/x/conf.d/a"), "x").unwrap()
        });
    }

    #[test]
    fn what_to_watch_is_asked_again_after_a_change() {
        let w = World::new(&["/etc/resolv.conf"], &[]);
        std::fs::write(w.at("run/target"), "x").unwrap();
        w.quiet("not looked for yet");
        w.what.lock().unwrap().files.insert("/run/target".into());
        w.once("a change", || {
            std::fs::write(w.at("etc/resolv.conf"), "x").unwrap()
        });
        w.once("where it leads now", || {
            std::fs::write(w.at("run/target"), "y").unwrap()
        });
    }

    #[test]
    fn it_ends_when_dropped_also_from_its_own_call() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::create_dir(dir.path().join("etc")).unwrap();
        let slot: Arc<Mutex<Option<FileWatch>>> = Arc::default();
        let (tx, rx) = channel();
        let theirs = slot.clone();
        let watch = FileWatch::start(
            dir.path().to_owned(),
            Box::new(|| Watched {
                files: ["/etc/f".to_owned()].into(),
                ..Watched::default()
            }),
            Arc::new(move || {
                drop(theirs.lock().unwrap().take());
                tx.send(()).unwrap();
            }),
        )
        .unwrap();
        *slot.lock().unwrap() = Some(watch);
        std::fs::write(dir.path().join("etc/f"), "x").unwrap();
        rx.recv_timeout(SOON).unwrap();
        std::fs::write(dir.path().join("etc/f"), "y").unwrap();
        // Disconnected: the thread ended and let go of its call.
        assert_eq!(rx.recv_timeout(SOON), Err(RecvTimeoutError::Disconnected));
    }
}
