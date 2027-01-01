//! What was there before Faro, kept so that it can be put back: by Faro, by
//! Faro after a crash, or by a shell script when the program is gone.
//!
//! In [`crate::layout::DNS_ORIGINAL_DIR`] of the state folder, all plain text:
//!
//! | File | What |
//! |---|---|
//! | `about` | What `/etc/resolv.conf` was: `kind=file`, `kind=link` (with `target=`, its own words) or `kind=none`, and `mode=` (octal), `uid=`, `gid=` |
//! | `resolv.conf` | Its content, byte for byte, if it was a file |
//! | `pointed` | Faro's own note: `servers=`, the addresses this computer was pointed at, `network=`, the servers the network had, `since=`, those that a rewrite nobody signed named since, and `networkmanager=`: `dropin` if NetworkManager has Faro's drop-in, `dropin-and-folder` if Faro made the folder for it as well, or `no` |
//! | `resolved` | The same for systemd-resolved, there while Faro's drop-in is: [`Note`] |
//!
//! The first three are there only if `/etc/resolv.conf` itself was changed.
//!
//! `about` is written after `resolv.conf`, so an `about` that is there speaks
//! of something whole.

use super::conf;
use super::resolved::Note;
use super::{DnsOs, Entry, What};
use std::io;
use std::net::IpAddr;

/// Something kept.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Kept<T> {
    There(T),
    Missing,
    /// There, and can't be understood.
    Broken,
    /// Only root may know.
    Hidden,
}

impl<T> Kept<T> {
    pub fn there(&self) -> Option<&T> {
        match self {
            Kept::There(t) => Some(t),
            _ => None,
        }
    }
}

const NM: &str = "networkmanager";
const DROPIN: &str = "dropin";
const DROPIN_AND_FOLDER: &str = "dropin-and-folder";

/// The note `pointed`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Pointed {
    pub servers: Vec<IpAddr>,
    pub network: Vec<IpAddr>,
    /// Named since by a rewrite of `/etc/resolv.conf` that no known program
    /// signed: asked if the others fail, but nobody's original.
    pub since: Vec<IpAddr>,
    /// NetworkManager was given Faro's drop-in, and Faro made its folder.
    pub dropin: bool,
    pub made_folder: bool,
}

/// The folder and its files.
#[derive(Debug, Clone)]
pub struct Store {
    folder: String,
    about: String,
    content: String,
    pointed: String,
    resolved: String,
}

impl Store {
    /// In the state folder `state`.
    pub fn new(state: &str) -> Store {
        let folder = format!(
            "{}/{}",
            state.trim_end_matches('/'),
            crate::layout::DNS_ORIGINAL_DIR
        );
        Store {
            about: format!("{folder}/about"),
            content: format!("{folder}/resolv.conf"),
            pointed: format!("{folder}/pointed"),
            resolved: format!("{folder}/resolved"),
            folder,
        }
    }

    /// What `/etc/resolv.conf` was. (`None` in it: there was none.)
    pub fn original(&self, os: &dyn DnsOs) -> Kept<Option<Entry>> {
        let about = match text(os, &self.about) {
            Kept::There(t) => t,
            Kept::Missing => return Kept::Missing,
            Kept::Broken => return Kept::Broken,
            Kept::Hidden => return Kept::Hidden,
        };
        let number =
            |key, radix| value(&about, key).and_then(|v| u32::from_str_radix(v, radix).ok());
        let what = match value(&about, "kind") {
            Some("none") => return Kept::There(None),
            Some("file") => match os.entry(&self.content) {
                Ok(Some(Entry {
                    what: What::File(bytes),
                    ..
                })) => Some(What::File(bytes)),
                _ => None,
            },
            Some("link") => value(&about, "target")
                .filter(|t| !t.is_empty())
                .map(|t| What::Link(t.to_owned())),
            _ => None,
        };
        match (
            what,
            number("mode", 8),
            number("uid", 10),
            number("gid", 10),
        ) {
            (Some(what), Some(mode), Some(uid), Some(gid)) => Kept::There(Some(Entry {
                what,
                mode,
                uid,
                gid,
            })),
            _ => Kept::Broken,
        }
    }

    pub fn keep_original(&self, os: &dyn DnsOs, entry: Option<&Entry>) -> io::Result<()> {
        os.make_folder(&self.folder, 0o700)?;
        let mut about = String::from("# What /etc/resolv.conf was before Faro.\n");
        match entry {
            None => about += "kind=none\n",
            Some(e) => {
                match &e.what {
                    What::File(bytes) => {
                        os.put(&self.content, &What::File(bytes.clone()), 0o600, None)?;
                        about += "kind=file\n";
                    }
                    What::Link(target) if target.contains('\n') => {
                        return Err(io::Error::other("the link's target can't be written down"));
                    }
                    What::Link(target) => about += &format!("kind=link\ntarget={target}\n"),
                }
                about += &format!("mode={:o}\nuid={}\ngid={}\n", e.mode, e.uid, e.gid);
            }
        }
        os.put(&self.about, &What::File(about.into_bytes()), 0o600, None)
    }

    pub fn pointed(&self, os: &dyn DnsOs) -> Kept<Pointed> {
        match text(os, &self.pointed) {
            Kept::There(t) => {
                let list = |key| value(&t, key).map(conf::addresses);
                match list("servers") {
                    Some(servers) if !servers.is_empty() => Kept::There(Pointed {
                        servers,
                        network: list("network").unwrap_or_default(),
                        since: list("since").unwrap_or_default(),
                        dropin: value(&t, NM).is_some_and(|v| v.starts_with(DROPIN)),
                        made_folder: value(&t, NM) == Some(DROPIN_AND_FOLDER),
                    }),
                    _ => Kept::Broken,
                }
            }
            Kept::Missing => Kept::Missing,
            Kept::Broken => Kept::Broken,
            Kept::Hidden => Kept::Hidden,
        }
    }

    pub fn keep_pointed(&self, os: &dyn DnsOs, pointed: &Pointed) -> io::Result<()> {
        os.make_folder(&self.folder, 0o700)?;
        let text = format!(
            "servers={}\nnetwork={}\nsince={}\n{NM}={}\n",
            conf::words(&pointed.servers),
            conf::words(&pointed.network),
            conf::words(&pointed.since),
            match (pointed.dropin, pointed.made_folder) {
                (false, _) => "no",
                (true, false) => DROPIN,
                (true, true) => DROPIN_AND_FOLDER,
            }
        );
        os.put(&self.pointed, &What::File(text.into_bytes()), 0o600, None)
    }

    pub fn resolved(&self, os: &dyn DnsOs) -> Kept<Note> {
        match text(os, &self.resolved) {
            Kept::There(t) => Note::read(&t).map_or(Kept::Broken, Kept::There),
            Kept::Missing => Kept::Missing,
            Kept::Broken => Kept::Broken,
            Kept::Hidden => Kept::Hidden,
        }
    }

    pub fn keep_resolved(&self, os: &dyn DnsOs, note: &Note) -> io::Result<()> {
        os.make_folder(&self.folder, 0o700)?;
        let text = note.text();
        os.put(&self.resolved, &What::File(text.into_bytes()), 0o600, None)
    }

    /// Forget all of it, once it is put back.
    pub fn forget(&self, os: &dyn DnsOs) -> io::Result<()> {
        self.forget_file(os)?;
        os.remove(&self.resolved)?;
        os.remove_folder(&self.folder)
    }

    /// Forget what is about `/etc/resolv.conf`. `about` goes first: what is
    /// left after a crash is then no original.
    pub fn forget_file(&self, os: &dyn DnsOs) -> io::Result<()> {
        for path in [&self.about, &self.content, &self.pointed] {
            os.remove(path)?;
        }
        Ok(())
    }
}

fn text(os: &dyn DnsOs, path: &str) -> Kept<String> {
    match os.entry(path) {
        Ok(None) => Kept::Missing,
        Ok(Some(Entry {
            what: What::File(bytes),
            ..
        })) => String::from_utf8(bytes).map_or(Kept::Broken, Kept::There),
        Ok(Some(_)) => Kept::Broken,
        Err(e) if e.kind() == io::ErrorKind::PermissionDenied => Kept::Hidden,
        Err(_) => Kept::Broken,
    }
}

fn value<'a>(text: &'a str, key: &str) -> Option<&'a str> {
    text.lines()
        .find_map(|l| l.strip_prefix(key)?.strip_prefix('='))
}
