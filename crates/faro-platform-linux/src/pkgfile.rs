//! The Linux update package, checked before it is installed (LINUX.md
//! §12.2): the second layer behind the update metadata, as Developer ID is
//! on a Mac and Authenticode on Windows.
//!
//! **The envelope.** Linux packages have no signature every target checks
//! the same way, so the project signs each package file with its own
//! **Linux package key** (Ed25519, its own entry in KEY-CEREMONY.md). The
//! update target is the package in a small envelope, so the signature
//! travels with the bytes it covers and the updater fetches one file as on
//! the other computers (the choice T19 left to settle):
//!
//! ```text
//! "FAROPKG1"  format byte  signature (64 bytes)  the package file
//! ```
//!
//! The signature is over [`signed_message`]: a context string, the format
//! and the package's BLAKE3, so a signature for one format or purpose can't
//! be replayed for another. The public key is compiled into the service
//! (`FARO_LINUX_PACKAGE_KEY`), never read from an update or the mirror.
//! The plain packages are published beside the envelopes for the first
//! install by hand (LINUX.md §13.1).
//!
//! **The version inside.** Read without running anything from the package:
//! the `control` file of a `.deb` (an `ar` archive holding a compressed
//! tar), the header of an `.rpm`, the `.PKGINFO` of a pacman package. Its
//! name must be `faro`, its architecture this computer's, and its version
//! the target's, written as the build writes it for each format
//! ([`package_version_string`]).

use std::io::{Cursor, Read};

/// The envelope's magic.
pub const ENVELOPE_MAGIC: &[u8; 8] = b"FAROPKG1";
/// Magic, format byte and signature.
pub const ENVELOPE_HEADER_LEN: usize = 8 + 1 + 64;
/// The context the package key signs under.
pub const SIGNING_CONTEXT: &[u8] = b"faro linux package v1\0";
/// The package's name in every format.
pub const PACKAGE_NAME: &str = "faro";
/// The longest metadata member read (a `control.tar`, an `.rpm` header).
const MAX_METADATA: u64 = 4 * 1024 * 1024;

/// The three package formats (LINUX.md §12.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum PackageFormat {
    Deb,
    Rpm,
    Pacman,
}

impl PackageFormat {
    /// The update target's platform (`linux-deb`, ...).
    pub fn platform(self) -> &'static str {
        match self {
            PackageFormat::Deb => "linux-deb",
            PackageFormat::Rpm => "linux-rpm",
            PackageFormat::Pacman => "linux-pacman",
        }
    }

    fn byte(self) -> u8 {
        match self {
            PackageFormat::Deb => b'd',
            PackageFormat::Rpm => b'r',
            PackageFormat::Pacman => b'p',
        }
    }

    fn from_byte(b: u8) -> Option<Self> {
        match b {
            b'd' => Some(PackageFormat::Deb),
            b'r' => Some(PackageFormat::Rpm),
            b'p' => Some(PackageFormat::Pacman),
            _ => None,
        }
    }

    /// The file name extension the distribution's tool expects.
    pub fn extension(self) -> &'static str {
        match self {
            PackageFormat::Deb => "deb",
            PackageFormat::Rpm => "rpm",
            PackageFormat::Pacman => "pkg.tar.zst",
        }
    }

    /// This format's name for an architecture (`std::env::consts::ARCH`).
    pub fn arch_name(self, arch: &str) -> Option<&'static str> {
        match (self, arch) {
            (PackageFormat::Deb, "x86_64") => Some("amd64"),
            (PackageFormat::Deb, "aarch64") => Some("arm64"),
            (_, "x86_64") => Some("x86_64"),
            (_, "aarch64") => Some("aarch64"),
            _ => None,
        }
    }
}

/// Why a package was refused, or couldn't be judged.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum PackageError {
    /// Positive evidence: not Faro's, not signed by the package key, not
    /// the version the metadata says. Never install; report tamper.
    #[error("{0}")]
    Rejected(String),
    /// The check couldn't conclude: don't install, try again later.
    #[error("{0}")]
    Unconfirmed(String),
}
use PackageError::{Rejected, Unconfirmed};

/// What the package key signs for a package of `format` with BLAKE3 hash
/// `hash`.
pub fn signed_message(format: PackageFormat, hash: &[u8; 32]) -> Vec<u8> {
    let mut m = SIGNING_CONTEXT.to_vec();
    m.push(format.byte());
    m.extend_from_slice(hash);
    m
}

/// An envelope, split: its format, signature and the package.
#[derive(Debug, Clone, Copy)]
pub struct Envelope<'a> {
    pub format: PackageFormat,
    pub signature: [u8; 64],
    pub package: &'a [u8],
}

/// Split an envelope. Anything else is refused: the update target must be
/// an envelope.
pub fn open_envelope(bytes: &[u8]) -> Result<Envelope<'_>, PackageError> {
    if bytes.len() < ENVELOPE_HEADER_LEN || &bytes[..8] != ENVELOPE_MAGIC {
        return Err(Rejected("the update is not a signed Faro package".into()));
    }
    let format = PackageFormat::from_byte(bytes[8])
        .ok_or_else(|| Rejected("the update names an unknown package format".into()))?;
    let mut signature = [0u8; 64];
    signature.copy_from_slice(&bytes[9..ENVELOPE_HEADER_LEN]);
    Ok(Envelope {
        format,
        signature,
        package: &bytes[ENVELOPE_HEADER_LEN..],
    })
}

/// Put a package and its signature in an envelope (the release tooling
/// and tests).
pub fn seal_envelope(format: PackageFormat, signature: &[u8; 64], package: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(ENVELOPE_HEADER_LEN + package.len());
    out.extend_from_slice(ENVELOPE_MAGIC);
    out.push(format.byte());
    out.extend_from_slice(signature);
    out.extend_from_slice(package);
    out
}

/// Check the envelope's signature with the package key `key` (32 bytes).
pub fn verify_signature(env: &Envelope<'_>, key: &[u8; 32]) -> Result<(), PackageError> {
    use ed25519_dalek::{Signature, VerifyingKey};
    let key = VerifyingKey::from_bytes(key)
        .map_err(|_| Unconfirmed("this build's package key is not a valid Ed25519 key".into()))?;
    let hash = blake3::hash(env.package);
    let msg = signed_message(env.format, hash.as_bytes());
    key.verify_strict(&msg, &Signature::from_bytes(&env.signature))
        .map_err(|_| Rejected("the package is not signed with Faro's Linux package key".into()))
}

/// Parse the compiled-in key (64 hex digits).
pub fn parse_key(hex: &str) -> Option<[u8; 32]> {
    let hex = hex.trim();
    if hex.len() != 64 {
        return None;
    }
    let mut out = [0u8; 32];
    for (i, b) in out.iter_mut().enumerate() {
        *b = u8::from_str_radix(hex.get(2 * i..2 * i + 2)?, 16).ok()?;
    }
    Some(out)
}

/// How the build writes a semver version for each format: a pre-release
/// joins with `~` for dpkg and rpm (which sort it before the release) and
/// with `_` for pacman, whose versions can't hold `-` or `~`. Build
/// metadata is dropped. `None` for a version that can't be written
/// (a pre-release holding `-`).
pub fn package_version_string(format: PackageFormat, semver: &str) -> Option<String> {
    let core = semver.split('+').next()?;
    let (release, pre) = match core.split_once('-') {
        Some((r, p)) => (r, Some(p)),
        None => (core, None),
    };
    let sep = match format {
        PackageFormat::Deb | PackageFormat::Rpm => '~',
        PackageFormat::Pacman => '_',
    };
    match pre {
        None => Some(release.to_owned()),
        Some(p) if p.contains('-') || p.is_empty() => None,
        Some(p) => Some(format!("{release}{sep}{p}")),
    }
}

/// What a package says about itself.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PackageInfo {
    pub name: String,
    /// The upstream version as written (no epoch, no release).
    pub version: String,
    pub arch: String,
}

/// Read name, version and architecture from a package of `format`.
pub fn read_info(format: PackageFormat, package: &[u8]) -> Result<PackageInfo, PackageError> {
    match format {
        PackageFormat::Deb => deb_info(package),
        PackageFormat::Rpm => rpm_info(package),
        PackageFormat::Pacman => pacman_info(package),
    }
}

/// The package must be Faro's, for `arch`, at the target version
/// `semver` (already above the installed one: the caller checks).
pub fn check_info(
    format: PackageFormat,
    info: &PackageInfo,
    semver: &str,
    arch: &str,
) -> Result<(), PackageError> {
    if info.name != PACKAGE_NAME {
        return Err(Rejected(format!(
            "the package is {:?}, not Faro's",
            info.name
        )));
    }
    let want_arch = format
        .arch_name(arch)
        .ok_or_else(|| Unconfirmed(format!("no package architecture for {arch}")))?;
    if info.arch != want_arch {
        return Err(Rejected(format!(
            "the package is for {}, not {want_arch}",
            info.arch
        )));
    }
    let want = package_version_string(format, semver)
        .ok_or_else(|| Unconfirmed(format!("version {semver} has no {format:?} form")))?;
    if info.version != want {
        return Err(Rejected(format!(
            "the package is version {}, but the update metadata says {want}",
            info.version
        )));
    }
    Ok(())
}

// ---- deb -------------------------------------------------------------------

/// Members of an `ar` archive: `(name, data)`.
fn ar_members(b: &[u8]) -> Result<Vec<(String, &[u8])>, PackageError> {
    const MAGIC: &[u8] = b"!<arch>\n";
    if !b.starts_with(MAGIC) {
        return Err(Rejected("the .deb is not an ar archive".into()));
    }
    let mut out = Vec::new();
    let mut i = MAGIC.len();
    while i + 60 <= b.len() {
        let h = &b[i..i + 60];
        if &h[58..60] != b"`\n" {
            return Err(Rejected("the .deb has a malformed member header".into()));
        }
        let name = String::from_utf8_lossy(&h[..16])
            .trim_end()
            .trim_end_matches('/')
            .to_owned();
        let size: usize = std::str::from_utf8(&h[48..58])
            .ok()
            .and_then(|s| s.trim().parse().ok())
            .ok_or_else(|| Rejected("the .deb has a malformed member size".into()))?;
        let start = i + 60;
        let end = start
            .checked_add(size)
            .filter(|e| *e <= b.len())
            .ok_or_else(|| Rejected("the .deb is truncated".into()))?;
        out.push((name, &b[start..end]));
        // Members are aligned to two bytes.
        i = end + (size % 2);
    }
    Ok(out)
}

/// A decompressing reader for a member or file by its name's extension.
fn decompress<'a>(name: &str, data: &'a [u8]) -> Result<Box<dyn Read + 'a>, PackageError> {
    if name.ends_with(".gz") {
        Ok(Box::new(flate2::read::GzDecoder::new(data)))
    } else if name.ends_with(".zst") {
        let d = ruzstd::decoding::StreamingDecoder::new(Cursor::new(data))
            .map_err(|e| Rejected(format!("the package's zstd stream is malformed: {e}")))?;
        Ok(Box::new(d))
    } else if name.ends_with(".tar") {
        Ok(Box::new(data))
    } else {
        Err(Unconfirmed(format!(
            "the package's {name} is compressed in a way Faro doesn't read"
        )))
    }
}

/// The contents of the tar entry `wanted` (`./control`, `.PKGINFO`).
fn tar_file(r: impl Read, wanted: &[&str]) -> Result<Option<String>, PackageError> {
    let mut ar = tar::Archive::new(r);
    let entries = ar
        .entries()
        .map_err(|e| Rejected(format!("the package's tar is malformed: {e}")))?;
    for e in entries {
        let mut e = e.map_err(|e| Rejected(format!("the package's tar is malformed: {e}")))?;
        let path = e
            .path()
            .map_err(|e| Rejected(format!("the package's tar is malformed: {e}")))?
            .to_string_lossy()
            .into_owned();
        if wanted.contains(&path.as_str()) {
            let mut s = String::new();
            e.by_ref()
                .take(MAX_METADATA)
                .read_to_string(&mut s)
                .map_err(|e| Rejected(format!("the package's metadata is unreadable: {e}")))?;
            return Ok(Some(s));
        }
    }
    Ok(None)
}

fn deb_info(b: &[u8]) -> Result<PackageInfo, PackageError> {
    let members = ar_members(b)?;
    if members.first().map(|(n, d)| (n.as_str(), *d)) != Some(("debian-binary", &b"2.0\n"[..])) {
        return Err(Rejected("the .deb is not a version 2.0 package".into()));
    }
    let (name, data) = members
        .iter()
        .find(|(n, _)| n.starts_with("control.tar"))
        .ok_or_else(|| Rejected("the .deb has no control archive".into()))?;
    if data.len() as u64 > MAX_METADATA {
        return Err(Rejected("the .deb's control archive is too large".into()));
    }
    let control = tar_file(decompress(name, data)?, &["./control", "control"])?
        .ok_or_else(|| Rejected("the .deb has no control file".into()))?;
    parse_deb_control(&control)
}

/// `Package`, `Version` (epoch and Debian revision removed) and
/// `Architecture` from a `control` file.
pub fn parse_deb_control(text: &str) -> Result<PackageInfo, PackageError> {
    let field = |k: &str| {
        text.lines()
            .find_map(|l| l.strip_prefix(k)?.strip_prefix(':'))
            .map(|v| v.trim().to_owned())
    };
    let name = field("Package").ok_or_else(|| Rejected("the .deb has no Package".into()))?;
    let full = field("Version").ok_or_else(|| Rejected("the .deb has no Version".into()))?;
    let arch =
        field("Architecture").ok_or_else(|| Rejected("the .deb has no Architecture".into()))?;
    let no_epoch = full.split_once(':').map_or(full.as_str(), |(_, v)| v);
    let version = no_epoch
        .rsplit_once('-')
        .map_or(no_epoch, |(v, _revision)| v)
        .to_owned();
    Ok(PackageInfo {
        name,
        version,
        arch,
    })
}

// ---- rpm -------------------------------------------------------------------

const RPM_LEAD_MAGIC: [u8; 4] = [0xed, 0xab, 0xee, 0xdb];
const RPM_HEADER_MAGIC: [u8; 3] = [0x8e, 0xad, 0xe8];
const RPMTAG_NAME: u32 = 1000;
const RPMTAG_VERSION: u32 = 1001;
const RPMTAG_ARCH: u32 = 1022;
const RPM_STRING: u32 = 6;

/// One header structure: its string tags, and where the next starts.
fn rpm_header(b: &[u8], at: usize) -> Result<(Vec<(u32, String)>, usize), PackageError> {
    let bad = || Rejected("the .rpm's header is malformed".into());
    let h = b.get(at..at + 16).ok_or_else(bad)?;
    if h[..3] != RPM_HEADER_MAGIC || h[3] != 1 {
        return Err(bad());
    }
    let be = |s: &[u8]| u32::from_be_bytes([s[0], s[1], s[2], s[3]]);
    let count = be(&h[8..12]) as usize;
    let size = be(&h[12..16]) as usize;
    if count > 10_000 || size as u64 > MAX_METADATA {
        return Err(bad());
    }
    let index = at + 16;
    let store = index + count * 16;
    let end = store
        .checked_add(size)
        .filter(|e| *e <= b.len())
        .ok_or_else(bad)?;
    let data = &b[store..end];
    let mut tags = Vec::new();
    for i in 0..count {
        let e = &b[index + i * 16..index + i * 16 + 16];
        let (tag, kind, offset) = (be(&e[0..4]), be(&e[4..8]), be(&e[8..12]) as usize);
        if kind == RPM_STRING && matches!(tag, RPMTAG_NAME | RPMTAG_VERSION | RPMTAG_ARCH) {
            let s = data.get(offset..).ok_or_else(bad)?;
            let len = s.iter().position(|c| *c == 0).ok_or_else(bad)?;
            tags.push((tag, String::from_utf8_lossy(&s[..len]).into_owned()));
        }
    }
    Ok((tags, end))
}

fn rpm_info(b: &[u8]) -> Result<PackageInfo, PackageError> {
    if b.len() < 96 || b[..4] != RPM_LEAD_MAGIC {
        return Err(Rejected("the .rpm has no rpm lead".into()));
    }
    // The signature header, padded to eight bytes, then the main header.
    let (_, sig_end) = rpm_header(b, 96)?;
    let main = sig_end.div_ceil(8) * 8;
    let (tags, _) = rpm_header(b, main)?;
    let get = |t: u32, what: &str| {
        tags.iter()
            .find(|(k, _)| *k == t)
            .map(|(_, v)| v.clone())
            .ok_or_else(|| Rejected(format!("the .rpm has no {what}")))
    };
    Ok(PackageInfo {
        name: get(RPMTAG_NAME, "name")?,
        version: get(RPMTAG_VERSION, "version")?,
        arch: get(RPMTAG_ARCH, "architecture")?,
    })
}

// ---- pacman ----------------------------------------------------------------

fn pacman_info(b: &[u8]) -> Result<PackageInfo, PackageError> {
    let text = tar_file(decompress(".zst", b)?, &[".PKGINFO"])?
        .ok_or_else(|| Rejected("the pacman package has no .PKGINFO".into()))?;
    parse_pkginfo(&text)
}

/// `pkgname`, `pkgver` (release removed) and `arch` from `.PKGINFO`.
pub fn parse_pkginfo(text: &str) -> Result<PackageInfo, PackageError> {
    let field = |k: &str| {
        text.lines().filter(|l| !l.starts_with('#')).find_map(|l| {
            let (key, v) = l.split_once('=')?;
            (key.trim() == k).then(|| v.trim().to_owned())
        })
    };
    let name = field("pkgname").ok_or_else(|| Rejected("no pkgname".into()))?;
    let full = field("pkgver").ok_or_else(|| Rejected("no pkgver".into()))?;
    let arch = field("arch").ok_or_else(|| Rejected("no arch".into()))?;
    let no_epoch = full.split_once(':').map_or(full.as_str(), |(_, v)| v);
    let version = no_epoch
        .rsplit_once('-')
        .map_or(no_epoch, |(v, _rel)| v)
        .to_owned();
    Ok(PackageInfo {
        name,
        version,
        arch,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::{Signer, SigningKey};

    fn tar_with(path: &str, body: &str) -> Vec<u8> {
        let mut b = tar::Builder::new(Vec::new());
        let mut h = tar::Header::new_gnu();
        h.set_size(body.len() as u64);
        h.set_mode(0o644);
        h.set_cksum();
        b.append_data(&mut h, path, body.as_bytes()).unwrap();
        b.into_inner().unwrap()
    }

    fn ar(members: &[(&str, &[u8])]) -> Vec<u8> {
        let mut out = b"!<arch>\n".to_vec();
        for (name, data) in members {
            let header = format!(
                "{:<16}{:<12}{:<6}{:<6}{:<8}{:<10}`\n",
                name,
                0,
                0,
                0,
                "100644",
                data.len()
            );
            assert_eq!(header.len(), 60);
            out.extend_from_slice(header.as_bytes());
            out.extend_from_slice(data);
            if !data.len().is_multiple_of(2) {
                out.push(b'\n');
            }
        }
        out
    }

    fn gz(b: &[u8]) -> Vec<u8> {
        use std::io::Write;
        let mut e = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
        e.write_all(b).unwrap();
        e.finish().unwrap()
    }

    fn deb(version: &str, arch: &str) -> Vec<u8> {
        let control = format!(
            "Package: faro\nVersion: {version}\nSection: admin\nArchitecture: {arch}\nMaintainer: x\nDescription: Faro\n"
        );
        let ctl = gz(&tar_with("./control", &control));
        ar(&[
            ("debian-binary", b"2.0\n"),
            ("control.tar.gz", &ctl),
            ("data.tar.gz", &gz(&tar_with("./usr/lib/faro/x", "x"))),
        ])
    }

    fn rpm(name: &str, version: &str, arch: &str) -> Vec<u8> {
        fn header(tags: &[(u32, &str)]) -> Vec<u8> {
            let mut store = Vec::new();
            let mut index = Vec::new();
            for (tag, v) in tags {
                index.extend_from_slice(&tag.to_be_bytes());
                index.extend_from_slice(&RPM_STRING.to_be_bytes());
                index.extend_from_slice(&(store.len() as u32).to_be_bytes());
                index.extend_from_slice(&1u32.to_be_bytes());
                store.extend_from_slice(v.as_bytes());
                store.push(0);
            }
            let mut h = vec![0x8e, 0xad, 0xe8, 1, 0, 0, 0, 0];
            h.extend_from_slice(&(tags.len() as u32).to_be_bytes());
            h.extend_from_slice(&(store.len() as u32).to_be_bytes());
            h.extend_from_slice(&index);
            h.extend_from_slice(&store);
            h
        }
        let mut out = vec![0u8; 96];
        out[..4].copy_from_slice(&RPM_LEAD_MAGIC);
        // A signature header of odd length, so the padding is exercised.
        out.extend_from_slice(&header(&[(1000, "sig")]));
        while !out.len().is_multiple_of(8) {
            out.push(0);
        }
        out.extend_from_slice(&header(&[
            (RPMTAG_NAME, name),
            (RPMTAG_VERSION, version),
            (1002, "1"),
            (RPMTAG_ARCH, arch),
        ]));
        out
    }

    #[test]
    fn versions_per_format() {
        use PackageFormat::*;
        assert_eq!(
            package_version_string(Deb, "0.6.1-beta.1").unwrap(),
            "0.6.1~beta.1"
        );
        assert_eq!(
            package_version_string(Rpm, "0.6.1-beta.1+g1").unwrap(),
            "0.6.1~beta.1"
        );
        assert_eq!(
            package_version_string(Pacman, "0.6.1-beta.1").unwrap(),
            "0.6.1_beta.1"
        );
        assert_eq!(package_version_string(Pacman, "1.2.3").unwrap(), "1.2.3");
        assert_eq!(package_version_string(Deb, "1.2.3-rc-1"), None);
    }

    #[test]
    fn debs_are_read_without_running_anything() {
        let info = read_info(PackageFormat::Deb, &deb("1:0.6.2~beta.1-1", "amd64")).unwrap();
        assert_eq!(
            info,
            PackageInfo {
                name: "faro".into(),
                version: "0.6.2~beta.1".into(),
                arch: "amd64".into()
            }
        );
        check_info(PackageFormat::Deb, &info, "0.6.2-beta.1", "x86_64").unwrap();
        assert!(matches!(
            check_info(PackageFormat::Deb, &info, "0.6.3-beta.1", "x86_64"),
            Err(Rejected(_))
        ));
        assert!(matches!(
            check_info(PackageFormat::Deb, &info, "0.6.2-beta.1", "aarch64"),
            Err(Rejected(_))
        ));
        assert!(matches!(
            read_info(PackageFormat::Deb, b"!<arch>\nshort"),
            Err(Rejected(_))
        ));
        assert!(read_info(PackageFormat::Deb, b"not a deb").is_err());
    }

    #[test]
    fn rpms_are_read_from_the_main_header() {
        let info = read_info(PackageFormat::Rpm, &rpm("faro", "0.7.0", "x86_64")).unwrap();
        assert_eq!(info.version, "0.7.0");
        check_info(PackageFormat::Rpm, &info, "0.7.0", "x86_64").unwrap();
        let other = read_info(PackageFormat::Rpm, &rpm("faro-evil", "0.7.0", "x86_64")).unwrap();
        assert!(matches!(
            check_info(PackageFormat::Rpm, &other, "0.7.0", "x86_64"),
            Err(Rejected(_))
        ));
        let mut cut = rpm("faro", "0.7.0", "x86_64");
        cut.truncate(cut.len() - 4);
        assert!(read_info(PackageFormat::Rpm, &cut).is_err());
    }

    #[test]
    fn pkginfo_and_control_fields() {
        let i = parse_pkginfo(
            "# Generated by makepkg\npkgname = faro\npkgbase = faro\npkgver = 0.6.1_beta.1-1\narch = x86_64\n",
        )
        .unwrap();
        assert_eq!(i.version, "0.6.1_beta.1");
        check_info(PackageFormat::Pacman, &i, "0.6.1-beta.1", "x86_64").unwrap();
        assert!(parse_pkginfo("pkgname = faro\n").is_err());
        assert!(parse_deb_control("Package: faro\n").is_err());
    }

    #[test]
    fn envelopes_must_be_signed_with_the_package_key() {
        let key = SigningKey::from_bytes(&[7u8; 32]);
        let other = SigningKey::from_bytes(&[8u8; 32]);
        let pkg = deb("0.6.2-1", "amd64");
        let sign = |k: &SigningKey, f: PackageFormat| {
            let msg = signed_message(f, blake3::hash(&pkg).as_bytes());
            k.sign(&msg).to_bytes()
        };
        let sealed = seal_envelope(PackageFormat::Deb, &sign(&key, PackageFormat::Deb), &pkg);
        let env = open_envelope(&sealed).unwrap();
        assert_eq!(env.format, PackageFormat::Deb);
        assert_eq!(env.package, &pkg[..]);
        let pubkey = key.verifying_key().to_bytes();
        verify_signature(&env, &pubkey).unwrap();
        // Another key, or a signature made for another format.
        let bad = seal_envelope(PackageFormat::Deb, &sign(&other, PackageFormat::Deb), &pkg);
        assert!(matches!(
            verify_signature(&open_envelope(&bad).unwrap(), &pubkey),
            Err(Rejected(_))
        ));
        let replay = seal_envelope(PackageFormat::Deb, &sign(&key, PackageFormat::Rpm), &pkg);
        assert!(verify_signature(&open_envelope(&replay).unwrap(), &pubkey).is_err());
        // A changed byte.
        let mut flipped = sealed.clone();
        let last = flipped.len() - 1;
        flipped[last] ^= 1;
        assert!(verify_signature(&open_envelope(&flipped).unwrap(), &pubkey).is_err());
        assert!(matches!(open_envelope(&pkg), Err(Rejected(_))));
        let hex: String = pubkey.iter().map(|b| format!("{b:02x}")).collect();
        assert_eq!(parse_key(&hex), Some(pubkey));
        assert_eq!(parse_key("zz"), None);
    }
}
