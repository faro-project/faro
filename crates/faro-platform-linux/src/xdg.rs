//! Small files a Linux desktop describes itself with, parsed (LINUX.md
//! §11): an account's `xdg-user-dirs` (where its Desktop folder is),
//! `/etc/os-release` (which distribution this is) and the desktop files that
//! give an app its name ([`apps`]). The first two are pure: the callers read
//! the files with their own rules (a file in an account's home is read
//! without following links, as root).

use std::path::{Component, Path, PathBuf};

pub mod apps;

/// The account's Desktop folder from its `~/.config/user-dirs.dirs`
/// (`XDG_DESKTOP_DIR="$HOME/Desktop"`), inside `home`. `None` when the
/// file doesn't name one, names one outside the home (only `$HOME/...`
/// and absolute paths under `home` are taken), or names the home itself
/// (which `xdg-user-dirs` does when the folder is turned off).
pub fn desktop_dir(user_dirs: &str, home: &Path) -> Option<PathBuf> {
    let value = user_dirs.lines().find_map(|l| {
        let l = l.trim();
        if l.starts_with('#') {
            return None;
        }
        l.strip_prefix("XDG_DESKTOP_DIR=")
    })?;
    let value = value.trim().strip_prefix('"')?.strip_suffix('"')?;
    let path = if let Some(rest) = value.strip_prefix("$HOME") {
        let rest = rest.strip_prefix('/')?;
        home.join(rest)
    } else {
        PathBuf::from(value)
    };
    let rel = path.strip_prefix(home).ok()?;
    // No `..`, no `.`: a plain path below the home.
    if rel.as_os_str().is_empty() || !rel.components().all(|c| matches!(c, Component::Normal(_))) {
        return None;
    }
    Some(path)
}

/// A value from `/etc/os-release` (`PRETTY_NAME`, `ID`, `VERSION_ID`),
/// unquoted. Shell escapes inside quotes are undone for `\"`, `\\`, `\$`
/// and `` \` ``.
pub fn os_release_value(text: &str, key: &str) -> Option<String> {
    let raw = text
        .lines()
        .find_map(|l| l.trim().strip_prefix(key)?.strip_prefix('='))?;
    let raw = raw.trim();
    let inner = match raw.as_bytes().first() {
        Some(b'"') => raw.strip_prefix('"')?.strip_suffix('"')?,
        Some(b'\'') => return Some(raw.strip_prefix('\'')?.strip_suffix('\'')?.to_owned()),
        _ => raw,
    };
    let mut out = String::with_capacity(inner.len());
    let mut chars = inner.chars();
    while let Some(c) = chars.next() {
        if c == '\\' {
            match chars.next() {
                Some(n @ ('"' | '\\' | '$' | '`')) => out.push(n),
                Some(n) => {
                    out.push('\\');
                    out.push(n);
                }
                None => out.push('\\'),
            }
        } else {
            out.push(c);
        }
    }
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn desktop_folder_from_user_dirs() {
        let home = Path::new("/home/sam");
        let dirs = "# written by xdg-user-dirs-update\nXDG_DESKTOP_DIR=\"$HOME/Schreibtisch\"\nXDG_DOWNLOAD_DIR=\"$HOME/Downloads\"\n";
        assert_eq!(
            desktop_dir(dirs, home),
            Some(PathBuf::from("/home/sam/Schreibtisch"))
        );
        let abs = "XDG_DESKTOP_DIR=\"/home/sam/Desk top\"\n";
        assert_eq!(
            desktop_dir(abs, home),
            Some(PathBuf::from("/home/sam/Desk top"))
        );
        // Turned off, outside the home, climbing out, missing.
        for bad in [
            "XDG_DESKTOP_DIR=\"$HOME/\"\n",
            "XDG_DESKTOP_DIR=\"$HOME\"\n",
            "XDG_DESKTOP_DIR=\"/etc\"\n",
            "XDG_DESKTOP_DIR=\"$HOME/../other\"\n",
            "XDG_DESKTOP_DIR=$HOME/Desktop\n",
            "# XDG_DESKTOP_DIR=\"$HOME/Desktop\"\n",
            "",
        ] {
            assert_eq!(desktop_dir(bad, home), None, "{bad}");
        }
    }

    #[test]
    fn os_release_values() {
        let text = "NAME=\"Fedora Linux\"\nVERSION_ID=42\nID=fedora\nPRETTY_NAME=\"Fedora Linux 42 (Workstation \\\"Edition\\\")\"\nVARIANT='Work station'\n";
        assert_eq!(os_release_value(text, "ID").as_deref(), Some("fedora"));
        assert_eq!(os_release_value(text, "VERSION_ID").as_deref(), Some("42"));
        assert_eq!(
            os_release_value(text, "PRETTY_NAME").as_deref(),
            Some("Fedora Linux 42 (Workstation \"Edition\")")
        );
        assert_eq!(
            os_release_value(text, "VARIANT").as_deref(),
            Some("Work station")
        );
        assert_eq!(
            os_release_value(text, "NAME").as_deref(),
            Some("Fedora Linux")
        );
        assert_eq!(os_release_value(text, "BUILD_ID"), None);
    }
}
