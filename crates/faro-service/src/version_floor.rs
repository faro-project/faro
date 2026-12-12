//! The version floor (LINUX.md §12.3, decided for Linux first): the
//! highest client version that has run here, kept in the state directory.
//! The updater never goes down, but root can install an older package by
//! hand (`apt install ./old.deb`, `dnf downgrade`, `pacman -U`). At start
//! the service compares its own version with the recorded one and reports
//! a lower one as an `integrity_failure`
//! (`client version went down: 0.6.0 → 0.5.0`). Nothing in the protocol
//! changes: it is a component string.
//!
//! The record is only raised, never lowered, so the report is made at
//! every start until the version is back at or above the floor.

use crate::state::{StateDir, StateError};
use faro_update::Version;
use serde::{Deserialize, Serialize};
use std::cmp::Ordering;

/// The record, in the state directory.
pub const FLOOR_FILE: &str = "version-floor.json";

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct Floor {
    highest: Version,
}

/// What [`judge`] decided.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Judged {
    /// The integrity failure to report, if the running version is lower.
    pub went_down: Option<String>,
    /// What to record (the higher of the two).
    pub record: Version,
}

/// Compare the running version with the recorded highest one.
pub fn judge(highest: Option<&Version>, running: &Version) -> Judged {
    match highest {
        Some(h) if running.cmp_precedence(h) == Ordering::Less => Judged {
            went_down: Some(format!("client version went down: {h} → {running}")),
            record: h.clone(),
        },
        Some(h) if running.cmp_precedence(h) == Ordering::Equal => Judged {
            went_down: None,
            record: h.clone(),
        },
        _ => Judged {
            went_down: None,
            record: running.clone(),
        },
    }
}

/// Read the record, judge `running`, raise the record if needed, and
/// return the integrity failure to report. A record that can't be read is
/// replaced (and says so in the log): the floor then starts again from
/// this version.
pub fn check(dir: &StateDir, running: &Version) -> Result<Option<String>, StateError> {
    let highest = match dir.read_json::<Floor>(FLOOR_FILE) {
        Ok(f) => f.map(|f| f.highest),
        Err(StateError::Corrupt { reason, .. }) => {
            tracing::warn!(%reason, "the version floor record is unreadable; starting it again");
            None
        }
        Err(e) => return Err(e),
    };
    let judged = judge(highest.as_ref(), running);
    if highest.as_ref() != Some(&judged.record) {
        dir.write_json(
            FLOOR_FILE,
            &Floor {
                highest: judged.record,
            },
        )?;
    }
    Ok(judged.went_down)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn v(s: &str) -> Version {
        Version::parse(s).unwrap()
    }

    #[test]
    fn only_a_lower_version_is_reported() {
        assert_eq!(judge(None, &v("0.6.0")).went_down, None);
        assert_eq!(judge(None, &v("0.6.0")).record, v("0.6.0"));
        let up = judge(Some(&v("0.6.0")), &v("0.7.0-beta.1"));
        assert_eq!((up.went_down, up.record), (None, v("0.7.0-beta.1")));
        let same = judge(Some(&v("0.6.0")), &v("0.6.0+build.2"));
        assert_eq!(same.went_down, None);
        let down = judge(Some(&v("0.6.0")), &v("0.6.0-beta.3"));
        assert_eq!(
            down.went_down.as_deref(),
            Some("client version went down: 0.6.0 → 0.6.0-beta.3")
        );
        assert_eq!(down.record, v("0.6.0"));
    }

    #[test]
    fn the_record_is_only_raised() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = StateDir::open(tmp.path().join("state")).unwrap();
        assert_eq!(check(&dir, &v("0.6.0")).unwrap(), None);
        assert_eq!(check(&dir, &v("0.7.0")).unwrap(), None);
        let down = check(&dir, &v("0.5.0")).unwrap();
        assert_eq!(
            down.as_deref(),
            Some("client version went down: 0.7.0 → 0.5.0")
        );
        // Reported again at the next start: the record stays 0.7.0.
        assert!(check(&dir, &v("0.5.0")).unwrap().is_some());
        assert_eq!(check(&dir, &v("0.7.0")).unwrap(), None);
    }
}
