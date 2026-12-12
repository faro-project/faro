//! An administrator approves enrolling the computer through polkit
//! (LINUX.md §10.3): the action `org.faro-project.enroll`
//! (`installers/linux/org.faro-project.policy`, `auth_admin`, never kept),
//! checked with the agent's process as the subject and user interaction
//! allowed, so the session's polkit agent (GNOME Shell, KDE's agent, or on
//! sway one the member runs) asks for an administrator's password.
//!
//! **The subject** is the process on the other end of the enroll socket,
//! as the kernel reported it at accept: its pid and uid, and its start
//! time from `/proc/<pid>/stat`, which polkit compares so a recycled pid
//! can't stand in for it (`unix-process`). Newer polkit also takes a
//! pidfd; pid and start time work on every target, Ubuntu 22.04's polkit
//! 0.105 included.
//!
//! The service carries the subject from the connection to the approver in
//! the IPC request's `authorization` bytes, which the agent sends as zeros
//! on Linux and the service overwrites before anything reads them
//! ([`encode_subject`]): the approval is bound to the connection the
//! service is answering, never to what the agent said.
//!
//! Spike L10 (not run): whether every target's polkit substitutes
//! `$(faro.instance)` in the action's message from the call's details. The
//! design's fallback (a message naming no host, the host shown in Faro's
//! window just before) only needs the policy file changed.

/// The polkit action.
pub const ENROLL_ACTION: &str = crate::layout::POLKIT_ENROLL_ACTION;
/// The detail the action's message names (`$(faro.instance)`).
pub const INSTANCE_DETAIL: &str = "faro.instance";

/// The process polkit is asked about.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Subject {
    pub pid: u32,
    pub uid: u32,
    /// Clock ticks since boot at which the process started
    /// (`/proc/<pid>/stat` field 22); 0 lets polkit read it itself.
    pub start_time: u64,
}

const MAGIC: &[u8; 8] = b"FARO-PK1";

/// The subject in the request's 32 `authorization` bytes.
pub fn encode_subject(s: &Subject) -> [u8; 32] {
    let mut out = [0u8; 32];
    out[..8].copy_from_slice(MAGIC);
    out[8..12].copy_from_slice(&s.pid.to_le_bytes());
    out[12..16].copy_from_slice(&s.uid.to_le_bytes());
    out[16..24].copy_from_slice(&s.start_time.to_le_bytes());
    out
}

/// The subject [`encode_subject`] wrote, or `None` (zeros, or anything
/// else the service didn't write).
pub fn decode_subject(b: &[u8; 32]) -> Option<Subject> {
    if &b[..8] != MAGIC || b[24..].iter().any(|x| *x != 0) {
        return None;
    }
    let u32_at = |i: usize| u32::from_le_bytes([b[i], b[i + 1], b[i + 2], b[i + 3]]);
    let mut t = [0u8; 8];
    t.copy_from_slice(&b[16..24]);
    let s = Subject {
        pid: u32_at(8),
        uid: u32_at(12),
        start_time: u64::from_le_bytes(t),
    };
    (s.pid != 0).then_some(s)
}

/// The start time (field 22) from `/proc/<pid>/stat`. The second field,
/// the command name, is in parentheses and may hold spaces or `)`, so the
/// fields are counted after the last `)`.
pub fn parse_start_time(stat: &str) -> Option<u64> {
    let rest = &stat[stat.rfind(')')? + 1..];
    // After the name: field 3 (state) is the first; 22 is the 20th.
    rest.split_whitespace().nth(19)?.parse().ok()
}

/// Why polkit didn't say yes.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum PolkitError {
    /// Cancelled, refused, or not answered in time.
    #[error("no administrator approved")]
    NotAuthorized,
    /// The action is unknown (the policy file is missing), or there is no
    /// polkit authority or agent to ask.
    #[error("{0}")]
    Unavailable(String),
    #[error("{0}")]
    Failed(String),
}

#[cfg(target_os = "linux")]
pub use imp::{check_enroll, start_time};

#[cfg(target_os = "linux")]
mod imp {
    use super::{parse_start_time, PolkitError, Subject, ENROLL_ACTION, INSTANCE_DETAIL};
    use std::collections::HashMap;
    use std::time::Duration;
    use zbus::zvariant::Value;

    /// `CheckAuthorization`'s `AllowUserInteraction` flag.
    const ALLOW_USER_INTERACTION: u32 = 1;

    /// `/proc/<pid>/stat`'s start time, or 0 (polkit then reads it).
    pub fn start_time(pid: u32) -> u64 {
        std::fs::read_to_string(format!("/proc/{pid}/stat"))
            .ok()
            .and_then(|s| parse_start_time(&s))
            .unwrap_or(0)
    }

    /// Ask polkit whether `subject` may enroll the computer with the
    /// instance at `host`, letting the session's polkit agent ask for an
    /// administrator's password. Blocks until answered or `timeout`, after
    /// which the check is cancelled. Must not be called on a thread inside
    /// a tokio runtime (it runs its own).
    pub fn check_enroll(
        subject: Subject,
        host: &str,
        timeout: Duration,
    ) -> Result<(), PolkitError> {
        let host = host.to_owned();
        std::thread::scope(|s| {
            s.spawn(move || {
                let rt = tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()
                    .map_err(|e| PolkitError::Failed(e.to_string()))?;
                rt.block_on(check(subject, &host, timeout))
            })
            .join()
            .unwrap_or_else(|_| Err(PolkitError::Failed("the polkit check panicked".into())))
        })
    }

    async fn check(subject: Subject, host: &str, timeout: Duration) -> Result<(), PolkitError> {
        let conn = zbus::Connection::system()
            .await
            .map_err(|e| PolkitError::Unavailable(format!("no system bus: {e}")))?;
        let mut details_subject: HashMap<&str, Value<'_>> = HashMap::new();
        details_subject.insert("pid", Value::from(subject.pid));
        details_subject.insert("start-time", Value::from(subject.start_time));
        details_subject.insert("uid", Value::from(i32::try_from(subject.uid).unwrap_or(-1)));
        let polkit_subject = ("unix-process", details_subject);
        let mut details: HashMap<&str, &str> = HashMap::new();
        details.insert(INSTANCE_DETAIL, host);
        let cancel_id = format!("faro-enroll-{}-{}", subject.pid, subject.start_time);
        let args = (
            polkit_subject,
            ENROLL_ACTION,
            details,
            ALLOW_USER_INTERACTION,
            cancel_id.as_str(),
        );
        let call = conn.call_method(
            Some("org.freedesktop.PolicyKit1"),
            "/org/freedesktop/PolicyKit1/Authority",
            Some("org.freedesktop.PolicyKit1.Authority"),
            "CheckAuthorization",
            &args,
        );
        let reply = match tokio::time::timeout(timeout, call).await {
            Ok(r) => r,
            Err(_) => {
                let _ = conn
                    .call_method(
                        Some("org.freedesktop.PolicyKit1"),
                        "/org/freedesktop/PolicyKit1/Authority",
                        Some("org.freedesktop.PolicyKit1.Authority"),
                        "CancelCheckAuthorization",
                        &(cancel_id.as_str(),),
                    )
                    .await;
                return Err(PolkitError::NotAuthorized);
            }
        };
        let reply = reply.map_err(|e| match &e {
            zbus::Error::MethodError(name, _, _)
                if name.as_str().ends_with(".Cancelled")
                    || name.as_str().ends_with(".NotAuthorized") =>
            {
                PolkitError::NotAuthorized
            }
            zbus::Error::MethodError(name, _, _)
                if name.as_str().ends_with(".ServiceUnknown")
                    || name.as_str().ends_with(".Failed") =>
            {
                PolkitError::Unavailable(format!("polkit can't ask: {e}"))
            }
            _ => PolkitError::Failed(e.to_string()),
        })?;
        let (authorized, _challenge, _details): (bool, bool, HashMap<String, String>) = reply
            .body()
            .deserialize()
            .map_err(|e| PolkitError::Failed(format!("polkit's answer doesn't parse: {e}")))?;
        if authorized {
            Ok(())
        } else {
            Err(PolkitError::NotAuthorized)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn subjects_round_trip_and_zeros_are_none() {
        let s = Subject {
            pid: 4242,
            uid: 1000,
            start_time: 123_456_789,
        };
        assert_eq!(decode_subject(&encode_subject(&s)), Some(s));
        assert_eq!(decode_subject(&[0u8; 32]), None);
        let mut b = encode_subject(&s);
        b[31] = 1;
        assert_eq!(decode_subject(&b), None);
        let none = Subject { pid: 0, ..s };
        assert_eq!(decode_subject(&encode_subject(&none)), None);
    }

    #[test]
    fn start_time_is_field_22_after_the_name() {
        let stat = "4242 (faro (agent) x) S 1 4242 4242 0 -1 4194560 1234 0 0 0 5 3 0 0 20 0 4 0 987654 123456789 2000 18446744073709551615";
        assert_eq!(parse_start_time(stat), Some(987_654));
        assert_eq!(parse_start_time("garbage"), None);
        assert_eq!(parse_start_time("1 (x) S 1"), None);
    }
}
