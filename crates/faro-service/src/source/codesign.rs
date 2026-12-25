//! Verifying the connecting agent binary's code signature (ARCHITECTURE.md
//! §3.1: "peer-credential checks and verification of the connecting
//! binary's code signature").
//!
//! A uid check alone is not enough: every process the session user runs has
//! that uid, so without this check about twenty lines of user code can
//! connect, say `Hello`, and feed the service forged session state ("the
//! system is asleep") while the real agent is locked out. With it, only a
//! binary whose signature satisfies the configured **designated
//! requirement** (`ipc.agent_requirement`, for example
//! `anchor apple generic and identifier "org.faro-project.agent" and certificate
//! leaf[subject.OU] = "<TEAMID>"`) is accepted.
//!
//! **macOS.** The check runs in the `faro-ipc`
//! [`PeerVerifier`](faro_ipc::PeerVerifier), once, at accept, before a byte
//! is read from the peer. It names the process by the **audit token** the
//! kernel reports for the socket's peer (`LOCAL_PEERTOKEN`), not by pid,
//! so a pid recycled between the read and the check can't stand in for
//! it. Beyond the requirement, the process must run with the **hardened
//! runtime**, not be debuggable or debugged, and have none of the
//! entitlements that let other code in
//! ([`faro_platform_macos::codesign::SigningInfo::injection_risk`]):
//! otherwise the user could load code of their own into a genuinely
//! signed agent, and it would pass.
//!
//! What this does **not** do is bind the connection to that process for
//! its lifetime. The kernel answers `LOCAL_PEERTOKEN` at the time it is
//! asked, and a socket descriptor can be passed to or inherited by
//! another process; nothing is checked again afterwards, and the
//! `Hello.pid` cross-check compares against the same kernel answer. So
//! the signature raises the bar (an agent has to be Faro's signed,
//! hardened program when it connects) rather than being the boundary.
//! The service treats everything an admitted agent says as its word
//! (ARCHITECTURE.md §3.1): strings are bounded, only agent-observable
//! tamper signals are taken, captures are timed, and agent absence is
//! accumulated. Nothing pins a minimum agent version either. A channel
//! with a per-message audit token (XPC) would close the gap; it is not
//! built.
//!
//! **Windows** checks the Authenticode signature of the process image behind
//! the pipe client's pid (`faro_platform_windows::authenticode::
//! verify_process`) against a `subject="..."[; sha256=...]` requirement
//! ([`faro_platform_windows::SignerRequirement`]). The account check is
//! done first and comes from the connection itself; the pid is only as good
//! as pid reuse allows (see `faro_ipc::peer`).
//!
//! macOS and Windows only: IMA / package-manager checks (Linux) are not
//! implemented, so on Linux a configured requirement rejects every peer
//! rather than being silently ignored.

use faro_ipc::PeerInfo;

/// Why a peer's code signature was not accepted.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum CodeSignError {
    #[error("the designated requirement is not valid (OSStatus {0})")]
    BadRequirement(i32),
    #[error("the kernel did not report the peer's audit token")]
    NoAuditToken,
    #[error("cannot locate the peer's code (OSStatus {0})")]
    NoGuest(i32),
    #[error(
        "the peer's code signature is invalid or does not satisfy the requirement (OSStatus {0})"
    )]
    Rejected(i32),
    #[error("Core Foundation allocation failed")]
    Alloc,
    /// macOS: the peer satisfies the requirement, but other code could be
    /// running inside it.
    #[error("the peer's code signature satisfies the requirement, but {0}")]
    OpenToInjection(String),
    #[error("code-signature verification is not implemented on this operating system")]
    Unsupported,
    /// Windows: the requirement text does not parse.
    #[error("{0}")]
    BadWindowsRequirement(String),
    /// Windows: the OS did not report the client's pid.
    #[error("the OS did not report the peer's process id")]
    NoPid,
    /// Windows: the process image is not signed as required.
    #[error("{0}")]
    NotSigned(String),
}

/// Check that `requirement` parses as a designated requirement, so a typo
/// in the config fails at start rather than locking out every agent.
pub fn check_requirement(requirement: &str) -> Result<(), CodeSignError> {
    imp::check_requirement(requirement)
}

/// Verify that the process behind `peer` is validly signed and satisfies
/// `requirement`.
pub fn verify_peer(peer: &PeerInfo, requirement: &str) -> Result<(), CodeSignError> {
    imp::verify_peer(peer, requirement)
}

#[cfg(target_os = "macos")]
mod imp {
    use super::CodeSignError;
    use faro_ipc::PeerInfo;
    use faro_platform_macos::codesign::{Guest, Requirement, SecError};

    fn requirement(text: &str) -> Result<Requirement, CodeSignError> {
        Requirement::parse(text).map_err(|e| match e {
            SecError::Alloc => CodeSignError::Alloc,
            SecError::Status(s) => CodeSignError::BadRequirement(s),
        })
    }

    pub(super) fn check_requirement(text: &str) -> Result<(), CodeSignError> {
        requirement(text).map(drop)
    }

    pub(super) fn verify_peer(peer: &PeerInfo, text: &str) -> Result<(), CodeSignError> {
        let token = peer.macos_audit_token.ok_or(CodeSignError::NoAuditToken)?;
        let req = requirement(text)?;
        let guest = Guest::by_audit_token(&token).map_err(|e| match e {
            SecError::Alloc => CodeSignError::Alloc,
            SecError::Status(s) => CodeSignError::NoGuest(s),
        })?;
        guest
            .check(Some(&req))
            .map_err(|e| CodeSignError::Rejected(e.status()))?;
        // The requirement language can't say "hardened runtime", and
        // without it the user could load code of their own into the signed
        // agent (`DYLD_INSERT_LIBRARIES`, a debugger), which would then pass
        // the check above. So the flags are checked here.
        let info = guest
            .signing_info()
            .map_err(|e| CodeSignError::Rejected(e.status()))?;
        match info.injection_risk() {
            Some(why) => Err(CodeSignError::OpenToInjection(why)),
            None => Ok(()),
        }
    }
}

#[cfg(windows)]
mod imp {
    use super::CodeSignError;
    use faro_ipc::PeerInfo;
    use faro_platform_windows::authenticode::{verify_process_with, Fetch, SignerRequirement};

    pub(super) fn check_requirement(text: &str) -> Result<(), CodeSignError> {
        SignerRequirement::parse(text)
            .map(|_| ())
            .map_err(|e| CodeSignError::BadWindowsRequirement(e.to_string()))
    }

    pub(super) fn verify_peer(peer: &PeerInfo, text: &str) -> Result<(), CodeSignError> {
        let req = SignerRequirement::parse(text)
            .map_err(|e| CodeSignError::BadWindowsRequirement(e.to_string()))?;
        let pid = peer.pid.ok_or(CodeSignError::NoPid)?;
        // Cache-only revocation: this runs for every agent connection.
        verify_process_with(pid, &req, Fetch::CacheOnly)
            .map(|_| ())
            .map_err(|e| CodeSignError::NotSigned(e.to_string()))
    }
}

#[cfg(not(any(target_os = "macos", windows)))]
mod imp {
    use super::CodeSignError;
    use faro_ipc::PeerInfo;

    pub(super) fn check_requirement(_text: &str) -> Result<(), CodeSignError> {
        Err(CodeSignError::Unsupported)
    }

    pub(super) fn verify_peer(_peer: &PeerInfo, _text: &str) -> Result<(), CodeSignError> {
        Err(CodeSignError::Unsupported)
    }
}

#[cfg(all(test, target_os = "macos"))]
mod tests {
    use super::*;
    use faro_ipc::{BindOptions, IpcClient, IpcServer};
    use std::sync::{Arc, Mutex};

    /// The credentials of a real socket peer: this test process.
    async fn own_peer_info() -> PeerInfo {
        // Private, whatever the umask: the socket checks refuse a group-writable
        // directory, and tempfile leaves the mode to the umask (002 on many Linux
        // accounts).
        let dir = tempfile::Builder::new()
            .permissions(std::os::unix::fs::PermissionsExt::from_mode(0o700))
            .tempdir()
            .unwrap();
        let sock = dir.path().join("cs.sock");
        let seen = Arc::new(Mutex::new(None));
        let seen2 = seen.clone();
        let server = IpcServer::bind_with(
            &sock,
            BindOptions::default(),
            move |p: &PeerInfo| -> faro_ipc::Result<()> {
                *seen2.lock().unwrap() = Some(p.clone());
                Ok(())
            },
        )
        .unwrap();
        let (_c, s) = tokio::join!(IpcClient::connect(&sock), server.accept());
        s.unwrap();
        let p = seen.lock().unwrap().take();
        p.unwrap()
    }

    #[test]
    fn requirement_syntax_is_checked() {
        check_requirement("anchor apple generic").unwrap();
        assert!(matches!(
            check_requirement("this is not a requirement"),
            Err(CodeSignError::BadRequirement(_))
        ));
    }

    #[tokio::test]
    async fn peer_must_satisfy_the_requirement() {
        let peer = own_peer_info().await;
        assert!(peer.macos_audit_token.is_some());
        // The test binary is (at most) ad-hoc signed by the linker, so a
        // Developer ID team requirement must refuse it.
        let team = "anchor apple generic and certificate leaf[subject.OU] = \"ZZZZZZZZZZ\"";
        assert!(matches!(
            verify_peer(&peer, team),
            Err(CodeSignError::Rejected(_))
        ));
        // Without an audit token there is nothing to pin: refused.
        let no_token = PeerInfo {
            macos_audit_token: None,
            ..peer.clone()
        };
        assert_eq!(
            verify_peer(&no_token, "anchor apple generic"),
            Err(CodeSignError::NoAuditToken)
        );
        // On Apple silicon every binary carries at least a linker ad-hoc
        // signature, which satisfies the trivial requirement: the lookup by
        // audit token itself works. The test binary has no hardened
        // runtime, so it is still refused.
        #[cfg(target_arch = "aarch64")]
        match verify_peer(&peer, "always") {
            Err(CodeSignError::OpenToInjection(why)) => assert!(why.contains("hardened runtime")),
            other => panic!("{other:?}"),
        }
    }

    /// Where [`signed_child_connects`] connects when it runs as the child
    /// of [`a_signed_peer_with_the_hardened_runtime_is_accepted`].
    const CHILD_SOCKET: &str = "FARO_CODESIGN_TEST_SOCKET";

    /// Not a test of its own: the body of the signed child process.
    #[test]
    #[ignore = "run only as the child of a_signed_peer_with_the_hardened_runtime_is_accepted"]
    fn signed_child_connects() {
        let Some(path) = std::env::var_os(CHILD_SOCKET) else {
            return;
        };
        let _s = std::os::unix::net::UnixStream::connect(path).unwrap();
        std::thread::sleep(std::time::Duration::from_secs(5));
    }

    /// #249: the positive case. A copy of this test binary, signed ad hoc
    /// with the hardened runtime and an identifier of its own, connects;
    /// a requirement naming that identifier accepts it, and one naming the
    /// agent's refuses it. (`codesign` signs the copy in a temporary
    /// folder; nothing on the system changes.)
    #[tokio::test]
    async fn a_signed_peer_with_the_hardened_runtime_is_accepted() {
        let dir = tempfile::Builder::new()
            .permissions(std::os::unix::fs::PermissionsExt::from_mode(0o700))
            .tempdir()
            .unwrap();
        let exe = dir.path().join("signed-child");
        std::fs::copy(std::env::current_exe().unwrap(), &exe).unwrap();
        let signed = std::process::Command::new("/usr/bin/codesign")
            .args(["--force", "--sign", "-", "--options", "runtime"])
            .args(["--identifier", "org.faro-project.test.signed-child"])
            .arg(&exe)
            .output()
            .unwrap();
        assert!(signed.status.success(), "{signed:?}");

        let sock = dir.path().join("cs.sock");
        let seen = Arc::new(Mutex::new(None));
        let seen2 = seen.clone();
        let server = IpcServer::bind_with(
            &sock,
            BindOptions::default(),
            move |p: &PeerInfo| -> faro_ipc::Result<()> {
                *seen2.lock().unwrap() = Some(p.clone());
                Ok(())
            },
        )
        .unwrap();
        let mut child = std::process::Command::new(&exe)
            .args([
                "--exact",
                "source::codesign::tests::signed_child_connects",
                "--include-ignored",
                "--test-threads=1",
            ])
            .env(CHILD_SOCKET, &sock)
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .spawn()
            .unwrap();
        let accepted =
            tokio::time::timeout(std::time::Duration::from_secs(30), server.accept()).await;
        let peer = seen.lock().unwrap().take();
        let checks = peer.map(|peer| {
            (
                verify_peer(&peer, "identifier \"org.faro-project.test.signed-child\""),
                verify_peer(&peer, "identifier \"org.faro-project.agent\""),
            )
        });
        let _ = child.kill();
        let _ = child.wait();
        accepted.expect("the child connects").unwrap();
        let (ours, agents) = checks.expect("peer credentials");
        assert_eq!(ours, Ok(()));
        assert!(
            matches!(agents, Err(CodeSignError::Rejected(_))),
            "{agents:?}"
        );
    }
}
