//! Keeping other code out of the agent's process (ARCHITECTURE.md §3.3
//! "Windows", issue #219).
//!
//! The agent runs as the member, with a message loop and COM, and code
//! inside its pid is code the service admits: anything loaded into it could
//! hand the service innocuous frames. Its process DACL already denies the
//! member the rights to write to it or start threads in it
//! ([`crate::service`]), but Windows also loads DLLs into a process on its
//! own: global window hooks, AppInit DLLs, legacy IMEs, per-user COM
//! registrations, DLLs planted next to what it loads. Two layers close those:
//!
//! * **At creation** ([`CREATION_MITIGATIONS`], set by the service with
//!   `PROC_THREAD_ATTRIBUTE_MITIGATION_POLICY`): extension points disabled
//!   (AppInit DLLs, legacy IMEs, Winsock LSPs, window hooks), no images
//!   from remote shares or with a low integrity label, and `System32`
//!   searched before the program's own folder. They are in force before
//!   the first instruction of the agent runs.
//! * **At start** ([`lock_down_agent`], the first thing `faro-agent run`
//!   does): the same again, for an agent started some other way (a
//!   development run), and the default DLL search limited to `System32`
//!   and the program's folder.
//!
//! **No signature policy.** Allowing only Microsoft-signed images
//! (`MicrosoftSignedOnly`, or `BLOCK_NON_MICROSOFT_BINARIES` at creation)
//! would also block the user-mode parts of graphics drivers, which are
//! WHQL-signed and which Desktop Duplication loads, so captures would fall
//! back to GDI on most computers. The policy's `MitigationOptIn` bit, which
//! the documentation describes as Microsoft, Store or WHQL, was tried: on
//! Windows Server 2025 it lets an unsigned image load, so it does nothing
//! on its own. A member's own DLL can therefore still be loaded by
//! something that loads DLLs by registration.
//!
//! COM is the main such way in: an in-process server is looked up in the
//! member's own registry hive first, so a `CoCreateInstance` would load
//! whatever DLL the member registered for that class. The UI Automation
//! client is therefore created straight from `System32\UIAutomationCore.dll`
//! (`crate::browser`), and the shell (opening links and folders, the UAC
//! prompt) runs in other processes (`crate::ui`). What is left is a class
//! some part of Windows creates inside the agent on its own (text services
//! in an edit box, for example), which a member could re-register.

use windows::Win32::System::LibraryLoader::{
    SetDefaultDllDirectories, LOAD_LIBRARY_SEARCH_DEFAULT_DIRS,
};
use windows::Win32::System::Threading::{
    DeleteProcThreadAttributeList, InitializeProcThreadAttributeList,
    ProcessExtensionPointDisablePolicy, ProcessImageLoadPolicy, SetProcessMitigationPolicy,
    UpdateProcThreadAttribute, LPPROC_THREAD_ATTRIBUTE_LIST, PROCESS_MITIGATION_POLICY,
    PROC_THREAD_ATTRIBUTE_MITIGATION_POLICY,
};

/// `PROCESS_CREATION_MITIGATION_POLICY_EXTENSION_POINT_DISABLE_ALWAYS_ON`.
const EXTENSION_POINT_DISABLE: u64 = 1 << 32;
/// `PROCESS_CREATION_MITIGATION_POLICY_IMAGE_LOAD_NO_REMOTE_ALWAYS_ON`.
const IMAGE_LOAD_NO_REMOTE: u64 = 1 << 52;
/// `PROCESS_CREATION_MITIGATION_POLICY_IMAGE_LOAD_NO_LOW_LABEL_ALWAYS_ON`.
const IMAGE_LOAD_NO_LOW_LABEL: u64 = 1 << 56;
/// `PROCESS_CREATION_MITIGATION_POLICY_IMAGE_LOAD_PREFER_SYSTEM32_ALWAYS_ON`.
const IMAGE_LOAD_PREFER_SYSTEM32: u64 = 1 << 60;

/// The mitigations the service starts the agent with (the first of the two
/// `DWORD64`s of `PROC_THREAD_ATTRIBUTE_MITIGATION_POLICY`; the second, for
/// newer policies, is zero). See the module docs.
pub const CREATION_MITIGATIONS: [u64; 2] = [
    EXTENSION_POINT_DISABLE
        | IMAGE_LOAD_NO_REMOTE
        | IMAGE_LOAD_NO_LOW_LABEL
        | IMAGE_LOAD_PREFER_SYSTEM32,
    0,
];

/// A process-thread attribute list holding [`CREATION_MITIGATIONS`], for
/// `STARTUPINFOEXW::lpAttributeList` with `EXTENDED_STARTUPINFO_PRESENT`.
/// It must outlive the `CreateProcess*` call it is passed to.
pub struct MitigationAttributes {
    /// The opaque list, in 8-byte-aligned storage.
    buf: Vec<u64>,
    /// What the list points at: it must stay put while the list is used.
    policy: Box<[u64; 2]>,
}

impl MitigationAttributes {
    pub fn new() -> windows::core::Result<Self> {
        let mut size = 0usize;
        // SAFETY: the documented size query (fails with
        // ERROR_INSUFFICIENT_BUFFER, setting `size`).
        let _ = unsafe { InitializeProcThreadAttributeList(None, 1, None, &mut size) };
        let mut buf = vec![0u64; size.div_ceil(8).max(1)];
        let list = LPPROC_THREAD_ATTRIBUTE_LIST(buf.as_mut_ptr().cast());
        // SAFETY: `buf` holds at least `size` bytes.
        unsafe { InitializeProcThreadAttributeList(Some(list), 1, None, &mut size) }?;
        let policy = Box::new(CREATION_MITIGATIONS);
        // SAFETY: an initialized list with room for one attribute; the value
        // is the policy box, which lives as long as the list.
        let set = unsafe {
            UpdateProcThreadAttribute(
                list,
                0,
                PROC_THREAD_ATTRIBUTE_MITIGATION_POLICY as usize,
                Some(policy.as_ptr().cast()),
                std::mem::size_of::<[u64; 2]>(),
                None,
                None,
            )
        };
        let attrs = MitigationAttributes { buf, policy };
        set?;
        Ok(attrs)
    }

    /// The list, for `STARTUPINFOEXW::lpAttributeList`.
    pub fn list(&mut self) -> LPPROC_THREAD_ATTRIBUTE_LIST {
        let _ = &self.policy;
        LPPROC_THREAD_ATTRIBUTE_LIST(self.buf.as_mut_ptr().cast())
    }
}

impl Drop for MitigationAttributes {
    fn drop(&mut self) {
        // SAFETY: initialized in `new` (deleting a list whose update failed
        // is fine), deleted once.
        unsafe { DeleteProcThreadAttributeList(self.list()) };
    }
}

/// `PROCESS_MITIGATION_EXTENSION_POINT_DISABLE_POLICY.DisableExtensionPoints`.
const DISABLE_EXTENSION_POINTS: u32 = 1;
/// `PROCESS_MITIGATION_IMAGE_LOAD_POLICY`: `NoRemoteImages`,
/// `NoLowMandatoryLabelImages`, `PreferSystem32Images`.
const IMAGE_LOAD: u32 = 0b111;

/// Which part of [`lock_down_agent`] failed.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("{what}: {error}")]
pub struct LockDownError {
    pub what: &'static str,
    pub error: String,
}

/// Turn on the agent's in-process mitigations (see the module docs). Call
/// it first thing, before any window, COM or other DLL is set up. Each
/// policy is tried even if another failed; the failures are returned for
/// the log. They can only be turned on, never off again, for the life of
/// the process.
pub fn lock_down_agent() -> Vec<LockDownError> {
    let mut failed = Vec::new();
    let mut set = |what: &'static str, policy: PROCESS_MITIGATION_POLICY, flags: u32| {
        // SAFETY: each of these policies is one DWORD of flags, passed by
        // pointer with its size.
        let r = unsafe {
            SetProcessMitigationPolicy(
                policy,
                (&raw const flags).cast(),
                std::mem::size_of::<u32>(),
            )
        };
        if let Err(e) = r {
            failed.push(LockDownError {
                what,
                error: e.to_string(),
            });
        }
    };
    set(
        "extension points",
        ProcessExtensionPointDisablePolicy,
        DISABLE_EXTENSION_POINTS,
    );
    set("image loads", ProcessImageLoadPolicy, IMAGE_LOAD);
    // SAFETY: a flags-only call.
    if let Err(e) = unsafe { SetDefaultDllDirectories(LOAD_LIBRARY_SEARCH_DEFAULT_DIRS) } {
        failed.push(LockDownError {
            what: "DLL search path",
            error: e.to_string(),
        });
    }
    failed
}

#[cfg(test)]
mod tests {
    use super::*;
    use windows::core::HSTRING;
    use windows::Win32::System::Threading::{GetCurrentProcess, GetProcessMitigationPolicy};

    /// Set in the child process `lock_down_turns_the_policies_on` starts.
    const CHILD: &str = "FARO_HARDEN_TEST_CHILD";

    fn policy(process: windows::Win32::Foundation::HANDLE, p: PROCESS_MITIGATION_POLICY) -> u32 {
        let mut flags = 0u32;
        // SAFETY: a DWORD buffer for a one-DWORD policy.
        unsafe { GetProcessMitigationPolicy(process, p, (&raw mut flags).cast(), 4) }.unwrap();
        flags
    }

    /// Runs only in the child (the policies can't be undone, so the test
    /// process itself must not get them).
    #[test]
    #[ignore = "started by lock_down_turns_the_policies_on"]
    fn lock_down_child() {
        if std::env::var_os(CHILD).is_none() {
            return;
        }
        let failed = lock_down_agent();
        assert!(failed.is_empty(), "{failed:?}");
        // SAFETY: the pseudo-handle of this process.
        let me = unsafe { GetCurrentProcess() };
        assert_eq!(
            policy(me, ProcessExtensionPointDisablePolicy) & DISABLE_EXTENSION_POINTS,
            DISABLE_EXTENSION_POINTS
        );
        assert_eq!(policy(me, ProcessImageLoadPolicy) & IMAGE_LOAD, IMAGE_LOAD);
        // Windows' own DLLs still load.
        // SAFETY: a System32 DLL by name; kept loaded.
        let uia = unsafe {
            windows::Win32::System::LibraryLoader::LoadLibraryExW(
                &HSTRING::from("UIAutomationCore.dll"),
                None,
                windows::Win32::System::LibraryLoader::LOAD_LIBRARY_SEARCH_SYSTEM32,
            )
        };
        assert!(uia.is_ok(), "a Windows DLL must still load: {uia:?}");
    }

    /// #219: `lock_down_agent` turns the policies on in a running process.
    #[test]
    fn lock_down_turns_the_policies_on() {
        let exe = std::env::current_exe().unwrap();
        let out = std::process::Command::new(&exe)
            .args([
                "--exact",
                "harden::tests::lock_down_child",
                "--ignored",
                "--nocapture",
            ])
            .env(CHILD, "1")
            .output()
            .unwrap();
        let text = String::from_utf8_lossy(&out.stdout);
        assert!(
            out.status.success() && text.contains("1 passed"),
            "{text}\n{}",
            String::from_utf8_lossy(&out.stderr)
        );
    }

    /// The attributes the service starts the agent with are accepted, and
    /// the child really has them.
    #[test]
    fn a_process_started_with_the_attributes_has_the_mitigations() {
        use windows::Win32::Foundation::CloseHandle;
        use windows::Win32::System::Threading::{
            CreateProcessW, TerminateProcess, CREATE_NO_WINDOW, CREATE_SUSPENDED,
            EXTENDED_STARTUPINFO_PRESENT, PROCESS_INFORMATION, STARTUPINFOEXW,
        };
        let mut attrs = MitigationAttributes::new().unwrap();
        let si = STARTUPINFOEXW {
            StartupInfo: windows::Win32::System::Threading::STARTUPINFOW {
                cb: std::mem::size_of::<STARTUPINFOEXW>() as u32,
                ..Default::default()
            },
            lpAttributeList: attrs.list(),
        };
        let app = HSTRING::from(format!(
            r"{}\System32\cmd.exe",
            crate::tamper::system_root()
        ));
        let mut pi = PROCESS_INFORMATION::default();
        // SAFETY: valid strings and structures that outlive the call; the
        // child is created suspended and terminated below.
        unsafe {
            CreateProcessW(
                &app,
                None,
                None,
                None,
                false,
                CREATE_SUSPENDED | CREATE_NO_WINDOW | EXTENDED_STARTUPINFO_PRESENT,
                None,
                None,
                // The extended structure, which starts with STARTUPINFOW.
                &*(&raw const si).cast::<windows::Win32::System::Threading::STARTUPINFOW>(),
                &mut pi,
            )
        }
        .unwrap();
        let ext = policy(pi.hProcess, ProcessExtensionPointDisablePolicy);
        let img = policy(pi.hProcess, ProcessImageLoadPolicy);
        // SAFETY: our child, ended and its handles closed once.
        unsafe {
            let _ = TerminateProcess(pi.hProcess, 0);
            let _ = CloseHandle(pi.hThread);
            let _ = CloseHandle(pi.hProcess);
        }
        assert_eq!(ext & DISABLE_EXTENSION_POINTS, DISABLE_EXTENSION_POINTS);
        assert_eq!(img & IMAGE_LOAD, IMAGE_LOAD);
    }

    #[test]
    fn creation_mitigations_are_the_documented_bits() {
        assert_eq!(CREATION_MITIGATIONS[0], 0x1110_0001_0000_0000);
        assert_eq!(CREATION_MITIGATIONS[1], 0);
    }
}
