//! Code signatures of running processes, through Security.framework.
//!
//! One place for the `SecCode` calls that Faro makes about *other*
//! processes:
//!
//! * the service checks the agent that connects to its socket against
//!   `ipc.agent_requirement` and the hardened runtime
//!   (`faro-service`'s `source::codesign`);
//! * the service checks its own program files against the signature they
//!   were shipped with ([`StaticCode`], `crate::integrity`);
//! * the agent checks who owns a window hidden from capture
//!   ([`crate::hidden_windows`]): whether it is one of macOS's own
//!   programs, and who signed it.
//!
//! A [`Guest`] is the live process (located by audit token or pid), not a
//! file on disk: Security.framework checks the code the kernel is running,
//! so a copy of a signed file elsewhere, or a process that only claims a
//! bundle id, does not pass.
//!
//! The FFI is raw `extern "C"`, like `authorization`'s. Every object this
//! module creates or copies is held in a [`CFRetained`], so it is released
//! exactly once.

use std::ffi::c_void;
use std::path::Path;
use std::ptr::{self, NonNull};

use objc2_core_foundation::{
    CFArray, CFBoolean, CFData, CFDictionary, CFNumber, CFRetained, CFString, CFType, CFURL,
};

use crate::cf;

/// A Security.framework call failed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum SecError {
    #[error("OSStatus {0}")]
    Status(i32),
    #[error("Core Foundation allocation failed")]
    Alloc,
}

impl SecError {
    /// The `OSStatus`, or 0 for an allocation failure.
    pub fn status(self) -> i32 {
        match self {
            SecError::Status(s) => s,
            SecError::Alloc => 0,
        }
    }
}

type OSStatus = i32;
type Ref = *const CFType;

/// `kSecCSSigningInformation`.
const K_SEC_CS_SIGNING_INFORMATION: u32 = 1 << 1;
/// `kSecCSRequirementInformation`.
const K_SEC_CS_REQUIREMENT_INFORMATION: u32 = 1 << 2;
/// `kSecCSDynamicInformation`.
const K_SEC_CS_DYNAMIC_INFORMATION: u32 = 1 << 3;

/// `kSecCSCheckAllArchitectures`: every slice of a universal binary.
const K_SEC_CS_CHECK_ALL_ARCHITECTURES: u32 = 1 << 0;
/// `kSecCSCheckNestedCode`: code inside the bundle too.
const K_SEC_CS_CHECK_NESTED_CODE: u32 = 1 << 3;
/// `kSecCSNoNetworkAccess`: never reach out (revocation, timestamps).
const K_SEC_CS_NO_NETWORK_ACCESS: u32 = 1 << 29;

/// Code-signing flags (`<kern/cs_blobs.h>`). The same bits are used in a
/// signature's static flags (`kSecCodeInfoFlags`) and the kernel's
/// dynamic status of a running process (`kSecCodeInfoStatus`, `csops`).
pub mod flags {
    /// The running code is valid.
    pub const CS_VALID: u32 = 0x0000_0001;
    /// Ad hoc signed: no certificate, no team.
    pub const CS_ADHOC: u32 = 0x0000_0002;
    /// Other processes may get its task port (`get-task-allow`).
    pub const CS_GET_TASK_ALLOW: u32 = 0x0000_0004;
    /// The hardened runtime.
    pub const CS_RUNTIME: u32 = 0x0001_0000;
    /// The kernel treats the code as part of the OS.
    pub const CS_PLATFORM_BINARY: u32 = 0x0400_0000;
    /// The process is being debugged (invalid pages were allowed).
    pub const CS_DEBUGGED: u32 = 0x1000_0000;
}

/// Hardened-runtime exceptions that let another process put code into
/// this one: a library signed by anyone, or `DYLD_*` variables from the
/// environment. `get-task-allow` shows up in the dynamic status instead.
pub const INJECTION_ENTITLEMENTS: &[&str] = &[
    "com.apple.security.cs.disable-library-validation",
    "com.apple.security.cs.allow-dyld-environment-variables",
    "com.apple.security.get-task-allow",
];

#[link(name = "Security", kind = "framework")]
extern "C" {
    static kSecGuestAttributeAudit: Ref;
    static kSecGuestAttributePid: Ref;
    static kSecCodeInfoIdentifier: Ref;
    static kSecCodeInfoTeamIdentifier: Ref;
    static kSecCodeInfoFlags: Ref;
    static kSecCodeInfoStatus: Ref;
    static kSecCodeInfoEntitlementsDict: Ref;
    static kSecCodeInfoCertificates: Ref;
    fn SecCodeCopyGuestWithAttributes(
        host: Ref,
        attributes: Ref,
        flags: u32,
        guest: *mut Ref,
    ) -> OSStatus;
    fn SecCodeCopySelf(flags: u32, code: *mut Ref) -> OSStatus;
    fn SecRequirementCreateWithString(text: Ref, flags: u32, requirement: *mut Ref) -> OSStatus;
    fn SecCodeCheckValidity(code: Ref, flags: u32, requirement: Ref) -> OSStatus;
    fn SecStaticCodeCreateWithPath(path: *const CFURL, flags: u32, code: *mut Ref) -> OSStatus;
    fn SecStaticCodeCheckValidity(code: Ref, flags: u32, requirement: Ref) -> OSStatus;
    fn SecCodeCopySigningInformation(code: Ref, flags: u32, information: *mut Ref) -> OSStatus;
    fn SecCertificateCopySubjectSummary(certificate: Ref) -> Ref;
}

#[link(name = "CoreFoundation", kind = "framework")]
extern "C" {
    fn CFURLCreateFromFileSystemRepresentation(
        allocator: *const c_void,
        buffer: *const u8,
        buf_len: isize,
        is_directory: u8,
    ) -> *const CFURL;
}

extern "C" {
    fn csops(pid: i32, ops: u32, useraddr: *mut c_void, usersize: usize) -> i32;
}

/// `CS_OPS_STATUS`.
const CS_OPS_STATUS: u32 = 0;

fn as_ref(t: &CFType) -> Ref {
    t
}

/// Take ownership of a +1 reference a Create or Copy call returned.
///
/// # Safety
/// `r` must be null or a +1 reference to a CF object the caller owns.
unsafe fn owned(r: Ref) -> Option<CFRetained<CFType>> {
    // SAFETY: guaranteed by the caller.
    NonNull::new(r.cast_mut()).map(|p| unsafe { CFRetained::from_raw(p) })
}

/// Read one of the framework's constant keys.
///
/// # Safety
/// `k` must point to one of the `kSec…` statics declared above.
unsafe fn key(k: *const Ref) -> Option<&'static CFString> {
    // SAFETY: the statics are immutable CFStrings that live as long as the
    // framework, which is never unloaded.
    unsafe { (*k).cast::<CFString>().as_ref() }
}

/// A parsed code requirement (`SecRequirementRef`).
pub struct Requirement(CFRetained<CFType>);

impl std::fmt::Debug for Requirement {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Requirement")
    }
}

impl Requirement {
    /// Parse `text` in the code requirement language.
    pub fn parse(text: &str) -> Result<Requirement, SecError> {
        let s = CFString::from_str(text);
        let mut req: Ref = ptr::null();
        // SAFETY: `s` is a valid CFString and `req` a valid out-pointer that
        // receives a +1 reference on success.
        let status = unsafe { SecRequirementCreateWithString(as_ref(&s), 0, &mut req) };
        // SAFETY: on success `req` is a +1 reference we now own.
        let req = unsafe { owned(req) };
        match (status, req) {
            (0, Some(r)) => Ok(Requirement(r)),
            (0, None) => Err(SecError::Alloc),
            (s, _) => Err(SecError::Status(s)),
        }
    }
}

/// What a running process's signature says.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct SigningInfo {
    /// The signing identifier (`codesign -dv`'s `Identifier=`).
    pub identifier: Option<String>,
    /// The Team ID of a certificate-signed program.
    pub team_id: Option<String>,
    /// The signature's own flags ([`flags`]): `CS_RUNTIME`, `CS_ADHOC`, …
    pub static_flags: u32,
    /// The kernel's status of the running process ([`flags`]).
    pub dynamic_status: u32,
    /// Entitlements set to `true` (only the keys, never the values of
    /// other types).
    pub entitlements: Vec<String>,
    /// The leaf certificate's subject summary, such as
    /// `Developer ID Application: Example Inc. (ABCDE12345)`.
    pub leaf_summary: Option<String>,
}

impl SigningInfo {
    /// Why this process is open to having code put into it by someone
    /// else, if it is: no hardened runtime, debuggable, being debugged, or
    /// an entitlement that lets other code in ([`INJECTION_ENTITLEMENTS`]).
    pub fn injection_risk(&self) -> Option<String> {
        use flags::*;
        if self.static_flags & CS_RUNTIME == 0 {
            return Some("it is not signed with the hardened runtime".into());
        }
        if self.dynamic_status & CS_VALID == 0 {
            return Some("the kernel no longer counts the running code as valid".into());
        }
        if self.dynamic_status & CS_DEBUGGED != 0 {
            return Some("it is being debugged".into());
        }
        if self.dynamic_status & CS_GET_TASK_ALLOW != 0 {
            return Some("it lets other processes debug it (get-task-allow)".into());
        }
        if let Some(e) = self
            .entitlements
            .iter()
            .find(|e| INJECTION_ENTITLEMENTS.contains(&e.as_str()))
        {
            return Some(format!("it has the entitlement {e}"));
        }
        None
    }

    /// The organization a Developer ID certificate names, from
    /// `Developer ID Application: <organization> (<team>)`.
    pub fn developer_id_organization(&self) -> Option<String> {
        developer_id_organization(self.leaf_summary.as_deref()?)
    }
}

/// `Developer ID Application: Example Inc. (ABCDE12345)` → `Example Inc.`.
pub fn developer_id_organization(summary: &str) -> Option<String> {
    let rest = summary.strip_prefix("Developer ID Application: ")?;
    let org = match rest.rfind(" (") {
        Some(i) if rest.ends_with(')') => &rest[..i],
        _ => rest,
    };
    let org = org.trim();
    (!org.is_empty()).then(|| org.to_owned())
}

/// A running process's code (`SecCodeRef`).
pub struct Guest(CFRetained<CFType>);

impl std::fmt::Debug for Guest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Guest")
    }
}

impl Guest {
    /// The process an audit token (`audit_token_t`, eight words) names.
    /// Unlike a pid, a token can't be recycled for another process.
    pub fn by_audit_token(token: &[u32; 8]) -> Result<Guest, SecError> {
        let mut bytes = [0u8; 32];
        for (chunk, v) in bytes.as_chunks_mut::<4>().0.iter_mut().zip(token) {
            *chunk = v.to_ne_bytes();
        }
        let data = CFData::from_bytes(&bytes);
        // SAFETY: a framework constant.
        let k = unsafe { key(&raw const kSecGuestAttributeAudit) }.ok_or(SecError::Alloc)?;
        Self::with_attribute(k, &data)
    }

    /// The process with this pid now. A pid can be reused once the process
    /// exits; use [`Guest::by_audit_token`] where there is one.
    pub fn by_pid(pid: i32) -> Result<Guest, SecError> {
        let n = CFNumber::new_i32(pid);
        // SAFETY: a framework constant.
        let k = unsafe { key(&raw const kSecGuestAttributePid) }.ok_or(SecError::Alloc)?;
        Self::with_attribute(k, &n)
    }

    /// This process.
    pub fn current() -> Result<Guest, SecError> {
        let mut code: Ref = ptr::null();
        // SAFETY: `code` is a valid out-pointer that receives a +1
        // reference on success.
        let status = unsafe { SecCodeCopySelf(0, &mut code) };
        // SAFETY: on success `code` is a +1 reference we now own.
        match (status, unsafe { owned(code) }) {
            (0, Some(c)) => Ok(Guest(c)),
            (0, None) => Err(SecError::Alloc),
            (s, _) => Err(SecError::Status(s)),
        }
    }

    fn with_attribute(k: &CFString, v: &CFType) -> Result<Guest, SecError> {
        let attrs = CFDictionary::<CFString, CFType>::from_slices(&[k], &[v]);
        let mut guest: Ref = ptr::null();
        // SAFETY: a null host means "the system"; `attrs` is a valid
        // dictionary and `guest` a valid out-pointer that receives a +1
        // reference on success.
        let status =
            unsafe { SecCodeCopyGuestWithAttributes(ptr::null(), as_ref(&attrs), 0, &mut guest) };
        // SAFETY: on success `guest` is a +1 reference we now own.
        let guest = unsafe { owned(guest) };
        match (status, guest) {
            (0, Some(g)) => Ok(Guest(g)),
            (0, None) => Err(SecError::Alloc),
            (s, _) => Err(SecError::Status(s)),
        }
    }

    /// Whether the running code is validly signed and, if given, satisfies
    /// `requirement`. This is the dynamic check: the kernel's status of the
    /// process (it checks the executable's pages as they load), the code
    /// directory, signature and certificates, and the parts of the bundle
    /// the code directory seals besides its resource files (Info.plist,
    /// entitlements). It does not hash every file of the bundle, so it is
    /// cheap enough to run on a poll.
    pub fn check(&self, requirement: Option<&Requirement>) -> Result<(), SecError> {
        let req = requirement.map_or(ptr::null(), |r| as_ref(&r.0));
        // SAFETY: `self.0` is a valid SecCode and `req` null or a valid
        // SecRequirement.
        match unsafe { SecCodeCheckValidity(as_ref(&self.0), 0, req) } {
            0 => Ok(()),
            s => Err(SecError::Status(s)),
        }
    }

    /// Read the signature: identifier, team, flags, the kernel's status,
    /// the entitlements set to `true`, and the leaf certificate's summary.
    pub fn signing_info(&self) -> Result<SigningInfo, SecError> {
        let mut info: Ref = ptr::null();
        let wanted = K_SEC_CS_SIGNING_INFORMATION
            | K_SEC_CS_REQUIREMENT_INFORMATION
            | K_SEC_CS_DYNAMIC_INFORMATION;
        // SAFETY: `self.0` is a valid SecCode (a SecStaticCode too) and
        // `info` a valid out-pointer that receives a +1 dictionary.
        let status = unsafe { SecCodeCopySigningInformation(as_ref(&self.0), wanted, &mut info) };
        // SAFETY: on success `info` is a +1 reference we now own.
        let info = match (status, unsafe { owned(info) }) {
            (0, Some(i)) => i,
            (0, None) => return Err(SecError::Alloc),
            (s, _) => return Err(SecError::Status(s)),
        };
        let dict = info
            .downcast::<CFDictionary>()
            .map_err(|_| SecError::Alloc)?;
        let dict = cf::as_plist_dict(&dict);
        // SAFETY: framework constants.
        let name = |k: *const Ref| unsafe { key(k) }.map(ToString::to_string);
        let get_str = |k: *const Ref| name(k).and_then(|k| cf::get_string(dict, &k));
        let get_u32 = |k: *const Ref| {
            name(k)
                .and_then(|k| cf::get_i64(dict, &k))
                .and_then(|n| u32::try_from(n & 0xffff_ffff).ok())
                .unwrap_or(0)
        };
        let entitlements = name(&raw const kSecCodeInfoEntitlementsDict)
            .and_then(|k| cf::get_dict(dict, &k))
            .map(|d| {
                // SAFETY: every key and value of a property list is a CF
                // object; keys are type-checked below.
                let d = unsafe { d.cast_unchecked::<CFType, CFType>() };
                let (keys, values) = d.to_vecs();
                keys.iter()
                    .zip(values.iter())
                    .filter(|(_, v)| v.downcast_ref::<CFBoolean>().is_some_and(|b| b.as_bool()))
                    .filter_map(|(k, _)| k.downcast_ref::<CFString>().map(ToString::to_string))
                    .collect()
            })
            .unwrap_or_default();
        let leaf_summary = name(&raw const kSecCodeInfoCertificates)
            .and_then(|k| dict.get(&CFString::from_str(&k)))
            .and_then(|v| v.downcast::<CFArray>().ok())
            .and_then(|certs| {
                let certs = cf::as_type_array(&certs);
                let leaf = certs.iter().next()?;
                // SAFETY: the array holds SecCertificateRefs; the summary is
                // a +1 CFString (or null).
                let s = unsafe { owned(SecCertificateCopySubjectSummary(as_ref(&leaf))) }?;
                s.downcast_ref::<CFString>().map(ToString::to_string)
            });
        Ok(SigningInfo {
            identifier: get_str(&raw const kSecCodeInfoIdentifier),
            team_id: get_str(&raw const kSecCodeInfoTeamIdentifier),
            static_flags: get_u32(&raw const kSecCodeInfoFlags),
            dynamic_status: get_u32(&raw const kSecCodeInfoStatus),
            entitlements,
            leaf_summary,
        })
    }
}

/// A program or app bundle on disk (`SecStaticCodeRef`), not a running
/// process.
pub struct StaticCode(CFRetained<CFType>);

impl std::fmt::Debug for StaticCode {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("StaticCode")
    }
}

impl StaticCode {
    /// The code at `path`: a Mach-O file, or an app bundle (a directory).
    /// Fails if it does not exist or Security.framework can't make sense
    /// of it; whether it is signed, and signed right, is
    /// [`StaticCode::check`].
    pub fn at_path(path: &Path) -> Result<StaticCode, SecError> {
        use std::os::unix::ffi::OsStrExt;
        let bytes = path.as_os_str().as_bytes();
        let len = isize::try_from(bytes.len()).map_err(|_| SecError::Alloc)?;
        // SAFETY: `bytes` is valid for `len` bytes; a null allocator is the
        // default one. The result is a +1 reference or null.
        let url = unsafe {
            CFURLCreateFromFileSystemRepresentation(
                ptr::null(),
                bytes.as_ptr(),
                len,
                u8::from(path.is_dir()),
            )
        };
        // SAFETY: a +1 CFURL the caller owns, or null.
        let url = NonNull::new(url.cast_mut())
            .map(|p| unsafe { CFRetained::from_raw(p) })
            .ok_or(SecError::Alloc)?;
        let mut code: Ref = ptr::null();
        // SAFETY: `url` is a valid CFURL and `code` a valid out-pointer that
        // receives a +1 reference on success.
        let status = unsafe { SecStaticCodeCreateWithPath(&*url, 0, &mut code) };
        // SAFETY: on success `code` is a +1 reference we now own.
        match (status, unsafe { owned(code) }) {
            (0, Some(c)) => Ok(StaticCode(c)),
            (0, None) => Err(SecError::Alloc),
            (s, _) => Err(SecError::Status(s)),
        }
    }

    /// Whether the files still match the signature sealed into them (every
    /// architecture, nested code, and the bundle's resource files, which
    /// are hashed again, so this reads the whole bundle) and, if given,
    /// satisfy `requirement`. Never uses the network. A changed byte, an
    /// added or removed sealed file, a missing signature or a signature by
    /// someone else all fail.
    pub fn check(&self, requirement: Option<&Requirement>) -> Result<(), SecError> {
        let req = requirement.map_or(ptr::null(), |r| as_ref(&r.0));
        let flags = K_SEC_CS_CHECK_ALL_ARCHITECTURES
            | K_SEC_CS_CHECK_NESTED_CODE
            | K_SEC_CS_NO_NETWORK_ACCESS;
        // SAFETY: `self.0` is a valid SecStaticCode and `req` null or a
        // valid SecRequirement.
        match unsafe { SecStaticCodeCheckValidity(as_ref(&self.0), flags, req) } {
            0 => Ok(()),
            s => Err(SecError::Status(s)),
        }
    }
}

/// The kernel's code-signing status of `pid` (`csops(CS_OPS_STATUS)`), or
/// `None` if it can't be read.
pub fn kernel_status(pid: i32) -> Option<u32> {
    let mut status: u32 = 0;
    // SAFETY: `status` is a writable u32 and the size passed is 4.
    let rc = unsafe { csops(pid, CS_OPS_STATUS, (&raw mut status).cast(), 4) };
    (rc == 0).then_some(status)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn requirements_are_parsed() {
        Requirement::parse("anchor apple generic").unwrap();
        assert!(matches!(
            Requirement::parse("this is not a requirement"),
            Err(SecError::Status(_))
        ));
    }

    /// This test binary. On Apple silicon the linker signs every binary ad
    /// hoc, so there is a signature to read; an Intel test binary may be
    /// unsigned.
    #[test]
    fn own_process_reads_back() {
        let me = std::process::id() as i32;
        let guest = Guest::by_pid(me).unwrap();
        let status = kernel_status(me);
        assert!(status.is_some());
        let team = Requirement::parse(
            "anchor apple generic and certificate leaf[subject.OU] = \"ZZZZZZZZZZ\"",
        )
        .unwrap();
        assert!(guest.check(Some(&team)).is_err());
        #[cfg(target_arch = "aarch64")]
        {
            assert_ne!(status.unwrap_or(0) & flags::CS_VALID, 0, "{status:x?}");
            guest.check(None).unwrap();
            let info = guest.signing_info().unwrap();
            assert_ne!(info.static_flags & flags::CS_ADHOC, 0, "{info:?}");
            assert_ne!(info.dynamic_status & flags::CS_VALID, 0, "{info:?}");
            assert!(info.identifier.is_some(), "{info:?}");
            assert_eq!(info.team_id, None);
            assert_eq!(info.leaf_summary, None);
            // Linker-signed: no hardened runtime.
            assert!(info.injection_risk().unwrap().contains("hardened runtime"));
        }
    }

    #[test]
    fn a_static_check_reads_this_test_binary() {
        let exe = std::env::current_exe().unwrap();
        let code = StaticCode::at_path(&exe).unwrap();
        let team = Requirement::parse(
            "anchor apple generic and certificate leaf[subject.OU] = \"ZZZZZZZZZZ\"",
        )
        .unwrap();
        assert!(code.check(Some(&team)).is_err());
        // Linker-signed on Apple silicon; an Intel binary may be unsigned.
        #[cfg(target_arch = "aarch64")]
        code.check(None).unwrap();
        assert!(StaticCode::at_path(Path::new("/nonexistent/faro-test")).is_err());
    }

    #[test]
    fn a_dead_pid_has_no_guest() {
        assert!(Guest::by_pid(i32::MAX).is_err());
        assert_eq!(kernel_status(i32::MAX), None);
    }

    fn hardened() -> SigningInfo {
        SigningInfo {
            identifier: Some("org.faro-project.agent".into()),
            team_id: Some("ABCDE12345".into()),
            static_flags: flags::CS_RUNTIME,
            dynamic_status: flags::CS_VALID | flags::CS_RUNTIME,
            entitlements: Vec::new(),
            leaf_summary: Some("Developer ID Application: Example Inc. (ABCDE12345)".into()),
        }
    }

    #[test]
    fn only_a_hardened_undebuggable_process_is_closed_to_injection() {
        assert_eq!(hardened().injection_risk(), None);
        type Change = fn(&mut SigningInfo);
        let cases: [(&str, Change); 5] = [
            ("hardened runtime", |i| i.static_flags = 0),
            ("valid", |i| i.dynamic_status &= !flags::CS_VALID),
            ("being debugged", |i| i.dynamic_status |= flags::CS_DEBUGGED),
            ("get-task-allow", |i| {
                i.dynamic_status |= flags::CS_GET_TASK_ALLOW
            }),
            ("disable-library-validation", |i| {
                i.entitlements = vec![
                    "com.apple.security.network.client".into(),
                    "com.apple.security.cs.disable-library-validation".into(),
                ]
            }),
        ];
        for (want, change) in cases {
            let mut i = hardened();
            change(&mut i);
            let why = i.injection_risk().unwrap_or_default();
            assert!(why.contains(want), "{want}: {why:?}");
        }
        let mut harmless = hardened();
        harmless.entitlements = vec!["com.apple.security.network.client".into()];
        assert_eq!(harmless.injection_risk(), None);
    }

    #[test]
    fn developer_id_organizations() {
        assert_eq!(
            hardened().developer_id_organization().as_deref(),
            Some("Example Inc.")
        );
        assert_eq!(
            developer_id_organization("Developer ID Application: A (B) Ltd (ABCDE12345)")
                .as_deref(),
            Some("A (B) Ltd")
        );
        for other in [
            "Apple Development: Someone (ABCDE12345)",
            "Apple Mac OS Application Signing",
            "Software Signing",
            "Developer ID Application:  (ABCDE12345)",
        ] {
            assert_eq!(developer_id_organization(other), None, "{other}");
        }
    }
}
