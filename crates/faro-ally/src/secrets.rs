//! Where the session tokens and sign-in verifiers live.
//!
//! * **Apple platforms:** the keychain ([`KeychainSecrets`]), one generic
//!   password per secret under the service the shell names.
//! * **Windows:** Credential Manager ([`CredentialSecrets`]), one generic
//!   credential per secret, kept on this PC only.
//! * **Elsewhere, and in tests:** [`FileSecrets`], one file readable only by
//!   the user, or [`MemorySecrets`].
//!
//! A secret is never written to `accounts.json`, never logged, and never
//! handed to the pages.
//!
//! The core asks for the session token on every request. [`CachedSecrets`]
//! puts a store behind a copy in memory, so the keychain is read once per
//! secret per run and not once per request.

use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use zeroize::Zeroizing;

#[derive(Debug, thiserror::Error)]
#[error("secret store: {message}")]
pub struct SecretError {
    message: String,
    locked: bool,
}

impl SecretError {
    pub fn new(message: impl Into<String>) -> Self {
        SecretError {
            message: message.into(),
            locked: false,
        }
    }

    /// The store is locked and the person didn't unlock it (a keyring whose
    /// prompt was dismissed). The core tells the pages `keyring_locked`, so
    /// they can say to unlock it, and asks again the next time.
    pub fn locked(message: impl Into<String>) -> Self {
        SecretError {
            message: message.into(),
            locked: true,
        }
    }

    pub fn is_locked(&self) -> bool {
        self.locked
    }
}

/// Where the core's secrets are kept, for the pages to say so
/// (`secrets_status`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SecretPlace {
    /// The Mac's or iPhone's keychain.
    Keychain,
    /// Windows' Credential Manager.
    CredentialManager,
    /// A Linux Secret Service (GNOME Keyring, KWallet).
    Keyring,
    /// A file only the user can read.
    File,
    /// A file the Android Keystore encrypts.
    Keystore,
    /// Memory only: tests.
    Memory,
}

/// A small key-value store for secrets. Keys are the core's own
/// (`token:acct_…`), never a person's text.
pub trait SecretStore: Send + Sync {
    fn get(&self, key: &str) -> Result<Option<Zeroizing<String>>, SecretError>;
    fn set(&self, key: &str, value: &str) -> Result<(), SecretError>;
    /// Deleting a secret that isn't there is not an error.
    fn delete(&self, key: &str) -> Result<(), SecretError>;
    /// Delete every secret the store holds for this app, whatever its key.
    ///
    /// The core calls it on a first start, when it has no `accounts.json`:
    /// anything found is left over from an install whose data is gone. The
    /// Apple keychain is why: its items outlive the app, so a reinstalled
    /// app would otherwise find sessions and sealed keys it knows nothing
    /// about.
    fn clear(&self) -> Result<(), SecretError>;
    /// Where the secrets are kept.
    fn place(&self) -> SecretPlace;
    /// Decide, once, where to keep them, given where an earlier run of the
    /// app recorded keeping them (`accounts.json`). The core calls it as it
    /// opens, before anything is read, and records the answer. A store with
    /// one place answers with what it was given.
    ///
    /// Only the Linux store chooses: the Secret Service if there is one, a
    /// file if there is none, and never a different one than recorded
    /// (docs/ALLY-APP.md §9.6).
    fn settle(&self, recorded: Option<SecretPlace>) -> Result<Option<SecretPlace>, SecretError> {
        Ok(recorded)
    }
    /// Whether a keyring is running that the secrets could be moved to: the
    /// secrets are in a file because none was running at the start.
    fn keyring_offered(&self) -> bool {
        false
    }
    /// Move the secrets from the file to the keyring and delete the file.
    fn move_to_keyring(&self) -> Result<(), SecretError> {
        Err(SecretError::new("there is no keyring to move them to"))
    }
}

/// Secrets in memory, for tests.
#[derive(Default)]
pub struct MemorySecrets(Mutex<BTreeMap<String, String>>);

impl MemorySecrets {
    pub fn new() -> Self {
        Self::default()
    }

    /// Every key held, for tests.
    pub fn keys(&self) -> Vec<String> {
        self.0.lock().expect("lock").keys().cloned().collect()
    }
}

impl SecretStore for MemorySecrets {
    fn get(&self, key: &str) -> Result<Option<Zeroizing<String>>, SecretError> {
        Ok(self
            .0
            .lock()
            .expect("lock")
            .get(key)
            .map(|v| Zeroizing::new(v.clone())))
    }

    fn set(&self, key: &str, value: &str) -> Result<(), SecretError> {
        self.0
            .lock()
            .expect("lock")
            .insert(key.to_owned(), value.to_owned());
        Ok(())
    }

    fn delete(&self, key: &str) -> Result<(), SecretError> {
        self.0.lock().expect("lock").remove(key);
        Ok(())
    }

    fn clear(&self) -> Result<(), SecretError> {
        self.0.lock().expect("lock").clear();
        Ok(())
    }

    fn place(&self) -> SecretPlace {
        SecretPlace::Memory
    }
}

/// A store read once per secret per run: what it answered is kept in
/// memory, and writes go to both.
///
/// The Mac keychain is why. Reading an item there can ask the person
/// ("Faro Ally wants to use your confidential information…"), which it does
/// whenever the app's signature isn't the one that stored the item: after
/// every rebuild of an unsigned development build, for one. "Allow" answers
/// for a single read, so a store read on every request asked again every
/// time, and only "Always Allow" stopped it. Read once, "Allow" lasts until
/// the app quits.
///
/// The copy is no more exposed than the token already is: the core holds it
/// in memory for every request it sends. A failed read isn't remembered, so
/// the next one tries again. Nothing else may change the store while the
/// app runs; the app is a single instance.
pub struct CachedSecrets<S> {
    inner: S,
    seen: Mutex<BTreeMap<String, Option<Zeroizing<String>>>>,
}

impl<S: SecretStore> CachedSecrets<S> {
    pub fn new(inner: S) -> Self {
        CachedSecrets {
            inner,
            seen: Mutex::new(BTreeMap::new()),
        }
    }
}

impl<S: SecretStore> SecretStore for CachedSecrets<S> {
    fn get(&self, key: &str) -> Result<Option<Zeroizing<String>>, SecretError> {
        // Held across the read, so two requests at once ask the keychain
        // (and the person) once.
        let mut seen = self.seen.lock().expect("lock");
        if let Some(known) = seen.get(key) {
            return Ok(known.clone());
        }
        let value = self.inner.get(key)?;
        seen.insert(key.to_owned(), value.clone());
        Ok(value)
    }

    fn set(&self, key: &str, value: &str) -> Result<(), SecretError> {
        let mut seen = self.seen.lock().expect("lock");
        // Forgotten first: if the write fails, the next read asks the store
        // what it really holds.
        seen.remove(key);
        self.inner.set(key, value)?;
        seen.insert(key.to_owned(), Some(Zeroizing::new(value.to_owned())));
        Ok(())
    }

    fn delete(&self, key: &str) -> Result<(), SecretError> {
        let mut seen = self.seen.lock().expect("lock");
        seen.remove(key);
        self.inner.delete(key)?;
        seen.insert(key.to_owned(), None);
        Ok(())
    }

    fn clear(&self) -> Result<(), SecretError> {
        let mut seen = self.seen.lock().expect("lock");
        seen.clear();
        self.inner.clear()
    }

    fn place(&self) -> SecretPlace {
        self.inner.place()
    }

    fn settle(&self, recorded: Option<SecretPlace>) -> Result<Option<SecretPlace>, SecretError> {
        self.inner.settle(recorded)
    }

    fn keyring_offered(&self) -> bool {
        self.inner.keyring_offered()
    }

    fn move_to_keyring(&self) -> Result<(), SecretError> {
        // What was read is what the keyring will hold, so the copies in
        // memory stay true.
        self.inner.move_to_keyring()
    }
}

/// Secrets in one JSON file that only the user can read (`0600` on Unix).
///
/// What protects it is the account's file permissions and, on a phone, the
/// app's sandbox: weaker than a keychain, which also keeps secrets from
/// other programs running as the same user. Used where the core has no
/// keychain binding yet (Linux, Windows, Android).
pub struct FileSecrets {
    path: PathBuf,
    lock: Mutex<()>,
}

impl FileSecrets {
    pub fn new(path: impl Into<PathBuf>) -> Self {
        FileSecrets {
            path: path.into(),
            lock: Mutex::new(()),
        }
    }

    fn load(&self) -> Result<BTreeMap<String, String>, SecretError> {
        match std::fs::read(&self.path) {
            Ok(bytes) => {
                serde_json::from_slice(&bytes).map_err(|e| SecretError::new(e.to_string()))
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(BTreeMap::new()),
            Err(e) => Err(SecretError::new(e.to_string())),
        }
    }

    fn save(&self, map: &BTreeMap<String, String>) -> Result<(), SecretError> {
        let bytes =
            Zeroizing::new(serde_json::to_vec(map).map_err(|e| SecretError::new(e.to_string()))?);
        write_private(&self.path, &bytes).map_err(|e| SecretError::new(e.to_string()))
    }

    /// Every secret in the file, for moving them elsewhere.
    pub(crate) fn entries(&self) -> Result<BTreeMap<String, Zeroizing<String>>, SecretError> {
        let _g = self.lock.lock().expect("lock");
        Ok(self
            .load()?
            .into_iter()
            .map(|(k, v)| (k, Zeroizing::new(v)))
            .collect())
    }
}

impl SecretStore for FileSecrets {
    fn get(&self, key: &str) -> Result<Option<Zeroizing<String>>, SecretError> {
        let _g = self.lock.lock().expect("lock");
        Ok(self.load()?.remove(key).map(Zeroizing::new))
    }

    fn set(&self, key: &str, value: &str) -> Result<(), SecretError> {
        let _g = self.lock.lock().expect("lock");
        let mut map = self.load()?;
        map.insert(key.to_owned(), value.to_owned());
        self.save(&map)
    }

    fn delete(&self, key: &str) -> Result<(), SecretError> {
        let _g = self.lock.lock().expect("lock");
        let mut map = self.load()?;
        if map.remove(key).is_some() {
            self.save(&map)?;
        }
        Ok(())
    }

    fn clear(&self) -> Result<(), SecretError> {
        let _g = self.lock.lock().expect("lock");
        match std::fs::remove_file(&self.path) {
            Ok(()) => Ok(()),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(e) => Err(SecretError::new(e.to_string())),
        }
    }

    fn place(&self) -> SecretPlace {
        SecretPlace::File
    }
}

/// Write `bytes` to `path` through a temporary file and a rename, so a
/// crash leaves the old file or the new one. On Unix the file is created
/// `0600`.
pub(crate) fn write_private(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    use std::io::Write;
    if let Some(dir) = path.parent() {
        std::fs::create_dir_all(dir)?;
    }
    let mut tmp = path.as_os_str().to_owned();
    tmp.push(".tmp");
    let tmp = PathBuf::from(tmp);
    let mut opts = std::fs::OpenOptions::new();
    opts.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut f = opts.open(&tmp)?;
    f.write_all(bytes)?;
    f.sync_all()?;
    drop(f);
    std::fs::rename(&tmp, path)
}

/// The keychain on Apple platforms: one generic password per secret, under
/// `service`. On iOS the items are the app's own; on macOS they are in the
/// user's login keychain.
#[cfg(target_vendor = "apple")]
pub struct KeychainSecrets {
    service: String,
}

#[cfg(target_vendor = "apple")]
impl KeychainSecrets {
    pub fn new(service: impl Into<String>) -> Self {
        KeychainSecrets {
            service: service.into(),
        }
    }
}

#[cfg(target_vendor = "apple")]
impl SecretStore for KeychainSecrets {
    fn get(&self, key: &str) -> Result<Option<Zeroizing<String>>, SecretError> {
        match security_framework::passwords::get_generic_password(&self.service, key) {
            Ok(bytes) => {
                let bytes = Zeroizing::new(bytes);
                let s = std::str::from_utf8(&bytes)
                    .map_err(|_| SecretError::new("keychain item is not text"))?;
                Ok(Some(Zeroizing::new(s.to_owned())))
            }
            Err(e) if e.code() == ERR_SEC_ITEM_NOT_FOUND => Ok(None),
            Err(e) => Err(SecretError::new(e.to_string())),
        }
    }

    fn set(&self, key: &str, value: &str) -> Result<(), SecretError> {
        security_framework::passwords::set_generic_password(&self.service, key, value.as_bytes())
            .map_err(|e| SecretError::new(e.to_string()))
    }

    fn delete(&self, key: &str) -> Result<(), SecretError> {
        match security_framework::passwords::delete_generic_password(&self.service, key) {
            Ok(()) => Ok(()),
            Err(e) if e.code() == ERR_SEC_ITEM_NOT_FOUND => Ok(()),
            Err(e) => Err(SecretError::new(e.to_string())),
        }
    }

    fn clear(&self) -> Result<(), SecretError> {
        use security_framework::item::{ItemClass, ItemSearchOptions};
        // On a Mac `SecItemDelete` removes one match at a time, so ask
        // until none is left. The cap only guards against a loop.
        for _ in 0..1000 {
            let mut search = ItemSearchOptions::new();
            search
                .class(ItemClass::generic_password())
                .service(&self.service);
            match search.delete() {
                Ok(()) => {}
                Err(e) if e.code() == ERR_SEC_ITEM_NOT_FOUND => return Ok(()),
                Err(e) => return Err(SecretError::new(e.to_string())),
            }
        }
        Ok(())
    }

    fn place(&self) -> SecretPlace {
        SecretPlace::Keychain
    }
}

/// `errSecItemNotFound`.
#[cfg(target_vendor = "apple")]
const ERR_SEC_ITEM_NOT_FOUND: i32 = -25300;

/// Credential Manager on Windows (docs/ALLY-APP.md §9.6): one generic
/// credential per secret, named `<service>/<key>`.
///
/// Each is persisted `CRED_PERSIST_LOCAL_MACHINE`, so it stays on this PC
/// and never travels with a roaming profile, and it is encrypted by Windows
/// (DPAPI) with the person's sign-in. Any program running as the person can
/// read it, as it could read a file in their profile; the gain is against
/// someone with the disk. The person can see and delete the credentials in
/// Control Panel's Credential Manager.
#[cfg(windows)]
pub struct CredentialSecrets {
    service: String,
}

#[cfg(windows)]
impl CredentialSecrets {
    pub fn new(service: impl Into<String>) -> Self {
        CredentialSecrets {
            service: service.into(),
        }
    }

    fn target(&self, key: &str) -> Vec<u16> {
        wide(&format!("{}/{key}", self.service))
    }
}

/// A NUL-terminated UTF-16 string for the Win32 calls.
#[cfg(windows)]
fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

/// The largest secret a credential holds (`CRED_MAX_CREDENTIAL_BLOB_SIZE`).
#[cfg(windows)]
const MAX_CREDENTIAL_BLOB: usize = 5 * 512;
/// `ERROR_NOT_FOUND`.
#[cfg(windows)]
const ERROR_NOT_FOUND: u32 = 1168;

/// The calling thread's last Win32 error number.
#[cfg(windows)]
fn last_code() -> u32 {
    // SAFETY: reads the calling thread's last error.
    unsafe { windows_sys::Win32::Foundation::GetLastError() }
}

/// The error for a failed call: the system's number only, never anything
/// the call was asked about.
#[cfg(windows)]
fn last_error() -> SecretError {
    SecretError::new(format!("Credential Manager error {}", last_code()))
}

#[cfg(windows)]
impl SecretStore for CredentialSecrets {
    fn get(&self, key: &str) -> Result<Option<Zeroizing<String>>, SecretError> {
        use windows_sys::Win32::Security::Credentials::{
            CredFree, CredReadW, CREDENTIALW, CRED_TYPE_GENERIC,
        };
        let target = self.target(key);
        let mut cred: *mut CREDENTIALW = std::ptr::null_mut();
        // SAFETY: `target` is NUL-terminated and outlives the call; on
        // success `cred` points to a credential that `CredFree` releases.
        let ok = unsafe { CredReadW(target.as_ptr(), CRED_TYPE_GENERIC, 0, &mut cred) };
        if ok == 0 {
            return if last_code() == ERROR_NOT_FOUND {
                Ok(None)
            } else {
                Err(last_error())
            };
        }
        // SAFETY: `cred` is valid until freed; the blob is
        // `CredentialBlobSize` bytes at `CredentialBlob`.
        let text = unsafe {
            let c = &*cred;
            let bytes = if c.CredentialBlob.is_null() || c.CredentialBlobSize == 0 {
                &[][..]
            } else {
                std::slice::from_raw_parts(c.CredentialBlob, c.CredentialBlobSize as usize)
            };
            let text = std::str::from_utf8(bytes).map(|s| Zeroizing::new(s.to_owned()));
            // The copy Windows made for this call holds the secret: wipe it
            // before it is freed.
            if !c.CredentialBlob.is_null() {
                std::ptr::write_bytes(c.CredentialBlob, 0, c.CredentialBlobSize as usize);
            }
            CredFree(cred.cast());
            text
        };
        text.map(Some)
            .map_err(|_| SecretError::new("credential is not text"))
    }

    fn set(&self, key: &str, value: &str) -> Result<(), SecretError> {
        use windows_sys::Win32::Foundation::FILETIME;
        use windows_sys::Win32::Security::Credentials::{
            CredWriteW, CREDENTIALW, CRED_PERSIST_LOCAL_MACHINE, CRED_TYPE_GENERIC,
        };
        if value.len() > MAX_CREDENTIAL_BLOB {
            return Err(SecretError::new("secret is too long for a credential"));
        }
        let mut target = self.target(key);
        let mut user = wide("Faro Ally");
        let cred = CREDENTIALW {
            Flags: 0,
            Type: CRED_TYPE_GENERIC,
            TargetName: target.as_mut_ptr(),
            Comment: std::ptr::null_mut(),
            LastWritten: FILETIME {
                dwLowDateTime: 0,
                dwHighDateTime: 0,
            },
            CredentialBlobSize: value.len() as u32,
            // `CredWriteW` only reads the blob.
            CredentialBlob: value.as_ptr().cast_mut(),
            Persist: CRED_PERSIST_LOCAL_MACHINE,
            AttributeCount: 0,
            Attributes: std::ptr::null_mut(),
            TargetAlias: std::ptr::null_mut(),
            UserName: user.as_mut_ptr(),
        };
        // SAFETY: every pointer in `cred` is to memory that outlives the
        // call, and `CredWriteW` copies what it is given.
        if unsafe { CredWriteW(&cred, 0) } == 0 {
            return Err(last_error());
        }
        Ok(())
    }

    fn delete(&self, key: &str) -> Result<(), SecretError> {
        use windows_sys::Win32::Security::Credentials::{CredDeleteW, CRED_TYPE_GENERIC};
        let target = self.target(key);
        // SAFETY: `target` is NUL-terminated and outlives the call.
        if unsafe { CredDeleteW(target.as_ptr(), CRED_TYPE_GENERIC, 0) } != 0 {
            return Ok(());
        }
        if last_code() == ERROR_NOT_FOUND {
            Ok(())
        } else {
            Err(last_error())
        }
    }

    fn clear(&self) -> Result<(), SecretError> {
        use windows_sys::Win32::Security::Credentials::{
            CredDeleteW, CredEnumerateW, CredFree, CREDENTIALW, CRED_TYPE_GENERIC,
        };
        let filter = wide(&format!("{}/*", self.service));
        let mut count: u32 = 0;
        let mut found: *mut *mut CREDENTIALW = std::ptr::null_mut();
        // SAFETY: `filter` is NUL-terminated and outlives the call; on
        // success `found` points to `count` credentials that `CredFree`
        // releases.
        if unsafe { CredEnumerateW(filter.as_ptr(), 0, &mut count, &mut found) } == 0 {
            return if last_code() == ERROR_NOT_FOUND {
                Ok(())
            } else {
                Err(last_error())
            };
        }
        let mut result = Ok(());
        for i in 0..count as usize {
            // SAFETY: `i` is below `count`; each entry is a valid credential
            // until `CredFree`, and its name is NUL-terminated.
            let ok = unsafe {
                let c = &**found.add(i);
                CredDeleteW(c.TargetName, CRED_TYPE_GENERIC, 0)
            };
            if ok == 0 && result.is_ok() {
                result = Err(last_error());
            }
        }
        // SAFETY: `found` came from `CredEnumerateW`.
        unsafe { CredFree(found.cast()) };
        result
    }

    fn place(&self) -> SecretPlace {
        SecretPlace::CredentialManager
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn exercise(s: &dyn SecretStore) {
        assert!(s.get("a").unwrap().is_none());
        s.set("a", "one").unwrap();
        s.set("b", "two").unwrap();
        s.set("a", "three").unwrap();
        assert_eq!(s.get("a").unwrap().unwrap().as_str(), "three");
        s.delete("a").unwrap();
        s.delete("a").unwrap();
        assert!(s.get("a").unwrap().is_none());
        assert_eq!(s.get("b").unwrap().unwrap().as_str(), "two");
    }

    /// `clear` empties the store, in memory and behind a cache.
    fn exercise_clear(s: &dyn SecretStore) {
        s.set("token:acct_1", "a").unwrap();
        s.set("bio:acct_1", "b").unwrap();
        s.clear().unwrap();
        assert!(s.get("token:acct_1").unwrap().is_none());
        assert!(s.get("bio:acct_1").unwrap().is_none());
        // Nothing to clear is not an error, and the store still works.
        s.clear().unwrap();
        s.set("token:acct_2", "c").unwrap();
        assert_eq!(s.get("token:acct_2").unwrap().unwrap().as_str(), "c");
        s.clear().unwrap();
    }

    #[test]
    fn memory() {
        exercise(&MemorySecrets::new());
        exercise_clear(&MemorySecrets::new());
    }

    #[test]
    fn clear_through_the_cache() {
        let store = Counting::default();
        let cached = CachedSecrets::new(&store);
        exercise_clear(&cached);
        // What the cache had read before is not answered from memory after.
        store.inner.set("token", "t1").unwrap();
        assert_eq!(cached.get("token").unwrap().unwrap().as_str(), "t1");
        cached.clear().unwrap();
        assert!(cached.get("token").unwrap().is_none());
    }

    /// A store that counts its reads and can be made to fail.
    #[derive(Default)]
    struct Counting {
        inner: MemorySecrets,
        reads: std::sync::atomic::AtomicUsize,
        broken: std::sync::atomic::AtomicBool,
    }

    impl Counting {
        fn check(&self) -> Result<(), SecretError> {
            if self.broken.load(std::sync::atomic::Ordering::SeqCst) {
                return Err(SecretError::new("the person said no"));
            }
            Ok(())
        }
    }

    impl SecretStore for &Counting {
        fn get(&self, key: &str) -> Result<Option<Zeroizing<String>>, SecretError> {
            self.reads.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            self.check()?;
            self.inner.get(key)
        }
        fn set(&self, key: &str, value: &str) -> Result<(), SecretError> {
            self.check()?;
            self.inner.set(key, value)
        }
        fn delete(&self, key: &str) -> Result<(), SecretError> {
            self.check()?;
            self.inner.delete(key)
        }
        fn clear(&self) -> Result<(), SecretError> {
            self.check()?;
            self.inner.clear()
        }
        fn place(&self) -> SecretPlace {
            SecretPlace::Memory
        }
    }

    #[test]
    fn cached_reads_the_store_once_per_secret() {
        use std::sync::atomic::Ordering::SeqCst;
        let store = Counting::default();
        exercise(&CachedSecrets::new(&store));

        // What an earlier run left in the store is read once, however often
        // the core asks; so is finding nothing there.
        let store = Counting::default();
        store.inner.set("token", "t1").unwrap();
        let cached = CachedSecrets::new(&store);
        for _ in 0..5 {
            assert_eq!(cached.get("token").unwrap().unwrap().as_str(), "t1");
            assert!(cached.get("verifier").unwrap().is_none());
        }
        assert_eq!(store.reads.load(SeqCst), 2);

        // Writes reach the store, and are answered from memory afterwards.
        cached.set("token", "t2").unwrap();
        assert_eq!(store.inner.get("token").unwrap().unwrap().as_str(), "t2");
        assert_eq!(cached.get("token").unwrap().unwrap().as_str(), "t2");
        cached.delete("token").unwrap();
        assert!(store.inner.get("token").unwrap().is_none());
        assert!(cached.get("token").unwrap().is_none());
        assert_eq!(store.reads.load(SeqCst), 2);

        // A read that fails (the person said no) isn't remembered: the next
        // one asks again. Nor does a failed write leave a value behind that
        // the store doesn't hold.
        let store = Counting::default();
        store.inner.set("token", "t1").unwrap();
        let cached = CachedSecrets::new(&store);
        store.broken.store(true, SeqCst);
        assert!(cached.get("token").is_err());
        assert!(cached.get("token").is_err());
        assert_eq!(store.reads.load(SeqCst), 2);
        store.broken.store(false, SeqCst);
        assert_eq!(cached.get("token").unwrap().unwrap().as_str(), "t1");
        store.broken.store(true, SeqCst);
        assert!(cached.set("token", "t2").is_err());
        store.broken.store(false, SeqCst);
        assert_eq!(cached.get("token").unwrap().unwrap().as_str(), "t1");
        assert_eq!(store.reads.load(SeqCst), 4);
    }

    #[test]
    fn file() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("deep").join("secrets.json");
        exercise(&FileSecrets::new(&path));
        exercise_clear(&FileSecrets::new(dir.path().join("other.json")));
        // A second handle on the same file sees what the first wrote.
        assert_eq!(
            FileSecrets::new(&path).get("b").unwrap().unwrap().as_str(),
            "two"
        );
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&path).unwrap().permissions().mode();
            assert_eq!(mode & 0o777, 0o600);
        }
    }

    /// The real Credential Manager. Not run by default: it writes to the
    /// credentials of whoever runs it, and a runner's session may have none
    /// (CI runs it where there is one). `cargo test -p faro-ally -- --ignored`.
    #[cfg(windows)]
    #[test]
    #[ignore = "writes to Credential Manager"]
    fn credential_manager() {
        let store = CredentialSecrets::new("org.faro-project.ally.test");
        store.clear().unwrap();
        exercise(&store);
        // A secret with every kind of character comes back as it went in.
        let odd = "t\u{e9}\u{1f512}=/+ \"quoted\"";
        store.set("odd", odd).unwrap();
        assert_eq!(store.get("odd").unwrap().unwrap().as_str(), odd);
        // The most a credential holds, and one byte more.
        let most = "x".repeat(MAX_CREDENTIAL_BLOB);
        store.set("most", &most).unwrap();
        assert_eq!(store.get("most").unwrap().unwrap().as_str(), most);
        assert!(store.set("toomuch", &format!("{most}x")).is_err());
        // Another service's credentials are not this one's.
        let other = CredentialSecrets::new("org.faro-project.ally.test2");
        other.set("b", "elsewhere").unwrap();
        exercise_clear(&store);
        assert_eq!(other.get("b").unwrap().unwrap().as_str(), "elsewhere");
        other.clear().unwrap();
        assert!(other.get("b").unwrap().is_none());
    }

    /// The real keychain. Not run by default: it writes to the login
    /// keychain of whoever runs it. `cargo test -p faro-ally -- --ignored`.
    #[cfg(target_os = "macos")]
    #[test]
    #[ignore = "writes to the login keychain"]
    fn keychain() {
        exercise(&KeychainSecrets::new("org.faro-project.ally.test"));
        KeychainSecrets::new("org.faro-project.ally.test")
            .delete("b")
            .unwrap();
    }
}
