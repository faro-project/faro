//! Where the session tokens and sign-in verifiers live.
//!
//! * **Apple platforms:** the keychain ([`KeychainSecrets`]), one generic
//!   password per secret under the service the shell names.
//! * **Elsewhere, and in tests:** [`FileSecrets`], one file readable only by
//!   the user, or [`MemorySecrets`].
//!
//! A secret is never written to `accounts.json`, never logged, and never
//! handed to the pages.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use zeroize::Zeroizing;

#[derive(Debug, thiserror::Error)]
#[error("secret store: {0}")]
pub struct SecretError(pub String);

/// A small key-value store for secrets. Keys are the core's own
/// (`token:acct_…`), never a person's text.
pub trait SecretStore: Send + Sync {
    fn get(&self, key: &str) -> Result<Option<Zeroizing<String>>, SecretError>;
    fn set(&self, key: &str, value: &str) -> Result<(), SecretError>;
    /// Deleting a secret that isn't there is not an error.
    fn delete(&self, key: &str) -> Result<(), SecretError>;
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
            Ok(bytes) => serde_json::from_slice(&bytes).map_err(|e| SecretError(e.to_string())),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(BTreeMap::new()),
            Err(e) => Err(SecretError(e.to_string())),
        }
    }

    fn save(&self, map: &BTreeMap<String, String>) -> Result<(), SecretError> {
        let bytes =
            Zeroizing::new(serde_json::to_vec(map).map_err(|e| SecretError(e.to_string()))?);
        write_private(&self.path, &bytes).map_err(|e| SecretError(e.to_string()))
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
                    .map_err(|_| SecretError("keychain item is not text".into()))?;
                Ok(Some(Zeroizing::new(s.to_owned())))
            }
            Err(e) if e.code() == ERR_SEC_ITEM_NOT_FOUND => Ok(None),
            Err(e) => Err(SecretError(e.to_string())),
        }
    }

    fn set(&self, key: &str, value: &str) -> Result<(), SecretError> {
        security_framework::passwords::set_generic_password(&self.service, key, value.as_bytes())
            .map_err(|e| SecretError(e.to_string()))
    }

    fn delete(&self, key: &str) -> Result<(), SecretError> {
        match security_framework::passwords::delete_generic_password(&self.service, key) {
            Ok(()) => Ok(()),
            Err(e) if e.code() == ERR_SEC_ITEM_NOT_FOUND => Ok(()),
            Err(e) => Err(SecretError(e.to_string())),
        }
    }
}

/// `errSecItemNotFound`.
#[cfg(target_vendor = "apple")]
const ERR_SEC_ITEM_NOT_FOUND: i32 = -25300;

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

    #[test]
    fn memory() {
        exercise(&MemorySecrets::new());
    }

    #[test]
    fn file() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("deep").join("secrets.json");
        exercise(&FileSecrets::new(&path));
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
