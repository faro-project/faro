//! Linux: the freedesktop Secret Service, with a stated fallback to a file
//! (docs/ALLY-APP.md §9.6).
//!
//! [`PlacedSecrets`] is the store the shell gives the core on Linux. It
//! keeps the secrets in a [`Keyring`] (GNOME Keyring, KWallet's interface)
//! or in a [`FileSecrets`], and the rules for which are the point of it:
//!
//! * **No keyring at all** at the first start (nothing answers on the
//!   session bus and nothing can be started): the file, and the core says so
//!   (`secrets_status`).
//! * **A locked keyring** whose prompt the person dismisses: no fallback.
//!   The call fails with [`SecretError::locked`], the pages say "unlock the
//!   keyring", and the next call asks again.
//! * **The choice is recorded** once, in `accounts.json` (the core does it:
//!   [`SecretStore::settle`]) and never changes silently. A keyring that
//!   appears later is offered ([`SecretStore::keyring_offered`]) and the
//!   person moves the secrets there. A keyring that disappears after the
//!   choice makes the accounts read as signed out, and writes nothing to
//!   the file.
//!
//! The Secret Service itself is [`SecretServiceKeyring`], on Linux only.

use crate::secrets::{FileSecrets, SecretError, SecretPlace, SecretStore};
use std::sync::Mutex;
use zeroize::Zeroizing;

/// What a keyring says when it can't do what was asked.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum KeyringError {
    /// There is no Secret Service: nothing answers on the bus and nothing
    /// can be started.
    Absent,
    /// It is locked, and the person didn't unlock it.
    Locked,
    Failed(String),
}

/// A small key-value store in a keyring. The same shape as
/// [`SecretStore`], with the errors the fallback rules need.
pub trait Keyring: Send + Sync {
    /// Whether a Secret Service is there to be used. Unlocks nothing and
    /// asks nobody.
    fn available(&self) -> bool;
    fn get(&self, key: &str) -> Result<Option<Zeroizing<String>>, KeyringError>;
    fn set(&self, key: &str, value: &str) -> Result<(), KeyringError>;
    fn delete(&self, key: &str) -> Result<(), KeyringError>;
    /// Delete every secret of this app.
    fn clear(&self) -> Result<(), KeyringError>;
}

fn keyring_err(e: KeyringError) -> SecretError {
    match e {
        KeyringError::Absent => SecretError::new("no keyring is running"),
        KeyringError::Locked => SecretError::locked("the keyring is locked"),
        KeyringError::Failed(why) => SecretError::new(why),
    }
}

/// The store on Linux: a [`Keyring`] or a file, as settled.
pub struct PlacedSecrets<K> {
    keyring: K,
    file: FileSecrets,
    /// `None` until [`SecretStore::settle`] has run: nothing is read or
    /// written before the place is known.
    place: Mutex<Option<SecretPlace>>,
}

impl<K: Keyring> PlacedSecrets<K> {
    pub fn new(keyring: K, file: FileSecrets) -> Self {
        PlacedSecrets {
            keyring,
            file,
            place: Mutex::new(None),
        }
    }

    fn settled(&self) -> Result<SecretPlace, SecretError> {
        self.place
            .lock()
            .expect("lock")
            .ok_or_else(|| SecretError::new("the secret store was used before it was set up"))
    }
}

impl<K: Keyring> SecretStore for PlacedSecrets<K> {
    fn get(&self, key: &str) -> Result<Option<Zeroizing<String>>, SecretError> {
        match self.settled()? {
            SecretPlace::Keyring => match self.keyring.get(key) {
                Ok(v) => Ok(v),
                // The keyring went away after it was chosen: nothing is
                // signed in. The file is not a place to look instead.
                Err(KeyringError::Absent) => Ok(None),
                Err(e) => Err(keyring_err(e)),
            },
            _ => self.file.get(key),
        }
    }

    fn set(&self, key: &str, value: &str) -> Result<(), SecretError> {
        match self.settled()? {
            SecretPlace::Keyring => self.keyring.set(key, value).map_err(keyring_err),
            _ => self.file.set(key, value),
        }
    }

    fn delete(&self, key: &str) -> Result<(), SecretError> {
        match self.settled()? {
            SecretPlace::Keyring => match self.keyring.delete(key) {
                // Nothing to delete from a keyring that isn't there.
                Ok(()) | Err(KeyringError::Absent) => Ok(()),
                Err(e) => Err(keyring_err(e)),
            },
            _ => self.file.delete(key),
        }
    }

    fn clear(&self) -> Result<(), SecretError> {
        match self.settled()? {
            SecretPlace::Keyring => match self.keyring.clear() {
                Ok(()) | Err(KeyringError::Absent) => Ok(()),
                Err(e) => Err(keyring_err(e)),
            },
            _ => self.file.clear(),
        }
    }

    fn place(&self) -> SecretPlace {
        self.place
            .lock()
            .expect("lock")
            .unwrap_or(SecretPlace::File)
    }

    fn settle(&self, recorded: Option<SecretPlace>) -> Result<Option<SecretPlace>, SecretError> {
        let place = match recorded {
            // Whatever was chosen stays chosen.
            Some(p @ (SecretPlace::Keyring | SecretPlace::File)) => p,
            // Anything else was written by another kind of build.
            Some(_) | None => {
                if self.keyring.available() {
                    SecretPlace::Keyring
                } else {
                    SecretPlace::File
                }
            }
        };
        *self.place.lock().expect("lock") = Some(place);
        Ok(Some(place))
    }

    fn keyring_offered(&self) -> bool {
        self.place() == SecretPlace::File && self.keyring.available()
    }

    fn move_to_keyring(&self) -> Result<(), SecretError> {
        if self.settled()? != SecretPlace::File {
            return Ok(());
        }
        if !self.keyring.available() {
            return Err(SecretError::new("no keyring is running"));
        }
        let entries = self.file.entries()?;
        // Every secret is in the keyring before any is taken out of the
        // file, and the place changes only after, so a failure half way
        // leaves the file as it was.
        for (key, value) in &entries {
            self.keyring.set(key, value).map_err(keyring_err)?;
        }
        *self.place.lock().expect("lock") = Some(SecretPlace::Keyring);
        self.file.clear()
    }
}

#[cfg(target_os = "linux")]
pub use service::SecretServiceKeyring;

#[cfg(target_os = "linux")]
mod service {
    use super::{Keyring, KeyringError};
    use secret_service::blocking::{Collection, SecretService};
    use secret_service::{EncryptionType, Error};
    use std::collections::HashMap;
    use zeroize::Zeroizing;

    /// The Secret Service over D-Bus: one item per secret in the default
    /// collection, with the attributes `application = <service>` and
    /// `key = <key>`, labelled "Faro Ally".
    pub struct SecretServiceKeyring {
        service: String,
    }

    impl SecretServiceKeyring {
        pub fn new(service: impl Into<String>) -> Self {
            SecretServiceKeyring {
                service: service.into(),
            }
        }

        fn attributes<'a>(&'a self, key: &'a str) -> HashMap<&'a str, &'a str> {
            HashMap::from([("application", self.service.as_str()), ("key", key)])
        }

        /// A session with the service, and its default collection unlocked
        /// (which may show the system's prompt).
        fn open(
            &self,
            f: impl FnOnce(&Collection<'_>) -> Result<Output, Error>,
        ) -> Result<Output, KeyringError> {
            let ss = SecretService::connect(EncryptionType::Dh).map_err(classify)?;
            let collection = ss.get_default_collection().map_err(classify)?;
            if collection.is_locked().map_err(classify)? {
                collection.unlock().map_err(classify)?;
            }
            f(&collection).map_err(classify)
        }
    }

    /// What a call answers: a secret, or nothing.
    type Output = Option<Zeroizing<String>>;

    /// Whether a service-level error means there is no Secret Service at
    /// all, as opposed to one that failed. A bus with nothing to answer the
    /// name, and nothing that can be started to, is the first.
    pub(super) fn is_absent(e: &Error) -> bool {
        use zbus::fdo::Error as Fdo;
        match e {
            Error::Unavailable => true,
            Error::ZbusFdo(Fdo::ServiceUnknown(_) | Fdo::NameHasNoOwner(_)) => true,
            Error::Zbus(zbus::Error::FDO(f)) => {
                matches!(**f, Fdo::ServiceUnknown(_) | Fdo::NameHasNoOwner(_))
            }
            Error::Zbus(zbus::Error::MethodError(name, _, _)) => {
                matches!(
                    name.as_str(),
                    "org.freedesktop.DBus.Error.ServiceUnknown"
                        | "org.freedesktop.DBus.Error.NameHasNoOwner"
                )
            }
            _ => false,
        }
    }

    pub(super) fn classify(e: Error) -> KeyringError {
        if is_absent(&e) {
            return KeyringError::Absent;
        }
        match e {
            // The person dismissed the unlock prompt, or it was left.
            Error::Locked | Error::Prompt | Error::PromptDisconnected => KeyringError::Locked,
            // The system's own words: never the attributes or a secret.
            other => KeyringError::Failed(other.to_string()),
        }
    }

    impl Keyring for SecretServiceKeyring {
        fn available(&self) -> bool {
            // A session and a default collection, with nothing unlocked.
            match SecretService::connect(EncryptionType::Dh) {
                Ok(ss) => match ss.get_default_collection() {
                    Ok(_) => true,
                    Err(e) => !is_absent(&e),
                },
                Err(e) => !is_absent(&e),
            }
        }

        fn get(&self, key: &str) -> Result<Option<Zeroizing<String>>, KeyringError> {
            self.open(|collection| {
                let items = collection.search_items(self.attributes(key))?;
                let Some(item) = items.first() else {
                    return Ok(None);
                };
                let secret = Zeroizing::new(item.get_secret()?);
                Ok(std::str::from_utf8(&secret)
                    .ok()
                    .map(|s| Zeroizing::new(s.to_owned())))
            })
        }

        fn set(&self, key: &str, value: &str) -> Result<(), KeyringError> {
            self.open(|collection| {
                collection.create_item(
                    "Faro Ally",
                    self.attributes(key),
                    value.as_bytes(),
                    true,
                    "text/plain",
                )?;
                Ok(None)
            })
            .map(|_| ())
        }

        fn delete(&self, key: &str) -> Result<(), KeyringError> {
            self.open(|collection| {
                for item in collection.search_items(self.attributes(key))? {
                    item.delete()?;
                }
                Ok(None)
            })
            .map(|_| ())
        }

        fn clear(&self) -> Result<(), KeyringError> {
            self.open(|collection| {
                let all = HashMap::from([("application", self.service.as_str())]);
                for item in collection.search_items(all)? {
                    item.delete()?;
                }
                Ok(None)
            })
            .map(|_| ())
        }
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        #[test]
        fn a_bus_with_no_service_is_absent_and_other_trouble_is_not() {
            use zbus::fdo::Error as Fdo;
            assert!(is_absent(&Error::Unavailable));
            assert!(is_absent(&Error::ZbusFdo(Fdo::ServiceUnknown("x".into()))));
            assert!(is_absent(&Error::ZbusFdo(Fdo::NameHasNoOwner("x".into()))));
            assert!(!is_absent(&Error::ZbusFdo(Fdo::Failed("x".into()))));
            assert!(!is_absent(&Error::Locked));
            assert!(!is_absent(&Error::Prompt));
            assert_eq!(classify(Error::Prompt), KeyringError::Locked);
            assert_eq!(classify(Error::Locked), KeyringError::Locked);
            assert_eq!(classify(Error::Unavailable), KeyringError::Absent);
            assert!(matches!(classify(Error::NoResult), KeyringError::Failed(_)));
        }

        /// The real Secret Service, which CI runs against gnome-keyring on a
        /// private session bus (`.github/workflows/ally.yml`, job `linux`).
        /// Not run by default: it needs a bus and an unlocked keyring, and
        /// writes to them. `cargo test -p faro-ally --lib secret_service --
        /// --ignored`.
        #[test]
        #[ignore = "needs a session bus with an unlocked Secret Service"]
        fn secret_service_store() {
            let store = SecretServiceKeyring::new("org.faro-project.ally.test");
            assert!(store.available());
            store.clear().unwrap();
            assert!(store.get("a").unwrap().is_none());
            store.set("a", "one").unwrap();
            store.set("b", "two").unwrap();
            store.set("a", "three").unwrap();
            assert_eq!(store.get("a").unwrap().unwrap().as_str(), "three");
            store.delete("a").unwrap();
            store.delete("a").unwrap();
            assert!(store.get("a").unwrap().is_none());
            assert_eq!(store.get("b").unwrap().unwrap().as_str(), "two");
            // Another service's items are not this one's.
            let other = SecretServiceKeyring::new("org.faro-project.ally.test2");
            other.set("b", "elsewhere").unwrap();
            store.clear().unwrap();
            assert!(store.get("b").unwrap().is_none());
            assert_eq!(other.get("b").unwrap().unwrap().as_str(), "elsewhere");
            other.clear().unwrap();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;

    /// A keyring on no bus at all: switches say whether it is there and
    /// whether the person unlocks it.
    #[derive(Default)]
    struct Fake {
        items: Mutex<BTreeMap<String, String>>,
        absent: std::sync::atomic::AtomicBool,
        locked: std::sync::atomic::AtomicBool,
    }

    impl Fake {
        fn state(&self) -> Result<(), KeyringError> {
            use std::sync::atomic::Ordering::SeqCst;
            if self.absent.load(SeqCst) {
                return Err(KeyringError::Absent);
            }
            if self.locked.load(SeqCst) {
                return Err(KeyringError::Locked);
            }
            Ok(())
        }
        fn put(&self, absent: bool, locked: bool) {
            use std::sync::atomic::Ordering::SeqCst;
            self.absent.store(absent, SeqCst);
            self.locked.store(locked, SeqCst);
        }
    }

    impl Keyring for &Fake {
        fn available(&self) -> bool {
            !self.absent.load(std::sync::atomic::Ordering::SeqCst)
        }
        fn get(&self, key: &str) -> Result<Option<Zeroizing<String>>, KeyringError> {
            self.state()?;
            Ok(self
                .items
                .lock()
                .unwrap()
                .get(key)
                .map(|v| Zeroizing::new(v.clone())))
        }
        fn set(&self, key: &str, value: &str) -> Result<(), KeyringError> {
            self.state()?;
            self.items.lock().unwrap().insert(key.into(), value.into());
            Ok(())
        }
        fn delete(&self, key: &str) -> Result<(), KeyringError> {
            self.state()?;
            self.items.lock().unwrap().remove(key);
            Ok(())
        }
        fn clear(&self) -> Result<(), KeyringError> {
            self.state()?;
            self.items.lock().unwrap().clear();
            Ok(())
        }
    }

    fn store<'a>(fake: &'a Fake, dir: &tempfile::TempDir) -> PlacedSecrets<&'a Fake> {
        PlacedSecrets::new(fake, FileSecrets::new(dir.path().join("secrets.json")))
    }

    #[test]
    fn nothing_is_read_or_written_before_the_place_is_settled() {
        let (fake, dir) = (Fake::default(), tempfile::tempdir().unwrap());
        let s = store(&fake, &dir);
        assert!(s.get("a").is_err());
        assert!(s.set("a", "1").is_err());
        assert!(s.delete("a").is_err());
        assert!(s.clear().is_err());
        assert!(!dir.path().join("secrets.json").exists());
    }

    #[test]
    fn a_keyring_that_is_there_is_chosen_and_used() {
        let (fake, dir) = (Fake::default(), tempfile::tempdir().unwrap());
        let s = store(&fake, &dir);
        assert_eq!(s.settle(None).unwrap(), Some(SecretPlace::Keyring));
        assert_eq!(s.place(), SecretPlace::Keyring);
        s.set("token:acct_1", "t").unwrap();
        assert_eq!(s.get("token:acct_1").unwrap().unwrap().as_str(), "t");
        assert_eq!(fake.items.lock().unwrap().len(), 1);
        // Nothing was written to a file.
        assert!(!dir.path().join("secrets.json").exists());
        assert!(!s.keyring_offered());
        s.delete("token:acct_1").unwrap();
        assert!(s.get("token:acct_1").unwrap().is_none());
    }

    #[test]
    fn no_keyring_at_the_start_means_the_file_and_it_is_said() {
        let (fake, dir) = (Fake::default(), tempfile::tempdir().unwrap());
        fake.put(true, false);
        let s = store(&fake, &dir);
        assert_eq!(s.settle(None).unwrap(), Some(SecretPlace::File));
        assert_eq!(s.place(), SecretPlace::File);
        s.set("token:acct_1", "t").unwrap();
        assert_eq!(s.get("token:acct_1").unwrap().unwrap().as_str(), "t");
        assert!(dir.path().join("secrets.json").exists());
        assert!(!s.keyring_offered());
    }

    #[test]
    fn the_choice_is_what_was_recorded_not_what_is_there_now() {
        let (fake, dir) = (Fake::default(), tempfile::tempdir().unwrap());
        // Chosen: the file. A keyring is there now, and is not switched to,
        // only offered.
        let s = store(&fake, &dir);
        assert_eq!(
            s.settle(Some(SecretPlace::File)).unwrap(),
            Some(SecretPlace::File)
        );
        s.set("token:acct_1", "t").unwrap();
        assert_eq!(s.place(), SecretPlace::File);
        assert!(s.keyring_offered());
        assert!(fake.items.lock().unwrap().is_empty());

        // Chosen: the keyring. It is gone now, and the file is not used
        // instead.
        let (fake, dir) = (Fake::default(), tempfile::tempdir().unwrap());
        fake.put(true, false);
        let s = store(&fake, &dir);
        assert_eq!(
            s.settle(Some(SecretPlace::Keyring)).unwrap(),
            Some(SecretPlace::Keyring)
        );
        // Signed out as far as anyone can tell, and nothing to delete.
        assert!(s.get("token:acct_1").unwrap().is_none());
        s.delete("token:acct_1").unwrap();
        s.clear().unwrap();
        // A sign-in can't be kept, and isn't kept in a file.
        assert!(s.set("token:acct_1", "t").is_err());
        assert!(!dir.path().join("secrets.json").exists());
    }

    #[test]
    fn a_locked_keyring_is_not_a_reason_to_use_the_file() {
        let (fake, dir) = (Fake::default(), tempfile::tempdir().unwrap());
        let s = store(&fake, &dir);
        s.settle(None).unwrap();
        s.set("token:acct_1", "t").unwrap();
        // The person dismissed the prompt.
        fake.put(false, true);
        let e = s.get("token:acct_1").unwrap_err();
        assert!(e.is_locked());
        assert!(s.set("token:acct_1", "u").unwrap_err().is_locked());
        assert!(!dir.path().join("secrets.json").exists());
        // Asked again later, and unlocked this time.
        fake.put(false, false);
        assert_eq!(s.get("token:acct_1").unwrap().unwrap().as_str(), "t");
        assert_eq!(s.place(), SecretPlace::Keyring);
    }

    #[test]
    fn a_keyring_that_appears_later_is_offered_and_moving_to_it_is_all_or_nothing() {
        let (fake, dir) = (Fake::default(), tempfile::tempdir().unwrap());
        fake.put(true, false);
        let s = store(&fake, &dir);
        s.settle(None).unwrap();
        s.set("token:acct_1", "t1").unwrap();
        s.set("bio:acct_1", "b1").unwrap();
        assert!(!s.keyring_offered());

        // It appears, but locked: the move fails and changes nothing.
        fake.put(false, true);
        assert!(s.keyring_offered());
        assert!(s.move_to_keyring().unwrap_err().is_locked());
        assert_eq!(s.place(), SecretPlace::File);
        assert_eq!(s.get("token:acct_1").unwrap().unwrap().as_str(), "t1");
        assert!(dir.path().join("secrets.json").exists());

        // The person unlocks it.
        fake.put(false, false);
        s.move_to_keyring().unwrap();
        assert_eq!(s.place(), SecretPlace::Keyring);
        assert!(!dir.path().join("secrets.json").exists());
        assert_eq!(fake.items.lock().unwrap().len(), 2);
        assert_eq!(s.get("token:acct_1").unwrap().unwrap().as_str(), "t1");
        assert_eq!(s.get("bio:acct_1").unwrap().unwrap().as_str(), "b1");
        assert!(!s.keyring_offered());
        // Moving again is nothing to do.
        s.move_to_keyring().unwrap();
    }

    #[test]
    fn there_is_nothing_to_move_to_when_no_keyring_runs() {
        let (fake, dir) = (Fake::default(), tempfile::tempdir().unwrap());
        fake.put(true, false);
        let s = store(&fake, &dir);
        s.settle(None).unwrap();
        s.set("token:acct_1", "t").unwrap();
        assert!(s.move_to_keyring().is_err());
        assert_eq!(s.place(), SecretPlace::File);
        assert_eq!(s.get("token:acct_1").unwrap().unwrap().as_str(), "t");
    }

    #[test]
    fn clearing_empties_whichever_place_is_used() {
        let (fake, dir) = (Fake::default(), tempfile::tempdir().unwrap());
        let s = store(&fake, &dir);
        s.settle(None).unwrap();
        s.set("a", "1").unwrap();
        s.clear().unwrap();
        assert!(fake.items.lock().unwrap().is_empty());

        let (fake, dir) = (Fake::default(), tempfile::tempdir().unwrap());
        fake.put(true, false);
        let s = store(&fake, &dir);
        s.settle(None).unwrap();
        s.set("a", "1").unwrap();
        s.clear().unwrap();
        assert!(s.get("a").unwrap().is_none());
    }
}
