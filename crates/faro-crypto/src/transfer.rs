//! Giving a new device the account seed from one that is unlocked
//! (PROTOCOL.md §15.8).
//!
//! The new device N makes a one-use X25519 key pair (`t_sk`, `t_pk`,
//! [`EncryptionKeypair::generate`]) and shows `t_pk`. The unlocked device U
//! picks six check digits ([`generate_check_digits`]), seals the payload
//! below to `t_pk` ([`seal_key_transfer`]) and uploads it under
//! [`key_transfer_id`]. N opens it ([`open_key_transfer`]), checks the seed
//! against the stored keys, and uses it only once the person has typed the
//! digits U shows ([`OpenedKeyTransfer::confirm`]).
//!
//! `payload = Canonical("faro/key-transfer/v1").str(instance_id)
//! .str(account_id).fixed(t_pk).str(check).fixed(seed)`.

use crate::{seal_to, validate_enc_pubkey, AccountSeed, CryptoError, EncryptionKeypair};
use faro_proto::api::MAX_KEY_TRANSFER_BYTES;
use faro_proto::encoding::Canonical;
use faro_proto::{EncPublicKey, InstanceId, UserId};
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

const TAG_KEY_TRANSFER: &str = "faro/key-transfer/v1";
/// The `BLAKE3-derive-key` context of a key transfer's id.
pub const KEY_TRANSFER_ID_CONTEXT: &str = "faro key transfer id v1";
/// Check digits in a key transfer.
pub const CHECK_DIGITS_LEN: usize = 6;

/// The id a transfer to `t_pk` is stored under: the first 16 bytes of
/// `BLAKE3-derive-key("faro key transfer id v1", t_pk)`, as lowercase hex.
/// The instance never learns `t_pk` from it.
pub fn key_transfer_id(t_pk: &EncPublicKey) -> String {
    blake3::derive_key(KEY_TRANSFER_ID_CONTEXT, t_pk.as_bytes())[..16]
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

/// Six decimal digits, uniformly from `000000` to `999999`.
pub fn generate_check_digits() -> Zeroizing<String> {
    // The largest multiple of 10^6 that fits in a u32: values at or above
    // it are drawn again, so every remainder is equally likely.
    const LIMIT: u32 = u32::MAX - u32::MAX % 1_000_000;
    loop {
        let n = Zeroizing::new(u32::from_be_bytes(crate::random_bytes::<4>()));
        if *n < LIMIT {
            return Zeroizing::new(format!("{:06}", *n % 1_000_000));
        }
    }
}

fn is_check_digits(s: &[u8]) -> bool {
    s.len() == CHECK_DIGITS_LEN && s.iter().all(u8::is_ascii_digit)
}

/// Whether `typed` is `check`, compared in constant time. Whitespace in
/// what the person typed is ignored; anything but six digits never matches.
pub fn check_digits_match(check: &str, typed: &str) -> bool {
    let typed: Zeroizing<Vec<u8>> =
        Zeroizing::new(typed.bytes().filter(|b| !b.is_ascii_whitespace()).collect());
    if !is_check_digits(check.as_bytes()) || typed.len() != CHECK_DIGITS_LEN {
        return false;
    }
    check.as_bytes().ct_eq(typed.as_slice()).into()
}

/// Seal `seed` to the new device's one-use key `t_pk`, with the check
/// digits U will show (`crypto_box_seal` of the payload in the module
/// docs). U calls this only after the person confirmed, and after opening
/// its keys afresh.
pub fn seal_key_transfer(
    instance: &InstanceId,
    account: &UserId,
    t_pk: &EncPublicKey,
    check: &str,
    seed: &AccountSeed,
) -> Result<Vec<u8>, CryptoError> {
    if !is_check_digits(check.as_bytes()) {
        return Err(CryptoError::Invalid("check digits are six digits".into()));
    }
    validate_enc_pubkey(t_pk)?;
    let head = Zeroizing::new(
        Canonical::new(TAG_KEY_TRANSFER)
            .str(instance.as_str())
            .str(account.as_str())
            .fixed(t_pk.as_bytes())
            .str(check)
            .finish(),
    );
    let mut payload = Zeroizing::new(Vec::with_capacity(head.len() + AccountSeed::LEN));
    payload.extend_from_slice(&head);
    payload.extend_from_slice(seed.as_bytes());
    seal_to(t_pk, &payload)
}

/// A key transfer N opened and checked: its seed, held back until the
/// person types the digits ([`Self::confirm`]). N never shows the digits.
pub struct OpenedKeyTransfer {
    check: Zeroizing<String>,
    seed: AccountSeed,
}

impl std::fmt::Debug for OpenedKeyTransfer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("OpenedKeyTransfer(..)")
    }
}

impl OpenedKeyTransfer {
    /// The seed, if `typed` is the transfer's check digits (in constant
    /// time); otherwise the transfer back, for another try. After three
    /// wrong entries the caller drops it and starts again.
    pub fn confirm(self, typed: &str) -> Result<AccountSeed, Self> {
        if check_digits_match(&self.check, typed) {
            Ok(self.seed)
        } else {
            Err(self)
        }
    }
}

/// Reads the canonical payload back, field by field.
struct Reader<'a>(&'a [u8]);

impl<'a> Reader<'a> {
    fn take(&mut self, n: usize) -> Option<&'a [u8]> {
        if self.0.len() < n {
            return None;
        }
        let (head, rest) = self.0.split_at(n);
        self.0 = rest;
        Some(head)
    }

    fn bytes(&mut self) -> Option<&'a [u8]> {
        let len = u32::from_be_bytes(self.take(4)?.try_into().ok()?);
        self.take(usize::try_from(len).ok()?)
    }
}

/// Open a key transfer with N's one-use key pair `t` and check what it
/// says: the tag, this `instance`, this `account` and N's own `t_pk`. The
/// seed must still be checked against the stored keys
/// ([`crate::AccountKeys::open`]) and confirmed by the digits.
pub fn open_key_transfer(
    t: &EncryptionKeypair,
    sealed: &[u8],
    instance: &InstanceId,
    account: &UserId,
) -> Result<OpenedKeyTransfer, CryptoError> {
    if sealed.len() > MAX_KEY_TRANSFER_BYTES {
        return Err(CryptoError::Invalid("key transfer too large".into()));
    }
    let payload = t.unseal(sealed)?;
    let bad = |what: &str| CryptoError::Invalid(format!("key transfer: {what}"));
    let mut r = Reader(&payload);
    let tag = r
        .take(TAG_KEY_TRANSFER.len() + 1)
        .ok_or_else(|| bad("tag"))?;
    if &tag[..TAG_KEY_TRANSFER.len()] != TAG_KEY_TRANSFER.as_bytes() || tag[tag.len() - 1] != 0 {
        return Err(bad("tag"));
    }
    if r.bytes() != Some(instance.as_str().as_bytes()) {
        return Err(bad("another instance"));
    }
    if r.bytes() != Some(account.as_str().as_bytes()) {
        return Err(bad("another account"));
    }
    if r.take(32) != Some(t.public().as_bytes().as_slice()) {
        return Err(bad("another device's key"));
    }
    let check = r
        .bytes()
        .filter(|c| is_check_digits(c))
        .ok_or_else(|| bad("check digits"))?;
    let check = Zeroizing::new(String::from_utf8_lossy(check).into_owned());
    let seed = r.take(AccountSeed::LEN).ok_or_else(|| bad("seed"))?;
    if !r.0.is_empty() {
        return Err(bad("trailing bytes"));
    }
    Ok(OpenedKeyTransfer {
        check,
        seed: AccountSeed::from_slice(seed)?,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn inst() -> InstanceId {
        InstanceId::new("inst_a")
    }

    fn me() -> UserId {
        UserId::new("usr_a")
    }

    #[test]
    fn a_transfer_opens_on_the_new_device_and_waits_for_the_digits() {
        let n = EncryptionKeypair::generate();
        let seed = AccountSeed::generate();
        let check = generate_check_digits();
        let sealed = seal_key_transfer(&inst(), &me(), &n.public(), &check, &seed).unwrap();
        assert!(sealed.len() <= MAX_KEY_TRANSFER_BYTES);
        let opened = open_key_transfer(&n, &sealed, &inst(), &me()).unwrap();
        assert_eq!(format!("{opened:?}"), "OpenedKeyTransfer(..)");
        let wrong = if check.as_str() == "000000" {
            "000001"
        } else {
            "000000"
        };
        let opened = opened.confirm(wrong).unwrap_err();
        let opened = opened.confirm("12345").unwrap_err();
        let typed = format!("{} {}", &check[..3], &check[3..]);
        let got = opened.confirm(&typed).unwrap();
        assert_eq!(got.as_bytes(), seed.as_bytes());
    }

    #[test]
    fn the_payload_is_the_canonical_encoding() {
        let n = EncryptionKeypair::generate();
        let seed = AccountSeed::from_bytes(&[9; 32]);
        let sealed = seal_key_transfer(&inst(), &me(), &n.public(), "012345", &seed).unwrap();
        let want = Canonical::new("faro/key-transfer/v1")
            .str("inst_a")
            .str("usr_a")
            .fixed(n.public().as_bytes())
            .str("012345")
            .fixed(&[9; 32])
            .finish();
        assert_eq!(&**n.unseal(&sealed).unwrap(), want.as_slice());
        // A sealed box adds 48 bytes; a transfer with the longest ids fits.
        let long_inst = InstanceId::new(format!("inst_{}", "i".repeat(64)));
        let long_acct = UserId::new(format!("usr_{}", "u".repeat(64)));
        let sealed =
            seal_key_transfer(&long_inst, &long_acct, &n.public(), "012345", &seed).unwrap();
        assert!(sealed.len() <= 300, "{}", sealed.len());
    }

    /// Seal an arbitrary payload, as someone who knows `t_pk` could.
    fn forged(n: &EncryptionKeypair, f: impl FnOnce(Canonical) -> Canonical) -> Vec<u8> {
        seal_to(
            &n.public(),
            &f(Canonical::new("faro/key-transfer/v1")).finish(),
        )
        .unwrap()
    }

    #[test]
    fn what_the_box_says_is_checked() {
        let n = EncryptionKeypair::generate();
        let seed = AccountSeed::generate();
        let sealed = seal_key_transfer(&inst(), &me(), &n.public(), "123456", &seed).unwrap();
        // For another instance, account, or device.
        assert!(open_key_transfer(&n, &sealed, &InstanceId::new("inst_b"), &me()).is_err());
        assert!(open_key_transfer(&n, &sealed, &inst(), &UserId::new("usr_b")).is_err());
        let other = EncryptionKeypair::generate();
        assert_eq!(
            open_key_transfer(&other, &sealed, &inst(), &me()).unwrap_err(),
            CryptoError::Decrypt
        );
        let to_other = seal_key_transfer(&inst(), &me(), &other.public(), "123456", &seed).unwrap();
        assert!(open_key_transfer(&other, &to_other, &inst(), &me()).is_ok());
        // Sealed to N but naming another device's key inside.
        let relayed = forged(&n, |c| {
            c.str("inst_a")
                .str("usr_a")
                .fixed(other.public().as_bytes())
                .str("123456")
                .fixed(&[1; 32])
        });
        assert!(open_key_transfer(&n, &relayed, &inst(), &me()).is_err());
        // Malformed payloads.
        let good = |c: Canonical| c.str("inst_a").str("usr_a").fixed(n.public().as_bytes());
        assert!(open_key_transfer(
            &n,
            &forged(&n, |c| good(c).str("123456").fixed(&[1; 32])),
            &inst(),
            &me()
        )
        .is_ok());
        for bad in [
            forged(&n, |c| good(c).str("12345").fixed(&[1; 32])),
            forged(&n, |c| good(c).str("12345a").fixed(&[1; 32])),
            forged(&n, |c| good(c).str("123456").fixed(&[1; 31])),
            forged(&n, |c| good(c).str("123456").fixed(&[1; 33])),
            forged(&n, |c| good(c).str("123456")),
            seal_to(
                &n.public(),
                &Canonical::new("faro/key-transfer/v2")
                    .str("inst_a")
                    .str("usr_a")
                    .fixed(n.public().as_bytes())
                    .str("123456")
                    .fixed(&[1; 32])
                    .finish(),
            )
            .unwrap(),
            seal_to(&n.public(), b"").unwrap(),
        ] {
            assert!(matches!(
                open_key_transfer(&n, &bad, &inst(), &me()),
                Err(CryptoError::Invalid(_))
            ));
        }
        assert!(matches!(
            open_key_transfer(&n, &[0; MAX_KEY_TRANSFER_BYTES + 1], &inst(), &me()),
            Err(CryptoError::Invalid(_))
        ));
        // U refuses bad digits and an unusable key.
        for check in ["12345", "1234567", "12345a", "١٢٣٤٥٦"] {
            assert!(seal_key_transfer(&inst(), &me(), &n.public(), check, &seed).is_err());
        }
        assert_eq!(
            seal_key_transfer(&inst(), &me(), &EncPublicKey([0; 32]), "123456", &seed).unwrap_err(),
            CryptoError::BadPublicKey
        );
    }

    #[test]
    fn transfer_ids() {
        let k = EncPublicKey([5; 32]);
        let id = key_transfer_id(&k);
        let want = blake3::derive_key("faro key transfer id v1", &[5; 32]);
        assert_eq!(id.len(), 32);
        assert!(faro_proto::api::is_well_formed_key_transfer_id(&id));
        let want: String = want[..16].iter().map(|b| format!("{b:02x}")).collect();
        assert_eq!(id, want);
        assert_ne!(id, key_transfer_id(&EncPublicKey([6; 32])));
    }

    #[test]
    fn check_digits_are_six_uniform_digits() {
        let mut seen = [0u32; 10];
        for _ in 0..2000 {
            let c = generate_check_digits();
            assert_eq!(c.len(), 6);
            assert!(c.bytes().all(|b| b.is_ascii_digit()));
            for b in c.bytes() {
                seen[usize::from(b - b'0')] += 1;
            }
        }
        // 12,000 digits: each should appear about 1,200 times.
        assert!(seen.iter().all(|&n| (900..1500).contains(&n)), "{seen:?}");
        assert!(check_digits_match("012345", "012345"));
        assert!(check_digits_match("012345", " 012 345\n"));
        assert!(!check_digits_match("012345", "012346"));
        assert!(!check_digits_match("012345", "12345"));
        assert!(!check_digits_match("012345", "0123456"));
        assert!(!check_digits_match("", ""));
        assert!(!check_digits_match("abcdef", "abcdef"));
    }
}
