//! Website blocking on computers and Android (docs/BLOCKING.md §6,
//! PROTOCOL.md §12): device **inbox keys** and the member-signed **block
//! list**.
//!
//! * A [`DeviceInboxKey`] is an X25519 key a device makes for itself and
//!   signs with its own device signing key. A browser trusts it only if that
//!   signature verifies under the `device_sign_pubkey` of the device's
//!   member-signed [`DeviceEndorsement`](crate::keys::DeviceEndorsement), so
//!   the instance can't substitute a key of its own
//!   (`faro_crypto::verify_inbox_key`).
//! * A [`BlockList`] is what the member chose to block: sites, categories,
//!   allowed sites and the unblock delay. The member's browser signs it with
//!   the member key, then seals the signed list as one item
//!   ([`SealedBlockList`]) to every approved device's inbox key and to the
//!   member's own encryption key. Like the recipient manifest (PROTOCOL.md
//!   §5.1) it is versioned and linked to the version before it by
//!   `prev_hash`, so the instance can delay a list but never forge it, roll
//!   it back or fork it.
//!
//! The instance sees how often the list changes, and when, never what is in
//! it.

use crate::encoding::{Canonical, EncPublicKey, Hash32};
use crate::event::EncryptedItem;
use crate::ids::{DeviceId, InstanceId, UserId};
use serde::{Deserialize, Serialize};

const TAG_DEVICE_INBOX_KEY: &str = "faro/device-inbox-key/v1";
const TAG_BLOCK_LIST: &str = "faro/block-list/v1";
const TAG_BLOCK_LIST_BODY: &str = "faro/block-list-body/v1";

/// Most sites a list may block (BLOCKING.md §5).
pub const MAX_BLOCK_SITES: usize = 2_000;
/// Most allowed sites a list may carry: the same bound as
/// [`MAX_BLOCK_SITES`].
pub const MAX_ALLOWED_SITES: usize = 2_000;
/// Most categories a list may name: one per bit of the domain bundle's mask.
pub const MAX_BLOCK_CATEGORIES: usize = 64;
/// Longest category name, in bytes.
pub const MAX_CATEGORY_LEN: usize = 32;
/// Longest host name, in bytes (DNS's limit without the trailing dot).
pub const MAX_HOST_LEN: usize = 253;
/// Longest label of a host name, in bytes.
pub const MAX_LABEL_LEN: usize = 63;
/// The longest unblock delay: 72 hours.
pub const MAX_BLOCK_DELAY_SECS: u32 = 72 * 3600;
/// The shortest unblock delay a device runs: 24 hours. The web app signs
/// nothing shorter. A list may still say less (one saved before this
/// minimum, when 0 was allowed): it stays valid, and devices wait this
/// long anyway (`faro_core::blocklist::delay_hours`).
pub const MIN_BLOCK_DELAY_SECS: u32 = 24 * 3600;
/// The delay the web app offers first: 24 hours.
pub const DEFAULT_BLOCK_DELAY_SECS: u32 = 24 * 3600;
/// Most envelopes on a sealed list: the member and their approved devices,
/// inside the instance's limit of 64 envelopes an item.
pub const MAX_BLOCK_LIST_RECIPIENTS: usize = 64;
/// Most ciphertext bytes in a sealed list. A list at every limit, as JSON
/// with its signature, fits with room to spare (a test checks it).
pub const MAX_BLOCK_LIST_CIPHERTEXT: usize = 1_152 * 1024;
/// Most bytes a client reads of `GET /v1/devices/self/block-list` (and the
/// instance accepts in an upload) before parsing: a [`SealedBlockList`] at
/// every limit, base64 and its envelopes included, fits (a test checks it).
pub const MAX_BLOCK_LIST_FETCH_BYTES: usize = 2 * 1024 * 1024;

/// "Device D of member M on instance I reads block lists sealed to this
/// X25519 key." Signed by the **device's** Ed25519 key, not the member's
/// (BLOCKING.md §6.1, proposal P2): an enrolled device makes it the first
/// time it runs a version with blocking, with no new approval.
///
/// On the wire, a [`Signed`](crate::keys::Signed) `DeviceInboxKey` is its
/// fields flattened with `sig`, like an endorsement.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeviceInboxKey {
    pub instance_id: InstanceId,
    pub member_id: UserId,
    pub device_id: DeviceId,
    pub inbox_pubkey: EncPublicKey,
    /// Unix ms when the device made the key.
    pub created_at_ms: i64,
}

impl DeviceInboxKey {
    /// `Canonical("faro/device-inbox-key/v1").str(instance_id).str(member_id)
    /// .str(device_id).fixed(inbox_pubkey).i64(created_at_ms)`.
    pub fn signing_bytes(&self) -> Vec<u8> {
        Canonical::new(TAG_DEVICE_INBOX_KEY)
            .str(self.instance_id.as_str())
            .str(self.member_id.as_str())
            .str(self.device_id.as_str())
            .fixed(self.inbox_pubkey.as_bytes())
            .i64(self.created_at_ms)
            .finish()
    }

    /// The structural checks that need no keys: well-formed ids. Whether the
    /// key is usable (not a small-order point) and who signed it are
    /// `faro_crypto::verify_inbox_key`'s job.
    pub fn validate(&self) -> Result<(), BlockListError> {
        check_id(self.instance_id.is_well_formed(), self.instance_id.as_str())?;
        check_id(self.member_id.is_well_formed(), self.member_id.as_str())?;
        check_id(self.device_id.is_well_formed(), self.device_id.as_str())
    }
}

/// The envelope `recipient` under which a block list is sealed to a
/// device's inbox key: the device's own `dev_…` id. [`Envelope`]'s
/// recipient is typed as a user id because every other item goes to people.
///
/// [`Envelope`]: crate::event::Envelope
pub fn device_recipient(device_id: &DeviceId) -> UserId {
    UserId::new(device_id.as_str())
}

/// What a member chose to block (BLOCKING.md §5, §6.2), signed with the
/// member key under `faro/block-list/v1`.
///
/// * `version` starts at 1 and goes up by exactly 1 with every change,
///   including the re-issue when a device is approved (§6.4).
/// * `prev_hash` is the [`hash`](Self::hash) of version `version - 1`, the
///   list this one was built on, and 32 zero bytes at version 1.
/// * `categories`, `sites` and `allowed` are each sorted strictly ascending
///   (bytewise), so one choice has exactly one encoding. Sites and allowed
///   sites are host names in the form [`is_valid_host`] accepts: lower-case
///   ASCII, IDNA A-labels, no trailing dot. A site also blocks its
///   subdomains, and an allowed site also allows its subdomains.
/// * A category the device's domain bundle doesn't know is ignored by that
///   device, so a newer bundle's categories never make a list invalid.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BlockList {
    pub instance_id: InstanceId,
    pub member_id: UserId,
    pub version: u64,
    pub prev_hash: Hash32,
    pub issued_at_ms: i64,
    /// How long a loosening waits on each device, from when the device
    /// receives it: 0 to [`MAX_BLOCK_DELAY_SECS`], of which devices hold
    /// anything under [`MIN_BLOCK_DELAY_SECS`] to that.
    pub delay_secs: u32,
    /// Domain bundle categories to block (`adult`, `gambling`).
    pub categories: Vec<String>,
    /// Sites to block, with their subdomains.
    pub sites: Vec<String>,
    /// Sites a category would block but the member allows, with their
    /// subdomains. The block list wins over it.
    pub allowed: Vec<String>,
}

/// A pointer to one exact block list version: what a device keeps as its
/// checkpoint, and what `prev_hash` and the sealed form name.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct BlockListRef {
    pub version: u64,
    pub hash: Hash32,
}

/// Structural problems with an inbox key, a block list or a sealed block
/// list, found without keys.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum BlockListError {
    #[error("malformed id: {0}")]
    MalformedId(String),
    #[error("block list version must be at least 1")]
    ZeroVersion,
    #[error("a block list above version 1 must name the version it follows (prev_hash)")]
    MissingPrevHash,
    #[error("version 1 of a block list follows nothing, so its prev_hash must be zero")]
    UnexpectedPrevHash,
    #[error("the unblock delay is {0} s, more than the maximum of {MAX_BLOCK_DELAY_SECS}")]
    DelayTooLong(u32),
    #[error("the list has {count} {list}, more than the maximum of {max}")]
    TooMany {
        list: &'static str,
        count: usize,
        max: usize,
    },
    #[error("entry {index} of {list} is not a valid name")]
    BadEntry { list: &'static str, index: usize },
    #[error("{list} are not sorted strictly ascending (unsorted or duplicate at {index})")]
    NotSorted { list: &'static str, index: usize },
    #[error("a sealed block list must use {}", EncryptedItem::ALG)]
    BadAlgorithm,
    #[error("a sealed block list has {0} envelopes; it needs 1 to {MAX_BLOCK_LIST_RECIPIENTS}")]
    BadEnvelopes(usize),
    #[error("a sealed block list's ciphertext is longer than {MAX_BLOCK_LIST_CIPHERTEXT} bytes")]
    TooLarge,
}

fn check_id(ok: bool, id: &str) -> Result<(), BlockListError> {
    if ok {
        Ok(())
    } else {
        // Ids are bounded only after this check, so keep the message short.
        Err(BlockListError::MalformedId(id.chars().take(80).collect()))
    }
}

/// Whether `host` is a host name as a block list carries it: 1 to
/// [`MAX_HOST_LEN`] bytes of dot-separated labels, each 1 to
/// [`MAX_LABEL_LEN`] bytes of lower-case ASCII letters, digits, `-` and `_`.
/// No trailing dot, no `*.`, no upper case: exactly the names
/// `faro_dnsfilter::normalize_entry` returns unchanged, so a device can hand
/// them to its filter as they are. Internationalized names are carried as
/// IDNA A-labels (`xn--…`); the web app converts what the member types.
pub fn is_valid_host(host: &str) -> bool {
    !host.is_empty()
        && host.len() <= MAX_HOST_LEN
        && host.split('.').all(|l| {
            !l.is_empty()
                && l.len() <= MAX_LABEL_LEN
                && l.bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'_')
        })
}

/// Whether `name` is a category name a block list may carry: 1 to
/// [`MAX_CATEGORY_LEN`] bytes of lower-case ASCII letters, digits and `_`,
/// starting with a letter (`adult`, `proxy_vpn`, `custom_3`). It also makes
/// the setting key `block.category.<name>`.
pub fn is_valid_category(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= MAX_CATEGORY_LEN
        && name.as_bytes()[0].is_ascii_lowercase()
        && name
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
}

fn check_list(
    list: &'static str,
    entries: &[String],
    max: usize,
    valid: fn(&str) -> bool,
) -> Result<(), BlockListError> {
    if entries.len() > max {
        return Err(BlockListError::TooMany {
            list,
            count: entries.len(),
            max,
        });
    }
    for (index, e) in entries.iter().enumerate() {
        if !valid(e) {
            return Err(BlockListError::BadEntry { list, index });
        }
        if index > 0 && entries[index - 1] >= *e {
            return Err(BlockListError::NotSorted { list, index });
        }
    }
    Ok(())
}

fn check_link(version: u64, prev_hash: &Hash32) -> Result<(), BlockListError> {
    match (version, *prev_hash == Hash32::ZERO) {
        (0, _) => Err(BlockListError::ZeroVersion),
        (1, false) => Err(BlockListError::UnexpectedPrevHash),
        (v, true) if v > 1 => Err(BlockListError::MissingPrevHash),
        _ => Ok(()),
    }
}

impl BlockList {
    /// The structural rules from the type docs: well-formed ids, version at
    /// least 1, `prev_hash` zero exactly at version 1, the delay range, the
    /// size limits, host and category syntax, and sorted, unique entries.
    /// Run it **before** the signature check: it needs no keys and bounds
    /// the work a hostile document causes. Signature checks are the
    /// caller's job (`faro_crypto::verify_signed`, or
    /// `faro_crypto::open_block_list`, which does both).
    pub fn validate(&self) -> Result<(), BlockListError> {
        check_id(self.instance_id.is_well_formed(), self.instance_id.as_str())?;
        check_id(self.member_id.is_well_formed(), self.member_id.as_str())?;
        check_link(self.version, &self.prev_hash)?;
        if self.delay_secs > MAX_BLOCK_DELAY_SECS {
            return Err(BlockListError::DelayTooLong(self.delay_secs));
        }
        check_list(
            "categories",
            &self.categories,
            MAX_BLOCK_CATEGORIES,
            is_valid_category,
        )?;
        check_list("sites", &self.sites, MAX_BLOCK_SITES, is_valid_host)?;
        check_list("allowed", &self.allowed, MAX_ALLOWED_SITES, is_valid_host)
    }

    /// Canonical bytes the member signs:
    ///
    /// `Canonical("faro/block-list/v1").str(instance_id).str(member_id)
    /// .u64(version).fixed(prev_hash).i64(issued_at_ms).u64(delay_secs)`,
    /// then for each of `categories`, `sites` and `allowed` in that order,
    /// `.u64(len)` followed by `.str(entry)` for each entry. `delay_secs` is
    /// written as a `u64`, the canonical encoding's only unsigned width
    /// besides `u16`.
    pub fn signing_bytes(&self) -> Vec<u8> {
        let mut c = Canonical::new(TAG_BLOCK_LIST)
            .str(self.instance_id.as_str())
            .str(self.member_id.as_str())
            .u64(self.version)
            .fixed(self.prev_hash.as_bytes())
            .i64(self.issued_at_ms)
            .u64(u64::from(self.delay_secs));
        for list in [&self.categories, &self.sites, &self.allowed] {
            c = c.u64(list.len() as u64);
            for e in list {
                c = c.str(e);
            }
        }
        c.finish()
    }

    /// Identity of this exact list: `BLAKE3(signing_bytes)`. The next
    /// version's `prev_hash` is this.
    pub fn hash(&self) -> Hash32 {
        Hash32::of(&self.signing_bytes())
    }

    /// The `(version, hash)` pair a device keeps as its checkpoint.
    pub fn reference(&self) -> BlockListRef {
        BlockListRef {
            version: self.version,
            hash: self.hash(),
        }
    }
}

/// The AAD a block list is sealed under (PROTOCOL.md §4.1):
/// `Canonical("faro/block-list-body/v1").str(instance_id).str(member_id)
/// .u64(version)`. It binds the ciphertext to its member and version, so
/// the instance can't serve one version's ciphertext as another's.
pub fn block_list_aad(instance_id: &InstanceId, member_id: &UserId, version: u64) -> Vec<u8> {
    Canonical::new(TAG_BLOCK_LIST_BODY)
        .str(instance_id.as_str())
        .str(member_id.as_str())
        .u64(version)
        .finish()
}

/// A member-signed [`BlockList`] sealed to its readers, as the member's
/// browser uploads it and the instance serves it.
///
/// The item's plaintext is the UTF-8 JSON of `Signed<BlockList>`, sealed
/// under [`block_list_aad`] with one envelope for each approved device's
/// inbox key (recipient [`device_recipient`]) and one for the member's own
/// encryption key (recipient the member's id), so the web app can read the
/// current list back.
///
/// `version`, `prev_hash` and `hash` repeat what is inside, in the clear,
/// because the instance can't open the item: it stores one row per version
/// and refuses an upload unless `version` is one more than the latest it
/// holds (1 when it holds none) and `prev_hash` is that latest row's `hash`
/// (zero when none). Readers check that all three match the signed list
/// they open (`faro_crypto::open_block_list`), so the instance can't
/// relabel anything.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SealedBlockList {
    pub version: u64,
    pub prev_hash: Hash32,
    pub hash: Hash32,
    pub item: EncryptedItem,
}

impl SealedBlockList {
    /// The structural checks the instance can make on an upload, and a
    /// reader makes before opening: version and link, the algorithm, 1 to
    /// [`MAX_BLOCK_LIST_RECIPIENTS`] envelopes, and the ciphertext size.
    pub fn validate(&self) -> Result<(), BlockListError> {
        check_link(self.version, &self.prev_hash)?;
        if self.item.alg != EncryptedItem::ALG {
            return Err(BlockListError::BadAlgorithm);
        }
        let n = self.item.envelopes.len();
        if n == 0 || n > MAX_BLOCK_LIST_RECIPIENTS {
            return Err(BlockListError::BadEnvelopes(n));
        }
        if self.item.ciphertext.len() > MAX_BLOCK_LIST_CIPHERTEXT {
            return Err(BlockListError::TooLarge);
        }
        Ok(())
    }

    /// The pointer this sealed list claims to be.
    pub fn reference(&self) -> BlockListRef {
        BlockListRef {
            version: self.version,
            hash: self.hash,
        }
    }
}

/// `settings_change` keys for block list changes (BLOCKING.md §7), which the
/// web app renders in words. A device announces each change it applies or
/// holds back with these.
///
/// | Key | Values |
/// |---|---|
/// | [`SITE`] | `old` is the domain when it was unblocked, `new` when it was blocked |
/// | [`ALLOWED`] | `new` is the domain when it was allowed, `old` when it no longer is |
/// | `block.category.<name>` ([`category_key`]) | [`BLOCKED`] or [`ALLOWED_VALUE`] |
/// | [`DELAY_HOURS`] | `0` to `72` ([`delay_hours_value`]) |
pub mod setting {
    /// A site blocked (`new`) or unblocked (`old`).
    pub const SITE: &str = "block.site";
    /// A site allowed (`new`) or no longer allowed (`old`).
    pub const ALLOWED: &str = "block.allowed";
    /// Prefix of `block.category.<name>`.
    pub const CATEGORY_PREFIX: &str = "block.category.";
    /// The unblock delay, in hours.
    pub const DELAY_HOURS: &str = "block.delay_hours";
    /// A category's value when it is blocked.
    pub const BLOCKED: &str = "blocked";
    /// A category's value when it is not blocked.
    pub const ALLOWED_VALUE: &str = "allowed";

    /// `block.category.<name>`.
    pub fn category_key(name: &str) -> String {
        format!("{CATEGORY_PREFIX}{name}")
    }

    /// The value of [`DELAY_HOURS`] for a delay of `secs`: whole hours as
    /// an integer (`"24"`), which is all the web app signs, and anything
    /// else as a decimal number of hours (`"1.5"`).
    pub fn delay_hours_value(secs: u32) -> String {
        if secs.is_multiple_of(3600) {
            (secs / 3600).to_string()
        } else {
            (f64::from(secs) / 3600.0).to_string()
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::encoding::{Nonce24, Signature};
    use crate::event::Envelope;
    use crate::keys::Signed;

    fn list(version: u64, prev: Hash32) -> BlockList {
        BlockList {
            instance_id: InstanceId::new("inst_a"),
            member_id: UserId::new("usr_m"),
            version,
            prev_hash: prev,
            issued_at_ms: 1,
            delay_secs: DEFAULT_BLOCK_DELAY_SECS,
            categories: vec!["adult".into()],
            sites: vec!["example.com".into()],
            allowed: vec!["work.example.org".into()],
        }
    }

    #[test]
    fn inbox_key_bytes_and_json() {
        let k = DeviceInboxKey {
            instance_id: InstanceId::new("inst_a"),
            member_id: UserId::new("usr_m"),
            device_id: DeviceId::new("dev_d"),
            inbox_pubkey: EncPublicKey([3; 32]),
            created_at_ms: 7,
        };
        let want = Canonical::new("faro/device-inbox-key/v1")
            .str("inst_a")
            .str("usr_m")
            .str("dev_d")
            .fixed(&[3; 32])
            .i64(7)
            .finish();
        assert_eq!(k.signing_bytes(), want);
        assert_eq!(k.validate(), Ok(()));
        let s = Signed {
            body: k.clone(),
            sig: Signature([0; 64]),
        };
        let v = serde_json::to_value(&s).unwrap();
        assert_eq!(v["device_id"], "dev_d");
        assert_eq!(v["inbox_pubkey"], EncPublicKey([3; 32]).to_b64());
        assert!(v.get("sig").is_some());
        assert_eq!(
            serde_json::from_value::<Signed<DeviceInboxKey>>(v).unwrap(),
            s
        );
        let mut bad = k.clone();
        bad.device_id = DeviceId::new("usr_x");
        assert!(matches!(
            bad.validate(),
            Err(BlockListError::MalformedId(_))
        ));
        // Every field is bound.
        let mut other = k.clone();
        other.device_id = DeviceId::new("dev_e");
        assert_ne!(other.signing_bytes(), k.signing_bytes());
        let mut other = k.clone();
        other.created_at_ms = 8;
        assert_ne!(other.signing_bytes(), k.signing_bytes());
        // And it can't pass for a device endorsement or anything else.
        assert!(k.signing_bytes().starts_with(b"faro/device-inbox-key/v1\0"));
    }

    #[test]
    fn block_list_bytes() {
        let l = list(1, Hash32::ZERO);
        let want = Canonical::new("faro/block-list/v1")
            .str("inst_a")
            .str("usr_m")
            .u64(1)
            .fixed(&[0; 32])
            .i64(1)
            .u64(86_400)
            .u64(1)
            .str("adult")
            .u64(1)
            .str("example.com")
            .u64(1)
            .str("work.example.org")
            .finish();
        assert_eq!(l.signing_bytes(), want);
        assert_eq!(l.validate(), Ok(()));
        assert_eq!(l.reference().hash, Hash32::of(&want));
        let next = list(2, l.hash());
        assert_eq!(next.validate(), Ok(()));
    }

    #[test]
    fn block_list_bytes_bind_every_field_and_list() {
        let base = list(2, Hash32([1; 32]));
        let mut v = Vec::new();
        let mut l = base.clone();
        l.instance_id = InstanceId::new("inst_b");
        v.push(l);
        let mut l = base.clone();
        l.member_id = UserId::new("usr_n");
        v.push(l);
        let mut l = base.clone();
        l.version = 3;
        v.push(l);
        let mut l = base.clone();
        l.prev_hash = Hash32([2; 32]);
        v.push(l);
        let mut l = base.clone();
        l.issued_at_ms = 2;
        v.push(l);
        let mut l = base.clone();
        l.delay_secs = 0;
        v.push(l);
        // The same entry in another list is another document.
        let mut l = base.clone();
        l.allowed = l.sites.clone();
        l.sites.clear();
        v.push(l);
        let mut l = base.clone();
        l.sites.push("example.net".into());
        v.push(l);
        let mut l = base.clone();
        l.categories.clear();
        v.push(l);
        for l in v {
            assert_ne!(l.signing_bytes(), base.signing_bytes(), "{l:?}");
        }
        // An entry can't absorb the next one's bytes.
        let mut two = base.clone();
        two.sites = vec!["a.com".into(), "b.com".into()];
        let mut one = base.clone();
        one.sites = vec!["a.com\0\0\0\x05b.com".into()];
        assert_ne!(two.signing_bytes(), one.signing_bytes());
    }

    #[test]
    fn block_list_json_round_trips() {
        let l = list(2, Hash32([1; 32]));
        let v = serde_json::to_value(&l).unwrap();
        assert_eq!(v["prev_hash"], Hash32([1; 32]).to_prefixed_hex());
        assert_eq!(v["delay_secs"], 86_400);
        assert_eq!(v["sites"][0], "example.com");
        let back: BlockList = serde_json::from_value(v.clone()).unwrap();
        assert_eq!(back, l);
        // Every field is required: nothing reads as a default.
        let mut missing = v;
        missing.as_object_mut().unwrap().remove("allowed");
        assert!(serde_json::from_value::<BlockList>(missing).is_err());
    }

    #[test]
    fn links_are_checked() {
        assert_eq!(
            list(0, Hash32::ZERO).validate(),
            Err(BlockListError::ZeroVersion)
        );
        assert_eq!(
            list(1, Hash32([1; 32])).validate(),
            Err(BlockListError::UnexpectedPrevHash)
        );
        assert_eq!(
            list(2, Hash32::ZERO).validate(),
            Err(BlockListError::MissingPrevHash)
        );
    }

    #[test]
    fn delay_range() {
        let mut l = list(1, Hash32::ZERO);
        for ok in [0, 1, 3600, MAX_BLOCK_DELAY_SECS] {
            l.delay_secs = ok;
            assert_eq!(l.validate(), Ok(()), "{ok}");
        }
        l.delay_secs = MAX_BLOCK_DELAY_SECS + 1;
        assert_eq!(
            l.validate(),
            Err(BlockListError::DelayTooLong(MAX_BLOCK_DELAY_SECS + 1))
        );
    }

    #[test]
    fn host_syntax() {
        for ok in [
            "example.com",
            "www.example.com",
            "xn--bcher-kva.example",
            "a",
            "a-b_c.d1",
            "1.2.3.4",
            &format!("{}.com", "a".repeat(MAX_LABEL_LEN)),
            &vec!["a".repeat(MAX_LABEL_LEN); 4].join(".")[..MAX_HOST_LEN],
        ] {
            assert!(is_valid_host(ok), "{ok}");
        }
        for bad in [
            "",
            "Example.com",
            "example.com.",
            ".example.com",
            "a..b",
            "*.example.com",
            "exa mple.com",
            "example.com/path",
            "https://example.com",
            "example.com:443",
            "bücher.example",
            &format!("{}.com", "a".repeat(MAX_LABEL_LEN + 1)),
            &format!("{}.a", vec!["a".repeat(MAX_LABEL_LEN); 4].join(".")),
        ] {
            assert!(!is_valid_host(bad), "{bad}");
        }
    }

    #[test]
    fn category_syntax() {
        for ok in ["adult", "gambling", "proxy_vpn", "custom_3"] {
            assert!(is_valid_category(ok), "{ok}");
        }
        for bad in ["", "Adult", "3d", "_x", "a-b", "a.b", &"a".repeat(33)] {
            assert!(!is_valid_category(bad), "{bad}");
        }
    }

    #[test]
    fn entries_are_valid_sorted_and_unique() {
        let mut l = list(1, Hash32::ZERO);
        l.sites = vec!["b.com".into(), "a.com".into()];
        assert_eq!(
            l.validate(),
            Err(BlockListError::NotSorted {
                list: "sites",
                index: 1
            })
        );
        l.sites = vec!["a.com".into(), "a.com".into()];
        assert!(matches!(
            l.validate(),
            Err(BlockListError::NotSorted { list: "sites", .. })
        ));
        l.sites = vec!["a.com".into(), "B.com".into()];
        assert_eq!(
            l.validate(),
            Err(BlockListError::BadEntry {
                list: "sites",
                index: 1
            })
        );
        let mut l = list(1, Hash32::ZERO);
        l.allowed = vec!["x.com".into(), "x.com.".into()];
        assert_eq!(
            l.validate(),
            Err(BlockListError::BadEntry {
                list: "allowed",
                index: 1
            })
        );
        let mut l = list(1, Hash32::ZERO);
        l.categories = vec!["gambling".into(), "adult".into()];
        assert!(matches!(
            l.validate(),
            Err(BlockListError::NotSorted {
                list: "categories",
                ..
            })
        ));
        let mut l = list(1, Hash32::ZERO);
        l.member_id = UserId::new("dev_x");
        assert!(matches!(l.validate(), Err(BlockListError::MalformedId(_))));
        // An empty list is a valid list: nothing blocked.
        let mut l = list(1, Hash32::ZERO);
        l.categories.clear();
        l.sites.clear();
        l.allowed.clear();
        assert_eq!(l.validate(), Ok(()));
    }

    /// `n` distinct, sorted hosts of the longest length.
    fn long_hosts(n: usize) -> Vec<String> {
        let mut v: Vec<String> = (0..n)
            .map(|i| {
                let head = format!("{i:05}{}", "a".repeat(MAX_LABEL_LEN - 5));
                let tail = vec!["b".repeat(MAX_LABEL_LEN); 3].join(".");
                format!("{head}.{tail}")[..MAX_HOST_LEN].to_owned()
            })
            .collect();
        v.sort();
        v
    }

    fn maximal() -> BlockList {
        let mut l = list(u64::MAX, Hash32([9; 32]));
        l.issued_at_ms = i64::MIN;
        l.instance_id = InstanceId::new(format!("inst_{}", "i".repeat(64)));
        l.member_id = UserId::new(format!("usr_{}", "m".repeat(64)));
        l.delay_secs = MAX_BLOCK_DELAY_SECS;
        let mut cats: Vec<String> = (0..MAX_BLOCK_CATEGORIES)
            .map(|i| format!("c{i:02}{}", "x".repeat(MAX_CATEGORY_LEN - 3)))
            .collect();
        cats.sort();
        l.categories = cats;
        l.sites = long_hosts(MAX_BLOCK_SITES);
        l.allowed = long_hosts(MAX_ALLOWED_SITES);
        l
    }

    #[test]
    fn limits() {
        let l = maximal();
        assert_eq!(l.validate(), Ok(()));
        let mut over = l.clone();
        over.sites.push(format!("{}z", over.sites.last().unwrap()));
        assert!(matches!(
            over.validate(),
            Err(BlockListError::TooMany { list: "sites", .. })
        ));
        let mut over = l.clone();
        over.categories.push("zz".into());
        assert!(matches!(
            over.validate(),
            Err(BlockListError::TooMany {
                list: "categories",
                ..
            })
        ));

        // The largest list, signed, fits the ciphertext limit (the AEAD
        // adds a 16-byte tag), and sealed to the most recipients fits the
        // fetch limit.
        let signed = Signed {
            body: l.clone(),
            sig: Signature([0xff; 64]),
        };
        let plaintext = serde_json::to_vec(&signed).unwrap();
        assert!(
            plaintext.len() + 16 <= MAX_BLOCK_LIST_CIPHERTEXT,
            "{} bytes",
            plaintext.len()
        );
        let sealed = SealedBlockList {
            version: l.version,
            prev_hash: l.prev_hash,
            hash: l.hash(),
            item: EncryptedItem {
                alg: EncryptedItem::ALG.into(),
                nonce: Nonce24([0; 24]),
                ciphertext: vec![0xff; MAX_BLOCK_LIST_CIPHERTEXT],
                envelopes: (0..MAX_BLOCK_LIST_RECIPIENTS)
                    .map(|i| Envelope {
                        recipient: UserId::new(format!("dev_{i:064}")),
                        key_id: "0123456789abcdef".into(),
                        wrapped_key: vec![0xff; 80],
                    })
                    .collect(),
            },
        };
        assert_eq!(sealed.validate(), Ok(()));
        assert!(serde_json::to_vec(&sealed).unwrap().len() <= MAX_BLOCK_LIST_FETCH_BYTES);
    }

    #[test]
    fn sealed_list_checks() {
        let l = list(2, Hash32([1; 32]));
        let item = EncryptedItem {
            alg: EncryptedItem::ALG.into(),
            nonce: Nonce24([0; 24]),
            ciphertext: vec![1, 2, 3],
            envelopes: vec![Envelope {
                recipient: device_recipient(&DeviceId::new("dev_d")),
                key_id: "k".into(),
                wrapped_key: vec![0; 80],
            }],
        };
        let s = SealedBlockList {
            version: l.version,
            prev_hash: l.prev_hash,
            hash: l.hash(),
            item,
        };
        assert_eq!(s.validate(), Ok(()));
        assert_eq!(s.reference(), l.reference());
        let v = serde_json::to_value(&s).unwrap();
        assert_eq!(v["item"]["envelopes"][0]["recipient"], "dev_d");
        assert_eq!(serde_json::from_value::<SealedBlockList>(v).unwrap(), s);

        let mut bad = s.clone();
        bad.prev_hash = Hash32::ZERO;
        assert_eq!(bad.validate(), Err(BlockListError::MissingPrevHash));
        let mut bad = s.clone();
        bad.item.alg = "aes".into();
        assert_eq!(bad.validate(), Err(BlockListError::BadAlgorithm));
        let mut bad = s.clone();
        bad.item.envelopes.clear();
        assert_eq!(bad.validate(), Err(BlockListError::BadEnvelopes(0)));
        let mut bad = s.clone();
        bad.item.envelopes = vec![s.item.envelopes[0].clone(); MAX_BLOCK_LIST_RECIPIENTS + 1];
        assert!(matches!(
            bad.validate(),
            Err(BlockListError::BadEnvelopes(_))
        ));
        let mut bad = s;
        bad.item.ciphertext = vec![0; MAX_BLOCK_LIST_CIPHERTEXT + 1];
        assert_eq!(bad.validate(), Err(BlockListError::TooLarge));
    }

    #[test]
    fn aad_binds_member_and_version() {
        let (i, m) = (InstanceId::new("inst_a"), UserId::new("usr_m"));
        let a = block_list_aad(&i, &m, 1);
        assert_eq!(
            a,
            Canonical::new("faro/block-list-body/v1")
                .str("inst_a")
                .str("usr_m")
                .u64(1)
                .finish()
        );
        assert_ne!(a, block_list_aad(&i, &m, 2));
        assert_ne!(a, block_list_aad(&i, &UserId::new("usr_n"), 1));
    }

    #[test]
    fn setting_keys() {
        assert_eq!(setting::category_key("adult"), "block.category.adult");
        assert_eq!(setting::delay_hours_value(0), "0");
        assert_eq!(setting::delay_hours_value(86_400), "24");
        assert_eq!(setting::delay_hours_value(MAX_BLOCK_DELAY_SECS), "72");
        assert_eq!(setting::delay_hours_value(5_400), "1.5");
    }
}
