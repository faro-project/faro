//! Account keys, key identifiers, and the signed documents that make the
//! key directory trustworthy even if the instance is not (PROTOCOL.md §5,
//! §15).
//!
//! In protocol version 2 every account has one key set (§4.3): an Ed25519
//! signing key, which is the account's identity, and an X25519 encryption
//! key bound to it by a [`MemberEncKeyBinding`]. Both are derived from one
//! seed (`faro_crypto::AccountSeed`). Member, ally, participant and
//! facilitator are relationships between accounts, recorded in signed lists
//! that name those keys.
//!
//! * A device encrypts only to keys its member signed with the signing key
//!   the device pinned at enrollment. The authority for "who may a device
//!   encrypt to right now" is the [`RecipientManifest`]: a single
//!   member-signed, **versioned** list that devices only ever move forward
//!   through (PROTOCOL.md §5.1).
//! * A [`PersonEndorsement`] records that one person compared safety codes
//!   with another and confirmed that they match (§5.2). It is a statement
//!   about one signing key, kept for its signer only.
//!
//! The instance stores and serves these documents but cannot forge them.

use crate::encoding::{Canonical, EncPublicKey, Hash32, SignPublicKey, Signature};
use crate::ids::{DeviceId, InstanceId, UserId};
use serde::{Deserialize, Serialize};

const TAG_RECIPIENT_MANIFEST: &str = "faro/recipient-manifest/v4";
const TAG_PERSON_ENDORSEMENT: &str = "faro/person-endorsement/v1";
const TAG_DEVICE_ENDORSEMENT: &str = "faro/device-endorsement/v2";
const TAG_DEVICE_NAME: &str = "faro/device-name/v1";
const TAG_MEMBER_SELF: &str = "faro/member-enc-key/v1";
const TAG_KEY_ID: &str = "faro/key-id/v1";
const TAG_SAFETY: &str = "faro/safety-code/v1";
const TAG_KEY_REWRAP: &str = "faro/key-rewrap/v2";

/// Short, stable identifier for a public key: first 8 bytes of a tagged
/// BLAKE3 hash, lowercase hex (16 chars).
pub fn key_id(pubkey: &[u8]) -> String {
    let h = Hash32::of(&Canonical::new(TAG_KEY_ID).bytes(pubkey).finish());
    hex::encode(&h.0[..8])
}

/// Upper bound on allies in one manifest. Keeps manifests (and the work a
/// device does per item, one sealed box per recipient) bounded even if the
/// instance serves a hostile document.
pub const MAX_MANIFEST_ALLIES: usize = 32;

/// The only recipient manifest format in protocol version 2 (PROTOCOL.md
/// §5.1): format 3 with each ally's signing key. Formats 1 to 3 are
/// refused as unknown ([`RecipientManifest::validate`]).
pub const MANIFEST_FORMAT: u16 = 4;

/// Most characters (Unicode scalar values) [`sanitize_ally_name`] keeps:
/// the instance's own display-name limit.
pub const MAX_ALLY_NAME_CHARS: usize = 64;
/// Longest ally name, in UTF-8 bytes, a manifest may carry
/// ([`RecipientManifest::validate`]): [`MAX_ALLY_NAME_CHARS`] of at most 4
/// bytes each, so every sanitized name fits.
pub const MAX_ALLY_NAME_BYTES: usize = 4 * MAX_ALLY_NAME_CHARS;

/// One ally entry in a [`RecipientManifest`]: the ally's account keys and
/// their name, all inside the member's signature.
///
/// `sign_pubkey` is required: a document without it doesn't parse. A
/// device shows `safety_code(pinned member signing key, sign_pubkey)` next
/// to the name, the same digits the two people compared (§5.1). It
/// doesn't check the ally's binding: the member's signature says the two
/// keys belong together.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ManifestAlly {
    pub ally_id: UserId,
    /// The ally's account signing key, as the member endorsed it.
    pub sign_pubkey: SignPublicKey,
    /// The ally's account encryption key, bound to `sign_pubkey`.
    pub enc_pubkey: EncPublicKey,
    /// The ally's display name when the member signed (empty if the ally
    /// had none). It is untrusted text that a person typed, so show it only
    /// through [`ManifestAlly::display_name`].
    pub name: String,
}

impl ManifestAlly {
    /// The signed name, sanitized again for display ([`sanitize_ally_name`]),
    /// or `None` if nothing is left of it.
    ///
    /// Call it only on a manifest that passed `validate` and its signature
    /// check.
    pub fn display_name(&self) -> Option<String> {
        Some(sanitize_ally_name(&self.name)).filter(|n| !n.is_empty())
    }
}

/// Whether [`sanitize_ally_name`] removes `c`: C0 and C1 controls, `DEL`,
/// and the characters that reorder or hide text (bidi embeddings, overrides,
/// isolates and marks, `U+FEFF`, interlinear annotations). An explicit list,
/// not a Unicode property, so every implementation removes exactly the same
/// characters whatever its Unicode version.
pub(crate) fn stripped_from_names(c: char) -> bool {
    matches!(c,
        '\u{0}'..='\u{8}' | '\u{e}'..='\u{1f}' | '\u{7f}'..='\u{84}' | '\u{86}'..='\u{9f}'
        | '\u{61c}' | '\u{200e}' | '\u{200f}' | '\u{202a}'..='\u{202e}'
        | '\u{2066}'..='\u{2069}' | '\u{feff}' | '\u{fff9}'..='\u{fffb}')
}

/// Whether [`sanitize_ally_name`] turns `c` into a space: tab, line feed,
/// vertical tab, form feed, carriage return, `NEL`, and the line and
/// paragraph separators.
fn spaced_in_names(c: char) -> bool {
    matches!(c, '\u{9}'..='\u{d}' | '\u{85}' | '\u{2028}' | '\u{2029}')
}

/// Make an ally display name safe to sign and to show (PROTOCOL.md §5.1).
/// The member's web app applies it before signing a manifest, and
/// devices apply it again before showing a name. The web app's port
/// (`sanitizeAllyName`) must agree byte for byte, which the shared test
/// vectors check. In order:
///
/// 1. remove C0 and C1 controls, `DEL` and the bidi and other invisible
///    format characters listed in PROTOCOL.md, and turn tabs and line
///    breaks into spaces;
/// 2. normalize to NFC;
/// 3. collapse runs of `U+0020` into one, and trim them from both ends;
/// 4. keep at most [`MAX_ALLY_NAME_CHARS`] scalar values, then trim a
///    trailing space again.
///
/// The result is at most [`MAX_ALLY_NAME_BYTES`] bytes.
pub fn sanitize_ally_name(input: &str) -> String {
    use unicode_normalization::UnicodeNormalization;
    let cleaned: String = input
        .chars()
        .filter(|&c| !stripped_from_names(c))
        .map(|c| if spaced_in_names(c) { ' ' } else { c })
        .collect();
    let mut out = String::with_capacity(cleaned.len().min(MAX_ALLY_NAME_BYTES));
    let mut chars = 0;
    for c in cleaned.nfc() {
        if c == ' ' && (out.is_empty() || out.ends_with(' ')) {
            continue;
        }
        if chars == MAX_ALLY_NAME_CHARS {
            break;
        }
        out.push(c);
        chars += 1;
    }
    while out.ends_with(' ') {
        out.pop();
    }
    out
}

/// "As of version N, member M on instance I wants devices to encrypt to
/// exactly: their own key K_m, and these allies with these keys."
///
/// * Versions start at 1 and strictly increase per member. Every change
///   (approve, remove, an ally's keys replaced, the member's keys replaced)
///   is a new version signed by the member's account signing key.
/// * Devices persist the highest `(version, hash)` they accepted and refuse
///   anything older (**rollback**: re-serving a pre-removal manifest), a
///   different document at the same version (**equivocation**), and a next
///   version built on another one (**fork**, through [`prev_hash`]).
/// * Allies are sorted strictly ascending by `ally_id`, so one logical set has
///   exactly one encoding, and duplicates are impossible.
///
/// Format 4 (PROTOCOL.md §5.1) is the only format: each ally carries their
/// signing key, their encryption key and their display name, all inside the
/// signed bytes. `format` is always present in the JSON and is always
/// [`MANIFEST_FORMAT`]; [`validate`] refuses any other.
///
/// [`prev_hash`]: Self::prev_hash
/// [`validate`]: Self::validate
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RecipientManifest {
    /// [`MANIFEST_FORMAT`].
    pub format: u16,
    pub instance_id: InstanceId,
    pub member_id: UserId,
    pub version: u64,
    /// The hash of version `version - 1`, the manifest the member built
    /// this one from. Present in every document above version 1, absent at
    /// version 1 ([`RecipientManifest::validate`]). A device whose
    /// checkpoint is the previous version refuses a successor that names
    /// another predecessor as a **fork** (PROTOCOL.md §5.1): an instance
    /// that served the member's page an older list got a second branch
    /// signed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub prev_hash: Option<Hash32>,
    pub issued_at_ms: i64,
    pub member_enc_pubkey: EncPublicKey,
    pub allies: Vec<ManifestAlly>,
}

/// Structural problems with a manifest that need no keys to detect.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ManifestError {
    #[error("unknown recipient manifest format {0}")]
    UnknownFormat(u16),
    #[error("the name of {0} is longer than {MAX_ALLY_NAME_BYTES} bytes")]
    NameTooLong(UserId),
    #[error("manifest version must be at least 1")]
    ZeroVersion,
    #[error("a manifest above version 1 must name the version it follows (prev_hash)")]
    MissingPrevHash,
    #[error("only a manifest above version 1 carries a prev_hash")]
    UnexpectedPrevHash,
    #[error("manifest lists {0} allies, more than the maximum of {MAX_MANIFEST_ALLIES}")]
    TooManyAllies(usize),
    #[error("manifest allies are not sorted strictly by ally_id (unsorted or duplicate: {0})")]
    NotSorted(UserId),
    #[error("manifest lists the member as their own ally")]
    MemberIsAlly,
    #[error("malformed id in manifest: {0}")]
    MalformedId(String),
}

impl RecipientManifest {
    /// Check the structural rules from the type docs. Signature checks are
    /// the caller's job (`faro_crypto::verify_signed`), and so are the keys
    /// themselves (`faro_crypto::validate_manifest_keys`).
    ///
    /// Names are checked for their length only, never for their content:
    /// devices sanitize them again before showing them, and refusing a
    /// manifest over a name would make every recipient change, removals
    /// included, depend on two Unicode implementations agreeing.
    pub fn validate(&self) -> Result<(), ManifestError> {
        if self.format != MANIFEST_FORMAT {
            return Err(ManifestError::UnknownFormat(self.format));
        }
        if self.version == 0 {
            return Err(ManifestError::ZeroVersion);
        }
        match (self.version > 1, self.prev_hash.is_some()) {
            (true, false) => return Err(ManifestError::MissingPrevHash),
            (false, true) => return Err(ManifestError::UnexpectedPrevHash),
            _ => {}
        }
        if self.allies.len() > MAX_MANIFEST_ALLIES {
            return Err(ManifestError::TooManyAllies(self.allies.len()));
        }
        if !self.instance_id.is_well_formed() {
            return Err(ManifestError::MalformedId(self.instance_id.to_string()));
        }
        if !self.member_id.is_well_formed() {
            return Err(ManifestError::MalformedId(self.member_id.to_string()));
        }
        for (i, a) in self.allies.iter().enumerate() {
            if !a.ally_id.is_well_formed() {
                return Err(ManifestError::MalformedId(a.ally_id.to_string()));
            }
            if a.ally_id == self.member_id {
                return Err(ManifestError::MemberIsAlly);
            }
            if i > 0 && self.allies[i - 1].ally_id >= a.ally_id {
                return Err(ManifestError::NotSorted(a.ally_id.clone()));
            }
            if a.name.len() > MAX_ALLY_NAME_BYTES {
                return Err(ManifestError::NameTooLong(a.ally_id.clone()));
            }
        }
        Ok(())
    }

    /// Canonical bytes the member signs. Callers must [`validate`] first;
    /// the encoding itself is total so it never panics on a bounded manifest.
    ///
    /// `Canonical("faro/recipient-manifest/v4").str(instance_id)
    /// .str(member_id).u64(version).fixed(prev_hash).i64(issued_at_ms)
    /// .fixed(member_enc_pubkey).u64(len(allies))`, then
    /// `.str(ally_id).fixed(sign_pubkey).fixed(enc_pubkey).str(name)` for
    /// each ally. `prev_hash` is 32 zero bytes at version 1, where
    /// `validate` requires it absent. `format` itself isn't encoded: the
    /// tag carries it, so a document that claims another format still
    /// never shares bytes with a format 4 one, nor with any document of the
    /// retired formats.
    ///
    /// [`validate`]: Self::validate
    pub fn signing_bytes(&self) -> Vec<u8> {
        let tag = if self.format == MANIFEST_FORMAT {
            TAG_RECIPIENT_MANIFEST.to_owned()
        } else {
            format!("faro/recipient-manifest/v{}", self.format)
        };
        let mut c = Canonical::new(&tag)
            .str(self.instance_id.as_str())
            .str(self.member_id.as_str())
            .u64(self.version)
            .fixed(self.prev_hash.unwrap_or(Hash32::ZERO).as_bytes())
            .i64(self.issued_at_ms)
            .fixed(self.member_enc_pubkey.as_bytes())
            .u64(self.allies.len() as u64);
        for a in &self.allies {
            c = c
                .str(a.ally_id.as_str())
                .fixed(a.sign_pubkey.as_bytes())
                .fixed(a.enc_pubkey.as_bytes())
                .str(&a.name);
        }
        c.finish()
    }

    /// Identity of this exact document: `BLAKE3(signing_bytes)`.
    pub fn hash(&self) -> Hash32 {
        Hash32::of(&self.signing_bytes())
    }

    /// The `(version, hash)` pair devices persist and reports carry.
    pub fn reference(&self) -> ManifestRef {
        ManifestRef {
            version: self.version,
            hash: self.hash(),
        }
    }
}

/// A pointer to one exact manifest version.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct ManifestRef {
    pub version: u64,
    pub hash: Hash32,
}

/// "On instance I, account S compared the safety code with account P, whose
/// signing key is K, and it matched" (PROTOCOL.md §5.2).
///
/// Signed with the signer's account signing key when the person confirms
/// the codes match; both people sign one at the same comparison. The
/// instance keeps one for each signer and subject and serves it to the
/// signer only. Whether a person counts as **verified** is
/// `faro_crypto::person_status`, which every client shares.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PersonEndorsement {
    pub instance_id: InstanceId,
    /// The account that compared the code.
    pub signer_id: UserId,
    /// The person it compared with, never the signer.
    pub subject_id: UserId,
    /// The subject's signing key, as the code covered it.
    pub subject_sign_pubkey: SignPublicKey,
    pub endorsed_at_ms: i64,
}

/// Why a [`PersonEndorsement`] is refused before any key work.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum EndorsementError {
    #[error("malformed id in endorsement: {0}")]
    MalformedId(String),
    #[error("an endorsement's subject is never its signer")]
    SelfEndorsement,
}

impl PersonEndorsement {
    /// Well-formed ids, and a subject who isn't the signer.
    pub fn validate(&self) -> Result<(), EndorsementError> {
        if !self.instance_id.is_well_formed() {
            return Err(EndorsementError::MalformedId(self.instance_id.to_string()));
        }
        for id in [&self.signer_id, &self.subject_id] {
            if !id.is_well_formed() {
                return Err(EndorsementError::MalformedId(id.to_string()));
            }
        }
        if self.signer_id == self.subject_id {
            return Err(EndorsementError::SelfEndorsement);
        }
        Ok(())
    }

    /// `Canonical("faro/person-endorsement/v1").str(instance_id)
    /// .str(signer_id).str(subject_id).fixed(subject_sign_pubkey)
    /// .i64(endorsed_at_ms)`.
    pub fn signing_bytes(&self) -> Vec<u8> {
        Canonical::new(TAG_PERSON_ENDORSEMENT)
            .str(self.instance_id.as_str())
            .str(self.signer_id.as_str())
            .str(self.subject_id.as_str())
            .fixed(self.subject_sign_pubkey.as_bytes())
            .i64(self.endorsed_at_ms)
            .finish()
    }
}

/// "Member M, on instance I, owns device D whose signing key is K."
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeviceEndorsement {
    pub instance_id: InstanceId,
    pub member_id: UserId,
    pub device_id: DeviceId,
    pub device_sign_pubkey: SignPublicKey,
    pub endorsed_at_ms: i64,
    /// The member's current [`RecipientManifest`] when they approved this
    /// device. The device's **first** accepted manifest must be at least this
    /// version (and exactly this document at this version), so an instance
    /// can't bootstrap a new or reinstalled device onto a pre-removal
    /// manifest. See `docs/PROTOCOL.md` §5.1 "Bootstrapping".
    pub min_manifest: ManifestRef,
}

impl DeviceEndorsement {
    pub fn signing_bytes(&self) -> Vec<u8> {
        Canonical::new(TAG_DEVICE_ENDORSEMENT)
            .str(self.instance_id.as_str())
            .str(self.member_id.as_str())
            .str(self.device_id.as_str())
            .fixed(self.device_sign_pubkey.as_bytes())
            .i64(self.endorsed_at_ms)
            .u64(self.min_manifest.version)
            .fixed(self.min_manifest.hash.as_bytes())
            .finish()
    }
}

/// Longest a [`DeviceName`] may be, in scalar values: the instance's limit
/// for the name a device enrolls with.
pub const MAX_DEVICE_NAME_CHARS: usize = 64;

/// "On instance I, member M calls their device D `name`" (PROTOCOL.md §5).
/// The member signs it when they approve the device, and for a device
/// approved before names were signed, the next time they open their
/// computers page. Readers who don't hold the member's device list (an
/// ally's feed) name the device from it without trusting the instance.
///
/// It is separate from [`DeviceEndorsement`] on purpose: devices already
/// check the endorsement's bytes, so a new field there would stop devices of
/// older versions from activating. Of several, the newest `named_at_ms`
/// wins.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeviceName {
    pub instance_id: InstanceId,
    pub member_id: UserId,
    pub device_id: DeviceId,
    pub name: String,
    pub named_at_ms: i64,
}

impl DeviceName {
    pub fn signing_bytes(&self) -> Vec<u8> {
        Canonical::new(TAG_DEVICE_NAME)
            .str(self.instance_id.as_str())
            .str(self.member_id.as_str())
            .str(self.device_id.as_str())
            .str(&self.name)
            .i64(self.named_at_ms)
            .finish()
    }

    /// Whether the name is one a reader may show: 1 to
    /// [`MAX_DEVICE_NAME_CHARS`] scalar values, no controls, and no
    /// surrounding spaces.
    pub fn name_is_valid(&self) -> bool {
        let n = self.name.chars().count();
        (1..=MAX_DEVICE_NAME_CHARS).contains(&n)
            && !self.name.chars().any(char::is_control)
            && self.name.trim() == self.name
    }
}

/// An account binding its encryption key to its signing key (PROTOCOL.md
/// §5, §4.3). Every account has one, whatever it does on the instance:
/// `member_id` is the account's id, and the name is kept from version 1,
/// together with the tag and the bytes. A client uses someone's encryption
/// key only after this verifies under the signing key served with it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MemberEncKeyBinding {
    pub instance_id: InstanceId,
    /// The account's id.
    pub member_id: UserId,
    /// The account's encryption key.
    pub member_enc_pubkey: EncPublicKey,
    pub endorsed_at_ms: i64,
}

impl MemberEncKeyBinding {
    pub fn signing_bytes(&self) -> Vec<u8> {
        Canonical::new(TAG_MEMBER_SELF)
            .str(self.instance_id.as_str())
            .str(self.member_id.as_str())
            .fixed(self.member_enc_pubkey.as_bytes())
            .i64(self.endorsed_at_ms)
            .finish()
    }
}

/// One person's public account keys, as the instance serves them to anyone
/// else, always together (PROTOCOL.md §4.3): `{sign_pubkey, enc_pubkey,
/// enc_binding}`. `enc_pubkey` must be the key `enc_binding` names, and the
/// binding must verify under `sign_pubkey` (`faro_crypto::verify_account_keys`)
/// before the encryption key is used. What the signing key itself is worth
/// is §5.2 (`faro_crypto::person_status`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AccountPublicKeys {
    pub sign_pubkey: SignPublicKey,
    pub enc_pubkey: EncPublicKey,
    pub enc_binding: Signed<MemberEncKeyBinding>,
}

/// "Account A on instance I, holding signing key K, replaces the stored
/// wrapped copies of its seed with these" (PROTOCOL.md §4.3): setting,
/// changing or removing a passphrase, a new recovery code, and adding or
/// removing a passkey copy.
///
/// The wrapped copies are opaque to the instance, so it can't tell a good
/// replacement from garbage. Requiring the account's signature means that a
/// stolen session alone can't overwrite them and lock the person out of
/// their own keys. `wrapped_keys` is carried as the exact JSON text that
/// was signed, so no JSON canonicalization is needed: the instance verifies
/// the bytes it received, then parses them.
///
/// `issued_at_ms` must be within the request clock skew of the instance's
/// time and later than the previous change, so an old request can't be
/// replayed to restore an old passphrase.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct KeyRewrap {
    pub instance_id: InstanceId,
    pub account_id: UserId,
    /// The account's signing key, which must be the stored one.
    pub sign_pubkey: SignPublicKey,
    pub issued_at_ms: i64,
    /// The JSON text of the new `wrapped_keys`, exactly as signed.
    pub wrapped_keys: String,
}

impl KeyRewrap {
    /// `Canonical("faro/key-rewrap/v2").str(instance_id).str(account_id)
    /// .fixed(sign_pubkey).i64(issued_at_ms).str(wrapped_keys)`.
    pub fn signing_bytes(&self) -> Vec<u8> {
        Canonical::new(TAG_KEY_REWRAP)
            .str(self.instance_id.as_str())
            .str(self.account_id.as_str())
            .fixed(self.sign_pubkey.as_bytes())
            .i64(self.issued_at_ms)
            .str(&self.wrapped_keys)
            .finish()
    }
}

/// Any signed document plus its signer's signature over its
/// `signing_bytes`, flattened together on the wire.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Signed<T> {
    #[serde(flatten)]
    pub body: T,
    pub sig: Signature,
}

/// Human-comparable **safety code** for two people: over their two account
/// **signing** keys (PROTOCOL.md §4.2, §5.2).
///
/// Order-independent: both people compute the same code, so there is one
/// code for a pair of people, the same on both screens and in every group
/// they meet in. Twelve groups of five digits, like Signal's safety numbers.
pub fn safety_code(a_sign_pubkey: &SignPublicKey, b_sign_pubkey: &SignPublicKey) -> String {
    let (a, b) = (a_sign_pubkey.as_bytes(), b_sign_pubkey.as_bytes());
    let (lo, hi) = if a <= b { (a, b) } else { (b, a) };
    let h = Hash32::of(&Canonical::new(TAG_SAFETY).bytes(lo).bytes(hi).finish());
    digits_from_hash(&h)
}

/// Twelve groups of five digits from 60 bytes of BLAKE3 XOF output of `h`
/// (each byte mod 10), as safety codes print them.
pub(crate) fn digits_from_hash(h: &Hash32) -> String {
    // Expand to 60 digits with an XOF so every group has uniform-ish entropy.
    let mut xof = blake3::Hasher::new();
    xof.update(h.as_bytes());
    let mut out = [0u8; 60];
    xof.finalize_xof().fill(&mut out);
    let digits: Vec<u8> = out.iter().map(|b| b'0' + (b % 10)).collect();
    digits
        .chunks(5)
        .map(|c| std::str::from_utf8(c).unwrap().to_owned())
        .collect::<Vec<_>>()
        .join(" ")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn manifest(allies: &[&str]) -> RecipientManifest {
        RecipientManifest {
            format: MANIFEST_FORMAT,
            instance_id: InstanceId::new("inst_a"),
            member_id: UserId::new("usr_m"),
            version: 1,
            prev_hash: None,
            issued_at_ms: 1,
            member_enc_pubkey: EncPublicKey([1; 32]),
            allies: allies
                .iter()
                .map(|a| ManifestAlly {
                    ally_id: UserId::new(*a),
                    sign_pubkey: SignPublicKey([3; 32]),
                    enc_pubkey: EncPublicKey([2; 32]),
                    name: format!("Name of {a}"),
                })
                .collect(),
        }
    }

    /// `manifest` at `version`, following `prev` (none at 1).
    fn linked(allies: &[&str], version: u64, prev: Option<Hash32>) -> RecipientManifest {
        let mut m = manifest(allies);
        m.version = version;
        m.prev_hash = prev;
        m
    }

    #[test]
    fn format_4_encodes_each_allys_keys_and_name() {
        let first = manifest(&["usr_a"]);
        assert_eq!(first.validate(), Ok(()));
        let want = Canonical::new("faro/recipient-manifest/v4")
            .str("inst_a")
            .str("usr_m")
            .u64(1)
            .fixed(&[0; 32])
            .i64(1)
            .fixed(&[1; 32])
            .u64(1)
            .str("usr_a")
            .fixed(&[3; 32])
            .fixed(&[2; 32])
            .str("Name of usr_a")
            .finish();
        assert_eq!(first.signing_bytes(), want);
        let v = serde_json::to_value(&first).unwrap();
        assert_eq!(v["format"], 4);
        assert!(v.get("prev_hash").is_none(), "{v}");
        assert_eq!(
            v["allies"][0],
            serde_json::json!({
                "ally_id": "usr_a",
                "sign_pubkey": SignPublicKey([3; 32]).to_b64(),
                "enc_pubkey": EncPublicKey([2; 32]).to_b64(),
                "name": "Name of usr_a",
            })
        );
        let back: RecipientManifest = serde_json::from_value(v).unwrap();
        assert_eq!(back, first);
        assert_eq!(back.reference(), first.reference());

        let second = linked(&["usr_a"], 2, Some(first.hash()));
        assert_eq!(second.validate(), Ok(()));
        let want = Canonical::new("faro/recipient-manifest/v4")
            .str("inst_a")
            .str("usr_m")
            .u64(2)
            .fixed(first.hash().as_bytes())
            .i64(1)
            .fixed(&[1; 32])
            .u64(1)
            .str("usr_a")
            .fixed(&[3; 32])
            .fixed(&[2; 32])
            .str("Name of usr_a")
            .finish();
        assert_eq!(second.signing_bytes(), want);
        let v = serde_json::to_value(&second).unwrap();
        assert_eq!(v["prev_hash"], first.hash().to_prefixed_hex());
        let back: RecipientManifest = serde_json::from_value(v).unwrap();
        assert_eq!(back, second);
        // The link is signed: another predecessor is another document.
        let fork = linked(&["usr_a"], 2, Some(Hash32([7; 32])));
        assert_ne!(fork.hash(), second.hash());
    }

    #[test]
    fn a_document_without_a_signing_key_or_a_format_does_not_parse() {
        let v = serde_json::to_value(manifest(&["usr_a"])).unwrap();
        for (path, field) in [
            ("allies", "sign_pubkey"),
            ("allies", "name"),
            ("", "format"),
        ] {
            let mut v = v.clone();
            let o = if path.is_empty() {
                v.as_object_mut().unwrap()
            } else {
                v[path][0].as_object_mut().unwrap()
            };
            o.remove(field);
            assert!(
                serde_json::from_value::<RecipientManifest>(v.clone()).is_err(),
                "{field}"
            );
            let o = if path.is_empty() {
                v.as_object_mut().unwrap()
            } else {
                v[path][0].as_object_mut().unwrap()
            };
            o.insert(field.into(), serde_json::Value::Null);
            assert!(
                serde_json::from_value::<RecipientManifest>(v).is_err(),
                "{field}: null"
            );
        }
        // A `prev_hash` of null reads as none, like a missing one.
        let mut null = v.clone();
        null["prev_hash"] = serde_json::Value::Null;
        assert_eq!(
            serde_json::from_value::<RecipientManifest>(null).unwrap(),
            manifest(&["usr_a"])
        );
    }

    #[test]
    fn only_format_4_is_known() {
        for f in [0, 1, 2, 3, 5, u16::MAX] {
            let mut m = manifest(&["usr_a"]);
            m.format = f;
            assert_eq!(m.validate(), Err(ManifestError::UnknownFormat(f)));
            // Its bytes are never a format 4 document's.
            assert_ne!(m.signing_bytes(), manifest(&["usr_a"]).signing_bytes());
        }
    }

    #[test]
    fn prev_hash_must_match_the_version() {
        assert_eq!(
            linked(&[], 2, None).validate(),
            Err(ManifestError::MissingPrevHash)
        );
        assert_eq!(
            linked(&[], 1, Some(Hash32([1; 32]))).validate(),
            Err(ManifestError::UnexpectedPrevHash)
        );
        assert_eq!(linked(&[], 9, Some(Hash32([1; 32]))).validate(), Ok(()));
    }

    #[test]
    fn names_are_checked_for_length_only() {
        let mut m = manifest(&["usr_a"]);
        m.allies[0].name = "é".repeat(MAX_ALLY_NAME_BYTES / 2);
        assert_eq!(m.validate(), Ok(()));
        m.allies[0].name = "\u{202e}\u{0}".into();
        assert_eq!(m.validate(), Ok(()), "content is the device's to sanitize");
        m.allies[0].name = String::new();
        assert_eq!(m.validate(), Ok(()));
        m.allies[0].name = "x".repeat(MAX_ALLY_NAME_BYTES + 1);
        assert_eq!(
            m.validate(),
            Err(ManifestError::NameTooLong(UserId::new("usr_a")))
        );
    }

    #[test]
    fn names_and_keys_are_bound() {
        let m = manifest(&["usr_a"]);
        let mut renamed = m.clone();
        renamed.allies[0].name = "Someone else".into();
        assert_ne!(renamed.hash(), m.hash());
        // A name can't absorb the next ally's bytes.
        let two = manifest(&["usr_a", "usr_b"]);
        let mut one = manifest(&["usr_a"]);
        one.allies[0].name = format!("Name of usr_a{}", "x".repeat(80));
        assert_ne!(two.signing_bytes(), one.signing_bytes());
        // Swapping an ally's two keys is another document.
        let mut swapped = m.clone();
        swapped.allies[0].sign_pubkey = SignPublicKey([2; 32]);
        swapped.allies[0].enc_pubkey = EncPublicKey([3; 32]);
        assert_ne!(swapped.signing_bytes(), m.signing_bytes());
    }

    #[test]
    fn display_names_are_sanitized() {
        let mut m = manifest(&["usr_a", "usr_b"]);
        m.allies[0].name = "  Sam\u{202e}evil\u{202c}\n Smith ".into();
        m.allies[1].name = "\u{200f}\u{0}".into();
        assert_eq!(m.allies[0].display_name().as_deref(), Some("Samevil Smith"));
        assert_eq!(m.allies[1].display_name(), None);
    }

    #[test]
    fn ally_name_sanitizer() {
        let cases: &[(&str, &str)] = &[
            ("Sam", "Sam"),
            ("  Sam   Smith  ", "Sam Smith"),
            ("Sam\tSmith\r\nJr", "Sam Smith Jr"),
            ("a\u{2028}b\u{2029}c\u{85}d", "a b c d"),
            ("e\u{301}", "\u{e9}"),
            ("\u{212b}", "\u{c5}"),
            ("Sam\u{202e}evil", "Samevil"),
            ("\u{2066}x\u{2069}\u{200e}\u{200f}\u{61c}", "x"),
            ("\u{0}\u{1b}[31mred\u{7f}\u{9b}", "[31mred"),
            ("zero\u{feff}width\u{fff9}", "zerowidth"),
            // Joiners stay: emoji sequences and some scripts need them.
            (
                "\u{1f469}\u{200d}\u{1f467} \u{645}\u{200c}\u{646}",
                "\u{1f469}\u{200d}\u{1f467} \u{645}\u{200c}\u{646}",
            ),
            // A control between a letter and its accent: removed first,
            // so NFC still composes them.
            ("e\u{0}\u{301}", "\u{e9}"),
            ("", ""),
            (" \u{202e} ", ""),
        ];
        for (input, want) in cases {
            assert_eq!(sanitize_ally_name(input), *want, "{input:?}");
        }
        let long = "é".repeat(MAX_ALLY_NAME_CHARS + 10);
        assert_eq!(
            sanitize_ally_name(&long).chars().count(),
            MAX_ALLY_NAME_CHARS
        );
        // Cut at the limit, then no trailing space.
        let spaced = format!("{} b", "a".repeat(MAX_ALLY_NAME_CHARS - 1));
        assert_eq!(
            sanitize_ally_name(&spaced),
            "a".repeat(MAX_ALLY_NAME_CHARS - 1)
        );
        let wide = "\u{1f600}".repeat(MAX_ALLY_NAME_CHARS * 2);
        assert_eq!(sanitize_ally_name(&wide).len(), MAX_ALLY_NAME_BYTES);
    }

    proptest::proptest! {
        #[test]
        fn sanitized_names_are_stable_and_bounded(s in "\\PC*|[\\x00-\\x20\\u{80}-\\u{a0}\\u{200b}-\\u{2070}e\\u{301}\\u{1100}\\u{1161}\\u{11a8}]*") {
            let once = sanitize_ally_name(&s);
            proptest::prop_assert_eq!(sanitize_ally_name(&once), once.clone());
            proptest::prop_assert!(once.len() <= MAX_ALLY_NAME_BYTES);
            proptest::prop_assert!(!once.starts_with(' ') && !once.ends_with(' '));
            proptest::prop_assert!(!once.chars().any(|c| stripped_from_names(c) || spaced_in_names(c)));
        }
    }

    #[test]
    fn manifest_validation() {
        assert_eq!(manifest(&["usr_a", "usr_b"]).validate(), Ok(()));
        assert_eq!(manifest(&[]).validate(), Ok(()));
        assert!(matches!(
            manifest(&["usr_b", "usr_a"]).validate(),
            Err(ManifestError::NotSorted(_))
        ));
        assert!(matches!(
            manifest(&["usr_a", "usr_a"]).validate(),
            Err(ManifestError::NotSorted(_))
        ));
        assert_eq!(
            manifest(&["usr_m"]).validate(),
            Err(ManifestError::MemberIsAlly)
        );
        assert!(matches!(
            manifest(&["dev_x"]).validate(),
            Err(ManifestError::MalformedId(_))
        ));
        let mut m = manifest(&[]);
        m.instance_id = InstanceId::new("usr_x");
        assert!(matches!(m.validate(), Err(ManifestError::MalformedId(_))));
        let mut m = manifest(&[]);
        m.member_id = UserId::new("usr_");
        assert!(matches!(m.validate(), Err(ManifestError::MalformedId(_))));
        let mut m = manifest(&[]);
        m.version = 0;
        assert_eq!(m.validate(), Err(ManifestError::ZeroVersion));
        let ids: Vec<String> = (0..=MAX_MANIFEST_ALLIES)
            .map(|i| format!("usr_{i:03}"))
            .collect();
        let refs: Vec<&str> = ids.iter().map(String::as_str).collect();
        assert_eq!(
            manifest(&refs).validate(),
            Err(ManifestError::TooManyAllies(MAX_MANIFEST_ALLIES + 1))
        );
        assert_eq!(manifest(&refs[1..]).validate(), Ok(()));
    }

    #[test]
    fn manifest_bytes_bind_every_field() {
        let base = linked(&["usr_a"], 2, Some(Hash32([5; 32])));
        let b = base.signing_bytes();
        let mut v = Vec::new();
        let mut m = base.clone();
        m.version = 3;
        v.push(m);
        let mut m = base.clone();
        m.prev_hash = Some(Hash32([6; 32]));
        v.push(m);
        let mut m = base.clone();
        m.issued_at_ms = 2;
        v.push(m);
        let mut m = base.clone();
        m.member_enc_pubkey = EncPublicKey([9; 32]);
        v.push(m);
        let mut m = base.clone();
        m.allies[0].enc_pubkey = EncPublicKey([9; 32]);
        v.push(m);
        let mut m = base.clone();
        m.allies[0].sign_pubkey = SignPublicKey([9; 32]);
        v.push(m);
        let mut m = base.clone();
        m.allies[0].ally_id = UserId::new("usr_b");
        v.push(m);
        let mut m = base.clone();
        m.allies[0].name = "Other".into();
        v.push(m);
        let mut m = base.clone();
        m.allies.clear();
        v.push(m);
        let mut m = base.clone();
        m.member_id = UserId::new("usr_n");
        v.push(m);
        let mut m = base.clone();
        m.instance_id = InstanceId::new("inst_b");
        v.push(m);
        for m in v {
            assert_ne!(m.signing_bytes(), b, "{m:?}");
            assert_ne!(m.hash(), base.hash());
        }
    }

    #[test]
    fn key_id_shape() {
        let id = key_id(&[1u8; 32]);
        assert_eq!(id.len(), 16);
        assert_ne!(id, key_id(&[2u8; 32]));
    }

    #[test]
    fn safety_code_is_over_two_signing_keys_and_symmetric() {
        let a = SignPublicKey([1; 32]);
        let b = SignPublicKey([2; 32]);
        let c = safety_code(&a, &b);
        assert_eq!(c, safety_code(&b, &a));
        assert_eq!(c.split(' ').count(), 12);
        assert_ne!(c, safety_code(&a, &SignPublicKey([3; 32])));
        // The function is version 1's, unchanged.
        let h = Hash32::of(
            &Canonical::new("faro/safety-code/v1")
                .bytes(&[1; 32])
                .bytes(&[2; 32])
                .finish(),
        );
        assert_eq!(c, digits_from_hash(&h));
    }

    fn person_endorsement() -> PersonEndorsement {
        PersonEndorsement {
            instance_id: InstanceId::new("inst_a"),
            signer_id: UserId::new("usr_m"),
            subject_id: UserId::new("usr_a"),
            subject_sign_pubkey: SignPublicKey([9; 32]),
            endorsed_at_ms: 1,
        }
    }

    #[test]
    fn person_endorsement_bytes_and_rules() {
        let e = person_endorsement();
        assert_eq!(e.validate(), Ok(()));
        let want = Canonical::new("faro/person-endorsement/v1")
            .str("inst_a")
            .str("usr_m")
            .str("usr_a")
            .fixed(&[9; 32])
            .i64(1)
            .finish();
        assert_eq!(e.signing_bytes(), want);
        let changed = [
            PersonEndorsement {
                instance_id: InstanceId::new("inst_b"),
                ..e.clone()
            },
            PersonEndorsement {
                signer_id: UserId::new("usr_n"),
                ..e.clone()
            },
            PersonEndorsement {
                subject_id: UserId::new("usr_b"),
                ..e.clone()
            },
            PersonEndorsement {
                subject_sign_pubkey: SignPublicKey([8; 32]),
                ..e.clone()
            },
            PersonEndorsement {
                endorsed_at_ms: 2,
                ..e.clone()
            },
        ];
        for c in changed {
            assert_ne!(c.signing_bytes(), want, "{c:?}");
        }
        // Signer and subject can't trade places unnoticed.
        let swapped = PersonEndorsement {
            signer_id: e.subject_id.clone(),
            subject_id: e.signer_id.clone(),
            ..e.clone()
        };
        assert_ne!(swapped.signing_bytes(), want);

        let selfie = PersonEndorsement {
            subject_id: e.signer_id.clone(),
            ..e.clone()
        };
        assert_eq!(selfie.validate(), Err(EndorsementError::SelfEndorsement));
        for bad in [
            PersonEndorsement {
                instance_id: InstanceId::new("inst_"),
                ..e.clone()
            },
            PersonEndorsement {
                signer_id: UserId::new("dev_m"),
                ..e.clone()
            },
            PersonEndorsement {
                subject_id: UserId::new("usr_a/b"),
                ..e.clone()
            },
        ] {
            assert!(matches!(
                bad.validate(),
                Err(EndorsementError::MalformedId(_))
            ));
        }
        let v = serde_json::to_value(Signed {
            body: e.clone(),
            sig: Signature([0; 64]),
        })
        .unwrap();
        for f in [
            "instance_id",
            "signer_id",
            "subject_id",
            "subject_sign_pubkey",
            "endorsed_at_ms",
            "sig",
        ] {
            assert!(v.get(f).is_some(), "{f}");
        }
    }

    #[test]
    fn signed_documents_are_domain_separated() {
        let person = person_endorsement();
        let dev = DeviceEndorsement {
            instance_id: InstanceId::new("inst_a"),
            member_id: UserId::new("usr_m"),
            device_id: DeviceId::new("dev_a"),
            device_sign_pubkey: SignPublicKey([9; 32]),
            endorsed_at_ms: 1,
            min_manifest: ManifestRef {
                version: 1,
                hash: Hash32::ZERO,
            },
        };
        let binding = MemberEncKeyBinding {
            instance_id: InstanceId::new("inst_a"),
            member_id: UserId::new("usr_m"),
            member_enc_pubkey: EncPublicKey([9; 32]),
            endorsed_at_ms: 1,
        };
        let rewrap = key_rewrap();
        let all = [
            person.signing_bytes(),
            dev.signing_bytes(),
            binding.signing_bytes(),
            rewrap.signing_bytes(),
            manifest(&[]).signing_bytes(),
        ];
        for (i, a) in all.iter().enumerate() {
            for b in &all[i + 1..] {
                assert_ne!(a[..16], b[..16]);
            }
        }
    }

    #[test]
    fn binding_keeps_its_version_1_bytes() {
        let b = MemberEncKeyBinding {
            instance_id: InstanceId::new("inst_a"),
            member_id: UserId::new("usr_m"),
            member_enc_pubkey: EncPublicKey([1; 32]),
            endorsed_at_ms: 5,
        };
        let want = Canonical::new("faro/member-enc-key/v1")
            .str("inst_a")
            .str("usr_m")
            .fixed(&[1; 32])
            .i64(5)
            .finish();
        assert_eq!(b.signing_bytes(), want);
    }

    #[test]
    fn signed_flattens() {
        let s = Signed {
            body: MemberEncKeyBinding {
                instance_id: InstanceId::new("inst_a"),
                member_id: UserId::new("usr_m"),
                member_enc_pubkey: EncPublicKey([1; 32]),
                endorsed_at_ms: 5,
            },
            sig: Signature([0; 64]),
        };
        let v: serde_json::Value = serde_json::to_value(&s).unwrap();
        assert!(v.get("member_id").is_some() && v.get("sig").is_some());
        let back: Signed<MemberEncKeyBinding> = serde_json::from_value(v).unwrap();
        assert_eq!(back, s);
    }

    #[test]
    fn account_public_keys_json() {
        let k = AccountPublicKeys {
            sign_pubkey: SignPublicKey([1; 32]),
            enc_pubkey: EncPublicKey([2; 32]),
            enc_binding: Signed {
                body: MemberEncKeyBinding {
                    instance_id: InstanceId::new("inst_a"),
                    member_id: UserId::new("usr_m"),
                    member_enc_pubkey: EncPublicKey([2; 32]),
                    endorsed_at_ms: 5,
                },
                sig: Signature([0; 64]),
            },
        };
        let v = serde_json::to_value(&k).unwrap();
        let keys: Vec<&String> = v.as_object().unwrap().keys().collect();
        assert_eq!(keys, ["enc_binding", "enc_pubkey", "sign_pubkey"]);
        assert_eq!(v["enc_binding"]["member_id"], "usr_m");
        assert_eq!(serde_json::from_value::<AccountPublicKeys>(v).unwrap(), k);
    }

    fn key_rewrap() -> KeyRewrap {
        KeyRewrap {
            instance_id: InstanceId::new("inst_a"),
            account_id: UserId::new("usr_a"),
            sign_pubkey: SignPublicKey([1; 32]),
            issued_at_ms: 5,
            wrapped_keys: r#"{"v":2}"#.into(),
        }
    }

    #[test]
    fn key_rewrap_format_2_binds_every_field() {
        let r = key_rewrap();
        let want = Canonical::new("faro/key-rewrap/v2")
            .str("inst_a")
            .str("usr_a")
            .fixed(&[1; 32])
            .i64(5)
            .str(r#"{"v":2}"#)
            .finish();
        assert_eq!(r.signing_bytes(), want);
        let changed = [
            KeyRewrap {
                instance_id: InstanceId::new("inst_b"),
                ..r.clone()
            },
            KeyRewrap {
                account_id: UserId::new("usr_b"),
                ..r.clone()
            },
            KeyRewrap {
                sign_pubkey: SignPublicKey([2; 32]),
                ..r.clone()
            },
            KeyRewrap {
                issued_at_ms: 6,
                ..r.clone()
            },
            KeyRewrap {
                wrapped_keys: r#"{"v": 2}"#.into(),
                ..r.clone()
            },
        ];
        for c in changed {
            assert_ne!(c.signing_bytes(), want, "{c:?}");
        }
        let v = serde_json::to_value(Signed {
            body: r,
            sig: Signature([0; 64]),
        })
        .unwrap();
        assert!(v.get("account_id").is_some() && v.get("wrapped_keys").is_some());
        assert!(v.get("member_id").is_none());
    }
}
