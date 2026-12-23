//! Cross-implementation test vectors shared with the web app's TypeScript
//! port of this crate (`web/src/lib/crypto`).
//!
//! `tests/data/web-vectors.json` holds values produced by this crate:
//! canonical encodings, key ids, safety codes, signatures, sealed boxes,
//! encrypted items and passphrase-wrapped secrets, which thumbnail shapes
//! `BlurredThumbnail::new` accepts, which host and category names a block
//! list may carry, and the limits both sides enforce. This test checks that the
//! file still matches the Rust implementation, and `npm test` in `web/`
//! checks the TypeScript port against the same file.
//!
//! The `from_web` section goes the other way: secrets the TypeScript code
//! wrapped and signatures it made, which this test opens and verifies.
//! `npm run vectors` in `web/` (re)writes that section. Each of its entries
//! is checked only when it is there, so an entry the web app hasn't made
//! yet (or a structure that changed and must be made again) is skipped.
//!
//! Regenerate the Rust-made part (keeping `from_web`) with
//! `FARO_BLESS=1 cargo test -p faro-crypto --test web_vectors`. Sealed boxes
//! and wrapped secrets are randomized: blessing keeps the ones already in
//! the file ([`RANDOMIZED`]), which the test still opens, and makes only
//! the missing ones. Everything else is deterministic.
//!
//! Protocol version 2 (PROTOCOL.md §15) added the account key vectors
//! (`account_keys`, `manifest_v4`, `person_endorsement`, `person_status`,
//! `key_rewrap_v2`, `wrapped_keys`, `key_transfer`, `passkey_copy`, and
//! later `link_proof`, §5.3), made with keys derived from account seeds. Structures that didn't change
//! (events, items, block lists, group messages, the device endorsement)
//! keep the fixed keys of `keys` and their exact vectors.

// `generate`'s one `json!` is large enough to need more than the default 128.
#![recursion_limit = "256"]

use curve25519_dalek::constants::ED25519_BASEPOINT_POINT;
use curve25519_dalek::edwards::{CompressedEdwardsY, EdwardsPoint};
use curve25519_dalek::scalar::Scalar;
use curve25519_dalek::traits::{Identity, IsIdentity};
use faro_crypto::roster::{apply_entry, open_epoch_key, verify_snapshot, SignedRosterEntry};
use faro_crypto::{
    key_transfer_id, open_block_list, open_block_list_with_screen, open_group_message,
    open_group_message_with_epoch, open_item, open_key_transfer, passkey_copy_aad,
    passphrase_bytes, person_status, seal_block_list, seal_block_list_with_screen,
    seal_group_message, seal_group_message_to_epoch, seal_item, seal_key_transfer, seal_to,
    unwrap_secret, unwrap_with_passphrase, validate_manifest_keys, verify, verify_enroll_proof,
    verify_group_message, verify_inbox_key, verify_invite_proof, verify_signed, wrap_secret,
    AccountKeys, AccountSeed, EncryptionKeypair, KdfParams, LinkProofStatus, LinkSecret,
    PasskeyCopy, PersonStatus, Recipient, SigningKey, WrappedKeys, WrappedSecret,
};
use faro_proto::api::LinkProof;
use faro_proto::block::{
    block_list_aad, device_recipient, BlockList, DeviceInboxKey, SealedBlockList,
};
use faro_proto::body::{
    BlurredThumbnail, MAX_THUMBNAIL_PNG, MAX_THUMBNAIL_SIDE, MAX_THUMBNAIL_TRANSFORM,
};
use faro_proto::email::normalize_email;
use faro_proto::encoding::{b64_decode, b64_encode};
use faro_proto::group::{
    body_aad as message_body_aad, epoch_wrap_aad, GroupMessage, GroupMessageKind, MessageRecipient,
    SealedGroupMessage,
};
use faro_proto::keys::{
    key_id, safety_code, sanitize_ally_name, AccountPublicKeys, DeviceEndorsement, DeviceName,
    KeyRewrap, ManifestAlly, ManifestRef, MemberEncKeyBinding, PersonEndorsement,
    RecipientManifest, Signed, MANIFEST_FORMAT,
};
use faro_proto::report::ReportHeader;
use faro_proto::roster::{
    epoch_key_check, genesis_prev_hash, group_safety_code, EpochRotation, GroupRole, RosterChange,
    RosterEntry, RosterSnapshot, RosterState,
};
use faro_proto::screen::BlockScreen;
use faro_proto::{
    event, DeviceId, EncPublicKey, EncryptedItem, EventKind, Hash32, InstanceId, Signature,
    Urgency, UserId,
};
use serde_json::{json, Value};
use sha2::{Digest, Sha512};
use std::path::PathBuf;

fn path() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/data/web-vectors.json")
}

fn report_aad(instance: &str, device: &str, start: i64, end: i64) -> Vec<u8> {
    faro_proto::encoding::Canonical::new("faro/report-body/v1")
        .str(instance)
        .str(device)
        .i64(start)
        .i64(end)
        .finish()
}

const INSTANCE: &str = "inst_0123456789abcdef";
const MEMBER: &str = "usr_member01";
const ALLY_A: &str = "usr_ally_a";
const ALLY_B: &str = "usr_ally_b";
const DEVICE: &str = "dev_laptop01";

/// Passphrases as a platform may send them, for the NFC rule (#228): both
/// sides must normalize each to the same bytes.
const NFC_FORMS: &[&str] = &[
    // "é" decomposed.
    "cafe\u{301} au lait",
    // Hangul from conjoining jamo: 한글.
    "\u{1112}\u{1161}\u{11ab}\u{1100}\u{1173}\u{11af}",
    // Vietnamese, decomposed and with the marks out of canonical order.
    "Tie\u{302}\u{301}ng Vie\u{302}\u{323}t",
    // The Angstrom sign, which NFC maps to "Å".
    "\u{212b}ngstr\u{f6}m",
    // Full-width letters and a ligature: NFC keeps them (NFKC would not).
    "\u{ff26}\u{ff41}\u{ff52}\u{ff4f} \u{fb01}",
    // Already NFC.
    "pässwörd ✓",
];

/// A decomposed passphrase, for the wrapped vectors.
const NFD_PASSPHRASE: &str = "Tie\u{302}\u{301}ng Vie\u{323}\u{302}t ma\u{300}u xanh";

fn member_sign() -> SigningKey {
    SigningKey::from_bytes(&[0x11; 32])
}
fn member_enc() -> EncryptionKeypair {
    EncryptionKeypair::from_secret_bytes(&[0x22; 32])
}
fn ally_a() -> EncryptionKeypair {
    EncryptionKeypair::from_secret_bytes(&[0x33; 32])
}
fn ally_b() -> EncryptionKeypair {
    EncryptionKeypair::from_secret_bytes(&[0x44; 32])
}
fn device_sign() -> SigningKey {
    SigningKey::from_bytes(&[0x55; 32])
}
fn device_inbox() -> EncryptionKeypair {
    EncryptionKeypair::from_secret_bytes(&[0x66; 32])
}

/// `device_sign()`'s inbox key, signed by the device.
fn device_inbox_key() -> DeviceInboxKey {
    DeviceInboxKey {
        instance_id: InstanceId::new(INSTANCE),
        member_id: UserId::new(MEMBER),
        device_id: DeviceId::new(DEVICE),
        inbox_pubkey: device_inbox().public(),
        created_at_ms: 1_790_000_900_000,
    }
}

/// A member's first block list, and the next version, linked to it.
fn block_list() -> BlockList {
    BlockList {
        instance_id: InstanceId::new(INSTANCE),
        member_id: UserId::new(MEMBER),
        version: 1,
        prev_hash: Hash32::ZERO,
        issued_at_ms: 1_790_001_000_000,
        delay_secs: 86_400,
        categories: vec!["adult".into()],
        sites: vec!["example.com".into(), "xn--bcher-kva.example".into()],
        allowed: vec![],
    }
}

fn block_list_v2() -> BlockList {
    let prev = block_list();
    BlockList {
        version: 2,
        prev_hash: prev.hash(),
        issued_at_ms: prev.issued_at_ms + 1,
        delay_secs: 3_600,
        categories: vec!["adult".into(), "gambling".into()],
        sites: vec!["example.com".into()],
        allowed: vec!["work.example.org".into()],
        ..prev
    }
}

/// The words and art the member chose for their block screen, made for
/// [`block_list_v2`].
fn block_screen() -> BlockScreen {
    let list = block_list_v2();
    BlockScreen {
        instance_id: list.instance_id.clone(),
        member_id: list.member_id.clone(),
        list_version: list.version,
        list_hash: list.hash(),
        passage: "The light shines in the darkness, and the darkness hasn\u{2019}t overcome it."
            .into(),
        reference: "John 1:5".into(),
        source: "WEB".into(),
        art: "engravings_no_christ".into(),
    }
}

/// Who a block list is sealed to: the device's inbox key and the member.
fn block_list_readers(member_enc: EncPublicKey) -> Vec<Recipient> {
    vec![
        Recipient {
            user_id: device_recipient(&DeviceId::new(DEVICE)),
            pubkey: device_inbox().public(),
        },
        Recipient {
            user_id: UserId::new(MEMBER),
            pubkey: member_enc,
        },
    ]
}

/// The account seeds of the protocol version 2 vectors (PROTOCOL.md §4.3).
const MEMBER_SEED: [u8; 32] = [0xa1; 32];
const ALLY_A_SEED: [u8; 32] = [0xa2; 32];
const ALLY_B_SEED: [u8; 32] = [0xa3; 32];

fn account(seed: &[u8; 32]) -> AccountKeys {
    AccountKeys::from_seed(AccountSeed::from_bytes(seed))
}

/// The member's, ally A's and ally B's account keys, from their seeds.
fn accounts() -> [(&'static str, [u8; 32]); 3] {
    [
        (MEMBER, MEMBER_SEED),
        (ALLY_A, ALLY_A_SEED),
        (ALLY_B, ALLY_B_SEED),
    ]
}

/// When every account bound its encryption key.
const BOUND_AT_MS: i64 = 1_790_000_000_000;

/// One account's public keys, as the instance serves them.
fn public_keys(id: &str, seed: &[u8; 32]) -> AccountPublicKeys {
    account(seed).public_keys(InstanceId::new(INSTANCE), UserId::new(id), BOUND_AT_MS)
}

/// The member's first recipient manifest in format 4, listing both allies
/// with their account keys and names that need no sanitizing (the
/// sanitizer has its own vectors, `ALLY_NAMES`).
fn manifest_v4() -> RecipientManifest {
    let ally = |id: &str, seed: &[u8; 32], name: &str| {
        let k = account(seed);
        ManifestAlly {
            ally_id: UserId::new(id),
            sign_pubkey: k.sign_pubkey(),
            enc_pubkey: k.enc_pubkey(),
            name: name.into(),
        }
    };
    RecipientManifest {
        format: MANIFEST_FORMAT,
        instance_id: InstanceId::new(INSTANCE),
        member_id: UserId::new(MEMBER),
        version: 1,
        prev_hash: None,
        issued_at_ms: 1_790_000_000_123,
        member_enc_pubkey: account(&MEMBER_SEED).enc_pubkey(),
        allies: vec![
            ally(ALLY_A, &ALLY_A_SEED, "Zoë Ångström 🙏"),
            ally(ALLY_B, &ALLY_B_SEED, ""),
        ],
    }
}

/// `manifest_v4()`'s successor, linked to it by `prev_hash`: ally B removed.
fn manifest_v4_next() -> RecipientManifest {
    let prev = manifest_v4();
    let mut m = prev.clone();
    m.version = prev.version + 1;
    m.prev_hash = Some(prev.hash());
    m.issued_at_ms = prev.issued_at_ms + 1;
    m.allies.truncate(1);
    m
}

/// `subject`'s keys as `signer` compared them.
fn person_endorsement(signer: &str, subject: &str, subject_seed: &[u8; 32]) -> PersonEndorsement {
    PersonEndorsement {
        instance_id: InstanceId::new(INSTANCE),
        signer_id: UserId::new(signer),
        subject_id: UserId::new(subject),
        subject_sign_pubkey: account(subject_seed).sign_pubkey(),
        endorsed_at_ms: 1_790_000_200_000,
    }
}

/// The `wrapped_keys` text the `KeyRewrap` vector signs: exact text, never
/// re-serialized.
const REWRAP_WRAPPED_KEYS: &str = r#"{"v":2,"note":"pässwörd ✓","recovery":{}}"#;

fn key_rewrap_v2() -> KeyRewrap {
    KeyRewrap {
        instance_id: InstanceId::new(INSTANCE),
        account_id: UserId::new(MEMBER),
        sign_pubkey: account(&MEMBER_SEED).sign_pubkey(),
        issued_at_ms: 1_790_000_300_000,
        wrapped_keys: REWRAP_WRAPPED_KEYS.into(),
    }
}

/// The recovery code and passphrase the `wrapped_keys` vector is wrapped
/// under (the passphrase typed decomposed, so its NFC form is what opens).
const RECOVERY_CODE: &str = "ABCD-EFGH-JKMN-PQRS-TVWX-YZ01-2345-6789";
const ACCOUNT_PASSPHRASE: &str = "Tie\u{302}\u{301}ng Vie\u{323}\u{302}t ✓";

/// The receiving device's one-use key of the key transfer vector, and the
/// digits the sending device shows.
const TRANSFER_SECRET: [u8; 32] = [0x5a; 32];
const TRANSFER_CHECK: &str = "042917";

/// The passkey copy vector's PRF output and credential.
const PRF_OUTPUT: [u8; 32] = [0x6b; 32];
const PRF_SALT: [u8; 32] = [0x7c; 32];
const CREDENTIAL_ID: &[u8] = b"credential-0001\xff";

/// The canonical bytes a key transfer seals (PROTOCOL.md §4.4), rebuilt
/// here so the vector pins them independently of `seal_key_transfer`.
fn key_transfer_payload(t_pk: &EncPublicKey, check: &str, seed: &[u8; 32]) -> Vec<u8> {
    faro_proto::encoding::Canonical::new("faro/key-transfer/v1")
        .str(INSTANCE)
        .str(MEMBER)
        .fixed(t_pk.as_bytes())
        .str(check)
        .fixed(seed)
        .finish()
}

/// The nonces and expiry of the link proof vectors.
const ENROLL_NONCE: [u8; 16] = [0x8a; 16];
const INVITE_NONCE: [u8; 16] = [0x8b; 16];
/// The address of the invitation, as typed and as the instance keeps it.
const INVITE_TYPED: &str = " Ally.A@Example.ORG";
const INVITE_EMAIL: &str = "ally.a@example.org";
const LINK_EXPIRES: i64 = 1_790_000_600_000;

/// The link proofs (PROTOCOL.md §5.3). The root, each link's key and the
/// statements are built by hand, so the vector pins them independently of
/// `make_link_secret` and the verifiers.
fn link_proof_vectors() -> Value {
    let canonical = faro_proto::encoding::Canonical::new;
    let root = blake3::derive_key("faro link proof root v1", &MEMBER_SEED);
    let ally_key = account(&ALLY_A_SEED).sign_pubkey();
    let device_key = device_sign().public();
    let link = |purpose: &str, email: Option<&str>, nonce: [u8; 16]| {
        let input = canonical("faro/link-secret/v1")
            .str(purpose)
            .str(INSTANCE)
            .str(MEMBER);
        // An invitation's secret names the invited address too.
        let input = match email {
            None => input,
            Some(email) => input.str(email),
        };
        let input = input.fixed(&nonce).i64(LINK_EXPIRES).finish();
        let key = *blake3::keyed_hash(&root, &input).as_bytes();
        let text = b64_encode(&[&nonce[..], &LINK_EXPIRES.to_be_bytes(), &key].concat());
        (input, key, text)
    };
    let inst = InstanceId::new(INSTANCE);
    let (enroll_input, enroll_key, enroll_text) = link("enroll", None, ENROLL_NONCE);
    let (invite_input, invite_key, invite_text) = link("invite", Some(INVITE_EMAIL), INVITE_NONCE);
    let enroll = LinkSecret::parse(&enroll_text)
        .unwrap()
        .enroll_proof(&inst, &device_key);
    let invite = LinkSecret::parse(&invite_text).unwrap().invite_proof(
        &inst,
        &UserId::new(MEMBER),
        &UserId::new(ALLY_A),
        &ally_key,
    );
    let later = LinkProof {
        expires_at_ms: LINK_EXPIRES + 1,
        ..enroll
    };
    const DAY: i64 = 24 * 60 * 60 * 1000;
    let enroll_case = |name: &str, instance: &str, key, proof: &LinkProof, now: i64, want: &str| {
        json!({
            "name": name, "purpose": "enroll", "instance_id": instance,
            "sign_pubkey": key, "proof": proof, "now_ms": now, "status": want,
        })
    };
    let invite_to =
        |name: &str, email: &str, ally: &str, key, proof: &LinkProof, now: i64, want: &str| {
            json!({
                "name": name, "purpose": "invite", "instance_id": INSTANCE, "ally_id": ally,
                "email": email, "sign_pubkey": key, "proof": proof, "now_ms": now, "status": want,
            })
        };
    let invite_case = |name: &str, ally: &str, key, proof: &LinkProof, now: i64, want: &str| {
        invite_to(name, INVITE_EMAIL, ally, key, proof, now, want)
    };
    let end = LINK_EXPIRES;
    json!({
        "account_id": MEMBER,
        "seed_hex": hex::encode(MEMBER_SEED),
        "root_hex": hex::encode(root),
        "expires_at_ms": LINK_EXPIRES,
        "enroll": {
            "nonce_hex": hex::encode(ENROLL_NONCE),
            "key_input_hex": hex::encode(enroll_input),
            "key_hex": hex::encode(enroll_key),
            "text": enroll_text,
            "device_sign_pubkey": device_key,
            "statement_hex": hex::encode(
                canonical("faro/enroll-proof/v1").str(INSTANCE).fixed(device_key.as_bytes()).finish()
            ),
            "proof": enroll,
        },
        "invite": {
            "nonce_hex": hex::encode(INVITE_NONCE),
            "key_input_hex": hex::encode(invite_input),
            "key_hex": hex::encode(invite_key),
            "text": invite_text,
            "typed_email": INVITE_TYPED,
            "email": INVITE_EMAIL,
            "ally_id": ALLY_A,
            "ally_sign_pubkey": ally_key,
            "statement_hex": hex::encode(
                canonical("faro/invite-proof/v1")
                    .str(INSTANCE).str(MEMBER).str(ALLY_A).fixed(ally_key.as_bytes()).finish()
            ),
            "proof": invite,
        },
        "status": [
            enroll_case("enroll", INSTANCE, device_key, &enroll, end, "valid"),
            enroll_case("enroll, last moment", INSTANCE, device_key, &enroll, end + DAY, "valid"),
            enroll_case("enroll, too late", INSTANCE, device_key, &enroll, end + DAY + 1, "expired"),
            enroll_case("another device key", INSTANCE, ally_key, &enroll, end, "invalid"),
            enroll_case("another instance", "inst_other", device_key, &enroll, end, "invalid"),
            enroll_case("a stretched expiry", INSTANCE, device_key, &later, end, "invalid"),
            enroll_case("an invite proof", INSTANCE, ally_key, &invite, end, "invalid"),
            invite_case("invite", ALLY_A, ally_key, &invite, end, "valid"),
            invite_case("invite, last moment", ALLY_A, ally_key, &invite, end + 7 * DAY, "valid"),
            invite_case("invite, too late", ALLY_A, ally_key, &invite, end + 7 * DAY + 1, "expired"),
            invite_to("invite, the address as typed", INVITE_TYPED, ALLY_A, ally_key, &invite, end, "valid"),
            invite_to("a link made for another address", "ally.b@example.org", ALLY_A, ally_key, &invite, end, "invalid"),
            invite_to("not an address", "", ALLY_A, ally_key, &invite, end, "invalid"),
            invite_case("another ally", ALLY_B, ally_key, &invite, end, "invalid"),
            invite_case("another ally key", ALLY_A, device_key, &invite, end, "invalid"),
            invite_case("an enroll proof", ALLY_A, device_key, &enroll, end, "invalid"),
        ],
    })
}

/// What the client of the account `me` makes of one case of a link proof.
fn link_proof_status(seed: &AccountSeed, me: &UserId, c: &Value) -> LinkProofStatus {
    let inst = InstanceId::new(c["instance_id"].as_str().unwrap());
    let key = serde_json::from_value(c["sign_pubkey"].clone()).unwrap();
    let proof: LinkProof = serde_json::from_value(c["proof"].clone()).unwrap();
    let now = c["now_ms"].as_i64().unwrap();
    match c["purpose"].as_str().unwrap() {
        "enroll" => verify_enroll_proof(seed, &inst, me, &key, &proof, now),
        "invite" => {
            let ally = UserId::new(c["ally_id"].as_str().unwrap());
            let email = c["email"].as_str().unwrap();
            verify_invite_proof(seed, &inst, me, &ally, email, &key, &proof, now)
        }
        other => panic!("{other}"),
    }
}

/// Cases for `person_status` (PROTOCOL.md §5.2): what the member sees for
/// ally A, given what the instance serves and the endorsement it holds.
fn person_status_cases() -> Value {
    let me = UserId::new(MEMBER);
    let inst = InstanceId::new(INSTANCE);
    let ms = account(&MEMBER_SEED);
    let served = public_keys(ALLY_A, &ALLY_A_SEED);
    let good = ms
        .signing_key()
        .endorse(person_endorsement(MEMBER, ALLY_A, &ALLY_A_SEED));
    // Ally A replaced their keys: the instance serves ally B's seed's keys
    // for them now.
    let replaced = public_keys(ALLY_A, &ALLY_B_SEED);
    // An encryption key whose binding is for another account.
    let mut unbound = served.clone();
    unbound.enc_binding =
        account(&ALLY_A_SEED).bind(inst.clone(), UserId::new(ALLY_B), BOUND_AT_MS);
    // Signed by the subject, not by the member.
    let by_subject = account(&ALLY_A_SEED)
        .signing_key()
        .endorse(person_endorsement(MEMBER, ALLY_A, &ALLY_A_SEED));
    // Signed by the member, but naming ally B as the subject.
    let other_subject = ms
        .signing_key()
        .endorse(person_endorsement(MEMBER, ALLY_B, &ALLY_A_SEED));
    let cases: Vec<(&str, &AccountPublicKeys, Option<&Signed<PersonEndorsement>>)> = vec![
        ("verified", &served, Some(&good)),
        ("no endorsement", &served, None),
        ("keys replaced", &replaced, Some(&good)),
        ("binding for another account", &unbound, Some(&good)),
        ("signed by the subject", &served, Some(&by_subject)),
        ("another subject", &served, Some(&other_subject)),
    ];
    Value::Array(
        cases
            .into_iter()
            .map(|(name, keys, e)| {
                let status = match person_status(
                    &inst,
                    &me,
                    &ms.sign_pubkey(),
                    &UserId::new(ALLY_A),
                    keys,
                    e,
                ) {
                    PersonStatus::Verified => "verified",
                    PersonStatus::Unverified => "unverified",
                    PersonStatus::KeysReplaced => "keys_replaced",
                    PersonStatus::BadKeys => "bad_keys",
                };
                json!({
                    "name": name,
                    "me": MEMBER,
                    "my_sign_pubkey": ms.sign_pubkey(),
                    "person": ALLY_A,
                    "served": keys,
                    "endorsement": e,
                    "status": status,
                })
            })
            .collect(),
    )
}

/// Inputs for `normalize_email`: the web app's `normalizeEmail` must do the
/// same with each, since an invitation link's secret names the address
/// (PROTOCOL.md §5.3).
const EMAILS: &[&str] = &[
    "sam@example.org",
    "  Sam.Lee+Faro@Example.ORG\t\n",
    // White space Rust and JavaScript trim, and some only one of them does.
    "\u{a0}sam@example.org\u{2003}",
    "\u{85}sam@example.org\u{85}",
    "\u{feff}sam@example.org",
    // Lowercasing beyond ASCII.
    "ÉMILIE@example.org",
    "ΟΔΟΣ@example.org",
    "\u{130}pek@example.org",
    "\u{212a}im@example.org",
    "sam@EXAMPLE-2.org",
    "sam@\u{212a}.org",
    "a@b.c",
    "\"a@b\"@example.org",
    "",
    "sam",
    "@example.org",
    "sam@",
    "sam@localhost",
    "sam@.c",
    "sam@example..org",
    "sam@.example.org",
    "sam@example.org.",
    "sam@exam_ple.org",
    "sam@éxample.org",
    "sa m@example.org",
    "sa\u{0}m@example.org",
    "sa\u{9f}m@example.org",
    "sam@example.org, pat@example.org",
    "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa@example.org",
    "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa@example.org",
    "éééééééééééééééééééééééééééééééé@example.org",
    "éééééééééééééééééééééééééééééééééa@example.org",
];

/// Inputs for `sanitize_ally_name`: the web app's `sanitizeAllyName` must
/// produce exactly what Rust does for each.
const ALLY_NAMES: &[&str] = &[
    "Sam",
    "  Sam   Smith  ",
    "Sam\tSmith\r\nJr",
    "a\u{2028}b\u{2029}c\u{85}d\u{b}e\u{c}f",
    "e\u{301}",
    "Zoe\u{308} A\u{30a}ngstro\u{308}m",
    "\u{212b}\u{2126}",
    "\u{1100}\u{1161}\u{11a8}",
    "Sam\u{202e}evil\u{202c}",
    "\u{202a}\u{202b}\u{202d}x\u{2066}\u{2067}\u{2068}\u{2069}\u{200e}\u{200f}\u{61c}",
    "\u{0}\u{1}\u{8}\u{e}\u{1f}\u{1b}[31mred\u{7f}\u{80}\u{84}\u{86}\u{9b}\u{9f}",
    "zero\u{feff}width\u{fff9}\u{fffa}\u{fffb}",
    "\u{1f469}\u{200d}\u{1f467} \u{645}\u{200c}\u{646}",
    "e\u{0}\u{301}",
    "ﬁ ① Ｓａｍ",
    "",
    " \u{202e} ",
    "\u{a0}Sam\u{a0}",
    "ééééééééééééééééééééééééééééééééééééééééééééééééééééééééééééééééééééééééééééééé",
    "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa b",
    "😀😀😀😀😀😀😀😀😀😀😀😀😀😀😀😀😀😀😀😀😀😀😀😀😀😀😀😀😀😀😀😀😀😀😀😀😀😀😀😀😀😀😀😀😀😀😀😀😀😀😀😀😀😀😀😀😀😀😀😀😀😀😀😀😀😀",
    "e\u{301}\u{301}\u{301}\u{301}\u{301}\u{301}\u{301}\u{301}\u{301}\u{301}\u{301}\u{301}\u{301}\u{301}\u{301}\u{301}\u{301}\u{301}\u{301}\u{301}\u{301}\u{301}\u{301}\u{301}\u{301}\u{301}\u{301}\u{301}\u{301}\u{301}\u{301}\u{301}\u{301}\u{301}\u{301}\u{301}\u{301}\u{301}\u{301}\u{301}\u{301}\u{301}\u{301}\u{301}\u{301}\u{301}\u{301}\u{301}\u{301}\u{301}\u{301}\u{301}\u{301}\u{301}\u{301}\u{301}\u{301}\u{301}\u{301}\u{301}\u{301}\u{301}\u{301}\u{301}x",
];

fn device_endorsement() -> DeviceEndorsement {
    DeviceEndorsement {
        instance_id: InstanceId::new(INSTANCE),
        member_id: UserId::new(MEMBER),
        device_id: DeviceId::new(DEVICE),
        device_sign_pubkey: device_sign().public(),
        endorsed_at_ms: 1_790_000_100_000,
        // The reference of a format 1 manifest from before protocol version
        // 2, kept as a constant so this vector's bytes stay as they were:
        // the endorsement's encoding doesn't depend on what the hash is of.
        min_manifest: ManifestRef {
            version: 3,
            hash: Hash32::from_prefixed_hex(
                "b3:0a7c32b0f8ec8d6ca0f57536ceaad99fef111c26f9ed4b83368da9b266aa53b6",
            )
            .unwrap(),
        },
    }
}

/// A name with a non-ASCII character, so both sides encode it as UTF-8.
fn device_name() -> DeviceName {
    DeviceName {
        instance_id: InstanceId::new(INSTANCE),
        member_id: UserId::new(MEMBER),
        device_id: DeviceId::new(DEVICE),
        name: "Zoë's MacBook Air".into(),
        named_at_ms: 1_790_000_200_000,
    }
}

/// Three linked events from `device_sign()`: a boot, an urgent flag with a
/// body, and a tamper signed `none` (the instance raises it to its floor).
/// Body hashes are fixed values, so the headers are deterministic.
fn event_chain() -> Vec<(event::EventHeader, Signature)> {
    let (inst, dev) = (InstanceId::new(INSTANCE), DeviceId::new(DEVICE));
    let mut prev = event::genesis_hash(&inst, &dev);
    let specs = [
        (EventKind::Boot, Urgency::None, None),
        (
            EventKind::Flag,
            Urgency::Urgent,
            Some(("event body 1", 120)),
        ),
        (EventKind::Tamper, Urgency::None, Some(("event body 2", 64))),
    ];
    let mut out = Vec::new();
    for (seq, (kind, urgency, body)) in (0u64..).zip(specs) {
        let header = event::EventHeader {
            v: event::EVENT_HEADER_VERSION,
            instance_id: inst.clone(),
            device_id: dev.clone(),
            seq,
            prev_hash: prev,
            ts_ms: 1_790_000_000_000 + 60_000 * i64::try_from(seq).unwrap(),
            mono_ms: 5_000 + 60_000 * seq,
            boot_id: "boot-7f3a".into(),
            kind,
            urgency,
            body_hash: body.map_or(Hash32::ZERO, |(b, _)| Hash32::of(b.as_bytes())),
            body_len: body.map_or(0, |(_, n)| n),
        };
        prev = header.chain_hash();
        let sig = device_sign().sign(&header);
        out.push((header, sig));
    }
    out
}

fn report_header() -> ReportHeader {
    ReportHeader {
        v: 1,
        instance_id: InstanceId::new(INSTANCE),
        member_id: UserId::new(MEMBER),
        device_id: DeviceId::new(DEVICE),
        period_start_ms: 1_790_000_000_000,
        period_end_ms: 1_790_086_400_000,
        first_seq: Some(0),
        last_seq: Some(2),
        body_hash: Hash32::of(b"report body"),
        body_len: 300,
    }
}

fn member_binding() -> MemberEncKeyBinding {
    MemberEncKeyBinding {
        instance_id: InstanceId::new(INSTANCE),
        member_id: UserId::new(MEMBER),
        member_enc_pubkey: member_enc().public(),
        endorsed_at_ms: 1_790_000_000_000,
    }
}

const MESSAGE_GROUP: &str = "fedcba9876543210fedcba9876543210";
const ITEM: &str = "0123456789abcdef0123456789abcdef";
const MESSAGE_PLAINTEXT: &str = r#"{"text":"Rough night. Can someone call me? ✓"}"#;

/// A reach out from the member to both allies, in a group. Content-free
/// (zero `body_hash`) so its signature is deterministic.
fn group_message() -> GroupMessage {
    GroupMessage {
        instance_id: InstanceId::new(INSTANCE),
        group_id: Some(MESSAGE_GROUP.into()),
        item_id: ITEM.into(),
        kind: GroupMessageKind::ReachOut,
        author_id: UserId::new(MEMBER),
        issued_at_ms: 1_790_000_500_000,
        recipients: vec![
            MessageRecipient {
                user_id: UserId::new(ALLY_A),
                enc_pubkey: ally_a().public(),
            },
            MessageRecipient {
                user_id: UserId::new(ALLY_B),
                enc_pubkey: ally_b().public(),
            },
        ],
        body_hash: Hash32::ZERO,
        epoch: None,
        parent_id: None,
    }
}

const CHECK_IN_PLAINTEXT: &str =
    r#"{"scale":4,"went_well":"Three good days ✓","ask":"A call on Sunday"}"#;
const EPOCH: u64 = 3;
const PARENT: &str = "aaaaaaaaaaaaaaaabbbbbbbbbbbbbbbb";

/// A check-in to the whole group, sealed with epoch 3's key: no recipients.
fn whole_group_message() -> GroupMessage {
    GroupMessage {
        kind: GroupMessageKind::CheckIn,
        recipients: vec![],
        epoch: Some(EPOCH),
        ..group_message()
    }
}

/// A private reply to a check-in: one recipient, and the check-in it answers.
fn reply_message() -> GroupMessage {
    let mut m = group_message();
    m.kind = GroupMessageKind::CheckInReply;
    m.item_id = "11111111111111112222222222222222".into();
    m.recipients.truncate(1);
    m.parent_id = Some(PARENT.into());
    m
}

const GROUP: &str = "0123456789abcdef0123456789abcdef";

/// The epoch key of roster epoch `n` in the vectors (deterministic, so the
/// entries that commit to them are too).
fn epoch_key(n: u64) -> [u8; 32] {
    [0x80 + n as u8; 32]
}

fn rotation(n: u64) -> Option<EpochRotation> {
    Some(EpochRotation {
        epoch: n,
        key_check: epoch_key_check(&InstanceId::new(INSTANCE), GROUP, n, &epoch_key(n)),
    })
}

/// A three-entry roster log signed by the member (the group's creator),
/// everyone with their account keys (PROTOCOL.md §10.1): the member and
/// ally A join; ally A becomes a facilitator and ally B joins; ally B is
/// removed. Every entry rotates the epoch.
fn roster_log() -> Vec<SignedRosterEntry> {
    let ms = account(&MEMBER_SEED);
    let inst = InstanceId::new(INSTANCE);
    let mut state = RosterState::new(inst.clone(), GROUP.into());
    let mut out = Vec::new();
    let join = |id: &str, role, seed: &[u8; 32]| {
        let k = account(seed);
        RosterChange::Join {
            user_id: UserId::new(id),
            role,
            enc_pubkey: k.enc_pubkey(),
            sign_pubkey: Some(k.sign_pubkey()),
        }
    };
    let steps: Vec<(Vec<RosterChange>, Option<EpochRotation>)> = vec![
        (
            vec![
                join(ALLY_A, GroupRole::Participant, &ALLY_A_SEED),
                join(MEMBER, GroupRole::Facilitator, &MEMBER_SEED),
            ],
            rotation(1),
        ),
        (
            vec![
                RosterChange::Role {
                    user_id: UserId::new(ALLY_A),
                    role: GroupRole::Facilitator,
                },
                join(ALLY_B, GroupRole::Participant, &ALLY_B_SEED),
            ],
            rotation(2),
        ),
        (
            vec![RosterChange::Remove {
                user_id: UserId::new(ALLY_B),
            }],
            rotation(3),
        ),
    ];
    for (i, (changes, epoch)) in steps.into_iter().enumerate() {
        let e = RosterEntry {
            instance_id: inst.clone(),
            group_id: GROUP.into(),
            seq: state.next_seq,
            prev_hash: state.head,
            at_ms: 1_790_000_500_000 + i as i64,
            signer: UserId::new(MEMBER),
            changes,
            epoch,
        };
        let signed = ms.signing_key().endorse(e);
        apply_entry(&mut state, &signed).unwrap();
        out.push(signed);
    }
    out
}

fn roster_snapshot(log: &[SignedRosterEntry]) -> RosterSnapshot {
    let mut state = RosterState::new(InstanceId::new(INSTANCE), GROUP.into());
    for e in log {
        apply_entry(&mut state, e).unwrap();
    }
    state
        .snapshot(1_790_000_600_000, UserId::new(MEMBER))
        .unwrap()
}

const EVENT_PLAINTEXT: &str = r#"{"type":"flag","rating":"high","reasons":[{"source":"image","label":"explicit","score":0.93}],"app":{"id":"com.apple.Safari","name":"Safari"},"burst":false,"account":"sam"}"#;
const REPORT_PLAINTEXT: &str = r#"{"v":1,"device_id":"dev_laptop01","device_name":"Sam's MacBook","period_start_ms":1790000000000,"period_end_ms":1790086400000,"first_seq":10,"last_seq":42,"timeline":[{"start_ms":1790000000000,"end_ms":1790003600000,"state":"active"}],"counts":{"clean":30,"low":1,"medium":1,"high":0},"flagged":[],"health":{"tamper":[],"context":[],"agent_restarts":0,"capture_failures":0,"unmonitored_secs":0}}"#;

/// `SHA-512(R || A || msg)` reduced: the Ed25519 challenge `k`.
fn challenge(r: &[u8; 32], a: &[u8; 32], msg: &[u8]) -> Scalar {
    let mut h = Sha512::new();
    h.update(r);
    h.update(a);
    h.update(msg);
    Scalar::from_bytes_mod_order_wide(&h.finalize().into())
}

/// A deterministic nonce for the hand-made signatures below.
fn test_nonce(i: u32) -> Scalar {
    let mut h = Sha512::new();
    h.update(b"faro test nonce");
    h.update(i.to_be_bytes());
    Scalar::from_bytes_mod_order_wide(&h.finalize().into())
}

/// Ed25519 signatures on which strict verification (`faro_crypto::verify`
/// and the web app's `verify`) and a cofactored verifier (`@noble/curves`
/// with `zip215: false`, RFC 8032's equation) can disagree (#251). Both
/// sides must answer `valid`; `cofactored` is what the cofactored check
/// says, which the web test confirms so each case keeps testing something.
fn ed25519_strict() -> Value {
    let seed = member_sign().to_bytes();
    let a = ed25519_dalek::SigningKey::from_bytes(&seed).to_scalar();
    let big_a = ED25519_BASEPOINT_POINT * a;
    assert_eq!(big_a.compress().to_bytes(), member_sign().public().0);
    // A point of order 8 (libsodium's blocklist has it).
    let torsion = CompressedEdwardsY(
        hex::decode("c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a")
            .unwrap()
            .try_into()
            .unwrap(),
    )
    .decompress()
    .unwrap();
    assert!(torsion.is_small_order() && !(Scalar::from(4u8) * torsion).is_identity());
    let b64 = |b: &[u8]| b64_encode(b);
    // Sign `msg` under the public point `pk` with secret `a`, the nonce
    // point `r_point` and its discrete log `r` (which ignores any torsion).
    let sign = |pk: EdwardsPoint, r_point: EdwardsPoint, r: Scalar, msg: &[u8]| {
        let (rb, pkb) = (r_point.compress().to_bytes(), pk.compress().to_bytes());
        let s = r + challenge(&rb, &pkb, msg) * a;
        let mut sig = rb.to_vec();
        sig.extend_from_slice(s.as_bytes());
        sig
    };
    let case = |name: &str, pk: &[u8], msg: &[u8], sig: &[u8], valid: bool, cofactored: bool| {
        json!({
            "name": name,
            "pubkey": b64(pk),
            "msg_hex": hex::encode(msg),
            "sig": b64(sig),
            "valid": valid,
            "cofactored": cofactored,
        })
    };
    let pk = big_a.compress().to_bytes();
    let msg = b"strict ed25519";
    let r = test_nonce(0);
    let mut out = vec![case(
        "honest",
        &pk,
        msg,
        &sign(big_a, ED25519_BASEPOINT_POINT * r, r, msg),
        true,
        true,
    )];
    // R = rB + T: [s]B - [k]A is rB, not R.
    out.push(case(
        "torsion_in_r",
        &pk,
        msg,
        &sign(big_a, ED25519_BASEPOINT_POINT * r + torsion, r, msg),
        false,
        true,
    ));
    // R is the identity and s = k·a, so [s]B - [k]A = R exactly: only the
    // small-order check on R refuses it.
    out.push(case(
        "small_order_r",
        &pk,
        msg,
        &sign(big_a, EdwardsPoint::identity(), Scalar::ZERO, msg),
        false,
        true,
    ));
    // s + L: the same signature with a non-canonical scalar.
    let mut sig = sign(big_a, ED25519_BASEPOINT_POINT * r, r, msg);
    let mut carry = 0u16;
    // The group order L, little-endian.
    let order =
        hex::decode("edd3f55c1a631258d69cf7a2def9de1400000000000000000000000000000010").unwrap();
    for (i, l) in order.iter().enumerate() {
        let v = u16::from(sig[32 + i]) + u16::from(*l) + carry;
        sig[32 + i] = v as u8;
        carry = v >> 8;
    }
    assert_eq!(carry, 0);
    out.push(case("s_plus_order", &pk, msg, &sig, false, false));
    // A key with a torsion component is not of small order, so it is
    // accepted. The cofactorless equation then holds exactly when 8 divides
    // k: one message for each outcome.
    let mixed = big_a + torsion;
    let mixed_b = mixed.compress().to_bytes();
    let (mut found_ok, mut found_bad) = (false, false);
    for i in 0u32.. {
        let msg = format!("mixed-order key {i}");
        let r = test_nonce(i);
        let rp = ED25519_BASEPOINT_POINT * r;
        let k = challenge(&rp.compress().to_bytes(), &mixed_b, msg.as_bytes());
        let divisible = k.as_bytes()[0].is_multiple_of(8);
        if divisible && !found_ok {
            let sig = sign(mixed, rp, r, msg.as_bytes());
            out.push(case(
                "mixed_order_key",
                &mixed_b,
                msg.as_bytes(),
                &sig,
                true,
                true,
            ));
            found_ok = true;
        } else if !divisible && !found_bad {
            let sig = sign(mixed, rp, r, msg.as_bytes());
            out.push(case(
                "mixed_order_key_torsion_left",
                &mixed_b,
                msg.as_bytes(),
                &sig,
                false,
                true,
            ));
            found_bad = true;
        }
        if found_ok && found_bad {
            break;
        }
    }
    Value::Array(out)
}

fn signed_json<T: serde::Serialize>(body: T, sig: Signature) -> Value {
    serde_json::to_value(Signed { body, sig }).unwrap()
}

/// The start of a PNG of `w × h`: the signature and a whole IHDR chunk
/// (nobody checks its CRC, so zeros do).
fn png_head(w: u32, h: u32) -> Vec<u8> {
    let mut v = b"\x89PNG\r\n\x1a\n\0\0\0\x0dIHDR".to_vec();
    v.extend(w.to_be_bytes());
    v.extend(h.to_be_bytes());
    v.extend([8, 2, 0, 0, 0, 0, 0, 0, 0]);
    v
}

/// What `BlurredThumbnail::new` accepts, for the web feed's check before it
/// shows one (`web/src/lib/feed/thumbnail.ts`). Each PNG is `png_head`
/// followed by `pad` zero bytes, so the size cases stay small in the file.
fn thumbnails() -> Value {
    let ok = || "gauss12+pix8".to_owned();
    let head = png_head(320, 200);
    let limit = MAX_THUMBNAIL_PNG;
    let edited = |at: usize, with: &[u8]| {
        let mut v = head.clone();
        v[at..at + with.len()].copy_from_slice(with);
        v
    };
    // Name, width, height, transform, PNG head, zero bytes after it.
    type Case = (&'static str, u32, u32, String, Vec<u8>, usize);
    let cases: Vec<Case> = vec![
        ("largest side", 320, 200, ok(), head.clone(), 0),
        ("smallest", 1, 1, ok(), png_head(1, 1), 0),
        ("square", 320, 320, ok(), png_head(320, 320), 0),
        ("width too long", 321, 200, ok(), png_head(321, 200), 0),
        ("height too long", 200, 321, ok(), png_head(200, 321), 0),
        ("zero width", 0, 200, ok(), png_head(0, 200), 0),
        (
            "header names another size",
            320,
            200,
            ok(),
            png_head(200, 200),
            0,
        ),
        (
            "header swaps the sides",
            320,
            200,
            ok(),
            png_head(200, 320),
            0,
        ),
        ("not a PNG signature", 320, 200, ok(), edited(0, &[0x88]), 0),
        ("signature only", 320, 200, ok(), head[..8].to_vec(), 0),
        ("IHDR cut short", 320, 200, ok(), head[..23].to_vec(), 0),
        ("IHDR not first", 320, 200, ok(), edited(12, b"IDAT"), 0),
        (
            "IHDR of the wrong length",
            320,
            200,
            ok(),
            edited(11, &[14]),
            0,
        ),
        ("empty", 320, 200, ok(), Vec::new(), 0),
        (
            "at the size limit",
            320,
            200,
            ok(),
            head.clone(),
            limit - head.len(),
        ),
        (
            "over the size limit",
            320,
            200,
            ok(),
            head.clone(),
            limit - head.len() + 1,
        ),
        ("no transform", 320, 200, String::new(), head.clone(), 0),
        (
            "longest transform",
            320,
            200,
            "x".repeat(MAX_THUMBNAIL_TRANSFORM),
            head.clone(),
            0,
        ),
        (
            "transform too long",
            320,
            200,
            "x".repeat(MAX_THUMBNAIL_TRANSFORM + 1),
            head.clone(),
            0,
        ),
        (
            "transform with a space",
            320,
            200,
            "gauss 12".into(),
            head.clone(),
            0,
        ),
        (
            "transform not ASCII",
            320,
            200,
            "gäuss12".into(),
            head.clone(),
            0,
        ),
        (
            "transform with a tab",
            320,
            200,
            "gauss\t12".into(),
            head.clone(),
            0,
        ),
    ];
    let cases: Vec<Value> = cases
        .into_iter()
        .map(|(name, width, height, transform, png_head, pad)| {
            let mut png = png_head.clone();
            png.resize(png.len() + pad, 0);
            let valid = BlurredThumbnail::new(width, height, &transform, png).is_ok();
            json!({
                "name": name,
                "width": width,
                "height": height,
                "transform": transform,
                "png_head": b64_encode(&png_head),
                "pad": pad,
                "valid": valid,
            })
        })
        .collect();
    json!({
        "max_side": MAX_THUMBNAIL_SIDE,
        "max_png_bytes": MAX_THUMBNAIL_PNG,
        "max_transform_bytes": MAX_THUMBNAIL_TRANSFORM,
        "cases": cases,
    })
}

/// The protocol's limits the web app also enforces, by their Rust names
/// (`web/src/lib/crypto/limits.test.ts` checks each TypeScript copy).
fn limits() -> Value {
    use faro_proto::{block, group, keys, roster};
    json!({
        "MAX_MESSAGE_RECIPIENTS": group::MAX_MESSAGE_RECIPIENTS,
        "MAX_MESSAGE_CHARS": group::MAX_MESSAGE_CHARS,
        "MAX_MESSAGE_CIPHERTEXT": group::MAX_MESSAGE_CIPHERTEXT,
        "MAX_CHECK_IN_CIPHERTEXT": group::MAX_CHECK_IN_CIPHERTEXT,
        "MAX_ROSTER_CHANGES": roster::MAX_ROSTER_CHANGES,
        "MAX_ROSTER_MEMBERS": roster::MAX_ROSTER_MEMBERS,
        "MAX_ROSTER_SNAPSHOT_BYTES": roster::MAX_ROSTER_SNAPSHOT_BYTES,
        "MAX_MANIFEST_ALLIES": keys::MAX_MANIFEST_ALLIES,
        "MAX_ALLY_NAME_CHARS": keys::MAX_ALLY_NAME_CHARS,
        "MAX_ALLY_NAME_BYTES": keys::MAX_ALLY_NAME_BYTES,
        "MAX_BLOCK_SITES": block::MAX_BLOCK_SITES,
        "MAX_ALLOWED_SITES": block::MAX_ALLOWED_SITES,
        "MAX_BLOCK_CATEGORIES": block::MAX_BLOCK_CATEGORIES,
        "MAX_BLOCK_DELAY_SECS": block::MAX_BLOCK_DELAY_SECS,
        "MIN_BLOCK_DELAY_SECS": block::MIN_BLOCK_DELAY_SECS,
        "MAX_BLOCK_LIST_RECIPIENTS": block::MAX_BLOCK_LIST_RECIPIENTS,
        "MAX_BLOCK_LIST_CIPHERTEXT": block::MAX_BLOCK_LIST_CIPHERTEXT,
    })
}

/// Which host and category names a block list may carry
/// (`is_valid_host`, `is_valid_category`), for the web's `isValidHost` and
/// `isValidCategory`.
fn block_names() -> Value {
    use faro_proto::block::{
        is_valid_category, is_valid_host, MAX_CATEGORY_LEN, MAX_HOST_LEN, MAX_LABEL_LEN,
    };
    let label = "a".repeat(MAX_LABEL_LEN);
    let long_host = |len: usize| {
        let mut h = String::new();
        while h.len() < len {
            if !h.is_empty() {
                h.push('.');
            }
            h.push_str(&"b".repeat((len - h.len()).min(MAX_LABEL_LEN)));
        }
        h
    };
    let hosts: Vec<String> = vec![
        "example.com".into(),
        "a.b.c.example.co.uk".into(),
        "xn--bcher-kva.example".into(),
        "my_host-1.example".into(),
        "localhost".into(),
        "10.0.0.1".into(),
        label.clone(),
        format!("{label}a"),
        format!("{label}.com"),
        long_host(MAX_HOST_LEN),
        long_host(MAX_HOST_LEN + 1),
        String::new(),
        ".".into(),
        "example.com.".into(),
        ".example.com".into(),
        "a..b".into(),
        "*.example.com".into(),
        "Example.com".into(),
        "bücher.example".into(),
        "exa mple.com".into(),
        "example.com/".into(),
        "example.com:80".into(),
        "https://example.com".into(),
    ];
    let categories: Vec<String> = vec![
        "adult".into(),
        "proxy_vpn".into(),
        "custom_3".into(),
        "a".into(),
        "x".repeat(MAX_CATEGORY_LEN),
        "x".repeat(MAX_CATEGORY_LEN + 1),
        String::new(),
        "3d".into(),
        "_adult".into(),
        "Adult".into(),
        "adult-sites".into(),
        "adult.sites".into(),
        "adult sites".into(),
        "ädult".into(),
    ];
    json!({
        "hosts": hosts
            .iter()
            .map(|h| json!({ "name": h, "valid": is_valid_host(h) }))
            .collect::<Vec<_>>(),
        "categories": categories
            .iter()
            .map(|c| json!({ "name": c, "valid": is_valid_category(c) }))
            .collect::<Vec<_>>(),
    })
}

/// The protocol version 2 part of the file (PROTOCOL.md §15).
fn account_vectors() -> Value {
    let inst = InstanceId::new(INSTANCE);
    let member = UserId::new(MEMBER);
    let ms = account(&MEMBER_SEED);
    let msk = ms.signing_key();
    let a = account(&ALLY_A_SEED);
    let (m1, m2) = (manifest_v4(), manifest_v4_next());
    let pe_member = person_endorsement(MEMBER, ALLY_A, &ALLY_A_SEED);
    let pe_ally = person_endorsement(ALLY_A, MEMBER, &MEMBER_SEED);
    let kr = key_rewrap_v2();
    let wrapped =
        WrappedKeys::wrap(ms.seed(), RECOVERY_CODE, Some(ACCOUNT_PASSPHRASE), cheap()).unwrap();
    let t = EncryptionKeypair::from_secret_bytes(&TRANSFER_SECRET);
    let sealed_transfer =
        seal_key_transfer(&inst, &member, &t.public(), TRANSFER_CHECK, ms.seed()).unwrap();
    let copy = PasskeyCopy::seal(
        ms.seed(),
        &PRF_OUTPUT,
        &inst,
        &member,
        CREDENTIAL_ID.to_vec(),
        PRF_SALT,
        "Phone ✓".into(),
        1_790_000_400_000,
    )
    .unwrap();
    let manifest = |m: &RecipientManifest| {
        json!({
            "signed": signed_json(m.clone(), msk.sign(m)),
            "signing_bytes_hex": hex::encode(m.signing_bytes()),
            "hash": m.hash(),
        })
    };
    let endorsement = |e: &PersonEndorsement, by: &AccountKeys| {
        json!({
            "signed": signed_json(e.clone(), by.signing_key().sign(e)),
            "signing_bytes_hex": hex::encode(e.signing_bytes()),
        })
    };
    json!({
        "account_keys": accounts().iter().map(|(id, seed)| {
            let k = account(seed);
            json!({
                "account_id": id,
                "seed_hex": hex::encode(seed),
                "sign_seed_hex": hex::encode(*k.signing_key().to_bytes()),
                "sign_pubkey": k.sign_pubkey(),
                "enc_secret_hex": hex::encode(*k.encryption_keypair().secret_bytes()),
                "enc_pubkey": k.enc_pubkey(),
                "public": public_keys(id, seed),
            })
        }).collect::<Vec<_>>(),
        "account_safety_code": {
            "a": ms.sign_pubkey(),
            "b": a.sign_pubkey(),
            "code": safety_code(&ms.sign_pubkey(), &a.sign_pubkey()),
        },
        "manifest_v4": { "first": manifest(&m1), "next": manifest(&m2) },
        "person_endorsement": {
            "by_member": endorsement(&pe_member, &ms),
            "by_ally": endorsement(&pe_ally, &a),
        },
        "person_status": person_status_cases(),
        "key_rewrap_v2": {
            "signed": signed_json(kr.clone(), msk.sign(&kr)),
            "signing_bytes_hex": hex::encode(kr.signing_bytes()),
        },
        "wrapped_keys": {
            "account_id": MEMBER,
            "recovery_code": RECOVERY_CODE,
            "passphrase_hex": hex::encode(ACCOUNT_PASSPHRASE),
            "seed_hex": hex::encode(MEMBER_SEED),
            "wrapped": wrapped,
        },
        "key_transfer": {
            "account_id": MEMBER,
            "t_secret_hex": hex::encode(TRANSFER_SECRET),
            "t_pk": t.public(),
            "link_fragment": format!("k={}", t.public().to_b64()),
            "id": key_transfer_id(&t.public()),
            "check": TRANSFER_CHECK,
            "seed_hex": hex::encode(MEMBER_SEED),
            "payload_hex": hex::encode(key_transfer_payload(&t.public(), TRANSFER_CHECK, &MEMBER_SEED)),
            "sealed": b64_encode(&sealed_transfer),
        },
        "passkey_copy": {
            "account_id": MEMBER,
            "prf_output_hex": hex::encode(PRF_OUTPUT),
            "key_hex": hex::encode(blake3::derive_key("faro passkey copy v1", &PRF_OUTPUT)),
            "aad_hex": hex::encode(passkey_copy_aad(&inst, &member, CREDENTIAL_ID)),
            "seed_hex": hex::encode(MEMBER_SEED),
            "copy": copy,
        },
        "link_proof": link_proof_vectors(),
    })
}

/// Values that are randomized. Blessing keeps the ones already in the file
/// rather than making new ones, so the file changes only where the
/// protocol did; the test checks that each still opens.
const RANDOMIZED: &[&str] = &[
    "/sealed_box/sealed",
    "/event_item/item",
    "/report_item/item",
    "/roster_sealed_epoch_key/sealed",
    "/wrapped",
    "/passphrase_nfc_wrapped",
    "/group_message_sealed/sealed",
    "/group_message_epoch/sealed",
    "/block_list_sealed",
    "/block_list_sealed_with_screen",
    "/wrapped_keys/wrapped",
    "/key_transfer/sealed",
    "/passkey_copy/copy",
];

/// The Rust-made part of the file.
fn generate() -> Value {
    let ms = member_sign();
    let de = device_endorsement();
    let dn = device_name();
    let mb = member_binding();
    let recips = |pairs: &[(&str, &EncryptionKeypair)]| -> Vec<Recipient> {
        pairs
            .iter()
            .map(|(id, k)| Recipient {
                user_id: UserId::new(*id),
                pubkey: k.public(),
            })
            .collect()
    };
    let event_aad = event::body_aad(&InstanceId::new(INSTANCE), &DeviceId::new(DEVICE), 17);
    let event_item = seal_item(
        EVENT_PLAINTEXT.as_bytes(),
        &event_aad,
        &recips(&[(MEMBER, &member_enc()), (ALLY_A, &ally_a())]),
    )
    .unwrap();
    let (start, end) = (1_790_000_000_000, 1_790_086_400_000);
    let report_item = seal_item(
        REPORT_PLAINTEXT.as_bytes(),
        &report_aad(INSTANCE, DEVICE, start, end),
        &recips(&[
            (MEMBER, &member_enc()),
            (ALLY_A, &ally_a()),
            (ALLY_B, &ally_b()),
        ]),
    )
    .unwrap();
    let ck = [0x77u8; 32];
    let wrapped_cheap = wrap_secret(&ck, "correct horse battery".as_bytes(), cheap()).unwrap();
    let wrapped_unicode =
        wrap_secret(&[0x99; 32], &passphrase_bytes("pässwörd ✓"), cheap()).unwrap();
    // A passphrase typed decomposed (#228): wrapped under its NFC form, and
    // (`legacy`) as a copy made before normalization was, under the bytes as
    // typed. Hex, so no editor can normalize the file's strings.
    let typed = NFD_PASSPHRASE;
    let nfc_wrapped = wrap_secret(&[0xab; 32], &passphrase_bytes(typed), cheap()).unwrap();
    let legacy_wrapped = wrap_secret(&[0xcd; 32], typed.as_bytes(), cheap()).unwrap();
    let passphrase_nfc = json!({
        "forms": NFC_FORMS
            .iter()
            .map(|t| json!({
                "typed_hex": hex::encode(t.as_bytes()),
                "nfc_hex": hex::encode(&*passphrase_bytes(t)),
            }))
            .collect::<Vec<_>>(),
    });
    let passphrase_nfc_wrapped = json!([
        { "typed_hex": hex::encode(typed.as_bytes()), "plaintext_hex": hex::encode([0xabu8; 32]), "as_typed": false, "wrapped": nfc_wrapped },
        { "typed_hex": hex::encode(typed.as_bytes()), "plaintext_hex": hex::encode([0xcdu8; 32]), "as_typed": true, "wrapped": legacy_wrapped },
    ]);
    let a = ally_a().public();
    let msg = b"faro test message";
    let gm = group_message();
    let gm_sealed = seal_group_message(
        &ms,
        &member_enc().public(),
        gm.clone(),
        Some(MESSAGE_PLAINTEXT.as_bytes()),
    )
    .unwrap();
    let wg = whole_group_message();
    let wg_sealed = seal_group_message_to_epoch(
        &ms,
        &epoch_key(EPOCH),
        wg.clone(),
        Some(CHECK_IN_PLAINTEXT.as_bytes()),
    )
    .unwrap();
    let rp = reply_message();
    let log = roster_log();
    let snap = roster_snapshot(&log);
    let inst = InstanceId::new(INSTANCE);
    let ik = device_inbox_key();
    let (bl, bl2) = (block_list(), block_list_v2());
    let bl2_signed = Signed {
        sig: ms.sign(&bl2),
        body: bl2.clone(),
    };
    let bl_sealed =
        seal_block_list(&bl2_signed, &block_list_readers(member_enc().public())).unwrap();
    let screen = block_screen();
    let screen_signed = Signed {
        sig: ms.sign(&screen),
        body: screen.clone(),
    };
    let bl_sealed_with_screen = seal_block_list_with_screen(
        &bl2_signed,
        Some(&screen_signed),
        &block_list_readers(member_enc().public()),
    )
    .unwrap();
    let mut v = json!({
        "comment": "Generated by crates/faro-crypto/tests/web_vectors.rs; checked by that test and by web/src/lib/crypto/vectors.test.ts. Do not edit by hand.",
        "ids": { "instance": INSTANCE, "member": MEMBER, "ally_a": ALLY_A, "ally_b": ALLY_B, "device": DEVICE },
        "canonical": {
            "layout_hex": hex::encode(faro_proto::encoding::Canonical::new("t").u16(1).str("ab").u64(2).i64(-1).fixed(&[0xaa, 0xbb]).finish()),
            // Integers a JavaScript number can't hold (#251).
            "big_ints_hex": hex::encode(faro_proto::encoding::Canonical::new("t").u64(u64::MAX).u64((1 << 53) + 1).i64(i64::MIN).i64(i64::MAX).opt_u64(Some(u64::MAX - 1)).opt_u64(None).finish()),
            "event_body_aad_hex": hex::encode(&event_aad),
            "report_body_aad_hex": hex::encode(report_aad(INSTANCE, DEVICE, start, end)),
        },
        "keys": {
            "member_sign_seed": b64_encode(ms.to_bytes().as_slice()),
            "member_sign_pubkey": ms.public().to_b64(),
            "member_enc_secret": b64_encode(member_enc().secret_bytes().as_slice()),
            "member_enc_pubkey": member_enc().public().to_b64(),
            "ally_a_secret": b64_encode(ally_a().secret_bytes().as_slice()),
            "ally_a_pubkey": a.to_b64(),
            "ally_b_secret": b64_encode(ally_b().secret_bytes().as_slice()),
            "ally_b_pubkey": ally_b().public().to_b64(),
            "device_sign_pubkey": device_sign().public().to_b64(),
            "device_inbox_secret": b64_encode(device_inbox().secret_bytes().as_slice()),
            "device_inbox_pubkey": device_inbox().public().to_b64(),
        },
        "key_id": [
            { "pubkey": a.to_b64(), "key_id": key_id(a.as_bytes()) },
            { "pubkey": ms.public().to_b64(), "key_id": key_id(ms.public().as_bytes()) },
        ],
        // The function over two 32-byte keys, as version 1 called it (a
        // signing key and an encryption key). Version 2 calls it with two
        // signing keys (`account_safety_code`); the bytes are the same.
        "safety_code": {
            "a": ms.public().to_b64(),
            "b": a.to_b64(),
            "code": safety_code(&ms.public(), &faro_proto::SignPublicKey(a.0)),
        },
        "ed25519": {
            "msg_hex": hex::encode(msg),
            "sig": ms.sign_raw(msg).to_b64(),
        },
        "ed25519_strict": ed25519_strict(),
        "sealed_box": {
            "recipient_secret": b64_encode(ally_a().secret_bytes().as_slice()),
            "plaintext_hex": hex::encode(ck),
            "sealed": b64_encode(&seal_to(&a, &ck).unwrap()),
        },
        "event_item": {
            "device_id": DEVICE,
            "seq": 17,
            "item": event_item,
            "plaintext": EVENT_PLAINTEXT,
        },
        "report_item": {
            "device_id": DEVICE,
            "period_start_ms": start,
            "period_end_ms": end,
            "item": report_item,
            "plaintext": REPORT_PLAINTEXT,
        },
        "roster_sealed_epoch_key": {
            "epoch": 3,
            "recipient": ALLY_A,
            "sealed": b64_encode(&faro_crypto::roster::seal_epoch_key(&epoch_key(3), &a).unwrap()),
        },
        "wrapped": [
            { "passphrase": "correct horse battery", "plaintext_hex": hex::encode(ck), "wrapped": wrapped_cheap },
            { "passphrase": "pässwörd ✓", "plaintext_hex": hex::encode([0x99u8; 32]), "wrapped": wrapped_unicode },
        ],
        "passphrase_nfc": passphrase_nfc,
        "passphrase_nfc_wrapped": passphrase_nfc_wrapped,
        "ally_names": ALLY_NAMES
            .iter()
            .map(|n| json!({ "input_hex": hex::encode(n), "output": sanitize_ally_name(n) }))
            .collect::<Vec<_>>(),
        "emails": EMAILS
            .iter()
            .map(|e| json!({ "input_hex": hex::encode(e), "output": normalize_email(e) }))
            .collect::<Vec<_>>(),
        "device_endorsement": {
            "signed": signed_json(de.clone(), ms.sign(&de)),
            "signing_bytes_hex": hex::encode(de.signing_bytes()),
        },
        "device_name": {
            "signed": signed_json(dn.clone(), ms.sign(&dn)),
            "signing_bytes_hex": hex::encode(dn.signing_bytes()),
        },
        "event_chain": {
            "genesis_hash": event::genesis_hash(&inst, &DeviceId::new(DEVICE)),
            "links": event_chain().iter().map(|(h, sig)| json!({
                "header": h,
                "sig": sig,
                "signing_bytes_hex": hex::encode(h.signing_bytes()),
                "chain_hash": h.chain_hash(),
            })).collect::<Vec<_>>(),
        },
        "report_header": {
            "header": report_header(),
            "sig": device_sign().sign(&report_header()),
            "signing_bytes_hex": hex::encode(report_header().signing_bytes()),
        },
        "member_binding": {
            "signed": signed_json(mb.clone(), ms.sign(&mb)),
            "signing_bytes_hex": hex::encode(mb.signing_bytes()),
        },
        "group_message": {
            "content_free": {
                "signed": signed_json(gm.clone(), ms.sign(&gm)),
                "signing_bytes_hex": hex::encode(gm.signing_bytes()),
            },
            "body_aad_hex": hex::encode(message_body_aad(&InstanceId::new(INSTANCE), ITEM)),
        },
        "group_message_sealed": {
            "sealed": gm_sealed,
            "plaintext": MESSAGE_PLAINTEXT,
        },
        "group_message_epoch": {
            "content_free": {
                "signed": signed_json(wg.clone(), ms.sign(&wg)),
                "signing_bytes_hex": hex::encode(wg.signing_bytes()),
            },
            "wrap_aad_hex": hex::encode(epoch_wrap_aad(&InstanceId::new(INSTANCE), MESSAGE_GROUP, ITEM, EPOCH)),
            "epoch_key_hex": hex::encode(epoch_key(EPOCH)),
            "sealed": wg_sealed,
            "plaintext": CHECK_IN_PLAINTEXT,
        },
        "group_message_reply": {
            "signed": signed_json(rp.clone(), ms.sign(&rp)),
            "signing_bytes_hex": hex::encode(rp.signing_bytes()),
        },
        "device_inbox_key": {
            "signed": signed_json(ik.clone(), device_sign().sign(&ik)),
            "signing_bytes_hex": hex::encode(ik.signing_bytes()),
        },
        "block_list": {
            "signed": signed_json(bl.clone(), ms.sign(&bl)),
            "signing_bytes_hex": hex::encode(bl.signing_bytes()),
            "hash": bl.hash(),
            "aad_hex": hex::encode(block_list_aad(&inst, &UserId::new(MEMBER), bl.version)),
        },
        "block_list_v2": {
            "signed": bl2_signed,
            "signing_bytes_hex": hex::encode(bl2.signing_bytes()),
            "hash": bl2.hash(),
            "aad_hex": hex::encode(block_list_aad(&inst, &UserId::new(MEMBER), bl2.version)),
        },
        "block_list_sealed": bl_sealed,
        "block_screen": {
            "signed": screen_signed,
            "signing_bytes_hex": hex::encode(screen.signing_bytes()),
        },
        "block_list_sealed_with_screen": bl_sealed_with_screen,
        "thumbnails": thumbnails(),
        "limits": limits(),
        "block_names": block_names(),
        "roster": {
            "group_id": GROUP,
            "genesis_prev_hash": genesis_prev_hash(&inst, GROUP),
            "entries": log.iter().map(|e| json!({
                "signed": e,
                "signing_bytes_hex": hex::encode(e.body.signing_bytes()),
                "hash": e.body.hash(),
            })).collect::<Vec<_>>(),
            "epoch_keys": (1..=3u64).map(|n| json!({
                "epoch": n,
                "key_hex": hex::encode(epoch_key(n)),
                "key_check": epoch_key_check(&inst, GROUP, n, &epoch_key(n)),
            })).collect::<Vec<_>>(),
            "snapshot": {
                "signed": Signed { sig: account(&MEMBER_SEED).signing_key().sign(&snap), body: snap.clone() },
                "signing_bytes_hex": hex::encode(snap.signing_bytes()),
            },
            "safety_code": group_safety_code(&inst, GROUP, &snap.head()),
        },
    });
    let Value::Object(more) = account_vectors() else {
        unreachable!()
    };
    v.as_object_mut().unwrap().extend(more);
    v
}

/// Cheap enough for a debug-build test, still a real Argon2id run.
fn cheap() -> KdfParams {
    KdfParams {
        m_cost_kib: 256,
        t_cost: 2,
        p_cost: 1,
    }
}

fn s<'a>(v: &'a Value, ptr: &str) -> &'a str {
    v.pointer(ptr)
        .and_then(Value::as_str)
        .unwrap_or_else(|| panic!("missing string at {ptr}"))
}

fn b(v: &Value, ptr: &str) -> Vec<u8> {
    b64_decode(s(v, ptr)).unwrap()
}

fn h(v: &Value, ptr: &str) -> Vec<u8> {
    hex::decode(s(v, ptr)).unwrap()
}

#[test]
fn web_vectors() {
    let file = path();
    let existing: Option<Value> = std::fs::read_to_string(&file)
        .ok()
        .map(|t| serde_json::from_str(&t).expect("web-vectors.json parses"));

    // `generate()`, with the randomized values `from` already holds.
    let with_randomized_of = |from: Option<&Value>| {
        let mut v = generate();
        for ptr in RANDOMIZED {
            if let (Some(old), Some(slot)) = (from.and_then(|e| e.pointer(ptr)), v.pointer_mut(ptr))
            {
                *slot = old.clone();
            }
        }
        v
    };
    if std::env::var_os("FARO_BLESS").is_some() {
        let mut v = with_randomized_of(existing.as_ref());
        v["from_web"] = existing
            .as_ref()
            .and_then(|e| e.get("from_web").cloned())
            .unwrap_or(json!(null));
        std::fs::create_dir_all(file.parent().unwrap()).unwrap();
        std::fs::write(&file, serde_json::to_string_pretty(&v).unwrap() + "\n").unwrap();
    }
    let v = std::fs::read_to_string(&file)
        .map(|t| serde_json::from_str::<Value>(&t).unwrap())
        .expect("tests/data/web-vectors.json exists (FARO_BLESS=1 writes it)");

    // Everything but the randomized values matches exactly, and nothing
    // else is in the file: a retired vector left behind is stale too.
    let fresh = with_randomized_of(Some(&v));
    let fresh = fresh.as_object().unwrap();
    let file_part = v.as_object().unwrap();
    for k in fresh.keys().chain(file_part.keys()) {
        if k != "from_web" {
            assert_eq!(file_part.get(k), fresh.get(k), "/{k} is stale");
        }
    }

    // Strict Ed25519: each case verifies exactly when it should.
    for c in v["ed25519_strict"].as_array().unwrap() {
        let pk = faro_proto::SignPublicKey::from_b64(s(c, "/pubkey")).unwrap();
        let sig = Signature::from_b64(s(c, "/sig")).unwrap();
        assert_eq!(
            verify(&pk, &h(c, "/msg_hex"), &sig).is_ok(),
            c["valid"].as_bool().unwrap(),
            "{}",
            s(c, "/name")
        );
    }

    // Randomized values still open.
    let ally = ally_a();
    assert_eq!(
        &**ally.unseal(&b(&v, "/sealed_box/sealed")).unwrap(),
        h(&v, "/sealed_box/plaintext_hex").as_slice()
    );
    let item: EncryptedItem = serde_json::from_value(v["event_item"]["item"].clone()).unwrap();
    let aad = h(&v, "/canonical/event_body_aad_hex");
    for (id, k) in [(MEMBER, member_enc()), (ALLY_A, ally_a())] {
        let pt = open_item(&item, &aad, &UserId::new(id), &k).unwrap();
        assert_eq!(&**pt, s(&v, "/event_item/plaintext").as_bytes());
    }
    // The event chain the web app walks verifies here from genesis, with
    // no gaps (bodies stripped, as the chain endpoint serves them).
    let events: Vec<faro_proto::SignedEvent> = v["event_chain"]["links"]
        .as_array()
        .unwrap()
        .iter()
        .map(|l| faro_proto::SignedEvent {
            header: serde_json::from_value(l["header"].clone()).unwrap(),
            sig: serde_json::from_value(l["sig"].clone()).unwrap(),
            body: None,
        })
        .collect();
    let (_, gaps) = faro_crypto::verify_chain(
        &InstanceId::new(INSTANCE),
        &DeviceId::new(DEVICE),
        &device_sign().public(),
        &events,
        false,
    )
    .unwrap();
    assert!(gaps.is_empty());

    let item: EncryptedItem = serde_json::from_value(v["report_item"]["item"].clone()).unwrap();
    let aad = h(&v, "/canonical/report_body_aad_hex");
    let pt = open_item(&item, &aad, &UserId::new(ALLY_B), &ally_b()).unwrap();
    assert_eq!(&**pt, s(&v, "/report_item/plaintext").as_bytes());
    for w in v["wrapped"].as_array().unwrap() {
        let ws: WrappedSecret = serde_json::from_value(w["wrapped"].clone()).unwrap();
        let pt = unwrap_secret(&ws, s(w, "/passphrase").as_bytes()).unwrap();
        assert_eq!(&**pt, h(w, "/plaintext_hex").as_slice());
    }
    // The NFC rule, spot-checked against hand-written forms.
    assert_eq!(&*passphrase_bytes(NFC_FORMS[1]), "한글".as_bytes());
    assert_eq!(&*passphrase_bytes(NFC_FORMS[3]), "Ångström".as_bytes());
    for w in v["passphrase_nfc_wrapped"].as_array().unwrap() {
        let ws: WrappedSecret = serde_json::from_value(w["wrapped"].clone()).unwrap();
        let typed = String::from_utf8(h(w, "/typed_hex")).unwrap();
        let (pt, as_typed) = unwrap_with_passphrase(&ws, &typed).unwrap();
        assert_eq!(&**pt, h(w, "/plaintext_hex").as_slice());
        assert_eq!(as_typed, w["as_typed"].as_bool().unwrap());
    }
    let gm: SealedGroupMessage =
        serde_json::from_value(v["group_message_sealed"]["sealed"].clone()).unwrap();
    verify_group_message(&member_sign().public(), &gm).unwrap();
    for (id, k) in [
        (MEMBER, member_enc()),
        (ALLY_A, ally_a()),
        (ALLY_B, ally_b()),
    ] {
        let pt = open_group_message(&gm, &UserId::new(id), &k)
            .unwrap()
            .unwrap();
        assert_eq!(&**pt, s(&v, "/group_message_sealed/plaintext").as_bytes());
    }

    // A whole-group check-in sealed with epoch 3's key opens for anyone
    // holding that key, and for nobody else.
    let wg: SealedGroupMessage =
        serde_json::from_value(v["group_message_epoch"]["sealed"].clone()).unwrap();
    verify_group_message(&member_sign().public(), &wg).unwrap();
    let pt = open_group_message_with_epoch(&wg, &epoch_key(EPOCH))
        .unwrap()
        .unwrap();
    assert_eq!(&**pt, s(&v, "/group_message_epoch/plaintext").as_bytes());
    assert!(open_group_message_with_epoch(&wg, &epoch_key(2)).is_err());

    // The roster log verifies, and the sealed epoch key opens against the
    // commitment in the last entry.
    let inst = InstanceId::new(INSTANCE);
    let mut state = RosterState::new(inst.clone(), GROUP.into());
    for e in v["roster"]["entries"].as_array().unwrap() {
        let signed: SignedRosterEntry = serde_json::from_value(e["signed"].clone()).unwrap();
        apply_entry(&mut state, &signed).unwrap();
    }
    let snap: Signed<RosterSnapshot> =
        serde_json::from_value(v["roster"]["snapshot"]["signed"].clone()).unwrap();
    assert_eq!(verify_snapshot(&snap).unwrap(), state);
    let k = open_epoch_key(
        &ally_a(),
        &b(&v, "/roster_sealed_epoch_key/sealed"),
        &inst,
        GROUP,
        3,
        &state.epoch_key_check,
    )
    .unwrap();
    assert_eq!(*k, epoch_key(3));

    // The device's inbox key checks out against its endorsement, and the
    // sealed block list opens for the device and the member.
    let de: Signed<DeviceEndorsement> =
        serde_json::from_value(v["device_endorsement"]["signed"].clone()).unwrap();
    let ik: Signed<DeviceInboxKey> =
        serde_json::from_value(v["device_inbox_key"]["signed"].clone()).unwrap();
    assert_eq!(
        verify_inbox_key(&member_sign().public(), &de, &ik).unwrap(),
        device_inbox().public()
    );
    let sealed: SealedBlockList = serde_json::from_value(v["block_list_sealed"].clone()).unwrap();
    let want: Signed<BlockList> =
        serde_json::from_value(v["block_list_v2"]["signed"].clone()).unwrap();
    let member = UserId::new(MEMBER);
    for (me, k) in [
        (device_recipient(&DeviceId::new(DEVICE)), device_inbox()),
        (member.clone(), member_enc()),
    ] {
        let got =
            open_block_list(&sealed, &inst, &member, &member_sign().public(), &me, &k).unwrap();
        assert_eq!(got, want);
        // The list alone carries no block screen.
        let (list, none) =
            open_block_list_with_screen(&sealed, &inst, &member, &member_sign().public(), &me, &k)
                .unwrap();
        assert_eq!((list, none), (want.clone(), None));
    }
    // The same list with the member's block screen beside it: the list
    // reads as before, and the screen is the signed one.
    let with_screen: SealedBlockList =
        serde_json::from_value(v["block_list_sealed_with_screen"].clone()).unwrap();
    let want_screen: Signed<BlockScreen> =
        serde_json::from_value(v["block_screen"]["signed"].clone()).unwrap();
    assert_eq!(
        hex::encode(want_screen.body.signing_bytes()),
        v["block_screen"]["signing_bytes_hex"].as_str().unwrap()
    );
    for (me, k) in [
        (device_recipient(&DeviceId::new(DEVICE)), device_inbox()),
        (member.clone(), member_enc()),
    ] {
        let got = open_block_list_with_screen(
            &with_screen,
            &inst,
            &member,
            &member_sign().public(),
            &me,
            &k,
        )
        .unwrap();
        assert_eq!(got, (want.clone(), Some(want_screen.clone())));
        assert_eq!(
            open_block_list(
                &with_screen,
                &inst,
                &member,
                &member_sign().public(),
                &me,
                &k
            )
            .unwrap(),
            want
        );
    }

    check_account_vectors(&v);
    check_from_web(&v);
}

/// The protocol version 2 vectors: the randomized ones open, and the
/// deterministic ones mean what they say.
fn check_account_vectors(v: &Value) {
    let inst = InstanceId::new(INSTANCE);
    let member = UserId::new(MEMBER);

    // Each account's keys come from its seed, and its binding verifies.
    for a in v["account_keys"].as_array().unwrap() {
        let seed: [u8; 32] = h(a, "/seed_hex").try_into().unwrap();
        let k = account(&seed);
        assert_eq!(s(a, "/sign_pubkey"), k.sign_pubkey().to_b64());
        assert_eq!(
            h(a, "/sign_seed_hex"),
            blake3::derive_key("faro account signing key v1", &seed)
        );
        assert_eq!(
            h(a, "/enc_secret_hex"),
            blake3::derive_key("faro account encryption key v1", &seed)
        );
        let public: AccountPublicKeys = serde_json::from_value(a["public"].clone()).unwrap();
        let id = UserId::new(s(a, "/account_id"));
        AccountKeys::open(AccountSeed::from_bytes(&seed), &inst, &id, &public).unwrap();
    }

    // Format 4 manifests verify under the member's account key, and the
    // second is linked to the first.
    let mk = account(&MEMBER_SEED).sign_pubkey();
    let first: Signed<RecipientManifest> =
        serde_json::from_value(v["manifest_v4"]["first"]["signed"].clone()).unwrap();
    let next: Signed<RecipientManifest> =
        serde_json::from_value(v["manifest_v4"]["next"]["signed"].clone()).unwrap();
    for m in [&first, &next] {
        m.body.validate().unwrap();
        validate_manifest_keys(&m.body).unwrap();
        verify_signed(&mk, m).unwrap();
    }
    assert_eq!(next.body.prev_hash, Some(first.body.hash()));
    // Each ally's keys are their account keys, and the device shows the
    // code the two people compared.
    for a in &first.body.allies {
        let seed = accounts()
            .into_iter()
            .find(|(id, _)| *id == a.ally_id.as_str())
            .unwrap()
            .1;
        assert!(account(&seed).matches(&a.sign_pubkey, &a.enc_pubkey));
    }
    assert_eq!(
        safety_code(&mk, &first.body.allies[0].sign_pubkey),
        s(v, "/account_safety_code/code")
    );

    // Both endorsements of a comparison verify under their signer's key.
    for (who, signer_seed) in [("by_member", MEMBER_SEED), ("by_ally", ALLY_A_SEED)] {
        let e: Signed<PersonEndorsement> =
            serde_json::from_value(v["person_endorsement"][who]["signed"].clone()).unwrap();
        e.body.validate().unwrap();
        verify_signed(&account(&signer_seed).sign_pubkey(), &e).unwrap();
    }
    for c in v["person_status"].as_array().unwrap() {
        let served: AccountPublicKeys = serde_json::from_value(c["served"].clone()).unwrap();
        let e: Option<Signed<PersonEndorsement>> =
            serde_json::from_value(c["endorsement"].clone()).unwrap();
        let got = person_status(
            &inst,
            &UserId::new(s(c, "/me")),
            &faro_proto::SignPublicKey::from_b64(s(c, "/my_sign_pubkey")).unwrap(),
            &UserId::new(s(c, "/person")),
            &served,
            e.as_ref(),
        );
        let want = match s(c, "/status") {
            "verified" => PersonStatus::Verified,
            "unverified" => PersonStatus::Unverified,
            "keys_replaced" => PersonStatus::KeysReplaced,
            "bad_keys" => PersonStatus::BadKeys,
            other => panic!("unknown status {other}"),
        };
        assert_eq!(got, want, "{}", s(c, "/name"));
    }

    let kr: Signed<KeyRewrap> =
        serde_json::from_value(v["key_rewrap_v2"]["signed"].clone()).unwrap();
    verify_signed(&mk, &kr).unwrap();
    assert_eq!(kr.body.wrapped_keys, REWRAP_WRAPPED_KEYS);

    // The wrapped seed opens with the recovery code (as typed, too) and the
    // passphrase (in either Unicode form), to the member's stored keys.
    let w = &v["wrapped_keys"];
    let stored = public_keys(MEMBER, &MEMBER_SEED);
    let wk = WrappedKeys::parse(&w["wrapped"].to_string()).unwrap();
    let code = s(w, "/recovery_code");
    for typed in [code.to_owned(), code.to_lowercase().replace('-', " ")] {
        let k = wk
            .open_with_recovery_code(&typed, &inst, &member, &stored)
            .unwrap();
        assert_eq!(k.seed().as_bytes().as_slice(), h(w, "/seed_hex").as_slice());
    }
    let passphrase = String::from_utf8(h(w, "/passphrase_hex")).unwrap();
    for typed in [passphrase.clone(), passphrase_bytes_string(&passphrase)] {
        wk.open_with_passphrase(&typed, &inst, &member, &stored)
            .unwrap();
    }

    // The key transfer: its id, its exact payload, and an example box that
    // opens with the one-use key and waits for the digits.
    let t = &v["key_transfer"];
    let t_secret: [u8; 32] = h(t, "/t_secret_hex").try_into().unwrap();
    let tk = EncryptionKeypair::from_secret_bytes(&t_secret);
    assert_eq!(s(t, "/t_pk"), tk.public().to_b64());
    assert_eq!(s(t, "/id"), key_transfer_id(&tk.public()));
    assert_eq!(
        h(t, "/id"),
        blake3::derive_key("faro key transfer id v1", tk.public().as_bytes())[..16]
    );
    let payload = tk.unseal(&b(t, "/sealed")).unwrap();
    assert_eq!(&**payload, h(t, "/payload_hex").as_slice());
    let opened = open_key_transfer(&tk, &b(t, "/sealed"), &inst, &member).unwrap();
    let opened = opened.confirm("000000").unwrap_err();
    let seed = opened.confirm(s(t, "/check")).unwrap();
    assert_eq!(seed.as_bytes().as_slice(), h(t, "/seed_hex").as_slice());
    AccountKeys::open(seed, &inst, &member, &stored).unwrap();

    // The link proofs: each link's key and tag by hand from the bytes the
    // vector gives, and what the member's client makes of each case.
    let l = &v["link_proof"];
    let key = |v: &Value, at: &str| -> [u8; 32] { h(v, at).try_into().unwrap() };
    assert_eq!(
        blake3::derive_key("faro link proof root v1", &h(l, "/seed_hex")),
        key(l, "/root_hex")
    );
    for purpose in ["enroll", "invite"] {
        let p = &l[purpose];
        let k = blake3::keyed_hash(&key(l, "/root_hex"), &h(p, "/key_input_hex"));
        assert_eq!(*k.as_bytes(), key(p, "/key_hex"));
        let tag = blake3::keyed_hash(k.as_bytes(), &h(p, "/statement_hex"));
        assert_eq!(tag.as_bytes().as_slice(), b(p, "/proof/tag").as_slice());
        let secret = LinkSecret::parse(s(p, "/text")).unwrap();
        assert_eq!(&*secret.to_text(), s(p, "/text"));
        assert_eq!(secret.nonce().as_bytes().as_slice(), h(p, "/nonce_hex"));
        assert_eq!(Some(secret.expires_at_ms()), l["expires_at_ms"].as_i64());
    }
    let seed = AccountSeed::from_slice(&h(l, "/seed_hex")).unwrap();
    for c in l["status"].as_array().unwrap() {
        let status = link_proof_status(&seed, &member, c);
        let want = match s(c, "/status") {
            "valid" => LinkProofStatus::Valid,
            "expired" => LinkProofStatus::Expired,
            "invalid" => LinkProofStatus::Invalid,
            other => panic!("{other}"),
        };
        assert_eq!(status, want, "{}", s(c, "/name"));
    }

    // The passkey copy opens with its PRF output, and by hand with the key
    // and associated data the vector gives.
    let p = &v["passkey_copy"];
    let copy: PasskeyCopy = serde_json::from_value(p["copy"].clone()).unwrap();
    let out: [u8; 32] = h(p, "/prf_output_hex").try_into().unwrap();
    copy.open_checked(&out, &inst, &member, &stored).unwrap();
    assert_eq!(
        h(p, "/aad_hex"),
        passkey_copy_aad(&inst, &member, &copy.credential_id)
    );
    let by_hand = xchacha_open(
        &h(p, "/key_hex"),
        copy.nonce.as_bytes(),
        &copy.ciphertext,
        &h(p, "/aad_hex"),
    );
    assert_eq!(by_hand, h(p, "/seed_hex"));
}

/// `s` in NFC, as a `String`.
fn passphrase_bytes_string(s: &str) -> String {
    String::from_utf8(passphrase_bytes(s).to_vec()).unwrap()
}

fn xchacha_open(key: &[u8], nonce: &[u8], ct: &[u8], aad: &[u8]) -> Vec<u8> {
    use chacha20poly1305::aead::{Aead, KeyInit, Payload};
    chacha20poly1305::XChaCha20Poly1305::new_from_slice(key)
        .unwrap()
        .decrypt(nonce.into(), Payload { msg: ct, aad })
        .unwrap()
}

/// What the web app produced opens and verifies here. Each entry is checked
/// only when it is there: one that the web app must make again after a
/// change, or hasn't made yet, is skipped.
fn check_from_web(v: &Value) {
    let Some(web) = v.get("from_web").filter(|w| !w.is_null()) else {
        panic!("from_web is missing: run `npm run vectors` in web/");
    };
    let inst = InstanceId::new(INSTANCE);
    if let Some(wrapped) = web.get("wrapped") {
        for w in wrapped.as_array().unwrap() {
            // The web app may add fields to a WrappedSecret; serde must
            // ignore them.
            let ws: WrappedSecret = serde_json::from_value(w["wrapped"].clone()).unwrap();
            let pt = unwrap_secret(&ws, s(w, "/passphrase").as_bytes()).unwrap();
            assert_eq!(&**pt, h(w, "/plaintext_hex").as_slice());
        }
    }
    // The web app wrapped a decomposed passphrase under its NFC form, not
    // the bytes as typed.
    if let Some(w) = web.get("passphrase_nfc_wrapped") {
        let ws: WrappedSecret = serde_json::from_value(w["wrapped"].clone()).unwrap();
        let typed = String::from_utf8(h(w, "/typed_hex")).unwrap();
        assert_ne!(&*passphrase_bytes(&typed), typed.as_bytes());
        let pt = unwrap_secret(&ws, &passphrase_bytes(&typed)).unwrap();
        assert_eq!(&**pt, h(w, "/plaintext_hex").as_slice());
        assert!(unwrap_secret(&ws, typed.as_bytes()).is_err());
    }
    // Everything the web app signed is under one key.
    let Some(pk) = web
        .get("sign_pubkey")
        .map(|k| faro_proto::SignPublicKey::from_b64(k.as_str().unwrap()).unwrap())
    else {
        return;
    };
    if let (Some(_), Some(_)) = (web.get("msg_hex"), web.get("sig")) {
        let sig = Signature::from_b64(s(web, "/sig")).unwrap();
        verify(&pk, &h(web, "/msg_hex"), &sig).unwrap();
    }
    // A format 4 manifest the web app signed, with names its sanitizer
    // made: Rust verifies it and would show exactly those names.
    if let Some(m) = web.get("manifest_v4") {
        let m: Signed<RecipientManifest> =
            serde_json::from_value(m.clone()).expect("web v4 manifest parses");
        assert_eq!(m.body.format, MANIFEST_FORMAT);
        m.body.validate().unwrap();
        validate_manifest_keys(&m.body).unwrap();
        verify_signed(&pk, &m).unwrap();
        for a in &m.body.allies {
            assert_eq!(sanitize_ally_name(&a.name), a.name, "{:?}", a.name);
        }
        // The display names the web app was given, as UTF-8 hex (they hold
        // bidi controls, which have no place in a file people review).
        if let Some(raw) = web.get("manifest_v4_raw_names_hex") {
            let signed: Vec<String> = raw
                .as_array()
                .unwrap()
                .iter()
                .map(|v| {
                    let raw = String::from_utf8(hex::decode(v.as_str().unwrap()).unwrap());
                    sanitize_ally_name(&raw.unwrap())
                })
                .collect();
            let got: Vec<&str> = m.body.allies.iter().map(|a| a.name.as_str()).collect();
            assert_eq!(
                got, signed,
                "the web app signed what Rust's sanitizer makes"
            );
        }
        // The web app's next version after that one, linked to it.
        if let Some(n) = web.get("manifest_v4_next") {
            let n: Signed<RecipientManifest> = serde_json::from_value(n.clone()).unwrap();
            n.body.validate().unwrap();
            verify_signed(&pk, &n).unwrap();
            assert_eq!(n.body.version, m.body.version + 1);
            assert_eq!(n.body.prev_hash, Some(m.body.hash()));
        }
    }
    if let Some(de) = web.get("device_endorsement") {
        let de: Signed<DeviceEndorsement> = serde_json::from_value(de.clone()).unwrap();
        verify_signed(&pk, &de).unwrap();
    }
    if let Some(mb) = web.get("member_binding") {
        let mb: Signed<MemberEncKeyBinding> = serde_json::from_value(mb.clone()).unwrap();
        verify_signed(&pk, &mb).unwrap();
    }
    if let Some(e) = web.get("person_endorsement") {
        let e: Signed<PersonEndorsement> = serde_json::from_value(e.clone()).unwrap();
        e.body.validate().unwrap();
        verify_signed(&pk, &e).unwrap();
    }
    if let Some(kr) = web.get("key_rewrap_v2") {
        let kr: Signed<KeyRewrap> = serde_json::from_value(kr.clone()).unwrap();
        verify_signed(&pk, &kr).unwrap();
        assert_eq!(kr.body.sign_pubkey, pk);
    }
    // Account keys the web app derived and wrapped from a seed: both copies
    // open here to the keys it served.
    if let Some(w) = web.get("wrapped_keys") {
        let account_id = UserId::new(s(w, "/account_id"));
        let stored: AccountPublicKeys = serde_json::from_value(w["public"].clone()).unwrap();
        let wk = WrappedKeys::parse(&w["wrapped"].to_string()).unwrap();
        let k = wk
            .open_with_recovery_code(s(w, "/recovery_code"), &inst, &account_id, &stored)
            .unwrap();
        assert_eq!(k.seed().as_bytes().as_slice(), h(w, "/seed_hex").as_slice());
        if let Some(p) = w.get("passphrase_hex") {
            let p = String::from_utf8(hex::decode(p.as_str().unwrap()).unwrap()).unwrap();
            wk.open_with_passphrase(&p, &inst, &account_id, &stored)
                .unwrap();
        }
    }
    // A key transfer the web app sealed: it opens with the one-use key
    // and confirms with the digits.
    if let Some(t) = web.get("key_transfer") {
        let account_id = UserId::new(s(t, "/account_id"));
        let t_secret: [u8; 32] = h(t, "/t_secret_hex").try_into().unwrap();
        let tk = EncryptionKeypair::from_secret_bytes(&t_secret);
        let opened = open_key_transfer(&tk, &b(t, "/sealed"), &inst, &account_id).unwrap();
        let seed = opened.confirm(s(t, "/check")).unwrap();
        assert_eq!(seed.as_bytes().as_slice(), h(t, "/seed_hex").as_slice());
    }
    // Links the web app made and proofs it made with them: this crate reads
    // the links, makes the same proofs and accepts them.
    if let Some(l) = web.get("link_proof") {
        let account_id = UserId::new(s(l, "/account_id"));
        let seed = AccountSeed::from_slice(&h(l, "/seed_hex")).unwrap();
        for c in l["cases"].as_array().unwrap() {
            let secret = LinkSecret::parse(s(c, "/text")).unwrap();
            let key = serde_json::from_value(c["sign_pubkey"].clone()).unwrap();
            let proof = match s(c, "/purpose") {
                "enroll" => secret.enroll_proof(&inst, &key),
                _ => secret.invite_proof(&inst, &account_id, &UserId::new(s(c, "/ally_id")), &key),
            };
            assert_eq!(serde_json::to_value(proof).unwrap(), c["proof"]);
            assert_eq!(
                link_proof_status(&seed, &account_id, c),
                LinkProofStatus::Valid
            );
        }
    }
    // A passkey copy the web app made from a PRF output.
    if let Some(p) = web.get("passkey_copy") {
        let account_id = UserId::new(s(p, "/account_id"));
        let copy: PasskeyCopy = serde_json::from_value(p["copy"].clone()).unwrap();
        let out: [u8; 32] = h(p, "/prf_output_hex").try_into().unwrap();
        let seed = copy.open(&out, &inst, &account_id).unwrap();
        assert_eq!(seed.as_bytes().as_slice(), h(p, "/seed_hex").as_slice());
    }

    // A reach out the web app sealed and signed: it verifies with the web
    // key only, and opens for each recipient.
    if let Some(g) = web.get("group_message") {
        let gm: SealedGroupMessage =
            serde_json::from_value(g["sealed"].clone()).expect("web message parses");
        verify_group_message(&pk, &gm).unwrap();
        assert!(verify_group_message(&member_sign().public(), &gm).is_err());
        for (id, k) in [(ALLY_A, ally_a()), (ALLY_B, ally_b())] {
            let pt = open_group_message(&gm, &UserId::new(id), &k)
                .unwrap()
                .unwrap();
            assert_eq!(&**pt, s(g, "/plaintext").as_bytes());
        }
        let mut forged = gm.clone();
        forged.message.body.recipients.pop();
        assert!(verify_group_message(&pk, &forged).is_err());
    }

    // A check-in the web app sealed with an epoch key, and a reply it signed.
    if let Some(g) = web.get("group_message_epoch") {
        let wg: SealedGroupMessage = serde_json::from_value(g["sealed"].clone()).unwrap();
        verify_group_message(&pk, &wg).unwrap();
        let epoch_key_bytes: [u8; 32] = h(g, "/epoch_key_hex").try_into().unwrap();
        let pt = open_group_message_with_epoch(&wg, &epoch_key_bytes)
            .unwrap()
            .unwrap();
        assert_eq!(&**pt, s(g, "/plaintext").as_bytes());
    }
    if let Some(g) = web.get("group_message_reply") {
        let rp: SealedGroupMessage = serde_json::from_value(g["sealed"].clone()).unwrap();
        verify_group_message(&pk, &rp).unwrap();
        let pt = open_group_message(&rp, &UserId::new(ALLY_A), &ally_a())
            .unwrap()
            .unwrap();
        assert_eq!(&**pt, s(g, "/plaintext").as_bytes());
        assert_eq!(rp.message.body.parent_id.as_deref(), Some(PARENT));
    }

    // The web app's roster log: entries it signed, its snapshot, and an
    // epoch key it sealed to ally A.
    if let Some(r) = web.get("roster") {
        let web_group = s(r, "/group_id");
        let mut state = RosterState::new(inst.clone(), web_group.into());
        for e in r["entries"].as_array().unwrap() {
            let signed: SignedRosterEntry = serde_json::from_value(e.clone()).unwrap();
            apply_entry(&mut state, &signed).unwrap();
        }
        let snap: Signed<RosterSnapshot> = serde_json::from_value(r["snapshot"].clone()).unwrap();
        assert_eq!(verify_snapshot(&snap).unwrap(), state);
        let k = open_epoch_key(
            &ally_a(),
            &b(r, "/sealed_epoch_key"),
            &inst,
            web_group,
            state.epoch,
            &state.epoch_key_check,
        )
        .unwrap();
        assert_eq!(hex::encode(*k), s(r, "/epoch_key_hex"));
        assert_eq!(
            group_safety_code(&inst, web_group, &state.checkpoint().unwrap()),
            s(r, "/safety_code")
        );
    }

    // Block lists the web app signed: a first version and the next one,
    // linked to it, then sealed to the device's inbox key and the member.
    if let (Some(b1), Some(b2)) = (web.get("block_list"), web.get("block_list_v2")) {
        let b1: Signed<BlockList> = serde_json::from_value(b1.clone()).unwrap();
        let b2: Signed<BlockList> = serde_json::from_value(b2.clone()).unwrap();
        for b in [&b1, &b2] {
            b.body.validate().unwrap();
            verify_signed(&pk, b).unwrap();
        }
        assert_eq!(b1.body.version, 1);
        assert_eq!(b1.body.prev_hash, Hash32::ZERO);
        assert_eq!(b2.body.version, 2);
        assert_eq!(b2.body.prev_hash, b1.body.hash());
        if let Some(sealed) = web.get("block_list_sealed") {
            let sealed: SealedBlockList = serde_json::from_value(sealed.clone()).unwrap();
            for (me, k) in [
                (device_recipient(&DeviceId::new(DEVICE)), device_inbox()),
                (UserId::new(MEMBER), member_enc()),
            ] {
                let got =
                    open_block_list(&sealed, &inst, &UserId::new(MEMBER), &pk, &me, &k).unwrap();
                assert_eq!(got, b2);
            }
        }
        // The block screen the web app signed for the second list, and
        // that list sealed with it.
        if let (Some(screen), Some(sealed)) = (
            web.get("block_screen"),
            web.get("block_list_sealed_with_screen"),
        ) {
            let screen: Signed<BlockScreen> = serde_json::from_value(screen.clone()).unwrap();
            screen.body.validate().unwrap();
            verify_signed(&pk, &screen).unwrap();
            assert_eq!(screen.body.list(), b2.body.reference());
            let sealed: SealedBlockList = serde_json::from_value(sealed.clone()).unwrap();
            for (me, k) in [
                (device_recipient(&DeviceId::new(DEVICE)), device_inbox()),
                (UserId::new(MEMBER), member_enc()),
            ] {
                let got =
                    open_block_list_with_screen(&sealed, &inst, &UserId::new(MEMBER), &pk, &me, &k)
                        .unwrap();
                assert_eq!(got, (b2.clone(), Some(screen.clone())));
            }
        }
    }
}
