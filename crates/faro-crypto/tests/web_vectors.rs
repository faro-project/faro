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
//! `npm run vectors` in `web/` (re)writes that section.
//!
//! Regenerate the Rust-made part (keeping `from_web`) with
//! `FARO_BLESS=1 cargo test -p faro-crypto --test web_vectors`. Sealed boxes
//! and wrapped secrets are randomized, so blessing changes them; everything
//! else is deterministic.

// `generate`'s one `json!` is large enough to need more than the default 128.
#![recursion_limit = "256"]

use curve25519_dalek::constants::ED25519_BASEPOINT_POINT;
use curve25519_dalek::edwards::{CompressedEdwardsY, EdwardsPoint};
use curve25519_dalek::scalar::Scalar;
use curve25519_dalek::traits::{Identity, IsIdentity};
use faro_crypto::roster::{apply_entry, open_epoch_key, verify_snapshot, SignedRosterEntry};
use faro_crypto::{
    open_block_list, open_group_message, open_group_message_with_epoch, open_item,
    passphrase_bytes, seal_block_list, seal_group_message, seal_group_message_to_epoch, seal_item,
    seal_to, unwrap_secret, unwrap_with_passphrase, verify, verify_group_message, verify_inbox_key,
    verify_signed, wrap_secret, EncryptionKeypair, KdfParams, Recipient, SigningKey, WrappedSecret,
};
use faro_proto::block::{
    block_list_aad, device_recipient, BlockList, DeviceInboxKey, SealedBlockList,
};
use faro_proto::body::{
    BlurredThumbnail, MAX_THUMBNAIL_PNG, MAX_THUMBNAIL_SIDE, MAX_THUMBNAIL_TRANSFORM,
};
use faro_proto::encoding::{b64_decode, b64_encode};
use faro_proto::group::{
    body_aad as message_body_aad, epoch_wrap_aad, GroupMessage, GroupMessageKind, MessageRecipient,
    SealedGroupMessage,
};
use faro_proto::keys::{
    key_id, safety_code, sanitize_ally_name, AllyEndorsement, AllyKeyRewrap, DeviceEndorsement,
    KeyRewrap, ManifestAlly, ManifestRef, MemberEncKeyBinding, ProvenAllyKeyRewrap,
    RecipientManifest, Signed, MANIFEST_FORMAT_V1, MANIFEST_FORMAT_V2, MANIFEST_FORMAT_V3,
};
use faro_proto::report::ReportHeader;
use faro_proto::roster::{
    epoch_key_check, genesis_prev_hash, group_safety_code, EpochRotation, GroupRole, RosterChange,
    RosterEntry, RosterSnapshot, RosterState,
};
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

fn manifest() -> RecipientManifest {
    RecipientManifest {
        format: MANIFEST_FORMAT_V1,
        instance_id: InstanceId::new(INSTANCE),
        member_id: UserId::new(MEMBER),
        version: 3,
        prev_hash: None,
        issued_at_ms: 1_790_000_000_123,
        member_enc_pubkey: member_enc().public(),
        allies: vec![
            ManifestAlly {
                ally_id: UserId::new(ALLY_A),
                enc_pubkey: ally_a().public(),
                name: None,
            },
            ManifestAlly {
                ally_id: UserId::new(ALLY_B),
                enc_pubkey: ally_b().public(),
                name: None,
            },
        ],
    }
}

/// `manifest()` in format 2, with names that need no sanitizing (the
/// sanitizer has its own vectors, `ALLY_NAMES`).
fn manifest_v2() -> RecipientManifest {
    let mut m = manifest();
    m.format = MANIFEST_FORMAT_V2;
    m.version = 4;
    m.allies[0].name = Some("Zoë Ångström 🙏".into());
    m.allies[1].name = Some(String::new());
    m
}

/// `manifest_v2()`'s successor in format 3, linked to it by `prev_hash`.
fn manifest_v3() -> RecipientManifest {
    let prev = manifest_v2();
    let mut m = prev.clone();
    m.format = MANIFEST_FORMAT_V3;
    m.version = prev.version + 1;
    m.prev_hash = Some(prev.hash());
    m.issued_at_ms = prev.issued_at_ms + 1;
    m
}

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
        min_manifest: manifest().reference(),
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

fn ally_endorsement() -> AllyEndorsement {
    AllyEndorsement {
        instance_id: InstanceId::new(INSTANCE),
        member_id: UserId::new(MEMBER),
        ally_id: UserId::new(ALLY_A),
        ally_enc_pubkey: ally_a().public(),
        endorsed_at_ms: 1_790_000_200_000,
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

fn key_rewrap() -> KeyRewrap {
    KeyRewrap {
        instance_id: InstanceId::new(INSTANCE),
        member_id: UserId::new(MEMBER),
        sign_pubkey: member_sign().public(),
        issued_at_ms: 1_790_000_300_000,
        wrapped_sign_key: r#"{"v":1,"note":"pässwörd ✓"}"#.into(),
        wrapped_enc_key: "{}".into(),
        recovery_wrapped: r#"{"sign":{},"enc":{}}"#.into(),
    }
}

fn ally_key_rewrap() -> AllyKeyRewrap {
    AllyKeyRewrap {
        instance_id: InstanceId::new(INSTANCE),
        ally_id: UserId::new(ALLY_A),
        enc_pubkey: ally_a().public(),
        issued_at_ms: 1_790_000_400_000,
        wrapped_privkey: r#"{"v":1,"note":"pässwörd ✓","recovery":{}}"#.into(),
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

/// The challenge the ally key re-wrap vector is proven with.
const REWRAP_CHALLENGE: [u8; 32] = [0x55; 32];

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

/// A three-entry roster log signed by the member (the group's creator):
/// the member and ally A join; ally A becomes a facilitator and ally B
/// joins; ally B is removed. Every entry rotates the epoch.
fn roster_log() -> Vec<SignedRosterEntry> {
    let ms = member_sign();
    let inst = InstanceId::new(INSTANCE);
    let mut state = RosterState::new(inst.clone(), GROUP.into());
    let mut out = Vec::new();
    let steps: Vec<(Vec<RosterChange>, Option<EpochRotation>)> = vec![
        (
            vec![
                RosterChange::Join {
                    user_id: UserId::new(ALLY_A),
                    role: GroupRole::Participant,
                    enc_pubkey: ally_a().public(),
                    sign_pubkey: None,
                },
                RosterChange::Join {
                    user_id: UserId::new(MEMBER),
                    role: GroupRole::Facilitator,
                    enc_pubkey: member_enc().public(),
                    sign_pubkey: Some(ms.public()),
                },
            ],
            rotation(1),
        ),
        (
            vec![
                RosterChange::Role {
                    user_id: UserId::new(ALLY_A),
                    role: GroupRole::Facilitator,
                },
                RosterChange::Join {
                    user_id: UserId::new(ALLY_B),
                    role: GroupRole::Participant,
                    enc_pubkey: ally_b().public(),
                    sign_pubkey: None,
                },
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
        let signed = ms.endorse(e);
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

/// The Rust-made part of the file.
fn generate() -> Value {
    let ms = member_sign();
    let m = manifest();
    let m2 = manifest_v2();
    let m3 = manifest_v3();
    let de = device_endorsement();
    let ae = ally_endorsement();
    let mb = member_binding();
    let kr = key_rewrap();
    let akr = ally_key_rewrap();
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
    json!({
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
        "safety_code": {
            "a": ms.public().to_b64(),
            "b": a.to_b64(),
            "code": safety_code(ms.public().as_bytes(), a.as_bytes()),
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
        "manifest": {
            "signed": signed_json(m.clone(), ms.sign(&m)),
            "signing_bytes_hex": hex::encode(m.signing_bytes()),
            "hash": m.hash(),
        },
        "manifest_v2": {
            "signed": signed_json(m2.clone(), ms.sign(&m2)),
            "signing_bytes_hex": hex::encode(m2.signing_bytes()),
            "hash": m2.hash(),
        },
        "manifest_v3": {
            "signed": signed_json(m3.clone(), ms.sign(&m3)),
            "signing_bytes_hex": hex::encode(m3.signing_bytes()),
            "hash": m3.hash(),
        },
        "ally_names": ALLY_NAMES
            .iter()
            .map(|n| json!({ "input_hex": hex::encode(n), "output": sanitize_ally_name(n) }))
            .collect::<Vec<_>>(),
        "device_endorsement": {
            "signed": signed_json(de.clone(), ms.sign(&de)),
            "signing_bytes_hex": hex::encode(de.signing_bytes()),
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
        "ally_endorsement": {
            "signed": signed_json(ae.clone(), ms.sign(&ae)),
            "signing_bytes_hex": hex::encode(ae.signing_bytes()),
        },
        "member_binding": {
            "signed": signed_json(mb.clone(), ms.sign(&mb)),
            "signing_bytes_hex": hex::encode(mb.signing_bytes()),
        },
        "key_rewrap": {
            "signed": signed_json(kr.clone(), ms.sign(&kr)),
            "signing_bytes_hex": hex::encode(kr.signing_bytes()),
        },
        "ally_key_rewrap": {
            "challenge_hex": hex::encode(REWRAP_CHALLENGE),
            "proven": ProvenAllyKeyRewrap { proof: akr.proof(&REWRAP_CHALLENGE), body: akr.clone() },
            "proof_bytes_hex": hex::encode(akr.proof_bytes()),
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
                "signed": Signed { sig: ms.sign(&snap), body: snap.clone() },
                "signing_bytes_hex": hex::encode(snap.signing_bytes()),
            },
            "safety_code": group_safety_code(&inst, GROUP, &snap.head()),
        },
    })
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

    if std::env::var_os("FARO_BLESS").is_some() {
        let mut v = generate();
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
    let fresh = generate();

    // Deterministic values match exactly.
    for ptr in [
        "/canonical",
        "/passphrase_nfc",
        "/keys",
        "/key_id",
        "/safety_code",
        "/ed25519",
        "/ed25519_strict",
        "/manifest",
        "/manifest_v2",
        "/manifest_v3",
        "/ally_names",
        "/device_endorsement",
        "/event_chain",
        "/report_header",
        "/ally_endorsement",
        "/member_binding",
        "/key_rewrap",
        "/ally_key_rewrap",
        "/group_message",
        "/group_message_epoch/content_free",
        "/group_message_epoch/wrap_aad_hex",
        "/group_message_epoch/epoch_key_hex",
        "/group_message_epoch/plaintext",
        "/group_message_reply",
        "/roster",
        "/device_inbox_key",
        "/block_list",
        "/block_list_v2",
        "/thumbnails",
        "/limits",
        "/block_names",
    ] {
        assert_eq!(v.pointer(ptr), fresh.pointer(ptr), "{ptr} is stale");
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
    }

    // What the web app produced opens and verifies here.
    let Some(web) = v.get("from_web").filter(|w| !w.is_null()) else {
        panic!("from_web is missing: run `npm run vectors` in web/");
    };
    for w in web["wrapped"].as_array().unwrap() {
        // The web app adds fields to a WrappedSecret (an ally key's
        // `recovery` copy); serde must ignore them.
        let ws: WrappedSecret = serde_json::from_value(w["wrapped"].clone()).unwrap();
        let pt = unwrap_secret(&ws, s(w, "/passphrase").as_bytes()).unwrap();
        assert_eq!(&**pt, h(w, "/plaintext_hex").as_slice());
    }
    // The web app wrapped a decomposed passphrase under its NFC form, not
    // the bytes as typed.
    let w = &web["passphrase_nfc_wrapped"];
    let ws: WrappedSecret = serde_json::from_value(w["wrapped"].clone()).unwrap();
    let typed = String::from_utf8(h(w, "/typed_hex")).unwrap();
    assert_ne!(&*passphrase_bytes(&typed), typed.as_bytes());
    let pt = unwrap_secret(&ws, &passphrase_bytes(&typed)).unwrap();
    assert_eq!(&**pt, h(w, "/plaintext_hex").as_slice());
    assert!(unwrap_secret(&ws, typed.as_bytes()).is_err());
    let pk = faro_proto::SignPublicKey::from_b64(s(web, "/sign_pubkey")).unwrap();
    let sig = Signature::from_b64(s(web, "/sig")).unwrap();
    verify(&pk, &h(web, "/msg_hex"), &sig).unwrap();
    let m: Signed<RecipientManifest> =
        serde_json::from_value(web["manifest"].clone()).expect("web manifest parses");
    m.body.validate().unwrap();
    verify_signed(&pk, &m).unwrap();
    // A format 2 manifest the web app signed, with names its sanitizer
    // made: Rust verifies it and would show exactly those names.
    let m2: Signed<RecipientManifest> =
        serde_json::from_value(web["manifest_v2"].clone()).expect("web v2 manifest parses");
    assert_eq!(m2.body.format, MANIFEST_FORMAT_V2);
    m2.body.validate().unwrap();
    verify_signed(&pk, &m2).unwrap();
    for a in &m2.body.allies {
        let name = a.name.as_deref().unwrap();
        assert_eq!(sanitize_ally_name(name), name, "{name:?}");
    }
    // The display names the web app was given, as UTF-8 hex (they hold
    // bidi controls, which have no place in a file people review).
    let signed: Vec<String> = web["manifest_v2_raw_names_hex"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| {
            let raw = String::from_utf8(hex::decode(v.as_str().unwrap()).unwrap()).unwrap();
            sanitize_ally_name(&raw)
        })
        .collect();
    let got: Vec<String> = m2
        .body
        .allies
        .iter()
        .map(|a| a.name.clone().unwrap())
        .collect();
    assert_eq!(
        got, signed,
        "the web app signed what Rust's sanitizer makes"
    );
    // The web app's next version after that one, in format 3: linked to
    // it, and verified here.
    let m3: Signed<RecipientManifest> =
        serde_json::from_value(web["manifest_v3"].clone()).expect("web v3 manifest parses");
    assert_eq!(m3.body.format, MANIFEST_FORMAT_V3);
    m3.body.validate().unwrap();
    verify_signed(&pk, &m3).unwrap();
    assert_eq!(m3.body.version, m2.body.version + 1);
    assert_eq!(m3.body.prev_hash, Some(m2.body.hash()));
    let de: Signed<DeviceEndorsement> =
        serde_json::from_value(web["device_endorsement"].clone()).unwrap();
    verify_signed(&pk, &de).unwrap();
    assert_eq!(
        de.body.min_manifest,
        ManifestRef {
            version: m.body.version,
            hash: m.body.hash()
        }
    );
    let ae: Signed<AllyEndorsement> =
        serde_json::from_value(web["ally_endorsement"].clone()).unwrap();
    verify_signed(&pk, &ae).unwrap();
    let mb: Signed<MemberEncKeyBinding> =
        serde_json::from_value(web["member_binding"].clone()).unwrap();
    verify_signed(&pk, &mb).unwrap();
    let kr: Signed<KeyRewrap> = serde_json::from_value(web["key_rewrap"].clone()).unwrap();
    verify_signed(&pk, &kr).unwrap();
    let akr: ProvenAllyKeyRewrap =
        serde_json::from_value(web["ally_key_rewrap"]["proven"].clone()).unwrap();
    let challenge: [u8; 32] = h(web, "/ally_key_rewrap/challenge_hex").try_into().unwrap();
    assert_eq!(akr.proof, akr.body.proof(&challenge));

    // A reach out the web app sealed and signed: it verifies with the web
    // key only, and opens for each recipient.
    let gm: SealedGroupMessage =
        serde_json::from_value(web["group_message"]["sealed"].clone()).expect("web message parses");
    verify_group_message(&pk, &gm).unwrap();
    assert!(verify_group_message(&member_sign().public(), &gm).is_err());
    for (id, k) in [(ALLY_A, ally_a()), (ALLY_B, ally_b())] {
        let pt = open_group_message(&gm, &UserId::new(id), &k)
            .unwrap()
            .unwrap();
        assert_eq!(&**pt, s(web, "/group_message/plaintext").as_bytes());
    }
    let mut forged = gm.clone();
    forged.message.body.recipients.pop();
    assert!(verify_group_message(&pk, &forged).is_err());

    // A check-in the web app sealed with an epoch key, and a reply it signed.
    let wg: SealedGroupMessage =
        serde_json::from_value(web["group_message_epoch"]["sealed"].clone()).unwrap();
    verify_group_message(&pk, &wg).unwrap();
    let epoch_key_bytes: [u8; 32] = h(web, "/group_message_epoch/epoch_key_hex")
        .try_into()
        .unwrap();
    let pt = open_group_message_with_epoch(&wg, &epoch_key_bytes)
        .unwrap()
        .unwrap();
    assert_eq!(&**pt, s(web, "/group_message_epoch/plaintext").as_bytes());
    let rp: SealedGroupMessage =
        serde_json::from_value(web["group_message_reply"]["sealed"].clone()).unwrap();
    verify_group_message(&pk, &rp).unwrap();
    let pt = open_group_message(&rp, &UserId::new(ALLY_A), &ally_a())
        .unwrap()
        .unwrap();
    assert_eq!(&**pt, s(web, "/group_message_reply/plaintext").as_bytes());
    assert_eq!(rp.message.body.parent_id.as_deref(), Some(PARENT));

    // The web app's roster log: entries it signed, its snapshot, and an
    // epoch key it sealed to ally A.
    let web_group = s(web, "/roster/group_id");
    let mut state = RosterState::new(inst.clone(), web_group.into());
    for e in web["roster"]["entries"].as_array().unwrap() {
        let signed: SignedRosterEntry = serde_json::from_value(e.clone()).unwrap();
        apply_entry(&mut state, &signed).unwrap();
    }
    let snap: Signed<RosterSnapshot> =
        serde_json::from_value(web["roster"]["snapshot"].clone()).unwrap();
    assert_eq!(verify_snapshot(&snap).unwrap(), state);
    let k = open_epoch_key(
        &ally_a(),
        &b(web, "/roster/sealed_epoch_key"),
        &inst,
        web_group,
        state.epoch,
        &state.epoch_key_check,
    )
    .unwrap();
    assert_eq!(hex::encode(*k), s(web, "/roster/epoch_key_hex"));
    assert_eq!(
        group_safety_code(&inst, web_group, &state.checkpoint().unwrap()),
        s(web, "/roster/safety_code")
    );

    // Block lists the web app signed: a first version and the next one,
    // linked to it, then sealed to the device's inbox key and the member.
    let b1: Signed<BlockList> = serde_json::from_value(web["block_list"].clone()).unwrap();
    let b2: Signed<BlockList> = serde_json::from_value(web["block_list_v2"].clone()).unwrap();
    for b in [&b1, &b2] {
        b.body.validate().unwrap();
        verify_signed(&pk, b).unwrap();
    }
    assert_eq!(b1.body.version, 1);
    assert_eq!(b1.body.prev_hash, Hash32::ZERO);
    assert_eq!(b2.body.version, 2);
    assert_eq!(b2.body.prev_hash, b1.body.hash());
    let sealed: SealedBlockList = serde_json::from_value(web["block_list_sealed"].clone()).unwrap();
    for (me, k) in [
        (device_recipient(&DeviceId::new(DEVICE)), device_inbox()),
        (member, member_enc()),
    ] {
        let got = open_block_list(&sealed, &inst, &UserId::new(MEMBER), &pk, &me, &k).unwrap();
        assert_eq!(got, b2);
    }
}
