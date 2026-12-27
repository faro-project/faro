//! The checks behind the faro-proto fuzz targets, and the samples their
//! seed corpus is built from. The targets are one-line wrappers, so the
//! seeds can be tested here on a stable toolchain.
//!
//! Every decoder gets the same round-trip property: whatever decodes must
//! encode, decode back to an equal value, and encode to the same bytes
//! again ([`roundtrip`]). On top of that each target checks what the
//! decoded value promises (shape checks, canonical signing bytes).

use faro_proto::api::{
    is_well_formed_key_transfer_id, request_signing_bytes, ApiError, ApproveAllyRequest,
    DeviceEndorseRequest, DeviceState, EnrollRequest, EnrollResponse, EventResult,
    EventsBatchRequest, EventsBatchResponse, FeedItem, Heartbeat, HeartbeatResponse, KeyTransfer,
    LinkProof, MemberKeysResponse, MyEndorsements, MyKeys, Platform, ReplaceKeysResponse,
    ServerAlertKind, SignedHeartbeat, SignedRecipientManifest, UpdatesInfo, WellKnown,
    KEY_TRANSFER_ID_LEN,
};
use faro_proto::block::{BlockList, DeviceInboxKey, SealedBlockList};
use faro_proto::body::{
    account_label, AppInfo, BlurredThumbnail, BrowserContext, EventBody, FlagBody, GoodbyeReason,
    Rating, Reason, ReasonSource, SettingChange, TamperSignal, MAX_ACCOUNT_LABEL,
    MAX_THUMBNAIL_PNG, MAX_THUMBNAIL_SIDE,
};
use faro_proto::encoding::{b64, b64_decode, b64_encode, b64_opt, Canonical};
use faro_proto::event::{EventHeader, EVENT_HEADER_VERSION};
use faro_proto::group::{
    GroupMessage, GroupMessageKind, MessageRecipient, SealedGroupMessage, MAX_MESSAGE_RECIPIENTS,
};
use faro_proto::keys::{
    key_id, safety_code, DeviceEndorsement, KeyRewrap, ManifestAlly, ManifestRef,
    MemberEncKeyBinding, PersonEndorsement, RecipientManifest, Signed, MANIFEST_FORMAT,
    MAX_ALLY_NAME_BYTES, MAX_MANIFEST_ALLIES,
};
use faro_proto::report::{
    ActivityState, BlockScreenDay, CountedItem, DailyReport, DesktopSession, FlaggedMoment,
    HealthSummary, RatingCounts, ReportHeader, ReportUpload, TamperRecord, TimelineSpan,
};
use faro_proto::roster::{
    genesis_prev_hash, EpochRotation, GroupRole, RosterChange, RosterEntry, RosterSnapshot,
    RosterState,
};
use faro_proto::{
    genesis_hash, DeviceId, EncPublicKey, EncryptedItem, Envelope, EventKind, Hash32, InstanceId,
    LinkNonce, LinkTag, Nonce24, SignPublicKey, Signature, SignedEvent, Urgency, UserId,
};
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use std::fmt::Debug;

/// Decode `json` as `T`; if it decodes, it must encode, decode back to an
/// equal value and encode to the same bytes again.
pub fn roundtrip<T>(json: &[u8]) -> Option<T>
where
    T: Serialize + DeserializeOwned + PartialEq + Debug,
{
    let value: T = serde_json::from_slice(json).ok()?;
    let encoded = serde_json::to_vec(&value).expect("a decoded value encodes");
    let back: T = match serde_json::from_slice(&encoded) {
        Ok(v) => v,
        Err(e) => panic!(
            "re-encoded value does not decode ({e}): {}",
            String::from_utf8_lossy(&encoded)
        ),
    };
    assert_eq!(back, value, "value changed through encode and decode");
    let again = serde_json::to_vec(&back).expect("encodes");
    assert_eq!(again, encoded, "encoding is not stable");
    Some(value)
}

/// The serde adapters for byte strings.
#[derive(Debug, PartialEq, Serialize, Deserialize)]
pub struct Bytes {
    #[serde(with = "b64")]
    pub v: Vec<u8>,
    #[serde(default, with = "b64_opt")]
    pub o: Option<Vec<u8>>,
}

macro_rules! fixed {
    ($t:ty, $data:expr, $s:expr) => {{
        let data: &[u8] = $data;
        let v = <$t>::from_slice(data);
        assert_eq!(v.is_some(), data.len() == <$t>::LEN);
        if let Some(v) = v {
            assert_eq!(v.as_bytes().as_slice(), data);
            assert_eq!(<$t>::from_b64(&v.to_b64()), Some(v));
        }
        if let Some(s) = $s {
            if let Some(v) = <$t>::from_b64(s) {
                assert_eq!(v.to_b64(), s, "base64 decoding is not canonical");
            }
        }
        roundtrip::<$t>(data);
    }};
}

macro_rules! ids {
    ($data:expr, $s:expr, $($t:ty),*) => {$(
        roundtrip::<$t>($data);
        let id = <$t>::new($s);
        if id.is_well_formed() {
            let rest = &$s[<$t>::PREFIX.len()..];
            assert!(!rest.is_empty() && rest.len() <= 64);
            assert!(!$s.contains('/') && !$s.contains(char::is_whitespace));
        }
    )*};
}

/// `encoding`: the byte-level helpers, ids, enum names and key ids.
pub fn encoding(data: &[u8]) {
    let s = std::str::from_utf8(data).ok();

    fixed!(SignPublicKey, data, s);
    fixed!(Signature, data, s);
    fixed!(EncPublicKey, data, s);
    fixed!(Nonce24, data, s);
    roundtrip::<Hash32>(data);
    roundtrip::<Bytes>(data);

    // Two splits of the same bytes into two fields encode the same only if
    // they are the same split: the length prefixes make the encoding
    // injective.
    if let [a, b, rest @ ..] = data {
        let (i, j) = (
            usize::from(*a) % (rest.len() + 1),
            usize::from(*b) % (rest.len() + 1),
        );
        let enc = |k: usize| {
            let (x, y) = rest.split_at(k);
            Canonical::new("faro/fuzz/v1").bytes(x).bytes(y).finish()
        };
        assert_eq!(enc(i) == enc(j), i == j, "canonical encoding is ambiguous");

        // A safety code is over two account signing keys, in either order.
        if let (Some(x), Some(y)) = (
            rest.get(..32).and_then(SignPublicKey::from_slice),
            rest.get(32..64).and_then(SignPublicKey::from_slice),
        ) {
            assert_eq!(safety_code(&x, &y), safety_code(&y, &x));
            let code = safety_code(&x, &y);
            assert_eq!(code.len(), 12 * 5 + 11);
            assert!(code
                .split(' ')
                .all(|g| g.len() == 5 && g.bytes().all(|c| c.is_ascii_digit())));
        }
    }
    let id = key_id(data);
    assert!(id.len() == 16 && id.bytes().all(|c| matches!(c, b'0'..=b'9' | b'a'..=b'f')));

    let Some(s) = s else { return };
    if let Ok(v) = b64_decode(s) {
        assert_eq!(b64_encode(&v), s, "base64 decoding is not canonical");
    }
    if let Some(h) = Hash32::from_prefixed_hex(s) {
        // Only the lowercase encoding parses.
        assert_eq!(h.to_prefixed_hex(), s);
        assert_eq!(Hash32::from_prefixed_hex(&h.to_prefixed_hex()), Some(h));
    }
    ids!(data, s, InstanceId, DeviceId, UserId);
    if is_well_formed_key_transfer_id(s) {
        assert_eq!(s.len(), KEY_TRANSFER_ID_LEN);
        assert!(s.bytes().all(|c| matches!(c, b'0'..=b'9' | b'a'..=b'f')));
    }
    if let Some(k) = EventKind::parse(s) {
        assert_eq!(k.as_str(), s);
    }
    if let Some(u) = Urgency::parse(s) {
        assert_eq!(u.as_str(), s);
    }
    if let Some(k) = ServerAlertKind::parse(s) {
        assert_eq!(k.as_str(), s);
    }
    if let Some(p) = Platform::parse(s) {
        assert_eq!(p.as_str(), s);
    }
    if let Some(d) = roundtrip::<DeviceState>(data) {
        assert_eq!(
            serde_json::to_string(&d).unwrap(),
            format!("\"{}\"", d.as_str())
        );
    }
    let label = account_label(s);
    assert!(label.chars().count() <= MAX_ACCOUNT_LABEL);
    assert!(!label.chars().any(char::is_control));
    assert_eq!(label.trim(), label.as_str());
    let _ = request_signing_bytes(s, s, &DeviceId::new(s), 0, data);
}

fn check_event(e: &SignedEvent) {
    let h = &e.header;
    let sb = h.signing_bytes();
    assert!(sb.starts_with(b"faro/event-header/v1\0"));
    assert_eq!(h.chain_hash(), Hash32::of(&sb));
    let _ = h.body_aad();
    assert_eq!(EventKind::parse(h.kind.as_str()), Some(h.kind));
    assert_eq!(Urgency::parse(h.urgency.as_str()), Some(h.urgency));
    if h.seq == 0 {
        let _ = genesis_hash(&h.instance_id, &h.device_id);
    }
    for body_expected in [true, false] {
        if e.check_shape(body_expected).is_err() {
            continue;
        }
        assert_eq!(h.v, EVENT_HEADER_VERSION);
        match &e.body {
            Some(b) => {
                assert_eq!(b.alg, EncryptedItem::ALG);
                assert_eq!(b.body_hash(), h.body_hash);
                assert_eq!(b.ciphertext.len() as u64, h.body_len);
            }
            None if body_expected => {
                assert_eq!((h.body_len, h.body_hash), (0, Hash32::ZERO));
            }
            None => {}
        }
    }
}

fn check_body(b: &EventBody) {
    let _ = b.kind().min_urgency();
    match b {
        EventBody::Flag(f) => {
            for r in &f.reasons {
                let _ = r.to_string();
            }
            if let Some(t) = &f.thumbnail {
                // Only a thumbnail-sized PNG decodes.
                assert!(t.width <= MAX_THUMBNAIL_SIDE && t.height <= MAX_THUMBNAIL_SIDE);
                assert!(t.png.starts_with(b"\x89PNG") && t.png.len() <= MAX_THUMBNAIL_PNG);
            }
        }
        EventBody::Tamper { signal, .. } => {
            let _ = signal.is_context_only();
        }
        _ => {}
    }
}

/// `event`: event uploads (`POST /v1/events:batch`, one signed event) and
/// decrypted event bodies.
pub fn event(data: &[u8]) -> usize {
    let mut decoded = 0;
    if let Some(batch) = roundtrip::<EventsBatchRequest>(data) {
        decoded += 1;
        let events = &batch.events[..batch.events.len().min(32)];
        for (i, e) in events.iter().enumerate() {
            check_event(e);
            // Distinct headers never share signing bytes.
            for other in &events[..i] {
                if other.header != e.header {
                    assert_ne!(other.header.signing_bytes(), e.header.signing_bytes());
                }
            }
        }
    }
    if let Some(e) = roundtrip::<SignedEvent>(data) {
        decoded += 1;
        check_event(&e);
    }
    if let Some(b) = roundtrip::<EventBody>(data) {
        decoded += 1;
        check_body(&b);
    }
    decoded
}

fn check_report_header(h: &ReportHeader) {
    assert!(h.signing_bytes().starts_with(b"faro/report-header/v1\0"));
    let _ = h.body_aad();
}

/// `report`: report uploads (`POST /v1/reports`) and decrypted reports.
pub fn report(data: &[u8]) -> usize {
    let mut decoded = 0;
    if let Some(r) = roundtrip::<ReportUpload>(data) {
        decoded += 1;
        check_report_header(&r.header);
        let _ = r.body.body_hash();
    }
    if let Some(r) = roundtrip::<DailyReport>(data) {
        decoded += 1;
        let c = &r.counts;
        let sum = u64::from(c.clean) + u64::from(c.low) + u64::from(c.medium) + u64::from(c.high);
        assert_eq!(u64::from(c.total()), sum.min(u64::from(u32::MAX)));
        for f in &r.flagged {
            for reason in &f.reasons {
                let _ = reason.to_string();
            }
        }
        for t in r.health.tamper.iter().chain(&r.health.context) {
            let _ = t.signal.is_context_only();
        }
    }
    decoded
}

fn check_manifest(m: &RecipientManifest) {
    let sb = m.signing_bytes();
    let tag = format!("faro/recipient-manifest/v{}\0", m.format);
    assert!(sb.starts_with(tag.as_bytes()));
    assert_eq!(m.hash(), Hash32::of(&sb));
    assert_eq!(m.reference().version, m.version);
    if m.validate().is_ok() {
        assert!(m.version >= 1 && m.allies.len() <= MAX_MANIFEST_ALLIES);
        assert!(m.allies.windows(2).all(|w| w[0].ally_id < w[1].ally_id));
        assert!(m.allies.iter().all(|a| a.ally_id != m.member_id));
        // Only format 4; a link to the previous version exactly above
        // version 1; names bounded.
        assert_eq!(m.format, MANIFEST_FORMAT);
        assert!(sb.starts_with(b"faro/recipient-manifest/v4\0"));
        assert_eq!(m.prev_hash.is_some(), m.version > 1);
        for a in &m.allies {
            assert!(a.name.len() <= MAX_ALLY_NAME_BYTES);
            if let Some(shown) = a.display_name() {
                assert!(shown.len() <= MAX_ALLY_NAME_BYTES);
                assert_eq!(faro_proto::keys::sanitize_ally_name(&shown), shown);
            }
        }
    }
}

/// The API types `api` decodes, by selector byte.
pub const API_TYPES: &[&str] = &[
    "WellKnown",
    "UpdatesInfo",
    "EnrollRequest",
    "EnrollResponse",
    "MemberKeysResponse",
    "SignedRecipientManifest",
    "DeviceEndorseRequest",
    "Signed<PersonEndorsement>",
    "Signed<KeyRewrap>",
    "EventsBatchResponse",
    "SignedHeartbeat",
    "HeartbeatResponse",
    "FeedItem",
    "ApiError",
    "MyKeys",
    "ReplaceKeysResponse",
    "Signed<DeviceInboxKey>",
    "SealedBlockList",
    "Signed<BlockList>",
    "MyEndorsements",
    "ApproveAllyRequest",
    "KeyTransfer",
];

fn check_person_endorsement(e: &PersonEndorsement) {
    let sb = e.signing_bytes();
    assert!(sb.starts_with(b"faro/person-endorsement/v1\0"));
    if e.validate().is_ok() {
        assert_ne!(e.signer_id, e.subject_id);
        assert!(e.signer_id.is_well_formed() && e.subject_id.is_well_formed());
    }
}

/// `api`: the first byte picks one of [`API_TYPES`], the rest is its JSON.
/// Returns whether it decoded.
pub fn api(data: &[u8]) -> bool {
    let Some((&sel, json)) = data.split_first() else {
        return false;
    };
    match usize::from(sel) % API_TYPES.len() {
        0 => roundtrip::<WellKnown>(json).is_some(),
        1 => roundtrip::<UpdatesInfo>(json).is_some(),
        2 => roundtrip::<EnrollRequest>(json).is_some(),
        3 => roundtrip::<EnrollResponse>(json).is_some(),
        4 => roundtrip::<MemberKeysResponse>(json)
            .inspect(|r| {
                let _ = r.member_enc_key.body.signing_bytes();
            })
            .is_some(),
        5 => roundtrip::<SignedRecipientManifest>(json)
            .inspect(|m| check_manifest(&m.body))
            .is_some(),
        6 => roundtrip::<DeviceEndorseRequest>(json)
            .inspect(|d| {
                let _ = d.body.signing_bytes();
            })
            .is_some(),
        7 => roundtrip::<Signed<PersonEndorsement>>(json)
            .inspect(|e| check_person_endorsement(&e.body))
            .is_some(),
        8 => roundtrip::<Signed<KeyRewrap>>(json)
            .inspect(|k| {
                assert!(k.body.signing_bytes().starts_with(b"faro/key-rewrap/v2\0"));
            })
            .is_some(),
        9 => roundtrip::<EventsBatchResponse>(json).is_some(),
        10 => roundtrip::<SignedHeartbeat>(json)
            .inspect(|h| {
                let sb = h.heartbeat.signing_bytes();
                assert!(sb.starts_with(b"faro/heartbeat/v1\0"));
            })
            .is_some(),
        11 => roundtrip::<HeartbeatResponse>(json).is_some(),
        12 => roundtrip::<FeedItem>(json).is_some(),
        13 => roundtrip::<ApiError>(json).is_some(),
        14 => roundtrip::<MyKeys>(json)
            .inspect(|k| {
                let p = k.public();
                assert_eq!((p.sign_pubkey, p.enc_pubkey), (k.sign_pubkey, k.enc_pubkey));
                assert!(p
                    .enc_binding
                    .body
                    .signing_bytes()
                    .starts_with(b"faro/member-enc-key/v1\0"));
            })
            .is_some(),
        15 => roundtrip::<ReplaceKeysResponse>(json).is_some(),
        16 => roundtrip::<Signed<DeviceInboxKey>>(json)
            .inspect(|k| {
                let _ = k.body.validate();
                assert!(k
                    .body
                    .signing_bytes()
                    .starts_with(b"faro/device-inbox-key/v1\0"));
            })
            .is_some(),
        17 => roundtrip::<SealedBlockList>(json)
            .inspect(|s| {
                let _ = s.validate();
            })
            .is_some(),
        18 => roundtrip::<Signed<BlockList>>(json)
            .inspect(|l| {
                // Only a list that validates is hashed, as readers do.
                if l.body.validate().is_ok() {
                    let r = l.body.reference();
                    assert_eq!(r.version, l.body.version);
                    assert!(l.body.signing_bytes().starts_with(b"faro/block-list/v1\0"));
                }
            })
            .is_some(),
        19 => roundtrip::<MyEndorsements>(json)
            .inspect(|m| {
                for e in &m.endorsements {
                    check_person_endorsement(&e.body);
                }
            })
            .is_some(),
        20 => roundtrip::<ApproveAllyRequest>(json)
            .inspect(|r| {
                check_person_endorsement(&r.endorsement.body);
                check_manifest(&r.manifest.body);
            })
            .is_some(),
        _ => roundtrip::<KeyTransfer>(json).is_some(),
    }
}

/// The group types `group` decodes, by selector byte.
pub const GROUP_TYPES: &[&str] = &[
    "SealedGroupMessage",
    "Signed<RosterEntry>",
    "Signed<RosterSnapshot>",
];

/// `group`: group messages and the roster log, as the server reads them
/// from browsers and browsers read them back. The first byte picks one of
/// [`GROUP_TYPES`], the rest is its JSON. Returns whether it decoded.
pub fn group(data: &[u8]) -> bool {
    let Some((&sel, json)) = data.split_first() else {
        return false;
    };
    match usize::from(sel) % GROUP_TYPES.len() {
        0 => roundtrip::<SealedGroupMessage>(json)
            .inspect(|s| {
                let m = &s.message.body;
                if s.validate().is_ok() {
                    assert!(m.validate().is_ok());
                }
                if m.validate().is_err() {
                    return;
                }
                assert!(m.signing_bytes().starts_with(b"faro/group-message/v1\0"));
                assert!(m.is_for(&m.author_id));
                if m.epoch.is_some() {
                    assert!(m.recipients.is_empty() && m.group_id.is_some());
                    assert!(m.kind.may_go_to_group());
                } else {
                    assert!((1..=MAX_MESSAGE_RECIPIENTS).contains(&m.recipients.len()));
                    assert!(m.recipients.windows(2).all(|w| w[0].user_id < w[1].user_id));
                    assert!(m.recipients.iter().all(|r| r.user_id != m.author_id));
                }
                assert_eq!(
                    m.parent_id.is_some(),
                    m.kind == GroupMessageKind::CheckInReply
                );
            })
            .is_some(),
        1 => roundtrip::<Signed<RosterEntry>>(json)
            .inspect(|e| {
                let e = &e.body;
                if e.validate().is_err() {
                    return;
                }
                let sb = e.signing_bytes();
                assert!(sb.starts_with(b"faro/group-roster/v1\0"));
                assert_eq!(e.hash(), Hash32::of(&sb));
                assert_eq!((e.head().seq, e.head().hash), (e.seq, e.hash()));
                assert!(e
                    .changes
                    .windows(2)
                    .all(|w| w[0].user_id() < w[1].user_id()));
                // As the first entry of a new roster: if it passes the
                // checks, applying it makes it the checkpoint.
                let mut state = RosterState::new(e.instance_id.clone(), e.group_id.clone());
                if state.check(e).is_ok() {
                    state.apply_checked(e);
                    assert_eq!(state.checkpoint(), Some(e.head()));
                    assert_eq!(state.epoch, 1);
                    assert!(state.is_facilitator(&e.signer));
                }
            })
            .is_some(),
        _ => roundtrip::<Signed<RosterSnapshot>>(json)
            .inspect(|s| {
                let s = &s.body;
                if s.validate().is_err() {
                    return;
                }
                assert!(s
                    .signing_bytes()
                    .starts_with(b"faro/group-roster-snapshot/v1\0"));
                let _ = s.signer_key();
                // A client restored from it holds exactly what it says.
                let state = RosterState::from_snapshot(s);
                assert!(state.matches_snapshot(s));
                assert_eq!(state.snapshot(s.at_ms, s.signer.clone()).as_ref(), Some(s));
            })
            .is_some(),
    }
}

// ---------------------------------------------------------------------------
// Samples for the seed corpus.

const T0: i64 = 1_800_000_000_000;

fn inst() -> InstanceId {
    InstanceId::new("inst_0123456789abcdef")
}
fn dev() -> DeviceId {
    DeviceId::new("dev_0123456789abcdef")
}
fn member() -> UserId {
    UserId::new("usr_member")
}
fn ally() -> UserId {
    UserId::new("usr_ally")
}

fn item(plaintext_len: usize) -> EncryptedItem {
    EncryptedItem {
        alg: EncryptedItem::ALG.into(),
        nonce: Nonce24([3; 24]),
        ciphertext: vec![0xab; plaintext_len + 16],
        envelopes: vec![
            Envelope {
                recipient: member(),
                key_id: key_id(&[1; 32]),
                wrapped_key: vec![4; 80],
            },
            Envelope {
                recipient: ally(),
                key_id: key_id(&[2; 32]),
                wrapped_key: vec![5; 80],
            },
        ],
    }
}

fn header(seq: u64, kind: EventKind, body: Option<&EncryptedItem>) -> EventHeader {
    EventHeader {
        v: EVENT_HEADER_VERSION,
        instance_id: inst(),
        device_id: dev(),
        seq,
        prev_hash: if seq == 0 {
            genesis_hash(&inst(), &dev())
        } else {
            Hash32::of(b"previous")
        },
        ts_ms: T0 + seq as i64 * 1000,
        mono_ms: 5000 + seq * 1000,
        boot_id: "boot-1".into(),
        kind,
        urgency: kind.min_urgency(),
        body_hash: body.map_or(Hash32::ZERO, EncryptedItem::body_hash),
        body_len: body.map_or(0, |b| b.ciphertext.len() as u64),
    }
}

fn event_sample(seq: u64, kind: EventKind, with_body: bool) -> SignedEvent {
    let body = with_body.then(|| item(40));
    SignedEvent {
        header: header(seq, kind, body.as_ref()),
        sig: Signature([7; 64]),
        body,
    }
}

fn reasons() -> Vec<Reason> {
    vec![
        Reason {
            source: ReasonSource::Image,
            label: "explicit".into(),
            score: Some(0.93),
        },
        Reason {
            source: ReasonSource::Domain,
            label: "adult".into(),
            score: None,
        },
    ]
}

fn thumbnail() -> BlurredThumbnail {
    // A PNG's signature and header: all the checks read.
    let mut png = b"\x89PNG\r\n\x1a\n\0\0\0\x0dIHDR".to_vec();
    png.extend(320u32.to_be_bytes());
    png.extend(200u32.to_be_bytes());
    png.extend([8, 2, 0, 0, 0, 0, 0, 0, 0]);
    BlurredThumbnail::new(320, 200, "gauss12+pix8", png).expect("a well-formed sample")
}

fn bodies() -> Vec<EventBody> {
    vec![
        EventBody::Capture {
            rating: Rating::Clean,
            count: 12,
        },
        EventBody::Flag(FlagBody {
            rating: Rating::High,
            reasons: reasons(),
            app: Some(AppInfo {
                id: "com.google.Chrome".into(),
                name: Some("Chrome".into()),
            }),
            window_title: Some("title".into()),
            browser: Some(BrowserContext {
                url: Some("https://example.com/".into()),
                title: Some("Example".into()),
                incognito: true,
            }),
            thumbnail: Some(thumbnail()),
            burst: true,
            account: Some("alex".into()),
        }),
        EventBody::Tamper {
            signal: TamperSignal::ClockManipulation {
                wall_delta_ms: -60_000,
                mono_delta_ms: 5,
            },
            account: Some("alex".into()),
        },
        EventBody::tamper(TamperSignal::UnmonitoredUserSession {
            user: "guest".into(),
        }),
        EventBody::tamper(TamperSignal::WindowHiddenFromCapture {
            app: "Viewer".into(),
        }),
        EventBody::tamper(TamperSignal::CaptureFailing {
            consecutive_failures: 3,
            one_display: true,
        }),
        EventBody::restored(
            &TamperSignal::CaptureFailing {
                consecutive_failures: 0,
                one_display: true,
            },
            Some("alex".into()),
        ),
        EventBody::tamper(TamperSignal::VpnActive),
        EventBody::SettingsChange {
            changes: vec![SettingChange {
                key: "capture.interval".into(),
                old: Some("60".into()),
                new: None,
            }],
            requested_at: Some(1),
            takes_effect_at: Some(2),
            cancelled_at: None,
            delay_secs: Some(86_400),
        },
        EventBody::tamper(TamperSignal::FilterOff {
            cause: faro_proto::body::FilterOffCause::OnDemandOff,
        }),
        EventBody::BlockedSummary {
            bucket_start: 0,
            bucket_secs: 300,
            by_category: [("adult".to_owned(), 2)].into(),
            hosts: vec![faro_proto::body::BlockedHost {
                host: "example.test".into(),
                category: "adult".into(),
                count: 2,
            }],
            other_hosts: 0,
        },
        EventBody::ShieldSummary {
            bucket_start: 0,
            bucket_secs: 300,
            shown: 1,
            closed: 1,
        },
        EventBody::BlockScreenSummary {
            bucket_start: 0,
            bucket_secs: 600,
            shown: 2,
            went_back: 1,
        },
        EventBody::tamper(TamperSignal::FilterOff {
            cause: faro_proto::body::FilterOffCause::DnsChanged,
        }),
        EventBody::tamper(TamperSignal::FilterBypassed),
        EventBody::restored(
            &TamperSignal::FilterOff {
                cause: faro_proto::body::FilterOffCause::Unknown,
            },
            None,
        ),
        EventBody::tamper(TamperSignal::HostsOverride),
        EventBody::tamper(TamperSignal::UnsupportedDesktop {
            desktop: "Hyprland".into(),
        }),
        EventBody::AgentRestarted { count_last_hour: 3 },
        EventBody::Paused {
            reason: Some("meeting".into()),
            until_ms: Some(T0),
        },
        EventBody::Resumed,
        EventBody::Goodbye {
            reason: GoodbyeReason::MovedInstance {
                new_instance_host: "faro.example".into(),
            },
        },
        EventBody::Boot {
            os: "macOS 15.1".into(),
            client_version: "1.0.0".into(),
        },
        EventBody::Shutdown,
    ]
}

fn daily_report() -> DailyReport {
    let tamper = TamperRecord {
        seq: Some(4),
        ts_ms: T0 + 10,
        signal: TamperSignal::PermissionRevoked {
            permission: "screen_recording".into(),
            never_granted: true,
        },
        account: Some("alex".into()),
    };
    DailyReport {
        v: 1,
        device_id: dev(),
        device_name: "Laptop".into(),
        period_start_ms: T0,
        period_end_ms: T0 + 86_400_000,
        first_seq: Some(0),
        last_seq: Some(9),
        timeline: vec![
            TimelineSpan {
                start_ms: T0,
                end_ms: T0 + 1000,
                state: ActivityState::Active,
                account: Some("alex".into()),
                session: Some(DesktopSession::new("wayland", "gnome")),
            },
            TimelineSpan {
                start_ms: T0 + 1000,
                end_ms: T0 + 2000,
                state: ActivityState::Unmonitored,
                account: None,
                session: None,
            },
        ],
        counts: RatingCounts {
            clean: 10,
            low: 2,
            medium: 1,
            high: 1,
        },
        flagged: vec![FlaggedMoment {
            seq: 3,
            ts_ms: T0 + 500,
            rating: Rating::Medium,
            reasons: reasons(),
            app: Some(AppInfo::default()),
            thumbnail: Some(thumbnail()),
            member_note: Some("false positive".into()),
            account: Some("alex".into()),
        }],
        top_domains: Some(vec![CountedItem {
            name: "example.com".into(),
            count: 4,
        }]),
        top_apps: None,
        ios: None,
        block_screens: vec![BlockScreenDay {
            day_start_ms: T0,
            shown: 3,
            went_back: 1,
        }],
        health: HealthSummary {
            tamper: vec![tamper],
            context: vec![TamperRecord {
                seq: None,
                ts_ms: T0,
                signal: TamperSignal::BrowserWithoutExtension {
                    browser: "firefox".into(),
                },
                account: None,
            }],
            agent_restarts: 1,
            capture_failures: 0,
            unmonitored_secs: 1,
        },
    }
}

fn report_upload() -> ReportUpload {
    let body = item(200);
    ReportUpload {
        header: ReportHeader {
            v: 1,
            instance_id: inst(),
            member_id: member(),
            device_id: dev(),
            period_start_ms: T0,
            period_end_ms: T0 + 86_400_000,
            first_seq: Some(0),
            last_seq: None,
            body_hash: body.body_hash(),
            body_len: body.ciphertext.len() as u64,
        },
        sig: Signature([8; 64]),
        body,
    }
}

fn manifest() -> RecipientManifest {
    RecipientManifest {
        format: MANIFEST_FORMAT,
        instance_id: inst(),
        member_id: member(),
        version: 3,
        prev_hash: Some(Hash32([4; 32])),
        issued_at_ms: T0,
        member_enc_pubkey: EncPublicKey([1; 32]),
        allies: vec![
            ManifestAlly {
                ally_id: UserId::new("usr_a"),
                sign_pubkey: SignPublicKey([5; 32]),
                enc_pubkey: EncPublicKey([2; 32]),
                name: "Zoë 🙏".into(),
            },
            ManifestAlly {
                ally_id: UserId::new("usr_b"),
                sign_pubkey: SignPublicKey([6; 32]),
                enc_pubkey: EncPublicKey([3; 32]),
                name: String::new(),
            },
        ],
    }
}

/// A first manifest: version 1, no link back, no allies.
fn manifest_first() -> RecipientManifest {
    RecipientManifest {
        version: 1,
        prev_hash: None,
        allies: vec![],
        ..manifest()
    }
}

fn person_endorsement() -> PersonEndorsement {
    PersonEndorsement {
        instance_id: inst(),
        signer_id: member(),
        subject_id: UserId::new("usr_a"),
        subject_sign_pubkey: SignPublicKey([5; 32]),
        endorsed_at_ms: T0,
    }
}

fn enc_binding() -> Signed<MemberEncKeyBinding> {
    signed(MemberEncKeyBinding {
        instance_id: inst(),
        member_id: member(),
        member_enc_pubkey: EncPublicKey([1; 32]),
        endorsed_at_ms: T0,
    })
}

fn signed<T>(body: T) -> Signed<T> {
    Signed {
        body,
        sig: Signature([9; 64]),
    }
}

fn json(v: &impl Serialize) -> Vec<u8> {
    serde_json::to_vec(v).expect("sample encodes")
}

const GROUP: &str = "0123456789abcdef0123456789abcdef";

fn group_message(kind: GroupMessageKind, epoch: Option<u64>) -> GroupMessage {
    GroupMessage {
        instance_id: inst(),
        group_id: Some(GROUP.into()),
        item_id: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".into(),
        kind,
        author_id: member(),
        issued_at_ms: T0,
        recipients: if epoch.is_some() {
            vec![]
        } else {
            vec![MessageRecipient {
                user_id: ally(),
                enc_pubkey: EncPublicKey([2; 32]),
            }]
        },
        body_hash: Hash32::ZERO,
        epoch,
        parent_id: (kind == GroupMessageKind::CheckInReply)
            .then(|| "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb".into()),
    }
}

/// A sealed message whose body matches its header.
fn sealed_group_message() -> SealedGroupMessage {
    // The author's copy and the ally's, under the ally's key id.
    let body = item(40);
    let mut m = group_message(GroupMessageKind::ReachOut, None);
    m.body_hash = body.body_hash();
    SealedGroupMessage {
        message: signed(m),
        body: Some(body),
    }
}

/// A roster's first entry: the facilitator and an ally join, epoch 1.
fn genesis_entry() -> RosterEntry {
    RosterEntry {
        instance_id: inst(),
        group_id: GROUP.into(),
        seq: 0,
        prev_hash: genesis_prev_hash(&inst(), GROUP),
        at_ms: T0,
        signer: member(),
        changes: vec![
            RosterChange::Join {
                user_id: ally(),
                role: GroupRole::Participant,
                enc_pubkey: EncPublicKey([2; 32]),
                sign_pubkey: Some(SignPublicKey([2; 32])),
            },
            RosterChange::Join {
                user_id: member(),
                role: GroupRole::Facilitator,
                enc_pubkey: EncPublicKey([1; 32]),
                sign_pubkey: Some(SignPublicKey([3; 32])),
            },
        ],
        epoch: Some(EpochRotation {
            epoch: 1,
            key_check: Hash32([6; 32]),
        }),
    }
}

fn roster_snapshot() -> RosterSnapshot {
    let e = genesis_entry();
    let mut state = RosterState::new(inst(), GROUP.into());
    state.check(&e).expect("the sample entry checks");
    state.apply_checked(&e);
    state.snapshot(T0 + 1, member()).expect("a checkpoint")
}

fn with_group_selector(name: &str, v: &impl Serialize) -> Vec<u8> {
    let sel = GROUP_TYPES
        .iter()
        .position(|t| *t == name)
        .expect("a listed group type") as u8;
    let mut out = vec![sel];
    out.extend(json(v));
    out
}

fn with_selector(name: &str, v: &impl Serialize) -> Vec<u8> {
    let sel = API_TYPES
        .iter()
        .position(|t| *t == name)
        .expect("a listed API type") as u8;
    let mut out = vec![sel];
    out.extend(json(v));
    out
}

/// `(target, name, bytes)` for every seed.
pub fn seeds() -> Vec<(&'static str, String, Vec<u8>)> {
    let mut out = Vec::new();
    let mut add = |target: &'static str, name: &str, bytes: Vec<u8>| {
        out.push((target, name.to_owned(), bytes));
    };

    // encoding
    let key = SignPublicKey([0x5a; 32]);
    add("encoding", "key-b64", key.to_b64().into_bytes());
    add("encoding", "key-json", json(&key));
    add("encoding", "key-raw", key.0.to_vec());
    add("encoding", "nonce-raw", vec![3; 24]);
    // Two length bytes, then two signing keys for the safety code.
    add(
        "encoding",
        "two-keys-raw",
        [&[7, 9][..], &[0x5a; 32], &[0xa5; 32]].concat(),
    );
    add(
        "encoding",
        "key-transfer-id",
        b"0123456789abcdef0123456789abcdef".to_vec(),
    );
    add("encoding", "sig-json", json(&Signature([1; 64])));
    add(
        "encoding",
        "hash-hex",
        Hash32::of(b"faro").to_prefixed_hex().into_bytes(),
    );
    add("encoding", "hash-json", json(&Hash32::of(b"faro")));
    add(
        "encoding",
        "bytes-json",
        json(&Bytes {
            v: b"hello".to_vec(),
            o: Some(vec![0, 255]),
        }),
    );
    for s in [
        "dev_abc-1_2",
        "usr_x",
        "tamper",
        "urgent",
        "macos",
        "  alex\n",
    ] {
        add("encoding", s.trim(), s.as_bytes().to_vec());
    }
    add("encoding", "state-json", json(&DeviceState::ShuttingDown));

    // event
    let events = vec![
        event_sample(0, EventKind::Boot, false),
        event_sample(1, EventKind::Flag, true),
        event_sample(2, EventKind::Tamper, true),
    ];
    for (i, e) in events.iter().enumerate() {
        add("event", &format!("event-{i}"), json(e));
    }
    add(
        "event",
        "batch",
        json(&EventsBatchRequest {
            events: events.clone(),
        }),
    );
    for (i, b) in bodies().iter().enumerate() {
        add("event", &format!("body-{i:02}-{}", b.kind()), json(b));
    }

    // report
    add("report", "upload", json(&report_upload()));
    add("report", "daily", json(&daily_report()));
    let mut huge = daily_report();
    huge.counts = RatingCounts {
        clean: u32::MAX,
        low: u32::MAX - 1,
        medium: 1,
        high: 0,
    };
    add("report", "daily-huge-counts", json(&huge));

    // api
    let api = |name: &str, v: &dyn erased::Json| (name.to_owned(), v.bytes(name));
    let samples = [
        api(
            "WellKnown",
            &WellKnown {
                instance_id: inst(),
                name: "Faro".into(),
                identity_pubkey: key,
                server_version: "1.0.0".into(),
                min_client_version: "1.0.0".into(),
                protocol: 1,
                ally_app: None,
            },
        ),
        api(
            "UpdatesInfo",
            &UpdatesInfo {
                available: true,
                channel: "stable-1".into(),
            },
        ),
        api(
            "EnrollRequest",
            &EnrollRequest {
                enroll_code: "ABCD-EFGH".into(),
                sign_pubkey: key,
                platform: Platform::Macos,
                device_name: "Laptop".into(),
                client_version: "1.0.0".into(),
                link_proof: Some(LinkProof {
                    nonce: LinkNonce([1; 16]),
                    expires_at_ms: 1_790_000_000_000,
                    tag: LinkTag([2; 32]),
                }),
            },
        ),
        api(
            "EnrollResponse",
            &EnrollResponse {
                instance_id: inst(),
                device_id: dev(),
                device_token: "token".into(),
                member_id: member(),
                member_sign_pubkey: key,
            },
        ),
        api(
            "MemberKeysResponse",
            &MemberKeysResponse {
                member_id: member(),
                member_sign_pubkey: key,
                member_enc_key: enc_binding(),
            },
        ),
        api("SignedRecipientManifest", &signed(manifest())),
        api(
            "DeviceEndorseRequest",
            &signed(DeviceEndorsement {
                instance_id: inst(),
                member_id: member(),
                device_id: dev(),
                device_sign_pubkey: key,
                endorsed_at_ms: T0,
                min_manifest: ManifestRef {
                    version: 3,
                    hash: manifest().hash(),
                },
            }),
        ),
        api("Signed<PersonEndorsement>", &signed(person_endorsement())),
        api(
            "Signed<KeyRewrap>",
            &signed(KeyRewrap {
                instance_id: inst(),
                account_id: member(),
                sign_pubkey: key,
                issued_at_ms: T0,
                wrapped_keys: r#"{"v":2}"#.into(),
            }),
        ),
        api(
            "EventsBatchResponse",
            &EventsBatchResponse {
                results: vec![
                    EventResult::Accepted { seq: 0 },
                    EventResult::Duplicate { seq: 1 },
                    EventResult::Rejected {
                        seq: 2,
                        reason: "chain".into(),
                    },
                ],
                acked_through: Some(1),
            },
        ),
        api(
            "SignedHeartbeat",
            &SignedHeartbeat {
                heartbeat: Heartbeat {
                    instance_id: inst(),
                    device_id: dev(),
                    ts_ms: T0,
                    mono_ms: 1,
                    boot_id: "boot-1".into(),
                    state: DeviceState::Active,
                    last_seq: Some(9),
                    last_hash: Some(Hash32::of(b"head")),
                    block_list_applied: Some(4),
                },
                sig: Signature([6; 64]),
            },
        ),
        api(
            "HeartbeatResponse",
            &HeartbeatResponse {
                server_time_ms: T0,
                next_in_secs: 300,
                acked_through: None,
                block_list_version: Some(5),
                report_time_zone: Some("America/Chicago".into()),
            },
        ),
        api(
            "FeedItem",
            &FeedItem::Alert {
                member_id: member(),
                device_id: Some(dev()),
                alert_id: "alr_1".into(),
                kind: ServerAlertKind::AllyDisabled,
                urgency: Urgency::Urgent,
                ts_ms: T0,
                detail: Some("usr_ally".into()),
            },
        ),
        api(
            "ApiError",
            &ApiError {
                error: "bad_request".into(),
                message: "nope".into(),
            },
        ),
        api(
            "MyKeys",
            &MyKeys {
                sign_pubkey: key,
                enc_pubkey: EncPublicKey([1; 32]),
                enc_binding: enc_binding(),
                wrapped_keys: serde_json::json!({
                    "v": 2,
                    "recovery": {"v": 1, "kdf": {"m": 65536, "t": 3}},
                    "passkeys": [{"credential_id": "AAEC", "label": "Phone"}],
                }),
            },
        ),
        api(
            "ReplaceKeysResponse",
            &ReplaceKeysResponse {
                sign_pubkey: key,
                enc_pubkey: EncPublicKey([1; 32]),
                to_reapprove: vec![ally(), UserId::new("usr_b")],
            },
        ),
        api(
            "MyEndorsements",
            &MyEndorsements {
                endorsements: vec![signed(person_endorsement())],
            },
        ),
        api(
            "ApproveAllyRequest",
            &ApproveAllyRequest {
                endorsement: signed(person_endorsement()),
                manifest: signed(manifest()),
            },
        ),
        api(
            "KeyTransfer",
            &KeyTransfer {
                sealed: vec![0xa5; 200],
            },
        ),
    ];
    for (name, bytes) in samples {
        add("api", &name.replace(['<', '>'], "-"), bytes);
    }
    let feed = FeedItem::Event {
        member_id: member(),
        device_id: dev(),
        seq: 1,
        ts_ms: T0,
        kind: EventKind::Flag,
        urgency: Urgency::Normal,
        blob_id: None,
        header: None,
        sig: None,
    };
    add("api", "FeedItem-event", with_selector("FeedItem", &feed));
    add(
        "api",
        "SignedRecipientManifest-first",
        with_selector("SignedRecipientManifest", &signed(manifest_first())),
    );
    add(
        "api",
        "DeviceInboxKey",
        with_selector(
            "Signed<DeviceInboxKey>",
            &signed(DeviceInboxKey {
                instance_id: inst(),
                member_id: member(),
                device_id: dev(),
                inbox_pubkey: EncPublicKey([8; 32]),
                created_at_ms: T0,
            }),
        ),
    );
    // group
    add(
        "group",
        "reach-out",
        with_group_selector("SealedGroupMessage", &sealed_group_message()),
    );
    for (name, kind, epoch) in [
        ("check-in", GroupMessageKind::CheckIn, Some(3)),
        ("reply", GroupMessageKind::CheckInReply, None),
        ("note", GroupMessageKind::ProposalNote, None),
    ] {
        add(
            "group",
            name,
            with_group_selector(
                "SealedGroupMessage",
                &SealedGroupMessage {
                    message: signed(group_message(kind, epoch)),
                    body: None,
                },
            ),
        );
    }
    add(
        "group",
        "roster-genesis",
        with_group_selector("Signed<RosterEntry>", &signed(genesis_entry())),
    );
    let mut next = genesis_entry();
    next.seq = 1;
    next.prev_hash = genesis_entry().hash();
    next.changes = vec![RosterChange::Role {
        user_id: ally(),
        role: GroupRole::Facilitator,
    }];
    next.epoch = None;
    add(
        "group",
        "roster-role",
        with_group_selector("Signed<RosterEntry>", &signed(next)),
    );
    add(
        "group",
        "roster-snapshot",
        with_group_selector("Signed<RosterSnapshot>", &signed(roster_snapshot())),
    );

    let list = block_list();
    add(
        "api",
        "BlockList",
        with_selector("Signed<BlockList>", &signed(list.clone())),
    );
    add(
        "api",
        "SealedBlockList",
        with_selector(
            "SealedBlockList",
            &SealedBlockList {
                version: list.version,
                prev_hash: list.prev_hash,
                hash: list.hash(),
                item: item(64),
            },
        ),
    );
    out
}

fn block_list() -> BlockList {
    BlockList {
        instance_id: inst(),
        member_id: member(),
        version: 2,
        prev_hash: Hash32::of(b"version 1"),
        issued_at_ms: T0,
        delay_secs: 86_400,
        categories: vec!["adult".into(), "gambling".into()],
        sites: vec!["example.com".into(), "xn--bcher-kva.example".into()],
        allowed: vec!["work.example.org".into()],
    }
}

/// Object-safe JSON encoding for the sample table.
mod erased {
    pub trait Json {
        fn bytes(&self, name: &str) -> Vec<u8>;
    }
    impl<T: serde::Serialize> Json for T {
        fn bytes(&self, name: &str) -> Vec<u8> {
            super::with_selector(name, self)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_seed_decodes() {
        for (target, name, bytes) in seeds() {
            let ok = match target {
                "encoding" => {
                    encoding(&bytes);
                    true
                }
                "event" => event(&bytes) > 0,
                "report" => report(&bytes) > 0,
                "api" => api(&bytes),
                "group" => group(&bytes),
                _ => unreachable!(),
            };
            assert!(ok, "{target}/{name} does not decode");
        }
    }

    #[test]
    fn every_group_type_has_a_seed() {
        let seeds = seeds();
        for (i, _) in GROUP_TYPES.iter().enumerate() {
            assert!(seeds
                .iter()
                .any(|(t, _, b)| *t == "group" && usize::from(b[0]) == i));
        }
        // The samples pass the checks, so the target reaches its asserts.
        assert!(sealed_group_message().validate().is_ok());
        assert!(genesis_entry().validate().is_ok());
        assert!(roster_snapshot().validate().is_ok());
    }

    #[test]
    fn every_api_type_has_a_seed() {
        let seeds = seeds();
        for (i, _) in API_TYPES.iter().enumerate() {
            assert!(seeds
                .iter()
                .any(|(t, _, b)| *t == "api" && usize::from(b[0]) == i));
        }
        // The samples pass the checks, so the target reaches its asserts.
        assert!(manifest().validate().is_ok());
        assert!(manifest_first().validate().is_ok());
        assert!(person_endorsement().validate().is_ok());
    }
}
