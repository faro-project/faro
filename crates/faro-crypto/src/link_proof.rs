//! Link proofs (PROTOCOL.md §5.3): how a member's client knows that a
//! device's or an ally's key came from someone who held the link it made,
//! with no code compared.
//!
//! The member's client makes a secret for each link from its own account
//! seed ([`make_link_secret`]) and puts it into the link. The instance is
//! never sent it. Whoever redeems the link parses the secret
//! ([`LinkSecret::parse`]) and MACs a statement naming their own signing
//! key ([`LinkSecret::enroll_proof`], [`LinkSecret::invite_proof`]). The
//! member's client makes the secret again from its seed and what the proof
//! echoes, and checks the MAC ([`verify_enroll_proof`],
//! [`verify_invite_proof`]).
//!
//! ```text
//! root = BLAKE3-derive-key("faro link proof root v1", account seed)
//! k    = BLAKE3-keyed(root, input)
//!   enroll: input = Canonical("faro/link-secret/v1").str("enroll")
//!             .str(instance_id).str(account_id)
//!             .fixed(nonce).i64(expires_at_ms)
//!   invite: input = Canonical("faro/link-secret/v1").str("invite")
//!             .str(instance_id).str(account_id).str(invited_email)
//!             .fixed(nonce).i64(expires_at_ms)
//! link = base64url(nonce ‖ expires_at_ms (8 bytes, big-endian) ‖ k)
//! tag  = BLAKE3-keyed(k, statement)
//!   enroll: Canonical("faro/enroll-proof/v1").str(instance_id)
//!             .fixed(device_sign_pubkey)
//!   invite: Canonical("faro/invite-proof/v1").str(instance_id)
//!             .str(member_id).str(ally_id).fixed(ally_sign_pubkey)
//! ```
//!
//! An invitation's secret names the address it was made for, as the instance
//! normalises it. So a proof made with the link sent to one person is worth
//! nothing for anyone else who waits, whoever serves it.

use crate::{random_bytes, AccountSeed, CryptoError};
use faro_proto::api::LinkProof;
use faro_proto::email::normalize_email;
use faro_proto::encoding::{b64_decode, b64_encode, Canonical};
use faro_proto::{InstanceId, LinkNonce, LinkTag, SignPublicKey, UserId};
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

const TAG_LINK_SECRET: &str = "faro/link-secret/v1";
const TAG_ENROLL_PROOF: &str = "faro/enroll-proof/v1";
const TAG_INVITE_PROOF: &str = "faro/invite-proof/v1";
/// The `BLAKE3-derive-key` context of the key every link secret is made with.
pub const LINK_PROOF_ROOT_CONTEXT: &str = "faro link proof root v1";

/// How long after its link expired an enrollment proof still counts: the
/// member may open their computers page only the next day.
pub const ENROLL_PROOF_GRACE_MS: i64 = 24 * 60 * 60 * 1000;
/// How long after its link expired an invitation proof still counts.
pub const INVITE_PROOF_GRACE_MS: i64 = 7 * 24 * 60 * 60 * 1000;

/// The latest expiry a link can carry: 2^53 - 1, the largest integer the
/// web app reads from JSON (PROTOCOL.md §2).
const MAX_EXPIRES_AT_MS: i64 = (1 << 53) - 1;

/// What a link is for. A secret made for one is worth nothing for the other.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LinkPurpose<'a> {
    /// `faro://enroll?…&s=<secret>`: a device.
    Enroll,
    /// `https://<instance>/invite#…&s=<secret>`: an ally.
    Invite {
        /// The address the invitation is for. Normalised here, as the
        /// instance does it ([`normalize_email`]).
        email: &'a str,
    },
}

impl LinkPurpose<'_> {
    /// The purpose as the secret's derivation names it.
    pub fn as_str(self) -> &'static str {
        match self {
            LinkPurpose::Enroll => "enroll",
            LinkPurpose::Invite { .. } => "invite",
        }
    }

    /// How long after the link's expiry its proofs still count.
    pub fn grace_ms(self) -> i64 {
        match self {
            LinkPurpose::Enroll => ENROLL_PROOF_GRACE_MS,
            LinkPurpose::Invite { .. } => INVITE_PROOF_GRACE_MS,
        }
    }
}

/// What a member's client may take a proof for. Only `Valid` stands in for
/// a comparison; after either of the others the member compares the
/// fingerprint or the safety code, as without a proof.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LinkProofStatus {
    /// Someone who held the link named exactly this key, in time.
    Valid,
    /// The proof is right, but the link expired longer ago than the grace.
    Expired,
    /// The proof is not for this account, link, purpose or key.
    Invalid,
}

impl LinkProofStatus {
    pub fn is_valid(self) -> bool {
        self == LinkProofStatus::Valid
    }
}

/// The secret in a link. The client that made the link and whoever holds
/// the link have it; the instance must not. Zeroized on drop, never
/// printed, and compared in constant time.
#[derive(Clone)]
pub struct LinkSecret {
    nonce: LinkNonce,
    expires_at_ms: i64,
    k: Zeroizing<[u8; 32]>,
}

impl std::fmt::Debug for LinkSecret {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("LinkSecret(..)")
    }
}

impl PartialEq for LinkSecret {
    fn eq(&self, other: &Self) -> bool {
        self.nonce == other.nonce
            && self.expires_at_ms == other.expires_at_ms
            && bool::from(self.k.as_slice().ct_eq(other.k.as_slice()))
    }
}

impl Eq for LinkSecret {}

impl LinkSecret {
    /// Bytes in a link secret: the nonce, the expiry and the key.
    pub const LEN: usize = LinkNonce::LEN + 8 + 32;
    /// Characters of a link secret in a link.
    pub const TEXT_LEN: usize = 75;

    /// Parse the `s` of a link: exactly [`Self::TEXT_LEN`] characters of
    /// unpadded base64url, with an expiry from 1 to 2^53 - 1. Nothing is
    /// trimmed. The link's expiry is not checked against the clock: the
    /// instance says whether the link still works.
    pub fn parse(text: &str) -> Result<Self, CryptoError> {
        let bad = || CryptoError::Invalid("malformed link secret".into());
        if text.len() != Self::TEXT_LEN {
            return Err(bad());
        }
        let bytes = Zeroizing::new(b64_decode(text).map_err(|_| bad())?);
        if bytes.len() != Self::LEN {
            return Err(bad());
        }
        let (nonce, rest) = bytes.split_at(LinkNonce::LEN);
        let (expires, key) = rest.split_at(8);
        let expires_at_ms = i64::from_be_bytes(expires.try_into().map_err(|_| bad())?);
        if !(1..=MAX_EXPIRES_AT_MS).contains(&expires_at_ms) {
            return Err(bad());
        }
        let mut k = Zeroizing::new([0u8; 32]);
        k.copy_from_slice(key);
        Ok(LinkSecret {
            nonce: LinkNonce::from_slice(nonce).ok_or_else(bad)?,
            expires_at_ms,
            k,
        })
    }

    /// The secret as it goes into a link, [`Self::TEXT_LEN`] characters.
    /// Handle with care: never log it or send it to the instance.
    pub fn to_text(&self) -> Zeroizing<String> {
        let mut bytes = Zeroizing::new(Vec::with_capacity(Self::LEN));
        bytes.extend_from_slice(self.nonce.as_bytes());
        bytes.extend_from_slice(&self.expires_at_ms.to_be_bytes());
        bytes.extend_from_slice(self.k.as_slice());
        Zeroizing::new(b64_encode(&bytes))
    }

    /// The nonce every proof made with this secret echoes, by which the
    /// member's client recognises its own link. Not secret.
    pub fn nonce(&self) -> LinkNonce {
        self.nonce
    }

    /// When the link expires, as the client that made it chose.
    pub fn expires_at_ms(&self) -> i64 {
        self.expires_at_ms
    }

    /// The device's proof, for `EnrollRequest::link_proof`: whoever held
    /// this enrollment link has the signing key `device`. `instance` is the
    /// id in the discovery document the device is enrolling with.
    pub fn enroll_proof(&self, instance: &InstanceId, device: &SignPublicKey) -> LinkProof {
        self.prove(&enroll_statement(instance, device))
    }

    /// The ally's proof: whoever held this invitation link is the account
    /// `ally`, with the signing key `ally_key`, answering `member`'s link.
    pub fn invite_proof(
        &self,
        instance: &InstanceId,
        member: &UserId,
        ally: &UserId,
        ally_key: &SignPublicKey,
    ) -> LinkProof {
        self.prove(&invite_statement(instance, member, ally, ally_key))
    }

    fn prove(&self, statement: &[u8]) -> LinkProof {
        LinkProof {
            nonce: self.nonce,
            expires_at_ms: self.expires_at_ms,
            tag: LinkTag(*blake3::keyed_hash(&self.k, statement).as_bytes()),
        }
    }
}

fn enroll_statement(instance: &InstanceId, device: &SignPublicKey) -> Vec<u8> {
    Canonical::new(TAG_ENROLL_PROOF)
        .str(instance.as_str())
        .fixed(device.as_bytes())
        .finish()
}

fn invite_statement(
    instance: &InstanceId,
    member: &UserId,
    ally: &UserId,
    ally_key: &SignPublicKey,
) -> Vec<u8> {
    Canonical::new(TAG_INVITE_PROOF)
        .str(instance.as_str())
        .str(member.as_str())
        .str(ally.as_str())
        .fixed(ally_key.as_bytes())
        .finish()
}

/// The secret of the account's link with this nonce and expiry. `None` when
/// the invited address isn't one the instance could have invited.
fn derive(
    seed: &AccountSeed,
    purpose: LinkPurpose,
    instance: &InstanceId,
    account: &UserId,
    nonce: LinkNonce,
    expires_at_ms: i64,
) -> Option<LinkSecret> {
    let root = Zeroizing::new(blake3::derive_key(LINK_PROOF_ROOT_CONTEXT, seed.as_bytes()));
    let input = Canonical::new(TAG_LINK_SECRET)
        .str(purpose.as_str())
        .str(instance.as_str())
        .str(account.as_str());
    let input = match purpose {
        LinkPurpose::Enroll => input,
        LinkPurpose::Invite { email } => input.str(&normalize_email(email)?),
    };
    let input = input.fixed(nonce.as_bytes()).i64(expires_at_ms).finish();
    Some(LinkSecret {
        nonce,
        expires_at_ms,
        k: Zeroizing::new(*blake3::keyed_hash(&root, &input).as_bytes()),
    })
}

/// Make the secret for a new link, with a fresh nonce. `seed` and `account`
/// are the member's own. `expires_at_ms` must be later than `now_ms`: pass
/// `now_ms` plus how long such a link works (10 minutes for a code, 7 days
/// for an invitation), not the expiry the instance answered with, which
/// could be years ahead and lengthen the freshness window. An invitation's
/// address must be one the instance accepts.
pub fn make_link_secret(
    seed: &AccountSeed,
    purpose: LinkPurpose,
    instance: &InstanceId,
    account: &UserId,
    expires_at_ms: i64,
    now_ms: i64,
) -> Result<LinkSecret, CryptoError> {
    if expires_at_ms <= now_ms || !(1..=MAX_EXPIRES_AT_MS).contains(&expires_at_ms) {
        return Err(CryptoError::Invalid(
            "a link must expire in the future".into(),
        ));
    }
    let nonce = LinkNonce(random_bytes());
    derive(seed, purpose, instance, account, nonce, expires_at_ms)
        .ok_or_else(|| CryptoError::Invalid("not an email address".into()))
}

/// Check `proof` against `statement`: the tag first, in constant time, then
/// the clock, so only a proof that is right can be `Expired`.
fn check(
    seed: &AccountSeed,
    purpose: LinkPurpose,
    instance: &InstanceId,
    account: &UserId,
    statement: &[u8],
    proof: &LinkProof,
    now_ms: i64,
) -> LinkProofStatus {
    let Some(secret) = derive(
        seed,
        purpose,
        instance,
        account,
        proof.nonce,
        proof.expires_at_ms,
    ) else {
        return LinkProofStatus::Invalid;
    };
    let want = secret.prove(statement);
    if !bool::from(want.tag.as_bytes().ct_eq(proof.tag.as_bytes())) {
        return LinkProofStatus::Invalid;
    }
    if now_ms > proof.expires_at_ms.saturating_add(purpose.grace_ms()) {
        return LinkProofStatus::Expired;
    }
    LinkProofStatus::Valid
}

/// Whether `proof` shows that someone who held one of this account's
/// enrollment links has the signing key `device`, as the instance serves it
/// for the waiting device. `seed`, `instance` and `account` are the
/// member's own, never what the instance says about the device.
pub fn verify_enroll_proof(
    seed: &AccountSeed,
    instance: &InstanceId,
    account: &UserId,
    device: &SignPublicKey,
    proof: &LinkProof,
    now_ms: i64,
) -> LinkProofStatus {
    check(
        seed,
        LinkPurpose::Enroll,
        instance,
        account,
        &enroll_statement(instance, device),
        proof,
        now_ms,
    )
}

/// Whether `proof` shows that someone who held one of this account's
/// invitation links is the account `ally` with the signing key `ally_key`,
/// and that the link was made for `email`: the ally's id, key and address
/// are all as the instance serves them. `seed`, `instance` and `account` (the
/// statement's `member_id`) are the member's own.
#[allow(clippy::too_many_arguments)] // Each is something the proof is bound to.
pub fn verify_invite_proof(
    seed: &AccountSeed,
    instance: &InstanceId,
    account: &UserId,
    ally: &UserId,
    email: &str,
    ally_key: &SignPublicKey,
    proof: &LinkProof,
    now_ms: i64,
) -> LinkProofStatus {
    check(
        seed,
        LinkPurpose::Invite { email },
        instance,
        account,
        &invite_statement(instance, account, ally, ally_key),
        proof,
        now_ms,
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use LinkProofStatus::{Expired, Invalid, Valid};

    const NOW: i64 = 1_790_000_000_000;
    const EXPIRES: i64 = NOW + 600_000;
    const KEY: SignPublicKey = SignPublicKey([8; 32]);
    const BOB: &str = "bob@example.org";
    const INVITE: LinkPurpose = LinkPurpose::Invite { email: BOB };

    fn seed() -> AccountSeed {
        AccountSeed::from_bytes(&[7; 32])
    }
    fn inst() -> InstanceId {
        InstanceId::new("inst_a")
    }
    fn me() -> UserId {
        UserId::new("usr_a")
    }
    fn ally() -> UserId {
        UserId::new("usr_b")
    }
    fn link(purpose: LinkPurpose) -> LinkSecret {
        let made = make_link_secret(&seed(), purpose, &inst(), &me(), EXPIRES, NOW).unwrap();
        // Through the text, as the holder gets it.
        let read = LinkSecret::parse(&made.to_text()).unwrap();
        assert_eq!(read, made);
        read
    }
    fn enroll(p: &LinkProof, now: i64) -> LinkProofStatus {
        verify_enroll_proof(&seed(), &inst(), &me(), &KEY, p, now)
    }
    fn invite(p: &LinkProof, now: i64) -> LinkProofStatus {
        verify_invite_proof(&seed(), &inst(), &me(), &ally(), BOB, &KEY, p, now)
    }

    #[test]
    fn proofs_verify_until_the_grace_ends() {
        let e = link(LinkPurpose::Enroll);
        let p = e.enroll_proof(&inst(), &KEY);
        assert_eq!((p.nonce, p.expires_at_ms), (e.nonce(), e.expires_at_ms()));
        assert_eq!(enroll(&p, NOW), Valid);
        assert_eq!(enroll(&p, EXPIRES + 24 * 3_600_000), Valid);
        assert_eq!(enroll(&p, EXPIRES + 24 * 3_600_000 + 1), Expired);

        let p = link(INVITE).invite_proof(&inst(), &me(), &ally(), &KEY);
        assert_eq!(invite(&p, NOW), Valid);
        assert_eq!(invite(&p, EXPIRES + 7 * 24 * 3_600_000), Valid);
        assert_eq!(invite(&p, EXPIRES + 7 * 24 * 3_600_000 + 1), Expired);
    }

    #[test]
    fn an_enroll_proof_is_for_one_account_instance_and_key() {
        let p = link(LinkPurpose::Enroll).enroll_proof(&inst(), &KEY);
        let v = |s: &AccountSeed, i: &str, a: &str, k: [u8; 32]| {
            let (i, a) = (InstanceId::new(i), UserId::new(a));
            verify_enroll_proof(s, &i, &a, &SignPublicKey(k), &p, NOW)
        };
        assert_eq!(v(&seed(), "inst_a", "usr_a", [8; 32]), Valid);
        assert_eq!(v(&seed(), "inst_a", "usr_a", [9; 32]), Invalid);
        assert_eq!(v(&seed(), "inst_b", "usr_a", [8; 32]), Invalid);
        assert_eq!(v(&seed(), "inst_a", "usr_b", [8; 32]), Invalid);
        let other = AccountSeed::from_bytes(&[6; 32]);
        assert_eq!(v(&other, "inst_a", "usr_a", [8; 32]), Invalid);
        // The holder named another instance.
        let p = link(LinkPurpose::Enroll).enroll_proof(&InstanceId::new("inst_b"), &KEY);
        assert_eq!(enroll(&p, NOW), Invalid);
    }

    #[test]
    fn an_invite_proof_is_for_one_account_instance_ally_and_key() {
        let l = link(INVITE);
        let p = l.invite_proof(&inst(), &me(), &ally(), &KEY);
        let v = |s: &AccountSeed, i: &str, a: &str, b: &str, k: [u8; 32]| {
            let (i, a, b) = (InstanceId::new(i), UserId::new(a), UserId::new(b));
            verify_invite_proof(s, &i, &a, &b, BOB, &SignPublicKey(k), &p, NOW)
        };
        assert_eq!(v(&seed(), "inst_a", "usr_a", "usr_b", [8; 32]), Valid);
        assert_eq!(v(&seed(), "inst_a", "usr_a", "usr_b", [9; 32]), Invalid);
        assert_eq!(v(&seed(), "inst_a", "usr_a", "usr_c", [8; 32]), Invalid);
        assert_eq!(v(&seed(), "inst_a", "usr_c", "usr_b", [8; 32]), Invalid);
        assert_eq!(v(&seed(), "inst_b", "usr_a", "usr_b", [8; 32]), Invalid);
        let other = AccountSeed::from_bytes(&[6; 32]);
        assert_eq!(v(&other, "inst_a", "usr_a", "usr_b", [8; 32]), Invalid);
        // The holder named another instance, member, ally or key.
        let (i2, u2) = (InstanceId::new("inst_b"), UserId::new("usr_c"));
        for p in [
            l.invite_proof(&i2, &me(), &ally(), &KEY),
            l.invite_proof(&inst(), &u2, &ally(), &KEY),
            l.invite_proof(&inst(), &me(), &u2, &KEY),
            l.invite_proof(&inst(), &me(), &ally(), &SignPublicKey([9; 32])),
        ] {
            assert_eq!(invite(&p, NOW), Invalid);
        }
    }

    /// Two people are invited, and the first makes a proof that names the
    /// second's account with a key of her own.
    #[test]
    fn a_link_sent_to_one_person_proves_nothing_for_another() {
        let v = |email: &str, p: &LinkProof| {
            verify_invite_proof(&seed(), &inst(), &me(), &ally(), email, &KEY, p, NOW)
        };
        let olga = link(LinkPurpose::Invite {
            email: "olga@example.org",
        });
        let p = olga.invite_proof(&inst(), &me(), &ally(), &KEY);
        assert_eq!(v(BOB, &p), Invalid);
        assert_eq!(v("olga@example.org", &p), Valid);
        // However it was typed, and as the instance serves it.
        let typed = link(LinkPurpose::Invite {
            email: "  Bob@Example.ORG ",
        });
        let p = typed.invite_proof(&inst(), &me(), &ally(), &KEY);
        assert_eq!(v(BOB, &p), Valid);
        for not_one in ["", "bob", "bob@example.org x"] {
            assert_eq!(v(not_one, &p), Invalid);
            let purpose = LinkPurpose::Invite { email: not_one };
            assert!(make_link_secret(&seed(), purpose, &inst(), &me(), EXPIRES, NOW).is_err());
        }
    }

    #[test]
    fn a_link_of_one_purpose_proves_nothing_for_the_other() {
        let p = link(INVITE).enroll_proof(&inst(), &KEY);
        assert_eq!(enroll(&p, NOW), Invalid);
        let p = link(LinkPurpose::Enroll).invite_proof(&inst(), &me(), &ally(), &KEY);
        assert_eq!(invite(&p, NOW), Invalid);
    }

    #[test]
    fn a_changed_proof_is_invalid_even_when_it_is_late() {
        let good = link(LinkPurpose::Enroll).enroll_proof(&inst(), &KEY);
        let late = EXPIRES + 2 * ENROLL_PROOF_GRACE_MS;
        assert_eq!(enroll(&good, late), Expired);
        for e in [
            good.expires_at_ms + 2 * ENROLL_PROOF_GRACE_MS,
            i64::MAX,
            0,
            i64::MIN,
        ] {
            let p = LinkProof {
                expires_at_ms: e,
                ..good
            };
            assert_eq!(enroll(&p, late), Invalid);
        }
        let mut p = good;
        p.nonce.0[0] ^= 1;
        assert_eq!(enroll(&p, late), Invalid);
        let mut p = good;
        p.tag.0[31] ^= 1;
        assert_eq!(enroll(&p, late), Invalid);
        // A holder who moves the expiry in the link itself has the wrong key.
        let mut l = link(LinkPurpose::Enroll);
        l.expires_at_ms += 1;
        assert_eq!(enroll(&l.enroll_proof(&inst(), &KEY), NOW), Invalid);
    }

    #[test]
    fn a_new_link_expires_in_the_future_and_has_its_own_nonce() {
        for (expires, now) in [
            (NOW - 1, NOW),
            (NOW, NOW),
            (0, -1),
            (1 << 53, NOW),
            (i64::MAX, NOW),
        ] {
            let r = make_link_secret(&seed(), LinkPurpose::Enroll, &inst(), &me(), expires, now);
            assert!(matches!(r, Err(CryptoError::Invalid(_))), "{expires}");
        }
        assert_ne!(
            link(LinkPurpose::Enroll).nonce(),
            link(LinkPurpose::Enroll).nonce()
        );
    }

    #[test]
    fn link_text_is_exact_and_never_printed() {
        let l = link(LinkPurpose::Enroll);
        let text = l.to_text();
        assert_eq!(text.len(), LinkSecret::TEXT_LEN);
        assert_eq!(b64_decode(&text).unwrap().len(), LinkSecret::LEN);
        assert_eq!(format!("{l:?}"), "LinkSecret(..)");
        let with_expiry = |e: i64| {
            let mut b = b64_decode(&text).unwrap();
            b[16..24].copy_from_slice(&e.to_be_bytes());
            b64_encode(&b)
        };
        assert!(LinkSecret::parse(&with_expiry((1 << 53) - 1)).is_ok());
        for bad in [
            String::new(),
            text[..74].to_owned(),
            format!("{}A", *text),
            format!("{}=", *text),
            format!("{}=", &text[..74]),
            format!("+{}", &text[1..]),
            format!(" {}", &text[1..]),
            format!("é{}", &text[2..]),
            // The last character carries two bits that must be zero.
            format!("{}B", &text[..74]),
            b64_encode(&[1; 55]),
            b64_encode(&[1; 57]),
            with_expiry(0),
            with_expiry(-1),
            with_expiry(1 << 53),
        ] {
            let e = LinkSecret::parse(&bad).unwrap_err();
            assert_eq!(e, CryptoError::Invalid("malformed link secret".into()));
        }
    }
}
