//! Account keys (PROTOCOL.md §15.2): one key set for each account, derived
//! from one 32-byte seed, and the checks every client runs on the keys it
//! is served.
//!
//! * The signing key is the Ed25519 key whose seed is
//!   `BLAKE3-derive-key("faro account signing key v1", seed)`. It is the
//!   account's identity: a safety code covers it, a device pins it, and it
//!   signs manifests, block lists, roster entries, messages and
//!   endorsements.
//! * The encryption key is the X25519 key whose secret is
//!   `BLAKE3-derive-key("faro account encryption key v1", seed)`, bound to
//!   the signing key by a [`MemberEncKeyBinding`].
//!
//! The seed leaves the client only wrapped ([`crate::WrappedKeys`]) or
//! sealed to another of the same person's devices
//! ([`crate::seal_key_transfer`]).

use crate::{
    random_bytes, validate_enc_pubkey, validate_sign_pubkey, verify_signed, CryptoError,
    EncryptionKeypair, SigningKey,
};
use faro_proto::keys::{
    AccountPublicKeys, MemberEncKeyBinding, PersonEndorsement, RecipientManifest, Signed,
};
use faro_proto::{EncPublicKey, InstanceId, SignPublicKey, UserId};
use zeroize::Zeroizing;

/// The `BLAKE3-derive-key` context of the account signing key.
pub const ACCOUNT_SIGN_KEY_CONTEXT: &str = "faro account signing key v1";
/// The `BLAKE3-derive-key` context of the account encryption key.
pub const ACCOUNT_ENC_KEY_CONTEXT: &str = "faro account encryption key v1";

/// An account's seed: 32 random bytes made in the client, from which both
/// account keys are derived. Zeroized on drop, and never printed.
pub struct AccountSeed(Zeroizing<[u8; 32]>);

impl std::fmt::Debug for AccountSeed {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("AccountSeed(..)")
    }
}

impl AccountSeed {
    /// A seed is 32 bytes.
    pub const LEN: usize = 32;

    /// A fresh seed from the OS CSPRNG.
    pub fn generate() -> Self {
        AccountSeed(Zeroizing::new(random_bytes::<32>()))
    }

    pub fn from_bytes(bytes: &[u8; 32]) -> Self {
        AccountSeed(Zeroizing::new(*bytes))
    }

    /// The seed in an opened copy, which must be exactly 32 bytes.
    pub fn from_slice(bytes: &[u8]) -> Result<Self, CryptoError> {
        let b: &[u8; 32] = bytes
            .try_into()
            .map_err(|_| CryptoError::Invalid("an account seed is 32 bytes".into()))?;
        Ok(Self::from_bytes(b))
    }

    /// The seed itself. Handle with care.
    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }

    /// The account signing key.
    pub fn signing_key(&self) -> SigningKey {
        let s = Zeroizing::new(blake3::derive_key(
            ACCOUNT_SIGN_KEY_CONTEXT,
            self.0.as_slice(),
        ));
        SigningKey::from_bytes(&s)
    }

    /// The account encryption key.
    pub fn encryption_keypair(&self) -> EncryptionKeypair {
        let s = Zeroizing::new(blake3::derive_key(
            ACCOUNT_ENC_KEY_CONTEXT,
            self.0.as_slice(),
        ));
        EncryptionKeypair::from_secret_bytes(&s)
    }
}

/// An account's unlocked keys: the seed and the two keys derived from it.
/// Every secret in it is zeroized on drop.
pub struct AccountKeys {
    seed: AccountSeed,
    sign: SigningKey,
    enc: EncryptionKeypair,
}

impl std::fmt::Debug for AccountKeys {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AccountKeys")
            .field("sign", &self.sign)
            .field("enc", &self.enc)
            .finish_non_exhaustive()
    }
}

impl AccountKeys {
    /// A new key set from a fresh seed (`PUT /v1/me/keys`, or a
    /// replacement, §15.7).
    pub fn generate() -> Self {
        Self::from_seed(AccountSeed::generate())
    }

    /// The keys a seed derives.
    pub fn from_seed(seed: AccountSeed) -> Self {
        let sign = seed.signing_key();
        let enc = seed.encryption_keypair();
        AccountKeys { seed, sign, enc }
    }

    /// Derive the keys of an opened seed and check them against the keys
    /// the instance stores for this account (PROTOCOL.md §15.3): both public
    /// keys must be the derived ones, and the stored binding must verify
    /// ([`verify_account_keys`]). A changed copy can't put other keys in
    /// their place. Call this after opening any copy, and after a key
    /// transfer.
    pub fn open(
        seed: AccountSeed,
        instance: &InstanceId,
        account: &UserId,
        stored: &AccountPublicKeys,
    ) -> Result<Self, CryptoError> {
        verify_account_keys(instance, account, stored)?;
        let keys = Self::from_seed(seed);
        if !keys.matches(&stored.sign_pubkey, &stored.enc_pubkey) {
            return Err(CryptoError::KeyMismatch);
        }
        Ok(keys)
    }

    pub fn seed(&self) -> &AccountSeed {
        &self.seed
    }

    pub fn signing_key(&self) -> &SigningKey {
        &self.sign
    }

    pub fn encryption_keypair(&self) -> &EncryptionKeypair {
        &self.enc
    }

    pub fn sign_pubkey(&self) -> SignPublicKey {
        self.sign.public()
    }

    pub fn enc_pubkey(&self) -> EncPublicKey {
        self.enc.public()
    }

    /// Whether these are the keys with public halves `sign` and `enc`.
    pub fn matches(&self, sign: &SignPublicKey, enc: &EncPublicKey) -> bool {
        self.sign_pubkey() == *sign && self.enc_pubkey() == *enc
    }

    /// The binding of the encryption key to the signing key, signed: its
    /// `member_id` is the account's id, whatever the account does.
    pub fn bind(
        &self,
        instance_id: InstanceId,
        account_id: UserId,
        endorsed_at_ms: i64,
    ) -> Signed<MemberEncKeyBinding> {
        self.sign.endorse(MemberEncKeyBinding {
            instance_id,
            member_id: account_id,
            member_enc_pubkey: self.enc_pubkey(),
            endorsed_at_ms,
        })
    }

    /// The public keys as the instance stores and serves them, with a
    /// fresh binding.
    pub fn public_keys(
        &self,
        instance_id: InstanceId,
        account_id: UserId,
        endorsed_at_ms: i64,
    ) -> AccountPublicKeys {
        AccountPublicKeys {
            sign_pubkey: self.sign_pubkey(),
            enc_pubkey: self.enc_pubkey(),
            enc_binding: self.bind(instance_id, account_id, endorsed_at_ms),
        }
    }
}

/// Check one person's served keys before using their encryption key
/// (PROTOCOL.md §15.2): both keys are usable (§4.2), the binding names this
/// instance, that person and exactly `enc_pubkey`, and it verifies under
/// `sign_pubkey`. Structure first, the signature last. This says nothing
/// about whether the signing key is really theirs: that is
/// [`person_status`].
pub fn verify_account_keys(
    instance: &InstanceId,
    account: &UserId,
    keys: &AccountPublicKeys,
) -> Result<(), CryptoError> {
    validate_sign_pubkey(&keys.sign_pubkey)?;
    validate_enc_pubkey(&keys.enc_pubkey)?;
    let b = &keys.enc_binding.body;
    if b.instance_id != *instance
        || b.member_id != *account
        || b.member_enc_pubkey != keys.enc_pubkey
    {
        return Err(CryptoError::Invalid(
            "the binding names another instance, account or key".into(),
        ));
    }
    verify_signed(&keys.sign_pubkey, &keys.enc_binding)
}

/// What the signed-in account may take another person's keys for
/// (PROTOCOL.md §15.4), from [`person_status`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PersonStatus {
    /// Rules 1 to 4 hold: treat the person's keys as checked wherever they
    /// are met, and ask for no second comparison.
    Verified,
    /// No endorsement by this account of this person that verifies (rules
    /// 1 and 2): show them as not yet verified.
    Unverified,
    /// This account endorsed this person, but another signing key than the
    /// one served now (rule 3): they replaced their keys (§15.7). Say so,
    /// show the new code, and treat them as unverified until it is compared.
    KeysReplaced,
    /// The served encryption key's binding doesn't verify under the served
    /// signing key (rule 4, §15.2), or a key is unusable: use neither.
    BadKeys,
}

impl PersonStatus {
    pub fn is_verified(self) -> bool {
        self == PersonStatus::Verified
    }
}

/// Whether `person` is **verified** for the signed-in account `me`
/// (PROTOCOL.md §15.4), the one definition every client shares:
///
/// 1. `endorsement` verifies under `my_sign_pubkey`, the account's own
///    signing key, which the client holds unlocked;
/// 2. it names `instance`, `me` as the signer and `person` as the subject;
/// 3. its `subject_sign_pubkey` is `served.sign_pubkey`, the signing key the
///    instance serves for that person now;
/// 4. the encryption key served with it has a binding that verifies under
///    that signing key ([`verify_account_keys`]).
///
/// Rule 4 is checked first: keys that fail it are [`PersonStatus::BadKeys`]
/// whatever the endorsement says, since a client uses neither. Then rules 2
/// and 1 (structure before the signature), then rule 3.
pub fn person_status(
    instance: &InstanceId,
    me: &UserId,
    my_sign_pubkey: &SignPublicKey,
    person: &UserId,
    served: &AccountPublicKeys,
    endorsement: Option<&Signed<PersonEndorsement>>,
) -> PersonStatus {
    if verify_account_keys(instance, person, served).is_err() {
        return PersonStatus::BadKeys;
    }
    let Some(e) = endorsement else {
        return PersonStatus::Unverified;
    };
    let b = &e.body;
    if b.validate().is_err()
        || b.instance_id != *instance
        || b.signer_id != *me
        || b.subject_id != *person
        || verify_signed(my_sign_pubkey, e).is_err()
    {
        return PersonStatus::Unverified;
    }
    if b.subject_sign_pubkey != served.sign_pubkey {
        return PersonStatus::KeysReplaced;
    }
    PersonStatus::Verified
}

/// The key checks on a recipient manifest (PROTOCOL.md §5.1 rule 4,
/// §15.5): no encryption key is a small-order X25519 point, and every
/// ally's signing key is usable (§4.2). Run after
/// [`RecipientManifest::validate`] and the member's signature.
pub fn validate_manifest_keys(m: &RecipientManifest) -> Result<(), CryptoError> {
    validate_enc_pubkey(&m.member_enc_pubkey)?;
    for a in &m.allies {
        validate_enc_pubkey(&a.enc_pubkey)?;
        validate_sign_pubkey(&a.sign_pubkey)?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use faro_proto::keys::{ManifestAlly, MANIFEST_FORMAT};
    use faro_proto::Signature;

    fn inst() -> InstanceId {
        InstanceId::new("inst_a")
    }

    #[test]
    fn keys_are_derived_from_the_seed_with_their_contexts() {
        let seed = AccountSeed::from_bytes(&[7; 32]);
        let keys = AccountKeys::from_seed(AccountSeed::from_bytes(&[7; 32]));
        let sign_seed = blake3::derive_key("faro account signing key v1", &[7; 32]);
        let enc_secret = blake3::derive_key("faro account encryption key v1", &[7; 32]);
        assert_eq!(
            keys.sign_pubkey(),
            SigningKey::from_bytes(&sign_seed).public()
        );
        assert_eq!(*keys.signing_key().to_bytes(), sign_seed);
        assert_eq!(
            keys.enc_pubkey(),
            EncryptionKeypair::from_secret_bytes(&enc_secret).public()
        );
        assert_eq!(*keys.encryption_keypair().secret_bytes(), enc_secret);
        assert_eq!(seed.signing_key().public(), keys.sign_pubkey());
        assert_eq!(keys.seed().as_bytes(), &[7; 32]);
        // The two keys are independent, and each seed has its own.
        assert_ne!(sign_seed, enc_secret);
        let other = AccountKeys::from_seed(AccountSeed::from_bytes(&[8; 32]));
        assert_ne!(other.sign_pubkey(), keys.sign_pubkey());
        assert_ne!(other.enc_pubkey(), keys.enc_pubkey());
        // Nothing secret is printed.
        let shown = format!("{seed:?} {keys:?}");
        assert!(!shown.contains("7, 7") && shown.contains("AccountSeed(..)"));
    }

    #[test]
    fn seeds_are_32_bytes() {
        assert!(AccountSeed::from_slice(&[1; 32]).is_ok());
        for n in [0, 31, 33, 64] {
            assert!(matches!(
                AccountSeed::from_slice(&vec![1; n]),
                Err(CryptoError::Invalid(_))
            ));
        }
        assert_ne!(
            AccountSeed::generate().as_bytes(),
            AccountSeed::generate().as_bytes()
        );
    }

    #[test]
    fn an_opened_seed_is_checked_against_the_stored_keys() {
        let me = UserId::new("usr_a");
        let keys = AccountKeys::generate();
        let stored = keys.public_keys(inst(), me.clone(), 5);
        let seed = || AccountSeed::from_bytes(keys.seed().as_bytes());
        let opened = AccountKeys::open(seed(), &inst(), &me, &stored).unwrap();
        assert_eq!(opened.sign_pubkey(), keys.sign_pubkey());

        // Another seed, or stored keys that aren't its own, fail.
        let wrong = AccountSeed::generate();
        assert_eq!(
            AccountKeys::open(wrong, &inst(), &me, &stored).unwrap_err(),
            CryptoError::KeyMismatch
        );
        // Someone else's consistent keys stored for this account.
        let other = AccountKeys::generate().public_keys(inst(), me.clone(), 5);
        assert_eq!(
            AccountKeys::open(seed(), &inst(), &me, &other).unwrap_err(),
            CryptoError::KeyMismatch
        );
        // A binding for another account or instance, or not signed by the
        // stored key, fails before the seed is used.
        let elsewhere = keys.public_keys(InstanceId::new("inst_b"), me.clone(), 5);
        assert!(AccountKeys::open(seed(), &inst(), &me, &elsewhere).is_err());
        let someone = keys.public_keys(inst(), UserId::new("usr_b"), 5);
        assert!(AccountKeys::open(seed(), &inst(), &me, &someone).is_err());
        let mut forged = stored.clone();
        forged.enc_binding.sig = Signature([0; 64]);
        assert!(AccountKeys::open(seed(), &inst(), &me, &forged).is_err());
    }

    #[test]
    fn served_keys_are_checked_together() {
        let a = UserId::new("usr_a");
        let keys = AccountKeys::generate();
        let good = keys.public_keys(inst(), a.clone(), 1);
        assert_eq!(verify_account_keys(&inst(), &a, &good), Ok(()));
        // An encryption key the binding doesn't name.
        let mut swapped = good.clone();
        swapped.enc_pubkey = EncryptionKeypair::generate().public();
        assert!(matches!(
            verify_account_keys(&inst(), &a, &swapped),
            Err(CryptoError::Invalid(_))
        ));
        // A binding signed by another key than the one served with it.
        let mut resigned = good.clone();
        resigned.sign_pubkey = AccountKeys::generate().sign_pubkey();
        assert_eq!(
            verify_account_keys(&inst(), &a, &resigned),
            Err(CryptoError::BadSignature)
        );
        // Unusable keys.
        let mut weak = good.clone();
        weak.enc_pubkey = EncPublicKey([0; 32]);
        weak.enc_binding.body.member_enc_pubkey = EncPublicKey([0; 32]);
        assert_eq!(
            verify_account_keys(&inst(), &a, &weak),
            Err(CryptoError::BadPublicKey)
        );
        let mut identity = [0; 32];
        identity[0] = 1;
        let mut weak = good.clone();
        weak.sign_pubkey = SignPublicKey(identity);
        assert_eq!(
            verify_account_keys(&inst(), &a, &weak),
            Err(CryptoError::BadPublicKey)
        );
        // For another person or instance.
        assert!(verify_account_keys(&inst(), &UserId::new("usr_b"), &good).is_err());
        assert!(verify_account_keys(&InstanceId::new("inst_b"), &a, &good).is_err());
    }

    struct Pair {
        me: UserId,
        mine: AccountKeys,
        them: UserId,
        theirs: AccountKeys,
    }

    fn pair() -> Pair {
        Pair {
            me: UserId::new("usr_m"),
            mine: AccountKeys::generate(),
            them: UserId::new("usr_a"),
            theirs: AccountKeys::generate(),
        }
    }

    impl Pair {
        fn served(&self) -> AccountPublicKeys {
            self.theirs.public_keys(inst(), self.them.clone(), 1)
        }

        fn endorsement(&self, body: PersonEndorsement) -> Signed<PersonEndorsement> {
            self.mine.signing_key().endorse(body)
        }

        fn body(&self) -> PersonEndorsement {
            PersonEndorsement {
                instance_id: inst(),
                signer_id: self.me.clone(),
                subject_id: self.them.clone(),
                subject_sign_pubkey: self.theirs.sign_pubkey(),
                endorsed_at_ms: 1,
            }
        }

        fn status(
            &self,
            served: &AccountPublicKeys,
            e: Option<&Signed<PersonEndorsement>>,
        ) -> PersonStatus {
            person_status(
                &inst(),
                &self.me,
                &self.mine.sign_pubkey(),
                &self.them,
                served,
                e,
            )
        }
    }

    #[test]
    fn verified_needs_all_four_rules() {
        let p = pair();
        let served = p.served();
        let e = p.endorsement(p.body());
        assert_eq!(p.status(&served, Some(&e)), PersonStatus::Verified);
        assert!(p.status(&served, Some(&e)).is_verified());
        assert_eq!(p.status(&served, None), PersonStatus::Unverified);

        // Rule 1: signed by someone else (the subject, say), or forged.
        let by_them = p.theirs.signing_key().endorse(p.body());
        assert_eq!(p.status(&served, Some(&by_them)), PersonStatus::Unverified);
        let mut forged = e.clone();
        forged.sig = Signature([0; 64]);
        assert_eq!(p.status(&served, Some(&forged)), PersonStatus::Unverified);

        // Rule 2: another instance, signer or subject, even when signed by me.
        for body in [
            PersonEndorsement {
                instance_id: InstanceId::new("inst_b"),
                ..p.body()
            },
            PersonEndorsement {
                signer_id: UserId::new("usr_x"),
                ..p.body()
            },
            PersonEndorsement {
                subject_id: UserId::new("usr_x"),
                ..p.body()
            },
            PersonEndorsement {
                subject_id: p.me.clone(),
                ..p.body()
            },
        ] {
            let e = p.endorsement(body);
            assert_eq!(p.status(&served, Some(&e)), PersonStatus::Unverified);
        }

        // Rule 3: they replaced their keys since I compared the code.
        let replaced = AccountKeys::generate().public_keys(inst(), p.them.clone(), 2);
        assert_eq!(p.status(&replaced, Some(&e)), PersonStatus::KeysReplaced);

        // Rule 4: an encryption key not bound to the signing key I endorsed.
        let mut unbound = served.clone();
        let stranger = AccountKeys::generate();
        unbound.enc_pubkey = stranger.enc_pubkey();
        unbound.enc_binding = stranger.bind(inst(), p.them.clone(), 1);
        assert_eq!(p.status(&unbound, Some(&e)), PersonStatus::BadKeys);
        assert_eq!(p.status(&unbound, None), PersonStatus::BadKeys);
        // A binding for someone else's account, with their real keys.
        let theirs_elsewhere = p.theirs.public_keys(inst(), UserId::new("usr_x"), 1);
        assert_eq!(p.status(&theirs_elsewhere, Some(&e)), PersonStatus::BadKeys);
    }

    #[test]
    fn manifest_keys_are_checked() {
        let a = AccountKeys::generate();
        let mut m = RecipientManifest {
            format: MANIFEST_FORMAT,
            instance_id: inst(),
            member_id: UserId::new("usr_m"),
            version: 1,
            prev_hash: None,
            issued_at_ms: 1,
            member_enc_pubkey: EncryptionKeypair::generate().public(),
            allies: vec![ManifestAlly {
                ally_id: UserId::new("usr_a"),
                sign_pubkey: a.sign_pubkey(),
                enc_pubkey: a.enc_pubkey(),
                name: "A".into(),
            }],
        };
        assert_eq!(validate_manifest_keys(&m), Ok(()));
        let mut identity = [0; 32];
        identity[0] = 1;
        m.allies[0].sign_pubkey = SignPublicKey(identity);
        assert_eq!(validate_manifest_keys(&m), Err(CryptoError::BadPublicKey));
        m.allies[0].sign_pubkey = a.sign_pubkey();
        m.allies[0].enc_pubkey = EncPublicKey([0; 32]);
        assert_eq!(validate_manifest_keys(&m), Err(CryptoError::BadPublicKey));
        m.allies[0].enc_pubkey = a.enc_pubkey();
        m.member_enc_pubkey = EncPublicKey([0; 32]);
        assert_eq!(validate_manifest_keys(&m), Err(CryptoError::BadPublicKey));
    }
}
