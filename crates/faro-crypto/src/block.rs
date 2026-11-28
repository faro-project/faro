//! Device inbox keys and sealed block lists (docs/BLOCKING.md §6,
//! PROTOCOL.md §12).
//!
//! * [`verify_inbox_key`]: whether a browser may seal to a device's inbox
//!   key. The key must be signed by the device key the member endorsed.
//! * [`seal_block_list`]: seal a member-signed list to its readers (the
//!   browser does this in the web app; this is the reference).
//! * [`open_block_list`]: open, check and verify a sealed list, as a device
//!   (with its inbox key) or the member (with their own key) reads it.

use crate::keycheck::validate_enc_pubkey;
use crate::seal::{open_item, seal_item, EncryptionKeypair, Recipient};
use crate::sign::{verify_signed, SignedBytes};
use crate::CryptoError;
use faro_proto::block::{block_list_aad, BlockList, DeviceInboxKey, SealedBlockList};
use faro_proto::keys::{DeviceEndorsement, Signed};
use faro_proto::{EncPublicKey, InstanceId, SignPublicKey, UserId};

impl SignedBytes for DeviceInboxKey {
    fn signed_bytes(&self) -> Vec<u8> {
        self.signing_bytes()
    }
}

impl SignedBytes for BlockList {
    fn signed_bytes(&self) -> Vec<u8> {
        self.signing_bytes()
    }
}

fn invalid(e: impl std::fmt::Display) -> CryptoError {
    CryptoError::Invalid(e.to_string())
}

/// Check a device's inbox key before sealing to it, and return the key.
///
/// The endorsement must verify under the member's signing key `member` (the
/// one the reader trusts), and the inbox key must name the same instance,
/// member and device, verify under the endorsed `device_sign_pubkey`, and
/// not be a small-order point. The instance holds neither key, so it can't
/// substitute an inbox key of its own.
pub fn verify_inbox_key(
    member: &SignPublicKey,
    endorsement: &Signed<DeviceEndorsement>,
    inbox_key: &Signed<DeviceInboxKey>,
) -> Result<EncPublicKey, CryptoError> {
    inbox_key.body.validate().map_err(invalid)?;
    verify_signed(member, endorsement)?;
    let (e, k) = (&endorsement.body, &inbox_key.body);
    if k.instance_id != e.instance_id || k.member_id != e.member_id || k.device_id != e.device_id {
        return Err(invalid(
            "the inbox key names another instance, member or device",
        ));
    }
    verify_signed(&e.device_sign_pubkey, inbox_key)?;
    validate_enc_pubkey(&k.inbox_pubkey)?;
    Ok(k.inbox_pubkey)
}

/// Seal a member-signed list to `recipients`: every approved device's inbox
/// key (recipient `faro_proto::block::device_recipient`) and the member's
/// own encryption key. The list must pass `validate`; its signature is the
/// caller's (it is sealed as given).
pub fn seal_block_list(
    list: &Signed<BlockList>,
    recipients: &[Recipient],
) -> Result<SealedBlockList, CryptoError> {
    let l = &list.body;
    l.validate().map_err(invalid)?;
    let plaintext = zeroize::Zeroizing::new(serde_json::to_vec(list).map_err(invalid)?);
    let aad = block_list_aad(&l.instance_id, &l.member_id, l.version);
    let sealed = SealedBlockList {
        version: l.version,
        prev_hash: l.prev_hash,
        hash: l.hash(),
        item: seal_item(&plaintext, &aad, recipients)?,
    };
    sealed.validate().map_err(invalid)?;
    Ok(sealed)
}

/// Open a sealed list as `me` (a device's `device_recipient` id with its
/// inbox keypair, or the member's id with their encryption keypair), and
/// return the signed list once all of these hold, in order:
///
/// 1. the sealed form passes `SealedBlockList::validate`;
/// 2. it opens under the AAD for `instance`, `member` and its version;
/// 3. the plaintext is a `Signed<BlockList>` that passes `validate` (before
///    the signature, to bound the work);
/// 4. its signature verifies under `member_sign` (the member key the device
///    pinned at enrollment);
/// 5. it names `instance` and `member`, and its version, `prev_hash` and
///    hash are the ones the sealed form claims.
///
/// What it doesn't check is the device's checkpoint: whether this version
/// is newer than the one it holds, and links to it. That is the caller's.
pub fn open_block_list(
    sealed: &SealedBlockList,
    instance: &InstanceId,
    member: &UserId,
    member_sign: &SignPublicKey,
    me: &UserId,
    keypair: &EncryptionKeypair,
) -> Result<Signed<BlockList>, CryptoError> {
    sealed.validate().map_err(invalid)?;
    let aad = block_list_aad(instance, member, sealed.version);
    let plaintext = open_item(&sealed.item, &aad, me, keypair)?;
    let list: Signed<BlockList> = serde_json::from_slice(&plaintext).map_err(invalid)?;
    list.body.validate().map_err(invalid)?;
    verify_signed(member_sign, &list)?;
    let l = &list.body;
    if &l.instance_id != instance || &l.member_id != member {
        return Err(invalid("the block list names another instance or member"));
    }
    if l.reference() != sealed.reference() || l.prev_hash != sealed.prev_hash {
        return Err(invalid(
            "the block list is not the version the instance labelled it",
        ));
    }
    Ok(list)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::SigningKey;
    use faro_proto::block::device_recipient;
    use faro_proto::keys::ManifestRef;
    use faro_proto::{DeviceId, Hash32};

    fn ids() -> (InstanceId, UserId, DeviceId) {
        (
            InstanceId::new("inst_a"),
            UserId::new("usr_m"),
            DeviceId::new("dev_d"),
        )
    }

    fn endorsement(member: &SigningKey, device: &SigningKey) -> Signed<DeviceEndorsement> {
        let (i, m, d) = ids();
        member.endorse(DeviceEndorsement {
            instance_id: i,
            member_id: m,
            device_id: d,
            device_sign_pubkey: device.public(),
            endorsed_at_ms: 1,
            min_manifest: ManifestRef {
                version: 1,
                hash: Hash32::ZERO,
            },
        })
    }

    fn inbox(device: &SigningKey, key: EncPublicKey) -> Signed<DeviceInboxKey> {
        let (i, m, d) = ids();
        device.endorse(DeviceInboxKey {
            instance_id: i,
            member_id: m,
            device_id: d,
            inbox_pubkey: key,
            created_at_ms: 2,
        })
    }

    #[test]
    fn inbox_keys_must_be_signed_by_the_endorsed_device() {
        let (member, device) = (SigningKey::generate(), SigningKey::generate());
        let kp = EncryptionKeypair::generate();
        let e = endorsement(&member, &device);
        let k = inbox(&device, kp.public());
        assert_eq!(
            verify_inbox_key(&member.public(), &e, &k).unwrap(),
            kp.public()
        );
        // Signed by anyone else (the instance), it is refused.
        let forged = inbox(&SigningKey::generate(), kp.public());
        assert_eq!(
            verify_inbox_key(&member.public(), &e, &forged),
            Err(CryptoError::BadSignature)
        );
        // So is an endorsement the member didn't sign.
        let other = endorsement(&SigningKey::generate(), &device);
        assert_eq!(
            verify_inbox_key(&member.public(), &other, &k),
            Err(CryptoError::BadSignature)
        );
        // Or a key for another device.
        let mut moved = k.body.clone();
        moved.device_id = DeviceId::new("dev_e");
        let moved = device.endorse(moved);
        assert!(matches!(
            verify_inbox_key(&member.public(), &e, &moved),
            Err(CryptoError::Invalid(_))
        ));
        // Or a small-order key.
        let weak = inbox(&device, EncPublicKey([0; 32]));
        assert_eq!(
            verify_inbox_key(&member.public(), &e, &weak),
            Err(CryptoError::BadPublicKey)
        );
    }

    fn list(version: u64, prev: Hash32) -> BlockList {
        let (i, m, _) = ids();
        BlockList {
            instance_id: i,
            member_id: m,
            version,
            prev_hash: prev,
            issued_at_ms: 3,
            delay_secs: 3600,
            categories: vec!["adult".into()],
            sites: vec!["example.com".into()],
            allowed: vec![],
        }
    }

    #[test]
    fn sealed_lists_open_for_each_reader_and_nobody_else() {
        let (i, m, d) = ids();
        let member = SigningKey::generate();
        let (inbox_kp, member_kp) = (EncryptionKeypair::generate(), EncryptionKeypair::generate());
        let signed = member.endorse(list(2, Hash32([1; 32])));
        let readers = [
            Recipient {
                user_id: device_recipient(&d),
                pubkey: inbox_kp.public(),
            },
            Recipient {
                user_id: m.clone(),
                pubkey: member_kp.public(),
            },
        ];
        let sealed = seal_block_list(&signed, &readers).unwrap();
        assert_eq!(sealed.reference(), signed.body.reference());
        let open = |s: &SealedBlockList, me: &UserId, kp: &EncryptionKeypair| {
            open_block_list(s, &i, &m, &member.public(), me, kp)
        };
        assert_eq!(
            open(&sealed, &device_recipient(&d), &inbox_kp).unwrap(),
            signed
        );
        assert_eq!(open(&sealed, &m, &member_kp).unwrap(), signed);
        assert!(open(&sealed, &UserId::new("dev_e"), &inbox_kp).is_err());
        assert!(open(&sealed, &m, &EncryptionKeypair::generate()).is_err());

        // Relabelled by the instance: another version's AAD doesn't open,
        // and a changed hash or link doesn't match the signed list.
        let mut relabelled = sealed.clone();
        relabelled.version = 3;
        assert!(open(&relabelled, &m, &member_kp).is_err());
        let mut relabelled = sealed.clone();
        relabelled.hash = Hash32([7; 32]);
        assert!(matches!(
            open(&relabelled, &m, &member_kp),
            Err(CryptoError::Invalid(_))
        ));
        let mut relabelled = sealed.clone();
        relabelled.prev_hash = Hash32([7; 32]);
        assert!(matches!(
            open(&relabelled, &m, &member_kp),
            Err(CryptoError::Invalid(_))
        ));
        // For another member, or signed by another key, it is refused.
        assert!(open_block_list(
            &sealed,
            &i,
            &UserId::new("usr_n"),
            &member.public(),
            &m,
            &member_kp
        )
        .is_err());
        let forged = seal_block_list(
            &SigningKey::generate().endorse(list(2, Hash32([1; 32]))),
            &readers,
        )
        .unwrap();
        assert_eq!(
            open(&forged, &m, &member_kp),
            Err(CryptoError::BadSignature)
        );
        // An invalid list is never sealed.
        let mut bad = list(1, Hash32::ZERO);
        bad.sites = vec!["Example.com".into()];
        assert!(seal_block_list(&member.endorse(bad), &readers).is_err());
    }
}
