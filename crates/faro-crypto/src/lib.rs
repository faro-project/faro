//! # faro-crypto
//!
//! All cryptography Faro uses (ARCHITECTURE.md §5.1), behind a small API:
//!
//! | Purpose | Primitive |
//! |---|---|
//! | Account keys from one seed (PROTOCOL.md §4.3) | `BLAKE3-derive-key` |
//! | Device / account / instance signing | Ed25519 (`ed25519-dalek`, strict verification) |
//! | Account encryption keys | X25519 |
//! | Per-item content encryption | XChaCha20-Poly1305 with a random content key (CK) |
//! | Key wrap to each recipient, key transfers | `crypto_box_seal` (libsodium-compatible sealed box) |
//! | Passphrase / recovery-code wrapping | Argon2id → XChaCha20-Poly1305 |
//! | Passkey copies | `BLAKE3-derive-key` of the PRF output → XChaCha20-Poly1305 |
//! | Link secrets and link proofs (PROTOCOL.md §5.3) | keyed BLAKE3 |
//! | Hashing | BLAKE3 |
//!
//! Sealed boxes and Argon2id (p = 1) are byte-compatible with libsodium. The
//! web app has a TypeScript port of what browsers need (`web/src/lib/crypto`,
//! pure JS, since the page CSP has no `'wasm-unsafe-eval'`), held to this
//! crate by the shared vectors in `tests/data/web-vectors.json`.

mod account;
mod block;
pub mod chain;
mod group;
mod keycheck;
mod link_proof;
mod passphrase;
pub mod roster;
mod seal;
mod sign;
mod transfer;
mod wrapped;

pub use account::{
    person_status, validate_manifest_keys, verify_account_keys, AccountKeys, AccountSeed,
    PersonStatus, ACCOUNT_ENC_KEY_CONTEXT, ACCOUNT_SIGN_KEY_CONTEXT,
};
pub use block::{
    open_block_list, open_block_list_with_screen, seal_block_list, seal_block_list_with_screen,
    verify_inbox_key,
};
pub use chain::{verify_chain, verify_next, ChainError, ChainHead, Link};
pub use group::{
    open_group_message, open_group_message_with_epoch, seal_group_message,
    seal_group_message_to_epoch, verify_group_message,
};
pub use keycheck::{is_weak_x25519, validate_enc_pubkey, validate_sign_pubkey};
pub use link_proof::{
    make_link_secret, verify_enroll_proof, verify_invite_proof, LinkProofStatus, LinkPurpose,
    LinkSecret, ENROLL_PROOF_GRACE_MS, INVITE_PROOF_GRACE_MS, LINK_PROOF_ROOT_CONTEXT,
};
pub use passphrase::{
    generate_recovery_code, normalize_recovery_code, passphrase_bytes, unwrap_secret,
    unwrap_with_passphrase, wrap_secret, KdfParams, WrappedSecret,
};
pub use seal::{open_item, seal_item, seal_to, EncryptionKeypair, Recipient};
pub use sign::{verify, verify_item, verify_signed, SignedBytes, SigningKey};
pub use transfer::{
    check_digits_match, generate_check_digits, key_transfer_id, open_key_transfer,
    seal_key_transfer, OpenedKeyTransfer, CHECK_DIGITS_LEN, KEY_TRANSFER_ID_CONTEXT,
};
pub use wrapped::{
    passkey_copy_aad, PasskeyCopy, WrappedKeys, MAX_CREDENTIAL_ID_BYTES, MAX_PASSKEY_COPIES,
    MAX_PASSKEY_LABEL_CHARS, PASSKEY_COPY_KEY_CONTEXT, WRAPPED_KEYS_VERSION,
};

pub use zeroize::Zeroizing;

/// Errors from this crate. Deliberately coarse: callers must not be able to
/// distinguish *why* a decryption failed.
#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum CryptoError {
    #[error("signature verification failed")]
    BadSignature,
    #[error("invalid public key")]
    BadPublicKey,
    #[error("decryption failed")]
    Decrypt,
    #[error("no envelope for this recipient")]
    NoEnvelope,
    #[error("encryption failed")]
    Encrypt,
    #[error("unsupported algorithm or parameters: {0}")]
    Unsupported(String),
    #[error("key derivation failed")]
    Kdf,
    #[error("invalid structure: {0}")]
    Invalid(String),
    /// An opened seed derives other keys than the ones stored for the
    /// account (PROTOCOL.md §4.3).
    #[error("the keys don't match the stored public keys")]
    KeyMismatch,
}

/// Fill a fixed-size array from the OS CSPRNG.
pub fn random_bytes<const N: usize>() -> [u8; N] {
    use rand_core::RngCore;
    let mut b = [0u8; N];
    rand_core::OsRng.fill_bytes(&mut b);
    b
}

/// BLAKE3 convenience re-export.
pub fn hash(bytes: &[u8]) -> faro_proto::Hash32 {
    faro_proto::Hash32::of(bytes)
}
