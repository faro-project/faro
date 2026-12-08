//! `account_keys`: each account's one key set (PROTOCOL.md §15.2) with the
//! opaque wrapped copies of its seed (§15.3).
//!
//! An account has at most one **live** row (`revoked_at IS NULL`, a partial
//! unique index). Replacing lost keys (§15.7, [`revoke_live`] then
//! [`insert`]) keeps the old row with its public keys and drops its wrapped
//! copies, so [`keys_at`] can still name the key a message was signed with,
//! and [`last_replacement`] knows when the last replacement was.

use super::parse_col;
use crate::tokens::new_hex_id;
use faro_proto::api::MyKeys;
use faro_proto::keys::{AccountPublicKeys, MemberEncKeyBinding, Signed};
use faro_proto::{EncPublicKey, SignPublicKey, UserId};
use sqlx::{Any, Executor, Row};

/// An account's live keys, as stored.
#[derive(Debug, Clone, PartialEq)]
pub struct AccountKeysRow {
    pub user_id: UserId,
    pub sign_pubkey: SignPublicKey,
    pub enc_pubkey: EncPublicKey,
    pub enc_binding: Signed<MemberEncKeyBinding>,
    /// Opaque to the instance: a JSON object.
    pub wrapped_keys: serde_json::Value,
    pub created_at_ms: i64,
}

impl AccountKeysRow {
    /// The three public fields, as the instance serves them to others.
    pub fn public(&self) -> AccountPublicKeys {
        AccountPublicKeys {
            sign_pubkey: self.sign_pubkey,
            enc_pubkey: self.enc_pubkey,
            enc_binding: self.enc_binding.clone(),
        }
    }

    /// The four fields of `GET /v1/me/keys`.
    pub fn mine(&self) -> MyKeys {
        MyKeys {
            sign_pubkey: self.sign_pubkey,
            enc_pubkey: self.enc_pubkey,
            enc_binding: self.enc_binding.clone(),
            wrapped_keys: self.wrapped_keys.clone(),
        }
    }
}

fn json_col<T: serde::de::DeserializeOwned>(
    row: &sqlx::any::AnyRow,
    col: &str,
) -> Result<T, sqlx::Error> {
    parse_col(row, col, |s| serde_json::from_str(s).ok())
}

/// Read the three public columns (`sign_pubkey`, `enc_pubkey`,
/// `enc_binding_json`, under any prefix) of a joined row, if present. A row
/// whose stored keys don't parse is corrupt and an error.
pub(crate) fn public_from_row(
    r: &sqlx::any::AnyRow,
    sign_col: &str,
    enc_col: &str,
    binding_col: &str,
) -> Result<Option<AccountPublicKeys>, sqlx::Error> {
    let Some(sign) = super::parse_opt_col(r, sign_col, SignPublicKey::from_b64)? else {
        return Ok(None);
    };
    Ok(Some(AccountPublicKeys {
        sign_pubkey: sign,
        enc_pubkey: parse_col(r, enc_col, EncPublicKey::from_b64)?,
        enc_binding: json_col(r, binding_col)?,
    }))
}

/// Store `keys` as `user`'s live keys. The caller has checked, in the same
/// write transaction, that the account has none. A key another row already
/// holds (any account's, replaced ones included) surfaces as a unique
/// violation.
pub async fn insert<'e>(
    e: impl Executor<'e, Database = Any>,
    user: &UserId,
    keys: &MyKeys,
    now_ms: i64,
) -> Result<(), sqlx::Error> {
    let binding =
        serde_json::to_string(&keys.enc_binding).map_err(|e| sqlx::Error::Encode(Box::new(e)))?;
    sqlx::query(
        "INSERT INTO account_keys (id, user_id, sign_pubkey, enc_pubkey, enc_binding_json,
                                   wrapped_keys, created_at, updated_at)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $7)",
    )
    .bind(new_hex_id())
    .bind(user.as_str())
    .bind(keys.sign_pubkey.to_b64())
    .bind(keys.enc_pubkey.to_b64())
    .bind(binding)
    .bind(keys.wrapped_keys.to_string())
    .bind(now_ms)
    .execute(e)
    .await?;
    Ok(())
}

/// `user`'s live keys, with the wrapped copies.
pub async fn get<'e>(
    e: impl Executor<'e, Database = Any>,
    user: &UserId,
) -> Result<Option<AccountKeysRow>, sqlx::Error> {
    let Some(row) = sqlx::query(
        "SELECT user_id, sign_pubkey, enc_pubkey, enc_binding_json, wrapped_keys, created_at
         FROM account_keys WHERE user_id = $1 AND revoked_at IS NULL",
    )
    .bind(user.as_str())
    .fetch_optional(e)
    .await?
    else {
        return Ok(None);
    };
    Ok(Some(AccountKeysRow {
        user_id: UserId::new(row.try_get::<String, _>("user_id")?),
        sign_pubkey: parse_col(&row, "sign_pubkey", SignPublicKey::from_b64)?,
        enc_pubkey: parse_col(&row, "enc_pubkey", EncPublicKey::from_b64)?,
        enc_binding: json_col(&row, "enc_binding_json")?,
        wrapped_keys: json_col(&row, "wrapped_keys")?,
        created_at_ms: row.try_get("created_at")?,
    }))
}

/// `user`'s live public keys, as served to anyone else.
pub async fn public_keys<'e>(
    e: impl Executor<'e, Database = Any>,
    user: &UserId,
) -> Result<Option<AccountPublicKeys>, sqlx::Error> {
    let Some(row) = sqlx::query(
        "SELECT sign_pubkey, enc_pubkey, enc_binding_json FROM account_keys
         WHERE user_id = $1 AND revoked_at IS NULL",
    )
    .bind(user.as_str())
    .fetch_optional(e)
    .await?
    else {
        return Ok(None);
    };
    public_from_row(&row, "sign_pubkey", "enc_pubkey", "enc_binding_json")
}

/// The public keys that were `user`'s at `at_ms`: the latest made at or
/// before then (revoked since or not). A message is served with the keys
/// its author held when it arrived, which signed it.
pub async fn keys_at<'e>(
    e: impl Executor<'e, Database = Any>,
    user: &UserId,
    at_ms: i64,
) -> Result<Option<AccountPublicKeys>, sqlx::Error> {
    let Some(row) = sqlx::query(
        "SELECT sign_pubkey, enc_pubkey, enc_binding_json FROM account_keys
         WHERE user_id = $1 AND created_at <= $2
         ORDER BY created_at DESC, (CASE WHEN revoked_at IS NULL THEN 0 ELSE 1 END)
         LIMIT 1",
    )
    .bind(user.as_str())
    .bind(at_ms)
    .fetch_optional(e)
    .await?
    else {
        return Ok(None);
    };
    public_from_row(&row, "sign_pubkey", "enc_pubkey", "enc_binding_json")
}

/// Just the live signing key.
pub async fn sign_pubkey<'e>(
    e: impl Executor<'e, Database = Any>,
    user: &UserId,
) -> Result<Option<SignPublicKey>, sqlx::Error> {
    let Some(row) = sqlx::query(
        "SELECT sign_pubkey FROM account_keys WHERE user_id = $1 AND revoked_at IS NULL",
    )
    .bind(user.as_str())
    .fetch_optional(e)
    .await?
    else {
        return Ok(None);
    };
    parse_col(&row, "sign_pubkey", SignPublicKey::from_b64).map(Some)
}

/// Whether `user` has live keys.
pub async fn has_keys<'e>(
    e: impl Executor<'e, Database = Any>,
    user: &UserId,
) -> Result<bool, sqlx::Error> {
    Ok(sign_pubkey(e, user).await?.is_some())
}

/// Replace the wrapped copies of `user`'s live keys, whose signing key is
/// `sign_pubkey`, if the change is newer than the last one (`updated_at`).
/// False if there are no such keys or the change is not newer.
pub async fn update_wrapped<'e>(
    e: impl Executor<'e, Database = Any>,
    user: &UserId,
    sign_pubkey: &SignPublicKey,
    wrapped_keys: &serde_json::Value,
    issued_at_ms: i64,
) -> Result<bool, sqlx::Error> {
    let r = sqlx::query(
        "UPDATE account_keys SET wrapped_keys = $1, updated_at = $2
         WHERE user_id = $3 AND sign_pubkey = $4 AND revoked_at IS NULL AND updated_at < $2",
    )
    .bind(wrapped_keys.to_string())
    .bind(issued_at_ms)
    .bind(user.as_str())
    .bind(sign_pubkey.to_b64())
    .execute(e)
    .await?;
    Ok(r.rows_affected() == 1)
}

/// Mark `user`'s live keys revoked and drop their wrapped copies: nobody is
/// to open them from this instance again (§15.7 step 1). The public keys
/// stay. False if there were no live keys.
pub async fn revoke_live<'e>(
    e: impl Executor<'e, Database = Any>,
    user: &UserId,
    now_ms: i64,
) -> Result<bool, sqlx::Error> {
    let r = sqlx::query(
        "UPDATE account_keys SET revoked_at = $1, wrapped_keys = '{}'
         WHERE user_id = $2 AND revoked_at IS NULL",
    )
    .bind(now_ms)
    .bind(user.as_str())
    .execute(e)
    .await?;
    Ok(r.rows_affected() == 1)
}

/// When `user` last replaced their keys, if they ever did.
pub async fn last_replacement<'e>(
    e: impl Executor<'e, Database = Any>,
    user: &UserId,
) -> Result<Option<i64>, sqlx::Error> {
    sqlx::query("SELECT MAX(revoked_at) AS at FROM account_keys WHERE user_id = $1")
        .bind(user.as_str())
        .fetch_one(e)
        .await?
        .try_get("at")
}
