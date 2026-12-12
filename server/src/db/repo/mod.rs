//! Repository functions: all SQL lives here, grouped by table.
//!
//! Handlers never build SQL themselves; they call these functions inside a
//! transaction (`&mut *tx`) or directly on the pool.

pub mod account_keys;
pub mod admin_log;
pub mod alerts;
pub mod allies;
pub mod auth_tokens;
pub mod block_lists;
pub mod branding;
pub mod deletion;
pub mod device_inbox_keys;
pub mod devices;
pub mod endorsements;
pub mod enroll_codes;
pub mod events;
pub mod feed;
pub mod feed_notes;
pub mod group_listing;
pub mod group_messages;
pub mod group_notices;
pub mod group_posts;
pub mod group_roster;
pub mod group_sharing;
pub mod groups;
pub mod instance;
pub mod invites;
pub mod key_transfers;
pub mod liveness;
pub mod manifests;
pub mod notifications;
pub mod proposals;
pub mod push;
pub mod reports;
pub mod sessions;
pub mod stats;
pub mod uptime;
pub mod users;
pub mod worker_status;

use sqlx::any::AnyRow;
use sqlx::Row;

/// Decode a TEXT column through a parser, mapping failure to a decode error
/// (only reachable through database corruption or a buggy migration).
pub(crate) fn parse_col<T>(
    row: &AnyRow,
    col: &str,
    parse: impl FnOnce(&str) -> Option<T>,
) -> Result<T, sqlx::Error> {
    let s: String = row.try_get(col)?;
    parse(&s).ok_or_else(|| sqlx::Error::Decode(format!("invalid value in column {col}").into()))
}

/// Like [`parse_col`] for a nullable column.
pub(crate) fn parse_opt_col<T>(
    row: &AnyRow,
    col: &str,
    parse: impl FnOnce(&str) -> Option<T>,
) -> Result<Option<T>, sqlx::Error> {
    let s: Option<String> = row.try_get(col)?;
    match s {
        None => Ok(None),
        Some(s) => parse(&s)
            .map(Some)
            .ok_or_else(|| sqlx::Error::Decode(format!("invalid value in column {col}").into())),
    }
}

/// The `LIKE` pattern for "contains `q`", for a search box: trimmed and
/// lowercased (compare it with a `LOWER(…)` column), with `%`, `_` and `\`
/// taken literally. Use it with `LIKE $n ESCAPE '\'`.
pub(crate) fn contains_pattern(q: &str) -> String {
    let mut out = String::from("%");
    for c in q.trim().to_lowercase().chars() {
        if matches!(c, '%' | '_' | '\\') {
            out.push('\\');
        }
        out.push(c);
    }
    out.push('%');
    out
}

/// Whether an error is a UNIQUE / PRIMARY KEY violation.
pub fn is_unique_violation(e: &sqlx::Error) -> bool {
    matches!(e, sqlx::Error::Database(d) if d.is_unique_violation())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_search_is_trimmed_lowercased_and_literal() {
        assert_eq!(contains_pattern("  Sam "), "%sam%");
        assert_eq!(contains_pattern(""), "%%");
        assert_eq!(contains_pattern("100%"), "%100\\%%");
        assert_eq!(contains_pattern("a_b"), "%a\\_b%");
        assert_eq!(contains_pattern("c:\\d"), "%c:\\\\d%");
        assert_eq!(contains_pattern("ÉLAN"), "%élan%");
    }
}
