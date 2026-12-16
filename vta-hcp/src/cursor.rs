//! Paging cursors for the governance reads (task A6; HCP 9.5; the suite's
//! `hcp/audit/read` "Rules carried from HCP", Cursors, and question 3).
//!
//! A cursor is a **server-side handle**: a random 128-bit token naming a row
//! in `hcp_audit_index` (`cur:<token>`) that holds the position to continue
//! from, the filters it was issued for, the task, who it was issued to and
//! when it lapses. So:
//!
//! - it is opaque and encodes no credential, entry content, log size or
//!   position (a bare offset or sequence number is forbidden);
//! - it stays valid for [`CURSOR_LIFETIME`] (at least the 300 seconds HCP 9.5
//!   asks), and is then refused;
//! - a cursor the provider did not issue, one past its validity, one sent with
//!   different filters, to the other task, or by anyone but the Management
//!   Client it was issued to is `malformedRequest`.
//!
//! The rows live beside the index, which is excluded from backup: a restore
//! forgets every cursor, and a client starts again from the first page.
//! Lapsed rows are swept whenever a cursor is issued.

use serde::{Deserialize, Serialize};
use std::time::{Duration, SystemTime};

use crate::ctx::{HcpCtx, ManagementAuthority, Vid};
use crate::error::HcpError;

/// How long an issued cursor stays valid (HCP 9.5: at least 300 seconds).
pub const CURSOR_LIFETIME: Duration = Duration::from_secs(15 * 60);

/// The `message` refusing a cursor that cannot be honoured, whatever the
/// reason (HCP 9.5; `hcp/audit/read` "Errors").
pub const CURSOR_REFUSED: &str = "the cursor was not issued for this request, or it has expired";

const PREFIX: &str = "cur:";

/// Which read a cursor pages.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) enum Pager {
    /// `hcp/audit/read`.
    Audit,
    /// `hcp/disclosures/summary`.
    Summary,
    /// `hcp/grants/list`.
    Grants,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct CursorRow {
    pager: Pager,
    filters: String,
    after: String,
    issued_to: Vid,
    #[serde(with = "affinidi_time::serde_rfc3339")]
    expires_at: SystemTime,
}

/// The position `cursor` continues from, if it was issued by this provider
/// to `by`, for `pager` and exactly `filters`, and has not lapsed.
pub(crate) async fn resume(
    ctx: &HcpCtx<'_>,
    by: &ManagementAuthority,
    pager: Pager,
    filters: &str,
    cursor: &str,
) -> Result<String, HcpError> {
    let refused = HcpError::Malformed(CURSOR_REFUSED);
    // A token is 32 lowercase hex digits; anything else was never issued.
    if cursor.len() != 32 || !cursor.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(refused);
    }
    let Some(row) = ctx
        .stores()
        .audit_index()
        .get::<CursorRow>(format!("{PREFIX}{cursor}"))
        .await?
    else {
        return Err(refused);
    };
    if row.pager != pager
        || row.filters != filters
        || &row.issued_to != by.admin()
        || ctx.now() >= row.expires_at
    {
        return Err(refused);
    }
    Ok(row.after)
}

/// Issue a cursor continuing after `after`, for `pager` and `filters`, to
/// `by`; sweep the lapsed ones first.
pub(crate) async fn issue(
    ctx: &HcpCtx<'_>,
    by: &ManagementAuthority,
    pager: Pager,
    filters: &str,
    after: String,
) -> Result<String, HcpError> {
    let index = ctx.stores().audit_index();
    for (key, raw) in index.prefix_iter_raw(PREFIX).await? {
        let lapsed =
            serde_json::from_slice::<CursorRow>(&raw).map_or(true, |r| ctx.now() >= r.expires_at);
        if lapsed {
            index.remove(key).await?;
        }
    }
    let mut bytes = [0u8; 16];
    rand::fill(&mut bytes[..]);
    let token = hex::encode(bytes);
    index
        .insert(
            format!("{PREFIX}{token}"),
            &CursorRow {
                pager,
                filters: filters.to_owned(),
                after,
                issued_to: by.admin().clone(),
                expires_at: crate::clock::add(ctx.now(), CURSOR_LIFETIME),
            },
        )
        .await?;
    Ok(token)
}

#[cfg(test)]
mod stored_form_tests {
    use super::CursorRow;

    /// A `cur:` row as chrono's serde wrote it reads and is written the same.
    #[test]
    fn a_cursor_row_reads_and_writes_as_chrono_wrote_it() {
        let json = r#"{"pager":"audit","filters":"{}","after":"ev:1","issuedTo":"did:key:z6MkAdmin","expiresAt":"2026-12-16T09:45:15.123456789Z"}"#;
        let row: CursorRow = serde_json::from_str(json).unwrap();
        assert_eq!(serde_json::to_string(&row).unwrap(), json);
    }
}
