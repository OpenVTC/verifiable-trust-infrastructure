//! Under which other names the gate asks about a request (VTI-APV-001).
//!
//! The names are [`vta_sdk::approvals::same_act`]'s; here each condition is
//! judged on the payload and, for an access entry, on what is stored.
//!
//! **Nothing is said of an entry the caller may not read.** The gate runs before
//! the task judges its caller, and a refusal shows which rules were asked. So the
//! stored entry counts only for a caller `acl/show` would show it to; to any
//! other it is as if there were none, whichever is the case.
//!
//! **What cannot be read counts as doing the other act**: a payload that does not
//! parse, a store that does not answer.
//!
//! **The entry may change between the gate and the write.** What the gate went
//! by ([`Seen`]) goes with the dispatch, and the write asks again under its own
//! lock ([`require_still`]).

use std::sync::{Arc, OnceLock};

use serde_json::Value;
use vta_sdk::approvals::same_act::{SameAct, When};
use vti_common::acl::{AclEntry, Role, derived_capabilities_for_role, get_acl_entry};

use crate::acl::is_acl_entry_auditable;
use crate::auth::AuthClaims;
use crate::error::AppError;
use crate::operations::acl_v0_3::{UpdateBody, adds_rights, update_adds_rights};
use crate::server::AppState;

/// What the gate found of the entry a request writes, where it therefore did
/// not ask about the other act.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Seen {
    /// No entry the caller may read.
    NoEntry,
    /// An entry the change gives no more rights.
    AddsNothing,
}

/// Where the gate leaves what it has [`Seen`] for the dispatch that follows.
pub(crate) type Note = Arc<OnceLock<Seen>>;

tokio::task_local! {
    /// The note of the request the gate is deciding, or whose handler starts.
    pub(crate) static NOTE: Note;
}

/// What the gate noted of the request in whose scope this is asked.
pub(crate) fn noted() -> Option<Seen> {
    NOTE.try_with(|n| n.get().copied()).ok().flatten()
}

/// The rows of the list that apply to this request.
pub(super) async fn applying(
    state: &AppState,
    auth: &AuthClaims,
    type_uri: &str,
    payload: &Value,
) -> Vec<&'static SameAct> {
    let mut out = Vec::new();
    for row in SameAct::of(type_uri) {
        let (applies, seen) = match row.when {
            When::Always => (true, None),
            When::Member(m) => (!matches!(payload.get(m), None | Some(Value::Null)), None),
            When::Flag(m) => (
                !matches!(
                    payload.get(m),
                    None | Some(Value::Null) | Some(Value::Bool(false))
                ),
                None,
            ),
            When::EntryExists => {
                match readable(state, auth, payload.pointer("/entry/subject")).await {
                    Stored::Entry(_) | Stored::Unknown => (true, None),
                    Stored::None => (false, Some(Seen::NoEntry)),
                }
            }
            When::AddsRights => match readable(state, auth, payload.get("subject")).await {
                Stored::Entry(entry) => match UpdateBody::from_payload(payload) {
                    Ok(body) if !update_adds_rights(&entry, &body) => {
                        (false, Some(Seen::AddsNothing))
                    }
                    _ => (true, None),
                },
                Stored::None | Stored::Unknown => (true, None),
            },
            // The role it has is the one stated, or the change is refused.
            When::RaisesRole => (raises(payload), None),
            // A condition this VTA does not know of.
            _ => (true, None),
        };
        if let Some(seen) = seen {
            let _ = NOTE.try_with(|n| n.set(seen));
        }
        if applies {
            out.push(row);
        }
    }
    out
}

/// An access entry, as far as the caller may know of it.
enum Stored {
    Entry(Box<AclEntry>),
    None,
    /// The caller is not one to ask, or there is no answer.
    Unknown,
}

async fn readable(state: &AppState, auth: &AuthClaims, subject: Option<&Value>) -> Stored {
    let Some(subject) = subject.and_then(Value::as_str) else {
        return Stored::Unknown;
    };
    if auth.require_manage().is_err() {
        return Stored::Unknown;
    }
    match get_acl_entry(&state.acl_ks, subject).await {
        Ok(Some(entry)) if is_acl_entry_auditable(auth, &entry) => Stored::Entry(Box::new(entry)),
        Ok(_) => Stored::None,
        Err(_) => Stored::Unknown,
    }
}

/// Whether an `acl/change-role` payload names a role with more rights than the
/// one it says the entry has.
fn raises(payload: &Value) -> bool {
    let role = |m: &str| {
        payload
            .get(m)
            .and_then(Value::as_str)
            .and_then(|r| Role::parse(r).ok())
    };
    match (role("fromRole"), role("toRole")) {
        (Some(from), Some(to)) => role_adds(&from, &to),
        _ => true,
    }
}

/// Whether role `to` may do anything `from` may not.
fn role_adds(from: &Role, to: &Role) -> bool {
    let held = derived_capabilities_for_role(from);
    derived_capabilities_for_role(to)
        .iter()
        .any(|c| !held.contains(c))
}

/// Refuse to write `after` over `before` where that does what the gate did not
/// ask about, because the entry has changed since. Asked with the entry's lock
/// held, on the row the write replaces.
pub(crate) fn require_still(
    seen: Option<Seen>,
    before: &AclEntry,
    after: &AclEntry,
) -> Result<(), AppError> {
    match seen {
        Some(Seen::NoEntry) => Err(AppError::Conflict(format!(
            "{} has an entry, so this grant changes it, and the approval rules were asked about a \
             new one. Nothing was changed; use acl/update",
            before.did
        ))),
        Some(Seen::AddsNothing) if adds_rights(before, after) => Err(AppError::Conflict(format!(
            "the entry of {} changed while this request was decided, and the change would now add \
             rights the approval rules were not asked about. Nothing was changed; send it again",
            before.did
        ))),
        _ => Ok(()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_role_adds_what_the_other_does_not_have() {
        use Role::*;
        for role in [Admin, Initiator, Application, Reader, Monitor] {
            assert!(!role_adds(&role, &role), "{role}");
            assert_eq!(role_adds(&role, &Admin), role != Admin, "{role} to admin");
            assert!(!role_adds(&Admin, &role), "admin to {role}");
        }
        assert!(role_adds(&Application, &Initiator));
        assert!(role_adds(&Reader, &Application));
        assert!(!role_adds(&Initiator, &Reader));
    }
}
