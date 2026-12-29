//! How long a DID a `rooms/*` task version can carry (trust-tasks-tf #1541, #1552).
//!
//! The rooms versions before #1552 bound every DID member — `member`, `host`, `principal`,
//! `author`, `createdBy`, `subject` — at 2,048 characters, which an ML-DSA-65 (up to 2,678)
//! or ML-DSA-87 (up to 3,552) `did:key` exceeds. The versions #1552 published raise each to
//! 4,096. A request is held to the bound of the version it names by the spine
//! (`validate_payload`); a member the VTA resolves itself, and a member it lists, are held
//! to it here, so an older version is never answered with a DID its schema cannot carry.

use serde_json::Value;
use trust_tasks_rs::{RejectReason, TrustTask};

use super::TrustTaskOutcome;
use super::helpers::reject_with;

/// A DID member of the rooms versions trust-tasks-tf #1552 published (`rooms/_shared/0.4`,
/// `keys/act/0.13`, `keys/list/0.4`, …): 4,096 characters, which every `did:key` fits.
pub(crate) const ROOM_DID_MAX_CHARS: usize = 4096;

/// A DID member of the rooms versions before #1552: 2,048 characters.
pub(crate) const ROOM_DID_MAX_CHARS_BEFORE_1552: usize = 2048;

/// Whether `type_uri` (a `#response` suffix aside) is one of the `rooms/*` versions
/// trust-tasks-tf #1552 published, whose DID members admit [`ROOM_DID_MAX_CHARS`].
pub(crate) fn published_by_1552(type_uri: &str) -> bool {
    use vta_sdk::trust_tasks as t;
    matches!(
        type_uri.split('#').next(),
        Some(
            t::TASK_ROOMS_KEYS_READ_0_4
                | t::TASK_ROOMS_KEYS_BROWSE_0_7
                | t::TASK_ROOMS_KEYS_ACT_0_13
                | t::TASK_ROOMS_KEYS_WATCH_0_3
                | t::TASK_ROOMS_KEYS_CHANGED_0_2
                | t::TASK_ROOMS_KEYS_LIST_0_4
                | t::TASK_ROOMS_KEYS_LABEL_0_2
                | t::TASK_ROOMS_KEYS_READ_MARKER_SET_0_2
                | t::TASK_ROOMS_KEYS_READ_MARKER_MOVED_0_2
                | t::TASK_ROOMS_KEYS_PROFILE_READ_0_2
                | t::TASK_ROOMS_KEYS_PROFILE_WRITE_0_2
                | t::TASK_ROOMS_OWNER_GROUP_CREATE_0_2
                | t::TASK_ROOMS_OWNER_GROUP_ADD_0_4
                | t::TASK_ROOMS_OWNER_GROUP_REMOVE_0_5
                | t::TASK_ROOMS_OWNER_REVOKE_0_2
                | t::TASK_ROOMS_OWNER_GROUP_RENEW_0_3
        )
    )
}

/// Whether `did` fits a DID member bounded at `max` characters.
pub(crate) fn fits(did: &str, max: usize) -> bool {
    did.chars().count() <= max
}

/// The refusal for a member this version cannot name: the VTA resolved it, the request did
/// not name it, and the version's response bounds it below its length. Made before anything
/// is signed or sent; `newer` names the version that carries it.
pub(super) fn refuse_too_long(
    doc: &TrustTask<Value>,
    what: &str,
    did: &str,
    max: usize,
    newer: &str,
) -> TrustTaskOutcome {
    reject_with(
        doc,
        RejectReason::TaskFailed {
            reason: format!(
                "the {what} is a DID of {} characters, longer than the {max} this version \
                 admits; ask {newer}",
                did.chars().count()
            ),
            details: None,
        },
    )
}

/// An ML-DSA-87 `did:key` (a fixed seed): the longest DID a key type that signs makes, and
/// longer than the 2,048 characters the rooms versions before #1552 admit.
#[cfg(test)]
pub(crate) fn ml_dsa_87_did_key() -> String {
    use vta_signing::Signer as _;
    let key =
        vta_signing::SigningSecret::ml_dsa_from_seed(vta_signing::Algorithm::MlDsa87, &[7; 32])
            .expect("an ML-DSA-87 key")
            .public_key();
    format!("did:key:{}", key.to_multibase())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn member_max_length(uri: &str) -> u64 {
        let schema: Value =
            serde_json::from_str(vti_specs::schema_index::schema_for(uri).expect("pinned"))
                .expect("a schema");
        schema
            .pointer("/properties/member/maxLength")
            .and_then(Value::as_u64)
            .unwrap_or_else(|| panic!("{uri}: no member bound"))
    }

    /// The constants are the pinned schemas' bounds: `rooms/keys/label` 0.1's and 0.2's
    /// `member`.
    #[test]
    fn room_did_bounds_are_the_pinned_schemas() {
        #[allow(deprecated)] // the superseded version is the one whose bound is checked
        let before = vta_sdk::trust_tasks::TASK_ROOMS_KEYS_LABEL_0_1;
        assert_eq!(
            member_max_length(before),
            ROOM_DID_MAX_CHARS_BEFORE_1552 as u64
        );
        assert_eq!(
            member_max_length(vta_sdk::trust_tasks::TASK_ROOMS_KEYS_LABEL_0_2),
            ROOM_DID_MAX_CHARS as u64
        );
    }

    /// An ML-DSA-87 `did:key` — what #1552 raised the bounds for — fits the new versions
    /// and not the old.
    #[test]
    fn an_ml_dsa_87_did_key_fits_only_the_1552_versions() {
        let did = ml_dsa_87_did_key();
        assert!(fits(&did, ROOM_DID_MAX_CHARS));
        assert!(!fits(&did, ROOM_DID_MAX_CHARS_BEFORE_1552));
        assert!(published_by_1552(
            vta_sdk::trust_tasks::TASK_ROOMS_KEYS_LABEL_0_2
        ));
        #[allow(deprecated)] // the superseded version
        let before = vta_sdk::trust_tasks::TASK_ROOMS_KEYS_LABEL_0_1;
        assert!(!published_by_1552(before));
    }
}
