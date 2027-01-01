//! The communities this VTA signed a request to join, and as which DID.
//!
//! The holder asked for these memberships, so the membership and role
//! credentials that such a community sends about that DID count as ones the
//! holder accepted, while the request or the membership stands
//! (`vta-service`'s `operations::accepted_credentials`). Keyed
//! `joined:<community DID>\0<applicant DID>`, in the vault keyspace beside the
//! credentials it speaks of.

use serde::{Deserialize, Serialize};
use vti_common::error::AppError;
use vti_common::store::KeyspaceHandle;

/// What is known of one request.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Join {
    /// The context the applicant's DID is held in.
    #[serde(default)]
    pub context_id: Option<String>,
    /// When it was last asked for, in Unix seconds; `None` once a membership
    /// credential has answered.
    #[serde(default)]
    pub asked_at: Option<i64>,
    /// The vault id of the membership credential that answered last.
    #[serde(default)]
    pub membership: Option<String>,
}

fn join_key(community: &str, applicant: &str) -> Vec<u8> {
    // NUL occurs in no DID, so the two cannot run into each other.
    format!("joined:{community}\0{applicant}").into_bytes()
}

pub async fn get(
    vault: &KeyspaceHandle,
    community: &str,
    applicant: &str,
) -> Result<Option<Join>, AppError> {
    vault.get(join_key(community, applicant)).await
}

pub async fn put(
    vault: &KeyspaceHandle,
    community: &str,
    applicant: &str,
    join: &Join,
) -> Result<(), AppError> {
    vault.insert(join_key(community, applicant), join).await
}

/// Forget the request. Idempotent.
pub async fn forget(
    vault: &KeyspaceHandle,
    community: &str,
    applicant: &str,
) -> Result<(), AppError> {
    vault.remove(join_key(community, applicant)).await
}
