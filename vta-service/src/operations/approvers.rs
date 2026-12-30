//! The DIDs an approver set names, read where no [`AppState`] is at hand.
//!
//! An approver decides tasks from its place in a set, with or without an
//! access-control entry, so [`subject_authority`](super::subject_authority)
//! counts it as a subject.
//!
//! [`AppState`]: crate::server::AppState

use std::collections::{BTreeSet, HashMap};
use std::sync::Arc;

use vti_common::error::AppError;
use vti_common::store::KeyspaceHandle;

/// The approver sets: config's, as they were at start, under the stored
/// approvals row.
#[derive(Clone)]
pub struct Approvers {
    configured: Arc<HashMap<String, Vec<String>>>,
    policy_ks: KeyspaceHandle,
}

impl Approvers {
    pub fn new(configured: HashMap<String, Vec<String>>, policy_ks: KeyspaceHandle) -> Self {
        Self {
            configured: Arc::new(configured),
            policy_ks,
        }
    }

    /// Every DID a set names now.
    pub async fn named(&self) -> Result<BTreeSet<String>, AppError> {
        Ok(effective_sets((*self.configured).clone(), &self.policy_ks)
            .await?
            .into_values()
            .flatten()
            .collect())
    }
}

/// `configured` with the stored row's sets over it, set by set.
pub(crate) async fn effective_sets(
    configured: HashMap<String, Vec<String>>,
    policy_ks: &KeyspaceHandle,
) -> Result<HashMap<String, Vec<String>>, AppError> {
    let mut sets = configured;
    sets.extend(
        crate::policy::approvals::load(policy_ks)
            .await?
            .approver_sets,
    );
    Ok(sets)
}
