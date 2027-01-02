//! The counters derived keys and child contexts are numbered by, over a restore.
//!
//! A restore brings back the counters of the day of the backup. What this VTA
//! handed out since would be handed out again, so [`carried`] reads its own
//! counters when a restore is staged, [`raise`] puts each back at the highest
//! value known, and [`enter_branch`] has everything new made below a branch no
//! one has used (`vti_common::store::branch`): the counters of a VTA that was
//! restored elsewhere from the same backup are known to nobody here.

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};
use vti_common::error::AppError;
use vti_common::store::KeyspaceHandle;
use vti_common::store::branch::{self, CONTEXT_BRANCH_ROW, KEY_BRANCH_ROW};

use crate::ties::KeyTie;

const PATH_COUNTER: &str = "path_counter:";
const CONTEXT_COUNTER: &str = "ctx_counter";

/// The counters of a store, by row. The rows of the branches in force are
/// among them: a branch once used is never drawn again.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct CarriedCounters {
    #[serde(default)]
    pub paths: BTreeMap<String, u32>,
    #[serde(default)]
    pub contexts: BTreeMap<String, u32>,
    /// The rows that could not be read.
    #[serde(default)]
    pub unread: BTreeSet<String>,
}

impl CarriedCounters {
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.paths.is_empty() && self.contexts.is_empty() && self.unread.is_empty()
    }

    /// Take the higher value of each row. The rows of the branches in force are
    /// no counts, and [`raise`] passes over them; ask [`Self::branches`] of both
    /// before.
    pub fn absorb(&mut self, other: Self) {
        self.unread.extend(other.unread);
        for (into, from) in [
            (&mut self.paths, other.paths),
            (&mut self.contexts, other.contexts),
        ] {
            for (key, value) in from {
                let slot = into.entry(key).or_insert(value);
                *slot = (*slot).max(value);
            }
        }
    }

    /// Every branch the rows name, in force or not.
    #[must_use]
    pub fn branches(&self) -> BTreeSet<u32> {
        let in_force = [
            self.paths.get(KEY_BRANCH_ROW),
            self.contexts.get(CONTEXT_BRANCH_ROW),
        ];
        let named = self
            .paths
            .keys()
            .chain(self.contexts.keys())
            .flat_map(|row| row.split(['/', '~', ':']))
            .filter_map(|part| part.trim_end_matches('\'').parse::<u32>().ok());
        in_force
            .into_iter()
            .flatten()
            .copied()
            .chain(named)
            .filter(|b| branch::is_branch(*b))
            .collect()
    }
}

/// How far above the highest value known a kept key may raise a counter. A path
/// chosen by hand may lie anywhere below the base, and a search that starts at
/// the counter would not get down to the keys that were counted.
const TIE_REACH: u32 = 1_000;

/// Every counter this store holds. One that cannot be read is passed over with
/// a warning: a restore may be needed just because the store is damaged, and
/// the branch it draws does not rest on the counts.
pub async fn carried(
    keys_ks: &KeyspaceHandle,
    contexts_ks: &KeyspaceHandle,
) -> Result<CarriedCounters, AppError> {
    let mut out = CarriedCounters::default();
    for (ks, prefix, into) in [
        (keys_ks, PATH_COUNTER, &mut out.paths),
        (contexts_ks, CONTEXT_COUNTER, &mut out.contexts),
    ] {
        for (key, value) in ks.prefix_iter_raw(prefix).await? {
            let key = String::from_utf8_lossy(&key).into_owned();
            match count_of(&key, &value) {
                Some(value) => _ = into.insert(key, value),
                None => _ = out.unread.insert(key),
            }
        }
    }
    Ok(out)
}

/// What the counter `row` holds, or `None` where it cannot be read.
fn count_of(row: &str, value: &[u8]) -> Option<u32> {
    let count = <[u8; 4]>::try_from(value).ok().map(u32::from_le_bytes);
    if count.is_none() {
        tracing::warn!(row, "a key counter cannot be read; its count is not known");
    }
    count
}

/// Raise each counter to the highest of its value now, `known`'s, and what the
/// paths of `ties` show was handed out, as far as [`TIE_REACH`]. Never lowers
/// one, so running it again changes nothing. The branches in force are left to
/// [`enter_branch`].
///
/// Runs after the store was emptied, so no row stops it: a counter that cannot
/// be read, here or in `known`, is written anew: that of paths from what is
/// known, that of child contexts above every index there can be.
pub async fn raise(
    keys_ks: &KeyspaceHandle,
    contexts_ks: &KeyspaceHandle,
    known: &CarriedCounters,
    ties: &[KeyTie],
) -> Result<(), AppError> {
    let now = carried(keys_ks, contexts_ks).await?;
    let mut goal = now.clone();
    goal.absorb(known.clone());

    let mut kept: BTreeMap<String, BTreeSet<u32>> = BTreeMap::new();
    for path in ties.iter().filter_map(|t| t.derivation_path.as_deref()) {
        let Some((base, index)) = path.trim().rsplit_once('/') else {
            continue;
        };
        // An index from the first branch on was never a counter's.
        if let Some(index) = index
            .strip_suffix('\'')
            .and_then(|i| i.parse::<u32>().ok())
            .filter(|i| *i < branch::FIRST)
        {
            kept.entry(format!("{PATH_COUNTER}{base}"))
                .or_default()
                .insert(index);
        }
    }
    for (row, indices) in kept {
        let highest = goal.paths.get(&row).copied().unwrap_or(0);
        let ceiling = highest.saturating_add(TIE_REACH);
        if let Some(index) = indices.range(..ceiling).next_back()
            && *index >= highest
        {
            goal.paths.insert(row, index + 1);
        }
    }

    for row in std::mem::take(&mut goal.unread) {
        if row.starts_with(CONTEXT_COUNTER) {
            // How many children there were is not known, and what a deleted
            // child's key is told by is that its index was counted: a guess too
            // low would pass it for the parent's own. This count covers all.
            goal.contexts.insert(row, branch::FIRST);
        } else {
            goal.paths.entry(row).or_insert(0);
        }
    }
    for (ks, rows, had) in [
        (keys_ks, &goal.paths, &now.paths),
        (contexts_ks, &goal.contexts, &now.contexts),
    ] {
        for (key, value) in rows {
            if key == KEY_BRANCH_ROW || key == CONTEXT_BRANCH_ROW || had.get(key) == Some(value) {
                continue;
            }
            ks.insert_raw(key.as_str(), value.to_le_bytes().to_vec())
                .await?;
        }
    }
    Ok(())
}

/// Have every new key and context made below `branch`.
pub async fn enter_branch(
    keys_ks: &KeyspaceHandle,
    contexts_ks: &KeyspaceHandle,
    branch: u32,
) -> Result<(), AppError> {
    if !branch::is_branch(branch) {
        return Err(AppError::Internal(format!("{branch} is no key branch")));
    }
    let value = branch.to_le_bytes().to_vec();
    contexts_ks
        .insert_raw(CONTEXT_BRANCH_ROW, value.clone())
        .await?;
    keys_ks.insert_raw(KEY_BRANCH_ROW, value).await
}

/// Whether `value`, kept under `row` in `keyspace`, is a counter or a tie and
/// cannot be read. Such a row stops no restore, and is named to the operator.
#[must_use]
pub fn is_damaged(keyspace: &str, row: &str, value: &[u8]) -> bool {
    let tie = row.starts_with(crate::ties::TIES_PREFIX);
    match keyspace {
        vta_keyspaces::KEYS if row.starts_with(PATH_COUNTER) => value.len() != 4,
        vta_keyspaces::CONTEXTS if row.starts_with(CONTEXT_COUNTER) => value.len() != 4,
        vta_keyspaces::KEYS if tie => serde_json::from_slice::<KeyTie>(value).is_err(),
        vta_keyspaces::WEBVH | vta_keyspaces::WEBS if tie => {
            serde_json::from_slice::<crate::ties::Tie>(value).is_err()
        }
        _ => false,
    }
}

/// The rows [`is_damaged`] can say something of: keyspace and prefix.
pub const CHECKED: [(&str, &str); 5] = [
    (vta_keyspaces::KEYS, PATH_COUNTER),
    (vta_keyspaces::CONTEXTS, CONTEXT_COUNTER),
    (vta_keyspaces::KEYS, crate::ties::TIES_PREFIX),
    (vta_keyspaces::WEBVH, crate::ties::TIES_PREFIX),
    (vta_keyspaces::WEBS, crate::ties::TIES_PREFIX),
];
