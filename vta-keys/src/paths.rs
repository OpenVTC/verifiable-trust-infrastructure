use tracing::debug;
use vti_common::error::AppError;
use vti_common::store::KeyspaceHandle;
use vti_common::store::{branch, counter};

/// Construct a full derivation path from a base and index.
pub fn path_at(base: &str, index: u32) -> String {
    format!("{base}/{index}'")
}

/// The base paths are handed out below now: `base`, or its branch in force
/// once a restore drew one ([`branch`]). What a caller pins beside a counter,
/// so that a plan made in one branch never matches in another.
pub async fn base_in_force(keys_ks: &KeyspaceHandle, base: &str) -> Result<String, AppError> {
    Ok(
        match branch::in_force(keys_ks, branch::KEY_BRANCH_ROW).await? {
            Some(b) => path_at(base, b),
            None => base.to_string(),
        },
    )
}

/// Where the next path of a base will be taken from: the base in force and its
/// counter. The counter alone does not say it, as each branch counts from 0.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PathPin {
    pub base: String,
    pub counter: u32,
}

/// Read the [`PathPin`] of `base`, without allocating.
pub async fn peek_pin(keys_ks: &KeyspaceHandle, base: &str) -> Result<PathPin, AppError> {
    let base = base_in_force(keys_ks, base).await?;
    let counter = counter::peek_u32(keys_ks, &format!("path_counter:{base}")).await?;
    Ok(PathPin { base, counter })
}

/// A base below which paths were handed out ([`counted_bases`]).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct CountedBase {
    /// The branch it is, or `None` for the plain base.
    pub branch: Option<u32>,
    pub path: String,
    /// The next index: every one handed out is below it.
    pub next: u32,
}

/// Every base below which `base` ever handed out paths here, with its counter:
/// `base` itself, then each branch. What a search for a key goes through.
pub async fn counted_bases(
    keys_ks: &KeyspaceHandle,
    base: &str,
) -> Result<Vec<CountedBase>, AppError> {
    let plain = counter::peek_u32(keys_ks, &format!("path_counter:{base}")).await?;
    let mut out = vec![CountedBase {
        branch: None,
        path: base.to_string(),
        next: plain,
    }];
    // Scanned by the family's head: a store with hidden keys has no other.
    for key in keys_ks.prefix_keys("path_counter:").await? {
        let key = String::from_utf8_lossy(&key).into_owned();
        let branch = key
            .strip_prefix("path_counter:")
            .and_then(|k| k.strip_prefix(base))
            .and_then(|k| k.strip_prefix('/'))
            .and_then(|k| k.strip_suffix('\''))
            .and_then(|k| k.parse::<u32>().ok())
            .filter(|b| branch::is_branch(*b));
        if let Some(b) = branch {
            out.push(CountedBase {
                branch: Some(b),
                path: path_at(base, b),
                next: counter::peek_u32(keys_ks, &key).await?,
            });
        }
    }
    out.sort();
    Ok(out)
}

/// Allocate the next sequential derivation path from a group's counter.
///
/// Allocation goes through [`vti_common::store::counter::allocate_u32`],
/// which serialises the read-increment-write process-wide. Two
/// concurrent callers handed the same counter value would receive
/// identical BIP-32 derivation paths — two `KeyRecord`s sharing a
/// private key — so collision-freedom here is load-bearing.
pub async fn allocate_path(keys_ks: &KeyspaceHandle, base: &str) -> Result<String, AppError> {
    let base = base_in_force(keys_ks, base).await?;
    let counter_key = format!("path_counter:{base}");
    let current = counter::allocate_index_block(keys_ks, &counter_key, 1, None).await?;
    let path = path_at(&base, current);
    debug!(base, path = %path, "derivation path allocated");
    Ok(path)
}

/// Read a group's path counter **without** allocating.
///
/// Pair with [`peek_paths`] to predict what a subsequent allocation would
/// derive, and pin this value so the prediction can be re-checked at the point
/// of use — a peek reserves nothing, so an allocation elsewhere in the same
/// group moves it.
pub async fn peek_path_counter(keys_ks: &KeyspaceHandle, base: &str) -> Result<u32, AppError> {
    Ok(peek_pin(keys_ks, base).await?.counter)
}

/// The next `count` derivation paths [`allocate_path`] *would* hand out, without
/// consuming any of them.
///
/// This is what makes a read-only dry-run of a key-rotating operation possible.
/// Deriving via `allocate_path` in order to *show* someone which key would be
/// used both burns an index and defeats the purpose: the subsequent real run
/// allocates the *next* index and derives a **different** key than the one that
/// was shown.
pub async fn peek_paths(
    keys_ks: &KeyspaceHandle,
    base: &str,
    count: u32,
) -> Result<Vec<String>, AppError> {
    let PathPin { base, counter } = peek_pin(keys_ks, base).await?;
    Ok((0..count).map(|i| path_at(&base, counter + i)).collect())
}

/// Allocate `count` **contiguous** paths in one atomic step, asserting the block
/// starts where `expected` says, if given.
///
/// This is the allocating counterpart to [`peek_paths`], and it is what makes a
/// plan/apply split *sound* rather than merely plausible. Allocating the paths
/// one at a time lets a concurrent allocation split the block, and pinning the
/// counter in a caller that then allocates separately lets one slip in between
/// the check and the use. Both put keys nobody approved into the chain. Doing the
/// whole thing under one lock — the assertion and the block allocation together —
/// is the only way to promise the approver that the keys they saw are the keys
/// that execute.
pub async fn allocate_pinned_paths(
    keys_ks: &KeyspaceHandle,
    base: &str,
    count: u32,
    expected: Option<&PathPin>,
) -> Result<Vec<String>, AppError> {
    let base = base_in_force(keys_ks, base).await?;
    if let Some(pin) = expected
        && pin.base != base
    {
        return Err(AppError::Conflict(format!(
            "new keys are derived below {base} now, and below {} when this was decided — the keys \
             this would derive are not the keys that were approved",
            pin.base
        )));
    }
    let counter_key = format!("path_counter:{base}");
    let start =
        counter::allocate_index_block(keys_ks, &counter_key, count, expected.map(|p| p.counter))
            .await?;
    Ok((0..count).map(|i| path_at(&base, start + i)).collect())
}

/// [`allocate_pinned_paths`] for a caller that pins the counter alone.
///
/// The counter does not say which branch it was read in. So once a restore drew
/// a branch, an `expected_start` is refused, whatever its value, and nothing is
/// consumed: pin with [`peek_pin`] instead.
pub async fn allocate_paths(
    keys_ks: &KeyspaceHandle,
    base: &str,
    count: u32,
    expected_start: Option<u32>,
) -> Result<Vec<String>, AppError> {
    // The pin of a VTA without a branch. With one in force the base is another,
    // and that is refused.
    let expected = expected_start.map(|counter| PathPin {
        base: base.to_string(),
        counter,
    });
    allocate_pinned_paths(keys_ks, base, count, expected.as_ref()).await
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashSet;
    use std::sync::Arc;
    use tempfile::TempDir;
    use vti_common::config::StoreConfig as VtiStoreConfig;
    use vti_common::store::Store;

    /// Regression test for the BIP-32 derivation-path race: launching N
    /// concurrent `allocate_path` calls against the same base must
    /// produce N distinct paths. Without the serialization lock, this
    /// test fails reliably under release-mode contention because the
    /// non-atomic get → +1 → insert sequence hands the same counter to
    /// multiple awaiting tasks before any of them writes it back.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn allocate_path_is_collision_free_under_concurrency() {
        let dir = TempDir::new().expect("tempdir");
        let store = Store::open(&VtiStoreConfig {
            data_dir: dir.path().to_path_buf(),
        })
        .expect("open store");
        let keys_ks = Arc::new(store.keyspace(vta_keyspaces::KEYS).expect("keyspace"));

        let base = "m/26'/0'";
        let n = 64usize;
        let mut handles = Vec::with_capacity(n);
        for _ in 0..n {
            let ks = keys_ks.clone();
            handles.push(tokio::spawn(async move {
                allocate_path(&ks, base).await.expect("alloc")
            }));
        }

        let mut paths = HashSet::with_capacity(n);
        for h in handles {
            let p = h.await.expect("join");
            assert!(
                paths.insert(p.clone()),
                "duplicate derivation path {p} — allocate_path lost a race",
            );
        }
        assert_eq!(
            paths.len(),
            n,
            "expected {n} unique paths, got {}",
            paths.len()
        );
    }

    fn open_keys() -> (TempDir, KeyspaceHandle) {
        let dir = TempDir::new().expect("tempdir");
        let store = Store::open(&VtiStoreConfig {
            data_dir: dir.path().to_path_buf(),
        })
        .expect("open store");
        let keys = store.keyspace(vta_keyspaces::KEYS).expect("keyspace");
        (dir, keys)
    }

    async fn enter(ks: &KeyspaceHandle, b: u32) {
        ks.insert_raw(branch::KEY_BRANCH_ROW, b.to_le_bytes().to_vec())
            .await
            .unwrap();
    }

    /// Once a branch is drawn, every path is handed out below it, from 0, what
    /// is peeked is what is allocated, and a search still knows both ranges.
    #[tokio::test]
    async fn paths_are_handed_out_below_the_branch_in_force() {
        let (_dir, ks) = open_keys();
        let base = "m/26'/2'/1'";
        assert_eq!(allocate_path(&ks, base).await.unwrap(), "m/26'/2'/1'/0'");
        let b = branch::FIRST + 5;
        enter(&ks, b).await;
        // A counter of another base that the prefix also matches.
        allocate_path(&ks, "m/26'/2'/10'").await.unwrap();

        let below = path_at(base, b);
        assert_eq!(base_in_force(&ks, base).await.unwrap(), below);
        assert_eq!(peek_path_counter(&ks, base).await.unwrap(), 0);
        let peeked = peek_paths(&ks, base, 2).await.unwrap();
        assert_eq!(peeked, [path_at(&below, 0), path_at(&below, 1)]);
        let pin = peek_pin(&ks, base).await.unwrap();
        assert_eq!(
            allocate_pinned_paths(&ks, base, 2, Some(&pin))
                .await
                .unwrap(),
            peeked
        );
        assert_eq!(allocate_path(&ks, base).await.unwrap(), path_at(&below, 2));
        let bases = counted_bases(&ks, base).await.unwrap();
        let read: Vec<_> = bases.iter().map(|b| (b.branch, b.next)).collect();
        assert_eq!(read, [(None, 1), (Some(b), 3)], "{bases:?}");
    }

    /// A plan pinned at 0 of one branch does not match 0 of another, and the
    /// refusal takes nothing.
    #[tokio::test]
    async fn a_pin_of_another_branch_is_refused() {
        let (_dir, ks) = open_keys();
        let base = "m/26'/2'/1'";
        let plain = peek_pin(&ks, base).await.unwrap();
        for b in [branch::FIRST, branch::FIRST + 1] {
            let before = peek_pin(&ks, base).await.unwrap();
            enter(&ks, b).await;
            for pin in [&plain, &before] {
                let e = allocate_pinned_paths(&ks, base, 1, Some(pin))
                    .await
                    .unwrap_err();
                assert!(matches!(e, AppError::Conflict(_)), "{e}");
            }
        }
        assert_eq!(peek_path_counter(&ks, base).await.unwrap(), 0);
    }

    /// A counter pinned alone holds until a restore draws a branch. Then none
    /// does, not even the counter of the branch, and paths without a pin come
    /// from the branch.
    #[tokio::test]
    async fn a_counter_pinned_alone_is_refused_below_a_branch() {
        let (_dir, ks) = open_keys();
        let base = "m/26'/2'/1'";
        assert_eq!(
            allocate_paths(&ks, base, 1, Some(0)).await.unwrap(),
            [path_at(base, 0)]
        );
        let e = allocate_paths(&ks, base, 1, Some(0)).await.unwrap_err();
        assert!(matches!(e, AppError::Conflict(_)), "{e}");
        enter(&ks, branch::FIRST).await;
        for start in [0, 1] {
            let e = allocate_paths(&ks, base, 1, Some(start)).await.unwrap_err();
            assert!(matches!(e, AppError::Conflict(_)), "{e}");
        }
        let below = path_at(base, branch::FIRST);
        assert_eq!(
            allocate_paths(&ks, base, 1, None).await.unwrap(),
            [path_at(&below, 0)]
        );
    }

    /// A branch's number is never a counter's value: the counter stops first,
    /// and a branch row that holds a lower number is refused, not passed over.
    #[tokio::test]
    async fn a_counter_never_reaches_a_branch() {
        let (_dir, ks) = open_keys();
        let base = "m/26'/2'/1'";
        let last = branch::FIRST - 1;
        ks.insert_raw(format!("path_counter:{base}"), last.to_le_bytes().to_vec())
            .await
            .unwrap();
        assert!(allocate_paths(&ks, base, 2, None).await.is_err());
        assert_eq!(allocate_path(&ks, base).await.unwrap(), path_at(base, last));
        assert!(allocate_path(&ks, base).await.is_err());

        for row in [7u32.to_le_bytes().to_vec(), vec![1]] {
            ks.insert_raw(branch::KEY_BRANCH_ROW, row).await.unwrap();
            assert!(allocate_path(&ks, "m/26'/2'/3'").await.is_err());
        }
    }
}
