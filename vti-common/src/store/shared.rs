//! Values that whoever opened a store leaves with it, for code that is handed
//! one of its keyspaces and nothing else.
//!
//! An operation that takes a [`KeyspaceHandle`](super::KeyspaceHandle) can so
//! find what the running service knows of itself without a parameter for it,
//! which a release branch cannot add to a published function. Kept in memory
//! only, one value of each type, the last one left.

use std::any::{Any, TypeId};
use std::collections::HashMap;
use std::sync::{Arc, PoisonError, RwLock};

type Values = HashMap<TypeId, Arc<dyn Any + Send + Sync>>;

/// One per opened store, held by the store and every handle of it.
#[derive(Clone, Default)]
pub(super) struct Shared(Arc<RwLock<Values>>);

impl Shared {
    pub(super) fn leave<T: Any + Send + Sync>(&self, value: T) {
        self.0
            .write()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(TypeId::of::<T>(), Arc::new(value));
    }

    pub(super) fn find<T: Any + Send + Sync>(&self) -> Option<Arc<T>> {
        let values = self.0.read().unwrap_or_else(PoisonError::into_inner);
        values.get(&TypeId::of::<T>())?.clone().downcast().ok()
    }
}

#[cfg(test)]
mod tests {
    use crate::config::StoreConfig;
    use crate::store::Store;

    fn store() -> (Store, tempfile::TempDir) {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::open(&StoreConfig {
            data_dir: dir.path().into(),
        })
        .unwrap();
        (store, dir)
    }

    #[tokio::test]
    async fn a_value_left_is_found_by_every_handle_of_that_store_alone() {
        let (store, _dir) = store();
        let before = store.keyspace("a").unwrap();
        assert!(before.shared::<u32>().is_none());
        store.keyspace("b").unwrap().leave_shared(7u32);
        assert_eq!(before.shared::<u32>().as_deref(), Some(&7));
        assert!(before.shared::<u64>().is_none());
        before.leave_shared(8u32);
        assert_eq!(
            store.keyspace("c").unwrap().shared::<u32>().as_deref(),
            Some(&8)
        );

        let (other, _dir) = self::store();
        assert!(other.keyspace("a").unwrap().shared::<u32>().is_none());
    }

    #[tokio::test]
    async fn a_sibling_is_the_named_keyspace_of_the_same_store() {
        let (store, _dir) = store();
        let a = store.keyspace("a").unwrap();
        let b = a.sibling("b").unwrap();
        let ticket = store.keyspace("b").unwrap();
        b.insert_raw("k", b"v".to_vec()).await.unwrap();
        assert_eq!(ticket.get_raw("k").await.unwrap(), Some(b"v".to_vec()));
        assert!(a.get_raw("k").await.unwrap().is_none());
    }

    #[cfg(feature = "encryption")]
    #[tokio::test]
    async fn a_sibling_has_the_handles_encryption() {
        let (store, _dir) = store();
        let a = store.keyspace("a").unwrap().with_encryption([7; 32]);
        a.sibling("b")
            .unwrap()
            .insert_raw("k", b"v".to_vec())
            .await
            .unwrap();
        let raw = store.keyspace("b").unwrap();
        assert_ne!(raw.get_raw("k").await.unwrap(), Some(b"v".to_vec()));
        let same = raw.with_encryption([7; 32]);
        assert_eq!(same.get_raw("k").await.unwrap(), Some(b"v".to_vec()));
    }

    /// A handle keeps the database open; what is left with the store must not.
    #[tokio::test]
    async fn the_store_closes_with_its_last_handle() {
        let (store, dir) = store();
        store.keyspace("a").unwrap().leave_shared(7u32);
        drop(store);
        Store::open(&StoreConfig {
            data_dir: dir.path().into(),
        })
        .expect("closed, so it opens again");
    }
}
