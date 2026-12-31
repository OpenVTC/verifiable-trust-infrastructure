//! One pass at a time over what a record still owes to others.
//!
//! A pass sends what its record owes and holds no store lock while it does. The mark kept
//! here stops a second pass over the same record from sending the same thing meanwhile. It
//! lives in memory only: what is owed is in the store, so after a restart the next pass
//! carries on.
//!
//! A pass must take its last look at the record, and end its mark, under the store lock that
//! guards the record. Then a change made during the pass is either seen by that look, or its
//! own pass finds the mark gone.

use std::collections::BTreeSet;
use std::sync::{Mutex, MutexGuard, PoisonError};

/// The records a pass is running over.
pub(crate) struct Passes(Mutex<BTreeSet<String>>);

impl Passes {
    pub(crate) const fn new() -> Self {
        Self(Mutex::new(BTreeSet::new()))
    }

    fn running(&self) -> MutexGuard<'_, BTreeSet<String>> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Mark a pass over `id`; `None` while another runs. The mark ends when the [`Pass`] is
    /// dropped, so also when its task fails or is cancelled.
    pub(crate) fn begin(&'static self, id: &str) -> Option<Pass> {
        self.running().insert(id.to_string()).then(|| Pass {
            passes: self,
            id: id.to_string(),
        })
    }

    /// Wait until no pass runs over `id`.
    #[cfg(test)]
    pub(crate) async fn ended(&self, id: &str) {
        while self.running().contains(id) {
            tokio::time::sleep(std::time::Duration::from_millis(5)).await;
        }
    }
}

/// The mark of one pass.
pub(crate) struct Pass {
    passes: &'static Passes,
    id: String,
}

impl Drop for Pass {
    fn drop(&mut self) {
        self.passes.running().remove(&self.id);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn a_mark_ends_with_its_pass_however_the_pass_ends() {
        static PASSES: Passes = Passes::new();
        let held = PASSES.begin("a").unwrap();
        assert!(PASSES.begin("a").is_none());
        assert!(PASSES.begin("b").is_some(), "another record is free");
        drop(held);

        let failed = tokio::spawn(async {
            let _pass = PASSES.begin("a").unwrap();
            panic!("the pass fails")
        });
        assert!(failed.await.unwrap_err().is_panic());

        let (begun, has_begun) = tokio::sync::oneshot::channel();
        let cancelled = tokio::spawn(async {
            let _pass = PASSES.begin("a").unwrap();
            begun.send(()).unwrap();
            std::future::pending::<()>().await;
        });
        has_begun.await.unwrap();
        assert!(PASSES.begin("a").is_none());
        cancelled.abort();
        assert!(cancelled.await.unwrap_err().is_cancelled());
        assert!(PASSES.begin("a").is_some());
    }
}
