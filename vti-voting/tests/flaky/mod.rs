//! A journal whose writes can be made to fail, for the tests of what that leaves behind.

use std::sync::Mutex;

use vti_voting::service::{Batch, Journal, MemoryJournal, Restored, StoredElection};

/// A [`MemoryJournal`] that refuses a write holding an entry of one kind, or, for the kind
/// `batch`, a batch's.
#[derive(Default)]
pub struct Flaky {
    kept: MemoryJournal,
    refused: Mutex<Option<&'static str>>,
}

impl Flaky {
    /// From now on refuse every write holding an entry of `kind`; `None` refuses nothing.
    pub fn refuse(&self, kind: Option<&'static str>) {
        *self.refused.lock().unwrap() = kind;
    }

    /// What a restart would read back.
    pub fn contents(&self) -> Vec<Restored> {
        self.kept.contents()
    }

    fn check(&self, bytes: &[u8]) -> Result<(), String> {
        let entry: serde_json::Value = serde_json::from_slice(bytes).unwrap();
        match *self.refused.lock().unwrap() {
            Some(kind) if entry["kind"] == kind => Err("disk full".into()),
            _ => Ok(()),
        }
    }
}

impl Journal for Flaky {
    fn election(&self, c: &str, id: &str, e: &StoredElection) -> Result<(), String> {
        self.kept.election(c, id, e)
    }
    fn entry(&self, c: &str, id: &str, index: u64, bytes: &[u8]) -> Result<(), String> {
        self.check(bytes)?;
        self.kept.entry(c, id, index, bytes)
    }
    fn entries(&self, c: &str, id: &str, first: u64, entries: &[Vec<u8>]) -> Result<(), String> {
        entries.iter().try_for_each(|e| self.check(e))?;
        self.kept.entries(c, id, first, entries)
    }
    fn receipt(&self, c: &str, id: &str, leaf: u64, token: &str) -> Result<(), String> {
        self.kept.receipt(c, id, leaf, token)
    }
    fn batch(&self, c: &str, id: &str, batch: Batch) -> Result<(), String> {
        if *self.refused.lock().unwrap() == Some("batch") {
            return Err("disk full".into());
        }
        self.kept.batch(c, id, batch)
    }
}
