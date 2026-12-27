//! A journal whose writes can be made to fail, for the tests of what that leaves behind.

use std::sync::Mutex;

use vti_voting::service::{Batch, CastSecret, Journal, MemoryJournal, Restored, StoredElection};

/// A [`MemoryJournal`] that refuses a write holding an entry of one kind, or, for the kinds
/// `batch`, `secret` and `forget`, a batch's, a cast secret's and the deletion of those.
#[derive(Default)]
pub struct Flaky {
    kept: MemoryJournal,
    refused: Mutex<Option<&'static str>>,
    /// How many more writes reach the disk before the process dies.
    left: Mutex<Option<usize>>,
}

impl Flaky {
    /// From now on refuse every write holding an entry of `kind`; `None` refuses nothing.
    pub fn refuse(&self, kind: Option<&'static str>) {
        *self.refused.lock().unwrap() = kind;
    }

    /// Die after `writes` more, each entry of a write of several counting as one: from then on
    /// nothing is kept and every write fails. `None` is a process started anew.
    #[allow(dead_code)] // each test file compiles its own copy of this module
    pub fn die_after(&self, writes: Option<usize>) {
        *self.left.lock().unwrap() = writes;
    }

    /// Whether the process has died ([`Self::die_after`]).
    #[allow(dead_code)]
    pub fn died(&self) -> bool {
        *self.left.lock().unwrap() == Some(0)
    }

    fn write(&self) -> Result<(), String> {
        match &mut *self.left.lock().unwrap() {
            Some(0) => Err("the process is gone".into()),
            Some(n) => {
                *n -= 1;
                Ok(())
            }
            None => Ok(()),
        }
    }

    fn refused(&self, what: &str) -> Result<(), String> {
        match *self.refused.lock().unwrap() {
            Some(kind) if kind == what => Err("disk full".into()),
            _ => Ok(()),
        }
    }

    /// What a restart would read back.
    pub fn contents(&self) -> Vec<Restored> {
        self.kept.contents()
    }

    fn check(&self, bytes: &[u8]) -> Result<(), String> {
        let entry: serde_json::Value = serde_json::from_slice(bytes).unwrap();
        self.refused(entry["kind"].as_str().unwrap_or_default())
    }
}

impl Journal for Flaky {
    fn election(&self, c: &str, id: &str, e: &StoredElection) -> Result<(), String> {
        self.write()?;
        self.kept.election(c, id, e)
    }
    fn entry(&self, c: &str, id: &str, index: u64, bytes: &[u8]) -> Result<(), String> {
        self.check(bytes)?;
        self.write()?;
        self.kept.entry(c, id, index, bytes)
    }
    fn entries(&self, c: &str, id: &str, first: u64, entries: &[Vec<u8>]) -> Result<(), String> {
        entries.iter().try_for_each(|e| self.check(e))?;
        // One write, which a crash may tear between two of its entries.
        for (index, e) in (first..).zip(entries) {
            self.write()?;
            self.kept.entry(c, id, index, e)?;
        }
        Ok(())
    }
    fn receipt(&self, c: &str, id: &str, leaf: u64, token: &str) -> Result<(), String> {
        self.write()?;
        self.kept.receipt(c, id, leaf, token)
    }
    fn batch(&self, c: &str, id: &str, batch: Batch) -> Result<(), String> {
        self.refused("batch")?;
        self.write()?;
        self.kept.batch(c, id, batch)
    }
    fn secret(&self, c: &str, id: &str, leaf: u64, secret: &CastSecret) -> Result<(), String> {
        self.refused("secret")?;
        self.write()?;
        self.kept.secret(c, id, leaf, secret)
    }
    fn forget_secrets(&self, c: &str, id: &str) -> Result<(), String> {
        self.refused("forget")?;
        self.write()?;
        self.kept.forget_secrets(c, id)
    }
}
