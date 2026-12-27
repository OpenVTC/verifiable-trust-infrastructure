//! Durability: an append-only file journal of what the ballot box accepted.
//!
//! One directory per election, named by a digest of `(community, electionId)` so no caller-
//! supplied string becomes a path. In it:
//!
//! - `election.json` — the registration as received (manifest and parameters);
//! - `entries.log` — the board, one record per entry: a big-endian `u32` length and the entry's
//!   JCS bytes;
//! - `receipts.log` — receipt tokens: a `u64` leaf index, a `u32` length, the token;
//! - `published.json` — for an election published in hourly batches (VTI-VOT-054), the last batch:
//!   its hour and the size of the board it published;
//! - `secrets.log` — for an open election registered under 0.5, the cast and nonce behind each
//!   `committedCast` entry until the election is settled (VTI-VOT-061), one line each: the leaf
//!   index, a space, [`CastSecret::to_bytes`].
//!
//! Every write is followed by `sync_data` before the ballot box answers, so an answer is never
//! given for something a crash could lose. A torn final record (a crash mid-write) is
//! truncated away on open: its answer was never sent. Entries that belong together (a replacing
//! cast and its `replaced` entry) are records of one write; when a crash tears it after the
//! first, the ballot box completes the board as it restores the election.
//!
//! `election.json` and `published.json` are replaced whole, the directory synced after: a crash
//! leaves the old file or the new one. A `published.json` that is damaged, or missing beside a
//! board, leaves the election unserved — what had been shown of it is then unknown.
//!
//! `secrets.log` is secret: it says how each vote was cast before anyone may know, and in an
//! election that is cancelled or withheld nobody ever may. It is created readable by its owner
//! alone, and deleted once the ballot box says so. Deleting it empties and removes the file; it
//! does not reach a backup or a snapshot of the disk, or blocks a drive has not reused. It is
//! never cut on open: a line that does not read is left where it is, and an election that needs it
//! is not served.
//!
//! Each election's files are opened once and kept open, under a lock of their own (#2604):
//! elections are journalled side by side, and an append is a write and a `sync_data`, not an
//! open, a directory creation, a write and a `sync_data`.

use std::{
    collections::HashMap,
    fs::{self, File, OpenOptions},
    io::{Read, Write},
    path::{Path, PathBuf},
    sync::{Arc, Mutex},
};

use anyhow::Context as _;
use vti_voting::service::{Batch, CastSecret, Journal, Restored, StoredElection};

pub struct FileJournal {
    root: PathBuf,
    /// The elections written to since this process started, by directory name: each one's
    /// files, under a lock of its own. The service drives each election under its own lock
    /// already; this keeps the journal correct on its own.
    open: Mutex<HashMap<String, Arc<Mutex<ElectionFiles>>>>,
}

/// One election's directory and its logs, opened on first use and kept open.
struct ElectionFiles {
    dir: PathBuf,
    entries: Option<File>,
    receipts: Option<File>,
    secrets: Option<File>,
    /// Per log, the length to cut it back to before anything more is appended: a write failed
    /// and so did cutting it off, so the log may hold what the ballot box refused.
    cut_entries: Option<u64>,
    cut_receipts: Option<u64>,
    cut_secrets: Option<u64>,
}

impl ElectionFiles {
    /// Append `record` to the log in `slot` (opened as `name` in the election's directory)
    /// and sync it. A write that fails is cut back off, so the next record does not follow a
    /// torn one, or one its ballot box never took; until that succeeds, nothing is appended.
    fn append(&mut self, which: Log, record: &[u8]) -> std::io::Result<()> {
        let (slot, cut, name) = match which {
            Log::Entries => (&mut self.entries, &mut self.cut_entries, "entries.log"),
            Log::Receipts => (&mut self.receipts, &mut self.cut_receipts, "receipts.log"),
            Log::Secrets => (&mut self.secrets, &mut self.cut_secrets, SECRETS),
        };
        let f = match slot {
            Some(f) => f,
            None => {
                let path = self.dir.join(name);
                let mut opts = OpenOptions::new();
                opts.create(true).append(true);
                if matches!(which, Log::Secrets) {
                    #[cfg(unix)]
                    std::os::unix::fs::OpenOptionsExt::mode(&mut opts, 0o600);
                }
                let f = opts.open(&path)?;
                if matches!(which, Log::Secrets) {
                    // For a file put back with other permissions, and where there is no mode.
                    vti_common::secure_file::restrict_file_to_owner(&path)?;
                    // The board entry that needs this file must not outlive it.
                    File::open(&self.dir)?.sync_all()?;
                }
                slot.insert(f)
            }
        };
        if let Some(len) = *cut {
            f.set_len(len)?;
            f.sync_data()?;
            *cut = None;
        }
        let before = f.metadata()?.len();
        let written = f.write_all(record).and_then(|()| f.sync_data());
        if written.is_err() {
            if f.set_len(before).and_then(|()| f.sync_data()).is_err() {
                *cut = Some(before);
            }
            *slot = None;
        }
        written
    }

    /// Empty and remove `secrets.log`, durably. Emptied first, so that a removal a crash undoes
    /// brings back an empty file.
    fn forget_secrets(&mut self) -> std::io::Result<()> {
        self.secrets = None;
        self.cut_secrets = None;
        let path = self.dir.join(SECRETS);
        match OpenOptions::new().write(true).open(&path) {
            Ok(f) => {
                f.set_len(0)?;
                f.sync_all()?;
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
            Err(e) => return Err(e),
        }
        fs::remove_file(&path)?;
        File::open(&self.dir)?.sync_all()
    }

    /// Replace the file `name` with `value` as JSON, durably: whatever is appended next relies
    /// on it.
    fn replace(&self, name: &str, value: &impl serde::Serialize) -> std::io::Result<()> {
        let tmp = self.dir.join(format!("{name}.tmp"));
        let mut f = File::create(&tmp)?;
        f.write_all(&serde_json::to_vec(value)?)?;
        f.sync_data()?;
        fs::rename(&tmp, self.dir.join(name))?;
        File::open(&self.dir)?.sync_all()
    }
}

#[derive(Clone, Copy)]
enum Log {
    Entries,
    Receipts,
    Secrets,
}

const SECRETS: &str = "secrets.log";

/// What [`FileJournal::load`] found.
#[derive(Debug, Default)]
pub struct Loaded {
    pub elections: Vec<Restored>,
    pub unreadable: Vec<Unreadable>,
}

/// An election's directory that could not be read back. Which election it is may be unknown, but
/// its directory is named by a digest of the `(community, electionId)` a request names.
#[derive(Debug)]
pub struct Unreadable {
    pub(crate) dir: String,
    pub(crate) why: String,
}

impl std::fmt::Debug for FileJournal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("FileJournal")
            .field("root", &self.root)
            .finish()
    }
}

/// SHA-256 over the length-framed pair, hex: no caller-supplied string reaches a path.
pub(crate) fn dir_name(community: &str, election_id: &str) -> String {
    use sha2::{Digest, Sha256};
    let mut h = Sha256::new();
    for f in [community, election_id] {
        h.update((f.len() as u64).to_be_bytes());
        h.update(f.as_bytes());
    }
    h.finalize().iter().map(|b| format!("{b:02x}")).collect()
}

impl FileJournal {
    /// Open (creating) the journal under `root`.
    ///
    /// # Errors
    /// If the directory cannot be created.
    pub fn open(root: &Path) -> std::io::Result<Self> {
        fs::create_dir_all(root)?;
        Ok(Self {
            root: root.to_path_buf(),
            open: Mutex::new(HashMap::new()),
        })
    }

    /// The election's files, its directory created on first use.
    fn files(
        &self,
        community: &str,
        election_id: &str,
    ) -> Result<Arc<Mutex<ElectionFiles>>, String> {
        let name = dir_name(community, election_id);
        let mut open = self.open.lock().map_err(|e| e.to_string())?;
        if let Some(f) = open.get(&name) {
            return Ok(Arc::clone(f));
        }
        let dir = self.root.join(&name);
        fs::create_dir_all(&dir).map_err(|e| e.to_string())?;
        let files = Arc::new(Mutex::new(ElectionFiles {
            dir,
            entries: None,
            receipts: None,
            secrets: None,
            cut_entries: None,
            cut_receipts: None,
            cut_secrets: None,
        }));
        open.insert(name, Arc::clone(&files));
        Ok(files)
    }

    /// Everything the journal holds, for [`crate::boxes::Boxes::restore`]. An election whose
    /// files cannot be read is named beside the others, not an error: one of them must not
    /// keep the rest from being served.
    ///
    /// # Errors
    /// If the journal's own directory cannot be listed.
    pub fn load(&self) -> std::io::Result<Loaded> {
        let mut out = Loaded::default();
        for entry in fs::read_dir(&self.root)? {
            let entry = entry?;
            let dir = entry.path();
            if !dir.is_dir() {
                continue;
            }
            match load_election(&dir) {
                Ok(Some(r)) => out.elections.push(r),
                Ok(None) => {}
                Err(e) => out.unreadable.push(Unreadable {
                    dir: entry.file_name().to_string_lossy().into_owned(),
                    why: format!("{e:#}"),
                }),
            }
        }
        Ok(out)
    }
}

/// One election's files. `None` for a registration cut short before it was written, which was
/// never answered.
fn load_election(dir: &Path) -> anyhow::Result<Option<Restored>> {
    let election: StoredElection = match fs::read(dir.join("election.json")) {
        Ok(bytes) => serde_json::from_slice(&bytes).context("election.json")?,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            // The registration is written before any entry or receipt: with either there, it
            // was lost, and registering the election anew would append to another board.
            for log in ["entries.log", "receipts.log", "published.json", SECRETS] {
                anyhow::ensure!(
                    !dir.join(log).try_exists().context(log)?,
                    "election.json is missing beside a {log}"
                );
            }
            return Ok(None);
        }
        Err(e) => return Err(e).context("election.json"),
    };
    Ok(Some(Restored {
        election: Some(election),
        entries: read_entries(&dir.join("entries.log")).context("entries.log")?,
        receipts: read_receipts(&dir.join("receipts.log")).context("receipts.log")?,
        batch: read_batch(&dir.join("published.json")).context("published.json")?,
        secrets: read_secrets(&dir.join(SECRETS)).context(SECRETS)?,
    }))
}

/// Every secret that reads. A line that does not is one a crash tore, whose cast never reached the
/// board, or a damaged one, which the ballot box misses where the board needs it.
fn read_secrets(path: &Path) -> std::io::Result<Vec<(u64, CastSecret)>> {
    let bytes = match fs::read(path) {
        Ok(bytes) => bytes,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(e) => return Err(e),
    };
    Ok(bytes
        .split(|b| *b == b'\n')
        .filter_map(|line| {
            let space = line.iter().position(|b| *b == b' ')?;
            let leaf = std::str::from_utf8(&line[..space]).ok()?.parse().ok()?;
            Some((leaf, CastSecret::from_bytes(&line[space + 1..])?))
        })
        .collect())
}

fn read_batch(path: &Path) -> anyhow::Result<Option<Batch>> {
    match fs::read(path) {
        Ok(bytes) => Ok(Some(serde_json::from_slice(&bytes)?)),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e.into()),
    }
}

/// Read length-prefixed records, truncating a torn tail.
fn read_entries(path: &Path) -> std::io::Result<Vec<Vec<u8>>> {
    let mut bytes = Vec::new();
    match File::open(path) {
        Ok(mut f) => f.read_to_end(&mut bytes)?,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(e) => return Err(e),
    };
    let mut out = Vec::new();
    let mut at = 0usize;
    while at + 4 <= bytes.len() {
        let len = u32::from_be_bytes(bytes[at..at + 4].try_into().expect("4 bytes")) as usize;
        if at + 4 + len > bytes.len() {
            break;
        }
        out.push(bytes[at + 4..at + 4 + len].to_vec());
        at += 4 + len;
    }
    if at != bytes.len() {
        tracing::warn!(path = %path.display(), "truncating a torn final board entry");
        OpenOptions::new()
            .write(true)
            .open(path)?
            .set_len(at as u64)?;
    }
    Ok(out)
}

fn read_receipts(path: &Path) -> std::io::Result<HashMap<u64, String>> {
    let mut bytes = Vec::new();
    match File::open(path) {
        Ok(mut f) => f.read_to_end(&mut bytes)?,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(HashMap::new()),
        Err(e) => return Err(e),
    };
    let mut out = HashMap::new();
    let mut at = 0usize;
    while at + 12 <= bytes.len() {
        let leaf = u64::from_be_bytes(bytes[at..at + 8].try_into().expect("8 bytes"));
        let len = u32::from_be_bytes(bytes[at + 8..at + 12].try_into().expect("4 bytes")) as usize;
        if at + 12 + len > bytes.len() {
            break;
        }
        out.insert(
            leaf,
            String::from_utf8_lossy(&bytes[at + 12..at + 12 + len]).into_owned(),
        );
        at += 12 + len;
    }
    // A torn final record goes, as a torn board entry does: left in place, every receipt
    // appended after it would be read misaligned.
    if at != bytes.len() {
        tracing::warn!(path = %path.display(), "truncating a torn final receipt");
        OpenOptions::new()
            .write(true)
            .open(path)?
            .set_len(at as u64)?;
    }
    Ok(out)
}

/// Add one board entry's record to `out`: its length, then its bytes.
fn push_entry(out: &mut Vec<u8>, bytes: &[u8]) -> Result<(), String> {
    let len = u32::try_from(bytes.len()).map_err(|_| "entry too large".to_string())?;
    out.extend(len.to_be_bytes());
    out.extend(bytes);
    Ok(())
}

impl Journal for FileJournal {
    fn election(
        &self,
        community: &str,
        election_id: &str,
        e: &StoredElection,
    ) -> Result<(), String> {
        let files = self.files(community, election_id)?;
        let files = files.lock().map_err(|e| e.to_string())?;
        files.replace("election.json", e).map_err(|e| e.to_string())
    }

    fn entry(
        &self,
        community: &str,
        election_id: &str,
        _index: u64,
        bytes: &[u8],
    ) -> Result<(), String> {
        let mut record = Vec::with_capacity(4 + bytes.len());
        push_entry(&mut record, bytes)?;
        let files = self.files(community, election_id)?;
        let mut files = files.lock().map_err(|e| e.to_string())?;
        files
            .append(Log::Entries, &record)
            .map_err(|e| e.to_string())
    }

    fn entries(
        &self,
        community: &str,
        election_id: &str,
        _first: u64,
        entries: &[Vec<u8>],
    ) -> Result<(), String> {
        let mut record = Vec::with_capacity(entries.iter().map(|e| 4 + e.len()).sum());
        for bytes in entries {
            push_entry(&mut record, bytes)?;
        }
        let files = self.files(community, election_id)?;
        let mut files = files.lock().map_err(|e| e.to_string())?;
        files
            .append(Log::Entries, &record)
            .map_err(|e| e.to_string())
    }

    fn receipt(
        &self,
        community: &str,
        election_id: &str,
        leaf: u64,
        token: &str,
    ) -> Result<(), String> {
        let len = u32::try_from(token.len()).map_err(|_| "token too large".to_string())?;
        let mut record = Vec::with_capacity(12 + token.len());
        record.extend(leaf.to_be_bytes());
        record.extend(len.to_be_bytes());
        record.extend(token.as_bytes());
        let files = self.files(community, election_id)?;
        let mut files = files.lock().map_err(|e| e.to_string())?;
        files
            .append(Log::Receipts, &record)
            .map_err(|e| e.to_string())
    }

    fn batch(&self, community: &str, election_id: &str, batch: Batch) -> Result<(), String> {
        let files = self.files(community, election_id)?;
        let files = files.lock().map_err(|e| e.to_string())?;
        files
            .replace("published.json", &batch)
            .map_err(|e| e.to_string())
    }

    fn secret(
        &self,
        community: &str,
        election_id: &str,
        leaf: u64,
        secret: &CastSecret,
    ) -> Result<(), String> {
        // On a line of its own whatever a crash left before it.
        let mut record = format!("\n{leaf} ").into_bytes();
        record.extend(secret.to_bytes()?);
        record.push(b'\n');
        let files = self.files(community, election_id)?;
        let mut files = files.lock().map_err(|e| e.to_string())?;
        files
            .append(Log::Secrets, &record)
            .map_err(|e| e.to_string())
    }

    fn forget_secrets(&self, community: &str, election_id: &str) -> Result<(), String> {
        let files = self.files(community, election_id)?;
        let mut files = files.lock().map_err(|e| e.to_string())?;
        files.forget_secrets().map_err(|e| e.to_string())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A fresh directory, removed when the test ends.
    struct Dir(PathBuf);

    impl Dir {
        fn new() -> Self {
            Self(std::env::temp_dir().join(format!("vti-voting-journal-{}", uuid::Uuid::new_v4())))
        }
    }

    impl Drop for Dir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn log(dir: &Dir) -> PathBuf {
        dir.0.join(dir_name("c", "e")).join("entries.log")
    }

    #[test]
    fn entries_written_together_read_back_as_entries() {
        let dir = Dir::new();
        let j = FileJournal::open(&dir.0).unwrap();
        j.entry("c", "e", 0, b"one").unwrap();
        j.entries("c", "e", 1, &[b"two".to_vec(), b"three".to_vec()])
            .unwrap();
        j.entry("c", "e", 3, b"four").unwrap();
        assert_eq!(
            read_entries(&log(&dir)).unwrap(),
            [&b"one"[..], b"two", b"three", b"four"]
        );
    }

    /// A crash inside a write of two entries leaves neither or the first, whole, wherever it
    /// tears: what [`vti_voting::service::BallotBox::restore`] completes.
    #[test]
    fn a_torn_write_of_two_entries_leaves_none_or_the_first() {
        let dir = Dir::new();
        let j = FileJournal::open(&dir.0).unwrap();
        j.entry("c", "e", 0, b"one").unwrap();
        j.entries("c", "e", 1, &[b"two".to_vec(), b"three".to_vec()])
            .unwrap();
        let whole = fs::read(log(&dir)).unwrap();
        for at in 7..whole.len() {
            fs::write(log(&dir), &whole[..at]).unwrap();
            let read = read_entries(&log(&dir)).unwrap();
            let want: &[&[u8]] = if at < 14 {
                &[b"one"]
            } else {
                &[b"one", b"two"]
            };
            assert_eq!(read, want, "torn at {at}");
        }
    }

    /// A failed write that could not be cut off holds up the next append until it is, so no entry
    /// ever follows one the ballot box refused.
    #[test]
    fn what_a_failed_write_left_is_cut_off_before_the_next_append() {
        let dir = Dir::new();
        let j = FileJournal::open(&dir.0).unwrap();
        j.entry("c", "e", 0, b"one").unwrap();
        let files = j.files("c", "e").unwrap();
        // A handle that can neither write nor truncate.
        files.lock().unwrap().entries = Some(File::open(log(&dir)).unwrap());
        assert!(
            j.entries("c", "e", 1, &[b"two".to_vec(), b"three".to_vec()])
                .is_err()
        );
        assert_eq!(files.lock().unwrap().cut_entries, Some(7));
        // What such a write may have left on the disk.
        let mut left = fs::read(log(&dir)).unwrap();
        push_entry(&mut left, b"two").unwrap();
        fs::write(log(&dir), left).unwrap();

        j.entry("c", "e", 1, b"other").unwrap();
        assert_eq!(files.lock().unwrap().cut_entries, None);
        assert_eq!(read_entries(&log(&dir)).unwrap(), [&b"one"[..], b"other"]);
    }

    fn secret(cast: &str) -> CastSecret {
        let nonce = vti_voting::commitment::Nonce::generate().to_text();
        let line = serde_json::json!({ "nonce": nonce, "cast": cast }).to_string();
        CastSecret::from_bytes(line.as_bytes()).unwrap()
    }

    fn secrets(dir: &Dir) -> PathBuf {
        dir.0.join(dir_name("c", "e")).join(SECRETS)
    }

    /// The leaves and lines a restart reads back.
    fn read_back(dir: &Dir) -> Vec<(u64, Vec<u8>)> {
        read_secrets(&secrets(dir))
            .unwrap()
            .iter()
            .map(|(leaf, s)| (*leaf, s.to_bytes().unwrap()))
            .collect()
    }

    /// VTI-VOT-061: a cast's secret is on disk for the ballot box's own user alone, from the
    /// file's first byte, also where a file was put back with other permissions.
    #[cfg(unix)]
    #[test]
    fn cast_secrets_are_readable_by_their_owner_alone() {
        use std::os::unix::fs::PermissionsExt;
        let dir = Dir::new();
        let j = FileJournal::open(&dir.0).unwrap();
        j.secret("c", "e", 1, &secret("a")).unwrap();
        let mode = || fs::metadata(secrets(&dir)).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode(), 0o600);
        fs::set_permissions(secrets(&dir), fs::Permissions::from_mode(0o644)).unwrap();
        let j = FileJournal::open(&dir.0).unwrap();
        j.secret("c", "e", 2, &secret("b")).unwrap();
        assert_eq!(mode(), 0o600);
        assert_eq!(read_back(&dir).len(), 2);
    }

    /// Wherever a crash tears the last secret, those before it read, and so do those after it.
    /// Reading changes nothing on disk.
    #[test]
    fn a_torn_secret_hides_no_other() {
        let dir = Dir::new();
        let j = FileJournal::open(&dir.0).unwrap();
        let (a, b, c) = (secret("a"), secret("b"), secret("c"));
        j.secret("c", "e", 1, &a).unwrap();
        let first = fs::read(secrets(&dir)).unwrap().len();
        j.secret("c", "e", 12, &b).unwrap();
        let whole = fs::read(secrets(&dir)).unwrap();
        let line = |leaf: u64, s: &CastSecret| (leaf, s.to_bytes().unwrap());
        assert_eq!(read_back(&dir), [line(1, &a), line(12, &b)]);
        for at in first..whole.len() - 1 {
            fs::write(secrets(&dir), &whole[..at]).unwrap();
            assert_eq!(read_back(&dir), [line(1, &a)], "torn at {at}");
            assert_eq!(fs::read(secrets(&dir)).unwrap().len(), at);
            let j = FileJournal::open(&dir.0).unwrap();
            j.secret("c", "e", 2, &c).unwrap();
            assert_eq!(read_back(&dir), [line(1, &a), line(2, &c)], "torn at {at}");
        }
    }

    #[test]
    fn forgotten_secrets_are_off_the_disk_and_forgetting_again_is_no_error() {
        let dir = Dir::new();
        let j = FileJournal::open(&dir.0).unwrap();
        j.forget_secrets("c", "e").unwrap();
        j.entry("c", "e", 0, b"one").unwrap();
        j.secret("c", "e", 1, &secret("a")).unwrap();
        for _ in 0..2 {
            j.forget_secrets("c", "e").unwrap();
            assert!(!secrets(&dir).exists());
        }
        assert_eq!(read_entries(&log(&dir)).unwrap(), [b"one"]);
        // One that cannot be removed is an error, for the ballot box to try again.
        fs::create_dir(secrets(&dir)).unwrap();
        assert!(j.forget_secrets("c", "e").is_err());
    }

    /// Secrets beside no registration are an election's that was lost, not one never made.
    #[test]
    fn secrets_without_their_election_are_reported() {
        let dir = Dir::new();
        let j = FileJournal::open(&dir.0).unwrap();
        j.secret("c", "e", 1, &secret("a")).unwrap();
        let loaded = j.load().unwrap();
        assert!(loaded.elections.is_empty());
        assert!(loaded.unreadable[0].why.contains(SECRETS));
    }

    /// VTI-VOT-054: the last batch is replaced whole. A write cut short leaves the one before, and
    /// a damaged record makes the election unreadable rather than guessing what it had shown.
    #[test]
    fn the_last_batch_is_kept_whole_or_the_election_is_not_read() {
        let dir = Dir::new();
        let j = FileJournal::open(&dir.0).unwrap();
        let stored: StoredElection =
            serde_json::from_value(serde_json::json!({ "manifest": {}, "parameters": {} }))
                .unwrap();
        j.election("c", "e", &stored).unwrap();
        let kept = || {
            let mut loaded = j.load().unwrap();
            loaded.elections.pop().map(|r| r.batch)
        };
        assert_eq!(kept(), Some(None));
        for size in [0, 7] {
            let batch = Batch { hour: 1, size };
            j.batch("c", "e", batch).unwrap();
            assert_eq!(kept(), Some(Some(batch)));
        }
        let path = dir.0.join(dir_name("c", "e")).join("published.json");
        let whole = fs::read(&path).unwrap();
        // Cut short before the rename.
        fs::write(path.with_file_name("published.json.tmp"), &whole[..5]).unwrap();
        assert_eq!(kept(), Some(Some(Batch { hour: 1, size: 7 })));
        // A write that fails before the rename leaves the last one as it was.
        let tmp = path.with_file_name("published.json.tmp");
        fs::remove_file(&tmp).unwrap();
        fs::create_dir(&tmp).unwrap();
        assert!(j.batch("c", "e", Batch { hour: 2, size: 9 }).is_err());
        assert_eq!(kept(), Some(Some(Batch { hour: 1, size: 7 })));
        for at in 0..whole.len() {
            fs::write(&path, &whole[..at]).unwrap();
            assert_eq!(kept(), None, "torn at {at}");
            let loaded = j.load().unwrap();
            assert!(loaded.unreadable[0].why.contains("published.json"));
        }
    }
}
