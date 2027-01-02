use std::collections::HashMap;
use std::ops::Bound;
use std::time::Duration;

use crate::config::{FjallTuning, StoreConfig};
use crate::error::AppError;
use fjall::{KeyspaceCreateOptions, PersistMode, Readable};
use serde::Serialize;
use serde::de::DeserializeOwned;
use tracing::{info, warn};

pub mod branch;
pub mod counter;
pub mod expiry_index;
pub mod flusher;
pub mod key_layout;
pub mod open_files;

#[cfg(feature = "encryption")]
pub(crate) mod encryption;

mod codec;
pub(crate) mod generation;
#[cfg(any(feature = "vsock-store", test))]
mod key_locks;
#[cfg(feature = "encryption")]
mod sealing;
#[cfg(feature = "encryption")]
pub use sealing::KeyPurpose;
#[cfg(feature = "vsock-store")]
pub mod vsock;
#[cfg(any(feature = "vsock-store", test))]
mod vsock_pool;

#[cfg(any(test, feature = "test-support"))]
pub mod test_fixture;

/// Timeout for blocking fjall operations. Prevents indefinite hangs if the
/// store deadlocks or I/O stalls.
const STORE_OP_TIMEOUT: Duration = Duration::from_secs(30);

/// Run a blocking operation with timeout.
async fn blocking_with_timeout<F, T>(f: F) -> Result<T, AppError>
where
    F: FnOnce() -> Result<T, AppError> + Send + 'static,
    T: Send + 'static,
{
    match tokio::time::timeout(STORE_OP_TIMEOUT, tokio::task::spawn_blocking(f)).await {
        Ok(Ok(result)) => result,
        Ok(Err(e)) => Err(AppError::Internal(format!("blocking task panicked: {e}"))),
        Err(_) => Err(AppError::Internal(format!(
            "store operation timed out after {}s",
            STORE_OP_TIMEOUT.as_secs()
        ))),
    }
}

/// A key-value pair of raw bytes from a prefix scan.
pub type RawKvPair = (Vec<u8>, Vec<u8>);

/// A bounded, directional read over a key range — see
/// [`KeyspaceHandle::scan_raw`].
///
/// Exists because the other read-many methods have no upper bound on what
/// they return: `prefix_iter_raw` materialises every pair under its prefix,
/// and over vsock that has to fit in one 16 MiB frame. A caller that wants
/// the newest few rows, or one page of them, states that here instead of
/// reading the whole keyspace and throwing most of it away.
///
/// Build one with [`ScanOpts::new`] or [`ScanOpts::newest_first`], then
/// [`ScanOpts::after`]. It is `#[non_exhaustive]` on purpose: this is a
/// published crate, a scan is obviously going to grow options,
/// and adding a field to a struct an outside crate
/// can build with a literal is a breaking change nobody remembers to mark.
#[derive(Debug, Clone)]
#[non_exhaustive]
pub struct ScanOpts {
    /// Only keys starting with these bytes. Empty means the whole keyspace.
    pub prefix: Vec<u8>,
    /// Resume point, **exclusive** and read in the scan's own direction:
    /// ascending yields keys `> after`, descending yields keys `< after`.
    /// A key outside `prefix` never widens the scan.
    pub after: Option<Vec<u8>>,
    /// Hard cap on returned pairs. Pick one that keeps a page well under
    /// the vsock frame cap.
    pub limit: usize,
    /// Yield newest-first (descending key order) rather than ascending.
    pub reverse: bool,
}

impl ScanOpts {
    /// Ascending scan of at most `limit` pairs under `prefix`.
    pub fn new(prefix: impl Into<Vec<u8>>, limit: usize) -> Self {
        Self {
            prefix: prefix.into(),
            after: None,
            limit,
            reverse: false,
        }
    }

    /// Descending (newest-first) scan of at most `limit` pairs under `prefix`.
    pub fn newest_first(prefix: impl Into<Vec<u8>>, limit: usize) -> Self {
        Self {
            reverse: true,
            ..Self::new(prefix, limit)
        }
    }

    /// Resume strictly after `key` in the scan's direction.
    #[must_use]
    pub fn after(mut self, key: impl Into<Vec<u8>>) -> Self {
        self.after = Some(key.into());
        self
    }
}

/// The key range a [`ScanOpts`] covers, as `(lower, upper)` bounds.
///
/// Shared by the local backend and the vsock fallback so they cannot
/// disagree about what `after` means at a prefix edge. `after` only ever
/// **tightens** the prefix's own range: a resume key outside the prefix is a
/// caller mistake that must not turn into a read of neighbouring rows.
///
/// **Mirrored by `enclave_proxy::storage::scan_bounds`**, which computes the
/// same range on the parent instance. The two live in separate cargo
/// workspaces and cannot share code without coupling them, so they are
/// pinned to the shared vectors in `scan_range_vectors.json` instead — a
/// change here needs the same change there, and a new edge case needs a new
/// vector.
pub(crate) fn scan_bounds(opts: &ScanOpts) -> (Bound<Vec<u8>>, Bound<Vec<u8>>) {
    let mut lower = if opts.prefix.is_empty() {
        Bound::Unbounded
    } else {
        Bound::Included(opts.prefix.clone())
    };
    let mut upper = prefix_upper_bound(&opts.prefix);

    if let Some(after) = &opts.after {
        if opts.reverse {
            let within = match &upper {
                Bound::Excluded(end) => after < end,
                _ => true,
            };
            if within {
                upper = Bound::Excluded(after.clone());
            }
        } else if after.as_slice() >= opts.prefix.as_slice() {
            lower = Bound::Excluded(after.clone());
        }
    }

    (lower, upper)
}

/// The exclusive end of everything starting with `prefix`: the prefix with
/// its last non-`0xFF` byte incremented. Unbounded when no such byte exists
/// (an empty prefix, or an all-`0xFF` one), since nothing sorts past it.
fn prefix_upper_bound(prefix: &[u8]) -> Bound<Vec<u8>> {
    let mut end = prefix.to_vec();
    while let Some(last) = end.pop() {
        if last < u8::MAX {
            end.push(last + 1);
            return Bound::Excluded(end);
        }
    }
    Bound::Unbounded
}

/// Apply a [`ScanOpts`] to pairs a backend could only hand over in bulk:
/// restrict them to the scan's bounds, order them in its direction, and cut
/// them to its limit.
///
/// Shared by the vsock fallback (a proxy without `OP_SCAN` can only return a
/// whole prefix) and [`ScanPager`]'s buffered mode, so the two cannot
/// disagree about what a page contains.
pub(crate) fn apply_scan_locally(mut pairs: Vec<RawKvPair>, opts: &ScanOpts) -> Vec<RawKvPair> {
    let bounds = scan_bounds(opts);
    pairs.retain(|(key, _)| key_in_bounds(key, &bounds));
    pairs.sort_unstable_by(|(left, _), (right, _)| left.cmp(right));
    if opts.reverse {
        pairs.reverse();
    }
    pairs.truncate(opts.limit);
    pairs
}

/// Does `key` fall inside `bounds`? The in-memory counterpart to the range a
/// backend would seek to.
pub(crate) fn key_in_bounds(key: &[u8], bounds: &(Bound<Vec<u8>>, Bound<Vec<u8>>)) -> bool {
    let (lower, upper) = bounds;
    let above = match lower {
        Bound::Included(bound) => key >= bound.as_slice(),
        Bound::Excluded(bound) => key > bound.as_slice(),
        Bound::Unbounded => true,
    };
    let below = match upper {
        Bound::Included(bound) => key <= bound.as_slice(),
        Bound::Excluded(bound) => key < bound.as_slice(),
        Bound::Unbounded => true,
    };
    above && below
}

/// Prefix of the error a vsock response larger than one frame produces.
///
/// Lives here, outside the `vsock-store` gate, because the construction site
/// (`vsock_pool`) and both matchers have to agree on it and the matchers are
/// not all gated. Shared rather than written out three times: the first
/// version of this compared against `AppError`'s *rendered* form, which
/// carries a `"internal error: "` prefix the raw message does not, so neither
/// matcher ever fired.
pub(crate) const OVERSIZED_RESPONSE_PREFIX: &str = "vsock response too large:";

/// Is this the "response did not fit one frame" error?
///
/// Matches the variant's payload, **not** `to_string()`: `AppError`'s
/// `Display` prepends its own kind, so a rendered error never starts with the
/// message it was built from.
pub(crate) fn is_oversized_response(error: &AppError) -> bool {
    matches!(error, AppError::Internal(message) if message.starts_with(OVERSIZED_RESPONSE_PREFIX))
}

/// The error an operator needs when a bulk read is the only option left and
/// the result does not fit one vsock frame. Raised rather than retried: the
/// request is deterministic, so a second attempt returns the same oversized
/// response.
pub(crate) fn map_oversized_bulk_read(error: AppError) -> AppError {
    if is_oversized_response(&error) {
        AppError::Internal(
            "bounded vsock scan is unavailable and the legacy response exceeds 16 MiB; \
             upgrade the enclave proxy"
                .into(),
        )
    } else {
        error
    }
}

/// A resumable, bounded walk over a key range.
///
/// Exists because the cost of a page is not the same on every backend. A
/// store that serves bounded scans natively answers each page in one
/// proportionate read. One that does not — an enclave talking to a proxy
/// from before `OP_SCAN` — can only return a whole prefix, so a caller that
/// loops on [`KeyspaceHandle::scan_raw`] re-reads, re-transfers and
/// re-decrypts the entire range *per page*: `ceil(rows / page)` times the
/// work the walk actually needs.
///
/// The pager makes that choice once instead of per call. Natively it is one
/// bounded read per page, exactly as a `scan_raw` loop would be. Otherwise it
/// takes the range once and serves every remaining page from memory, which is
/// what reading the whole prefix up front always cost.
///
/// Pages are yielded in [`ScanOpts`]'s direction, each at most
/// [`ScanOpts::limit`] pairs, resuming strictly beyond the last key of the
/// previous page. An empty page means the walk is over.
pub struct ScanPager {
    handle: KeyspaceHandle,
    /// Prefix, direction and page size for the whole walk. `after` seeds the
    /// first page and is superseded by `cursor` thereafter.
    opts: ScanOpts,
    /// Last key served, so the next page resumes strictly beyond it.
    cursor: Option<Vec<u8>>,
    /// The remainder of the range, read in one piece because the backend
    /// could not bound the read itself. `None` while reads are native.
    buffered: Option<std::vec::IntoIter<RawKvPair>>,
    done: bool,
}

impl ScanPager {
    fn new(handle: KeyspaceHandle, opts: ScanOpts) -> Self {
        Self {
            cursor: opts.after.clone(),
            // A zero page size can never make progress, and the buffered path
            // would spin on it: `take(0)` is empty forever without ever being
            // short of the limit.
            done: opts.limit == 0,
            handle,
            opts,
            buffered: None,
        }
    }

    /// The next page, or an empty `Vec` once the range is exhausted.
    pub async fn next_page(&mut self) -> Result<Vec<RawKvPair>, AppError> {
        if self.done {
            return Ok(Vec::new());
        }
        if self.buffered.is_some() {
            return Ok(self.take_buffered_page());
        }

        // Re-asked per page, not cached: a proxy swapped for an older build
        // mid-walk would otherwise put every remaining page back on the
        // per-page full read this type exists to avoid.
        if self.handle.has_native_scan().await {
            let mut opts = self.opts.clone();
            opts.after = self.cursor.clone();
            let page = self.handle.scan_raw(opts).await?;
            // A short page means the range ended. Nothing may return fewer
            // rows than asked for any *other* reason — a backend that capped
            // a page for size would end this walk early and silently.
            if page.len() < self.opts.limit {
                self.done = true;
            }
            if let Some((key, _)) = page.last() {
                self.cursor = Some(key.clone());
            } else {
                self.done = true;
            }
            return Ok(page);
        }

        self.buffer_remaining_range().await?;
        Ok(self.take_buffered_page())
    }

    /// Read everything left in the range in one request and keep it, because
    /// the backend cannot return less than all of it anyway.
    async fn buffer_remaining_range(&mut self) -> Result<(), AppError> {
        let pairs = self
            .handle
            .prefix_iter_raw(self.opts.prefix.clone())
            .await
            .map_err(map_oversized_bulk_read)?;
        let mut remaining = self.opts.clone();
        remaining.after = self.cursor.clone();
        remaining.limit = usize::MAX;
        self.buffered = Some(apply_scan_locally(pairs, &remaining).into_iter());
        Ok(())
    }

    fn take_buffered_page(&mut self) -> Vec<RawKvPair> {
        let buffered = self.buffered.as_mut().expect("buffer filled");
        let page: Vec<RawKvPair> = buffered.by_ref().take(self.opts.limit).collect();
        if page.len() < self.opts.limit {
            self.done = true;
        }
        if let Some((key, _)) = page.last() {
            self.cursor = Some(key.clone());
        }
        page
    }
}

/// fjall's on-disk "this directory is a database root" marker
/// (`fjall::file::VERSION_MARKER`, which the crate does not re-export).
const FJALL_VERSION_MARKER: &str = "version";

/// Does `data_dir` already hold a local (fjall) database?
///
/// Probes for fjall's own version marker — the same file
/// [`fjall::Database`] consults to decide "recover" versus "create new" —
/// so this cannot drift from what actually opening the store would do.
///
/// Deliberately **not** `data_dir.exists()`. A Docker bind mount, a
/// Kubernetes PVC, and an operator's `mkdir` all produce an
/// existing-but-storeless directory, which is a perfectly good target for
/// a fresh store. Only the marker means "there is state here".
pub fn local_store_exists(data_dir: &std::path::Path) -> bool {
    data_dir.join(FJALL_VERSION_MARKER).is_file()
}

// ===========================================================================
// Store — dispatches to local (fjall) or vsock backend
// ===========================================================================

/// Persistent key-value store.
///
/// Wraps either a local fjall database or a vsock-proxied store on the parent
/// EC2 instance. All consumers use this type uniformly.
#[derive(Clone)]
pub enum Store {
    /// Local fjall database (standard mode).
    Local(LocalStore),
    /// Vsock-proxied store on the parent (Nitro Enclave mode).
    #[cfg(feature = "vsock-store")]
    Vsock(vsock::VsockStore),
}

impl Store {
    /// Open a local fjall-backed store, with fjall's own memory tuning
    /// (block cache / write buffer / journal size — see [`FjallTuning`])
    /// left at its defaults. Every pre-existing call site uses this.
    pub fn open(config: &StoreConfig) -> Result<Self, AppError> {
        Self::open_with(config, &FjallTuning::default())
    }

    /// [`Self::open`], applying `tuning`'s fjall memory settings. Only the
    /// VTA's and VTC's real startup paths build a non-default
    /// [`FjallTuning`] (their loaded config file, then an env var
    /// override) and call this directly — everywhere else keeps calling
    /// [`Self::open`], which is this with [`FjallTuning::default()`] (every
    /// field unset), so nothing that already opened a store needed to
    /// change.
    pub fn open_with(config: &StoreConfig, tuning: &FjallTuning) -> Result<Self, AppError> {
        Ok(Store::Local(LocalStore::open_with(config, tuning)?))
    }

    /// Connect to the parent's vsock storage proxy.
    #[cfg(feature = "vsock-store")]
    pub async fn connect_vsock(port: Option<u32>) -> Result<Self, AppError> {
        Ok(Store::Vsock(vsock::VsockStore::connect(port).await?))
    }

    /// Test fixtures only: keep `guard` alive until the database has closed,
    /// that is until this store and every keyspace handle opened from it
    /// **after** this call have dropped. Used to delete a test's data
    /// directory only once nothing can still write to it: a directory removed
    /// under a live database makes fjall's next flush or compaction fail and
    /// poison the store.
    #[cfg(any(test, feature = "test-support"))]
    pub fn holding<T: Send + Sync + 'static>(self, guard: T) -> Self {
        match self {
            Store::Local(mut s) => {
                s.keep_alive = Some(std::sync::Arc::new(guard));
                Store::Local(s)
            }
            #[cfg(feature = "vsock-store")]
            other => other,
        }
    }

    /// Register the services' declared key layouts, one per keyspace name.
    /// Every later [`Self::keyspace`] call whose name has one attaches it
    /// ([`KeyspaceHandle::with_layout`]): the census in debug builds, and what
    /// key hiding tokenises by. Callers of `keyspace(name)` do not change.
    ///
    /// Handles opened before this call keep no layout. A vsock (TEE) store
    /// ignores it, as [`KeyspaceHandle::with_layout`] does.
    pub fn with_layouts(self, layouts: &'static [key_layout::KeyspaceLayout]) -> Self {
        match self {
            Store::Local(s) => Store::Local(s.with_layouts(layouts)),
            #[cfg(feature = "vsock-store")]
            other => other,
        }
    }

    /// Hide the keys of every keyspace opened from this store (or any clone
    /// of it) from now on **and given an encryption key**
    /// ([`KeyspaceHandle::with_encryption`]): keys are tokenised by the
    /// keyspace's declared layout under the key-index key derived from that
    /// handle's own encryption key ([`key_layout::KeyIndexKey::derive`]), and
    /// values written as `VAE2`. Deriving it per handle keeps tokens and
    /// values under one storage key even across a restore that changes it.
    /// A handle opened bare (the `bootstrap` keyspace) stays as it is.
    ///
    /// For a store whose encrypted keyspaces have all been migrated
    /// ([`KeyspaceHandle::migrate_to_hidden`]): hiding reads only the hidden
    /// form, never a mix. Needs [`Self::with_layouts`] first; idempotent.
    /// Refused on a vsock (TEE) store, whose key hiding is deferred
    /// (post-quantum-vta design note, D10).
    #[cfg(feature = "encryption")]
    pub fn enable_key_hiding(&self) -> Result<(), AppError> {
        match self {
            Store::Local(s) => s.enable_key_hiding(),
            #[cfg(feature = "vsock-store")]
            Store::Vsock(_) => Err(AppError::Internal(
                "key hiding is not supported on a vsock (TEE) store".into(),
            )),
        }
    }

    /// Whether [`Self::enable_key_hiding`] has been called on this store.
    pub fn hides_keys(&self) -> bool {
        match self {
            Store::Local(s) => s.hides_keys(),
            #[cfg(feature = "vsock-store")]
            Store::Vsock(_) => false,
        }
    }

    /// Open the keyspace `name`. On a store [sealed](Self::seal) the handle
    /// comes out encrypted under the storage key, unless `name` was declared
    /// bare; the caller never holds the key.
    pub fn keyspace(&self, name: &str) -> Result<KeyspaceHandle, AppError> {
        let handle = self.unsealed_keyspace(name)?;
        #[cfg(feature = "encryption")]
        if let Some(key) = self.sealing().key_for(name) {
            return Ok(handle.with_encryption(key));
        }
        Ok(handle)
    }

    /// Give the store its storage key, once, at boot: every keyspace opened
    /// from this store (or any clone of it) from now on is encrypted under it,
    /// except those named in `bare`, which stay unencrypted by design. Handles
    /// opened before this call are unchanged.
    ///
    /// Sealing again with the same key and `bare` is a no-op; with a different
    /// key it is refused. This is how a VTA's keyspaces get their key without
    /// it passing through the code that uses them (post-quantum-vta §5.8.2).
    #[cfg(feature = "encryption")]
    pub fn seal(&self, key: [u8; 32], bare: &'static [&'static str]) -> Result<(), AppError> {
        self.sealing().seal(key, bare)
    }

    /// A key derived from the storage key for one named purpose, or `None` on
    /// a store that is not sealed. The storage key itself never leaves the
    /// store; each purpose has its own domain-separated derivation.
    #[cfg(feature = "encryption")]
    pub fn derived_key(&self, purpose: KeyPurpose) -> Option<zeroize::Zeroizing<[u8; 32]>> {
        self.sealing().derive(purpose)
    }

    /// The keyspace `name` with no encryption and no key hiding, whether or not
    /// the store is sealed: its rows exactly as they are on disk.
    ///
    /// For store maintenance that must reach rows whatever key they were
    /// written under — moving rows into the encrypted or hidden form, and a
    /// restore's wipe of rows a previous key sealed — and nothing else. Every
    /// caller is listed in the workspace's store-key census.
    pub fn unsealed_keyspace(&self, name: &str) -> Result<KeyspaceHandle, AppError> {
        Ok(match self {
            Store::Local(s) => KeyspaceHandle::Local(s.keyspace(name)?),
            #[cfg(feature = "vsock-store")]
            Store::Vsock(s) => KeyspaceHandle::Vsock(s.keyspace(name)?),
        })
    }

    /// Test fixtures only: this store as a process restarted on the same data
    /// directory sees it — the same database, not yet sealed. A restart is how
    /// a store comes to be sealed under a different key (a restore that brought
    /// another seed), and an in-process test cannot reopen the database.
    #[cfg(all(any(test, feature = "test-support"), feature = "encryption"))]
    pub fn restarted(&self) -> Store {
        match self {
            Store::Local(s) => {
                let mut s = s.clone();
                s.sealing = Default::default();
                Store::Local(s)
            }
            #[cfg(feature = "vsock-store")]
            other => other.clone(),
        }
    }

    /// Whether [`Self::seal`] has been called on this store.
    pub fn is_sealed(&self) -> bool {
        #[cfg(feature = "encryption")]
        {
            self.sealing().is_sealed()
        }
        #[cfg(not(feature = "encryption"))]
        {
            false
        }
    }

    #[cfg(feature = "encryption")]
    fn sealing(&self) -> &sealing::Sealing {
        match self {
            Store::Local(s) => &s.sealing,
            #[cfg(feature = "vsock-store")]
            Store::Vsock(s) => s.sealing(),
        }
    }

    pub async fn persist(&self) -> Result<(), AppError> {
        match self {
            Store::Local(s) => s.persist().await,
            #[cfg(feature = "vsock-store")]
            Store::Vsock(s) => s.persist().await,
        }
    }
}

// ===========================================================================
// KeyspaceHandle — dispatches to local (fjall) or vsock backend
// ===========================================================================

/// The longest key the store accepts, in bytes: the largest key
/// `lsm-tree` (under fjall) can hold. A key of 64 KiB or more is refused.
pub const MAX_KEY_LEN: usize = u16::MAX as usize;

/// Refuse a key the store cannot hold: empty, or longer than [`MAX_KEY_LEN`].
///
/// `lsm-tree` **asserts** both bounds, so a key outside them panics inside the
/// store rather than returning an error, and a panic there poisons the
/// database: every later operation fails, and the failed write is replayed at
/// startup, so the node does not come back either (SEC-4254, where one Trust
/// Task with `"id": ""` took a service down). Keys are often derived from
/// caller-chosen values (document ids, DIDs, credential ids), so every
/// key-taking [`KeyspaceHandle`] and [`LocalKeyspaceHandle`] method calls this
/// before the key goes anywhere near fjall or the vsock proxy, and an unusable
/// key is an ordinary [`AppError::Validation`].
///
/// Prefixes and range bounds are not keys: an empty prefix (every row) stays
/// valid.
pub fn check_key(key: &[u8]) -> Result<(), AppError> {
    if key.is_empty() {
        Err(AppError::Validation(
            "an empty store key is not accepted".into(),
        ))
    } else if key.len() > MAX_KEY_LEN {
        Err(AppError::Validation(format!(
            "a store key longer than {MAX_KEY_LEN} bytes is not accepted"
        )))
    } else {
        Ok(())
    }
}

/// [`check_key`] over a key in any of the forms the handle methods take.
fn checked_key(key: impl Into<Vec<u8>>) -> Result<Vec<u8>, AppError> {
    let key = key.into();
    check_key(&key)?;
    Ok(key)
}

/// Handle to a keyspace with optional transparent encryption.
///
/// Wraps either a local fjall keyspace or a vsock-proxied keyspace.
/// Encryption is always applied locally (before data leaves the enclave).
#[derive(Clone)]
pub enum KeyspaceHandle {
    Local(LocalKeyspaceHandle),
    #[cfg(feature = "vsock-store")]
    Vsock(vsock::VsockKeyspaceHandle),
}

impl KeyspaceHandle {
    #[cfg(feature = "encryption")]
    pub fn with_encryption(self, key: [u8; 32]) -> Self {
        match self {
            KeyspaceHandle::Local(h) => KeyspaceHandle::Local(h.with_encryption(key)),
            #[cfg(feature = "vsock-store")]
            KeyspaceHandle::Vsock(h) => KeyspaceHandle::Vsock(h.with_encryption(key)),
        }
    }

    /// Attach this keyspace's declared key layout (the census, and what key
    /// hiding tokenises by). See [`LocalKeyspaceHandle::with_layout`]. A
    /// vsock handle ignores it: hiding a TEE store's keys is deferred
    /// (post-quantum-vta design note, D10).
    pub fn with_layout(self, layout: &'static key_layout::KeyspaceLayout) -> Self {
        match self {
            KeyspaceHandle::Local(h) => KeyspaceHandle::Local(h.with_layout(layout)),
            #[cfg(feature = "vsock-store")]
            KeyspaceHandle::Vsock(h) => KeyspaceHandle::Vsock(h),
        }
    }

    /// Tokenise this keyspace's keys. See
    /// [`LocalKeyspaceHandle::with_key_hiding`]; refused on a vsock handle.
    #[cfg(feature = "encryption")]
    pub fn with_key_hiding(
        self,
        k_idx: std::sync::Arc<key_layout::KeyIndexKey>,
    ) -> Result<Self, AppError> {
        match self {
            KeyspaceHandle::Local(h) => Ok(KeyspaceHandle::Local(h.with_key_hiding(k_idx)?)),
            #[cfg(feature = "vsock-store")]
            KeyspaceHandle::Vsock(_) => Err(AppError::Internal(
                "key hiding is not supported on a vsock (TEE) store".into(),
            )),
        }
    }

    /// Whether this handle tokenises its keys.
    pub fn hides_keys(&self) -> bool {
        match self {
            KeyspaceHandle::Local(h) => h.hides_keys(),
            #[cfg(feature = "vsock-store")]
            KeyspaceHandle::Vsock(_) => false,
        }
    }

    /// Whether the row `key` opens under this handle's storage key; `None` if
    /// there is no such row. An error means that it could not be read, which
    /// says nothing about the key: [`Self::get_raw`] gives one for both.
    pub async fn opens(&self, key: impl Into<Vec<u8>>) -> Result<Option<bool>, AppError> {
        let key = checked_key(key)?;
        match self {
            KeyspaceHandle::Local(h) => h.opens(key).await,
            #[cfg(feature = "vsock-store")]
            KeyspaceHandle::Vsock(h) => h.opens(key).await,
        }
    }

    /// The name the row `key` has on disk, which is what a scan of
    /// [`Store::unsealed_keyspace`] yields: `key` itself unless this handle
    /// hides names.
    pub fn disk_name(&self, key: impl Into<Vec<u8>>) -> Result<Vec<u8>, AppError> {
        let key = checked_key(key)?;
        match self {
            KeyspaceHandle::Local(h) => h.codec.disk_key(&key),
            #[cfg(feature = "vsock-store")]
            KeyspaceHandle::Vsock(_) => Ok(key),
        }
    }

    pub fn is_encrypted(&self) -> bool {
        match self {
            KeyspaceHandle::Local(h) => h.is_encrypted(),
            #[cfg(feature = "vsock-store")]
            KeyspaceHandle::Vsock(h) => h.is_encrypted(),
        }
    }

    /// A cache ticket for this keyspace: `Some(generation)` while no write
    /// through any handle for this keyspace is in flight or has an unknown
    /// outcome, `None` otherwise ("read through, cache nothing").
    ///
    /// The protocol for caching a value derived from this keyspace: take a
    /// ticket *before* reading; serve a cached value only if it was cached
    /// under the current ticket; cache a fresh read only if the ticket taken
    /// before it is still the current one ([`Self::ticket_is_current`]). The
    /// `store::generation` module docs give the argument, including why a
    /// write the parent applies after its future was cancelled cannot leave
    /// a stale value cached. State is process-local only.
    pub fn cache_ticket(&self) -> Option<u64> {
        self.writes().ticket()
    }

    /// Whether `ticket` is still current: nothing has been written, begun,
    /// or abandoned in this keyspace since it was taken.
    pub fn ticket_is_current(&self, ticket: u64) -> bool {
        self.writes().ticket() == Some(ticket)
    }

    /// Which keyspace this handle's tickets count the writes of: the same
    /// for every handle of one keyspace of one store, and unique in the
    /// process otherwise. A ticket alone is a per-keyspace count, so a cache
    /// held outside the handle (a process-wide one) keys by this as well, or
    /// two stores' keyspaces at the same count would read each other's.
    pub fn cache_scope(&self) -> u64 {
        self.writes().scope()
    }

    fn writes(&self) -> &generation::KeyspaceWrites {
        match self {
            KeyspaceHandle::Local(h) => &h.writes,
            #[cfg(feature = "vsock-store")]
            KeyspaceHandle::Vsock(h) => h.writes(),
        }
    }

    /// Test-only: hold a local write open, as a running write would.
    #[cfg(test)]
    pub(crate) fn begin_local_write_for_test(&self) -> generation::WriteGuard {
        match self {
            KeyspaceHandle::Local(h) => h.writes.begin().known_on_drop(),
            #[cfg(feature = "vsock-store")]
            KeyspaceHandle::Vsock(_) => unimplemented!("local-store tests only"),
        }
    }

    /// Test-only: delete `key` *without* recording a write — the one way to
    /// change a row behind a cache's back, used to prove a cache hit reads
    /// nothing. Never compiled into a build.
    #[cfg(test)]
    pub(crate) async fn remove_untracked(&self, key: impl Into<Vec<u8>>) -> Result<(), AppError> {
        match self {
            KeyspaceHandle::Local(h) => {
                let key = key.into();
                let ks = h.keyspace.clone();
                blocking_with_timeout(move || Ok(ks.remove(key)?)).await
            }
            #[cfg(feature = "vsock-store")]
            KeyspaceHandle::Vsock(_) => unimplemented!("local-store tests only"),
        }
    }

    /// Re-encrypt every legacy plaintext row in this keyspace under `key`,
    /// in place, so a store first written before encryption-at-rest was
    /// enabled can be read by an encrypted handle.
    ///
    /// Must be called on a **bare** handle (no encryption configured): it
    /// reads raw bytes *without* decrypting, then writes each plaintext
    /// row back through an encrypted handle. Returns the number of rows
    /// newly encrypted.
    ///
    /// **Idempotent and crash-safe.** Rows already in the v1 encrypted
    /// format ([`encryption::is_v1_encrypted`]) are skipped, so an
    /// interrupted run leaves a mix of encrypted + plaintext rows that a
    /// re-run completes. The format magic (`VAE1`) is what distinguishes
    /// the two; no value this is used for (serde-JSON state, raw key
    /// bytes) begins with those four bytes, so detection is unambiguous.
    ///
    /// This deliberately does **not** add a lenient read-fallback to the
    /// decrypt path — that would reintroduce the cut-and-paste downgrade
    /// hole [`encryption`] documents. The store stays strictly
    /// fail-closed; migration is a one-shot forward conversion.
    #[cfg(feature = "encryption")]
    pub async fn migrate_to_encrypted(&self, key: [u8; 32]) -> Result<usize, AppError> {
        if self.is_encrypted() {
            return Err(AppError::Internal(
                "migrate_to_encrypted must be called on a bare (unencrypted) keyspace handle"
                    .into(),
            ));
        }
        // Bare read: returns raw on-disk bytes with no decryption, so
        // both legacy plaintext rows and any already-encrypted rows from
        // a prior partial run come back verbatim.
        let rows = self.prefix_iter_raw(Vec::<u8>::new()).await?;
        let encrypted = self.clone().with_encryption(key);
        let mut migrated = 0usize;
        for (k, v) in rows {
            if encryption::is_v1_encrypted(&v) {
                continue;
            }
            // insert_raw on the encrypted handle re-encrypts the value
            // bound to its (keyspace, key) AAD location.
            encrypted.insert_raw(k, v).await?;
            migrated += 1;
        }
        Ok(migrated)
    }

    /// Move every row of this keyspace into the hidden form: keys tokenised
    /// under `k_idx` by the keyspace's declared layout, values sealed as
    /// `VAE2`, both under `enc_key`. See [`LocalKeyspaceHandle::migrate_to_hidden`].
    /// Refused on a vsock (TEE) handle (D10).
    #[cfg(feature = "encryption")]
    pub async fn migrate_to_hidden(&self, enc_key: [u8; 32]) -> Result<usize, AppError> {
        match self {
            KeyspaceHandle::Local(h) => h.migrate_to_hidden(enc_key).await,
            #[cfg(feature = "vsock-store")]
            KeyspaceHandle::Vsock(_) => Err(AppError::Internal(
                "key hiding is not supported on a vsock (TEE) store".into(),
            )),
        }
    }

    /// Durably flush the store to disk (a write barrier).
    ///
    /// Persistence is store-wide, not per-keyspace: the local backend
    /// fsyncs the shared fjall journal, the vsock backend asks the
    /// parent proxy to flush. Call after security-critical writes whose
    /// loss on crash would violate an invariant (carve-out close,
    /// counter allocation) — once this returns, the writes survive
    /// power loss.
    pub async fn persist(&self) -> Result<(), AppError> {
        match self {
            KeyspaceHandle::Local(h) => h.persist().await,
            #[cfg(feature = "vsock-store")]
            KeyspaceHandle::Vsock(h) => h.persist().await,
        }
    }

    /// Can the store behind this handle still serve requests? A cheap
    /// check for a readiness probe (`vti_common::health`), never an fsync
    /// and never a write of its own.
    ///
    /// - **Local**: the journal accepts a flush to OS buffers, which fails
    ///   with `fjall::Error::Poisoned` once fjall has poisoned the database
    ///   after an I/O error (checked first, so that answer is never masked),
    ///   and the database root still holds fjall's version marker (a deleted
    ///   or unmounted data directory goes unnoticed by an open database until
    ///   its next flush).
    /// - **Vsock**: one read round trip through the parent's storage proxy.
    pub async fn probe(&self) -> Result<(), AppError> {
        match self {
            KeyspaceHandle::Local(h) => h.probe().await,
            #[cfg(feature = "vsock-store")]
            KeyspaceHandle::Vsock(h) => h.probe().await,
        }
    }

    pub async fn insert<V: Serialize>(
        &self,
        key: impl Into<Vec<u8>>,
        value: &V,
    ) -> Result<(), AppError> {
        let key = checked_key(key)?;
        match self {
            KeyspaceHandle::Local(h) => h.insert(key, value).await,
            #[cfg(feature = "vsock-store")]
            KeyspaceHandle::Vsock(h) => h.insert(key, value).await,
        }
    }

    /// Insert `value` at `key` only if `key` is currently absent.
    /// Returns `true` when the insert happened, `false` when the key
    /// already existed (the stored value is left untouched).
    ///
    /// Atomic on both variants: exactly one of two racing callers observes
    /// `true`. The local store runs the check and insert under its keyspace
    /// write lock; the vsock store holds the key's lock across its two round
    /// trips (see `key_locks`).
    pub async fn insert_if_absent<V: Serialize>(
        &self,
        key: impl Into<Vec<u8>>,
        value: &V,
    ) -> Result<bool, AppError> {
        let key = checked_key(key)?;
        match self {
            KeyspaceHandle::Local(h) => h.insert_if_absent(key, value).await,
            #[cfg(feature = "vsock-store")]
            KeyspaceHandle::Vsock(h) => h.insert_if_absent(key, value).await,
        }
    }

    /// Raw-bytes variant of [`KeyspaceHandle::insert_if_absent`] — same
    /// semantics, for values that are stored via `insert_raw`/`get_raw`
    /// rather than as serde JSON.
    pub async fn insert_raw_if_absent(
        &self,
        key: impl Into<Vec<u8>>,
        value: impl Into<Vec<u8>>,
    ) -> Result<bool, AppError> {
        let key = checked_key(key)?;
        match self {
            KeyspaceHandle::Local(h) => h.insert_raw_if_absent(key, value).await,
            #[cfg(feature = "vsock-store")]
            KeyspaceHandle::Vsock(h) => h.insert_raw_if_absent(key, value).await,
        }
    }

    pub async fn get<V: DeserializeOwned + Send + 'static>(
        &self,
        key: impl Into<Vec<u8>>,
    ) -> Result<Option<V>, AppError> {
        let key = checked_key(key)?;
        match self {
            KeyspaceHandle::Local(h) => h.get(key).await,
            #[cfg(feature = "vsock-store")]
            KeyspaceHandle::Vsock(h) => h.get(key).await,
        }
    }

    pub async fn remove(&self, key: impl Into<Vec<u8>>) -> Result<(), AppError> {
        let key = checked_key(key)?;
        match self {
            KeyspaceHandle::Local(h) => h.remove(key).await,
            #[cfg(feature = "vsock-store")]
            KeyspaceHandle::Vsock(h) => h.remove(key).await,
        }
    }

    /// Atomic `GET` + `DELETE` — see
    /// [`LocalKeyspaceHandle::take_raw`]. Exactly one of two racing callers
    /// receives the value: this is what makes a refresh token single-use
    /// (RFC 9700 §4.14.2). The vsock store holds the key's lock across the
    /// read and the delete (see `key_locks`).
    pub async fn take_raw(&self, key: impl Into<Vec<u8>>) -> Result<Option<Vec<u8>>, AppError> {
        let key = checked_key(key)?;
        match self {
            KeyspaceHandle::Local(h) => h.take_raw(key).await,
            #[cfg(feature = "vsock-store")]
            KeyspaceHandle::Vsock(h) => h.take_raw(key).await,
        }
    }

    pub async fn insert_raw(
        &self,
        key: impl Into<Vec<u8>>,
        value: impl Into<Vec<u8>>,
    ) -> Result<(), AppError> {
        let key = checked_key(key)?;
        match self {
            KeyspaceHandle::Local(h) => h.insert_raw(key, value).await,
            #[cfg(feature = "vsock-store")]
            KeyspaceHandle::Vsock(h) => h.insert_raw(key, value).await,
        }
    }

    pub async fn get_raw(&self, key: impl Into<Vec<u8>>) -> Result<Option<Vec<u8>>, AppError> {
        let key = checked_key(key)?;
        match self {
            KeyspaceHandle::Local(h) => h.get_raw(key).await,
            #[cfg(feature = "vsock-store")]
            KeyspaceHandle::Vsock(h) => h.get_raw(key).await,
        }
    }

    pub async fn prefix_iter_raw(
        &self,
        prefix: impl Into<Vec<u8>>,
    ) -> Result<Vec<RawKvPair>, AppError> {
        match self {
            KeyspaceHandle::Local(h) => h.prefix_iter_raw(prefix).await,
            #[cfg(feature = "vsock-store")]
            KeyspaceHandle::Vsock(h) => h.prefix_iter_raw(prefix).await,
        }
    }

    /// Iterate key/value pairs whose key is `>= from` (inclusive lower
    /// bound, unbounded above), in ascending key order. Unlike
    /// [`Self::prefix_iter_raw`] this **seeks** to `from` rather than
    /// scanning from the start of the keyspace — used by the registry
    /// syncer's audit-tail walk to skip already-processed history
    /// (audit keys are `<rfc3339-ts>:<event_id>`, which sort
    /// chronologically), so per-tick cost is proportional to new rows
    /// rather than the whole audit log.
    pub async fn range_from_raw(
        &self,
        from: impl Into<Vec<u8>>,
    ) -> Result<Vec<RawKvPair>, AppError> {
        match self {
            KeyspaceHandle::Local(h) => h.range_from_raw(from).await,
            #[cfg(feature = "vsock-store")]
            KeyspaceHandle::Vsock(h) => h.range_from_raw(from).await,
        }
    }

    /// Read at most [`ScanOpts::limit`] pairs under [`ScanOpts::prefix`], in
    /// the requested direction, resuming after [`ScanOpts::after`].
    ///
    /// The bounded counterpart to [`Self::prefix_iter_raw`]: cost is a
    /// function of `limit`, not of how much the keyspace holds. That is the
    /// difference between working and not working over vsock, where the whole
    /// result has to fit in one frame — reading the newest row of a 19 MB
    /// audit log must not mean shipping 19 MB.
    pub async fn scan_raw(&self, opts: ScanOpts) -> Result<Vec<RawKvPair>, AppError> {
        match self {
            KeyspaceHandle::Local(h) => h.scan_raw(opts).await,
            #[cfg(feature = "vsock-store")]
            KeyspaceHandle::Vsock(h) => h.scan_raw(opts).await,
        }
    }

    /// Walk a key range one bounded page at a time.
    ///
    /// Prefer this to a loop over [`Self::scan_raw`] whenever the number of
    /// pages is not known to be small: it costs the same on a backend that
    /// bounds reads natively, and avoids re-reading the whole range per page
    /// on one that cannot. See [`ScanPager`].
    pub fn scan_pager(&self, opts: ScanOpts) -> ScanPager {
        ScanPager::new(self.clone(), opts)
    }

    /// Whether this backend bounds [`Self::scan_raw`] itself.
    ///
    /// Local fjall always does — it seeks to the range. Over vsock it depends
    /// on the proxy: one that predates `OP_SCAN` can only return a whole
    /// prefix, which `scan_raw` then trims locally. Only [`ScanPager`] needs
    /// to know, to pick its strategy.
    async fn has_native_scan(&self) -> bool {
        match self {
            KeyspaceHandle::Local(_) => true,
            #[cfg(feature = "vsock-store")]
            KeyspaceHandle::Vsock(h) => h.has_native_scan().await,
        }
    }

    pub async fn prefix_keys(&self, prefix: impl Into<Vec<u8>>) -> Result<Vec<Vec<u8>>, AppError> {
        match self {
            KeyspaceHandle::Local(h) => h.prefix_keys(prefix).await,
            #[cfg(feature = "vsock-store")]
            KeyspaceHandle::Vsock(h) => h.prefix_keys(prefix).await,
        }
    }

    pub async fn approximate_len(&self) -> Result<usize, AppError> {
        match self {
            KeyspaceHandle::Local(h) => h.approximate_len().await,
            #[cfg(feature = "vsock-store")]
            KeyspaceHandle::Vsock(h) => h.approximate_len().await,
        }
    }

    pub async fn swap<V: Serialize>(
        &self,
        old_key: impl Into<Vec<u8>>,
        new_key: impl Into<Vec<u8>>,
        value: &V,
    ) -> Result<bool, AppError> {
        let old_key = checked_key(old_key)?;
        let new_key = checked_key(new_key)?;
        match self {
            KeyspaceHandle::Local(h) => h.swap(old_key, new_key, value).await,
            #[cfg(feature = "vsock-store")]
            KeyspaceHandle::Vsock(h) => h.swap(old_key, new_key, value).await,
        }
    }

    /// Move a row to a new key, only while it still holds exactly `expected`
    /// (its plaintext as read earlier), writing `value` at `new_key`. See
    /// [`LocalKeyspaceHandle::move_if_unchanged`].
    ///
    /// Atomic on both variants; the vsock store holds both keys' locks.
    pub async fn move_if_unchanged<V: Serialize>(
        &self,
        old_key: impl Into<Vec<u8>>,
        expected: Vec<u8>,
        new_key: impl Into<Vec<u8>>,
        value: &V,
    ) -> Result<MoveOutcome, AppError> {
        let old_key = checked_key(old_key)?;
        let new_key = checked_key(new_key)?;
        match self {
            KeyspaceHandle::Local(h) => {
                h.move_if_unchanged(old_key, expected, new_key, value).await
            }
            #[cfg(feature = "vsock-store")]
            KeyspaceHandle::Vsock(h) => {
                h.move_if_unchanged(old_key, expected, new_key, value).await
            }
        }
    }

    /// The local database's journal sequence number — one per journal
    /// record, shared by every keyspace of the database — or `None` on the
    /// vsock store.
    ///
    /// For tests: whether a multi-key write is one journal record (all or none
    /// after a crash) or several is otherwise invisible until a crash lands
    /// between them.
    #[doc(hidden)]
    pub fn journal_seqno(&self) -> Option<u64> {
        match self {
            KeyspaceHandle::Local(h) => Some(h.db.seqno()),
            #[cfg(feature = "vsock-store")]
            KeyspaceHandle::Vsock(_) => None,
        }
    }

    /// Apply `batch`'s writes only if every one of its preconditions holds,
    /// as one operation.
    ///
    /// Atomic with respect to every other multi-step operation on this
    /// keyspace (exactly one of two racing batches requiring the same key
    /// absent is applied) and, on the local store and on a proxy that serves
    /// OP_APPLY_BATCH, with respect to a crash: the writes are one journal
    /// record, so recovery replays all of them or none. A proxy without it
    /// gets the batch as single operations under the enclave's key locks —
    /// still exclusive, but a crash can land between them, as with every
    /// other atomic operation's fallback.
    ///
    /// A refused batch writes nothing. A batch with no writes only checks.
    pub async fn apply_batch(&self, batch: Batch) -> Result<BatchOutcome, AppError> {
        batch.validate()?;
        match self {
            KeyspaceHandle::Local(h) => h.apply_batch(batch).await,
            #[cfg(feature = "vsock-store")]
            KeyspaceHandle::Vsock(h) => h.apply_batch(batch).await,
        }
    }
}

// ===========================================================================
// Batch — several writes to one keyspace and their preconditions, as one
// ===========================================================================

/// One precondition of a [`Batch`], checked against the keyspace as it is
/// before any of the batch's writes.
#[derive(Clone, Debug)]
pub(crate) enum Check {
    /// No row at the key.
    Absent(Vec<u8>),
    /// A row at the key, whatever it holds.
    Present(Vec<u8>),
    /// A row at the key holding exactly these plaintext bytes.
    Unchanged(Vec<u8>, Vec<u8>),
}

impl Check {
    #[cfg(feature = "vsock-store")]
    pub(crate) fn key(&self) -> &[u8] {
        match self {
            Check::Absent(k) | Check::Present(k) | Check::Unchanged(k, _) => k,
        }
    }
}

/// One write of a [`Batch`]. A `Put` value is plaintext until the batch is
/// applied, when it is encrypted for its own key like any other insert.
#[derive(Clone, Debug)]
pub(crate) enum Write {
    Put(Vec<u8>, Vec<u8>),
    Delete(Vec<u8>),
}

impl Write {
    pub(crate) fn key(&self) -> &[u8] {
        match self {
            Write::Put(k, _) | Write::Delete(k) => k,
        }
    }
}

/// Writes to one keyspace, applied together only if every precondition
/// holds — see [`KeyspaceHandle::apply_batch`].
///
/// Preconditions are checked against the keyspace before any of the writes;
/// a key may be written at most once per batch.
#[derive(Clone, Debug, Default)]
pub struct Batch {
    pub(crate) checks: Vec<Check>,
    pub(crate) writes: Vec<Write>,
}

impl Batch {
    pub fn new() -> Self {
        Self::default()
    }

    /// Apply only if no row is stored at `key`.
    pub fn require_absent(&mut self, key: impl Into<Vec<u8>>) -> &mut Self {
        self.checks.push(Check::Absent(key.into()));
        self
    }

    /// Apply only if a row is stored at `key`.
    pub fn require_present(&mut self, key: impl Into<Vec<u8>>) -> &mut Self {
        self.checks.push(Check::Present(key.into()));
        self
    }

    /// Apply only if the row at `key` still holds exactly `expected` — its
    /// plaintext as [`KeyspaceHandle::get_raw`] returned it. A missing row
    /// fails this check.
    pub fn require_unchanged(
        &mut self,
        key: impl Into<Vec<u8>>,
        expected: impl Into<Vec<u8>>,
    ) -> &mut Self {
        self.checks
            .push(Check::Unchanged(key.into(), expected.into()));
        self
    }

    /// Store `value` (serde JSON, as [`KeyspaceHandle::insert`]) at `key`.
    pub fn insert<V: Serialize>(
        &mut self,
        key: impl Into<Vec<u8>>,
        value: &V,
    ) -> Result<&mut Self, AppError> {
        self.writes
            .push(Write::Put(key.into(), serde_json::to_vec(value)?));
        Ok(self)
    }

    /// Store raw bytes at `key`, as [`KeyspaceHandle::insert_raw`].
    pub fn insert_raw(&mut self, key: impl Into<Vec<u8>>, value: impl Into<Vec<u8>>) -> &mut Self {
        self.writes.push(Write::Put(key.into(), value.into()));
        self
    }

    /// Delete the row at `key`, if any.
    pub fn remove(&mut self, key: impl Into<Vec<u8>>) -> &mut Self {
        self.writes.push(Write::Delete(key.into()));
        self
    }

    pub fn is_empty(&self) -> bool {
        self.checks.is_empty() && self.writes.is_empty()
    }

    /// Refuse a batch that writes one key twice. Within one fjall write
    /// batch every item shares a sequence number, so which of two writes to a
    /// key survives would be decided by the memtable, not by the caller.
    ///
    /// And refuse one that checks or writes a key the store cannot hold
    /// ([`check_key`]), before anything is applied.
    pub(crate) fn validate(&self) -> Result<(), AppError> {
        for check in &self.checks {
            match check {
                Check::Absent(k) | Check::Present(k) | Check::Unchanged(k, _) => check_key(k)?,
            }
        }
        for w in &self.writes {
            check_key(w.key())?;
        }
        let mut seen = std::collections::HashSet::new();
        for w in &self.writes {
            if !seen.insert(w.key()) {
                return Err(AppError::Internal(
                    "store batch writes the same key twice".into(),
                ));
            }
        }
        Ok(())
    }

    /// Every key the batch checks or writes, for locking.
    #[cfg(feature = "vsock-store")]
    pub(crate) fn keys(&self) -> Vec<&[u8]> {
        self.checks
            .iter()
            .map(Check::key)
            .chain(self.writes.iter().map(Write::key))
            .collect()
    }
}

/// What [`KeyspaceHandle::apply_batch`] did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BatchOutcome {
    /// Every precondition held and every write was applied.
    Applied,
    /// The precondition at this index (in the order they were added) did not
    /// hold. Nothing was written.
    Refused { check: usize },
}

impl BatchOutcome {
    pub fn is_applied(self) -> bool {
        self == BatchOutcome::Applied
    }
}

/// What [`KeyspaceHandle::move_if_unchanged`] did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MoveOutcome {
    /// The row was moved: `new_key` holds the value and `old_key` is gone.
    Moved,
    /// `old_key` held nothing, so another caller moved or removed it first.
    SourceMissing,
    /// `old_key` held something other than the expected bytes.
    SourceChanged,
    /// `new_key` was already occupied. Nothing was written.
    TargetExists,
}

// ===========================================================================
// LocalStore — fjall-backed implementation (original code)
// ===========================================================================

/// Per-keyspace write locks shared by every handle the store hands out.
///
/// fjall serialises *individual* operations, not sequences of them: two
/// check-then-write closures running on separate `spawn_blocking`
/// threads interleave freely. The multi-op methods that promise
/// atomicity ([`LocalKeyspaceHandle::take_raw`],
/// [`LocalKeyspaceHandle::swap`],
/// [`LocalKeyspaceHandle::insert_if_absent`],
/// [`LocalKeyspaceHandle::apply_batch`]) therefore serialise through this
/// lock. Plain inserts and removes take it too, so none can land between a
/// multi-step operation's check and its write (see
/// [`LocalKeyspaceHandle::locked_write`]). It is keyed by keyspace *name*
/// and owned by the store, so handles obtained from separate
/// `keyspace(name)` calls still exclude each other.
type WriteLocks =
    std::sync::Arc<std::sync::Mutex<HashMap<String, std::sync::Arc<std::sync::Mutex<()>>>>>;

#[derive(Clone)]
pub struct LocalStore {
    db: fjall::Database,
    /// The database root, kept so [`LocalKeyspaceHandle::probe`] can see
    /// the directory disappear under an open database.
    data_dir: std::sync::Arc<std::path::Path>,
    write_locks: WriteLocks,
    writes: generation::Generations,
    /// Keeps fjall's memtables flushed (see [`flusher`]). Shared with every
    /// keyspace handle, so it runs as long as anything can still write.
    _flusher: std::sync::Arc<flusher::Flusher>,
    /// Declared key layouts by keyspace name ([`Self::with_layouts`]).
    layouts: Option<&'static [key_layout::KeyspaceLayout]>,
    /// Set by [`Store::enable_key_hiding`]; shared by every clone, so a
    /// handle opened from any of them afterwards hides its keys.
    #[cfg(feature = "encryption")]
    hiding: std::sync::Arc<std::sync::atomic::AtomicBool>,
    /// The storage key, once given ([`Store::seal`]); shared by every clone.
    #[cfg(feature = "encryption")]
    sealing: sealing::Sealing,
    /// Test fixtures only: something that must outlive the database, such as
    /// the guard that deletes a test's data directory ([`Store::holding`]).
    /// Declared after `_flusher`, so when the last holder drops, the
    /// database closes first and this drops after it.
    #[cfg(any(test, feature = "test-support"))]
    keep_alive: Option<std::sync::Arc<dyn std::any::Any + Send + Sync>>,
}

#[derive(Clone)]
pub struct LocalKeyspaceHandle {
    keyspace: fjall::Keyspace,
    /// How keys and values map to disk: the keyspace name bound into every
    /// value's AES-GCM associated data, the storage key, the declared key
    /// layout and, when keys are hidden, the key-index key. See [`codec`].
    codec: codec::Codec,
    /// The owning database, kept so the handle can fsync the shared
    /// journal ([`LocalKeyspaceHandle::persist`]) — fjall only exposes
    /// persistence at the database level.
    db: fjall::Database,
    /// The database root — see `LocalStore`'s `data_dir`.
    data_dir: std::sync::Arc<std::path::Path>,
    /// Shared with every other handle for the same keyspace name — see
    /// [`WriteLocks`].
    write_lock: std::sync::Arc<std::sync::Mutex<()>>,
    /// Shared with every other handle for the same keyspace name. Each write
    /// begins one before its blocking closure and ends it inside, after the
    /// write — see [`generation`].
    writes: std::sync::Arc<generation::KeyspaceWrites>,
    /// See [`LocalStore`]'s field of the same name.
    _flusher: std::sync::Arc<flusher::Flusher>,
    /// See `LocalStore`'s `keep_alive`. Only held, never read.
    #[cfg(any(test, feature = "test-support"))]
    _keep_alive: Option<std::sync::Arc<dyn std::any::Any + Send + Sync>>,
}

/// Acquire a write lock inside a blocking closure, recovering from
/// poisoning: the lock only guards check-then-write sequencing, and
/// every critical section re-reads store state, so a panicked holder
/// leaves nothing logically inconsistent to inherit.
fn lock_writes(lock: &std::sync::Mutex<()>) -> std::sync::MutexGuard<'_, ()> {
    lock.lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

/// A consistent point-in-time view for a read that does not hold the
/// keyspace write lock.
///
/// fjall's plain reads (`Keyspace::get`, `prefix`, `range`) read at the
/// newest sequence number, and a write batch is applied to the memtables one
/// item at a time before its sequence number is published. A lock-free plain
/// read can therefore see part of a batch: both rows of a move, an index
/// entry without its record. A snapshot reads at the last *published*
/// sequence number, so it sees every batch whole or not at all, and every
/// write that has returned. Reads under the write lock need none of this: no
/// batch on that keyspace can be in flight while it is held.
fn read_snapshot(db: &fjall::Database) -> fjall::Snapshot {
    db.snapshot()
}

/// Write `value` at `new` and delete `old` as one fjall write batch.
///
/// One batch is one journal record under one sequence number, so recovery
/// after a crash replays both or neither. As two writes, a crash between
/// them would leave both rows — the moved-from row still live beside its
/// replacement (an old ACL DID keeping its authority, `routes::members::
/// rotate`). The enclave proxy's `move_locked` commits the same way, so the
/// local and vsock backends make the same crash guarantee.
fn commit_move(
    db: &fjall::Database,
    ks: &fjall::Keyspace,
    old: &[u8],
    new: &[u8],
    value: Vec<u8>,
) -> Result<(), AppError> {
    let mut batch = db.batch();
    batch.insert(ks, new, value);
    batch.remove(ks, old);
    batch.commit()?;
    Ok(())
}

impl LocalStore {
    /// [`Store::open`] for the local backend directly — fjall's own
    /// memory tuning left at its defaults.
    pub fn open(config: &StoreConfig) -> Result<Self, AppError> {
        Self::open_with(config, &FjallTuning::default())
    }

    /// [`Store::open_with`] for the local backend directly. See there for
    /// who calls this — everywhere else keeps calling [`Self::open`].
    pub fn open_with(config: &StoreConfig, tuning: &FjallTuning) -> Result<Self, AppError> {
        // Defense in depth: re-checked here regardless of how `tuning` was
        // built (the config-file deserializer and `apply_fjall_env_overrides`
        // both validate already, but a directly-constructed `FjallTuning` —
        // a test fixture, a future caller — must never reach the asserting
        // `Builder` calls below with a value fjall itself would panic on.
        tuning.validate().map_err(AppError::Config)?;

        std::fs::create_dir_all(&config.data_dir).map_err(AppError::Io)?;

        // Every cached table holds an open file; a shell's default limit
        // leaves too little room (see [`open_files`]).
        let soft_limit = match open_files::raise_soft_limit() {
            Some(limit) => {
                if limit.now < 4096 {
                    warn!(
                        soft = limit.now,
                        hard = limit.hard,
                        "open-file limit is low for the store; raise the hard limit (ulimit -Hn, LimitNOFILE=)"
                    );
                } else if limit.now > limit.before {
                    info!(
                        from = limit.before,
                        to = limit.now,
                        "raised the open-file limit"
                    );
                }
                Some(limit.now)
            }
            None => None,
        };
        let mut builder = fjall::Database::builder(&config.data_dir);
        if let Some(soft) = soft_limit {
            builder = builder.max_cached_files(Some(open_files::descriptor_cache_for(soft)));
        }
        if let Some(bytes) = tuning.block_cache {
            builder = builder.cache_size(bytes);
        }
        if let Some(bytes) = tuning.max_journal {
            builder = builder.max_journaling_size(bytes);
        }
        if let Some(bytes) = tuning.write_buffer {
            // `Builder::max_write_buffer_size` is `#[doc(hidden)]` and
            // `#[deprecated = "todo"]` upstream, and in fjall 3.1.12/3.1.13
            // the value is stored but never read: nothing enforces it.
            // The limit is enforced by [`flusher`] instead (same value);
            // it is still passed through here so a fjall release that
            // starts honouring it picks it up.
            #[allow(deprecated)]
            {
                builder = builder.max_write_buffer_size(Some(bytes));
            }
        }

        info!(
            path = %config.data_dir.display(),
            block_cache = %tuning.block_cache.map(crate::config::human_bytes).unwrap_or_else(|| "default".to_string()),
            write_buffer = %tuning.write_buffer.map(crate::config::human_bytes).unwrap_or_else(|| "default".to_string()),
            max_journal = %tuning.max_journal.map(crate::config::human_bytes).unwrap_or_else(|| "default".to_string()),
            "opening store"
        );

        let setup = builder.into_config();
        let db = match fjall::Database::open(setup.clone()) {
            // Perhaps by this process, which closed it while its disk was slow.
            Err(fjall::Error::Locked) if flusher::wait_for_left() => fjall::Database::open(setup)?,
            opened => opened?,
        };
        // fjall 3.1 never flushes keyspaces below 64 MiB each and ignores
        // its write-buffer limit, so without this every write stays in
        // memory for the life of the process (see [`flusher`]).
        let flusher = flusher::Flusher::spawn(
            db.clone(),
            flusher::FlushPolicy::from_write_buffer(tuning.write_buffer),
        )
        .map_err(AppError::Io)?;
        Ok(Self {
            db,
            data_dir: std::sync::Arc::from(config.data_dir.as_path()),
            write_locks: WriteLocks::default(),
            writes: generation::Generations::default(),
            _flusher: std::sync::Arc::new(flusher),
            layouts: None,
            #[cfg(feature = "encryption")]
            hiding: std::sync::Arc::default(),
            #[cfg(feature = "encryption")]
            sealing: Default::default(),
            #[cfg(any(test, feature = "test-support"))]
            keep_alive: None,
        })
    }

    /// See [`Store::with_layouts`].
    pub fn with_layouts(mut self, layouts: &'static [key_layout::KeyspaceLayout]) -> Self {
        debug_assert!(
            {
                let mut names: Vec<&str> = layouts.iter().map(|l| l.keyspace).collect();
                names.sort_unstable();
                names.windows(2).all(|w| w[0] != w[1])
            },
            "two key layouts name the same keyspace"
        );
        self.layouts = Some(layouts);
        self
    }

    /// See [`Store::enable_key_hiding`].
    #[cfg(feature = "encryption")]
    pub fn enable_key_hiding(&self) -> Result<(), AppError> {
        if self.layouts.is_none() {
            return Err(AppError::Internal(
                "key hiding needs the store's key layouts (Store::with_layouts) first".into(),
            ));
        }
        self.hiding
            .store(true, std::sync::atomic::Ordering::Release);
        Ok(())
    }

    /// See [`Store::hides_keys`].
    pub fn hides_keys(&self) -> bool {
        #[cfg(feature = "encryption")]
        {
            self.hiding.load(std::sync::atomic::Ordering::Acquire)
        }
        #[cfg(not(feature = "encryption"))]
        {
            false
        }
    }

    pub fn keyspace(&self, name: &str) -> Result<LocalKeyspaceHandle, AppError> {
        let keyspace = self.db.keyspace(name, KeyspaceCreateOptions::default)?;
        let write_lock = self
            .write_locks
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .entry(name.to_string())
            .or_default()
            .clone();
        let mut codec = codec::Codec::new(name);
        let layout = self
            .layouts
            .and_then(|all| all.iter().find(|l| l.keyspace == name));
        if let Some(layout) = layout {
            codec.set_layout(layout);
        }
        #[cfg(feature = "encryption")]
        if self.hiding.load(std::sync::atomic::Ordering::Acquire) {
            // A hiding store tokenises every key it encrypts. A keyspace with
            // no declared layout could only write its keys in clear, so it
            // is refused rather than silently left visible.
            if layout.is_none() {
                return Err(AppError::Internal(format!(
                    "keyspace `{name}`: this store hides its keys and no key layout is declared for it"
                )));
            }
            codec.set_pending_hiding();
        }
        Ok(LocalKeyspaceHandle {
            keyspace,
            codec,
            db: self.db.clone(),
            data_dir: self.data_dir.clone(),
            write_lock,
            writes: self.writes.for_keyspace(name),
            _flusher: self._flusher.clone(),
            #[cfg(any(test, feature = "test-support"))]
            _keep_alive: self.keep_alive.clone(),
        })
    }

    pub async fn persist(&self) -> Result<(), AppError> {
        let db = self.db.clone();
        tokio::task::spawn_blocking(move || db.persist(PersistMode::SyncAll))
            .await
            .map_err(|e| AppError::Internal(format!("blocking task panicked: {e}")))??;
        Ok(())
    }
}

impl LocalKeyspaceHandle {
    /// See [`KeyspaceHandle::probe`].
    pub async fn probe(&self) -> Result<(), AppError> {
        let db = self.db.clone();
        let data_dir = self.data_dir.clone();
        tokio::task::spawn_blocking(move || {
            // The journal first: a poisoned database answers `Poisoned`
            // here whatever became of its directory, and that is the one
            // failure a restart cures (`vti_common::health` turns it into
            // a failed liveness probe). Checked second, a deleted directory
            // would mask it.
            db.persist(PersistMode::Buffer)?;
            if !local_store_exists(&data_dir) {
                return Err(AppError::Internal(format!(
                    "store directory {} no longer holds the database",
                    data_dir.display()
                )));
            }
            Ok(())
        })
        .await
        .map_err(|e| AppError::Internal(format!("blocking task panicked: {e}")))?
    }

    #[cfg(feature = "encryption")]
    pub fn with_encryption(mut self, key: [u8; 32]) -> Self {
        self.codec.set_encryption(key);
        self
    }

    pub fn is_encrypted(&self) -> bool {
        self.codec.is_encrypted()
    }

    /// Attach this keyspace's declared key layout. In builds with debug
    /// assertions every key written and every scan prefix is then checked
    /// against it (the census, [`codec`]); hiding keys needs it.
    pub fn with_layout(mut self, layout: &'static key_layout::KeyspaceLayout) -> Self {
        self.codec.set_layout(layout);
        self
    }

    /// Tokenise this keyspace's keys under `k_idx` and write `VAE2` values
    /// ([`key_layout`]). Needs [`Self::with_encryption`] and
    /// [`Self::with_layout`] first. Only for a keyspace whose rows are all
    /// already in that form — a store is migrated to it, never mixed.
    #[cfg(feature = "encryption")]
    pub fn with_key_hiding(
        mut self,
        k_idx: std::sync::Arc<key_layout::KeyIndexKey>,
    ) -> Result<Self, AppError> {
        self.codec.set_key_hiding(k_idx)?;
        Ok(self)
    }

    /// Whether this handle tokenises its keys.
    pub fn hides_keys(&self) -> bool {
        self.codec.hides_keys()
    }

    /// Rows moved per write batch by [`Self::migrate_to_hidden`]: one journal
    /// record each, small enough to keep a batch's memory bounded.
    #[cfg(feature = "encryption")]
    const HIDE_PAGE: usize = 256;

    /// Move every row of this keyspace into the hidden form.
    ///
    /// Called on a **bare** handle (no encryption) that carries the
    /// keyspace's declared layout. A row may be in any of the three forms a
    /// store has held: plaintext, `VAE1` (decrypted under `enc_key` with its
    /// clear key as AAD) or already `VAE2` (left alone). Each moved row is
    /// rewritten at its tokenised key and its clear-key row deleted **in one
    /// fjall batch**, so a crash leaves every row in exactly one form and a
    /// re-run finishes the job: the pass is idempotent and resumable at any
    /// line (R2.1), with no marker of its own. Returns the rows moved.
    ///
    /// A key that no family declares is still moved (hidden whole, behind
    /// [`key_layout::UNDECLARED_MARK`]): a migration moves what the store
    /// holds, it does not run the census.
    #[cfg(feature = "encryption")]
    pub async fn migrate_to_hidden(&self, enc_key: [u8; 32]) -> Result<usize, AppError> {
        if self.is_encrypted() {
            return Err(AppError::Internal(
                "migrate_to_hidden must be called on a bare (unencrypted) keyspace handle".into(),
            ));
        }
        let mut old = self.codec.without_hiding();
        old.set_encryption(enc_key);
        let mut new = old.clone();
        new.set_key_hiding(std::sync::Arc::new(key_layout::KeyIndexKey::derive(
            &enc_key,
        )))?;

        let mut moved = 0usize;
        let mut after: Option<Vec<u8>> = None;
        loop {
            let ks = self.keyspace.clone();
            let db = self.db.clone();
            let lock = self.write_lock.clone();
            let write = self.writes.begin().known_on_drop();
            let (old_c, new_c) = (old.clone(), new.clone());
            let from = after.take();
            let (n, last) = blocking_with_timeout(move || {
                let _guard = lock_writes(&lock);
                let _write = write;
                let lower = match &from {
                    Some(k) => std::ops::Bound::Excluded(k.clone()),
                    None => std::ops::Bound::Unbounded,
                };
                let mut page = Vec::with_capacity(Self::HIDE_PAGE);
                for guard in ks.range::<Vec<u8>, _>((lower, std::ops::Bound::Unbounded)) {
                    let (k, v) = guard.into_inner()?;
                    page.push((k.to_vec(), v.to_vec()));
                    if page.len() == Self::HIDE_PAGE {
                        break;
                    }
                }
                let last = page.last().map(|(k, _)| k.clone());
                let mut batch = db.batch();
                let mut n = 0usize;
                for (key, value) in page {
                    if encryption::is_v2_encrypted(&value) {
                        continue;
                    }
                    // The clear key is the logical key; VAE1 bound it as AAD.
                    // A row in neither envelope is a plaintext row from
                    // before the store was encrypted.
                    let plain = if encryption::is_v1_encrypted(&value) {
                        old_c.open_value(&key, &value)?
                    } else {
                        value
                    };
                    let disk = new_c.disk_key_unchecked(&key)?;
                    let sealed = new_c.seal(&disk, &key, plain)?;
                    batch.insert(&ks, disk.as_slice(), sealed);
                    if disk != key {
                        batch.remove(&ks, key.as_slice());
                    }
                    n += 1;
                }
                if n > 0 {
                    batch.commit()?;
                }
                Ok((n, last))
            })
            .await?;
            moved += n;
            match last {
                Some(k) => after = Some(k),
                None => break,
            }
        }
        Ok(moved)
    }

    /// Fsync the owning database's journal — see
    /// [`KeyspaceHandle::persist`].
    pub async fn persist(&self) -> Result<(), AppError> {
        let db = self.db.clone();
        blocking_with_timeout(move || Ok(db.persist(PersistMode::SyncAll)?)).await
    }

    pub async fn insert<V: Serialize>(
        &self,
        key: impl Into<Vec<u8>>,
        value: &V,
    ) -> Result<(), AppError> {
        let logical = checked_key(key)?;
        let key = self.codec.disk_key(&logical)?;
        let bytes = serde_json::to_vec(value)?;
        let bytes = self.codec.seal(&key, &logical, bytes)?;
        self.locked_write(move |ks| Ok(ks.insert(key, bytes)?))
            .await
    }

    pub async fn get<V: DeserializeOwned + Send + 'static>(
        &self,
        key: impl Into<Vec<u8>>,
    ) -> Result<Option<V>, AppError> {
        let key = self.codec.disk_key(&checked_key(key)?)?;
        let ks = self.keyspace.clone();
        let codec = self.codec.clone();
        let db = self.db.clone();
        // A snapshot read, never a half-applied batch — see `read_snapshot`.
        blocking_with_timeout(move || match read_snapshot(&db).get(&ks, &key)? {
            Some(bytes) => {
                let bytes = codec.open_value(&key, &bytes)?;
                Ok(Some(serde_json::from_slice(&bytes)?))
            }
            None => Ok(None),
        })
        .await
    }

    pub async fn remove(&self, key: impl Into<Vec<u8>>) -> Result<(), AppError> {
        let key = self.codec.disk_key(&checked_key(key)?)?;
        self.locked_write(move |ks| Ok(ks.remove(key)?)).await
    }

    /// A single write under the per-keyspace write lock (see [`WriteLocks`]).
    ///
    /// fjall makes the write itself atomic, so the lock is not for the write:
    /// it orders the write against every multi-step operation on the
    /// keyspace. Without it a plain insert or remove could land between an
    /// [`Self::apply_batch`] precondition check and its commit — a sign-out
    /// slipping in after a `require_unchanged` passed — and the batch would
    /// commit over a row that no longer matched its precondition.
    async fn locked_write<F>(&self, f: F) -> Result<(), AppError>
    where
        F: FnOnce(&fjall::Keyspace) -> Result<(), AppError> + Send + 'static,
    {
        let ks = self.keyspace.clone();
        let lock = self.write_lock.clone();
        let write = self.writes.begin().known_on_drop();
        blocking_with_timeout(move || {
            let _guard = lock_writes(&lock);
            let _write = write;
            f(&ks)
        })
        .await
    }

    /// Atomically `GET` + `DELETE` (the classic Redis `GETDEL`).
    ///
    /// The `get` and `remove` run under the per-keyspace write lock
    /// (see [`WriteLocks`]) so they are atomic with respect to any
    /// other `take_raw`/`swap`/`insert_if_absent` racing on the same
    /// keyspace — exactly one caller observes `Some`. (fjall alone
    /// does NOT provide this: it serialises individual operations,
    /// not check-then-write sequences across blocking threads.)
    ///
    /// Used by the canonical refresh-token claim
    /// ([`crate::auth::session::take_session_id_by_refresh`]) to
    /// close the rotation TOCTOU: a leaked refresh token can be
    /// presented exactly once even under concurrent retries.
    pub async fn take_raw(&self, key: impl Into<Vec<u8>>) -> Result<Option<Vec<u8>>, AppError> {
        let key = self.codec.disk_key(&checked_key(key)?)?;
        let ks = self.keyspace.clone();
        let lock = self.write_lock.clone();
        let write = self.writes.begin().known_on_drop();
        let codec = self.codec.clone();
        blocking_with_timeout(move || {
            let _guard = lock_writes(&lock);
            // Ends the write on every exit path, after anything written here.
            let _write = write;
            match ks.get(&key)? {
                Some(bytes) => {
                    ks.remove(&key)?;
                    let bytes = codec.open_value(&key, &bytes)?;
                    Ok(Some(bytes))
                }
                None => Ok(None),
            }
        })
        .await
    }

    pub async fn insert_raw(
        &self,
        key: impl Into<Vec<u8>>,
        value: impl Into<Vec<u8>>,
    ) -> Result<(), AppError> {
        let logical = checked_key(key)?;
        let key = self.codec.disk_key(&logical)?;
        let value = self.codec.seal(&key, &logical, value.into())?;
        self.locked_write(move |ks| Ok(ks.insert(key, value)?))
            .await
    }

    pub async fn get_raw(&self, key: impl Into<Vec<u8>>) -> Result<Option<Vec<u8>>, AppError> {
        let key = self.codec.disk_key(&checked_key(key)?)?;
        let ks = self.keyspace.clone();
        let codec = self.codec.clone();
        let db = self.db.clone();
        // A snapshot read, never a half-applied batch — see `read_snapshot`.
        blocking_with_timeout(move || match read_snapshot(&db).get(&ks, &key)? {
            Some(bytes) => {
                let bytes = codec.open_value(&key, &bytes)?;
                Ok(Some(bytes))
            }
            None => Ok(None),
        })
        .await
    }

    /// See [`KeyspaceHandle::opens`].
    pub async fn opens(&self, key: impl Into<Vec<u8>>) -> Result<Option<bool>, AppError> {
        let key = self.codec.disk_key(&checked_key(key)?)?;
        let ks = self.keyspace.clone();
        let codec = self.codec.clone();
        let db = self.db.clone();
        blocking_with_timeout(move || {
            let stored = read_snapshot(&db).get(&ks, &key)?;
            Ok(stored.map(|bytes| codec.open_value(&key, &bytes).is_ok()))
        })
        .await
    }

    pub async fn prefix_iter_raw(
        &self,
        prefix: impl Into<Vec<u8>>,
    ) -> Result<Vec<RawKvPair>, AppError> {
        let prefix = self.codec.disk_prefix(&prefix.into())?;
        let ks = self.keyspace.clone();
        let db = self.db.clone();
        let codec = self.codec.clone();
        blocking_with_timeout(move || {
            let mut results = Vec::new();
            for guard in read_snapshot(&db).prefix(&ks, &prefix) {
                let (key, value) = guard.into_inner()?;
                results.push(codec.open(&key, &value)?);
            }
            Ok(results)
        })
        .await
    }

    /// See [`KeyspaceHandle::range_from_raw`]. fjall's `range` seeks to
    /// the lower bound, so this reads only keys `>= from`.
    pub async fn range_from_raw(
        &self,
        from: impl Into<Vec<u8>>,
    ) -> Result<Vec<RawKvPair>, AppError> {
        let from = self.codec.disk_after(&from.into())?;
        let ks = self.keyspace.clone();
        let db = self.db.clone();
        let codec = self.codec.clone();
        blocking_with_timeout(move || {
            let mut results = Vec::new();
            for guard in read_snapshot(&db).range(&ks, from..) {
                let (key, value) = guard.into_inner()?;
                results.push(codec.open(&key, &value)?);
            }
            Ok(results)
        })
        .await
    }

    /// Keys alone under `prefix`. When keys are hidden the logical key lives
    /// in the value, so each value is opened to read it — dearer than a plain
    /// key scan (post-quantum-vta design note, §5.1.1).
    pub async fn prefix_keys(&self, prefix: impl Into<Vec<u8>>) -> Result<Vec<Vec<u8>>, AppError> {
        let prefix = self.codec.disk_prefix(&prefix.into())?;
        let ks = self.keyspace.clone();
        let db = self.db.clone();
        let codec = self.codec.clone();
        blocking_with_timeout(move || {
            let mut results = Vec::new();
            for guard in read_snapshot(&db).prefix(&ks, &prefix) {
                let (key, value) = guard.into_inner()?;
                if codec.hides_keys() {
                    results.push(codec.open(&key, &value)?.0);
                } else {
                    results.push(key.to_vec());
                }
            }
            Ok(results)
        })
        .await
    }

    /// See [`KeyspaceHandle::scan_raw`]. fjall seeks to the range's bound and
    /// its iterators are double-ended, so a reverse scan starts at the end of
    /// the range rather than walking the keyspace to find it.
    ///
    /// Reads through [`read_snapshot`] like every other lock-free read here:
    /// a plain `range` can observe a write batch half-applied, and a page of
    /// audit rows torn across a batch is exactly the inconsistency a chain
    /// verifier would report as tampering.
    pub async fn scan_raw(&self, mut opts: ScanOpts) -> Result<Vec<RawKvPair>, AppError> {
        opts.prefix = self.codec.disk_prefix(&opts.prefix)?;
        opts.after = opts
            .after
            .map(|after| self.codec.disk_after(&after))
            .transpose()?;
        let ks = self.keyspace.clone();
        let db = self.db.clone();
        let codec = self.codec.clone();
        blocking_with_timeout(move || {
            let mut results = Vec::with_capacity(opts.limit.min(1024));
            if opts.limit == 0 {
                return Ok(results);
            }
            let snapshot = read_snapshot(&db);
            let iter = snapshot.range(&ks, scan_bounds(&opts));
            let guards: Box<dyn Iterator<Item = _>> = if opts.reverse {
                Box::new(iter.rev())
            } else {
                Box::new(iter)
            };
            for guard in guards.take(opts.limit) {
                let (key, value) = guard.into_inner()?;
                results.push(codec.open(&key, &value)?);
            }
            Ok(results)
        })
        .await
    }

    pub async fn approximate_len(&self) -> Result<usize, AppError> {
        let ks = self.keyspace.clone();
        blocking_with_timeout(move || Ok(ks.approximate_len())).await
    }

    pub async fn swap<V: Serialize>(
        &self,
        old_key: impl Into<Vec<u8>>,
        new_key: impl Into<Vec<u8>>,
        value: &V,
    ) -> Result<bool, AppError> {
        let old_key = self.codec.disk_key(&checked_key(old_key)?)?;
        let new_logical = checked_key(new_key)?;
        let new_key = self.codec.disk_key(&new_logical)?;
        let bytes = serde_json::to_vec(value)?;
        // The value lands at `new_key`, so bind the AAD to `new_key`.
        let bytes = self.codec.seal(&new_key, &new_logical, bytes)?;
        let db = self.db.clone();
        let ks = self.keyspace.clone();
        let lock = self.write_lock.clone();
        let write = self.writes.begin().known_on_drop();
        blocking_with_timeout(move || {
            let _guard = lock_writes(&lock);
            // Ends the write on every exit path, after anything written here.
            let _write = write;
            if ks.contains_key(&new_key)? {
                return Ok(false);
            }
            commit_move(&db, &ks, &old_key, &new_key, bytes)?;
            Ok(true)
        })
        .await
    }

    /// Compare-and-move under the per-keyspace write lock (see [`WriteLocks`]).
    ///
    /// Moves the row at `old_key` to `new_key`, storing `value` there, only if
    /// `old_key` still holds exactly `expected` (compared as plaintext) and
    /// `new_key` is empty. Exactly one of two racing callers observes
    /// [`MoveOutcome::Moved`]; every other outcome writes nothing.
    pub async fn move_if_unchanged<V: Serialize>(
        &self,
        old_key: impl Into<Vec<u8>>,
        expected: Vec<u8>,
        new_key: impl Into<Vec<u8>>,
        value: &V,
    ) -> Result<MoveOutcome, AppError> {
        let old_key = self.codec.disk_key(&checked_key(old_key)?)?;
        let new_logical = checked_key(new_key)?;
        let new_key = self.codec.disk_key(&new_logical)?;
        let bytes = serde_json::to_vec(value)?;
        let bytes = self.codec.seal(&new_key, &new_logical, bytes)?;
        let db = self.db.clone();
        let ks = self.keyspace.clone();
        let lock = self.write_lock.clone();
        let write = self.writes.begin().known_on_drop();
        let codec = self.codec.clone();
        blocking_with_timeout(move || {
            let _guard = lock_writes(&lock);
            // Ends the write on every exit path, after anything written here.
            let _write = write;
            let Some(current) = ks.get(&old_key)? else {
                return Ok(MoveOutcome::SourceMissing);
            };
            let current = codec.open_value(&old_key, &current)?;
            if current != expected {
                return Ok(MoveOutcome::SourceChanged);
            }
            if ks.contains_key(&new_key)? {
                return Ok(MoveOutcome::TargetExists);
            }
            commit_move(&db, &ks, &old_key, &new_key, bytes)?;
            Ok(MoveOutcome::Moved)
        })
        .await
    }

    /// Insert only if `key` is absent. The check and insert run under
    /// the per-keyspace write lock (see [`WriteLocks`]), so exactly one
    /// of two racing callers observes `true`.
    pub async fn insert_if_absent<V: Serialize>(
        &self,
        key: impl Into<Vec<u8>>,
        value: &V,
    ) -> Result<bool, AppError> {
        let key = checked_key(key)?;
        let bytes = serde_json::to_vec(value)?;
        self.insert_bytes_if_absent(key, bytes).await
    }

    /// Raw-bytes variant of [`LocalKeyspaceHandle::insert_if_absent`] —
    /// same lock, same exactly-one-winner guarantee.
    pub async fn insert_raw_if_absent(
        &self,
        key: impl Into<Vec<u8>>,
        value: impl Into<Vec<u8>>,
    ) -> Result<bool, AppError> {
        self.insert_bytes_if_absent(checked_key(key)?, value.into())
            .await
    }

    /// Shared body: check and insert run under the per-keyspace write
    /// lock (see [`WriteLocks`]), so exactly one of two racing callers
    /// observes `true`.
    async fn insert_bytes_if_absent(
        &self,
        logical: Vec<u8>,
        bytes: Vec<u8>,
    ) -> Result<bool, AppError> {
        let key = self.codec.disk_key(&logical)?;
        let bytes = self.codec.seal(&key, &logical, bytes)?;
        let ks = self.keyspace.clone();
        let lock = self.write_lock.clone();
        let write = self.writes.begin().known_on_drop();
        blocking_with_timeout(move || {
            let _guard = lock_writes(&lock);
            // Ends the write on every exit path, after anything written here.
            let _write = write;
            if ks.contains_key(&key)? {
                return Ok(false);
            }
            ks.insert(&key, bytes)?;
            Ok(true)
        })
        .await
    }

    /// See [`KeyspaceHandle::apply_batch`]. The checks and the commit run
    /// under the per-keyspace write lock (see [`WriteLocks`]), and the writes
    /// are one fjall write batch — one journal record.
    pub async fn apply_batch(&self, batch: Batch) -> Result<BatchOutcome, AppError> {
        batch.validate()?;
        let Batch { checks, writes } = batch;
        let checks: Vec<Check> = checks
            .into_iter()
            .map(|c| {
                Ok(match c {
                    Check::Absent(k) => Check::Absent(self.codec.disk_key(&k)?),
                    Check::Present(k) => Check::Present(self.codec.disk_key(&k)?),
                    Check::Unchanged(k, v) => Check::Unchanged(self.codec.disk_key(&k)?, v),
                })
            })
            .collect::<Result<_, AppError>>()?;
        let writes = writes
            .into_iter()
            .map(|w| match w {
                Write::Put(logical, v) => {
                    let k = self.codec.disk_key(&logical)?;
                    let v = self.codec.seal(&k, &logical, v)?;
                    Ok(Write::Put(k, v))
                }
                Write::Delete(k) => Ok(Write::Delete(self.codec.disk_key(&k)?)),
            })
            .collect::<Result<Vec<_>, AppError>>()?;
        let db = self.db.clone();
        let ks = self.keyspace.clone();
        let lock = self.write_lock.clone();
        let write = self.writes.begin().known_on_drop();
        let codec = self.codec.clone();
        blocking_with_timeout(move || {
            let _guard = lock_writes(&lock);
            // Ends the write on every exit path, after anything written here.
            let _write = write;
            for (i, check) in checks.iter().enumerate() {
                let holds = match check {
                    Check::Absent(k) => !ks.contains_key(k)?,
                    Check::Present(k) => ks.contains_key(k)?,
                    Check::Unchanged(k, expected) => match ks.get(k)? {
                        None => false,
                        Some(stored) => {
                            let current = codec.open_value(k, &stored)?;
                            current == *expected
                        }
                    },
                };
                if !holds {
                    return Ok(BatchOutcome::Refused { check: i });
                }
            }
            if writes.is_empty() {
                return Ok(BatchOutcome::Applied);
            }
            let mut batch = db.batch();
            for w in writes {
                match w {
                    Write::Put(k, v) => batch.insert(&ks, k, v),
                    Write::Delete(k) => batch.remove(&ks, k),
                }
            }
            batch.commit()?;
            Ok(BatchOutcome::Applied)
        })
        .await
    }
}

#[cfg(test)]
mod oversized_response_tests {
    //! The oversized-response error has to be *recognised*, not just raised.
    //!
    //! Two behaviours hang off recognising it: the pool must refuse to retry a
    //! deterministic oversized read, and a bulk-read fallback must turn it into
    //! the upgrade instruction. The first version of both matchers compared
    //! against `AppError::to_string()`, which carries `Display`'s own
    //! `"internal error: "` prefix, so neither ever fired — a proxy without
    //! bounded scan retried every oversized read and reported the raw error.
    //! These build the error the way production does rather than hand-writing
    //! its rendered form, which is the only way to catch that.

    use super::*;

    /// Exactly how `round_trip_within` raises it.
    fn as_production_raises_it() -> AppError {
        AppError::Internal(format!("{OVERSIZED_RESPONSE_PREFIX} 36869978 > 16777216"))
    }

    #[test]
    fn the_rendered_error_does_not_start_with_its_own_message() {
        // The trap itself: `Display` prepends the error kind, so matching on
        // the rendered form against the raw message can never succeed.
        let rendered = as_production_raises_it().to_string();
        assert!(
            !rendered.starts_with(OVERSIZED_RESPONSE_PREFIX),
            "if this ever passes, matching on `to_string()` would be safe — it is not: {rendered}"
        );
        assert!(rendered.contains(OVERSIZED_RESPONSE_PREFIX));
    }

    #[test]
    fn an_oversized_response_is_recognised() {
        assert!(is_oversized_response(&as_production_raises_it()));
    }

    #[test]
    fn other_errors_are_not_mistaken_for_it() {
        for other in [
            AppError::Internal("something else entirely".into()),
            AppError::NotFound("row".into()),
        ] {
            assert!(!is_oversized_response(&other), "{other}");
        }
    }

    #[test]
    fn a_bulk_read_fallback_reports_the_upgrade_instruction() {
        let mapped = map_oversized_bulk_read(as_production_raises_it()).to_string();
        assert!(
            mapped.contains("upgrade the enclave proxy"),
            "an operator needs to be told what to do, got: {mapped}"
        );
        assert!(
            !mapped.contains("36869978"),
            "the raw frame size is not the operator's problem: {mapped}"
        );
    }

    #[test]
    fn an_unrelated_error_passes_through_the_mapping_unchanged() {
        let untouched = map_oversized_bulk_read(AppError::NotFound("row".into()));
        assert_eq!(untouched.to_string(), "not found: row");
    }
}

#[cfg(test)]
mod scan_range_vectors {
    //! The shared bounded-scan conformance vectors, run through every real
    //! path in this crate.
    //!
    //! See `scan_range_vectors.json` for what they are and why they exist.
    //! The proxy runs the same file through its own `handle_scan`.

    use super::*;

    #[derive(serde::Deserialize)]
    pub(crate) struct Case {
        pub(crate) name: String,
        #[serde(default)]
        pub(crate) encoding: Option<String>,
        pub(crate) keys: Vec<String>,
        pub(crate) prefix: String,
        pub(crate) after: Option<String>,
        pub(crate) reverse: bool,
        pub(crate) expect: Vec<String>,
    }

    #[derive(serde::Deserialize)]
    struct Vectors {
        cases: Vec<Case>,
    }

    /// Decode one field of a case, honouring its `encoding`.
    pub(crate) fn bytes(value: &str, hex_encoded: bool) -> Vec<u8> {
        if hex_encoded {
            assert!(value.len().is_multiple_of(2), "hex field has odd length");
            (0..value.len())
                .step_by(2)
                .map(|i| u8::from_str_radix(&value[i..i + 2], 16).expect("hex byte"))
                .collect()
        } else {
            value.as_bytes().to_vec()
        }
    }

    /// Render a key the way its case wrote it, so a failure reads as keys
    /// rather than as byte arrays.
    pub(crate) fn render(keys: &[Vec<u8>], hex_encoded: bool) -> Vec<String> {
        keys.iter()
            .map(|key| {
                if hex_encoded {
                    key.iter().map(|b| format!("{b:02x}")).collect()
                } else {
                    String::from_utf8_lossy(key).into_owned()
                }
            })
            .collect()
    }

    pub(crate) fn load() -> Vec<Case> {
        serde_json::from_str::<Vectors>(include_str!("scan_range_vectors.json"))
            .expect("scan range vectors parse")
            .cases
    }

    /// Every case, against both the local backend's real fjall range query
    /// and the in-memory filter the vsock fallback uses. Asserting them
    /// against the same table is what keeps "the proxy served this page" and
    /// "we read the prefix and cut it ourselves" from meaning different
    /// things.
    #[tokio::test]
    async fn local_and_in_memory_paths_both_match_the_shared_vectors() {
        for case in load() {
            let hex_encoded = case.encoding.as_deref() == Some("hex");
            let opts = ScanOpts {
                prefix: bytes(&case.prefix, hex_encoded),
                after: case.after.as_deref().map(|a| bytes(a, hex_encoded)),
                // The vectors describe the range, not a page: an unbounded
                // limit keeps a truncation from masking a bounds error.
                limit: usize::MAX,
                reverse: case.reverse,
            };
            let expect: Vec<Vec<u8>> = case
                .expect
                .iter()
                .map(|key| bytes(key, hex_encoded))
                .collect();
            let seeded: Vec<Vec<u8>> = case
                .keys
                .iter()
                .map(|key| bytes(key, hex_encoded))
                .collect();

            let dir = tempfile::tempdir().expect("tempdir");
            let store = Store::open(&StoreConfig {
                data_dir: dir.path().to_path_buf(),
            })
            .expect("store");
            let ks = store.keyspace("vectors").expect("keyspace");
            for key in &seeded {
                ks.insert_raw(key.clone(), b"v".to_vec())
                    .await
                    .expect("seed");
            }

            let scanned: Vec<Vec<u8>> = ks
                .scan_raw(opts.clone())
                .await
                .expect("scan")
                .into_iter()
                .map(|(key, _)| key)
                .collect();
            assert_eq!(
                render(&scanned, hex_encoded),
                render(&expect, hex_encoded),
                "local scan_raw disagrees: {}",
                case.name
            );

            // The old-proxy path: hand it every row, unordered, and it must
            // arrive at the same answer the range query did.
            let bulk: Vec<RawKvPair> = seeded
                .iter()
                .rev()
                .map(|key| (key.clone(), b"v".to_vec()))
                .collect();
            let filtered: Vec<Vec<u8>> = apply_scan_locally(bulk, &opts)
                .into_iter()
                .map(|(key, _)| key)
                .collect();
            assert_eq!(
                render(&filtered, hex_encoded),
                render(&expect, hex_encoded),
                "apply_scan_locally disagrees: {}",
                case.name
            );
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_store() -> (Store, tempfile::TempDir) {
        let dir = tempfile::tempdir().expect("failed to create temp dir");
        let config = StoreConfig {
            data_dir: dir.path().to_path_buf(),
        };
        let store = Store::open(&config).expect("failed to open store");
        (store, dir)
    }

    #[test]
    fn local_store_exists_ignores_a_bare_directory() {
        // The case that motivated this probe: a Docker volume / PVC /
        // hand-created directory exists before setup ever runs. That is
        // not "there is a store here", and setup must not treat it as a
        // conflict.
        let dir = tempfile::tempdir().expect("tempdir");
        assert!(
            !local_store_exists(dir.path()),
            "an empty directory holds no store"
        );

        std::fs::write(dir.path().join("did.jsonl"), b"{}").expect("write stray file");
        assert!(
            !local_store_exists(dir.path()),
            "a non-empty directory without fjall's marker still holds no store"
        );

        assert!(
            !local_store_exists(&dir.path().join("does-not-exist")),
            "an absent directory holds no store"
        );
    }

    /// A ticket counts one keyspace's writes, so two stores' keyspaces can
    /// hand out the same one: the scope tells them apart, and is the same
    /// for every handle of one keyspace.
    #[tokio::test]
    async fn the_cache_scope_names_one_keyspace_of_one_store() {
        let (a, _da) = temp_store();
        let (b, _db) = temp_store();
        let a_keys = a.keyspace("keys").unwrap();
        let b_keys = b.keyspace("keys").unwrap();
        assert_eq!(a_keys.cache_ticket(), b_keys.cache_ticket());
        assert_ne!(a_keys.cache_scope(), b_keys.cache_scope());
        assert_ne!(
            a_keys.cache_scope(),
            a.keyspace("other").unwrap().cache_scope()
        );
        assert_eq!(
            a_keys.cache_scope(),
            a.keyspace("keys").unwrap().cache_scope()
        );
    }

    #[test]
    fn local_store_exists_sees_an_opened_store() {
        let (_store, dir) = temp_store();
        assert!(
            local_store_exists(dir.path()),
            "opening a store must make the probe report it"
        );
    }

    /// A guard handed to `holding` outlives the store and every keyspace
    /// handle opened after it, and drops only once the database has closed —
    /// what lets a test fixture delete its data directory safely.
    #[tokio::test]
    async fn holding_keeps_the_guard_until_the_database_closes() {
        struct Flag(std::sync::Arc<std::sync::atomic::AtomicBool>);
        impl Drop for Flag {
            fn drop(&mut self) {
                self.0.store(true, std::sync::atomic::Ordering::SeqCst);
            }
        }
        let dropped = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let dir = tempfile::tempdir().unwrap();
        let config = StoreConfig {
            data_dir: dir.path().to_path_buf(),
        };

        let store = Store::open(&config).unwrap().holding(Flag(dropped.clone()));
        let ks = store.keyspace("held").unwrap();
        drop(store);
        ks.insert("k", &"v").await.unwrap();
        assert!(
            !dropped.load(std::sync::atomic::Ordering::SeqCst),
            "a live keyspace handle must keep the guard"
        );

        drop(ks);
        assert!(dropped.load(std::sync::atomic::Ordering::SeqCst));
        // The database closed before the guard dropped, so it reopens cleanly.
        let reopened = Store::open(&config).unwrap();
        let v: Option<String> = reopened.keyspace("held").unwrap().get("k").await.unwrap();
        assert_eq!(v.as_deref(), Some("v"));
    }

    #[tokio::test]
    async fn persist_survives_store_reopen() {
        // persist() is the durability barrier mint_mode_b relies on
        // before returning the admin bundle. Prove a persisted write
        // survives dropping and reopening the store from the same dir
        // (the closest a unit test gets to a power-loss boundary).
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().to_path_buf();
        {
            let store = Store::open(&StoreConfig {
                data_dir: path.clone(),
            })
            .expect("open store");
            let ks = store.keyspace("keys").unwrap();
            ks.insert_raw("carveout:closed", b"admin-did".to_vec())
                .await
                .unwrap();
            ks.persist().await.unwrap();
            // store dropped here without an explicit graceful shutdown
        }
        let store = Store::open(&StoreConfig { data_dir: path }).expect("reopen store");
        let ks = store.keyspace("keys").unwrap();
        assert_eq!(
            ks.get_raw("carveout:closed").await.unwrap().as_deref(),
            Some(b"admin-did".as_slice()),
            "a persisted write must survive a store reopen"
        );
    }

    #[tokio::test]
    async fn insert_if_absent_claims_only_once() {
        let (store, _dir) = temp_store();
        let ks = store.keyspace("test").unwrap();

        assert!(
            ks.insert_if_absent("k", &"first".to_string())
                .await
                .unwrap(),
            "first claim must succeed"
        );
        assert!(
            !ks.insert_if_absent("k", &"second".to_string())
                .await
                .unwrap(),
            "second claim must be refused"
        );
        let got: String = ks.get("k").await.unwrap().unwrap();
        assert_eq!(got, "first", "loser must not overwrite the stored value");
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn insert_if_absent_under_concurrency_admits_exactly_one() {
        let (store, _dir) = temp_store();
        let ks = store.keyspace("test").unwrap();

        let mut handles = Vec::new();
        for i in 0..16u32 {
            let ks = ks.clone();
            handles.push(tokio::spawn(async move {
                ks.insert_if_absent("contested", &format!("writer-{i}"))
                    .await
                    .unwrap()
            }));
        }
        let mut winners = 0;
        for h in handles {
            if h.await.unwrap() {
                winners += 1;
            }
        }
        assert_eq!(winners, 1, "exactly one racing claim may win");
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn take_raw_under_concurrency_admits_exactly_one() {
        // Pins the refresh-token single-use guarantee: N concurrent
        // take_raw calls on one key — exactly one observes Some.
        // Handles are obtained via separate keyspace() calls to prove
        // the write lock is shared per keyspace name, not per handle.
        let (store, _dir) = temp_store();
        store
            .keyspace("test")
            .unwrap()
            .insert("token", &"refresh".to_string())
            .await
            .unwrap();

        let mut handles = Vec::new();
        for _ in 0..16 {
            let ks = store.keyspace("test").unwrap();
            handles.push(tokio::spawn(
                async move { ks.take_raw("token").await.unwrap() },
            ));
        }
        let mut claimed = 0;
        for h in handles {
            if h.await.unwrap().is_some() {
                claimed += 1;
            }
        }
        assert_eq!(claimed, 1, "exactly one concurrent take_raw may claim");
    }

    /// A rotation's commit (VTI-CLT-025): N concurrent moves of one row to N
    /// different keys — exactly one lands, and the row is gone.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn move_if_unchanged_under_concurrency_admits_exactly_one() {
        let (store, _dir) = temp_store();
        let ks = store.keyspace("test").unwrap();
        ks.insert("src", &"row".to_string()).await.unwrap();
        let expected = ks.get_raw("src").await.unwrap().unwrap();

        let mut handles = Vec::new();
        for n in 0..16 {
            let ks = store.keyspace("test").unwrap();
            let expected = expected.clone();
            handles.push(tokio::spawn(async move {
                ks.move_if_unchanged("src", expected, format!("dst{n}"), &"row".to_string())
                    .await
                    .unwrap()
            }));
        }
        let mut moved = 0;
        for h in handles {
            if h.await.unwrap() == MoveOutcome::Moved {
                moved += 1;
            }
        }
        assert_eq!(moved, 1, "exactly one concurrent move may land");
        assert!(ks.get_raw("src").await.unwrap().is_none());
    }

    /// The local store's journal sequence number — one per journal record.
    fn journal_seqno(store: &Store) -> fjall::SeqNo {
        match store {
            Store::Local(s) => s.db.seqno(),
            #[cfg(feature = "vsock-store")]
            Store::Vsock(_) => unreachable!("local-store tests only"),
        }
    }

    /// A move is one journal record: the insert and the delete share one
    /// sequence number, so crash recovery replays both or neither. Two
    /// separate writes would take two, and a crash between them would leave
    /// both rows live — the old row keeping its authority beside the new one.
    #[tokio::test]
    async fn moves_commit_as_one_journal_record() {
        let (store, _dir) = temp_store();
        let ks = store.keyspace("test").unwrap();
        ks.insert("a", &"row".to_string()).await.unwrap();

        let before = journal_seqno(&store);
        assert!(ks.swap("a", "b", &"row".to_string()).await.unwrap());
        assert_eq!(journal_seqno(&store) - before, 1, "swap is one record");

        let expected = ks.get_raw("b").await.unwrap().unwrap();
        let before = journal_seqno(&store);
        assert_eq!(
            ks.move_if_unchanged("b", expected, "c", &"row".to_string())
                .await
                .unwrap(),
            MoveOutcome::Moved
        );
        assert_eq!(journal_seqno(&store) - before, 1, "move is one record");
        assert!(ks.get_raw("b").await.unwrap().is_none());
        assert!(ks.get_raw("c").await.unwrap().is_some());

        // A refused move writes nothing at all.
        ks.insert("d", &"taken".to_string()).await.unwrap();
        let before = journal_seqno(&store);
        assert!(!ks.swap("c", "d", &"row".to_string()).await.unwrap());
        assert_eq!(journal_seqno(&store), before, "refusal writes nothing");
    }

    /// An applied batch is one journal record — every write lands under one
    /// sequence number, so recovery replays all of them or none — and a
    /// refused one writes nothing.
    #[tokio::test]
    async fn apply_batch_commits_one_journal_record_or_nothing() {
        let (store, _dir) = temp_store();
        let ks = store.keyspace("test").unwrap();
        ks.insert("old", &"v1".to_string()).await.unwrap();
        let v1 = ks.get_raw("old").await.unwrap().unwrap();

        let mut b = Batch::new();
        b.require_absent("new").require_unchanged("old", v1.clone());
        b.insert("new", &"v2".to_string()).unwrap();
        b.insert_raw("idx:a", "1")
            .insert_raw("idx:b", "1")
            .remove("old");
        let before = journal_seqno(&store);
        assert_eq!(ks.apply_batch(b).await.unwrap(), BatchOutcome::Applied);
        assert_eq!(journal_seqno(&store) - before, 1, "one journal record");
        assert_eq!(
            ks.get::<String>("new").await.unwrap().as_deref(),
            Some("v2")
        );
        assert!(ks.get_raw("idx:a").await.unwrap().is_some());
        assert!(ks.get_raw("idx:b").await.unwrap().is_some());
        assert!(ks.get_raw("old").await.unwrap().is_none());

        // Refused: the stale `old` comparison. Nothing written.
        let mut b = Batch::new();
        b.require_absent("other").require_unchanged("new", v1);
        b.insert_raw("x", "y");
        let before = journal_seqno(&store);
        assert_eq!(
            ks.apply_batch(b).await.unwrap(),
            BatchOutcome::Refused { check: 1 }
        );
        assert_eq!(journal_seqno(&store), before, "refusal writes nothing");
        assert!(ks.get_raw("x").await.unwrap().is_none());
    }

    #[tokio::test]
    async fn apply_batch_reports_the_first_failing_precondition() {
        let (store, _dir) = temp_store();
        let ks = store.keyspace("test").unwrap();
        ks.insert("a", &"v".to_string()).await.unwrap();
        let v = ks.get_raw("a").await.unwrap().unwrap();
        let outcome = |b: Batch| {
            let ks = ks.clone();
            async move { ks.apply_batch(b).await.unwrap() }
        };

        let mut b = Batch::new();
        b.require_present("a")
            .require_absent("a")
            .require_present("missing");
        assert_eq!(outcome(b).await, BatchOutcome::Refused { check: 1 });

        let mut b = Batch::new();
        b.require_unchanged("missing", v.clone());
        assert_eq!(outcome(b).await, BatchOutcome::Refused { check: 0 });

        // Preconditions only: checked, nothing written.
        let mut b = Batch::new();
        b.require_present("a").require_unchanged("a", v);
        let before = journal_seqno(&store);
        assert_eq!(outcome(b).await, BatchOutcome::Applied);
        assert_eq!(journal_seqno(&store), before);
    }

    #[tokio::test]
    async fn apply_batch_refuses_a_key_written_twice() {
        let (store, _dir) = temp_store();
        let ks = store.keyspace("test").unwrap();
        let mut b = Batch::new();
        b.insert_raw("k", "1").remove("k");
        assert!(ks.apply_batch(b).await.is_err());
        assert!(ks.get_raw("k").await.unwrap().is_none());
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn apply_batch_under_concurrency_admits_exactly_one() {
        let (store, _dir) = temp_store();
        let mut handles = Vec::new();
        for n in 0..16 {
            let ks = store.keyspace("test").unwrap();
            handles.push(tokio::spawn(async move {
                let mut b = Batch::new();
                b.require_absent("claim")
                    .insert_raw("claim", format!("{n}"))
                    .insert_raw(format!("by:{n}"), "1");
                ks.apply_batch(b).await.unwrap().is_applied()
            }));
        }
        let mut applied = 0;
        for h in handles {
            if h.await.unwrap() {
                applied += 1;
            }
        }
        assert_eq!(applied, 1, "exactly one batch may claim the key");
        let ks = store.keyspace("test").unwrap();
        assert_eq!(ks.prefix_keys("by:").await.unwrap().len(), 1);
    }

    /// `require_unchanged` compares plaintext, whatever ciphertext a fresh
    /// nonce gave the stored row.
    #[cfg(feature = "encryption")]
    #[tokio::test]
    async fn apply_batch_compares_plaintext_on_an_encrypted_keyspace() {
        let (store, _dir) = temp_store();
        let ks = store.keyspace("test").unwrap().with_encryption([9u8; 32]);
        ks.insert("a", &"secret".to_string()).await.unwrap();
        let plain = ks.get_raw("a").await.unwrap().unwrap();
        let mut b = Batch::new();
        b.require_unchanged("a", plain);
        b.insert("a", &"secret-2".to_string()).unwrap();
        assert!(ks.apply_batch(b).await.unwrap().is_applied());
        assert_eq!(
            ks.get::<String>("a").await.unwrap().as_deref(),
            Some("secret-2")
        );
    }

    /// A plain write waits for the keyspace write lock, so it cannot land
    /// inside a multi-step operation holding it.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn plain_writes_wait_for_the_keyspace_write_lock() {
        let (store, _dir) = temp_store();
        let ks = store.keyspace("test").unwrap();
        let lock = match &ks {
            KeyspaceHandle::Local(h) => h.write_lock.clone(),
            #[cfg(feature = "vsock-store")]
            KeyspaceHandle::Vsock(_) => unreachable!("local store"),
        };
        // Held on its own thread (a std guard must not cross an await) until
        // `release` is sent.
        let (held_tx, held_rx) = std::sync::mpsc::channel();
        let (release_tx, release_rx) = std::sync::mpsc::channel::<()>();
        let holder = std::thread::spawn(move || {
            let _guard = lock_writes(&lock);
            held_tx.send(()).unwrap();
            release_rx.recv().unwrap();
        });
        held_rx.recv().unwrap();

        let writer = ks.clone();
        let insert = tokio::spawn(async move { writer.insert_raw("k", "v").await });
        let remover = ks.clone();
        let remove = tokio::spawn(async move { remover.remove("other").await });
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        assert!(!insert.is_finished(), "insert ran under a held write lock");
        assert!(!remove.is_finished(), "remove ran under a held write lock");

        release_tx.send(()).unwrap();
        holder.join().unwrap();
        insert.await.unwrap().unwrap();
        remove.await.unwrap().unwrap();
        assert!(ks.get_raw("k").await.unwrap().is_some());
    }

    /// A conditional rewrite racing a plain remove of the same row: in every
    /// serial order the row ends up gone (removed after the rewrite, or the
    /// rewrite refused because the row it required had been removed). It can
    /// only survive if the remove landed between the rewrite's check and its
    /// commit — a signed-out session written back.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_plain_remove_never_lands_inside_a_conditional_batch() {
        let (store, _dir) = temp_store();
        let ks = store.keyspace("test").unwrap();
        for i in 0..500 {
            ks.insert_raw("row", "v1").await.unwrap();
            let writer = ks.clone();
            let rewrite = tokio::spawn(async move {
                let mut b = Batch::new();
                b.require_unchanged("row", "v1").insert_raw("row", "v2");
                writer.apply_batch(b).await.unwrap()
            });
            let remover = ks.clone();
            let remove = tokio::spawn(async move { remover.remove("row").await.unwrap() });
            rewrite.await.unwrap();
            remove.await.unwrap();
            assert!(
                ks.get_raw("row").await.unwrap().is_none(),
                "iteration {i}: a removed row was written back"
            );
        }
    }

    /// A lock-free read never sees half of a batch. One writer moves a row
    /// between two keys with batches; a reader scanning both keys in one call
    /// while it does must always find exactly one of them.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_reader_never_sees_a_batch_half_applied() {
        const MOVES: usize = 2_000;
        let (store, _dir) = temp_store();
        let ks = store.keyspace("test").unwrap();
        ks.insert_raw("mv:a", "row").await.unwrap();

        let writer = {
            let ks = ks.clone();
            tokio::spawn(async move {
                for n in 0..MOVES {
                    let (from, to) = if n % 2 == 0 {
                        ("mv:a", "mv:b")
                    } else {
                        ("mv:b", "mv:a")
                    };
                    let mut b = Batch::new();
                    b.require_present(from).remove(from).insert_raw(to, "row");
                    assert!(ks.apply_batch(b).await.unwrap().is_applied());
                }
            })
        };
        let mut reads = 0usize;
        while !writer.is_finished() {
            let rows = ks.prefix_iter_raw("mv:").await.unwrap();
            assert_eq!(
                rows.len(),
                1,
                "read {reads} saw a half-applied move: {rows:?}"
            );
            reads += 1;
        }
        writer.await.unwrap();
        assert!(reads > 0, "the reader never overlapped the writer");
    }

    #[tokio::test]
    async fn move_if_unchanged_refuses_a_changed_source_and_an_occupied_target() {
        let (store, _dir) = temp_store();
        let ks = store.keyspace("test").unwrap();
        ks.insert("src", &"v1".to_string()).await.unwrap();
        let stale = ks.get_raw("src").await.unwrap().unwrap();
        ks.insert("src", &"v2".to_string()).await.unwrap();
        assert_eq!(
            ks.move_if_unchanged("src", stale, "dst", &"x".to_string())
                .await
                .unwrap(),
            MoveOutcome::SourceChanged
        );
        let current = ks.get_raw("src").await.unwrap().unwrap();
        ks.insert("dst", &"taken".to_string()).await.unwrap();
        assert_eq!(
            ks.move_if_unchanged("src", current, "dst", &"x".to_string())
                .await
                .unwrap(),
            MoveOutcome::TargetExists
        );
        assert!(ks.get_raw("src").await.unwrap().is_some(), "nothing moved");
    }

    #[tokio::test]
    async fn test_basic_roundtrip() {
        let (store, _dir) = temp_store();
        let ks = store.keyspace("test").unwrap();

        #[derive(serde::Serialize, serde::Deserialize, Debug, PartialEq)]
        struct TestRecord {
            id: String,
            value: u64,
        }

        let record = TestRecord {
            id: "test-1".into(),
            value: 42,
        };

        ks.insert("key:test-1", &record).await.unwrap();
        let got: TestRecord = ks.get("key:test-1").await.unwrap().unwrap();
        assert_eq!(got, record);
    }

    #[tokio::test]
    async fn test_prefix_iter() {
        let (store, _dir) = temp_store();
        let ks = store.keyspace("test").unwrap();

        for i in 0..5 {
            ks.insert_raw(format!("prefix:{i}"), format!("value-{i}").into_bytes())
                .await
                .unwrap();
        }

        let raw = ks.prefix_iter_raw("prefix:").await.unwrap();
        assert_eq!(raw.len(), 5);
    }

    #[tokio::test]
    async fn test_range_from_raw_seeks_to_lower_bound() {
        let (store, _dir) = temp_store();
        let ks = store.keyspace("test").unwrap();

        // Timestamp-like keys (the audit-tail use case): lexical order
        // == chronological order.
        for k in ["2026-01:a", "2026-02:b", "2026-03:c", "2026-04:d"] {
            ks.insert_raw(k.as_bytes().to_vec(), b"v".to_vec())
                .await
                .unwrap();
        }

        // Seek from "2026-03:" → only the rows at-or-after it.
        let rows = ks.range_from_raw(b"2026-03:".to_vec()).await.unwrap();
        let keys: Vec<String> = rows
            .iter()
            .map(|(k, _)| String::from_utf8(k.clone()).unwrap())
            .collect();
        assert_eq!(keys, vec!["2026-03:c", "2026-04:d"]);

        // An empty lower bound returns everything (ascending).
        assert_eq!(ks.range_from_raw(Vec::new()).await.unwrap().len(), 4);
        // A bound past the end returns nothing.
        assert!(
            ks.range_from_raw(b"2026-99:".to_vec())
                .await
                .unwrap()
                .is_empty()
        );
    }

    #[tokio::test]
    async fn test_remove() {
        let (store, _dir) = temp_store();
        let ks = store.keyspace("test").unwrap();

        ks.insert_raw("key", b"value".to_vec()).await.unwrap();
        assert!(ks.get_raw("key").await.unwrap().is_some());

        ks.remove("key").await.unwrap();
        assert!(ks.get_raw("key").await.unwrap().is_none());
    }

    #[tokio::test]
    async fn test_swap() {
        let (store, _dir) = temp_store();
        let ks = store.keyspace("test").unwrap();

        ks.insert("old", &"value").await.unwrap();
        let swapped = ks.swap("old", "new", &"value").await.unwrap();
        assert!(swapped);
        assert!(ks.get::<String>("old").await.unwrap().is_none());
        assert!(ks.get::<String>("new").await.unwrap().is_some());
    }

    #[tokio::test]
    async fn test_passthrough_mode_no_encryption() {
        let (store, _dir) = temp_store();
        let ks = store.keyspace("plain").unwrap();
        assert!(!ks.is_encrypted());

        ks.insert_raw("test", b"visible".to_vec()).await.unwrap();
        let raw = ks.get_raw("test").await.unwrap().unwrap();
        assert_eq!(raw, b"visible");
    }

    #[cfg(feature = "encryption")]
    #[tokio::test]
    async fn test_encrypted_roundtrip() {
        let (store, _dir) = temp_store();
        let ks = store
            .keyspace("encrypted")
            .unwrap()
            .with_encryption([0xAB; 32]);

        assert!(ks.is_encrypted());

        // Raw bytes roundtrip
        ks.insert_raw("raw:test", b"hello world".to_vec())
            .await
            .unwrap();
        let raw = ks.get_raw("raw:test").await.unwrap().unwrap();
        assert_eq!(raw, b"hello world");

        // JSON roundtrip
        ks.insert("json:test", &"encrypted value").await.unwrap();
        let got: String = ks.get("json:test").await.unwrap().unwrap();
        assert_eq!(got, "encrypted value");
    }

    // ── Key hiding (post-quantum-vta design note, §5.1.1) ───────────

    /// §5.8.2: the store holds the storage key and hands out encrypted
    /// handles; the caller never passes the key.
    #[cfg(feature = "encryption")]
    mod sealed {
        use super::*;

        const KEY: [u8; 32] = [7; 32];
        static BARE: &[&str] = &["bootstrap"];

        #[tokio::test]
        async fn a_sealed_store_opens_encrypted_handles_except_the_bare_ones() {
            let (store, _dir) = temp_store();
            assert!(!store.is_sealed());
            store.seal(KEY, BARE).unwrap();
            assert!(store.is_sealed());

            let acl = store.keyspace("acl").unwrap();
            assert!(acl.is_encrypted());
            acl.insert("a", &1u8).await.unwrap();
            // The same row read through a handle given the key by hand: the
            // store sealed it under exactly that key.
            let by_hand = store.keyspace("acl").unwrap().with_encryption(KEY);
            assert_eq!(by_hand.get::<u8>("a").await.unwrap(), Some(1));

            assert!(!store.keyspace("bootstrap").unwrap().is_encrypted());
            // A clone shares the key.
            assert!(store.clone().keyspace("keys").unwrap().is_encrypted());
        }

        /// A handle from a sealed, hiding store given the key again still
        /// hides its keys: the row it writes is the row the store wrote.
        #[tokio::test]
        async fn giving_a_hiding_handle_the_key_again_keeps_it_hiding() {
            use crate::store::key_layout::{Family, KeyspaceLayout, Segment};
            static LAYOUT: KeyspaceLayout = KeyspaceLayout {
                keyspace: "acl",
                families: &[Family {
                    name: "acl",
                    head: b"acl:",
                    segments: &[Segment::hidden_rest()],
                }],
            };
            static ONE: &[KeyspaceLayout] = std::slice::from_ref(&LAYOUT);
            let (store, _dir) = temp_store();
            let store = store.with_layouts(ONE);
            store.enable_key_hiding().unwrap();
            store.seal(KEY, BARE).unwrap();

            let sealed = store.keyspace("acl").unwrap();
            assert!(sealed.hides_keys());
            sealed.insert("acl:x", &1u8).await.unwrap();
            let again = store.keyspace("acl").unwrap().with_encryption(KEY);
            assert!(again.hides_keys());
            assert_eq!(again.get::<u8>("acl:x").await.unwrap(), Some(1));
        }

        #[test]
        fn a_store_is_sealed_once() {
            let (store, _dir) = temp_store();
            store.seal(KEY, BARE).unwrap();
            store
                .seal(KEY, BARE)
                .expect("the same key again is a no-op");
            assert!(store.seal([8; 32], BARE).is_err());
            assert!(store.seal(KEY, &[]).is_err());
        }
    }

    #[cfg(feature = "encryption")]
    mod hiding {
        use super::*;
        use crate::store::key_layout::{Family, KeyIndexKey, KeyspaceLayout, Segment};

        static LAYOUT: KeyspaceLayout = KeyspaceLayout {
            keyspace: "acl",
            families: &[
                Family {
                    name: "acl",
                    head: b"acl:",
                    segments: &[Segment::hidden_rest()],
                },
                Family {
                    name: "log",
                    head: b"log:",
                    segments: &[Segment::hidden(b':'), Segment::order_rest()],
                },
                Family {
                    name: "grow",
                    head: b"grow:",
                    segments: &[
                        Segment::hidden(b':'),
                        Segment::hidden(b':'),
                        Segment::hidden(b':'),
                        Segment::order_rest(),
                    ],
                },
            ],
        };

        /// Hiding lengthens a key whose hidden segments are shorter than a
        /// token, so a logical key at the limit can map to a disk key past
        /// it. The engine asserts on such a key; the handle refuses it.
        #[tokio::test]
        async fn a_key_hiding_lengthens_past_the_limit_is_refused() {
            let (store, _dir) = temp_store();
            let ks = hiding(&store);
            let head = b"grow:a:b:c:";
            let mut key = head.to_vec();
            key.resize(MAX_KEY_LEN, b'0');
            let err = ks.insert(key.clone(), &1u8).await.unwrap_err();
            assert!(matches!(err, AppError::Validation(_)), "{err:?}");
            let err = ks.get::<u8>(key.clone()).await.unwrap_err();
            assert!(matches!(err, AppError::Validation(_)), "{err:?}");
            let mut batch = Batch::default();
            batch.insert_raw(key, vec![1]);
            let err = ks.apply_batch(batch).await.unwrap_err();
            assert!(matches!(err, AppError::Validation(_)), "{err:?}");
        }

        const DID: &str = "did:key:z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK";

        static ONE_LAYOUT: &[KeyspaceLayout] = std::slice::from_ref(&LAYOUT);
        const ENC: [u8; 32] = [0x55; 32];

        /// Every row on disk, raw.
        async fn disk_rows(store: &Store) -> Vec<RawKvPair> {
            let bare = store.keyspace("acl").unwrap();
            let ks = match bare {
                KeyspaceHandle::Local(h) => h.keyspace.clone(),
                #[cfg(feature = "vsock-store")]
                KeyspaceHandle::Vsock(_) => unreachable!("a local store"),
            };
            tokio::task::spawn_blocking(move || {
                ks.iter()
                    .map(|g| {
                        let (k, v) = g.into_inner().unwrap();
                        (k.to_vec(), v.to_vec())
                    })
                    .collect()
            })
            .await
            .unwrap()
        }

        /// A store holding all three forms a row has had migrates to the
        /// hidden form: plaintext and VAE1 rows move, and a second pass moves
        /// nothing.
        #[tokio::test]
        async fn plaintext_and_vae1_rows_migrate_once() {
            let (store, _dir) = temp_store();
            let store = store.with_layouts(ONE_LAYOUT);
            store
                .keyspace("acl")
                .unwrap()
                .insert(format!("acl:{DID}"), &"plain")
                .await
                .unwrap();
            store
                .keyspace("acl")
                .unwrap()
                .with_encryption(ENC)
                .insert("acl:did:key:zSecond", &"vae1")
                .await
                .unwrap();

            let bare = store.keyspace("acl").unwrap();
            assert_eq!(bare.migrate_to_hidden(ENC).await.unwrap(), 2);
            assert_eq!(bare.migrate_to_hidden(ENC).await.unwrap(), 0);

            let rows = disk_rows(&store).await;
            assert_eq!(rows.len(), 2, "each row moved, none left behind");
            for (k, v) in &rows {
                assert!(!k.windows(8).any(|w| w == b"did:key:"), "{k:?}");
                assert!(v.starts_with(b"VAE2"));
            }

            store.enable_key_hiding().unwrap();
            let ks = store.keyspace("acl").unwrap().with_encryption(ENC);
            assert!(ks.hides_keys());
            assert_eq!(
                ks.get::<String>(format!("acl:{DID}"))
                    .await
                    .unwrap()
                    .as_deref(),
                Some("plain")
            );
            assert_eq!(
                ks.get::<String>("acl:did:key:zSecond")
                    .await
                    .unwrap()
                    .as_deref(),
                Some("vae1")
            );
        }

        /// A pass interrupted part-way leaves rows in both forms; the next
        /// pass moves only what is left (R2.1).
        #[tokio::test]
        async fn an_interrupted_migration_resumes() {
            let (store, _dir) = temp_store();
            let store = store.with_layouts(ONE_LAYOUT);
            let bare = store.keyspace("acl").unwrap();
            bare.insert("acl:did:key:zOne", &1u8).await.unwrap();
            assert_eq!(bare.migrate_to_hidden(ENC).await.unwrap(), 1);
            // A row written in the old form after the first pass stopped.
            bare.insert("acl:did:key:zTwo", &2u8).await.unwrap();
            assert_eq!(bare.migrate_to_hidden(ENC).await.unwrap(), 1);

            store.enable_key_hiding().unwrap();
            let ks = store.keyspace("acl").unwrap().with_encryption(ENC);
            assert_eq!(ks.get::<u8>("acl:did:key:zOne").await.unwrap(), Some(1));
            assert_eq!(ks.get::<u8>("acl:did:key:zTwo").await.unwrap(), Some(2));
            assert_eq!(disk_rows(&store).await.len(), 2);
        }

        /// More rows than one page all move.
        #[tokio::test]
        async fn a_migration_crosses_pages() {
            let (store, _dir) = temp_store();
            let store = store.with_layouts(ONE_LAYOUT);
            let bare = store.keyspace("acl").unwrap();
            let n = LocalKeyspaceHandle::HIDE_PAGE * 2 + 7;
            for i in 0..n {
                bare.insert(format!("acl:did:key:z{i:05}"), &i)
                    .await
                    .unwrap();
            }
            assert_eq!(bare.migrate_to_hidden(ENC).await.unwrap(), n);
            store.enable_key_hiding().unwrap();
            let ks = store.keyspace("acl").unwrap().with_encryption(ENC);
            assert_eq!(ks.prefix_keys("acl:").await.unwrap().len(), n);
        }

        /// Enabling hiding needs layouts and is idempotent; a hiding store
        /// refuses a keyspace with no layout, and a
        /// bare handle (the bootstrap keyspace's) stays bare.
        #[tokio::test]
        async fn enabling_hiding_on_a_store() {
            let (store, _dir) = temp_store();
            assert!(store.enable_key_hiding().is_err(), "needs layouts");
            let store = store.with_layouts(ONE_LAYOUT);
            store.enable_key_hiding().unwrap();
            store.enable_key_hiding().unwrap();
            assert!(store.hides_keys());
            assert!(store.keyspace("undeclared").is_err());
            let bare = store.keyspace("acl").unwrap();
            assert!(!bare.hides_keys() && !bare.is_encrypted());
            assert!(bare.with_encryption(ENC).hides_keys());
        }

        fn hiding(store: &Store) -> KeyspaceHandle {
            store
                .keyspace("acl")
                .unwrap()
                .with_encryption([0x55; 32])
                .with_layout(&LAYOUT)
                .with_key_hiding(std::sync::Arc::new(KeyIndexKey::derive(&[0x55; 32])))
                .unwrap()
        }

        #[tokio::test]
        async fn keys_round_trip_and_never_reach_the_disk() {
            let (store, _dir) = temp_store();
            let ks = hiding(&store);
            assert!(ks.hides_keys());
            ks.insert(format!("acl:{DID}"), &"admin").await.unwrap();
            assert_eq!(
                ks.get::<String>(format!("acl:{DID}"))
                    .await
                    .unwrap()
                    .as_deref(),
                Some("admin")
            );

            let rows = ks.prefix_iter_raw("acl:").await.unwrap();
            assert_eq!(rows.len(), 1);
            assert_eq!(rows[0].0, format!("acl:{DID}").into_bytes());
            assert_eq!(
                ks.prefix_keys("acl:").await.unwrap(),
                vec![format!("acl:{DID}").into_bytes()]
            );
            let on_disk = disk_rows(&store).await.remove(0).0;
            assert_eq!(ks.disk_name(format!("acl:{DID}")).unwrap(), on_disk);

            // On disk: neither the DID nor the value in clear.
            let bare = store.keyspace("acl").unwrap();
            for (k, v) in bare.prefix_iter_raw(Vec::<u8>::new()).await.unwrap() {
                assert!(!k.windows(8).any(|w| w == b"did:key:"), "{k:?}");
                assert!(!v.windows(8).any(|w| w == b"did:key:"));
                assert!(v.starts_with(b"VAE2"));
            }

            ks.remove(format!("acl:{DID}")).await.unwrap();
            assert!(ks.prefix_iter_raw("acl:").await.unwrap().is_empty());
        }

        #[tokio::test]
        async fn a_row_is_missing_opens_or_does_not() {
            let (store, _dir) = temp_store();
            let ks = hiding(&store);
            let row = format!("acl:{DID}");
            assert_eq!(ks.opens(row.clone()).await.unwrap(), None);
            ks.insert(row.clone(), &"admin").await.unwrap();
            assert_eq!(ks.opens(row.clone()).await.unwrap(), Some(true));

            let bare = store.keyspace("acl").unwrap();
            let (key, mut value) = disk_rows(&store).await.remove(0);
            *value.last_mut().unwrap() ^= 1;
            bare.insert_raw(key, value).await.unwrap();
            assert_eq!(ks.opens(row).await.unwrap(), Some(false));
        }

        #[tokio::test]
        async fn order_segments_keep_scans_ordered_and_resumable() {
            let (store, _dir) = temp_store();
            let ks = hiding(&store);
            for i in [3u32, 1, 4, 2, 5] {
                ks.insert(format!("log:ctx:{i:08}"), &i).await.unwrap();
            }
            ks.insert("log:other:00000001", &99u32).await.unwrap();

            let mut pages = ks.scan_pager(ScanOpts::new("log:ctx:", 2));
            let mut seen = Vec::new();
            loop {
                let page = pages.next_page().await.unwrap();
                if page.is_empty() {
                    break;
                }
                seen.extend(page.into_iter().map(|(k, _)| String::from_utf8(k).unwrap()));
            }
            let want: Vec<String> = (1..=5).map(|i| format!("log:ctx:{i:08}")).collect();
            assert_eq!(seen, want);

            let newest = ks
                .scan_raw(ScanOpts::newest_first("log:ctx:", 1))
                .await
                .unwrap();
            assert_eq!(newest[0].0, b"log:ctx:00000005");
        }

        #[tokio::test]
        async fn a_mid_segment_prefix_is_refused() {
            let (store, _dir) = temp_store();
            let ks = hiding(&store);
            assert!(ks.prefix_iter_raw("acl:did:key:").await.is_err());
            assert!(ks.prefix_iter_raw("log:ct").await.is_err());
        }

        #[tokio::test]
        async fn a_value_moved_to_another_token_fails_to_open() {
            let (store, _dir) = temp_store();
            let ks = hiding(&store);
            ks.insert("acl:did:key:zVictim", &"admin").await.unwrap();
            ks.insert("acl:did:key:zAttacker", &"reader").await.unwrap();
            let bare = store.keyspace("acl").unwrap();
            let rows = bare.prefix_iter_raw(Vec::<u8>::new()).await.unwrap();
            assert_eq!(rows.len(), 2);
            // Paste each row's ciphertext over the other's token.
            bare.insert_raw(rows[0].0.clone(), rows[1].1.clone())
                .await
                .unwrap();
            bare.insert_raw(rows[1].0.clone(), rows[0].1.clone())
                .await
                .unwrap();
            assert!(ks.get::<String>("acl:did:key:zVictim").await.is_err());
            assert!(ks.get::<String>("acl:did:key:zAttacker").await.is_err());
        }

        #[tokio::test]
        async fn compound_writes_address_logical_keys() {
            let (store, _dir) = temp_store();
            let ks = hiding(&store);
            assert!(ks.insert_if_absent("acl:did:a", &1u8).await.unwrap());
            assert!(!ks.insert_if_absent("acl:did:a", &2u8).await.unwrap());
            assert!(ks.swap("acl:did:a", "acl:did:b", &3u8).await.unwrap());
            assert_eq!(ks.get::<u8>("acl:did:a").await.unwrap(), None);
            assert_eq!(ks.get::<u8>("acl:did:b").await.unwrap(), Some(3));

            let expected = serde_json::to_vec(&3u8).unwrap();
            let moved = ks
                .move_if_unchanged("acl:did:b", expected.clone(), "acl:did:c", &4u8)
                .await
                .unwrap();
            assert!(matches!(moved, MoveOutcome::Moved));

            let mut batch = Batch::new();
            batch
                .require_present("acl:did:c")
                .require_absent("acl:did:d")
                .insert("acl:did:d", &5u8)
                .unwrap()
                .remove("acl:did:c");
            assert!(ks.apply_batch(batch).await.unwrap().is_applied());
            assert_eq!(ks.get::<u8>("acl:did:d").await.unwrap(), Some(5));
            assert_eq!(
                ks.take_raw("acl:did:d").await.unwrap(),
                Some(serde_json::to_vec(&5u8).unwrap())
            );
            assert!(ks.prefix_keys("acl:").await.unwrap().is_empty());
        }

        #[tokio::test]
        async fn hiding_needs_encryption_and_a_layout() {
            let (store, _dir) = temp_store();
            let k = || std::sync::Arc::new(KeyIndexKey::derive(&[1; 32]));
            assert!(store.keyspace("acl").unwrap().with_key_hiding(k()).is_err());
            assert!(
                store
                    .keyspace("acl")
                    .unwrap()
                    .with_encryption([1; 32])
                    .with_key_hiding(k())
                    .is_err()
            );
        }

        static LAYOUTS: [KeyspaceLayout; 1] = [KeyspaceLayout {
            keyspace: "acl",
            families: &[Family {
                name: "acl",
                head: b"acl:",
                segments: &[Segment::hidden_rest()],
            }],
        }];

        #[tokio::test]
        async fn a_store_attaches_a_registered_layout_by_keyspace_name() {
            let (store, _dir) = temp_store();
            let store = store.with_layouts(&LAYOUTS);
            // A keyspace with a registered layout can hide keys straight away:
            // `with_key_hiding` needs a layout, and `keyspace` attached it.
            let ks = store
                .keyspace("acl")
                .unwrap()
                .with_encryption([3; 32])
                .with_key_hiding(std::sync::Arc::new(KeyIndexKey::derive(&[3; 32])))
                .unwrap();
            ks.insert(format!("acl:{DID}"), &1u8).await.unwrap();
            assert_eq!(ks.get::<u8>(format!("acl:{DID}")).await.unwrap(), Some(1));
            // One without a registered layout gets none: no census, no hiding.
            let other = store.keyspace("other").unwrap();
            other.insert("anything at all", &2u8).await.unwrap();
            assert!(
                other
                    .with_encryption([3; 32])
                    .with_key_hiding(std::sync::Arc::new(KeyIndexKey::derive(&[3; 32])))
                    .is_err()
            );
        }

        #[tokio::test]
        #[should_panic(expected = "store key census")]
        #[cfg(debug_assertions)]
        async fn a_registered_layout_runs_the_census() {
            let (store, _dir) = temp_store();
            let ks = store.with_layouts(&LAYOUTS).keyspace("acl").unwrap();
            ks.insert("session:abc", &1u8).await.unwrap();
        }

        #[tokio::test]
        #[should_panic(expected = "store key census")]
        #[cfg(debug_assertions)]
        async fn the_census_refuses_an_undeclared_key_family() {
            let (store, _dir) = temp_store();
            let ks = store.keyspace("acl").unwrap().with_layout(&LAYOUT);
            ks.insert("session:abc", &1u8).await.unwrap();
        }

        #[tokio::test]
        #[should_panic(expected = "store key census")]
        #[cfg(debug_assertions)]
        async fn the_census_refuses_a_mid_segment_prefix() {
            let (store, _dir) = temp_store();
            let ks = store.keyspace("acl").unwrap().with_layout(&LAYOUT);
            let _ = ks.prefix_iter_raw("acl:did:key:").await;
        }
    }

    /// End-to-end AAD enforcement through the real handle (P0.1): a
    /// ciphertext written at one key must not decrypt when an attacker
    /// who controls the store relocates it to another key — even within
    /// the same keyspace and storage key. Without AAD this paste
    /// succeeds and resurrects e.g. a revoked ACL row.
    #[cfg(feature = "encryption")]
    #[tokio::test]
    async fn encrypted_value_cannot_be_pasted_to_another_key() {
        let (store, _dir) = temp_store();
        let key = [0x55; 32];
        let ks = store.keyspace("acl").unwrap().with_encryption(key);

        ks.insert_raw("acl:victim", b"admin-row".to_vec())
            .await
            .unwrap();

        // Simulate a hostile store operator copying the raw ciphertext
        // from one key to another (writing it back via an unencrypted
        // handle so no re-encryption happens).
        let raw = store.keyspace("acl").unwrap();
        let stolen = raw.get_raw("acl:victim").await.unwrap().unwrap();
        raw.insert_raw("acl:attacker", stolen).await.unwrap();

        // Reading the relocated ciphertext through the encrypted handle
        // must fail AAD authentication, not silently return the value.
        let err = ks.get_raw("acl:attacker").await;
        assert!(
            err.is_err(),
            "a ciphertext pasted to a different key must fail AAD authentication"
        );
        // The original location still decrypts fine.
        assert_eq!(
            ks.get_raw("acl:victim").await.unwrap().unwrap(),
            b"admin-row"
        );
    }

    #[cfg(feature = "encryption")]
    #[tokio::test]
    async fn test_encrypted_data_is_actually_encrypted_on_disk() {
        let (store, _dir) = temp_store();
        let enc_key = [0x42; 32];

        // Write with encryption
        let ks_enc = store.keyspace("secrets").unwrap().with_encryption(enc_key);
        ks_enc
            .insert_raw("test", b"plaintext secret".to_vec())
            .await
            .unwrap();

        // Read the same keyspace WITHOUT encryption — should get raw ciphertext
        let ks_raw = store.keyspace("secrets").unwrap();
        let on_disk = ks_raw.get_raw("test").await.unwrap().unwrap();

        // The on-disk value should NOT be the plaintext
        assert_ne!(on_disk, b"plaintext secret");
        // It should be nonce (12) + ciphertext + tag (16) = at least 28 + plaintext len
        assert!(on_disk.len() >= 12 + 16 + 16);

        // But reading with the correct encryption key should work
        let decrypted = ks_enc.get_raw("test").await.unwrap().unwrap();
        assert_eq!(decrypted, b"plaintext secret");
    }

    /// P0.7: a keyspace first written in plaintext (pre-encryption-at-rest)
    /// can be migrated in place so an encrypted handle reads it, and the
    /// migrated rows are genuinely ciphertext on disk.
    #[cfg(feature = "encryption")]
    #[tokio::test]
    async fn migrate_to_encrypted_converts_legacy_plaintext() {
        let (store, _dir) = temp_store();
        let key = [0x33; 32];

        // Seed legacy plaintext rows via a bare handle.
        let bare = store.keyspace("install").unwrap();
        bare.insert_raw("token:a", b"ephemeral-key-bytes".to_vec())
            .await
            .unwrap();
        bare.insert("token:b", &"json-state".to_string())
            .await
            .unwrap();

        // Migrate.
        let migrated = bare.migrate_to_encrypted(key).await.unwrap();
        assert_eq!(migrated, 2, "both legacy rows must be encrypted");

        // On disk (bare read) the rows are now ciphertext, not the
        // original plaintext.
        let on_disk = bare.get_raw("token:a").await.unwrap().unwrap();
        assert_ne!(on_disk, b"ephemeral-key-bytes");
        assert!(
            on_disk.starts_with(b"VAE1"),
            "migrated row must carry the v1 encryption magic"
        );

        // An encrypted handle reads the original values back.
        let enc = store.keyspace("install").unwrap().with_encryption(key);
        assert_eq!(
            enc.get_raw("token:a").await.unwrap().unwrap(),
            b"ephemeral-key-bytes"
        );
        let b: String = enc.get("token:b").await.unwrap().unwrap();
        assert_eq!(b, "json-state");
    }

    /// Re-running the migration is a no-op: already-encrypted rows are
    /// detected by their format magic and skipped, so an interrupted run
    /// is completed (not double-encrypted) by a re-run.
    #[cfg(feature = "encryption")]
    #[tokio::test]
    async fn migrate_to_encrypted_is_idempotent_and_crash_safe() {
        let (store, _dir) = temp_store();
        let key = [0x44; 32];

        let bare = store.keyspace("passkey").unwrap();
        bare.insert_raw("row:1", b"plaintext-one".to_vec())
            .await
            .unwrap();

        // First pass encrypts the one legacy row.
        assert_eq!(bare.migrate_to_encrypted(key).await.unwrap(), 1);

        // A new legacy row lands (simulating a crash mid-migration that
        // left one row plaintext) alongside the already-encrypted one.
        bare.insert_raw("row:2", b"plaintext-two".to_vec())
            .await
            .unwrap();

        // Second pass skips the encrypted row and only converts the new
        // one — never double-encrypting.
        assert_eq!(bare.migrate_to_encrypted(key).await.unwrap(), 1);

        // Third pass is a pure no-op.
        assert_eq!(bare.migrate_to_encrypted(key).await.unwrap(), 0);

        let enc = store.keyspace("passkey").unwrap().with_encryption(key);
        assert_eq!(
            enc.get_raw("row:1").await.unwrap().unwrap(),
            b"plaintext-one"
        );
        assert_eq!(
            enc.get_raw("row:2").await.unwrap().unwrap(),
            b"plaintext-two"
        );
    }

    /// Calling the migration on an already-encrypted handle is a usage
    /// error — it would try to decrypt legacy plaintext and fail. Guard
    /// against it explicitly rather than corrupting data.
    #[cfg(feature = "encryption")]
    #[tokio::test]
    async fn migrate_to_encrypted_rejects_encrypted_handle() {
        let (store, _dir) = temp_store();
        let enc = store
            .keyspace("install")
            .unwrap()
            .with_encryption([0x55; 32]);
        assert!(enc.migrate_to_encrypted([0x55; 32]).await.is_err());
    }

    // =======================================================================
    // Fjall memory settings (`FjallTuning` / STORAGE_FJALL_*)
    // =======================================================================

    /// `Store::open` — every pre-existing call site — must behave exactly
    /// as it did before `open_with` existed: fjall's own default cache
    /// capacity, no builder method called for write buffer or journal.
    #[test]
    fn open_leaves_fjalls_own_default_cache_capacity() {
        let dir = tempfile::tempdir().expect("tempdir");
        let config = StoreConfig {
            data_dir: dir.path().to_path_buf(),
        };
        let store = LocalStore::open(&config).expect("open");
        // fjall's own built-in default (see `fjall::db_config::Config::new`).
        assert_eq!(store.db.cache_capacity(), 32 * 1024 * 1024);
    }

    /// `open_with` given `FjallTuning::default()` is identical to `open` —
    /// the shape `Store::open` is defined in terms of.
    #[test]
    fn open_with_default_tuning_matches_open() {
        let dir = tempfile::tempdir().expect("tempdir");
        let config = StoreConfig {
            data_dir: dir.path().to_path_buf(),
        };
        let store = LocalStore::open_with(&config, &FjallTuning::default())
            .expect("open_with default tuning");
        assert_eq!(store.db.cache_capacity(), 32 * 1024 * 1024);
    }

    /// A configured block cache reaches fjall's `Database` unchanged —
    /// the one setting fjall exposes a public getter for, so this is a
    /// concrete, not just "it didn't panic", check that the value actually
    /// took effect. `write_buffer` and `max_journal` are wired through the
    /// identical `if let Some(bytes) = ... { builder = builder.method(bytes) }`
    /// shape in `open_with`, and are exercised below by the
    /// success/refusal boundary tests instead, since fjall does not expose
    /// a getter for either configured maximum.
    #[test]
    fn configured_tuning_opens_and_the_block_cache_takes_effect() {
        let dir = tempfile::tempdir().expect("tempdir");
        let config = StoreConfig {
            data_dir: dir.path().to_path_buf(),
        };
        let tuning = FjallTuning {
            block_cache: Some(8 * 1024 * 1024),
            write_buffer: Some(crate::config::MIN_WRITE_BUFFER_BYTES),
            max_journal: Some(crate::config::MIN_MAX_JOURNAL_BYTES),
        };
        let store = LocalStore::open_with(&config, &tuning).expect("open_with configured tuning");
        assert_eq!(store.db.cache_capacity(), 8 * 1024 * 1024);
    }

    /// A `FjallTuning` built by hand (bypassing the deserializer and
    /// `apply_fjall_env_overrides`, both of which already validate) with a
    /// below-floor value is still refused at `open_with` — the
    /// `tuning.validate()` defense-in-depth check — naming the setting,
    /// not a fjall panic.
    #[test]
    fn open_with_refuses_a_below_floor_setting_naming_it() {
        let dir = tempfile::tempdir().expect("tempdir");
        let config = StoreConfig {
            data_dir: dir.path().to_path_buf(),
        };
        let tuning = FjallTuning {
            block_cache: None,
            write_buffer: None,
            max_journal: Some(1024), // far under the 64 MiB floor
        };
        let Err(err) = LocalStore::open_with(&config, &tuning) else {
            panic!("a below-floor max_journal must be refused");
        };
        let msg = err.to_string();
        assert!(
            msg.contains("fjall.max_journal"),
            "error must name the setting, got: {msg}"
        );
    }

    /// Zero is refused with the same clear naming, not silently ignored.
    #[test]
    fn open_with_refuses_a_zero_setting_naming_it() {
        let dir = tempfile::tempdir().expect("tempdir");
        let config = StoreConfig {
            data_dir: dir.path().to_path_buf(),
        };
        let tuning = FjallTuning {
            block_cache: Some(0),
            write_buffer: None,
            max_journal: None,
        };
        let Err(err) = LocalStore::open_with(&config, &tuning) else {
            panic!("a zero block_cache must be refused");
        };
        let msg = err.to_string();
        assert!(msg.contains("fjall.block_cache"), "got: {msg}");
        assert!(msg.contains("zero"), "got: {msg}");
    }

    /// SEC-4254: `lsm-tree` asserts a key is non-empty and under 64 KiB, and an
    /// assertion there poisons the store. Every key-taking method refuses such
    /// a key with an error before it reaches fjall, and the store keeps serving.
    #[tokio::test]
    async fn keys_the_store_cannot_hold_are_refused_before_fjall() {
        let (store, _dir) = temp_store();
        let ks = store.keyspace("keys").unwrap();
        let too_long = vec![b'k'; MAX_KEY_LEN + 1];
        for bad in [Vec::new(), too_long] {
            let refused = |r: Result<(), AppError>| {
                assert!(matches!(r, Err(AppError::Validation(_))), "got {r:?}");
            };
            refused(ks.insert(bad.clone(), &1u8).await);
            refused(ks.insert_raw(bad.clone(), b"v".to_vec()).await);
            refused(ks.insert_if_absent(bad.clone(), &1u8).await.map(|_| ()));
            refused(
                ks.insert_raw_if_absent(bad.clone(), b"v".to_vec())
                    .await
                    .map(|_| ()),
            );
            refused(ks.get::<u8>(bad.clone()).await.map(|_| ()));
            refused(ks.get_raw(bad.clone()).await.map(|_| ()));
            refused(ks.take_raw(bad.clone()).await.map(|_| ()));
            refused(ks.remove(bad.clone()).await);
            refused(ks.swap(bad.clone(), b"ok".to_vec(), &1u8).await.map(|_| ()));
            refused(ks.swap(b"ok".to_vec(), bad.clone(), &1u8).await.map(|_| ()));
            refused(
                ks.move_if_unchanged(bad.clone(), b"1".to_vec(), b"ok".to_vec(), &1u8)
                    .await
                    .map(|_| ()),
            );
            refused(
                ks.move_if_unchanged(b"ok".to_vec(), b"1".to_vec(), bad.clone(), &1u8)
                    .await
                    .map(|_| ()),
            );
            let mut write = Batch::new();
            write.insert_raw(bad.clone(), b"v".to_vec());
            refused(ks.apply_batch(write).await.map(|_| ()));
            let mut check = Batch::new();
            check.require_absent(bad.clone());
            check.insert_raw(b"ok".to_vec(), b"v".to_vec());
            refused(ks.apply_batch(check).await.map(|_| ()));

            // The local handle, reached directly, refuses as well.
            let local = match &ks {
                KeyspaceHandle::Local(local) => local,
                #[allow(unreachable_patterns)]
                _ => unreachable!("a local store"),
            };
            refused(local.insert_raw(bad.clone(), b"v".to_vec()).await);
            refused(local.get_raw(bad.clone()).await.map(|_| ()));
            let mut write = Batch::new();
            write.remove(bad.clone());
            refused(local.apply_batch(write).await.map(|_| ()));
        }

        // Nothing was written, and the store still serves.
        assert!(ks.get_raw(b"ok".to_vec()).await.unwrap().is_none());
        ks.insert_raw(vec![b'k'; MAX_KEY_LEN], b"v".to_vec())
            .await
            .expect("a key of exactly the limit is accepted");
        ks.insert(b"after".to_vec(), &7u8).await.unwrap();
        assert_eq!(ks.get::<u8>(b"after".to_vec()).await.unwrap(), Some(7));
        ks.probe().await.expect("the store is healthy");
        // An empty prefix is not a key: it still lists every row.
        assert_eq!(ks.prefix_keys(Vec::<u8>::new()).await.unwrap().len(), 2);
    }

    #[test]
    fn check_key_bounds() {
        assert!(check_key(b"a").is_ok());
        assert!(check_key(&vec![0u8; MAX_KEY_LEN]).is_ok());
        assert!(check_key(b"").is_err());
        assert!(check_key(&vec![0u8; MAX_KEY_LEN + 1]).is_err());
        assert_eq!(MAX_KEY_LEN, 65_535);
    }
}
