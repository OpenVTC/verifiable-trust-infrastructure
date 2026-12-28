//! Admission: the allow list, and the one interface (note §3.4).
//!
//! Admission is closed by default: with no entry, nobody can sign in. The core
//! ships one implementation, [`AllowList`]; there is no plug-in registry and no
//! other trait. A follow-up (plan step 6) can supply admission from elsewhere
//! without changing the provider, by implementing [`Admission`].
//!
//! # The allow-list file
//!
//! ```toml
//! [[allow]]
//! did = "did:webvh:…:alice"            # the DID that signs in now
//! groups = ["editors"]                 # optional, static
//! previous_dids = ["did:key:z6Mk…"]    # optional, oldest first (note §3.6)
//! ```
//!
//! A DID may appear once across all entries, as `did` or in `previous_dids`; a
//! DID listed only in `previous_dids` is not admitted. The file is re-read when
//! its modification time (or length) changes. A file that does not parse leaves
//! the provider refusing every sign-in ([`Unavailable`]) until a valid one is
//! in place. A file that is absent, or holds no entry, admits nobody; for a
//! configured file that is absent, [`Admission::decide`] says [`Unavailable`]
//! rather than "not admitted", so that nothing is revoked while it is replaced.
//!
//! *Standing* is stricter than admission. Only a file that was read and does
//! not name the DID is a withdrawal ([`Standing::Withdrawn`]). A configured
//! file that is absent (briefly, while it is replaced) or cannot be checked
//! (a permission or mount error) cannot say who is on the list: its standing is
//! [`Standing::Unknown`], which the logout sweeper never acts on, while
//! [`Admission::known`] and [`Admission::decide`] keep refusing sign-ins.
//!
//! # Fit with `OobHost::gate`
//!
//! [`Admission::known`] answers `Gate::Known`, which must come from local
//! records with no I/O: it is a lookup in the last list that parsed.
//! [`Admission::decide`] answers every later step (`Gate::Proved`,
//! `Gate::Decided`, `complete`, `/authorize/resume`, every use of the provider
//! session, `/token`, `/userinfo`): it looks at the file first, so a DID removed
//! from it is refused at the next call.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::RwLock;
use std::time::SystemTime;

use serde::Deserialize;

/// The outcome of asking whether a DID may sign in.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Decision {
    /// Let the sign-in through. `groups` feeds the `groups` claim;
    /// `subject_key` is the DID the pairwise subject is derived from (note
    /// §3.6).
    Admit {
        /// The static groups of the entry.
        groups: Vec<String>,
        /// The oldest DID the person has used: the one their `sub` stays tied
        /// to across a rotation.
        subject_key: String,
    },
    /// Do not let the sign-in through.
    Refuse,
}

/// The admission source could not answer. Always treated as a refusal.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Unavailable(pub String);

impl std::fmt::Display for Unavailable {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "admission is unavailable: {}", self.0)
    }
}

impl std::error::Error for Unavailable {}

/// What the admission source says about a DID *now*, without asking anyone
/// (design note `oidc-provider-vtc-admission.md` §6.1). Step 5's sweeper ends
/// sessions only for [`Standing::Withdrawn`]: a source that merely cannot be
/// reached must never log people out.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Standing {
    /// The DID is admitted.
    Admitted,
    /// A definite answer from the source: the DID is not admitted.
    Withdrawn,
    /// The source cannot say (no snapshot yet, snapshot too old, file
    /// unreadable). Never acted on.
    Unknown,
}

/// Who may sign in.
#[async_trait::async_trait]
pub trait Admission: Send + Sync {
    /// `Gate::Known`: no network I/O (the allow list stats its file and re-reads it only after a change).
    fn known(&self, did: &str) -> bool;
    /// Every later step. Fail closed on `Err`.
    async fn decide(&self, did: &str) -> Result<Decision, Unavailable>;
    /// Local, no I/O. Used by the back-channel logout sweeper (plan step 5).
    /// Defaults to [`Standing::Unknown`], which is never acted on.
    fn standing(&self, _did: &str) -> Standing {
        Standing::Unknown
    }
}

/// One `[[allow]]` entry, validated.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AllowEntry {
    /// The DID that signs in now.
    pub did: String,
    /// Static groups, in file order.
    pub groups: Vec<String>,
    /// DIDs this person used before, oldest first.
    pub previous_dids: Vec<String>,
}

impl AllowEntry {
    /// The DID the pairwise subject derives from: the oldest previous DID, or
    /// the current one when there is none.
    pub fn subject_key(&self) -> &str {
        self.previous_dids.first().unwrap_or(&self.did)
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct FileShape {
    #[serde(default)]
    allow: Vec<RawEntry>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawEntry {
    did: String,
    #[serde(default)]
    groups: Vec<String>,
    #[serde(default)]
    previous_dids: Vec<String>,
}

/// The longest group name accepted.
const MAX_GROUP_LEN: usize = 128;

/// Parse and validate the text of an allow-list file.
pub fn parse_allow_list(raw: &str) -> Result<Vec<AllowEntry>, String> {
    let shape: FileShape = toml::from_str(raw).map_err(|e| format!("does not parse: {e}"))?;
    let mut seen: BTreeMap<String, usize> = BTreeMap::new();
    let mut entries = Vec::with_capacity(shape.allow.len());
    for (i, raw) in shape.allow.into_iter().enumerate() {
        let n = i + 1;
        for did in std::iter::once(&raw.did).chain(&raw.previous_dids) {
            if !did.starts_with("did:") || did.trim() != did || did.len() < 8 {
                return Err(format!("entry {n}: {did:?} is not a DID"));
            }
            if let Some(first) = seen.insert(did.clone(), n) {
                return Err(format!(
                    "{did} appears more than once (entries {first} and {n}); a DID may appear \
                     once across `did` and `previous_dids`"
                ));
            }
        }
        for group in &raw.groups {
            if group.is_empty()
                || group.len() > MAX_GROUP_LEN
                || group.chars().any(char::is_control)
            {
                return Err(format!(
                    "entry {n}: a group must be 1 to {MAX_GROUP_LEN} characters without control \
                     characters (got {group:?})"
                ));
            }
        }
        entries.push(AllowEntry {
            did: raw.did,
            groups: raw.groups,
            previous_dids: raw.previous_dids,
        });
    }
    Ok(entries)
}

/// What the last look at the file found.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Stamp {
    /// The file exists: its modification time and length.
    Present(SystemTime, u64),
    /// The file does not exist.
    Absent,
}

struct Loaded {
    stamp: Option<Stamp>,
    /// By current DID.
    entries: Result<Vec<AllowEntry>, String>,
    /// The configured file does not exist: the list is empty, but it cannot say
    /// that anyone left it ([`Standing::Unknown`]).
    absent: bool,
}

/// The allow list: a file, reloaded when its modification time changes, that
/// fails closed.
pub struct AllowList {
    path: Option<PathBuf>,
    state: RwLock<Loaded>,
}

impl std::fmt::Debug for AllowList {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let state = self.state.read().unwrap_or_else(|p| p.into_inner());
        f.debug_struct("AllowList")
            .field("path", &self.path)
            .field(
                "entries",
                &state.entries.as_ref().map(Vec::len).map_err(String::as_str),
            )
            .finish()
    }
}

impl AllowList {
    /// An allow list read from `path`. `None` is a provider with no allow file
    /// configured: nobody is admitted. The file is read now; a file that does
    /// not parse gives a list that refuses everyone (see [`Self::load_error`]).
    pub fn new(path: Option<PathBuf>) -> Self {
        let list = Self {
            path,
            state: RwLock::new(Loaded {
                stamp: None,
                entries: Ok(Vec::new()),
                absent: false,
            }),
        };
        list.refresh();
        list
    }

    /// An allow list over entries already parsed (tests, and callers that hold
    /// the text some other way). It has no file to reload.
    pub fn from_entries(entries: Vec<AllowEntry>) -> Self {
        Self {
            path: None,
            state: RwLock::new(Loaded {
                stamp: None,
                entries: Ok(entries),
                absent: false,
            }),
        }
    }

    /// Why the last read failed, or `None` when the list is usable.
    pub fn load_error(&self) -> Option<String> {
        self.read_state().entries.as_ref().err().cloned()
    }

    /// How many people the list admits now (zero while it is unusable).
    pub fn len(&self) -> usize {
        self.read_state().entries.as_ref().map_or(0, Vec::len)
    }

    /// Whether the list admits nobody.
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    fn read_state(&self) -> std::sync::RwLockReadGuard<'_, Loaded> {
        // A poisoned lock still holds a consistent value: every write replaces
        // the whole of it.
        self.state.read().unwrap_or_else(|p| p.into_inner())
    }

    /// Look at the file and, if its modification time or length changed since
    /// the last look, read it again. Blocking, but a stat and, only after a change, the
    /// read of a small file; [`Admission::known`] and [`Admission::decide`] call it.
    pub fn refresh(&self) {
        let Some(path) = &self.path else { return };
        let stamp = match stamp_of(path) {
            Ok(stamp) => stamp,
            Err(reason) => {
                // Not "no file": a permission or mount error says nothing about
                // who is on the list. Refuse everyone (the list is unusable),
                // look again at the next call, and log a given reason once.
                let mut state = self.state.write().unwrap_or_else(|p| p.into_inner());
                if state.entries.as_ref().err() != Some(&reason) {
                    tracing::error!(%reason, "the allow list cannot be used; every sign-in is refused");
                }
                state.stamp = None;
                state.entries = Err(reason);
                state.absent = false;
                return;
            }
        };
        {
            let state = self.read_state();
            if state.stamp.as_ref() == Some(&stamp) {
                return;
            }
        }
        // A file that does not parse will not parse the next time either, so its
        // stamp is remembered (and the error logged once). A file that could not
        // be read at all is looked at again at the next call.
        let (entries, remember) = match &stamp {
            Stamp::Absent => (Ok(Vec::new()), true),
            Stamp::Present(..) => match std::fs::read_to_string(path) {
                Ok(raw) => (
                    parse_allow_list(&raw).map_err(|e| format!("{}: {e}", path.display())),
                    true,
                ),
                Err(e) => (Err(format!("read {}: {e}", path.display())), false),
            },
        };
        if let Err(reason) = &entries {
            tracing::error!(%reason, "the allow list cannot be used; every sign-in is refused");
        }
        let mut state = self.state.write().unwrap_or_else(|p| p.into_inner());
        state.absent = stamp == Stamp::Absent;
        state.stamp = remember.then_some(stamp);
        state.entries = entries;
    }

    fn lookup(&self, did: &str) -> Result<Option<AllowEntry>, Unavailable> {
        let state = self.read_state();
        match &state.entries {
            Ok(entries) => Ok(entries.iter().find(|e| e.did == did).cloned()),
            Err(reason) => Err(Unavailable(reason.clone())),
        }
    }
}

/// Stat the file. A file that is not there is [`Stamp::Absent`]; any other
/// failure (permission, a path component that is not a directory, a mount that
/// went away) is an error, never "absent".
fn stamp_of(path: &Path) -> Result<Stamp, String> {
    match std::fs::metadata(path) {
        Ok(meta) => meta
            .modified()
            .map(|t| Stamp::Present(t, meta.len()))
            .map_err(|e| format!("cannot check {}: {e}", path.display())),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(Stamp::Absent),
        Err(e) => Err(format!("cannot check {}: {e}", path.display())),
    }
}

#[async_trait::async_trait]
impl Admission for AllowList {
    fn known(&self, did: &str) -> bool {
        // The first gate at `prove` must see the file as it is now: a DID added
        // while `serve` runs signs in without a restart. A stat, and a read only
        // after a change; a file that does not parse leaves nobody known.
        self.refresh();
        matches!(self.lookup(did), Ok(Some(_)))
    }

    fn standing(&self, did: &str) -> Standing {
        // A stat, and a read only after a change (as `decide`): the sweeper asks
        // when nobody is signing in, and must still see a reloaded list.
        self.refresh();
        // A configured file that is absent (maybe only while it is replaced)
        // cannot say who left: refuse sign-ins, never log anyone out.
        if self.read_state().absent {
            return Standing::Unknown;
        }
        match self.lookup(did) {
            Ok(Some(_)) => Standing::Admitted,
            Ok(None) => Standing::Withdrawn,
            // The file does not parse or cannot be checked: the list cannot say
            // who is on it.
            Err(_) => Standing::Unknown,
        }
    }

    async fn decide(&self, did: &str) -> Result<Decision, Unavailable> {
        // A stat, and a read of a small file only when it changed: cheaper than
        // moving it to another thread on every call.
        self.refresh();
        // As `standing`: an absent file cannot say that anyone left it.
        if self.read_state().absent {
            return Err(Unavailable("the allow list file is absent".to_string()));
        }
        match self.lookup(did)? {
            Some(entry) => Ok(Decision::Admit {
                subject_key: entry.subject_key().to_string(),
                groups: entry.groups,
            }),
            None => Ok(Decision::Refuse),
        }
    }
}

#[cfg(test)]
mod tests;
