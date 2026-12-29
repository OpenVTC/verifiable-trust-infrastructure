//! The ballot box: every `voting/*` task, as a state machine over the elections it holds.
//!
//! Transport, document signing and storage are the host's. A handler takes the request's
//! payload exactly as received, the proven signer (if the binding proved one) and the time, and
//! answers with the response payload or a [`Failure`] carrying the task's error local part. The
//! host signs the answer as the ballot box — every answer that carries a head must be signed
//! (conventions §4, VTI-VOT-050), and the cast's answer is the voter's receipt (VTI-VOT-043).
//!
//! Time is an input: each election advances on its own clock — `opened` at
//! `votingOpensAt`, `closed` and the result at `votingClosesAt` — and every handler advances first,
//! so an election never answers from a state its clock has left.
//!
//! What the ballot box never holds is the point: no roster, no member DID, no issuance record
//! (VTI-VOT-002, VTI-VOT-044). It admits a cast on the registration and its own tag record.
//!
//! # Durability
//!
//! A [`Journal`] receives, before any answer is sent, what cannot be recomputed: each
//! registration (manifest and parameters as received), each board entry, each receipt token and,
//! for an election registered under 0.5, the last [`Batch`] and the [`CastSecret`] of each
//! committed cast. Everything else — the state, the tag
//! record, the counted ballots, the result, the roots — is rebuilt by replaying the board
//! ([`BallotBox::restore`]), so there is
//! one record of what happened and no second copy to disagree with it. A receipt token is
//! journalled before its cast's entry; a token without an entry is never answered. So is a cast's
//! secret, and one without an entry is never revealed.
//!
//! Entries that mean something only together — a replacing cast and its `replaced` entry, a
//! trustee's step and the key it forms — are one write ([`Journal::entries`]), and nothing
//! changes in memory until it has succeeded. Where a crash still leaves only the first of them at
//! the board's end, [`BallotBox::restore`] appends the other before the election takes anything
//! else.
//!
//! # Elections under `voting/election/register/0.5`
//!
//! Each election runs under the rules it was registered under, whichever version of a later task
//! names it (CONVENTIONS §10). One registered under 0.5 is published in hourly batches
//! (`batches.rs`); an open one's casts are committed to on its board (`committed.rs`); and nothing
//! of it is revealed, decrypted or counted before voting has closed and the community has stated
//! that it issued enough tickets (`disclose.rs`).

use std::{
    collections::{BTreeMap, HashMap},
    sync::{Arc, Mutex},
    time::SystemTime,
};

use rand::RngCore;
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use vti_specs::voting::{
    ballot::cast::v0_1 as cast, ballot::cast::v0_2 as cast_v0_2,
    board::consistency::v0_1 as consistency, board::consistency::v0_2 as consistency_v0_2,
    board::head::v0_1 as head, board::head::v0_2 as head_v0_2, board::inclusion::v0_1 as inclusion,
    board::read::v0_2 as read, board::read::v0_3 as read_v0_3, election::cancel::v0_1 as cancel,
    election::close::v0_1 as close, election::close::v0_2 as close_v0_2,
    election::register::v0_4 as register, election::register::v0_5 as register_v0_5,
    election::show::v0_4 as show, election::show::v0_5 as show_v0_5, result::show::v0_1 as result,
    result::show::v0_2 as result_v0_2,
};

mod batches;
mod committed;
mod disclose;
mod encrypted;

pub use batches::Batch;
pub use committed::CastSecret;
use committed::CommittedCasts;
use encrypted::Encrypted;

use crate::{
    ballot_box::{BallotBox as Verifier, MemoryNullifiers, Revote as BoxRevote},
    board::{Board, Hash},
    ceremony::{Ceremony, Decryption},
    election::{Election, ElectionId},
    rule_set::{self, CrowdRules, RuleSet},
    rules::{self, RuleError, digest_multibase},
    scheme::{Hvk, VotingParams},
    tally,
    trustees::Threshold,
    voter::Cast,
    wire::Target,
};

/// The version of `voting/election/register` or `voting/election/show` a request named.
///
/// 0.2 to 0.4 carry the same manifest shape and differ only in what their schema admits: under
/// 0.2 (voting/_shared/0.2) a `textReleaseThreshold` of at least 10, under 0.3
/// (voting/_shared/0.3) of at least 1 (VTI-VOT-065), and under 0.4 (voting/_shared/0.4) also the
/// `credential` roll rule (VTI-VOT-025). A request is held to its own version's schema, then
/// read as 0.4, so the ballot box keeps one election whichever of them registered it. 0.5
/// registers an election under other rules ([`RuleSet::V0_5`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum ElectionVersion {
    /// `voting/election/{register,show}/0.2`: a threshold of at least 10.
    V0_2,
    /// `voting/election/{register,show}/0.3`: a threshold of at least 1.
    V0_3,
    /// `voting/election/{register,show}/0.4`: a threshold of at least 1, and the credential roll.
    V0_4,
    /// `voting/election/{register,show}/0.5`: the manifest or its projection without text, and
    /// the crowd floor.
    V0_5,
}

impl ElectionVersion {
    /// The least `textReleaseThreshold` this version's schema admits.
    #[must_use]
    pub fn least_text_release_threshold(self) -> u64 {
        match self {
            Self::V0_2 => 10,
            Self::V0_3 | Self::V0_4 | Self::V0_5 => 1,
        }
    }

    /// Whether this version's manifest can carry a `credential` roll (voting/_shared/0.4).
    #[must_use]
    pub fn carries_credential_roll(self) -> bool {
        matches!(self, Self::V0_4 | Self::V0_5)
    }

    /// The version's number, as its Type URI ends.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::V0_2 => "0.2",
            Self::V0_3 => "0.3",
            Self::V0_4 => "0.4",
            Self::V0_5 => "0.5",
        }
    }
}

/// A community's elections that are not finished: neither tallied nor cancelled, nor withheld for
/// good by their ticket count.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct Load {
    /// Those still to be run, or whose trustees have still to decrypt them.
    pub unfinished: usize,
    /// Those that have closed and wait for the community's ticket count, for which the
    /// specification sets no deadline. Counted apart, so that a count forgotten holds up no
    /// election to come.
    pub awaiting_count: usize,
}

impl std::ops::AddAssign for Load {
    fn add_assign(&mut self, other: Self) {
        self.unfinished += other.unfinished;
        self.awaiting_count += other.awaiting_count;
    }
}

/// Which form a request asks its answer in, for a task other than `register` and `show` that has
/// one version from before the crowd floor and one made with it, for `voting/_shared/0.5`. It says
/// what the answer can carry and never which rules the election runs under, which are those of its
/// registration (CONVENTIONS §10).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum TaskVersion {
    /// `voting/ballot/cast/0.1`, `voting/election/close/0.1`, `voting/board/read/0.2`,
    /// `voting/board/{head,consistency}/0.1`, `voting/result/show/0.1`,
    /// `voting/trustees/{decrypt,status}/0.1`.
    Earlier,
    /// `voting/ballot/cast/0.2`, `voting/election/close/0.2`, `voting/board/read/0.3`,
    /// `voting/board/{head,consistency}/0.2`, `voting/result/show/0.2`,
    /// `voting/trustees/{decrypt,status}/0.2`.
    V0_5,
}

/// A refusal: the task's error local part and a reason for the operator's log. The host turns
/// it into a `trust-task-error` with code `<task slug>:<local>`, or the framework's standard
/// code where `standard` is set.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Failure {
    pub local: &'static str,
    pub standard: bool,
    pub reason: String,
}

impl Failure {
    fn task(local: &'static str, reason: impl Into<String>) -> Self {
        Self {
            local,
            standard: false,
            reason: reason.into(),
        }
    }
    fn standard(local: &'static str, reason: impl Into<String>) -> Self {
        Self {
            local,
            standard: true,
            reason: reason.into(),
        }
    }
    fn malformed(reason: impl Into<String>) -> Self {
        Self::standard("malformedRequest", reason)
    }
    fn denied() -> Self {
        Self::standard("permissionDenied", "the signer may not do this")
    }
    fn unknown() -> Self {
        Self::task(
            "electionUnknown",
            "no such election, or not visible to the caller",
        )
    }
}

impl From<RuleError> for Failure {
    fn from(e: RuleError) -> Self {
        let reason = e.to_string();
        match e {
            RuleError::InvalidManifest(_) => Self::task("invalidManifest", reason),
            RuleError::UnsupportedSecrecy(_) => Self::task("unsupportedSecrecy", reason),
            RuleError::ManifestMismatch => Self::task("manifestMismatch", reason),
            RuleError::BallotInvalid(_) => Self::task("ballotInvalid", reason),
            _ => Self::malformed(reason),
        }
    }
}

/// The [`Failure::local`] of a [`BallotBox::restore`] that met an election written in a key
/// format this release cannot read: its `votingKey` decoded when it was registered and no longer
/// does. The PCS 0.2 move (#3007) changed that format with no migration, and the voters'
/// credentials changed with it, so the election cannot be carried forward; the operator moves
/// the journal aside and the community registers its elections again.
pub const RESTORE_EARLIER_FORMAT: &str = "earlierFormat";

/// `community` / `electionId` of a journalled manifest, for naming it in a restore failure.
fn journalled_election(manifest: &Value) -> String {
    let field = |k: &str| manifest.get(k).and_then(Value::as_str).unwrap_or("?");
    format!("{} / {}", field("community"), field("electionId"))
}

/// Who asked. A read of a public board needs nobody; everything else is decided on the DID the
/// binding proved.
#[derive(Debug, Clone, Copy)]
pub enum Caller<'a> {
    Anonymous,
    Did(&'a str),
}

impl Caller<'_> {
    fn did(&self) -> Option<&str> {
        match self {
            Caller::Anonymous => None,
            Caller::Did(d) => Some(d),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum State {
    Registered,
    Registration,
    Voting,
    Closed,
    Tallied,
    Cancelled,
}

impl State {
    fn wire(self) -> &'static str {
        match self {
            State::Registered => "registered",
            State::Registration => "registration",
            State::Voting => "voting",
            State::Closed => "closed",
            State::Tallied => "tallied",
            State::Cancelled => "cancelled",
        }
    }
}

/// A registration as received, and the rules it was made under: everything a restored election is
/// rebuilt from, beside its board.
///
/// Stored as `{manifest, parameters}` under [`RuleSet::Earlier`], as it always has been, and
/// otherwise as `{rules, registration: {manifest, parameters}}`. The second has no top-level
/// `manifest`, so a release that knows nothing of `rules` fails to read it, rather than running
/// the election under the earlier ones.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(try_from = "StoredForm", into = "StoredForm")]
pub struct StoredElection {
    pub manifest: Value,
    pub parameters: Value,
    pub rules: RuleSet,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct StoredRegistration {
    manifest: Value,
    parameters: Value,
}

/// The two stored forms' members; [`StoredElection`] takes exactly one form's.
#[derive(Default, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
struct StoredForm {
    #[serde(skip_serializing_if = "Option::is_none")]
    manifest: Option<Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    parameters: Option<Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    rules: Option<RuleSet>,
    #[serde(skip_serializing_if = "Option::is_none")]
    registration: Option<StoredRegistration>,
}

impl From<StoredElection> for StoredForm {
    fn from(e: StoredElection) -> Self {
        if e.rules.is_earlier() {
            return Self {
                manifest: Some(e.manifest),
                parameters: Some(e.parameters),
                ..Self::default()
            };
        }
        Self {
            rules: Some(e.rules),
            registration: Some(StoredRegistration {
                manifest: e.manifest,
                parameters: e.parameters,
            }),
            ..Self::default()
        }
    }
}

impl TryFrom<StoredForm> for StoredElection {
    type Error = String;
    fn try_from(f: StoredForm) -> Result<Self, String> {
        match f {
            StoredForm {
                manifest: Some(manifest),
                parameters: Some(parameters),
                rules: None,
                registration: None,
            } => Ok(Self {
                manifest,
                parameters,
                rules: RuleSet::Earlier,
            }),
            StoredForm {
                manifest: None,
                parameters: None,
                rules: Some(rules),
                registration: Some(r),
            } => {
                // The manifest says whether it is a small group vote's; the rules kept beside it
                // must be the ones it was registered under.
                if let RuleSet::V0_5(kept) = rules
                    && CrowdRules::registered(&r.manifest, kept.crowd_floor()) != Ok(kept)
                {
                    return Err("the stored rules are not the stored manifest's".into());
                }
                Ok(Self {
                    manifest: r.manifest,
                    parameters: r.parameters,
                    rules,
                })
            }
            _ => Err(
                "a stored registration is {manifest, parameters} or {rules, registration}".into(),
            ),
        }
    }
}

/// One election as a journal returns it for [`BallotBox::restore`].
#[derive(Debug, Clone, Default)]
pub struct Restored {
    pub election: Option<StoredElection>,
    /// Board entries in order, as their JCS bytes.
    pub entries: Vec<Vec<u8>>,
    /// Receipt tokens by leaf index.
    pub receipts: HashMap<u64, String>,
    /// The last batch published, for an election published in batches.
    pub batch: Option<Batch>,
    /// The secrets of its committed casts, by leaf index, in the order they were journalled. A
    /// leaf may have several, of casts that never reached the board.
    pub secrets: Vec<(u64, CastSecret)>,
}

/// Where the ballot box makes what it accepted durable. Each call completes before the answer
/// that depends on it is sent; an error refuses the request.
pub trait Journal: Send + Sync {
    /// A new registration.
    ///
    /// # Errors
    /// The store's reason.
    fn election(
        &self,
        community: &str,
        election_id: &str,
        e: &StoredElection,
    ) -> Result<(), String>;
    /// Board entry `index` of an election.
    ///
    /// # Errors
    /// The store's reason.
    fn entry(
        &self,
        community: &str,
        election_id: &str,
        index: u64,
        bytes: &[u8],
    ) -> Result<(), String>;
    /// Board entries `first`, `first + 1`, … of an election, as one write: when it fails, none
    /// of them is in the journal. A crash during it may leave the entries' first few, whole and
    /// in order, and no more; [`BallotBox::restore`] completes the board from there.
    ///
    /// # Errors
    /// The store's reason.
    fn entries(
        &self,
        community: &str,
        election_id: &str,
        first: u64,
        entries: &[Vec<u8>],
    ) -> Result<(), String>;
    /// The receipt token of the cast at `leaf`.
    ///
    /// # Errors
    /// The store's reason.
    fn receipt(
        &self,
        community: &str,
        election_id: &str,
        leaf: u64,
        token: &str,
    ) -> Result<(), String>;
    /// The last batch published of an election's board, in place of the one before. Nothing is
    /// answered from it, and nothing appended after it, until this has returned; a crash during it
    /// leaves the old one or the new one.
    ///
    /// # Errors
    /// The store's reason.
    fn batch(&self, community: &str, election_id: &str, batch: Batch) -> Result<(), String>;
    /// The secret of the committed cast about to be entered at `leaf`. The entry is not appended
    /// until this has returned. Keep it readable by the ballot box alone, and out of every log
    /// and error.
    ///
    /// # Errors
    /// The store's reason.
    fn secret(
        &self,
        community: &str,
        election_id: &str,
        leaf: u64,
        secret: &CastSecret,
    ) -> Result<(), String>;
    /// Delete every [`Self::secret`] of an election: its outcome is on its board, and none will
    /// be asked for or added again. Called again after a restart; nothing to delete is a success.
    ///
    /// # Errors
    /// The store's reason, where any may be left.
    fn forget_secrets(&self, community: &str, election_id: &str) -> Result<(), String>;
}

/// Keeps nothing: a ballot box that forgets on restart.
#[derive(Debug, Default)]
pub struct NoJournal;

impl Journal for NoJournal {
    fn election(&self, _: &str, _: &str, _: &StoredElection) -> Result<(), String> {
        Ok(())
    }
    fn entry(&self, _: &str, _: &str, _: u64, _: &[u8]) -> Result<(), String> {
        Ok(())
    }
    fn entries(&self, _: &str, _: &str, _: u64, _: &[Vec<u8>]) -> Result<(), String> {
        Ok(())
    }
    fn receipt(&self, _: &str, _: &str, _: u64, _: &str) -> Result<(), String> {
        Ok(())
    }
    fn batch(&self, _: &str, _: &str, _: Batch) -> Result<(), String> {
        Ok(())
    }
    fn secret(&self, _: &str, _: &str, _: u64, _: &CastSecret) -> Result<(), String> {
        Ok(())
    }
    fn forget_secrets(&self, _: &str, _: &str) -> Result<(), String> {
        Ok(())
    }
}

/// An in-memory journal, for tests and for checking that a restore reproduces the original.
#[derive(Debug, Default)]
pub struct MemoryJournal(Mutex<HashMap<(String, String), Restored>>);

impl MemoryJournal {
    /// What a restart would read back.
    pub fn contents(&self) -> Vec<Restored> {
        self.0
            .lock()
            .expect("journal lock")
            .values()
            .cloned()
            .collect()
    }
}

impl Journal for MemoryJournal {
    fn election(&self, c: &str, id: &str, e: &StoredElection) -> Result<(), String> {
        let mut m = self.0.lock().map_err(|e| e.to_string())?;
        m.entry((c.into(), id.into())).or_default().election = Some(e.clone());
        Ok(())
    }
    fn entry(&self, c: &str, id: &str, index: u64, bytes: &[u8]) -> Result<(), String> {
        self.entries(c, id, index, &[bytes.to_vec()])
    }
    fn entries(&self, c: &str, id: &str, first: u64, entries: &[Vec<u8>]) -> Result<(), String> {
        let mut m = self.0.lock().map_err(|e| e.to_string())?;
        let r = m.entry((c.into(), id.into())).or_default();
        if r.entries.len() as u64 != first {
            return Err(format!("entry {first} out of order"));
        }
        r.entries.extend_from_slice(entries);
        Ok(())
    }
    fn receipt(&self, c: &str, id: &str, leaf: u64, token: &str) -> Result<(), String> {
        let mut m = self.0.lock().map_err(|e| e.to_string())?;
        m.entry((c.into(), id.into()))
            .or_default()
            .receipts
            .insert(leaf, token.to_string());
        Ok(())
    }
    fn batch(&self, c: &str, id: &str, batch: Batch) -> Result<(), String> {
        let mut m = self.0.lock().map_err(|e| e.to_string())?;
        m.entry((c.into(), id.into())).or_default().batch = Some(batch);
        Ok(())
    }
    fn secret(&self, c: &str, id: &str, leaf: u64, secret: &CastSecret) -> Result<(), String> {
        let mut m = self.0.lock().map_err(|e| e.to_string())?;
        m.entry((c.into(), id.into()))
            .or_default()
            .secrets
            .push((leaf, secret.clone()));
        Ok(())
    }
    fn forget_secrets(&self, c: &str, id: &str) -> Result<(), String> {
        let mut m = self.0.lock().map_err(|e| e.to_string())?;
        if let Some(r) = m.get_mut(&(c.into(), id.into())) {
            r.secrets.clear();
        }
        Ok(())
    }
}

fn journal_failure(reason: String) -> Failure {
    Failure::standard("internalError", format!("journal: {reason}"))
}

/// One cast as admitted: what its receipt names and what makes a resend recognisable.
#[derive(Clone)]
struct Admitted {
    leaf: u64,
    /// The size of the head its first receipt carried.
    size: u64,
    ballot_digest: [u8; 32],
    /// A bearer credential: on a private board it alone admits a read of this leaf.
    receipt_token: String,
}

/// The size of the board just after a cast at `leaf`: past it, and past its `replaced` entry where
/// it replaces another.
fn first_size(leaf: u64, replaces: bool) -> u64 {
    leaf + 1 + u64::from(replaces)
}

/// Written by hand so the receipt token never reaches a log.
impl std::fmt::Debug for Admitted {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Admitted")
            .field("leaf", &self.leaf)
            .field("receipt_token", &"<redacted>")
            .finish_non_exhaustive()
    }
}

/// A cast's costly checks — the attestation's pairing and, for a tallied-encrypted ballot, its
/// proofs — taken out of the ballot box, so a service holding it behind a lock runs them without
/// the lock (VTI-VOT-045). Made by [`BallotBox::cast_check`] or
/// [`BallotBox::cast_encrypted_check`]; only [`CastCheck::run`] turns one into a
/// [`VerifiedCast`].
pub struct CastCheck {
    election: (String, String),
    cast_digest: [u8; 32],
    verifier: Arc<Verifier<MemoryNullifiers>>,
    attestation: Cast,
    /// The bytes the attestation binds: the ballot's JCS form, or the encrypted form's.
    bound: Vec<u8>,
    /// Open casts tell a ticket of another election apart (`classMismatch`); encrypted ones
    /// answer `castInvalid` for every attestation failure.
    open: bool,
    tallied: Option<encrypted::TalliedCheck>,
}

impl std::fmt::Debug for CastCheck {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CastCheck")
            .field("election", &self.election)
            .finish_non_exhaustive()
    }
}

impl CastCheck {
    /// Run the costly checks. Needs nothing of the ballot box.
    ///
    /// # Errors
    /// `ballotInvalid` for a tallied-encrypted ballot whose proofs fail; `classMismatch` or
    /// `castInvalid` for an attestation that does not verify.
    pub fn run(self) -> Result<VerifiedCast, Failure> {
        if let Some(t) = &self.tallied {
            t.run()?;
        }
        let open = self.open;
        self.verifier
            .verify(&self.attestation, &self.bound)
            .map_err(|err| match err {
                crate::VotingError::WrongClass if open => {
                    Failure::task("classMismatch", err.to_string())
                }
                _ => Failure::task("castInvalid", err.to_string()),
            })?;
        Ok(VerifiedCast {
            election: self.election,
            cast_digest: self.cast_digest,
        })
    }
}

/// A cast whose costly checks passed: what [`BallotBox::cast_verified`] and
/// [`BallotBox::cast_encrypted_verified`] admit without running them again. It names the cast
/// by its digest, so it admits that cast and no other.
#[derive(Debug, Clone)]
pub struct VerifiedCast {
    election: (String, String),
    cast_digest: [u8; 32],
}

impl VerifiedCast {
    fn covers(&self, election: &(String, String), cast_digest: &[u8; 32]) -> bool {
        &self.election == election && &self.cast_digest == cast_digest
    }
}

/// What the cheap checks of an open cast found.
enum OpenCast {
    /// The same cast is on the board: its first receipt (VTI-VOT-042).
    Resend(Admitted),
    New {
        cast_digest: [u8; 32],
        ballot_digest: [u8; 32],
        ballot_jcs: Vec<u8>,
        tag: String,
        held: Option<Admitted>,
        attestation: Box<Cast>,
    },
}

struct ElectionRecord {
    community: String,
    journal: Arc<dyn Journal>,
    /// The rules it was registered under, never those of a version a later request names.
    rules: RuleSet,
    /// As the rules read it ([`rule_set::read_manifest`]).
    manifest: register::Manifest,
    /// The manifest, or its projection, exactly as registered.
    manifest_value: Value,
    digest: [u8; 32],
    parameters: Value,
    /// Shared, so a cast's pairing check runs on it without the ballot box ([`CastCheck`]).
    verifier: Arc<Verifier<MemoryNullifiers>>,
    state: State,
    /// Whole. An answer shows [`Self::published_size`] entries of it.
    board: Board,
    entries: Vec<Vec<u8>>,
    /// The last batch published, where the board is published in batches.
    batch: Batch,
    /// How many ballots that batch counts.
    batch_ballots: usize,
    /// While replaying: the `replaced` entry the board's last entry calls for, with that
    /// entry's index. Left over at the end, it is what a crash cut off, and
    /// [`Self::resume`] appends it.
    owed: Option<(u64, Value)>,
    /// The first entry replayed that breaks the pairing of a replacing cast with its `replaced`
    /// entry where nothing appended can mend it: the audit will refuse this board.
    unpaired: Option<u64>,
    /// Exact casts already on the board, by the digest of the cast's JCS form.
    exact: HashMap<[u8; 32], Admitted>,
    /// The counted cast under each tag.
    counted: HashMap<String, (Admitted, cast::Ballot)>,
    /// The counted encrypted cast under each tag, at the sealed and tallied-encrypted levels.
    encrypted: HashMap<String, (Admitted, Encrypted)>,
    /// The committed casts, in an open election registered under 0.5.
    committed: CommittedCasts,
    /// The community's count of the tickets it issued, and the request that stated it, once on
    /// the board.
    ticket_count: Option<(u64, Value)>,
    /// Every encrypted cast's ciphertexts on the board, by the compressed `a` of each, with the
    /// tag it was cast under: a form copied into another cast is refused (CONVENTIONS §9.5).
    seen: HashMap<[u8; 32], String>,
    /// Every `trusteeStep` request on the board, in board order: what a trustee's VTA acts on.
    steps: Vec<Value>,
    /// The closing entry's leaf and `at`, once voting has closed.
    closing: Option<(u64, String)>,
    /// The community's `voting/trustees/authorize` request, once accepted (CONVENTIONS §9.7).
    authorization: Option<Value>,
    /// The `unsealed` / `spoiled` entries already on the board, by leaf: a decryption finished
    /// after a restart appends none twice.
    settled: BTreeMap<u64, Option<Value>>,
    /// `ctx` of the encrypted levels (CONVENTIONS §9.2).
    ctx: Vec<u8>,
    /// The trustees' key ceremony, at the encrypted levels.
    ceremony: Option<Ceremony>,
    /// Whether the key it formed is on the board, as its `electionKey` entry.
    key_entered: bool,
    /// The decryption round, once an encrypted election has closed with its key formed.
    decryption: Option<Decryption<Target>>,
    result: Option<Value>,
    /// The running totals last served, with the board length they were counted at: a
    /// provisional result is answered from here until the board grows, rather than counted
    /// over every ballot on every read (#2604). Only a cast changes what is counted, and every
    /// cast appends to the board.
    provisional: Option<(usize, u64, Value)>,
}

/// The most entry bytes one `voting/board/read` page carries, unless its one entry is larger: a
/// board of large entries (encrypted casts, trustees' steps) is read in more pages, never one
/// unbounded answer.
pub const READ_PAGE_BYTES: usize = 256 * 1024;

/// Where a page from `from` ends: at `last`, or before the entry that would take it past
/// `budget` bytes — fewer entries than `limit`, which read item 4 allows — but never before one.
fn page_end(entries: &[Vec<u8>], from: u64, last: u64, budget: usize) -> u64 {
    let mut bytes = 0usize;
    let mut end = from;
    while end < last {
        let len = entries[end as usize].len();
        if end > from && bytes + len > budget {
            break;
        }
        bytes += len;
        end += 1;
    }
    end
}

/// The ballot box: its own DID, its journal and the elections it holds.
pub struct BallotBox {
    did: String,
    journal: Arc<dyn Journal>,
    elections: HashMap<(String, String), ElectionRecord>,
}

impl std::fmt::Debug for BallotBox {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("BallotBox")
            .field("did", &self.did)
            .field("elections", &self.elections.len())
            .finish()
    }
}

fn parse<T: DeserializeOwned>(v: &Value) -> Result<T, Failure> {
    serde_json::from_value(v.clone()).map_err(|e| Failure::malformed(e.to_string()))
}

/// A task's payload as received: held to its specification's schema first — the bounds a
/// generated type cannot state (`maxItems`, `maximum`, `maxLength`) included — then parsed.
fn parse_payload<P: trust_tasks_rs::validate::ValidatedPayload + DeserializeOwned>(
    v: &Value,
) -> Result<P, Failure> {
    P::validate_value(v).map_err(|e| Failure::malformed(e.to_string()))?;
    parse(v)
}

/// Build a response through its generated type, so nothing leaves that the schema forbids.
fn respond<T: DeserializeOwned + Serialize>(v: Value) -> Result<Value, Failure> {
    let typed: T = serde_json::from_value(v)
        .map_err(|e| Failure::standard("internalError", format!("response shape: {e}")))?;
    serde_json::to_value(typed)
        .map_err(|e| Failure::standard("internalError", format!("response encoding: {e}")))
}

fn jcs(v: &Value) -> Result<Vec<u8>, Failure> {
    serde_json_canonicalizer::to_vec(v).map_err(|e| Failure::malformed(e.to_string()))
}

fn hash_text(h: &Hash) -> String {
    digest_multibase(h)
}

/// A board instant: RFC 3339 to whole seconds with `Z` (what chrono's
/// `SecondsFormat::Secs` wrote, so boards are byte-for-byte unchanged). Every
/// instant here is the clock or a manifest's (parsed RFC 3339), so always in
/// RFC 3339's range; empty otherwise.
fn time(t: SystemTime) -> String {
    affinidi_time::format_rfc3339_secs(t).unwrap_or_default()
}

/// Constant-time equality, for receipt tokens.
fn same(a: &str, b: &str) -> bool {
    a.len() == b.len()
        && a.bytes()
            .zip(b.bytes())
            .fold(0u8, |acc, (x, y)| acc | (x ^ y))
            == 0
}

impl ElectionRecord {
    fn id(&self) -> &str {
        self.manifest.election_id.as_str()
    }

    /// The key it is held under.
    fn key(&self) -> (String, String) {
        (self.community.clone(), self.id().to_string())
    }

    /// Every check of an open cast but the pairing, cheapest first (VTI-VOT-045): state, then
    /// form, then the tag and the revote rule.
    fn open_cast(&self, p: &cast::Payload, payload: &Value) -> Result<OpenCast, Failure> {
        if self.ceremony.is_some() {
            return Err(Failure::malformed(
                "a sealed or tallied-encrypted election is cast with voting/ballot/cast-encrypted",
            ));
        }
        if self.state != State::Voting {
            return Err(Failure::task("notOpen", "voting is not open"));
        }
        rules::check_ballot(&self.manifest, &self.digest, &p.cast.ballot)?;
        let cast_value = &payload["cast"];
        let cast_digest: [u8; 32] = Sha256::digest(jcs(cast_value)?).into();
        let ballot_jcs = jcs(&cast_value["ballot"])?;
        let ballot_digest: [u8; 32] = Sha256::digest(&ballot_jcs).into();
        let tag = p.cast.tag.as_str().to_string();

        // A resend of a cast already on the board: its first receipt, unverified again
        // (VTI-VOT-042). Replaying an old cast never undoes a revote.
        if let Some(a) = self.exact.get(&cast_digest) {
            return Ok(OpenCast::Resend(a.clone()));
        }
        let held = if self.commits_casts() {
            self.committed.under(&tag).cloned()
        } else {
            self.counted.get(&tag).map(|(a, _)| a.clone())
        };
        if self.manifest.revote != register::Revote::Replace
            && held
                .as_ref()
                .is_some_and(|a| a.ballot_digest != ballot_digest)
        {
            return Err(Failure::task(
                "alreadyVoted",
                "a different ballot is counted",
            ));
        }
        let attestation = vti_vetting_pcs::scheme::dec(p.cast.attestation.as_str())
            .map_err(|_| Failure::task("castInvalid", "the attestation cannot be decoded"))?;
        let attestation = Cast { attestation };
        if attestation
            .tag()
            .map_err(|e| Failure::malformed(e.to_string()))?
            != tag
        {
            return Err(Failure::task(
                "castInvalid",
                "tag differs from the attestation's",
            ));
        }
        Ok(OpenCast::New {
            cast_digest,
            ballot_digest,
            ballot_jcs,
            tag,
            held,
            attestation: Box::new(attestation),
        })
    }

    fn head(&self, size: usize, now: SystemTime) -> Value {
        json!({
            "electionId": self.id(),
            "treeSize": size,
            "rootHash": hash_text(&self.board.root(size).expect("size within the board")),
            "issuedAt": time(now),
        })
    }

    /// The head a receipt carries. Under 0.5 it is of the size the first one was, whenever it is
    /// asked for again: a later one would say how many casts have come since (CONVENTIONS §10.4).
    fn receipt_head(&self, a: &Admitted, now: SystemTime) -> Value {
        let size = if self.rules.is_earlier() {
            self.board.len()
        } else {
            a.size as usize
        };
        self.head(size, now)
    }

    /// The size of the head carried by the receipt of the cast at `leaf`, if `token` is its token.
    fn receipt_size(&self, leaf: u64, token: &str) -> Option<u64> {
        let at_leaf = self.exact.values().filter(|a| a.leaf == leaf);
        at_leaf
            .chain(self.committed.at(leaf))
            .find(|a| same(&a.receipt_token, token))
            .map(|a| a.size)
    }

    fn append(&mut self, entry: &Value) -> Result<u64, Failure> {
        let bytes = jcs(entry)?;
        let index = self.board.len() as u64;
        self.journal
            .entry(
                &self.community,
                self.manifest.election_id.as_str(),
                index,
                &bytes,
            )
            .map_err(journal_failure)?;
        self.board.append(&bytes);
        self.entries.push(bytes);
        Ok(index)
    }

    /// Append `entries` in order as one write, all of them or none; the first one's leaf.
    fn append_all(&mut self, entries: &[Value]) -> Result<u64, Failure> {
        let bytes = entries.iter().map(jcs).collect::<Result<Vec<_>, _>>()?;
        let first = self.board.len() as u64;
        self.journal
            .entries(
                &self.community,
                self.manifest.election_id.as_str(),
                first,
                &bytes,
            )
            .map_err(journal_failure)?;
        for b in bytes {
            self.board.append(&b);
            self.entries.push(b);
        }
        Ok(first)
    }

    /// Put a proven cast on the board as `entry`, with its `replaced` entry when a
    /// ballot was counted under its tag (VTI-VOT-041): both or, on an error, neither. Returns
    /// what its receipt names, and the outcome.
    fn admit(
        &mut self,
        entry: &Value,
        tag: &str,
        ballot_digest: [u8; 32],
        held: Option<&Admitted>,
    ) -> Result<(Admitted, &'static str), Failure> {
        let mut token = [0u8; 32];
        rand::rngs::OsRng.fill_bytes(&mut token);
        let receipt_token = multibase::encode(multibase::Base::Base58Btc, token);
        let leaf = self.board.len() as u64;
        self.journal
            .receipt(
                &self.community,
                self.manifest.election_id.as_str(),
                leaf,
                &receipt_token,
            )
            .map_err(journal_failure)?;
        let outcome = match held {
            Some(prev) => {
                self.append_all(&[entry.clone(), replaced_entry(tag, prev.leaf, leaf)])?;
                "replaced"
            }
            None => {
                self.append(entry)?;
                "counted"
            }
        };
        Ok((
            Admitted {
                leaf,
                size: first_size(leaf, held.is_some()),
                ballot_digest,
                receipt_token,
            },
            outcome,
        ))
    }

    /// A replayed cast at `leaf` under a tag whose counted cast was at `earlier`: the next entry
    /// is its `replaced` one.
    fn owe_replacement(&mut self, tag: &str, earlier: u64, leaf: u64) {
        if self.manifest.revote == register::Revote::Replace {
            self.owed = Some((leaf, replaced_entry(tag, earlier, leaf)));
        }
    }

    /// Hold a replayed entry to the replacement the one before it calls for; whether it was a
    /// `replaced` entry. A mismatch is noted, not refused: such a board still answers its
    /// readers, and its community learns from the audit that it cannot be certified.
    fn replay_replaced(&mut self, entry: &Value, leaf: u64) -> bool {
        let owed = self.owed.take();
        let is_replaced = entry["kind"] == "replaced";
        let broken = match owed {
            Some((_, wanted)) if is_replaced => (wanted != *entry).then_some(leaf),
            Some((by, _)) => Some(by),
            None => is_replaced.then_some(leaf),
        };
        self.unpaired = self.unpaired.or(broken);
        is_replaced
    }

    /// Rebuild state from entries already journalled, journalling nothing.
    fn replay(
        &mut self,
        entries: Vec<Vec<u8>>,
        receipts: &HashMap<u64, String>,
    ) -> Result<(), Failure> {
        for bytes in entries {
            let leaf = self.board.append(&bytes) as u64;
            let entry: Value = serde_json::from_slice(&bytes)
                .map_err(|e| journal_failure(format!("entry {leaf}: {e}")))?;
            if let Some(why) = crate::rules::v0_1_lifecycle_entry(leaf, &entry) {
                return Err(journal_failure(why));
            }
            let kind = entry["kind"].as_str().unwrap_or_default();
            self.check_replayed(kind, leaf)?;
            if self.replay_replaced(&entry, leaf)
                || self.replay_encrypted(&entry, leaf, receipts)?
            {
                self.entries.push(bytes);
                continue;
            }
            match entry["kind"].as_str() {
                Some("opened") => {
                    if let Some(c) = &mut self.ceremony {
                        c.deadline();
                    }
                    self.state = State::Voting;
                }
                Some("cast") => {
                    let cast_value = &entry["cast"];
                    let cast_digest: [u8; 32] = Sha256::digest(jcs(cast_value)?).into();
                    let ballot_digest: [u8; 32] =
                        Sha256::digest(jcs(&cast_value["ballot"])?).into();
                    let typed: cast::Cast = parse(cast_value)?;
                    let admitted = Admitted {
                        leaf,
                        size: first_size(leaf, self.counted.contains_key(typed.tag.as_str())),
                        ballot_digest,
                        receipt_token: receipts.get(&leaf).cloned().unwrap_or_default(),
                    };
                    self.exact.insert(cast_digest, admitted.clone());
                    let tag = typed.tag.as_str().to_string();
                    if let Some((earlier, _)) =
                        self.counted.insert(tag.clone(), (admitted, typed.ballot))
                    {
                        self.owe_replacement(&tag, earlier.leaf, leaf);
                    }
                }
                Some("committedCast") if self.commits_casts() => {
                    self.replay_committed(&entry, leaf, receipts)?;
                }
                Some("ticketCount") if !self.rules.is_earlier() => {
                    self.replay_ticket_count(&entry, leaf)?;
                }
                Some("revealedCast") if self.commits_casts() => {
                    self.replay_revealed(&entry, leaf)?;
                }
                Some("closed" | "closedEarly") => {
                    self.state = State::Closed;
                    self.closing = Some((
                        leaf,
                        entry["occurredAt"].as_str().unwrap_or_default().to_string(),
                    ));
                    self.start_decryption();
                }
                Some("result") => {
                    self.result = Some(entry["result"].clone());
                    self.state = State::Tallied;
                }
                Some("cancelled") => self.state = State::Cancelled,
                // Every kind this build appends is read above or by `replay_encrypted`. One
                // it does not know may carry what the election's state depends on — a vote, a
                // rule — so it is never passed over.
                Some(kind) => {
                    return Err(journal_failure(format!(
                        "entry {leaf}: unknown entry kind {kind:?}; this journal may have been \
                         written by a later release"
                    )));
                }
                None => {
                    return Err(journal_failure(format!("entry {leaf}: no kind")));
                }
            }
            self.entries.push(bytes);
        }
        Ok(())
    }

    /// The election as every task's answer sums it up: its board and count as published.
    fn summary(&self, now: SystemTime) -> Value {
        json!({
            "electionId": self.id(),
            "community": self.manifest.community.as_str(),
            "manifestDigest": digest_multibase(&self.digest),
            "state": self.state.wire(),
            "ballotsAdmitted": self.published_ballots(),
            "head": self.head(self.published_size(), now),
        })
    }

    /// [`Self::summary`] in the form of voting/_shared/0.5, which alone has the crowd floor and
    /// the ticket count.
    fn summary_v0_5(&self, now: SystemTime) -> Value {
        let mut summary = self.summary(now);
        if let RuleSet::V0_5(crowd) = &self.rules {
            summary["crowdFloor"] = json!(crowd.crowd_floor());
        }
        if let Some((n, _)) = &self.ticket_count {
            summary["ticketsIssued"] = json!(n);
        }
        summary
    }

    /// The answer to `voting/election/show/0.5`. Its manifest, or projection, goes out exactly as
    /// registered: a reader takes its digest.
    fn shown_v0_5(&self, now: SystemTime) -> Result<Value, Failure> {
        // One that carries no text is both a manifest and a projection, and is shown as the first.
        let member = match register_v0_5::Manifest::deserialize(&self.manifest_value) {
            Ok(_) => "manifest",
            Err(_) => "manifestProjection",
        };
        let answer = json!({ "election": self.summary_v0_5(now), member: self.manifest_value });
        if let Err(e) =
            <show_v0_5::Response as trust_tasks_rs::validate::ValidatedPayload>::validate_value(
                &answer,
            )
        {
            // 0.5 bounds lists that 0.4 does not.
            return Err(if self.rules.is_earlier() {
                Failure::standard(
                    "unsupportedVersion",
                    "voting/election/show/0.5 cannot carry this election's manifest; read it with \
                     voting/election/show/0.4",
                )
            } else {
                Failure::standard("internalError", format!("response shape: {e}"))
            });
        }
        Ok(answer)
    }

    /// The answer to a registration at `version`, first or repeated.
    fn registered(&self, version: ElectionVersion, now: SystemTime) -> Result<Value, Failure> {
        if version == ElectionVersion::V0_5 {
            return respond::<register_v0_5::Response>(
                json!({ "election": self.summary_v0_5(now) }),
            );
        }
        respond::<register::Response>(json!({ "election": self.summary(now) }))
    }

    /// May `caller` read this election's board (conventions §4)?
    fn readable_by(&self, caller: Caller<'_>) -> bool {
        if self.manifest.board.visibility == register::BoardVisibility::Public {
            return true;
        }
        caller.did().is_some_and(|d| {
            d == self.manifest.community.as_str()
                || self.manifest.board.auditors.iter().any(|a| a.as_str() == d)
        })
    }

    /// Running totals (VTI-VOT-061), from the cache while the board has not grown.
    fn provisional_tally(&mut self, now: SystemTime) -> Result<Value, Failure> {
        let size = self.board.len();
        let (n, questions) = match &self.provisional {
            Some((at, n, questions)) if *at == size => (*n, questions.clone()),
            _ => {
                let ballots = self.counted_ballots();
                let (n, questions) = tally::tally(&self.manifest, ballots, true)?;
                let questions = serde_json::to_value(&questions)
                    .map_err(|e| Failure::standard("internalError", e.to_string()))?;
                self.provisional = Some((size, n, questions.clone()));
                (n, questions)
            }
        };
        Ok(json!({
            "electionId": self.id(),
            "manifestDigest": digest_multibase(&self.digest),
            "ballotsCounted": n,
            "questions": questions,
            "head": self.head(size, now),
        }))
    }

    /// The counted ballots in board order, the order a result lists written answers in.
    fn counted_ballots(&self) -> Vec<&cast::Ballot> {
        let mut counted: Vec<_> = self.counted.values().collect();
        counted.sort_unstable_by_key(|(a, _)| a.leaf);
        counted.into_iter().map(|(_, b)| b).collect()
    }

    /// Count an open election and publish its result. Only [`Self::disclose`] calls this.
    fn tally_open(&mut self, now: SystemTime) -> Result<(), Failure> {
        let mut ballots = self.committed.ballots();
        ballots.extend(self.counted_ballots());
        let (n, questions) = tally::tally(&self.manifest, ballots, false)?;
        let questions = serde_json::to_value(questions)
            .map_err(|e| Failure::standard("internalError", e.to_string()))?;
        self.publish(n, questions, now)
    }

    /// Close at `at`, and disclose what may be: under 0.5 nothing yet, as the community's ticket
    /// count follows the close (VTI-VOT-066).
    fn close(&mut self, kind: &str, at: SystemTime) -> Result<(), Failure> {
        let leaf = self.append(&json!({ "kind": kind, "occurredAt": time(at) }))?;
        self.closing = Some((leaf, time(at)));
        self.state = State::Closed;
        self.disclose(at)
    }

    /// Run the election's clock up to `now`.
    fn advance(&mut self, now: SystemTime) -> Result<(), Failure> {
        // The manifest's instants, whatever offset its text spells them in;
        // `time` writes each to the board as it always has (whole seconds, `Z`).
        let registration_opens_at = self.manifest.registration_opens_at.system_time();
        let voting_opens_at = self.manifest.voting_opens_at.system_time();
        let voting_closes_at = self.manifest.voting_closes_at.system_time();
        if self.state == State::Registered && now >= registration_opens_at {
            self.state = State::Registration;
        }
        if self.state <= State::Registration && now >= voting_opens_at {
            let at = voting_opens_at;
            // Batches fall where they would have, had the election been touched on time.
            self.publish_batch(at)?;
            self.ceremony_deadline()?;
            self.append(&json!({ "kind": "opened", "occurredAt": time(at) }))?;
            self.state = State::Voting;
        }
        if self.state == State::Voting && now >= voting_closes_at {
            self.close("closed", voting_closes_at)?;
        }
        // What a failed write or a restart cut short, before anything is answered.
        if !self.rules.is_earlier() && self.state >= State::Closed {
            self.disclose(now)?;
        }
        // Before whatever `now` brings is appended or answered.
        self.publish_batch(now)
    }
}

impl BallotBox {
    /// A ballot box that keeps nothing across a restart.
    pub fn new(did: &str) -> Self {
        Self::with_journal(did, Arc::new(NoJournal))
    }

    /// A ballot box that makes what it accepts durable in `journal`.
    pub fn with_journal(did: &str, journal: Arc<dyn Journal>) -> Self {
        Self {
            did: did.to_string(),
            journal,
            elections: HashMap::new(),
        }
    }

    /// Rebuild a ballot box from what its journal holds. Each election is re-registered from its
    /// manifest and parameters as received and its board replayed; nothing is journalled again.
    ///
    /// # Errors
    /// A failure naming the election that cannot be rebuilt: a journal that no longer parses is
    /// an operator's problem, never a silently shorter board.
    pub fn restore(
        did: &str,
        journal: Arc<dyn Journal>,
        restored: Vec<Restored>,
    ) -> Result<Self, Failure> {
        let mut bb = Self::with_journal(did, journal);
        for r in restored {
            let Some(stored) = r.election else {
                continue;
            };
            let named = journalled_election(&stored.manifest);
            let in_journal = |f: Failure| Failure {
                reason: format!("election {named}: {}", f.reason),
                ..f
            };
            // A key that decoded when the election was registered and does not now was written
            // in an earlier format: say so, rather than as a malformed request nobody sent.
            if let Some(key) = stored.parameters.get("votingKey").and_then(Value::as_str)
                && let Err(e) = vti_vetting_pcs::scheme::dec::<Hvk>(key)
            {
                return Err(Failure::task(
                    RESTORE_EARLIER_FORMAT,
                    format!(
                        "election {named}: its votingKey is in a format this release cannot \
                         read ({e})"
                    ),
                ));
            }
            let mut record = bb.build_record(&stored).map_err(in_journal)?;
            let mut entries = r.entries;
            if !record.rules.is_earlier() {
                let batch = batches::journalled(r.batch, entries.len()).map_err(in_journal)?;
                // Never more than the board holds, which `journalled` checked.
                let since = entries.split_off(batch.size as usize);
                record.replay(entries, &r.receipts).map_err(in_journal)?;
                record.resume_batch(batch);
                entries = since;
            }
            record.replay(entries, &r.receipts).map_err(in_journal)?;
            record.take_secrets(r.secrets).map_err(in_journal)?;
            // An entry whose other half never reached the board — a replacing cast without its
            // `replaced`, a close or a last partial without the result — is finished now, as
            // the step that was cut short would have, and before any other entry can follow.
            record.resume().map_err(in_journal)?;
            let key = (record.community.clone(), record.id().to_string());
            bb.elections.insert(key, record);
        }
        Ok(bb)
    }

    fn build_record(&self, stored: &StoredElection) -> Result<ElectionRecord, Failure> {
        let manifest: register::Manifest = match &stored.rules {
            RuleSet::Earlier => {
                rules::require_current_manifest(&stored.manifest)
                    .map_err(|e| Failure::malformed(e.to_string()))?;
                parse(&stored.manifest)?
            }
            RuleSet::V0_5(crowd) => {
                rule_set::check_registration(&stored.manifest, crowd.crowd_floor(), None)?.1
            }
        };
        let voting: register::VotingParameters = parse(&stored.parameters)?;
        let community = manifest.community.as_str().to_string();
        let digest = rule_set::election_digest(&stored.rules, &stored.manifest)?;
        let hvk: Hvk = vti_vetting_pcs::scheme::dec(voting.voting_key.as_str())
            .map_err(|e| Failure::malformed(format!("votingKey: {e}")))?;
        let params =
            VotingParams::new(&community, hvk).map_err(|e| Failure::malformed(e.to_string()))?;
        let election = Election::new(
            &community,
            ElectionId::new(manifest.election_id.as_str())
                .map_err(|e| Failure::malformed(e.to_string()))?,
            digest,
        )
        .map_err(|e| Failure::malformed(e.to_string()))?;
        let ctx = election.trustee_context();
        let ceremony = match &manifest.trustees {
            Some(t) => Some(Ceremony::new(
                Threshold::new(
                    u32::try_from(t.threshold).unwrap_or(0),
                    u32::try_from(t.dids.len()).unwrap_or(0),
                )
                .map_err(|e| Failure::malformed(e.to_string()))?,
                ctx.clone(),
            )),
            None => None,
        };
        let revote = match manifest.revote {
            register::Revote::Replace => BoxRevote::Replace,
            _ => BoxRevote::Refuse,
        };
        let verifier = Verifier::new(&params, election, revote, MemoryNullifiers::default())
            .map_err(|e| Failure::malformed(e.to_string()))?;
        Ok(ElectionRecord {
            community,
            journal: Arc::clone(&self.journal),
            rules: stored.rules,
            manifest,
            manifest_value: stored.manifest.clone(),
            digest,
            parameters: stored.parameters.clone(),
            verifier: Arc::new(verifier),
            state: State::Registered,
            board: Board::new(),
            entries: Vec::new(),
            batch: Batch::default(),
            batch_ballots: 0,
            owed: None,
            unpaired: None,
            exact: HashMap::new(),
            counted: HashMap::new(),
            encrypted: HashMap::new(),
            committed: CommittedCasts::default(),
            ticket_count: None,
            seen: HashMap::new(),
            steps: Vec::new(),
            closing: None,
            authorization: None,
            settled: BTreeMap::new(),
            ctx,
            ceremony,
            key_entered: false,
            decryption: None,
            result: None,
            provisional: None,
        })
    }

    pub fn did(&self) -> &str {
        &self.did
    }

    /// The restored elections, but for cancelled ones, whose board the audit will refuse
    /// whatever is appended to it, each named with the entry at fault: a replacing cast
    /// followed by something other than its
    /// `replaced` entry, which releases before the two were one write could leave behind. For
    /// the operator's log: the board is served as it is, never rewritten, and its community has
    /// to cancel the election or run it again.
    #[must_use]
    pub fn uncertifiable(&self) -> Vec<String> {
        self.elections
            .values()
            .filter(|e| e.state != State::Cancelled)
            .filter_map(|e| {
                e.unpaired.map(|leaf| {
                    format!(
                        "election {} / {}: board entry {leaf} breaks the pairing of a replacing \
                         cast with its `replaced` entry (VTI-VOT-041), so the election cannot \
                         be certified",
                        e.community,
                        e.id()
                    )
                })
            })
            .collect()
    }

    /// Whether `community`'s election `election_id` is registered here.
    #[must_use]
    pub fn holds(&self, community: &str, election_id: &str) -> bool {
        self.elections
            .contains_key(&(community.to_string(), election_id.to_string()))
    }

    /// Whether `did` is a party `community`'s election `election_id`, registered here, names:
    /// the community itself, one of its board's auditors, or one of its trustees. `false` for
    /// an election not held here.
    #[must_use]
    pub fn names_party(&self, community: &str, election_id: &str, did: &str) -> bool {
        self.elections
            .get(&(community.to_string(), election_id.to_string()))
            .is_some_and(|e| {
                e.manifest.community.as_str() == did
                    || e.manifest.board.auditors.iter().any(|a| a.as_str() == did)
                    || e.is_trustee(Caller::Did(did))
            })
    }

    /// The time to run a request at that arrived at `arrived` and has the election to itself only
    /// at `now`. For an election published in batches that is `now`, so that the hour's batch is
    /// taken before the request appends to the board, and never holds an entry of the hour it opens
    /// (VTI-VOT-054). It is `arrived` for any other, and where voting closed in between: a cast that
    /// came in time is not refused for the wait.
    #[must_use]
    pub fn taken_at(
        &self,
        community: &str,
        election_id: &str,
        arrived: SystemTime,
        now: SystemTime,
    ) -> SystemTime {
        let batched = self
            .elections
            .get(&(community.to_string(), election_id.to_string()))
            .filter(|e| !e.rules.is_earlier());
        match batched.map(|e| e.manifest.voting_closes_at.system_time()) {
            Some(closes) if closes <= arrived || now < closes => now,
            _ => arrived,
        }
    }

    /// What `community` has here that a registration quota bounds.
    #[must_use]
    pub fn load(&self, community: &str) -> Load {
        let mut load = Load::default();
        for ((c, _), e) in &self.elections {
            if c != community || e.state == State::Tallied || e.withheld_for_good() {
                continue;
            }
            if e.awaits_ticket_count() {
                load.awaiting_count += 1;
            } else {
                load.unfinished += 1;
            }
        }
        load
    }

    fn election(
        &mut self,
        community: &str,
        election_id: &str,
        now: SystemTime,
    ) -> Result<&mut ElectionRecord, Failure> {
        let e = self
            .elections
            .get_mut(&(community.to_string(), election_id.to_string()))
            .ok_or_else(Failure::unknown)?;
        e.advance(now)?;
        Ok(e)
    }

    /// `voting/election/register` (VTI-VOT-012, VTI-VOT-013).
    ///
    /// # Errors
    /// `permissionDenied` unless the signer is the community; `manifestMismatch`,
    /// `invalidManifest` (also for a new election whose `votingClosesAt` has passed),
    /// `unsupportedSecrecy`; `alreadyRegistered` for the identifier with another manifest or
    /// key.
    pub fn register(
        &mut self,
        signer: &str,
        payload: &Value,
        now: SystemTime,
    ) -> Result<Value, Failure> {
        self.register_at(ElectionVersion::V0_4, signer, payload, now)
    }

    /// [`BallotBox::register`] at `version`: the payload is held to that version's schema —
    /// under 0.2, a threshold below 10 is refused there, and under 0.2 and 0.3 a `credential`
    /// roll — and then read as 0.4. A threshold of 1 – 9 is never refused under 0.3 or 0.4
    /// (VTI-VOT-065).
    ///
    /// Under 0.5 the election is registered under that version's rules
    /// ([`rule_set::check_registration`]) and kept under them. An identifier registered under
    /// one of the two is `alreadyRegistered` to the other: their digest rules differ, and only
    /// one states a crowd floor.
    ///
    /// # Errors
    /// As [`BallotBox::register`].
    #[allow(deprecated)] // voting/election/register/0.2: still served, so 0.2 clients register
    pub fn register_at(
        &mut self,
        version: ElectionVersion,
        signer: &str,
        payload: &Value,
        now: SystemTime,
    ) -> Result<Value, Failure> {
        match version {
            ElectionVersion::V0_2 => {
                use vti_specs::voting::election::register::v0_2 as old;
                <old::Payload as trust_tasks_rs::validate::ValidatedPayload>::validate_value(
                    payload,
                )
                .map_err(|e| Failure::malformed(e.to_string()))?;
            }
            ElectionVersion::V0_3 => {
                use vti_specs::voting::election::register::v0_3 as old;
                <old::Payload as trust_tasks_rs::validate::ValidatedPayload>::validate_value(
                    payload,
                )
                .map_err(|e| Failure::malformed(e.to_string()))?;
            }
            ElectionVersion::V0_4 => {}
            ElectionVersion::V0_5 => return self.register_v0_5(signer, payload, now),
        }
        let p: register::Payload = parse_payload(payload)?;
        let community = p.community.as_str().to_string();
        if signer != community || p.manifest.community.as_str() != community {
            return Err(Failure::denied());
        }
        let manifest_value = payload["manifest"].clone();
        let digest = rules::manifest_digest(&manifest_value)?;
        if rules::digest_from_multibase(p.manifest_digest.as_str()) != Some(digest) {
            return Err(RuleError::ManifestMismatch.into());
        }
        rules::check_manifest(&p.manifest, Some(&self.did))?;
        let stored = StoredElection {
            manifest: manifest_value,
            parameters: payload["parameters"].clone(),
            rules: RuleSet::Earlier,
        };
        self.admit_election(version, stored, digest, &p.manifest, now)
    }

    /// `voting/election/register/0.5`: its consumer items 1 to 5, in their order.
    fn register_v0_5(
        &mut self,
        signer: &str,
        payload: &Value,
        now: SystemTime,
    ) -> Result<Value, Failure> {
        let p: register_v0_5::Payload = parse_payload(payload)?;
        let manifest = &payload["manifest"];
        let community = p.community.as_str();
        if signer != community || manifest["community"].as_str() != Some(community) {
            return Err(Failure::denied());
        }
        let digest = rules::manifest_digest(&rule_set::project(manifest)?)?;
        if rules::digest_from_multibase(p.manifest_digest.as_str()) != Some(digest) {
            return Err(RuleError::ManifestMismatch.into());
        }
        let floor = payload["crowdFloor"]
            .as_u64()
            .ok_or_else(|| Failure::malformed("crowdFloor"))?;
        let (crowd, typed) = rule_set::check_registration(manifest, floor, Some(&self.did))?;
        let stored = StoredElection {
            manifest: manifest.clone(),
            parameters: payload["parameters"].clone(),
            rules: RuleSet::V0_5(crowd),
        };
        self.admit_election(ElectionVersion::V0_5, stored, digest, &typed, now)
    }

    /// Answer the registration of an election already held if it is a repeat, or create it:
    /// `stored`, whose digest and typed manifest are `digest` and `manifest`, already checked.
    fn admit_election(
        &mut self,
        version: ElectionVersion,
        stored: StoredElection,
        digest: [u8; 32],
        manifest: &register::Manifest,
        now: SystemTime,
    ) -> Result<Value, Failure> {
        let key = (
            manifest.community.as_str().to_string(),
            manifest.election_id.as_str().to_string(),
        );
        if let Some(existing) = self.elections.get_mut(&key) {
            // The rules hold the crowd floor. The stored manifest is not compared: under 0.5 a
            // repeat may carry the manifest where the first carried its projection.
            if existing.digest == digest
                && existing.parameters == stored.parameters
                && existing.rules == stored.rules
            {
                existing.advance(now)?;
                return existing.registered(version, now);
            }
            return Err(Failure::task(
                "alreadyRegistered",
                "this election is registered with another manifest or key (VTI-VOT-013)",
            ));
        }
        // Consumer item 5, for a new election only: a repeat of one registered in time is
        // answered as it now stands, however late.
        rules::check_not_closed(manifest, now)?;
        let mut record = self.build_record(&stored)?;
        self.journal
            .election(&key.0, &key.1, &stored)
            .map_err(journal_failure)?;
        // This hour's batch is the empty board, whatever the clock now appends.
        record.publish_batch(now)?;
        record.advance(now)?;
        let answer = record.registered(version, now);
        self.elections.insert(key, record);
        answer
    }

    /// `voting/election/show`.
    ///
    /// # Errors
    /// `electionUnknown` for an election the caller may not see.
    pub fn show(
        &mut self,
        caller: Caller<'_>,
        payload: &Value,
        now: SystemTime,
    ) -> Result<Value, Failure> {
        self.show_at(ElectionVersion::V0_4, caller, payload, now)
    }

    /// [`BallotBox::show`] at `version`. An election whose manifest `version`'s answer cannot
    /// carry — a `textReleaseThreshold` below 10 under 0.2, a `credential` roll under 0.2 or 0.3
    /// — is refused `unsupportedVersion` naming the version that can, never answered in a shape
    /// that version forbids. So is, under any version before 0.5, an election registered under
    /// 0.5: its projection and crowd floor have no member there, and its manifest's digest is not
    /// the one those versions define.
    ///
    /// # Errors
    /// As [`BallotBox::show`]; `unsupportedVersion` as above.
    pub fn show_at(
        &mut self,
        version: ElectionVersion,
        caller: Caller<'_>,
        payload: &Value,
        now: SystemTime,
    ) -> Result<Value, Failure> {
        let p: show::Payload = parse_payload(payload)?;
        let e = self.election(p.community.as_str(), p.election_id.as_str(), now)?;
        // A trustee reads the election it takes part in on any board: its tasks take the
        // manifest, and its decryption the time voting closed (CONVENTIONS §4, §9.6).
        if !(e.readable_by(caller) || e.is_trustee(caller)) {
            return Err(Failure::unknown());
        }
        if version == ElectionVersion::V0_5 {
            return e.shown_v0_5(now);
        }
        if !e.rules.is_earlier() {
            return Err(Failure::standard(
                "unsupportedVersion",
                "this election was registered under voting/election/register/0.5; read it with \
                 voting/election/show/0.5",
            ));
        }
        if e.manifest.roll.rule == register::RollRuleRule::Credential
            && !version.carries_credential_roll()
        {
            return Err(Failure::standard(
                "unsupportedVersion",
                format!(
                    "this election's roll is the holders of a membership credential, which \
                     voting/election/show/{} cannot carry; read it with voting/election/show/0.4",
                    version.as_str()
                ),
            ));
        }
        if e.manifest.text_release_threshold.get() < version.least_text_release_threshold() {
            return Err(Failure::standard(
                "unsupportedVersion",
                "this election releases written answers after fewer than 10 ballots, which \
                 voting/election/show/0.2 cannot carry; read it with voting/election/show/0.3",
            ));
        }
        respond::<show::Response>(json!({
            "election": e.summary(now),
            "manifest": e.manifest_value,
        }))
    }

    /// `voting/election/close` — early close, where the manifest allows it.
    ///
    /// # Errors
    /// `permissionDenied`, `electionUnknown`, `notOpen`, `earlyCloseNotAllowed`.
    pub fn close(
        &mut self,
        signer: &str,
        payload: &Value,
        now: SystemTime,
    ) -> Result<Value, Failure> {
        self.close_at(TaskVersion::Earlier, signer, payload, now)
    }

    /// [`Self::close`], answered in the form of `version`: `voting/election/close/0.2`'s says the
    /// crowd floor.
    ///
    /// # Errors
    /// As [`Self::close`].
    pub fn close_at(
        &mut self,
        version: TaskVersion,
        signer: &str,
        payload: &Value,
        now: SystemTime,
    ) -> Result<Value, Failure> {
        // The two versions' payloads are the same.
        let p: close::Payload = parse_payload(payload)?;
        if signer != p.community.as_str() {
            return Err(Failure::denied());
        }
        let e = self.election(p.community.as_str(), p.election_id.as_str(), now)?;
        if e.state != State::Voting {
            return Err(Failure::task("notOpen", "voting is not open"));
        }
        if !e.manifest.allow_early_close {
            return Err(Failure::task(
                "earlyCloseNotAllowed",
                "the manifest does not allow closing early",
            ));
        }
        e.close("closedEarly", now)?;
        match version {
            TaskVersion::Earlier => {
                respond::<close::Response>(json!({ "election": e.summary(now) }))
            }
            TaskVersion::V0_5 => {
                respond::<close_v0_2::Response>(json!({ "election": e.summary_v0_5(now) }))
            }
        }
    }

    /// `voting/election/cancel` — before the election closes.
    ///
    /// # Errors
    /// `permissionDenied`, `electionUnknown`, `notOpen`.
    pub fn cancel(
        &mut self,
        signer: &str,
        payload: &Value,
        now: SystemTime,
    ) -> Result<Value, Failure> {
        let p: cancel::Payload = parse_payload(payload)?;
        if signer != p.community.as_str() {
            return Err(Failure::denied());
        }
        let e = self.election(p.community.as_str(), p.election_id.as_str(), now)?;
        if e.state >= State::Closed {
            return Err(Failure::task(
                "notOpen",
                "the election has closed or was cancelled",
            ));
        }
        e.append(&json!({ "kind": "cancelled", "occurredAt": time(now) }))?;
        e.state = State::Cancelled;
        e.disclose(now)?;
        respond::<cancel::Response>(json!({ "election": e.summary(now) }))
    }

    /// `voting/ballot/cast` (VTI-VOT-040 – 045). The signer is a one-time key and plays no part.
    /// Runs the costly checks in place: a service holding the ballot box behind a lock runs them
    /// without it, through [`Self::cast_check`] and [`Self::cast_verified`].
    ///
    /// # Errors
    /// `electionUnknown`, `notOpen`, `manifestMismatch`, `ballotInvalid`, `classMismatch`,
    /// `alreadyVoted`, `castInvalid`.
    pub fn cast(&mut self, payload: &Value, now: SystemTime) -> Result<Value, Failure> {
        self.cast_at(TaskVersion::Earlier, payload, None, now)
    }

    /// The cheap half of [`Self::cast`]: every check but the attestation's pairing, and what
    /// that one needs to run without the ballot box ([`CastCheck::run`]). `None` when the cast
    /// needs no costly check — a resend of one on the board — and [`Self::cast`] answers it.
    ///
    /// # Errors
    /// As [`Self::cast`], but for the pairing's `classMismatch` and `castInvalid`.
    pub fn cast_check(
        &mut self,
        payload: &Value,
        now: SystemTime,
    ) -> Result<Option<CastCheck>, Failure> {
        let p: cast::Payload = parse_payload(payload)?;
        let e = self.election(p.community.as_str(), p.election_id.as_str(), now)?;
        Ok(match e.open_cast(&p, payload)? {
            OpenCast::Resend(_) => None,
            OpenCast::New {
                cast_digest,
                ballot_jcs,
                attestation,
                ..
            } => Some(CastCheck {
                election: e.key(),
                cast_digest,
                verifier: Arc::clone(&e.verifier),
                attestation: *attestation,
                bound: ballot_jcs,
                open: true,
                tallied: None,
            }),
        })
    }

    /// [`Self::cast`] for a cast [`CastCheck::run`] proved: every cheap check again, against
    /// the ballot box as it is now, and the costly ones not again.
    ///
    /// # Errors
    /// As [`Self::cast`].
    pub fn cast_verified(
        &mut self,
        payload: &Value,
        verified: &VerifiedCast,
        now: SystemTime,
    ) -> Result<Value, Failure> {
        self.cast_at(TaskVersion::Earlier, payload, Some(verified), now)
    }

    /// [`Self::cast`], or [`Self::cast_verified`] with `verified`, answered in the form of
    /// `version`: `voting/ballot/cast/0.2`'s receipt carries a committed cast's board entry, which
    /// the voter cannot make itself nor yet read. A cast is recorded alike under either.
    ///
    /// # Errors
    /// As [`Self::cast`].
    pub fn cast_at(
        &mut self,
        version: TaskVersion,
        payload: &Value,
        verified: Option<&VerifiedCast>,
        now: SystemTime,
    ) -> Result<Value, Failure> {
        let p: cast::Payload = parse_payload(payload)?;
        let e = self.election(p.community.as_str(), p.election_id.as_str(), now)?;
        let (cast_digest, ballot_digest, ballot_jcs, tag, held, attestation) =
            match e.open_cast(&p, payload)? {
                OpenCast::Resend(a) => return receipt(e, version, &a, "alreadyCounted", now),
                OpenCast::New {
                    cast_digest,
                    ballot_digest,
                    ballot_jcs,
                    tag,
                    held,
                    attestation,
                } => (
                    cast_digest,
                    ballot_digest,
                    ballot_jcs,
                    tag,
                    held,
                    attestation,
                ),
            };
        if !verified.is_some_and(|v| v.covers(&e.key(), &cast_digest)) {
            CastCheck {
                election: e.key(),
                cast_digest,
                verifier: Arc::clone(&e.verifier),
                attestation: *attestation,
                bound: ballot_jcs,
                open: true,
                tallied: None,
            }
            .run()?;
        }

        if let Some(a) = held.as_ref().filter(|a| a.ballot_digest == ballot_digest) {
            return receipt(e, version, a, "alreadyCounted", now);
        }
        let cast = &payload["cast"];
        let (admitted, outcome) = if e.commits_casts() {
            e.commit(cast, &tag, ballot_digest, held.as_ref())?
        } else {
            let entry = json!({ "kind": "cast", "cast": cast });
            let done = e.admit(&entry, &tag, ballot_digest, held.as_ref())?;
            e.counted.insert(tag, (done.0.clone(), p.cast.ballot));
            done
        };
        e.exact.insert(cast_digest, admitted.clone());
        receipt(e, version, &admitted, outcome, now)
    }

    /// `voting/board/head`.
    ///
    /// # Errors
    /// `electionUnknown`.
    pub fn board_head(
        &mut self,
        caller: Caller<'_>,
        payload: &Value,
        now: SystemTime,
    ) -> Result<Value, Failure> {
        self.board_head_at(TaskVersion::Earlier, caller, payload, now)
    }

    /// [`Self::board_head`], answered in the form of `version`: the two are the same but for their
    /// names. Which head it is, the last published or the board's own, is the election's rules'.
    ///
    /// # Errors
    /// As [`Self::board_head`].
    pub fn board_head_at(
        &mut self,
        version: TaskVersion,
        caller: Caller<'_>,
        payload: &Value,
        now: SystemTime,
    ) -> Result<Value, Failure> {
        let p: head::Payload = parse_payload(payload)?;
        let e = self.election(p.community.as_str(), p.election_id.as_str(), now)?;
        if !e.readable_by(caller) {
            return Err(Failure::unknown());
        }
        let answer = json!({ "head": e.head(e.published_size(), now) });
        match version {
            TaskVersion::Earlier => respond::<head::Response>(answer),
            TaskVersion::V0_5 => respond::<head_v0_2::Response>(answer),
        }
    }

    /// `voting/board/read`.
    ///
    /// # Errors
    /// `electionUnknown`, `outOfRange`.
    pub fn board_read(
        &mut self,
        caller: Caller<'_>,
        payload: &Value,
        now: SystemTime,
    ) -> Result<Value, Failure> {
        self.board_read_at(TaskVersion::Earlier, caller, payload, now)
    }

    /// [`Self::board_read`], answered in the form of `version`. A page holding a committed or
    /// revealed cast or a ticket count is refused `unsupportedVersion` under
    /// `voting/board/read/0.2`, which has no such entries.
    ///
    /// # Errors
    /// As [`Self::board_read`]; `unsupportedVersion` as above.
    pub fn board_read_at(
        &mut self,
        version: TaskVersion,
        caller: Caller<'_>,
        payload: &Value,
        now: SystemTime,
    ) -> Result<Value, Failure> {
        // The two versions' payloads are the same.
        let p: read::Payload = parse_payload(payload)?;
        let e = self.election(p.community.as_str(), p.election_id.as_str(), now)?;
        if !e.readable_by(caller) {
            return Err(Failure::unknown());
        }
        let published = e.published_size() as u64;
        let size = p.tree_size.unwrap_or(published);
        if size > published || p.from > size {
            return Err(Failure::task("outOfRange", "beyond the board"));
        }
        let last = size.min(p.from.saturating_add(p.limit.get()));
        let end = page_end(&e.entries, p.from, last, READ_PAGE_BYTES);
        let entries = (p.from..end)
            .map(|i| {
                let entry: Value = serde_json::from_slice(&e.entries[i as usize])
                    .expect("entries are stored as JSON");
                json!({ "index": i, "entry": entry })
            })
            .collect::<Vec<_>>();
        let mut answer = json!({ "treeSize": size, "entries": entries });
        if end < size {
            answer["next"] = json!(end);
        }
        if version == TaskVersion::V0_5 {
            return respond::<read_v0_3::Response>(answer);
        }
        let later = |e: &Value| {
            matches!(
                e["entry"]["kind"].as_str(),
                Some("committedCast" | "revealedCast" | "ticketCount")
            )
        };
        if answer["entries"]
            .as_array()
            .is_some_and(|a| a.iter().any(later))
        {
            return Err(Failure::standard(
                "unsupportedVersion",
                "this election was registered under voting/election/register/0.5; read its board \
                 with voting/board/read/0.3",
            ));
        }
        respond::<read::Response>(answer)
    }

    /// `voting/board/inclusion`. On a private board, the receipt token admits exactly its leaf. On
    /// any board, its holder is also answered at the size of that receipt's own head before it is
    /// published: a size it was told (CONVENTIONS §10.4).
    ///
    /// # Errors
    /// `electionUnknown`, `outOfRange`.
    pub fn board_inclusion(
        &mut self,
        caller: Caller<'_>,
        payload: &Value,
        now: SystemTime,
    ) -> Result<Value, Failure> {
        let p: inclusion::Payload = parse_payload(payload)?;
        let e = self.election(p.community.as_str(), p.election_id.as_str(), now)?;
        let receipt_size = p
            .receipt_token
            .as_ref()
            .and_then(|t| e.receipt_size(p.leaf_index, t.as_str()));
        if !(e.readable_by(caller) || receipt_size.is_some()) {
            return Err(Failure::unknown());
        }
        if receipt_size != Some(p.tree_size.get()) {
            e.require_published(p.tree_size.get())?;
        }
        let (index, size) = (p.leaf_index as usize, p.tree_size.get() as usize);
        let path = e
            .board
            .inclusion_proof(index, size)
            .map_err(|err| Failure::task("outOfRange", err.to_string()))?;
        respond::<inclusion::Response>(json!({
            "leafIndex": p.leaf_index,
            "treeSize": p.tree_size.get(),
            "entryHash": hash_text(e.board.leaf(index).expect("index checked")),
            "path": path.iter().map(hash_text).collect::<Vec<_>>(),
        }))
    }

    /// `voting/board/consistency`.
    ///
    /// # Errors
    /// `electionUnknown`, `outOfRange`.
    pub fn board_consistency(
        &mut self,
        caller: Caller<'_>,
        payload: &Value,
        now: SystemTime,
    ) -> Result<Value, Failure> {
        self.board_consistency_at(TaskVersion::Earlier, caller, payload, now)
    }

    /// [`Self::board_consistency`], answered in the form of `version`: the two are the same but for
    /// their names.
    ///
    /// # Errors
    /// As [`Self::board_consistency`].
    pub fn board_consistency_at(
        &mut self,
        version: TaskVersion,
        caller: Caller<'_>,
        payload: &Value,
        now: SystemTime,
    ) -> Result<Value, Failure> {
        let p: consistency::Payload = parse_payload(payload)?;
        let e = self.election(p.community.as_str(), p.election_id.as_str(), now)?;
        if !e.readable_by(caller) {
            return Err(Failure::unknown());
        }
        // `firstSize` may be of any head signed, a receipt's too, up to one published since.
        e.require_published(p.second_size.get())?;
        let path = e
            .board
            .consistency_proof(p.first_size.get() as usize, p.second_size.get() as usize)
            .map_err(|err| Failure::task("outOfRange", err.to_string()))?;
        let answer = json!({
            "firstSize": p.first_size.get(),
            "secondSize": p.second_size.get(),
            "path": path.iter().map(hash_text).collect::<Vec<_>>(),
        });
        match version {
            TaskVersion::Earlier => respond::<consistency::Response>(answer),
            TaskVersion::V0_5 => respond::<consistency_v0_2::Response>(answer),
        }
    }

    /// `voting/result/show`: the result once tallied, or running totals for an open election
    /// whose manifest allows them (VTI-VOT-061).
    ///
    /// # Errors
    /// `electionUnknown`; `notTallied`, also for good where the election was cancelled or its
    /// ticket count or text threshold keeps it closed.
    pub fn result(
        &mut self,
        caller: Caller<'_>,
        payload: &Value,
        now: SystemTime,
    ) -> Result<Value, Failure> {
        self.result_at(TaskVersion::Earlier, caller, payload, now)
    }

    /// [`Self::result`], answered in the form of `version`: the two are the same but for their
    /// names.
    ///
    /// # Errors
    /// As [`Self::result`].
    pub fn result_at(
        &mut self,
        version: TaskVersion,
        caller: Caller<'_>,
        payload: &Value,
        now: SystemTime,
    ) -> Result<Value, Failure> {
        let p: result::Payload = parse_payload(payload)?;
        let e = self.election(p.community.as_str(), p.election_id.as_str(), now)?;
        if !e.readable_by(caller) {
            return Err(Failure::unknown());
        }
        let (result, provisional) = match (&e.result, e.state) {
            (Some(r), State::Tallied) => (r.clone(), false),
            (_, State::Voting) if e.rules.is_earlier() && e.manifest.results_before_close => {
                (e.provisional_tally(now)?, true)
            }
            _ => {
                let why = match e.disclosable() {
                    Err(withheld) if !e.rules.is_earlier() => withheld.to_string(),
                    _ => "no result yet".into(),
                };
                return Err(Failure::task("notTallied", why));
            }
        };
        let answer = json!({
            "result": result,
            "provisional": provisional,
            "state": e.state.wire(),
        });
        match version {
            TaskVersion::Earlier => respond::<result::Response>(answer),
            TaskVersion::V0_5 => respond::<result_v0_2::Response>(answer),
        }
    }
}

/// The board entry for the cast at `by` replacing the one at `replaces`, both under `tag`.
fn replaced_entry(tag: &str, replaces: u64, by: u64) -> Value {
    json!({ "kind": "replaced", "tag": tag, "replaces": replaces, "by": by })
}

fn receipt(
    e: &ElectionRecord,
    version: TaskVersion,
    a: &Admitted,
    outcome: &str,
    now: SystemTime,
) -> Result<Value, Failure> {
    let mut answer = json!({
        "electionId": e.id(),
        "outcome": outcome,
        "leafIndex": a.leaf,
        "entryHash": hash_text(e.board.leaf(a.leaf as usize).expect("admitted leaves exist")),
        "head": e.receipt_head(a, now),
        "receiptToken": a.receipt_token,
    });
    if version == TaskVersion::Earlier {
        return respond::<cast::Response>(answer);
    }
    if e.commits_casts() {
        answer["entry"] = e.entry(a.leaf)?;
    }
    respond::<cast_v0_2::Response>(answer)
}

#[cfg(test)]
mod tests {
    use super::page_end;

    /// A board's `occurredAt` / `issuedAt` keep the form chrono's
    /// `to_rfc3339_opts(SecondsFormat::Secs, true)` wrote: UTC, whole seconds
    /// (a fraction dropped, not rounded), `Z` — so a board written before this
    /// change hashes the same when replayed.
    #[test]
    fn board_instants_keep_their_form() {
        let at = affinidi_time::parse_rfc3339("2026-11-07T18:00:00.750+01:00").unwrap();
        assert_eq!(super::time(at), "2026-11-07T17:00:00Z");
        let at = affinidi_time::parse_rfc3339("2026-11-07T18:00:00Z").unwrap();
        assert_eq!(super::time(at), "2026-11-07T18:00:00Z");
    }

    #[test]
    fn a_page_stops_at_its_byte_budget_but_never_before_one_entry() {
        let entries = vec![vec![0u8; 40], vec![0u8; 40], vec![0u8; 40], vec![0u8; 200]];
        // Two fit in 100 bytes; a third would not.
        assert_eq!(page_end(&entries, 0, 4, 100), 2);
        // The count still bounds it.
        assert_eq!(page_end(&entries, 0, 1, 100), 1);
        // One entry larger than the budget is still a page of one.
        assert_eq!(page_end(&entries, 3, 4, 100), 4);
        // From the end: an empty page.
        assert_eq!(page_end(&entries, 4, 4, 100), 4);
    }
}
