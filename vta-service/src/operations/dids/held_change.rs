//! A change to keys a service holds (VTI-KEY-228, VTI-KEY-229;
//! `docs/05-design-notes/did-key-change-lifecycle.md`, *Notices and
//! answers*): what the VTA asked each holder of record to do, and what each
//! has answered.
//!
//! This module keeps the record and decides on answers. It mints, publishes
//! and removes no key: the operation that runs the change does, and it moves
//! the change to its next [`Phase`] ([`next_phase`]) only once every holder
//! has met the gate of the last one. `trust_tasks::held_changes` sends the
//! notices and receives the answers.
//!
//! **One row per DID** (`held-changes:<log DID>`, in the `webvh` keyspace and
//! so in a backup) holds its open changes and those that ended less than
//! [`KEEP_ENDED_SECS`] ago. Every write is compare-and-set on that row, so an
//! answer, a revocation and the next step of a change cannot pass each other.
//!
//! **An answer moves a change only when all of this holds** ([`answer`]):
//!
//! 1. it comes from an ACL entry that is a holder of record of the DID now,
//!    and is one of the change's;
//! 2. the change is open and waits for that answer from that holder;
//! 3. for `loaded`, it answers every challenge of one notice sent to that
//!    holder for that change, each with the kind of proof its key needs;
//! 4. it names a bundle this VTA released to that entry, holding the phase's
//!    keys in the states the phase needs
//!    ([`record_released`], written when a release is made).
//!
//! **A holder that left is not waited for.** Whether an entry still holds the
//! keys, and which, is read again for every notice and every answer, and on
//! each sweep ([`refresh`]). One that no longer does is told nothing more. It
//! had the old keys, so the change records that it left and at which gates it
//! had not answered, and that is audited. A planned change that has lost every
//! holder waits for an administrator: it never publishes or removes a key on
//! nobody's word.
//!
//! A repeated answer is told what was recorded and changes nothing. Of a
//! challenge the row keeps the nonce, or a digest of the sealed value, never
//! the value.

use std::collections::BTreeMap;

use affinidi_did_resolver_cache_sdk::DIDCacheClient;
use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};
use vta_sdk::keys::KeyType;
use vta_sdk::sealed_transfer::possession;
use vti_common::acl::{AclEntry, Capability, ConfirmedKeys, SecretsHolder};
use vti_common::error::AppError;
use vti_common::store::{Batch, KeyspaceHandle};

use super::holder_record;
use crate::operations::did_webvh::holder_guard::same_identity;

/// The key head of a DID's held changes, in the `webvh` keyspace.
pub const CHANGES_PREFIX: &str = "held-changes:";
/// The key head of the bundles released to one entry
/// (`held-bundles:<log DID>\0<entryId>`).
pub const BUNDLES_PREFIX: &str = "held-bundles:";

/// How long a change is kept after it ended (CONVENTIONS §22.8: at least 30
/// days).
pub const KEEP_ENDED_SECS: i64 = 31 * 86_400;
/// How long a holder is given to answer before an administrator should ask
/// why (`adoptBefore`). Passing it changes nothing.
const ADOPT_WITHIN_SECS: i64 = 86_400;
/// The same for a revocation or a removal, which the holder acts on at once.
const REVOKE_WITHIN_SECS: i64 = 3_600;
/// The least time between two queued notices of one phase to one holder. The
/// push engine repeats a notice it has queued by itself; this paces a notice
/// that could not be queued.
pub const NOTICE_GAP_SECS: i64 = 300;
/// How many notices' challenges are kept per holder and phase: an answer to
/// one of the last few is accepted, so a repeat sent while the holder was
/// answering does not refuse it.
const KEEP_CHALLENGES: usize = 8;
/// How many released bundles are kept per entry and DID.
const KEEP_BUNDLES: usize = 8;
/// How long a revocation or a removal waits for an answer. After it the change
/// is ended, saying that nobody confirmed it: the keys are refused either way.
pub const UNANSWERED_AFTER_SECS: i64 = 90 * 86_400;
/// The most keys a change lists (`vta/contexts/secrets/changed`).
const MAX_KEYS: usize = 64;
/// How often a row is read again when another writer changed it.
const WRITE_ATTEMPTS: u32 = 12;

/// What the VTA asked the holders to do, the `phase` of
/// `vta/contexts/secrets/changed`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum Phase {
    /// Load the new keys, not yet published, and prove it.
    Deliver,
    /// Use the new keys.
    Switch,
    /// Keep the old keys to decrypt only, until `holdUntil`.
    Retire,
    /// Destroy keys revoked for compromise.
    Revoke,
    /// Load what the bundle has now: keys were removed, or replaced under
    /// their ids, without waiting for the holder (VTI-KEY-233).
    Removed,
}

impl Phase {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Deliver => "deliver",
            Self::Switch => "switch",
            Self::Retire => "retire",
            Self::Revoke => "revoke",
            Self::Removed => "removed",
        }
    }

    /// The answer that ends it.
    pub fn gate(self) -> Gate {
        match self {
            Self::Deliver => Gate::Loaded,
            Self::Switch => Gate::Switched,
            Self::Retire => Gate::Retired,
            Self::Revoke => Gate::Revoked,
            Self::Removed => Gate::Removed,
        }
    }
}

/// A holder's answer (`HolderGate`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum Gate {
    Loaded,
    Switched,
    Retired,
    Revoked,
    /// It stopped using the keys that were removed without waiting for it.
    Removed,
}

impl Gate {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Loaded => "loaded",
            Self::Switched => "switched",
            Self::Retired => "retired",
            Self::Revoked => "revoked",
            Self::Removed => "removed",
        }
    }
}

/// Where a change stands (`HeldChangeState`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum State {
    /// It waits for the gate of its [`Phase`].
    WaitingForHolder,
    /// Every holder answered; the operation that runs it takes the next step
    /// at `next_step_after`.
    WaitingForTime,
    /// An entry of it has left the VTA, signed.
    Publishing,
    Completed,
    Aborted,
    Superseded,
}

impl State {
    pub fn is_open(self) -> bool {
        matches!(
            self,
            Self::WaitingForHolder | Self::WaitingForTime | Self::Publishing
        )
    }
}

/// A key a change adds.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AddedKey {
    /// Its id, under the DID as the holder names it.
    pub key_id: String,
    pub key_type: KeyType,
    /// Its public half, as the key's record has it.
    pub public_key: String,
    /// Whether it is a `messaging` key; else `operational`.
    pub messaging: bool,
}

/// A key a change removes or revokes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RemovedKey {
    pub key_id: String,
    pub messaging: bool,
}

/// A key id that a removal gave another key.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ReplacedKey {
    pub key_id: String,
    /// The public key the id named before, as a Multikey.
    pub former_public_key: String,
    pub messaging: bool,
}

/// Who said that a holder met a gate (`GateConfirmation`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", tag = "confirmedBy")]
pub enum ConfirmedBy {
    #[serde(rename_all = "camelCase")]
    Holder {
        /// The bundle it named.
        bundle_digest: String,
    },
    Administrator {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        did: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        reason: Option<String>,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Confirmation {
    pub gate: Gate,
    #[serde(flatten)]
    pub by: ConfirmedBy,
    /// Epoch seconds.
    pub at: i64,
    /// Whether it speaks for the `messaging` keys alone, because the holder
    /// was given no others when it answered.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub messaging_only: bool,
}

/// What an answer to one challenge must be.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
enum Expect {
    /// A signature over this nonce.
    Signature(String),
    /// The value with this SHA-256, lowercase hex.
    ValueDigest(String),
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct Challenge {
    key_id: String,
    expect: Expect,
}

/// The notices of one phase sent to one holder.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Notice {
    pub phase: Phase,
    /// Its `threadId`: the same for every attempt, and of no other notice.
    pub thread: String,
    /// Epoch seconds when it was last queued; `0` while it never was.
    pub last_at: i64,
    /// Epoch seconds when it last could not be sent; `0` if it always could.
    #[serde(default, skip_serializing_if = "is_never")]
    failed_at: i64,
    /// The `adoptBefore` it carried.
    pub adopt_before: i64,
    /// The challenges of the last few attempts, oldest first.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    challenges: Vec<Vec<Challenge>>,
}

fn is_never(at: &i64) -> bool {
    *at == 0
}

/// One holder of record of keys in the change.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ChangeHolder {
    /// Its ACL entry's `entryId`, which stays when it replaces its credential.
    pub entry: String,
    /// Whether it is given the `messaging` keys alone
    /// (`context-messaging-release`): it is told of no other key.
    #[serde(default)]
    pub messaging_only: bool,
    /// When it was found to hold the keys no longer (epoch seconds). It is not
    /// waited for; what it had not answered by then, nobody has confirmed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub left_at: Option<i64>,
    /// When it was found to be given the `messaging` keys alone, having had the
    /// others before (epoch seconds). For those it counts as one that left.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cut_down_at: Option<i64>,
    #[serde(default)]
    pub confirmations: Vec<Confirmation>,
    #[serde(default)]
    pub notices: Vec<Notice>,
    /// Whether it is on record that it did not answer a removal in time.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    silent_on_record: bool,
}

impl ChangeHolder {
    /// Whether `gate` is met for it, for every key it is given now, on
    /// anyone's word.
    pub fn has_met(&self, gate: Gate) -> bool {
        self.has_met_for(gate, self.messaging_only)
    }

    /// Whether `gate` is met for it, for its `messaging` keys or its others.
    fn has_met_for(&self, gate: Gate, messaging: bool) -> bool {
        self.confirmations
            .iter()
            .any(|c| c.gate == gate && (messaging || !c.messaging_only))
    }

    /// Its own answer at `gate`, for every key it is given now.
    fn own(&self, gate: Gate) -> Option<&Confirmation> {
        self.confirmations.iter().find(|c| {
            c.gate == gate
                && (self.messaging_only || !c.messaging_only)
                && matches!(c.by, ConfirmedBy::Holder { .. })
        })
    }

    /// Whether it had, at some time during the change, the `messaging` keys or
    /// the others.
    fn has_had(&self, messaging: bool) -> bool {
        messaging || !self.messaging_only || self.cut_down_at.is_some()
    }

    /// Whether `gate` is met for it, for every key it is given now or had
    /// during the change.
    pub fn has_met_for_all(&self, gate: Gate) -> bool {
        self.has_met_for(gate, !self.has_had(false))
    }

    /// The confirmations that speak for every key it had during the change.
    pub fn full_confirmations(&self) -> impl Iterator<Item = &Confirmation> {
        self.confirmations
            .iter()
            .filter(|c| !c.messaging_only || !self.has_had(false))
    }

    /// Whether it can still answer for them.
    fn can_answer_for(&self, messaging: bool) -> bool {
        self.left_at.is_none() && self.is_told_of(messaging)
    }

    fn is_told_of(&self, messaging: bool) -> bool {
        messaging || !self.messaging_only
    }

    fn notice(&self, phase: Phase) -> Option<&Notice> {
        self.notices.iter().find(|n| n.phase == phase)
    }
}

/// What a planned rotation publishes and when: the approved request, kept
/// because its entries are made after the request was answered.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RotationTerms {
    /// The approved plan's `previewId`, which its schedule rows carry too.
    pub rotation_id: String,
    pub role: String,
    /// The earliest switch and end of the overlap asked for, epoch seconds.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub activates_at: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub overlap_until: Option<i64>,
    pub auto_retire: bool,
    /// The successors as the approved plan minted them, for the entry that
    /// publishes them. No private half: where to derive it, as in the plan.
    #[serde(default)]
    pub successors: Vec<vta_key_roles::role_keys::PendingKey>,
    /// Why, in the initiator's words. Never published.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
}

/// A change to keys a service holds.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct HeldChange {
    pub change_id: String,
    /// The DID as its holders name it: its context's.
    pub did: String,
    pub context_id: String,
    pub phase: Phase,
    pub state: State,
    pub add: Vec<AddedKey>,
    /// The keys a planned change removes, or a revocation revoked, or a
    /// removal took out of the document.
    pub remove: Vec<RemovedKey>,
    /// A removal: the key ids that now name another key.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub replaced: Vec<ReplacedKey>,
    pub holders: Vec<ChangeHolder>,
    /// Until when the removed keys decrypt, once the removal is published.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hold_until: Option<i64>,
    /// The earliest time of the next step, where it is known.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub next_step_after: Option<i64>,
    /// A revocation or a removal: the `bundleVersion` it raised. An older bundle proves
    /// nothing about what the holder still has.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bundle_floor: Option<u64>,
    /// `None` for a revocation or a removal, published when it is opened.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub terms: Option<RotationTerms>,
    /// Whether an entry of it may have left the VTA. Never unset: whoever has
    /// a signed entry can publish it.
    #[serde(default)]
    pub let_out: bool,
    /// The version that published the new keys, once known to be published.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub published_in: Option<String>,
    /// The version that removed the old ones, likewise.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub removed_in: Option<String>,
    /// An access entry that cannot be read and may be a holder's. The change
    /// does not move on while there is one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub unread_entry: Option<String>,
    /// A revocation: the `previewId` of the plan that made it, by which it is
    /// opened once ([`open_revocation`]).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub revoked_in: Option<String>,
    pub started_by: String,
    pub started_at: i64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ended_at: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
}

impl HeldChange {
    pub fn is_revocation(&self) -> bool {
        self.phase == Phase::Revoke
    }

    /// Whether `phase` asks anything of `h`: it does not ask a holder of the
    /// messaging keys alone to load, use or destroy a signing key.
    fn concerns(&self, h: &ChangeHolder, phase: Phase) -> bool {
        match phase {
            Phase::Deliver | Phase::Switch => self.added_for(h).next().is_some(),
            Phase::Retire | Phase::Revoke => self.removed_for(h).next().is_some(),
            Phase::Removed => {
                self.removed_for(h).next().is_some() || self.replaced_for(h).next().is_some()
            }
        }
    }

    /// Whether the current phase still waits for the answer of `h`.
    fn waits_for(&self, h: &ChangeHolder) -> bool {
        h.left_at.is_none() && self.concerns(h, self.phase) && !h.has_met(self.phase.gate())
    }

    /// Whether it is an open change to `role`.
    pub fn holds_role(&self, role: &str) -> bool {
        self.state.is_open() && self.terms.as_ref().is_some_and(|t| t.role == role)
    }

    /// Whether its new keys are published, or may be, and the switch has not
    /// been asked for: `loaded` was met, and who holds the keys since is asked
    /// at the next gate.
    fn is_let_out(&self) -> bool {
        self.phase == Phase::Deliver && self.let_out
    }

    /// Whether the old keys may be removed: every holder uses the new ones.
    pub fn may_remove(&self) -> bool {
        self.phase == Phase::Switch && self.state == State::WaitingForTime
    }

    /// The keys `phase` asks about: whether it has `messaging` keys, and
    /// whether it has others.
    fn kinds(&self, phase: Phase) -> impl Iterator<Item = bool> + '_ {
        [true, false].into_iter().filter(move |m| match phase {
            Phase::Deliver | Phase::Switch => self.add.iter().any(|k| k.messaging == *m),
            Phase::Retire | Phase::Revoke => self.remove.iter().any(|k| k.messaging == *m),
            Phase::Removed => {
                self.remove.iter().any(|k| k.messaging == *m)
                    || self.replaced.iter().any(|k| k.messaging == *m)
            }
        })
    }

    /// Whether the gate of the current phase is met.
    ///
    /// It is met for the `messaging` keys and for the others separately, when
    /// everybody who holds them now has answered. If nobody does any more,
    /// nobody can say that the new ones are in use: a planned change then moves
    /// on only where the gate was met for each that had them, by its own answer
    /// or by an administrator. Once the old keys are out of the document there
    /// is nothing left to hold back.
    fn gate_met(&self) -> bool {
        if self.is_let_out() {
            return true;
        }
        let gate = self.phase.gate();
        let planned = matches!(self.phase, Phase::Deliver | Phase::Switch);
        self.kinds(self.phase).all(|m| {
            let mut now = self
                .holders
                .iter()
                .filter(|h| h.can_answer_for(m))
                .peekable();
            if planned && now.peek().is_none() {
                self.holders
                    .iter()
                    .filter(|h| h.has_had(m))
                    .all(|h| h.has_met_for(gate, m))
            } else {
                now.all(|h| h.has_met_for(gate, m))
            }
        })
    }

    /// Move on if nobody is waited for any more.
    fn settle(&mut self, now: i64) {
        if self.state != State::WaitingForHolder || self.unread_entry.is_some() || !self.gate_met()
        {
            return;
        }
        match self.phase {
            Phase::Deliver | Phase::Switch => self.state = State::WaitingForTime,
            Phase::Retire | Phase::Revoke | Phase::Removed => {
                let gate = self.phase.gate();
                let silent = |h: &&ChangeHolder| {
                    self.kinds(self.phase)
                        .any(|m| h.has_had(m) && !h.has_met_for(gate, m))
                };
                let left = self.holders.iter().filter(silent).count();
                let why = (left > 0).then(|| {
                    format!(
                        "holders that left, or were given fewer keys, without answering `{}`: \
                         {left}",
                        gate.as_str()
                    )
                });
                self.end(State::Completed, why, now);
            }
        }
    }

    /// The holder `entry` as it is now, with the keys it is given now. `None`
    /// when it can be asked no longer.
    fn holder_now(&self, entry: &str, held: &Held) -> Option<ChangeHolder> {
        let messaging_only = held.may_be_asked(entry, !self.only_tells())?;
        let mut h = self.holders.iter().find(|h| h.entry == entry)?.clone();
        h.messaging_only = messaging_only;
        h.left_at = None;
        Some(h)
    }

    /// Bring its holders up to date with who holds the keys now. Returns the
    /// entries found to have left, or to have lost keys of the change, each
    /// with whether it left.
    fn apply(&mut self, held: &Held, now: i64) -> Vec<(String, bool)> {
        let mut lost = Vec::new();
        if !self.state.is_open() {
            return lost;
        }
        let others = self
            .add
            .iter()
            .map(|k| k.messaging)
            .chain(self.remove.iter().map(|k| k.messaging))
            .chain(self.replaced.iter().map(|k| k.messaging))
            .any(|m| !m);
        self.unread_entry = None;
        for i in 0..self.holders.len() {
            let before = &self.holders[i];
            let entry = before.entry.clone();
            if before.left_at.is_none()
                && let Some(row) = held.unread(&entry)
            {
                // Neither here nor gone, as far as this VTA can tell.
                self.unread_entry = Some(row.to_string());
                continue;
            }
            let Some(mut h) = self.holder_now(&entry, held) else {
                if before.left_at.is_none() {
                    lost.push((entry, true));
                    let h = &mut self.holders[i];
                    h.left_at = Some(now);
                    // It answers nothing more.
                    h.notices.iter_mut().for_each(|n| n.challenges.clear());
                }
                continue;
            };
            if !h.messaging_only {
                h.cut_down_at = None;
            } else if !before.messaging_only && others {
                h.cut_down_at = Some(now);
                lost.push((entry, false));
            }
            self.holders[i] = h;
        }
        if matches!(self.phase, Phase::Deliver | Phase::Switch)
            && self.state == State::WaitingForTime
            && !self.gate_met()
        {
            self.state = State::WaitingForHolder;
        }
        self.settle(now);
        lost
    }

    /// Keys removed, or replaced, without waiting for their holders, under an
    /// administrator's acknowledgement.
    pub fn is_removal(&self) -> bool {
        self.phase == Phase::Removed
    }

    /// Whether it is published before it is opened, and only tells the holders:
    /// nothing waits for their answer, and it ends after
    /// [`UNANSWERED_AFTER_SECS`] without it.
    pub fn only_tells(&self) -> bool {
        self.is_revocation() || self.is_removal()
    }

    /// Whether a holder's answer is still recorded: while it is open, and for a
    /// removal also beside an administrator's word that closed it, until nobody
    /// would be asked any more (`adopted/0.3`, consumer item 5).
    fn takes_answers(&self, now: i64) -> bool {
        self.state.is_open()
            || (self.is_removal() && self.state == State::Completed && !self.is_given_up(now))
    }

    /// Whether it only tells, and was opened too long ago to ask any more.
    fn is_given_up(&self, now: i64) -> bool {
        self.only_tells() && self.started_at < now.saturating_sub(UNANSWERED_AFTER_SECS)
    }

    /// A revocation or removal that ended because a holder never answered
    /// ([`prune`]). Stored as [`State::Aborted`], which neither reaches in any
    /// other way:
    /// so the records of earlier versions are read alike, and an older version
    /// reads this one's. It is never shown as aborted, which says that nothing
    /// was published (CONVENTIONS §22.8).
    pub fn is_unanswered(&self) -> bool {
        self.only_tells() && self.state == State::Aborted
    }

    /// The holders that have not answered a removal in the time they were given,
    /// and that is not on record yet.
    pub fn silent(&self, now: i64) -> impl Iterator<Item = &str> {
        let over = self.is_removal()
            && self.state.is_open()
            && now > self.started_at.saturating_add(REVOKE_WITHIN_SECS);
        self.holders
            .iter()
            .filter(move |h| over && !h.silent_on_record && self.waits_for(h))
            .map(|h| h.entry.as_str())
    }

    /// Decided on for publishing, and not known to be published: whether an
    /// entry was signed is for its plan to say.
    pub fn may_be_unsigned(&self) -> bool {
        self.state == State::Publishing
            && self.phase == Phase::Deliver
            && self.published_in.is_none()
    }

    /// End it: nothing more is asked or accepted, so its challenges go.
    fn end(&mut self, state: State, reason: Option<String>, now: i64) {
        self.state = state;
        self.ended_at = Some(now);
        self.reason = reason;
        self.next_step_after = None;
        for n in self.holders.iter_mut().flat_map(|h| &mut h.notices) {
            n.challenges.clear();
        }
    }

    fn added_for<'a>(&'a self, h: &'a ChangeHolder) -> impl Iterator<Item = &'a AddedKey> {
        self.add.iter().filter(|k| h.is_told_of(k.messaging))
    }

    fn removed_for<'a>(&'a self, h: &'a ChangeHolder) -> impl Iterator<Item = &'a RemovedKey> {
        self.remove.iter().filter(|k| h.is_told_of(k.messaging))
    }

    fn replaced_for<'a>(&'a self, h: &'a ChangeHolder) -> impl Iterator<Item = &'a ReplacedKey> {
        self.replaced.iter().filter(|k| h.is_told_of(k.messaging))
    }
}

/// Every change kept for one DID.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(from = "StoredRow", into = "StoredRow")]
struct Row {
    changes: Vec<HeldChange>,
}

/// [`Row`] as it is stored: the removals apart, where a version that does not
/// know [`Phase::Removed`] reads past them. Among the others they would leave it
/// no change of the DID that it can read.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
struct StoredRow {
    #[serde(default)]
    changes: Vec<HeldChange>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    removals: Vec<HeldChange>,
}

impl From<StoredRow> for Row {
    fn from(stored: StoredRow) -> Self {
        let mut changes = stored.changes;
        changes.extend(stored.removals);
        Self { changes }
    }
}

impl From<Row> for StoredRow {
    fn from(row: Row) -> Self {
        let (removals, changes) = row.changes.into_iter().partition(HeldChange::is_removal);
        Self { changes, removals }
    }
}

fn changes_key(log_did: &str) -> String {
    format!("{CHANGES_PREFIX}{log_did}")
}

/// Change `log_did`'s row, compare-and-set. `change` runs again on the row as
/// another writer left it, so it decides on what is stored; `Err` writes
/// nothing.
async fn edit<T, E, F>(webvh_ks: &KeyspaceHandle, log_did: &str, mut change: F) -> Result<T, E>
where
    E: From<AppError>,
    F: FnMut(&mut Row) -> Result<T, E>,
{
    let key = changes_key(log_did);
    for attempt in 0..WRITE_ATTEMPTS {
        let raw = webvh_ks.get_raw(key.clone()).await?;
        let mut row: Row = match &raw {
            Some(bytes) => serde_json::from_slice(bytes).map_err(AppError::from)?,
            None => Row::default(),
        };
        let out = change(&mut row)?;
        let mut batch = Batch::new();
        match raw {
            Some(bytes) => batch.require_unchanged(key.clone(), bytes),
            None => batch.require_absent(key.clone()),
        };
        if row.changes.is_empty() {
            batch.remove(key.clone());
        } else {
            batch.insert(key.clone(), &row)?;
        }
        if webvh_ks.apply_batch(batch).await?.is_applied() {
            return Ok(out);
        }
        holder_record::wait_before_retry(attempt).await;
    }
    Err(AppError::Conflict(format!(
        "the key changes of {log_did} kept changing; try again"
    ))
    .into())
}

/// Every change kept for `log_did`, oldest first. An unreadable row is an
/// error, never "no change".
pub async fn changes(
    webvh_ks: &KeyspaceHandle,
    log_did: &str,
) -> Result<Vec<HeldChange>, AppError> {
    Ok(webvh_ks
        .get::<Row>(changes_key(log_did))
        .await?
        .unwrap_or_default()
        .changes)
}

/// Every DID with a change kept, and its changes. A row that cannot be read is
/// left out and logged: the others still get their notices.
pub async fn all(webvh_ks: &KeyspaceHandle) -> Result<Vec<(String, Vec<HeldChange>)>, AppError> {
    let mut out = Vec::new();
    for (key, raw) in webvh_ks.prefix_iter_raw(CHANGES_PREFIX).await? {
        let did = String::from_utf8_lossy(&key[CHANGES_PREFIX.len()..]).into_owned();
        match serde_json::from_slice::<Row>(&raw) {
            Ok(row) => out.push((did, row.changes)),
            Err(e) => {
                tracing::error!(did, error = %e, "the key changes of a DID cannot be read");
            }
        }
    }
    Ok(out)
}

fn find<'a>(row: &'a mut Row, change_id: &str) -> Result<&'a mut HeldChange, AppError> {
    row.changes
        .iter_mut()
        .find(|c| c.change_id == change_id)
        .ok_or_else(|| AppError::NotFound(format!("no key change {change_id} is kept")))
}

// ── Starting and moving a change ────────────────────────────────────────────

/// The stores a change is decided on.
#[derive(Clone, Copy)]
pub struct Stores<'a> {
    pub webvh_ks: &'a KeyspaceHandle,
    pub acl_ks: &'a KeyspaceHandle,
    /// The mediator this VTA connects through.
    pub mediator_did: Option<&'a str>,
    /// Finds whether a holder is reached only through the DID that changes.
    pub resolver: Option<&'a DIDCacheClient>,
    /// Where [`open`] says that it could not read who all the holders are.
    pub audit: Option<&'a vta_audit::SharedAuditSink>,
}

/// A removal, or a replacement under the same key id, that is published and did
/// not wait for the holders.
#[derive(Debug, Clone)]
pub struct Removal {
    /// The version that published it, by which it is opened once.
    pub version_id: String,
    pub replaced: Vec<ReplacedKey>,
    /// The `bundleVersion` it raised.
    pub bundle_version: u64,
    /// Until when its removed keys decrypt, where a hold is recorded.
    pub hold_until: Option<i64>,
}

/// A change to start.
#[derive(Debug, Clone)]
pub struct NewChange {
    /// The DID as its context names it.
    pub did: String,
    pub context_id: String,
    pub add: Vec<AddedKey>,
    pub remove: Vec<RemovedKey>,
    /// The holders that must answer, by their entries' `entryId`.
    pub holders: Vec<String>,
    pub started_by: String,
    /// The `bundleVersion` a revocation raised; `None` for a planned change.
    pub revoked_at_version: Option<u64>,
    /// What a removal is about, beside `add` and `remove`; `None` for every
    /// other change.
    pub removal: Option<Removal>,
    /// The approved rotation a planned change carries out.
    pub terms: Option<RotationTerms>,
}

/// Start a change: a planned one asks its holders to load the new keys, a
/// revocation, already published, asks them to destroy the revoked ones.
///
/// Refused for the mediator this VTA connects through (VTI-KEY-231), for a DID
/// another party changes (VTI-KEY-226), for a holder that is not one of
/// record or cannot be reached without the keys that change, and while a
/// planned change touches one of the same keys.
///
/// A revocation is different, since its keys are revoked already. Whatever
/// becomes of it here, it first takes them out of every other change
/// ([`forget_revoked`]). A holder that left is dropped; one that cannot be
/// reached is kept and waited for, so an operator sees it. With nobody to tell
/// it is returned as completed, and says so. A removal ([`NewChange::removal`])
/// is published too, and treated alike.
pub async fn open(stores: Stores<'_>, new: NewChange) -> Result<HeldChange, AppError> {
    open_as(stores, new, None).await
}

/// [`open`] for the revocation the applied plan `preview_id` made: asked again,
/// after a crash or by two passes at once, it answers the change it opened.
pub async fn open_revocation(
    stores: Stores<'_>,
    new: NewChange,
    preview_id: &str,
) -> Result<HeldChange, AppError> {
    open_as(stores, new, Some(preview_id)).await
}

async fn open_as(
    stores: Stores<'_>,
    new: NewChange,
    revoked_in: Option<&str>,
) -> Result<HeldChange, AppError> {
    let refuse = |why: String| Err(AppError::Validation(why));
    let removal = new.removal.clone();
    // Published before it is opened: a revocation, or a removal.
    let told = new.revoked_at_version.is_some() || removal.is_some();
    let change_id = format!("urn:uuid:{}", uuid::Uuid::new_v4());
    if let Some(r) = &removal
        && let Some(opened) = opened_removal(
            &changes(
                stores.webvh_ks,
                &holder_record::log_did(stores.webvh_ks, &new.did).await?,
            )
            .await?,
            &r.version_id,
        )
    {
        return Ok(opened.clone());
    }
    if new.revoked_at_version.is_some() {
        let ids: Vec<&str> = new.remove.iter().map(|k| k.key_id.as_str()).collect();
        forget_revoked(stores.webvh_ks, &new.did, &ids, &change_id).await?;
    }
    let names = holder_record::names(stores.webvh_ks, &new.did).await?;
    let log_did = holder_record::log_did(stores.webvh_ks, &new.did).await?;
    if let Some(m) = stores.mediator_did
        && names.iter().any(|n| same_identity(n, m))
    {
        return Err(AppError::Conflict(format!(
            "{} is the mediator this VTA connects through: its keys are not changed online",
            new.did
        )));
    }
    holder_record::refuse_other_owner(stores.webvh_ks, &log_did).await?;
    if new.holders.is_empty() && !told {
        return refuse("a change to held keys needs a holder to ask".into());
    }
    if new.add.len() > MAX_KEYS || new.remove.len() > MAX_KEYS {
        return refuse(format!("a change lists at most {MAX_KEYS} keys of a kind"));
    }
    let replaced = removal.as_ref().map_or(&[][..], |r| &r.replaced);
    if replaced.len() > MAX_KEYS {
        return refuse(format!("a change lists at most {MAX_KEYS} keys of a kind"));
    }
    if (told && new.remove.is_empty() && replaced.is_empty()) || (!told && new.add.is_empty()) {
        return refuse("a change to held keys names no key it is about".into());
    }
    let ids: Vec<String> = new
        .add
        .iter()
        .map(|k| k.key_id.clone())
        .chain(new.remove.iter().map(|k| k.key_id.clone()))
        .chain(replaced.iter().map(|k| k.key_id.clone()))
        .collect();
    for (i, id) in ids.iter().enumerate() {
        if id
            .split_once('#')
            .is_none_or(|(d, f)| d != new.did || f.is_empty())
        {
            return refuse(format!("{id} is not a key of {}", new.did));
        }
        if ids[..i].contains(id) {
            return refuse(format!("{id} is listed twice"));
        }
    }
    if let Some(k) = new
        .add
        .iter()
        .find(|k| !told && possession::is_signing(&k.key_type).is_none())
    {
        return refuse(format!(
            "possession of {} ({}) cannot be proved",
            k.key_id, k.key_type
        ));
    }

    let mut holders: Vec<ChangeHolder> = Vec::new();
    let held = Standing::load(stores)
        .await?
        .of(stores, &log_did, std::iter::once(new.did.as_str()))
        .await?;
    if !told {
        held.whole()?;
    }
    // A revocation or removal is published already: whoever is known is told, and it stays
    // open for whoever is not.
    let unread = held.unread.as_ref().map(|u| u.row.clone());
    for id in held.unread.iter().flat_map(|u| &u.missing) {
        holders.push(ChangeHolder {
            entry: id.clone(),
            messaging_only: false,
            left_at: None,
            cut_down_at: None,
            confirmations: Vec::new(),
            notices: Vec::new(),
            silent_on_record: false,
        });
    }
    if let Some(row) = &unread {
        tracing::warn!(did = %new.did, change = %change_id, entry = %row,
            "an access entry cannot be read and may belong to a holder of revoked or removed keys");
        if let Some(audit) = stores.audit
            && let Err(e) = vta_audit::record_with_detail(
                audit,
                UNREAD_ACTION,
                &new.started_by,
                Some(&log_did),
                "failure",
                None,
                Some(&new.context_id),
                Some(&format!("change={change_id}; unreadable={row}")),
            )
            .await
        {
            tracing::warn!(error = %e, "an unreadable access entry was not audited");
        }
    }
    for id in &new.holders {
        if holders.iter().any(|h| h.entry == *id) {
            continue;
        }
        // Only a release capability is given a key before it is published.
        let (Some(messaging_only), Some(credential)) =
            (held.may_be_asked(id, !told), held.credential(id))
        else {
            if told {
                continue;
            }
            return refuse(format!(
                "the entry {id} is not a holder of record that can be given {}'s keys",
                new.did
            ));
        };
        if let Err(why) = check_reach(stores, &names, credential).await {
            if !told {
                return refuse(why);
            }
            tracing::warn!(
                did = %new.did,
                change = %change_id,
                entry = %id,
                why,
                "a holder of keys that were revoked or removed cannot be told of it: have its \
                 operator fetch the keys again"
            );
        }
        let holder = ChangeHolder {
            entry: id.clone(),
            messaging_only,
            left_at: None,
            cut_down_at: None,
            confirmations: Vec::new(),
            notices: Vec::new(),
            silent_on_record: false,
        };
        let concerned = new
            .add
            .iter()
            .filter(|_| !told)
            .map(|k| k.messaging)
            .chain(new.remove.iter().map(|k| k.messaging))
            .chain(replaced.iter().map(|k| k.messaging))
            .any(|m| holder.is_told_of(m));
        if concerned {
            holders.push(holder);
        }
    }
    if holders.is_empty() && !told {
        return refuse("no holder holds a key of this change".into());
    }

    let now = crate::clock::now_secs();
    let mut change = HeldChange {
        change_id,
        did: new.did,
        context_id: new.context_id,
        phase: match (&removal, told) {
            (Some(_), _) => Phase::Removed,
            (None, true) => Phase::Revoke,
            (None, false) => Phase::Deliver,
        },
        state: State::WaitingForHolder,
        add: new.add,
        remove: new.remove,
        replaced: replaced.to_vec(),
        holders,
        hold_until: removal.as_ref().and_then(|r| r.hold_until),
        next_step_after: None,
        bundle_floor: removal
            .as_ref()
            .map(|r| r.bundle_version)
            .or(new.revoked_at_version),
        terms: new.terms,
        let_out: told,
        published_in: None,
        removed_in: removal.as_ref().map(|r| r.version_id.clone()),
        unread_entry: unread,
        revoked_in: revoked_in.map(str::to_owned),
        started_by: new.started_by,
        started_at: now,
        ended_at: None,
        reason: None,
    };
    if change.holders.is_empty() {
        let why = "no holder of record holds a key it revoked or removed: nobody is told";
        change.end(State::Completed, Some(why.into()), now);
    }
    // Nobody may have anything to load, where only signing keys are added and
    // every holder has the messaging keys alone.
    change.settle(now);
    let rotation = |c: &HeldChange| c.terms.as_ref().map(|t| t.rotation_id.clone());
    edit(stores.webvh_ks, &log_did, |row| {
        if revoked_in.is_some()
            && let Some(opened) = row
                .changes
                .iter()
                .find(|c| c.revoked_in.as_deref() == revoked_in)
        {
            return Ok(opened.clone());
        }
        if let Some(r) = &removal
            && let Some(opened) = opened_removal(&row.changes, &r.version_id)
        {
            return Ok(opened.clone());
        }
        // The same approved rotation again, after a crash: the change it
        // started, open or ended, never a second one.
        if let Some(id) = rotation(&change)
            && let Some(started) = row
                .changes
                .iter()
                .find(|c| rotation(c).as_ref() == Some(&id))
        {
            return Ok(started.clone());
        }
        if !told {
            if let Some(k) = change.add.iter().find(|k| is_revoked(row, &k.key_id)) {
                return Err(AppError::Conflict(format!(
                    "{} was revoked: it is never published again",
                    k.key_id
                )));
            }
            // The caller asked before (`key_roles_held::busy`); this decides
            // between two rotations started at once.
            if let Some(role) = change.terms.as_ref().map(|t| &t.role)
                && let Some(other) = row.changes.iter().find(|c| c.holds_role(role))
            {
                return Err(AppError::Conflict(format!(
                    "the key change {} of the `{role}` role of {} is still open",
                    other.change_id, change.did
                )));
            }
            for other in &row.changes {
                let theirs = other
                    .add
                    .iter()
                    .map(|k| k.key_id.as_str())
                    .chain(other.remove.iter().map(|k| k.key_id.as_str()));
                // One that only tells has nothing left to wait for: it holds up no
                // later change, however long its holder is silent.
                if other.state.is_open()
                    && !other.only_tells()
                    && theirs
                        .clone()
                        .any(|id| ids.iter().any(|new| same_key(new, id)))
                {
                    return Err(AppError::Conflict(format!(
                        "the key change {} of {} is still open",
                        other.change_id, change.did
                    )));
                }
            }
        }
        if change.is_removal() {
            forget_removed(row, &change, now);
        } else if told {
            // Again, in the write that adds it: a planned change may have been
            // opened since.
            let ids: Vec<&str> = change.remove.iter().map(|k| k.key_id.as_str()).collect();
            forget(row, &ids, &change.change_id, now);
        }
        row.changes.push(change.clone());
        Ok(change.clone())
    })
    .await
}

/// The removal published in `version_id`, if it was opened.
fn opened_removal<'a>(changes: &'a [HeldChange], version_id: &str) -> Option<&'a HeldChange> {
    changes
        .iter()
        .find(|c| c.is_removal() && c.removed_in.as_deref() == Some(version_id))
}

/// End every open planned change that adds a key `removal` took out: its keys
/// are not the document's any more. One that would only have removed such a key
/// goes on.
fn forget_removed(row: &mut Row, removal: &HeldChange, now: i64) {
    let gone = |id: &str| removal.remove.iter().any(|r| same_key(&r.key_id, id));
    for open in row
        .changes
        .iter_mut()
        .filter(|c| c.state.is_open() && !c.only_tells())
    {
        if open.add.iter().any(|k| gone(&k.key_id)) {
            let why = format!("a key it adds was removed ({})", removal.change_id);
            open.end(State::Superseded, Some(why), now);
        }
    }
}

/// Whether a revocation kept in `row` revoked `key_id`.
fn is_revoked(row: &Row, key_id: &str) -> bool {
    row.changes
        .iter()
        .filter(|c| c.is_revocation())
        .flat_map(|c| &c.remove)
        .any(|k| same_key(&k.key_id, key_id))
}

/// Take keys that were just revoked out of every open change of `did`, by the
/// revocation `by`: a planned change that adds one ends, whoever holds it and
/// whether or not anyone is told of the revocation, and no change goes on
/// naming one as a key to load or to keep.
pub async fn forget_revoked(
    webvh_ks: &KeyspaceHandle,
    did: &str,
    key_ids: &[&str],
    by: &str,
) -> Result<(), AppError> {
    let log_did = holder_record::log_did(webvh_ks, did).await?;
    let now = crate::clock::now_secs();
    edit(webvh_ks, &log_did, |row| {
        forget(row, key_ids, by, now);
        Ok(())
    })
    .await
}

fn forget(row: &mut Row, key_ids: &[&str], by: &str, now: i64) {
    let revoked = |id: &str| key_ids.iter().any(|r| same_key(r, id));
    for open in row.changes.iter_mut().filter(|c| c.state.is_open()) {
        if open.is_revocation() {
            open.add.retain(|k| !revoked(&k.key_id));
        } else if open.is_removal() {
            // The revocation's notice is the one that tells of it.
            open.add.retain(|k| !revoked(&k.key_id));
            open.remove.retain(|k| !revoked(&k.key_id));
            if open.remove.is_empty() && open.replaced.is_empty() {
                let why = format!("the keys it removed were revoked ({by})");
                open.end(State::Superseded, Some(why), now);
            }
        } else if open.add.iter().any(|k| revoked(&k.key_id)) {
            let why = format!("a key it adds was revoked ({by})");
            open.end(State::Superseded, Some(why), now);
        } else {
            // A revoked key is destroyed, never kept to decrypt.
            open.remove.retain(|k| !revoked(&k.key_id));
            open.settle(now);
        }
    }
}

/// Ask the holders for the next step of a planned change, after every one has
/// met the gate of `from`. The caller has done what comes between: published
/// the new keys and waited out the cache horizon before [`Phase::Switch`],
/// published their removal, with the hold it recorded, before
/// [`Phase::Retire`].
pub async fn next_phase(
    webvh_ks: &KeyspaceHandle,
    log_did: &str,
    change_id: &str,
    from: Phase,
    hold_until: Option<i64>,
) -> Result<HeldChange, AppError> {
    let to = match (from, hold_until) {
        (Phase::Deliver, None) => Phase::Switch,
        (Phase::Switch, Some(_)) => Phase::Retire,
        _ => {
            return Err(AppError::Internal(format!(
                "no phase follows {} this way",
                from.as_str()
            )));
        }
    };
    step(webvh_ks, log_did, change_id, (from, to), hold_until, None).await
}

/// [`next_phase`] after `version` removed the old keys of a rotation: its
/// holders are asked to destroy them once `hold_until` has passed.
pub async fn removed(
    webvh_ks: &KeyspaceHandle,
    log_did: &str,
    change_id: &str,
    version: &str,
    hold_until: i64,
) -> Result<HeldChange, AppError> {
    let phases = (Phase::Switch, Phase::Retire);
    step(
        webvh_ks,
        log_did,
        change_id,
        phases,
        Some(hold_until),
        Some(version),
    )
    .await
}

async fn step(
    webvh_ks: &KeyspaceHandle,
    log_did: &str,
    change_id: &str,
    (from, to): (Phase, Phase),
    hold_until: Option<i64>,
    removed_in: Option<&str>,
) -> Result<HeldChange, AppError> {
    edit(webvh_ks, log_did, |row| {
        let revoked = find(row, change_id)?.add.clone();
        let revoked = revoked.iter().any(|k| is_revoked(row, &k.key_id));
        let change = find(row, change_id)?;
        // A rotation is published before anyone is asked to use its keys.
        let unpublished = change.terms.is_some() && change.published_in.is_none();
        if !change.state.is_open()
            || change.phase != from
            || !change.gate_met()
            || revoked
            || unpublished
        {
            return Err(AppError::Conflict(format!(
                "the key change {change_id} is not ready for {}",
                to.as_str()
            )));
        }
        change.phase = to;
        change.state = State::WaitingForHolder;
        change.hold_until = hold_until;
        change.next_step_after = None;
        if let Some(version) = removed_in {
            change.removed_in = Some(version.to_string());
        }
        change.settle(crate::clock::now_secs());
        Ok(change.clone())
    })
    .await
}

/// Bring the holders `change_id` waits for up to date before it takes a step
/// that needs them all (VTI-KEY-229): one that took the keys since is asked
/// too, and one that left is no longer waited for (VTI-CTX-032). `true` when
/// the change now waits for somebody; and who was found to have lost its keys,
/// for the caller to audit.
pub async fn sync_holders(
    stores: Stores<'_>,
    log_did: &str,
    change_id: &str,
) -> Result<(bool, Vec<Left>), AppError> {
    let kept = changes(stores.webvh_ks, log_did).await?;
    let held = Standing::load(stores)
        .await?
        .of(stores, log_did, kept.iter().map(|c| c.did.as_str()))
        .await?;
    held.whole()?;
    let now = crate::clock::now_secs();
    edit(stores.webvh_ks, log_did, |row| {
        let change = find(row, change_id)?;
        if !matches!(change.phase, Phase::Deliver | Phase::Switch) || change.is_let_out() {
            return Ok((false, Vec::new()));
        }
        for (entry, messaging_only) in held.askable() {
            let holder = ChangeHolder {
                entry,
                messaging_only,
                left_at: None,
                cut_down_at: None,
                confirmations: Vec::new(),
                notices: Vec::new(),
                silent_on_record: false,
            };
            let told = change.added_for(&holder).next().is_some()
                || change.removed_for(&holder).next().is_some();
            if told && change.holders.iter().all(|h| h.entry != holder.entry) {
                change.holders.push(holder);
            }
        }
        let left = lost(change, &held, now);
        Ok((!change.gate_met(), left))
    })
    .await
}

/// Whether an open change of `log_did` adds the key `key_id`: only then is an
/// unpublished key a holder's to take.
pub async fn is_delivering(
    webvh_ks: &KeyspaceHandle,
    log_did: &str,
    key_id: &str,
) -> Result<bool, AppError> {
    let fragment = |id: &str| id.split_once('#').map(|(_, f)| f.to_string());
    let wanted = fragment(key_id);
    Ok(changes(webvh_ks, log_did).await?.iter().any(|c| {
        c.state.is_open() && wanted.is_some() && c.add.iter().any(|k| fragment(&k.key_id) == wanted)
    }))
}

/// Take the one decision between publishing `change_id` and ending it
/// (CONVENTIONS §22.8): from here it counts as published, so [`abort`] refuses
/// it unless its caller found that no entry was signed, and after an abort this
/// refuses. Made before the entry is signed.
/// Asking again while it is `publishing` is how an interrupted one resumes.
pub async fn begin_publish(
    webvh_ks: &KeyspaceHandle,
    log_did: &str,
    change_id: &str,
) -> Result<HeldChange, AppError> {
    edit(webvh_ks, log_did, |row| {
        let added = find(row, change_id)?.add.clone();
        if let Some(k) = added.iter().find(|k| is_revoked(row, &k.key_id)) {
            return Err(AppError::Conflict(format!(
                "{} was revoked: it is never published",
                k.key_id
            )));
        }
        let change = find(row, change_id)?;
        if !change.state.is_open()
            || change.phase != Phase::Deliver
            || change.published_in.is_some()
            || !change.gate_met()
        {
            return Err(AppError::Conflict(format!(
                "the key change {change_id} is not ready to be published"
            )));
        }
        change.state = State::Publishing;
        change.let_out = true;
        Ok(change.clone())
    })
    .await
}

/// Record that `version` published the new keys. The holders are asked to
/// switch at `switch_at`, no earlier than that version's cache horizon.
pub async fn published(
    webvh_ks: &KeyspaceHandle,
    log_did: &str,
    change_id: &str,
    version: &str,
    switch_at: i64,
) -> Result<HeldChange, AppError> {
    edit(webvh_ks, log_did, |row| {
        let change = find(row, change_id)?;
        // A revocation may have ended it while its entry was on its way; the
        // version is still where its keys were published.
        if change.published_in.is_none() {
            change.published_in = Some(version.to_string());
            if change.state == State::Publishing {
                change.state = State::WaitingForTime;
                change.next_step_after = Some(switch_at);
            }
        }
        Ok(change.clone())
    })
    .await
}

/// Why an administrator's step on a change is refused.
#[derive(Debug)]
#[non_exhaustive]
pub enum StepRefusal {
    /// No such change of this DID is kept.
    Unknown,
    /// It does not wait for that holder at that gate.
    NotWaiting,
    /// An entry of it is published, or may be.
    AlreadyPublished(State),
    Failed(AppError),
}

impl From<AppError> for StepRefusal {
    fn from(e: AppError) -> Self {
        Self::Failed(e)
    }
}

/// End `change_id` at an administrator's request, while nothing of it can have
/// been published. The caller destroys the new keys afterwards; until it has,
/// they are staged and in no document.
///
/// `unsigned` is the caller's finding, under the identity's update lock, that
/// no entry of the change was ever signed: only then may one that was about to
/// be published still be ended (CONVENTIONS §22.8: it is published from the
/// moment an entry leaves the VTA signed).
pub async fn abort(
    webvh_ks: &KeyspaceHandle,
    log_did: &str,
    change_id: &str,
    reason: Option<&str>,
    unsigned: bool,
) -> Result<HeldChange, StepRefusal> {
    edit(webvh_ks, log_did, |row| {
        let change = row
            .changes
            .iter_mut()
            .find(|c| c.change_id == change_id)
            .ok_or(StepRefusal::Unknown)?;
        if change.let_out && !(unsigned && change.may_be_unsigned()) {
            return Err(StepRefusal::AlreadyPublished(change.state));
        }
        // Ended before anything left the VTA, by this or by a revocation.
        if !change.state.is_open() {
            return Ok(change.clone());
        }
        change.let_out = false;
        change.end(
            State::Aborted,
            reason.map(str::to_string),
            crate::clock::now_secs(),
        );
        Ok(change.clone())
    })
    .await
}

/// An administrator's word for one holder at one gate.
#[derive(Debug, Clone, Copy)]
pub struct Advance<'a> {
    pub change_id: &'a str,
    /// The holder's `entryId`.
    pub entry: &'a str,
    pub gate: Gate,
    /// The administrator; `None` for the offline command.
    pub by: Option<&'a str>,
    pub reason: Option<&'a str>,
}

/// Record `a` in place of the holder's answer (CONVENTIONS §22.8), as the
/// administrator's and never as a proof. It opens no later step early: each
/// still waits for its own time. A gate met already stays as it was met. The
/// caller has checked who asks, and audited it.
pub async fn advance(
    webvh_ks: &KeyspaceHandle,
    log_did: &str,
    a: Advance<'_>,
) -> Result<HeldChange, StepRefusal> {
    let now = crate::clock::now_secs();
    edit(webvh_ks, log_did, |row| {
        let change = row
            .changes
            .iter_mut()
            .find(|c| c.change_id == a.change_id)
            .ok_or(StepRefusal::Unknown)?;
        let waiting = change.state == State::WaitingForHolder && change.phase.gate() == a.gate;
        let holder = change
            .holders
            .iter_mut()
            .find(|h| h.entry == a.entry)
            .ok_or(StepRefusal::NotWaiting)?;
        if holder.has_met_for_all(a.gate) {
            return Ok(change.clone());
        }
        if !waiting {
            return Err(StepRefusal::NotWaiting);
        }
        holder.confirmations.push(Confirmation {
            gate: a.gate,
            by: ConfirmedBy::Administrator {
                did: a.by.map(str::to_string),
                reason: a.reason.map(str::to_string),
            },
            at: now,
            // For every key it had, those it lost since included.
            messaging_only: !holder.has_had(false),
        });
        change.settle(now);
        Ok(change.clone())
    })
    .await
}

/// That `entry` did not answer the removal `change_id` in time is on record.
pub async fn note_silent(
    webvh_ks: &KeyspaceHandle,
    log_did: &str,
    change_id: &str,
    entry: &str,
) -> Result<(), AppError> {
    edit(webvh_ks, log_did, |row| {
        let change = find(row, change_id)?;
        for h in change.holders.iter_mut().filter(|h| h.entry == entry) {
            h.silent_on_record = true;
        }
        Ok(())
    })
    .await
}

/// End an open change that will not be finished.
pub async fn end(
    webvh_ks: &KeyspaceHandle,
    log_did: &str,
    change_id: &str,
    state: State,
    reason: &str,
) -> Result<HeldChange, AppError> {
    if state.is_open() {
        return Err(AppError::Internal("a change ends in an ended state".into()));
    }
    edit(webvh_ks, log_did, |row| {
        let change = find(row, change_id)?;
        if !change.state.is_open() {
            return Err(AppError::Conflict(format!(
                "the key change {change_id} has already ended"
            )));
        }
        change.end(state, Some(reason.to_string()), crate::clock::now_secs());
        Ok(change.clone())
    })
    .await
}

/// Drop what is kept no longer: changes that ended more than
/// [`KEEP_ENDED_SECS`] ago, everything of a DID this VTA no longer has, and
/// the bundles recorded for an entry that is gone. A revocation or
/// removal nobody answered within [`UNANSWERED_AFTER_SECS`] ends here, and is answered with
/// its log DID, for the caller to audit ([`UNANSWERED_ACTION`]).
pub async fn prune(
    webvh_ks: &KeyspaceHandle,
    acl_ks: &KeyspaceHandle,
) -> Result<Vec<(String, HeldChange)>, AppError> {
    let mut given_up = Vec::new();
    let now = crate::clock::now_secs();
    let oldest = now - KEEP_ENDED_SECS;
    let unanswered = |c: &HeldChange| c.state.is_open() && c.is_given_up(now);
    for (did, changes) in all(webvh_ks).await? {
        let gone = crate::webvh_store::get_did(webvh_ks, &did).await?.is_none();
        let stale = |c: &HeldChange| {
            gone || (c.ended_at.is_some_and(|at| at < oldest) && !c.takes_answers(now))
        };
        if changes.iter().any(|c| stale(c) || unanswered(c)) {
            let ended = edit::<_, AppError, _>(webvh_ks, &did, |row| {
                let mut ended = Vec::new();
                row.changes.retain(|c| !stale(c));
                for c in row.changes.iter_mut().filter(|c| unanswered(c)) {
                    tracing::warn!(
                        did,
                        change = %c.change_id,
                        "not every holder answered that it gave up keys that were revoked or \
                         removed; no longer asked"
                    );
                    let why = match c.is_removal() {
                        true => "not every holder confirmed that it stopped using the keys",
                        false => "not every holder confirmed that it destroyed the revoked keys",
                    };
                    c.end(State::Aborted, Some(why.into()), now);
                    ended.push(c.clone());
                }
                Ok(ended)
            })
            .await?;
            given_up.extend(ended.into_iter().map(|c| (did.clone(), c)));
        }
    }
    let bundles = webvh_ks.prefix_keys(BUNDLES_PREFIX).await?;
    if bundles.is_empty() {
        return Ok(given_up);
    }
    let mut entries = std::collections::BTreeSet::new();
    for (_, raw) in acl_ks.prefix_iter_raw("acl:").await? {
        // An unreadable entry could be the one a row is of: remove nothing.
        let entry: vti_common::acl::AclEntry = serde_json::from_slice(&raw)?;
        entries.extend(entry.entry_id);
    }
    for key in bundles {
        let name = String::from_utf8_lossy(&key[BUNDLES_PREFIX.len()..]).into_owned();
        let (did, entry) = name.rsplit_once('\0').unwrap_or_default();
        if !entries.contains(entry) || crate::webvh_store::get_did(webvh_ks, did).await?.is_none() {
            webvh_ks.remove(key).await?;
        }
    }
    Ok(given_up)
}

// ── Holders ─────────────────────────────────────────────────────────────────

/// How an entry holds a DID's keys now.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum HeldAs {
    /// Under a release capability: it is given staged and retiring keys too.
    Released { messaging_only: bool },
    /// Any other way: it is given active keys alone.
    Export,
}

/// Every ACL entry and holder's row, read once for all the changes decided on
/// together.
struct Standing {
    entries: Vec<AclEntry>,
    /// The first ACL row that could not be read, by its credential.
    unreadable: Option<String>,
    holders: Vec<SecretsHolder>,
}

impl Standing {
    async fn load(stores: Stores<'_>) -> Result<Self, AppError> {
        let mut entries = Vec::new();
        let mut unreadable = None;
        for (key, raw) in stores.acl_ks.prefix_iter_raw("acl:").await? {
            match serde_json::from_slice(&raw) {
                Ok(entry) => entries.push(entry),
                Err(_) => {
                    let key = String::from_utf8_lossy(&key);
                    let did = key.strip_prefix("acl:").unwrap_or(&key);
                    unreadable.get_or_insert(did.to_string());
                }
            }
        }
        Ok(Self {
            entries,
            unreadable,
            holders: vti_common::acl::list_secrets_holders(stores.acl_ks).await?,
        })
    }

    /// Who holds the keys of `log_did` now, which its changes call `dids`.
    ///
    /// Where an ACL row cannot be read, a holder whose entry is not found may be
    /// that row's: [`Held::unread`], and never one that left.
    async fn of<'a>(
        &self,
        stores: Stores<'_>,
        log_did: &str,
        dids: impl Iterator<Item = &'a str>,
    ) -> Result<Held, AppError> {
        let mut names = holder_record::names(stores.webvh_ks, log_did).await?;
        names.extend(dids.map(str::to_owned));
        let taken = holder_record::row(stores.webvh_ks, log_did).await?.taken;
        let found = |id: &str| {
            self.entries
                .iter()
                .any(|e| e.entry_id.as_deref() == Some(id))
        };
        let mut missing: Vec<String> = Vec::new();
        for id in self
            .holders
            .iter()
            .filter(|h| names.contains(&h.did))
            .map(|h| &h.entry)
            .chain(taken.iter().filter_map(|t| t.entry.as_ref()))
        {
            if !found(id) && !missing.contains(id) {
                missing.push(id.clone());
            }
        }
        let unread = self
            .unreadable
            .clone()
            .filter(|_| !missing.is_empty())
            .map(|row| Unread {
                row,
                did: log_did.to_string(),
                missing: missing.clone(),
            });
        let now = u64::try_from(crate::clock::now_secs()).unwrap_or_default();
        let mut held = BTreeMap::new();
        let mut expired = Vec::new();
        for e in &self.entries {
            let Some(id) = &e.entry_id else { continue };
            let has = |c| e.capabilities.contains(&c);
            let recorded = self
                .holders
                .iter()
                .any(|h| h.entry == *id && names.contains(&h.did));
            let kind = if recorded && has(Capability::ContextSecretsRelease) {
                HeldAs::Released {
                    messaging_only: false,
                }
            } else if recorded && has(Capability::ContextMessagingRelease) {
                HeldAs::Released {
                    messaging_only: true,
                }
            } else if taken.iter().any(|t| t.entry.as_deref() == Some(id)) {
                HeldAs::Export
            } else {
                continue;
            };
            // An expired credential can neither fetch nor answer.
            if e.expires_at.is_some_and(|at| at <= now) {
                expired.push((id.clone(), kind));
                continue;
            }
            held.insert(id.clone(), (e.did.clone(), kind));
        }
        Ok(Held {
            held,
            expired,
            taken,
            gone: missing,
            unread,
        })
    }
}

/// Who holds one DID's keys, by `entryId`: its credential, and how.
struct Held {
    held: BTreeMap<String, (String, HeldAs)>,
    /// The entries that would hold them but have expired.
    expired: Vec<(String, HeldAs)>,
    /// Who took all the keys other than under a release capability.
    taken: Vec<holder_record::Taken>,
    /// The recorded holders whose entry was not found.
    gone: Vec<String>,
    unread: Option<Unread>,
}

/// An access entry that cannot be read, and the recorded holders of a DID whose
/// entries were not found, any of which it may be.
struct Unread {
    /// The credential it is kept under.
    row: String,
    did: String,
    missing: Vec<String>,
}

impl Held {
    /// The unreadable entry that may be `entry`'s.
    fn unread(&self, entry: &str) -> Option<&str> {
        let u = self.unread.as_ref()?;
        u.missing.iter().any(|m| m == entry).then_some(&u.row)
    }

    /// Refuse to go on where it is not known who all the holders are.
    fn whole(&self) -> Result<(), AppError> {
        match &self.unread {
            None => Ok(()),
            Some(u) => Err(AppError::Internal(format!(
                "the access entry of {} cannot be read, and {}, which holds the keys of {}, is \
                 not found: who holds them is not known",
                u.row,
                u.missing.join(", "),
                u.did
            ))),
        }
    }

    fn credential(&self, entry: &str) -> Option<&str> {
        self.held.get(entry).map(|(did, _)| did.as_str())
    }

    /// Every entry a planned change can ask, and whether it is given the
    /// messaging keys alone.
    fn askable(&self) -> impl Iterator<Item = (String, bool)> + '_ {
        self.held
            .keys()
            .filter_map(|e| Some((e.clone(), self.may_be_asked(e, true)?)))
    }

    /// Whether `entry` can be asked to take part in a change, and if so whether
    /// it is given the messaging keys alone. Only a release capability is given
    /// a key before it is published, so a planned change asks no other.
    fn may_be_asked(&self, entry: &str, planned: bool) -> Option<bool> {
        match self.held.get(entry)?.1 {
            HeldAs::Released { messaging_only } => Some(messaging_only),
            HeldAs::Export => (!planned).then_some(false),
        }
    }
}

/// A holder found to hold a DID's keys, or some of them, no longer, while a
/// change was open.
#[derive(Debug, Clone)]
pub struct Left {
    pub did: String,
    pub context_id: String,
    pub change_id: String,
    pub entry: String,
    /// Whether it has none of the DID's keys any more; else it is given the
    /// `messaging` keys alone.
    pub entirely: bool,
}

impl Left {
    /// What the audit row says of it ([`LEFT_ACTION`]).
    pub fn detail(&self) -> String {
        format!(
            "change={}; entry={}; lost={}",
            self.change_id,
            self.entry,
            if self.entirely {
                "all"
            } else {
                "all but messaging"
            }
        )
    }
}

/// Every DID with an open change, its holders brought up to date with who
/// holds the keys now, and the holders found to have left. A DID that cannot
/// be read is left out and logged.
pub async fn refresh(
    stores: Stores<'_>,
) -> Result<(Vec<(String, Vec<HeldChange>)>, Vec<Left>), AppError> {
    let mut kept = all(stores.webvh_ks).await?;
    kept.retain(|(_, changes)| changes.iter().any(|c| c.state.is_open()));
    let mut left = Vec::new();
    if kept.is_empty() {
        return Ok((kept, left));
    }
    let standing = Standing::load(stores).await?;
    let mut out = Vec::new();
    for (did, changes) in kept {
        match refresh_one(stores, &standing, &did, changes).await {
            Ok((changes, gone)) => {
                left.extend(gone);
                out.push((did, changes));
            }
            Err(e) => tracing::warn!(did, error = %e, "the holders of a DID were not read"),
        }
    }
    Ok((out, left))
}

/// [`HeldChange::apply`], with what is audited of it.
fn lost(c: &mut HeldChange, held: &Held, now: i64) -> Vec<Left> {
    c.apply(held, now)
        .into_iter()
        .map(|(entry, entirely)| Left {
            did: c.did.clone(),
            context_id: c.context_id.clone(),
            change_id: c.change_id.clone(),
            entry,
            entirely,
        })
        .collect()
}

async fn refresh_one(
    stores: Stores<'_>,
    standing: &Standing,
    did: &str,
    changes: Vec<HeldChange>,
) -> Result<(Vec<HeldChange>, Vec<Left>), AppError> {
    let named = changes.iter().map(|c| c.did.as_str());
    let held = standing.of(stores, did, named).await?;
    let now = crate::clock::now_secs();
    let apply = |changes: &mut [HeldChange]| -> Vec<Left> {
        changes
            .iter_mut()
            .flat_map(|c| lost(c, &held, now))
            .collect()
    };
    let mut fresh = changes.clone();
    apply(&mut fresh);
    if fresh == changes {
        return Ok((changes, Vec::new()));
    }
    edit(stores.webvh_ks, did, |row| {
        let left = apply(&mut row.changes);
        Ok((row.changes.clone(), left))
    })
    .await
}

/// Whether `credential` can be told of a change to the keys of the DID known by
/// `names`: a notice must not depend on the keys it is about. `Err` says why
/// not. A credential that cannot be resolved now is not refused.
pub async fn check_reach(
    stores: Stores<'_>,
    names: &[String],
    credential: &str,
) -> Result<(), String> {
    let same = |other: &str| names.iter().any(|n| same_identity(n, other));
    let did = &names[0];
    if same(credential) {
        return Err(format!(
            "{did} cannot be told about its own keys: its holder's credential must be another DID"
        ));
    }
    // A holder that is reached through the DID (its own mediator, say) would
    // lose the notice with the old keys.
    if let Some(resolver) = stores.resolver
        && let Ok(resolved) = resolver.resolve(credential).await
        && let Ok(document) = serde_json::to_value(&resolved.doc)
        && document.get("service").is_some_and(|s| mentions(s, &same))
    {
        return Err(format!(
            "{credential} is reached through {did}, whose keys the notice is about; give it \
             another mediator"
        ));
    }
    Ok(())
}

/// Whether a string in `v` satisfies `is`.
fn mentions(v: &serde_json::Value, is: &impl Fn(&str) -> bool) -> bool {
    use serde_json::Value;
    match v {
        Value::String(s) => is(s),
        Value::Array(a) => a.iter().any(|v| mentions(v, is)),
        Value::Object(o) => o.values().any(|v| mentions(v, is)),
        _ => false,
    }
}

/// The entries that hold `did`'s keys under a release capability now, and
/// whether each is given the `messaging` keys alone: those that can be asked
/// to take part in a change.
pub async fn askable_holders(
    stores: Stores<'_>,
    did: &str,
) -> Result<Vec<(String, bool)>, AppError> {
    let log_did = holder_record::log_did(stores.webvh_ks, did).await?;
    let held = Standing::load(stores)
        .await?
        .of(stores, &log_did, std::iter::once(did))
        .await?;
    held.whole()?;
    Ok(held.askable().collect())
}

/// The entries that hold `did`'s keys now, however they got them: those a
/// revocation tells. An entry that cannot be read is [`open`]'s to name.
pub async fn known_holders(stores: Stores<'_>, did: &str) -> Result<Vec<String>, AppError> {
    let log_did = holder_record::log_did(stores.webvh_ks, did).await?;
    let held = Standing::load(stores)
        .await?
        .of(stores, &log_did, std::iter::once(did))
        .await?;
    Ok(held.held.into_keys().collect())
}

/// Whom a revocation's notice goes to, and who is on record for the DID's keys
/// and gets none.
#[derive(Debug, Default)]
pub struct Audience {
    /// The entries it is to be sent to.
    pub to_tell: Vec<String>,
    /// Who may have the keys and cannot be told, by entry where one is known,
    /// and why.
    pub cannot: Vec<(String, String)>,
    /// Whether an entry holds other keys of the DID and never had these.
    pub others: bool,
}

/// The [`Audience`] of `change`, a revocation just opened, as it is now.
pub async fn audience(stores: Stores<'_>, change: &HeldChange) -> Result<Audience, AppError> {
    let names = holder_record::names(stores.webvh_ks, &change.did).await?;
    let log_did = holder_record::log_did(stores.webvh_ks, &change.did).await?;
    let held = Standing::load(stores)
        .await?
        .of(stores, &log_did, std::iter::once(change.did.as_str()))
        .await?;
    let mut out = Audience::default();
    for h in change.holders.iter().filter(|h| h.left_at.is_none()) {
        match held.credential(&h.entry) {
            Some(credential) => match check_reach(stores, &names, credential).await {
                Ok(()) => out.to_tell.push(h.entry.clone()),
                Err(why) => out.cannot.push((h.entry.clone(), why)),
            },
            None if held.unread(&h.entry).is_some() => out.cannot.push((
                h.entry.clone(),
                "its access entry cannot be read; it is told once that is repaired".into(),
            )),
            None => {}
        }
    }
    let asked = |entry: &str| change.holders.iter().any(|h| h.entry == entry);
    let messaging = change.remove.iter().any(|k| k.messaging);
    for (entry, kind) in &held.expired {
        if asked(entry) {
            continue;
        }
        let messaging_only = HeldAs::Released {
            messaging_only: true,
        };
        if messaging
            || *kind != messaging_only
            || may_have_had(stores.webvh_ks, &log_did, &held, entry, change).await?
        {
            out.cannot.push((
                entry.clone(),
                "its access entry has expired; if that is renewed it is not told of this, and \
                 loses the keys when it next fetches"
                    .into(),
            ));
        } else {
            out.others = true;
        }
    }
    for entry in held.held.keys().filter(|e| !asked(e)) {
        if may_have_had(stores.webvh_ks, &log_did, &held, entry, change).await? {
            out.cannot.push((
                entry.clone(),
                "it may still have these keys, but is told of messaging keys alone now".into(),
            ));
        } else {
            out.others = true;
        }
    }
    let nobody = |through: &str| {
        format!("it took the keys{through}, and there is no access entry for it now")
    };
    for entry in &held.gone {
        if held.unread(entry).is_some() {
            if !asked(entry) {
                let why = "its access entry cannot be read".to_string();
                out.cannot.push((entry.clone(), why));
            }
            continue;
        }
        let taken = held
            .taken
            .iter()
            .find(|t| t.entry.as_ref() == Some(entry))
            .map(|t| format!(" ({})", t.through));
        out.cannot
            .push((entry.clone(), nobody(&taken.unwrap_or_default())));
    }
    for t in held.taken.iter().filter(|t| t.entry.is_none()) {
        let who = t.credential.as_deref().unwrap_or("unnamed");
        out.cannot
            .push((who.to_string(), nobody(&format!(" ({})", t.through))));
    }
    Ok(out)
}

/// Whether `entry` may have a key `change` removes: a bundle on record as
/// released to it has one, or the record does not show every bundle it had. It
/// does not where the row is missing or cannot be read (the bundles before it
/// were not recorded), where it is full (older ones were dropped), and for one
/// that took the keys another way.
async fn may_have_had(
    webvh_ks: &KeyspaceHandle,
    log_did: &str,
    held: &Held,
    entry: &str,
    change: &HeldChange,
) -> Result<bool, AppError> {
    if held.taken.iter().any(|t| t.entry.as_deref() == Some(entry)) {
        return Ok(true);
    }
    let Some(raw) = webvh_ks.get_raw(bundles_key(log_did, entry)).await? else {
        return Ok(true);
    };
    let Ok(bundles) = serde_json::from_slice::<Vec<ReleasedBundle>>(&raw) else {
        return Ok(true);
    };
    let has = |b: &ReleasedBundle| {
        let mut gone = change.remove.iter();
        gone.any(|k| b.keys.contains_key(fragment(&k.key_id)))
    };
    Ok(bundles.len() >= KEEP_BUNDLES || bundles.iter().any(has))
}

/// The current credential of the entry `id`; `None` when it is gone.
pub async fn credential_of(acl_ks: &KeyspaceHandle, id: &str) -> Result<Option<String>, AppError> {
    Ok(vti_common::acl::list_acl_entries(acl_ks)
        .await?
        .into_iter()
        .find(|e| e.entry_id.as_deref() == Some(id))
        .map(|e| e.did))
}

// ── Released bundles ────────────────────────────────────────────────────────

/// A bundle released to an entry: what an answer's `bundleDigest` is checked
/// against. Key ids by fragment, since a DID has more than one name.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct ReleasedBundle {
    digest: String,
    version: u64,
    /// The `state` of each key.
    keys: BTreeMap<String, String>,
}

fn bundles_key(log_did: &str, entry: &str) -> String {
    format!("{BUNDLES_PREFIX}{log_did}\0{entry}")
}

fn fragment(key_id: &str) -> &str {
    key_id.rsplit_once('#').map_or(key_id, |(_, f)| f)
}

fn same_key(a: &str, b: &str) -> bool {
    fragment(a) == fragment(b)
}

/// Record that the bundle `digest`, at `version`, holding `keys` in their
/// states, is released to `entry`. Written before the bundle leaves.
pub async fn record_released(
    webvh_ks: &KeyspaceHandle,
    did: &str,
    entry: &str,
    digest: &str,
    version: u64,
    keys: &[(String, &'static str)],
) -> Result<(), AppError> {
    let log_did = holder_record::log_did(webvh_ks, did).await?;
    let key = bundles_key(&log_did, entry);
    let bundle = ReleasedBundle {
        digest: digest.to_string(),
        version,
        keys: keys
            .iter()
            .map(|(id, state)| (fragment(id).to_string(), (*state).to_string()))
            .collect(),
    };
    for attempt in 0..WRITE_ATTEMPTS {
        let raw = webvh_ks.get_raw(key.clone()).await?;
        // An unreadable row holds nothing an answer could be checked against.
        let mut bundles: Vec<ReleasedBundle> = raw
            .as_deref()
            .and_then(|r| serde_json::from_slice(r).ok())
            .unwrap_or_default();
        if bundles.last() == Some(&bundle) {
            return Ok(());
        }
        bundles.retain(|b| b.digest != bundle.digest);
        bundles.push(bundle.clone());
        let excess = bundles.len().saturating_sub(KEEP_BUNDLES);
        bundles.drain(..excess);
        let mut batch = Batch::new();
        match raw {
            Some(bytes) => batch.require_unchanged(key.clone(), bytes),
            None => batch.require_absent(key.clone()),
        };
        batch.insert(key.clone(), &bundles)?;
        if webvh_ks.apply_batch(batch).await?.is_applied() {
            return Ok(());
        }
        holder_record::wait_before_retry(attempt).await;
    }
    Err(AppError::Conflict(format!(
        "the bundles released of {did} kept changing; try again"
    )))
}

/// Whether `bundle` holds the keys of `gate` in the states it needs.
fn bundle_fits(
    change: &HeldChange,
    holder: &ChangeHolder,
    gate: Gate,
    bundle: &ReleasedBundle,
) -> bool {
    let state = |id: &str| bundle.keys.get(fragment(id)).map(String::as_str);
    let added = |ok: &[&str]| {
        change
            .added_for(holder)
            .all(|k| state(&k.key_id).is_some_and(|s| ok.contains(&s)))
    };
    match gate {
        Gate::Loaded => added(&["staged", "active"]),
        Gate::Switched => added(&["active"]),
        Gate::Retired => {
            added(&["active"])
                && change
                    .removed_for(holder)
                    .all(|k| matches!(state(&k.key_id), None | Some("retiring")))
        }
        // Not whether it has a replacement: that key may be retired or revoked
        // itself before the holder answers.
        Gate::Revoked => {
            change.bundle_floor.is_none_or(|v| bundle.version >= v)
                && change.remove.iter().all(|k| state(&k.key_id).is_none())
        }
        // The bundle decides, never the notice: a key it names may have come
        // back since.
        Gate::Removed => change.bundle_floor.is_none_or(|v| bundle.version >= v),
    }
}

// ── Notices ─────────────────────────────────────────────────────────────────

/// A notice to send: the payload of `vta/contexts/secrets/changed/0.2`, or of
/// 0.3 for a removal, which 0.2 has no phase for, and
/// where it goes.
#[derive(Debug, Clone)]
pub struct Outgoing {
    pub recipient: String,
    pub thread: String,
    pub payload: serde_json::Value,
}

/// Whether `holder` still owes the answer the notice of `phase` asked for.
fn owes(change: &HeldChange, holder: &ChangeHolder, phase: Phase) -> bool {
    change.state == State::WaitingForHolder && change.phase == phase && change.waits_for(holder)
}

/// Whether the notice of `thread` is still to be sent to `recipient`: its
/// answer is still owed, and `recipient` still holds the keys.
/// `None` when no change kept has such a notice.
pub async fn still_owed(
    stores: Stores<'_>,
    did: &str,
    thread: &str,
    recipient: &str,
) -> Result<Option<bool>, AppError> {
    let log_did = holder_record::log_did(stores.webvh_ks, did).await?;
    for change in changes(stores.webvh_ks, &log_did).await? {
        let of = |n: &Notice| n.thread == thread;
        let Some((entry, phase)) = change.holders.iter().find_map(|h| {
            let n = h.notices.iter().find(|n| of(n))?;
            Some((h.entry.clone(), n.phase))
        }) else {
            continue;
        };
        let held = Standing::load(stores)
            .await?
            .of(stores, &log_did, std::iter::once(did))
            .await?;
        return Ok(Some(
            change
                .holder_now(&entry, &held)
                .is_some_and(|h| owes(&change, &h, phase))
                && held.credential(&entry) == Some(recipient),
        ));
    }
    Ok(None)
}

/// The notices due now and not in `in_flight`: `(log DID, change, entry)`.
pub fn due(
    log_did: &str,
    changes: &[HeldChange],
    in_flight: &std::collections::HashSet<String>,
    now: i64,
) -> Vec<(String, String, String)> {
    let mut out = Vec::new();
    for c in changes {
        for h in &c.holders {
            if !owes(c, h, c.phase) {
                continue;
            }
            let wait = h.notice(c.phase).is_some_and(|n| {
                let last = n.last_at.max(n.failed_at);
                in_flight.contains(&n.thread) || now.saturating_sub(last) < NOTICE_GAP_SECS
            });
            if !wait {
                out.push((log_did.to_string(), c.change_id.clone(), h.entry.clone()));
            }
        }
    }
    out
}

/// Make the notice of `change_id`'s current phase for `entry`, with fresh
/// challenges, and record them before it is sent. `None` when the holder owes
/// no answer, or no longer holds the keys. Until [`noted`] says what became of
/// it, it is due: a stop in between delays nothing.
pub async fn make_notice(
    stores: Stores<'_>,
    log_did: &str,
    change_id: &str,
    entry: &str,
) -> Result<Option<Outgoing>, AppError> {
    let kept = changes(stores.webvh_ks, log_did).await?;
    let held = Standing::load(stores)
        .await?
        .of(stores, log_did, kept.iter().map(|c| c.did.as_str()))
        .await?;
    let now = crate::clock::now_secs();
    edit(stores.webvh_ks, log_did, |row| {
        let change = find(row, change_id)?;
        // What it holds now decides what it is told, not what it held when the
        // change was opened.
        let Some(recipient) = held.credential(entry) else {
            return Ok(None);
        };
        let phase = change.phase;
        let Some(holder) = change
            .holder_now(entry, &held)
            .filter(|h| owes(change, h, phase))
        else {
            return Ok(None);
        };
        let holder = &holder;
        let (issued, wire) = if phase == Phase::Deliver {
            challenge(change, holder)?
        } else {
            (Vec::new(), Vec::new())
        };
        let adopt_before = now
            + if change.only_tells() {
                REVOKE_WITHIN_SECS
            } else {
                ADOPT_WITHIN_SECS
            };
        let mut payload = payload_of(change, holder, adopt_before);
        if phase == Phase::Deliver {
            payload["challenges"] = wire.into();
        }
        let holder = change
            .holders
            .iter_mut()
            .find(|h| h.entry == entry)
            .expect("`holder_now` found it");
        if holder.notice(phase).is_none() {
            holder.notices.push(Notice {
                phase,
                thread: format!("urn:uuid:{}", uuid::Uuid::new_v4()),
                last_at: 0,
                failed_at: 0,
                adopt_before,
                challenges: Vec::new(),
            });
        }
        let notice = holder
            .notices
            .iter_mut()
            .find(|n| n.phase == phase)
            .expect("just added");
        notice.adopt_before = adopt_before;
        if !issued.is_empty() {
            notice.challenges.push(issued);
            let excess = notice.challenges.len().saturating_sub(KEEP_CHALLENGES);
            notice.challenges.drain(..excess);
        }
        Ok(Some(Outgoing {
            recipient: recipient.to_string(),
            thread: notice.thread.clone(),
            payload,
        }))
    })
    .await
}

/// Record that the notice of `thread` was `queued`, or could not be, now.
/// Nothing for one no change has any more.
pub async fn noted(
    webvh_ks: &KeyspaceHandle,
    log_did: &str,
    thread: &str,
    queued: bool,
) -> Result<(), AppError> {
    let now = crate::clock::now_secs();
    edit(webvh_ks, log_did, |row| {
        let mut notices = row
            .changes
            .iter_mut()
            .flat_map(|c| &mut c.holders)
            .flat_map(|h| &mut h.notices);
        if let Some(n) = notices.find(|n| n.thread == thread) {
            if queued {
                n.last_at = now;
            } else {
                n.failed_at = now;
            }
        }
        Ok(())
    })
    .await
}

/// [`make_notice`] again for the notice of `thread`, which the push engine
/// carries: a new attempt at it.
pub async fn renew_notice(
    stores: Stores<'_>,
    did: &str,
    change_id: &str,
    thread: &str,
) -> Result<Option<Outgoing>, AppError> {
    let log_did = holder_record::log_did(stores.webvh_ks, did).await?;
    let entry = changes(stores.webvh_ks, &log_did)
        .await?
        .into_iter()
        .filter(|c| c.change_id == change_id)
        .find_map(|c| {
            let of = |h: &ChangeHolder| h.notice(c.phase).is_some_and(|n| n.thread == thread);
            c.holders.iter().find(|h| of(h)).map(|h| h.entry.clone())
        });
    match entry {
        Some(entry) => {
            let notice = make_notice(stores, &log_did, change_id, &entry).await?;
            if notice.is_some() {
                noted(stores.webvh_ks, &log_did, thread, true).await?;
            }
            Ok(notice)
        }
        None => Ok(None),
    }
}

fn payload_of(change: &HeldChange, holder: &ChangeHolder, adopt_before: i64) -> serde_json::Value {
    let added: Vec<&str> = change
        .added_for(holder)
        .map(|k| k.key_id.as_str())
        .collect();
    let removed: Vec<&str> = change
        .removed_for(holder)
        .map(|k| k.key_id.as_str())
        .collect();
    let mut p = serde_json::json!({
        "changeId": change.change_id,
        "did": change.did,
        "contextId": change.context_id,
        "phase": change.phase.as_str(),
        "adoptBefore": rfc3339(adopt_before),
    });
    match change.phase {
        Phase::Deliver => p["add"] = added.into(),
        Phase::Switch => {
            p["add"] = added.clone().into();
            p["switch"] = added.into();
        }
        Phase::Retire => {
            p["add"] = added.clone().into();
            p["switch"] = added.into();
            p["retire"] = removed.into();
            if let Some(until) = change.hold_until {
                p["holdUntil"] = rfc3339(until).into();
            }
        }
        Phase::Revoke => {
            p["revoke"] = removed.into();
            if !added.is_empty() {
                p["add"] = added.into();
            }
        }
        Phase::Removed => {
            let replaced: Vec<serde_json::Value> = change
                .replaced_for(holder)
                .map(|k| {
                    serde_json::json!({
                        "keyId": k.key_id, "formerPublicKeyMultibase": k.former_public_key,
                    })
                })
                .collect();
            p["bundleVersion"] = change.bundle_floor.into();
            if !added.is_empty() {
                p["add"] = added.into();
            }
            if !replaced.is_empty() {
                p["replaced"] = replaced.into();
            }
            if !removed.is_empty() {
                p["remove"] = removed.into();
                if let Some(until) = change.hold_until {
                    p["holdUntil"] = rfc3339(until).into();
                }
            }
        }
    }
    p
}

/// Epoch seconds as a Trust Task writes an instant.
pub(crate) fn rfc3339(secs: i64) -> String {
    crate::clock::rfc3339_secs(
        crate::clock::from_unix_secs(secs).unwrap_or_else(crate::clock::latest),
    )
}

/// A fresh challenge for every key `holder` is told of: what is kept, and what
/// is sent.
fn challenge(
    change: &HeldChange,
    holder: &ChangeHolder,
) -> Result<(Vec<Challenge>, Vec<serde_json::Value>), AppError> {
    let mut kept = Vec::new();
    let mut sent = Vec::new();
    for k in change.added_for(holder) {
        let expect = if possession::is_signing(&k.key_type) == Some(true) {
            let nonce = possession::fresh_nonce();
            sent.push(serde_json::json!({ "keyId": k.key_id, "nonce": nonce }));
            Expect::Signature(nonce)
        } else {
            let value = possession::fresh_value();
            let sealed =
                possession::seal_value(&k.key_type, &k.public_key, &change.change_id, &value)
                    .map_err(|e| {
                        AppError::Internal(format!("no challenge for {}: {e}", k.key_id))
                    })?;
            sent.push(serde_json::json!({
                "keyId": k.key_id,
                "suite": sealed.suite,
                "enc": sealed.enc,
                "ciphertext": sealed.ciphertext,
            }));
            Expect::ValueDigest(value_digest(value.as_slice()))
        };
        kept.push(Challenge {
            key_id: k.key_id.clone(),
            expect,
        });
    }
    Ok((kept, sent))
}

fn value_digest(value: &[u8]) -> String {
    hex::encode(Sha256::digest(value))
}

// ── Answers ─────────────────────────────────────────────────────────────────

/// A proof of possession, as an answer carries it.
#[derive(Debug, Clone)]
pub enum Proof {
    /// `z` + base58btc.
    Signature(String),
    /// The opened value.
    Value(Vec<u8>),
}

/// An answer (`vta/contexts/secrets/adopted/0.2` or `0.3`).
#[derive(Debug, Clone)]
pub struct Answer {
    pub change_id: String,
    pub did: String,
    pub gate: Gate,
    pub bundle_digest: String,
    pub proofs: Vec<(String, Proof)>,
}

/// An answer recorded.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Recorded {
    pub at: i64,
    pub next_notice_after: Option<i64>,
    /// `false` for a repeat of an answer already recorded.
    pub new: bool,
}

/// Why an answer is not accepted: the task's declared codes.
#[derive(Debug)]
#[non_exhaustive]
pub enum Refusal {
    NotHolderOfRecord,
    UnknownChange,
    PhaseOutOfOrder,
    ProofFailed,
    BundleMismatch,
    Failed(AppError),
}

impl From<AppError> for Refusal {
    fn from(e: AppError) -> Self {
        Self::Failed(e)
    }
}

impl Refusal {
    /// Its name in an audit row.
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::NotHolderOfRecord => "notHolderOfRecord",
            Self::UnknownChange => "unknownChange",
            Self::PhaseOutOfOrder => "phaseOutOfOrder",
            Self::ProofFailed => "proofFailed",
            Self::BundleMismatch => "bundleMismatch",
            Self::Failed(_) => "failed",
        }
    }
}

/// The recorded answer `a` repeats, or `None` when it is a new one that holds.
fn decide(
    change: &HeldChange,
    holder: &ChangeHolder,
    a: &Answer,
    bundles: &[ReleasedBundle],
) -> Result<Option<i64>, Refusal> {
    if let Some(c) = holder.own(a.gate) {
        // Repeating the last answer is how a holder that lost the reply, or
        // restarted, asks where the change stands. An earlier one is stale.
        let last = change.phase.gate() == a.gate;
        let same = matches!(&c.by, ConfirmedBy::Holder { bundle_digest }
            if *bundle_digest == a.bundle_digest);
        return if last && same {
            Ok(Some(c.at))
        } else {
            Err(Refusal::PhaseOutOfOrder)
        };
    }
    // The gate the change waits at, or one an administrator answered in the
    // holder's place, whose own answer is still wanted (CONVENTIONS §22.8).
    if change.phase.gate() != a.gate && !holder.has_met(a.gate) {
        return Err(Refusal::PhaseOutOfOrder);
    }
    // Nothing is asked of a holder that this phase gives nothing to do.
    if !change.concerns(holder, change.phase) && !holder.has_met(a.gate) {
        return Err(Refusal::PhaseOutOfOrder);
    }
    if a.gate == Gate::Loaded {
        let sent = holder.notice(Phase::Deliver).map(|n| &n.challenges);
        if !sent
            .into_iter()
            .flatten()
            .any(|set| proves(change, holder, set, &a.proofs))
        {
            return Err(Refusal::ProofFailed);
        }
    } else if !a.proofs.is_empty() {
        return Err(Refusal::ProofFailed);
    }
    bundles
        .iter()
        .any(|b| b.digest == a.bundle_digest && bundle_fits(change, holder, a.gate, b))
        .then_some(None)
        .ok_or(Refusal::BundleMismatch)
}

/// Whether `proofs` answers every challenge of one notice, and nothing else.
/// A notice sent while the holder was given fewer keys does not count.
fn proves(
    change: &HeldChange,
    holder: &ChangeHolder,
    set: &[Challenge],
    proofs: &[(String, Proof)],
) -> bool {
    !set.is_empty()
        && change
            .added_for(holder)
            .all(|k| set.iter().any(|c| c.key_id == k.key_id))
        && set.len() == proofs.len()
        && set.iter().all(|c| {
            let mut of_key = proofs.iter().filter(|(id, _)| *id == c.key_id);
            let (Some((_, proof)), None) = (of_key.next(), of_key.next()) else {
                return false;
            };
            let Some(key) = change.add.iter().find(|k| k.key_id == c.key_id) else {
                return false;
            };
            match (&c.expect, proof) {
                (Expect::Signature(nonce), Proof::Signature(signature)) => {
                    possession::signing_input(&change.change_id, &change.did, &c.key_id, nonce)
                        .is_ok_and(|m| {
                            possession::signature_verifies(
                                &key.key_type,
                                &key.public_key,
                                &m,
                                signature,
                            )
                        })
                }
                (Expect::ValueDigest(d), Proof::Value(v)) => {
                    v.len() == possession::VALUE_LEN && value_digest(v) == *d
                }
                // The kind of proof is the key's, never the holder's choice.
                _ => false,
            }
        })
}

/// Take a holder's answer. `credential` is the DID its document was proved to
/// come from. An answer that holds is audited as `pending`, or it is not
/// taken; then recorded, which lets the change take its next step; then audited
/// as `success`.
pub async fn answer(
    stores: Stores<'_>,
    audit: &vta_audit::SharedAuditSink,
    credential: &str,
    channel: &str,
    a: &Answer,
) -> Result<Recorded, Refusal> {
    let entry = vti_common::acl::get_acl_entry(stores.acl_ks, credential)
        .await?
        .and_then(|e| e.entry_id)
        .ok_or(Refusal::NotHolderOfRecord)?;
    let names = holder_record::names(stores.webvh_ks, &a.did).await?;
    let log_did = holder_record::log_did(stores.webvh_ks, &a.did).await?;
    let held = Standing::load(stores)
        .await?
        .of(stores, &log_did, std::iter::once(a.did.as_str()))
        .await?;
    if held.credential(&entry).is_none() {
        return Err(Refusal::NotHolderOfRecord);
    }
    let bundles: Vec<ReleasedBundle> = stores
        .webvh_ks
        .get(bundles_key(&log_did, &entry))
        .await?
        .unwrap_or_default();
    let now = crate::clock::now_secs();
    let judge = |changes: &[HeldChange]| {
        let change = changes
            .iter()
            .find(|c| c.change_id == a.change_id && c.did == a.did && c.takes_answers(now))
            .cloned()
            .ok_or(Refusal::UnknownChange)?;
        if change.holders.iter().all(|h| h.entry != entry) {
            return Err(Refusal::UnknownChange);
        }
        let holder = change
            .holder_now(&entry, &held)
            .ok_or(Refusal::NotHolderOfRecord)?;
        let repeat = decide(&change, &holder, a, &bundles)?;
        Ok((change, holder.messaging_only, repeat))
    };

    let (change, _, repeat) = judge(&changes(stores.webvh_ks, &log_did).await?)?;
    if let Some(at) = repeat {
        return Ok(Recorded {
            at,
            next_notice_after: change.next_step_after,
            new: false,
        });
    }
    let proved: Vec<&str> = a.proofs.iter().map(|(id, _)| id.as_str()).collect();
    let detail = format!(
        "change={}; phase={}; entry={entry}; bundleDigest={}; provedKeys={}",
        a.change_id,
        a.gate.as_str(),
        a.bundle_digest,
        proved.join(",")
    );
    let audited = |outcome: &'static str| {
        vta_audit::record_with_detail(
            audit,
            ANSWERED_ACTION,
            credential,
            Some(&a.did),
            outcome,
            Some(channel),
            Some(&change.context_id),
            Some(&detail),
        )
    };
    audited("pending").await?;

    if a.gate == Gate::Loaded {
        confirm_keys(stores, &names, &entry, a, now).await?;
    }
    let recorded: Result<Recorded, Refusal> = edit(stores.webvh_ks, &log_did, |row| {
        // On the row as it is now: a revocation, or the holder's own repeat,
        // may have come between.
        let (_, messaging_only, repeat) = judge(&row.changes)?;
        let change = find(row, &a.change_id)?;
        if let Some(at) = repeat {
            return Ok(Recorded {
                at,
                next_notice_after: change.next_step_after,
                new: false,
            });
        }
        if let Some(h) = change.holders.iter_mut().find(|h| h.entry == entry) {
            h.confirmations.push(Confirmation {
                gate: a.gate,
                by: ConfirmedBy::Holder {
                    bundle_digest: a.bundle_digest.clone(),
                },
                at: now,
                messaging_only,
            });
        }
        change.settle(now);
        Ok(Recorded {
            at: now,
            next_notice_after: change.next_step_after,
            new: true,
        })
    })
    .await;
    // A refusal is audited by the caller.
    let outcome = match &recorded {
        Ok(_) => "success",
        Err(Refusal::Failed(_)) => "failure",
        Err(_) => return recorded,
    };
    if let Err(e) = audited(outcome).await {
        tracing::warn!(error = %e, outcome, "what became of a key-change answer was not audited");
    }
    recorded
}

/// The audit action of a revocation or removal that ended without every
/// holder's answer.
pub const UNANSWERED_ACTION: &str = "did.held_change.unanswered";
/// The audit action of a holder that left while a change waited for it.
pub const LEFT_ACTION: &str = "did.held_change.holder_left";
/// The audit action of an access entry that could not be read when a revocation
/// was opened, and that may be a holder's.
pub const UNREAD_ACTION: &str = "did.held_change.holder_unread";
/// The audit action of an answer.
pub const ANSWERED_ACTION: &str = "did.held_change.answered";

/// Keep on the holder's own row what it proved it holds.
async fn confirm_keys(
    stores: Stores<'_>,
    names: &[String],
    entry: &str,
    a: &Answer,
    now: i64,
) -> Result<(), Refusal> {
    let confirmed = ConfirmedKeys {
        keys: a.proofs.iter().map(|(id, _)| id.clone()).collect(),
        bundle_digest: a.bundle_digest.clone(),
        at: u64::try_from(now).unwrap_or_default(),
    };
    for name in names {
        if vti_common::acl::confirm_secrets_holder(stores.acl_ks, name, entry, &confirmed).await? {
            return Ok(());
        }
    }
    // Its row went with its capability meanwhile (VTI-CTX-032).
    Err(Refusal::NotHolderOfRecord)
}
