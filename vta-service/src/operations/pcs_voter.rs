//! The **voter** role of the PCS engine (`vta/pcs/voter/*`, `vta/pcs/vote`) — operations layer.
//!
//! The third member-side role beside vetter and applicant: the VTA holds its principal's voter
//! key for each election, unblinds the ticket the community issues, and builds the cast — so a
//! client with no PCS implementation can vote, and never holds a key or a ticket
//! (VTI-VOT-020 – 033; conventions `voting/_shared/0.1/CONVENTIONS.md` in trust-tasks-tf).
//!
//! - **A key per election.** The first `voter/register` for a (context, community, election)
//!   allocates a fresh path under the context's base (VTI-VOT-023, VTI-KEY-030); the key is
//!   re-derived from it on every use and never stored.
//! - **No secret leaves.** The blinding state, the ticket and the one-time key that signs a cast
//!   are never returned (conventions §5.1). The cast document is returned whole and signed; the
//!   client sends it from its own connection (VTI-VOT-003, VTI-VOT-033).
//! - **Receipts are checked, not trusted.** A receipt counts only if the ballot box signed it
//!   and it names a cast this engine built (by its board leaf hash), and an inclusion proof is
//!   checked against a head the community kept (VTI-VOT-053). A ballot box that commits each cast
//!   until close names an entry this engine cannot compute; that receipt is recognised by the
//!   cast's tag in the entry, and the cast itself by its digest once revealed (VTI-VOT-061).
//! - **The election's rules are its registration's.** How its manifest's digest is taken is fixed at
//!   `voter/register` and kept; no later request, and no answer of the ballot box, changes it
//!   (CONVENTIONS §10). A small group vote is registered for only on the member's confirmation
//!   (VTI-VOT-067).
//! - **Nothing pairs the member with the cast in the clear.** The documents signed as the member
//!   are dropped once the ticket is held; what names a cast (its board leaf hash, its receipt,
//!   the evidence of a head that omits it) is wrapped like the ticket. Once voting closes the
//!   ticket is discarded, and [`RECEIPT_RETENTION`] later everything else ([`sweep`];
//!   CONVENTIONS §5 item 3).
//!
//! Records (`pcs_engine` keyspace, beside the vetter and applicant records):
//!
//! | Key | Value |
//! |---|---|
//! | `voter:<digest(context, community, election)>` | [`VoterRecord`] — public |
//! | `secret:voter:…` | the wrapped [`VoterState`]: blinding state, ticket |
//! | `secret:voter-casts:…` | the wrapped [`VoterCasts`]: the casts' leaf hashes, tag and digests, receipts, evidence against the ballot box |

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{collections::BTreeMap, time::SystemTime};
use trust_tasks_rs::TrustTask;
use vti_specs::voting::{ballot::cast::v0_1 as cast, election::register::v0_4 as register};
use vti_voting::{
    board, commitment,
    election::{Election, ElectionId},
    rule_set::{self, CrowdRules, MIN_CROWD_FLOOR, RuleSet},
    rules::{self, RuleError},
    scheme::{Hvk, VotingParams},
    voter::{Ticket, TicketState, Voter},
};
use zeroize::Zeroizing;

use super::pcs::{
    Caller, PcsError, Result, TaskVersion, allocate_member_path, digest_to_record,
    load_secret_json, member_seed, proto, store_secret_json, write_lock,
};
use crate::error::AppError;
use crate::server::AppState;

const VOTER_STATE_TYPE: &str = "pcs-voter-state";
const VOTER_CASTS_TYPE: &str = "pcs-voter-casts";
const SUITE: &str = "ps-ddh-bls12381";
const RECEIPT_TYPE: &str = "https://trusttasks.org/spec/voting/ballot/cast/0.1#response";
const RECEIPT_TYPE_0_2: &str = "https://trusttasks.org/spec/voting/ballot/cast/0.2#response";
const ENCRYPTED_RECEIPT_TYPE: &str =
    "https://trusttasks.org/spec/voting/ballot/cast-encrypted/0.1#response";
const HEAD_TYPE: &str = "https://trusttasks.org/spec/voting/board/head/0.1#response";
const HEAD_TYPE_0_2: &str = "https://trusttasks.org/spec/voting/board/head/0.2#response";

/// The cast request a `vta/pcs/vote` version builds. `cast/0.2` asks the ballot box for the board
/// entry of a committed cast, without which the voter cannot check the cast's receipt; `cast/0.1`
/// is what the clients of the earlier versions post.
fn cast_type(version: TaskVersion) -> &'static str {
    match version {
        TaskVersion::Earlier => "https://trusttasks.org/spec/voting/ballot/cast/0.1#request",
        TaskVersion::V0_5 => "https://trusttasks.org/spec/voting/ballot/cast/0.2#request",
    }
}

/// The encrypted cast request, in the form each `vta/pcs/vote-encrypted` version's schema names it:
/// without a fragment from 0.6. Both forms name the same document (framework SPEC §4.4.1).
fn encrypted_cast_type(version: TaskVersion) -> &'static str {
    match version {
        TaskVersion::Earlier => {
            "https://trusttasks.org/spec/voting/ballot/cast-encrypted/0.1#request"
        }
        TaskVersion::V0_5 => "https://trusttasks.org/spec/voting/ballot/cast-encrypted/0.1",
    }
}

/// How long after voting closes a voter's casts and receipts are kept, so the member can still
/// check their cast against the board the result is counted from. Then the record goes.
pub const RECEIPT_RETENTION: std::time::Duration = std::time::Duration::from_secs(30 * 86_400);

/// How much is kept of a board entry given as evidence, in canonical bytes: as large as any request
/// this service takes, since a revealed cast holds a whole ballot.
const MAX_ENTRY_BYTES: usize = 1024 * 1024;

/// How many omissions, and how many reveals of another cast, are kept for one cast; past it the
/// oldest of the same kind goes. Each is evidence on its own,
/// and a client that checks against head after head must not grow the record without end.
pub(crate) const MAX_OMISSIONS_PER_CAST: usize = 8;

/// The largest checkpoint and inclusion kept as evidence, in canonical bytes: far above a signed
/// head and a 64-hash path, whatever suite signed it.
const MAX_OMISSION_BYTES: usize = 64 * 1024;

/// The largest DID document of a ballot box or a trustee that is kept, and the largest receipt kept
/// unchecked, in canonical bytes.
const MAX_BALLOT_BOX_DOCUMENT_BYTES: usize = 64 * 1024;

/// The most that is kept of all trustees' DID documents in one election.
const MAX_TRUSTEE_DOCUMENTS_BYTES: usize = 1024 * 1024;

/// How many different DID documents of a ballot box are kept: the first and the newest ones.
const MAX_BALLOT_BOX_DOCUMENTS: usize = 4;

/// How many receipts are kept unchecked for one ticket, and for all of a context. Past either one
/// more is refused and not kept: an unproven receipt must not push out another. The first of a
/// ticket always has room.
pub(crate) const MAX_UNCHECKED_PER_TICKET: usize = 8;
const MAX_UNCHECKED_PER_CONTEXT: usize = 256;

/// How long the ballot box's DID may take to resolve.
const LOOK_UP_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(10);

/// A voter engine's public record: one per (context, community, election).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct VoterRecord {
    pub context_id: String,
    pub community: String,
    pub election_id: String,
    /// The registered manifest's digest, multibase multihash.
    pub manifest_digest: String,
    /// The rules this election was registered with the voter under: how its manifest's digest is
    /// taken, and whether it is a small group vote. Only the ballot box and the trustees are told
    /// the registered crowd floor, so the floor here is the least its manifest admits. A record
    /// from before this was kept has none: [`RuleSet::Earlier`].
    #[serde(default, skip_serializing_if = "RuleSet::is_earlier")]
    pub rules: RuleSet,
    /// The crowd floor the community showed the member, where the client that registered said
    /// it: what a later check of the vote is held to. No engine rule reads it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub shown_crowd_floor: Option<u64>,
    pub voting_key: String,
    pub ballot_box: String,
    #[serde(with = "affinidi_time::serde_rfc3339")]
    pub voting_closes: SystemTime,
    pub suite: String,
    /// The derivation path of this election's voter key, under the context's base.
    pub path: String,
    pub seed_id: u32,
    /// The voter's PCS identifier — public (the registrar sees it in the request).
    pub id: String,
    /// The ticket request as sent: answered again unchanged until the ticket is held, so the
    /// community's replayed answer can still be unblinded. Null once it is.
    pub request: Value,
    /// The `vtc/elections/tickets/issue` document signed as each member this request was asked
    /// for, kept so a repeat returns it unchanged and the community answers a resend with its
    /// first answer — and dropped once the ticket is held, so no record in the clear names the
    /// member beside an election they cast in.
    #[serde(default, skip_serializing_if = "std::collections::BTreeMap::is_empty")]
    pub ticket_documents: std::collections::BTreeMap<String, Value>,
    pub ticket_held: bool,
    #[serde(with = "affinidi_time::serde_rfc3339")]
    pub created_at: SystemTime,
    /// The ballot box's DID documents as read with the ticket and at the member's checks after
    /// close, oldest first. What the ballot box signs is checked against them alone. Empty for a
    /// DID that holds its own keys, while none could be read, and in a record from before they
    /// were kept.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub ballot_box_documents: Vec<KeptDocument>,
    /// By trustee, for each whose DID is hosted: the first DID document this VTA read and the
    /// newest. Read with the ticket, and after a vote whose ceremony they did not verify; empty
    /// while none could be read. The trustees' steps are checked against these alone, and nothing
    /// else is.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub trustee_documents: BTreeMap<String, Vec<Value>>,
    /// The manifest's `allowEarlyClose`. None in a record from before it was kept.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub allow_early_close: Option<bool>,
    /// How many receipts [`VoterCasts`] keeps unchecked, for the limit of the context alone.
    #[serde(default, skip_serializing_if = "is_zero")]
    pub unchecked: usize,
}

/// A DID document of the ballot box, and when it was the one to go by.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct KeptDocument {
    pub document: Value,
    /// When it was last read.
    #[serde(with = "affinidi_time::serde_rfc3339")]
    pub read: SystemTime,
    /// When another was read in its place: its keys count for what was signed before then.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        with = "affinidi_time::serde_rfc3339_option"
    )]
    pub replaced: Option<SystemTime>,
}

impl VoterRecord {
    /// Keep `document` as the ballot box's newest, read now.
    fn keep_document(&mut self, document: Value) {
        let read = crate::clock::now();
        if let Some(last) = self.ballot_box_documents.last_mut() {
            if last.document == document {
                last.read = read;
                return;
            }
            last.replaced = Some(read);
        }
        if self.ballot_box_documents.len() >= MAX_BALLOT_BOX_DOCUMENTS {
            self.ballot_box_documents.remove(1);
        }
        self.ballot_box_documents.push(KeptDocument {
            document,
            read,
            replaced: None,
        });
    }

    /// Keep what was `read` of trustees as the newest of each, and say whether all of it was read
    /// and had room.
    fn keep_of_trustees(&mut self, read: BTreeMap<String, Option<Value>>) -> bool {
        let size = |d: &Value| jcs(d).map_or(MAX_TRUSTEE_DOCUMENTS_BYTES, |bytes| bytes.len());
        let mut total: usize = self.trustee_documents.values().flatten().map(size).sum();
        let mut all = true;
        for (did, document) in read {
            let kept = self.trustee_documents.entry(did).or_default();
            let Some(document) = document else {
                all = false;
                continue;
            };
            if kept.last() == Some(&document) {
                continue;
            }
            total += size(&document);
            if total > MAX_TRUSTEE_DOCUMENTS_BYTES {
                all = false;
                continue;
            }
            kept.truncate(1);
            if kept.last() != Some(&document) {
                kept.push(document);
            }
        }
        all
    }

    /// Whether the ballot box's document was read since voting closed: a receipt still unchecked
    /// then stays so.
    fn read_since_close(&self) -> bool {
        self.ballot_box_documents
            .last()
            .is_some_and(|d| d.read >= self.voting_closes)
    }
}

fn is_zero(n: &usize) -> bool {
    *n == 0
}

/// The wrapped state: as secret as the key. Discarded once voting closes.
#[derive(Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
struct VoterState {
    /// The blinding state of the request in flight, multibase.
    #[serde(default)]
    blinding: Option<String>,
    /// The ticket, multibase.
    #[serde(default)]
    ticket: Option<String>,
}

/// Written by hand: a derived `Debug` would print the ticket.
impl std::fmt::Debug for VoterState {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("VoterState")
            .field("blinding", &self.blinding.as_ref().map(|_| "<redacted>"))
            .field("ticket", &self.ticket.as_ref().map(|_| "<redacted>"))
            .finish()
    }
}

/// A receipt kept unchecked, and when it was handed in: it was signed before then.
#[derive(Serialize, Deserialize)]
struct Unchecked {
    #[serde(with = "affinidi_time::serde_rfc3339")]
    received: SystemTime,
    receipt: Value,
}

/// What names this voter's casts, wrapped: kept apart from the ticket so it can outlive it by
/// [`RECEIPT_RETENTION`].
#[derive(Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
struct VoterCasts {
    /// The board leaf hash of every cast this engine built, multibase — how a receipt is
    /// recognised as this voter's without recomputing the tag.
    #[serde(default)]
    leaves: Vec<String>,
    /// The tag of every cast this engine built, multibase: one for a ticket. How a receipt for a
    /// committed cast is recognised, whose leaf hash the engine cannot compute (VTI-VOT-061).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    tags: Vec<String>,
    /// The SHA-256 multihash of each such cast's canonical form: how its reveal is recognised.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    cast_digests: Vec<String>,
    /// Which of these casts was sent as which one-time key, so a receipt is held to the cast it
    /// answers. A cast from before this was kept is in `leaves` alone.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    sent: Vec<SentCast>,
    /// Receipts as received, kept whole: each carries a bearer token for a private board.
    #[serde(default)]
    receipts: Vec<Value>,
    /// Receipts that do not verify against the ballot box's kept documents, which may lack the key:
    /// neither proven nor refuted. At most [`MAX_UNCHECKED_PER_TICKET`].
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    unchecked: Vec<Unchecked>,
    /// The evidence behind every `notIncluded` or `revealMismatch` answer (VTI-VOT-053),
    /// oldest first, at most [`MAX_OMISSIONS_PER_CAST`] of each a cast.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    omissions: Vec<Omission>,
}

/// One cast this engine built, and the key it was signed with: the `recipient` of its receipt.
#[derive(Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct SentCast {
    /// The one-time `did:key`. Its private half is never kept (VTI-VOT-003).
    issuer: String,
    /// The cast's board leaf hash, as in [`VoterCasts::leaves`].
    leaf: String,
    /// [`ballot_mac`]: equal for two casts of the same ballot, which the ballot box counts once and
    /// answers with the first one's receipt (voting/ballot/cast item 10).
    ballot: String,
}

/// An HMAC of the ballot under the ticket, for telling whether two casts carry the same one. Not a
/// plain hash: there are so few ballots that anyone could find the one it is of. The ticket goes
/// when voting closes, and then nobody can.
fn ballot_mac(ticket: &str, ballot: &Value) -> Result<String> {
    use hmac::{KeyInit, Mac};
    let mut mac = <hmac::Hmac<Sha256> as KeyInit>::new_from_slice(ticket.as_bytes())
        .map_err(|e| AppError::Internal(format!("ballot mac: {e}")))?;
    mac.update(b"vti/vote/same-ballot/0.1\0");
    mac.update(&jcs(ballot)?);
    Ok(rules::digest_multibase(&mac.finalize().into_bytes().into()))
}

impl VoterCasts {
    fn sent_as(&self, issuer: &str) -> Option<&SentCast> {
        self.sent.iter().find(|c| c.issuer == issuer)
    }

    /// Whether every cast this engine built is known by the key it was sent as.
    fn all_sent_known(&self) -> bool {
        self.sent.len() == self.leaves.len()
    }

    /// The cast `recipient` was made for, where the one at `leaf` is another cast with another
    /// ballot: the ballot box answered this cast as if it were that one. `None` too where either
    /// is a cast from before [`Self::sent`] was kept, of which nothing can be said.
    fn answered_with_another(&self, recipient: &str, leaf: &str) -> Option<&SentCast> {
        let asked = self.sent_as(recipient)?;
        let named = self.sent.iter().find(|c| c.leaf == leaf)?;
        (asked.ballot != named.ballot).then_some(asked)
    }

    /// Whether `revealed` is a cast this engine built, exactly. A cast built before digests were
    /// kept is known by the leaf hash of its `cast` entry, which binds as much.
    fn built(&self, revealed: &Value) -> Result<bool> {
        let digest = rules::digest_multibase(&Sha256::digest(jcs(revealed)?).into());
        Ok(self.cast_digests.contains(&digest)
            || self.leaves.contains(&entry_hash_of(
                &json!({ "kind": "cast", "cast": revealed }),
            )?))
    }
}

/// A head the ballot box signed that does not show a cast it gave a receipt for, or shows it
/// revealed as another.
#[derive(Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase")]
struct Omission {
    /// The cast's board leaf hash: what its receipts name as `entryHash`.
    entry_hash: String,
    /// The one-time key the receipt answers, which says which cast it was given for.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    recipient: Option<String>,
    /// The signed head, whole, exactly as received.
    checkpoint: Value,
    inclusion: Value,
    /// The `committedCast` entry the receipt names, for a committed cast.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    entry: Option<Value>,
    /// The `revealedCast` entry and its audit path, where they are what was checked.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    reveal: Option<Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    reveal_inclusion: Option<Value>,
    /// Whether the answer was `revealMismatch`: evidence no omission takes the place of, since a
    /// head that merely lags is `notIncluded` too.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    mismatch: bool,
}

/// Written by hand: a derived `Debug` would print the receipts' bearer tokens.
impl std::fmt::Debug for VoterCasts {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("VoterCasts")
            .field("leaves", &self.leaves.len())
            .field("tags", &self.tags.len())
            .field("cast_digests", &self.cast_digests.len())
            .field("sent", &self.sent.len())
            .field("receipts", &self.receipts.len())
            .field("omissions", &self.omissions.len())
            .finish()
    }
}

fn voter_key(context_id: &str, community: &str, election_id: &str) -> String {
    let mut h = Sha256::new();
    for f in [context_id, community, election_id] {
        h.update((f.len() as u64).to_be_bytes());
        h.update(f.as_bytes());
    }
    format!("voter:{}", hex::encode(h.finalize()))
}

/// The key [`VoterCasts`] is wrapped under, beside the record at `voter_key`.
pub(super) fn casts_key(voter_key: &str) -> String {
    format!("voter-casts:{}", voter_key.trim_start_matches("voter:"))
}

/// The wrapped [`VoterCasts`], empty before the first cast.
async fn load_casts(state: &AppState, key: &str, seed_id: u32) -> Result<VoterCasts> {
    match load_secret_json(
        &super::pcs::PcsDeps::of(state),
        &casts_key(key),
        VOTER_CASTS_TYPE,
        seed_id,
    )
    .await
    {
        Err(PcsError::App(AppError::NotFound(_))) => Ok(VoterCasts::default()),
        other => other,
    }
}

async fn save_casts(state: &AppState, key: &str, seed_id: u32, casts: &VoterCasts) -> Result<()> {
    let deps = super::pcs::PcsDeps::of(state);
    store_secret_json(&deps, &casts_key(key), VOTER_CASTS_TYPE, seed_id, casts).await
}

fn malformed(why: impl Into<String>) -> PcsError {
    PcsError::App(AppError::Validation(why.into()))
}

fn jcs(value: &Value) -> Result<Vec<u8>> {
    Ok(serde_json_canonicalizer::to_vec(value).map_err(|e| AppError::Internal(e.to_string()))?)
}

/// A board entry's RFC 9162 leaf hash, as a receipt's `entryHash` carries it.
fn entry_hash_of(entry: &Value) -> Result<String> {
    Ok(rules::digest_multibase(&board::leaf_hash(&jcs(entry)?)))
}

/// The community's published voting parameters, read and checked.
fn voting_params(community: &str, published: &Value) -> Result<(VotingParams, String)> {
    let suite = published
        .get("suite")
        .and_then(Value::as_str)
        .unwrap_or_default();
    if suite != SUITE {
        return Err(PcsError::UnsupportedSuite(suite.to_string()));
    }
    let key = published
        .get("votingKey")
        .and_then(Value::as_str)
        .unwrap_or_default()
        .to_string();
    let hvk: Hvk = vti_vetting_pcs::scheme::dec(&key)
        .map_err(|e| PcsError::ParametersInvalid(e.to_string()))?;
    let params = VotingParams::new(community, hvk)
        .map_err(|e| PcsError::ParametersInvalid(e.to_string()))?;
    Ok((params, key))
}

fn rule(e: RuleError) -> PcsError {
    match e {
        RuleError::ManifestMismatch => PcsError::ManifestMismatch,
        RuleError::BallotInvalid(why) => PcsError::BallotInvalid(why),
        RuleError::UnsupportedSecrecy(s) => PcsError::UnsupportedSecrecy(s),
        other => malformed(other.to_string()),
    }
}

async fn record(state: &AppState, key: &str) -> Result<Option<VoterRecord>> {
    Ok(state.pcs_engine_ks.get(key.to_string()).await?)
}

async fn voter(
    state: &AppState,
    caller: &Caller<'_>,
    r: &VoterRecord,
    params: &VotingParams,
) -> Result<Voter> {
    let seed = member_seed(
        &super::pcs::PcsDeps::of(state),
        caller,
        &r.context_id,
        &r.path,
        r.seed_id,
    )
    .await?;
    Voter::from_seed(params, &seed)
        .map_err(|e| PcsError::App(AppError::Internal(format!("voter key: {e}"))))
}

fn election_of(r: &VoterRecord) -> Result<Election> {
    let digest = rules::digest_from_multibase(&r.manifest_digest)
        .ok_or_else(|| PcsError::App(AppError::Internal("stored manifest digest".into())))?;
    let id = ElectionId::new(&r.election_id).map_err(|e| malformed(e.to_string()))?;
    Election::new(&r.community, id, digest).map_err(|e| malformed(e.to_string()))
}

/// Signs the `vtc/elections/tickets/issue` request as the member (`vta/pcs/voter/register`
/// item 9). Built by the task handler once it has found the member's `authentication` key and
/// checked the caller may act as it — so a refused `member` allocates nothing here.
#[async_trait::async_trait]
pub trait TicketSigner: Send + Sync {
    /// The member DID the document is issued as.
    fn did(&self) -> &str;
    /// Attach the member's `authentication` proof to `doc`.
    async fn sign(&self, doc: &mut Value) -> Result<()>;
}

/// [`TicketSigner`] as a persona this VTA holds: the member's `authentication` key, through the
/// gated oracle as `ProtocolDefined` input the VTA built itself, exactly as the witnessed party
/// signs (`operations::witness`). It signs one document type with one payload, and nothing else.
pub struct PersonaTicketSigner<'a> {
    ctx: crate::operations::room_issuance::SigningContext<'a>,
    did: String,
    key_id: String,
    verification_method: String,
}

impl<'a> PersonaTicketSigner<'a> {
    /// The signer for `did`, when this VTA holds an `authentication` key of it the caller may
    /// act as.
    ///
    /// # Errors
    /// [`PcsError::MemberNotHeld`], the same whether the DID is unknown here or held for a
    /// context the caller may not act in.
    pub async fn for_member(
        state: &'a AppState,
        auth: &'a crate::auth::AuthClaims,
        did: &str,
    ) -> Result<Self> {
        Self::for_member_in(
            crate::operations::persona::PersonaStores::from_state(state),
            crate::operations::room_issuance::SigningContext::of(state, auth),
            did,
        )
        .await
    }

    /// [`Self::for_member`] over the persona stores and the oracle's stores alone, for a caller
    /// that holds those rather than the whole service state.
    ///
    /// # Errors
    /// As [`Self::for_member`].
    pub async fn for_member_in(
        persona: crate::operations::persona::PersonaStores<'_>,
        ctx: crate::operations::room_issuance::SigningContext<'a>,
        did: &str,
    ) -> Result<Self> {
        use crate::operations::persona::{Relationship, persona_key_for};
        let auth = ctx.auth;
        let not_held = || PcsError::MemberNotHeld(did.to_string());
        let key = persona_key_for(persona, auth, did, Relationship::Authentication)
            .await
            .map_err(|_| not_held())?
            .ok_or_else(not_held)?;
        crate::operations::keys::require_key_nameable(ctx.keys_ks, ctx.acl_ks, auth, &key.key_id)
            .await
            .map_err(|_| not_held())?;
        Ok(Self {
            ctx,
            did: did.to_string(),
            key_id: key.key_id,
            verification_method: key.verification_method,
        })
    }
}

#[async_trait::async_trait]
impl TicketSigner for PersonaTicketSigner<'_> {
    fn did(&self) -> &str {
        &self.did
    }

    async fn sign(&self, doc: &mut Value) -> Result<()> {
        use crate::operations::room_issuance::VtaKeySigner;
        let signer =
            VtaKeySigner::new(self.ctx.reborrow(), &self.key_id, &self.verification_method);
        let proof = affinidi_data_integrity::DataIntegrityProof::sign(
            &*doc,
            &signer,
            affinidi_data_integrity::SignOptions::new()
                .with_proof_purpose("authentication")
                .with_created(std::time::SystemTime::now()),
        )
        .await
        .map_err(|e| AppError::Internal(format!("sign the ticket request as {}: {e}", self.did)))?;
        doc["proof"] = serde_json::to_value(proof)
            .map_err(|e| AppError::Internal(format!("encode the proof: {e}")))?;
        Ok(())
    }
}

/// The `vtc/elections/tickets/issue` version a `vta/pcs/voter/register` request builds its
/// `ticketDocument` as: 0.1 for register 0.2 and 0.3, 0.3 for register 0.5, which adds the
/// membership presentation a credential roll needs (VTI-VOT-025).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TicketVersion {
    /// `vtc/elections/tickets/issue/0.1`.
    V0_1,
    /// `vtc/elections/tickets/issue/0.3`.
    V0_3,
}

impl TicketVersion {
    /// The Type URI, bare: every community dispatches it in this form.
    fn type_uri(self) -> &'static str {
        match self {
            Self::V0_1 => "https://trusttasks.org/spec/vtc/elections/tickets/issue/0.1",
            Self::V0_3 => "https://trusttasks.org/spec/vtc/elections/tickets/issue/0.3",
        }
    }

    /// The key a kept document is held under for `member`: the bare DID for 0.1, as records
    /// from before 0.3 hold it, so each version's resend answers with its own document.
    fn kept_key(self, member: &str) -> String {
        match self {
            Self::V0_1 => member.to_string(),
            Self::V0_3 => format!("tickets/issue/0.3 {member}"),
        }
    }
}

/// The membership credential a member chose to present (`membershipCredential`), checked
/// before anything is allocated or signed: held in the vault, presentable by this caller as the
/// member now, and — where the roll or the read names one — issued by exactly that DID
/// (`vta/pcs/voter/register` item 9, `vta/pcs/voter/read` items 5 – 6, VTI-VOT-016).
pub struct MembershipPresenter<'a> {
    state: &'a AppState,
    auth: &'a crate::auth::AuthClaims,
    credential_id: String,
}

impl<'a> MembershipPresenter<'a> {
    /// The presenter of `credential_id` as `member`. `issuer`, where given, is the DID the
    /// credential must have been issued by, compared character for character; a credential of
    /// another issuer is `mismatch`.
    ///
    /// # Errors
    /// [`PcsError::MembershipCredentialUnusable`] for a credential the caller may not present
    /// as `member` now; `mismatch` for one issued by another party than `issuer`.
    pub async fn check(
        state: &'a AppState,
        auth: &'a crate::auth::AuthClaims,
        credential_id: &str,
        member: &str,
        issuer: Option<&str>,
        mismatch: PcsError,
    ) -> Result<Self> {
        let stored = crate::operations::credential_exchange::presentable_as(
            &crate::operations::credential_exchange::PresentDeps::of(state),
            auth,
            credential_id,
            member,
            crate::clock::now(),
        )
        .await
        .map_err(|e| match e {
            crate::operations::credential_exchange::PresentToError::App(a) => PcsError::App(a),
            _ => PcsError::MembershipCredentialUnusable,
        })?;
        if let Some(want) = issuer
            && stored.issuer_did.as_deref() != Some(want)
        {
            return Err(mismatch);
        }
        Ok(Self {
            state,
            auth,
            credential_id: credential_id.to_string(),
        })
    }

    /// A presentation of the credential alone, made as its subject, with `nonce` the document's
    /// `id` and `domain` (or `aud`) the community, disclosing the least the credential can.
    async fn present(&self, nonce: &str, community: &str, purpose: &str) -> Result<Value> {
        crate::operations::credential_exchange::present_least(
            &crate::operations::credential_exchange::PresentDeps::of(self.state),
            self.auth,
            &self.credential_id,
            community,
            nonce,
            purpose,
            crate::clock::now(),
        )
        .await
        .map(|p| p.presentation)
        .map_err(|e| match e {
            crate::operations::credential_exchange::PresentToError::App(a) => PcsError::App(a),
            _ => PcsError::MembershipCredentialUnusable,
        })
    }
}

/// The request to the community, signed as `signer` (item 9): a fresh id, the community as
/// recipient, expiring no later than voting closes, and exactly this answer's payload — with,
/// under a credential roll, the member's presentation bound to this document.
async fn ticket_document(
    signer: &dyn TicketSigner,
    community: &str,
    voting_closes: SystemTime,
    answer: &Value,
    version: TicketVersion,
    presenter: Option<&MembershipPresenter<'_>>,
) -> Result<Value> {
    let now = crate::clock::now();
    let expires = (now + std::time::Duration::from_secs(3600)).min(voting_closes);
    let stamp = |t: SystemTime| crate::clock::rfc3339_secs(t);
    let id = format!("urn:uuid:{}", uuid::Uuid::new_v4());
    let mut doc = json!({
        "id": id,
        "type": version.type_uri(),
        "issuer": signer.did(),
        "recipient": community,
        "issuedAt": stamp(now),
        "expiresAt": stamp(expires.max(now)),
        "payload": {
            "electionId": answer["electionId"],
            "manifestDigest": answer["manifestDigest"],
            "request": answer["request"],
        },
    });
    if let Some(p) = presenter {
        doc["payload"]["presentation"] = p
            .present(&id, community, "vtc/elections/tickets/issue")
            .await?;
    }
    signer.sign(&mut doc).await?;
    Ok(doc)
}

/// `vta/pcs/voter/read` items 4 – 8: one of the two election reads, signed as `member`, and
/// nothing else. The caller has already held `type_uri` to `list` or `show` and the payload to
/// that read's schema; `presenter`, under `vta/pcs/voter/read/0.6`, adds to a `show` the
/// member's presentation, bound to this document and the community.
///
/// # Errors
/// [`PcsError::MemberNotHeld`] for a DID this VTA holds no authentication key of the caller may
/// act as.
pub async fn sign_read(
    state: &AppState,
    auth: &crate::auth::AuthClaims,
    member: &str,
    community: &str,
    type_uri: &str,
    payload: Value,
    presenter: Option<&MembershipPresenter<'_>>,
) -> Result<Value> {
    let signer = PersonaTicketSigner::for_member(state, auth, member).await?;
    let now = crate::clock::now();
    let stamp = |t: SystemTime| crate::clock::rfc3339_secs(t);
    let id = format!("urn:uuid:{}", uuid::Uuid::new_v4());
    let mut doc = json!({
        "id": id,
        "type": type_uri,
        "issuer": member,
        "recipient": community,
        "issuedAt": stamp(now),
        "expiresAt": stamp(now + std::time::Duration::from_secs(3600)),
        "payload": payload,
    });
    if let Some(p) = presenter {
        doc["payload"]["presentation"] = p.present(&id, community, "vtc/elections/show").await?;
    }
    signer.sign(&mut doc).await?;
    Ok(doc)
}

/// What a `vta/pcs/voter/register` request says of the election beside its manifest.
#[derive(Debug, Clone, Copy)]
pub enum Registration<'a> {
    /// Version 0.5 or earlier: the digest is the whole manifest's, and the client cannot say that
    /// a small group vote was confirmed, so none is registered for.
    Earlier,
    /// Version 0.6.
    V0_6 {
        /// The digest the election was registered under, where the request names one.
        manifest_digest: Option<&'a str>,
        /// `smallGroupConfirmed` as sent; absent is not confirmed.
        small_group_confirmed: bool,
        /// The crowd floor the member was shown, where the request's `ext` says it.
        shown_crowd_floor: Option<u64>,
    },
}

impl Registration<'_> {
    fn shown_crowd_floor(self) -> Option<u64> {
        match self {
            Self::Earlier => None,
            Self::V0_6 {
                shown_crowd_floor, ..
            } => shown_crowd_floor,
        }
    }
}

/// The `ext` namespace a client says the shown crowd floor under, and is told it back.
pub const ELECTIONS_EXT: &str = "org.openvtc.elections";

/// A member is asked nothing a manifest does not say in words: one that carries a digest in place
/// of a text has the same digest as the whole one, and nobody can have been shown it.
fn states_its_texts(manifest: &Value) -> Result<()> {
    if rule_set::withholds_text(manifest) {
        return Err(malformed(
            "the manifest carries a digest in place of a text: send it as the community shows it, \
             whole (VTI-VOT-014)",
        ));
    }
    Ok(())
}

/// The rules and digest to record, and the refusals that come before either (voter/register/0.6
/// items 4 and 6).
fn settle(
    community: &str,
    manifest: &Value,
    registration: Registration<'_>,
) -> Result<(RuleSet, [u8; 32])> {
    if manifest["community"].as_str() != Some(community) {
        return Err(malformed("the manifest names another community"));
    }
    // Anything but its absence or `false` asks for the confirmation.
    let small_group = !matches!(manifest.get("smallGroup"), None | Some(Value::Bool(false)));
    match registration {
        Registration::Earlier if small_group => Err(malformed(
            "a small group vote needs the member's confirmation (VTI-VOT-067): register for it \
             with vta/pcs/voter/register/0.6 or later",
        )),
        Registration::Earlier => Ok((
            RuleSet::Earlier,
            rules::manifest_digest(manifest).map_err(rule)?,
        )),
        Registration::V0_6 {
            manifest_digest,
            small_group_confirmed,
            shown_crowd_floor,
        } => {
            states_its_texts(manifest)?;
            if small_group && !small_group_confirmed {
                return Err(PcsError::SmallGroupNotConfirmed);
            }
            let d = digest_to_record(manifest, manifest_digest)?;
            if let Some(floor) = shown_crowd_floor {
                CrowdRules::registered(manifest, floor).map_err(rule)?;
            }
            let rules = if d.projection {
                RuleSet::V0_5(CrowdRules::for_deployment(manifest, MIN_CROWD_FLOOR).map_err(rule)?)
            } else {
                RuleSet::Earlier
            };
            Ok((rules, d.digest))
        }
    }
}

/// `vta/pcs/voter/register`: the blinded ticket request under this election's voter key,
/// creating the key on first use — and, with a `member`, the request to the community signed as
/// that member.
#[allow(clippy::too_many_arguments)]
pub async fn register(
    state: &AppState,
    caller: &Caller<'_>,
    context_id: &str,
    community: &str,
    published: &Value,
    manifest_value: &Value,
    registration: Registration<'_>,
    member: Option<&dyn TicketSigner>,
    version: TicketVersion,
    presenter: Option<&MembershipPresenter<'_>>,
) -> Result<Value> {
    let (params, voting_key) = voting_params(community, published)?;
    let (rule_set, digest) = settle(community, manifest_value, registration)?;
    let manifest = rule_set::read_manifest(&rule_set, manifest_value).map_err(rule)?;
    let digest_text = rules::digest_multibase(&digest);
    let election_id = manifest.election_id.as_str().to_string();
    let key = voter_key(context_id, community, &election_id);

    // Read once, with the first request. A ticket does not depend on it.
    let (ballot_box_document, trustee_documents) = match record(state, &key).await? {
        Some(_) => Default::default(),
        None => {
            let trustees = manifest.trustees.iter().flat_map(|t| &t.dids);
            let trustees = trustees.map(|did| did.as_str()).collect();
            tokio::join!(
                look_up(state, manifest.ballot_box.as_str(), false),
                look_up_trustees(state, trustees, false)
            )
        }
    };

    let _guard = write_lock().await;
    crate::auth::standing::recheck(caller.auth).await?;
    if let Some(existing) = record(state, &key).await? {
        // Register 0.6 asks first whether the ticket is held (item 7), the versions before it
        // whether the election is the same.
        let held_first = matches!(registration, Registration::V0_6 { .. });
        if held_first && existing.ticket_held {
            return Err(PcsError::TicketHeld);
        }
        if existing.manifest_digest != digest_text || existing.voting_key != voting_key {
            return Err(PcsError::ElectionChanged);
        }
        if existing.ticket_held {
            return Err(PcsError::TicketHeld);
        }
        let mut existing = existing;
        if let Some(floor) = registration.shown_crowd_floor() {
            if existing.shown_crowd_floor.is_some_and(|f| f != floor) {
                return Err(PcsError::ElectionChanged);
            }
            if existing.shown_crowd_floor.is_none() {
                existing.shown_crowd_floor = Some(floor);
                state.pcs_engine_ks.insert(key.clone(), &existing).await?;
            }
        }
        let mut answer = json!({
            "electionId": election_id,
            "manifestDigest": digest_text,
            "request": existing.request,
        });
        if let Some(signer) = member {
            let kept_key = version.kept_key(signer.did());
            let doc = match existing.ticket_documents.get(&kept_key) {
                Some(kept) => kept.clone(),
                None => {
                    let doc = ticket_document(
                        signer,
                        community,
                        existing.voting_closes,
                        &answer,
                        version,
                        presenter,
                    )
                    .await?;
                    existing.ticket_documents.insert(kept_key, doc.clone());
                    state.pcs_engine_ks.insert(key, &existing).await?;
                    doc
                }
            };
            answer["ticketDocument"] = doc;
        }
        return Ok(answer);
    }

    let (path, seed_id) = allocate_member_path(&super::pcs::PcsDeps::of(state), context_id).await?;
    let seed = member_seed(
        &super::pcs::PcsDeps::of(state),
        caller,
        context_id,
        &path,
        seed_id,
    )
    .await?;
    let v = Voter::from_seed(&params, &seed)
        .map_err(|e| PcsError::App(AppError::Internal(format!("voter key: {e}"))))?;
    let election = Election::new(
        community,
        ElectionId::new(&election_id).map_err(|e| malformed(e.to_string()))?,
        digest,
    )
    .map_err(|e| malformed(e.to_string()))?;
    let mut rng = vti_voting::rand::rngs::OsRng;
    let (req, blinding) = v
        .ticket_request(&params, &election, &mut rng)
        .map_err(|e| PcsError::App(AppError::Internal(format!("ticket request: {e}"))))?;
    let blinding = predicate_credential_system::serialization::to_multibase(
        &blinding.to_bytes().map_err(|e| proto(e.into()))?,
    );
    let request = json!({
        "label": format!("voter/{election_id}"),
        "id": vti_voting::scheme::point_text(
            &v.id(&params).map_err(|e| PcsError::App(AppError::Internal(format!("voter id: {e}"))))?,
        )
        .map_err(proto)?,
        "request": vti_vetting_pcs::issuer::request_value(&req).map_err(proto)?,
    });
    let rec = VoterRecord {
        context_id: context_id.to_string(),
        community: community.to_string(),
        election_id: election_id.clone(),
        manifest_digest: digest_text.clone(),
        rules: rule_set,
        shown_crowd_floor: registration.shown_crowd_floor(),
        voting_key,
        ballot_box: manifest.ballot_box.as_str().to_string(),
        voting_closes: manifest.voting_closes_at.system_time(),
        suite: SUITE.to_string(),
        path,
        seed_id,
        id: request["id"].as_str().unwrap_or_default().to_string(),
        request: request.clone(),
        ticket_held: false,
        ticket_documents: Default::default(),
        created_at: crate::clock::now(),
        ballot_box_documents: Vec::new(),
        trustee_documents: BTreeMap::new(),
        allow_early_close: Some(manifest_value["allowEarlyClose"] == true),
        unchecked: 0,
    };
    store_secret_json(
        &super::pcs::PcsDeps::of(state),
        &key,
        VOTER_STATE_TYPE,
        seed_id,
        &VoterState {
            blinding: Some(blinding),
            ..VoterState::default()
        },
    )
    .await?;
    let mut answer =
        json!({ "electionId": election_id, "manifestDigest": digest_text, "request": request });
    let mut rec = rec;
    rec.keep_of_trustees(trustee_documents);
    if let Some(document) = ballot_box_document {
        rec.keep_document(document);
    }
    if let Some(signer) = member {
        let doc = ticket_document(
            signer,
            community,
            rec.voting_closes,
            &answer,
            version,
            presenter,
        )
        .await?;
        rec.ticket_documents
            .insert(version.kept_key(signer.did()), doc.clone());
        answer["ticketDocument"] = doc;
    }
    state.pcs_engine_ks.insert(key, &rec).await?;
    Ok(answer)
}

/// `vta/pcs/voter/accept`: unblind the community's answer into the ticket and keep it wrapped.
pub async fn accept(
    state: &AppState,
    caller: &Caller<'_>,
    context_id: &str,
    community: &str,
    election_id: &str,
    published: &Value,
    answer: &Value,
) -> Result<Value> {
    let (params, voting_key) = voting_params(community, published)?;
    let label = answer["label"].as_str().unwrap_or_default();
    if answer["electionId"].as_str() != Some(election_id) || label != format!("voter/{election_id}")
    {
        return Err(malformed("the answer is for another election"));
    }
    let key = voter_key(context_id, community, election_id);
    // Once more if it could not be read when the ticket was asked for.
    let (ballot_box_document, trustee_documents) = match record(state, &key).await? {
        Some(rec) if !rec.ticket_held => {
            let trustees = rec.trustee_documents.iter();
            let unread = trustees.filter(|(_, documents)| documents.is_empty());
            let unread = unread.map(|(did, _)| did.as_str()).collect();
            let ballot_box = async {
                if rec.ballot_box_documents.is_empty() {
                    look_up(state, &rec.ballot_box, false).await
                } else {
                    None
                }
            };
            tokio::join!(ballot_box, look_up_trustees(state, unread, false))
        }
        _ => Default::default(),
    };
    let _guard = write_lock().await;
    crate::auth::standing::recheck(caller.auth).await?;
    let mut rec = record(state, &key).await?.ok_or(PcsError::NotFound)?;
    if rec.voting_key != voting_key {
        return Err(PcsError::ParametersInvalid(
            "another voting key than registered".into(),
        ));
    }
    let mut st: VoterState = load_secret_json(
        &super::pcs::PcsDeps::of(state),
        &key,
        VOTER_STATE_TYPE,
        rec.seed_id,
    )
    .await?;
    let Some(encoded) = st.blinding.clone() else {
        return Err(PcsError::NoRequestInFlight);
    };
    let bytes = Zeroizing::new(
        vti_vetting_pcs::scheme::bytes_from_text(&encoded, vti_vetting_pcs::scheme::MAX_LIST_LEN)
            .map_err(proto)?,
    );
    let blinding: TicketState = predicate_credential_system::serialization::from_bytes(&bytes)
        .map_err(|e| proto(e.into()))?;
    let pre = vti_vetting_pcs::scheme::dec(answer["preCredential"].as_str().unwrap_or_default())
        .map_err(|e| PcsError::CredentialInvalid(e.to_string()))?;
    let election = election_of(&rec)?;
    let v = voter(state, caller, &rec, &params).await?;
    let ticket = v
        .accept_ticket(&params, &election, &pre, blinding)
        .map_err(|e| PcsError::CredentialInvalid(e.to_string()))?;
    st.ticket = Some(
        ticket
            .to_text()
            .map_err(|e| PcsError::App(AppError::Internal(e.to_string())))?,
    );
    st.blinding = None;
    store_secret_json(
        &super::pcs::PcsDeps::of(state),
        &key,
        VOTER_STATE_TYPE,
        rec.seed_id,
        &st,
    )
    .await?;
    if let Some(document) = ballot_box_document {
        rec.keep_document(document);
    }
    rec.keep_of_trustees(trustee_documents);
    rec.ticket_held = true;
    rec.ticket_documents.clear();
    rec.request = Value::Null;
    state.pcs_engine_ks.insert(key, &rec).await?;
    Ok(json!({ "electionId": election_id, "ticketHeld": true }))
}

/// The voter's record of the election `manifest` names, and its ticket.
struct Voting {
    key: String,
    rec: VoterRecord,
    ticket: Option<Zeroizing<String>>,
}

async fn voting(
    state: &AppState,
    context_id: &str,
    community: &str,
    manifest: &Value,
) -> Result<Voting> {
    let election_id = manifest["electionId"].as_str().unwrap_or_default();
    let key = voter_key(context_id, community, election_id);
    let rec = record(state, &key).await?.ok_or(PcsError::NotFound)?;
    // Gone once voting closes ([`sweep`]), which is as if none were held.
    let ticket = match load_secret_json::<VoterState>(
        &super::pcs::PcsDeps::of(state),
        &key,
        VOTER_STATE_TYPE,
        rec.seed_id,
    )
    .await
    {
        Ok(st) => st.ticket.map(Zeroizing::new),
        Err(PcsError::App(AppError::NotFound(_))) => None,
        Err(e) => return Err(e),
    };
    Ok(Voting { key, rec, ticket })
}

/// The manifest and digest a vote is made under: the digest by the rule recorded for the election
/// (by the whole manifest's at a version before 0.5), and the one recorded; the ballot for this
/// election and digest.
fn voting_manifest(
    rec: &VoterRecord,
    version: TaskVersion,
    community: &str,
    manifest_value: &Value,
    ballot: &cast::Ballot,
) -> Result<(register::Manifest, [u8; 32])> {
    if version == TaskVersion::V0_5 {
        states_its_texts(manifest_value)?;
    }
    let by = version.reads_by(rec.rules);
    let digest = rule_set::election_digest(&by, manifest_value).map_err(rule)?;
    if rules::digest_multibase(&digest) != rec.manifest_digest
        || manifest_value["community"].as_str() != Some(community)
        || ballot.election_id.as_str() != rec.election_id
        || rules::digest_from_multibase(ballot.manifest_digest.as_str()) != Some(digest)
    {
        return Err(PcsError::ManifestMismatch);
    }
    let manifest = rule_set::read_manifest(&by, manifest_value).map_err(rule)?;
    Ok((manifest, digest))
}

/// The versions made with `voting/_shared/0.5` refuse an election no ticket is held for before
/// anything about the ballot; those before them answer that last.
fn require_ticket_first(version: TaskVersion, held: bool) -> Result<()> {
    match version {
        TaskVersion::V0_5 if !held => Err(PcsError::NotFound),
        _ => Ok(()),
    }
}

fn in_voting_window(manifest: &register::Manifest, now: SystemTime) -> Result<()> {
    if now < manifest.voting_opens_at.system_time()
        || now >= manifest.voting_closes_at.system_time()
    {
        return Err(PcsError::NotOpen);
    }
    Ok(())
}

/// `vta/pcs/vote`: validate the ballot, build the cast, sign it as a key made for this cast
/// alone, and return the document for the client to send.
///
/// What the voter needs to check the cast later is recorded before the document is returned, so a
/// cast that can be counted is always one whose receipt is recognised, whether or not the answer
/// arrives.
#[allow(clippy::too_many_arguments)]
pub async fn vote(
    state: &AppState,
    caller: &Caller<'_>,
    context_id: &str,
    community: &str,
    published: &Value,
    manifest_value: &Value,
    ballot_value: &Value,
    version: TaskVersion,
    now: SystemTime,
) -> Result<Value> {
    let ballot: cast::Ballot = serde_json::from_value(ballot_value.clone())
        .map_err(|e| malformed(format!("ballot: {e}")))?;
    let _guard = write_lock().await;
    let Voting { key, rec, ticket } = voting(state, context_id, community, manifest_value).await?;
    require_ticket_first(version, ticket.is_some())?;
    let (manifest, digest) = voting_manifest(&rec, version, community, manifest_value, &ballot)?;
    if manifest.secrecy != register::SecrecyLevel::Open {
        return Err(malformed(
            "a sealed or tallied-encrypted election is cast with vta/pcs/vote-encrypted",
        ));
    }
    let (params, voting_key) = voting_params(community, published)?;
    if rec.voting_key != voting_key {
        return Err(PcsError::ParametersInvalid(
            "another voting key than registered".into(),
        ));
    }
    in_voting_window(&manifest, now)?;
    rules::check_ballot(&manifest, &digest, &ballot).map_err(rule)?;
    let ticket_text = ticket.ok_or(PcsError::NotFound)?;
    let ticket = Ticket::from_text(election_of(&rec)?, &ticket_text)
        .map_err(|e| PcsError::App(AppError::Internal(e.to_string())))?;
    let v = voter(state, caller, &rec, &params).await?;
    let mut rng = vti_voting::rand::rngs::OsRng;
    let cast = v
        .cast_wire(&params, &ticket, ballot_value, &mut rng)
        .map_err(|e| PcsError::App(AppError::Internal(format!("cast: {e}"))))?;

    let document = sign_as_one_time_key(&rec, cast_type(version), &cast, now).await?;
    let ballot = ballot_mac(&ticket_text, ballot_value)?;
    remember_cast(state, &rec, &key, "cast", &document, ballot).await?;
    Ok(json!({ "castDocument": document, "tag": cast["tag"] }))
}

/// Record what the cast in `document` is recognised by, wrapped: the leaf hash of its board entry;
/// its tag and digest, for a ballot box that commits it first and reveals it later (vote/0.6
/// item 11); and the key it is signed with, which its receipt is addressed to. Recorded at every version, since the version says nothing of the ballot box.
async fn remember_cast(
    state: &AppState,
    rec: &VoterRecord,
    key: &str,
    kind: &str,
    document: &Value,
    ballot: String,
) -> Result<()> {
    let cast = &document["payload"]["cast"];
    let issuer = document["issuer"]
        .as_str()
        .ok_or_else(|| PcsError::App(AppError::Internal("a cast without its issuer".into())))?;
    let tag = cast["tag"]
        .as_str()
        .ok_or_else(|| PcsError::App(AppError::Internal("a cast without its tag".into())))?;
    let mut casts = load_casts(state, key, rec.seed_id).await?;
    let leaf = entry_hash_of(&json!({ "kind": kind, "cast": cast }))?;
    casts.sent.push(SentCast {
        issuer: issuer.to_string(),
        leaf: leaf.clone(),
        ballot,
    });
    casts.leaves.push(leaf);
    if !casts.tags.iter().any(|t| t == tag) {
        casts.tags.push(tag.to_string());
    }
    casts
        .cast_digests
        .push(rules::digest_multibase(&Sha256::digest(jcs(cast)?).into()));
    save_casts(state, key, rec.seed_id, &casts).await?;
    // On the disk before the cast is anywhere: a vote counted after a power loss that took this
    // record would have a receipt nothing recognises.
    state.pcs_engine_ks.persist().await?;
    Ok(())
}

/// `vta/pcs/vote-encrypted`: `vta/pcs/vote` for the sealed and tallied-encrypted levels — the
/// ballot sealed to the election key, or encrypted option by option with its proofs, and the
/// attestation over the encrypted form (CONVENTIONS §9.4 – 9.5). The plaintext ballot never
/// leaves.
#[allow(clippy::too_many_arguments)]
pub async fn vote_encrypted(
    state: &AppState,
    caller: &Caller<'_>,
    context_id: &str,
    community: &str,
    published: &Value,
    manifest_value: &Value,
    ceremony: &Value,
    ballot_value: &Value,
    version: TaskVersion,
    now: SystemTime,
) -> Result<Value> {
    let ballot: cast::Ballot = serde_json::from_value(ballot_value.clone())
        .map_err(|e| malformed(format!("ballot: {e}")))?;
    let guard = write_lock().await;
    let Voting { key, rec, ticket } = voting(state, context_id, community, manifest_value).await?;
    require_ticket_first(version, ticket.is_some())?;
    // Before the digest: a manifest of another level is `wrongLevel`, whichever election's it is.
    if manifest_value["secrecy"] == "open" {
        return Err(PcsError::WrongLevel);
    }
    let (manifest, digest) = voting_manifest(&rec, version, community, manifest_value, &ballot)?;
    let trustees = manifest.trustees.as_ref().ok_or(PcsError::WrongLevel)?;
    // After `notFound`, which the specification puts first.
    let (params, voting_key) = voting_params(community, published)?;
    if rec.voting_key != voting_key {
        return Err(PcsError::ParametersInvalid(
            "another voting key than registered".into(),
        ));
    }
    let th = vti_voting::trustees::Threshold::new(
        u32::try_from(trustees.threshold).unwrap_or(0),
        u32::try_from(trustees.dids.len()).unwrap_or(0),
    )
    .map_err(|e| PcsError::ElectionKeyInvalid(e.to_string()))?;
    rules::check_ballot(&manifest, &digest, &ballot).map_err(rule)?;
    in_voting_window(&manifest, now)?;
    let ticket_text = ticket.ok_or(PcsError::NotFound)?;
    let election = election_of(&rec)?;
    // The key this VTA forms itself from the trustees' signed steps (CONVENTIONS §9.6): a key
    // handed to it could be one a community or a client holds.
    let requests = ceremony.as_array().ok_or_else(|| {
        PcsError::ElectionKeyInvalid("the ceremony is not a list of steps".into())
    })?;
    let kept = &rec.trustee_documents;
    let proven = vti_voting::steps::ProvenRequests::prove_requests(requests, |r| async move {
        step_signer(kept, &r).await
    })
    .await;
    let dids = trustees.dids.iter().map(|did| did.as_str());
    let unproven: Vec<&str> = dids
        .filter(|did| is_hosted(did))
        .filter(|did| {
            let mut steps = requests.iter().filter(|r| r["issuer"] == **did);
            steps.any(|r| proven.signer(r).is_none())
        })
        .collect();
    if !unproven.is_empty() {
        drop(guard);
        let closes = manifest.voting_closes_at.system_time();
        return Err(read_trustees_again(state, caller, &key, unproven, requests, closes).await?);
    }
    crate::auth::standing::recheck(caller.auth).await?;
    let dids: Vec<&str> = trustees.dids.iter().map(|d| d.as_str()).collect();
    let c = vti_voting::steps::replay(
        requests,
        vti_voting::steps::Election {
            community,
            election_id: &rec.election_id,
            trustees: &dids,
        },
        th,
        election.trustee_context(),
        &proven,
        now >= manifest.voting_opens_at.system_time(),
    )
    .map_err(PcsError::ElectionKeyInvalid)?;
    let ek = c
        .key()
        .cloned()
        .ok_or_else(|| PcsError::ElectionKeyInvalid("the ceremony formed no key".into()))?;
    let ticket = Ticket::from_text(election.clone(), &ticket_text)
        .map_err(|e| PcsError::App(AppError::Internal(e.to_string())))?;
    let v = voter(state, caller, &rec, &params).await?;
    let mut rng = vti_voting::rand::rngs::OsRng;
    let tag = v
        .tag_for(&params, &ticket, &mut rng)
        .map_err(|e| PcsError::App(AppError::Internal(format!("tag: {e}"))))?;
    let form =
        vti_voting::voter::encrypted_form(&manifest, &election, &ek, ballot_value, &tag, &mut rng)
            .map_err(|e| PcsError::BallotInvalid(e.to_string()))?;
    let cast = v
        .cast_encrypted_wire(&params, &ticket, &form, &mut rng)
        .map_err(|e| PcsError::App(AppError::Internal(format!("cast: {e}"))))?;
    let document = sign_as_one_time_key(&rec, encrypted_cast_type(version), &cast, now).await?;
    let ballot = ballot_mac(&ticket_text, ballot_value)?;
    remember_cast(state, &rec, &key, "encryptedCast", &document, ballot).await?;
    Ok(json!({ "castDocument": document, "tag": cast["tag"] }))
}

/// The `voting/ballot/cast` request, signed by a `did:key` made here and dropped here: no
/// record of it outlives this call (VTI-VOT-003).
async fn sign_as_one_time_key(
    rec: &VoterRecord,
    type_uri: &str,
    cast: &Value,
    now: SystemTime,
) -> Result<Value> {
    let mut seed = Zeroizing::new([0u8; 32]);
    vti_voting::rand::RngCore::fill_bytes(&mut vti_voting::rand::rngs::OsRng, &mut *seed);
    let public = ed25519_dalek::SigningKey::from_bytes(&seed)
        .verifying_key()
        .to_bytes();
    let did = format!(
        "did:key:{}",
        vta_sdk::did_key::ed25519_multibase_pubkey(&public)
    );
    let key = vta_sdk::trust_task_sign::HolderKey::from_did_key(
        &did,
        multibase::encode(multibase::Base::Base58Btc, *seed),
    )
    .map_err(|e| AppError::Internal(format!("one-time key: {e}")))?;
    let doc = json!({
        "id": format!("urn:uuid:{}", uuid::Uuid::new_v4()),
        "type": type_uri,
        "issuer": did,
        "recipient": rec.ballot_box,
        "issuedAt": crate::clock::rfc3339_secs(now),
        "expiresAt": crate::clock::rfc3339_secs(rec.voting_closes),
        "payload": { "community": rec.community, "electionId": rec.election_id, "cast": cast },
    });
    let mut typed: TrustTask<Value> =
        serde_json::from_value(doc).map_err(|e| AppError::Internal(e.to_string()))?;
    vta_sdk::trust_task_sign::sign_in_place_with(&mut typed, &key)
        .await
        .map_err(|e| AppError::Internal(format!("signing the cast: {e}")))?;
    Ok(serde_json::to_value(&typed).map_err(|e| AppError::Internal(e.to_string()))?)
}

/// What a document said to be signed by the ballot box is worth.
enum BoxProof {
    Verified,
    /// It verifies against no kept document that was the one to go by when it was signed. That
    /// settles nothing: the ballot box may have had a key this VTA never read.
    Unproven,
    /// Not the ballot box's, whatever its documents say.
    Refused(String),
}

/// Whether `did`'s keys are read from a document someone hosts, rather than from the DID.
fn is_hosted(did: &str) -> bool {
    !(did.starts_with("did:key:") || did.starts_with("did:peer:"))
}

/// Check `doc`, signed at `signed`, as the registered ballot box's, asking the network nothing.
async fn ballot_box_proof(rec: &VoterRecord, doc: &Value, signed: SystemTime) -> BoxProof {
    use vti_common::auth::{TrustTaskVmResolver, verify_trust_task_issuer};
    let ballot_box = rec.ballot_box.as_str();
    let is_box = |did: &str| vta_sdk::did_scid::same_reference(did, ballot_box);
    let proofs = match &doc["proof"] {
        Value::Array(set) => set.iter().collect(),
        one => vec![one],
    };
    let by_the_box = |p: &&Value| {
        let method = p["verificationMethod"].as_str().unwrap_or_default();
        method.split_once('#').is_some_and(|(did, _)| is_box(did))
    };
    if !doc["issuer"].as_str().is_some_and(is_box)
        || proofs.is_empty()
        || !proofs.iter().all(by_the_box)
    {
        return BoxProof::Refused("not signed by the registered ballot box".into());
    }
    if !is_hosted(ballot_box) {
        return match verify_trust_task_issuer(doc, &TrustTaskVmResolver::did_key_only()).await {
            Ok(_) => BoxProof::Verified,
            Err(e) => BoxProof::Refused(e.to_string()),
        };
    }
    for kept in &rec.ballot_box_documents {
        if kept.replaced.is_some_and(|at| signed >= at) {
            continue;
        }
        let Ok(document) = serde_json::from_value(kept.document.clone()) else {
            continue;
        };
        let resolver = TrustTaskVmResolver::for_document(ballot_box, document);
        if verify_trust_task_issuer(doc, &resolver).await.is_ok() {
            return BoxProof::Verified;
        }
    }
    BoxProof::Unproven
}

/// The DID document of the ballot box or of a trustee: as this process last read it, or, for
/// `again`, as its host gives it now. `None` if it cannot be had so, is too large, or `did` holds
/// its own keys.
async fn look_up(state: &AppState, did: &str, again: bool) -> Option<Value> {
    use vta_sdk::did_refresh::{Refreshed, refresh_cached};
    let resolver = state.did_resolver.as_ref().filter(|_| is_hosted(did))?;
    let asked = async {
        let fresh = again
            && matches!(
                refresh_cached(resolver, did).await,
                Refreshed::Fetched | Refreshed::Current
            );
        let resolved = resolver.resolve(did).await.ok()?;
        (!again || fresh || !resolved.cache_hit).then_some(resolved)
    };
    let resolved = tokio::time::timeout(LOOK_UP_TIMEOUT, asked).await.ok()??;
    let document = serde_json::to_value(resolved.doc).ok()?;
    let size = jcs(&document).ok()?.len();
    (size <= MAX_BALLOT_BOX_DOCUMENT_BYTES).then_some(document)
}

/// The DID documents of those `trustees` that are hosted, as [`look_up`] has them.
async fn look_up_trustees(
    state: &AppState,
    trustees: Vec<&str>,
    again: bool,
) -> BTreeMap<String, Option<Value>> {
    let hosted = trustees.into_iter().filter(|did| is_hosted(did));
    let read = futures_util::future::join_all(
        hosted.map(|did| async move { (did.to_string(), look_up(state, did, again).await) }),
    );
    read.await.into_iter().collect()
}

/// Read the documents of `trustees` again, a step of each of which in `requests` did not verify, and
/// give the refusal of the vote. The caller does not hold [`write_lock`]: a host may be slow.
async fn read_trustees_again(
    state: &AppState,
    caller: &Caller<'_>,
    key: &str,
    trustees: Vec<&str>,
    requests: &[Value],
    closes: SystemTime,
) -> Result<PcsError> {
    let read = look_up_trustees(state, trustees.clone(), true).await;
    let _guard = write_lock().await;
    crate::auth::standing::recheck(caller.auth).await?;
    let mut rec = record(state, key).await?.ok_or(PcsError::NotFound)?;
    let all_read = rec.keep_of_trustees(read);
    state.pcs_engine_ks.insert(key.to_string(), &rec).await?;
    let (mut revoked, mut unproven) = (false, false);
    for step in requests {
        let by = trustees.iter().find(|did| step["issuer"] == **did);
        if let Some(documents) = by.and_then(|did| rec.trustee_documents.get(*did)) {
            revoked |= key_revoked(documents, step);
            unproven |= step_signer(&rec.trustee_documents, step).await.is_none();
        }
    }
    let now = crate::clock::now();
    let what = if revoked {
        "The trustee has revoked the key this step is signed with, so the election's key cannot be \
         relied on. Ask the election's administrator"
            .to_string()
    } else if unproven && !all_read {
        format!(
            "The document could not be read again. Try again later: voting closes at {}",
            minute(closes)
        )
    } else if unproven {
        "It does not verify against the trustee's current document either. Ask the election's \
         administrator"
            .to_string()
    } else {
        return Ok(vote_again(now, closes));
    };
    Ok(PcsError::TrusteeReadAgain {
        why: format!("{NOTHING_CAST} {what}."),
        vote_from: None,
    })
}

/// Whether the newest of a trustee's `documents` marks the key that signed `step` as revoked. One
/// it no longer lists is not: the trustee may have a new key.
fn key_revoked(documents: &[Value], step: &Value) -> bool {
    let methods = |document: &'_ Value| -> Vec<Value> {
        let lists = ["verificationMethod", "assertionMethod"];
        let listed = lists.iter().filter_map(|list| document[*list].as_array());
        listed
            .flatten()
            .filter(|m| m.is_object())
            .cloned()
            .collect()
    };
    let name = |id: &Value| {
        id.as_str()
            .and_then(|id| Some(id.split_once('#')?.1.to_string()))
    };
    let proofs = match &step["proof"] {
        Value::Array(set) => set.iter().collect(),
        one => vec![one],
    };
    let signed: Vec<_> = proofs
        .iter()
        .filter_map(|p| name(&p["verificationMethod"]))
        .collect();
    let is_named = |m: &Value| name(&m["id"]).is_some_and(|id| signed.contains(&id));
    // The same key may be listed under another name now.
    let keys = documents.iter().flat_map(methods).filter(is_named);
    let keys: Vec<_> = keys.map(|m| m["publicKeyMultibase"].clone()).collect();
    let newest = documents.last().map(methods).unwrap_or_default();
    newest.iter().any(|m| {
        let key = &m["publicKeyMultibase"];
        !m["revoked"].is_null() && (is_named(m) || key.is_string() && keys.contains(key))
    })
}

/// How a refusal begins of a vote for which a trustee was looked up again.
const NOTHING_CAST: &str = "Nothing was cast: a trustee's step did not verify against the DID \
     document your VTA had of the trustee.";

/// How long a vote is best kept apart from the look-up of a trustee's document.
const TRUSTEE_READ_WAIT: std::time::Duration = std::time::Duration::from_mins(10);

/// The refusal of a vote whose trustees' steps verify now that a document was read again, at `now`:
/// when to vote again, which is at once if voting closes before the wait is over.
pub(crate) fn vote_again(now: SystemTime, closes: SystemTime) -> PcsError {
    let later = now + TRUSTEE_READ_WAIT;
    let (from, when) = if later < closes {
        (later, format!("Vote again from {} on.", minute(later)))
    } else {
        let when = format!(
            "Voting closes at {}, so do not wait: vote again at once. The host of that document \
             and the ballot box could then together link your VTA to your ballot by time.",
            minute(closes)
        );
        (now, when)
    };
    PcsError::TrusteeReadAgain {
        why: format!("{NOTHING_CAST} It has read the document again. {when}"),
        vote_from: Some(crate::clock::rfc3339_secs(from)),
    }
}

/// `t` to the minute, as a member reads it.
fn minute(t: SystemTime) -> String {
    let at = crate::clock::rfc3339_secs(t);
    format!("{} {} UTC", &at[..10], &at[11..16])
}

/// Who signed a trustee's `step`, by the trustee's documents in `kept` or, for a DID that holds its
/// own keys, by the DID. The network is asked nothing.
async fn step_signer(kept: &BTreeMap<String, Vec<Value>>, step: &Value) -> Option<String> {
    use vti_common::auth::{TrustTaskVmResolver, verify_trust_task_issuer};
    let issuer = step["issuer"].as_str()?;
    let Some(documents) = kept.get(issuer) else {
        let resolver = TrustTaskVmResolver::did_key_only();
        return verify_trust_task_issuer(step, &resolver).await.ok();
    };
    if key_revoked(documents, step) {
        return None;
    }
    for document in documents.iter().rev() {
        let document = serde_json::from_value(document.clone()).ok()?;
        let resolver = TrustTaskVmResolver::for_document(issuer, document);
        if let Ok(signer) = verify_trust_task_issuer(step, &resolver).await {
            return Some(signer);
        }
    }
    None
}

/// Read the ballot box's document for the member's check after close, and check the unchecked
/// receipts against it. Done at every such check, whatever is unchecked.
async fn read_after_close(
    state: &AppState,
    auth: &crate::auth::AuthClaims,
    key: &str,
    ballot_box: &str,
) -> Result<()> {
    let found = look_up(state, ballot_box, true).await;
    let _guard = write_lock().await;
    crate::auth::standing::recheck(auth).await?;
    let mut rec = record(state, key).await?.ok_or(PcsError::NotFound)?;
    if let Some(document) = found {
        rec.keep_document(document);
    }
    let mut casts = load_casts(state, key, rec.seed_id).await?;
    if !casts.unchecked.is_empty() {
        for kept in std::mem::take(&mut casts.unchecked) {
            match ballot_box_proof(&rec, &kept.receipt, kept.received).await {
                BoxProof::Verified => casts.receipts.push(kept.receipt),
                _ => casts.unchecked.push(kept),
            }
        }
        rec.unchecked = casts.unchecked.len();
        save_casts(state, key, rec.seed_id, &casts).await?;
    }
    state.pcs_engine_ks.insert(key.to_string(), &rec).await?;
    Ok(())
}

/// Keep `receipt` unchecked for the member's check after close, and say whether it is kept. The
/// caller holds [`write_lock`].
async fn keep_unchecked(
    state: &AppState,
    key: &str,
    casts: &mut VoterCasts,
    receipt: &Value,
) -> Result<bool> {
    if casts.unchecked.iter().any(|u| u.receipt == *receipt) {
        return Ok(true);
    }
    if jcs(receipt)?.len() > MAX_BALLOT_BOX_DOCUMENT_BYTES {
        return Ok(false);
    }
    let mut rec = record(state, key).await?.ok_or(PcsError::NotFound)?;
    if !casts.unchecked.is_empty() {
        let mut total = 0;
        for (_, value) in state.pcs_engine_ks.prefix_iter_raw("voter:").await? {
            total += serde_json::from_slice::<VoterRecord>(&value)
                .ok()
                .filter(|r| r.context_id == rec.context_id)
                .map_or(0, |r| r.unchecked);
        }
        if casts.unchecked.len() >= MAX_UNCHECKED_PER_TICKET || total >= MAX_UNCHECKED_PER_CONTEXT {
            return Ok(false);
        }
    }
    casts.unchecked.push(Unchecked {
        received: crate::clock::now(),
        receipt: receipt.clone(),
    });
    rec.unchecked = casts.unchecked.len();
    state.pcs_engine_ks.insert(key.to_string(), &rec).await?;
    save_casts(state, key, rec.seed_id, casts).await?;
    Ok(true)
}

/// The refusal of a receipt that is not proven.
fn unproven(rec: &VoterRecord, stored: bool, checked: Option<Checked>) -> PcsError {
    let why = if rec.read_since_close() {
        "the receipt is signed with a key that is in none of the ballot box's DID documents this \
         VTA has read, so it cannot be used as evidence"
    } else if stored {
        "the receipt does not verify against a DID document of the ballot box that this VTA has \
         read, so it is not checked yet. It is stored, and checked when you check your vote after \
         voting closes. Do not cast the vote again because of this"
    } else {
        "the receipt does not verify against a DID document of the ballot box that this VTA has \
         read, and this VTA can store no more such receipts: keep it yourself. Do not cast the \
         vote again because of this"
    };
    PcsError::ReceiptUnchecked {
        why: why.into(),
        stored,
        status: checked.map(Checked::as_str),
    }
}

/// Keep the head, proofs and entries that made a `notIncluded` or `revealMismatch` answer, with the
/// receipts of the cast they are about (`vta/pcs/voter/receipt`: evidence against the ballot box,
/// VTI-VOT-053). The same evidence is kept once, and no more than [`MAX_OMISSIONS_PER_CAST`] of each
/// kind for one cast.
async fn keep_omission(
    state: &AppState,
    key: &str,
    seed_id: u32,
    omission: Omission,
) -> Result<()> {
    let proofs = jcs(&json!([
        omission.checkpoint,
        omission.inclusion,
        omission.reveal_inclusion
    ]))?;
    if proofs.len() > MAX_OMISSION_BYTES {
        return Err(PcsError::EvidenceInvalid(
            "the checkpoint is larger than any board head".into(),
        ));
    }
    if jcs(&json!([omission.entry, omission.reveal]))?.len() > MAX_ENTRY_BYTES {
        return Err(PcsError::EvidenceInvalid(
            "the entries are larger than any board's".into(),
        ));
    }
    let _guard = write_lock().await;
    let mut casts = load_casts(state, key, seed_id).await?;
    if casts.receipts.is_empty() {
        // Swept since the receipt was kept: write nothing back.
        return Err(PcsError::NotFound);
    }
    if casts.omissions.contains(&omission) {
        return Ok(());
    }
    let alike =
        |o: &Omission| o.entry_hash == omission.entry_hash && o.mismatch == omission.mismatch;
    while casts.omissions.iter().filter(|o| alike(o)).count() >= MAX_OMISSIONS_PER_CAST {
        let Some(oldest) = casts.omissions.iter().position(alike) else {
            break;
        };
        casts.omissions.remove(oldest);
    }
    casts.omissions.push(omission);
    save_casts(state, key, seed_id, &casts).await
}

/// What a `vta/pcs/voter/receipt` request carries.
#[derive(Debug, Clone, Copy)]
pub struct ReceiptEvidence<'a> {
    pub receipt: &'a Value,
    pub checkpoint: Option<&'a Value>,
    pub inclusion: Option<&'a Value>,
    /// Version 0.2: the board entry at the receipt's leaf, for a committed cast.
    pub entry: Option<&'a Value>,
    /// Version 0.2: the `revealedCast` entry, and its audit path in the checkpoint.
    pub reveal: Option<&'a Value>,
    pub reveal_inclusion: Option<&'a Value>,
}

/// The status of a cast whose head was checked.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Checked {
    Included,
    NotIncluded,
    Revealed,
    RevealMismatch,
}

impl Checked {
    fn as_str(self) -> &'static str {
        match self {
            Self::Included => "included",
            Self::NotIncluded => "notIncluded",
            Self::Revealed => "revealed",
            Self::RevealMismatch => "revealMismatch",
        }
    }
}

/// A head the ballot box signed.
struct SignedHead {
    tree_size: u64,
    /// `None` if it cannot be read: a head too small for a cast omits it all the same.
    root: Option<[u8; 32]>,
}

fn evidence(why: impl Into<String>) -> PcsError {
    PcsError::EvidenceInvalid(why.into())
}

/// `checkpoint`, as a `voting/board/head` answer the registered ballot box signed for this election
/// (item 7.1).
async fn signed_head(
    rec: &VoterRecord,
    checkpoint: &Value,
    version: TaskVersion,
) -> Result<SignedHead> {
    match (checkpoint["type"].as_str(), version) {
        (Some(HEAD_TYPE), _) | (Some(HEAD_TYPE_0_2), TaskVersion::V0_5) => {}
        _ => {
            return Err(evidence(
                "the checkpoint is not a voting/board/head response",
            ));
        }
    }
    // The head says when it was signed; the community may have kept it for long since.
    let now = crate::clock::now();
    let signed = checkpoint["payload"]["head"]["issuedAt"]
        .as_str()
        .and_then(|at| affinidi_time::parse_rfc3339(at).ok())
        .map_or(now, |at: SystemTime| at.min(now));
    match ballot_box_proof(rec, checkpoint, signed).await {
        BoxProof::Verified => {}
        BoxProof::Refused(e) => return Err(evidence(e)),
        BoxProof::Unproven => {
            return Err(evidence(
                "the checkpoint does not verify against any of the ballot box's DID documents this \
                 VTA has read; it reads the document again when the receipts are listed after \
                 voting closes",
            ));
        }
    }
    let head = &checkpoint["payload"]["head"];
    if head["electionId"].as_str() != Some(rec.election_id.as_str()) {
        return Err(evidence("the checkpoint is for another election"));
    }
    Ok(SignedHead {
        tree_size: head["treeSize"]
            .as_u64()
            .ok_or_else(|| evidence("the head's tree size cannot be read"))?,
        root: head["rootHash"]
            .as_str()
            .and_then(rules::digest_from_multibase),
    })
}

/// Whether `inclusion`'s audit path leads from `leaf` at `index` to `head`'s root.
///
/// # Errors
/// [`PcsError::EvidenceInvalid`] for a path that proves nothing either way (item 7.3): one of
/// another length says nothing about this leaf, so it cannot say the ballot box omitted it.
fn in_head(head: &SignedHead, index: u64, leaf: &str, inclusion: &Value) -> Result<bool> {
    if inclusion["leafIndex"].as_u64() != Some(index)
        || inclusion["treeSize"].as_u64() != Some(head.tree_size)
    {
        return Err(evidence("the inclusion proof is for another leaf or head"));
    }
    let root = head
        .root
        .ok_or_else(|| evidence("the head's root cannot be read"))?;
    let leaf = rules::digest_from_multibase(leaf)
        .ok_or_else(|| evidence("the leaf hash cannot be read"))?;
    let path = inclusion["path"]
        .as_array()
        .map(|p| {
            p.iter()
                .map(|h| h.as_str().and_then(rules::digest_from_multibase))
                .collect::<Option<Vec<_>>>()
        })
        .unwrap_or(Some(Vec::new()))
        .ok_or_else(|| evidence("the audit path cannot be read"))?;
    let (index, size) = usize::try_from(index)
        .ok()
        .zip(usize::try_from(head.tree_size).ok())
        .ok_or_else(|| evidence("the head is larger than any board"))?;
    if board::inclusion_path_len(index, size) != Some(path.len()) {
        return Err(evidence(
            "the audit path has the wrong length for this leaf and head",
        ));
    }
    Ok(board::verify_inclusion(index, size, &leaf, &path, &root))
}

/// `vta/pcs/voter/receipt`: keep a receipt, and say whether a head the community kept includes
/// it, and after close whether the cast was revealed as this engine built it — keeping the head,
/// proofs and entries as well where the answer is against the ballot box.
///
/// Every answer rests on what the ballot box signed and what this engine recorded of its own
/// casts, never on what the request says of them.
pub async fn receipt(
    state: &AppState,
    context_id: &str,
    community: &str,
    election_id: &str,
    given: ReceiptEvidence<'_>,
    version: TaskVersion,
) -> Result<Value> {
    if given.reveal.is_some() != given.reveal_inclusion.is_some()
        || (given.reveal.is_some()
            && (given.entry.is_none() || given.checkpoint.is_none() || given.inclusion.is_none()))
    {
        return Err(malformed(
            "a reveal is checked with entry, checkpoint, inclusion and revealInclusion",
        ));
    }
    let receipt = given.receipt;
    let key = voter_key(context_id, community, election_id);
    // Item 3: an election a ticket was accepted for, though the ticket itself goes at close.
    let rec = record(state, &key)
        .await?
        .filter(|r| r.ticket_held)
        .ok_or(PcsError::NotFound)?;

    // The receipt: the ballot box's signed answer to a cast this engine built.
    match (receipt["type"].as_str(), version) {
        (Some(RECEIPT_TYPE | ENCRYPTED_RECEIPT_TYPE), _)
        | (Some(RECEIPT_TYPE_0_2), TaskVersion::V0_5) => {}
        _ => {
            return Err(PcsError::ReceiptInvalid(
                "not a voting/ballot/cast or cast-encrypted response".into(),
            ));
        }
    }
    // One already kept as checked was verified then, whatever keys the ballot box has now.
    let kept = load_casts(state, &key, rec.seed_id)
        .await?
        .receipts
        .contains(receipt);
    let proven = match ballot_box_proof(&rec, receipt, crate::clock::now()).await {
        _ if kept => true,
        BoxProof::Verified => true,
        BoxProof::Unproven => false,
        BoxProof::Refused(e) => return Err(PcsError::ReceiptInvalid(e)),
    };
    let recipient = receipt["recipient"].as_str().unwrap_or_default();
    let payload = &receipt["payload"];
    if payload["electionId"].as_str() != Some(election_id) {
        return Err(PcsError::ReceiptInvalid("for another election".into()));
    }
    let entry_hash = payload["entryHash"]
        .as_str()
        .unwrap_or_default()
        .to_string();
    let leaf_index = payload["leafIndex"]
        .as_u64()
        .ok_or_else(|| PcsError::ReceiptInvalid("names no board position".into()))?;

    // A committed cast (item 4.3): the entry the ballot box signed for, carrying this voter's tag.
    let committed = match given.entry {
        Some(e) if e["kind"] == "committedCast" && entry_hash_of(e)? == entry_hash => Some(e),
        _ => None,
    };
    let (casts, stored) = {
        let _guard = write_lock().await;
        let mut casts = load_casts(state, &key, rec.seed_id).await?;
        let own_commitment = committed
            .and_then(|e| e["tag"].as_str())
            .is_some_and(|tag| casts.tags.iter().any(|t| t == tag));
        if !own_commitment && !casts.leaves.contains(&entry_hash) {
            return Err(PcsError::ReceiptInvalid(
                "names no cast this engine built; where the ballot box commits each cast until \
                 close, pass the board entry at its position as `entry` \
                 (vta/pcs/voter/receipt/0.2)"
                    .into(),
            ));
        }
        // Each cast goes out under a key of its own, which the ballot box's answer is addressed
        // to: a receipt for nobody's says nothing of which cast it answers.
        if casts.sent_as(recipient).is_none() && casts.all_sent_known() {
            return Err(PcsError::ReceiptInvalid(
                "not addressed to the key of any cast this engine built".into(),
            ));
        }
        let stored = proven || keep_unchecked(state, &key, &mut casts, receipt).await?;
        if proven && !casts.receipts.contains(receipt) {
            casts.receipts.push(receipt.clone());
            save_casts(state, &key, rec.seed_id, &casts).await?;
        }
        (casts, stored)
    };

    let (Some(checkpoint), Some(inclusion)) = (given.checkpoint, given.inclusion) else {
        if !proven {
            return Err(unproven(&rec, stored, None));
        }
        return Ok(json!({ "electionId": election_id, "status": "kept", "leafIndex": leaf_index }));
    };
    let head = signed_head(&rec, checkpoint, version).await?;
    // Item 7.2 before 7.3: a head too small to hold the cast omits it, whatever path came with
    // it — the ballot box answers no inclusion read for a leaf past the head. Item 7.4 takes the
    // leaf recorded for the cast the receipt answers, which a dropped revote's does not name.
    let leaf = casts
        .answered_with_another(recipient, &entry_hash)
        .map_or(entry_hash.as_str(), |asked| asked.leaf.as_str());
    let mut checked = if leaf_index < head.tree_size && in_head(&head, leaf_index, leaf, inclusion)?
    {
        Checked::Included
    } else {
        Checked::NotIncluded
    };
    if checked == Checked::Included
        && let (Some(reveal), Some(path)) = (given.reveal, given.reveal_inclusion)
    {
        let committed =
            committed.ok_or_else(|| evidence("the entry is not the committed cast's"))?;
        checked = check_reveal(
            &casts, recipient, &head, leaf_index, committed, reveal, path,
        )?;
    }
    if !proven {
        // What the board shows of the cast rests on the head and on what this engine built.
        return Err(unproven(&rec, stored, Some(checked)));
    }
    if matches!(checked, Checked::NotIncluded | Checked::RevealMismatch) {
        let omission = Omission {
            entry_hash,
            recipient: receipt["recipient"].as_str().map(str::to_string),
            checkpoint: checkpoint.clone(),
            inclusion: inclusion.clone(),
            entry: committed.cloned(),
            reveal: given.reveal.cloned(),
            reveal_inclusion: given.reveal_inclusion.cloned(),
            mismatch: checked == Checked::RevealMismatch,
        };
        keep_omission(state, &key, rec.seed_id, omission).await?;
    }
    Ok(json!({
        "electionId": election_id,
        "status": checked.as_str(),
        "leafIndex": leaf_index,
    }))
}

/// Receipt/0.2 item 8: whether the `revealedCast` entry `reveal` is in the head, and opens the
/// committed entry at `leaf_index` as a cast this engine built.
///
/// It is to be the cast sent as `recipient`, or another of the same ballot. A ballot box that drops
/// a revote and answers it with the earlier cast shows a cast this engine did build, and so passes
/// item 8.3 as written; but not the one it was asked to count.
fn check_reveal(
    casts: &VoterCasts,
    recipient: &str,
    head: &SignedHead,
    leaf_index: u64,
    committed: &Value,
    reveal: &Value,
    inclusion: &Value,
) -> Result<Checked> {
    if reveal["kind"] != "revealedCast" {
        return Err(evidence("the reveal is not a revealedCast entry"));
    }
    let at = inclusion["leafIndex"]
        .as_u64()
        .ok_or_else(|| evidence("the reveal's position cannot be read"))?;
    if !in_head(head, at, &entry_hash_of(reveal)?, inclusion)? {
        return Ok(Checked::NotIncluded);
    }
    let leaf = entry_hash_of(&json!({ "kind": "cast", "cast": reveal["cast"] }))?;
    if commitment::check_reveal(leaf_index, committed, reveal).is_err()
        || !casts.built(&reveal["cast"])?
        || casts.answered_with_another(recipient, &leaf).is_some()
    {
        return Ok(Checked::RevealMismatch);
    }
    Ok(Checked::Revealed)
}

/// The omissions kept for an election: `(entryHash, checkpoint, inclusion)`, oldest first.
#[cfg(test)]
pub(crate) async fn kept_omissions(
    state: &AppState,
    context_id: &str,
    community: &str,
    election_id: &str,
) -> Vec<(String, Value, Value)> {
    let key = voter_key(context_id, community, election_id);
    let rec = record(state, &key).await.unwrap().unwrap();
    load_casts(state, &key, rec.seed_id)
        .await
        .unwrap()
        .omissions
        .into_iter()
        .map(|o| (o.entry_hash, o.checkpoint, o.inclusion))
        .collect()
}

/// An election's [`VoterCasts`], opened.
#[cfg(test)]
pub(crate) async fn casts_as_stored(
    state: &AppState,
    context_id: &str,
    community: &str,
    election_id: &str,
) -> Value {
    let key = voter_key(context_id, community, election_id);
    let rec = record(state, &key).await.unwrap().unwrap();
    let casts = load_casts(state, &key, rec.seed_id).await.unwrap();
    serde_json::to_value(&casts).unwrap()
}

/// Seal `casts` as given in place of an election's [`VoterCasts`], as another build wrote them.
#[cfg(test)]
pub(crate) async fn store_casts(
    state: &AppState,
    context_id: &str,
    community: &str,
    election_id: &str,
    casts: &Value,
) {
    let key = voter_key(context_id, community, election_id);
    let rec = record(state, &key).await.unwrap().unwrap();
    store_secret_json(
        &super::pcs::PcsDeps::of(state),
        &casts_key(&key),
        VOTER_CASTS_TYPE,
        rec.seed_id,
        casts,
    )
    .await
    .unwrap();
}

/// `vta/pcs/voter/receipts/list`: the ballot box recorded at registration and every receipt kept
/// for the election, whole and in the order kept, so the client can check each against the head
/// the community kept at close (VTI-VOT-053).
///
/// The answer's `ext` says the manifest digest the ticket was taken for, so the client can tell the
/// election it is shown now from that one (VTI-VOT-011), and its closing time. Once voting is over the
/// ballot box's DID document is read first; `unchecked` has the receipts that still do not verify,
/// which are not among `receipts`, and `documentReadAt` says when it was last read.
///
/// `documentReadAt` and `unchecked` go beyond item 5 of `vta/pcs/voter/receipts/list/0.1`, which
/// allows in the answer only what the receipts carry. `ext` is an open object there, so a client
/// that does not know them reads the rest as before.
pub async fn receipts(
    state: &AppState,
    auth: &crate::auth::AuthClaims,
    context_id: &str,
    community: &str,
    election_id: &str,
) -> Result<Value> {
    let key = voter_key(context_id, community, election_id);
    let mut rec = record(state, &key)
        .await?
        .filter(|r| r.ticket_held)
        .ok_or(PcsError::NotFound)?;
    // Only then: a client also reads this list to see whether the ticket is held.
    if crate::clock::now() >= rec.voting_closes {
        read_after_close(state, auth, &key, &rec.ballot_box).await?;
        rec = record(state, &key).await?.ok_or(PcsError::NotFound)?;
    }
    let casts = load_casts(state, &key, rec.seed_id).await?;
    let mut ext = json!({
        "manifestDigest": rec.manifest_digest,
        "votingClosesAt": crate::clock::rfc3339_secs(rec.voting_closes),
    });
    if let Some(allowed) = rec.allow_early_close {
        ext["allowEarlyClose"] = json!(allowed);
    }
    if let Some(last) = rec.ballot_box_documents.last() {
        ext["documentReadAt"] = json!(crate::clock::rfc3339_secs(last.read));
    }
    if !casts.unchecked.is_empty() {
        ext["unchecked"] = casts.unchecked.iter().map(|u| u.receipt.clone()).collect();
    }
    if let Some(floor) = rec.shown_crowd_floor {
        ext["crowdFloor"] = json!(floor);
    }
    Ok(json!({
        "electionId": election_id,
        "ballotBox": rec.ballot_box,
        "receipts": casts.receipts,
        "ext": { ELECTIONS_EXT: ext },
    }))
}

/// Discard what a voter engine keeps once it is of no more use (CONVENTIONS §5 item 3): the
/// ticket and its blinding state once voting closes — no ballot box admits a cast after — and the
/// record, its casts and receipts [`RECEIPT_RETENTION`] later. The voter key goes with the
/// record: it was never stored, and nothing names its path any more. Returns how many records
/// were removed whole.
///
/// Deleting needs no seed, so the storage thread runs this. Nothing is audited: a row naming the
/// election would be the pairing VTI-VOT-100 forbids.
pub async fn sweep(ks: &vti_common::store::KeyspaceHandle, now: SystemTime) -> Result<usize> {
    let _guard = write_lock().await;
    let mut removed = 0;
    for (key, value) in ks.prefix_iter_raw("voter:").await? {
        let key = String::from_utf8_lossy(&key).into_owned();
        // A row this build cannot read is left for an operator, never guessed at.
        let Ok(rec) = serde_json::from_slice::<VoterRecord>(&value) else {
            continue;
        };
        if now < rec.voting_closes {
            continue;
        }
        vta_keys::imported::delete_secret(ks, &key).await?;
        if now >= rec.voting_closes + RECEIPT_RETENTION {
            vta_keys::imported::delete_secret(ks, &casts_key(&key)).await?;
            ks.remove(key).await?;
            removed += 1;
        }
    }
    Ok(removed)
}
