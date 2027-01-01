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
//!   checked against a head the community kept (VTI-VOT-053).
//! - **Nothing pairs the member with the cast in the clear.** The documents signed as the member
//!   are dropped once the ticket is held; what names a cast (its board leaf hash, its receipt) is
//!   wrapped like the ticket. Once voting closes the ticket is discarded, and
//!   [`RECEIPT_RETENTION`] later everything else ([`sweep`]; CONVENTIONS §5 item 3).
//!
//! Records (`pcs_engine` keyspace, beside the vetter and applicant records):
//!
//! | Key | Value |
//! |---|---|
//! | `voter:<digest(context, community, election)>` | [`VoterRecord`] — public |
//! | `secret:voter:…` | the wrapped [`VoterState`]: blinding state, ticket |
//! | `secret:voter-casts:…` | the wrapped [`VoterCasts`]: the casts' leaf hashes, receipts |

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use trust_tasks_rs::TrustTask;
use vti_specs::voting::{ballot::cast::v0_1 as cast, election::register::v0_4 as register};
use vti_voting::{
    board,
    election::{Election, ElectionId},
    rules::{self, RuleError},
    scheme::{Hvk, VotingParams},
    voter::{Ticket, TicketState, Voter},
};
use zeroize::Zeroizing;

use super::pcs::{
    Caller, PcsError, Result, allocate_member_path, load_secret_json, member_seed, proto,
    store_secret_json, write_lock,
};
use crate::error::AppError;
use crate::server::AppState;

const VOTER_STATE_TYPE: &str = "pcs-voter-state";
const VOTER_CASTS_TYPE: &str = "pcs-voter-casts";
const SUITE: &str = "ps-ddh-bls12381";
const CAST_TYPE: &str = "https://trusttasks.org/spec/voting/ballot/cast/0.1#request";
const CAST_ENCRYPTED_TYPE: &str =
    "https://trusttasks.org/spec/voting/ballot/cast-encrypted/0.1#request";
const RECEIPT_TYPE: &str = "https://trusttasks.org/spec/voting/ballot/cast/0.1#response";
const ENCRYPTED_RECEIPT_TYPE: &str =
    "https://trusttasks.org/spec/voting/ballot/cast-encrypted/0.1#response";
const HEAD_TYPE: &str = "https://trusttasks.org/spec/voting/board/head/0.1#response";

/// How long after voting closes a voter's casts and receipts are kept, so the member can still
/// check their cast against the board the result is counted from. Then the record goes.
pub const RECEIPT_RETENTION: chrono::TimeDelta = chrono::TimeDelta::days(30);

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
    pub voting_key: String,
    pub ballot_box: String,
    pub voting_closes: DateTime<Utc>,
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
    pub created_at: DateTime<Utc>,
}

/// What this VTA keeps of others beside a [`VoterRecord`], to check them by. Not in that public type,
/// whose fields are released, but in the same stored row ([`Stored`]).
#[derive(Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct Kept {
    /// The ballot box's DID documents as read with the ticket and at the member's checks after
    /// close, oldest first. What the ballot box signs is checked against them alone. Empty for a
    /// DID that holds its own keys, while none could be read, and in a record from before they
    /// were kept.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    ballot_box_documents: Vec<KeptDocument>,
    /// By trustee, for each whose DID is hosted: the first DID document this VTA read and the
    /// newest. Read with the ticket, and after a vote whose ceremony they did not verify; empty
    /// while none could be read. The trustees' steps are checked against these alone, and nothing
    /// else is.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    trustee_documents: BTreeMap<String, Vec<Value>>,
    /// The manifest's `allowEarlyClose`. None in a record from before it was kept.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    allow_early_close: Option<bool>,
    /// How many receipts [`VoterCasts`] keeps unchecked, for the limit of the context alone.
    #[serde(default, skip_serializing_if = "is_zero")]
    unchecked: usize,
}

/// The row at `voter_key`: the members of [`VoterRecord`] and of [`Kept`] in one object. One written
/// before the latter were kept is read with none of them, so nothing passes as checked by them.
struct Stored {
    record: VoterRecord,
    kept: Kept,
}

impl Serialize for Stored {
    fn serialize<S: serde::Serializer>(&self, to: S) -> std::result::Result<S::Ok, S::Error> {
        use serde::ser::Error;
        let object = |v: serde_json::Result<Value>| match v {
            Ok(Value::Object(members)) => Ok(members),
            Ok(_) => Err(S::Error::custom("not an object")),
            Err(e) => Err(S::Error::custom(e)),
        };
        let mut row = object(serde_json::to_value(&self.record))?;
        row.extend(object(serde_json::to_value(&self.kept))?);
        row.serialize(to)
    }
}

impl<'de> Deserialize<'de> for Stored {
    fn deserialize<D: serde::Deserializer<'de>>(from: D) -> std::result::Result<Self, D::Error> {
        use serde::de::Error;
        let row = Value::deserialize(from)?;
        Ok(Self {
            record: VoterRecord::deserialize(&row).map_err(D::Error::custom)?,
            kept: Kept::deserialize(&row).map_err(D::Error::custom)?,
        })
    }
}

impl std::ops::Deref for Stored {
    type Target = VoterRecord;
    fn deref(&self) -> &VoterRecord {
        &self.record
    }
}

impl std::ops::DerefMut for Stored {
    fn deref_mut(&mut self) -> &mut VoterRecord {
        &mut self.record
    }
}

/// A DID document of the ballot box, and when it was the one to go by.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct KeptDocument {
    document: Value,
    /// When it was last read.
    read: DateTime<Utc>,
    /// When another was read in its place: its keys count for what was signed before then.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    replaced: Option<DateTime<Utc>>,
}

impl Stored {
    /// Keep `document` as the ballot box's newest, read now.
    fn keep_document(&mut self, document: Value) {
        let read = Utc::now();
        if let Some(last) = self.kept.ballot_box_documents.last_mut() {
            if last.document == document {
                last.read = read;
                return;
            }
            last.replaced = Some(read);
        }
        if self.kept.ballot_box_documents.len() >= MAX_BALLOT_BOX_DOCUMENTS {
            self.kept.ballot_box_documents.remove(1);
        }
        self.kept.ballot_box_documents.push(KeptDocument {
            document,
            read,
            replaced: None,
        });
    }

    /// Keep what was `read` of trustees as the newest of each, and say whether all of it was read
    /// and had room.
    fn keep_of_trustees(&mut self, read: BTreeMap<String, Option<Value>>) -> bool {
        let size = |d: &Value| {
            let bytes = serde_json_canonicalizer::to_vec(d);
            bytes.map_or(MAX_TRUSTEE_DOCUMENTS_BYTES, |bytes| bytes.len())
        };
        let mut total: usize = self
            .kept
            .trustee_documents
            .values()
            .flatten()
            .map(size)
            .sum();
        let mut all = true;
        for (did, document) in read {
            let kept = self.kept.trustee_documents.entry(did).or_default();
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
        self.kept
            .ballot_box_documents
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
    received: DateTime<Utc>,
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
    /// Receipts as received, kept whole: each carries a bearer token for a private board.
    #[serde(default)]
    receipts: Vec<Value>,
    /// Receipts that do not verify against the ballot box's kept documents, which may lack the key:
    /// neither proven nor refuted. At most [`MAX_UNCHECKED_PER_TICKET`].
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    unchecked: Vec<Unchecked>,
}

/// Written by hand: a derived `Debug` would print the receipts' bearer tokens.
impl std::fmt::Debug for VoterCasts {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("VoterCasts")
            .field("leaves", &self.leaves.len())
            .field("receipts", &self.receipts.len())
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
    match load_secret_json(state, &casts_key(key), VOTER_CASTS_TYPE, seed_id).await {
        Err(PcsError::App(AppError::NotFound(_))) => Ok(VoterCasts::default()),
        other => other,
    }
}

async fn save_casts(state: &AppState, key: &str, seed_id: u32, casts: &VoterCasts) -> Result<()> {
    store_secret_json(state, &casts_key(key), VOTER_CASTS_TYPE, seed_id, casts).await
}

fn malformed(why: impl Into<String>) -> PcsError {
    PcsError::App(AppError::Validation(why.into()))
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

async fn record(state: &AppState, key: &str) -> Result<Option<Stored>> {
    Ok(state.pcs_engine_ks.get(key.to_string()).await?)
}

async fn voter(
    state: &AppState,
    caller: &Caller<'_>,
    r: &VoterRecord,
    params: &VotingParams,
) -> Result<Voter> {
    let seed = member_seed(state, caller, &r.context_id, &r.path, r.seed_id).await?;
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
    state: &'a AppState,
    auth: &'a crate::auth::AuthClaims,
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
        use crate::operations::persona::{PersonaStores, Relationship, persona_key_for};
        let not_held = || PcsError::MemberNotHeld(did.to_string());
        let key = persona_key_for(
            PersonaStores::from_state(state),
            auth,
            did,
            Relationship::Authentication,
        )
        .await
        .map_err(|_| not_held())?
        .ok_or_else(not_held)?;
        crate::operations::keys::require_key_nameable(
            &state.keys_ks,
            &state.acl_ks,
            auth,
            &key.key_id,
        )
        .await
        .map_err(|_| not_held())?;
        Ok(Self {
            state,
            auth,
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
        use crate::operations::room_issuance::{SigningContext, VtaKeySigner};
        let ctx = SigningContext {
            keys_ks: &self.state.keys_ks,
            imported_ks: &self.state.imported_ks,
            internal_ks: &self.state.internal_ks,
            contexts_ks: &self.state.contexts_ks,
            acl_ks: &self.state.acl_ks,
            seed_store: &self.state.seed_store,
            audit: &self.state.audit_sink,
            auth: self.auth,
        };
        let signer = VtaKeySigner::new(ctx, &self.key_id, &self.verification_method);
        let proof = affinidi_data_integrity::DataIntegrityProof::sign(
            &*doc,
            &signer,
            affinidi_data_integrity::SignOptions::new()
                .with_proof_purpose("authentication")
                .with_created(Utc::now()),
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
            state,
            auth,
            credential_id,
            member,
            Utc::now(),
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
            self.state,
            self.auth,
            &self.credential_id,
            community,
            nonce,
            purpose,
            Utc::now(),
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
    voting_closes: DateTime<Utc>,
    answer: &Value,
    version: TicketVersion,
    presenter: Option<&MembershipPresenter<'_>>,
) -> Result<Value> {
    let now = Utc::now();
    let expires = (now + chrono::Duration::hours(1)).min(voting_closes);
    let stamp = |t: DateTime<Utc>| t.to_rfc3339_opts(chrono::SecondsFormat::Secs, true);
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
    let now = Utc::now();
    let stamp = |t: DateTime<Utc>| t.to_rfc3339_opts(chrono::SecondsFormat::Secs, true);
    let id = format!("urn:uuid:{}", uuid::Uuid::new_v4());
    let mut doc = json!({
        "id": id,
        "type": type_uri,
        "issuer": member,
        "recipient": community,
        "issuedAt": stamp(now),
        "expiresAt": stamp(now + chrono::Duration::hours(1)),
        "payload": payload,
    });
    if let Some(p) = presenter {
        doc["payload"]["presentation"] = p.present(&id, community, "vtc/elections/show").await?;
    }
    signer.sign(&mut doc).await?;
    Ok(doc)
}

/// `vta/pcs/voter/register`: the blinded ticket request under this election's voter key,
/// creating the key on first use — and, with a `member`, the request to the community signed as
/// that member.
///
/// It waits for other hosts, and then asks whether the caller of the request under way still has
/// access; that has to be `caller`. Called outside a request it refuses, as nobody can be asked about
/// there. So does a task spawned from a request.
pub async fn register(
    state: &AppState,
    caller: &Caller<'_>,
    context_id: &str,
    community: &str,
    published: &Value,
    manifest_value: &Value,
    member: Option<&dyn TicketSigner>,
    version: TicketVersion,
    presenter: Option<&MembershipPresenter<'_>>,
) -> Result<Value> {
    let (params, voting_key) = voting_params(community, published)?;
    let manifest: register::Manifest = serde_json::from_value(manifest_value.clone())
        .map_err(|e| malformed(format!("manifest: {e}")))?;
    if manifest.community.as_str() != community {
        return Err(malformed("the manifest names another community"));
    }
    let digest = rules::manifest_digest(manifest_value).map_err(rule)?;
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
    crate::auth::standing::recheck_dispatched(Some(caller.did)).await?;
    if let Some(existing) = record(state, &key).await? {
        if existing.manifest_digest != digest_text || existing.voting_key != voting_key {
            return Err(PcsError::ElectionChanged);
        }
        if existing.ticket_held {
            return Err(PcsError::TicketHeld);
        }
        let mut answer = json!({
            "electionId": election_id,
            "manifestDigest": digest_text,
            "request": existing.request,
        });
        if let Some(signer) = member {
            let mut existing = existing;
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

    let (path, seed_id) = allocate_member_path(state, context_id).await?;
    let seed = member_seed(state, caller, context_id, &path, seed_id).await?;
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
        "id": vti_voting::scheme::point_text(v.id()).map_err(proto)?,
        "request": serde_json::to_value(&req).map_err(|e| AppError::Internal(e.to_string()))?,
    });
    let record = VoterRecord {
        context_id: context_id.to_string(),
        community: community.to_string(),
        election_id: election_id.clone(),
        manifest_digest: digest_text.clone(),
        voting_key,
        ballot_box: manifest.ballot_box.as_str().to_string(),
        voting_closes: manifest.voting_closes_at,
        suite: SUITE.to_string(),
        path,
        seed_id,
        id: request["id"].as_str().unwrap_or_default().to_string(),
        request: request.clone(),
        ticket_held: false,
        ticket_documents: Default::default(),
        created_at: Utc::now(),
    };
    store_secret_json(
        state,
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
    let kept = Kept {
        allow_early_close: Some(manifest_value["allowEarlyClose"] == true),
        ..Kept::default()
    };
    let mut rec = Stored { record, kept };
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
///
/// It waits for other hosts, and then asks whether the caller of the request under way still has
/// access; that has to be `caller`. Called outside a request it refuses, as nobody can be asked about
/// there. So does a task spawned from a request.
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
            let trustees = rec.kept.trustee_documents.iter();
            let unread = trustees.filter(|(_, documents)| documents.is_empty());
            let unread = unread.map(|(did, _)| did.as_str()).collect();
            let ballot_box = async {
                if rec.kept.ballot_box_documents.is_empty() {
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
    crate::auth::standing::recheck_dispatched(Some(caller.did)).await?;
    let mut rec = record(state, &key).await?.ok_or(PcsError::NotFound)?;
    if rec.voting_key != voting_key {
        return Err(PcsError::ParametersInvalid(
            "another voting key than registered".into(),
        ));
    }
    let mut st: VoterState = load_secret_json(state, &key, VOTER_STATE_TYPE, rec.seed_id).await?;
    let Some(encoded) = st.blinding.clone() else {
        return Err(PcsError::NoRequestInFlight);
    };
    let bytes = Zeroizing::new(
        vti_vetting_pcs::scheme::bytes_from_text(&encoded, vti_vetting_pcs::scheme::MAX_LIST_LEN)
            .map_err(proto)?,
    );
    let blinding = TicketState::from_bytes(&bytes).map_err(|e| proto(e.into()))?;
    let pre = vti_vetting_pcs::scheme::dec(answer["preCredential"].as_str().unwrap_or_default())
        .map_err(|e| PcsError::CredentialInvalid(e.to_string()))?;
    let election = election_of(&rec)?;
    let v = voter(state, caller, &rec, &params).await?;
    let ticket = v
        .accept_ticket(&params, &election, &pre, &blinding)
        .map_err(|e| PcsError::CredentialInvalid(e.to_string()))?;
    st.ticket = Some(
        ticket
            .to_text()
            .map_err(|e| PcsError::App(AppError::Internal(e.to_string())))?,
    );
    st.blinding = None;
    store_secret_json(state, &key, VOTER_STATE_TYPE, rec.seed_id, &st).await?;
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

/// `vta/pcs/vote`: validate the ballot, build the cast, sign it as a key made for this cast
/// alone, and return the document for the client to send.
#[allow(clippy::too_many_arguments)]
pub async fn vote(
    state: &AppState,
    caller: &Caller<'_>,
    context_id: &str,
    community: &str,
    published: &Value,
    manifest_value: &Value,
    ballot_value: &Value,
    now: DateTime<Utc>,
) -> Result<Value> {
    let (params, voting_key) = voting_params(community, published)?;
    let manifest: register::Manifest = serde_json::from_value(manifest_value.clone())
        .map_err(|e| malformed(format!("manifest: {e}")))?;
    let ballot: cast::Ballot = serde_json::from_value(ballot_value.clone())
        .map_err(|e| malformed(format!("ballot: {e}")))?;
    let election_id = manifest.election_id.as_str().to_string();
    let key = voter_key(context_id, community, &election_id);

    let _guard = write_lock().await;
    let rec = record(state, &key).await?.ok_or(PcsError::NotFound)?;
    if rec.voting_key != voting_key {
        return Err(PcsError::ParametersInvalid(
            "another voting key than registered".into(),
        ));
    }
    let digest = rules::manifest_digest(manifest_value).map_err(rule)?;
    if rules::digest_multibase(&digest) != rec.manifest_digest {
        return Err(PcsError::ManifestMismatch);
    }
    rules::check_ballot(&manifest, &digest, &ballot).map_err(rule)?;
    if manifest.secrecy != register::SecrecyLevel::Open {
        return Err(malformed(
            "a sealed or tallied-encrypted election is cast with vta/pcs/vote-encrypted",
        ));
    }
    if now < manifest.voting_opens_at || now >= manifest.voting_closes_at {
        return Err(PcsError::NotOpen);
    }
    let st: VoterState = load_secret_json(state, &key, VOTER_STATE_TYPE, rec.seed_id).await?;
    let Some(ticket_text) = st.ticket else {
        return Err(PcsError::NotFound);
    };
    let ticket = Ticket::from_text(election_of(&rec)?, &ticket_text)
        .map_err(|e| PcsError::App(AppError::Internal(e.to_string())))?;
    let v = voter(state, caller, &rec, &params).await?;
    let mut rng = vti_voting::rand::rngs::OsRng;
    let cast = v
        .cast_wire(&params, &ticket, ballot_value, &mut rng)
        .map_err(|e| PcsError::App(AppError::Internal(format!("cast: {e}"))))?;

    let document = sign_as_one_time_key(&rec, CAST_TYPE, &cast, now).await?;
    remember_leaf(state, &rec, &key, "cast", &cast).await?;
    Ok(json!({ "castDocument": document, "tag": cast["tag"] }))
}

/// Record the board leaf hash of a cast this engine built, wrapped, so its receipt is
/// recognised.
async fn remember_leaf(
    state: &AppState,
    rec: &VoterRecord,
    key: &str,
    kind: &str,
    cast: &Value,
) -> Result<()> {
    let entry_jcs = serde_json_canonicalizer::to_vec(&json!({ "kind": kind, "cast": cast }))
        .map_err(|e| AppError::Internal(e.to_string()))?;
    let mut casts = load_casts(state, key, rec.seed_id).await?;
    casts
        .leaves
        .push(rules::digest_multibase(&board::leaf_hash(&entry_jcs)));
    store_secret_json(
        state,
        &casts_key(key),
        VOTER_CASTS_TYPE,
        rec.seed_id,
        &casts,
    )
    .await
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
    now: DateTime<Utc>,
) -> Result<Value> {
    let (params, voting_key) = voting_params(community, published)?;
    let manifest: register::Manifest = serde_json::from_value(manifest_value.clone())
        .map_err(|e| malformed(format!("manifest: {e}")))?;
    let ballot: cast::Ballot = serde_json::from_value(ballot_value.clone())
        .map_err(|e| malformed(format!("ballot: {e}")))?;
    let election_id = manifest.election_id.as_str().to_string();
    let key = voter_key(context_id, community, &election_id);

    let guard = write_lock().await;
    let rec = record(state, &key).await?.ok_or(PcsError::NotFound)?;
    if rec.voting_key != voting_key {
        return Err(PcsError::ParametersInvalid(
            "another voting key than registered".into(),
        ));
    }
    let Some(trustees) = manifest
        .trustees
        .as_ref()
        .filter(|_| manifest.secrecy != register::SecrecyLevel::Open)
    else {
        return Err(PcsError::WrongLevel);
    };
    let th = vti_voting::trustees::Threshold::new(
        u32::try_from(trustees.threshold).unwrap_or(0),
        u32::try_from(trustees.dids.len()).unwrap_or(0),
    )
    .map_err(|e| PcsError::ElectionKeyInvalid(e.to_string()))?;
    let digest = rules::manifest_digest(manifest_value).map_err(rule)?;
    if rules::digest_multibase(&digest) != rec.manifest_digest {
        return Err(PcsError::ManifestMismatch);
    }
    rules::check_ballot(&manifest, &digest, &ballot).map_err(rule)?;
    if now < manifest.voting_opens_at || now >= manifest.voting_closes_at {
        return Err(PcsError::NotOpen);
    }
    let st: VoterState = load_secret_json(state, &key, VOTER_STATE_TYPE, rec.seed_id).await?;
    let Some(ticket_text) = st.ticket else {
        return Err(PcsError::NotFound);
    };
    let election = election_of(&rec)?;
    // The key this VTA forms itself from the trustees' signed steps (CONVENTIONS §9.6): a key
    // handed to it could be one a community or a client holds.
    let requests = ceremony.as_array().ok_or_else(|| {
        PcsError::ElectionKeyInvalid("the ceremony is not a list of steps".into())
    })?;
    let kept = &rec.kept.trustee_documents;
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
        let closes = manifest.voting_closes_at;
        return Err(read_trustees_again(state, caller, &key, unproven, requests, closes).await?);
    }
    crate::auth::standing::recheck_dispatched(Some(caller.did)).await?;
    let dids: Vec<&str> = trustees.dids.iter().map(|d| d.as_str()).collect();
    let c = vti_voting::steps::replay(
        requests,
        vti_voting::steps::Election {
            community,
            election_id: &election_id,
            trustees: &dids,
        },
        th,
        election.trustee_context(),
        &proven,
        now >= manifest.voting_opens_at,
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
    let document = sign_as_one_time_key(&rec, CAST_ENCRYPTED_TYPE, &cast, now).await?;
    remember_leaf(state, &rec, &key, "encryptedCast", &cast).await?;
    Ok(json!({ "castDocument": document, "tag": cast["tag"] }))
}

/// The `voting/ballot/cast` request, signed by a `did:key` made here and dropped here: no
/// record of it outlives this call (VTI-VOT-003).
async fn sign_as_one_time_key(
    rec: &VoterRecord,
    type_uri: &str,
    cast: &Value,
    now: DateTime<Utc>,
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
        "issuedAt": now.to_rfc3339_opts(chrono::SecondsFormat::Secs, true),
        "expiresAt": rec.voting_closes.to_rfc3339_opts(chrono::SecondsFormat::Secs, true),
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
async fn ballot_box_proof(rec: &Stored, doc: &Value, signed: DateTime<Utc>) -> BoxProof {
    use vti_common::auth::{TrustTaskVmResolver, verify_trust_task_proof_value};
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
        return match verify_trust_task_proof_value(doc, &TrustTaskVmResolver::did_key_only()).await
        {
            Ok(_) => BoxProof::Verified,
            Err(e) => BoxProof::Refused(e.to_string()),
        };
    }
    for kept in &rec.kept.ballot_box_documents {
        if kept.replaced.is_some_and(|at| signed >= at) {
            continue;
        }
        let Ok(document) = serde_json::from_value(kept.document.clone()) else {
            continue;
        };
        let resolver = TrustTaskVmResolver::for_document(ballot_box, document);
        if verify_trust_task_proof_value(doc, &resolver).await.is_ok() {
            return BoxProof::Verified;
        }
    }
    BoxProof::Unproven
}

/// The DID document of the ballot box or of a trustee: as this process last read it, or, for
/// `again`, as its host gives it now. `None` if it cannot be had so, is too large, or `did` holds
/// its own keys.
async fn look_up(state: &AppState, did: &str, again: bool) -> Option<Value> {
    let resolver = state.did_resolver.as_ref().filter(|_| is_hosted(did))?;
    let asked = async {
        if again {
            vta_sdk::did_refresh::evict_for_fresh_resolve(resolver, did).await;
        }
        let resolved = resolver.resolve(did).await.ok()?;
        (!again || !resolved.cache_hit).then_some(resolved)
    };
    let resolved = tokio::time::timeout(LOOK_UP_TIMEOUT, asked).await.ok()??;
    let document = serde_json::to_value(resolved.doc).ok()?;
    let size = serde_json_canonicalizer::to_vec(&document).ok()?.len();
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
    closes: DateTime<Utc>,
) -> Result<PcsError> {
    let read = look_up_trustees(state, trustees.clone(), true).await;
    let _guard = write_lock().await;
    crate::auth::standing::recheck_dispatched(Some(caller.did)).await?;
    let mut rec = record(state, key).await?.ok_or(PcsError::NotFound)?;
    let all_read = rec.keep_of_trustees(read);
    state.pcs_engine_ks.insert(key.to_string(), &rec).await?;
    let (mut revoked, mut unproven) = (false, false);
    for step in requests {
        let by = trustees.iter().find(|did| step["issuer"] == **did);
        if let Some(documents) = by.and_then(|did| rec.kept.trustee_documents.get(*did)) {
            revoked |= key_revoked(documents, step);
            unproven |= step_signer(&rec.kept.trustee_documents, step)
                .await
                .is_none();
        }
    }
    let now = Utc::now();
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
const TRUSTEE_READ_WAIT: chrono::Duration = chrono::Duration::minutes(10);

/// The refusal of a vote whose trustees' steps verify now that a document was read again, at `now`:
/// when to vote again, which is at once if voting closes before the wait is over.
pub(crate) fn vote_again(now: DateTime<Utc>, closes: DateTime<Utc>) -> PcsError {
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
        vote_from: Some(from.to_rfc3339_opts(chrono::SecondsFormat::Secs, true)),
    }
}

/// `t` to the minute, as a member reads it.
fn minute(t: DateTime<Utc>) -> String {
    t.format("%Y-%m-%d %H:%M UTC").to_string()
}

/// Who signed a trustee's `step`, by the trustee's documents in `kept` or, for a DID that holds its
/// own keys, by the DID. The network is asked nothing.
async fn step_signer(kept: &BTreeMap<String, Vec<Value>>, step: &Value) -> Option<String> {
    use vti_common::auth::{TrustTaskVmResolver, verify_trust_task_proof_value};
    let issuer = step["issuer"].as_str()?;
    let Some(documents) = kept.get(issuer) else {
        let resolver = TrustTaskVmResolver::did_key_only();
        return verify_trust_task_proof_value(step, &resolver).await.ok();
    };
    if key_revoked(documents, step) {
        return None;
    }
    for document in documents.iter().rev() {
        let document = serde_json::from_value(document.clone()).ok()?;
        let resolver = TrustTaskVmResolver::for_document(issuer, document);
        if let Ok(signer) = verify_trust_task_proof_value(step, &resolver).await {
            return Some(signer);
        }
    }
    None
}

/// Read the ballot box's document for the member's check after close, and check the unchecked
/// receipts against it. Done at every such check, whatever is unchecked.
async fn read_after_close(state: &AppState, key: &str, ballot_box: &str) -> Result<()> {
    let found = look_up(state, ballot_box, true).await;
    let _guard = write_lock().await;
    // Whoever the request under way is for; outside one nobody can be asked about, and it is refused.
    crate::auth::standing::recheck_dispatched(None).await?;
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
        rec.kept.unchecked = casts.unchecked.len();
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
    if serde_json_canonicalizer::to_vec(receipt)
        .is_ok_and(|bytes| bytes.len() > MAX_BALLOT_BOX_DOCUMENT_BYTES)
    {
        return Ok(false);
    }
    let mut rec = record(state, key).await?.ok_or(PcsError::NotFound)?;
    if !casts.unchecked.is_empty() {
        let mut total = 0;
        for (_, value) in state.pcs_engine_ks.prefix_iter_raw("voter:").await? {
            total += serde_json::from_slice::<Stored>(&value)
                .ok()
                .filter(|r| r.context_id == rec.context_id)
                .map_or(0, |r| r.kept.unchecked);
        }
        if casts.unchecked.len() >= MAX_UNCHECKED_PER_TICKET || total >= MAX_UNCHECKED_PER_CONTEXT {
            return Ok(false);
        }
    }
    casts.unchecked.push(Unchecked {
        received: Utc::now(),
        receipt: receipt.clone(),
    });
    rec.kept.unchecked = casts.unchecked.len();
    state.pcs_engine_ks.insert(key.to_string(), &rec).await?;
    save_casts(state, key, rec.seed_id, casts).await?;
    Ok(true)
}

/// The refusal of a receipt that is not proven.
fn unproven(rec: &Stored, stored: bool, on_board: Option<bool>) -> PcsError {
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
        on_board,
    }
}

/// `vta/pcs/voter/receipt`: keep a receipt, and say whether a head the community kept includes
/// it.
#[allow(clippy::too_many_arguments)]
pub async fn receipt(
    state: &AppState,
    context_id: &str,
    community: &str,
    election_id: &str,
    receipt: &Value,
    checkpoint: Option<&Value>,
    inclusion: Option<&Value>,
) -> Result<Value> {
    let key = voter_key(context_id, community, election_id);
    let rec = record(state, &key).await?.ok_or(PcsError::NotFound)?;

    // The receipt: the ballot box's signed answer to a cast this engine built.
    if !matches!(
        receipt["type"].as_str(),
        Some(RECEIPT_TYPE | ENCRYPTED_RECEIPT_TYPE)
    ) {
        return Err(PcsError::ReceiptInvalid(
            "not a voting/ballot/cast or cast-encrypted response".into(),
        ));
    }
    // One already kept as checked was verified then, whatever keys the ballot box has now.
    let kept = load_casts(state, &key, rec.seed_id)
        .await?
        .receipts
        .contains(receipt);
    let proven = match ballot_box_proof(&rec, receipt, Utc::now()).await {
        _ if kept => true,
        BoxProof::Verified => true,
        BoxProof::Unproven => false,
        BoxProof::Refused(e) => return Err(PcsError::ReceiptInvalid(e)),
    };
    let payload = &receipt["payload"];
    if payload["electionId"].as_str() != Some(election_id) {
        return Err(PcsError::ReceiptInvalid("for another election".into()));
    }
    let entry_hash = payload["entryHash"]
        .as_str()
        .unwrap_or_default()
        .to_string();
    let leaf_index = payload["leafIndex"].as_u64().unwrap_or_default();

    let stored = {
        let _guard = write_lock().await;
        let mut casts = load_casts(state, &key, rec.seed_id).await?;
        if !casts.leaves.contains(&entry_hash) {
            return Err(PcsError::ReceiptInvalid(
                "names no cast this engine built".into(),
            ));
        }
        let stored = proven || keep_unchecked(state, &key, &mut casts, receipt).await?;
        if proven && !casts.receipts.contains(receipt) {
            casts.receipts.push(receipt.clone());
            save_casts(state, &key, rec.seed_id, &casts).await?;
        }
        stored
    };

    let (Some(checkpoint), Some(inclusion)) = (checkpoint, inclusion) else {
        if !proven {
            return Err(unproven(&rec, stored, None));
        }
        return Ok(json!({ "electionId": election_id, "status": "kept", "leafIndex": leaf_index }));
    };
    let evidence = |why: &str| PcsError::EvidenceInvalid(why.to_string());
    if checkpoint["type"].as_str() != Some(HEAD_TYPE) {
        return Err(evidence(
            "the checkpoint is not a voting/board/head response",
        ));
    }
    // The head says when it was signed; the community may have kept it for long since.
    let now = Utc::now();
    let signed = checkpoint["payload"]["head"]["issuedAt"]
        .as_str()
        .and_then(|at| at.parse().ok())
        .map_or(now, |at: DateTime<Utc>| at.min(now));
    match ballot_box_proof(&rec, checkpoint, signed).await {
        BoxProof::Verified => {}
        BoxProof::Refused(e) => return Err(evidence(&e)),
        BoxProof::Unproven => {
            return Err(evidence(
                "the checkpoint does not verify against any of the ballot box's DID documents this \
                 VTA has read; it reads the document again when the receipts are listed after \
                 voting closes",
            ));
        }
    }
    let head = &checkpoint["payload"]["head"];
    if head["electionId"].as_str() != Some(election_id) {
        return Err(evidence("the checkpoint is for another election"));
    }
    let tree_size = head["treeSize"].as_u64().unwrap_or_default();
    // Consumer item 7.2 before 7.3: a head too small to hold the cast omits it, whatever path
    // came with it — the ballot box answers no inclusion read for a leaf past the head.
    if leaf_index >= tree_size && !proven {
        return Err(unproven(&rec, stored, Some(false)));
    }
    if leaf_index >= tree_size {
        return Ok(json!({
            "electionId": election_id,
            "status": "notIncluded",
            "leafIndex": leaf_index,
        }));
    }
    if inclusion["leafIndex"].as_u64() != Some(leaf_index)
        || inclusion["treeSize"].as_u64() != Some(tree_size)
    {
        return Err(evidence("the inclusion proof is for another leaf or head"));
    }
    let root = rules::digest_from_multibase(head["rootHash"].as_str().unwrap_or_default())
        .ok_or_else(|| evidence("the head's root cannot be read"))?;
    let leaf = rules::digest_from_multibase(&entry_hash)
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
    let included =
        board::verify_inclusion(leaf_index as usize, tree_size as usize, &leaf, &path, &root);
    if !proven {
        return Err(unproven(&rec, stored, Some(included)));
    }
    Ok(json!({
        "electionId": election_id,
        "status": if included { "included" } else { "notIncluded" },
        "leafIndex": leaf_index,
    }))
}

/// The `ext` namespace a client is told under what its ticket was taken for.
pub const ELECTIONS_EXT: &str = "org.openvtc.elections";

/// `vta/pcs/voter/receipts/list`: the ballot box recorded at registration and every receipt kept
/// for the election, whole and in the order kept, so the client can check each against the head
/// the community kept at close (VTI-VOT-053).
///
/// The answer's `ext` says the manifest digest the ticket was taken for, so the client can tell the
/// election it is shown now from that one (VTI-VOT-011). It says none before a ticket is held.
///
/// `documentReadAt` and `unchecked` go beyond item 5 of `vta/pcs/voter/receipts/list/0.1`, which
/// allows in the answer only what the receipts carry. `ext` is an open object there, so a client
/// that does not know them reads the rest as before.
///
/// Once voting has closed the ballot box's document is read first, and nothing is answered unless the
/// caller of the request under way still has access after that wait. The function is not given a
/// caller: called outside a request, or in a task spawned from one, it refuses then.
pub async fn receipts(
    state: &AppState,
    context_id: &str,
    community: &str,
    election_id: &str,
) -> Result<Value> {
    let key = voter_key(context_id, community, election_id);
    let mut rec = record(state, &key).await?.ok_or(PcsError::NotFound)?;
    // Only then: a client also reads this list to see whether the ticket is held.
    if Utc::now() >= rec.voting_closes {
        read_after_close(state, &key, &rec.ballot_box).await?;
        rec = record(state, &key).await?.ok_or(PcsError::NotFound)?;
    }
    let casts = load_casts(state, &key, rec.seed_id).await?;
    let mut answer = json!({
        "electionId": election_id,
        "ballotBox": rec.ballot_box,
        "receipts": casts.receipts,
    });
    if !rec.ticket_held {
        return Ok(answer);
    }
    let mut ext = json!({
        "manifestDigest": rec.manifest_digest,
        "votingClosesAt": rec.voting_closes.to_rfc3339_opts(chrono::SecondsFormat::Secs, true),
    });
    if let Some(allowed) = rec.kept.allow_early_close {
        ext["allowEarlyClose"] = json!(allowed);
    }
    if let Some(last) = rec.kept.ballot_box_documents.last() {
        ext["documentReadAt"] = json!(last.read.to_rfc3339_opts(chrono::SecondsFormat::Secs, true));
    }
    if !casts.unchecked.is_empty() {
        ext["unchecked"] = casts.unchecked.iter().map(|u| u.receipt.clone()).collect();
    }
    answer["ext"] = json!({ ELECTIONS_EXT: ext });
    Ok(answer)
}

/// Discard what a voter engine keeps once it is of no more use (CONVENTIONS §5 item 3): the
/// ticket and its blinding state once voting closes — no ballot box admits a cast after — and the
/// record, its casts and receipts [`RECEIPT_RETENTION`] later. The voter key goes with the
/// record: it was never stored, and nothing names its path any more. Returns how many records
/// were removed whole.
///
/// Deleting needs no seed, so the storage thread runs this. Nothing is audited: a row naming the
/// election would be the pairing VTI-VOT-100 forbids.
pub async fn sweep(ks: &vti_common::store::KeyspaceHandle, now: DateTime<Utc>) -> Result<usize> {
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

#[cfg(test)]
mod tests {
    use super::*;

    /// A row as VTI-Fig-R6 writes it.
    fn released() -> Value {
        json!({
            "contextId": "member", "community": "did:web:c.example", "electionId": "agm",
            "manifestDigest": "zD", "votingKey": "zK", "ballotBox": "did:web:b.example",
            "votingCloses": "2026-12-01T00:00:00Z", "suite": SUITE, "path": "m/1'/2'", "seedId": 3,
            "id": "zI", "request": { "label": "voter/agm" },
            "ticketDocuments": { "did:key:zM": { "id": "urn:uuid:1" } },
            "ticketHeld": false, "createdAt": "2026-11-01T00:00:00.123456789Z",
        })
    }

    #[tokio::test]
    async fn a_released_row_is_read_with_nothing_kept_and_so_proves_nothing() {
        let row: Stored = serde_json::from_value(released()).unwrap();
        assert!(row.kept.ballot_box_documents.is_empty() && row.kept.trustee_documents.is_empty());
        assert!(row.kept.allow_early_close.is_none() && row.kept.unchecked == 0);
        assert!(!row.read_since_close());
        let doc = json!({ "issuer": "did:web:b.example",
            "proof": { "verificationMethod": "did:web:b.example#k" } });
        let proof = ballot_box_proof(&row, &doc, Utc::now()).await;
        assert!(matches!(proof, BoxProof::Unproven));
        assert_eq!(serde_json::to_value(&row).unwrap(), released());
    }

    #[test]
    fn a_row_with_what_is_kept_reads_and_writes_the_same_and_the_released_type_reads_it() {
        let mut row = released();
        row["ballotBoxDocuments"] = json!([
            { "document": { "id": "did:web:b.example" }, "read": "2026-11-01T00:00:00Z",
              "replaced": "2026-11-02T00:00:00Z" },
            { "document": { "id": "did:web:b.example", "n": 1 }, "read": "2026-11-02T00:00:00Z" },
        ]);
        row["trusteeDocuments"] = json!({ "did:web:t.example": [{ "id": "did:web:t.example" }],
            "did:web:u.example": [] });
        row["allowEarlyClose"] = json!(true);
        row["unchecked"] = json!(2);
        let stored: Stored = serde_json::from_slice(&serde_json::to_vec(&row).unwrap()).unwrap();
        assert_eq!(stored.kept.ballot_box_documents.len(), 2);
        assert_eq!(stored.kept.unchecked, 2);
        assert_eq!(serde_json::to_value(&stored).unwrap(), row);
        let public: VoterRecord = serde_json::from_value(row).unwrap();
        assert_eq!(public.seed_id, 3);
    }
}
