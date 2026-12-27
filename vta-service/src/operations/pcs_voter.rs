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
//! | `secret:voter-casts:…` | the wrapped [`VoterCasts`]: the casts' leaf hashes, receipts, evidence of omissions |

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::time::SystemTime;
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
pub const RECEIPT_RETENTION: std::time::Duration = std::time::Duration::from_secs(30 * 86_400);

/// How many omissions are kept for one cast; past it the oldest goes. Each is evidence on its own,
/// and a client that checks against head after head must not grow the record without end.
pub(crate) const MAX_OMISSIONS_PER_CAST: usize = 8;

/// The largest checkpoint and inclusion kept as evidence, in canonical bytes: far above a signed
/// head and a 64-hash path, whatever suite signed it.
const MAX_OMISSION_BYTES: usize = 64 * 1024;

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
    /// The evidence behind every `notIncluded` answer (`vta/pcs/voter/receipt/0.1`, VTI-VOT-053),
    /// oldest first, at most [`MAX_OMISSIONS_PER_CAST`] a cast.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    omissions: Vec<Omission>,
}

/// A head the ballot box signed that does not show a cast it gave a receipt for.
#[derive(Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase")]
struct Omission {
    /// The cast's board leaf hash: what its receipts name as `entryHash`.
    entry_hash: String,
    /// The signed head, whole, exactly as received.
    checkpoint: Value,
    inclusion: Value,
}

/// Written by hand: a derived `Debug` would print the receipts' bearer tokens.
impl std::fmt::Debug for VoterCasts {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("VoterCasts")
            .field("leaves", &self.leaves.len())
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

/// `vta/pcs/voter/register`: the blinded ticket request under this election's voter key,
/// creating the key on first use — and, with a `member`, the request to the community signed as
/// that member.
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

    let _guard = write_lock().await;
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
    let _guard = write_lock().await;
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
        predicate_credential_system::serialization::from_multibase(&encoded)
            .map_err(|e| proto(e.into()))?,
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
    now: SystemTime,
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
    if now < manifest.voting_opens_at.system_time()
        || now >= manifest.voting_closes_at.system_time()
    {
        return Err(PcsError::NotOpen);
    }
    let st: VoterState = load_secret_json(
        &super::pcs::PcsDeps::of(state),
        &key,
        VOTER_STATE_TYPE,
        rec.seed_id,
    )
    .await?;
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
        &super::pcs::PcsDeps::of(state),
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
    now: SystemTime,
) -> Result<Value> {
    let manifest: register::Manifest = serde_json::from_value(manifest_value.clone())
        .map_err(|e| malformed(format!("manifest: {e}")))?;
    let ballot: cast::Ballot = serde_json::from_value(ballot_value.clone())
        .map_err(|e| malformed(format!("ballot: {e}")))?;
    let election_id = manifest.election_id.as_str().to_string();
    let key = voter_key(context_id, community, &election_id);

    let _guard = write_lock().await;
    let rec = record(state, &key).await?.ok_or(PcsError::NotFound)?;
    // After `notFound`, which the specification puts first.
    let (params, voting_key) = voting_params(community, published)?;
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
    if now < manifest.voting_opens_at.system_time()
        || now >= manifest.voting_closes_at.system_time()
    {
        return Err(PcsError::NotOpen);
    }
    let st: VoterState = load_secret_json(
        &super::pcs::PcsDeps::of(state),
        &key,
        VOTER_STATE_TYPE,
        rec.seed_id,
    )
    .await?;
    let Some(ticket_text) = st.ticket else {
        return Err(PcsError::NotFound);
    };
    let election = election_of(&rec)?;
    // The key this VTA forms itself from the trustees' signed steps (CONVENTIONS §9.6): a key
    // handed to it could be one a community or a client holds.
    let requests = ceremony.as_array().ok_or_else(|| {
        PcsError::ElectionKeyInvalid("the ceremony is not a list of steps".into())
    })?;
    let resolver = state.trust_task_vm_resolver();
    let resolver = &resolver;
    let proven = vti_voting::steps::ProvenRequests::prove_requests(requests, |r| async move {
        vti_common::auth::verify_trust_task_proof_value(&r, resolver)
            .await
            .ok()
    })
    .await;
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

/// The issuer a received document's proof verifies as, over the document as received.
async fn proven_issuer(state: &AppState, doc: &Value) -> std::result::Result<String, String> {
    let signer =
        vti_common::auth::verify_trust_task_proof_value(doc, &state.trust_task_vm_resolver())
            .await
            .map_err(|e| e.to_string())?;
    if doc["issuer"].as_str() != Some(signer.as_str()) {
        return Err("the proof is not the issuer's".into());
    }
    Ok(signer)
}

/// Keep the head and proof that made a `notIncluded` answer, with the receipts of the cast they
/// omit (`vta/pcs/voter/receipt/0.1`: evidence against the ballot box, VTI-VOT-053). The same
/// evidence is kept once, and no more than [`MAX_OMISSIONS_PER_CAST`] for one cast.
async fn keep_omission(
    state: &AppState,
    key: &str,
    seed_id: u32,
    omission: Omission,
) -> Result<()> {
    let size = serde_json_canonicalizer::to_vec(&json!([omission.checkpoint, omission.inclusion]))
        .map_err(|e| AppError::Internal(e.to_string()))?
        .len();
    if size > MAX_OMISSION_BYTES {
        return Err(PcsError::EvidenceInvalid(
            "the checkpoint is larger than any board head".into(),
        ));
    }
    let _guard = write_lock().await;
    let mut casts = load_casts(state, key, seed_id).await?;
    if !casts.leaves.contains(&omission.entry_hash) {
        // Swept since the receipt was kept: write nothing back.
        return Err(PcsError::NotFound);
    }
    if casts.omissions.contains(&omission) {
        return Ok(());
    }
    let of_cast = |o: &Omission| o.entry_hash == omission.entry_hash;
    while casts.omissions.iter().filter(|o| of_cast(o)).count() >= MAX_OMISSIONS_PER_CAST {
        let Some(oldest) = casts.omissions.iter().position(of_cast) else {
            break;
        };
        casts.omissions.remove(oldest);
    }
    casts.omissions.push(omission);
    store_secret_json(
        &super::pcs::PcsDeps::of(state),
        &casts_key(key),
        VOTER_CASTS_TYPE,
        seed_id,
        &casts,
    )
    .await
}

/// `vta/pcs/voter/receipt`: keep a receipt, and say whether a head the community kept includes
/// it — keeping the head and proof as well when they do not.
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
    // Item 3: an election a ticket was accepted for, though the ticket itself goes at close.
    let rec = record(state, &key)
        .await?
        .filter(|r| r.ticket_held)
        .ok_or(PcsError::NotFound)?;

    // The receipt: the ballot box's signed answer to a cast this engine built.
    if !matches!(
        receipt["type"].as_str(),
        Some(RECEIPT_TYPE | ENCRYPTED_RECEIPT_TYPE)
    ) {
        return Err(PcsError::ReceiptInvalid(
            "not a voting/ballot/cast or cast-encrypted response".into(),
        ));
    }
    let signer = proven_issuer(state, receipt)
        .await
        .map_err(PcsError::ReceiptInvalid)?;
    if signer != rec.ballot_box {
        return Err(PcsError::ReceiptInvalid(
            "not signed by the registered ballot box".into(),
        ));
    }
    let payload = &receipt["payload"];
    if payload["electionId"].as_str() != Some(election_id) {
        return Err(PcsError::ReceiptInvalid("for another election".into()));
    }
    let entry_hash = payload["entryHash"]
        .as_str()
        .unwrap_or_default()
        .to_string();
    let leaf_index = payload["leafIndex"].as_u64().unwrap_or_default();

    {
        let _guard = write_lock().await;
        let mut casts = load_casts(state, &key, rec.seed_id).await?;
        if !casts.leaves.contains(&entry_hash) {
            return Err(PcsError::ReceiptInvalid(
                "names no cast this engine built".into(),
            ));
        }
        if !casts.receipts.contains(receipt) {
            casts.receipts.push(receipt.clone());
            store_secret_json(
                &super::pcs::PcsDeps::of(state),
                &casts_key(&key),
                VOTER_CASTS_TYPE,
                rec.seed_id,
                &casts,
            )
            .await?;
        }
    }

    let (Some(checkpoint), Some(inclusion)) = (checkpoint, inclusion) else {
        return Ok(json!({ "electionId": election_id, "status": "kept", "leafIndex": leaf_index }));
    };
    let evidence = |why: &str| PcsError::EvidenceInvalid(why.to_string());
    if checkpoint["type"].as_str() != Some(HEAD_TYPE) {
        return Err(evidence(
            "the checkpoint is not a voting/board/head response",
        ));
    }
    let head_signer = proven_issuer(state, checkpoint)
        .await
        .map_err(PcsError::EvidenceInvalid)?;
    if head_signer != rec.ballot_box {
        return Err(evidence(
            "the checkpoint is not signed by the registered ballot box",
        ));
    }
    let head = &checkpoint["payload"]["head"];
    if head["electionId"].as_str() != Some(election_id) {
        return Err(evidence("the checkpoint is for another election"));
    }
    let tree_size = head["treeSize"]
        .as_u64()
        .ok_or_else(|| evidence("the head's tree size cannot be read"))?;
    let omission = || Omission {
        entry_hash: entry_hash.clone(),
        checkpoint: checkpoint.clone(),
        inclusion: inclusion.clone(),
    };
    // Consumer item 7.2 before 7.3: a head too small to hold the cast omits it, whatever path
    // came with it — the ballot box answers no inclusion read for a leaf past the head.
    if leaf_index >= tree_size {
        keep_omission(state, &key, rec.seed_id, omission()).await?;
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
    let (index, size) = usize::try_from(leaf_index)
        .ok()
        .zip(usize::try_from(tree_size).ok())
        .ok_or_else(|| evidence("the head is larger than any board"))?;
    // Item 7.3: a path of another length proves nothing about this leaf, so it cannot say the
    // ballot box omitted it.
    if board::inclusion_path_len(index, size) != Some(path.len()) {
        return Err(evidence(
            "the audit path has the wrong length for this leaf and head",
        ));
    }
    let included = board::verify_inclusion(index, size, &leaf, &path, &root);
    if !included {
        keep_omission(state, &key, rec.seed_id, omission()).await?;
    }
    Ok(json!({
        "electionId": election_id,
        "status": if included { "included" } else { "notIncluded" },
        "leafIndex": leaf_index,
    }))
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

/// `vta/pcs/voter/receipts/list`: the ballot box recorded at registration and every receipt kept
/// for the election, whole and in the order kept, so the client can check each against the head
/// the community kept at close (VTI-VOT-053).
pub async fn receipts(
    state: &AppState,
    context_id: &str,
    community: &str,
    election_id: &str,
) -> Result<Value> {
    let key = voter_key(context_id, community, election_id);
    let rec = record(state, &key).await?.ok_or(PcsError::NotFound)?;
    let casts = load_casts(state, &key, rec.seed_id).await?;
    Ok(json!({
        "electionId": election_id,
        "ballotBox": rec.ballot_box,
        "receipts": casts.receipts,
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
