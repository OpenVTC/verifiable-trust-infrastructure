//! The **trustee** role of the PCS engine (`vta/pcs/trustee/*`) — operations layer.
//!
//! A trustee of a sealed or tallied-encrypted election holds a transport key and a share of the
//! election key; together with `t − 1` other trustees it decrypts the result after close, and no
//! fewer can (VTI-VOT-062, VTI-VOT-063; `voting/_shared/0.1/CONVENTIONS.md` §9). The VTA is the
//! custodian of both, so a trustee's client never holds either:
//!
//! - **Derived, not stored, where it can be.** The first `trustee/enrol` for a (context,
//!   community, election, trustee) allocates a fresh path under the context's base
//!   (VTI-KEY-030). The transport secret and the dealing's polynomial are re-derived from it on
//!   every use, domain-separated, so a repeated `deal` is the same dealing and a `justify` reveals
//!   exactly the share that was dealt.
//! - **The key share is kept wrapped**, under the seed-derived KEK like every engine secret
//!   (`secret:trustee:…`): it is the sum of the other trustees' shares and cannot be re-derived.
//! - **Signed as the trustee persona, and nothing else.** Every answer is one `voting/trustees/*`
//!   request this engine built, signed with the trustee's `authentication` key through the gated
//!   oracle — never caller-supplied bytes.
//! - **Acting on evidence only** (CONVENTIONS §9.6 – 9.7). The ceremony arrives as the trustees'
//!   signed steps, each verified here; the transport keys dealt to are pinned at the first deal; a
//!   share is revealed only to a complaint its complainant signed; a key share once held is never
//!   replaced; and a decryption needs the community's signed authorization, once per election.
//!   Nothing a ballot box merely reports is believed.
//! - **Not below the crowd floor** (CONVENTIONS §10.3). The rules an election runs under are recorded
//!   at enrolment. Under those of `voting/election/register/0.5` the trustee decrypts only with the
//!   community's signed count of the tickets it issued, verified here, at or above the floor, and
//!   with enough casts to release text where any is asked for (VTI-VOT-065, VTI-VOT-066).
//!
//! | Key | Value |
//! |---|---|
//! | `trustee:<digest(context, community, election, trustee)>` | [`TrusteeRecord`] — public |
//! | `secret:trustee:…` | the wrapped key share |

use std::collections::BTreeSet;

use vti_voting::{ceremony::Ceremony, steps};

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256, Sha512};
use std::time::SystemTime;
use vti_specs::voting::election::register::v0_4 as register;
use vti_voting::{
    disclosure::{Crowd, Voting, Withheld, may_disclose_to, read_ticket_count},
    election::{Election, ElectionId},
    rand::{SeedableRng, rngs::OsRng, rngs::StdRng},
    rule_set::{self, CrowdRules, MIN_CROWD_FLOOR, RuleSet},
    rules,
    trustees::{
        Dealing, Share, Threshold, TransportKey, TransportSecret, TrusteeKey, deal, open_share,
        partial_decrypt, scalar_text, seal_share, verify_dealing, verify_share,
    },
    wire,
};
use zeroize::Zeroizing;

use super::pcs::{
    Caller, PcsError, Result, TaskVersion, allocate_member_path, digest_to_record,
    load_secret_json, member_seed, store_secret_json, write_lock,
};
use super::pcs_voter::{PersonaTicketSigner, TicketSigner};
use crate::error::AppError;
use crate::server::AppState;

/// What the trustee engine may reach (§5.8.3 of the post-quantum design): the PCS engine's
/// share (its records, member key allocation, custody), the persona logs a trustee's key is
/// found in, the stores the signing oracle gates on, and the verification-method resolver
/// for the ballot box's answers. Nothing else of the service's state.
pub struct TrusteeDeps<'a> {
    pcs: super::pcs::PcsDeps<'a>,
    persona: crate::operations::persona::PersonaStores<'a>,
    signing: crate::operations::room_issuance::SigningStores<'a>,
    vm_resolver: vti_common::auth::TrustTaskVmResolver,
}

impl<'a> TrusteeDeps<'a> {
    /// The trustee engine's share of the service's state.
    pub fn of(state: &'a AppState) -> Self {
        Self {
            pcs: super::pcs::PcsDeps::of(state),
            persona: crate::operations::persona::PersonaStores::from_state(state),
            signing: crate::operations::room_issuance::SigningStores::of(state),
            vm_resolver: state.trust_task_vm_resolver(),
        }
    }
}

const TRUSTEE_STATE_TYPE: &str = "pcs-trustee-state";
const DOMAIN_TRANSPORT_SECRET: &[u8] = b"vti/vote/trustee/transport-secret/v1";
const DOMAIN_DEAL: &[u8] = b"vti/vote/trustee/deal/v1";

/// The `voting/trustees/*` request types, bare: a ballot box dispatches them in this form.
fn task_uri(task: &str) -> String {
    format!("https://trusttasks.org/spec/voting/trustees/{task}/0.1")
}

/// A trustee engine's public record: one per (context, community, election, trustee).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TrusteeRecord {
    pub context_id: String,
    pub community: String,
    pub election_id: String,
    pub trustee: String,
    /// This trustee's index in the manifest's `trustees.dids`, from 1.
    pub index: u32,
    pub threshold: u32,
    pub trustees: u32,
    pub manifest_digest: String,
    /// The rules this trustee enrolled in the election under: how its manifest's digest is taken,
    /// its crowd floor and whether it is a small group vote. Never read from a later request
    /// (CONVENTIONS §10). A record from before this was kept has none: [`RuleSet::Earlier`].
    #[serde(default, skip_serializing_if = "RuleSet::is_earlier")]
    pub rules: RuleSet,
    /// The manifest's `textReleaseThreshold`, where it asks a text question (VTI-VOT-065). Kept
    /// with [`RuleSet::V0_5`], the only rules that need it here.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub text_release_threshold: Option<u64>,
    pub ballot_box: String,
    #[serde(with = "affinidi_time::serde_rfc3339")]
    pub voting_closes: SystemTime,
    /// When the manifest opens voting: no authorization may say voting closed before it
    /// (decrypt/0.2 item 4). `None` on a record enrolled before this was kept, until `keys`
    /// reads the manifest again.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        with = "affinidi_time::serde_rfc3339_option"
    )]
    pub voting_opens: Option<SystemTime>,
    pub path: String,
    pub seed_id: u32,
    /// The published transport key, as the wire carries it.
    pub transport_key: Value,
    pub dealt: bool,
    pub key_held: bool,
    #[serde(with = "affinidi_time::serde_rfc3339")]
    pub created_at: SystemTime,
    /// A digest of the transport keys the first dealing was sealed to: no later dealing goes to
    /// any others (deal/0.2 item 5).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dealt_to: Option<String>,
    /// The `targetsDigest` of the one authorized set this trustee decrypted (decrypt/0.2 item 5).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub decrypted: Option<String>,
}

/// The wrapped state: as secret as the key.
#[derive(Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
struct TrusteeState {
    /// The trustee's share of the election key, multibase.
    #[serde(default)]
    key_share: Option<String>,
}

/// Written by hand: a derived `Debug` would print the share.
impl std::fmt::Debug for TrusteeState {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TrusteeState")
            .field("key_share", &self.key_share.as_ref().map(|_| "<redacted>"))
            .finish()
    }
}

fn trustee_key(context_id: &str, community: &str, election_id: &str, trustee: &str) -> String {
    let mut h = Sha256::new();
    for f in [context_id, community, election_id, trustee] {
        h.update((f.len() as u64).to_be_bytes());
        h.update(f.as_bytes());
    }
    format!("trustee:{}", hex::encode(h.finalize()))
}

fn malformed(why: impl Into<String>) -> PcsError {
    PcsError::App(AppError::Validation(why.into()))
}

fn internal(why: impl std::fmt::Display) -> PcsError {
    PcsError::App(AppError::Internal(why.to_string()))
}

fn threshold(r: &TrusteeRecord) -> Result<Threshold> {
    Threshold::new(r.threshold, r.trustees).map_err(internal)
}

fn election_of(r: &TrusteeRecord) -> Result<Election> {
    let digest = rules::digest_from_multibase(&r.manifest_digest)
        .ok_or_else(|| internal("stored manifest digest"))?;
    let id = ElectionId::new(&r.election_id).map_err(|e| malformed(e.to_string()))?;
    Election::new(&r.community, id, digest).map_err(|e| malformed(e.to_string()))
}

fn election_ctx(r: &TrusteeRecord) -> Result<Vec<u8>> {
    Ok(election_of(r)?.trustee_context())
}

/// The signer for `trustee`, when this VTA holds an `authentication` key of it the caller may act
/// as — the same rule as the voter's member, answered as this role's code.
async fn signer<'a>(
    state: &'a TrusteeDeps<'_>,
    auth: &'a crate::auth::AuthClaims,
    trustee: &str,
) -> Result<PersonaTicketSigner<'a>> {
    PersonaTicketSigner::for_member_in(
        state.persona.reborrow(),
        state.signing.for_caller(auth),
        trustee,
    )
    .await
    .map_err(|_| PcsError::TrusteeNotHeld(trustee.to_string()))
}

/// One `voting/trustees/<task>` request to the ballot box, signed as the trustee.
async fn document(
    signer: &dyn TicketSigner,
    r: &TrusteeRecord,
    task: &str,
    mut payload: Value,
) -> Result<Value> {
    let now = crate::clock::now();
    let stamp = |t: SystemTime| crate::clock::rfc3339_secs(t);
    payload["community"] = json!(r.community);
    payload["electionId"] = json!(r.election_id);
    let mut doc = json!({
        "id": format!("urn:uuid:{}", uuid::Uuid::new_v4()),
        "type": task_uri(task),
        "issuer": r.trustee,
        "recipient": r.ballot_box,
        "issuedAt": stamp(now),
        "expiresAt": stamp(now + std::time::Duration::from_secs(3600)),
        "payload": payload,
    });
    signer.sign(&mut doc).await?;
    Ok(doc)
}

/// `vta/pcs/trustee/read` items 3 – 5: `voting/trustees/status` or `voting/election/show` for
/// one election, signed as `trustee` and addressed to `ballot_box` — nothing else, and nothing
/// kept. `read` has already been held to the two the task names; `status` and `election_show` are
/// the types the task's own version names for them.
///
/// # Errors
/// [`PcsError::TrusteeNotHeld`] for a DID this VTA holds no authentication key of the caller may
/// act as.
#[allow(clippy::too_many_arguments)]
pub async fn sign_read(
    state: &TrusteeDeps<'_>,
    auth: &crate::auth::AuthClaims,
    trustee: &str,
    community: &str,
    election_id: &str,
    ballot_box: &str,
    read: &str,
    status: &str,
    election_show: &str,
) -> Result<Value> {
    let type_uri = match read {
        "status" => status.to_string(),
        "election" => election_show.to_string(),
        other => {
            return Err(malformed(format!(
                "`{other}` is not a read this task signs"
            )));
        }
    };
    let signer = signer(state, auth, trustee).await?;
    let now = crate::clock::now();
    let stamp = |t: SystemTime| crate::clock::rfc3339_secs(t);
    let mut doc = json!({
        "id": format!("urn:uuid:{}", uuid::Uuid::new_v4()),
        "type": type_uri,
        "issuer": trustee,
        "recipient": ballot_box,
        "issuedAt": stamp(now),
        "expiresAt": stamp(now + std::time::Duration::from_secs(3600)),
        "payload": { "community": community, "electionId": election_id },
    });
    signer.sign(&mut doc).await?;
    Ok(doc)
}

/// The transport secret and the dealing's randomness, both from this election's member seed,
/// each under its own domain.
fn transport_secret(seed: &[u8; 32], index: u32) -> Result<TransportSecret> {
    let wide: [u8; 64] = Sha512::new()
        .chain_update(DOMAIN_TRANSPORT_SECRET)
        .chain_update(seed)
        .finalize()
        .into();
    TransportSecret::from_wide(index, &wide).map_err(internal)
}

fn deal_rng(seed: &[u8; 32]) -> StdRng {
    let s: [u8; 32] = Sha256::new()
        .chain_update(DOMAIN_DEAL)
        .chain_update(seed)
        .finalize()
        .into();
    StdRng::from_seed(s)
}

async fn record(state: &TrusteeDeps<'_>, key: &str) -> Result<TrusteeRecord> {
    state
        .pcs
        .pcs_engine_ks
        .get::<TrusteeRecord>(key.to_string())
        .await?
        .ok_or(PcsError::NotEnrolled)
}

/// Which election a `vta/pcs/trustee/{deal,keys,justify}` request is for, and its manifest.
#[derive(Debug, Clone, Copy)]
pub struct ElectionManifest<'a> {
    pub election_id: &'a str,
    pub manifest: &'a Value,
    pub version: TaskVersion,
}

/// What a `vta/pcs/trustee/enrol` request says of the election beside its manifest.
#[derive(Debug, Clone, Copy)]
pub enum Enrolment<'a> {
    /// Version 0.4 or earlier: the digest is the whole manifest's, and there is no crowd floor.
    Earlier,
    /// Version 0.5.
    V0_5 {
        election_id: &'a str,
        /// The digest the election was registered under, where the request names one.
        manifest_digest: Option<&'a str>,
        /// The crowd floor it was registered with, where the request names one.
        crowd_floor: Option<u64>,
    },
}

/// The rules and digest to enrol under (enrol/0.5 item 4), and whether the request itself stated
/// the crowd floor.
fn settle(
    community: &str,
    manifest: &Value,
    enrolment: Enrolment<'_>,
) -> Result<(RuleSet, [u8; 32], bool)> {
    let Enrolment::V0_5 {
        election_id,
        manifest_digest,
        crowd_floor,
    } = enrolment
    else {
        if manifest["community"].as_str() != Some(community) {
            return Err(malformed("the manifest names another community"));
        }
        let digest = rules::manifest_digest(manifest).map_err(|e| malformed(e.to_string()))?;
        return Ok((RuleSet::Earlier, digest, false));
    };
    let d = digest_to_record(manifest, manifest_digest)?;
    if manifest["community"].as_str() != Some(community)
        || manifest["electionId"].as_str() != Some(election_id)
    {
        return Err(PcsError::ManifestMismatch);
    }
    let crowd = match (d.projection, crowd_floor) {
        // The whole manifest's digest is an earlier election's, which has no floor.
        (false, Some(_)) => return Err(PcsError::ManifestMismatch),
        (false, None) => return Ok((RuleSet::Earlier, d.digest, false)),
        (true, None) if d.ambiguous => return Err(PcsError::RulesNotStated),
        (true, None) => CrowdRules::for_deployment(manifest, MIN_CROWD_FLOOR),
        (true, Some(floor)) => CrowdRules::registered(manifest, floor),
    }
    .map_err(|_| PcsError::ManifestMismatch)?;
    Ok((RuleSet::V0_5(crowd), d.digest, crowd_floor.is_some()))
}

/// The rules of a trustee enrolling again in an election it has under the same digest: they may
/// become stricter, never looser. An enrolment made by a version that could not say the election
/// runs under 0.5 takes its floor from the first that does.
fn stricter(held: RuleSet, asked: RuleSet, floor_stated: bool) -> Result<RuleSet> {
    match (held, asked) {
        (RuleSet::V0_5(h), RuleSet::V0_5(a)) if a.crowd_floor() > h.crowd_floor() => Ok(asked),
        (RuleSet::V0_5(h), RuleSet::V0_5(a))
            if floor_stated && a.crowd_floor() < h.crowd_floor() =>
        {
            Err(PcsError::ManifestMismatch)
        }
        (RuleSet::Earlier, _) => Ok(asked),
        _ => Ok(held),
    }
}

/// `vta/pcs/trustee/enrol`: this election's transport key, created on first use, and the
/// enrolment signed as the trustee.
#[allow(clippy::too_many_arguments)]
pub async fn enrol(
    state: &TrusteeDeps<'_>,
    caller: &Caller<'_>,
    auth: &crate::auth::AuthClaims,
    context_id: &str,
    community: &str,
    trustee: &str,
    manifest_value: &Value,
    enrolment: Enrolment<'_>,
) -> Result<Value> {
    let signer = signer(state, auth, trustee).await?;
    let listed = manifest_value
        .pointer("/trustees/dids")
        .and_then(Value::as_array)
        .is_some_and(|dids| dids.iter().any(|d| d == trustee));
    if !listed {
        return Err(PcsError::NotTrustee);
    }
    let (rule_set, digest, floor_stated) = settle(community, manifest_value, enrolment)?;
    let manifest = rule_set::read_manifest(&rule_set, manifest_value)
        .map_err(|e| malformed(format!("manifest: {e}")))?;
    let Some(trustees) = &manifest.trustees else {
        return Err(PcsError::NotTrustee);
    };
    let Some(pos) = trustees.dids.iter().position(|d| d.as_str() == trustee) else {
        return Err(PcsError::NotTrustee);
    };
    let index = pos as u32 + 1;
    let n = trustees.dids.len() as u32;
    let t = u32::try_from(trustees.threshold).map_err(|_| malformed("threshold"))?;
    Threshold::new(t, n).map_err(|e| malformed(e.to_string()))?;
    let digest_text = rules::digest_multibase(&digest);
    let election_id = manifest.election_id.as_str().to_string();
    let key = trustee_key(context_id, community, &election_id, trustee);
    let text_release_threshold = (!rule_set.is_earlier())
        .then(|| rule_set::text_threshold(&manifest))
        .flatten();

    let _guard = write_lock().await;
    let rec = match state
        .pcs
        .pcs_engine_ks
        .get::<TrusteeRecord>(key.clone())
        .await?
    {
        Some(mut existing) => {
            if existing.manifest_digest != digest_text {
                return Err(match enrolment {
                    Enrolment::Earlier => PcsError::ElectionChanged,
                    Enrolment::V0_5 { .. } => PcsError::ManifestMismatch,
                });
            }
            let settled = stricter(existing.rules, rule_set, floor_stated)?;
            if settled != existing.rules {
                existing.rules = settled;
                existing.text_release_threshold = text_release_threshold;
                state.pcs.pcs_engine_ks.insert(key, &existing).await?;
            }
            existing
        }
        None => {
            let (path, seed_id) = allocate_member_path(&state.pcs, context_id).await?;
            let mut rec = TrusteeRecord {
                context_id: context_id.to_string(),
                community: community.to_string(),
                election_id,
                trustee: trustee.to_string(),
                index,
                threshold: t,
                trustees: n,
                manifest_digest: digest_text,
                rules: rule_set,
                text_release_threshold,
                ballot_box: manifest.ballot_box.as_str().to_string(),
                voting_closes: manifest.voting_closes_at.system_time(),
                voting_opens: Some(manifest.voting_opens_at.system_time()),
                path,
                seed_id,
                transport_key: Value::Null,
                dealt: false,
                key_held: false,
                created_at: crate::clock::now(),
                dealt_to: None,
                decrypted: None,
            };
            let seed = member_seed(&state.pcs, caller, context_id, &rec.path, seed_id).await?;
            let secret = transport_secret(&seed, index)?;
            let tk = secret.publish(&election_ctx(&rec)?, &mut OsRng);
            rec.transport_key = wire::transport_key_value(&tk);
            state.pcs.pcs_engine_ks.insert(key, &rec).await?;
            rec
        }
    };
    let doc = document(
        &signer,
        &rec,
        "enrol",
        json!({ "transportKey": rec.transport_key }),
    )
    .await?;
    Ok(json!({ "document": doc }))
}

/// The ceremony as its signed steps establish it (CONVENTIONS §9.6): every request verified
/// here — its proof resolved and checked by this VTA, never taken as passed along — then replayed,
/// with the deadline once `votingOpensAt` has come.
async fn ceremony_from(
    state: &TrusteeDeps<'_>,
    auth: &crate::auth::AuthClaims,
    rec: &TrusteeRecord,
    manifest: &register::Manifest,
    requests: &Value,
    now: SystemTime,
) -> Result<Ceremony> {
    let requests = requests
        .as_array()
        .ok_or_else(|| PcsError::CeremonyInvalid("not a list of steps".into()))?;
    let resolver = state.vm_resolver.clone();
    let resolver = &resolver;
    let proven = steps::ProvenRequests::prove_requests(requests, |r| async move {
        vti_common::auth::verify_trust_task_issuer(&r, resolver)
            .await
            .ok()
    })
    .await;
    // The trustees were looked up meanwhile.
    crate::auth::standing::recheck(auth).await?;
    let dids: Vec<&str> = manifest
        .trustees
        .as_ref()
        .map(|t| t.dids.iter().map(|d| d.as_str()).collect())
        .unwrap_or_default();
    steps::replay(
        requests,
        steps::Election {
            community: &rec.community,
            election_id: &rec.election_id,
            trustees: &dids,
        },
        threshold(rec)?,
        election_ctx(rec)?,
        &proven,
        now >= manifest.voting_opens_at.system_time(),
    )
    .map_err(PcsError::CeremonyInvalid)
}

/// The request's manifest, required to be the one enrolled under: its digest by the rule recorded
/// (by the whole manifest's at a version before 0.5), and its community and election the
/// request's (deal, keys and justify/0.6 item 4).
fn manifest_of(rec: &TrusteeRecord, of: ElectionManifest<'_>) -> Result<register::Manifest> {
    let by = of.version.reads_by(rec.rules);
    let digest =
        rule_set::election_digest(&by, of.manifest).map_err(|e| malformed(e.to_string()))?;
    if rules::digest_multibase(&digest) != rec.manifest_digest
        || of.manifest["community"].as_str() != Some(rec.community.as_str())
        || of.manifest["electionId"].as_str() != Some(rec.election_id.as_str())
    {
        return Err(PcsError::ElectionChanged);
    }
    rule_set::read_manifest(&by, of.manifest).map_err(|e| malformed(format!("manifest: {e}")))
}

/// This trustee's dealing, the same on every call: commitments, proof and every share sealed to
/// its recipient's transport key.
fn dealing_for(
    r: &TrusteeRecord,
    seed: &[u8; 32],
    transport_keys: &[TransportKey],
) -> Result<(vti_voting::ceremony::SealedDealing, Vec<Share>)> {
    let th = threshold(r)?;
    let ctx = election_ctx(r)?;
    let mut rng = deal_rng(seed);
    let (dealing, shares) = deal(r.index, th, &ctx, &mut rng).map_err(internal)?;
    let mut sealed = std::collections::BTreeMap::new();
    for s in &shares {
        let to = transport_keys
            .iter()
            .find(|k| k.trustee == s.recipient)
            .ok_or_else(|| {
                PcsError::CeremonyInvalid(format!("no transport key for {}", s.recipient))
            })?;
        sealed.insert(
            s.recipient,
            seal_share(s, to, &ctx, &mut rng).map_err(internal)?,
        );
    }
    Ok((
        vti_voting::ceremony::SealedDealing {
            dealing,
            shares: sealed,
        },
        shares,
    ))
}

/// `vta/pcs/trustee/deal/0.3`: the dealing, sealed to the transport keys the ceremony's signed
/// enrolments establish — and only ever to those first dealt to.
#[allow(clippy::too_many_arguments)]
pub async fn deal_task(
    state: &TrusteeDeps<'_>,
    caller: &Caller<'_>,
    auth: &crate::auth::AuthClaims,
    context_id: &str,
    community: &str,
    trustee: &str,
    of: ElectionManifest<'_>,
    ceremony: &Value,
    now: SystemTime,
) -> Result<Value> {
    let signer = signer(state, auth, trustee).await?;
    let key = trustee_key(context_id, community, of.election_id, trustee);
    let _guard = write_lock().await;
    let mut rec = record(state, &key).await?;
    let manifest = manifest_of(&rec, of)?;
    let c = ceremony_from(state, caller.auth, &rec, &manifest, ceremony, now).await?;
    let tks: Vec<TransportKey> = c.transport_keys().copied().collect();
    if tks.len() != rec.trustees as usize {
        return Err(PcsError::CeremonyInvalid(
            "not every trustee has enrolled".into(),
        ));
    }
    if tks
        .iter()
        .find(|k| k.trustee == rec.index)
        .map(wire::transport_key_value)
        .as_ref()
        != Some(&rec.transport_key)
    {
        return Err(PcsError::CeremonyInvalid(
            "this trustee's transport key is not the one it published".into(),
        ));
    }
    let set: Vec<Value> = tks.iter().map(wire::transport_key_value).collect();
    let set_digest = hex::encode(Sha256::digest(
        serde_json_canonicalizer::to_vec(&set).map_err(internal)?,
    ));
    match &rec.dealt_to {
        Some(d) if *d != set_digest => return Err(PcsError::CeremonyChanged),
        Some(_) => {}
        None => {
            rec.dealt_to = Some(set_digest);
            rec.dealt = true;
            state.pcs.pcs_engine_ks.insert(key, &rec).await?;
        }
    }
    let seed = member_seed(&state.pcs, caller, context_id, &rec.path, rec.seed_id).await?;
    let (sd, _) = dealing_for(&rec, &seed, &tks)?;
    let doc = document(
        &signer,
        &rec,
        "deal",
        json!({ "dealing": wire::dealing_value(&sd) }),
    )
    .await?;
    Ok(json!({ "document": doc }))
}

/// `vta/pcs/trustee/keys/0.3`: open and check the shares dealt to this trustee, confirm, and — once
/// the ceremony forms the key — compute and keep this trustee's key share, never replacing one held.
#[allow(clippy::too_many_arguments)]
pub async fn keys(
    state: &TrusteeDeps<'_>,
    caller: &Caller<'_>,
    auth: &crate::auth::AuthClaims,
    context_id: &str,
    community: &str,
    trustee: &str,
    of: ElectionManifest<'_>,
    ceremony: &Value,
    now: SystemTime,
) -> Result<Value> {
    let signer = signer(state, auth, trustee).await?;
    let key = trustee_key(context_id, community, of.election_id, trustee);
    let _guard = write_lock().await;
    let mut rec = record(state, &key).await?;
    let manifest = manifest_of(&rec, of)?;
    let c = ceremony_from(state, caller.auth, &rec, &manifest, ceremony, now).await?;
    let th = threshold(&rec)?;
    let ctx = election_ctx(&rec)?;
    let dealt: Vec<_> = c.dealings().cloned().collect();
    if dealt.len() != th.n as usize {
        return Err(PcsError::CeremonyInvalid(
            "not every trustee has dealt".into(),
        ));
    }
    let seed = member_seed(&state.pcs, caller, context_id, &rec.path, rec.seed_id).await?;
    let secret = transport_secret(&seed, rec.index)?;
    let mut complaints = BTreeSet::new();
    let mut opened: Vec<Share> = Vec::new();
    for sd in &dealt {
        let dealer = sd.dealing.dealer;
        let share = verify_dealing(&sd.dealing, th, &ctx)
            .ok()
            .and_then(|()| sd.shares.get(&rec.index))
            .and_then(|s| open_share(&secret, dealer, s, &ctx).ok())
            .filter(|s| verify_share(&sd.dealing, s).is_ok());
        match share {
            Some(s) => opened.push(s),
            None => {
                complaints.insert(dealer);
            }
        }
    }

    if !c.confirmed().any(|j| j == rec.index) {
        let doc = document(
            &signer,
            &rec,
            "confirm",
            json!({ "trustee": rec.index, "complaints": complaints }),
        )
        .await?;
        return Ok(json!({ "complaints": complaints, "keyHeld": rec.key_held, "document": doc }));
    }
    let Some(ek) = c.key().cloned() else {
        return Ok(json!({ "complaints": complaints, "keyHeld": rec.key_held }));
    };
    // A share a dealer revealed on the board in answer to this trustee's complaint replaces the
    // one that failed; the ceremony checked it against the commitments.
    for k in c.complaints() {
        if k.recipient != rec.index {
            continue;
        }
        if let Some(value) = k.justified {
            opened.retain(|o| o.dealer != k.dealer);
            opened.push(Share {
                dealer: k.dealer,
                recipient: rec.index,
                value,
            });
            complaints.remove(&k.dealer);
        }
    }
    let qualified: Vec<Dealing> = dealt
        .iter()
        .filter(|d| ek.qualified.contains(&d.dealing.dealer))
        .map(|d| d.dealing.clone())
        .collect();
    let mine: Vec<Share> = opened
        .into_iter()
        .filter(|s| ek.qualified.contains(&s.dealer))
        .collect();
    let share = TrusteeKey::from_shares(rec.index, &mine, &qualified, &ek)
        .map_err(|_| PcsError::KeyMismatch)?;
    let text = multibase::encode(multibase::Base::Base58Btc, share.to_bytes());
    if rec.key_held {
        // Never replaced: a ceremony that forms another share for this trustee is refused.
        let st: TrusteeState =
            load_secret_json(&state.pcs, &key, TRUSTEE_STATE_TYPE, rec.seed_id).await?;
        if st.key_share.as_deref() != Some(text.as_str()) {
            return Err(PcsError::KeyMismatch);
        }
        return Ok(json!({ "complaints": complaints, "keyHeld": true }));
    }
    store_secret_json(
        &state.pcs,
        &key,
        TRUSTEE_STATE_TYPE,
        rec.seed_id,
        &TrusteeState {
            key_share: Some(text),
        },
    )
    .await?;
    rec.key_held = true;
    rec.voting_opens
        .get_or_insert(manifest.voting_opens_at.system_time());
    if !rec.rules.is_earlier() {
        rec.text_release_threshold = rule_set::text_threshold(&manifest);
    }
    state.pcs.pcs_engine_ks.insert(key, &rec).await?;
    Ok(json!({ "complaints": complaints, "keyHeld": true }))
}

/// `vta/pcs/trustee/justify/0.3`: the share this trustee dealt to `recipient`, in the clear — only
/// for a complaint that `recipient` itself signed (CONVENTIONS §9.6).
#[allow(clippy::too_many_arguments)]
pub async fn justify(
    state: &TrusteeDeps<'_>,
    caller: &Caller<'_>,
    auth: &crate::auth::AuthClaims,
    context_id: &str,
    community: &str,
    trustee: &str,
    of: ElectionManifest<'_>,
    ceremony: &Value,
    recipient: u32,
    now: SystemTime,
) -> Result<Value> {
    let signer = signer(state, auth, trustee).await?;
    let key = trustee_key(context_id, community, of.election_id, trustee);
    let rec = record(state, &key).await?;
    if !rec.dealt {
        return Err(PcsError::NoDealing);
    }
    let manifest = manifest_of(&rec, of)?;
    let c = ceremony_from(state, caller.auth, &rec, &manifest, ceremony, now).await?;
    if !c
        .complaints()
        .iter()
        .any(|k| k.dealer == rec.index && k.recipient == recipient)
    {
        return Err(PcsError::NoComplaint);
    }
    let th = threshold(&rec)?;
    let seed = member_seed(&state.pcs, caller, context_id, &rec.path, rec.seed_id).await?;
    // The polynomial alone, from the same randomness the dealing drew it with.
    let (_, shares) =
        deal(rec.index, th, &election_ctx(&rec)?, &mut deal_rng(&seed)).map_err(internal)?;
    let share = shares
        .iter()
        .find(|s| s.recipient == recipient)
        .ok_or_else(|| internal("share"))?;
    let doc = document(
        &signer,
        &rec,
        "justify",
        json!({ "dealer": rec.index, "recipient": recipient, "share": scalar_text(&share.value) }),
    )
    .await?;
    Ok(json!({ "document": doc }))
}

/// The community's `voting/trustees/authorize` request (CONVENTIONS §9.7), checked here: its
/// proof the community's, for this election and manifest, closed no later than now and no earlier
/// than voting opened, pinning exactly `targets`. Returns the `targetsDigest` it pins.
async fn authorized(
    state: &TrusteeDeps<'_>,
    rec: &TrusteeRecord,
    authorization: &Value,
    targets: &Value,
    now: SystemTime,
) -> Result<String> {
    let bad = |why: &str| PcsError::AuthorizationInvalid(why.to_string());
    // No fragment and `#request` name the same document (framework SPEC §4.4.1).
    let ty = authorization["type"].as_str().unwrap_or_default();
    if ty.strip_suffix("#request").unwrap_or(ty) != task_uri("authorize")
        || authorization["issuer"].as_str() != Some(rec.community.as_str())
    {
        return Err(bad("not the community's voting/trustees/authorize"));
    }
    let signer = vti_common::auth::verify_trust_task_issuer(authorization, &state.vm_resolver)
        .await
        .map_err(|e| bad(&format!("its proof does not verify: {e}")))?;
    if signer != rec.community {
        return Err(bad("its proof is not the community's"));
    }
    let p = &authorization["payload"];
    if p["community"].as_str() != Some(rec.community.as_str())
        || p["electionId"].as_str() != Some(rec.election_id.as_str())
        || p["manifestDigest"].as_str() != Some(rec.manifest_digest.as_str())
    {
        return Err(bad("another election's"));
    }
    let closed_at: SystemTime = p["closedAt"]
        .as_str()
        .and_then(crate::clock::parse)
        .ok_or_else(|| bad("closedAt"))?;
    if closed_at > now {
        return Err(bad("voting has not closed"));
    }
    if rec.voting_opens.is_some_and(|opens| closed_at < opens) {
        return Err(bad("closedAt is before voting opened"));
    }
    let list = targets.as_array().ok_or_else(|| malformed("targets"))?;
    let digest = vti_voting::audit::targets_digest(list).map_err(|e| malformed(e.to_string()))?;
    if p["targetCount"].as_u64() != Some(list.len() as u64)
        || p["targetsDigest"].as_str() != Some(digest.as_str())
    {
        return Err(bad("the targets are not the ones it pins"));
    }
    Ok(digest)
}

/// Decrypt/0.3 items 5 and 6 (CONVENTIONS §10.3): whether the community has signed a count of tickets
/// at or above this election's crowd floor, and enough casts are asked for to release their text.
/// The count is verified here, and nothing but the community's signature makes one: neither the
/// ballot box's word nor the caller's.
///
/// Called once the authorization holds, so `casts` is the number of targets the community pinned,
/// one for each counted cast.
async fn crowd_reached(
    state: &TrusteeDeps<'_>,
    rec: &TrusteeRecord,
    ticket_count: Option<&Value>,
    casts: u64,
) -> Result<()> {
    let below = |why: String| PcsError::BelowCrowdFloor(why);
    if rec.rules.is_earlier() {
        // Nothing here says what floor to hold it to, and no such election has a count.
        return Err(below(
            "this trustee enrolled in it as an election registered before \
             voting/election/register/0.5; decrypt it with vta/pcs/trustee/decrypt/0.2, or enrol \
             again naming its crowdFloor"
                .into(),
        ));
    }
    let request = ticket_count
        .ok_or_else(|| below("the community's signed ticketCount is not given".into()))?;
    let signer = vti_common::auth::verify_trust_task_issuer(request, &state.vm_resolver)
        .await
        .map_err(|e| below(format!("the ticketCount's proof does not verify: {e}")))?;
    let issued = read_ticket_count(request, &election_of(rec)?, &signer)
        .map_err(|e| below(format!("the ticketCount does not hold: {e}")))?;
    let crowd = Crowd {
        // As the authorization, already checked, states with the community's signature.
        voting: Voting::Closed,
        tickets_issued: Some(issued),
        distinct_tags: casts,
    };
    may_disclose_to(&rec.rules, rec.text_release_threshold, &crowd).map_err(|w| match w {
        Withheld::BelowTextThreshold { .. } => PcsError::BelowTextThreshold(w.to_string()),
        other => below(other.to_string()),
    })
}

/// The community's ticket count as a `vta/pcs/trustee/decrypt` request gives it.
#[derive(Debug, Clone, Copy)]
pub enum TicketCount<'a> {
    /// Version 0.2, which has no place for one.
    NotAsked,
    /// Version 0.3, as sent.
    Given(Option<&'a Value>),
}

/// `vta/pcs/trustee/decrypt`: this trustee's partial decryption of exactly the targets the
/// community authorized, once per election (VTI-VOT-063; CONVENTIONS §9.7) — and, for an election
/// run under the rules of `voting/election/register/0.5`, only at version 0.3 and above its crowd
/// floor.
#[allow(clippy::too_many_arguments)]
pub async fn decrypt(
    state: &TrusteeDeps<'_>,
    auth: &crate::auth::AuthClaims,
    context_id: &str,
    community: &str,
    election_id: &str,
    trustee: &str,
    targets: &Value,
    authorization: &Value,
    ticket_count: TicketCount<'_>,
    now: SystemTime,
) -> Result<Value> {
    let signer = signer(state, auth, trustee).await?;
    let key = trustee_key(context_id, community, election_id, trustee);
    let _guard = write_lock().await;
    let mut rec = record(state, &key)
        .await
        .map_err(|_| PcsError::KeyNotHeld)?;
    if !rec.key_held {
        return Err(PcsError::KeyNotHeld);
    }
    if matches!(ticket_count, TicketCount::NotAsked) && !rec.rules.is_earlier() {
        // The older version is no way around the crowd floor (decrypt/0.3 item 5).
        return Err(PcsError::App(AppError::Forbidden(
            "this election runs under voting/election/register/0.5: decrypt it with \
             vta/pcs/trustee/decrypt/0.3 and the community's ticketCount"
                .into(),
        )));
    }
    let digest = authorized(state, &rec, authorization, targets, now).await?;
    if let TicketCount::Given(count) = ticket_count {
        let casts = targets.as_array().map_or(0, Vec::len) as u64;
        crowd_reached(state, &rec, count, casts).await?;
    }
    // The community was looked up meanwhile.
    crate::auth::standing::recheck(auth).await?;
    match &rec.decrypted {
        Some(d) if *d != digest => return Err(PcsError::AlreadyDecrypted),
        Some(_) => {}
        None => {
            rec.decrypted = Some(digest);
            state.pcs.pcs_engine_ks.insert(key.clone(), &rec).await?;
        }
    }
    // On the disk before any partial is made, so that a power loss cannot lead to a second set of
    // targets. On a repeat too: the first may have failed here.
    state.pcs.pcs_engine_ks.persist().await?;
    let st: TrusteeState =
        load_secret_json(&state.pcs, &key, TRUSTEE_STATE_TYPE, rec.seed_id).await?;
    let text = Zeroizing::new(st.key_share.ok_or(PcsError::KeyNotHeld)?);
    let (_, bytes) = vta_sdk::bounded_multibase::decode(text.as_str()).map_err(internal)?;
    let bytes: [u8; 32] = bytes.try_into().map_err(|_| internal("key share"))?;
    let tk = TrusteeKey::from_bytes(rec.index, bytes).map_err(internal)?;
    let ctx = election_ctx(&rec)?;
    let partials = targets
        .as_array()
        .ok_or_else(|| malformed("targets"))?
        .iter()
        .map(|v| {
            let (t, ct) = wire::target(v).map_err(|e| malformed(e.to_string()))?;
            let p = partial_decrypt(&tk, &ct, &ctx, &mut OsRng);
            Ok(wire::partial_value(&t, &ct, &p))
        })
        .collect::<Result<Vec<_>>>()?;
    let doc = document(
        &signer,
        &rec,
        "decrypt",
        json!({ "trustee": rec.index, "partials": partials }),
    )
    .await?;
    Ok(json!({ "document": doc }))
}
