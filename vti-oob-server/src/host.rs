//! What a service supplies: [`OobHost`].
//!
//! The handlers ([`crate::tasks`]) own the check order, the record and every
//! refusal the family defines. The host owns its identity, its keys, its
//! gates and what an approval turns into. Every host method is called at a
//! fixed point in that order, documented on the method, so a host cannot
//! move a check by implementing it.

use std::net::IpAddr;
use std::time::Duration;

use serde_json::Value;
use trust_tasks_rs::{FreshnessPolicy, TrustTask};
use vti_common::error::AppError;
use vti_common::store::KeyspaceHandle;
use vti_trust_task_server::{AcceptedIdStore, TrustTaskOutcome};

use crate::audience::Audience;
use crate::http::HttpContext;
use crate::record::OobRequest;
use crate::types::{GRANT_TYPE, GRANT_V0_4_TYPE, GRANT_V0_5_TYPE, StepProof};

/// The least time a refused `prove` takes to answer, by default
/// ([`OobHost::prove_refusal_floor`]).
///
/// [`Gate::Known`] refuses a DID the service does not know after one local
/// lookup, while a DID it does know goes on to be resolved and its proof
/// verified before it can fail. Unpadded, the difference in response time
/// says whether a DID is in the service's records — the membership oracle
/// T15 exists to close, and a refusal that discloses a subject's existence
/// (VTI-OPS-035). `auth/oob/prove` service item 7 requires a non-member and a
/// bad signature to get the same `auth/oob:notAuthorized`; the floor makes
/// them the same in time too. Two seconds covers an ordinary resolution; a
/// resolution slower than the floor still shows. The successful path is not
/// held: only the approver's own key reaches it.
pub const DEFAULT_PROVE_REFUSAL_FLOOR: Duration = Duration::from_secs(2);

/// The default [`OobHost::carried_proof_timeout`]: how long resolving an
/// approver's DID to verify its carried `identify` may take. Generous, as the
/// workspace's other resolution bounds are (5 to 10 s): it bounds a resource,
/// it is not a timing defence.
pub const DEFAULT_CARRIED_PROOF_TIMEOUT: Duration = Duration::from_secs(10);

/// The greatest age of a carried document's `issuedAt` the default
/// [`OobHost::freshness_policy`] accepts, before the clock-skew tolerance.
///
/// A carried `identify` or `grant` is signed moments before it is carried,
/// inside a decision window of [`crate::DECISION_WINDOW_SECS`], so five
/// minutes is ample. A stated `expiresAt` can only shorten it: the policy's
/// expiry horizon is this same age, so a sender cannot make the service
/// accept its document — or remember its `id` (VTI-OPS-029) — for longer.
pub const CARRIED_MAX_AGE: Duration = Duration::from_secs(300);

/// The acceptance window carried documents are held to by default
/// ([`OobHost::freshness_policy`]): `issuedAt` required, at most
/// [`CARRIED_MAX_AGE`] old (plus the skew), and an `expiresAt` honoured only
/// up to that same age, never beyond it. The accepted-id record for a carried
/// document is then kept for minutes, not the thirty days a stated
/// `expiresAt` may claim under the spine's window (VTI-OPS-028).
pub fn carried_freshness_policy() -> FreshnessPolicy {
    FreshnessPolicy::default()
        .with_max_age(CARRIED_MAX_AGE)
        .with_expiry_horizon(CARRIED_MAX_AGE)
        .requiring_issued_at()
}

/// Where in the flow [`OobHost::gate`] is asked about the identity that is
/// signing in.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Gate {
    /// `prove`, step 3: the carried `identify`'s issuer, **before** its proof
    /// is verified or its DID resolved (T15). Answer from local records only:
    /// a DID the service does not know at all is refused here, unresolved.
    /// Nothing about the refusal reaches the wallet beyond the vague
    /// `notAuthorized`, so [`Eligibility::RefusedTelling`] is read as
    /// [`Eligibility::Refused`] at this gate.
    Known,
    /// `prove`, step 5a: after the identify's proof verified and the number
    /// matched. The person has only chosen an identity and typed the number:
    /// they have not seen step 2's requester and `sameNetwork` signals, nor
    /// approved. So a refusal here is told to no one — the wallet gets the
    /// vague `notAuthorized` and the starter a plain `declined` — and
    /// [`Eligibility::RefusedTelling`] is read as [`Eligibility::Refused`]
    /// (VTI-OPS-035, dtgwg-vti-spec#208). An entitlement the starter may be
    /// told about (the console's "not an administrator") is decided after
    /// approval instead: at [`Gate::Decided`] or in [`OobHost::complete`].
    Proved,
    /// `respond`, step 5: an approving grant's issuer, again, now — after the
    /// person approved, having seen step 2. Not asked for a declining grant.
    /// The one gate whose [`Eligibility::RefusedTelling`] reaches the
    /// starter.
    Decided,
}

/// A gate's answer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Eligibility {
    /// Let the sign-in through this gate.
    Eligible,
    /// Decline the request with the family's vague `notAuthorized` (T15).
    /// `reason` reaches the audit row and the service log only.
    Refused { reason: String },
    /// Decline the request and tell the starter why, at `redeem`
    /// (`redeem/0.7`'s `reason`, `redeem/0.2`'s `details.reason`). Honoured only at [`Gate::Decided`], after the
    /// person approved; at [`Gate::Known`] and [`Gate::Proved`] it is read as
    /// [`Eligibility::Refused`] and nothing is told (T15, VTI-OPS-035). The
    /// wallet is told no reason: it gets the family's generic
    /// `notAuthorized`, with no `details` and the family's own message
    /// (CONVENTIONS §5 rule 7, §6). The starter's message comes from
    /// [`OobHost::told_message`].
    RefusedTelling {
        /// For the audit row and the service log.
        reason: String,
        /// The reason the starter receives at `redeem`, recorded on the
        /// request. `redeem/0.7` sends it only when it is a value 0.7
        /// declares (a closed list: `notAdministrator`).
        told: String,
    },
}

/// One audited step of a sign-in. The host writes it to its audit sink;
/// `record.audience` says which audience it was for.
#[derive(Debug)]
pub struct SignInEvent<'a, A: Audience> {
    /// The key or DID that took the step.
    pub actor: &'a str,
    /// `requested`, `claimed`, `proved`, `approved`, `declined`, `redeemed`,
    /// `cancelled`, `expired` or `proofFailed`.
    pub stage: &'a str,
    pub record: &'a OobRequest<A>,
    /// The approver's DID, once known.
    pub member: Option<&'a str>,
    pub reason: Option<&'a str>,
    /// The signed grant, on `approved` and `declined`.
    pub grant: Option<Value>,
}

/// An approved request `redeem` has just consumed (`approved → consumed`,
/// once), handed to [`OobHost::complete`].
///
/// By the time a host sees this, the crate has checked that the holder of
/// `K_b` sent the `redeem`, that the stored audience is the one signed into
/// step 1 (so covered by the grant's `contextDigest`, T19), and that the
/// grant's `sessionEndsAt` has not passed. The request is spent whatever the
/// host answers.
#[derive(Debug)]
pub struct Approved<'a, A: Audience> {
    /// The `redeem` document.
    pub doc: &'a TrustTask<Value>,
    /// The HTTPS connection it arrived on: the place to set cookies, if the
    /// host issues any.
    pub http: &'a HttpContext,
    /// The consumed record. `record.start_key` is `K_b`.
    pub record: &'a OobRequest<A>,
    /// The DID that signed the grant.
    pub subject: &'a str,
    /// The grant's `sessionEndsAt`, epoch seconds, in the future. Whatever
    /// the host issues must end by it.
    pub not_after: u64,
}

impl<A: Audience> Approved<'_, A> {
    /// The `signingScope` of the approved grant, when it carries one —
    /// `respond` already held it equal to what step 2 offered. `None` for a
    /// grant with none, or an empty one.
    pub fn signing_scope(&self) -> Option<Vec<String>> {
        let grant = self.record.grant.as_ref()?;
        let grant_type = grant.get("type").and_then(Value::as_str);
        if grant_type != Some(GRANT_TYPE)
            && grant_type != Some(GRANT_V0_4_TYPE)
            && grant_type != Some(GRANT_V0_5_TYPE)
        {
            return None;
        }
        let scope: Vec<String> = grant
            .get("payload")?
            .get("signingScope")?
            .as_array()?
            .iter()
            .filter_map(|f| f.as_str().map(str::to_string))
            .collect();
        (!scope.is_empty()).then_some(scope)
    }

    /// The grant's `id`: the authority anything the host arms is recorded
    /// under.
    pub fn grant_id(&self) -> Option<String> {
        self.record
            .grant
            .as_ref()
            .and_then(|g| g.get("id"))
            .and_then(Value::as_str)
            .map(str::to_string)
    }
}

/// What [`OobHost::complete`] made of an approval.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Completion {
    /// Issued. The crate audits `redeemed` and answers `redeem` with
    /// `subject`, this `displayName`, `sessionEndsAt` (from `ends_at`), the
    /// `amr` ([`crate::AMR`]) and the audience's `ext`.
    Issued {
        display_name: String,
        /// When what was issued ends, epoch seconds: no later than
        /// [`Approved::not_after`].
        ends_at: u64,
    },
    /// Refused, and not told why (T18): the subject no longer qualifies.
    /// `redeem/0.2` answers the family's vague `notAuthorized`; `redeem/0.7`
    /// the response `{ state: declined }` with no reason (service item 4).
    NotAuthorized,
    /// Refused as declined, telling the starter `told`: `redeem/0.7`'s
    /// response `{ state: declined, reason }` (the reason only when 0.7
    /// declares it), `redeem/0.2`'s error `declined` with `details.reason`
    /// and the message [`OobHost::told_message`] gives. The person approved, so this
    /// is a decline decided after approval and may say why. The host audits
    /// it, if it should be.
    Declined { told: String },
}

/// The wire messages that name the host's own surface. Every other message
/// is the family's own.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OobMessages {
    /// `request` off the HTTPS door.
    pub request_https_only: &'static str,
    /// `request` from an origin other than the service's own (T19).
    pub request_wrong_origin: &'static str,
    /// `redeem` off the HTTPS door.
    pub redeem_https_only: &'static str,
    /// `request` before the service has a DID.
    pub not_set_up: &'static str,
}

impl Default for OobMessages {
    fn default() -> Self {
        Self {
            request_https_only: "auth/oob/request is accepted only over HTTPS",
            request_wrong_origin: "auth/oob/request is accepted only from this service's own origin",
            redeem_https_only: "auth/oob/redeem is served only over HTTPS",
            not_set_up: "this service has not finished setting up",
        }
    }
}

/// A service that approves browser keys with `auth/oob/*`.
#[async_trait::async_trait]
pub trait OobHost: Send + Sync {
    /// What a request may ask for, and what each one stores and signs.
    type Audience: Audience;

    /// The keyspace the request rows (`oob_req:*`) live in. The host sweeps
    /// it with [`crate::sweep`].
    fn records(&self) -> &KeyspaceHandle;

    /// This service's DID: the `recipient` every carried document must name,
    /// and `service.did` in step 1. `None` while it has none: `request` is
    /// then refused as `unavailable`.
    async fn service_did(&self) -> Option<String>;

    /// The configured public URL, whose origin is the only one `request` is
    /// accepted from (T19). `None`: the same-origin call to the `Host` the
    /// request was sent to ([`crate::portal_origin`]).
    async fn public_url(&self) -> Option<String>;

    /// The name step 1 shows the wallet, if the service has a non-empty one.
    /// Without one the DID itself is shown (its first 128 characters).
    async fn service_name(&self) -> Option<String>;

    /// Where the starter is, from a local database only (base design §12.6),
    /// never a third-party call. `None` is shown as `"unknown"`, which the
    /// wallet treats as a warning.
    fn locate(&self, _address: IpAddr) -> Option<String> {
        None
    }

    /// Whether this service may answer the attested exchange — `claim/0.2`,
    /// `prove/0.3` and `respond/0.3`, whose step 1 and step 2 are signed for
    /// `assertionMethod` ([`StepProof::Attestation`]). Asked before any of
    /// them does anything; `false` refuses it as `unsupportedVersion`, naming
    /// the versions that are served, and leaves the request as it was.
    ///
    /// A service whose identity separates its keys by role — key assurance
    /// level 2 or 3, where the `attestation` key is not the process's to
    /// sign sign-in replies with — **MUST** answer `false`: VTI-KEY-087
    /// forbids it to serve a version whose specification requires those
    /// responses to verify under `assertionMethod`. `Err` is the
    /// internal-error reason (the level could not be read): fail closed.
    async fn serves_attested_steps(&self) -> Result<bool, String>;

    /// Sign a response document in place, proved as `proof` says: steps 1
    /// and 2 as their task version requires, and the `respond` and `cancel`
    /// answers as the request's last step was (or for `authentication`, once
    /// [`Self::serves_attested_steps`] is `false`).
    ///
    /// - [`StepProof::Attestation`]: a key this service's DID lists under
    ///   `assertionMethod`, `proofPurpose: assertionMethod`. Asked for only
    ///   after [`Self::serves_attested_steps`] answered `true`; a host that
    ///   cannot make it refuses (`Err`) rather than sign with another key.
    /// - [`StepProof::Authentication`]: a key this service's DID lists under
    ///   `authentication` — the `operational` key at level 2 or 3, the one
    ///   key at level 1 (VTI-KEY-087) — `proofPurpose: authentication`. The
    ///   response's `recipient` is already the lock key, as VTI-KEY-088 has a
    ///   wallet check.
    ///
    /// `Err` is the internal-error reason.
    async fn sign_step(&self, response: &mut Value, proof: StepProof) -> Result<(), String>;

    /// Verify a carried document's proof **as received**, made for
    /// `authentication` by its issuer (the `identify` inside `prove`, contract
    /// C5). Returns the proven signer DID.
    async fn verify_authentication(&self, received: &Value) -> Result<String, AppError>;

    /// Verify the `grant` carried inside `respond` **as received**, as the
    /// approval verifier verifies it (`vta_sdk::trust_task_proof::
    /// verify_approval_proof_value`), and return the proven signer DID:
    ///
    /// - under the relationship its version names — `assertionMethod` for
    ///   `grant/0.3` and `0.4`, `authentication` for `grant/0.5`
    ///   (VTI-KEY-089) — by a key the issuer lists there (VTI-KEY-022);
    /// - from an approver that separates its keys by role (key level 2 or 3),
    ///   only under a method bound to `operational`, whatever the version, and
    ///   never under one bound to `authenticator` (VTI-KEY-101, VTI-KEY-234).
    ///
    /// The crate has already checked the proof names the version's purpose,
    /// and checks the grant's recipient, acceptance window and single-use `id`
    /// itself (VTI-KEY-107, which VTI-KEY-234 applies to the carried grant).
    async fn verify_grant(&self, received: &Value, type_uri: &str) -> Result<String, AppError>;

    /// Whether `signer` is a key this service records as acting for an
    /// approver — a sign-in starter key armed to sign as a member, a console
    /// signing key, a session key — rather than an approver's own identity.
    ///
    /// Asked of the signer of every carried grant, in every version, after its
    /// proof verified: a `true` refuses the grant (VTI-KEY-235). From
    /// `grant/0.5` such a key signs for `authentication`, as the grant does, so
    /// the proof purpose no longer tells a member's own decision from a
    /// document signed under a delegation, and only the service's own record
    /// does. `Err` is refused too (fails closed).
    async fn acts_for_approver(&self, signer: &str) -> Result<bool, AppError>;

    /// The acceptance window carried documents (the `identify` inside
    /// `prove`, the `grant` inside `respond`) are held to, and so how long
    /// their `id`s are kept in [`Self::accepted_ids`].
    ///
    /// The default, [`carried_freshness_policy`], accepts a carried document
    /// up to [`CARRIED_MAX_AGE`] old and lets a stated `expiresAt` only
    /// shorten that. A host that widens it widens the accepted-id record with
    /// it: never honour an `expiresAt` beyond the window, or a sender chooses
    /// how long the service must remember its `id`.
    fn freshness_policy(&self) -> FreshnessPolicy {
        carried_freshness_policy()
    }

    /// The least time a refused `prove` takes to answer, counted from the
    /// first check that reads the carried `identify` (see
    /// [`DEFAULT_PROVE_REFUSAL_FLOOR`], T15, VTI-OPS-035). A successful
    /// `prove` is never held.
    ///
    /// Only a `prove` from the request's lock holder, on a claimed request,
    /// is held, and every refusal ends the request (declined, or expired if
    /// its window lapsed while the step ran; every refusal audited, even one whose request another caller ended), so a held
    /// answer is one per request a caller has opened and claimed. Nothing
    /// shared is held during the wait: the request has ended, and the handler
    /// gives back the slot a messaging transport handed it
    /// ([`vti_common::inbound_slot::release`]) before it waits, so a burst of
    /// held answers cannot pin the pool every other inbound frame needs. A
    /// transport that bounds its handlers with a shared pool **must** run
    /// each one inside [`vti_common::inbound_slot::hold`]; over HTTPS only
    /// the caller's own connection waits.
    ///
    /// A refusal is answered at `max(floor, elapsed)`. A resolution of the
    /// approver's DID slower than the floor therefore still shows through it:
    /// accepted, because bounding resolution below the floor would refuse a
    /// legitimate approver whose DID is slow to resolve (availability wins).
    /// Resolution is bounded only as a resource, by
    /// [`Self::carried_proof_timeout`].
    ///
    /// Lower it only in tests.
    fn prove_refusal_floor(&self) -> Duration {
        DEFAULT_PROVE_REFUSAL_FLOOR
    }

    /// The longest verifying a carried `identify` (resolving the approver's
    /// DID) may take before the `prove` is refused, with the audited reason
    /// "approver DID did not resolve in time". A resource bound, far past
    /// any ordinary resolution: [`DEFAULT_CARRIED_PROOF_TIMEOUT`].
    fn carried_proof_timeout(&self) -> Duration {
        DEFAULT_CARRIED_PROOF_TIMEOUT
    }

    /// The accepted-id record the spine keeps for outer documents: a carried
    /// document's own `id` is claimed in it too, so it cannot be replayed
    /// (T7).
    fn accepted_ids(&self) -> &dyn AcceptedIdStore;

    /// Whether `did` may go on signing in for `audience` at `gate`. Read from
    /// the live records each time, never from a session.
    async fn gate(
        &self,
        gate: Gate,
        audience: Self::Audience,
        did: &str,
    ) -> Result<Eligibility, AppError>;

    /// The message `redeem/0.2`'s `declined` carries for a request declined with
    /// `told` ([`Eligibility::RefusedTelling`] at [`Gate::Decided`],
    /// [`Completion::Declined`]).
    /// `None`: the generic "the sign-in was declined".
    fn told_message(&self, _told: &str) -> Option<String> {
        None
    }

    /// The task families step 2 offers to let `K_b` sign for as the approver
    /// (`auth/oob/prove/0.3` and `0.6` `signingScope`), fixed per audience as the
    /// specification requires. `None` offers none. Whatever the grant then
    /// carries is held equal to it at `respond`.
    fn signing_scope(&self, audience: Self::Audience) -> Option<Vec<String>>;

    /// Write one step to the audit sink. A failure is the host's to log; the
    /// step stands.
    async fn audit(&self, event: SignInEvent<'_, Self::Audience>);

    /// Turn a consumed approval into what this service issues for `K_b` —
    /// re-checking the subject now (T18) — and say how `redeem` answers.
    /// `Err` is rendered by [`OobHost::reject_app_error`].
    async fn complete(
        &self,
        approved: Approved<'_, Self::Audience>,
    ) -> Result<Completion, AppError>;

    /// Render an `AppError` as a refusal of `doc`.
    fn reject_app_error(&self, doc: &TrustTask<Value>, err: &AppError) -> TrustTaskOutcome {
        vti_trust_task_server::reject::app_error_to_reject(doc, err)
    }

    /// The wire messages that name this service's surface.
    fn messages(&self) -> OobMessages {
        OobMessages::default()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use std::time::{Duration, SystemTime, UNIX_EPOCH};

    fn at(epoch: u64) -> String {
        crate::rfc3339(epoch)
    }

    /// A stated `expiresAt` cannot make the service remember a carried
    /// document's `id` for longer than the window: thirty days out is kept
    /// for five minutes and the skew, an earlier one only until itself
    /// (VTI-OPS-029).
    #[test]
    fn the_default_carried_window_bounds_the_accepted_id_record() {
        let policy = carried_freshness_policy();
        let issued = 1_800_000_000u64;
        let now = UNIX_EPOCH + Duration::from_secs(issued + 1);
        let doc = |expires: Option<u64>| -> TrustTask<serde_json::Value> {
            let mut d = json!({
                "id": "urn:uuid:5f0c5b7e-6d1a-4c55-8f0e-0d6c1c2b9a11",
                "type": "https://trusttasks.org/spec/auth/oob/identify/0.2",
                "issuer": "did:web:alice.example",
                "issuedAt": at(issued),
                "payload": {},
            });
            if let Some(e) = expires {
                d["expiresAt"] = json!(at(e));
            }
            serde_json::from_value(d).unwrap()
        };
        let end = |d: &TrustTask<serde_json::Value>| -> SystemTime {
            vti_trust_task_server::retain_until(&policy, d, now).unwrap()
        };
        let bound = UNIX_EPOCH + Duration::from_secs(issued) + CARRIED_MAX_AGE + policy.skew;
        assert_eq!(end(&doc(None)), bound);
        assert_eq!(end(&doc(Some(issued + 30 * 86_400))), bound);
        assert!(end(&doc(Some(issued + 60))) < bound);
        assert!(policy.require_issued_at);
    }
}
