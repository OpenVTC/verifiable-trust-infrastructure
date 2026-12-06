//! VTC WebAuthn helpers — the algorithms each VTC registration offers.
//!
//! Implements **M0.5.1** of the VTC MVP Phase 0 plan, over the relying party
//! `vti_passkey` builds (`vti_webauthn::rp`). There is **no** algorithm
//! restriction on a session or step-up passkey: the admin `did:key` is
//! carried in the install token, *not* projected from the passkey's COSE
//! key, so the credential's algorithm is purely an auth-factor choice. The
//! ceremony offers **ES256 and EdDSA**, and either finishes.
//!
//! ES256 is what browser-platform authenticators create (Apple iCloud
//! Keychain, Windows Hello, Chrome passkeys); EdDSA is offered so
//! Ed25519-capable hardware keys (YubiKey 5+, the soft test authenticator)
//! register alongside them. RS256 is no longer offered to a new passkey; an
//! RS256 passkey registered before still signs in, since the relying party
//! verifies every algorithm it ever registered.
//!
//! The passkey install (`vtc/install/claim/passkey/*`) is the exception: its
//! passkey's key *names* the administrator, so it offers exactly EdDSA and
//! ES256 ([`start_install_passkey_registration`]).

use serde::{Deserialize, Serialize};
use vti_passkey::webauthn::ceremony::{Ceremony, ChallengeCeremony, RegistrationCeremony, Taken};
use vti_passkey::webauthn::{Base64UrlData, CoseKey};
use vti_passkey::{
    CoseAlgorithm, CreationChallengeResponse, CredentialId, Passkey, PasskeyRegistration,
    PublicKeyCredential, RegisterPublicKeyCredential, RelyingParty,
};

use vti_passkey::{AttestationConveyance, AuthenticatorName};

use crate::config::PasskeyRole;
use crate::error::AppError;

/// COSE algorithm identifier for EdDSA.
pub const EDDSA_ALG: i64 = -8;

/// What a session or step-up passkey registration offers, in order.
pub const SESSION_ALGORITHMS: [CoseAlgorithm; 2] = [CoseAlgorithm::Es256, CoseAlgorithm::EdDsa];

/// Start a passkey registration ceremony that accepts ES256 and EdDSA
/// ([`SESSION_ALGORITHMS`]). The candidate admin DID is carried in the
/// install token, so the algorithm of the credential the authenticator
/// produces is purely an auth-factor choice — not an identity input.
///
/// `name` is what the authenticator shows the passkey as — for a passkey whose
/// subject is a DID, [`AuthenticatorName::for_did`]. Its type holds it to the
/// 64 bytes some authenticators refuse to go past.
///
/// `conveyance` is the attestation asked for: the caller's ceremony setting
/// in `[webauthn.attestation]` ([`crate::config::WebauthnAttestationConfig`]).
pub fn start_passkey_registration(
    webauthn: &RelyingParty,
    user_unique_id: uuid::Uuid,
    name: &AuthenticatorName,
    exclude_credentials: Option<Vec<CredentialId>>,
    conveyance: AttestationConveyance,
) -> Result<(CreationChallengeResponse, PasskeyRegistration), AppError> {
    vti_passkey::start_passkey_registration_attested(
        webauthn,
        user_unique_id,
        name,
        Some(&SESSION_ALGORITHMS),
        exclude_credentials,
        conveyance,
    )
    .map_err(|e| AppError::Internal(format!("webauthn registration start failed: {e}")))
}

/// Finish a passkey registration ceremony taken from its store. Any
/// algorithm the ceremony offered is valid — the install token, not the
/// passkey shape, dictates the admin DID.
pub fn finish_passkey_registration<C: RegistrationCeremony>(
    webauthn: &RelyingParty,
    credential: &RegisterPublicKeyCredential,
    taken: Taken<C>,
) -> Result<Passkey, AppError> {
    webauthn
        .finish_registration(taken, credential)
        .result
        .map_err(|e| AppError::Authentication(format!("passkey registration failed: {e}")))
}

/// Finish the registration stored under `id` in `ks`
/// ([`vti_passkey::store::finish_registration`]: taken atomically, so it
/// finishes at most once).
pub async fn finish_stored_registration(
    webauthn: &RelyingParty,
    ks: &vti_common::store::KeyspaceHandle,
    id: &str,
    credential: &RegisterPublicKeyCredential,
) -> Result<Passkey, AppError> {
    vti_passkey::store::finish_registration(webauthn, ks, id, credential)
        .await
        .map_err(ceremony_failure)
}

/// Finish the assertion ceremony stored under `id` in `ks`, as
/// [`finish_stored_registration`] does a registration.
pub async fn finish_stored_authentication(
    webauthn: &RelyingParty,
    ks: &vti_common::store::KeyspaceHandle,
    id: &str,
    credential: &PublicKeyCredential,
) -> Result<vti_passkey::webauthn::AuthenticationResult, AppError> {
    vti_passkey::store::finish_authentication(webauthn, ks, id, credential)
        .await
        .map_err(ceremony_failure)
}

/// A stored ceremony's failure as this service answers it: none open (never
/// started, finished, lapsed) is `NotFound`; a response that did not verify
/// is `Authentication`.
pub fn ceremony_failure<S>(e: vti_passkey::store::CeremonyFailure<S>) -> AppError {
    use vti_passkey::store::CeremonyFailure;
    match e {
        CeremonyFailure::Rejected { error, .. } => {
            AppError::Authentication(format!("passkey verification failed: {error}"))
        }
        CeremonyFailure::Store(e) => e,
        _ => AppError::NotFound("no passkey ceremony in progress with this id".into()),
    }
}

/// Whether `passkey`'s credential id is already registered with this
/// community, as anyone's session, step-up or member-portal passkey — the
/// three keyspaces holding credentials of this relying party (WebAuthn L3
/// §7.1 step 26). Every registration site refuses such a credential before
/// binding it: ids are public (a sign-in start lists them), and one bound
/// twice would let its second registrant take over the id → user mapping.
pub async fn credential_id_taken(
    state: &crate::server::AppState,
    passkey: &Passkey,
) -> Result<bool, AppError> {
    let hex_id = hex::encode(passkey.cred_id().as_slice());
    vti_passkey::store::credential_registered(
        &[
            &state.passkey_ks,
            &state.step_up_passkeys_ks,
            &state.member_passkey_ks,
        ],
        &hex_id,
    )
    .await
}

// ---------------------------------------------------------------------------
// The passkey install (`vtc/install/claim/passkey/{start,finish}/0.1`)
// ---------------------------------------------------------------------------

/// COSE algorithm identifier for ES256 (ECDSA over P-256 with SHA-256).
pub const ES256_ALG: i64 = -7;

/// Start the registration of a passkey whose key **names the administrator**:
/// `vtc/install/claim/passkey/start/0.1` item 3 offers exactly EdDSA (-8) and
/// ES256 (-7), the two algorithms a `did:key` this task defines can name, and
/// item 5 puts no DID in the `user` members — the DID does not exist until
/// finish derives it from the credential.
///
/// The ceremony state accepts the same two, so the relying party refuses any
/// other algorithm at finish (`AlgorithmNotAllowed` / `UnsupportedAlgorithm`),
/// which the install answers as `unsupportedAlgorithm`.
pub fn start_install_passkey_registration(
    webauthn: &RelyingParty,
    user_unique_id: uuid::Uuid,
    conveyance: AttestationConveyance,
) -> Result<(CreationChallengeResponse, PasskeyRegistration), AppError> {
    let names_no_one = AuthenticatorName::from_label("first administrator");
    vti_passkey::start_passkey_registration_attested(
        webauthn,
        user_unique_id,
        &names_no_one,
        Some(&[CoseAlgorithm::EdDsa, CoseAlgorithm::Es256]),
        None,
        conveyance,
    )
    .map_err(|e| AppError::Internal(format!("webauthn registration start failed: {e}")))
}

/// Why a registered credential's key names no administrator DID.
#[derive(Debug, PartialEq, Eq)]
pub enum PasskeyDidError {
    /// Neither EdDSA over Ed25519 nor ES256 over P-256
    /// (`vtc/install/claim/passkey/finish:unsupportedAlgorithm`).
    UnsupportedAlgorithm,
    /// One of the two, but malformed: the wrong length, or a P-256 point not
    /// on the curve (`bindingInvalid`, finish item 4).
    Malformed(&'static str),
}

/// The `did:key` of a passkey credential's own public key
/// (`vtc/install/claim/passkey/finish/0.1` item 5):
///
/// - **Ed25519** (COSE -8, OKP crv 6): multicodec `0xed01` + the 32-byte `x`,
///   a DID beginning `did:key:z6Mk`;
/// - **P-256** (COSE -7, EC2 crv 1): multicodec `0x1200` (varint `0x80 0x24`)
///   + the 33-byte SEC1 **compressed** point, a DID beginning `did:key:zDn`.
///
/// Read from the attested credential data alone — never from the install token
/// or anything else in the request. The relying party has already refused a
/// malformed key (a wrong length, a P-256 point off the curve, a small-order
/// or non-canonical Ed25519 point) at registration; the key is validated
/// again here, and [`PasskeyDidError::Malformed`] answers a record that came
/// from anywhere else.
pub fn passkey_did_key(passkey: &Passkey) -> Result<String, PasskeyDidError> {
    // A key the relying party would not verify against (a small-order or
    // non-canonical Ed25519 point, a P-256 point off the curve) names no
    // administrator.
    if let Some(key) = passkey.public_key() {
        key.validate()
            .map_err(|_| PasskeyDidError::Malformed("the credential's key is not a valid key"))?;
    }
    let multicodec: Vec<u8> = match passkey.public_key() {
        Some(CoseKey::Ed25519 { x }) => [&[0xed, 0x01][..], x].concat(),
        Some(CoseKey::P256 { x, y }) => {
            let uncompressed = [&[0x04][..], x, y].concat();
            let point = p256::PublicKey::from_sec1_bytes(&uncompressed)
                .map_err(|_| PasskeyDidError::Malformed("the P-256 point is not on the curve"))?;
            use p256::elliptic_curve::sec1::ToSec1Point;
            let compressed = point.to_sec1_point(true);
            [&[0x80, 0x24][..], compressed.as_bytes()].concat()
        }
        _ => return Err(PasskeyDidError::UnsupportedAlgorithm),
    };
    Ok(format!(
        "did:key:{}",
        multibase::encode(multibase::Base::Base58Btc, multicodec)
    ))
}

/// The install's assertion challenge (`vtc/install/claim/passkey/start/0.1`
/// item 4), parked at start for finish: issued before the credential it is
/// for exists, so finish names the credential.
#[derive(Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct InstallAssertionChallenge {
    challenge: Base64UrlData,
    expires_at: u64,
}

impl InstallAssertionChallenge {
    /// `challenge`, lapsing with the registration it goes with.
    pub fn new(challenge: Vec<u8>) -> Self {
        Self {
            challenge: challenge.into(),
            expires_at: crate::auth::session::now_epoch()
                .saturating_add(vti_passkey::store::CEREMONY_TTL_SECS),
        }
    }
}

impl Ceremony for InstallAssertionChallenge {
    fn expires_at(&self) -> u64 {
        self.expires_at
    }
}

impl ChallengeCeremony for InstallAssertionChallenge {
    fn challenge(&self) -> &[u8] {
        self.challenge.as_slice()
    }
}

/// Verify `assertion` — one `navigator.credentials.get()` by `passkey` — over
/// the challenge this service issued at start, `taken` from its store
/// (`vtc/install/claim/passkey/finish/0.1` item 6). Every check of a passkey
/// authentication runs: `webauthn.get`, the challenge, the origin, the RP ID
/// hash, user presence and verification, the credential offered being this
/// one, and the signature under its key.
pub fn verify_install_assertion(
    webauthn: &RelyingParty,
    passkey: &Passkey,
    taken: Taken<InstallAssertionChallenge>,
    assertion: &serde_json::Value,
) -> Result<(), String> {
    let credential: PublicKeyCredential = serde_json::from_value(assertion.clone())
        .map_err(|e| format!("webauthnAssertion does not parse: {e}"))?;
    webauthn
        .finish_authentication_over_challenge(taken, std::slice::from_ref(passkey), &credential)
        .result
        .map(|_| ())
        .map_err(|e| e.to_string())
}

/// The `ext` namespace the passkey listings record attestation under.
pub const ATTESTATION_EXT: &str = "org.openvtc.webauthn";

/// What each of `passkeys` recorded about its attestation, for a listing's
/// `ext`: `{"org.openvtc.webauthn": {"attestation": {<credentialIdHex>:
/// AttestationInfo}}}`. `None` when none of them recorded any (passkeys
/// registered before attestation was recorded), so a listing of only those
/// is unchanged.
///
/// Data only: what a passkey may do is decided by
/// [`passkey_meets_requirement`]; [`attestation_ext_with`] adds its answer.
pub fn attestation_ext<'a>(
    passkeys: impl IntoIterator<Item = &'a Passkey>,
) -> Option<serde_json::Value> {
    attestation_ext_with(passkeys, None)
}

/// [`attestation_ext`], and — when `requirement` is one above `any` — whether
/// each passkey meets it now, beside the records:
/// `"requirement": {"role": "admin", "level": "certified", "met":
/// {<credentialIdHex>: bool}}`. Every listed passkey appears in `met`,
/// including one with no record (which never meets a requirement).
pub fn attestation_ext_with<'a>(
    passkeys: impl IntoIterator<Item = &'a Passkey>,
    requirement: Option<&RoleRequirement<'_>>,
) -> Option<serde_json::Value> {
    let requirement = requirement.filter(|r| r.is_required());
    let mut records = serde_json::Map::new();
    let mut met = serde_json::Map::new();
    for p in passkeys {
        let id = hex::encode(p.cred_id().as_slice());
        if let Some(r) = requirement {
            met.insert(id.clone(), serde_json::Value::Bool(r.check(p).is_ok()));
        }
        if let Some(v) = p
            .attestation_info()
            .and_then(|info| serde_json::to_value(info).ok())
        {
            records.insert(id, v);
        }
    }
    let mut ns = serde_json::Map::new();
    if !records.is_empty() {
        ns.insert("attestation".into(), serde_json::Value::Object(records));
    }
    if let Some(r) = requirement {
        ns.insert(
            "requirement".into(),
            serde_json::json!({
                "role": r.role.key(),
                "level": r.requirement.as_str(),
                "met": met,
            }),
        );
    }
    (!ns.is_empty()).then(|| serde_json::json!({ ATTESTATION_EXT: ns }))
}

// ---------------------------------------------------------------------------
// Attestation requirements (`[webauthn.attestation.require]`)
// ---------------------------------------------------------------------------

/// One role's attestation requirement as configured now, with the trust
/// store its re-check reads.
pub struct RoleRequirement<'a> {
    /// Whose passkeys.
    pub role: PasskeyRole,
    /// What they must establish.
    pub requirement: vti_passkey::AttestationRequirement,
    /// A second requirement the passkey must meet as well: the `admin` one,
    /// for a step-up passkey held by an administrator ([`Self::and_admin`]).
    pub also: Option<(PasskeyRole, vti_passkey::AttestationRequirement)>,
    /// The lowest certification `certified` accepts.
    pub floor: vti_passkey::CertificationFloor,
    /// The relying party's trust store (FIDO metadata held now).
    pub trust: Option<&'a vti_passkey::AttestationTrustStore>,
}

impl<'a> RoleRequirement<'a> {
    /// `role`'s requirement in `cfg`, re-checked against `webauthn`'s trust
    /// store.
    pub fn new(
        cfg: &crate::config::WebauthnAttestationConfig,
        role: PasskeyRole,
        webauthn: Option<&'a RelyingParty>,
    ) -> Self {
        Self {
            role,
            requirement: cfg.requirement(role),
            also: None,
            floor: cfg.require.certification_level,
            trust: webauthn
                .and_then(|w| w.attestation_trust())
                .map(|t| t.as_ref()),
        }
    }

    /// Also require `admin`'s level: a step-up passkey held by an
    /// administrator authorises administrative acts, so it must meet the
    /// stricter of `step_up` and `admin` (both). Promoting a member to
    /// administrator tightens their step-up passkeys from that moment.
    pub fn and_admin(mut self, cfg: &crate::config::WebauthnAttestationConfig) -> Self {
        let admin = cfg.requirement(PasskeyRole::Admin);
        if self.role != PasskeyRole::Admin && admin.is_required() {
            self.also = Some((PasskeyRole::Admin, admin));
        }
        self
    }

    /// Whether anything above `any` is required.
    pub fn is_required(&self) -> bool {
        self.requirement.is_required() || self.also.is_some()
    }

    /// Whether `passkey` meets it now ([`vti_passkey::attestation::passkey_meets`]).
    pub fn check(&self, passkey: &Passkey) -> Result<(), vti_passkey::webauthn::Unmet> {
        self.check_naming(passkey).map_err(|(_, _, why)| why)
    }

    /// [`Self::check`], naming the role and level that were not met.
    fn check_naming(
        &self,
        passkey: &Passkey,
    ) -> Result<
        (),
        (
            PasskeyRole,
            vti_passkey::AttestationRequirement,
            vti_passkey::webauthn::Unmet,
        ),
    > {
        for (role, requirement) in std::iter::once((self.role, self.requirement)).chain(self.also) {
            vti_passkey::attestation::passkey_meets(requirement, self.floor, passkey, self.trust)
                .map_err(|why| (role, requirement, why))?;
        }
        Ok(())
    }

    /// The refusal a caller is told: the requirement, not which check failed.
    pub fn refusal(&self) -> String {
        vti_passkey::attestation::requirement_refusal(self.role.label(), self.requirement)
    }
}

/// Whether `did` is a live administrator now (an unreadable entry is not).
async fn holder_is_administrator(state: &crate::server::AppState, did: &str) -> bool {
    match crate::acl::get_acl_entry(&state.acl_ks, did).await {
        Ok(entry) => entry.is_some_and(|e| e.is_administrator()),
        Err(e) => {
            tracing::warn!(%did, error = %e, "reading an ACL entry for the attestation requirement failed");
            false
        }
    }
}

/// `role`'s requirement for a passkey held by `subject`: for a step-up
/// passkey of an administrator, the `admin` requirement as well
/// ([`RoleRequirement::and_admin`]).
pub async fn requirement_for_holder<'a>(
    state: &'a crate::server::AppState,
    cfg: &crate::config::WebauthnAttestationConfig,
    role: PasskeyRole,
    subject: &str,
) -> RoleRequirement<'a> {
    let r = RoleRequirement::new(cfg, role, state.webauthn.as_deref());
    if role == PasskeyRole::StepUp
        && cfg.requirement(PasskeyRole::Admin).is_required()
        && holder_is_administrator(state, subject).await
    {
        r.and_admin(cfg)
    } else {
        r
    }
}

/// Whether `passkey`, held by `subject`, meets `role`'s configured
/// requirement now — and, for a step-up passkey held by an administrator,
/// the `admin` requirement too. `Err` carries the one message a caller is
/// told (naming the requirement only); why it failed is logged here, with
/// `security_alert` when the model is reported compromised. `at` names the
/// door (`register`, `signIn`, `stepUp`, …) for the log.
///
/// Fails closed: a passkey with no attestation record meets nothing above
/// `any`. FIDO metadata that cannot answer leaves the stored record to
/// decide (see `vti_webauthn::rp::check_requirement`).
pub async fn passkey_meets_requirement(
    state: &crate::server::AppState,
    role: PasskeyRole,
    passkey: &Passkey,
    subject: &str,
    at: &'static str,
) -> Result<(), String> {
    let cfg = state.config.read().await.webauthn.attestation.clone();
    let requirement = requirement_for_holder(state, &cfg, role, subject).await;
    match requirement.check_naming(passkey) {
        Ok(()) => Ok(()),
        Err((failed_role, level, why)) => {
            let credential_id = hex::encode(passkey.cred_id().as_slice());
            if why == vti_passkey::webauthn::Unmet::Compromised {
                tracing::warn!(
                    security_alert = true,
                    did = %subject, role = role.key(), requirement_of = failed_role.key(),
                    requirement = %level, reason = %why, at, %credential_id,
                    "passkey refused: FIDO metadata reports its authenticator revoked or compromised"
                );
            } else {
                tracing::warn!(
                    did = %subject, role = role.key(), requirement_of = failed_role.key(),
                    requirement = %level, reason = %why, at, %credential_id,
                    "passkey refused: it does not meet the role's attestation requirement"
                );
            }
            Err(vti_passkey::attestation::requirement_refusal(
                failed_role.label(),
                level,
            ))
        }
    }
}

/// How many administrators can sign in to the console with a passkey that
/// meets `[webauthn.attestation.require] admin`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct AdminPasskeyCoverage {
    /// Live (unexpired) administrators.
    pub admins: usize,
    /// Those holding at least one console passkey that meets the
    /// requirement now.
    pub qualifying: usize,
    /// The DIDs of the others (no passkey, or none that qualifies).
    pub lacking: Vec<String>,
}

/// Count the administrators who hold a qualifying console passkey under
/// the configured `admin` requirement. `None` when nothing is required.
pub async fn admin_passkey_coverage(
    state: &crate::server::AppState,
) -> Result<Option<AdminPasskeyCoverage>, AppError> {
    let cfg = state.config.read().await.webauthn.attestation.clone();
    let requirement = RoleRequirement::new(&cfg, PasskeyRole::Admin, state.webauthn.as_deref());
    if !requirement.requirement.is_required() {
        return Ok(None);
    }
    let mut coverage = AdminPasskeyCoverage::default();
    for entry in crate::acl::list_authority_entries(&state.acl_ks).await? {
        // `is_administrator` is what console sign-in admits (and false for
        // an expired entry).
        if !entry.is_administrator() {
            continue;
        }
        coverage.admins += 1;
        let held = vti_passkey::store::get_passkey_user_by_did(&state.passkey_ks, &entry.did)
            .await?
            .map(|u| u.credentials)
            .unwrap_or_default();
        if held.iter().any(|p| requirement.check(p).is_ok()) {
            coverage.qualifying += 1;
        } else {
            coverage.lacking.push(entry.did);
        }
    }
    Ok(Some(coverage))
}

/// Report, at startup, which administrators cannot sign in to the console
/// with a passkey under `[webauthn.attestation.require] admin` (the only
/// time it can change: `[webauthn]` is read from the config file and is not
/// runtime patchable).
///
/// Never refuses to start: an administrator can always sign in with a
/// wallet or `cnm` (DID authentication is not subject to the passkey
/// requirement), so a community whose administrators sign in that way — or
/// have not yet registered a qualifying key — is not locked out. Instead,
/// at error level: the count and DIDs of administrators without a
/// qualifying console passkey, and a separate line when none qualifies.
/// Reading the ACL failing is logged and does not stop startup either.
pub async fn report_admin_passkey_coverage(state: &crate::server::AppState) {
    let c = match admin_passkey_coverage(state).await {
        Ok(Some(c)) => c,
        Ok(None) => return,
        Err(e) => {
            tracing::error!(error = %e, "could not check administrators' passkeys against the admin attestation requirement");
            return;
        }
    };
    let level = state.config.read().await.webauthn.attestation.require.admin;
    if !c.lacking.is_empty() {
        tracing::error!(
            requirement = %level,
            admins = c.admins,
            without_qualifying_passkey = c.lacking.len(),
            dids = ?c.lacking,
            "administrators without a passkey that meets [webauthn.attestation.require] admin \
             cannot sign in to the console with a passkey until they register one that does; \
             wallet and cnm sign-in still work"
        );
    }
    if c.admins > 0 && c.qualifying == 0 {
        tracing::error!(
            requirement = %level,
            admins = c.admins,
            "NO administrator can sign in to the console with a passkey under \
             [webauthn.attestation.require] admin: sign in with a wallet or cnm and register a \
             qualifying security key, or lower the requirement. See \
             docs/04-reference/passkey-attestation.md (Lockout and recovery)"
        );
    } else if c.lacking.is_empty() {
        tracing::info!(
            requirement = %level,
            admins = c.admins,
            "every administrator holds a passkey that meets the admin attestation requirement"
        );
    }
}

/// The runtime half of the lockout guard: whether revoking console passkey
/// `cred_id_hex` of `did` would leave **no** administrator holding a console
/// passkey that meets the `admin` requirement, while one above `any` is set.
/// The revocation is refused then: it is the last qualifying console passkey
/// of the last administrator holding one.
pub async fn revoke_strands_admins(
    state: &crate::server::AppState,
    did: &str,
    cred_id_hex: &str,
) -> Result<bool, AppError> {
    let cfg = state.config.read().await.webauthn.attestation.clone();
    let requirement = RoleRequirement::new(&cfg, PasskeyRole::Admin, state.webauthn.as_deref());
    if !requirement.requirement.is_required() {
        return Ok(false);
    }
    let mut remaining = 0usize;
    let mut this_one_counts = false;
    for entry in crate::acl::list_authority_entries(&state.acl_ks).await? {
        if !entry.is_administrator() {
            continue;
        }
        let held = vti_passkey::store::get_passkey_user_by_did(&state.passkey_ks, &entry.did)
            .await?
            .map(|u| u.credentials)
            .unwrap_or_default();
        for p in held.iter().filter(|p| requirement.check(p).is_ok()) {
            if entry.did == did && hex::encode(p.cred_id().as_slice()) == cred_id_hex {
                this_one_counts = true;
            } else {
                remaining += 1;
            }
        }
    }
    Ok(this_one_counts && remaining == 0)
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use uuid::Uuid;
    use vti_passkey::build_webauthn;

    fn webauthn() -> RelyingParty {
        build_webauthn("https://vtc.example.com").expect("relying party")
    }

    fn offered(ccr: &CreationChallengeResponse) -> Vec<i64> {
        ccr.public_key
            .pub_key_cred_params
            .iter()
            .map(|p| p.alg)
            .collect()
    }

    /// ES256 (what platform authenticators make), then EdDSA. RS256 is no
    /// longer offered.
    #[test]
    fn a_session_registration_offers_es256_then_eddsa_and_not_rs256() {
        let (ccr, state) = start_passkey_registration(
            &webauthn(),
            Uuid::new_v4(),
            &AuthenticatorName::for_did("did:key:zABC"),
            None,
            vti_passkey::AttestationConveyance::None,
        )
        .unwrap();
        assert_eq!(offered(&ccr), [ES256_ALG, EDDSA_ALG]);
        assert_eq!(state.algorithms(), SESSION_ALGORITHMS);
    }

    #[test]
    fn the_install_registration_offers_exactly_eddsa_and_es256() {
        let (ccr, state) = start_install_passkey_registration(
            &webauthn(),
            Uuid::new_v4(),
            vti_passkey::AttestationConveyance::None,
        )
        .unwrap();
        assert_eq!(offered(&ccr), [EDDSA_ALG, ES256_ALG]);
        assert_eq!(
            state.algorithms(),
            [CoseAlgorithm::EdDsa, CoseAlgorithm::Es256]
        );
        assert_eq!(ccr.public_key.user.name, "first administrator");
    }

    /// A small-order Ed25519 key would verify forged signatures, so it names
    /// no administrator, even from a stored record.
    #[test]
    fn a_small_order_ed25519_key_names_no_did() {
        let mut identity = [0u8; 32];
        identity[0] = 1;
        let x = base64::Engine::encode(&base64::engine::general_purpose::URL_SAFE_NO_PAD, identity);
        let stored = serde_json::json!({"cred": {
            "cred_id": "oaGhoaGhoaGhoaGhoaGhoQ",
            "cred": {"type_": "EDDSA", "key": {"EC_OKP": {"curve": "ED25519", "x": x}}},
            "counter": 0, "transports": null, "user_verified": true,
            "backup_eligible": false, "backup_state": false,
            "registration_policy": "required",
            "extensions": {"cred_protect": "Ignored", "hmac_create_secret": "NotRequested",
                           "appid": "NotRequested", "cred_props": "Ignored"},
            "attestation": {"data": "None", "metadata": "None"},
            "attestation_format": "none"}});
        let passkey: Passkey = serde_json::from_value(stored).unwrap();
        assert!(passkey_did_key(&passkey).is_err());
    }
}
