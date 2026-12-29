//! Signing a document addressed to this VTA as a DID other than the caller's
//! own.
//!
//! A key this VTA holds may belong to a DID that is itself an access-control
//! subject here. A document addressed to this VTA and signed as that DID acts
//! with that DID's authority. The capability to sign with a key is not
//! authority over the entry of the DID the key belongs to, so every signing
//! door applies one rule ([`require_authority_over_signer`]): such a document
//! is signed as another DID only for a caller that could itself write that
//! DID's entry.
//!
//! It is the default of every Trust Task
//! ([`acts_here`](super::signing_classification::acts_here)), not of a list of
//! them. It applies where the document is addressed to this VTA, under any
//! identifier the VTA has ([`own_identifiers`]), and its signer is not the
//! caller. Two kinds are held to less, each because its signer is read as a
//! counterparty and not as a subject here:
//!
//! - the tasks a sender with no entry may send
//!   ([`COUNTERPARTY_TASKS`](super::signing_classification::COUNTERPARTY_TASKS)),
//!   and an answer to a request this VTA made;
//! - a task this VTA does not serve, which is at most evidence another request
//!   carries.
//!
//! Those are signed for any holder of the capability where the signer has **no**
//! entry here, and under the rule where it has one.
//!
//! A `recipient` that is absent or not a string cannot be read as elsewhere, so
//! the document counts as addressed here, unless this VTA does not serve its
//! task.
//!
//! The rule itself: the caller could write the signer's entry as it stands
//! (`operations::acl::caller_could_write`), the authority a create of that
//! entry is judged by, so role, contexts, capabilities, key filter, purposes,
//! expiry and approve scope all count. The entries of the signer's
//! other names count too, and a DID an approver set names is judged as the
//! widest ([`subject_authority`](super::subject_authority)). An entry that
//! cannot be read is refused.
//!
//! A signer with **no** entry is judged as if it held the widest one. An entry
//! may be written while the signed document is still fresh, and until one is,
//! nothing served here answers it, so only a caller that may write any entry
//! has a use for it.
//!
//! A document addressed elsewhere (a community, a site, another VTA) and one
//! signed as the caller's own DID are untouched. A type the signing
//! classification holds to a member's own decision is held to this rule besides
//! that gate: the gate shows that the requesting device's user decided, not that
//! the user may decide as the signer.

use serde_json::Value;
use trust_tasks_rs::TypeUri;
use vti_common::store::KeyspaceHandle;

use crate::auth::AuthClaims;
use crate::error::AppError;
use crate::operations::persona::PersonaStores;
use crate::operations::signing_classification::ActsHere;

/// The audit action of a refusal.
pub(crate) const STANDING_REFUSED_ACTION: &str = "signing.standing-refused";

/// The context this VTA records its own identity under.
pub(super) const OWN_IDENTITY_CONTEXT: &str = "vta";

/// The key prefix of the access-control rows, before the subject's DID.
pub(super) const ACL_ROW_PREFIX: &str = "acl:";

/// What the rule is judged by: this VTA's identifiers and its entries.
pub(crate) struct StandingGate<'a> {
    /// The DID this VTA is configured with. The outer `None`: it is not known,
    /// so no recipient can be read as elsewhere.
    vta_did: Option<Option<String>>,
    contexts_ks: &'a KeyspaceHandle,
    acl_ks: &'a KeyspaceHandle,
    audit: &'a vta_audit::SharedAuditSink,
    stores: PersonaStores<'a>,
}

impl<'a> StandingGate<'a> {
    pub(crate) fn new(
        vta_did: Option<Option<String>>,
        contexts_ks: &'a KeyspaceHandle,
        acl_ks: &'a KeyspaceHandle,
        audit: &'a vta_audit::SharedAuditSink,
        stores: PersonaStores<'a>,
    ) -> Self {
        Self {
            vta_did,
            contexts_ks,
            acl_ks,
            audit,
            stores,
        }
    }

    /// The gate of the running service.
    pub(crate) async fn from_state(state: &'a crate::server::AppState) -> Self {
        Self::new(
            Some(state.config.read().await.vta_did.clone()),
            &state.contexts_ks,
            &state.acl_ks,
            &state.audit_sink,
            PersonaStores::from_state(state),
        )
    }
}

/// Refuse to sign `document` as `signer` for `auth` where the module's rule
/// does not admit it. `door` names the operation in the refusal, `channel` the
/// transport in the audit row.
///
/// The refusal is one text whatever the signer's entry is, or whether it has
/// one; it is audited under the caller and logged as a security alert.
pub(crate) async fn require_authority_over_signer(
    gate: &StandingGate<'_>,
    auth: &AuthClaims,
    signer: &str,
    document: &Value,
    door: &str,
    channel: &str,
) -> Result<(), AppError> {
    let Some((slug, acts)) = acts_as(document) else {
        return Ok(());
    };
    if same_identity(signer, &auth.did) {
        return Ok(());
    }
    match document.get("recipient").and_then(Value::as_str) {
        // Only a recipient that is read and is not this VTA is elsewhere.
        Some(recipient)
            if gate.vta_did.is_some()
                && !names_one_of(recipient, &own_identifiers(gate).await?) =>
        {
            return Ok(());
        }
        None if acts == ActsHere::NotServed => return Ok(()),
        _ => {}
    }
    let why = match refused_entry_of_signer(gate, auth, signer, acts).await {
        Ok(None) => return Ok(()),
        Ok(Some(why)) => format!("the caller could not write the entry of {why}"),
        // Unreadable: refused as any other, the cause kept for the log alone.
        Err(e) => {
            tracing::warn!(error = %e, "a signer's access-control entry could not be judged");
            "the signer's entry could not be judged".to_string()
        }
    };
    tracing::error!(
        audit = true,
        security_alert = true,
        did = %auth.did,
        signer,
        slug,
        door,
        why,
        channel,
        "signing refused: a document that acts here as another DID",
    );
    crate::audit::record_with_detail_best_effort(
        gate.audit,
        STANDING_REFUSED_ACTION,
        &auth.did,
        Some(signer),
        "denied",
        Some(channel),
        None,
        Some(&format!("door={door} type={slug}: {why}")),
    )
    .await;
    Err(AppError::Forbidden(format!(
        "{door} does not sign {slug} documents addressed to this VTA as a DID other than your \
         own"
    )))
}

/// Refuse a proof made as `signer` that names `method`, unless `method` is one
/// of `signer`'s own. A verifier reads who signed from the method, so the
/// checks made of `signer` hold only while the two are one identity.
pub fn require_own_method(signer: &str, method: &str) -> Result<(), AppError> {
    if method
        .split_once('#')
        .is_some_and(|(of, fragment)| !fragment.is_empty() && canonical(of) == canonical(signer))
    {
        return Ok(());
    }
    tracing::error!(
        audit = true,
        security_alert = true,
        signer,
        method,
        "signing refused: the verification method is not the signer's own",
    );
    Err(AppError::Forbidden(
        "not signed: the verification method the proof would name is not one of the signer's own"
            .into(),
    ))
}

/// The slug of `document`'s type and how a document of it acts here; `None`
/// for one that is no Trust Task.
fn acts_as(document: &Value) -> Option<(String, ActsHere)> {
    let type_uri: TypeUri = document.get("type")?.as_str()?.parse().ok()?;
    let acts = super::signing_classification::acts_here(&type_uri);
    Some((type_uri.slug().to_string(), acts))
}

/// The first entry of `signer` that `auth` could not write, under every
/// identifier it has or had here, and what ties it. A signer with no entry is judged as the widest where the document
/// acts with its standing, and has nothing to write where it does not.
async fn refused_entry_of_signer(
    gate: &StandingGate<'_>,
    auth: &AuthClaims,
    signer: &str,
    acts: ActsHere,
) -> Result<Option<String>, AppError> {
    use super::subject_authority as subjects;
    let subject = canonical(signer);
    let mut entries: Vec<subjects::Tied> =
        subjects::entries(gate.acl_ks, |s| canonical(s) == subject)
            .await?
            .into_iter()
            .map(|entry| (entry, "the signer".to_string()))
            .collect();
    if entries.is_empty() && acts == ActsHere::AsSigner {
        let tie = "the signer, which has no entry and is judged as the widest";
        entries.push((subjects::widest(signer), tie.to_string()));
    }
    // What its other names hold adds to that, and stands in for none of it.
    let held = subjects::HeldDocuments::of(gate.stores).await?;
    entries.extend(
        subjects::entries_of(
            gate.acl_ks,
            gate.stores.approvers().as_ref(),
            &held,
            auth,
            signer,
        )
        .await?,
    );
    subjects::refused_entry(gate.acl_ks, auth, &entries).await
}

/// Every identifier this VTA has: its configured DID, the DID its key records
/// are named for, and each identity its own context records (the current one,
/// and one it had before or has besides).
async fn own_identifiers(gate: &StandingGate<'_>) -> Result<Vec<String>, AppError> {
    let mut own = recorded_identity(
        gate.vta_did.as_ref().and_then(|d| d.as_deref()),
        gate.contexts_ks,
    )
    .await?;
    #[cfg(feature = "webvh")]
    own.extend(
        crate::webvh_store::list_dids(gate.stores.webvh_ks)
            .await?
            .into_iter()
            .filter(|r| r.context_id == OWN_IDENTITY_CONTEXT)
            .map(|r| r.did),
    );
    #[cfg(feature = "webs")]
    own.extend(
        crate::webs_store::list_by_context(gate.stores.webs_ks, OWN_IDENTITY_CONTEXT)
            .await?
            .into_iter()
            .map(|r| r.did),
    );
    Ok(own)
}

/// The identity this VTA is configured with, and the DID its own context
/// records.
pub(super) async fn recorded_identity(
    vta_did: Option<&str>,
    contexts_ks: &KeyspaceHandle,
) -> Result<Vec<String>, AppError> {
    let mut own: Vec<String> = vta_did.map(str::to_string).into_iter().collect();
    if let Some(context) = crate::contexts::get_context(contexts_ks, OWN_IDENTITY_CONTEXT).await? {
        own.extend(context.did);
    }
    Ok(own)
}

/// Whether `reference`, a DID or a DID URL, names one of `own`. Reads more
/// spellings than a receiver accepts, so none of them passes for elsewhere.
fn names_one_of(reference: &str, own: &[String]) -> bool {
    let named = canonical(reference);
    own.iter().any(|o| {
        let own = canonical(o);
        named.eq_ignore_ascii_case(&own)
            || web_form(o).is_some_and(|w| bare(reference).eq_ignore_ascii_case(&w))
    })
}

/// Whether two references name one DID: without their fragments, and a
/// `did:scid` without its `src`. A `did:webvh` and its `did:scid` form are two
/// DIDs here, as for whoever signs in with them (VTI-KEY-164), so this answers
/// whether a subject is the caller itself. A check that keeps something from a
/// DID under any of its names asks [`same_subject`].
pub(super) fn same_identity(a: &str, b: &str) -> bool {
    vta_sdk::notifications::identity(a) == vta_sdk::notifications::identity(b)
}

/// Whether two references name one identity under any of its names: also where
/// one is a `did:webvh` and the other its `did:scid` form, or the same log at
/// another address.
pub(crate) fn same_subject(a: &str, b: &str) -> bool {
    canonical(a) == canonical(b)
}

/// A DID URL's DID, without surrounding space.
pub(super) fn bare(reference: &str) -> &str {
    reference
        .trim()
        .split(['#', '?', '/'])
        .next()
        .unwrap_or_default()
}

/// One name for an identity's spellings: a `did:webvh` and its `did:scid` form
/// by the SCID they share, wherever the log is hosted; any other DID by itself.
pub(super) fn canonical(reference: &str) -> String {
    let did = bare(reference);
    let scid = did
        .strip_prefix("did:webvh:")
        .and_then(|rest| rest.split(':').next())
        .or_else(|| did.strip_prefix(vta_sdk::did_scid::SCID_VH_PREFIX))
        .filter(|scid| !scid.is_empty());
    match scid {
        Some(scid) => format!("scid:{scid}"),
        None => did.to_string(),
    }
}

/// The `did:web` form of a `did:webvh`.
pub(super) fn web_form(did: &str) -> Option<String> {
    let (_, host) = bare(did).strip_prefix("did:webvh:")?.split_once(':')?;
    Some(format!("did:web:{host}"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_support::build_signing_test_app_state;
    use serde_json::json;
    use vti_common::acl::{AclEntry, ApproveScope, Capability, Role, store_acl_entry};

    const CTX: &str = "team";
    const CALLER: &str = "did:key:z6MkCallerOfTheDoor";
    const SIGNER: &str = "did:key:z6MkSignerWithAnEntry";
    const AUTHENTICATE: &str = "https://trusttasks.org/spec/auth/authenticate/0.3";

    struct Fixture {
        state: crate::server::AppState,
        vta: String,
        _dir: tempfile::TempDir,
    }

    impl Fixture {
        async fn new() -> Self {
            let (state, dir) = build_signing_test_app_state().await;
            crate::contexts::create_context(&state.contexts_ks, CTX, CTX)
                .await
                .unwrap();
            let vta = state.config.read().await.vta_did.clone().unwrap();
            Self {
                state,
                vta,
                _dir: dir,
            }
        }

        async fn store(&self, entry: &AclEntry) {
            store_acl_entry(&self.state.acl_ks, entry).await.unwrap();
        }

        async fn sign(&self, caller: &AclEntry, signer: &str, document: &Value) -> bool {
            self.store(caller).await;
            let auth = crate::operations::acl::claims_of(caller);
            let out = require_authority_over_signer(
                &StandingGate::from_state(&self.state).await,
                &auth,
                signer,
                document,
                "a-door",
                "test",
            )
            .await;
            if let Err(e) = &out {
                assert!(matches!(e, AppError::Forbidden(_)), "{e:?}");
            }
            out.is_ok()
        }

        fn to_vta(&self) -> Value {
            document(AUTHENTICATE, json!(self.vta))
        }
    }

    fn document(type_uri: &str, recipient: Value) -> Value {
        json!({ "type": type_uri, "issuer": SIGNER, "recipient": recipient, "payload": {} })
    }

    fn entry(did: &str, role: Role) -> AclEntry {
        AclEntry::new(did, role, "test").with_contexts(vec![CTX.into()])
    }

    fn admin() -> AclEntry {
        entry(CALLER, Role::Admin)
    }

    fn application() -> AclEntry {
        entry(CALLER, Role::Application)
    }

    /// Without the VTA's own identity no recipient can be told to be elsewhere.
    #[tokio::test]
    async fn a_recipient_is_elsewhere_only_for_a_vta_that_knows_itself() {
        let f = Fixture::new().await;
        f.store(&entry(SIGNER, Role::Admin)).await;
        let elsewhere = document(AUTHENTICATE, json!("did:web:elsewhere.example"));
        let known = Some(Some(f.vta.clone()));
        for (vta_did, signed) in [(known, true), (None, false)] {
            let gate = StandingGate::new(
                vta_did,
                &f.state.contexts_ks,
                &f.state.acl_ks,
                &f.state.audit_sink,
                PersonaStores::from_state(&f.state),
            );
            let auth = crate::operations::acl::claims_of(&application());
            let out =
                require_authority_over_signer(&gate, &auth, SIGNER, &elsewhere, "a-door", "test")
                    .await;
            assert_eq!(out.is_ok(), signed, "{out:?}");
        }
    }

    /// The published operations that name no caller vouch for none.
    #[tokio::test]
    #[allow(deprecated)]
    async fn an_operation_that_names_no_caller_lends_no_authority() {
        use crate::operations::credentials::{IssueParams, issue_credential};
        use crate::operations::vault::sign_trust_task::{SignTrustTaskError, sign_envelope};
        let f = Fixture::new().await;
        let params = IssueParams {
            holder: CALLER,
            claims: &json!({ "a": 1 }),
            credential_type: None,
            validity_seconds: 60,
        };
        let refused = issue_credential(&f.state, params).await;
        assert!(matches!(refused, Err(AppError::Forbidden(_))));

        let secret = serde_json::from_value(json!({
            "kind": "did-self-issued", "did": SIGNER, "signingKeyId": "k",
        }))
        .unwrap();
        f.store(&entry(SIGNER, Role::Admin)).await;
        for (recipient, refused) in [(f.vta.as_str(), true), ("did:web:elsewhere.example", false)] {
            let mut envelope = document(AUTHENTICATE, json!(recipient));
            envelope["id"] = json!("urn:uuid:1");
            envelope["issuedAt"] = json!("2026-01-01T00:00:00Z");
            let out = sign_envelope(
                &f.state.keys_ks,
                &f.state.imported_ks,
                &f.state.contexts_ks,
                &f.state.audit_sink,
                &*f.state.seed_store,
                PersonaStores::from_state(&f.state),
                CTX,
                &secret,
                &envelope,
            )
            .await;
            // Elsewhere, what fails is the key, which is not there.
            let of_the_signer = matches!(
                &out,
                Err(SignTrustTaskError::App(AppError::Forbidden(m)))
                    if m.contains("a DID other than your own")
            );
            assert_eq!(of_the_signer, refused, "{recipient}");
        }
    }

    /// A DID and its `did:scid` form are two callers and one subject.
    #[test]
    fn a_dids_forms_are_one_subject_and_two_dids() {
        let log = "did:webvh:QmScid:host.example:rooms";
        let scid = "did:scid:vh:1:QmScid";
        assert!(same_subject(log, scid) && !same_identity(log, scid));
        let located = "did:scid:vh:1:QmScid?src=host.example/rooms#key-1";
        assert!(same_subject(log, located) && same_identity(scid, located));
        assert!(!same_subject(log, "did:webvh:QmOther:host.example:rooms"));
        assert!(!same_subject("did:key:z6Mk1", "did:key:z6Mk2"));
    }

    /// The caller must cover the signer's entry on every axis, not its role
    /// alone.
    #[tokio::test]
    async fn a_caller_signs_only_as_a_did_whose_entry_it_could_write() {
        let f = Fixture::new().await;
        crate::contexts::create_context(&f.state.contexts_ks, "other", "other")
            .await
            .unwrap();
        let now = vti_common::auth::session::now_epoch();
        let with = |edit: fn(&mut AclEntry)| {
            let mut e = admin();
            edit(&mut e);
            e
        };
        let signer_with = |edit: fn(&mut AclEntry)| {
            let mut e = entry(SIGNER, Role::Admin);
            edit(&mut e);
            e
        };
        let plain = || entry(SIGNER, Role::Admin);
        let mut expiring = admin();
        expiring.expires_at = Some(now + 3600);
        let mut signer_expiring = plain();
        signer_expiring.expires_at = Some(now + 60);

        let cases: Vec<(&str, AclEntry, AclEntry, bool)> = vec![
            ("equal administrators", admin(), plain(), true),
            ("a weaker entry", admin(), entry(SIGNER, Role::Reader), true),
            ("role", application(), plain(), false),
            (
                "an equal entry the caller's role writes none of",
                application(),
                entry(SIGNER, Role::Application),
                false,
            ),
            (
                "contexts",
                admin(),
                signer_with(|e| e.allowed_contexts.push("other".into())),
                false,
            ),
            (
                "unrestricted act scope",
                admin(),
                signer_with(|e| e.allowed_contexts.clear()),
                false,
            ),
            (
                "capabilities",
                with(|e| e.capabilities = vec![Capability::VaultRead, Capability::SignDocument]),
                plain(),
                false,
            ),
            (
                "an additive capability",
                admin(),
                signer_with(|e| e.capabilities = vec![Capability::PersonaHolder]),
                false,
            ),
            (
                "key filter",
                with(|e| e.allowed_keys = Some(["k".to_string()].into())),
                plain(),
                false,
            ),
            ("expiry", expiring.clone(), plain(), false),
            ("a sooner expiry", expiring, signer_expiring, true),
            (
                "approve scope",
                admin(),
                signer_with(|e| e.approve_scope = ApproveScope::All),
                false,
            ),
            (
                "an approve scope in another context",
                admin(),
                signer_with(|e| e.approve_scope = ApproveScope::Contexts(vec!["other".into()])),
                false,
            ),
        ];
        for (axis, caller, signer, admitted) in cases {
            f.store(&signer).await;
            assert_eq!(
                f.sign(&caller, SIGNER, &f.to_vta()).await,
                admitted,
                "{axis}"
            );
        }
    }

    /// No entry now does not mean none while the document is fresh.
    #[tokio::test]
    async fn a_signer_with_no_entry_is_judged_as_the_widest() {
        let f = Fixture::new().await;
        assert!(!f.sign(&application(), SIGNER, &f.to_vta()).await);
        assert!(!f.sign(&admin(), SIGNER, &f.to_vta()).await);
        let unrestricted =
            AclEntry::new(CALLER, Role::Admin, "test").with_approve_scope(ApproveScope::All);
        assert!(f.sign(&unrestricted, SIGNER, &f.to_vta()).await);
    }

    /// An entry that does not decode, the signer's or another that might be
    /// the signer's, admits nothing.
    #[tokio::test]
    async fn an_unreadable_entry_is_refused() {
        let f = Fixture::new().await;
        f.store(&entry(SIGNER, Role::Reader)).await;
        assert!(f.sign(&admin(), SIGNER, &f.to_vta()).await);
        f.state
            .acl_ks
            .insert_raw(format!("acl:{SIGNER}"), b"not an entry".to_vec())
            .await
            .unwrap();
        assert!(!f.sign(&admin(), SIGNER, &f.to_vta()).await);
    }

    #[tokio::test]
    async fn the_callers_own_did_and_other_recipients_are_untouched() {
        let f = Fixture::new().await;
        f.store(&entry(SIGNER, Role::Admin)).await;
        assert!(f.sign(&application(), CALLER, &f.to_vta()).await);
        for recipient in [
            "did:web:community.example",
            "did:webvh:QmOtherVta:vta.example",
        ] {
            assert!(
                f.sign(
                    &application(),
                    SIGNER,
                    &document(AUTHENTICATE, json!(recipient))
                )
                .await,
                "{recipient}"
            );
        }
        // A task not served here that names nobody, and a document that is no
        // Trust Task.
        for other in [
            document(
                "https://trusttasks.org/spec/vtc/directory/card/publish/0.1",
                json!(null),
            ),
            json!({ "type": ["VerifiableCredential"], "issuer": SIGNER }),
        ] {
            assert!(f.sign(&application(), SIGNER, &other).await, "{other}");
        }
    }

    /// The rule is the default: any task addressed here, whatever it is.
    #[tokio::test]
    async fn any_task_addressed_here_needs_authority_over_the_signer() {
        let f = Fixture::new().await;
        f.store(&entry(SIGNER, Role::Admin)).await;
        for t in [
            "https://trusttasks.org/spec/keys/list/0.2",
            "https://trusttasks.org/spec/vta/contexts/update/1.0",
            "https://trusttasks.org/spec/vault/list/0.1",
            "https://trusttasks.org/spec/credential-exchange/issue/0.1",
            "https://trusttasks.org/spec/keys/list/0.2#response",
            "https://trusttasks.org/spec/vtc/directory/card/publish/0.1",
        ] {
            let d = document(t, json!(f.vta));
            assert!(!f.sign(&application(), SIGNER, &d).await, "{t}");
            assert!(f.sign(&admin(), SIGNER, &d).await, "{t}");
        }
    }

    /// A counterparty with no entry here speaks to this VTA as any other does.
    #[tokio::test]
    async fn a_counterparty_with_no_entry_is_signed_for() {
        let f = Fixture::new().await;
        for (t, signed) in [
            ("credential-exchange/issue/0.1", true),
            ("notifications/notify/0.1", true),
            ("rooms/keys/act/0.13#response", true),
            ("vtc/directory/card/publish/0.1", true),
            ("keys/list/0.2", false),
        ] {
            let d = document(&format!("https://trusttasks.org/spec/{t}"), json!(f.vta));
            assert_eq!(f.sign(&application(), SIGNER, &d).await, signed, "{t}");
        }
    }

    /// A recipient that is this VTA however written, or that cannot be read,
    /// is this VTA.
    #[tokio::test]
    async fn every_spelling_of_this_vta_is_this_vta() {
        let f = Fixture::new().await;
        f.store(&entry(SIGNER, Role::Admin)).await;
        crate::contexts::create_context(&f.state.contexts_ks, OWN_IDENTITY_CONTEXT, "vta")
            .await
            .ok();
        let mut own = crate::contexts::get_context(&f.state.contexts_ks, OWN_IDENTITY_CONTEXT)
            .await
            .unwrap()
            .unwrap();
        own.did = Some("did:webvh:QmBefore:old.example:vta".into());
        crate::contexts::store_context(&f.state.contexts_ks, &own)
            .await
            .unwrap();
        for recipient in [
            json!(f.vta),
            json!(format!("{}#key-0", f.vta)),
            json!(format!("{}?service=x", f.vta)),
            json!(format!(" {} ", f.vta)),
            json!("did:webvh:QmBefore:old.example:vta"),
            json!("did:webvh:QmBefore:new.example"),
            json!("did:scid:vh:1:QmBefore?src=new.example"),
            json!("did:web:old.example:vta"),
            json!(null),
            json!([f.vta]),
            json!({ "id": f.vta }),
        ] {
            assert!(
                !f.sign(
                    &application(),
                    SIGNER,
                    &document(AUTHENTICATE, recipient.clone())
                )
                .await,
                "{recipient}"
            );
        }
        let mut unaddressed = f.to_vta();
        unaddressed.as_object_mut().unwrap().remove("recipient");
        assert!(!f.sign(&application(), SIGNER, &unaddressed).await);
    }

    /// The signer's entry is found under each identifier the DID has.
    #[tokio::test]
    async fn an_entry_under_another_form_of_the_signer_is_its_entry() {
        let f = Fixture::new().await;
        let signer = "did:webvh:QmSigner:host.example:x";
        f.store(&entry(signer, Role::Reader)).await;
        assert!(f.sign(&admin(), signer, &f.to_vta()).await);
        let mut wide = entry("did:scid:vh:1:QmSigner", Role::Admin);
        wide.allowed_contexts.clear();
        f.store(&wide).await;
        assert!(!f.sign(&admin(), signer, &f.to_vta()).await);
    }

    /// One text for every refusal, naming nothing of the signer's entry, and
    /// an audit row under the caller.
    #[tokio::test]
    async fn a_refusal_says_nothing_of_the_signers_entry() {
        let f = Fixture::new().await;
        let caller = application();
        f.store(&caller).await;
        let auth = crate::operations::acl::claims_of(&caller);
        let mut texts = std::collections::BTreeSet::new();
        let mut wide = entry(SIGNER, Role::Admin);
        wide.allowed_contexts.clear();
        for stored in [None, Some(entry(SIGNER, Role::Admin)), Some(wide)] {
            if let Some(e) = &stored {
                f.store(e).await;
            }
            let e = require_authority_over_signer(
                &StandingGate::from_state(&f.state).await,
                &auth,
                SIGNER,
                &f.to_vta(),
                "a-door",
                "test",
            )
            .await
            .unwrap_err();
            texts.insert(e.to_string());
        }
        assert_eq!(texts.len(), 1, "{texts:?}");
        let text = texts.pop_first().unwrap();
        for word in ["role", "scope", "entry", "administrator", CTX, SIGNER] {
            assert!(!text.contains(word), "{word}: {text}");
        }
    }

    /// The caller's row is read, so a super-administrator's authority is its
    /// entry's, not its token's.
    #[tokio::test]
    async fn an_unrestricted_administrator_signs_as_any() {
        let f = Fixture::new().await;
        let auth = crate::test_support::super_admin_claims();
        f.store(
            &AclEntry::new(&auth.did, Role::Admin, "test").with_approve_scope(ApproveScope::All),
        )
        .await;
        f.store(&entry(SIGNER, Role::Admin)).await;
        require_authority_over_signer(
            &StandingGate::from_state(&f.state).await,
            &auth,
            SIGNER,
            &f.to_vta(),
            "a-door",
            "test",
        )
        .await
        .unwrap();
    }
}
