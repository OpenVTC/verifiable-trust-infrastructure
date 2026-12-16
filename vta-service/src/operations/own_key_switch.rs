//! Switching the running VTA to its own identity's keys under changed method
//! ids, in process and with no restart (VTI-KEY-125, VTI-KEY-147,
//! VTI-KEY-150).
//!
//! A level-1 → level-2 raise binds the VTA's roles to new keys with
//! key-derived fragments, and a role rotation of a did:webs gives every
//! replaced key a new id: the ids the VTA signs, authenticates and decrypts
//! under change, not only the material. [`load_own_live_keys`] reads what the
//! VTA's own stored document lists — the same reading boot makes
//! (`server::init_auth`), so a crash between the publish and the switch
//! recovers to exactly these keys at the next boot — and
//! [`switch_to_own_document`] installs them through
//! [`own_identity::switch_own_keys`], the one atomic swap.
//!
//! Callers run it only once the host serves the document listing the new
//! keys (remote first, R2.1): the webvh/did:scid own completion
//! (`rotate::try_complete_own_rotation`) after its entry is confirmed
//! published, and the did:webs role rotation after its event is published and
//! committed.

use vti_common::store::KeyspaceHandle;

use crate::operations::own_identity::{
    self, OwnKeyIds, OwnKeySwitch, OwnSecretHolders, SwitchedOwnKeys,
};

/// Where the VTA's own keys are read from.
pub struct OwnKeyStores<'a> {
    pub keys_ks: &'a KeyspaceHandle,
    pub contexts_ks: &'a KeyspaceHandle,
    /// The did:webvh logs (`None` without the `webvh` feature).
    pub webvh_ks: Option<&'a KeyspaceHandle>,
    /// The did:webs records (`None` where there are none).
    pub webs_ks: Option<&'a KeyspaceHandle>,
    pub engine: &'a crate::keys::engine::KeyEngine,
    pub audit: &'a vta_audit::SharedAuditSink,
}

/// The keys the VTA's own stored document lists now, with their secrets under
/// their live ids, as boot loads them: the authentication key and the
/// key-agreement key, each an active record derived through key custody's
/// record door and checked against the public key it publishes, and every
/// ML-KEM-1024 key-agreement key through the one loader
/// (`server::load_own_ml_kem_secrets`). A did:key cannot change its ids and
/// is refused.
pub async fn load_own_live_keys(
    vta_did: &str,
    stores: &OwnKeyStores<'_>,
    channel: &str,
) -> Result<OwnKeySwitch, String> {
    if vta_did.starts_with("did:key:") {
        return Err("a did:key's key ids never change".into());
    }
    let self_keys = crate::self_keys::self_keys(vta_did, stores.webvh_ks, stores.webs_ks).await;
    let Some(ka_key) = self_keys.key_agreement.clone() else {
        return Err("the document lists no key-agreement key".into());
    };
    let (signing_record, ka_record) =
        crate::server::find_vta_key_records(&self_keys, stores.keys_ks)
            .await
            .map_err(|e| format!("the VTA's key records: {e}"))?;
    let ka_record = ka_record.ok_or("the document lists no key-agreement record")?;

    let derive = |record: crate::keys::KeyRecord| async move {
        crate::operations::key_custody::derive_record_key(
            stores.contexts_ks,
            stores.keys_ks,
            stores.engine,
            stores.audit,
            crate::server::VTA_IDENTITY_ACTOR,
            &record,
            channel,
        )
        .await
        .map_err(|e| format!("key `{}` refused or underivable: {e}", record.key_id))
    };
    let signing_public = signing_record.public_key.clone();
    let ka_public = ka_record.public_key.clone();
    let signing_secret = derive(signing_record)
        .await?
        .ed25519_secret()
        .map_err(|e| e.to_string())?;
    let ka_secret = derive(ka_record)
        .await?
        .x25519_secret()
        .map_err(|e| e.to_string())?;
    for (secret, published, what) in [
        (&signing_secret, &signing_public, "authentication"),
        (&ka_secret, &ka_public, "key-agreement"),
    ] {
        if secret.get_public_keymultibase().ok().as_ref() != Some(published) {
            return Err(format!(
                "the derived {what} key does not match the one its record publishes"
            ));
        }
    }

    let mut secrets = Vec::new();
    for (secret, key) in [
        (&signing_secret, &self_keys.authentication),
        (&ka_secret, &ka_key),
    ] {
        for id in own_identity::self_secret_ids(vta_did, key.fragment()) {
            let mut s = secret.clone();
            s.id = id;
            secrets.push(s);
        }
    }
    let ml_kem = crate::self_keys::ml_kem_keys(vta_did, stores.webvh_ks, stores.webs_ks).await;
    secrets.extend(
        crate::server::load_own_ml_kem_secrets(
            vta_did,
            &ml_kem,
            stores.contexts_ks,
            stores.keys_ks,
            stores.engine,
            stores.audit,
            channel,
        )
        .await,
    );
    let ids = OwnKeyIds::new(
        Some(self_keys.authentication.vm_id.clone()),
        Some(ka_key.vm_id.clone()),
        secrets.iter().map(|s| s.id.clone()),
    );
    Ok(OwnKeySwitch { ids, secrets })
}

/// Switch the running VTA to the keys its own stored document lists, when
/// their ids differ from the live ones (`Ok(None)` when they do not, or the
/// holders are no running VTA's: an in-place rotation keeps its ids and is
/// swapped by `own_identity::replace_own_secrets`). Run only once the host
/// serves that document (R2.1).
///
/// On an error it fails closed: every key held under an id the document no
/// longer lists leaves every holder (and the session it authenticated ends),
/// as a key the document replaced is used for nothing (VTI-KEY-125); the
/// keys it still lists stay. The caller alerts, and a restart loads the new
/// keys.
pub async fn switch_to_own_document(
    vta_did: &str,
    stores: &OwnKeyStores<'_>,
    holders: &dyn OwnSecretHolders,
    channel: &str,
) -> Result<Option<SwitchedOwnKeys>, String> {
    let Some(live) = holders.live_keys() else {
        return Ok(None);
    };
    if vta_did.starts_with("did:key:") {
        return Ok(None);
    }
    // What the document lists, read before anything is derived: whether the
    // ids changed at all.
    let listed = crate::self_keys::self_keys(vta_did, stores.webvh_ks, stores.webs_ks).await;
    let now = live.snapshot();
    let listed_ka = listed.key_agreement.as_ref().map(|k| k.vm_id.clone());
    if now.signing.as_deref() == Some(listed.authentication.vm_id.as_str())
        && now.key_agreement == listed_ka
    {
        return Ok(None);
    }
    let refused = match load_own_live_keys(vta_did, stores, channel).await {
        Ok(next) => match own_identity::switch_own_keys(holders, next).await {
            Ok(switched) => return Ok(Some(switched)),
            Err(e) => e.to_string(),
        },
        Err(e) => e,
    };
    let ml_kem = crate::self_keys::ml_kem_keys(vta_did, stores.webvh_ks, stores.webs_ks).await;
    let still_listed: std::collections::BTreeSet<String> = std::iter::once(&listed.authentication)
        .chain(listed.key_agreement.as_ref())
        .chain(&ml_kem)
        .flat_map(|k| own_identity::self_secret_ids(vta_did, k.fragment()))
        .collect();
    let unlisted: Vec<String> = now
        .held
        .iter()
        .filter(|id| !still_listed.contains(*id))
        .cloned()
        .collect();
    own_identity::replace_own_secrets(holders, &unlisted, &[], true).await;
    Err(refused)
}

/// [`switch_to_own_document`], logging the outcome: a failure is a
/// `security_alert` naming the restart that loads the new keys.
pub async fn switch_to_own_document_logged(
    vta_did: &str,
    stores: &OwnKeyStores<'_>,
    holders: &dyn OwnSecretHolders,
    channel: &str,
) -> Option<SwitchedOwnKeys> {
    match switch_to_own_document(vta_did, stores, holders, channel).await {
        Ok(switched) => switched,
        Err(e) => {
            tracing::error!(
                security_alert = true,
                did = %vta_did,
                error = %e,
                "this VTA's own key ids changed and it could not switch to the new keys in \
                 process; the replaced keys were taken out of its live secrets, so it signs and \
                 decrypts as itself with none of them, and a restart loads the new ones"
            );
            None
        }
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicUsize, Ordering};

    use affinidi_secrets_resolver::secrets::Secret;
    use affinidi_tdk::secrets_resolver::{SecretsResolver as _, ThreadedSecretsResolver};
    use serde_json::{Value, json};

    use crate::operations::own_identity::{
        self, EndSessions, LiveOwnKeys, OwnKeyIds, OwnKeySwitch, OwnSecretHolders,
    };
    use crate::server::AppState;

    /// The running VTA as a holder, counting how often its session is ended.
    struct Counting<'a>(&'a AppState, AtomicUsize);

    impl OwnSecretHolders for Counting<'_> {
        fn holders(&self) -> Vec<ThreadedSecretsResolver> {
            self.0.holders()
        }
        fn end_sessions(&self) -> EndSessions<'_> {
            self.1.fetch_add(1, Ordering::SeqCst);
            self.0.end_sessions()
        }
        fn live_keys(&self) -> Option<LiveOwnKeys> {
            self.0.live_keys()
        }
    }

    fn new_keys(did: &str) -> (OwnKeySwitch, Secret) {
        let signing_id = format!("{did}#op-{}", uuid::Uuid::new_v4().simple());
        let ka_id = format!("{did}#msg-{}", uuid::Uuid::new_v4().simple());
        let signing = Secret::generate_ed25519(Some(&signing_id), None);
        let mut ka = Secret::generate_x25519(Some(&ka_id), None).expect("x25519");
        ka.id = ka_id.clone();
        let ids = OwnKeyIds::new(Some(signing_id), Some(ka_id), []);
        (
            OwnKeySwitch {
                ids,
                secrets: vec![signing.clone(), ka],
            },
            signing,
        )
    }

    fn request(did: &str) -> Value {
        json!({
            "id": format!("urn:uuid:{}", uuid::Uuid::new_v4()),
            "type": "https://example.org/t/0.1#request",
            "issuer": did,
            "recipient": "did:example:peer",
            "issuedAt": chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Secs, true),
            "payload": {},
        })
    }

    /// The proof on `doc` names `secret` and verifies under its public key.
    fn verifies_under(doc: &Value, secret: &Secret) {
        let mut unsigned = doc.clone();
        let proof: affinidi_data_integrity::DataIntegrityProof =
            serde_json::from_value(unsigned.as_object_mut().unwrap().remove("proof").unwrap())
                .unwrap();
        assert_eq!(proof.verification_method, secret.id, "{doc}");
        proof
            .verify_with_public_key(
                &unsigned,
                secret.get_public_bytes(),
                affinidi_data_integrity::VerifyOptions::new(),
            )
            .expect("verifies under the new key");
    }

    /// VTI-KEY-125, VTI-KEY-147, VTI-KEY-150: after a switch to changed own
    /// key ids, every signer of the running VTA — Trust Task replies, the
    /// bridge's originated requests, the audit checkpoint, a new messaging
    /// session's keys — uses the new ids and nothing else; the old ids are in
    /// no holder, their material is refused at every door (a copy a request
    /// in flight took included) and never comes back through the messaging
    /// SDK's resolver; and the live session is ended exactly once.
    #[tokio::test]
    async fn a_switch_reaches_every_signer_and_refuses_the_old_keys_everywhere() {
        let (state, _dir) = crate::test_support::build_signing_test_app_state().await;
        let did = state.config.read().await.vta_did.clone().unwrap();
        let shared = (**state.secrets_resolver.as_ref().unwrap()).clone();
        let before = state.own_keys.snapshot();
        let old_id = before.signing.clone().expect("boot loaded a signing key");
        // A request in flight across the switch: its secret read before it.
        let in_flight = shared.get_secret(&old_id).await.expect("held");

        let (next, new_signing) = new_keys(&did);
        let new_ka = next.ids.key_agreement.clone().unwrap();
        let holders = Counting(&state, AtomicUsize::new(0));
        let switched = own_identity::switch_own_keys(&holders, next)
            .await
            .expect("switched");
        assert!(switched.ids_changed);
        assert!(switched.retired.contains(&old_id), "{switched:?}");
        assert_eq!(
            holders.1.load(Ordering::SeqCst),
            1,
            "the session is ended once"
        );

        // The live ids, read by every signer, are the new ones.
        let now = state.own_keys.snapshot();
        assert_eq!(now.signing.as_deref(), Some(new_signing.id.as_str()));
        assert_eq!(now.key_agreement.as_deref(), Some(new_ka.as_str()));
        assert!(!now.held.contains(&old_id));

        // A Trust Task reply.
        let reply = crate::trust_tasks::sign_response(
            &state,
            crate::trust_tasks::TrustTaskOutcome {
                status: axum::http::StatusCode::OK,
                body: serde_json::to_vec(&json!({
                    "id": "urn:uuid:x",
                    "type": "https://example.org/t#response",
                    "payload": {},
                }))
                .unwrap(),
                restart: false,
            },
        )
        .await;
        verifies_under(&serde_json::from_slice(&reply.body).unwrap(), &new_signing);

        // A request the bridge originates (pushes, DID hosting, peers).
        #[cfg(any(feature = "didcomm", feature = "tsp"))]
        {
            let mut doc = request(&did);
            assert!(state.didcomm_bridge.sign_outbound_request(&mut doc).await);
            verifies_under(&doc, &new_signing);
        }

        // An audit checkpoint, signed and verified under the new id.
        vta_audit::record_best_effort(
            &state.audit_sink,
            "test.switch",
            "did:example:actor",
            None,
            "success",
            None,
            None,
        )
        .await;
        let deps = crate::operations::audit_checkpoint::CheckpointDeps::of(&state).await;
        assert!(crate::operations::audit_checkpoint::emit(&deps).await);
        let report = crate::operations::audit_checkpoint::report(&deps).await;
        assert_eq!(report.verified_checkpoints, 1, "{report:?}");

        // What a new messaging session copies (`connect_once`): the new keys.
        let session = own_identity::session_secrets(
            &shared,
            now.signing.as_deref(),
            now.key_agreement.as_deref(),
        )
        .await
        .expect("the new keys are held");
        let ids: Vec<&str> = session.iter().map(|s| s.id.as_str()).collect();
        assert_eq!(ids, [new_signing.id.as_str(), new_ka.as_str()]);

        // The old ids are in no holder, and their material signs nothing.
        for holder in state.holders() {
            for id in &before.held {
                assert!(holder.get_secret(id).await.is_none(), "{id} still held");
            }
        }
        assert!(own_identity::own_secret_retired(&in_flight));
        let mut doc = request(&did);
        assert!(
            !crate::trust_tasks::sign_as_authentication(
                &in_flight,
                &mut doc,
                vti_common::trust_task::envelope::EnvelopeRole::Request,
            )
            .await,
            "a request in flight never signs with a retired key"
        );
        assert!(doc.get("proof").is_none());

        // Never resurrected: put back under its id, the SDK's resolver and
        // `own_secret` still refuse it.
        shared.insert(in_flight.clone()).await;
        let sdk = own_identity::gated_sdk_resolver(shared.clone()).await;
        assert!(
            sdk.get_secret(&old_id).await.is_none(),
            "the SDK never sees it"
        );
        assert!(own_identity::own_secret(&shared, &old_id).await.is_err());
        assert!(sdk.get_secret(&new_signing.id).await.is_some());
    }

    /// A switch with nothing to switch to leaves the keys held: new keys
    /// missing a secret, or a holder that is no running VTA's.
    #[tokio::test]
    async fn an_incomplete_switch_changes_nothing() {
        let (state, _dir) = crate::test_support::build_signing_test_app_state().await;
        let did = state.config.read().await.vta_did.clone().unwrap();
        let before = state.own_keys.snapshot();
        let (mut next, _) = new_keys(&did);
        next.secrets.pop();
        assert!(matches!(
            own_identity::switch_own_keys(&state, next).await,
            Err(own_identity::SwitchRefused::Incomplete(_))
        ));
        assert_eq!(state.own_keys.snapshot(), before);
        let (resolver, _t) = ThreadedSecretsResolver::new(None).await;
        let (next, _) = new_keys(&did);
        assert_eq!(
            own_identity::switch_own_keys(&vec![resolver], next).await,
            Err(own_identity::SwitchRefused::NoLiveKeys)
        );
    }
}
