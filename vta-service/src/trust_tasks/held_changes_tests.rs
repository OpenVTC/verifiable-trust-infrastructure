//! Notices of a key change to a holder of record, and its answers
//! (`vta/contexts/secrets/changed/0.2`, `adopted/0.2`; VTI-KEY-228,
//! VTI-KEY-229), against real identities and through the dispatch spine: what
//! moves a change on, and everything that must not.

use super::*;
use crate::operations::dids::held_change::{
    self, AddedKey, Answer, ConfirmedBy, Gate, HeldChange, NewChange, Phase, Refusal, RemovedKey,
    State, Stores,
};
use crate::operations::dids::holder_record;
use crate::trust_tasks::held_changes;
use vta_sdk::sealed_transfer::possession;

const ADOPTED: &str = vta_sdk::trust_tasks::TASK_CONTEXTS_SECRETS_ADOPTED_0_2;
const CHANGED: &str = vta_sdk::trust_tasks::TASK_CONTEXTS_SECRETS_CHANGED_0_2;

fn stores(h: &H) -> Stores<'_> {
    Stores {
        webvh_ks: &h.state.webvh_ks,
        acl_ks: &h.state.acl_ks,
        mediator_did: None,
        resolver: None,
        audit: Some(&h.state.audit_sink),
    }
}

/// An identity with a service that holds its keys, and two successors staged:
/// `#key-8` to sign with and `#key-9` for messages.
struct Held {
    h: H,
    did: String,
    sk: SigningKey,
    auth: AuthClaims,
    rows: std::sync::Arc<Rows>,
}

/// A bundle as its holder has it.
struct Bundle {
    digest: String,
    version: u64,
    /// The private key bytes, by key id.
    keys: std::collections::BTreeMap<String, Vec<u8>>,
}

impl Held {
    async fn new() -> Self {
        let mut h = H::new().await;
        let rows = capture_audit(&mut h);
        let (did, sk, auth) = spine_holder(&h, 0x51).await;
        let held = Self {
            h,
            did,
            sk,
            auth,
            rows,
        };
        // Its first fetch makes it the holder of record.
        held.fetch().await;
        stage_copy(&held.h, &held.did, "key-0", "key-8", "operational").await;
        stage_copy(&held.h, &held.did, "key-1", "key-9", "messaging").await;
        held
    }

    fn id(&self, fragment: &str) -> String {
        vm(&self.did, fragment)
    }

    async fn entry(&self) -> String {
        entry_id(&self.h, &self.auth.did).await
    }

    async fn added(&self, fragment: &str, messaging: bool) -> AddedKey {
        let record = key(&self.h, &self.id(fragment)).await;
        AddedKey {
            key_id: record.key_id,
            key_type: record.key_type,
            public_key: record.public_key,
            messaging,
        }
    }

    fn removed(&self, fragment: &str, messaging: bool) -> RemovedKey {
        RemovedKey {
            key_id: self.id(fragment),
            messaging,
        }
    }

    /// The planned replacement of both keys.
    async fn rotation(&self) -> NewChange {
        NewChange {
            did: self.did.clone(),
            context_id: CONTEXT.into(),
            add: vec![
                self.added("key-8", false).await,
                self.added("key-9", true).await,
            ],
            remove: vec![self.removed("key-0", false), self.removed("key-1", true)],
            holders: vec![self.entry().await],
            started_by: "did:key:zAdmin".into(),
            revoked_at_version: None,
            removal: None,
            terms: None,
        }
    }

    async fn open(&self) -> HeldChange {
        held_change::open(stores(&self.h), self.rotation().await)
            .await
            .expect("a change to held keys")
    }

    async fn change(&self, id: &str) -> HeldChange {
        held_change::changes(&self.h.state.webvh_ks, &self.did)
            .await
            .unwrap()
            .into_iter()
            .find(|c| c.change_id == id)
            .expect("a change kept")
    }

    async fn notice(&self) -> Value {
        crate::messaging::push::take_pushes(&self.h.state);
        held_changes::send_due(&self.h.state).await;
        let mut sent = crate::messaging::push::take_pushes(&self.h.state);
        assert_eq!(sent.len(), 1, "one notice, to the one holder");
        let sent = sent.remove(0);
        assert_eq!(sent.body["recipient"], json!(sent.recipient_did));
        sent.body
    }

    async fn fetch(&self) -> Bundle {
        let (secret, pk) = vta_sdk::sealed_transfer::generate_mlkem1024_keypair();
        let body = signed_v2(&self.h, &self.sk, &pk.to_multibase()).await;
        let b = through_spine(&self.h, &self.auth, &body).await;
        assert_eq!(code(&b), "", "{b}");
        let opened = serde_json::to_value(open_v2(&b, &secret)).unwrap();
        Bundle {
            digest: b["payload"]["bundleDigest"].as_str().unwrap().to_string(),
            version: b["payload"]["bundleVersion"].as_u64().unwrap(),
            keys: opened["secrets"]
                .as_array()
                .unwrap()
                .iter()
                .map(|s| {
                    let private = s["privateKeyMultibase"].as_str().unwrap();
                    let (_, bytes) = multibase::decode(private).unwrap();
                    (
                        s["keyId"].as_str().unwrap().to_string(),
                        bytes[2..].to_vec(),
                    )
                })
                .collect(),
        }
    }

    /// The proofs a holder of `bundle` answers `notice` with.
    fn proofs(&self, notice: &Value, bundle: &Bundle) -> Vec<Value> {
        let change = notice["payload"]["changeId"].as_str().unwrap();
        notice["payload"]["challenges"]
            .as_array()
            .unwrap()
            .iter()
            .map(|c| {
                let id = c["keyId"].as_str().unwrap();
                let private: [u8; 32] = bundle.keys[id].as_slice().try_into().unwrap();
                if let Some(nonce) = c["nonce"].as_str() {
                    let m = possession::signing_input(change, &self.did, id, nonce).unwrap();
                    let s = SigningKey::from_bytes(&private).sign(&m).to_bytes();
                    json!({ "keyId": id, "signature": multibase::encode(Base::Base58Btc, s) })
                } else {
                    use base64::Engine as _;
                    let value = possession::open_value(
                        &possession::OpeningKey::X25519(&private),
                        change,
                        c["suite"].as_str().unwrap(),
                        c["enc"].as_str().unwrap(),
                        c["ciphertext"].as_str().unwrap(),
                    )
                    .expect("the holder opens its challenge");
                    let engine = base64::engine::general_purpose::URL_SAFE_NO_PAD;
                    json!({ "keyId": id, "value": engine.encode(value.as_slice()) })
                }
            })
            .collect()
    }

    fn loaded(&self, change: &str, digest: &str, proofs: Vec<Value>) -> Value {
        json!({
            "changeId": change,
            "did": self.did,
            "phase": "loaded",
            "bundleDigest": digest,
            "proofs": proofs,
        })
    }

    /// `payload` from the holder's own credential, through the spine.
    async fn send(&self, payload: Value) -> Value {
        let body = signed(&self.h, &self.sk, ADOPTED, payload).await;
        through_spine(&self.h, &self.auth, &body).await
    }

    async fn assert_waiting(&self, id: &str, why: &str) {
        let c = self.change(id).await;
        assert_eq!(c.state, State::WaitingForHolder, "{why}");
        assert!(c.holders[0].confirmations.is_empty(), "{why}");
    }

    async fn audited(&self, outcome: &str) -> usize {
        self.rows
            .0
            .lock()
            .await
            .iter()
            .filter(|r| r.action == held_change::ANSWERED_ACTION && r.outcome == outcome)
            .count()
    }

    /// Record a bundle released to the holder with these key states, and name
    /// it. For the states a published change gives, which these tests do not
    /// publish.
    async fn released(&self, digest: char, version: u64, keys: &[(&str, &'static str)]) -> String {
        let digest = digest.to_string().repeat(64);
        let keys: Vec<_> = keys.iter().map(|(f, s)| (self.id(f), *s)).collect();
        held_change::record_released(
            &self.h.state.webvh_ks,
            &self.did,
            &self.entry().await,
            &digest,
            version,
            &keys,
        )
        .await
        .unwrap();
        digest
    }

    async fn say(&self, change: &str, gate: Gate, digest: &str) -> Result<bool, Refusal> {
        let answer = Answer {
            change_id: change.into(),
            did: self.did.clone(),
            gate,
            bundle_digest: digest.into(),
            proofs: Vec::new(),
        };
        held_change::answer(
            stores(&self.h),
            &self.h.state.audit_sink,
            &self.auth.did,
            "test",
            &answer,
        )
        .await
        .map(|r| r.new)
    }

    /// The change, after its holder has loaded the new keys.
    async fn loaded_change(&self) -> HeldChange {
        let c = self.open().await;
        let notice = self.notice().await;
        let bundle = self.fetch().await;
        let proofs = self.proofs(&notice, &bundle);
        let b = self
            .send(self.loaded(&c.change_id, &bundle.digest, proofs))
            .await;
        assert_eq!(code(&b), "", "{b}");
        self.change(&c.change_id).await
    }
}

async fn entry_id(h: &H, subject: &str) -> String {
    vti_common::acl::get_acl_entry(&h.state.acl_ks, subject)
        .await
        .unwrap()
        .unwrap()
        .entry_id
        .unwrap()
}

/// VTI-KEY-228: the holder is told, by a signed document that carries no key,
/// fetches the staged keys, proves it holds each, and only then is the change
/// ready to be published. The proof is kept and audited.
#[tokio::test]
async fn vti_key_228_a_holder_that_proves_the_new_keys_moves_the_change_on() {
    let held = Held::new().await;
    let c = held.open().await;
    let notice = held.notice().await;
    assert_eq!(notice["type"], json!(CHANGED));
    assert_eq!(notice["recipient"], json!(held.auth.did));
    assert!(notice["proof"].is_object() || notice["proof"].is_array());
    let p = &notice["payload"];
    assert_eq!(p["phase"], json!("deliver"));
    assert_eq!(p["add"], json!([held.id("key-8"), held.id("key-9")]));
    assert_eq!(p["challenges"].as_array().unwrap().len(), 2);
    for absent in ["holdUntil", "retire", "switch", "revoke"] {
        assert!(p.get(absent).is_none(), "{absent}: {p}");
    }

    let bundle = held.fetch().await;
    let answer = held.loaded(&c.change_id, &bundle.digest, held.proofs(&notice, &bundle));
    held.assert_waiting(&c.change_id, "a fetch proves nothing")
        .await;
    let first = held.send(answer.clone()).await;
    assert_eq!(code(&first), "", "{first}");
    assert_eq!(first["payload"]["phase"], json!("loaded"));
    let after = held.change(&c.change_id).await;
    assert_eq!(after.state, State::WaitingForTime);
    assert!(matches!(
        &after.holders[0].confirmations[..],
        [c] if c.gate == Gate::Loaded
            && matches!(&c.by, ConfirmedBy::Holder { bundle_digest } if *bundle_digest == bundle.digest)
    ));
    let row = super::held(&held.h, &held.did).await.remove(0);
    assert_eq!(
        row.confirmed.expect("what it proved").keys,
        vec![held.id("key-8"), held.id("key-9")]
    );
    assert_eq!(held.audited("success").await, 1);

    // The same answer again, as a new document: the reply was lost.
    let again = held.send(answer).await;
    assert_eq!(code(&again), "", "{again}");
    assert_eq!(again["payload"], first["payload"]);
    assert_eq!(
        held.change(&c.change_id).await,
        after,
        "nothing recorded twice"
    );
    assert_eq!(held.audited("success").await, 1);
    assert_eq!(
        held_changes::still_owed(&held.h.state, &notice).await,
        Some(false),
        "an answered notice is sent no more"
    );
}

/// No answer that lacks a proof of every new key, or names no bundle with
/// them, moves a change: it stays unpublished.
#[tokio::test]
async fn vti_key_228_a_forged_answer_moves_nothing() {
    let held = Held::new().await;
    // A bundle from before the new keys were staged.
    let early = held
        .released('e', 1, &[("key-0", "active"), ("key-1", "active")])
        .await;
    let c = held.open().await;
    let notice = held.notice().await;
    let bundle = held.fetch().await;
    assert_ne!(early, bundle.digest);
    let good = held.proofs(&notice, &bundle);
    let change = c.change_id.as_str();
    let nonce_of = |i: usize| good[i].clone();

    let mut of_wrong_key = nonce_of(0);
    of_wrong_key["signature"] = {
        let m = b"something else";
        let s = SigningKey::from_bytes(&[9; 32]).sign(m).to_bytes();
        multibase::encode(Base::Base58Btc, s).into()
    };
    // Each proof with the kind the other key needs.
    let swapped = vec![
        json!({ "keyId": held.id("key-8"), "value": good[1]["value"] }),
        json!({ "keyId": held.id("key-9"), "signature": good[0]["signature"] }),
    ];
    let mut wrong_value = nonce_of(1);
    wrong_value["value"] = "hR3vN8kQ1mT6wY0zA4cE7gJ2lO5qS9uX3bD6fH8iK1n".into();
    let cases = [
        ("no proof", vec![]),
        ("a missing proof", vec![nonce_of(0)]),
        ("one key proved twice", vec![nonce_of(0), nonce_of(0)]),
        (
            "a signature by another key",
            vec![of_wrong_key, nonce_of(1)],
        ),
        ("a value never sealed", vec![nonce_of(0), wrong_value]),
        ("the other kind of proof", swapped),
    ];
    for (why, proofs) in cases {
        let b = held.send(held.loaded(change, &bundle.digest, proofs)).await;
        assert_eq!(
            code(&b),
            "vta/contexts/secrets/adopted:proofFailed",
            "{why}: {b}"
        );
        assert_eq!(b["payload"]["retryable"], json!(true), "{why}");
        held.assert_waiting(change, why).await;
    }

    // Every proof right, on a bundle that is not the one with the new keys.
    let unknown = "0".repeat(64);
    for (why, digest) in [("never released", &unknown), ("too old", &early)] {
        let b = held.send(held.loaded(change, digest, good.clone())).await;
        assert_eq!(
            code(&b),
            "vta/contexts/secrets/adopted:bundleMismatch",
            "{why}: {b}"
        );
        held.assert_waiting(change, why).await;
    }

    // An answer of a phase the change has not reached.
    let mut p = held.loaded(change, &bundle.digest, vec![]);
    p.as_object_mut().unwrap().remove("proofs");
    for phase in ["switched", "retired", "revoked"] {
        p["phase"] = phase.into();
        let b = held.send(p.clone()).await;
        assert_eq!(
            code(&b),
            "vta/contexts/secrets/adopted:phaseOutOfOrder",
            "{phase}: {b}"
        );
    }
    held.assert_waiting(change, "out of order").await;
    let b = held
        .send(held.loaded("urn:other", &bundle.digest, good.clone()))
        .await;
    assert_eq!(
        code(&b),
        "vta/contexts/secrets/adopted:unknownChange",
        "{b}"
    );
    assert_eq!(held.audited("success").await, 0);
    assert!(held.audited("denied").await > 0, "refusals are on record");

    // The real answer still counts.
    let b = held.send(held.loaded(change, &bundle.digest, good)).await;
    assert_eq!(code(&b), "", "{b}");
}

/// Only a holder of record answers: not another entry with every right, not
/// the holder's document in another sender's name, and not the holder once its
/// capability is gone.
#[tokio::test]
async fn vti_key_227_only_the_holder_of_record_answers() {
    let held = Held::new().await;
    let c = held.open().await;
    let notice = held.notice().await;
    let bundle = held.fetch().await;
    let answer = held.loaded(&c.change_id, &bundle.digest, held.proofs(&notice, &bundle));

    let admin = SigningKey::from_bytes(&[0x61; 32]);
    let subject = did_key(&admin).0;
    vti_common::acl::store_acl_entry(
        &held.h.state.acl_ks,
        &crate::acl::AclEntry::new(&subject, Role::Admin, "did:key:zRoot"),
    )
    .await
    .unwrap();
    let auth = auth_as(&subject, Role::Admin, &[]);
    let body = signed(&held.h, &admin, ADOPTED, answer.clone()).await;
    let b = through_spine(&held.h, &auth, &body).await;
    assert_eq!(
        code(&b),
        "vta/contexts/secrets/adopted:notHolderOfRecord",
        "{b}"
    );

    // The holder's document with its proof cut off.
    let mut unsigned: Value =
        serde_json::from_slice(&signed(&held.h, &held.sk, ADOPTED, answer.clone()).await).unwrap();
    unsigned.as_object_mut().unwrap().remove("proof");
    let b = through_spine(&held.h, &held.auth, &serde_json::to_vec(&unsigned).unwrap()).await;
    assert_ne!(code(&b), "", "{b}");
    held.assert_waiting(&c.change_id, "neither is the holder")
        .await;

    let removed = entry(&held.h, &held.auth.did, &[CONTEXT], vec![]).await;
    assert!(removed.is_ok());
    let b = held.send(answer).await;
    assert_eq!(
        code(&b),
        "vta/contexts/secrets/adopted:notHolderOfRecord",
        "{b}"
    );
    held.assert_waiting(&c.change_id, "no longer a holder")
        .await;
}

/// An answer for one change is worth nothing for the next.
#[tokio::test]
async fn vti_key_228_an_answer_is_not_replayed_into_another_change() {
    let held = Held::new().await;
    let first = held.open().await;
    let notice = held.notice().await;
    let bundle = held.fetch().await;
    let proofs = held.proofs(&notice, &bundle);
    held_change::end(
        &held.h.state.webvh_ks,
        &held.did,
        &first.change_id,
        State::Aborted,
        "not wanted",
    )
    .await
    .unwrap();
    let b = held
        .send(held.loaded(&first.change_id, &bundle.digest, proofs.clone()))
        .await;
    assert_eq!(
        code(&b),
        "vta/contexts/secrets/adopted:unknownChange",
        "{b}"
    );
    assert_eq!(b["payload"]["retryable"], json!(false));

    let second = held.open().await;
    held.notice().await;
    let b = held
        .send(held.loaded(&second.change_id, &bundle.digest, proofs))
        .await;
    assert_eq!(code(&b), "vta/contexts/secrets/adopted:proofFailed", "{b}");
    held.assert_waiting(&second.change_id, "a replay").await;
}

/// A repeated notice has fresh challenges; an answer to the one before still
/// counts, and one to a notice of long ago does not.
#[tokio::test]
async fn a_repeated_notice_is_fresh_and_the_last_few_can_be_answered() {
    let held = Held::new().await;
    let c = held.open().await;
    let first = held.notice().await;
    let mut next = first.clone();
    held_changes::reissue(&held.h.state, &mut next)
        .await
        .unwrap();
    assert_eq!(next["threadId"], first["threadId"]);
    assert_eq!(next["payload"]["changeId"], first["payload"]["changeId"]);
    assert_ne!(
        next["payload"]["challenges"],
        first["payload"]["challenges"]
    );
    assert_eq!(
        held_changes::still_owed(&held.h.state, &next).await,
        Some(true)
    );

    let bundle = held.fetch().await;
    let old = held.loaded(&c.change_id, &bundle.digest, held.proofs(&first, &bundle));
    let mut last = next.clone();
    for _ in 0..7 {
        last = next.clone();
        held_changes::reissue(&held.h.state, &mut next)
            .await
            .unwrap();
    }
    let b = held.send(old).await;
    assert_eq!(code(&b), "vta/contexts/secrets/adopted:proofFailed", "{b}");
    let b = held
        .send(held.loaded(&c.change_id, &bundle.digest, held.proofs(&last, &bundle)))
        .await;
    assert_eq!(code(&b), "", "{b}");
    // Nothing is owed: the engine is told so, and signs no further attempt.
    assert_eq!(
        held_changes::still_owed(&held.h.state, &next).await,
        Some(false)
    );
    assert!(
        held_changes::reissue(&held.h.state, &mut next)
            .await
            .is_err()
    );
    held_changes::send_due(&held.h.state).await;
    assert!(crate::messaging::push::take_pushes(&held.h.state).is_empty());
}

/// A notice that no push carries — it could not be queued, or a restore lost
/// it — is queued again, but not on every pass.
#[tokio::test]
async fn a_lost_notice_is_queued_again() {
    let held = Held::new().await;
    let c = held.open().await;
    held.notice().await;
    let changes = [held.change(&c.change_id).await];
    let now = crate::clock::now_secs();
    let none = std::collections::HashSet::new();
    let due = |in_flight: &_, at| held_change::due(&held.did, &changes, in_flight, at).len();
    assert_eq!(due(&none, now), 0, "just sent");
    let later = now + held_change::NOTICE_GAP_SECS + 1;
    assert_eq!(due(&none, later), 1);
    let thread = changes[0].holders[0].notices[0].thread.clone();
    assert_eq!(
        due(&[thread].into(), later),
        0,
        "the push engine repeats it"
    );
}

/// VTI-ACL-052: a holder that replaced its credential is told at the new one,
/// and answers with it.
#[tokio::test]
async fn a_holder_that_replaced_its_credential_is_told_at_the_new_one() {
    let mut held = Held::new().await;
    let c = held.open().await;
    let first = held.notice().await;
    let id = held.entry().await;
    let new = SigningKey::from_bytes(&[0x62; 32]);
    let subject = did_key(&new).0;
    let (mut moved, bytes) =
        vti_common::acl::get_acl_entry_with_bytes(&held.h.state.acl_ks, &held.auth.did)
            .await
            .unwrap()
            .unwrap();
    let old = std::mem::replace(&mut moved.did, subject.clone());
    vti_common::acl::move_acl_entry_if_unchanged(&held.h.state.acl_ks, &old, bytes, &moved)
        .await
        .unwrap();
    assert_eq!(entry_id(&held.h, &subject).await, id);
    assert_eq!(
        held_changes::still_owed(&held.h.state, &first).await,
        Some(false)
    );
    assert!(
        held_changes::reissue(&held.h.state, &mut first.clone())
            .await
            .is_err()
    );

    held.auth = auth_as(&subject, Role::Initiator, &[CONTEXT]);
    held.sk = new;
    let next = held_change::make_notice(stores(&held.h), &held.did, &c.change_id, &id)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(next.recipient, subject);
    let bundle = held.fetch().await;
    let notice = json!({ "payload": next.payload });
    let b = held
        .send(held.loaded(&c.change_id, &bundle.digest, held.proofs(&notice, &bundle)))
        .await;
    assert_eq!(code(&b), "", "{b}");
}

/// VTI-KEY-229: `switched` needs a bundle with the new keys active, `retired`
/// one where the old are gone or only decrypt; the second closes the change.
#[tokio::test]
async fn vti_key_229_switch_and_retire_each_wait_for_their_own_answer() {
    let held = Held::new().await;
    let c = held.loaded_change().await;
    let (ks, did, id) = (
        &held.h.state.webvh_ks,
        held.did.as_str(),
        c.change_id.as_str(),
    );
    let early = held_change::next_phase(ks, did, id, Phase::Switch, Some(1)).await;
    assert!(early.is_err(), "no phase is skipped");
    let c = held_change::next_phase(ks, did, id, Phase::Deliver, None)
        .await
        .unwrap();
    assert_eq!(c.phase, Phase::Switch);
    let notice = held.notice().await;
    assert_eq!(notice["payload"]["phase"], json!("switch"));
    assert_eq!(notice["payload"]["switch"], notice["payload"]["add"]);
    assert!(notice["payload"].get("challenges").is_none());
    let again = held_change::next_phase(ks, did, id, Phase::Switch, Some(1)).await;
    assert!(again.is_err(), "not before the holder has switched");

    let staged = held
        .released('a', 7, &[("key-8", "staged"), ("key-9", "staged")])
        .await;
    let mismatch = held.say(id, Gate::Switched, &staged).await;
    assert!(
        matches!(mismatch, Err(Refusal::BundleMismatch)),
        "{mismatch:?}"
    );
    let stale = held.say(id, Gate::Loaded, &staged).await;
    assert!(matches!(stale, Err(Refusal::PhaseOutOfOrder)), "{stale:?}");
    let both = [
        ("key-0", "active"),
        ("key-1", "active"),
        ("key-8", "active"),
        ("key-9", "active"),
    ];
    let published = held.released('b', 8, &both).await;
    assert!(held.say(id, Gate::Switched, &published).await.unwrap());
    assert!(
        !held.say(id, Gate::Switched, &published).await.unwrap(),
        "a repeat"
    );

    let hold = crate::clock::now_secs() + 3_600;
    held_change::next_phase(ks, did, id, Phase::Switch, Some(hold))
        .await
        .unwrap();
    let notice = held.notice().await;
    assert_eq!(
        notice["payload"]["retire"],
        json!([held.id("key-0"), held.id("key-1")])
    );
    assert_eq!(
        notice["payload"]["holdUntil"],
        json!(held_change::rfc3339(hold))
    );
    let mismatch = held.say(id, Gate::Retired, &published).await;
    assert!(
        matches!(mismatch, Err(Refusal::BundleMismatch)),
        "{mismatch:?}"
    );
    let after = [
        ("key-1", "retiring"),
        ("key-8", "active"),
        ("key-9", "active"),
    ];
    let removed = held.released('c', 9, &after).await;
    assert!(held.say(id, Gate::Retired, &removed).await.unwrap());
    let c = held.change(id).await;
    assert_eq!(c.state, State::Completed);
    assert!(c.ended_at.is_some());
    let late = held.say(id, Gate::Retired, &removed).await;
    assert!(matches!(late, Err(Refusal::UnknownChange)), "{late:?}");
}

/// A revocation ends the planned change that adds the revoked key, names it
/// for destruction with no hold and no challenge, and is closed only by a
/// bundle released after it that no longer has the key.
#[tokio::test]
async fn a_revocation_supersedes_a_change_and_closes_on_a_newer_bundle() {
    let held = Held::new().await;
    let planned = held.open().await;
    let notice = held.notice().await;
    let bundle = held.fetch().await;
    let proofs = held.proofs(&notice, &bundle);
    let floor = bundle.version + 1;
    let revoked = NewChange {
        add: Vec::new(),
        remove: vec![held.removed("key-9", true)],
        revoked_at_version: Some(floor),
        removal: None,
        ..held.rotation().await
    };
    let r = held_change::open(stores(&held.h), revoked).await.unwrap();
    let id = r.change_id.as_str();
    assert_eq!(
        held.change(&planned.change_id).await.state,
        State::Superseded
    );
    let b = held
        .send(held.loaded(&planned.change_id, &bundle.digest, proofs))
        .await;
    assert_eq!(
        code(&b),
        "vta/contexts/secrets/adopted:unknownChange",
        "{b}"
    );

    let notice = held.notice().await;
    assert_eq!(notice["payload"]["phase"], json!("revoke"));
    assert_eq!(notice["payload"]["revoke"], json!([held.id("key-9")]));
    for absent in ["holdUntil", "challenges", "retire", "add"] {
        assert!(notice["payload"].get(absent).is_none(), "{absent}");
    }
    let still = [("key-0", "active"), ("key-9", "active")];
    let with_it = held.released('a', floor, &still).await;
    let before = held.released('b', floor - 1, &[("key-0", "active")]).await;
    for digest in [with_it, before] {
        let m = held.say(id, Gate::Revoked, &digest).await;
        assert!(matches!(m, Err(Refusal::BundleMismatch)), "{m:?}");
    }
    let without = held.released('c', floor, &[("key-0", "active")]).await;
    assert!(held.say(id, Gate::Revoked, &without).await.unwrap());
    assert_eq!(held.change(id).await.state, State::Completed);
}

/// A planned change whose *old* key is revoked goes on, and no longer tells
/// anyone to keep that key.
#[tokio::test]
async fn a_revoked_key_is_never_named_to_be_kept() {
    let held = Held::new().await;
    let c = held.loaded_change().await;
    let revoked = NewChange {
        add: Vec::new(),
        remove: vec![held.removed("key-1", true)],
        revoked_at_version: Some(1),
        removal: None,
        ..held.rotation().await
    };
    held_change::open(stores(&held.h), revoked).await.unwrap();
    let c = held.change(&c.change_id).await;
    assert_eq!(c.state, State::WaitingForTime);
    assert_eq!(c.remove, vec![held.removed("key-0", false)]);
}

/// What may not be started at all.
#[tokio::test]
async fn a_change_is_refused_where_it_could_cut_somebody_off() {
    let held = Held::new().await;
    let new = held.rotation().await;
    let mediator = Stores {
        mediator_did: Some(&held.did),
        ..stores(&held.h)
    };
    let e = held_change::open(mediator, new.clone()).await.unwrap_err();
    assert!(e.to_string().contains("mediator"), "VTI-KEY-231: {e}");

    let nobody = NewChange {
        holders: vec!["some-other-entry".into()],
        ..new.clone()
    };
    assert!(held_change::open(stores(&held.h), nobody).await.is_err());
    let elsewhere = NewChange {
        add: vec![AddedKey {
            key_id: "did:webvh:Qm:other.example#k".into(),
            ..held.added("key-8", false).await
        }],
        ..new.clone()
    };
    assert!(held_change::open(stores(&held.h), elsewhere).await.is_err());

    held.open().await;
    let e = held_change::open(stores(&held.h), new.clone())
        .await
        .unwrap_err();
    assert!(
        e.to_string().contains("still open"),
        "one change at a time: {e}"
    );
    assert_eq!(
        held_change::changes(&held.h.state.webvh_ks, &held.did)
            .await
            .unwrap()
            .len(),
        1
    );
}

/// A gateway that holds the messaging keys alone hears of no other key.
#[tokio::test]
async fn a_messaging_only_holder_is_told_of_messaging_keys_alone() {
    let held = Held::new().await;
    let id = held.entry().await;
    let mut e = vti_common::acl::get_acl_entry(&held.h.state.acl_ks, &held.auth.did)
        .await
        .unwrap()
        .unwrap();
    // Straight into the row: a change of capability would end its holding.
    e.capabilities = vec![Capability::ContextMessagingRelease];
    held.h
        .state
        .acl_ks
        .insert(format!("acl:{}", held.auth.did), &e)
        .await
        .unwrap();
    let c = held.open().await;
    let n = held_change::make_notice(stores(&held.h), &held.did, &c.change_id, &id)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(n.payload["add"], json!([held.id("key-9")]));
    assert_eq!(n.payload["challenges"].as_array().unwrap().len(), 1);

    let only_signing = NewChange {
        add: vec![held.added("key-8", false).await],
        remove: Vec::new(),
        ..held.rotation().await
    };
    held_change::end(
        &held.h.state.webvh_ks,
        &held.did,
        &c.change_id,
        State::Aborted,
        "x",
    )
    .await
    .unwrap();
    let none = held_change::open(stores(&held.h), only_signing).await;
    assert!(none.is_err(), "it holds no key of that change");
}

/// Rows of an entry and of a DID that are gone do not stay for ever.
#[tokio::test]
async fn ended_changes_and_orphaned_rows_are_removed() {
    let held = Held::new().await;
    let c = held.open().await;
    let (webvh, acl) = (&held.h.state.webvh_ks, &held.h.state.acl_ks);
    held_change::prune(webvh, acl).await.unwrap();
    assert_eq!(held.change(&c.change_id).await, c, "an open change stays");
    let bundles = || webvh.prefix_keys(held_change::BUNDLES_PREFIX);
    assert_eq!(bundles().await.unwrap().len(), 1);
    vti_common::acl::delete_acl_entry(acl, &held.auth.did)
        .await
        .unwrap();
    held_change::prune(webvh, acl).await.unwrap();
    assert!(bundles().await.unwrap().is_empty());
    crate::webvh_store::delete_did(webvh, &held.did)
        .await
        .unwrap();
    held_change::prune(webvh, acl).await.unwrap();
    assert!(
        held_change::changes(webvh, &held.did)
            .await
            .unwrap()
            .is_empty()
    );
}

/// A change is not started for a DID another party changes.
#[tokio::test]
async fn vti_key_226_only_the_owner_starts_a_change() {
    let held = Held::new().await;
    let other = holder_record::Row {
        owner: holder_record::Owner::Vta("did:webvh:Qm:other.example".into()),
        ..Default::default()
    };
    held.h
        .state
        .webvh_ks
        .insert(
            format!("{}{}", holder_record::HOLDER_PREFIX, held.did),
            &other,
        )
        .await
        .unwrap();
    let new = held.rotation().await;
    assert!(held_change::open(stores(&held.h), new).await.is_err());
}

/// VTI-KEY-226: a DID is not handed over while its holders wait on a change
/// only this VTA can finish; once that has ended, it is.
#[tokio::test]
async fn vti_key_226_a_did_with_an_open_change_is_not_handed_over() {
    let held = Held::new().await;
    let c = held.open().await;
    let hand_over = || {
        holder_record::set_owner(
            crate::operations::did_webvh::holder_guard::GuardStores::from_app_state(
                &held.h.state,
                None,
            ),
            None,
            &held.did,
            holder_record::Owner::Vta("did:web:other.example".into()),
            holder_record::Correction {
                actor: "test-operator",
                channel: "vta-cli",
                reason: "moved",
            },
        )
    };
    let refused = hand_over().await.unwrap_err();
    assert!(refused.to_string().contains(&c.change_id), "{refused}");
    held_change::end(
        &held.h.state.webvh_ks,
        &held.did,
        &c.change_id,
        State::Aborted,
        "test",
    )
    .await
    .unwrap();
    hand_over().await.unwrap();
}

// ── Holders that leave, or hold less than the change names ──────────────────

impl Held {
    async fn capabilities(&self, capabilities: Vec<Capability>) {
        let acl = &self.h.state.acl_ks;
        let mut e = vti_common::acl::get_acl_entry(acl, &self.auth.did)
            .await
            .unwrap()
            .unwrap();
        e.capabilities = capabilities;
        // Straight into the row: a write through the ACL can end its holding.
        acl.insert(format!("acl:{}", self.auth.did), &e)
            .await
            .unwrap();
    }

    async fn withdrawn(&self) {
        let acl = &self.h.state.acl_ks;
        let mut e = vti_common::acl::get_acl_entry(acl, &self.auth.did)
            .await
            .unwrap()
            .unwrap();
        e.capabilities.clear();
        vti_common::acl::store_acl_entry(acl, &e).await.unwrap();
    }

    /// Another service that holds the same keys; its `entryId`.
    async fn second_holder(&self) -> String {
        let subject = did_key(&SigningKey::from_bytes(&[0x63; 32])).0;
        entry(
            &self.h,
            &subject,
            &[CONTEXT],
            vec![Capability::ContextSecretsRelease],
        )
        .await
        .unwrap();
        let acl = &self.h.state.acl_ks;
        let id = entry_id(&self.h, &subject).await;
        let (_, bytes) = vti_common::acl::get_acl_entry_with_bytes(acl, &subject)
            .await
            .unwrap()
            .unwrap();
        let row = vti_common::acl::SecretsHolder::new(&id, &subject, &self.did);
        assert!(
            vti_common::acl::mark_secrets_holder(acl, &row, bytes)
                .await
                .unwrap()
        );
        id
    }

    /// What the next sweep queues.
    async fn sweep(&self) -> Vec<Value> {
        crate::messaging::push::take_pushes(&self.h.state);
        held_changes::send_due(&self.h.state).await;
        crate::messaging::push::take_pushes(&self.h.state)
            .into_iter()
            .map(|p| p.body)
            .collect()
    }

    /// A revocation of `fragment` with no replacement.
    async fn revocation(&self, fragment: &str, messaging: bool, version: u64) -> NewChange {
        NewChange {
            add: Vec::new(),
            remove: vec![self.removed(fragment, messaging)],
            revoked_at_version: Some(version),
            removal: None,
            ..self.rotation().await
        }
    }

    async fn left(&self) -> usize {
        self.rows
            .0
            .lock()
            .await
            .iter()
            .filter(|r| r.action == held_change::LEFT_ACTION)
            .count()
    }
}

/// VTI-CTX-032: an entry whose release capability was taken away is told
/// nothing more, neither by a new notice nor by a repeat of an old one. That it
/// left is recorded and audited once, and with nobody left to answer, the
/// change does not move on by itself.
#[tokio::test]
async fn a_withdrawn_holder_is_told_nothing_and_publishes_nothing() {
    let held = Held::new().await;
    let c = held.open().await;
    let sent = held.notice().await;
    held.withdrawn().await;

    let state = &held.h.state;
    assert_eq!(held_changes::still_owed(state, &sent).await, Some(false));
    assert!(
        held_changes::reissue(state, &mut sent.clone())
            .await
            .is_err()
    );
    let entry = held.entry().await;
    let new = held_change::make_notice(stores(&held.h), &held.did, &c.change_id, &entry).await;
    assert!(new.unwrap().is_none(), "before the sweep has seen it, too");
    assert!(held.sweep().await.is_empty());
    assert!(held.sweep().await.is_empty());
    assert_eq!(held.left().await, 1, "audited once");

    let c = held.change(&c.change_id).await;
    assert!(c.holders[0].left_at.is_some(), "the change says it left");
    assert!(c.holders[0].confirmations.is_empty());
    assert_eq!(c.state, State::WaitingForHolder, "nobody's word is no word");
    let ks = &held.h.state.webvh_ks;
    let next = held_change::next_phase(ks, &held.did, &c.change_id, Phase::Deliver, None).await;
    assert!(next.is_err());

    held.capabilities(vec![Capability::ContextSecretsRelease])
        .await;
    held.fetch().await;
    held.sweep().await;
    let new = held_change::make_notice(stores(&held.h), &held.did, &c.change_id, &entry).await;
    assert!(new.unwrap().is_some(), "one that is back is told again");
    assert!(held.change(&c.change_id).await.holders[0].left_at.is_none());
}

/// Where another holder remains, one that left holds nothing up.
#[tokio::test]
async fn a_change_goes_on_with_the_holders_that_remain() {
    let held = Held::new().await;
    let other = held.second_holder().await;
    let new = NewChange {
        holders: vec![held.entry().await, other.clone()],
        ..held.rotation().await
    };
    let c = held_change::open(stores(&held.h), new).await.unwrap();
    let sent = held.sweep().await;
    assert_eq!(sent.len(), 2);
    let mine = sent
        .iter()
        .find(|n| n["recipient"] == json!(held.auth.did))
        .unwrap();
    let bundle = held.fetch().await;
    let proofs = held.proofs(mine, &bundle);
    let b = held
        .send(held.loaded(&c.change_id, &bundle.digest, proofs))
        .await;
    assert_eq!(code(&b), "", "{b}");
    assert_eq!(
        held.change(&c.change_id).await.state,
        State::WaitingForHolder,
        "the other has not answered"
    );
    let subject = did_key(&SigningKey::from_bytes(&[0x63; 32])).0;
    vti_common::acl::delete_acl_entry(&held.h.state.acl_ks, &subject)
        .await
        .unwrap();
    assert!(held.sweep().await.is_empty());
    let c = held.change(&c.change_id).await;
    assert_eq!(c.state, State::WaitingForTime);
    let gone = c.holders.iter().find(|h| h.entry == other).unwrap();
    assert!(gone.left_at.is_some() && gone.confirmations.is_empty());
}

/// What a holder is told follows what it holds now, not what it held when the
/// change was opened; and proof of fewer keys is no proof of more.
#[tokio::test]
async fn a_holder_is_told_of_the_keys_it_holds_now() {
    let held = Held::new().await;
    let c = held.open().await;
    let entry = held.entry().await;
    let notice = async || {
        held_change::make_notice(stores(&held.h), &held.did, &c.change_id, &entry)
            .await
            .unwrap()
            .unwrap()
            .payload
    };
    assert_eq!(notice().await["add"].as_array().unwrap().len(), 2);
    held.capabilities(vec![Capability::ContextMessagingRelease])
        .await;
    let fewer = notice().await;
    assert_eq!(fewer["add"], json!([held.id("key-9")]));

    held.capabilities(vec![Capability::ContextSecretsRelease])
        .await;
    let bundle = held.fetch().await;
    let proofs = held.proofs(&json!({ "payload": fewer }), &bundle);
    let b = held
        .send(held.loaded(&c.change_id, &bundle.digest, proofs))
        .await;
    assert_eq!(code(&b), "vta/contexts/secrets/adopted:proofFailed", "{b}");
    held.assert_waiting(&c.change_id, "key-8 is not proved")
        .await;
}

/// A revocation takes its keys out of the other changes whatever becomes of
/// its own notices: no holder has to be there, or be reachable.
#[tokio::test]
async fn a_revoked_key_is_never_published_whoever_is_told() {
    for case in ["messaging-only", "gone", "nobody", "mediator"] {
        let held = Held::new().await;
        if case == "messaging-only" {
            held.capabilities(vec![Capability::ContextMessagingRelease])
                .await;
        }
        let planned = held.open().await;
        let mut revoke = held.revocation("key-8", false, 2).await;
        match case {
            "gone" => revoke.holders.push("gone-entry".into()),
            "nobody" => revoke.holders.clear(),
            _ => {}
        }
        let s = Stores {
            mediator_did: (case == "mediator").then_some(held.did.as_str()),
            ..stores(&held.h)
        };
        let r = held_change::open(s, revoke).await;
        assert_eq!(
            held.change(&planned.change_id).await.state,
            State::Superseded,
            "{case}"
        );
        match case {
            "mediator" => assert!(r.is_err()),
            "gone" => {
                let r = r.unwrap();
                assert_eq!(r.holders.len(), 1, "the one that is still there");
                assert_eq!(r.state, State::WaitingForHolder);
                assert_eq!(held.sweep().await.len(), 1);
            }
            _ => {
                let r = r.unwrap();
                assert_eq!(r.state, State::Completed, "{case}");
                assert!(r.reason.is_some(), "it says that nobody was told");
                assert!(held.sweep().await.is_empty(), "{case}");
            }
        }
        if case != "mediator" {
            let again = held_change::open(stores(&held.h), held.rotation().await).await;
            let e = again.unwrap_err().to_string();
            assert!(e.contains("was revoked"), "{case}: {e}");
        }
    }
}

/// A revocation can be closed whatever became of the key that replaced the
/// revoked one, and only by a bundle without any revoked key.
#[tokio::test]
async fn a_revocation_closes_when_its_replacement_is_gone() {
    for later in ["revoked", "retired"] {
        let held = Held::new().await;
        let first = NewChange {
            add: vec![held.added("key-8", false).await],
            ..held.revocation("key-0", false, 1).await
        };
        let first = held_change::open(stores(&held.h), first).await.unwrap();
        if later == "revoked" {
            let second = held.revocation("key-8", false, 2).await;
            held_change::open(stores(&held.h), second).await.unwrap();
            let entry = held.entry().await;
            let n = held_change::make_notice(stores(&held.h), &held.did, &first.change_id, &entry)
                .await
                .unwrap()
                .unwrap();
            assert_eq!(n.payload["revoke"], json!([held.id("key-0")]));
            assert!(n.payload.get("add").is_none(), "{}", n.payload);
        }
        let with_it = held
            .released('b', 3, &[("key-0", "active"), ("key-1", "active")])
            .await;
        let m = held.say(&first.change_id, Gate::Revoked, &with_it).await;
        assert!(matches!(m, Err(Refusal::BundleMismatch)), "{m:?}");
        let without = held.released('c', 3, &[("key-1", "active")]).await;
        assert!(
            held.say(&first.change_id, Gate::Revoked, &without)
                .await
                .unwrap(),
            "{later}"
        );
        assert_eq!(held.change(&first.change_id).await.state, State::Completed);
    }
}

/// A holder of the messaging keys alone is not asked to load a signing key,
/// and is still told when its own key is retired. One that has something to
/// load cannot answer with nothing.
#[tokio::test]
async fn a_holder_with_nothing_to_load_is_not_waited_for() {
    let held = Held::new().await;
    let new = NewChange {
        add: vec![held.added("key-8", false).await],
        remove: vec![held.removed("key-1", true)],
        ..held.rotation().await
    };
    let c = held_change::open(stores(&held.h), new.clone())
        .await
        .unwrap();
    held.notice().await;
    let digest = held.released('d', 9, &[("key-8", "staged")]).await;
    let empty = held.say(&c.change_id, Gate::Loaded, &digest).await;
    assert!(matches!(empty, Err(Refusal::ProofFailed)), "{empty:?}");

    let held = Held::new().await;
    held.capabilities(vec![Capability::ContextMessagingRelease])
        .await;
    let new = NewChange {
        add: vec![held.added("key-8", false).await],
        remove: vec![held.removed("key-1", true)],
        ..held.rotation().await
    };
    let c = held_change::open(stores(&held.h), new).await.unwrap();
    assert_eq!(c.state, State::WaitingForTime, "nobody has a key to load");
    assert!(held.sweep().await.is_empty());
    let (ks, id) = (&held.h.state.webvh_ks, c.change_id.as_str());
    let c = held_change::next_phase(ks, &held.did, id, Phase::Deliver, None)
        .await
        .unwrap();
    assert_eq!(c.state, State::WaitingForTime, "nor one to switch to");
    let digest = held.released('d', 9, &[("key-1", "active")]).await;
    let unasked = held.say(id, Gate::Switched, &digest).await;
    assert!(
        matches!(unasked, Err(Refusal::PhaseOutOfOrder)),
        "{unasked:?}"
    );
    held_change::next_phase(ks, &held.did, id, Phase::Switch, Some(9))
        .await
        .unwrap();
    let n = held.notice().await;
    assert_eq!(n["payload"]["retire"], json!([held.id("key-1")]));
    let digest = held.released('e', 10, &[("key-1", "retiring")]).await;
    assert!(held.say(id, Gate::Retired, &digest).await.unwrap());
    assert_eq!(held.change(id).await.state, State::Completed);
}

/// A revocation nobody answers does not stay for ever, does not hold up a
/// hand-over, and ends without claiming that anyone answered. A deleted DID
/// leaves no released-bundle rows, though its holder's entry stays.
#[tokio::test]
async fn an_unanswered_revocation_ends_and_a_deleted_did_leaves_no_rows() {
    let held = Held::new().await;
    let r = held_change::open(stores(&held.h), held.revocation("key-0", false, 1).await)
        .await
        .unwrap();
    let (webvh, acl) = (&held.h.state.webvh_ks, &held.h.state.acl_ks);
    held_change::prune(webvh, acl).await.unwrap();
    assert!(held.change(&r.change_id).await.state.is_open());
    holder_record::set_owner(
        crate::operations::did_webvh::holder_guard::GuardStores::from_app_state(
            &held.h.state,
            None,
        ),
        None,
        &held.did,
        holder_record::Owner::Vta("did:web:other.example".into()),
        holder_record::Correction {
            actor: "test-operator",
            channel: "vta-cli",
            reason: "moved",
        },
    )
    .await
    .expect("a revocation is published: it does not hold up a hand-over");

    let key = format!("{}{}", held_change::CHANGES_PREFIX, held.did);
    let mut row: Value = webvh.get(key.clone()).await.unwrap().unwrap();
    let old = crate::clock::now_secs() - held_change::UNANSWERED_AFTER_SECS - 1;
    row["changes"][0]["startedAt"] = json!(old);
    webvh.insert(key, &row).await.unwrap();
    held_change::prune(webvh, acl).await.unwrap();
    let r = held.change(&r.change_id).await;
    assert_eq!(r.state, State::Aborted);
    assert!(r.reason.unwrap().contains("not every holder"));

    crate::webvh_store::delete_did(webvh, &held.did)
        .await
        .unwrap();
    held_change::prune(webvh, acl).await.unwrap();
    for prefix in [held_change::BUNDLES_PREFIX, held_change::CHANGES_PREFIX] {
        assert!(webvh.prefix_keys(prefix).await.unwrap().is_empty());
    }
}

/// An answer is on record before it counts, and as accepted only after.
#[tokio::test]
async fn an_answer_is_audited_as_accepted_once_it_is_recorded() {
    let held = Held::new().await;
    held.loaded_change().await;
    let outcomes: Vec<String> = held
        .rows
        .0
        .lock()
        .await
        .iter()
        .filter(|r| r.action == held_change::ANSWERED_ACTION)
        .map(|r| r.outcome.clone())
        .collect();
    assert_eq!(outcomes, ["pending", "success"]);
}

/// A holder that can be reached only through the DID that changes would lose
/// the notice with the old keys. A planned change says so when it is opened; a
/// revocation, whose key is revoked already, is opened and waits for it.
#[tokio::test]
async fn a_holder_reached_through_the_changing_did_is_found_at_opening() {
    use affinidi_did_resolver_cache_sdk::{DIDCacheClient, config::DIDCacheConfigBuilder};
    let held = Held::new().await;
    let mut resolver = DIDCacheClient::new(DIDCacheConfigBuilder::default().build())
        .await
        .unwrap();
    let me = held.auth.did.as_str();
    let doc = json!({
        "id": me,
        "verificationMethod": [],
        "service": [{
            "id": format!("{me}#didcomm"),
            "type": "DIDCommMessaging",
            "serviceEndpoint": [{ "uri": held.did, "accept": ["didcomm/v2"] }],
        }],
    });
    resolver
        .add_did_document(me, serde_json::from_value(doc).unwrap())
        .await;
    let s = Stores {
        resolver: Some(&resolver),
        ..stores(&held.h)
    };
    let e = held_change::open(s, held.rotation().await)
        .await
        .unwrap_err();
    assert!(e.to_string().contains("is reached through"), "{e}");
    let r = held_change::open(s, held.revocation("key-0", false, 1).await)
        .await
        .unwrap();
    assert_eq!(r.state, State::WaitingForHolder);
}

/// A phase with messaging and other keys needs somebody to answer for each: a
/// holder of the messaging keys alone does not stand in for the one that held
/// the signing key and left.
#[tokio::test]
async fn nobody_answers_for_a_key_only_another_held() {
    let held = Held::new().await;
    let other = held.second_holder().await;
    let subject = did_key(&SigningKey::from_bytes(&[0x63; 32])).0;
    let acl = &held.h.state.acl_ks;
    let mut e = vti_common::acl::get_acl_entry(acl, &subject)
        .await
        .unwrap()
        .unwrap();
    e.capabilities = vec![Capability::ContextMessagingRelease];
    acl.insert(format!("acl:{subject}"), &e).await.unwrap();
    let new = NewChange {
        add: vec![held.added("key-8", false).await],
        remove: vec![held.removed("key-0", false), held.removed("key-1", true)],
        holders: vec![held.entry().await, other],
        ..held.rotation().await
    };
    let c = held_change::open(stores(&held.h), new).await.unwrap();
    held.withdrawn().await;
    held.sweep().await;
    assert_eq!(
        held.change(&c.change_id).await.state,
        State::WaitingForHolder
    );
    let ks = &held.h.state.webvh_ks;
    let next = held_change::next_phase(ks, &held.did, &c.change_id, Phase::Deliver, None).await;
    assert!(next.is_err(), "nobody proved the new signing key");
}

/// A holder cut down to the messaging keys had the others: for them it counts
/// as one that left. A revocation says that it never answered, and what it
/// answers now does not prove a new signing key.
#[tokio::test]
async fn a_holder_cut_down_to_messaging_keys_had_the_others() {
    let held = Held::new().await;
    let r = held_change::open(stores(&held.h), held.revocation("key-0", false, 1).await)
        .await
        .unwrap();
    held.capabilities(vec![Capability::ContextMessagingRelease])
        .await;
    held.sweep().await;
    assert_eq!(held.left().await, 1);
    let r = held.change(&r.change_id).await;
    assert_eq!(r.state, State::Completed);
    assert!(r.holders[0].cut_down_at.is_some());
    assert!(r.reason.unwrap().contains("without answering `revoked`"));

    let held = Held::new().await;
    let c = held.open().await;
    let bundle = {
        held.notice().await;
        held.fetch().await
    };
    held.capabilities(vec![Capability::ContextMessagingRelease])
        .await;
    let entry = held.entry().await;
    let notice = held_change::make_notice(stores(&held.h), &held.did, &c.change_id, &entry)
        .await
        .unwrap()
        .unwrap()
        .payload;
    assert_eq!(notice["add"], json!([held.id("key-9")]));
    let proofs = held.proofs(&json!({ "payload": notice }), &bundle);
    let b = held
        .send(held.loaded(&c.change_id, &bundle.digest, proofs))
        .await;
    assert_eq!(code(&b), "", "{b}");
    held.sweep().await;
    let c = held.change(&c.change_id).await;
    assert_eq!(c.holders[0].confirmations.len(), 1);
    assert!(c.holders[0].confirmations[0].messaging_only);
    assert_eq!(c.state, State::WaitingForHolder, "key-8 is not proved");
}

/// An access entry that cannot be read could be the holder's: it does not
/// count as one that left. A change of another DID is not held up by it.
#[tokio::test]
async fn an_unreadable_entry_is_not_a_holder_that_left() {
    let held = Held::new().await;
    let r = held_change::open(stores(&held.h), held.revocation("key-0", false, 1).await)
        .await
        .unwrap();
    let acl = &held.h.state.acl_ks;
    acl.insert_raw("acl:did:key:zSomebodyElse", b"{not json".to_vec())
        .await
        .unwrap();
    assert_eq!(held.sweep().await.len(), 1, "its own entry can be read");

    let key = format!("acl:{}", held.auth.did);
    acl.insert_raw(key, b"{not json".to_vec()).await.unwrap();
    held.sweep().await;
    let now = held.change(&r.change_id).await;
    assert_eq!(now.state, State::WaitingForHolder);
    assert!(now.holders[0].left_at.is_none());
}

/// A revocation is opened although an access entry cannot be read. It tells
/// the holders it knows, names the entry, and stays open, whatever anybody
/// confirms, until it is known whose the entry is. A planned change is refused.
#[tokio::test]
async fn a_revocation_is_opened_beside_an_unreadable_entry() {
    let held = Held::new().await;
    let other = held.second_holder().await;
    let subject = did_key(&SigningKey::from_bytes(&[0x63; 32])).0;
    let key = format!("acl:{subject}");
    let acl = &held.h.state.acl_ks;
    let good = acl.get_raw(key.clone()).await.unwrap().unwrap();
    acl.insert_raw(key.clone(), b"{not json".to_vec())
        .await
        .unwrap();

    let e = held_change::open(stores(&held.h), held.rotation().await)
        .await
        .unwrap_err();
    assert!(e.to_string().contains(&subject), "{e}");

    let r = held_change::open(stores(&held.h), held.revocation("key-0", false, 1).await)
        .await
        .unwrap();
    assert_eq!(r.unread_entry.as_deref(), Some(subject.as_str()));
    assert_eq!(r.state, State::WaitingForHolder);
    let audited = held
        .rows
        .0
        .lock()
        .await
        .iter()
        .filter(|r| r.action == held_change::UNREAD_ACTION)
        .count();
    assert_eq!(audited, 1);
    assert_eq!(held.sweep().await.len(), 1, "the holder it knows is told");

    let ks = &held.h.state.webvh_ks;
    for entry in [&held.entry().await, &other] {
        let step = held_change::Advance {
            change_id: &r.change_id,
            entry,
            gate: Gate::Revoked,
            by: None,
            reason: Some("destroyed by hand"),
        };
        let now = held_change::advance(ks, &held.did, step).await.unwrap();
        assert_eq!(now.state, State::WaitingForHolder);
    }
    held.sweep().await;
    assert!(held.change(&r.change_id).await.state.is_open());

    acl.insert_raw(key, good).await.unwrap();
    held.sweep().await;
    let r = held.change(&r.change_id).await;
    assert_eq!((r.state, r.unread_entry), (State::Completed, None));
}

/// A planned change opened while a key it adds is being revoked does not stay
/// open, whichever is written first.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_planned_change_does_not_slip_past_a_revocation() {
    for _ in 0..20 {
        let held = std::sync::Arc::new(Held::new().await);
        let (planned, revoke) = (
            held.rotation().await,
            held.revocation("key-8", false, 2).await,
        );
        let (a, b) = (held.clone(), held.clone());
        let open = tokio::spawn(async move { held_change::open(stores(&a.h), planned).await });
        let revoked = tokio::spawn(async move { held_change::open(stores(&b.h), revoke).await });
        let _ = open.await.unwrap();
        revoked.await.unwrap().unwrap();
        let all = held_change::changes(&held.h.state.webvh_ks, &held.did)
            .await
            .unwrap();
        assert!(all.iter().all(|c| c.is_revocation() || !c.state.is_open()));
    }
}

fn terms(id: &str) -> held_change::RotationTerms {
    held_change::RotationTerms {
        rotation_id: id.into(),
        role: "messaging".into(),
        activates_at: None,
        overlap_until: None,
        auto_retire: true,
        successors: Vec::new(),
        reason: None,
    }
}

/// Two rotations of one role started at once: one of them opens, whichever
/// keys each names.
#[tokio::test]
async fn a_role_has_one_open_rotation() {
    let held = Held::new().await;
    let rotation = NewChange {
        terms: Some(terms("pv_1")),
        ..held.rotation().await
    };
    let mut other = AddedKey {
        key_id: held.id("another"),
        ..rotation.add[0].clone()
    };
    other.messaging = true;
    let second = NewChange {
        add: vec![other],
        remove: Vec::new(),
        terms: Some(terms("pv_2")),
        ..rotation.clone()
    };
    held_change::open(stores(&held.h), rotation).await.unwrap();
    let e = held_change::open(stores(&held.h), second.clone())
        .await
        .unwrap_err();
    assert!(e.to_string().contains("`messaging` role"), "{e}");

    // Of another role it may go on beside it.
    let third = NewChange {
        terms: Some(held_change::RotationTerms {
            role: "operational".into(),
            ..terms("pv_3")
        }),
        ..second
    };
    held_change::open(stores(&held.h), third).await.unwrap();
}

/// CONVENTIONS §22.8: a change is either ended or published, never both, and
/// what may have left the VTA can no longer be ended.
#[tokio::test]
async fn a_change_is_ended_or_published_never_both() {
    let held = Held::new().await;
    let (ks, did) = (&held.h.state.webvh_ks, held.did.as_str());
    let rotation = NewChange {
        terms: Some(terms("pv_1")),
        ..held.rotation().await
    };
    let c = held_change::open(stores(&held.h), rotation.clone())
        .await
        .unwrap();
    let again = held_change::open(stores(&held.h), rotation.clone())
        .await
        .unwrap();
    assert_eq!(again.change_id, c.change_id, "resumed, not started twice");
    let early = held_change::begin_publish(ks, did, &c.change_id).await;
    assert!(
        early.is_err(),
        "not before every holder has loaded the keys"
    );

    let ended = held_change::abort(ks, did, &c.change_id, Some("not wanted"), false)
        .await
        .unwrap();
    assert_eq!(ended.state, State::Aborted);
    let again = held_change::abort(ks, did, &c.change_id, None, false)
        .await
        .unwrap();
    assert_eq!(again, ended, "a repeat changes nothing");
    let late = held_change::begin_publish(ks, did, &c.change_id).await;
    assert!(late.is_err(), "an ended change is never published");

    let c = held_change::open(
        stores(&held.h),
        NewChange {
            terms: Some(terms("pv_2")),
            ..rotation
        },
    )
    .await
    .unwrap();
    let entry = held.entry().await;
    let word = |gate| held_change::Advance {
        change_id: &c.change_id,
        entry: &entry,
        gate,
        by: Some("did:key:zAdmin"),
        reason: Some("loaded by hand"),
    };
    held_change::advance(ks, did, word(Gate::Loaded))
        .await
        .unwrap();
    held_change::begin_publish(ks, did, &c.change_id)
        .await
        .unwrap();
    held_change::begin_publish(ks, did, &c.change_id)
        .await
        .expect("an interrupted publication resumes");
    let no = held_change::abort(ks, did, &c.change_id, None, false).await;
    assert!(
        matches!(
            no,
            Err(held_change::StepRefusal::AlreadyPublished(
                State::Publishing
            ))
        ),
        "{no:?}"
    );
    let early = held_change::next_phase(ks, did, &c.change_id, Phase::Deliver, None).await;
    assert!(early.is_err(), "nobody switches to an unpublished key");
    let c = held_change::published(ks, did, &c.change_id, "2-Qm", 99)
        .await
        .unwrap();
    assert_eq!(
        (c.state, c.next_step_after),
        (State::WaitingForTime, Some(99))
    );
    let no = held_change::abort(ks, did, &c.change_id, None, false).await;
    assert!(no.is_err(), "{no:?}");
}

/// CONVENTIONS §22.8: an administrator's word stands for one holder at the
/// gate the change waits at, is recorded as the administrator's, and leaves
/// room for the holder's own answer.
#[tokio::test]
async fn an_administrators_word_is_kept_apart_from_the_holders_proof() {
    let held = Held::new().await;
    let c = held.open().await;
    let (ks, did) = (&held.h.state.webvh_ks, held.did.as_str());
    let entry = held.entry().await;
    let word = |entry, gate| held_change::Advance {
        change_id: &c.change_id,
        entry,
        gate,
        by: Some("did:key:zAdmin"),
        reason: Some("loaded by hand"),
    };
    for (entry, gate) in [
        (entry.as_str(), Gate::Switched),
        (entry.as_str(), Gate::Retired),
        ("some-other-entry", Gate::Loaded),
    ] {
        let r = held_change::advance(ks, did, word(entry, gate)).await;
        assert!(
            matches!(r, Err(held_change::StepRefusal::NotWaiting)),
            "{r:?}"
        );
    }
    let notice = held.notice().await;
    let now = held_change::advance(ks, did, word(&entry, Gate::Loaded))
        .await
        .unwrap();
    assert_eq!(now.state, State::WaitingForTime);
    assert!(matches!(
        now.holders[0].confirmations[0].by,
        ConfirmedBy::Administrator { .. }
    ));
    let again = held_change::advance(ks, did, word(&entry, Gate::Loaded))
        .await
        .unwrap();
    assert_eq!(again, now, "the first record stays");

    // A forged answer is still refused after it; the holder's own is kept.
    let bundle = held.fetch().await;
    let forged = held
        .send(held.loaded(&c.change_id, &bundle.digest, Vec::new()))
        .await;
    assert_ne!(code(&forged), "", "{forged}");
    let b = held
        .send(held.loaded(&c.change_id, &bundle.digest, held.proofs(&notice, &bundle)))
        .await;
    assert_eq!(code(&b), "", "{b}");
    let c = held.change(&c.change_id).await;
    assert_eq!(c.holders[0].confirmations.len(), 2);
    assert_eq!(c.state, State::WaitingForTime);
}

/// Rotating, following, advancing and ending such a change by request.
/// An administrator can speak for the keys a holder lost, after the holder has
/// answered for those it still has. Whoever finds the loss gets it to audit.
#[tokio::test]
async fn an_administrator_speaks_for_the_keys_a_holder_lost() {
    let held = Held::new().await;
    let c = held.open().await;
    held.notice().await;
    let bundle = held.fetch().await;
    held.capabilities(vec![Capability::ContextMessagingRelease])
        .await;
    let ks = &held.h.state.webvh_ks;
    let (waits, left) = held_change::sync_holders(stores(&held.h), &held.did, &c.change_id)
        .await
        .unwrap();
    assert!(waits);
    assert_eq!(left.len(), 1);
    assert!(!left[0].entirely);

    let entry = held.entry().await;
    let notice = held_change::make_notice(stores(&held.h), &held.did, &c.change_id, &entry)
        .await
        .unwrap()
        .unwrap()
        .payload;
    let proofs = held.proofs(&json!({ "payload": notice }), &bundle);
    let b = held
        .send(held.loaded(&c.change_id, &bundle.digest, proofs))
        .await;
    assert_eq!(code(&b), "", "{b}");
    let now = held.change(&c.change_id).await;
    assert_eq!(now.state, State::WaitingForHolder);
    assert_eq!(now.holders[0].full_confirmations().count(), 0);

    let step = held_change::Advance {
        change_id: &c.change_id,
        entry: &entry,
        gate: Gate::Loaded,
        by: Some("did:key:zAdmin"),
        reason: Some("checked on the host"),
    };
    let now = held_change::advance(ks, &held.did, step).await.unwrap();
    assert_eq!(now.state, State::WaitingForTime);
    assert_eq!(now.holders[0].full_confirmations().count(), 1);
}

#[path = "held_rotation_tests.rs"]
mod held_rotation_tests;
