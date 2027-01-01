//! When the VTA reads the ballot box's DID document: with the ticket, and when the member checks
//! after close. And what becomes of a receipt that the documents it has do not prove.

use super::*;
use crate::operations::pcs_voter::MAX_UNCHECKED_PER_TICKET;
use affinidi_did_resolver_cache_sdk::{DIDCacheClient, config::DIDCacheConfigBuilder};
use affinidi_did_resolver_traits::{AsyncResolver, MethodName, Resolution, ResolverError};
use std::{
    pin::Pin,
    sync::{Arc, Mutex},
    time::Duration,
};
use vti_voting::service::{ElectionVersion, TaskVersion as BoxVersion};

const CAST_RESPONSE: &str = "https://trusttasks.org/spec/voting/ballot/cast/0.1#response";
const COMMITTED_RESPONSE: &str = "https://trusttasks.org/spec/voting/ballot/cast/0.2#response";
const INVALID: &str = "vta/pcs/voter/receipt:receiptInvalid";

/// The key `key-<seed>` of the DID `box_did`, and its entry in a DID document.
fn hosted_key(box_did: &str, seed: u8) -> (HolderKey, Value) {
    let public = ed25519_dalek::SigningKey::from_bytes(&[seed; 32])
        .verifying_key()
        .to_bytes();
    let id = format!("{box_did}#key-{seed}");
    let private = multibase::encode(multibase::Base::Base58Btc, [seed; 32]);
    let entry = json!({
        "id": id, "type": "Multikey", "controller": box_did,
        "publicKeyMultibase": vta_sdk::did_key::ed25519_multibase_pubkey(&public),
    });
    (HolderKey::new(id, private).unwrap(), entry)
}

fn document(box_did: &str, keys: &[u8]) -> Value {
    let methods: Vec<_> = keys.iter().map(|k| hosted_key(box_did, *k).1).collect();
    let ids: Vec<_> = methods.iter().map(|m| m["id"].clone()).collect();
    json!({ "@context": ["https://www.w3.org/ns/did/v1"], "id": box_did,
            "verificationMethod": methods, "assertionMethod": ids, "authentication": ids })
}

/// The host of `did:web` documents: what it was asked for, and the one document it gives.
#[derive(Clone, Default)]
struct Host {
    asked: Arc<Mutex<usize>>,
    document: Arc<Mutex<Option<Value>>>,
    /// How long it takes to answer.
    slow: Arc<Mutex<Duration>>,
    /// Whose access ends while it is asked, once.
    withdraws: Arc<Mutex<Option<(vti_common::store::KeyspaceHandle, String)>>>,
}

impl Host {
    fn serve(&self, document: Option<Value>) {
        *self.document.lock().unwrap() = document;
    }

    fn asked(&self) -> usize {
        *self.asked.lock().unwrap()
    }
}

impl AsyncResolver for Host {
    fn name(&self) -> &str {
        "counting-host"
    }

    fn resolve<'a>(
        &'a self,
        did: &'a affinidi_did_common::DID,
    ) -> Pin<Box<dyn Future<Output = Resolution> + Send + 'a>> {
        *self.asked.lock().unwrap() += 1;
        let answer = match self.document.lock().unwrap().clone() {
            // A trustee's document is as the ballot box's, with its own DID.
            Some(d) => {
                let of = d["id"].as_str().unwrap();
                let text = d.to_string().replace(of, &did.to_string());
                Ok(serde_json::from_str(&text).unwrap())
            }
            None => Err(ResolverError::ResolutionFailed("the host is down".into())),
        };
        let slow = *self.slow.lock().unwrap();
        let withdraws = self.withdraws.lock().unwrap().take();
        Box::pin(async move {
            tokio::time::sleep(slow).await;
            if let Some((acl, did)) = withdraws {
                vti_common::acl::delete_acl_entry(&acl, &did).await.unwrap();
            }
            Some(answer)
        })
    }
}

/// A member with a ticket for one election, whose ballot box's DID is hosted.
struct Voted {
    state: AppState,
    auth: AuthClaims,
    host: Host,
    box_did: String,
    election: &'static str,
    /// Its rules are those of `voting/election/register/0.5`, and so are the tasks asked for.
    newer: bool,
    manifest: Value,
    params: Value,
    bb: BallotBox,
    reg: Registrar,
    of: Election,
    _dir: tempfile::TempDir,
}

/// What the community `reg` answers the request in `registered`.
fn issued(reg: &Registrar, of: &Election, registered: &Value) -> String {
    let id = registered["request"]["id"].as_str().unwrap();
    let id = vti_vetting_pcs::scheme::point_from_text(id).unwrap();
    let request =
        vti_vetting_pcs::issuer::request_from_value(&registered["request"]["request"]).unwrap();
    let mut rng = StdRng::seed_from_u64(0xC5);
    let pre = reg.issue_ticket(of, &id, &request, &mut rng).unwrap();
    vti_vetting_pcs::scheme::enc(&pre).unwrap()
}

/// The request for a ticket, in the version for the election's rules.
fn register_by(newer: bool, params: &Value, manifest: &Value) -> TrustTask<Value> {
    let ask = register_doc(params, manifest);
    if newer {
        doc(uris::TASK_VTA_PCS_VOTER_REGISTER_0_6, ask.payload)
    } else {
        ask
    }
}

impl Voted {
    /// Take the ticket while the host gives `given`. Each test has an election, and so a DID, of
    /// its own: how often one is fetched again is limited for the whole process.
    async fn new(election: &'static str, given: impl FnOnce(&str) -> Option<Value>) -> Self {
        Self::by_rules(election, false, given).await
    }

    /// As [`Self::new`], in an election of the newer rules if `newer`.
    async fn by_rules(
        election: &'static str,
        newer: bool,
        given: impl FnOnce(&str) -> Option<Value>,
    ) -> Self {
        let given = std::cell::Cell::new(Some(given));
        let served = std::cell::OnceCell::new();
        let given = |did: &str, _| {
            let first = || given.take().and_then(|given| given(did));
            served.get_or_init(first).clone()
        };
        Self::registered(election, newer, &[], given).await
    }

    /// As [`Self::new`], in a sealed election with these trustees, or an open one with none. The
    /// host gives another document, if `given` says so, once the ticket is `accepted`.
    async fn in_election(
        election: &'static str,
        trustees: &[&str],
        given: impl Fn(&str, bool) -> Option<Value>,
    ) -> Self {
        Self::registered(election, false, trustees, given).await
    }

    async fn registered(
        election: &'static str,
        newer: bool,
        trustees: &[&str],
        given: impl Fn(&str, bool) -> Option<Value>,
    ) -> Self {
        let (mut state, dir) = build_signing_test_app_state().await;
        let host = Host::default();
        let mut resolver = DIDCacheClient::new(DIDCacheConfigBuilder::default().build())
            .await
            .unwrap();
        resolver.set_resolver(MethodName::Web, Box::new(host.clone()));
        state.did_resolver = Some(resolver);
        crate::contexts::create_context(&state.contexts_ks, "member", "member")
            .await
            .unwrap();
        let auth = claims("did:key:z6MkVoter", Role::Admin, "member");
        let box_did = format!("did:web:{election}.ballots.example");
        host.serve(given(&box_did, false));

        let mut rng = StdRng::seed_from_u64(0xC4);
        let reg = Registrar::generate(COMMUNITY, &mut rng).unwrap();
        let mut m = manifest(election, &box_did, true, "open");
        if !trustees.is_empty() {
            m["secrecy"] = json!("sealed");
            m["trustees"] = json!({ "dids": trustees, "threshold": 2 });
        }
        let digest = manifest_digest(&m).unwrap();
        let params = params_for(&reg, &m);
        let ask = register_by(newer, &params, &m);
        let registered = ok(&handle_voter_register(&state, &auth, ask).await);
        let mut bb = BallotBox::new(&box_did);
        // The manifest has no text, so its digest is the same under either rules.
        let mut p = json!({ "community": COMMUNITY, "manifest": m,
                            "manifestDigest": digest_multibase(&digest), "parameters": params });
        if newer {
            p["crowdFloor"] = json!(10);
            let before = crate::clock::now() - Duration::from_hours(2);
            bb.register_at(ElectionVersion::V0_5, COMMUNITY, &p, before)
                .unwrap();
        } else {
            bb.register(COMMUNITY, &p, crate::clock::now()).unwrap();
        }
        let e = Election::new(COMMUNITY, ElectionId::new(election).unwrap(), digest).unwrap();
        let pre = issued(&reg, &e, &registered);
        host.serve(given(&box_did, true));
        ok(&handle_voter_accept(&state, &auth, accept_doc(election, &params, &pre)).await);
        Self {
            state,
            auth,
            host,
            box_did,
            election,
            newer,
            manifest: m,
            params,
            bb,
            reg,
            of: e,
            _dir: dir,
        }
    }

    /// Vote, and the ballot box's receipt signed with its key `seed`.
    async fn cast(&mut self, seed: u8) -> Value {
        let ballot = ballot(&self.manifest, "yes");
        let mut ask = vote_doc(&self.params, &self.manifest, ballot);
        if self.newer {
            ask = doc(uris::TASK_VTA_PCS_VOTE_0_6, ask.payload);
        }
        let cast = ok(&handle_vote(&self.state, &self.auth, ask).await)["castDocument"].clone();
        let (p, now) = (&cast["payload"], crate::clock::now());
        let answer = if self.newer {
            self.bb.cast_at(BoxVersion::V0_5, p, None, now)
        } else {
            self.bb.cast(p, now)
        };
        self.sign(seed, cast["issuer"].as_str(), answer.unwrap())
            .await
    }

    async fn sign(&self, seed: u8, to: Option<&str>, payload: Value) -> Value {
        let (key, _) = hosted_key(&self.box_did, seed);
        let kind = if self.newer {
            COMMITTED_RESPONSE
        } else {
            CAST_RESPONSE
        };
        signed_to(kind, &self.box_did, &key, to, payload).await
    }

    async fn offer(&self, receipt: &Value) -> TrustTaskOutcome {
        let mut ask = json!({ "contextId": "member", "community": COMMUNITY,
                              "electionId": self.election, "receipt": receipt });
        let mut uri = uris::TASK_VTA_PCS_VOTER_RECEIPT_0_1;
        if self.newer {
            ask["entry"] = receipt["payload"]["entry"].clone();
            uri = uris::TASK_VTA_PCS_VOTER_RECEIPT_0_2;
        }
        let ask = doc(uri, ask);
        handle_voter_receipt(&self.state, &self.auth, ask).await
    }

    /// `receipts` and `unchecked` as the list answers them.
    async fn list(&self) -> (Value, Value) {
        let kept = self.listed().await;
        let unchecked = kept["ext"]["org.openvtc.elections"]["unchecked"].clone();
        (kept["receipts"].clone(), unchecked)
    }

    async fn listed(&self) -> Value {
        let ask = json!({ "contextId": "member", "community": COMMUNITY,
                          "electionId": self.election });
        let ask = doc(uris::TASK_VTA_PCS_VOTER_RECEIPTS_LIST_0_1, ask);
        ok(&handle_voter_receipts_list(&self.state, &self.auth, ask).await)
    }

    /// The receipt with a head and a path the ballot box signs with its key `seed`.
    async fn check(&mut self, receipt: &Value, seed: u8) -> TrustTaskOutcome {
        let mut q = json!({ "community": COMMUNITY, "electionId": self.election });
        let now = crate::clock::now();
        let caller = BoxCaller::Anonymous;
        let head = self.bb.board_head(caller, &q, now).unwrap();
        q["leafIndex"] = receipt["payload"]["leafIndex"].clone();
        q["treeSize"] = head["head"]["treeSize"].clone();
        // For a leaf past the head there is no path, as `pnm` then says.
        let inclusion = self
            .bb
            .board_inclusion(BoxCaller::Anonymous, &q, now)
            .unwrap_or_else(|_| {
                json!({ "leafIndex": q["leafIndex"], "treeSize": q["treeSize"],
                        "entryHash": receipt["payload"]["entryHash"], "path": [] })
            });
        let kind = "https://trusttasks.org/spec/voting/board/head/0.1#response";
        let key = hosted_key(&self.box_did, seed).0;
        let checkpoint = signed(kind, &self.box_did, &key, head).await;
        let ask = json!({ "contextId": "member", "community": COMMUNITY,
                          "electionId": self.election, "receipt": receipt,
                          "checkpoint": checkpoint, "inclusion": inclusion });
        let ask = doc(uris::TASK_VTA_PCS_VOTER_RECEIPT_0_1, ask);
        handle_voter_receipt(&self.state, &self.auth, ask).await
    }

    /// Change the stored record of the election.
    async fn change_record(&self, change: impl FnOnce(&mut Value)) {
        let ks = &self.state.pcs_engine_ks;
        let (key, value) = ks.prefix_iter_raw("voter:").await.unwrap().remove(0);
        let mut record: Value = serde_json::from_slice(&value).unwrap();
        change(&mut record);
        ks.insert(String::from_utf8(key.to_vec()).unwrap(), &record)
            .await
            .unwrap();
    }

    /// Voting closed a minute ago, and what was read of the ballot box is from before then.
    async fn close(&self) {
        let ago = |minutes: u64| {
            crate::clock::rfc3339_secs(crate::clock::now() - Duration::from_secs(60 * minutes))
        };
        self.change_record(|r| {
            r["votingCloses"] = json!(ago(1));
            let read = r.get_mut("ballotBoxDocuments");
            for kept in read.and_then(Value::as_array_mut).into_iter().flatten() {
                kept["read"] = json!(ago(2));
            }
        })
        .await;
    }

    /// A ticket for another election of the same context, with `n` receipts unchecked.
    async fn other_record_with_unchecked(&self, n: usize) {
        let ks = &self.state.pcs_engine_ks;
        let records = ks.prefix_iter_raw("voter:").await.unwrap();
        let (key, value) = records
            .iter()
            .find(|(key, _)| !key.ends_with(b"-other"))
            .unwrap();
        let mut record: Value = serde_json::from_slice(value).unwrap();
        record["unchecked"] = json!(n);
        let key = String::from_utf8(key.to_vec()).unwrap() + "-other";
        ks.insert(key, &record).await.unwrap();
    }

    /// Nothing this process remembers answers for the host.
    async fn forget(&self) {
        let resolver = self.state.did_resolver.as_ref().unwrap();
        resolver.remove(&self.box_did).await;
        for did in self.manifest["trustees"]["dids"]
            .as_array()
            .into_iter()
            .flatten()
        {
            resolver.remove(did.as_str().unwrap()).await;
        }
    }

    /// Vote in a sealed election whose ceremony is one step by its first trustee under each of the
    /// keys `seeds`: what the refusal says, and from when to vote again. Each step is signed as it
    /// should be and is no step of a ceremony, so a vote is refused for that ([`VERIFIED`]) once
    /// all of them verify.
    async fn vote_sealed(&self, seeds: &[u8]) -> (String, Value) {
        let ask = self.sealed_doc(seeds).await;
        let out = handle_vote_encrypted(&self.state, &self.auth, ask).await;
        assert_eq!(code(&out), "vta/pcs/vote-encrypted:electionKeyInvalid");
        let said = &body(&out)["payload"];
        let from = said["details"]["org.openvtc.elections"]["voteFrom"].clone();
        (said["message"].as_str().unwrap().to_string(), from)
    }

    /// The request of [`Self::vote_sealed`].
    async fn sealed_doc(&self, seeds: &[u8]) -> TrustTask<Value> {
        let trustee = self.manifest["trustees"]["dids"][0].as_str().unwrap();
        let kind = "https://trusttasks.org/spec/voting/trustees/deal/0.1#request";
        let mut steps = Vec::new();
        for seed in seeds {
            let payload = json!({ "community": COMMUNITY, "electionId": self.election });
            steps.push(signed(kind, trustee, &hosted_key(trustee, *seed).0, payload).await);
        }
        let ask = json!({ "contextId": "member", "community": COMMUNITY, "parameters": self.params,
                          "manifest": self.manifest, "ceremony": steps,
                          "ballot": ballot(&self.manifest, "yes") });
        doc(uris::TASK_VTA_PCS_VOTE_ENCRYPTED_0_5, ask)
    }
}

/// How a vote is refused whose trustees' steps all verify ([`Voted::vote_sealed`]).
const VERIFIED: &str = "the election key does not hold together: step 0: missing field";

/// What the VTA adds to its refusal of a receipt it could not verify.
fn known(out: &TrustTaskOutcome) -> Value {
    assert_eq!(code(out), INVALID);
    body(out)["payload"]["details"]["org.openvtc.elections"].clone()
}

/// VTI-VOT-042: a receipt is checked against the document read with the ticket.
#[tokio::test]
async fn a_receipt_is_checked_without_asking_the_ballot_boxs_host() {
    for (election, newer) in [("look-up-1", false), ("look-up-1-newer", true)] {
        checked_without_asking(election, newer).await;
    }
}

async fn checked_without_asking(election: &'static str, newer: bool) {
    let mut v = Voted::by_rules(election, newer, |did| Some(document(did, &[1]))).await;
    assert_eq!(v.host.asked(), 1, "asked with the ticket");
    v.forget().await;
    v.host.serve(None);
    let receipt = v.cast(1).await;
    assert_eq!(ok(&v.offer(&receipt).await)["status"], "kept");

    // Signed as another DID, or not signed: refused, and nothing of it is kept.
    let mut other = receipt.clone();
    other["issuer"] = json!("did:web:other.example");
    assert_eq!(known(&v.offer(&other).await), Value::Null);
    let mut bare = receipt.clone();
    bare.as_object_mut().unwrap().remove("proof");
    assert_eq!(known(&v.offer(&bare).await), Value::Null);
    assert_eq!(v.list().await, (json!([receipt]), Value::Null));
    assert_eq!(v.host.asked(), 1, "and not with the vote");
}

/// A key the document lacks: the receipt is stored unchecked and said to be. The document is read
/// again when the member checks after close.
#[tokio::test]
async fn a_receipt_under_an_unknown_key_waits_for_the_check_after_close() {
    for (election, newer) in [("look-up-2", false), ("look-up-2-newer", true)] {
        waits_for_the_check_after_close(election, newer).await;
    }
}

async fn waits_for_the_check_after_close(election: &'static str, newer: bool) {
    let mut v = Voted::by_rules(election, newer, |did| Some(document(did, &[1]))).await;
    v.host.serve(Some(document(&v.box_did, &[2])));
    let receipt = v.cast(2).await;
    for _ in 0..2 {
        let out = v.offer(&receipt).await;
        assert_eq!(known(&out), json!({ "stored": true }));
        let said = body(&out)["payload"]["message"].to_string();
        assert!(said.contains("Do not cast the vote again"), "{said}");
    }
    assert_eq!(v.list().await, (json!([]), json!([receipt])));
    assert_eq!(v.host.asked(), 1);
    v.close().await;
    assert_eq!(v.list().await, (json!([receipt]), Value::Null));
    assert_eq!(v.host.asked(), 2);
    assert_eq!(ok(&v.offer(&receipt).await)["status"], "kept");
}

/// The document is read again with every check after close.
#[tokio::test]
async fn a_check_after_close_asks_the_host_whatever_is_unchecked() {
    let mut v = Voted::new("look-up-3", |did| Some(document(did, &[1]))).await;
    let receipt = v.cast(1).await;
    ok(&v.offer(&receipt).await);
    v.close().await;
    let listed = v.listed().await;
    assert_eq!(listed["receipts"], json!([receipt]));
    assert_eq!(v.host.asked(), 2);
    let ext = &listed["ext"]["org.openvtc.elections"];
    assert_eq!(ext["allowEarlyClose"], v.manifest["allowEarlyClose"]);
    assert!(ext["documentReadAt"].as_str() > ext["votingClosesAt"].as_str());
}

/// A ballot box may replace a key and keep its name. Neither the receipt nor a head under the new
/// key uses up the one forced refresh of its DID, which the check after close needs.
#[tokio::test]
async fn a_key_replaced_under_the_same_name_is_found_after_close() {
    let mut v = Voted::new("look-up-4", |did| Some(document(did, &[1]))).await;
    let text = document(&v.box_did, &[2]).to_string();
    v.host
        .serve(serde_json::from_str(&text.replace("#key-2", "#key-1")).unwrap());
    let private = multibase::encode(multibase::Base::Base58Btc, [2; 32]);
    let replaced = HolderKey::new(format!("{}#key-1", v.box_did), private).unwrap();
    let first = v.cast(1).await;
    let to = first["recipient"].as_str();
    let payload = first["payload"].clone();
    let receipt = signed_to(CAST_RESPONSE, &v.box_did, &replaced, to, payload).await;

    assert_eq!(known(&v.offer(&receipt).await), json!({ "stored": true }));
    assert_eq!(v.host.asked(), 1);
    v.close().await;
    assert_eq!(v.list().await, (json!([receipt]), Value::Null));
    assert_eq!(v.host.asked(), 2);
}

/// A receipt no document proves is not evidence, and the vote is looked for on the board all the
/// same. While the host does not answer nothing is final.
#[tokio::test]
async fn an_unproven_receipt_is_still_held_against_the_board() {
    let mut v = Voted::new("look-up-5", |did| Some(document(did, &[1]))).await;
    let receipt = v.cast(2).await;
    v.offer(&receipt).await;
    let mut elsewhere = receipt.clone();
    elsewhere["payload"]["leafIndex"] = json!(700);
    let final_words = "cannot be used as evidence";
    let says = |out: &TrustTaskOutcome, words: &str| {
        body(out)["payload"]["message"].to_string().contains(words)
    };

    v.close().await;
    v.forget().await;
    let served = v.host.document.lock().unwrap().take();
    v.list().await;
    let out = v.check(&receipt, 1).await;
    assert_eq!(
        known(&out),
        json!({ "stored": true, "onBoard": true, "status": "included" })
    );
    assert!(!says(&out, final_words));

    v.forget().await;
    v.host.serve(served);
    assert_eq!(v.list().await, (json!([]), json!([receipt])));
    let out = v.check(&receipt, 1).await;
    assert_eq!(
        known(&out),
        json!({ "stored": true, "onBoard": true, "status": "included" })
    );
    assert!(says(&out, final_words));
    let out = v.check(&elsewhere, 1).await;
    assert_eq!(
        known(&out),
        json!({ "stored": true, "onBoard": false, "status": "notIncluded" })
    );
}

/// A key counts for what was signed before the document that lists it was replaced, and for nothing
/// signed later.
#[tokio::test]
async fn a_withdrawn_key_counts_only_for_what_came_before() {
    let mut v = Voted::new("look-up-6", |did| Some(document(did, &[1]))).await;
    let receipt = v.cast(1).await;
    // Signed with the first key too, and handed in only when it was gone.
    let late = v.cast(1).await;
    ok(&v.offer(&receipt).await);
    v.host.serve(Some(document(&v.box_did, &[2])));
    v.close().await;
    v.list().await;
    assert_eq!(v.host.asked(), 2);
    assert_eq!(known(&v.offer(&late).await), json!({ "stored": true }));
    assert_eq!(v.list().await, (json!([receipt]), json!([late])));
    // One kept before stays so, and is checked against a head under the new key.
    assert_eq!(ok(&v.check(&receipt, 2).await)["status"], "included");
}

/// No more than a bounded number are stored, and the first ones stay.
#[tokio::test]
async fn unchecked_receipts_are_bounded() {
    let mut v = Voted::new("look-up-7", |did| Some(document(did, &[1]))).await;
    let first = v.cast(2).await;
    let payload = first["payload"].clone();
    let to = first["recipient"].as_str().map(str::to_string);
    // However many another ticket has, the first one of this ticket has room.
    v.other_record_with_unchecked(1_000).await;
    assert_eq!(known(&v.offer(&first).await), json!({ "stored": true }));
    let again = v.sign(2, to.as_deref(), payload.clone()).await;
    assert_eq!(known(&v.offer(&again).await), json!({ "stored": false }));
    v.other_record_with_unchecked(0).await;
    let mut stored = vec![first];
    for _ in 0..MAX_UNCHECKED_PER_TICKET {
        let again = v.sign(2, to.as_deref(), payload.clone()).await;
        let room = stored.len() < MAX_UNCHECKED_PER_TICKET;
        assert_eq!(known(&v.offer(&again).await), json!({ "stored": room }));
        if room {
            stored.push(again);
        }
    }
    assert_eq!(v.list().await, (json!([]), json!(stored)));
}

/// A host that does not answer costs no one their ticket: it is asked again when the ticket is
/// accepted. A record from before documents were kept waits for the check after close.
#[tokio::test]
async fn a_ticket_does_not_wait_on_the_document() {
    let mut v = Voted::new("look-up-8", |_| None).await;
    assert_eq!(v.host.asked(), 2, "with the request and with the ticket");
    v.host.serve(Some(document(&v.box_did, &[1])));
    let receipt = v.cast(1).await;
    assert_eq!(known(&v.offer(&receipt).await), json!({ "stored": true }));
    // Nor for a ticket that is accepted again.
    let again = accept_doc(v.election, &v.params, "zAA");
    let again = handle_voter_accept(&v.state, &v.auth, again).await;
    assert_eq!(code(&again), "vta/pcs/voter/accept:noRequestInFlight");
    assert_eq!(v.host.asked(), 2, "not at the vote");
    v.close().await;
    assert_eq!(v.list().await, (json!([receipt]), Value::Null));
}

/// A head under a newer key is checked once the list has been read after close.
#[tokio::test]
async fn a_head_under_an_unknown_key_waits_for_the_check_after_close() {
    let mut v = Voted::new("look-up-9", |did| Some(document(did, &[1]))).await;
    let receipt = v.cast(1).await;
    ok(&v.offer(&receipt).await);
    v.host.serve(Some(document(&v.box_did, &[2])));
    let refused = "vta/pcs/voter/receipt:evidenceInvalid";
    assert_eq!(code(&v.check(&receipt, 2).await), refused);
    v.close().await;
    assert_eq!(code(&v.check(&receipt, 2).await), refused);
    assert_eq!(v.host.asked(), 1);
    v.list().await;
    assert_eq!(ok(&v.check(&receipt, 2).await)["status"], "included");
    assert_eq!(v.host.asked(), 2);
}

/// The list says all it has of the election the ticket was taken for: what the member was shown,
/// and what a check after close needs.
#[tokio::test]
async fn the_list_has_what_was_shown_and_what_a_check_needs() {
    let mut v = Voted::new("look-up-20", |did| Some(document(did, &[1]))).await;
    let receipt = v.cast(2).await;
    v.offer(&receipt).await;
    v.change_record(|r| r["shownCrowdFloor"] = json!(12)).await;
    v.close().await;
    let ext = v.listed().await["ext"]["org.openvtc.elections"].clone();
    let mut members: Vec<_> = ext.as_object().unwrap().keys().cloned().collect();
    members.sort();
    let all = [
        "allowEarlyClose",
        "crowdFloor",
        "documentReadAt",
        "manifestDigest",
        "unchecked",
        "votingClosesAt",
    ];
    assert_eq!(members, all);
    assert_eq!(ext["crowdFloor"], 12);
    assert_eq!(ext["unchecked"], json!([receipt]));
}

/// The trustees' documents are read with the ticket, and their steps checked against those. If one
/// does not verify, its trustee's document is read again and serves the next vote. A trustee may
/// have a new key since the ceremony: the first document still serves for what the old one signed.
#[tokio::test]
async fn a_trustee_may_change_its_key_after_the_ceremony() {
    let trustees = [
        "did:web:t1.look-up-10.example",
        "did:web:t2.look-up-10.example",
    ];
    let given = |did: &str, _| Some(document(did, &[1]));
    let v = Voted::in_election("look-up-10", &trustees, given).await;
    assert_eq!(v.host.asked(), 3, "the ballot box and two trustees");
    v.host.serve(Some(document(&v.box_did, &[2])));
    v.forget().await;
    let (said, _) = v.vote_sealed(&[1]).await;
    assert!(said.starts_with(VERIFIED), "{said}");
    assert_eq!(v.host.asked(), 3, "not at the vote");
    let (said, from) = v.vote_sealed(&[1, 2]).await;
    assert!(said.contains("Vote again from 20"), "{said}");
    assert!(from.is_string());
    assert_eq!(v.host.asked(), 4, "that trustee's alone");
    for steps in [&[1][..], &[2], &[1, 2]] {
        let (said, _) = v.vote_sealed(steps).await;
        assert!(said.starts_with(VERIFIED), "{said}");
    }
    assert_eq!(v.host.asked(), 4);

    // A step no document verifies: no time is named, and what is kept stays.
    v.forget().await;
    let (said, from) = v.vote_sealed(&[1, 3]).await;
    assert!(
        said.contains("current document either. Ask the election's administrator"),
        "{said}"
    );
    assert_eq!(from, Value::Null);
    v.forget().await;
    v.host.serve(None);
    let (said, from) = v.vote_sealed(&[1, 3]).await;
    assert!(
        said.contains("could not be read again. Try again later"),
        "{said}"
    );
    assert_eq!(from, Value::Null);
    let (said, _) = v.vote_sealed(&[1, 2]).await;
    assert!(said.starts_with(VERIFIED), "{said}");
}

/// A key the trustee's newest document marks as revoked serves for nothing, whatever an older
/// document says, and also if it is listed under another name now.
#[tokio::test]
async fn a_revoked_trustee_key_serves_for_nothing() {
    for (election, name) in [("look-up-11", "key-1"), ("look-up-12", "old")] {
        let trustees = [1, 2].map(|n| format!("did:web:t{n}.{election}.example"));
        let trustees = trustees.each_ref().map(String::as_str);
        let given = |did: &str, _| Some(document(did, &[1]));
        let v = Voted::in_election(election, &trustees, given).await;
        let mut now = document(&v.box_did, &[1, 2]);
        now["verificationMethod"][0]["revoked"] = json!("2026-01-01T00:00:00Z");
        let now = now.to_string().replace("#key-1", &format!("#{name}"));
        v.host.serve(serde_json::from_str(&now).unwrap());
        v.forget().await;
        // The document is read for a step under the new key, and says so of the old one.
        let (said, from) = v.vote_sealed(&[2]).await;
        assert!(said.contains("Vote again from 20"), "{said}");
        assert!(from.is_string());
        v.forget().await;
        let (said, from) = v.vote_sealed(&[1, 2]).await;
        assert!(said.contains("has revoked the key"), "{said}");
        assert!(said.contains("Ask the election's administrator"), "{said}");
        assert_eq!(from, Value::Null);
    }
}

/// While the host of a trustee's document takes its time, others vote.
#[tokio::test]
async fn a_slow_host_holds_up_no_other_voter() {
    let trustees = [
        "did:web:t1.look-up-13.example",
        "did:web:t2.look-up-13.example",
    ];
    let given = |did: &str, _| Some(document(did, &[1]));
    let v = Voted::in_election("look-up-13", &trustees, given).await;
    let mut other = Voted::new("look-up-14", |did| Some(document(did, &[1]))).await;
    v.host.serve(Some(document(&v.box_did, &[2])));
    *v.host.slow.lock().unwrap() = Duration::from_secs(5);
    v.forget().await;
    let mut waiting = std::pin::pin!(v.vote_sealed(&[2]));
    while v.host.asked() == 3 {
        tokio::select! {
            biased;
            _ = &mut waiting => panic!("the host was not asked"),
            () = tokio::time::sleep(Duration::from_millis(10)) => {}
        }
    }
    tokio::select! {
        biased;
        _ = &mut waiting => panic!("the other voter had to wait"),
        _ = other.cast(1) => {}
    }
    let (said, _) = waiting.await;
    assert!(said.contains("Vote again from 20"), "{said}");
}

/// A trustee's document that could not be read with the request is read when the ticket is accepted.
/// A ticket from before they were kept has none: the first vote reads them, the next one is cast.
#[tokio::test]
async fn a_missing_trustee_document_is_read_at_the_second_try() {
    let trustees = [
        "did:web:t1.look-up-15.example",
        "did:web:t2.look-up-15.example",
    ];
    let given = |did: &str, accepted: bool| accepted.then(|| document(did, &[1]));
    let v = Voted::in_election("look-up-15", &trustees, given).await;
    assert_eq!(v.host.asked(), 6, "with the request and with the ticket");
    let (said, _) = v.vote_sealed(&[1]).await;
    assert!(said.starts_with(VERIFIED), "{said}");
    assert_eq!(v.host.asked(), 6);

    v.change_record(|r| drop(r.as_object_mut().unwrap().remove("trusteeDocuments")))
        .await;
    v.forget().await;
    let (said, from) = v.vote_sealed(&[1]).await;
    assert!(said.contains("Vote again from 20"), "{said}");
    assert!(from.is_string());
    let (said, _) = v.vote_sealed(&[1]).await;
    assert!(said.starts_with(VERIFIED), "{said}");
    assert_eq!(v.host.asked(), 7);
}

/// Run `handle` as a request of a member that has an entry of its own. If `withdrawn`, the entry is
/// removed while the host is asked.
async fn as_member<F: Future<Output = TrustTaskOutcome>>(
    v: &Voted,
    withdrawn: bool,
    handle: impl FnOnce(AuthClaims) -> F,
) -> TrustTaskOutcome {
    use crate::auth::standing::{ClaimsSource, with_dispatch};
    const DID: &str = "did:key:z6MkVoter";
    let acl = &v.state.acl_ks;
    let mut entry = vti_common::acl::AclEntry::new(DID, Role::Admin, "test");
    entry.allowed_contexts = vec!["member".into()];
    vti_common::acl::store_acl_entry(acl, &entry).await.unwrap();
    let auth = crate::messaging::auth::auth_from_did(DID, acl, &v.state.sessions_ks)
        .await
        .unwrap();
    *v.host.withdraws.lock().unwrap() = withdrawn.then(|| (acl.clone(), DID.to_string()));
    v.forget().await;
    let asked = v.host.asked();
    let handled = handle(auth.clone());
    let out = with_dispatch(&v.state, ClaimsSource::Sender, &auth, Vec::new(), handled).await;
    assert!(v.host.asked() > asked, "the host was not asked");
    out
}

impl Voted {
    /// Everything stored about the member's elections.
    async fn stored(&self) -> Vec<(Vec<u8>, Vec<u8>)> {
        let ks = &self.state.pcs_engine_ks;
        ks.prefix_iter_raw(Vec::<u8>::new()).await.unwrap()
    }

    /// `handle` waits for the host. For a member whose access ends meanwhile it is refused and
    /// stores nothing; for one that keeps it, something is stored, and the answer is given.
    async fn needs_access_after_the_wait<F: Future<Output = TrustTaskOutcome>>(
        &self,
        handle: impl Fn(AuthClaims) -> F,
    ) -> TrustTaskOutcome {
        let before = self.stored().await;
        let out = as_member(self, true, &handle).await;
        assert_eq!(code(&out), "permissionDenied");
        assert!(self.stored().await == before, "something was stored");
        let out = as_member(self, false, &handle).await;
        assert!(self.stored().await != before, "nothing was stored");
        out
    }
}

/// VTI-ACL-001: a request for a ticket waits for the ballot box's host, and so does the answer to it
/// where the host was down before.
#[tokio::test]
async fn a_member_whose_access_ends_during_the_look_up_gets_no_ticket() {
    for (election, newer) in [("look-up-16", false), ("look-up-16-newer", true)] {
        no_ticket_without_access(election, newer).await;
    }
}

async fn no_ticket_without_access(election: &'static str, newer: bool) {
    let v = Voted::by_rules(election, newer, |_| None).await;
    let v = &v;
    for (key, _) in v.stored().await {
        v.state.pcs_engine_ks.remove(key).await.unwrap();
    }
    let registered = v
        .needs_access_after_the_wait(|auth| async move {
            let ask = register_by(newer, &v.params, &v.manifest);
            handle_voter_register(&v.state, &auth, ask).await
        })
        .await;

    let pre = &issued(&v.reg, &v.of, &ok(&registered));
    v.host.serve(Some(document(&v.box_did, &[1])));
    let accepted = v
        .needs_access_after_the_wait(|auth| async move {
            let ask = accept_doc(v.election, &v.params, pre);
            handle_voter_accept(&v.state, &auth, ask).await
        })
        .await;
    assert_eq!(ok(&accepted)["ticketHeld"], true);
}

/// As above, where a trustee's document is read again for a vote.
#[tokio::test]
async fn a_member_whose_access_ends_as_a_trustee_is_looked_up_stores_nothing() {
    let trustees = [
        "did:web:t1.look-up-17.example",
        "did:web:t2.look-up-17.example",
    ];
    let given = |did: &str, _| Some(document(did, &[1]));
    let v = &Voted::in_election("look-up-17", &trustees, given).await;
    v.host.serve(Some(document(&v.box_did, &[2])));
    let voted = v
        .needs_access_after_the_wait(|auth| async move {
            handle_vote_encrypted(&v.state, &auth, v.sealed_doc(&[2]).await).await
        })
        .await;
    assert_eq!(code(&voted), "vta/pcs/vote-encrypted:electionKeyInvalid");
}

/// As above, where the ballot box is looked up for the check after close.
#[tokio::test]
async fn a_member_whose_access_ends_during_the_check_after_close_is_told_nothing() {
    for (election, newer) in [("look-up-18", false), ("look-up-18-newer", true)] {
        told_nothing_without_access(election, newer).await;
    }
}

async fn told_nothing_without_access(election: &'static str, newer: bool) {
    let v = Voted::by_rules(election, newer, |did| Some(document(did, &[1]))).await;
    v.close().await;
    let v = &v;
    let listed = v
        .needs_access_after_the_wait(|auth| async move {
            let ask = json!({ "contextId": "member", "community": COMMUNITY,
                              "electionId": v.election });
            let ask = doc(uris::TASK_VTA_PCS_VOTER_RECEIPTS_LIST_0_1, ask);
            handle_voter_receipts_list(&v.state, &auth, ask).await
        })
        .await;
    assert_eq!(ok(&listed)["electionId"], v.election);
}

/// The refusal says from when to vote again or, if voting closes before then, that there is no time
/// to wait, and what that means.
#[test]
fn a_vote_refused_for_a_trustees_document_names_the_time_to_vote_again() {
    use crate::operations::pcs_voter::vote_again;
    let now = crate::clock::now();
    let text = |t| {
        let at = crate::clock::rfc3339_secs(t);
        format!("{} UTC", at[..16].replace('T', " "))
    };
    let said = vote_again(now, now + Duration::from_mins(11)).to_string();
    let from = text(now + Duration::from_mins(10));
    assert!(
        said.contains(&format!("Vote again from {from} on")),
        "{said}"
    );
    for minutes in [1, 10] {
        let closes = now + Duration::from_mins(minutes);
        let said = vote_again(now, closes).to_string();
        let closes = format!("Voting closes at {}", text(closes));
        assert!(
            said.contains(&closes) && said.contains("vote again at once"),
            "{said}"
        );
        assert!(said.contains("link your VTA to your ballot"), "{said}");
        // What a client shows of it at most.
        assert!(said.len() < 512, "{}", said.len());
    }
}
