//! Sealed and tallied-encrypted elections end to end (CONVENTIONS §9): the trustees generate the
//! key through the ballot box, voters cast encrypted ballots, two of three trustees decrypt after
//! close, and the box publishes the result — and a restored box rebuilds every step.

use std::{collections::BTreeSet, sync::Arc};

use rand::{SeedableRng, rngs::StdRng};
use serde_json::{Value, json};
use std::time::SystemTime;
use vti_specs::voting::{
    election::register::v0_4::Manifest,
    election::ticket_count::v0_1 as ticket_count,
    trustees::{
        authorize::v0_1 as authorize, confirm::v0_1 as confirm, deal::v0_1 as deal_task,
        decrypt::v0_1 as decrypt, enrol::v0_1 as enrol,
    },
};
use vti_voting::{
    audit::{AuditFailure, Evidence, HeadRef, Outcome, audit, outcome},
    disclosure::Withheld,
    election::{Election, ElectionId},
    registrar::Registrar,
    rule_set::{CrowdRules, RuleSet, project},
    rules::{digest_multibase, manifest_digest},
    service::{BallotBox, Caller, ElectionVersion, Failure, NoJournal, TaskVersion},
    steps::ProvenRequests,
    trustees::{
        Dealing, Share, Threshold, TransportSecret, TrusteeKey, deal, open_share, partial_decrypt,
        seal_share, verify_share,
    },
    voter::{EncryptedForm, Voter, encrypted_form},
    wire,
};

mod flaky;

use flaky::Flaky;

const COMMUNITY: &str = "did:webvh:QmCommunity:vtc.example.org";
const BOX: &str = "did:webvh:QmVote:vote.example.net";
const TRUSTEES: [&str; 3] = [
    "did:webvh:QmT1:t1.example",
    "did:webvh:QmT2:t2.example",
    "did:webvh:QmT3:t3.example",
];

fn t(s: &str) -> SystemTime {
    affinidi_time::parse_rfc3339(s).unwrap()
}

/// A trustee's request as the ballot box receives it. The box's host verifies the proof before
/// the box sees it; here the signer is simply the issuer.
fn request<P: trust_tasks_rs::Payload>(issuer: &str, payload: Value) -> Value {
    json!({
        "id": format!("urn:uuid:{}", payload.to_string().len()),
        "type": P::TYPE_URI.to_string(),
        "issuer": issuer,
        "recipient": BOX,
        "payload": payload,
        "proof": { "type": "DataIntegrityProof", "cryptosuite": "eddsa-jcs-2022" },
    })
}

/// A future that is ready at once (every verifier here is), without a runtime.
fn ready<F: std::future::Future>(f: F) -> F::Output {
    let mut f = std::pin::pin!(f);
    let mut cx = std::task::Context::from_waker(std::task::Waker::noop());
    match f.as_mut().poll(&mut cx) {
        std::task::Poll::Ready(v) => v,
        std::task::Poll::Pending => unreachable!("every verifier here is ready at once"),
    }
}

/// The signers a verifier vouches for: each request's issuer, unless `refuse` says its proof
/// does not verify.
fn proven(entries: &[Value], refuse: impl Fn(&Value) -> bool) -> ProvenRequests {
    ready(ProvenRequests::prove(entries, |r: Value| {
        std::future::ready((!refuse(&r)).then(|| r["issuer"].as_str().unwrap().to_string()))
    }))
}

fn manifest(secrecy: &str, visibility: &str) -> Value {
    json!({
        "electionId": "board-2027",
        "community": COMMUNITY,
        "questions": [
            { "key": "chair", "type": "choice",
              "options": [{ "key": "ana" }, { "key": "ben" }, { "key": "cai" }],
              "minSelections": 1, "maxSelections": 1, "optional": true },
            { "key": "projects", "type": "choice",
              "options": [{ "key": "kiln" }, { "key": "laser" }],
              "minSelections": 0, "maxSelections": 2, "optional": false }
        ],
        "secrecy": secrecy,
        "trustees": { "dids": TRUSTEES, "threshold": 2 },
        "roll": { "rule": "members" },
        "registrationOpensAt": "2026-11-01T00:00:00Z",
        "votingOpensAt": "2026-11-03T00:00:00Z",
        "votingClosesAt": "2026-11-07T18:00:00Z",
        "revote": "replace",
        "board": { "visibility": visibility, "auditors": [] },
        "ballotBox": BOX,
        "binding": false,
        "allowEarlyClose": false,
        "resultsBeforeClose": false,
        "textReleaseThreshold": 10
    })
}

struct Trustee {
    transport: TransportSecret,
    shares: Vec<Share>,
    key: Option<TrusteeKey>,
}

struct Run {
    reg: Registrar,
    bb: BallotBox,
    journal: Arc<Flaky>,
    rules: RuleSet,
    manifest: Value,
    digest: [u8; 32],
    trustees: Vec<Trustee>,
    rng: StdRng,
}

const BEFORE: &str = "2026-11-02T00:00:00Z";
const DURING: &str = "2026-11-04T00:00:00Z";
const AFTER: &str = "2026-11-08T00:00:00Z";

impl Run {
    fn new(secrecy: &str) -> Self {
        Self::on_board(secrecy, "public")
    }

    fn on_board(secrecy: &str, visibility: &str) -> Self {
        let manifest = manifest(secrecy, visibility);
        let digest = manifest_digest(&manifest).unwrap();
        Self::registered(ElectionVersion::V0_4, manifest, digest)
    }

    /// A sealed election registered under `voting/election/register/0.5` by a manifest with its
    /// texts, one question asking for text.
    fn with_texts_under_0_5() -> Self {
        let mut manifest = manifest("sealed", "public");
        manifest["title"] = json!("Board 2027 \u{2014} Zo\u{eb}'s");
        manifest["allowEarlyClose"] = json!(true);
        let questions = manifest["questions"].as_array_mut().unwrap();
        questions[0]["text"] = json!("Who chairs?");
        questions[0]["options"][0]["label"] = json!("Ana");
        questions.push(json!({ "key": "why", "type": "text", "text": "Why?",
            "maxLength": 200, "optional": true }));
        let digest = manifest_digest(&project(&manifest).unwrap()).unwrap();
        assert_ne!(digest, manifest_digest(&manifest).unwrap());
        Self::registered(ElectionVersion::V0_5, manifest, digest)
    }

    /// An encrypted election without texts, under `voting/election/register/0.5`.
    fn under_0_5(secrecy: &str) -> Self {
        let manifest = manifest(secrecy, "public");
        let digest = manifest_digest(&project(&manifest).unwrap()).unwrap();
        Self::registered(ElectionVersion::V0_5, manifest, digest)
    }

    fn count(&mut self, tickets: u64) -> Result<Value, Failure> {
        let p = request::<ticket_count::Payload>(
            COMMUNITY,
            self.with(json!({
                "manifestDigest": digest_multibase(&self.digest),
                "ticketsIssued": tickets,
            })),
        );
        self.bb.ticket_count(COMMUNITY, &p, t(AFTER))
    }

    /// An authorization naming no target, which the crowd is asked about before.
    fn authorize_none(&mut self) -> Result<Value, Failure> {
        let sel = self.sel();
        let head = self
            .bb
            .board_head(Caller::Anonymous, &sel, t(AFTER))
            .unwrap()["head"]
            .clone();
        let p = request::<authorize::Payload>(
            COMMUNITY,
            self.with(json!({
                "manifestDigest": digest_multibase(&self.digest),
                "head": head,
                "closedAt": "2026-11-07T18:00:00Z",
                "targetCount": 0,
                "targetsDigest": vti_voting::audit::targets_digest(&[]).unwrap(),
            })),
        );
        self.bb.trustees_authorize(COMMUNITY, &p, t(AFTER))
    }

    /// Trustee 1's partial for a target it made up, before there is anything to decrypt.
    fn decrypt_unasked(&mut self) -> Failure {
        let status = self.status(AFTER);
        assert_eq!(status["targets"], json!([]));
        assert_ne!(status["phase"], "decrypting");
        let key = &status["electionKey"]["key"];
        let partial = json!({
            "target": { "leafIndex": 11, "ciphertext": { "a": key, "b": key } },
            "d": key,
            "proof": status["transportKeys"][0]["pok"],
        });
        let p = request::<decrypt::Payload>(
            TRUSTEES[0],
            self.with(json!({ "trustee": 1, "partials": [partial] })),
        );
        self.bb
            .trustees_decrypt(TRUSTEES[0], &p, t(AFTER))
            .unwrap_err()
    }

    fn restart(&mut self) {
        self.bb = BallotBox::restore(BOX, self.journal.clone(), self.journal.contents()).unwrap();
    }

    fn registered(version: ElectionVersion, manifest: Value, digest: [u8; 32]) -> Self {
        let mut rng = StdRng::seed_from_u64(7);
        let reg = Registrar::generate(COMMUNITY, &mut rng).unwrap();
        let journal = Arc::new(Flaky::default());
        let mut bb = BallotBox::with_journal(BOX, journal.clone());
        let mut registration = json!({
            "community": COMMUNITY,
            "manifest": manifest,
            "manifestDigest": digest_multibase(&digest),
            "parameters": { "suite": "ps-ddh-bls12381", "votingKey": reg.public_text(&Election::new(COMMUNITY, ElectionId::new("board-2027").unwrap(), digest).unwrap()).unwrap() },
        });
        let rules = match version {
            ElectionVersion::V0_5 => {
                registration["crowdFloor"] = json!(10);
                RuleSet::V0_5(CrowdRules::registered(&manifest, 10).unwrap())
            }
            _ => RuleSet::Earlier,
        };
        bb.register_at(version, COMMUNITY, &registration, t("2026-10-30T00:00:00Z"))
            .unwrap();
        let trustees = (1..=3)
            .map(|j| Trustee {
                transport: TransportSecret::generate(j, &mut rng),
                shares: Vec::new(),
                key: None,
            })
            .collect();
        Self {
            reg,
            bb,
            journal,
            rules,
            manifest,
            digest,
            trustees,
            rng,
        }
    }

    fn election(&self) -> Election {
        Election::new(
            COMMUNITY,
            ElectionId::new("board-2027").unwrap(),
            self.digest,
        )
        .unwrap()
    }

    fn sel(&self) -> Value {
        json!({ "community": COMMUNITY, "electionId": "board-2027" })
    }

    fn with(&self, extra: Value) -> Value {
        let mut v = self.sel();
        v.as_object_mut()
            .unwrap()
            .extend(extra.as_object().unwrap().clone());
        v
    }

    fn status(&mut self, now: &str) -> Value {
        let sel = self.sel();
        self.bb
            .trustees_status_at(TaskVersion::V0_5, Caller::Did(TRUSTEES[0]), &sel, t(now))
            .unwrap()
    }

    /// The whole key ceremony, each step as its trustee would send it.
    fn ceremony(&mut self) {
        self.ceremony_interrupted(false);
    }

    /// The ceremony, with the write of the last confirmation and the key it forms failing once
    /// if `interrupted`.
    fn ceremony_interrupted(&mut self, interrupted: bool) {
        let ctx = self.election().trustee_context();
        for j in 0..3 {
            let tk = self.trustees[j].transport.publish(&ctx, &mut self.rng);
            let p = request::<enrol::Payload>(
                TRUSTEES[j],
                self.with(json!({ "transportKey": wire::transport_key_value(&tk) })),
            );
            let a = self.bb.trustees_enrol(TRUSTEES[j], &p, t(BEFORE)).unwrap();
            // A repeat is the same answer, and nobody else may enrol as this trustee.
            assert_eq!(
                self.bb.trustees_enrol(TRUSTEES[j], &p, t(BEFORE)).unwrap(),
                a
            );
            let other = TRUSTEES[(j + 1) % 3];
            assert_eq!(
                self.bb
                    .trustees_enrol(other, &p, t(BEFORE))
                    .unwrap_err()
                    .local,
                "permissionDenied"
            );
        }
        assert_eq!(self.status(BEFORE)["phase"], "dealing");

        let tks: Vec<_> = self.status(BEFORE)["transportKeys"]
            .as_array()
            .unwrap()
            .iter()
            .map(|v| wire::transport_key(v).unwrap())
            .collect();
        let th = Threshold::new(2, 3).unwrap();
        for i in 1..=3u32 {
            let (dealing, shares) = deal(i, th, &ctx, &mut self.rng).unwrap();
            let sealed = shares
                .iter()
                .map(|s| {
                    (
                        s.recipient,
                        seal_share(s, &tks[s.recipient as usize - 1], &ctx, &mut self.rng).unwrap(),
                    )
                })
                .collect();
            let sd = vti_voting::ceremony::SealedDealing {
                dealing,
                shares: sealed,
            };
            let p = request::<deal_task::Payload>(
                TRUSTEES[i as usize - 1],
                self.with(json!({ "dealing": wire::dealing_value(&sd) })),
            );
            self.bb
                .trustees_deal(TRUSTEES[i as usize - 1], &p, t(BEFORE))
                .unwrap();
        }
        let status = self.status(BEFORE);
        assert_eq!(status["phase"], "confirming");

        // Each trustee opens what the board holds for it and confirms.
        let dealings: Vec<_> = status["dealings"]
            .as_array()
            .unwrap()
            .iter()
            .map(|v| wire::dealing(v).unwrap())
            .collect();
        for (j, did) in TRUSTEES.iter().enumerate() {
            let mut complaints = BTreeSet::new();
            let tr = &mut self.trustees[j];
            for sd in &dealings {
                let me = tr.transport.trustee;
                match open_share(&tr.transport, sd.dealing.dealer, &sd.shares[&me], &ctx)
                    .and_then(|s| verify_share(&sd.dealing, &s).map(|()| s))
                {
                    Ok(s) => tr.shares.push(s),
                    Err(_) => {
                        complaints.insert(sd.dealing.dealer);
                    }
                }
            }
            let p = request::<confirm::Payload>(
                did,
                self.with(json!({ "trustee": j + 1, "complaints": complaints })),
            );
            if interrupted && j == 2 {
                self.journal.refuse(Some("electionKey"));
                let f = self.bb.trustees_confirm(did, &p, t(BEFORE)).unwrap_err();
                assert_eq!(f.local, "internalError");
                assert_eq!(self.status(BEFORE)["phase"], "confirming");
                self.journal.refuse(None);
            }
            self.bb.trustees_confirm(did, &p, t(BEFORE)).unwrap();
        }
        let status = self.status(BEFORE);
        assert_eq!(status["phase"], "keyed");
        let ek = wire::election_key(&status["electionKey"], th).unwrap();
        let plain: Vec<Dealing> = dealings.iter().map(|d| d.dealing.clone()).collect();
        for tr in &mut self.trustees {
            tr.key = Some(
                TrusteeKey::from_shares(tr.transport.trustee, &tr.shares, &plain, &ek).unwrap(),
            );
        }
    }

    fn cast(&mut self, seed: u64, ballot: Value) -> Value {
        let params = self.reg.params(&self.election());
        let mut r = StdRng::seed_from_u64(seed);
        let v = Voter::generate(&params, &mut r).unwrap();
        let e = self.election();
        let (req, st) = v.ticket_request(&params, &e, &mut r).unwrap();
        let pre = self
            .reg
            .issue_ticket(&e, &v.id(&params).unwrap(), &req, &mut r)
            .unwrap();
        let ticket = v.accept_ticket(&params, &e, &pre, st).unwrap();
        let status = self.status(DURING);
        let ek = wire::election_key(&status["electionKey"], Threshold::new(2, 3).unwrap()).unwrap();
        let m: Manifest = serde_json::from_value(self.manifest.clone()).unwrap();
        let tag = v.tag_for(&params, &ticket, &mut r).unwrap();
        let form = encrypted_form(&m, &e, &ek, &ballot, &tag, &mut r).unwrap();
        let cast = v
            .cast_encrypted_wire(&params, &ticket, &form, &mut r)
            .unwrap();
        self.with(json!({ "cast": cast }))
    }

    /// Another ticket holder's cast of `form` — someone else's encrypted form, copied verbatim —
    /// under its own ticket and tag.
    fn recast(&mut self, seed: u64, form: EncryptedForm) -> Value {
        let params = self.reg.params(&self.election());
        let mut r = StdRng::seed_from_u64(seed);
        let v = Voter::generate(&params, &mut r).unwrap();
        let e = self.election();
        let (req, st) = v.ticket_request(&params, &e, &mut r).unwrap();
        let pre = self
            .reg
            .issue_ticket(&e, &v.id(&params).unwrap(), &req, &mut r)
            .unwrap();
        let ticket = v.accept_ticket(&params, &e, &pre, st).unwrap();
        let cast = v
            .cast_encrypted_wire(&params, &ticket, &form, &mut r)
            .unwrap();
        self.with(json!({ "cast": cast }))
    }

    fn ballot(&self, chair: Option<&str>, projects: &[&str]) -> Value {
        json!({
            "electionId": "board-2027",
            "manifestDigest": digest_multibase(&self.digest),
            "answers": [
                match chair {
                    Some(c) => json!({ "question": "chair", "choice": [c] }),
                    None => json!({ "question": "chair", "abstain": true }),
                },
                { "question": "projects", "choice": projects }
            ],
        })
    }

    /// Trustee `j` (0-based) decrypts every target the board lists.
    /// The community authorizes the decryption (CONVENTIONS §9.7): it reads the closed board,
    /// computes the targets itself, and pins their digest under the board through the close.
    fn authorize(&mut self) -> Value {
        let entries = self.entries();
        let params = self.reg.params(&self.election());
        let closing = vti_voting::audit::decryption(
            &self.rules,
            &self.manifest,
            &params,
            &entries,
            &proven(&entries, |_| false),
        )
        .unwrap()
        .expect("the board has closed");
        let size = closing.index as usize + 1;
        let mut b = vti_voting::board::Board::new();
        for e in &entries[..size] {
            b.append(&serde_json_canonicalizer::to_vec(e).unwrap());
        }
        let values = closing.target_values();
        let payload = self.with(json!({
            "manifestDigest": digest_multibase(&self.digest),
            "head": { "electionId": "board-2027", "treeSize": size,
                      "rootHash": digest_multibase(&b.root(size).unwrap()),
                      "issuedAt": AFTER },
            "closedAt": closing.at,
            "targetCount": values.len(),
            "targetsDigest": vti_voting::audit::targets_digest(&values).unwrap(),
        }));
        let doc = request::<authorize::Payload>(COMMUNITY, payload);
        self.bb
            .trustees_authorize(COMMUNITY, &doc, t(AFTER))
            .unwrap()
    }

    fn decrypt(&mut self, j: usize) -> Value {
        self.try_decrypt(j).unwrap()
    }

    fn try_decrypt(&mut self, j: usize) -> Result<Value, vti_voting::service::Failure> {
        let ctx = self.election().trustee_context();
        if self.status(AFTER).get("authorization").is_none() {
            self.authorize();
        }
        let status = self.status(AFTER);
        assert_eq!(status["phase"], "decrypting");
        let key = self.trustees[j].key.clone().unwrap();
        let partials: Vec<Value> = status["targets"]
            .as_array()
            .unwrap()
            .iter()
            .map(|tv| {
                let (target, ct) = wire::target(tv).unwrap();
                let p = partial_decrypt(&key, &ct, &ctx, &mut self.rng);
                wire::partial_value(&target, &ct, &p)
            })
            .collect();
        let p = request::<decrypt::Payload>(
            TRUSTEES[j],
            self.with(json!({ "trustee": j + 1, "partials": partials })),
        );
        self.bb.trustees_decrypt(TRUSTEES[j], &p, t(AFTER))
    }
}

impl Run {
    /// Certify the board as the community would (VTI-VOT-070 – 073): every entry, the head, the
    /// published result.
    fn certify(&mut self, tamper: impl Fn(&mut Vec<Value>)) -> Result<u64, AuditFailure> {
        self.certify_proving(tamper, |_| false)
    }

    /// The board's entries, as anyone it admits reads them.
    fn entries(&mut self) -> Vec<Value> {
        self.entries_at(AFTER)
    }

    fn entries_at(&mut self, now: &str) -> Vec<Value> {
        let board = self
            .bb
            .board_read_at(
                TaskVersion::V0_5,
                Caller::Did(COMMUNITY),
                &self.with(json!({ "from": 0, "limit": 1000 })),
                t(now),
            )
            .unwrap();
        board["entries"]
            .as_array()
            .unwrap()
            .iter()
            .map(|e| e["entry"].clone())
            .collect()
    }

    /// [`Self::certify`], with a verifier that does not vouch for the requests `refuse` names.
    fn certify_proving(
        &mut self,
        tamper: impl Fn(&mut Vec<Value>),
        refuse: impl Fn(&Value) -> bool,
    ) -> Result<u64, AuditFailure> {
        let sel = self.sel();
        let mut entries = self.entries();
        tamper(&mut entries);
        let proven = proven(&entries, refuse);
        let head = self
            .bb
            .board_head(Caller::Anonymous, &sel, t(AFTER))
            .unwrap();
        let result = self.bb.result(Caller::Anonymous, &sel, t(AFTER)).unwrap();
        let params = self.reg.params(&self.election());
        // Tampered entries no longer hash to the head: certify against their own root, so the
        // check that fails is the recount's.
        let mut b = vti_voting::board::Board::new();
        for e in &entries {
            b.append(&serde_json_canonicalizer::to_vec(e).unwrap());
        }
        let head = if entries.len() as u64 == head["head"]["treeSize"].as_u64().unwrap() {
            HeadRef {
                tree_size: entries.len() as u64,
                root: b.root(entries.len()).unwrap(),
            }
        } else {
            HeadRef::from_wire(&head["head"]).unwrap()
        };
        audit(Evidence {
            rules: self.rules,
            manifest: &self.manifest,
            params: &params,
            entries: &entries,
            head,
            checkpoints: &[],
            result: Some(&result["result"]),
            tickets_issued: Some(10),
            proven: &proven,
        })
        .map(|v| v.ballots_counted)
    }
}

#[test]
fn vot_070_an_encrypted_board_certifies_and_a_doctored_opening_does_not() {
    let mut run = Run::new("sealed");
    run.ceremony();
    let p = run.cast(300, run.ballot(Some("ana"), &["kiln"]));
    run.bb.cast_encrypted(&p, t(DURING)).unwrap();
    let p = run.cast(301, run.ballot(Some("ben"), &[]));
    run.bb.cast_encrypted(&p, t(DURING)).unwrap();
    run.decrypt(0);
    run.decrypt(1);
    assert_eq!(run.certify(|_| {}), Ok(2));
    // An `unsealed` entry that says something other than what the partials open is caught.
    let err = run
        .certify(|entries| {
            let e = entries
                .iter_mut()
                .find(|e| e["kind"] == "unsealed")
                .unwrap();
            e["ballot"]["answers"][0]["choice"] = json!(["cai"]);
        })
        .unwrap_err();
    assert!(matches!(err, AuditFailure::ResultMismatch(_)), "{err:?}");

    let mut run = Run::new("talliedEncrypted");
    run.ceremony();
    let p = run.cast(310, run.ballot(Some("cai"), &["laser"]));
    run.bb.cast_encrypted(&p, t(DURING)).unwrap();
    run.decrypt(2);
    run.decrypt(1);
    assert_eq!(run.certify(|_| {}), Ok(1));
}

/// On a private board the trustees still read their ceremony, as themselves (CONVENTIONS §4,
/// §9.6): the election runs to its result. Anybody else is answered as if it did not exist.
#[test]
fn vot_062_a_private_board_runs_its_ceremony_for_its_trustees_alone() {
    let mut run = Run::on_board("sealed", "private");
    let sel = run.sel();
    assert_eq!(
        run.bb
            .trustees_status(Caller::Anonymous, &sel, t(BEFORE))
            .unwrap_err()
            .local,
        "electionUnknown"
    );
    assert_eq!(
        run.bb
            .trustees_status(Caller::Did("did:key:z6MkNotATrustee"), &sel, t(BEFORE))
            .unwrap_err()
            .local,
        "electionUnknown"
    );
    // A trustee reads the election itself — the manifest its tasks take, and later when voting
    // closed — and an outsider still learns nothing.
    let shown = run
        .bb
        .show(Caller::Did(TRUSTEES[2]), &sel, t(BEFORE))
        .unwrap();
    assert_eq!(shown["manifest"], run.manifest);
    assert_eq!(
        run.bb
            .show(Caller::Did("did:key:z6MkNotATrustee"), &sel, t(BEFORE))
            .unwrap_err()
            .local,
        "electionUnknown"
    );
    run.ceremony();
    let p = run.cast(400, run.ballot(Some("ben"), &[]));
    run.bb.cast_encrypted(&p, t(DURING)).unwrap();
    run.decrypt(1);
    assert_eq!(run.decrypt(2)["phase"], "done");
    // The result is the community's to read on a private board, not a trustee's.
    let result = run
        .bb
        .result(Caller::Did(COMMUNITY), &sel, t(AFTER))
        .unwrap();
    assert_eq!(
        result["result"]["questions"][0]["choice"],
        json!({ "ana": 0, "ben": 1, "cai": 0 })
    );
    assert!(
        run.bb
            .result(Caller::Did(TRUSTEES[0]), &sel, t(AFTER))
            .is_err()
    );
}

#[test]
fn vot_064_a_tallied_election_with_no_casts_tallies_to_zero() {
    let mut run = Run::new("talliedEncrypted");
    run.ceremony();
    let sel = run.sel();
    let result = run.bb.result(Caller::Anonymous, &sel, t(AFTER)).unwrap();
    assert_eq!(result["result"]["ballotsCounted"], 0);
    assert_eq!(
        result["result"]["questions"][0]["choice"],
        json!({ "ana": 0, "ben": 0, "cai": 0 })
    );
    assert_eq!(run.certify(|_| {}), Ok(0));
}

#[test]
fn vot_060_064_a_tallied_encrypted_election_reveals_only_totals() {
    let mut run = Run::new("talliedEncrypted");
    run.ceremony();
    let votes = [
        (Some("ana"), vec!["kiln"]),
        (Some("ben"), vec!["kiln", "laser"]),
        (Some("ana"), vec![]),
        (None, vec!["laser"]),
    ];
    let mut receipts = Vec::new();
    for (i, (chair, projects)) in votes.iter().enumerate() {
        let ballot = run.ballot(*chair, projects);
        let p = run.cast(100 + i as u64, ballot);
        let r = run.bb.cast_encrypted(&p, t(DURING)).unwrap();
        assert_eq!(r["outcome"], "counted");
        // A resend is the first receipt (VTI-VOT-042).
        let again = run.bb.cast_encrypted(&p, t(DURING)).unwrap();
        assert_eq!(again["outcome"], "alreadyCounted");
        assert_eq!(again["receiptToken"], r["receiptToken"]);
        assert_eq!(again["leafIndex"], r["leafIndex"]);
        receipts.push(r);
    }
    // The open cast task does not take an encrypted election's ballots.
    let open_cast = json!({ "community": COMMUNITY, "electionId": "board-2027", "cast": {} });
    assert!(run.bb.cast(&open_cast, t(DURING)).is_err());
    // Neither before close nor by one trustee alone is anything decrypted.
    let sel = run.sel();
    assert_eq!(
        run.bb
            .result(Caller::Anonymous, &sel, t(DURING))
            .unwrap_err()
            .local,
        "notTallied"
    );
    let a = run.decrypt(0);
    assert_eq!(a["phase"], "decrypting");
    let b = run.decrypt(2);
    assert_eq!(b["phase"], "done");
    let result = run.bb.result(Caller::Anonymous, &sel, t(AFTER)).unwrap();
    let q = &result["result"]["questions"];
    assert_eq!(result["result"]["ballotsCounted"], 4);
    assert_eq!(q[0]["choice"], json!({ "ana": 2, "ben": 1, "cai": 0 }));
    assert_eq!(q[0]["abstained"], 1, "single selection: derived");
    assert_eq!(q[1]["choice"], json!({ "kiln": 2, "laser": 2 }));
    assert_eq!(q[1]["abstained"], 0, "multiple selections: not derivable");

    // A restored box rebuilds the ceremony, the casts, the partials and the result.
    let mut restored =
        BallotBox::restore(BOX, Arc::new(NoJournal), run.journal.contents()).unwrap();
    assert_eq!(
        restored.result(Caller::Anonymous, &sel, t(AFTER)).unwrap(),
        result
    );
    assert_eq!(
        restored
            .trustees_status(Caller::Anonymous, &sel, t(AFTER))
            .unwrap(),
        run.status(AFTER)
    );
}

#[test]
fn vot_063_a_sealed_election_opens_each_ballot_after_close() {
    let mut run = Run::new("sealed");
    // Before the key is formed nobody can cast.
    run.ceremony();
    let ballot = run.ballot(Some("cai"), &["laser"]);
    let p = run.cast(200, ballot.clone());
    let r = run.bb.cast_encrypted(&p, t(DURING)).unwrap();
    let p2 = run.cast(201, run.ballot(Some("ana"), &[]));
    run.bb.cast_encrypted(&p2, t(DURING)).unwrap();
    run.decrypt(1);
    let done = run.decrypt(0);
    assert_eq!(done["phase"], "done");
    let sel = run.sel();
    let result = run.bb.result(Caller::Anonymous, &sel, t(AFTER)).unwrap();
    assert_eq!(result["result"]["ballotsCounted"], 2);
    assert_eq!(
        result["result"]["questions"][0]["choice"],
        json!({ "ana": 1, "ben": 0, "cai": 1 })
    );
    // The board holds the opened ballot at the cast's leaf.
    let board = run
        .bb
        .board_read(
            Caller::Anonymous,
            &run.with(json!({ "from": 0, "limit": 100 })),
            t(AFTER),
        )
        .unwrap();
    let unsealed: Vec<&Value> = board["entries"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|e| e["entry"]["kind"] == "unsealed")
        .collect();
    assert_eq!(unsealed.len(), 2);
    assert!(
        unsealed
            .iter()
            .any(|e| e["entry"]["leafIndex"] == r["leafIndex"] && e["entry"]["ballot"] == ballot)
    );
}
/// The body of a sealed ballot may have as many characters as the specification admits: the board
/// holds it, gives it back, reads it again after a restart and opens it. One more is refused.
#[test]
fn vot_063_the_longest_sealed_ballot_is_held_and_opened() {
    const LONGEST: usize = 131_072;
    // What takes that many characters, less the 16 bytes that sealing adds.
    const BALLOT: usize = 95_976 - 16;
    let mut manifest = manifest("sealed", "public");
    let questions = manifest["questions"].as_array_mut().unwrap();
    for i in 0..30 {
        questions.push(json!({ "key": format!("text-{i}"), "type": "text",
            "maxLength": 4096, "optional": true }));
    }
    let mut run = {
        let digest = manifest_digest(&manifest).unwrap();
        Run::registered(ElectionVersion::V0_4, manifest, digest)
    };
    run.ceremony();
    let mut ballot = run.ballot(Some("cai"), &["laser"]);
    let answers = ballot["answers"].as_array_mut().unwrap();
    for i in 0..30 {
        answers.push(json!({ "question": format!("text-{i}"), "text": "a" }));
    }
    let mut missing = BALLOT - serde_json_canonicalizer::to_vec(&ballot).unwrap().len();
    for answer in &mut ballot["answers"].as_array_mut().unwrap()[2..] {
        let more = missing.min(4_095);
        answer["text"] = json!("a".repeat(1 + more));
        missing -= more;
    }
    assert_eq!(missing, 0);

    let p = run.cast(300, ballot.clone());
    let body = p["cast"]["sealed"]["body"].as_str().unwrap().to_string();
    assert_eq!(body.len(), LONGEST);
    let mut longer = p.clone();
    longer["cast"]["sealed"]["body"] = json!(format!("{body}2"));
    assert!(run.bb.cast_encrypted(&longer, t(DURING)).is_err());

    run.bb.cast_encrypted(&p, t(DURING)).unwrap();
    run.restart();
    let read = run
        .bb
        .board_read(
            Caller::Anonymous,
            &run.with(json!({ "from": 0, "limit": 100 })),
            t(DURING),
        )
        .unwrap();
    assert!(
        read["entries"]
            .as_array()
            .unwrap()
            .iter()
            .any(|e| e["entry"]["cast"] == p["cast"])
    );
    run.decrypt(1);
    assert_eq!(run.decrypt(0)["phase"], "done");
    let board = run
        .bb
        .board_read(
            Caller::Anonymous,
            &run.with(json!({ "from": 0, "limit": 100 })),
            t(AFTER),
        )
        .unwrap();
    assert!(
        board["entries"]
            .as_array()
            .unwrap()
            .iter()
            .any(|e| e["entry"]["kind"] == "unsealed" && e["entry"]["ballot"] == ballot)
    );
}

#[test]
fn vot_062_casts_need_a_formed_key_and_the_elections_own_form() {
    let mut run = Run::new("sealed");
    // The ceremony never completes: at votingOpensAt it fails, and no cast is admitted.
    let ctx = run.election().trustee_context();
    let tk = run.trustees[0].transport.publish(&ctx, &mut run.rng);
    let p = request::<enrol::Payload>(
        TRUSTEES[0],
        run.with(json!({ "transportKey": wire::transport_key_value(&tk) })),
    );
    run.bb.trustees_enrol(TRUSTEES[0], &p, t(BEFORE)).unwrap();
    assert_eq!(run.status(DURING)["phase"], "failed");
    let fake = run.with(json!({ "cast": {
        "sealed": { "kem": { "a": "z11", "b": "z11" }, "body": "z11" },
        "tag": "z11", "attestation": "z11" } }));
    let err = run.bb.cast_encrypted(&fake, t(DURING)).unwrap_err();
    assert_eq!(err.local, "notOpen");
    // A trustee step after the ceremony failed is refused.
    let tk2 = run.trustees[1].transport.publish(&ctx, &mut run.rng);
    let p2 = request::<enrol::Payload>(
        TRUSTEES[1],
        run.with(json!({ "transportKey": wire::transport_key_value(&tk2) })),
    );
    assert_eq!(
        run.bb
            .trustees_enrol(TRUSTEES[1], &p2, t(DURING))
            .unwrap_err()
            .local,
        "notEnrolling"
    );

    // A well-formed encrypted form the election does not take — a tallied one at a sealed
    // election — is wrongLevel.
    let mut tallied = Run::new("talliedEncrypted");
    tallied.ceremony();
    let wrong = tallied.cast(900, tallied.ballot(Some("ana"), &[]));
    let mut run = Run::new("sealed");
    run.ceremony();
    assert_eq!(
        run.bb.cast_encrypted(&wrong, t(DURING)).unwrap_err().local,
        "wrongLevel"
    );
}

/// Every step of the ceremony is on the board as its trustee's own signed request (CONVENTIONS
/// §9.6), so a ballot box cannot take a trustee's place: a step whose proof nobody vouches for,
/// or that names another trustee than its signer, or a payload-only entry of the retired kinds,
/// is not the election's ceremony — and nothing formed from it is the election key.
#[test]
fn vot_062_a_trustee_step_counts_only_as_its_trustees_signed_request() {
    let mut run = Run::new("sealed");
    run.ceremony();
    let p = run.cast(500, run.ballot(Some("ana"), &[]));
    run.bb.cast_encrypted(&p, t(DURING)).unwrap();
    run.decrypt(0);
    run.decrypt(1);
    assert_eq!(run.certify(|_| {}), Ok(1));

    let steps: Vec<Value> = run
        .entries()
        .into_iter()
        .filter(|e| e["kind"].is_string())
        .collect();
    assert!(
        steps
            .iter()
            .all(|e| !vti_voting::steps::RETIRED_KINDS.contains(&e["kind"].as_str().unwrap())),
        "no payload-only trustee entry is appended"
    );
    let step = |e: &Value| e["kind"] == "trusteeStep";
    assert_eq!(
        steps.iter().filter(|e| step(e)).count(),
        9,
        "3 enrol, 3 deal, 3 confirm"
    );

    let ceremony = |f: AuditFailure| matches!(f, AuditFailure::CeremonyInvalid { .. });
    // A dealing the verifier does not vouch for — as a box-made dealing in trustee 2's name
    // would be — fails, before anything is decrypted.
    let is_deal_2 = |r: &Value| {
        r["issuer"] == TRUSTEES[1] && r["type"].as_str().unwrap().contains("/trustees/deal/")
    };
    let err = run.certify_proving(|_| {}, is_deal_2).unwrap_err();
    assert!(ceremony(err.clone()), "{err:?}");
    // A step proven for one trustee, at another trustee's index.
    let err = run
        .certify(|entries| {
            let e = entries
                .iter_mut()
                .find(|e| e["kind"] == "trusteeStep" && e["request"]["issuer"] == TRUSTEES[1])
                .unwrap();
            e["request"]["issuer"] = json!(TRUSTEES[0]);
        })
        .unwrap_err();
    assert!(ceremony(err.clone()), "{err:?}");
    // The retired payload-only form carries no proof, and is refused outright.
    let err = run
        .certify(|entries| {
            let e = entries
                .iter_mut()
                .find(|e| e["kind"] == "trusteeStep")
                .unwrap();
            *e = json!({ "kind": "transportKey",
                         "transportKey": e["request"]["payload"]["transportKey"].clone() });
        })
        .unwrap_err();
    assert!(ceremony(err.clone()), "{err:?}");

    // The key a community shows its voters is formed from the proven steps alone.
    let entries = run.entries();
    let status = run.status(AFTER);
    let key = vti_voting::audit::election_key(
        &run.rules,
        &run.manifest,
        COMMUNITY,
        &entries,
        &proven(&entries, |_| false),
    )
    .unwrap();
    assert_eq!(key.as_ref(), Some(&status["electionKey"]));
    assert!(
        vti_voting::audit::election_key(
            &run.rules,
            &run.manifest,
            COMMUNITY,
            &entries,
            &proven(&entries, is_deal_2)
        )
        .is_err()
    );
    // Before the key forms there is none to show.
    let before: Vec<Value> = entries
        .iter()
        .take_while(|e| e["kind"] != "electionKey")
        .cloned()
        .collect();
    assert_eq!(
        vti_voting::audit::election_key(
            &run.rules,
            &run.manifest,
            COMMUNITY,
            &before,
            &proven(&before, |_| false)
        ),
        Ok(None)
    );
}

/// A ballot copied into another cast is not a vote (CONVENTIONS §9.3 – 9.5): its ciphertexts are
/// already on the board under another tag, and its proofs, or its seal, hold only under the tag it
/// was made for. Without this a voter could re-cast a target's encrypted ballot verbatim and read
/// the target's vote off the totals (Cortier–Smyth).
#[test]
fn vot_064_a_copied_ballot_is_not_a_vote() {
    for (level, field) in [("talliedEncrypted", "encrypted"), ("sealed", "sealed")] {
        let mut run = Run::new(level);
        run.ceremony();
        let victim = run.cast(600, run.ballot(Some("ana"), &["kiln"]));
        run.bb.cast_encrypted(&victim, t(DURING)).unwrap();
        let form = victim["cast"][field].clone();
        let form = if field == "sealed" {
            EncryptedForm::Sealed(form)
        } else {
            EncryptedForm::Encrypted(form)
        };
        let copied = run.recast(601, form);
        assert_eq!(
            run.bb.cast_encrypted(&copied, t(DURING)).unwrap_err().local,
            "ballotInvalid",
            "{level}"
        );
    }
}

/// A board is the election's lifecycle in order (CONVENTIONS §3.9): a cast moved after the close
/// does not certify, however well every entry verifies on its own.
#[test]
fn vot_071_a_board_out_of_the_elections_order_does_not_certify() {
    let mut run = Run::new("sealed");
    run.ceremony();
    let p = run.cast(700, run.ballot(Some("ben"), &[]));
    run.bb.cast_encrypted(&p, t(DURING)).unwrap();
    run.decrypt(0);
    run.decrypt(1);
    assert_eq!(run.certify(|_| {}), Ok(1));
    let err = run
        .certify(|entries| {
            let cast = entries
                .iter()
                .position(|e| e["kind"] == "encryptedCast")
                .unwrap();
            let closed = entries.iter().position(|e| e["kind"] == "closed").unwrap();
            let moved = entries.remove(cast);
            entries.insert(closed, moved);
        })
        .unwrap_err();
    assert!(matches!(err, AuditFailure::OrderInvalid { .. }), "{err:?}");
}

/// A ballot box that stopped between the last partial and the result finishes the decryption when
/// it restarts, as the step cut short would have — never stuck closed without a result.
#[test]
fn vot_063_a_restart_finishes_a_decryption_cut_short() {
    let mut run = Run::new("sealed");
    run.ceremony();
    let p = run.cast(800, run.ballot(Some("cai"), &["laser"]));
    run.bb.cast_encrypted(&p, t(DURING)).unwrap();
    run.decrypt(0);
    run.decrypt(1);
    let sel = run.sel();
    let result = run.bb.result(Caller::Anonymous, &sel, t(AFTER)).unwrap();
    let mut contents = run.journal.contents();
    for r in &mut contents {
        while let Some(last) = r.entries.last() {
            let v: Value = serde_json::from_slice(last).unwrap();
            if v["kind"] == "partials" {
                break;
            }
            r.entries.pop();
        }
    }
    let mut restored = BallotBox::restore(BOX, Arc::new(NoJournal), contents).unwrap();
    let again = restored.result(Caller::Anonymous, &sel, t(AFTER)).unwrap();
    assert_eq!(again["result"]["questions"], result["result"]["questions"]);
    assert_eq!(again["result"]["ballotsCounted"], 1);
}

/// Restart from the journal with its board's last `lost` entries cut off, as a crash would.
fn restart_without(run: &mut Run, lost: usize) {
    let mut contents = run.journal.contents();
    let r = &mut contents[0];
    r.entries.truncate(r.entries.len() - lost);
    run.bb = BallotBox::restore(BOX, Arc::new(NoJournal), contents).unwrap();
}

/// VTI-VOT-041 at the encrypted levels: a crash or a failed write between a replacing cast and
/// its `replaced` entry leaves a board that still certifies.
#[test]
fn vot_041_an_encrypted_revote_and_its_replacement_are_one_write() {
    for level in ["sealed", "talliedEncrypted"] {
        let mut run = Run::new(level);
        run.ceremony();
        // The same seed is the same voter, under the same ticket and tag.
        let p = run.cast(500, run.ballot(Some("ana"), &["kiln"]));
        run.bb.cast_encrypted(&p, t(DURING)).unwrap();
        let before = run.journal.contents()[0].entries.len();
        let second = run.cast(500, run.ballot(Some("ben"), &[]));

        run.journal.refuse(Some("replaced"));
        let f = run.bb.cast_encrypted(&second, t(DURING)).unwrap_err();
        assert_eq!(f.local, "internalError");
        assert_eq!(run.journal.contents()[0].entries.len(), before);
        run.journal.refuse(None);
        let receipt = run.bb.cast_encrypted(&second, t(DURING)).unwrap();
        assert_eq!(receipt["outcome"], "replaced");

        restart_without(&mut run, 1);
        assert!(run.bb.uncertifiable().is_empty());
        let again = run.bb.cast_encrypted(&second, t(DURING)).unwrap();
        assert_eq!(again["receiptToken"], receipt["receiptToken"]);
        run.decrypt(0);
        run.decrypt(1);
        assert_eq!(run.certify(|_| {}), Ok(1), "{level}");
    }
}

/// The step that forms the election key and the key's own entry are one write: a failed one
/// leaves the ceremony where it was, so the trustee's retry is appended rather than answered as
/// a repeat, and a crash between the two is mended on restore.
#[test]
fn vot_062_the_step_that_forms_the_key_and_the_key_are_one_write() {
    let mut run = Run::new("sealed");
    run.ceremony_interrupted(true);
    let key = |run: &mut Run| run.entries_at(BEFORE).pop().unwrap()["kind"] == "electionKey";
    assert!(key(&mut run));

    restart_without(&mut run, 1);
    assert!(key(&mut run), "the restart enters the key");
    let p = run.cast(510, run.ballot(Some("ana"), &["kiln"]));
    run.bb.cast_encrypted(&p, t(DURING)).unwrap();
    run.decrypt(0);
    run.decrypt(1);
    assert_eq!(run.certify(|_| {}), Ok(1));
}

/// A trustee's partials whose write fails are not held: the trustee's retry is appended.
#[test]
fn vot_063_partials_whose_write_fails_are_not_held() {
    let mut run = Run::new("sealed");
    run.ceremony();
    let p = run.cast(520, run.ballot(Some("ana"), &["kiln"]));
    run.bb.cast_encrypted(&p, t(DURING)).unwrap();
    run.authorize();
    run.journal.refuse(Some("partials"));
    assert_eq!(run.try_decrypt(0).unwrap_err().local, "internalError");
    assert!(
        run.status(AFTER)["decrypted"]
            .as_array()
            .unwrap()
            .is_empty()
    );
    run.journal.refuse(None);
    run.decrypt(0);
    run.decrypt(1);
    assert_eq!(run.certify(|_| {}), Ok(1));
}

/// Under `voting/election/register/0.5` the ceremony runs on the projection's digest
/// (CONVENTIONS §9.2, §10.1) and is answered as it stands, while the board is published by the hour
/// (§10.4). With fewer ballots than the text threshold nothing of it is ever decrypted.
#[test]
fn vot_065_a_0_5_election_with_texts_forms_its_key_and_is_withheld_below_the_threshold() {
    let mut r = Run::with_texts_under_0_5();
    // A trustee that took the whole manifest's digest proves its key for another election.
    let whole = manifest_digest(&r.manifest).unwrap();
    let id = ElectionId::new("board-2027").unwrap();
    let ctx = Election::new(COMMUNITY, id, whole)
        .unwrap()
        .trustee_context();
    let tk = TransportSecret::generate(1, &mut StdRng::seed_from_u64(1))
        .publish(&ctx, &mut StdRng::seed_from_u64(1));
    let p = request::<enrol::Payload>(
        TRUSTEES[0],
        r.with(json!({ "transportKey": wire::transport_key_value(&tk) })),
    );
    let f = r.bb.trustees_enrol(TRUSTEES[0], &p, t(BEFORE)).unwrap_err();
    assert_eq!(f.local, "transportKeyInvalid");

    r.ceremony();
    let size = |r: &mut Run, now: &str| {
        let sel = r.sel();
        r.bb.board_head(Caller::Anonymous, &sel, t(now)).unwrap()["head"]["treeSize"].clone()
    };
    assert_eq!(size(&mut r, "2026-11-02T00:59:59Z"), 0);
    // Nine steps and the key.
    assert_eq!(size(&mut r, "2026-11-02T01:00:00Z"), 10);

    // The key formed is the one a restored box holds.
    r.bb = BallotBox::restore(BOX, r.journal.clone(), r.journal.contents()).unwrap();
    assert_eq!(r.status(BEFORE)["phase"], "keyed");

    let mut ballot = r.ballot(Some("ana"), &["kiln"]);
    let answers = ballot["answers"].as_array_mut().unwrap();
    answers.push(json!({ "question": "why", "text": "Longer hours" }));
    let first = r.cast(100, ballot.clone());
    let a = r.bb.cast_encrypted(&first, t(DURING)).unwrap();
    let second = r.cast(101, ballot);
    r.bb.cast_encrypted(&second, t(DURING)).unwrap();
    // A resend says no more of the board than the receipt did (CONVENTIONS §10.4).
    let b = r.bb.cast_encrypted(&first, t(DURING)).unwrap();
    assert_eq!(b["head"], a["head"]);
    r.restart();
    let b = r.bb.cast_encrypted(&first, t(DURING)).unwrap();
    assert_eq!(b["head"], a["head"]);

    let sel = r.sel();
    r.bb.close(COMMUNITY, &sel, t("2026-11-04T01:00:00Z"))
        .unwrap();
    assert_eq!(r.authorize_none().unwrap_err().local, "belowCrowdFloor");
    assert_eq!(r.count(500).unwrap()["election"]["state"], "closed");
    for _ in 0..2 {
        assert_eq!(r.authorize_none().unwrap_err().local, "belowTextThreshold");
        let f = r.decrypt_unasked();
        assert_eq!(f.local, "notDecrypting");
        assert!(f.reason.contains("text release threshold"), "{}", f.reason);
        let f = r.bb.result(Caller::Anonymous, &sel, t(AFTER)).unwrap_err();
        assert_eq!(f.local, "notTallied");
        assert_eq!(r.bb.load(COMMUNITY).unfinished, 0);
        r.restart();
    }
}

/// A request's type may end in `#request` (framework SPEC §4.4.1). A trustee's step sent so is
/// entered as received, and the election is still there after a restart.
#[test]
fn a_step_whose_type_has_its_fragment_is_restored() {
    let mut r = Run::new("sealed");
    let ctx = r.election().trustee_context();
    let tk = r.trustees[0].transport.publish(&ctx, &mut r.rng);
    let mut p = request::<enrol::Payload>(
        TRUSTEES[0],
        r.with(json!({ "transportKey": wire::transport_key_value(&tk) })),
    );
    p["type"] = json!(format!("{}#request", p["type"].as_str().unwrap()));
    r.bb.trustees_enrol(TRUSTEES[0], &p, t(BEFORE)).unwrap();
    let before = r.status(BEFORE);
    assert_eq!(before["steps"], json!([p]));
    r.restart();
    assert_eq!(r.status(BEFORE)["steps"], before["steps"]);
}

/// The last entries of the board on disk.
fn last_kinds(r: &Run, n: usize) -> Vec<String> {
    let entries = &r.journal.contents()[0].entries;
    entries[entries.len() - n..]
        .iter()
        .map(|e| {
            serde_json::from_slice::<Value>(e).unwrap()["kind"]
                .as_str()
                .unwrap()
                .to_string()
        })
        .collect()
}

/// VTI-VOT-066: no decryption is authorized, nor a partial taken, before the community's ticket
/// count is on the board and reaches the floor. The election then runs as any encrypted one.
#[test]
fn vot_066_a_0_5_election_is_decrypted_only_once_its_ticket_count_allows_it() {
    for secrecy in ["sealed", "talliedEncrypted"] {
        for tickets in [9, 10] {
            let mut r = Run::under_0_5(secrecy);
            r.ceremony();
            for seed in 0..2 {
                let p = r.cast(100 + seed, r.ballot(Some("ana"), &["kiln"]));
                r.bb.cast_encrypted(&p, t(DURING)).unwrap();
            }
            for _ in 0..2 {
                assert_eq!(r.authorize_none().unwrap_err().local, "belowCrowdFloor");
                let f = r.decrypt_unasked();
                assert_eq!(f.local, "notDecrypting");
                assert!(f.reason.contains("has not stated"), "{}", f.reason);
                r.restart();
            }
            assert_eq!(last_kinds(&r, 1), ["closed"]);
            r.count(tickets).unwrap();
            r.restart();
            // A trustee's VTA is shown the count it has to check itself.
            let sel = r.sel();
            let who = Caller::Did(TRUSTEES[0]);
            let status =
                r.bb.trustees_status_at(TaskVersion::V0_5, who, &sel, t(AFTER))
                    .unwrap();
            assert_eq!(
                status["ticketCount"]["payload"]["ticketsIssued"],
                json!(tickets)
            );
            // Never without it: 0.1, which cannot carry it, says which version can.
            let f = r.bb.trustees_status(who, &sel, t(AFTER)).unwrap_err();
            assert_eq!((f.local, f.standard), ("unsupportedVersion", true));
            assert!(f.reason.contains("voting/trustees/status/0.2"));
            if tickets == 9 {
                assert_eq!(r.authorize_none().unwrap_err().local, "belowCrowdFloor");
                assert_eq!(r.decrypt_unasked().local, "notDecrypting");
                assert_eq!(last_kinds(&r, 1), ["ticketCount"]);
                continue;
            }
            r.authorize();
            r.decrypt(0);
            r.restart();
            // The result fails to be written: what was unsealed is not entered twice.
            r.journal.refuse(Some("result"));
            assert_eq!(r.try_decrypt(1).unwrap_err().local, "internalError");
            r.journal.refuse(None);
            let result = r.bb.result(Caller::Anonymous, &sel, t(AFTER)).unwrap();
            assert_eq!(result["result"]["ballotsCounted"], 2);
            assert_eq!(result["result"]["questions"][0]["choice"]["ana"], 2);
            let want: &[&str] = if secrecy == "sealed" {
                &["partials", "partials", "unsealed", "unsealed", "result"]
            } else {
                &["partials", "partials", "result"]
            };
            assert_eq!(last_kinds(&r, want.len()), want);
            r.restart();
            assert_eq!(
                r.bb.result(Caller::Anonymous, &sel, t(AFTER)).unwrap(),
                result
            );
        }
    }
}

/// With no casts there is nothing to decrypt, and the result still waits for the count. It is the
/// board's last entry: an authorization that comes after it adds nothing.
#[test]
fn vot_066_an_encrypted_0_5_election_without_casts_is_tallied_once_counted() {
    let mut r = Run::under_0_5("sealed");
    r.ceremony();
    let sel = r.sel();
    let f = r.bb.result(Caller::Anonymous, &sel, t(AFTER)).unwrap_err();
    assert_eq!(f.local, "notTallied");
    assert_eq!(last_kinds(&r, 1), ["closed"]);
    r.count(10).unwrap();
    assert_eq!(last_kinds(&r, 2), ["ticketCount", "result"]);
    let _ = r.authorize_none();
    assert_eq!(last_kinds(&r, 2), ["ticketCount", "result"]);
    r.restart();
}

// The audit under `voting/election/register/0.5`; `audit_0_5.rs` has the open level, and the rules
// both share.

impl Run {
    /// Where the board `tamper` makes of this one stands, signed again by a ballot box that made
    /// every head fit. `refuse` names the requests whose proof does not verify.
    fn judge(
        &mut self,
        issued: u64,
        tamper: impl Fn(&mut Vec<Value>),
        refuse: impl Fn(&Value) -> bool,
    ) -> Result<Outcome, AuditFailure> {
        let mut entries = self.entries();
        tamper(&mut entries);
        let root = |entries: &[Value], size: usize| {
            let mut b = vti_voting::board::Board::new();
            for e in entries {
                b.append(&serde_json_canonicalizer::to_vec(e).unwrap());
            }
            b.root(size).unwrap()
        };
        let last = entries.iter().rposition(|e| e["kind"] == "result");
        if let Some(i) = last {
            let r = digest_multibase(&root(&entries, i));
            entries[i]["result"]["head"]["treeSize"] = json!(i);
            entries[i]["result"]["head"]["rootHash"] = json!(r);
        }
        let result = last.map(|i| entries[i]["result"].clone());
        outcome(Evidence {
            rules: self.rules,
            manifest: &self.manifest,
            params: &self.reg.params(&self.election()),
            entries: &entries,
            head: HeadRef {
                tree_size: entries.len() as u64,
                root: root(&entries, entries.len()),
            },
            checkpoints: &[],
            result: result.as_ref(),
            tickets_issued: Some(issued),
            proven: &proven(&entries, refuse),
        })
    }

    fn stands(&mut self, issued: u64) -> Outcome {
        self.judge(issued, |_| {}, |_| false).unwrap()
    }

    #[track_caller]
    fn refused(&mut self, tamper: impl Fn(&mut Vec<Value>)) -> AuditFailure {
        self.judge(10, tamper, |_| false).unwrap_err()
    }
}

fn index(entries: &[Value], kind: &str) -> usize {
    entries.iter().position(|e| e["kind"] == kind).unwrap()
}

/// Two voters, one of whom changed their vote, and a count of `tickets`.
fn voted_under_0_5(secrecy: &str, tickets: u64) -> Run {
    let mut r = Run::under_0_5(secrecy);
    r.ceremony();
    for (seed, chair) in [(100, "ana"), (101, "ben"), (100, "cai")] {
        let p = r.cast(seed, r.ballot(Some(chair), &["kiln"]));
        r.bb.cast_encrypted(&p, t(DURING)).unwrap();
    }
    r.count(tickets).unwrap();
    r
}

#[test]
fn vot_066_an_audit_tells_each_end_of_an_encrypted_election_apart() {
    for secrecy in ["sealed", "talliedEncrypted"] {
        let mut r = voted_under_0_5(secrecy, 10);
        assert_eq!(r.stands(10), Outcome::AwaitingDecryption);
        r.authorize();
        assert_eq!(r.stands(10), Outcome::AwaitingDecryption);
        r.decrypt(0);
        assert_eq!(r.stands(10), Outcome::AwaitingDecryption);
        r.decrypt(1);
        let Outcome::Tallied(v) = r.stands(10) else {
            panic!("{secrecy}: not tallied")
        };
        assert_eq!(v.ballots_counted, 2);
        let chair = json!({ "ana": 0, "ben": 1, "cai": 1 });
        assert_eq!(v.questions[0]["choice"], chair);
        assert_eq!(r.certify(|_| {}), Ok(2));

        let mut r = voted_under_0_5(secrecy, 9);
        let below = Withheld::BelowCrowdFloor {
            issued: 9,
            floor: 10,
        };
        assert_eq!(r.stands(9), Outcome::WithheldForGood(below));
    }

    let mut r = Run::under_0_5("sealed");
    r.ceremony();
    assert_eq!(r.stands(10), Outcome::AwaitingCount);
    r.count(10).unwrap();
    assert!(matches!(r.stands(10), Outcome::Tallied(v) if v.ballots_counted == 0));

    let mut r = Run::under_0_5("sealed");
    r.ceremony();
    let p = r.with(json!({ "reason": "Withdrawn." }));
    r.bb.cancel(COMMUNITY, &p, t(DURING)).unwrap();
    assert_eq!(r.stands(10), Outcome::Cancelled);

    // No key, so no casts: neither a result nor a wait for one.
    let mut r = Run::under_0_5("sealed");
    r.count(10).unwrap();
    assert_eq!(r.stands(10), Outcome::KeyNeverFormed);

    let mut r = Run::with_texts_under_0_5();
    r.ceremony();
    let mut ballot = r.ballot(Some("ana"), &[]);
    let why = json!({ "question": "why", "text": "Longer hours" });
    ballot["answers"].as_array_mut().unwrap().push(why);
    let p = r.cast(100, ballot);
    r.bb.cast_encrypted(&p, t(DURING)).unwrap();
    r.count(10).unwrap();
    let below = Withheld::BelowTextThreshold {
        tags: 1,
        threshold: 10,
    };
    assert_eq!(r.stands(10), Outcome::WithheldForGood(below));
}

#[test]
fn vot_066_an_encrypted_board_that_decrypts_what_it_may_not_is_refused() {
    let mut r = voted_under_0_5("sealed", 10);
    r.decrypt(0);
    r.decrypt(1);
    let whole = r.entries();
    let count = index(&whole, "ticketCount");
    assert_eq!(whole[count + 1]["kind"], "decryptionAuthorized");

    // Decrypted without a count, before it, and after one below the floor, however far it went.
    for (keep, what) in [(1, "decryptionAuthorized"), (2, "partials"), (9, "result")] {
        let why = r.refused(|e| {
            e.remove(count);
            e.truncate(count + keep);
        });
        let gone = matches!(why, AuditFailure::TicketCountInvalid { index: None, .. });
        assert!(gone, "{what}: {why:?}");
        let why = r
            .judge(
                9,
                |e| {
                    e[count]["request"]["payload"]["ticketsIssued"] = json!(9);
                    e.truncate(count + 1 + keep);
                },
                |_| false,
            )
            .unwrap_err();
        let at = count as u64;
        assert!(
            matches!(why, AuditFailure::TicketCountInvalid { index: Some(i), .. } if i == at),
            "{what}: {why:?}"
        );
        assert!(why.to_string().contains("below the crowd floor"));
    }
    let why = r.refused(|e| e.swap(count, count + 1));
    let gone = matches!(why, AuditFailure::TicketCountInvalid { index: None, .. });
    assert!(gone, "{why:?}");
    // The count's proof does not verify; nor, then, the authorization's.
    for kind in ["election/ticket-count", "trustees/authorize"] {
        let not_theirs = |q: &Value| q["type"].as_str().unwrap().contains(kind);
        let why = r.judge(10, |_| {}, not_theirs).unwrap_err();
        let right = match kind {
            "trustees/authorize" => matches!(why, AuditFailure::CeremonyInvalid { .. }),
            _ => matches!(why, AuditFailure::TicketCountInvalid { index: Some(_), .. }),
        };
        assert!(right, "{kind}: {why:?}");
    }
    // An authorization is a decryption's first step: partials do not do without one.
    let why = r.refused(|e| {
        e.remove(count + 1);
    });
    assert!(why.to_string().contains("did not authorize"), "{why:?}");
}

#[test]
fn vot_070_an_encrypted_board_holds_each_entry_once_and_no_other() {
    let mut r = voted_under_0_5("sealed", 10);
    r.decrypt(0);
    r.decrypt(1);
    let whole = r.entries();
    let at = |kind: &str| index(&whole, kind);
    let (step, key, partials, opened) = (0, at("electionKey"), at("partials"), at("unsealed"));
    let replaced = at("replaced");
    let mut says = |tamper: &dyn Fn(&mut Vec<Value>), why: &str| {
        let got = r.refused(tamper);
        assert!(got.to_string().contains(why), "{got:?}");
    };
    says(
        &|e| e.insert(step, e[step].clone()),
        "step already on the board",
    );
    says(
        &|e| e.insert(partials, e[partials].clone()),
        "partials already on the board",
    );
    says(&|e| e.insert(opened, e[opened].clone()), "opened twice");
    says(
        &|e| {
            e.remove(key);
        },
        "without the entry of the key",
    );
    says(&|e| e.swap(key, key + 1), "after voting opened");
    says(
        &|e| e.swap(opened - 1, opened),
        "before its trustees decrypted",
    );
    // The vote that was replaced, which nobody may see.
    let earlier = whole[replaced]["replaces"].clone();
    says(
        &|e| {
            let mut told = e[opened].clone();
            told["leafIndex"] = earlier.clone();
            e.insert(opened, told);
        },
        "not a counted cast",
    );
    says(
        &|e| {
            e.remove(opened);
        },
        "not what its partials give",
    );
    says(
        &|e| {
            let leaf = e[opened]["leafIndex"].clone();
            e[opened] = json!({ "kind": "spoiled", "leafIndex": leaf });
        },
        "not what its partials give",
    );
    // An opened ballot under the name of one that did not open.
    says(
        &|e| e[opened]["kind"] = json!("spoiled"),
        "does not read as a spoiled entry",
    );
    let other = json!({ "kind": "committedCast", "tag": whole[key + 2]["cast"]["tag"],
                        "commitment": digest_multibase(&[7; 32]) });
    says(
        &|e| e.insert(key + 2, other.clone()),
        "on an encrypted board",
    );
    says(
        &|e| {
            let last = e.last_mut().unwrap();
            last["result"]["questions"][0]["choice"]["ben"] = json!(2);
        },
        "totals differ",
    );
    says(
        &|e| {
            e.pop();
        },
        "records no result",
    );
    // One trustee short, and a result all the same.
    says(
        &|e| {
            e.drain(partials + 1..e.len() - 1);
        },
        "no complete decryption",
    );
    // A partial of another target's.
    says(
        &|e| {
            let d = e[partials]["partials"][1]["d"].clone();
            e[partials]["partials"][0]["d"] = d;
        },
        "does not hold",
    );

    // A tallied-encrypted election opens no ballot.
    let mut r = voted_under_0_5("talliedEncrypted", 10);
    r.decrypt(0);
    r.decrypt(1);
    let ballot = whole[opened].clone();
    let why = r.refused(|e| e.insert(e.len() - 1, ballot.clone()));
    assert!(why.to_string().contains("never sealed"), "{why:?}");
}

/// The community authorizes no decryption the ticket count does not allow, and is not led to by
/// reading the board as an earlier election's.
#[test]
fn vot_066_there_is_no_decryption_to_authorize_before_the_count_allows_it() {
    fn asked(r: &mut Run, rules: RuleSet, vouched: bool) -> Result<bool, AuditFailure> {
        let entries = r.entries();
        let counted = |q: &Value| q["type"].as_str().unwrap().contains("ticket-count");
        vti_voting::audit::decryption(
            &rules,
            &r.manifest,
            &r.reg.params(&r.election()),
            &entries,
            &proven(&entries, |q| !vouched && counted(q)),
        )
        .map(|c| c.is_some())
    }
    let mut r = Run::under_0_5("sealed");
    r.ceremony();
    let p = r.cast(100, r.ballot(Some("ana"), &["kiln"]));
    r.bb.cast_encrypted(&p, t(DURING)).unwrap();
    let rules = r.rules;
    assert_eq!(asked(&mut r, rules, true), Ok(false));
    r.count(10).unwrap();
    assert_eq!(asked(&mut r, rules, true), Ok(true));
    let why = asked(&mut r, rules, false).unwrap_err();
    assert!(matches!(why, AuditFailure::TicketCountInvalid { .. }));
    let why = asked(&mut r, RuleSet::Earlier, true).unwrap_err();
    assert!(why.to_string().contains("register/0.5"), "{why:?}");
    let mut r = voted_under_0_5("sealed", 9);
    assert_eq!(asked(&mut r, rules, true), Ok(false));

    // The key of an election with texts is formed under its projection's digest.
    let mut r = Run::with_texts_under_0_5();
    r.ceremony();
    let entries = r.entries();
    let key = |rules: &RuleSet| {
        let proven = proven(&entries, |_| false);
        vti_voting::audit::election_key(rules, &r.manifest, COMMUNITY, &entries, &proven)
    };
    assert!(matches!(key(&r.rules), Ok(Some(_))));
    assert!(key(&RuleSet::Earlier).is_err());
}
