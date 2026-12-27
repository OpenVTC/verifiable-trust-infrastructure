//! The sealed and tallied-encrypted levels (CONVENTIONS §9): the trustees' tasks, the encrypted
//! cast, and the decryption that ends in the result.
//!
//! Every step a trustee takes is a board entry — its signed request, as received (`trusteeStep`,
//! [`crate::steps`]) — and replaying the board re-runs it through the same [`Ceremony`], so the
//! ceremony is rebuilt the way the open levels' tag record is.

use std::collections::{BTreeMap, BTreeSet};

use vti_specs::voting::{
    ballot::cast_encrypted::v0_1 as cast_encrypted,
    trustees::{
        authorize::v0_1 as authorize, confirm::v0_1 as confirm, deal::v0_1 as deal,
        decrypt::v0_1 as decrypt, decrypt::v0_2 as decrypt_v0_2, enrol::v0_1 as enrol,
        justify::v0_1 as justify, status::v0_1 as status, status::v0_2 as status_v0_2,
    },
};

use super::*;
use crate::{
    ceremony::{CeremonyError, Phase, Step},
    steps,
    trustees::{
        EncryptedQuestion, Sealed, admitted_counts, cast_ctx, open_with, question_ctx,
        tally as read_total, total, verify_vote,
    },
    wire,
};

/// A counted encrypted cast's ballot, as the board holds it.
#[derive(Debug, Clone)]
pub(super) enum Encrypted {
    Sealed(Box<Sealed>),
    /// One encrypted question per manifest question, in its order.
    Tallied(Vec<EncryptedQuestion>),
}

impl From<CeremonyError> for Failure {
    fn from(e: CeremonyError) -> Self {
        let reason = e.to_string();
        let local = match e {
            CeremonyError::NotEnrolling => "notEnrolling",
            CeremonyError::AlreadyEnrolled => "alreadyEnrolled",
            CeremonyError::TransportKeyInvalid => "transportKeyInvalid",
            CeremonyError::NotDealing => "notDealing",
            CeremonyError::AlreadyDealt => "alreadyDealt",
            CeremonyError::DealingInvalid(_) => "dealingInvalid",
            CeremonyError::NotConfirming => "notConfirming",
            CeremonyError::AlreadyConfirmed => "alreadyConfirmed",
            CeremonyError::NoComplaint => "noComplaint",
            CeremonyError::ShareInvalid => "shareInvalid",
            CeremonyError::NotDecrypting => "notDecrypting",
            CeremonyError::PartialInvalid(_) => "partialInvalid",
            _ => return Self::malformed(reason),
        };
        Self::task(local, reason)
    }
}

fn wire_failure(e: crate::trustees::TrusteeError) -> Failure {
    Failure::malformed(e.to_string())
}

fn index(v: &Value) -> Result<u32, Failure> {
    v.as_u64()
        .and_then(|n| u32::try_from(n).ok())
        .ok_or_else(|| Failure::malformed("a trustee index"))
}

impl ElectionRecord {
    /// VTI-VOT-062: only the trustee the manifest names at `index` acts as it.
    fn require_trustee(&self, signer: &str, index: u32) -> Result<(), Failure> {
        let named = self
            .manifest
            .trustees
            .as_ref()
            .and_then(|t| t.dids.get(index.checked_sub(1)? as usize));
        if named.is_some_and(|d| d.as_str() == signer) {
            Ok(())
        } else {
            Err(Failure::denied())
        }
    }

    /// Whether the proven caller is one of the manifest's trustees.
    pub(super) fn is_trustee(&self, caller: Caller<'_>) -> bool {
        let Caller::Did(did) = caller else {
            return false;
        };
        self.manifest
            .trustees
            .as_ref()
            .is_some_and(|t| t.dids.iter().any(|d| d.as_str() == did))
    }

    fn trustee_dids(&self) -> Vec<String> {
        self.manifest
            .trustees
            .as_ref()
            .map(|t| t.dids.iter().map(|d| d.to_string()).collect())
            .unwrap_or_default()
    }

    fn step_election<'a>(&'a self, trustees: &'a [&'a str]) -> steps::Election<'a> {
        steps::Election {
            community: &self.community,
            election_id: self.id(),
            trustees,
        }
    }

    fn ceremony_or(&mut self, not_now: &'static str) -> Result<&mut Ceremony, Failure> {
        self.ceremony
            .as_mut()
            .ok_or_else(|| Failure::task(not_now, "an open election has no trustees"))
    }

    /// Take a trustee's step: `take` runs it through the ceremony, and its signed request goes on
    /// the board as received (CONVENTIONS §9.6), with the election key when the step forms it.
    /// The ceremony moves only once both are journalled: a step it held that the board does not
    /// would be answered as a repeat ever after, and never appended.
    fn trustee_step(
        &mut self,
        not_now: &'static str,
        request: &Value,
        take: impl FnOnce(&mut Ceremony) -> Result<Step, CeremonyError>,
    ) -> Result<(), Failure> {
        let mut next = self.ceremony_or(not_now)?.clone();
        if take(&mut next)? != Step::Accepted {
            return Ok(());
        }
        let mut entries = vec![steps::entry(request)];
        entries.extend(next.key().map(key_entry));
        self.append_all(&entries)?;
        self.key_entered = next.key().is_some();
        self.ceremony = Some(next);
        self.steps.push(request.clone());
        Ok(())
    }

    /// Finish what a crash cut short, as the step itself would have: a replacing cast without
    /// its `replaced` entry, a key formed but not entered, a close or a last partial without the
    /// result. Nothing when the board ends whole.
    pub(super) fn resume(&mut self) -> Result<(), Failure> {
        if let Some((_, entry)) = self.owed.take() {
            self.append(&entry)?;
        }
        // Once voting has opened the key has no place on the board any more (CONVENTIONS §3.9).
        if self.state < State::Voting {
            self.enter_key()?;
        }
        if !self.rules.is_earlier() {
            // The rest waits for the first request, whose clock dates the result: `advance`
            // discloses before anything is answered. A deletion needs no clock.
            return self.forget_secrets();
        }
        if self.state != State::Closed || self.result.is_some() {
            return Ok(());
        }
        let at = self
            .closing
            .as_ref()
            .and_then(|(_, at)| affinidi_time::parse_rfc3339(at).ok())
            .unwrap_or_else(SystemTime::now);
        self.disclose(at)
    }

    /// Append the election key, once it has formed and unless the board has it.
    fn enter_key(&mut self) -> Result<(), Failure> {
        let formed = self.ceremony.as_ref().and_then(|c| c.key()).map(key_entry);
        if let Some(entry) = formed
            && !self.key_entered
        {
            self.append(&entry)?;
            self.key_entered = true;
        }
        Ok(())
    }

    /// `votingOpensAt`: the ceremony forms its key from whoever qualifies, or fails.
    pub(super) fn ceremony_deadline(&mut self) -> Result<(), Failure> {
        let Some(c) = &mut self.ceremony else {
            return Ok(());
        };
        c.deadline();
        self.enter_key()
    }

    /// Set up the decryption round, once the election may be disclosed and if the key formed. No
    /// board entry: the targets are a function of the board, so a replay sets it up at the entry
    /// that allowed it.
    pub(super) fn start_decryption(&mut self) {
        if self.decryption.is_some() || self.disclosable().is_err() {
            return;
        }
        let Some(key) = self.ceremony.as_ref().and_then(|c| c.key()).cloned() else {
            return;
        };
        let mut by_leaf: Vec<&(Admitted, Encrypted)> = self.encrypted.values().collect();
        by_leaf.sort_by_key(|(a, _)| a.leaf);
        let mut targets = Vec::new();
        if by_leaf.is_empty() {
            // No casts, nothing to decrypt: every total is zero (and the identity, which no wire
            // form carries).
        } else if self.manifest.secrecy == register::SecrecyLevel::Sealed {
            for (a, e) in &by_leaf {
                if let Encrypted::Sealed(s) = e {
                    targets.push((Target::Leaf(a.leaf), s.kem));
                }
            }
        } else {
            for (qi, q) in self.manifest.questions.iter().enumerate() {
                let (Some(qkey), opts) = (rules::key(q), rules::option_keys(q)) else {
                    continue;
                };
                for (oi, okey) in opts.iter().enumerate() {
                    let sum = total(by_leaf.iter().filter_map(|(_, e)| match e {
                        Encrypted::Tallied(qs) => {
                            qs.get(qi).and_then(|q| q.options.get(oi)).map(|o| o.0)
                        }
                        Encrypted::Sealed(_) => None,
                    }));
                    targets.push((
                        Target::Option {
                            question: qkey.to_string(),
                            option: (*okey).to_string(),
                        },
                        sum,
                    ));
                }
            }
        }
        self.decryption = Some(Decryption::new(key, self.ctx.clone(), targets));
    }

    /// Once `t` trustees have decrypted every target: open or read, append, tally.
    pub(super) fn finish_if_decrypted(&mut self, now: SystemTime) -> Result<(), Failure> {
        let Some(d) = &self.decryption else {
            return Ok(());
        };
        if self.state != State::Closed || !(d.complete() || d.targets().is_empty()) {
            return Ok(());
        }
        let plaintexts = if d.targets().is_empty() {
            Vec::new()
        } else {
            d.plaintexts()?
        };
        let n = self.encrypted.len() as u64;
        let questions = if self.manifest.secrecy == register::SecrecyLevel::Sealed {
            // Each sealed form opens only under the tag it was cast under (CONVENTIONS §9.4).
            let sealed: BTreeMap<u64, (Sealed, String)> = self
                .encrypted
                .iter()
                .filter_map(|(tag, (a, e))| match e {
                    Encrypted::Sealed(s) => Some((a.leaf, ((**s).clone(), tag.clone()))),
                    Encrypted::Tallied(_) => None,
                })
                .collect();
            let mut ballots = Vec::new();
            for (t, r_elem) in plaintexts {
                let Target::Leaf(leaf) = t else { continue };
                let Some((s, tag)) = sealed.get(&leaf) else {
                    continue;
                };
                if let Some(said) = self.settled.get(&leaf) {
                    if let Some(v) = said
                        && let Ok(b) = serde_json::from_value::<cast::Ballot>(v.clone())
                    {
                        ballots.push(b);
                    }
                    continue;
                }
                let opened = open_with(&r_elem, s, &cast_ctx(&self.ctx, tag))
                    .ok()
                    .and_then(|b| serde_json::from_slice::<Value>(&b).ok())
                    .and_then(|v| {
                        let b: cast::Ballot = serde_json::from_value(v.clone()).ok()?;
                        rules::check_ballot(&self.manifest, &self.digest, &b).ok()?;
                        Some((v, b))
                    });
                match opened {
                    Some((v, b)) => {
                        self.append(
                            &json!({ "kind": "unsealed", "leafIndex": leaf, "ballot": &v }),
                        )?;
                        self.settled.insert(leaf, Some(v));
                        ballots.push(b);
                    }
                    None => {
                        self.append(&json!({ "kind": "spoiled", "leafIndex": leaf }))?;
                        self.settled.insert(leaf, None);
                    }
                }
            }
            let (counted, questions) = tally::tally(&self.manifest, ballots.iter(), false)?;
            return self.publish(
                counted,
                serde_json::to_value(questions)
                    .map_err(|e| Failure::standard("internalError", e.to_string()))?,
                now,
            );
        } else {
            let mut totals: HashMap<(String, String), u64> = HashMap::new();
            for (t, m) in &plaintexts {
                if let Target::Option { question, option } = t {
                    let c = read_total(m, n).map_err(|e| {
                        Failure::standard("internalError", format!("{question}/{option}: {e}"))
                    })?;
                    totals.insert((question.clone(), option.clone()), c);
                }
            }
            // With no casts there were no targets, and every total is zero.
            let rows = tally::tallied_rows(
                &self.manifest,
                |q, o| {
                    totals
                        .get(&(q.to_string(), o.to_string()))
                        .copied()
                        .or((n == 0).then_some(0))
                },
                n,
            )?;
            Value::Array(rows)
        };
        self.publish(n, questions, now)
    }

    /// Append the result, under the head of the board as it stands just before it.
    pub(super) fn publish(
        &mut self,
        counted: u64,
        questions: Value,
        now: SystemTime,
    ) -> Result<(), Failure> {
        let result = json!({
            "electionId": self.id(),
            "manifestDigest": digest_multibase(&self.digest),
            "ballotsCounted": counted,
            "questions": questions,
            "head": self.head(self.board.len(), now),
        });
        self.append(&json!({ "kind": "result", "result": result }))?;
        self.result = Some(result);
        self.state = State::Tallied;
        Ok(())
    }

    /// The `TrusteePhase` on the wire.
    fn trustee_phase(&self) -> &'static str {
        match (&self.ceremony, self.state) {
            (None, _) => Phase::Failed.wire(),
            (Some(c), _) if c.phase() != Phase::Keyed => c.phase().wire(),
            // Not while the ticket count holds the decryption back.
            (Some(_), State::Closed) if self.decryption.is_some() => "decrypting",
            (Some(_), State::Tallied) => "done",
            (Some(c), _) => c.phase().wire(),
        }
    }

    /// The board's encrypted-level entries, re-run through the ceremony and the round. Returns
    /// whether `entry` was one.
    pub(super) fn replay_encrypted(
        &mut self,
        entry: &Value,
        leaf: u64,
        receipts: &HashMap<u64, String>,
    ) -> Result<bool, Failure> {
        let fail = |what: &str, e: String| journal_failure(format!("entry {leaf} ({what}): {e}"));
        match entry["kind"].as_str() {
            Some(steps::KIND) => {
                // The box verified the proof when the request arrived; its own journal is not
                // re-verified, only re-read as that trustee's step.
                let request = &entry["request"];
                let signer = request["issuer"].as_str().unwrap_or_default();
                let dids = self.trustee_dids();
                let trustees: Vec<&str> = dids.iter().map(String::as_str).collect();
                let step = steps::read(request, self.step_election(&trustees), signer)
                    .map_err(|e| fail("trusteeStep", e.to_string()))?;
                step.apply(self.ceremony_or("notEnrolling")?)
                    .map_err(|e| fail("trusteeStep", e.to_string()))?;
                self.steps.push(request.clone());
            }
            Some("decryptionAuthorized") => {
                self.authorization = Some(entry["request"].clone());
            }
            Some(k) if steps::RETIRED_KINDS.contains(&k) => {
                return Err(fail(k, "a retired entry kind".into()));
            }
            Some("electionKey") => {
                let c = self.ceremony_or("notConfirming")?;
                if c.phase() != Phase::Keyed {
                    c.deadline();
                }
                if c.key().map(wire::election_key_value).as_ref() != Some(&entry["electionKey"]) {
                    return Err(fail(
                        "electionKey",
                        "not the key the board's ceremony forms".into(),
                    ));
                }
                self.key_entered = true;
            }
            Some("encryptedCast") => {
                let cast_value = &entry["cast"];
                let (tag, ballot_digest, form) = self.read_encrypted(cast_value)?;
                let replaces = self.encrypted.contains_key(&tag);
                for a in ciphertext_keys(&form) {
                    self.seen.insert(a, tag.clone());
                }
                let admitted = Admitted {
                    leaf,
                    size: first_size(leaf, replaces),
                    ballot_digest,
                    receipt_token: receipts.get(&leaf).cloned().unwrap_or_default(),
                };
                let cast_digest: [u8; 32] = Sha256::digest(jcs(cast_value)?).into();
                self.exact.insert(cast_digest, admitted.clone());
                if let Some((earlier, _)) = self.encrypted.insert(tag.clone(), (admitted, form)) {
                    self.owe_replacement(&tag, earlier.leaf, leaf);
                }
            }
            Some("partials") => {
                let trustee = index(&entry["trustee"])?;
                let parts = entry["partials"]
                    .as_array()
                    .ok_or_else(|| fail("partials", "not a list".into()))?
                    .iter()
                    .map(|p| wire::partial(p, trustee))
                    .collect::<Result<Vec<_>, _>>()
                    .map_err(|e| fail("partials", e.to_string()))?;
                if let Some(d) = &mut self.decryption {
                    d.accept(trustee, parts)
                        .map_err(|e| fail("partials", e.to_string()))?;
                }
            }
            Some("unsealed") => {
                self.settled.insert(
                    entry["leafIndex"].as_u64().unwrap_or(u64::MAX),
                    Some(entry["ballot"].clone()),
                );
            }
            Some("spoiled") => {
                self.settled
                    .insert(entry["leafIndex"].as_u64().unwrap_or(u64::MAX), None);
            }
            _ => return Ok(false),
        }
        Ok(true)
    }

    /// An `EncryptedCast` as received: its tag, the digest of the form its attestation binds,
    /// and the form.
    fn read_encrypted(&self, cast_value: &Value) -> Result<(String, [u8; 32], Encrypted), Failure> {
        let tag = cast_value["tag"].as_str().unwrap_or_default().to_string();
        if let Some(s) = cast_value.get("sealed") {
            let form = wire::sealed(s).map_err(wire_failure)?;
            return Ok((
                tag,
                Sha256::digest(jcs(s)?).into(),
                Encrypted::Sealed(Box::new(form)),
            ));
        }
        let enc = &cast_value["encrypted"];
        let questions = enc["questions"]
            .as_array()
            .ok_or_else(|| Failure::malformed("questions"))?
            .iter()
            .map(|q| wire::encrypted_question(q).map(|(_, q)| q))
            .collect::<Result<_, _>>()
            .map_err(wire_failure)?;
        Ok((
            tag,
            Sha256::digest(jcs(enc)?).into(),
            Encrypted::Tallied(questions),
        ))
    }

    /// CONVENTIONS §9.5: a form whose ciphertexts are already on the board under another tag is
    /// a copy of someone's ballot, not a vote.
    fn refuse_copy(&self, form: &Encrypted, tag: &str) -> Result<(), Failure> {
        if ciphertext_keys(form)
            .iter()
            .any(|a| self.seen.get(a).is_some_and(|t| t != tag))
        {
            return Err(Failure::task(
                "ballotInvalid",
                "its ciphertexts are already on the board in another cast",
            ));
        }
        Ok(())
    }

    /// What [`TalliedCheck::run`] needs of this election to check `enc`, cast under `tag`.
    fn tallied_check(&self, enc: &Value, tag: &str) -> Result<TalliedCheck, Failure> {
        let key = self
            .ceremony
            .as_ref()
            .and_then(|c| c.key())
            .ok_or_else(|| Failure::task("notOpen", "the election key is not formed"))?;
        Ok(TalliedCheck {
            key: key.clone(),
            election_id: self.id().to_string(),
            digest: self.digest,
            questions: self.manifest.questions.clone(),
            ctx: cast_ctx(&self.ctx, tag),
            enc: enc.clone(),
        })
    }

    /// Every check of an encrypted cast but the costly ones, cheapest first (VTI-VOT-045).
    fn encrypted_cast(&self, cast_value: &Value) -> Result<EncryptedCast, Failure> {
        let sealed_level = self.manifest.secrecy == register::SecrecyLevel::Sealed;
        let tallied_level = self.manifest.secrecy == register::SecrecyLevel::TalliedEncrypted;
        if !((sealed_level && cast_value.get("sealed").is_some())
            || (tallied_level && cast_value.get("encrypted").is_some()))
        {
            return Err(Failure::task(
                "wrongLevel",
                "not this election's form of cast",
            ));
        }
        if self.state != State::Voting || self.ceremony.as_ref().and_then(|c| c.key()).is_none() {
            return Err(Failure::task(
                "notOpen",
                "voting is not open, or the election key is not formed",
            ));
        }
        let cast_digest: [u8; 32] = Sha256::digest(jcs(cast_value)?).into();
        if let Some(a) = self.exact.get(&cast_digest) {
            return Ok(EncryptedCast::Resend(a.clone()));
        }
        let (tag, ballot_digest, form) = self.read_encrypted(cast_value)?;
        self.refuse_copy(&form, &tag)?;
        let tallied = if tallied_level {
            Some(self.tallied_check(&cast_value["encrypted"], &tag)?)
        } else {
            None
        };
        let held = self.encrypted.get(&tag).map(|(a, _)| a.clone());
        if self.manifest.revote != register::Revote::Replace
            && held
                .as_ref()
                .is_some_and(|a| a.ballot_digest != ballot_digest)
        {
            return Err(Failure::task(
                "alreadyVoted",
                "a different ballot is counted",
            ));
        }
        let bound = jcs(cast_value.get("sealed").unwrap_or(&cast_value["encrypted"]))?;
        let attestation =
            vti_vetting_pcs::scheme::dec(cast_value["attestation"].as_str().unwrap_or_default())
                .map_err(|_| Failure::task("castInvalid", "the attestation cannot be decoded"))?;
        let attestation = Cast { attestation };
        if attestation
            .tag()
            .map_err(|err| Failure::malformed(err.to_string()))?
            != tag
        {
            return Err(Failure::task(
                "castInvalid",
                "tag differs from the attestation's",
            ));
        }
        Ok(EncryptedCast::New {
            cast_digest,
            ballot_digest,
            tag,
            form,
            held,
            check: Box::new(CastCheck {
                election: self.key(),
                cast_digest,
                verifier: Arc::clone(&self.verifier),
                attestation,
                bound,
                open: false,
                tallied,
            }),
        })
    }
}

/// What the cheap checks of an encrypted cast found.
enum EncryptedCast {
    /// The same cast is on the board: its first receipt.
    Resend(Admitted),
    New {
        cast_digest: [u8; 32],
        ballot_digest: [u8; 32],
        tag: String,
        form: Encrypted,
        held: Option<Admitted>,
        check: Box<CastCheck>,
    },
}

/// A tallied-encrypted ballot's proofs, checked without the ballot box (CONVENTIONS §9.5): the
/// election and manifest are this one's, the questions are the manifest's in order, one
/// ciphertext per option, and every proof verifies under the cast's `tag` (§9.3).
pub(super) struct TalliedCheck {
    key: crate::trustees::ElectionKey,
    election_id: String,
    digest: [u8; 32],
    questions: Vec<register::Question>,
    /// The cast's context: the election's, bound to its tag.
    ctx: Vec<u8>,
    enc: Value,
}

impl TalliedCheck {
    pub(super) fn run(&self) -> Result<(), Failure> {
        let invalid = |why: String| Failure::task("ballotInvalid", why);
        let enc = &self.enc;
        if enc["electionId"].as_str() != Some(self.election_id.as_str())
            || rules::digest_from_multibase(enc["manifestDigest"].as_str().unwrap_or_default())
                != Some(self.digest)
        {
            return Err(invalid("another election's ballot".into()));
        }
        let given = enc["questions"].as_array().map_or(&[][..], Vec::as_slice);
        if given.len() != self.questions.len() {
            return Err(invalid(
                "not one encrypted question per manifest question".into(),
            ));
        }
        for (q, v) in self.questions.iter().zip(given) {
            let register::Question::Choice {
                min_selections,
                max_selections,
                optional,
                options,
                ..
            } = q
            else {
                return Err(invalid(
                    "a tallied-encrypted election asks choices only".into(),
                ));
            };
            let qkey = rules::key(q).unwrap_or_default();
            let (named, eq) = wire::encrypted_question(v).map_err(|e| invalid(e.to_string()))?;
            if named != qkey {
                return Err(invalid(format!("question {named} is not {qkey}")));
            }
            let counts = admitted_counts(
                options.len(),
                *min_selections,
                max_selections.get(),
                *optional,
            )
            .map_err(|e| invalid(e.to_string()))?;
            verify_vote(
                &self.key,
                &eq,
                options.len(),
                &counts,
                &question_ctx(&self.ctx, qkey),
            )
            .map_err(|e| invalid(e.to_string()))?;
        }
        Ok(())
    }
}

impl BallotBox {
    fn trustee_election(
        &mut self,
        signer: &str,
        payload: &Value,
        index_field: &str,
        now: SystemTime,
    ) -> Result<(&mut ElectionRecord, u32), Failure> {
        let community = payload["community"]
            .as_str()
            .unwrap_or_default()
            .to_string();
        let id = payload["electionId"]
            .as_str()
            .unwrap_or_default()
            .to_string();
        let index = index(payload.pointer(index_field).unwrap_or(&Value::Null))?;
        let e = self.election(&community, &id, now)?;
        e.require_trustee(signer, index)?;
        Ok((e, index))
    }

    fn trustee_answer(e: &ElectionRecord, now: SystemTime) -> Value {
        json!({ "election": e.summary(now), "phase": e.trustee_phase() })
    }

    /// `voting/trustees/enrol`.
    ///
    /// # Errors
    /// `permissionDenied`, `electionUnknown`, `notEnrolling`, `alreadyEnrolled`,
    /// `transportKeyInvalid`.
    pub fn trustees_enrol(
        &mut self,
        signer: &str,
        request: &Value,
        now: SystemTime,
    ) -> Result<Value, Failure> {
        let payload = &request["payload"];
        let _: enrol::Payload = parse_payload(payload)?;
        let (e, _) = self.trustee_election(signer, payload, "/transportKey/trustee", now)?;
        let tk = wire::transport_key(&payload["transportKey"]).map_err(|_| {
            Failure::task("transportKeyInvalid", "the transport key does not decode")
        })?;
        e.trustee_step("notEnrolling", request, |c| c.enrol(tk))?;
        respond::<enrol::Response>(Self::trustee_answer(e, now))
    }

    /// `voting/trustees/deal`.
    ///
    /// # Errors
    /// `permissionDenied`, `electionUnknown`, `notDealing`, `alreadyDealt`, `dealingInvalid`.
    pub fn trustees_deal(
        &mut self,
        signer: &str,
        request: &Value,
        now: SystemTime,
    ) -> Result<Value, Failure> {
        let payload = &request["payload"];
        let _: deal::Payload = parse_payload(payload)?;
        let (e, _) = self.trustee_election(signer, payload, "/dealing/dealer", now)?;
        let d = wire::dealing(&payload["dealing"])
            .map_err(|err| Failure::task("dealingInvalid", err.to_string()))?;
        e.trustee_step("notDealing", request, |c| c.deal(d))?;
        respond::<deal::Response>(Self::trustee_answer(e, now))
    }

    /// `voting/trustees/confirm`.
    ///
    /// # Errors
    /// `permissionDenied`, `electionUnknown`, `notConfirming`, `alreadyConfirmed`.
    pub fn trustees_confirm(
        &mut self,
        signer: &str,
        request: &Value,
        now: SystemTime,
    ) -> Result<Value, Failure> {
        let payload = &request["payload"];
        let _: confirm::Payload = parse_payload(payload)?;
        let (e, trustee) = self.trustee_election(signer, payload, "/trustee", now)?;
        let complaints: BTreeSet<u32> = payload["complaints"]
            .as_array()
            .map_or(Ok(BTreeSet::new()), |a| a.iter().map(index).collect())?;
        e.trustee_step("notConfirming", request, |c| c.confirm(trustee, complaints))?;
        respond::<confirm::Response>(Self::trustee_answer(e, now))
    }

    /// `voting/trustees/justify`.
    ///
    /// # Errors
    /// `permissionDenied`, `electionUnknown`, `notConfirming`, `noComplaint`, `shareInvalid`.
    pub fn trustees_justify(
        &mut self,
        signer: &str,
        request: &Value,
        now: SystemTime,
    ) -> Result<Value, Failure> {
        let payload = &request["payload"];
        let _: justify::Payload = parse_payload(payload)?;
        let (e, dealer) = self.trustee_election(signer, payload, "/dealer", now)?;
        let recipient = index(&payload["recipient"])?;
        let share =
            crate::trustees::scalar_from_text(payload["share"].as_str().unwrap_or_default())
                .map_err(|_| Failure::task("shareInvalid", "the share does not decode"))?;
        e.trustee_step("notConfirming", request, |c| {
            c.justify(dealer, recipient, share)
        })?;
        respond::<justify::Response>(Self::trustee_answer(e, now))
    }

    /// `voting/trustees/decrypt` (VTI-VOT-063).
    ///
    /// # Errors
    /// `permissionDenied`, `electionUnknown`, `notDecrypting`, `partialInvalid`.
    pub fn trustees_decrypt(
        &mut self,
        signer: &str,
        request: &Value,
        now: SystemTime,
    ) -> Result<Value, Failure> {
        self.trustees_decrypt_at(TaskVersion::Earlier, signer, request, now)
    }

    /// [`Self::trustees_decrypt`], answered in the form of `version`. The partials are held to the
    /// same rules under either.
    ///
    /// # Errors
    /// As [`Self::trustees_decrypt`]; under `voting/trustees/decrypt/0.2` also `belowCrowdFloor`
    /// and `belowTextThreshold`, which it orders after the missing authorization that either of
    /// them causes.
    pub fn trustees_decrypt_at(
        &mut self,
        version: TaskVersion,
        signer: &str,
        request: &Value,
        now: SystemTime,
    ) -> Result<Value, Failure> {
        // The two versions' payloads are the same.
        let payload = &request["payload"];
        let _: decrypt::Payload = parse_payload(payload)?;
        let (e, trustee) = self.trustee_election(signer, payload, "/trustee", now)?;
        let parts = payload["partials"]
            .as_array()
            .map_or(&[][..], Vec::as_slice)
            .iter()
            .map(|p| wire::partial(p, trustee))
            .collect::<Result<Vec<_>, _>>()
            .map_err(|err| Failure::task("partialInvalid", err.to_string()))?;
        if e.state != State::Closed {
            return Err(Failure::task(
                "notDecrypting",
                "voting has not closed, or the result is out",
            ));
        }
        if e.authorization.is_none() {
            let why = match e.disclosable() {
                Err(withheld) => withheld.to_string(),
                Ok(()) => "the community has not authorized the decryption".into(),
            };
            return Err(Failure::task("notDecrypting", why));
        }
        // No authorization is taken where this fails, nor restored: a second lock.
        e.disclosable().map_err(|withheld| match version {
            // It declares no code for this (CONVENTIONS §10).
            TaskVersion::Earlier => Failure::standard("permissionDenied", withheld.to_string()),
            TaskVersion::V0_5 => withheld.into(),
        })?;
        // Taken by a copy, kept once journalled, as a ceremony's step is (`trustee_step`).
        let mut round = e
            .decryption
            .clone()
            .ok_or_else(|| Failure::task("notDecrypting", "the election key never formed"))?;
        let entry = json!({
            "kind": "partials",
            "trustee": trustee,
            "partials": parts.iter().map(|(t, ct, p)| wire::partial_value(t, ct, p)).collect::<Vec<_>>(),
        });
        if round.accept(trustee, parts)? == Step::Accepted {
            e.append(&entry)?;
            e.decryption = Some(round);
            e.disclose(now)?;
        }
        let answer = Self::trustee_answer(e, now);
        match version {
            TaskVersion::Earlier => respond::<decrypt::Response>(answer),
            TaskVersion::V0_5 => respond::<decrypt_v0_2::Response>(answer),
        }
    }

    /// `voting/trustees/status`. A trustee the manifest names reads it on any board: it cannot
    /// take its next step without it, and nothing here is secret (CONVENTIONS §4, §9.6).
    ///
    /// # Errors
    /// `electionUnknown`, for an election the caller may not read and is no trustee of.
    pub fn trustees_status(
        &mut self,
        caller: Caller<'_>,
        payload: &Value,
        now: SystemTime,
    ) -> Result<Value, Failure> {
        self.trustees_status_at(TaskVersion::Earlier, caller, payload, now)
    }

    /// [`Self::trustees_status`], answered in the form of `version`: `voting/trustees/status/0.2`
    /// carries the community's ticket count, which a trustee's VTA checks itself before it
    /// decrypts (VTI-VOT-066). Once the board holds that count, `voting/trustees/status/0.1`, which
    /// has no member for it, is refused `unsupportedVersion`: a trustee answered without it would
    /// not learn that there is a floor to check.
    ///
    /// # Errors
    /// As [`Self::trustees_status`]; `unsupportedVersion` as above.
    pub fn trustees_status_at(
        &mut self,
        version: TaskVersion,
        caller: Caller<'_>,
        payload: &Value,
        now: SystemTime,
    ) -> Result<Value, Failure> {
        // The two versions' payloads are the same.
        let p: status::Payload = parse_payload(payload)?;
        let e = self.election(p.community.as_str(), p.election_id.as_str(), now)?;
        if !(e.readable_by(caller) || e.is_trustee(caller)) {
            return Err(Failure::unknown());
        }
        let Some(c) = &e.ceremony else {
            return Err(Failure::unknown());
        };
        let complaints: Vec<Value> = c
            .complaints()
            .iter()
            .map(|k| {
                let mut v = json!({ "dealer": k.dealer, "recipient": k.recipient, "justified": k.justified.is_some() });
                if let Some(s) = &k.justified {
                    v["share"] = json!(crate::trustees::scalar_text(s));
                }
                v
            })
            .collect();
        let (targets, decrypted): (Vec<Value>, Vec<u32>) = match (&e.decryption, e.state) {
            (Some(d), State::Closed) => (
                d.targets()
                    .iter()
                    .map(|(t, ct)| wire::target_value(t, ct))
                    .collect(),
                d.decrypted().collect(),
            ),
            (Some(d), _) => (Vec::new(), d.decrypted().collect()),
            (None, _) => (Vec::new(), Vec::new()),
        };
        let mut answer = json!({
            "phase": e.trustee_phase(),
            "threshold": c.threshold().t,
            "transportKeys": c.transport_keys().map(wire::transport_key_value).collect::<Vec<_>>(),
            "dealings": c.dealings().map(wire::dealing_value).collect::<Vec<_>>(),
            "complaints": complaints,
            "confirmed": c.confirmed().collect::<Vec<_>>(),
            "targets": targets,
            "decrypted": decrypted,
        });
        if let Some(k) = c.key() {
            answer["electionKey"] = wire::election_key_value(k);
        }
        if !e.steps.is_empty() {
            answer["steps"] = Value::Array(e.steps.clone());
        }
        if let Some(a) = &e.authorization {
            answer["authorization"] = a.clone();
        }
        if version == TaskVersion::Earlier {
            if e.ticket_count.is_some() {
                return Err(Failure::standard(
                    "unsupportedVersion",
                    "this election was registered under voting/election/register/0.5, and its \
                     board holds the community's ticket count; read it with \
                     voting/trustees/status/0.2",
                ));
            }
            return respond::<status::Response>(answer);
        }
        if let Some((_, request)) = &e.ticket_count {
            answer["ticketCount"] = request.clone();
        }
        respond::<status_v0_2::Response>(answer)
    }

    /// `voting/trustees/authorize` (CONVENTIONS §9.7): the community pins the decryption targets
    /// it computed from the closed board. Accepted only if this box's own targets are those, under
    /// the board through its closing entry; appended as the request received.
    ///
    /// # Errors
    /// `permissionDenied`, `electionUnknown`, `notClosed`, `belowCrowdFloor`,
    /// `belowTextThreshold`, `targetsMismatch`, `alreadyAuthorized`.
    pub fn trustees_authorize(
        &mut self,
        signer: &str,
        request: &Value,
        now: SystemTime,
    ) -> Result<Value, Failure> {
        let payload = &request["payload"];
        let p: authorize::Payload = parse_payload(payload)?;
        let e = self.election(p.community.as_str(), p.election_id.as_str(), now)?;
        if signer != e.community {
            return Err(Failure::denied());
        }
        let Some((closing_leaf, closed_at)) = e.closing.clone() else {
            return Err(Failure::task("notClosed", "voting has not closed"));
        };
        if e.ceremony.as_ref().is_some_and(|c| c.key().is_some()) {
            e.disclosable()?;
        }
        let Some(d) = &e.decryption else {
            return Err(Failure::task(
                "notClosed",
                "not an encrypted election, or its key never formed",
            ));
        };
        if let Some(held) = &e.authorization {
            if held["payload"] == *payload {
                return respond::<authorize::Response>(Self::trustee_answer(e, now));
            }
            return Err(Failure::task(
                "alreadyAuthorized",
                "another set of targets is already authorized",
            ));
        }
        let targets: Vec<Value> = d
            .targets()
            .iter()
            .map(|(t, ct)| wire::target_value(t, ct))
            .collect();
        let size = closing_leaf + 1;
        let root = e
            .board
            .root(usize::try_from(size).unwrap_or(usize::MAX))
            .ok()
            .map(|r| digest_multibase(&r));
        let digest = crate::audit::targets_digest(&targets)
            .map_err(|err| Failure::standard("internalError", err.to_string()))?;
        let holds = payload["manifestDigest"].as_str()
            == Some(digest_multibase(&e.digest).as_str())
            && payload["head"]["treeSize"].as_u64() == Some(size)
            && payload["head"]["rootHash"].as_str() == root.as_deref()
            && payload["closedAt"].as_str() == Some(closed_at.as_str())
            && payload["targetCount"].as_u64() == Some(targets.len() as u64)
            && payload["targetsDigest"].as_str() == Some(digest.as_str());
        if !holds {
            return Err(Failure::task(
                "targetsMismatch",
                "these are not the targets this board gives under its closing head",
            ));
        }
        // With no cast there was nothing to decrypt, and the result, a board's last entry, is out.
        if !e.rules.is_earlier() && e.state == State::Tallied {
            return respond::<authorize::Response>(Self::trustee_answer(e, now));
        }
        e.append(&json!({ "kind": "decryptionAuthorized", "request": request }))?;
        e.authorization = Some(request.clone());
        respond::<authorize::Response>(Self::trustee_answer(e, now))
    }

    /// `voting/ballot/cast-encrypted` (VTI-VOT-040 – 045, 064). Admission is the open cast's,
    /// with the attestation over the encrypted form's JCS bytes. Runs the costly checks in
    /// place, as [`Self::cast`] does.
    ///
    /// # Errors
    /// `electionUnknown`, `wrongLevel`, `notOpen`, `ballotInvalid`, `alreadyVoted`, `castInvalid`.
    pub fn cast_encrypted(&mut self, payload: &Value, now: SystemTime) -> Result<Value, Failure> {
        self.cast_encrypted_with(payload, None, now)
    }

    /// The cheap half of [`Self::cast_encrypted`], as [`Self::cast_check`] is of
    /// [`Self::cast`]: the costly half is the ballot's proofs and the attestation's pairing.
    ///
    /// # Errors
    /// As [`Self::cast_encrypted`], but for the costly checks' `ballotInvalid` and
    /// `castInvalid`.
    pub fn cast_encrypted_check(
        &mut self,
        payload: &Value,
        now: SystemTime,
    ) -> Result<Option<CastCheck>, Failure> {
        let p: cast_encrypted::Payload = parse_payload(payload)?;
        let e = self.election(p.community.as_str(), p.election_id.as_str(), now)?;
        Ok(match e.encrypted_cast(&payload["cast"])? {
            EncryptedCast::Resend(_) => None,
            EncryptedCast::New { check, .. } => Some(*check),
        })
    }

    /// [`Self::cast_encrypted`] for a cast [`CastCheck::run`] proved.
    ///
    /// # Errors
    /// As [`Self::cast_encrypted`].
    pub fn cast_encrypted_verified(
        &mut self,
        payload: &Value,
        verified: &VerifiedCast,
        now: SystemTime,
    ) -> Result<Value, Failure> {
        self.cast_encrypted_with(payload, Some(verified), now)
    }

    fn cast_encrypted_with(
        &mut self,
        payload: &Value,
        verified: Option<&VerifiedCast>,
        now: SystemTime,
    ) -> Result<Value, Failure> {
        let p: cast_encrypted::Payload = parse_payload(payload)?;
        let e = self.election(p.community.as_str(), p.election_id.as_str(), now)?;
        let cast_value = &payload["cast"];
        let (cast_digest, ballot_digest, tag, form, held, check) =
            match e.encrypted_cast(cast_value)? {
                EncryptedCast::Resend(a) => return encrypted_receipt(e, &a, "alreadyCounted", now),
                EncryptedCast::New {
                    cast_digest,
                    ballot_digest,
                    tag,
                    form,
                    held,
                    check,
                } => (cast_digest, ballot_digest, tag, form, held, check),
            };
        if !verified.is_some_and(|v| v.covers(&e.key(), &cast_digest)) {
            (*check).run()?;
        }
        if let Some(a) = held.as_ref().filter(|a| a.ballot_digest == ballot_digest) {
            return encrypted_receipt(e, a, "alreadyCounted", now);
        }
        let (admitted, outcome) = e.admit(
            &json!({ "kind": "encryptedCast", "cast": cast_value }),
            &tag,
            ballot_digest,
            held.as_ref(),
        )?;
        e.exact.insert(cast_digest, admitted.clone());
        for a in ciphertext_keys(&form) {
            e.seen.insert(a, tag.clone());
        }
        e.encrypted.insert(tag, (admitted.clone(), form));
        encrypted_receipt(e, &admitted, outcome, now)
    }
}

/// The board entry for the key a ceremony formed.
fn key_entry(key: &crate::trustees::ElectionKey) -> Value {
    json!({ "kind": "electionKey", "electionKey": wire::election_key_value(key) })
}

/// The compressed `a` of every ciphertext in a form: a sealed form's `kem`, a tallied form's
/// options. Fresh randomness makes each one unique to the cast that made it.
pub(super) fn ciphertext_keys(form: &Encrypted) -> Vec<[u8; 32]> {
    match form {
        Encrypted::Sealed(s) => vec![s.kem.a.compress().to_bytes()],
        Encrypted::Tallied(qs) => qs
            .iter()
            .flat_map(|q| q.options.iter().map(|o| o.0.a.compress().to_bytes()))
            .collect(),
    }
}

fn encrypted_receipt(
    e: &ElectionRecord,
    a: &Admitted,
    outcome: &str,
    now: SystemTime,
) -> Result<Value, Failure> {
    respond::<cast_encrypted::Response>(json!({
        "electionId": e.id(),
        "leafIndex": a.leaf,
        "entryHash": hash_text(e.board.leaf(a.leaf as usize).expect("admitted leaves exist")),
        "outcome": outcome,
        "receiptToken": a.receipt_token,
        "head": e.receipt_head(a, now),
    }))
}
