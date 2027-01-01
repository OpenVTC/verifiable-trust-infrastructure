//! `relationshipProofs` of `vtc/members/personhood/assert/0.3`: a statement by
//! which a relationship DID shows that the member asserting personhood controls
//! it, for one witness credential (VWC), one community and one challenge.
//!
//! A member that issues relationship credentials under a DID of its own for each
//! counterparty holds VWCs about those DIDs, not about its membership DID. Each
//! entry lets one such VWC count, and says nothing about any other.
//!
//! **Nothing here is kept.** An entry joins a member to a relationship DID, so
//! it lives as long as the assertion that carried it: it is not stored, not
//! audited and not logged ([`RelationshipProof::verify`] says where that ends).
//! The types have no `Debug`, and no message here names a DID, a digest or a
//! challenge.
//!
//! The community keeps no record of the relationship DIDs that counted, so one
//! may count for more than one member; the shipped personhood policy says so,
//! as the specification requires ([`NO_RECORD_STATEMENT`]).

use std::sync::LazyLock;

use serde::Deserialize;
use serde_json::Value as JsonValue;
use tokio::runtime::Runtime;
use tokio::task::JoinSet;
use tracing::subscriber::NoSubscriber;
use vti_common::auth::{ProofPurpose, PurposeVmResolver, TrustTaskVmResolver};
use vti_common::error::AppError;

use crate::credentials::witness::digests_match;

/// The payload member that carries the entries.
pub const RELATIONSHIP_PROOFS: &str = "relationshipProofs";

/// The most entries one assertion may carry (the schema's `maxItems`).
pub const MAX_RELATIONSHIP_PROOFS: usize = 16;

/// The most proofs one entry may carry (the schema's `maxItems`).
const MAX_PROOFS_PER_ENTRY: usize = 8;

/// `type` of every entry.
const ENTRY_TYPE: &str = "personhoodRelationshipControl";

/// What a community that keeps no record of the relationship DIDs that counted
/// says in its published personhood policy
/// (`vtc/members/personhood/assert/0.3`, *Retention*). The shipped policy
/// carries it.
pub const NO_RECORD_STATEMENT: &str = "One relationship DID may count for more than one member";

/// One entry, as received: its proof is taken over its own members.
#[derive(Clone)]
pub struct RelationshipProof {
    entry: JsonValue,
    members: Members,
}

#[derive(Clone, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Members {
    r#type: String,
    community: String,
    member: String,
    relationship_did: String,
    challenge: String,
    vwc_digest_multibase: String,
    proof: JsonValue,
}

/// The assertion an entry must have been made for.
#[derive(Clone, Copy)]
pub struct Assertion<'a> {
    /// This community's own DID.
    pub community: &'a str,
    /// The member asserting: the payload's `did`.
    pub member: &'a str,
    /// The presentation's `proof.challenge`.
    pub challenge: &'a str,
}

/// Read `relationshipProofs` from an `assert/0.3` payload as received. Absent
/// is none; anything the schema refuses, and a second entry for one VWC, is
/// refused rather than read as none.
pub fn relationship_proofs_from_payload(
    payload: &JsonValue,
) -> Result<Vec<RelationshipProof>, AppError> {
    let Some(list) = payload.get(RELATIONSHIP_PROOFS) else {
        return Ok(Vec::new());
    };
    let refuse = |why: String| AppError::Validation(format!("{RELATIONSHIP_PROOFS}{why}"));
    let list = list
        .as_array()
        .ok_or_else(|| refuse(" must be an array".into()))?;
    if list.is_empty() || list.len() > MAX_RELATIONSHIP_PROOFS {
        return Err(refuse(format!(
            " holds {} entries; between 1 and {MAX_RELATIONSHIP_PROOFS} are accepted, and the \
             member is left out when there is none",
            list.len()
        )));
    }
    let mut proofs: Vec<RelationshipProof> = Vec::with_capacity(list.len());
    for (n, entry) in list.iter().enumerate() {
        // The parse error is not repeated: it may quote the entry.
        let members = Members::deserialize(entry)
            .ok()
            .filter(|m| m.r#type == ENTRY_TYPE && proof_has_its_form(&m.proof))
            .ok_or_else(|| refuse(format!("[{n}] is not a {ENTRY_TYPE} statement")))?;
        if proofs.iter().any(|p| {
            p.members.vwc_digest_multibase == members.vwc_digest_multibase
                || digests_match(
                    &p.members.vwc_digest_multibase,
                    &members.vwc_digest_multibase,
                )
        }) {
            return Err(refuse(format!(
                "[{n}] is a second entry for one witness credential; one is accepted"
            )));
        }
        proofs.push(RelationshipProof {
            entry: entry.clone(),
            members,
        });
    }
    Ok(proofs)
}

fn proof_has_its_form(proof: &JsonValue) -> bool {
    match proof {
        JsonValue::Object(_) => true,
        JsonValue::Array(set) => {
            (1..=MAX_PROOFS_PER_ENTRY).contains(&set.len()) && set.iter().all(JsonValue::is_object)
        }
        _ => false,
    }
}

/// The entry that names `vwc`, by the digest of the credential as presented,
/// its proof included.
pub fn entry_for<'p>(
    proofs: &'p [RelationshipProof],
    vwc: &JsonValue,
) -> Option<&'p RelationshipProof> {
    if proofs.is_empty() {
        return None;
    }
    let digest = crate::credentials::ingress::digest_multibase(vwc).ok()?;
    proofs
        .iter()
        .find(|p| digests_match(&p.members.vwc_digest_multibase, &digest))
}

/// Where relationship proofs are checked: a runtime no thread of which logs. A
/// subscriber set for the future alone would not reach the tasks that the
/// resolver and the libraries below it start. `None` when it could not be
/// started; then no proof verifies.
static QUIET: LazyLock<Option<Runtime>> = LazyLock::new(|| {
    tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .thread_name("relationship-proof")
        .enable_all()
        // For the threads that run blocking work as well.
        .on_thread_start(|| {
            // Never undone: it lasts as long as the thread.
            std::mem::forget(tracing::subscriber::set_default(NoSubscriber::default()));
        })
        .build()
        .inspect_err(|e| tracing::error!("relationship proofs cannot be checked: {e}"))
        .ok()
});

impl RelationshipProof {
    /// The relationship DID, where the entry was made for `assertion` and for a
    /// credential about `subject`. Reads the entry only: its proof is still to
    /// be checked ([`Self::verify`]).
    pub fn did_for(&self, assertion: Assertion<'_>, subject: &str) -> Option<&str> {
        let m = &self.members;
        (m.community == assertion.community
            && m.member == assertion.member
            && m.challenge == assertion.challenge
            && m.relationship_did == subject)
            .then_some(m.relationship_did.as_str())
    }

    /// Whether the relationship DID signed this entry: every proof verifies
    /// over the entry without its `proof`, was made for `authentication` by a
    /// key the DID's document lists for it, and there is one under every
    /// algorithm the document publishes for `authentication` (Trust Tasks SPEC
    /// §4.7.4, with the relationship DID in the place of the issuer).
    ///
    /// Fails closed: a DID that cannot be read has signed nothing.
    ///
    /// Nothing below this logs: a resolver names the DID it could not read, and
    /// a line that names it beside the caller's own about the member would keep
    /// the link. What is lost is the reason why a proof did not verify. It runs
    /// on threads of its own (`QUIET`), so this holds for the tasks started
    /// below it too: the second reading of a document after a proof failed, the
    /// download of a `did:webvh` log, a name lookup, a new connection. Every
    /// other thread logs on.
    ///
    /// It does not hold for what another caller's lookup of the same DID
    /// started: a lookup already running, or a connection still open to the
    /// host, logs as that caller does.
    pub async fn verify(&self, resolver: &TrustTaskVmResolver) -> bool {
        let Some(quiet) = QUIET.as_ref() else {
            return false;
        };
        let (proof, resolver) = (self.clone(), resolver.clone());
        // A set of one: it stops when the caller does.
        let mut check = JoinSet::new();
        check.spawn_on(
            async move { proof.signed_by_its_did(&resolver).await },
            quiet.handle(),
        );
        matches!(check.join_next().await, Some(Ok(true)))
    }

    async fn signed_by_its_did(&self, resolver: &TrustTaskVmResolver) -> bool {
        let did = self.members.relationship_did.as_str();
        let set: Vec<&JsonValue> = match &self.members.proof {
            JsonValue::Array(set) => set.iter().collect(),
            one => vec![one],
        };
        if !set.iter().all(|p| {
            p.get("proofPurpose").and_then(JsonValue::as_str)
                == Some(ProofPurpose::Authentication.as_str())
                // Before anything is resolved: an entry makes this service
                // read no document but the relationship DID's own.
                && p.get("verificationMethod")
                    .and_then(JsonValue::as_str)
                    .and_then(|method| method.strip_prefix(did))
                    .is_some_and(|fragment| fragment.starts_with('#'))
        }) {
            return false;
        }
        // The entry has no `issuer` to compare the signer with: it is compared
        // here, with the relationship DID.
        match vti_common::auth::verify_trust_task_proof_signer_only(&self.entry, resolver).await {
            Ok(signer) if signer == did => {}
            _ => return false,
        }
        let Ok(proofs) = crate::credentials::proof_set::proof_set(&self.members.proof) else {
            return false;
        };
        let Ok(published) = resolver
            .published_key_types(did, ProofPurpose::Authentication)
            .await
        else {
            return false;
        };
        vta_sdk::trust_task_proof::proof_set::require_published_algorithms(&proofs, &published)
            .is_ok()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn digest(of: usize) -> String {
        crate::credentials::ingress::digest_multibase(&json!({ "n": of })).unwrap()
    }

    fn entry(n: usize) -> JsonValue {
        json!({
            "type": ENTRY_TYPE,
            "community": "did:web:community.example",
            "member": "did:key:zMember",
            "relationshipDid": "did:key:zRelationship",
            "challenge": "challenge",
            "vwcDigestMultibase": digest(n),
            "proof": { "type": "DataIntegrityProof" },
        })
    }

    fn read(payload: JsonValue) -> Result<usize, String> {
        relationship_proofs_from_payload(&payload)
            .map(|p| p.len())
            .map_err(|e| e.to_string())
    }

    /// What the schema refuses is refused, never read as none, and the refusal
    /// repeats nothing of the entry.
    #[test]
    fn only_a_well_formed_list_is_read() {
        let entries = |n| (0..n).map(entry).collect::<JsonValue>();
        assert_eq!(read(json!({})), Ok(0));
        assert_eq!(read(json!({ RELATIONSHIP_PROOFS: entries(16) })), Ok(16));
        let with = |member: &str, value: JsonValue| {
            let mut e = entry(0);
            e[member] = value;
            json!([e])
        };
        let mut without = entry(0);
        without.as_object_mut().unwrap().remove("member");
        for (why, list) in [
            ("null", JsonValue::Null),
            ("an object", entry(0)),
            ("empty", json!([])),
            ("too many", entries(17)),
            ("not an object", json!(["did:key:zRelationship"])),
            ("a member missing", json!([without])),
            ("a member unknown", with("note", json!("x"))),
            ("another type", with("type", json!("somethingElse"))),
            ("a proof that is a string", with("proof", json!("z1"))),
            ("an empty proof set", with("proof", json!([]))),
            (
                "a proof set too long",
                with("proof", json!(vec![json!({}); 9])),
            ),
        ] {
            let refusal = read(json!({ RELATIONSHIP_PROOFS: list })).expect_err(why);
            assert!(refusal.contains(RELATIONSHIP_PROOFS), "{why}: {refusal}");
            assert!(!refusal.contains("did:"), "{why}: {refusal}");
        }
    }

    /// Two entries for one witness credential are refused, in whichever base
    /// the digest is written.
    #[test]
    fn a_second_entry_for_one_witness_is_refused() {
        let (_, bytes) = multibase::decode(digest(0)).unwrap();
        let mut same = entry(1);
        same["vwcDigestMultibase"] = json!(multibase::encode(multibase::Base::Base16Lower, bytes));
        for second in [entry(0), same] {
            let refusal = read(json!({ RELATIONSHIP_PROOFS: [entry(0), second] })).unwrap_err();
            assert!(refusal.contains("second entry"), "{refusal}");
        }
    }
}
