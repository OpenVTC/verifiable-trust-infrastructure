//! The VC Evidence Profile's tests (HCP 14; hcp-plan.md §3.4, H3): the
//! `eddsa-rdfc-2022` verifier against the W3C vc-di-eddsa B.1 test vector,
//! each check's failure, and the acceptance rules on `hcp/entries/create` and
//! `hcp/entries/revise`.

#![allow(deprecated)] // create 0.1 is still served and still tested.

use std::sync::Arc;

use affinidi_data_integrity::{
    DataIntegrityError, DataIntegrityProof, SignOptions, crypto_suites::CryptoSuite,
    did_vm::ResolvedKey,
};
use affinidi_secrets_resolver::secrets::{KeyType, Secret};
use affinidi_status_list::{BitstringStatusList, StatusPurpose};
use async_trait::async_trait;
use serde_json::{Value, json};
use std::time::{Duration, SystemTime};
use trust_tasks_rs::StandardCode;
use vta_sdk::trust_task_proof::{ProofPurpose, PurposeVmResolver, TrustTaskVmResolver};

use crate::check::{Demand, verify_grant};
use crate::ctx::{ManagementAuthority, RequestOrigin, Transport, Vid};
use crate::error::{HcpError, NotPermittedCause, OutsideGrantCause, RefusalCode};
use crate::model::EntryStatus;
use crate::provider::{EntryAuthor, HcpProvider};
use crate::tests::{ADMIN, AGENT, Harness, OTHER, PURPOSE, agent_origin, issue};
use crate::vc_evidence::{
    Budget, CredentialSources, Failure, StatusCache, StatusListDoc, StatusLists,
    VC_EVIDENCE_PROFILE, verify_credential, verify_credential_within, verify_proof,
};
use crate::vc_status::{RefreshOutcome, refresh_statuses};
use crate::wire::entries_create;
use crate::{VtaHcp, entries};

/// The W3C vc-di-eddsa test key pair (B.1).
const PUB: &str = "z6MkrJVnaZkeFzdQyMZu1cgjg7k1pZZ6pvBQ7XJPt4swbTQ2";
const PRI: &str = "z3u2en7t5LR2WtQH5PfFqMqwVHBeXouLzo6haApm8XHqvjxq";
const STATUS_URL: &str = "https://issuer.example/status/1";

fn vm() -> String {
    format!("{AGENT}#key-1")
}

fn ts(t: SystemTime) -> String {
    crate::clock::secs(t)
}

/// Resolves `{AGENT}#key-1`, for `assertionMethod` only, to the W3C key.
struct IssuerKeys;

#[async_trait]
impl PurposeVmResolver for IssuerKeys {
    async fn resolve_vm_for_purpose(
        &self,
        vm_url: &str,
        purpose: ProofPurpose,
    ) -> Result<ResolvedKey, DataIntegrityError> {
        if vm_url != vm() || purpose != ProofPurpose::AssertionMethod {
            return Err(DataIntegrityError::Resolver("not the issuer's key".into()));
        }
        let secret = Secret::from_multibase(PRI, None).unwrap();
        Ok(ResolvedKey::new(
            KeyType::Ed25519,
            secret.get_public_bytes().to_vec(),
        ))
    }

    async fn published_key_types(
        &self,
        did: &str,
        purpose: ProofPurpose,
    ) -> Result<Vec<KeyType>, DataIntegrityError> {
        Ok(
            if did == AGENT && purpose == ProofPurpose::AssertionMethod {
                vec![KeyType::Ed25519]
            } else {
                Vec::new()
            },
        )
    }
}

/// A status list with `revoked` set, for `purpose`.
struct Lists {
    revoked: Option<usize>,
    purpose: &'static str,
}

#[async_trait]
impl StatusLists for Lists {
    async fn fetch(&self, url: &str, issuer: &str) -> Result<StatusListDoc, String> {
        if url != STATUS_URL || issuer != AGENT {
            return Err("unknown list".into());
        }
        let p = if self.purpose == "revocation" {
            StatusPurpose::Revocation
        } else {
            StatusPurpose::Suspension
        };
        let mut list = BitstringStatusList::new(131_072, p);
        if let Some(i) = self.revoked {
            list.set(i, true).unwrap();
        }
        Ok(StatusListDoc {
            encoded_list: list.encode().unwrap(),
            size: 131_072,
            purpose: self.purpose.into(),
        })
    }
}

fn sources(status: Option<Lists>) -> CredentialSources {
    CredentialSources::new(
        Arc::new(IssuerKeys),
        status.map(|s| Arc::new(s) as Arc<dyn StatusLists>),
    )
}

/// An unsigned VC Data Model 2.0 credential by `AGENT` about `subject`.
fn credential(subject: &str, now: SystemTime) -> Value {
    json!({
        "@context": ["https://www.w3.org/ns/credentials/v2"],
        "id": "urn:uuid:7d2b9f5e-1c0a-4c5e-9f3b-2a1d0e9c8b7a",
        "type": ["VerifiableCredential"],
        "issuer": AGENT,
        "validFrom": ts(now - Duration::from_hours(24)),
        "validUntil": ts(now + Duration::from_hours(720)),
        "credentialSubject": { "id": subject, "name": "Member" },
    })
}

async fn sign_with(mut cred: Value, vm_url: &str, suite: CryptoSuite, now: SystemTime) -> Value {
    if let Some(o) = cred.as_object_mut() {
        o.remove("proof");
    }
    let secret = Secret::from_multibase(PRI, Some(vm_url)).unwrap();
    let proof = DataIntegrityProof::sign(
        &cred,
        &secret,
        SignOptions::new()
            .with_cryptosuite(suite)
            .with_created(now - Duration::from_hours(1)),
    )
    .await
    .unwrap();
    cred["proof"] = serde_json::to_value(proof).unwrap();
    cred
}

async fn signed(cred: Value, now: SystemTime) -> Value {
    sign_with(cred, &vm(), CryptoSuite::EddsaRdfc2022, now).await
}

// ---- the verifier --------------------------------------------------------

/// The W3C vc-di-eddsa B.1 `eddsa-rdfc-2022` vector, as secured there: its
/// `proofValue` verifies against the `did:key`, resolved locally (no I/O),
/// and fails once one claim changes.
#[tokio::test]
async fn hcp_14_5_the_w3c_eddsa_rdfc_2022_vector_verifies() {
    let did = format!("did:key:{PUB}");
    let mut secured = json!({
        "@context": [
            "https://www.w3.org/ns/credentials/v2",
            "https://www.w3.org/ns/credentials/examples/v2"
        ],
        "id": "urn:uuid:58172aac-d8ba-11ed-83dd-0b3aef56cc33",
        "type": ["VerifiableCredential", "AlumniCredential"],
        "name": "Alumni Credential",
        "description": "A minimum viable example of an Alumni Credential.",
        "issuer": "https://vc.example/issuers/5678",
        "validFrom": "2023-01-01T00:00:00Z",
        "credentialSubject": {
            "id": "did:example:abcdefgh",
            "alumniOf": "The School of Examples"
        },
        "proof": {
            "type": "DataIntegrityProof",
            "cryptosuite": "eddsa-rdfc-2022",
            "created": "2023-02-24T23:36:38Z",
            "verificationMethod": format!("{did}#{PUB}"),
            "proofPurpose": "assertionMethod",
            "@context": [
                "https://www.w3.org/ns/credentials/v2",
                "https://www.w3.org/ns/credentials/examples/v2"
            ],
            "proofValue": "z2YwC8z3ap7yx1nZYCg4L3j3ApHsF8kgPdSb5xoS1VR7vPG3F561B52hYnQF9iseabecm3ijx4K1FBTQsCZahKZme"
        }
    });
    let resolver = TrustTaskVmResolver::default();
    let at: SystemTime = crate::clock::parse("2023-02-25T00:00:00Z").unwrap();
    // The vector's bytes, verified with the crate's suite over the resolved
    // `did:key` (no I/O).
    let proof: DataIntegrityProof = serde_json::from_value(secured["proof"].clone()).unwrap();
    let mut unsigned = secured.clone();
    unsigned.as_object_mut().unwrap().remove("proof");
    let key = resolver
        .resolve_vm_for_purpose(&proof.verification_method, ProofPurpose::AssertionMethod)
        .await
        .unwrap();
    proof
        .verify_with_public_key(
            &unsigned,
            &key.public_key_bytes,
            affinidi_data_integrity::VerifyOptions::new().with_verification_time(at),
        )
        .expect("the W3C vector verifies");
    // Through the profile's verifier, the vector's examples context is
    // refused before anything is canonicalized: it is not pinned for a
    // stored credential.
    assert_eq!(
        verify_proof(&secured, &did, &resolver, at).await,
        Err(Failure::Context)
    );
    secured["credentialSubject"]["alumniOf"] = json!("Another School");
    let mut tampered = secured.clone();
    tampered.as_object_mut().unwrap().remove("proof");
    assert!(
        proof
            .verify_with_public_key(
                &tampered,
                &key.public_key_bytes,
                affinidi_data_integrity::VerifyOptions::new().with_verification_time(at),
            )
            .is_err()
    );
}

#[tokio::test]
async fn hcp_14_6_a_credential_signed_by_its_did_issuer_verifies() {
    let now = crate::clock::now();
    let cred = signed(credential("urn:x:subject", now), now).await;
    let v = verify_credential(&cred, Some(&sources(None)), now)
        .await
        .unwrap();
    assert_eq!(v.issuer, AGENT);
    assert_eq!(v.subject_id.as_deref(), Some("urn:x:subject"));
    assert!(v.valid_until.is_some());
}

#[tokio::test]
async fn hcp_14_6_each_failed_check_is_named() {
    let now = crate::clock::now();
    let good = signed(credential("urn:x:subject", now), now).await;
    let s = sources(None);
    let check = |c: Value| {
        let s = s.clone();
        async move { verify_credential(&c, Some(&s), now).await.unwrap_err() }
    };

    // A claim changed after signing.
    let mut c = good.clone();
    c["credentialSubject"]["name"] = json!("Admin");
    assert_eq!(check(c).await, Failure::Proof);

    // A context that is not pinned, and an inline one: refused, never fetched.
    let mut c = good.clone();
    c["@context"] = json!([
        "https://www.w3.org/ns/credentials/v2",
        "https://attacker.example/context.jsonld"
    ]);
    assert_eq!(check(c).await, Failure::Context);
    let mut c = good.clone();
    c["@context"] = json!(["https://www.w3.org/ns/credentials/v2", { "x": "https://x" }]);
    assert_eq!(check(c).await, Failure::Context);

    // A mechanism this provider does not verify: eddsa-jcs-2022, a proof
    // set, an enveloped credential.
    let jcs = sign_with(
        credential("urn:x:subject", now),
        &vm(),
        CryptoSuite::EddsaJcs2022,
        now,
    )
    .await;
    assert_eq!(check(jcs).await, Failure::Mechanism);
    let mut c = good.clone();
    c["proof"] = json!([good["proof"].clone()]);
    assert_eq!(check(c).await, Failure::Mechanism);
    let mut c = good.clone();
    c["type"] = json!(["VerifiableCredential", "EnvelopedVerifiableCredential"]);
    assert_eq!(check(c).await, Failure::Mechanism);

    // A key under another DID, and one the issuer's document does not list.
    let foreign = sign_with(
        credential("urn:x:subject", now),
        "did:key:z6MkOther#z6MkOther",
        CryptoSuite::EddsaRdfc2022,
        now,
    )
    .await;
    assert_eq!(check(foreign).await, Failure::VerificationMethod);
    let unlisted = sign_with(
        credential("urn:x:subject", now),
        &format!("{AGENT}#key-9"),
        CryptoSuite::EddsaRdfc2022,
        now,
    )
    .await;
    assert_eq!(check(unlisted).await, Failure::VerificationMethod);

    // A non-DID issuer cannot be resolved.
    let mut c = credential("urn:x:subject", now);
    c["issuer"] = json!("https://issuer.example");
    assert_eq!(check(c).await, Failure::VerificationMethod);

    // Expired, and not yet valid.
    let mut c = credential("urn:x:subject", now);
    c["validUntil"] = json!(ts(now - Duration::from_mins(1)));
    assert_eq!(check(signed(c, now).await).await, Failure::Validity);
    let mut c = credential("urn:x:subject", now);
    c["validFrom"] = json!(ts(now + Duration::from_hours(1)));
    assert_eq!(check(signed(c, now).await).await, Failure::Validity);

    // Too large to verify.
    let mut c = credential("urn:x:subject", now);
    c["credentialSubject"]["name"] = json!("x".repeat(crate::vc_evidence::MAX_CREDENTIAL_BYTES));
    assert_eq!(check(c).await, Failure::Form);

    // No sources: fail closed.
    assert_eq!(
        verify_credential(&good, None, now).await.unwrap_err(),
        Failure::VerificationMethod
    );
}

fn with_status(now: SystemTime, index: &str, purpose: &str) -> Value {
    let mut c = credential("urn:x:subject", now);
    c["credentialStatus"] = json!({
        "id": format!("{STATUS_URL}#{index}"),
        "type": "BitstringStatusListEntry",
        "statusPurpose": purpose,
        "statusListIndex": index,
        "statusListCredential": STATUS_URL,
    });
    c
}

#[tokio::test]
async fn hcp_14_7_a_revoked_or_suspended_credential_fails_its_status() {
    let now = crate::clock::now();
    let cred = signed(with_status(now, "7", "revocation"), now).await;
    let clear = sources(Some(Lists {
        revoked: Some(8),
        purpose: "revocation",
    }));
    assert!(verify_credential(&cred, Some(&clear), now).await.is_ok());
    let revoked = sources(Some(Lists {
        revoked: Some(7),
        purpose: "revocation",
    }));
    let f = verify_credential(&cred, Some(&revoked), now)
        .await
        .unwrap_err();
    assert_eq!(f, Failure::Status);
    assert!(!f.detail().contains('7'), "no status-list internals");

    let cred = signed(with_status(now, "3", "suspension"), now).await;
    let suspended = sources(Some(Lists {
        revoked: Some(3),
        purpose: "suspension",
    }));
    assert_eq!(
        verify_credential(&cred, Some(&suspended), now).await,
        Err(Failure::Status)
    );
    // A list of the wrong purpose, or no status resolver: status unknown.
    let wrong = sources(Some(Lists {
        revoked: None,
        purpose: "revocation",
    }));
    assert_eq!(
        verify_credential(&cred, Some(&wrong), now).await,
        Err(Failure::Status)
    );
    assert_eq!(
        verify_credential(&cred, Some(&sources(None)), now).await,
        Err(Failure::Status)
    );
    // A status purpose this provider cannot keep (HCP 14.7: revocation or
    // suspension only).
    let c = with_status(now, "1", "refresh");
    assert_eq!(
        verify_credential(&signed(c, now).await, Some(&clear), now).await,
        Err(Failure::Status)
    );
}

// ---- acceptance on create and revise ------------------------------------

fn entry_body(subject: &str, token: &str, evidence: Value) -> Value {
    json!({
        "schema": entries::ENTRY_SCHEMA,
        "subject": { "id": subject },
        "content": { "profile": VC_EVIDENCE_PROFILE, "evidence": 0 },
        "assertion": { "declarationType": "issuer-attested" },
        "classification": { "categories": ["preferences"] },
        "record": { "provenance": { "source": "integration" } },
        "evidence": evidence,
        "accessToken": token,
    })
}

fn content_item(cred: Value) -> Value {
    json!({
        "role": "content",
        "type": "verifiable-credential",
        "credential": cred,
        // A request's `verification` is never taken (HCP 4.2.2).
        "verification": { "result": "verified", "at": "2020-01-01T00:00:00Z" },
    })
}

fn create_uri() -> &'static str {
    <entries_create::Payload as trust_tasks_rs::Payload>::TYPE_URI
}

fn assert_valid<R: serde::Serialize + trust_tasks_rs::Payload>(value: &R) {
    let schema = vti_specs_hcp::schema_index::schema_for(R::TYPE_URI).unwrap();
    let json = serde_json::to_value(value).unwrap();
    if let Err(e) = trust_tasks_rs::validate::against_schema(schema, &json) {
        panic!("{:?}\n{json:#}", e.messages());
    }
}

/// The issuer, as a Context Client under its grant, creates `body`.
async fn issuer_creates(
    h: &Harness,
    origin: &RequestOrigin,
    status: Option<Lists>,
    now: SystemTime,
    body: impl FnOnce(&str, &str) -> Value,
) -> Result<entries_create::Response, HcpError> {
    let thread = origin.thread_id().unwrap().to_owned();
    let issued = issue(h, &thread, now).await;
    let ctx = h.ctx(origin, now).with_credentials(sources(status));
    let grant = verify_grant(&ctx, &issued.token, &Demand::write("preferences"))
        .await
        .unwrap();
    let doc = body(issued.grant.subject.id.as_str(), issued.token.expose());
    VtaHcp
        .create_entry(
            &ctx,
            EntryAuthor::Grant(Box::new(grant)),
            serde_json::from_value(doc).unwrap(),
        )
        .await
}

#[tokio::test]
async fn hcp_14_6_the_issuers_credential_is_verified_stored_and_disclosed() {
    let h = Harness::new();
    let now = crate::clock::now();
    let origin = agent_origin("t-vc");
    let cred_out;
    let r = {
        let issued = issue(&h, "t-vc", now).await;
        let subject = issued.grant.subject.id.as_str().to_owned();
        let cred = signed(credential(&subject, now), now).await;
        cred_out = cred.clone();
        let ctx = h.ctx(&origin, now).with_credentials(sources(None));
        let grant = verify_grant(&ctx, &issued.token, &Demand::write("preferences"))
            .await
            .unwrap();
        let doc = entry_body(&subject, issued.token.expose(), json!([content_item(cred)]));
        VtaHcp
            .create_entry(
                &ctx,
                EntryAuthor::Grant(Box::new(grant)),
                serde_json::from_value(doc).unwrap(),
            )
            .await
            .unwrap()
    };
    assert_valid(&r);
    let r = serde_json::to_value(r).unwrap();
    let disclosed = &r["entry"];
    assert_eq!(
        disclosed["standing"]["assurance"],
        entries::ASSURANCE_CRYPTOGRAPHICALLY_VERIFIED
    );
    let item = &disclosed["evidence"][0];
    assert_eq!(item["credential"], cred_out, "the credential is unaltered");
    assert_eq!(item["verification"]["result"], "verified");
    assert_eq!(item["verification"]["by"], "provider");
    assert_eq!(
        item["verification"]["at"],
        entries::at(now),
        "the provider's, not the request's"
    );

    // Stored with `assertedBy.id` set from the credential's issuer; the
    // Management Client sees the issuer as the asserter.
    let stored = h.stores.entries().await.unwrap();
    assert_eq!(stored.len(), 1);
    let admin = RequestOrigin::new(
        Vid::new(ADMIN),
        Some(Vid::new(ADMIN)),
        Transport::Didcomm,
        "urn:uuid:00000000-0000-4000-8000-0000000000ab",
        None,
    );
    let whole = entries::entry_json(&h.ctx(&admin, now), &stored[0])
        .await
        .unwrap();
    assert_eq!(whole["record"]["provenance"]["assertedBy"]["id"], AGENT);
    assert_eq!(
        whole["record"]["provenance"]["assertedBy"]["assurance"],
        entries::ASSURANCE_CRYPTOGRAPHICALLY_VERIFIED
    );
    assert_eq!(whole["evidence"][0]["verification"]["result"], "verified");

    // The disclosure's `useUntil` never passes the credential's `validUntil`.
    assert_eq!(
        entries::effective_valid_until(&stored[0]),
        crate::vc_evidence::credential_valid_until(&cred_out)
    );
}

#[tokio::test]
async fn hcp_14_6_a_credential_that_fails_is_credential_invalid_and_not_stored() {
    let h = Harness::new();
    let now = crate::clock::now();
    let origin = agent_origin("t-bad");
    let err = issuer_creates(&h, &origin, None, now, |subject, token| {
        let mut cred = credential(subject, now);
        cred["proof"] = json!({
            "type": "DataIntegrityProof",
            "cryptosuite": "eddsa-rdfc-2022",
            "created": ts(now - Duration::from_hours(1)),
            "verificationMethod": vm(),
            "proofPurpose": "assertionMethod",
            "proofValue": "z2YwC8z3ap7yx1nZYCg4L3j3ApHsF8kgPdSb5xoS1VR7vPG3F561B52hYnQF9iseabecm3ijx4K1FBTQsCZahKZme",
        });
        entry_body(subject, token, json!([content_item(cred)]))
    })
    .await
    .unwrap_err();
    assert!(
        matches!(err, HcpError::CredentialInvalid("proof")),
        "{err:?}"
    );
    let refusal = err.refusal(create_uri());
    assert!(
        matches!(refusal.code(), RefusalCode::Declared(_)),
        "hcp:credentialInvalid is declared by create: {:?}",
        refusal.code()
    );
    assert!(h.stores.entries().await.unwrap().is_empty());
}

#[tokio::test]
async fn hcp_14_7_a_revoked_content_credential_is_refused() {
    let h = Harness::new();
    let now = crate::clock::now();
    let origin = agent_origin("t-rev");
    let mut cred = Value::Null;
    let err = issuer_creates(
        &h,
        &origin,
        Some(Lists {
            revoked: Some(5),
            purpose: "revocation",
        }),
        now,
        |subject, token| {
            let mut c = with_status(now, "5", "revocation");
            c["credentialSubject"]["id"] = json!(subject);
            cred = c;
            entry_body(subject, token, json!([]))
        },
    )
    .await;
    // The body above carried no evidence: issuer-attested needs a credential.
    assert!(matches!(err, Err(HcpError::Malformed(_))), "{err:?}");
    let signed_cred = signed(cred, now).await;
    let origin = agent_origin("t-rev2");
    let err = issuer_creates(
        &h,
        &origin,
        Some(Lists {
            revoked: Some(5),
            purpose: "revocation",
        }),
        now,
        |subject, token| entry_body(subject, token, json!([content_item(signed_cred)])),
    )
    .await
    .unwrap_err();
    assert!(
        matches!(err, HcpError::CredentialInvalid("status")),
        "{err:?}"
    );
}

#[tokio::test]
async fn hcp_3_7_only_the_issuer_writes_its_credential_as_content() {
    let h = Harness::new();
    let now = crate::clock::now();
    // The person's Management Client is not the issuer.
    let admin = RequestOrigin::new(
        Vid::new(ADMIN),
        Some(Vid::new(ADMIN)),
        Transport::Didcomm,
        format!("urn:uuid:{}", uuid::Uuid::new_v4()),
        None,
    );
    let cred = signed(credential("urn:x:subject", now), now).await;
    let mut body = entry_body("urn:x:subject", "unused", json!([content_item(cred)]));
    body.as_object_mut().unwrap().remove("accessToken");
    let by = ManagementAuthority::from_enrolled_admin(&admin, &Vid::new(ADMIN)).unwrap();
    let err = VtaHcp
        .create_entry(
            &h.ctx(&admin, now).with_credentials(sources(None)),
            EntryAuthor::Person(by),
            serde_json::from_value(body).unwrap(),
        )
        .await
        .unwrap_err();
    assert!(
        matches!(err, HcpError::NotPermitted(NotPermittedCause::NotIssuer)),
        "{err:?}"
    );
    assert_eq!(
        err.refusal(create_uri()).code(),
        RefusalCode::Standard(StandardCode::PermissionDenied)
    );
    assert!(h.stores.entries().await.unwrap().is_empty());
}

#[tokio::test]
async fn hcp_14_2_the_entry_is_bound_to_the_credential() {
    let h = Harness::new();
    let now = crate::clock::now();

    // `credentialSubject.id` is not the entry's subject.
    let cred = signed(credential("urn:x:someone-else", now), now).await;
    let err = issuer_creates(&h, &agent_origin("t-b1"), None, now, |subject, token| {
        entry_body(subject, token, json!([content_item(cred)]))
    })
    .await
    .unwrap_err();
    assert!(
        matches!(err, HcpError::Malformed(m) if m.contains("credentialSubject")),
        "{err:?}"
    );

    // `assertedBy.id` names someone other than the issuer.
    let err = issuer_creates(&h, &agent_origin("t-b2"), None, now, |subject, token| {
        let mut b = entry_body(
            subject,
            token,
            json!([content_item(credential(subject, now))]),
        );
        b["record"]["provenance"]["assertedBy"] = json!({ "id": "did:key:z6MkOther" });
        b
    })
    .await
    .unwrap_err();
    assert!(
        matches!(err, HcpError::Malformed(m) if m.contains("assertedBy")),
        "{err:?}"
    );

    // A content item with no credential.
    let err = issuer_creates(&h, &agent_origin("t-b3"), None, now, |subject, token| {
        let mut b = entry_body(subject, token, Value::Null);
        b["evidence"] = json!([content_item(Value::Null)]);
        b
    })
    .await
    .unwrap_err();
    assert!(matches!(err, HcpError::CredentialInvalid(_)), "{err:?}");

    // A content credential with `person-declared`, and two content items.
    let err = issuer_creates(&h, &agent_origin("t-b4"), None, now, |subject, token| {
        let mut b = entry_body(
            subject,
            token,
            json!([content_item(credential(subject, now))]),
        );
        b["assertion"]["declarationType"] = json!("person-declared");
        b
    })
    .await
    .unwrap_err();
    assert!(
        matches!(err, HcpError::Malformed(m) if m.contains("issuer-attested")),
        "{err:?}"
    );
    let err = issuer_creates(&h, &agent_origin("t-b5"), None, now, |subject, token| {
        let c = content_item(credential(subject, now));
        entry_body(subject, token, json!([c.clone(), c]))
    })
    .await
    .unwrap_err();
    assert!(
        matches!(err, HcpError::Malformed(m) if m.contains("at most one")),
        "{err:?}"
    );
    assert!(h.stores.entries().await.unwrap().is_empty());
}

#[tokio::test]
async fn hcp_14_2_assertion_valid_until_is_no_later_than_the_credentials() {
    let h = Harness::new();
    let now = crate::clock::now();
    let issued = issue(&h, "t-vu", now).await;
    let subject = issued.grant.subject.id.as_str().to_owned();
    let cred = signed(credential(&subject, now), now).await;
    let origin = agent_origin("t-vu");
    let ctx = h.ctx(&origin, now).with_credentials(sources(None));
    let grant = verify_grant(&ctx, &issued.token, &Demand::write("preferences"))
        .await
        .unwrap();
    let mut doc = entry_body(&subject, issued.token.expose(), json!([content_item(cred)]));
    doc["assertion"]["validUntil"] = json!(ts(now + Duration::from_hours(2160)));
    let err = VtaHcp
        .create_entry(
            &ctx,
            EntryAuthor::Grant(Box::new(grant)),
            serde_json::from_value(doc).unwrap(),
        )
        .await
        .unwrap_err();
    assert!(
        matches!(err, HcpError::Malformed(m) if m.contains("validUntil")),
        "{err:?}"
    );
}

#[tokio::test]
async fn hcp_14_8_a_supporting_credential_that_fails_is_kept_as_failed() {
    let h = Harness::new();
    let now = crate::clock::now();
    let issued = issue(&h, "t-sup", now).await;
    let subject = issued.grant.subject.id.as_str().to_owned();
    let good = signed(credential(&subject, now), now).await;
    let mut bad = good.clone();
    bad["credentialSubject"]["name"] = json!("Changed");
    let origin = agent_origin("t-sup");
    let ctx = h.ctx(&origin, now).with_credentials(sources(None));
    let grant = verify_grant(&ctx, &issued.token, &Demand::write("preferences"))
        .await
        .unwrap();
    let doc = json!({
        "schema": entries::ENTRY_SCHEMA,
        "subject": { "id": subject },
        "content": { "profile": crate::stub::fixtures::TEXT_PROFILE, "value": "A member" },
        "assertion": { "declarationType": "person-declared" },
        "classification": { "categories": ["preferences"] },
        "record": { "provenance": { "source": "person-input" } },
        "evidence": [
            { "role": "supports", "type": "verifiable-credential", "credential": good },
            { "role": "supports", "type": "verifiable-credential", "credential": bad,
              "verification": { "result": "verified", "at": "2020-01-01T00:00:00Z" } },
            { "role": "supports", "type": "https://example.org/evidence/photo", "credential": {} },
        ],
        "accessToken": issued.token.expose(),
    });
    let r = VtaHcp
        .create_entry(
            &ctx,
            EntryAuthor::Grant(Box::new(grant)),
            serde_json::from_value(doc).unwrap(),
        )
        .await
        .unwrap();
    assert_valid(&r);
    let r = serde_json::to_value(r).unwrap();
    let ev = &r["entry"]["evidence"];
    assert_eq!(ev[0]["verification"]["result"], "verified");
    assert_eq!(ev[1]["verification"]["result"], "failed");
    assert!(
        ev[2].get("verification").is_none(),
        "an unknown type is not interpreted"
    );
    // A verified supporting credential never raises assurance (HCP 14.8).
    assert_eq!(
        r["entry"]["standing"]["assurance"],
        entries::ASSURANCE_UNVERIFIED
    );
}

/// A revision replaces `evidence` whole (HCP 5.2.4): the issuer's new
/// credential is verified again, and a revision without one leaves an
/// `issuer-attested` entry with nothing to rest on, so it is refused.
#[tokio::test]
async fn hcp_5_2_4_a_revision_re_verifies_the_new_credential() {
    let h = Harness::new();
    let now = crate::clock::now();
    let issued = issue(&h, "t-rv", now).await;
    let subject = issued.grant.subject.id.as_str().to_owned();
    let origin = agent_origin("t-rv");
    let ctx = h.ctx(&origin, now).with_credentials(sources(None));
    let grant = verify_grant(&ctx, &issued.token, &Demand::write("preferences"))
        .await
        .unwrap();
    let cred = signed(credential(&subject, now), now).await;
    let doc = entry_body(&subject, issued.token.expose(), json!([content_item(cred)]));
    let created = VtaHcp
        .create_entry(
            &ctx,
            EntryAuthor::Grant(Box::new(grant)),
            serde_json::from_value(doc).unwrap(),
        )
        .await
        .unwrap();
    let r#ref = serde_json::to_value(created).unwrap()["entry"]["ref"].clone();
    let grant = verify_grant(&ctx, &issued.token, &Demand::write_any())
        .await
        .unwrap();
    let revise = |evidence: Value| {
        let mut body = json!({
            "accessToken": issued.token.expose(),
            "ref": r#ref,
            "expectedVersion": 1,
            "reason": "renewed",
            "content": { "profile": VC_EVIDENCE_PROFILE, "evidence": 0 },
        });
        if !evidence.is_null() {
            body["evidence"] = evidence;
        }
        serde_json::from_value::<crate::wire::entries_revise::Payload>(body).unwrap()
    };

    // No evidence: omitted means none, and the content names no credential.
    let err = VtaHcp
        .revise_entry(&ctx, &grant, &revise(Value::Null))
        .await
        .unwrap_err();
    assert!(matches!(err, HcpError::Malformed(_)), "{err:?}");

    // A tampered credential: refused, nothing changed.
    let mut bad = signed(credential(&subject, now), now).await;
    bad["credentialSubject"]["name"] = json!("Changed");
    let err = VtaHcp
        .revise_entry(&ctx, &grant, &revise(json!([content_item(bad)])))
        .await
        .unwrap_err();
    assert!(
        matches!(err, HcpError::CredentialInvalid("proof")),
        "{err:?}"
    );
    assert_eq!(h.stores.entries().await.unwrap()[0].version.get(), 1);

    // A good one: version 2, verified.
    let mut renewed = credential(&subject, now);
    renewed["validUntil"] = json!(ts(now + Duration::from_hours(1440)));
    let renewed = signed(renewed, now).await;
    let r = VtaHcp
        .revise_entry(&ctx, &grant, &revise(json!([content_item(renewed)])))
        .await
        .unwrap();
    let r = serde_json::to_value(r).unwrap();
    assert_eq!(r["entry"]["version"], 2);
    assert_eq!(
        r["entry"]["evidence"][0]["verification"]["result"],
        "verified"
    );
    assert_eq!(
        r["entry"]["standing"]["assurance"],
        entries::ASSURANCE_CRYPTOGRAPHICALLY_VERIFIED
    );
}

// ---- security review regressions -----------------------------------------

/// `credential` with the member `term` moved under its absolute IRI, as an
/// expanded value where `typed`: the same RDF dataset, so the same proof,
/// but hidden from a JSON read of `term`.
fn rekeyed(mut credential: Value, term: &str, typed: bool) -> Value {
    let o = credential.as_object_mut().unwrap();
    let v = o.remove(term).unwrap();
    let v = if typed {
        json!({ "@value": v, "@type": "http://www.w3.org/2001/XMLSchema#dateTime" })
    } else {
        v
    };
    o.insert(format!("https://www.w3.org/2018/credentials#{term}"), v);
    credential
}

/// Review finding 1: a revoked credential whose `credentialStatus` is
/// re-keyed under its IRI must still fail its status, never verify.
#[tokio::test]
async fn hcp_14_7_a_status_hidden_under_its_iri_fails_as_status() {
    let now = crate::clock::now();
    let cred = signed(with_status(now, "7", "revocation"), now).await;
    let hidden = rekeyed(cred, "credentialStatus", false);
    let revoked = sources(Some(Lists {
        revoked: Some(7),
        purpose: "revocation",
    }));
    assert_eq!(
        verify_credential(&hidden, Some(&revoked), now).await,
        Err(Failure::Status)
    );
    // A compact IRI is refused the same way.
    let mut compact = signed(with_status(now, "7", "revocation"), now).await;
    let v = compact
        .as_object_mut()
        .unwrap()
        .remove("credentialStatus")
        .unwrap();
    compact["cred:credentialStatus"] = v;
    assert_eq!(
        verify_credential(&compact, Some(&revoked), now).await,
        Err(Failure::Status)
    );
}

/// Review finding 1: an expired credential whose `validUntil` is re-keyed
/// under its IRI, as a typed value, fails its validity period, and
/// `credential_valid_until` never reads it as unbounded for a stored one.
#[tokio::test]
async fn hcp_14_6_a_validity_hidden_under_its_iri_fails_as_validity() {
    let now = crate::clock::now();
    let mut cred = credential("urn:x:subject", now);
    cred["validFrom"] = json!(ts(now - Duration::from_hours(240)));
    cred["validUntil"] = json!(ts(now - Duration::from_hours(24)));
    let cred = signed(cred, now - Duration::from_hours(48)).await;
    let hidden = rekeyed(cred, "validUntil", true);
    assert_eq!(
        verify_credential(&hidden, Some(&sources(None)), now).await,
        Err(Failure::Validity)
    );
    let hidden_from = rekeyed(credential("urn:x:subject", now), "validFrom", true);
    assert_eq!(
        verify_credential(&hidden_from, Some(&sources(None)), now).await,
        Err(Failure::Validity)
    );
}

/// Review findings 1 and 4: nulls and empty arrays (dropped from the signed
/// dataset), keywords other than `@id`/`@type`/`@value`, other IRI keys, and
/// a nested `@context` are refused before the proof is checked.
#[tokio::test]
async fn hcp_14_2_what_the_checks_read_is_what_the_proof_covers() {
    let now = crate::clock::now();
    let src = sources(None);
    let base = signed(credential("urn:x:subject", now), now).await;
    let with = |pointer: &str, key: &str, v: Value| {
        let mut c = base.clone();
        c.pointer_mut(pointer).unwrap()[key] = v;
        c
    };
    let cases = [
        (with("", "validUntil", Value::Null), Failure::Form),
        (
            with("/credentialSubject", "nickname", Value::Null),
            Failure::Form,
        ),
        (with("/credentialSubject", "tags", json!([])), Failure::Form),
        (with("", "@graph", json!({})), Failure::Form),
        (with("", "@included", json!({})), Failure::Form),
        (
            with("/credentialSubject", "https://example.org/x", json!("y")),
            Failure::Form,
        ),
        (
            with(
                "/credentialSubject",
                "@context",
                json!({ "@vocab": "https://evil.example/" }),
            ),
            Failure::Context,
        ),
    ];
    for (c, want) in cases {
        assert_eq!(
            verify_credential(&c, Some(&src), now).await.map(|_| ()),
            Err(want),
            "{c:#}"
        );
    }
    // Too deep.
    let mut deep = json!("leaf");
    for _ in 0..40 {
        deep = json!({ "n": deep });
    }
    assert_eq!(
        verify_credential(&with("/credentialSubject", "d", deep), Some(&src), now)
            .await
            .map(|_| ()),
        Err(Failure::Form)
    );
    // The W3C B.1 form (`@id`/`@type` aliases, the proof's own context) passes.
    verify_credential(&base, Some(&src), now).await.unwrap();
}

/// Lists for any URL, counting the fetches, each list clear.
struct Counting {
    fetched: std::sync::Mutex<Vec<String>>,
}

#[async_trait]
impl StatusLists for Counting {
    async fn fetch(&self, url: &str, issuer: &str) -> Result<StatusListDoc, String> {
        self.fetched.lock().unwrap().push(url.to_owned());
        let mut doc = Lists {
            revoked: None,
            purpose: "revocation",
        }
        .fetch(STATUS_URL, issuer)
        .await?;
        doc.purpose = "revocation".into();
        Ok(doc)
    }
}

/// A signed credential whose status entries name `urls`.
async fn with_lists(urls: &[String], now: SystemTime) -> Value {
    let mut c = credential("urn:x:subject", now);
    c["credentialStatus"] = json!(
        urls.iter()
            .map(|u| json!({
                "id": format!("{u}#3"),
                "type": "BitstringStatusListEntry",
                "statusPurpose": "revocation",
                "statusListIndex": "3",
                "statusListCredential": u,
            }))
            .collect::<Vec<_>>()
    );
    signed(c, now).await
}

/// Review finding 2: one write's verification fetches each status list once,
/// at most `MAX_STATUS_FETCHES_PER_WRITE` in all, and nothing past its
/// deadline; over budget, a credential fails its status.
#[tokio::test]
async fn hcp_14_7_a_write_fetches_within_its_budget() {
    let now = crate::clock::now();
    let counting = Arc::new(Counting {
        fetched: std::sync::Mutex::new(Vec::new()),
    });
    let src = CredentialSources::new(
        Arc::new(IssuerKeys),
        Some(counting.clone() as Arc<dyn StatusLists>),
    );
    let url = |i: usize| format!("https://issuer{i}.example/status");
    let mut budget = Budget::new();

    // The same list named by three credentials: fetched once.
    let same = with_lists(&[url(0)], now).await;
    for _ in 0..3 {
        verify_credential_within(&same, Some(&src), now, &mut budget)
            .await
            .unwrap();
    }
    assert_eq!(counting.fetched.lock().unwrap().len(), 1);

    // Three more distinct lists reach the cap; a fifth is over it.
    let three = with_lists(&[url(1), url(2), url(3)], now).await;
    verify_credential_within(&three, Some(&src), now, &mut budget)
        .await
        .unwrap();
    let over = with_lists(&[url(4)], now).await;
    assert_eq!(
        verify_credential_within(&over, Some(&src), now, &mut budget)
            .await
            .map(|_| ()),
        Err(Failure::Status)
    );
    assert_eq!(
        budget.fetches(),
        crate::vc_evidence::MAX_STATUS_FETCHES_PER_WRITE
    );
    assert_eq!(counting.fetched.lock().unwrap().len(), 4);

    // Past the deadline nothing is fetched or resolved.
    let mut spent = Budget::until(tokio::time::Instant::now());
    assert!(
        verify_credential_within(&over, Some(&src), now, &mut spent)
            .await
            .is_err()
    );
    assert_eq!(counting.fetched.lock().unwrap().len(), 4);
}

/// Review finding 3: only its issuer revises an `issuer-attested` entry
/// (HCP 3.7, 4.2.6): another Context Client with `write` on the category,
/// and the person, are refused, and the entry is unchanged.
#[tokio::test]
async fn hcp_4_2_6_only_the_issuer_revises_an_issuer_attested_entry() {
    let h = Harness::new();
    let now = crate::clock::now();
    let issued = issue(&h, "t-own", now).await;
    let subject = issued.grant.subject.id.as_str().to_owned();
    let origin = agent_origin("t-own");
    let ctx = h.ctx(&origin, now).with_credentials(sources(None));
    let grant = verify_grant(&ctx, &issued.token, &Demand::write("preferences"))
        .await
        .unwrap();
    let cred = signed(credential(&subject, now), now).await;
    let doc = entry_body(&subject, issued.token.expose(), json!([content_item(cred)]));
    VtaHcp
        .create_entry(
            &ctx,
            EntryAuthor::Grant(Box::new(grant)),
            serde_json::from_value(doc).unwrap(),
        )
        .await
        .unwrap();

    // Another client, granted read and write on the category, finds it.
    let other = RequestOrigin::new(
        Vid::new(OTHER),
        Some(Vid::new(OTHER)),
        Transport::Tsp,
        "urn:uuid:00000000-0000-4000-8000-0000000000dd",
        Some("t-other".to_owned()),
    );
    let payload = crate::tests::request_payload();
    let out = crate::stub::StubHcp
        .request_grant(
            &h.ctx(&other, now),
            crate::provider::GrantRequest {
                payload: &payload,
                payload_digest: "digest-other",
                consent: crate::provider::ConsentStatus::NotRaised,
            },
        )
        .await
        .unwrap();
    let crate::provider::GrantRequestOutcome::Issued(theirs) = out else {
        panic!("the stub approves at once");
    };
    let octx = h.ctx(&other, now).with_credentials(sources(None));
    let read = verify_grant(&octx, &theirs.token, &Demand::read(None, PURPOSE))
        .await
        .unwrap();
    let q: crate::wire::entries_query::Payload = serde_json::from_value(json!({
        "accessToken": theirs.token.expose(), "purpose": PURPOSE, "query": "member",
    }))
    .unwrap();
    let found =
        serde_json::to_value(VtaHcp.query_entries(&octx, &read, &q).await.unwrap()).unwrap();
    let r#ref = found["entries"][0]["ref"].clone();
    assert!(r#ref.is_string(), "{found:#}");

    // It may not strip the issuer's credential to rewrite the statement.
    let write = verify_grant(&octx, &theirs.token, &Demand::write_any())
        .await
        .unwrap();
    let revise: crate::wire::entries_revise::Payload = serde_json::from_value(json!({
        "accessToken": theirs.token.expose(),
        "ref": r#ref,
        "expectedVersion": 1,
        "reason": "overwrite",
        "content": { "profile": crate::stub::fixtures::TEXT_PROFILE, "value": "Not a member" },
        "assertion": { "declarationType": "person-declared" },
    }))
    .unwrap();
    let err = VtaHcp
        .revise_entry(&octx, &write, &revise)
        .await
        .unwrap_err();
    assert!(
        matches!(err, HcpError::NotPermitted(NotPermittedCause::NotIssuer)),
        "{err:?}"
    );

    // Nor may the person, who withdraws it instead.
    let admin = crate::tests::admin_origin();
    let by = ManagementAuthority::from_enrolled_admin(&admin, &Vid::new(ADMIN)).unwrap();
    let id = h.stores.entries().await.unwrap()[0].id.clone();
    let managed: crate::wire::entries_revise_0_2::Payload = serde_json::from_value(json!({
        "entryId": id.as_str(),
        "expectedVersion": 1,
        "reason": "overwrite",
        "content": { "profile": crate::stub::fixtures::TEXT_PROFILE, "value": "Not a member" },
        "assertion": { "declarationType": "person-declared" },
    }))
    .unwrap();
    let err = VtaHcp
        .revise_entry_managed(&h.ctx(&admin, now), &by, &managed)
        .await
        .unwrap_err();
    assert!(
        matches!(err, HcpError::NotPermitted(NotPermittedCause::NotIssuer)),
        "{err:?}"
    );
    assert_eq!(h.stores.entries().await.unwrap()[0].version.get(), 1);
}

// ---- status after ingest (HCP 14.7) -------------------------------------

/// A status list whose set bit and purpose a test changes between passes.
struct Switch {
    state: std::sync::Mutex<(Option<usize>, &'static str)>,
}

impl Switch {
    fn new(purpose: &'static str) -> Arc<Self> {
        Arc::new(Self {
            state: std::sync::Mutex::new((None, purpose)),
        })
    }

    fn set(&self, bit: Option<usize>) {
        self.state.lock().unwrap().0 = bit;
    }
}

#[async_trait]
impl StatusLists for Switch {
    async fn fetch(&self, url: &str, issuer: &str) -> Result<StatusListDoc, String> {
        let (revoked, purpose) = *self.state.lock().unwrap();
        Lists { revoked, purpose }.fetch(url, issuer).await
    }
}

fn cached_sources(lists: &Arc<Switch>, cache: &Arc<StatusCache>) -> CredentialSources {
    CredentialSources::new(
        Arc::new(IssuerKeys),
        Some(lists.clone() as Arc<dyn StatusLists>),
    )
    .with_cache(cache.clone())
}

/// The provider's own origin, as the spine's sweep acts.
fn provider_origin() -> RequestOrigin {
    let id =
        crate::entries::provider_id(&Harness::new().ctx(&agent_origin("p"), crate::clock::now()));
    RequestOrigin::new(
        Vid::new(id.clone()),
        Some(Vid::new(id)),
        Transport::Didcomm,
        "urn:uuid:00000000-0000-4000-8000-0000000000cc",
        None,
    )
}

/// The issuer's credential with a status entry at index 7 of `purpose`'s
/// list, created as an entry through `sources`; the grant and the `ref`.
async fn create_with_status(
    h: &Harness,
    purpose: &str,
    sources: CredentialSources,
    now: SystemTime,
) -> (crate::provider::IssuedGrant, Value) {
    let issued = issue(h, "t-st", now).await;
    let subject = issued.grant.subject.id.as_str().to_owned();
    let mut cred = with_status(now, "7", purpose);
    cred["credentialSubject"]["id"] = json!(subject);
    let cred = signed(cred, now).await;
    let origin = agent_origin("t-st");
    let ctx = h.ctx(&origin, now).with_credentials(sources);
    let grant = verify_grant(&ctx, &issued.token, &Demand::write("preferences"))
        .await
        .unwrap();
    let doc = entry_body(&subject, issued.token.expose(), json!([content_item(cred)]));
    let r = VtaHcp
        .create_entry(
            &ctx,
            EntryAuthor::Grant(Box::new(grant)),
            serde_json::from_value(doc).unwrap(),
        )
        .await
        .unwrap();
    let r#ref = serde_json::to_value(r).unwrap()["entry"]["ref"].clone();
    (issued, r#ref)
}

/// How many entries the issuer's query discloses at `now`.
async fn disclosed(
    h: &Harness,
    issued: &crate::provider::IssuedGrant,
    sources: CredentialSources,
    now: SystemTime,
) -> usize {
    let origin = agent_origin("t-st");
    let ctx = h.ctx(&origin, now).with_credentials(sources);
    let grant = verify_grant(&ctx, &issued.token, &Demand::read(None, PURPOSE))
        .await
        .unwrap();
    let q: crate::wire::entries_query::Payload = serde_json::from_value(json!({
        "accessToken": issued.token.expose(), "purpose": PURPOSE, "query": "member",
    }))
    .unwrap();
    let r = serde_json::to_value(VtaHcp.query_entries(&ctx, &grant, &q).await.unwrap()).unwrap();
    r["entries"].as_array().unwrap().len()
}

/// The issuer's get of `ref` at `now`.
async fn get(
    h: &Harness,
    issued: &crate::provider::IssuedGrant,
    r#ref: &Value,
    sources: CredentialSources,
    now: SystemTime,
) -> Result<Value, HcpError> {
    let origin = agent_origin("t-st");
    let ctx = h.ctx(&origin, now).with_credentials(sources);
    let grant = verify_grant(&ctx, &issued.token, &Demand::read(None, PURPOSE)).await?;
    let p: crate::wire::entries_get::Payload = serde_json::from_value(json!({
        "accessToken": issued.token.expose(), "purpose": PURPOSE, "ref": r#ref,
    }))
    .unwrap();
    Ok(serde_json::to_value(VtaHcp.get_entry(&ctx, &grant, &p).await?).unwrap())
}

async fn sweep(h: &Harness, sources: CredentialSources, now: SystemTime) -> RefreshOutcome {
    let origin = provider_origin();
    refresh_statuses(&h.ctx(&origin, now).with_credentials(sources))
        .await
        .unwrap()
}

/// `context.credentialStatus` rows, as `hcp/audit/read` answers them.
async fn status_events(h: &Harness) -> Vec<Value> {
    let origin = crate::tests::admin_origin();
    let ctx = h.ctx(&origin, crate::clock::now());
    let by = ManagementAuthority::from_enrolled_admin(&origin, &Vid::new(ADMIN)).unwrap();
    let mut out = Vec::new();
    for row in crate::events::index_rows(&h.stores).await.unwrap() {
        if row.event.kind == crate::events::HcpEventKind::ContextCredentialStatus {
            out.push(crate::audit::event_json(&ctx, &by, &row).await.unwrap());
        }
    }
    out
}

/// HCP 14.7, "Before disclosure": a disclosure reads the cached list only,
/// never fetching; a list older than `credential_status_interval` withholds
/// the entry from query and get until the sweep re-reads it; no cache at all
/// withholds it too.
#[tokio::test]
async fn hcp_14_7_a_disclosure_needs_a_list_cached_within_the_interval() {
    let h = Harness::new();
    let now = crate::clock::now();
    let lists = Switch::new("revocation");
    let cache = Arc::new(StatusCache::new());
    let src = || cached_sources(&lists, &cache);
    let (issued, r#ref) = create_with_status(&h, "revocation", src(), now).await;
    assert_eq!(cache.len(), 1, "ingest fills the cache");

    assert_eq!(disclosed(&h, &issued, src(), now).await, 1);
    get(&h, &issued, &r#ref, src(), now).await.unwrap();

    // With no cache, a credential with a status is never disclosed.
    let bare = || {
        sources(Some(Lists {
            revoked: None,
            purpose: "revocation",
        }))
    };
    assert_eq!(disclosed(&h, &issued, bare(), now).await, 0);

    // Past the interval (one hour by default) with no sweep: withheld.
    let later = now + Duration::from_mins(90);
    assert_eq!(disclosed(&h, &issued, src(), later).await, 0);
    let err = get(&h, &issued, &r#ref, src(), later).await.unwrap_err();
    assert!(
        matches!(
            err,
            HcpError::OutsideGrant(crate::error::OutsideGrantCause::CredentialStatus)
        ),
        "{err:?}"
    );

    // The sweep re-reads the list; disclosed again.
    let o = sweep(&h, src(), later).await;
    assert_eq!((o.checked, o.changed, o.unknown), (1, 0, 0));
    assert_eq!(disclosed(&h, &issued, src(), later).await, 1);

    // A list that cannot be fetched changes nothing and ages out.
    let failing = Switch::new("refresh");
    let o = sweep(
        &h,
        cached_sources(&failing, &cache),
        later + Duration::from_mins(40),
    )
    .await;
    assert_eq!(o.unknown, 1);
    assert_eq!(
        h.stores.entries().await.unwrap()[0].status,
        EntryStatus::Active
    );
}

/// HCP 14.7, "Resting states": revocation moves the entry to `revoked`,
/// recorded as `context.credentialStatus` before it is stored; a revoked
/// entry is never disclosed and is left only by a revision carrying a new
/// credential that verifies.
#[tokio::test]
async fn hcp_14_7_a_revoked_credential_revokes_its_entry() {
    let h = Harness::new();
    let now = crate::clock::now();
    let lists = Switch::new("revocation");
    let cache = Arc::new(StatusCache::new());
    let src = || cached_sources(&lists, &cache);
    let (issued, r#ref) = create_with_status(&h, "revocation", src(), now).await;

    // Within half the interval the sweep reads the cache: no change seen yet.
    lists.set(Some(7));
    let o = sweep(&h, src(), now + Duration::from_mins(10)).await;
    assert_eq!(o.changed, 0);
    let t = now + Duration::from_mins(40);
    let o = sweep(&h, src(), t).await;
    assert_eq!(o.changed, 1);
    assert_eq!(
        h.stores.entries().await.unwrap()[0].status,
        EntryStatus::Revoked
    );
    assert_eq!(disclosed(&h, &issued, src(), t).await, 0);
    assert!(get(&h, &issued, &r#ref, src(), t).await.is_err());

    let events = status_events(&h).await;
    assert_eq!(events.len(), 1);
    assert_eq!(events[0]["eventType"], "context.credentialStatus");
    assert_eq!(
        events[0]["data"],
        json!({ "evidence": 0, "role": "content", "status": "revoked", "entryStatus": "revoked" })
    );
    assert_eq!(
        events[0]["participants"]["initiator"]["role"],
        "hcp-provider"
    );
    assert!(
        !events[0].to_string().contains(STATUS_URL),
        "never the list or the index"
    );

    // Revoked is terminal for the sweep.
    lists.set(None);
    let o = sweep(&h, src(), t + Duration::from_hours(1)).await;
    assert_eq!(o.changed, 0);

    // The issuer revises: the revoked credential again is refused, a new
    // one (no status) returns the entry to `active`.
    let origin = agent_origin("t-st");
    let ctx = h.ctx(&origin, t).with_credentials(src());
    let grant = verify_grant(&ctx, &issued.token, &Demand::write_any())
        .await
        .unwrap();
    let revise = |cred: Value| {
        serde_json::from_value::<crate::wire::entries_revise::Payload>(json!({
            "accessToken": issued.token.expose(),
            "ref": r#ref,
            "expectedVersion": 1,
            "reason": "reissued",
            "content": { "profile": VC_EVIDENCE_PROFILE, "evidence": 0 },
            "evidence": [content_item(cred)],
        }))
        .unwrap()
    };
    let subject = issued.grant.subject.id.as_str().to_owned();
    lists.set(Some(7));
    let mut old = with_status(now, "7", "revocation");
    old["credentialSubject"]["id"] = json!(subject);
    let old = signed(old, now).await;
    let err = VtaHcp
        .revise_entry(&ctx, &grant, &revise(old))
        .await
        .unwrap_err();
    assert!(
        matches!(err, HcpError::CredentialInvalid("status")),
        "{err:?}"
    );
    let fresh = signed(credential(&subject, now), now).await;
    VtaHcp
        .revise_entry(&ctx, &grant, &revise(fresh))
        .await
        .unwrap();
    let stored = &h.stores.entries().await.unwrap()[0];
    assert_eq!(stored.status, EntryStatus::Active);
    assert_eq!(stored.version.get(), 2);
}

/// HCP 14.7: a suspension moves the entry to `suspended` and back to
/// `active` once lifted, each change recorded.
#[tokio::test]
async fn hcp_14_7_a_suspension_is_reversible() {
    let h = Harness::new();
    let now = crate::clock::now();
    let lists = Switch::new("suspension");
    let cache = Arc::new(StatusCache::new());
    let src = || cached_sources(&lists, &cache);
    let (issued, _) = create_with_status(&h, "suspension", src(), now).await;

    lists.set(Some(7));
    let t1 = now + Duration::from_mins(31);
    assert_eq!(sweep(&h, src(), t1).await.changed, 1);
    assert_eq!(
        h.stores.entries().await.unwrap()[0].status,
        EntryStatus::Suspended
    );
    assert_eq!(disclosed(&h, &issued, src(), t1).await, 0);

    lists.set(None);
    let t2 = t1 + Duration::from_mins(31);
    assert_eq!(sweep(&h, src(), t2).await.changed, 1);
    assert_eq!(
        h.stores.entries().await.unwrap()[0].status,
        EntryStatus::Active
    );
    assert_eq!(disclosed(&h, &issued, src(), t2).await, 1);

    let statuses: Vec<(Value, Value)> = status_events(&h)
        .await
        .iter()
        .map(|e| {
            (
                e["data"]["status"].clone(),
                e["data"]["entryStatus"].clone(),
            )
        })
        .collect();
    assert_eq!(
        statuses,
        vec![
            (json!("suspended"), json!("suspended")),
            (json!("valid"), json!("active")),
        ]
    );
}

/// Who withdraws: the client, by `ref`, or the person's Management Client, by `entryId`.
#[derive(Clone, Copy, Debug)]
enum By {
    Client,
    Management,
}

/// Withdraw the harness's one entry, and check the answer.
async fn withdraw(
    h: &Harness,
    by: By,
    issued: &crate::provider::IssuedGrant,
    r#ref: &Value,
    now: SystemTime,
) {
    let answer = match by {
        By::Client => {
            let origin = agent_origin("t-st");
            let ctx = h.ctx(&origin, now);
            let grant = verify_grant(&ctx, &issued.token, &Demand::write_any())
                .await
                .unwrap();
            let p: crate::wire::entries_withdraw::Payload = serde_json::from_value(json!({
                "accessToken": issued.token.expose(), "ref": r#ref, "reason": "forget it",
            }))
            .unwrap();
            serde_json::to_value(VtaHcp.withdraw_entry(&ctx, &grant, &p).await.unwrap())
        }
        By::Management => {
            let origin = crate::tests::admin_origin();
            let ctx = h.ctx(&origin, now);
            let by = ManagementAuthority::from_enrolled_admin(&origin, &Vid::new(ADMIN)).unwrap();
            let id = h.stores.entries().await.unwrap()[0].id.clone();
            let p: crate::wire::entries_withdraw_0_2::Payload = serde_json::from_value(json!({
                "entryId": id.as_str(), "reason": "forget it",
            }))
            .unwrap();
            serde_json::to_value(VtaHcp.withdraw_entry_managed(&ctx, &by, &p).await.unwrap())
        }
    };
    assert_eq!(answer.unwrap()["status"], "deleted", "{by:?}");
}

/// HCP 5.2.5: a withdrawal while the content credential is suspended stands
/// once the suspension is lifted.
#[tokio::test]
async fn hcp_5_2_5_a_suspended_entry_is_withdrawn_for_good() {
    for by in [By::Client, By::Management] {
        let h = Harness::new();
        let now = crate::clock::now();
        let lists = Switch::new("suspension");
        let cache = Arc::new(StatusCache::new());
        let src = || cached_sources(&lists, &cache);
        let (issued, r#ref) = create_with_status(&h, "suspension", src(), now).await;
        lists.set(Some(7));
        let t1 = now + Duration::from_mins(31);
        assert_eq!(sweep(&h, src(), t1).await.changed, 1);

        withdraw(&h, by, &issued, &r#ref, t1).await;

        lists.set(None);
        let t2 = t1 + Duration::from_mins(31);
        sweep(&h, src(), t2).await;
        assert_eq!(disclosed(&h, &issued, src(), t2).await, 0, "{by:?}");
        assert!(get(&h, &issued, &r#ref, src(), t2).await.is_err(), "{by:?}");
        assert_eq!(
            h.stores.entries().await.unwrap()[0].status,
            EntryStatus::Deleted,
            "{by:?}"
        );
    }
}

/// HCP 5.2.5: a withdrawn entry takes no revision, also when its credential
/// was revoked before the withdrawal and the revision brings a valid one.
#[tokio::test]
async fn hcp_5_2_5_a_revoked_entry_is_withdrawn_for_good() {
    for by in [By::Client, By::Management] {
        let h = Harness::new();
        let now = crate::clock::now();
        let lists = Switch::new("revocation");
        let cache = Arc::new(StatusCache::new());
        let src = || cached_sources(&lists, &cache);
        let (issued, r#ref) = create_with_status(&h, "revocation", src(), now).await;
        lists.set(Some(7));
        let t = now + Duration::from_mins(31);
        assert_eq!(sweep(&h, src(), t).await.changed, 1);

        withdraw(&h, by, &issued, &r#ref, t).await;

        let subject = issued.grant.subject.id.as_str().to_owned();
        let fresh = signed(credential(&subject, now), now).await;
        let origin = agent_origin("t-st");
        let ctx = h.ctx(&origin, t).with_credentials(src());
        let grant = verify_grant(&ctx, &issued.token, &Demand::write_any())
            .await
            .unwrap();
        let revision: crate::wire::entries_revise::Payload = serde_json::from_value(json!({
            "accessToken": issued.token.expose(),
            "ref": r#ref,
            "expectedVersion": 1,
            "reason": "reissued",
            "content": { "profile": VC_EVIDENCE_PROFILE, "evidence": 0 },
            "evidence": [content_item(fresh)],
        }))
        .unwrap();
        let revised = VtaHcp.revise_entry(&ctx, &grant, &revision).await;
        assert!(revised.is_err(), "{by:?}");
        assert_eq!(disclosed(&h, &issued, src(), t).await, 0, "{by:?}");
        assert_eq!(
            h.stores.entries().await.unwrap()[0].status,
            EntryStatus::Deleted,
            "{by:?}"
        );
    }
}

/// HCP 14.6: an entry whose content credential has expired reads as
/// `expired` to the Management Client and is disclosed by neither query nor
/// get.
#[tokio::test]
async fn hcp_14_6_an_expired_credential_expires_its_entry() {
    let h = Harness::new();
    let now = crate::clock::now();
    let origin = agent_origin("t-st");
    let issued = issue(&h, "t-st", now).await;
    let subject = issued.grant.subject.id.as_str().to_owned();
    let mut cred = credential(&subject, now);
    cred["validUntil"] = json!(ts(now + Duration::from_hours(1)));
    let cred = signed(cred, now).await;
    let ctx = h.ctx(&origin, now).with_credentials(sources(None));
    let grant = verify_grant(&ctx, &issued.token, &Demand::write("preferences"))
        .await
        .unwrap();
    let doc = entry_body(&subject, issued.token.expose(), json!([content_item(cred)]));
    let r = VtaHcp
        .create_entry(
            &ctx,
            EntryAuthor::Grant(Box::new(grant)),
            serde_json::from_value(doc).unwrap(),
        )
        .await
        .unwrap();
    let r#ref = serde_json::to_value(r).unwrap()["entry"]["ref"].clone();
    get(&h, &issued, &r#ref, sources(None), now).await.unwrap();

    let later = now + Duration::from_hours(2);
    assert_eq!(disclosed(&h, &issued, sources(None), later).await, 0);
    let err = get(&h, &issued, &r#ref, sources(None), later)
        .await
        .unwrap_err();
    assert!(
        matches!(
            err,
            HcpError::OutsideGrant(crate::error::OutsideGrantCause::Expired)
        ),
        "{err:?}"
    );
    let admin = crate::tests::admin_origin();
    let stored = &h.stores.entries().await.unwrap()[0];
    let whole = entries::entry_json(&h.ctx(&admin, later), stored)
        .await
        .unwrap();
    assert_eq!(whole["record"]["status"], "expired");
    let whole = entries::entry_json(&h.ctx(&admin, now), stored)
        .await
        .unwrap();
    assert_eq!(whole["record"]["status"], "active");
}

/// HCP 5.4.3: an imported entry's credentials are verified again; one that
/// fails is rejected as credential invalid, naming no check.
#[tokio::test]
async fn hcp_5_4_3_an_import_re_verifies_its_credentials() {
    let h = Harness::new();
    let now = crate::clock::now();
    let issued = issue(&h, "t-st", now).await;
    let subject = issued.grant.subject.id.as_str().to_owned();
    let cred = signed(credential(&subject, now), now).await;
    let origin = agent_origin("t-st");
    let ctx = h.ctx(&origin, now).with_credentials(sources(None));
    let grant = verify_grant(&ctx, &issued.token, &Demand::write("preferences"))
        .await
        .unwrap();
    let doc = entry_body(&subject, issued.token.expose(), json!([content_item(cred)]));
    VtaHcp
        .create_entry(
            &ctx,
            EntryAuthor::Grant(Box::new(grant)),
            serde_json::from_value(doc).unwrap(),
        )
        .await
        .unwrap();
    let admin = crate::tests::admin_origin();
    let by = ManagementAuthority::from_enrolled_admin(&admin, &Vid::new(ADMIN)).unwrap();
    let ex: crate::wire::export::Payload = serde_json::from_value(json!({})).unwrap();
    let exported =
        serde_json::to_value(VtaHcp.export(&h.ctx(&admin, now), &by, &ex).await.unwrap()).unwrap()
            ["export"]
            .clone();

    let fresh = Harness::new();
    let o = import_one(&fresh, exported.clone(), now).await;
    assert_eq!(o["outcome"], "imported", "{o}");
    let held = &fresh.stores.entries().await.unwrap()[0];
    let write = serde_json::to_value(&held.write).unwrap();
    assert_eq!(write["evidence"][0]["verification"]["result"], "verified");
    assert_eq!(write["evidence"][0]["verification"]["at"], entries::at(now));

    let mut tampered = exported;
    tampered["entries"][0]["evidence"][0]["credential"]["credentialSubject"]["name"] =
        json!("Changed");
    let other = Harness::new();
    let o = import_one(&other, tampered, now).await;
    assert_eq!(o["outcome"], "rejected");
    assert_eq!(o["reason"], "entry not accepted: credential invalid");
    assert!(other.stores.entries().await.unwrap().is_empty());
}

/// Import `export` into `h` as the Management Client; the first outcome.
async fn import_one(h: &Harness, export: Value, now: SystemTime) -> Value {
    let admin = crate::tests::admin_origin();
    let received = json!({ "export": export });
    let payload: crate::wire::import::Payload = serde_json::from_value(received.clone()).unwrap();
    let ctx = h.ctx(&admin, now).with_credentials(sources(None));
    let by = ManagementAuthority::from_enrolled_admin(&admin, &Vid::new(ADMIN)).unwrap();
    let r = VtaHcp.import(&ctx, &by, &payload, &received).await.unwrap();
    serde_json::to_value(&r.response).unwrap()["outcomes"][0].clone()
}

// ---- what a write was admitted on, after the credentials are verified ----

/// What changes while an entry's credential is verified.
#[derive(Clone, Copy, Debug, PartialEq)]
enum Change {
    Nothing,
    Sender,
    Revoked,
    Narrowed,
    /// The grant's time is over.
    Ended,
    /// The person denies the entry's category to every client.
    Denied,
}

/// How long the grant of [`Change::Ended`] has left when the wait begins.
const LEFT: Duration = Duration::from_secs(2);

/// The person's rule that no client reads or writes `category`.
fn denying(category: &str) -> crate::model::RuleRecord {
    crate::model::RuleRecord {
        rule: serde_json::from_value(json!({
            "ruleId": "urn:uuid:00000000-0000-4000-8000-0000000000bb",
            "effect": "deny",
            "setBy": "context-subject",
            "createdAt": "2026-11-25T10:00:01Z",
            "categories": [category],
        }))
        .unwrap(),
        set_by_client: Vid::new(ADMIN),
    }
}

/// [`IssuerKeys`], making `change` as it is asked for a key.
struct Meanwhile {
    stores: crate::store::HcpStores,
    change: Change,
    gone: Arc<std::sync::atomic::AtomicBool>,
}

#[async_trait]
impl PurposeVmResolver for Meanwhile {
    async fn resolve_vm_for_purpose(
        &self,
        vm_url: &str,
        purpose: ProofPurpose,
    ) -> Result<ResolvedKey, DataIntegrityError> {
        if self.change == Change::Sender {
            self.gone.store(true, std::sync::atomic::Ordering::SeqCst);
        }
        if self.change == Change::Ended {
            tokio::time::sleep(LEFT).await;
        }
        if self.change == Change::Denied {
            self.stores
                .insert_rule(&denying("preferences"))
                .await
                .unwrap();
        }
        for mut rec in self.stores.grants().await.unwrap() {
            match self.change {
                Change::Nothing | Change::Sender | Change::Ended | Change::Denied => {}
                Change::Revoked => {
                    let tomb = crate::model::Tombstone {
                        grant_id: rec.grant_id(),
                        revoked_at: crate::clock::now(),
                        revoked_by: Vid::new(ADMIN),
                    };
                    self.stores.insert_tombstone(&tomb).await.unwrap();
                }
                Change::Narrowed => {
                    let mut access = serde_json::to_value(&rec.grant.access).unwrap();
                    access[0]["categories"] = json!(["another"]);
                    rec.grant.access = serde_json::from_value(access).unwrap();
                    self.stores.put_grant(&rec).await.unwrap();
                }
            }
        }
        IssuerKeys.resolve_vm_for_purpose(vm_url, purpose).await
    }

    async fn published_key_types(
        &self,
        did: &str,
        purpose: ProofPurpose,
    ) -> Result<Vec<KeyType>, DataIntegrityError> {
        IssuerKeys.published_key_types(did, purpose).await
    }
}

/// A sender that stands until it is said to be gone.
struct Until(Arc<std::sync::atomic::AtomicBool>);

#[async_trait]
impl crate::Standing for Until {
    async fn recheck(&self, _: Option<&ManagementAuthority>) -> Result<(), HcpError> {
        if self.0.load(std::sync::atomic::Ordering::SeqCst) {
            return Err(HcpError::NotPermitted(NotPermittedCause::AccessChanged));
        }
        Ok(())
    }
}

/// `origin`'s context in `h`, whose credentials are verified while `change` is made.
fn while_changing<'a>(
    h: &'a Harness,
    origin: &'a RequestOrigin,
    now: SystemTime,
    change: Change,
) -> crate::HcpCtx<'a> {
    let gone = Arc::default();
    let keys = Meanwhile {
        stores: h.stores.clone(),
        change,
        gone: Arc::clone(&gone),
    };
    h.ctx(origin, now)
        .with_credentials(CredentialSources::new(Arc::new(keys), None))
        .with_standing(Until(gone))
}

/// An entry is created and revised under a grant only if the grant and its client
/// are as they were once the entry's credential is verified.
#[tokio::test]
async fn an_entry_is_written_only_under_a_grant_that_still_holds() {
    let now = crate::clock::now();
    for change in [
        Change::Nothing,
        Change::Sender,
        Change::Revoked,
        Change::Narrowed,
        Change::Ended,
        Change::Denied,
    ] {
        for revises in [false, true] {
            let h = Harness::new();
            let origin = agent_origin("t-wait");
            let issued = issue(&h, "t-wait", now).await;
            let subject = issued.grant.subject.id.as_str().to_owned();
            let cred = signed(credential(&subject, now), now).await;
            if change == Change::Ended {
                let mut rec = h.stores.grants().await.unwrap().remove(0);
                let mut grant = serde_json::to_value(&rec.grant).unwrap();
                grant["expiresAt"] = json!(ts(now + LEFT));
                rec.grant = serde_json::from_value(grant).unwrap();
                h.stores.put_grant(&rec).await.unwrap();
            }
            let create = async |change| {
                let ctx = while_changing(&h, &origin, now, change);
                let grant = verify_grant(&ctx, &issued.token, &Demand::write("preferences"))
                    .await
                    .unwrap();
                let doc = entry_body(
                    &subject,
                    issued.token.expose(),
                    json!([content_item(cred.clone())]),
                );
                VtaHcp
                    .create_entry(
                        &ctx,
                        EntryAuthor::Grant(Box::new(grant)),
                        serde_json::from_value(doc).unwrap(),
                    )
                    .await
                    .map(|r| serde_json::to_value(r).unwrap())
            };
            let versions = async || -> Vec<u64> {
                let held = h.stores.entries().await.unwrap();
                held.iter().map(|e| e.version.get()).collect()
            };
            if !revises {
                let done = create(change).await;
                let expected = change == Change::Nothing;
                assert_eq!(done.is_ok(), expected, "{change:?}: {done:?}");
                assert_eq!(versions().await.is_empty(), !expected, "{change:?}");
                continue;
            }
            let r#ref = create(Change::Nothing).await.unwrap()["entry"]["ref"].clone();
            let ctx = while_changing(&h, &origin, now, change);
            let grant = verify_grant(&ctx, &issued.token, &Demand::write_any())
                .await
                .unwrap();
            let revise: crate::wire::entries_revise::Payload = serde_json::from_value(json!({
                "accessToken": issued.token.expose(),
                "ref": r#ref,
                "expectedVersion": 1,
                "reason": "renewed",
                "content": { "profile": VC_EVIDENCE_PROFILE, "evidence": 0 },
                "evidence": [content_item(cred.clone())],
            }))
            .unwrap();
            let done = VtaHcp.revise_entry(&ctx, &grant, &revise).await;
            let version = if change == Change::Nothing { 2 } else { 1 };
            assert_eq!(versions().await, [version], "{change:?}: {done:?}");
            assert_eq!(done.is_ok(), change == Change::Nothing, "{change:?}");
        }
    }
}

/// What the person's own client writes with credentials in it, itself, as a
/// revision or by an import, is written only if that client still stands once they
/// are verified.
#[tokio::test]
async fn the_persons_client_writes_only_while_it_still_stands() {
    let now = crate::clock::now();
    let admin = crate::tests::admin_origin();
    let by = || ManagementAuthority::from_enrolled_admin(&admin, &Vid::new(ADMIN)).unwrap();
    let cred = signed(credential("urn:x:subject", now), now).await;
    let supports = json!([
        { "role": "supports", "type": "verifiable-credential", "credential": cred },
    ]);
    let content =
        |value: &str| json!({ "profile": crate::stub::fixtures::TEXT_PROFILE, "value": value });
    for change in [Change::Nothing, Change::Sender] {
        let stands = change == Change::Nothing;
        let h = Harness::new();
        let create = async |change| {
            let body = json!({
                "schema": entries::ENTRY_SCHEMA,
                "subject": { "id": "urn:x:subject" },
                "content": content("A member"),
                "assertion": { "declarationType": "person-declared" },
                "classification": { "categories": ["preferences"] },
                "record": { "provenance": { "source": "person-input" } },
                "evidence": supports,
            });
            let ctx = while_changing(&h, &admin, now, change);
            let payload = serde_json::from_value(body).unwrap();
            VtaHcp
                .create_entry(&ctx, EntryAuthor::Person(by()), payload)
                .await
        };
        let done = create(change).await;
        assert_eq!(done.is_ok(), stands, "create, {change:?}: {done:?}");
        let held = h.stores.entries().await.unwrap();
        assert_eq!(held.is_empty(), !stands, "create, {change:?}");
        if !stands {
            create(Change::Nothing).await.unwrap();
        }

        let id = h.stores.entries().await.unwrap()[0].id.clone();
        let revise: crate::wire::entries_revise_0_2::Payload = serde_json::from_value(json!({
            "entryId": id.as_str(),
            "expectedVersion": 1,
            "reason": "renewed",
            "content": content("Still a member"),
            "evidence": supports,
        }))
        .unwrap();
        let ctx = while_changing(&h, &admin, now, change);
        let done = VtaHcp.revise_entry_managed(&ctx, &by(), &revise).await;
        assert_eq!(done.is_ok(), stands, "revise, {change:?}: {done:?}");
        let version = h.stores.entries().await.unwrap()[0].version.get();
        assert_eq!(version, if stands { 2 } else { 1 }, "revise, {change:?}");

        let ex: crate::wire::export::Payload = serde_json::from_value(json!({})).unwrap();
        let exported = VtaHcp.export(&ctx, &by(), &ex).await.unwrap();
        let received = json!({ "export": serde_json::to_value(exported).unwrap()["export"] });
        let payload = serde_json::from_value(received.clone()).unwrap();
        let fresh = Harness::new();
        let ctx = while_changing(&fresh, &admin, now, change);
        let done = VtaHcp.import(&ctx, &by(), &payload, &received).await;
        assert_eq!(done.is_ok(), stands, "import, {change:?}");
        let held = fresh.stores.entries().await.unwrap();
        assert_eq!(held.is_empty(), !stands, "import, {change:?}");
    }
}

/// What the person does to an entry while its revision's credential is verified.
/// None of it makes a new version.
#[derive(Clone, Copy, Debug, PartialEq)]
enum Edit {
    /// To a category the grant covers too.
    Category,
    /// To a category the grant covers, which the person denies to every client.
    DeniedCategory,
    /// To a category outside the grant.
    OtherCategory,
    Purposes,
    Confirms,
}

/// [`IssuerKeys`], while the person makes `edit` as it is asked for a key.
struct Edits {
    stores: crate::store::HcpStores,
    edit: Edit,
}

#[async_trait]
impl PurposeVmResolver for Edits {
    async fn resolve_vm_for_purpose(
        &self,
        vm_url: &str,
        purpose: ProofPurpose,
    ) -> Result<ResolvedKey, DataIntegrityError> {
        for e in self.stores.entries().await.unwrap() {
            let read = self.stores.entry_for_update(&e.id).await.unwrap().unwrap();
            let mut next = read.record.clone();
            let mut moved = |category: &str| {
                next.write.classification.categories =
                    serde_json::from_value(json!([category])).unwrap();
            };
            match self.edit {
                Edit::Category => moved("health"),
                Edit::DeniedCategory => {
                    moved("health");
                    self.stores.insert_rule(&denying("health")).await.unwrap();
                }
                Edit::OtherCategory => moved("another"),
                Edit::Purposes => {
                    next.restricted_purposes = Some(vec!["https://none.example".into()]);
                }
                Edit::Confirms => {
                    next.confirmations = vec![crate::model::ConfirmationRecord {
                        disposition: crate::model::Disposition::Confirmed,
                        confirmed_by: "urn:x:subject".into(),
                        confirmed_at: SystemTime::UNIX_EPOCH,
                        confirmed_with: None,
                    }];
                }
            }
            assert!(self.stores.replace_entry(&read, &next).await.unwrap());
        }
        IssuerKeys.resolve_vm_for_purpose(vm_url, purpose).await
    }

    async fn published_key_types(
        &self,
        did: &str,
        purpose: ProofPurpose,
    ) -> Result<Vec<KeyType>, DataIntegrityError> {
        IssuerKeys.published_key_types(did, purpose).await
    }
}

/// The one entry of `h` is at version 1 and holds what `edit` made of it.
async fn assert_keeps(h: &Harness, edit: Edit) {
    let e = h.stores.entries().await.unwrap().remove(0);
    assert_eq!(e.version.get(), 1, "{edit:?}");
    let (categories, narrowed, confirmed): (&[&str], _, _) = match edit {
        Edit::Category | Edit::DeniedCategory => (&["health"], false, false),
        Edit::OtherCategory => (&["another"], false, false),
        Edit::Purposes => (&["preferences"], true, false),
        Edit::Confirms => (&["preferences"], false, true),
    };
    assert_eq!(e.categories(), categories, "{edit:?}");
    assert_eq!(e.restricted_purposes.is_some(), narrowed, "{edit:?}");
    assert_eq!(e.is_confirmed(), confirmed, "{edit:?}");
}

/// A revision is written over the entry it was built from only: what the person
/// changed in it meanwhile is kept, and the client is told to read it again, or,
/// where it may no longer see it, what it would be told of any such entry.
#[tokio::test]
async fn a_revision_keeps_what_the_person_changed_meanwhile() {
    let now = crate::clock::now();
    for edit in [
        Edit::Category,
        Edit::DeniedCategory,
        Edit::OtherCategory,
        Edit::Purposes,
        Edit::Confirms,
    ] {
        let h = Harness::new();
        let origin = agent_origin("t-wait");
        let issued = issue(&h, "t-wait", now).await;
        let mut rec = h.stores.grants().await.unwrap().remove(0);
        let mut access = serde_json::to_value(&rec.grant.access).unwrap();
        access[0]["categories"] = json!(["preferences", "health"]);
        rec.grant.access = serde_json::from_value(access).unwrap();
        h.stores.put_grant(&rec).await.unwrap();

        let subject = issued.grant.subject.id.as_str().to_owned();
        let cred = signed(credential(&subject, now), now).await;
        let ctx = while_changing(&h, &origin, now, Change::Nothing);
        let grant = verify_grant(&ctx, &issued.token, &Demand::write("preferences"))
            .await
            .unwrap();
        let evidence = json!([content_item(cred)]);
        let doc = entry_body(&subject, issued.token.expose(), evidence.clone());
        let made = VtaHcp
            .create_entry(
                &ctx,
                EntryAuthor::Grant(Box::new(grant)),
                serde_json::from_value(doc).unwrap(),
            )
            .await
            .unwrap();
        let revise: crate::wire::entries_revise::Payload = serde_json::from_value(json!({
            "accessToken": issued.token.expose(),
            "ref": serde_json::to_value(made).unwrap()["entry"]["ref"],
            "expectedVersion": 1,
            "reason": "renewed",
            "content": { "profile": VC_EVIDENCE_PROFILE, "evidence": 0 },
            "evidence": evidence,
        }))
        .unwrap();

        let edits = Edits {
            stores: h.stores.clone(),
            edit,
        };
        let edited = h
            .ctx(&origin, now)
            .with_credentials(CredentialSources::new(Arc::new(edits), None));
        let grant = verify_grant(&edited, &issued.token, &Demand::write_any())
            .await
            .unwrap();
        let refused = VtaHcp
            .revise_entry(&edited, &grant, &revise)
            .await
            .unwrap_err();
        let expected = match edit {
            Edit::DeniedCategory => HcpError::OutsideGrant(OutsideGrantCause::StandingRule),
            Edit::OtherCategory => HcpError::OutsideGrant(OutsideGrantCause::EntryCategory),
            Edit::Category | Edit::Purposes | Edit::Confirms => HcpError::VersionConflict,
        };
        assert_eq!(format!("{refused:?}"), format!("{expected:?}"), "{edit:?}");
        assert_keeps(&h, edit).await;

        // Read again and sent again, it is written, and the person's change stays.
        if matches!(edit, Edit::Category | Edit::Purposes) {
            let ctx = while_changing(&h, &origin, now, Change::Nothing);
            let grant = verify_grant(&ctx, &issued.token, &Demand::write_any())
                .await
                .unwrap();
            VtaHcp.revise_entry(&ctx, &grant, &revise).await.unwrap();
            let e = h.stores.entries().await.unwrap().remove(0);
            assert_eq!(e.version.get(), 2, "{edit:?}");
            let narrowed = edit == Edit::Purposes;
            assert_eq!(e.restricted_purposes.is_some(), narrowed, "{edit:?}");
            assert_eq!(e.categories() == ["health"], !narrowed, "{edit:?}");
        }
    }
}

/// The same for a revision by the person's own client.
#[tokio::test]
async fn the_persons_revision_keeps_what_was_changed_meanwhile() {
    let now = crate::clock::now();
    let admin = crate::tests::admin_origin();
    let by = || ManagementAuthority::from_enrolled_admin(&admin, &Vid::new(ADMIN)).unwrap();
    let cred = signed(credential("urn:x:subject", now), now).await;
    let supports = json!([
        { "role": "supports", "type": "verifiable-credential", "credential": cred },
    ]);
    let content =
        |value: &str| json!({ "profile": crate::stub::fixtures::TEXT_PROFILE, "value": value });
    for edit in [Edit::Category, Edit::Purposes, Edit::Confirms] {
        let h = Harness::new();
        let body = json!({
            "schema": entries::ENTRY_SCHEMA,
            "subject": { "id": "urn:x:subject" },
            "content": content("A member"),
            "assertion": { "declarationType": "person-declared" },
            "classification": { "categories": ["preferences"] },
            "record": { "provenance": { "source": "person-input" } },
        });
        VtaHcp
            .create_entry(
                &h.ctx(&admin, now),
                EntryAuthor::Person(by()),
                serde_json::from_value(body).unwrap(),
            )
            .await
            .unwrap();
        let id = h.stores.entries().await.unwrap()[0].id.clone();
        let revise: crate::wire::entries_revise_0_2::Payload = serde_json::from_value(json!({
            "entryId": id.as_str(),
            "expectedVersion": 1,
            "reason": "renewed",
            "content": content("Still a member"),
            "evidence": supports,
        }))
        .unwrap();
        let edits = Edits {
            stores: h.stores.clone(),
            edit,
        };
        let ctx = h
            .ctx(&admin, now)
            .with_credentials(CredentialSources::new(Arc::new(edits), None));
        let refused = VtaHcp
            .revise_entry_managed(&ctx, &by(), &revise)
            .await
            .unwrap_err();
        assert!(
            matches!(refused, HcpError::VersionConflict),
            "{edit:?}: {refused:?}"
        );
        assert_keeps(&h, edit).await;
    }
}
