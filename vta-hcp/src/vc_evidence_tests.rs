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
use chrono::{DateTime, Duration, SecondsFormat, Utc};
use serde_json::{Value, json};
use trust_tasks_rs::StandardCode;
use vta_sdk::trust_task_proof::{ProofPurpose, PurposeVmResolver, TrustTaskVmResolver};

use crate::check::{Demand, verify_grant};
use crate::ctx::{ManagementAuthority, RequestOrigin, Transport, Vid};
use crate::error::{HcpError, NotPermittedCause, RefusalCode};
use crate::provider::{EntryAuthor, HcpProvider};
use crate::tests::{ADMIN, AGENT, Harness, OTHER, PURPOSE, agent_origin, issue};
use crate::vc_evidence::{
    Budget, CredentialSources, Failure, StatusListDoc, StatusLists, VC_EVIDENCE_PROFILE,
    verify_credential, verify_credential_within, verify_proof,
};
use crate::wire::entries_create;
use crate::{VtaHcp, entries};

/// The W3C vc-di-eddsa test key pair (B.1).
const PUB: &str = "z6MkrJVnaZkeFzdQyMZu1cgjg7k1pZZ6pvBQ7XJPt4swbTQ2";
const PRI: &str = "z3u2en7t5LR2WtQH5PfFqMqwVHBeXouLzo6haApm8XHqvjxq";
const STATUS_URL: &str = "https://issuer.example/status/1";

fn vm() -> String {
    format!("{AGENT}#key-1")
}

fn ts(t: DateTime<Utc>) -> String {
    t.to_rfc3339_opts(SecondsFormat::Secs, true)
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
fn credential(subject: &str, now: DateTime<Utc>) -> Value {
    json!({
        "@context": ["https://www.w3.org/ns/credentials/v2"],
        "id": "urn:uuid:7d2b9f5e-1c0a-4c5e-9f3b-2a1d0e9c8b7a",
        "type": ["VerifiableCredential"],
        "issuer": AGENT,
        "validFrom": ts(now - Duration::days(1)),
        "validUntil": ts(now + Duration::days(30)),
        "credentialSubject": { "id": subject, "name": "Member" },
    })
}

async fn sign_with(mut cred: Value, vm_url: &str, suite: CryptoSuite, now: DateTime<Utc>) -> Value {
    if let Some(o) = cred.as_object_mut() {
        o.remove("proof");
    }
    let secret = Secret::from_multibase(PRI, Some(vm_url)).unwrap();
    let proof = DataIntegrityProof::sign(
        &cred,
        &secret,
        SignOptions::new()
            .with_cryptosuite(suite)
            .with_created(now - Duration::hours(1)),
    )
    .await
    .unwrap();
    cred["proof"] = serde_json::to_value(proof).unwrap();
    cred
}

async fn signed(cred: Value, now: DateTime<Utc>) -> Value {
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
    let at: DateTime<Utc> = "2023-02-25T00:00:00Z".parse().unwrap();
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
    let now = Utc::now();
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
    let now = Utc::now();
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
    c["validUntil"] = json!(ts(now - Duration::minutes(1)));
    assert_eq!(check(signed(c, now).await).await, Failure::Validity);
    let mut c = credential("urn:x:subject", now);
    c["validFrom"] = json!(ts(now + Duration::hours(1)));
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

fn with_status(now: DateTime<Utc>, index: &str, purpose: &str) -> Value {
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
    let now = Utc::now();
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
    now: DateTime<Utc>,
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
    let now = Utc::now();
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
    let now = Utc::now();
    let origin = agent_origin("t-bad");
    let err = issuer_creates(&h, &origin, None, now, |subject, token| {
        let mut cred = credential(subject, now);
        cred["proof"] = json!({
            "type": "DataIntegrityProof",
            "cryptosuite": "eddsa-rdfc-2022",
            "created": ts(now - Duration::hours(1)),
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
    let now = Utc::now();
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
    let now = Utc::now();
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
    let now = Utc::now();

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
    let now = Utc::now();
    let issued = issue(&h, "t-vu", now).await;
    let subject = issued.grant.subject.id.as_str().to_owned();
    let cred = signed(credential(&subject, now), now).await;
    let origin = agent_origin("t-vu");
    let ctx = h.ctx(&origin, now).with_credentials(sources(None));
    let grant = verify_grant(&ctx, &issued.token, &Demand::write("preferences"))
        .await
        .unwrap();
    let mut doc = entry_body(&subject, issued.token.expose(), json!([content_item(cred)]));
    doc["assertion"]["validUntil"] = json!(ts(now + Duration::days(90)));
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
    let now = Utc::now();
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
    let now = Utc::now();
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
    renewed["validUntil"] = json!(ts(now + Duration::days(60)));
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
    let now = Utc::now();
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
    let now = Utc::now();
    let mut cred = credential("urn:x:subject", now);
    cred["validFrom"] = json!(ts(now - Duration::days(10)));
    cred["validUntil"] = json!(ts(now - Duration::days(1)));
    let cred = signed(cred, now - Duration::days(2)).await;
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
    let now = Utc::now();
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
async fn with_lists(urls: &[String], now: DateTime<Utc>) -> Value {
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
    let now = Utc::now();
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
    let now = Utc::now();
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
