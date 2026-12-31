//! Whom a bbs-2023 proof stands for on `credential-exchange/present`, through
//! the signed-document door. It proves no key of the DID its credential names,
//! so the document's signature has to.

use axum::http::StatusCode;
use serde_json::json;
use vti_rooms_dtg::test_support::Party;

use crate::common::bbs::{Issuer, KINDS, Kind};
use crate::common::signed::post;
use vtc_service::join::{JoinStatus, list_join_requests};
use vtc_service::schemas::{AcceptsCriterion, Admission, CredentialIssuers, store_accepts};
use vtc_service::test_support::{TEST_VTC_DID, TestVtc};

const PRESENT: &str = "https://trusttasks.org/spec/credential-exchange/present/0.2";
const THREAD: &str = "urn:uuid:5b8f0c0e-6a55-4d0c-9d53-3f1f0a6f8b11";

/// A community that can issue what an admission earns, with a criterion for a
/// membership credential from `issuers`.
async fn community(issuers: CredentialIssuers) -> TestVtc {
    let signer = vtc_service::credentials::LocalSigner::from_ed25519_seed(
        "did:webvh:vtc.example.com:abc".into(),
        &[0xCC; 32],
    );
    let vtc = TestVtc::builder()
        .with_audit(true)
        .with_public_url("https://vtc.example.com")
        .with_credential_signer(std::sync::Arc::new(signer))
        .build()
        .await;
    vtc_service::policy::default::install_defaults(
        &vtc.state.policies_ks,
        &vtc.state.active_policies_ks,
    )
    .await
    .unwrap();
    for purpose in [
        affinidi_status_list::StatusPurpose::Revocation,
        affinidi_status_list::StatusPurpose::Suspension,
    ] {
        let url = format!("https://vtc.example.com/v1/status-lists/{purpose}");
        vtc_service::status_list::ensure_initial(&vtc.state.status_lists_ks, purpose, url)
            .await
            .unwrap();
    }
    let mut criterion = AcceptsCriterion::new("member", Admission::Automatic, "did:key:zAdmin");
    criterion.query = Some(json!({ "credentials": [{
        "id": "membership",
        "format": "ldp_vc",
        "meta": { "type_values": [["MembershipCredential"]] },
    }] }));
    criterion.credential_issuers = Some(issuers);
    store_accepts(&vtc.state.schemas_ks, &criterion)
        .await
        .unwrap();
    vtc
}

/// The proof counts for the DID that signed the document, and for nobody else:
/// no member, and no request, under a DID that did not sign.
#[tokio::test]
async fn a_bbs_proof_is_presented_only_by_the_did_it_names() {
    let issuer = Issuer::new();
    for kind in KINDS {
        for issuers in [CredentialIssuers::Any, CredentialIssuers::Community] {
            for own in [false, true] {
                let case = format!("{kind:?}, {issuers:?}, own {own}");
                let vtc = community(issuers).await;
                let (subject, other) = (Party::new(), Party::new());
                let query = vtc_service::join::ops::present::prepare_join_query(
                    &vtc.state,
                    THREAD,
                    "member",
                    vti_rooms::clock::now(),
                )
                .await
                .unwrap();
                let proof = issuer.membership(kind, &subject.did, &query.nonce, TEST_VTC_DID);
                let sender = if own { &subject } else { &other };
                let mut doc = vta_sdk::trust_task_sign::build_unsigned(
                    PRESENT,
                    json!({ "vp_token": { "membership": proof } }),
                    &sender.did,
                    TEST_VTC_DID,
                )
                .unwrap();
                doc.thread_id = Some(THREAD.into());
                let key = vta_sdk::trust_task_sign::HolderKey::from_did_key(
                    &sender.did,
                    &sender.secret_multibase,
                )
                .unwrap();
                vta_sdk::trust_task_sign::sign_in_place_with(&mut doc, &key)
                    .await
                    .unwrap();
                let (status, reply) = post(&vtc, &serde_json::to_value(doc).unwrap()).await;

                let requests: Vec<(String, JoinStatus)> =
                    list_join_requests(&vtc.state.join_requests_ks)
                        .await
                        .unwrap()
                        .into_iter()
                        .map(|r| (r.applicant_did, r.status))
                        .collect();
                let member = vtc_service::members::get_member(&vtc.state.members_ks, &subject.did)
                    .await
                    .unwrap()
                    .is_some();
                if !own {
                    assert_ne!(status, StatusCode::OK, "{case}: {reply}");
                    assert!(
                        reply.to_string().contains("signed by that DID"),
                        "{case}: {reply}"
                    );
                    assert!(requests.is_empty(), "{case}: {requests:?}");
                    assert!(!member, "{case}");
                    continue;
                }
                assert_eq!(status, StatusCode::OK, "{case}: {reply}");
                // A basic proof shows possession alone, which meets no query.
                let meets = kind == Kind::Pseudonym && issuers == CredentialIssuers::Any;
                let expected = if meets {
                    JoinStatus::Approved
                } else {
                    JoinStatus::Deferred
                };
                assert_eq!(requests, [(subject.did.clone(), expected)], "{case}");
                assert_eq!(member, meets, "{case}");
            }
        }
    }
}
