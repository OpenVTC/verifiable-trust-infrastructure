//! Plan step 6: admission from VTC membership, against an in-process VTC that
//! speaks the two reads over HTTPS, through the real `vtc-client` adapter.
//!
//! The fake answers `vtc/members/list/0.2` (paged by cursor) and
//! `vtc/members/show/0.1` (including the declared `notFound`, and
//! `permissionDenied`) as Trust Task documents, with scriptable members and
//! outages. Every reply is signed as the community, because the client believes
//! an HTTPS answer only when it is; the fake does not check the request's proof,
//! it records who each document was from.

use std::sync::{Arc, LazyLock, Mutex};

use axum::Router;
use axum::extract::State;
use axum::http::StatusCode;
use axum::response::IntoResponse;
use axum::routing::post;
use serde_json::{Value, json};
use vta_sdk::did_secrets::{DidSecretsBundle, SecretEntry};
use vta_sdk::keys::KeyType;
use vtc_client::test_support::{CLASSICAL_DID, FakeVtc};
use vti_oidc_provider::admission::{Admission, Decision, Standing};
use vti_oidc_provider::config::VtcConfig;
use vti_oidc_provider::store::ProviderStore;
use vti_oidc_provider::vtc::{ClientSource, ContinuityStore, VtcMembers, VtcSettings};

/// The provider's service DID: a `did:key` of the seed `[1; 32]`, which resolves with no
/// network. Which key signs is read from its document.
static SERVICE_DID: LazyLock<String> = LazyLock::new(|| format!("did:key:{}", service_key()));

fn service_key() -> String {
    let public = ed25519_dalek::SigningKey::from_bytes(&[1; 32]).verifying_key();
    vta_sdk::did_key::ed25519_multibase_pubkey(public.as_bytes())
}

// The community `FakeVtc::classical` signs as: a `did:key`, which the client checks with no resolver.
const VTC_DID: &str = CLASSICAL_DID;
const ALICE: &str = "did:webvh:QmAlice:people.example.org:alice";
const BOB: &str = "did:webvh:QmBob:people.example.org:bob";

#[derive(Clone, Copy, PartialEq)]
enum Mode {
    Normal,
    Down,
    Denied,
}

struct Fake {
    members: Vec<(String, String)>,
    page: usize,
    mode: Mode,
    list_calls: usize,
    audit_allowed: bool,
    issuers: Vec<String>,
    signers: Vec<String>,
}

type Shared = Arc<Mutex<Fake>>;

/// An unsigned reply document to the request `thread`; [`trust_tasks`] signs it.
fn reply(vtc: &FakeVtc, kind: &str, thread: &str, payload: Value) -> Value {
    vtc.reply(kind.trim_end_matches("#response"), thread, payload)
}

fn refusal(
    vtc: &FakeVtc,
    thread: &str,
    status: StatusCode,
    code: &str,
    reason: Option<&str>,
) -> (StatusCode, Value) {
    let mut payload = json!({ "code": code, "message": "refused" });
    if let Some(reason) = reason {
        payload["details"] = json!({ "reason": reason });
    }
    let error = "https://trusttasks.org/spec/trust-task-error/0.3";
    let mut doc = reply(vtc, error, thread, payload);
    doc["type"] = error.into();
    (status, doc)
}

fn row(did: &str, role: &str, n: usize) -> Value {
    json!({
        "did": did, "role": role, "joinedAt": "2026-01-02T03:04:05Z",
        "statusListIndex": n, "label": "LABEL-SECRET", "extensions": { "x": "EXT-SECRET" },
    })
}

/// The answer to `doc`: a status and an unsigned document, or `None` for a
/// plain-text outage. Kept free of `.await` so the lock is never held across one.
fn answer(f: &mut Fake, vtc: &FakeVtc, doc: &Value) -> Option<(StatusCode, Value)> {
    let signer = &doc["proof"]["verificationMethod"];
    f.signers.push(signer.as_str().unwrap_or_default().into());
    f.issuers
        .push(doc["issuer"].as_str().unwrap_or_default().to_string());
    let thread = doc["id"].as_str().unwrap_or_default();
    match f.mode {
        Mode::Down => return None,
        Mode::Denied => {
            return Some(refusal(
                vtc,
                thread,
                StatusCode::FORBIDDEN,
                "permissionDenied",
                None,
            ));
        }
        Mode::Normal => {}
    }
    let kind = doc["type"].as_str().unwrap_or_default();
    let payload = &doc["payload"];
    Some(if kind.contains("/members/list/") {
        f.list_calls += 1;
        let start: usize = payload["cursor"]
            .as_str()
            .and_then(|c| c.parse().ok())
            .unwrap_or(0);
        let end = (start + f.page).min(f.members.len());
        let items: Vec<Value> = f.members[start..end]
            .iter()
            .enumerate()
            .map(|(i, (d, r))| row(d, r, start + i))
            .collect();
        let next = (end < f.members.len()).then(|| end.to_string());
        (
            StatusCode::OK,
            reply(
                vtc,
                "https://trusttasks.org/spec/vtc/members/list/0.2",
                thread,
                json!({ "items": items, "nextCursor": next }),
            ),
        )
    } else if kind.contains("/members/show/") {
        let asked = payload["did"].as_str().unwrap_or_default();
        match f.members.iter().position(|(d, _)| d == asked) {
            Some(i) => (
                StatusCode::OK,
                reply(
                    vtc,
                    "https://trusttasks.org/spec/vtc/members/show/0.1",
                    thread,
                    json!({ "member": row(asked, &f.members[i].1, i) }),
                ),
            ),
            None => refusal(
                vtc,
                thread,
                StatusCode::UNPROCESSABLE_ENTITY,
                "vtc/members/show:notFound",
                Some(vta_sdk::protocols::trust_task_reject_reasons::NOT_FOUND),
            ),
        }
    } else if kind.contains("/audit/verify/") {
        // The provider's entry has no audit authority (note §3).
        if f.audit_allowed {
            (
                StatusCode::OK,
                reply(
                    vtc,
                    "https://trusttasks.org/spec/audit/verify/0.1",
                    thread,
                    json!({ "valid": true }),
                ),
            )
        } else {
            refusal(vtc, thread, StatusCode::FORBIDDEN, "permissionDenied", None)
        }
    } else {
        refusal(
            vtc,
            thread,
            StatusCode::BAD_REQUEST,
            "unsupportedType",
            None,
        )
    })
}

async fn trust_tasks(State(fake): State<Shared>, body: String) -> axum::response::Response {
    let doc: Value = serde_json::from_str(&body).expect("a JSON document");
    let vtc = FakeVtc::classical().await;
    let answered = answer(&mut fake.lock().unwrap(), &vtc, &doc);
    match answered {
        None => (StatusCode::SERVICE_UNAVAILABLE, "down").into_response(),
        Some((status, unsigned)) => (status, axum::Json(vtc.sign(unsigned).await)).into_response(),
    }
}

async fn serve(members: &[(&str, &str)], page: usize) -> (String, Shared) {
    let fake: Shared = Arc::new(Mutex::new(Fake {
        members: members
            .iter()
            .map(|(d, r)| (d.to_string(), r.to_string()))
            .collect(),
        page,
        mode: Mode::Normal,
        list_calls: 0,
        audit_allowed: false,
        issuers: Vec::new(),
        signers: Vec::new(),
    }));
    let app = Router::new()
        .route("/v1/trust-tasks", post(trust_tasks))
        .with_state(fake.clone());
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    (format!("http://127.0.0.1:{port}/v1"), fake)
}

fn bundle() -> DidSecretsBundle {
    let entry = |frag: &str, kt: KeyType, b: u8| {
        let mut bytes = kt.multicodec_private().to_vec();
        bytes.extend_from_slice(&[b; 32]);
        SecretEntry {
            key_id: format!("{}#{frag}", *SERVICE_DID),
            key_type: kt,
            private_key_multibase: multibase::encode(multibase::Base::Base58Btc, bytes),
        }
    };
    DidSecretsBundle {
        did: SERVICE_DID.clone(),
        secrets: vec![
            // Named as a signing key often is, but not in the DID's document.
            entry("key-0", KeyType::Ed25519, 5),
            entry(&service_key(), KeyType::Ed25519, 1),
            entry("key-1", KeyType::X25519, 2),
            entry("id-token-es256", KeyType::P256, 3),
            entry("id-token-eddsa", KeyType::Ed25519, 4),
        ],
    }
}

/// A [`VtcMembers`] that owns the directory its ledger lives in.
struct Rig {
    members: VtcMembers,
    _dir: tempfile::TempDir,
}

impl std::ops::Deref for Rig {
    type Target = VtcMembers;
    fn deref(&self) -> &VtcMembers {
        &self.members
    }
}

fn admission(base: &str) -> Rig {
    let vtc: VtcConfig = toml::from_str(&format!(
        "did = \"{VTC_DID}\"\nrest_url = \"{base}\"\ntransport = \"https\"\n"
    ))
    .unwrap();
    let mut settings = VtcSettings::from_config(&vtc);
    settings.request_timeout = std::time::Duration::from_secs(3);
    let dir = tempfile::tempdir().unwrap();
    let ks = ProviderStore::open(dir.path())
        .unwrap()
        .vtc_subjects()
        .clone();
    let members = VtcMembers::new(
        Box::new(ClientSource::new(&vtc, bundle())),
        settings,
        ContinuityStore::new(ks, Vec::new()),
    );
    Rig { members, _dir: dir }
}

#[tokio::test]
async fn refresh_follows_every_cursor_page() {
    let (base, fake) = serve(
        &[
            (ALICE, "member"),
            (BOB, "moderator"),
            ("did:key:z6MkC", "member"),
        ],
        1,
    )
    .await;
    let a = admission(&base);
    assert!(a.refresh().await);
    assert!(a.known(ALICE) && a.known(BOB) && a.known("did:key:z6MkC"));
    assert_eq!(fake.lock().unwrap().list_calls, 3);
    assert!(a.ready().is_ok());
}

#[tokio::test]
async fn a_member_signs_in_as_the_providers_own_did_and_no_roster_field_leaks() {
    let (base, fake) = serve(&[(ALICE, "custom:editor")], 10).await;
    let a = admission(&base);
    let decision = a.decide(ALICE).await.unwrap();
    assert_eq!(
        decision,
        Decision::Admit {
            groups: vec!["custom:editor".into()],
            subject_key: ALICE.into()
        }
    );
    // The documents were signed as the provider's service DID (note §3).
    let issuers = fake.lock().unwrap().issuers.clone();
    assert!(issuers.iter().all(|i| *i == *SERVICE_DID), "{issuers:?}");
    // With the key that DID's document lists, not the held one called `#key-0`.
    let signers = fake.lock().unwrap().signers.clone();
    let listed = format!("{}#{}", *SERVICE_DID, service_key());
    assert!(signers.iter().all(|s| *s == listed), "{signers:?}");
    // Neither the label nor the extensions are anywhere a claim or log could read.
    let shown = format!("{decision:?} {:?}", a.members);
    assert!(!shown.contains("SECRET"), "{shown}");
}

#[tokio::test]
async fn not_found_refuses_over_the_wire() {
    let (base, _) = serve(&[(ALICE, "member")], 10).await;
    let a = admission(&base);
    assert_eq!(a.decide(BOB).await, Ok(Decision::Refuse));
}

#[tokio::test]
async fn permission_denied_is_unavailable_not_a_refusal_and_not_ready() {
    let (base, fake) = serve(&[(ALICE, "member")], 10).await;
    let a = admission(&base);
    assert!(a.refresh().await);
    fake.lock().unwrap().mode = Mode::Denied;
    assert!(a.decide(ALICE).await.is_err());
    assert!(!a.refresh().await);
    assert!(a.ready().unwrap_err().contains("own entry"));
    // Not "everyone left": the snapshot stands and no withdrawal is reported.
    assert_eq!(a.standing(ALICE), Standing::Admitted);
}

#[tokio::test]
async fn an_unreachable_vtc_refuses_and_reports_unknown_not_withdrawn() {
    let (base, fake) = serve(&[(ALICE, "member")], 10).await;
    let a = admission(&base);
    assert!(a.refresh().await);
    fake.lock().unwrap().mode = Mode::Down;
    assert!(a.decide(ALICE).await.is_err());
    assert!(a.decide(BOB).await.is_err());
    assert!(!a.refresh().await);
    assert_ne!(a.standing(ALICE), Standing::Withdrawn);
}

#[tokio::test]
async fn a_member_removed_at_the_vtc_is_refused_at_the_next_decide() {
    let (base, fake) = serve(&[(ALICE, "member"), (BOB, "member")], 10).await;
    let a = admission(&base);
    assert!(a.refresh().await);
    assert!(matches!(a.decide(BOB).await, Ok(Decision::Admit { .. })));
    fake.lock().unwrap().members.retain(|(d, _)| d != BOB);
    assert_eq!(a.decide(BOB).await, Ok(Decision::Refuse));
    assert!(a.refresh().await);
    assert_eq!(a.standing(BOB), Standing::Withdrawn);
    assert_eq!(a.standing(ALICE), Standing::Admitted);
}

#[tokio::test]
async fn a_rotation_at_the_vtc_keeps_the_sub_over_the_wire() {
    let (base, fake) = serve(&[(ALICE, "member"), (BOB, "member")], 10).await;
    let a = admission(&base);
    assert!(a.refresh().await);
    let Ok(Decision::Admit {
        subject_key: first, ..
    }) = a.decide(ALICE).await
    else {
        panic!("Alice is admitted");
    };
    assert_eq!(first, ALICE);
    // `members/rotate` moves the row: same position (join time and slot), new DID.
    let rotated = "did:webvh:QmAlice2:people.example.org:alice";
    fake.lock().unwrap().members[0].0 = rotated.to_string();
    assert_eq!(a.decide(ALICE).await, Ok(Decision::Refuse));
    let Ok(Decision::Admit {
        subject_key: after, ..
    }) = a.decide(rotated).await
    else {
        panic!("the rotated DID is admitted");
    };
    assert_eq!(after, ALICE, "the sub is derived from the first DID seen");
    // Bob, in the next slot, is a different person with his own key.
    let Ok(Decision::Admit {
        subject_key: bobs, ..
    }) = a.decide(BOB).await
    else {
        panic!("Bob is admitted");
    };
    assert_eq!(bobs, BOB);
}

fn source(base: &str) -> ClientSource {
    let vtc: VtcConfig = toml::from_str(&format!(
        "did = \"{VTC_DID}\"\nrest_url = \"{base}\"\ntransport = \"https\"\n"
    ))
    .unwrap();
    ClientSource::new(&vtc, bundle())
}

#[tokio::test]
async fn check_online_reads_the_list_and_needs_audit_verify_refused() {
    let (base, fake) = serve(&[(ALICE, "member"), (BOB, "member")], 10).await;
    let found = source(&base).check_online().await.unwrap();
    assert_eq!(found.members, 2);

    // An entry that can read the audit log has more authority than it needs.
    fake.lock().unwrap().audit_allowed = true;
    let err = source(&base).check_online().await.unwrap_err();
    assert!(err.contains("audit/verify"), "{err}");

    // A VTC that cannot be read at all is not a pass either.
    fake.lock().unwrap().mode = Mode::Down;
    assert!(source(&base).check_online().await.is_err());
}
