//! The code, the fetch and push readers, and the vendored vector.
//!
//! Ported from the one-scan cases Brendan A. Miller and Alberto Leon wrote for
//! the `vta-agent-memory` plugin (`src/connect/hcp/fetch_code.rs`'s tests and
//! `tests/hcp_await_fetch.rs`, commit 78dfc30; archived at the tag
//! `archive/agent-connect-with-hcp-2026-12-06` on bmiller59/vta-agent-memory).
//! Each test names the case it came from.

use super::*;
use serde_json::json;
use vta_sdk::trust_task_sign::HolderKey;

const SITE: &str = "did:peer:2.Vz6Mksite.Ez6LSsite.SeyJ0IjoidHNwIiwicyI6ImRpZDp3ZWI6bWVkaWF0b3IifQ";
/// The fixture's request id: 43 base64url characters, as a new code's.
const REQUEST_ID: &str = "u3Zq7Xb1Kc9VmT2pNw4Lr8Hs6Ye0Ja5FdQ1aB2cD3cE";
const VECTOR: &str = include_str!("../../tests/fixtures/hcp-fetch.json");

fn at(secs: i64) -> SystemTime {
    affinidi_time::from_unix_seconds(secs).unwrap()
}

fn t(secs: i64) -> SystemTime {
    at(1_800_000_000 + secs)
}

/// From `the_code_has_exactly_the_members_in_order`.
#[test]
fn the_code_has_exactly_the_members_in_order() {
    let code = FetchCode::with_request_id(
        SITE,
        REQUEST_ID,
        "Test site",
        t(0),
        Duration::from_secs(600),
    )
    .unwrap();
    assert_eq!(
        code.link().unwrap(),
        format!(
            "https://link.trustoverip.org/t#_from={SITE}&_id={REQUEST_ID}&_exp={}&_label=Test%20site&_type=/vti/flow/hcp-fetch/0.1",
            1_800_000_600
        )
    );
    let site = code.shown_on_site().link().unwrap();
    assert!(
        site.ends_with("&_type=/vti/flow/hcp-fetch/0.1&_c=site"),
        "{site}"
    );
}

/// From `a_new_code_has_a_fresh_request_id_of_256_bits_and_a_capped_lifetime`.
#[test]
fn a_new_code_has_a_fresh_request_id_of_256_bits_and_a_capped_lifetime() {
    let a = FetchCode::new(SITE, "", t(0), Duration::from_secs(99_999)).unwrap();
    let b = FetchCode::new(SITE, "", t(0), Duration::from_secs(600)).unwrap();
    assert_eq!(a.request_id.len(), 43);
    assert!(
        a.request_id
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
    );
    assert_ne!(a.request_id, b.request_id);
    assert_eq!(a.expires_at, affinidi_time::unix_seconds(t(600)));
    assert!(!a.link().unwrap().contains("_label"));
    assert!(FetchCode::new("did:key:z6Mkx", "", t(0), Duration::from_secs(600)).is_err());
    assert!(a.expired_at(t(600)) && !a.expired_at(t(599)));
}

/// A code's link reads back to the same code; anything that is not exactly a
/// one-scan code is refused.
#[test]
fn a_code_reads_back_and_anything_else_is_refused() {
    let code = FetchCode::with_request_id(
        "did:peer:2.Vz6Mk&odd=#%",
        REQUEST_ID,
        "  Café\n  Booking ",
        t(0),
        Duration::from_secs(60),
    )
    .unwrap();
    assert_eq!(code.label, "Café Booking");
    for c in [code.clone(), code.clone().shown_on_site()] {
        assert_eq!(FetchCode::parse(&c.link().unwrap()).unwrap(), c);
    }
    let good = code.link().unwrap();
    for bad in [
        good.replace("link.trustoverip.org", "link.example"),
        good.replace("/vti/flow/hcp-fetch/0.1", "/vti/flow/vta-ask/0.1"),
        format!("{good}&_c=terminal"),
        format!("{good}&_extra=1"),
        format!("{good}&_id={REQUEST_ID}"),
        good.replace(REQUEST_ID, "short"),
        good.replace(REQUEST_ID, &format!("{}!", &REQUEST_ID[1..])),
        good.replace("did:peer:2", "did:key:z6Mk"),
        good.replace("_exp=", "_exp=x"),
        good.replace("&_type=", "%2&_type="),
        format!("{good}{}", "x".repeat(MAX_LINK_CHARS)),
    ] {
        assert!(FetchCode::parse(&bad).is_err(), "{bad}");
    }
}

/// VTI-LNK-033: the unused bits of the id's last character are zero, worked
/// out from the length, so each id has one spelling.
#[test]
fn a_request_id_must_be_canonical_base64url() {
    let code = |id: &str| FetchCode::with_request_id(SITE, id, "", t(0), Duration::from_secs(60));
    let link = |id: &str| {
        format!(
            "https://link.trustoverip.org/t#_from={SITE}&_id={id}&_exp=1800000060&_type=/vti/flow/hcp-fetch/0.1"
        )
    };
    // 43 characters (32 bytes, 2 unused bits): `E`, `A`, `I`, `g` and `w` end in 00, `F`, `G` and `H` do not.
    assert_eq!(REQUEST_ID.len(), 43);
    assert!(REQUEST_ID.ends_with("cD3cE"));
    let stem = &REQUEST_ID[..42];
    for ok in ["E", "A", "I", "g", "w"] {
        let id = format!("{stem}{ok}");
        assert!(code(&id).is_ok(), "{id}");
        assert!(FetchCode::parse(&link(&id)).is_ok(), "{id}");
    }
    for bad in ["F", "G", "H", "B", "Z", "_"] {
        let id = format!("{stem}{bad}");
        assert!(code(&id).is_err(), "{id}");
        assert!(FetchCode::parse(&link(&id)).is_err(), "{id}");
    }
    // The ids the vector had before: 42 characters (4 unused bits), neither canonical.
    for old in [
        "u3Zq7Xb1Kc9VmT2pNw4Lr8Hs6Ye0Ja5FdQ1aB2cD3e",
        "u3Zq7Xb1Kc9VmT2pNw4Lr8Hs6Ye0Ja5FdQ1aB2cD3c",
    ] {
        assert!(code(old).is_err() && FetchCode::parse(&link(old)).is_err());
    }
    // 22 characters (16 bytes, 4 unused bits): the last is 0, 16, 32 or 48 in the alphabet.
    let short = "u3Zq7Xb1Kc9VmT2pNw4Lr8";
    for (last, ok) in [
        ("A", true),
        ("Q", true),
        ("g", true),
        ("w", true),
        ("B", false),
        ("R", false),
        ("h", false),
        ("-", false),
    ] {
        let id = format!("{}{last}", &short[..21]);
        assert_eq!(code(&id).is_ok(), ok, "{id}");
    }
    // 24 characters (18 bytes): no unused bits, any last character.
    assert!(code("u3Zq7Xb1Kc9VmT2pNw4Lr8Hs").is_ok());
    assert!(code("u3Zq7Xb1Kc9VmT2pNw4Lr8H_").is_ok());
    // 23 characters (17 bytes, 2 unused bits).
    assert!(code("u3Zq7Xb1Kc9VmT2pNw4Lr8A").is_ok());
    assert!(code("u3Zq7Xb1Kc9VmT2pNw4Lr8B").is_err());
    // A length no whole number of bytes produces (25, 29, 33, 37, 41).
    for n in [25, 29, 33, 37, 41] {
        assert!(code(&"A".repeat(n)).is_err(), "{n}");
    }
    // VTI-LNK-033 caps `_id` at 32 bytes: 44 characters and more are refused,
    // though the Trust Task schema would take them.
    assert!(code(&"A".repeat(43)).is_ok());
    for n in [44, 48, 64, 256] {
        assert!(code(&"A".repeat(n)).is_err(), "{n}");
        assert!(FetchCode::parse(&link(&"A".repeat(n))).is_err(), "{n}");
    }
}

fn did_key() -> (String, HolderKey) {
    let (did, secret, _) = vta_sdk::did_key::generate_did_key().unwrap();
    let key = HolderKey::from_did_key(&did, secret).unwrap();
    (did, key)
}

async fn sign(doc: Value, key: &HolderKey) -> Value {
    let mut typed: trust_tasks_rs::TrustTask<Value> = serde_json::from_value(doc).unwrap();
    vta_sdk::trust_task_sign::sign_in_place_with(&mut typed, key)
        .await
        .unwrap();
    serde_json::to_value(&typed).unwrap()
}

/// A fetch for `REQUEST_ID` from `vta` to `to`, issued at `issued`, unsigned.
fn leg_b(vta: &str, to: &str, issued: SystemTime) -> Value {
    json!({
        "id": format!("urn:uuid:{}", uuid::Uuid::new_v4()),
        "type": crate::uris::FETCH_REQUEST,
        "issuer": vta,
        "recipient": to,
        "issuedAt": affinidi_time::format_rfc3339_secs(issued).unwrap(),
        "payload": { "requestId": REQUEST_ID },
    })
}

/// From `a_stale_future_misaddressed_or_unsigned_fetch_is_ignored`. Here a
/// fetch must also come from the client's own VTA.
#[tokio::test]
async fn a_stale_future_misaddressed_or_unsigned_fetch_is_ignored() {
    let now = t(0);
    let resolver = TrustTaskVmResolver::did_key_only();
    let (vta, key) = did_key();
    let read = |doc: Value| {
        let (resolver, vta) = (&resolver, vta.clone());
        async move { read_leg_b(&doc, SITE, &vta, now, resolver).await }
    };

    let ok = sign(leg_b(&vta, SITE, now), &key).await;
    assert_eq!(read(ok).await, LegB::Asks(REQUEST_ID.into()));
    // At the edges of the window, with the skew.
    let oldest = sign(leg_b(&vta, SITE, t(-360)), &key).await;
    assert_eq!(read(oldest).await, LegB::Asks(REQUEST_ID.into()));
    let newest = sign(leg_b(&vta, SITE, t(60)), &key).await;
    assert_eq!(read(newest).await, LegB::Asks(REQUEST_ID.into()));

    for (case, doc) in [
        ("stale", sign(leg_b(&vta, SITE, t(-3600)), &key).await),
        ("future", sign(leg_b(&vta, SITE, t(3600)), &key).await),
        (
            "elsewhere",
            sign(leg_b(&vta, "did:peer:2.other", now), &key).await,
        ),
        ("unsigned", leg_b(&vta, SITE, now)),
    ] {
        assert!(matches!(read(doc).await, LegB::Ignore(_)), "{case}");
    }

    // Signed, then changed: the proof no longer verifies.
    let mut changed = sign(leg_b(&vta, SITE, now), &key).await;
    changed["payload"]["requestId"] = json!("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA");
    assert!(matches!(read(changed).await, LegB::Ignore(_)));

    // Another VTA, signing as itself.
    let (other, other_key) = did_key();
    let foreign = sign(leg_b(&other, SITE, now), &other_key).await;
    assert!(matches!(read(foreign).await, LegB::Ignore(_)));

    // From the VTA, but not exactly `{ requestId }`.
    let mut extra = leg_b(&vta, SITE, now);
    extra["payload"]["more"] = json!(1);
    assert_eq!(read(sign(extra, &key).await).await, LegB::Malformed);
}

/// A VTA with an Ed25519 and an ML-DSA key, which signs with a set of both.
fn hybrid_did() -> (String, HolderKey) {
    let bundle = vta_sdk::did_peer::mint_pq_client_peer(None).unwrap();
    let key = vta_sdk::did_peer::pq_client_holder_key(&bundle).unwrap();
    (bundle.did, key)
}

/// A proof set is read as one proof is (framework SPEC §4.7.4): every member
/// must verify, for `authentication`, under a suite the verifier knows.
#[tokio::test]
async fn a_proof_set_counts_only_when_every_member_does() {
    let now = t(0);
    let resolver = TrustTaskVmResolver::did_key_only();
    let (vta, key) = hybrid_did();
    let read = |doc: Value| {
        let (resolver, vta) = (&resolver, vta.clone());
        async move { read_leg_b(&doc, SITE, &vta, now, resolver).await }
    };

    let ok = sign(leg_b(&vta, SITE, now), &key).await;
    assert_eq!(ok["proof"].as_array().map(Vec::len), Some(2), "{ok}");
    assert_eq!(read(ok.clone()).await, LegB::Asks(REQUEST_ID.into()));

    // A proof of the same key over another document: well formed, and wrong.
    let elsewhere = sign(leg_b(&vta, SITE, now), &key).await;
    for i in 0..2 {
        let mut broken = ok.clone();
        broken["proof"][i] = elsewhere["proof"][i].clone();
        assert!(matches!(read(broken).await, LegB::Ignore(_)), "broken {i}");

        let mut unknown = ok.clone();
        unknown["proof"][i]["cryptosuite"] = json!("made-up-2099");
        assert!(
            matches!(read(unknown).await, LegB::Ignore(_)),
            "unknown suite {i}"
        );

        let mut purpose = ok.clone();
        purpose["proof"][i]["proofPurpose"] = json!("assertionMethod");
        assert!(
            matches!(read(purpose).await, LegB::Ignore(_)),
            "purpose {i}"
        );
    }

    // A good proof beside one of an unknown suite is not enough.
    let mut beside = ok.clone();
    let mut third = ok["proof"][0].clone();
    third["cryptosuite"] = json!("made-up-2099");
    beside["proof"].as_array_mut().unwrap().push(third);
    assert!(matches!(read(beside).await, LegB::Ignore(_)));

    // Two signers' proofs are not one party's.
    let (_, other_key) = hybrid_did();
    let other = sign(leg_b(&vta, SITE, now), &other_key).await;
    let mut mixed = ok.clone();
    mixed["proof"][1] = other["proof"][1].clone();
    assert!(matches!(read(mixed).await, LegB::Ignore(_)));

    let mut empty = ok;
    empty["proof"] = json!([]);
    assert!(matches!(read(empty).await, LegB::Ignore(_)));

    // Good signatures by the VTA, made for another purpose.
    let mut asserted = leg_b(&vta, SITE, now);
    vta_sdk::trust_task_sign::sign_object_for_assertion(&mut asserted, &key)
        .await
        .unwrap();
    assert_eq!(asserted["proof"].as_array().map(Vec::len), Some(2));
    assert!(matches!(read(asserted).await, LegB::Ignore(_)));
}

async fn verified_by(doc: &Value, did: &str) {
    let resolver = TrustTaskVmResolver::did_key_only();
    let signer = vta_sdk::trust_task_proof::verify_trust_task_issuer(doc, &resolver)
        .await
        .unwrap_or_else(|e| panic!("{e}: {doc}"));
    assert_eq!(signer, did);
    assert_eq!(doc["proof"]["proofPurpose"], "authentication");
}

/// From `the_fixture_is_read_and_checked_as_it_says`: every message of the
/// vector is what this crate reads and writes — the code, the fetch, the
/// site's answer, the push and the acknowledgement — each signed as the
/// specification says.
///
/// The vector's request is `hcp/grants/request/0.1`, as the plugin sent it;
/// this client hands over 0.3, which the VTA also serves, so the carried
/// response is checked here against the version the vector's request named.
#[tokio::test]
async fn the_fixture_is_read_and_checked_as_it_says() {
    let f: Value = serde_json::from_str(VECTOR).unwrap();
    let c = &f["code"];
    let (site, vta) = (
        c["sitePeerDid"].as_str().unwrap(),
        f["vtaDid"].as_str().unwrap(),
    );

    // The code.
    let code = FetchCode::with_request_id(
        site,
        c["requestId"].as_str().unwrap(),
        c["label"].as_str().unwrap(),
        at(c["createdAt"].as_i64().unwrap()),
        Duration::from_secs(600),
    )
    .unwrap();
    assert_eq!(code.expires_at, c["exp"].as_i64().unwrap());
    assert_eq!(code.link().unwrap(), c["link"].as_str().unwrap());
    assert_eq!(
        code.clone().shown_on_site().link().unwrap(),
        c["linkFromSite"].as_str().unwrap()
    );
    assert_eq!(FetchCode::parse(c["link"].as_str().unwrap()).unwrap(), code);
    assert!(
        FetchCode::parse(c["linkFromSite"].as_str().unwrap())
            .unwrap()
            .from_site
    );
    assert_eq!(f["legA"]["payload"]["sitePeerDid"], c["sitePeerDid"]);
    assert_eq!(f["legA"]["payload"]["requestId"], c["requestId"]);

    // The fetch, read as this crate reads one.
    let read_at = at(f["readAt"].as_i64().unwrap());
    let resolver = TrustTaskVmResolver::did_key_only();
    assert_eq!(
        read_leg_b(&f["legB"], site, vta, read_at, &resolver).await,
        LegB::Asks(code.request_id.clone())
    );
    // Another id: provably the VTA's, and asking for something not offered
    // (the client refuses it `permissionDenied`).
    let LegB::Asks(other) = read_leg_b(&f["legBOtherRequest"], site, vta, read_at, &resolver).await
    else {
        panic!("the other fetch is read")
    };
    assert!(!same_id(&other, &code.request_id));
    let mut tampered = f["legB"].clone();
    tampered["payload"]["requestId"] = json!("BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB");
    assert!(matches!(
        read_leg_b(&tampered, site, vta, read_at, &resolver).await,
        LegB::Ignore(_)
    ));
    // An hour later it is stale.
    let later = read_at + Duration::from_hours(1);
    assert!(matches!(
        read_leg_b(&f["legB"], site, vta, later, &resolver).await,
        LegB::Ignore(_)
    ));

    // The site's answer and the request inside it.
    let answer = &f["siteAnswer"];
    verified_by(answer, site).await;
    assert_eq!(
        answer["type"],
        format!("{}#response", crate::uris::FETCH_REQUEST)
    );
    assert_eq!(answer["threadId"], f["legB"]["threadId"]);
    assert_eq!(answer["recipient"], json!(vta));
    let answer_keys: Vec<&String> = answer["payload"].as_object().unwrap().keys().collect();
    assert_eq!(answer_keys, ["request"]);
    let request = &answer["payload"]["request"];
    verified_by(request, site).await;
    let request_type = request["type"].as_str().unwrap();
    assert!(request_type.starts_with("https://trusttasks.org/spec/hcp/grants/request/"));
    assert_eq!(request["recipient"], json!(vta));
    assert_eq!(request["issuer"], json!(site));

    // The push, and the grant response it carries.
    let push = &f["issued"];
    verified_by(push, vta).await;
    let mut read = push.clone();
    let Push::Carries(response) = read_push(&mut read, site, vta, read_at, &resolver).await else {
        panic!("the push is read")
    };
    assert_eq!(response, push["payload"]["response"]);
    // Taken, not copied: no second copy of the token is left in the push.
    assert_eq!(read["payload"]["response"], Value::Null);
    let response_type = format!("{request_type}#response");
    let thread = request["threadId"].as_str().unwrap();
    let holds = |thread: &'static str, handed_over: SystemTime| {
        let (response, response_type, resolver) = (&response, &response_type, &resolver);
        async move {
            carried_response_holds(
                response,
                response_type,
                thread,
                site,
                vta,
                Some(handed_over),
                handed_over + Duration::from_secs(5),
                resolver,
            )
            .await
        }
    };
    let thread: &'static str = thread.to_string().leak();
    assert!(holds(thread, read_at).await);
    // Not as an answer to another thread, nor older than its hand-over.
    assert!(!holds("urn:uuid:another", read_at).await);
    assert!(!holds(thread, later).await);
    assert_eq!(response["payload"]["grant"]["client"]["id"], json!(site));
    assert_ne!(
        push["threadId"], response["threadId"],
        "a push has its own thread"
    );

    // The acknowledgement.
    let ack = &f["ack"];
    verified_by(ack, site).await;
    assert_eq!(ack["type"], format!("{}#response", crate::uris::ISSUED));
    assert_eq!(ack["threadId"], push["threadId"]);
    assert_eq!(ack["recipient"], json!(vta));
    assert_eq!(
        ack["payload"],
        json!({ "grantId": response["payload"]["grant"]["grantId"] })
    );
}
