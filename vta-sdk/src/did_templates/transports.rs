//! The messaging-transport entries a community publishes in its DID document.
//!
//! A DID document is how a party says *how to reach it*. Until now the
//! `vtc-host` template published none: a VTC connected outbound to a mediator
//! and its document told nobody, so a conforming client resolving the community
//! found no messaging transport at all and DIDComm only worked when the sender
//! had been handed the mediator out of band.
//!
//! ## Why this is decided at mint
//!
//! A VTC cannot re-sign its own log, so adding a service afterwards is a
//! VTA-side `dids edit` — and, for a VTC serving its own `did.jsonl`, a second
//! step delivering the extended log to it (`cnm did-log install`, VTI #1632).
//! Before that step existed, this is how the reference deployment acquired its
//! `#tsp` entry at DID log version 3 — out of band, long after mint, and with
//! nothing checking that the binary could serve it. Provisioning is the moment
//! the community's own setup gets to decide this, so the decision is taken
//! there and rendered into the document it is minting.
//!
//! ## Both entries name the mediator, not a URL
//!
//! TSP and DIDComm use the same indirection: the `serviceEndpoint` is the
//! **mediator's DID**, and the transport URL lives in the mediator's own
//! document. They also bind the *same* mediator — one dual-protocol mediator
//! serves both (`docs/05-design-notes/tsp-enablement.md` §14 Q2), so a
//! community advertising both publishes one mediator DID twice under two
//! service types.
//!
//! ## Advertising is a promise about the mediator, too
//!
//! Managing a mediator's own service entries belongs to the mediator's
//! controller (§14 Q3), so nothing here can confirm the named mediator
//! actually routes the protocol being advertised. Advertising `#tsp` against a
//! mediator that does not route TSP produces a service entry clients will
//! choose and cannot use — the same shape of failure as advertising a
//! transport the binary cannot serve. The operator makes that call at setup;
//! `vtc-service` warns at the prompt.

use serde_json::{Value, json};

use crate::protocol::matching::{DIDCOMM_SERVICE_TYPE, TSP_SERVICE_TYPE};

use super::TemplateError;

/// Template variable carrying the whole `DIDCommMessaging` entry.
///
/// Declared in `vtc-host`'s `optionalVars` with a `null` default and placed as
/// a bare array member, so a community provisioned without DIDComm has the
/// element pruned. That null-pruning slot is the only conditional the template
/// format has, which is why the entry is built here in Rust rather than spelled
/// out in the template JSON.
pub const DIDCOMM_SERVICE_VAR: &str = "SERVICE_DIDCOMM";

/// Template variable carrying the whole `TSPTransport` entry. Same
/// null-pruning mechanism as [`DIDCOMM_SERVICE_VAR`].
pub const TSP_SERVICE_VAR: &str = "SERVICE_TSP";

/// Emitted service-id fragment for the DIDComm entry.
///
/// The workspace convention is the bare protocol name — `#didcomm`, not
/// `#vta-didcomm`. Discovery matches on service `type`, never on the fragment,
/// which is an arbitrary label (CLAUDE.md D9); the fragment only has to be
/// stable and readable.
const DIDCOMM_FRAGMENT: &str = "#didcomm";

/// Emitted service-id fragment for the TSP entry. The OWF reference impl uses
/// `#tsp-transport` for the same `type`; both resolve, because nothing matches
/// on the fragment.
const TSP_FRAGMENT: &str = "#tsp";

/// Build the `DIDCommMessaging` entry routing through `mediator_did`.
///
/// Pass the result as [`DIDCOMM_SERVICE_VAR`] in a template's vars map. The
/// `id` carries the literal `{DID}` sentinel: caller-supplied variable values
/// are not re-substituted by the renderer, but `didwebvh-rs` resolves `{DID}`
/// across every leaf string once the SCID is computed, so the entry lands with
/// the community's minted DID.
///
/// # Errors
///
/// [`TemplateError::Invalid`] if `mediator_did` is not a DID. A URL here would
/// render an entry claiming this community hosts a DIDComm endpoint directly,
/// which it does not — the sender's routing layer reads this value as the first
/// hop to resolve, so a URL simply fails to route.
pub fn didcomm_service(mediator_did: &str) -> Result<Value, TemplateError> {
    transport_service(
        mediator_did,
        DIDCOMM_SERVICE_TYPE,
        DIDCOMM_FRAGMENT,
        "DIDComm",
    )
}

/// The `accept` profile a DID publishes to receive the hybrid post-quantum
/// DIDComm envelope (ECDH plus ML-KEM); the key's codec picks the parameter set.
pub const PQ_HYBRID_ACCEPT: &str = "didcomm/v2;env=pq-hybrid";

/// [`didcomm_service`] for a DID publishing an ML-KEM key-agreement key: the
/// endpoint also accepts [`PQ_HYBRID_ACCEPT`], which is what makes a sender
/// use that key. Plain `didcomm/v2` stays, so a classical sender still can.
///
/// # Errors
///
/// As [`didcomm_service`].
pub fn didcomm_service_post_quantum(mediator_did: &str) -> Result<Value, TemplateError> {
    let mut entry = didcomm_service(mediator_did)?;
    let uri = entry["serviceEndpoint"].take();
    entry["serviceEndpoint"] = json!([{ "uri": uri, "accept": ["didcomm/v2", PQ_HYBRID_ACCEPT] }]);
    Ok(entry)
}

/// The `keyAgreement` methods of `document` whose key is ML-KEM-1024, by the id
/// the document gives them (an embedded method's `id`, or the reference).
///
/// A method is read from `keyAgreement` itself or, for a reference, from
/// `verificationMethod`; a relative reference (`#key-3`) matches a method id
/// ending in it. The key type comes from the Multikey's multicodec, so a key
/// this build cannot classify is not counted.
pub fn ml_kem_key_agreement_ids(document: &Value) -> Vec<String> {
    let methods = document
        .get("verificationMethod")
        .and_then(Value::as_array)
        .map(Vec::as_slice)
        .unwrap_or_default();
    let is_ml_kem = |method: &Value| {
        method
            .get("publicKeyMultibase")
            .and_then(Value::as_str)
            .and_then(crate::keys::KeyType::from_public_multibase)
            == Some(crate::keys::KeyType::MlKem1024)
    };
    document
        .get("keyAgreement")
        .and_then(Value::as_array)
        .map(Vec::as_slice)
        .unwrap_or_default()
        .iter()
        .filter_map(|entry| match entry {
            Value::String(reference) => methods
                .iter()
                .find(|m| {
                    m.get("id").and_then(Value::as_str).is_some_and(|id| {
                        id == reference || (reference.starts_with('#') && id.ends_with(reference))
                    })
                })
                .filter(|m| is_ml_kem(m))
                .map(|_| reference.clone()),
            Value::Object(_) if is_ml_kem(entry) => {
                entry.get("id").and_then(Value::as_str).map(str::to_string)
            }
            _ => None,
        })
        .collect()
}

/// Add [`PQ_HYBRID_ACCEPT`] to (`on`), or take it from (`!on`), every
/// `DIDCommMessaging` service of `document`; `true` when the document changed.
///
/// Adding keeps plain `didcomm/v2` beside it, so a classical sender still can:
/// a string endpoint becomes `[{ uri, accept: ["didcomm/v2", PQ_HYBRID_ACCEPT] }]`,
/// an endpoint object without `accept` gains that list, and one with an
/// `accept` list gains whichever of the two it lacks. An `accept` on the service
/// itself (the DIDComm v2.0 placement) is treated the same way. Taking it away
/// removes only the hybrid entry; the endpoint keeps the shape it has.
///
/// This says nothing about whether the document *should* advertise the
/// profile: a sender uses the hybrid envelope only when the document also
/// lists an ML-KEM key in `keyAgreement` ([`ml_kem_key_agreement_ids`]), and
/// whoever receives for the DID must hold that key's private half. The
/// caller decides; see `docs/05-design-notes/post-quantum-vta.md` §6.4.
pub fn set_pq_hybrid_accept(document: &mut Value, on: bool) -> bool {
    let Some(services) = document.get_mut("service").and_then(Value::as_array_mut) else {
        return false;
    };
    let mut changed = false;
    for service in services.iter_mut().filter(|s| is_didcomm_service(s)) {
        if let Some(accept) = service.get_mut("accept").and_then(Value::as_array_mut) {
            changed |= set_in_accept(accept, on);
        }
        let Some(endpoint) = service.get_mut("serviceEndpoint") else {
            continue;
        };
        match endpoint {
            Value::String(uri) if on => {
                let uri = std::mem::take(uri);
                *endpoint = json!([{ "uri": uri, "accept": ["didcomm/v2", PQ_HYBRID_ACCEPT] }]);
                changed = true;
            }
            Value::Object(_) => changed |= set_in_endpoint(endpoint, on),
            Value::Array(entries) => {
                for entry in entries.iter_mut() {
                    match entry {
                        Value::String(uri) if on => {
                            let uri = std::mem::take(uri);
                            *entry =
                                json!({ "uri": uri, "accept": ["didcomm/v2", PQ_HYBRID_ACCEPT] });
                            changed = true;
                        }
                        Value::Object(_) => changed |= set_in_endpoint(entry, on),
                        _ => {}
                    }
                }
            }
            _ => {}
        }
    }
    changed
}

fn is_didcomm_service(service: &Value) -> bool {
    match service.get("type") {
        Some(Value::String(t)) => t == DIDCOMM_SERVICE_TYPE,
        Some(Value::Array(types)) => types.iter().any(|t| t == DIDCOMM_SERVICE_TYPE),
        _ => false,
    }
}

/// One endpoint object (`{ uri, accept? }`).
fn set_in_endpoint(endpoint: &mut Value, on: bool) -> bool {
    match endpoint.get_mut("accept").and_then(Value::as_array_mut) {
        Some(accept) => set_in_accept(accept, on),
        None if on => {
            endpoint["accept"] = json!(["didcomm/v2", PQ_HYBRID_ACCEPT]);
            true
        }
        None => false,
    }
}

fn set_in_accept(accept: &mut Vec<Value>, on: bool) -> bool {
    let before = accept.len();
    if on {
        for profile in ["didcomm/v2", PQ_HYBRID_ACCEPT] {
            if !accept.iter().any(|a| a == profile) {
                accept.push(json!(profile));
            }
        }
    } else {
        accept.retain(|a| a != PQ_HYBRID_ACCEPT);
    }
    accept.len() != before
}

/// Build the `TSPTransport` entry routing through `mediator_did`.
///
/// Same shape and the same mediator as [`didcomm_service`] — see the module
/// docs for why both name a DID rather than a URL.
///
/// # Errors
///
/// [`TemplateError::Invalid`] if `mediator_did` is not a DID.
pub fn tsp_service(mediator_did: &str) -> Result<Value, TemplateError> {
    transport_service(mediator_did, TSP_SERVICE_TYPE, TSP_FRAGMENT, "TSP")
}

/// Build the `TSPTransport` entry a **mediator** publishes for *itself*.
///
/// This is the other end of the indirection [`tsp_service`] builds, and it is
/// the inverse shape. A consumer's `#tsp` names its mediator's DID; a
/// mediator's own `#tsp` names the **URL** its TSP transport is served at,
/// because the chain has to terminate somewhere. `forward_tsp_remote` on the
/// sending mediator URL-parses exactly this value for the mediator→mediator
/// hop, so a DID here is unroutable in the same way a URL is unroutable in a
/// consumer's entry.
///
/// Pass the result as [`TSP_SERVICE_VAR`] when rendering `didcomm-mediator`.
/// Without it the template's null-pruning slot drops the entry and the mediator
/// advertises DIDComm only.
///
/// # Errors
///
/// [`TemplateError::Invalid`] if `url` is not an `http(s)` URL — including when
/// it is a DID, which is the confusion this pair of helpers exists to prevent.
pub fn tsp_transport_service(url: &str) -> Result<Value, TemplateError> {
    let url = url.trim();
    if !(url.starts_with("http://") || url.starts_with("https://")) {
        return Err(TemplateError::Invalid(format!(
            "a mediator's own TSP service must name the URL it serves TSP at, got '{url}'. \
             The mediator is the endpoint — a DID here would point at another node to \
             resolve onward, which is the consumer-side shape (see `tsp_service`)."
        )));
    }
    Ok(json!({
        "id": format!("{{DID}}{TSP_FRAGMENT}"),
        "type": TSP_SERVICE_TYPE,
        "serviceEndpoint": url,
    }))
}

fn transport_service(
    mediator_did: &str,
    type_: &str,
    fragment: &str,
    label: &str,
) -> Result<Value, TemplateError> {
    let mediator_did = mediator_did.trim();
    if !mediator_did.starts_with("did:") {
        return Err(TemplateError::Invalid(format!(
            "{label} service must name the mediator by DID, got '{mediator_did}'. The \
             serviceEndpoint is the mediator's DID — the transport URL lives in the \
             mediator's own document — so a URL here renders an entry no sender can route."
        )));
    }
    Ok(json!({
        "id": format!("{{DID}}{fragment}"),
        "type": type_,
        "serviceEndpoint": mediator_did,
    }))
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used)]

    use super::*;

    const MEDIATOR: &str = "did:webvh:QmTS3:webvh.example.com:mediator";

    #[test]
    fn didcomm_entry_names_the_mediator_by_did() {
        let e = didcomm_service(MEDIATOR).unwrap();
        assert_eq!(e["id"], "{DID}#didcomm");
        assert_eq!(e["type"], DIDCOMM_SERVICE_TYPE);
        assert_eq!(e["serviceEndpoint"], MEDIATOR);
    }

    #[test]
    fn a_post_quantum_didcomm_entry_also_accepts_the_hybrid_profile() {
        let e = didcomm_service_post_quantum(MEDIATOR).unwrap();
        assert_eq!(e["id"], "{DID}#didcomm");
        assert_eq!(e["serviceEndpoint"][0]["uri"], MEDIATOR);
        assert_eq!(
            e["serviceEndpoint"][0]["accept"],
            json!(["didcomm/v2", PQ_HYBRID_ACCEPT])
        );
        assert!(didcomm_service_post_quantum("https://m.example").is_err());
    }

    const X25519: &str = "z6LSbysY2xFMRpGMhb7tFTLMpeuPRaqaWM1yECx2AtzE3KCc";

    fn ml_kem_1024_multibase() -> String {
        let mut bytes = crate::keys::KeyType::MlKem1024.multicodec_public().to_vec();
        bytes.extend([7u8; 1568]);
        multibase::encode(multibase::Base::Base58Btc, bytes)
    }

    fn document(with_ml_kem: bool, endpoint: Value) -> Value {
        let mut methods = vec![json!({
            "id": "did:example:a#key-1", "type": "Multikey",
            "controller": "did:example:a", "publicKeyMultibase": X25519,
        })];
        let mut agreement = vec![json!("did:example:a#key-1")];
        if with_ml_kem {
            methods.push(json!({
                "id": "did:example:a#key-pq", "type": "Multikey",
                "controller": "did:example:a", "publicKeyMultibase": ml_kem_1024_multibase(),
            }));
            agreement.push(json!("#key-pq"));
        }
        json!({
            "id": "did:example:a",
            "verificationMethod": methods,
            "keyAgreement": agreement,
            "service": [
                { "id": "did:example:a#didcomm", "type": "DIDCommMessaging",
                  "serviceEndpoint": endpoint },
                { "id": "did:example:a#rest", "type": "VTARest",
                  "serviceEndpoint": "https://vta.example" },
            ],
        })
    }

    #[test]
    fn the_ml_kem_key_agreement_keys_are_found_by_their_codec() {
        assert!(ml_kem_key_agreement_ids(&document(false, json!(MEDIATOR))).is_empty());
        assert_eq!(
            ml_kem_key_agreement_ids(&document(true, json!(MEDIATOR))),
            ["#key-pq"]
        );
        // Embedded in `keyAgreement` itself.
        let embedded = json!({ "keyAgreement": [{
            "id": "did:example:a#e", "type": "Multikey",
            "publicKeyMultibase": ml_kem_1024_multibase(),
        }]});
        assert_eq!(ml_kem_key_agreement_ids(&embedded), ["did:example:a#e"]);
        // An ML-KEM key outside `keyAgreement` agrees nothing.
        let mut elsewhere = document(true, json!(MEDIATOR));
        elsewhere["keyAgreement"] = json!(["did:example:a#key-1"]);
        assert!(ml_kem_key_agreement_ids(&elsewhere).is_empty());
    }

    /// The SDK reads the profile from the endpoint's `accept`; `didcomm/v2`
    /// stays so a classical sender still can.
    #[test]
    fn the_hybrid_profile_joins_didcomm_v2_in_every_endpoint_shape() {
        let expected = json!(["didcomm/v2", PQ_HYBRID_ACCEPT]);
        for endpoint in [
            json!(MEDIATOR),
            json!({ "uri": MEDIATOR }),
            json!([{ "uri": MEDIATOR, "accept": ["didcomm/v2"] }]),
            json!([MEDIATOR]),
        ] {
            let mut doc = document(true, endpoint.clone());
            assert!(set_pq_hybrid_accept(&mut doc, true), "{endpoint}");
            let svc = &doc["service"][0]["serviceEndpoint"];
            let accept = svc.get("accept").unwrap_or_else(|| &svc[0]["accept"]);
            assert_eq!(accept, &expected, "{endpoint}");
            let uri = svc.get("uri").unwrap_or_else(|| &svc[0]["uri"]);
            assert_eq!(uri, MEDIATOR);
            // Idempotent, and nothing else is touched.
            assert!(!set_pq_hybrid_accept(&mut doc, true));
            assert_eq!(doc["service"][1]["serviceEndpoint"], "https://vta.example");
        }
    }

    #[test]
    fn taking_the_profile_away_leaves_the_classical_one() {
        let mut doc = document(true, json!(MEDIATOR));
        set_pq_hybrid_accept(&mut doc, true);
        assert!(set_pq_hybrid_accept(&mut doc, false));
        assert_eq!(
            doc["service"][0]["serviceEndpoint"][0]["accept"],
            json!(["didcomm/v2"])
        );
        assert!(!set_pq_hybrid_accept(&mut doc, false));
        // A document advertising nothing hybrid is left as it is.
        let mut classical = document(false, json!(MEDIATOR));
        let before = classical.clone();
        assert!(!set_pq_hybrid_accept(&mut classical, false));
        assert_eq!(classical, before);
    }

    #[test]
    fn tsp_entry_names_the_mediator_by_did() {
        let e = tsp_service(MEDIATOR).unwrap();
        assert_eq!(e["id"], "{DID}#tsp");
        assert_eq!(e["type"], TSP_SERVICE_TYPE);
        assert_eq!(e["serviceEndpoint"], MEDIATOR);
    }

    /// Both transports bind the *same* mediator (§14 Q2) — one dual-protocol
    /// mediator, advertised twice under two types. A change that started
    /// deriving one endpoint from the other would break that.
    #[test]
    fn both_transports_bind_the_same_mediator() {
        assert_eq!(
            didcomm_service(MEDIATOR).unwrap()["serviceEndpoint"],
            tsp_service(MEDIATOR).unwrap()["serviceEndpoint"]
        );
    }

    /// A URL is refused for both. The endpoint is read by the sender's routing
    /// layer as `route[0]` — a DID to resolve onward — so a URL is not a
    /// degraded entry, it is an unroutable one.
    #[test]
    fn a_url_endpoint_is_refused() {
        for build in [
            didcomm_service as fn(&str) -> Result<Value, TemplateError>,
            tsp_service,
        ] {
            let err = build("https://mediator.example.com").unwrap_err();
            let msg = err.to_string();
            assert!(msg.contains("by DID"), "must say what is wrong: {msg}");
        }
    }

    #[test]
    fn surrounding_whitespace_does_not_defeat_the_did_check() {
        let e = tsp_service(&format!("  {MEDIATOR}  ")).unwrap();
        assert_eq!(e["serviceEndpoint"], MEDIATOR);
    }

    #[test]
    fn an_empty_mediator_is_refused() {
        assert!(didcomm_service("").is_err());
        assert!(tsp_service("   ").is_err());
    }

    /// A mediator's own entry is the inverse shape: the URL it serves TSP at,
    /// because the mediator is where the indirection terminates.
    #[test]
    fn a_mediators_own_tsp_entry_names_its_url() {
        let e = tsp_transport_service("https://mediator.example.com").unwrap();
        assert_eq!(e["id"], "{DID}#tsp");
        assert_eq!(e["type"], TSP_SERVICE_TYPE);
        assert_eq!(e["serviceEndpoint"], "https://mediator.example.com");

        // Same `{DID}` late-substitution contract as the consumer entry.
        assert!(e["id"].as_str().unwrap().starts_with("{DID}"));
        // And the same whitespace tolerance.
        assert_eq!(
            tsp_transport_service("  https://mediator.example.com  ").unwrap()["serviceEndpoint"],
            "https://mediator.example.com"
        );
    }

    /// The two helpers refuse each other's argument. Handing a mediator DID to
    /// the mediator-side builder is the likelier slip — it is the value in
    /// scope at every call site — and it would publish a mediator that points
    /// at itself for onward resolution.
    #[test]
    fn the_two_tsp_shapes_refuse_each_others_input() {
        let err = tsp_transport_service(MEDIATOR).unwrap_err().to_string();
        assert!(err.contains("URL it serves TSP at"), "got: {err}");
        assert!(
            err.contains("tsp_service"),
            "must point at the other helper: {err}"
        );

        let err = tsp_service("https://mediator.example.com")
            .unwrap_err()
            .to_string();
        assert!(err.contains("by DID"), "got: {err}");
    }

    #[test]
    fn a_mediator_tsp_entry_refuses_empty_and_non_http() {
        assert!(tsp_transport_service("").is_err());
        assert!(tsp_transport_service("   ").is_err());
        assert!(tsp_transport_service("wss://mediator.example.com/ws").is_err());
        assert!(tsp_transport_service("mediator.example.com").is_err());
    }

    /// The `{DID}` sentinel must survive verbatim into the rendered entry —
    /// `didwebvh-rs` resolves it after the SCID exists. A helper that
    /// interpolated a real DID here would emit an id that cannot match the
    /// document it lands in.
    #[test]
    fn the_id_carries_the_did_sentinel_for_late_substitution() {
        assert!(
            tsp_service(MEDIATOR).unwrap()["id"]
                .as_str()
                .unwrap()
                .starts_with("{DID}")
        );
    }
}
