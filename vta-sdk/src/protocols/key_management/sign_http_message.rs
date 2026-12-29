//! `keys/sign-http-message/0.1` — an HTTP Message Signature (RFC 9421) made by
//! a VTA-held key that never leaves the VTA.
//!
//! The wire types are the generated ones. The producer sends each covered
//! component's identifier and canonicalised value; the VTA checks them, writes
//! `created`, `expires`, `alg` and (unless the request names one) `keyid`, and
//! builds the signature base itself. What lives here is what both ends share:
//! the signing core's component type, the conversion between it and the wire,
//! and verification of an answer.

pub use vti_specs::keys::sign_http_message::v0_1::{
    CoveredComponent as SignHttpMessageComponent, Payload as SignHttpMessagePayload,
    PayloadMessageType as SignHttpMessageType, Response as SignHttpMessageResponse,
    ResponseAlgorithm as SignHttpMessageAlgorithm, error_codes,
};

// The signature base is the signing core's: one definition for the VTA that
// signs it and a client that verifies the answer.
pub use vta_signing::http_sig::{
    Component, ComponentParams, MessageType, SignedHttpMessage, algorithm_name, verify_http_message,
};

use crate::keys::KeyRef;

/// The signing core's message type for the wire's, or `None` for a value
/// this version does not know.
#[must_use]
pub fn message_type(wire: SignHttpMessageType) -> Option<MessageType> {
    match wire {
        SignHttpMessageType::Request => Some(MessageType::Request),
        SignHttpMessageType::Response => Some(MessageType::Response),
        _ => None,
    }
}

/// A covered component as the signing core reads it. A parameter present as
/// anything but `true` (the schema admits only `true`) is read as absent.
#[must_use]
pub fn component(wire: &SignHttpMessageComponent) -> Component {
    Component::new(wire.component.as_str(), wire.value.as_str()).with_params(ComponentParams {
        name: wire.name.as_ref().map(|n| n.as_str().to_owned()),
        key: wire.key.as_ref().map(|k| k.as_str().to_owned()),
        sf: wire.sf == Some(true),
        bs: wire.bs == Some(true),
        req: wire.req == Some(true),
        tr: wire.tr == Some(true),
    })
}

/// The wire form of `c`: only the parameters it sets.
fn component_json(c: &Component) -> serde_json::Value {
    let mut out = serde_json::json!({ "component": c.name, "value": c.value });
    if let Some(name) = &c.params.name {
        out["name"] = name.as_str().into();
    }
    if let Some(key) = &c.params.key {
        out["key"] = key.as_str().into();
    }
    for (set, member) in [
        (c.params.sf, "sf"),
        (c.params.bs, "bs"),
        (c.params.req, "req"),
        (c.params.tr, "tr"),
    ] {
        if set {
            out[member] = true.into();
        }
    }
    out
}

/// A request signing `components` of a `message_type` message with `key`, for
/// `lifetime_secs` seconds, checked against the published schema and read
/// back through the generated type, so a request the schema refuses is
/// refused here rather than by the VTA. Set `label`, `keyid`, `nonce` or `tag`
/// on the result before sending it where the verifier's protocol asks for them.
pub fn payload(
    key: KeyRef<'_>,
    message_type: MessageType,
    components: &[Component],
    lifetime_secs: u64,
) -> Result<SignHttpMessagePayload, String> {
    let mut body = serde_json::json!({
        "keyId": key.key_id,
        "messageType": match message_type {
            MessageType::Request => "request",
            MessageType::Response => "response",
        },
        "components": components.iter().map(component_json).collect::<Vec<_>>(),
        "lifetime": lifetime_secs,
    });
    if let Some(owner) = key.owner {
        body["keyOwner"] = owner.into();
    }
    crate::schema_cache::check_payload::<SignHttpMessagePayload>(&body)
        .map_err(|e| e.to_string())?;
    serde_json::from_value(body).map_err(|e| e.to_string())
}

/// The two members and the base of an answer, as the signing core holds them.
#[must_use]
pub fn signed(response: &SignHttpMessageResponse) -> SignedHttpMessage {
    SignedHttpMessage {
        signature_input: response.signature_input.clone(),
        signature: response.signature.clone(),
        signature_base: response.signature_base.clone(),
    }
}

/// Verify an answer against the key's public half (from `keys/show` or the key
/// holder's DID document), as the specification says a producer should before
/// sending the message.
pub fn verify(
    response: &SignHttpMessageResponse,
    key: &vta_signing::PublicKey,
) -> Result<(), vta_signing::VerifyError> {
    verify_http_message(&signed(response), key)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A component goes to the wire and back unchanged, parameters included.
    #[test]
    fn components_round_trip_through_the_wire() {
        let components = vec![
            Component::new("@authority", "example.com"),
            Component::new("@query-param", "dog").with_params(ComponentParams {
                name: Some("Pet".into()),
                ..ComponentParams::default()
            }),
            Component::new("example-dict", "a=1").with_params(ComponentParams {
                key: Some("a".into()),
                tr: true,
                ..ComponentParams::default()
            }),
        ];
        let p = payload(KeyRef::own("k"), MessageType::Request, &components, 300).unwrap();
        assert_eq!(message_type(p.message_type), Some(MessageType::Request));
        assert_eq!(p.label.to_string(), "sig1", "the schema's default label");
        let back: Vec<Component> = p.components.iter().map(component).collect();
        assert_eq!(back, components);
    }

    /// The schema's bounds apply before anything is sent.
    #[test]
    fn a_request_the_schema_refuses_is_refused_here() {
        assert!(payload(KeyRef::own("k"), MessageType::Request, &[], 300).is_err());
        assert!(
            payload(
                KeyRef::own("k"),
                MessageType::Request,
                &[Component::new("@authority", "example.com")],
                86_401,
            )
            .is_err()
        );
        assert!(
            payload(
                KeyRef::own("k"),
                MessageType::Request,
                &[Component::new("Content-Type", "text/plain")],
                300,
            )
            .is_err()
        );
    }
}
