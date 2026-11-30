//! Operations this bridge's own key must not, or cannot, sign — and the path
//! that does.
//!
//! Every `vtc_call` is a document signed by the bridge's key: the member's own
//! DID (rung 1), a dedicated `did:key` acting under an administrator's
//! signing-key delegation, or the member portal's delegated key after a
//! member sign-in. Three groups of community operations need another signer:
//!
//! - **Made by the member's VTA** (`VtaMade`). Anonymous registration and
//!   check-in sign with a key made for that one document and carry an
//!   attestation from the member's class credential; persona registration is
//!   signed as the persona; class enrolment carries the PCS engine's blinded
//!   requests (VTI-EVT-212 – 215, 230). The VTA's PCS engine makes the signed
//!   document (`vta/pcs/member/*`, through `vta-mcp`'s `vta_call`), and this
//!   bridge sends it unchanged over the community's HTTPS door with
//!   `vtc_send_signed` — never over its own session, which would name the
//!   member beside an anonymous registration. `vtc_call` refuses these
//!   locally: sent as the bridge, the community refuses them anyway, and an
//!   anonymous one would have named the member to it first.
//! - **Signed as a persona** (`PersonaSigned`). Withdrawing a persona
//!   registration is signed as the persona — any identifier of the member's
//!   but the one they are a member by. The VTA signs it (`keys/sign-document`
//!   as the persona's DID) over a document `vtc_prepare_document` builds, and
//!   `vtc_send_signed` sends it.
//! - **The member's own key only** (`OwnKey`). A team booking page's host
//!   accepting or leaving is the member's own act, never the portal's
//!   delegated key (VTI-BKG-061, 066), and the community answers a portal key
//!   as if the page did not exist. After a member sign-in, `vtc_call` refuses
//!   them locally and names the path: the VTA signs as the member's DID
//!   (`keys/sign-document`) and `vtc_send_signed` sends it. As the member's
//!   own DID or under an administrator's delegation, `vtc_call` sends them.
//!
//! Only these are listed: the community refuses every other operation a key
//! may not sign with a code the model can read, so the table holds only what
//! would otherwise fail opaquely or disclose something. Each slug is held to
//! the pinned index by `every_signer_rule_names_a_pinned_task`.

use rmcp::handler::server::wrapper::Parameters;
use rmcp::model::CallToolResult;
use rmcp::service::Peer;
use rmcp::{ErrorData as McpError, RoleServer, tool, tool_router};
use schemars::JsonSchema;
use serde::Deserialize;
use serde_json::{Value, json};
use vtc_client::VtcError;
use vtc_client::signin::SignInAudience;
use vti_mcp_common::guard::slug_of;
use vti_mcp_common::tool_error::ToolError;

use crate::server::VtcMcp;

/// Who has to sign an operation this bridge's key does not.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Signer {
    /// The member's VTA makes and signs the document (`vta/pcs/member/*`).
    VtaMade,
    /// Signed as one of the member's persona identifiers.
    PersonaSigned,
    /// The member's own key: never the member portal's delegated key.
    OwnKey,
}

impl Signer {
    pub(crate) fn label(self) -> &'static str {
        match self {
            Self::VtaMade => "memberVta",
            Self::PersonaSigned => "persona",
            Self::OwnKey => "memberOwnKey",
        }
    }
}

/// The operations, by slug, with the path that signs them.
pub(crate) const SIGNER_RULES: &[(&str, Signer, &str)] = &[
    (
        "vtc/events/anonymous/register",
        Signer::VtaMade,
        "vta_call vta/pcs/member/attest (operation anonymousRegister) on the member's VTA, \
         then vtc_send_signed with the document it returns",
    ),
    (
        "vtc/events/anonymous/withdraw",
        Signer::VtaMade,
        "vta_call vta/pcs/member/attest (operation anonymousWithdraw) on the member's VTA, \
         then vtc_send_signed with the document it returns",
    ),
    (
        "vtc/events/anonymous/checkin",
        Signer::VtaMade,
        "vta_call vta/pcs/member/attest (operation anonymousCheckin, bound to the door's \
         challenge) on the member's VTA, then vtc_send_signed with the document it returns",
    ),
    (
        "vtc/events/personas/register",
        Signer::VtaMade,
        "vta_call vta/pcs/member/attest (operation personaRegister, with personaDid) on the \
         member's VTA, then vtc_send_signed with the document it returns",
    ),
    (
        "vtc/events/classes/enrol",
        Signer::VtaMade,
        "vta_call vta/pcs/member/enrol-request on the member's VTA (it signs the request as \
         the member, with the engine's blinded requests), vtc_send_signed with that document, \
         then vta_call vta/pcs/member/enrol-accept with the community's answer",
    ),
    // VTI-EVT-253: attest 0.2 makes the board posts, bound to the board's event (the
    // board's audience) and signed by a key made for that one document.
    (
        "vtc/boards/anonymous/propose",
        Signer::VtaMade,
        "vta_call vta/pcs/member/attest/0.2 (operation boardPropose, with event set to the \
         board's anonymous event and the post naming boardId) on the member's VTA, then \
         vtc_send_signed with the document it returns",
    ),
    (
        "vtc/boards/anonymous/note",
        Signer::VtaMade,
        "vta_call vta/pcs/member/attest/0.2 (operation boardNote, with event set to the \
         board's anonymous event and the note naming boardId) on the member's VTA, then \
         vtc_send_signed with the document it returns",
    ),
    (
        "vtc/boards/anonymous/withdraw",
        Signer::VtaMade,
        "vta_call vta/pcs/member/attest/0.2 (operation boardWithdraw, with event set to the \
         board's anonymous event and the withdrawal naming boardId) on the member's VTA, then \
         vtc_send_signed with the document it returns",
    ),
    // VTI-EVT-309: attest 0.2 makes a seat in a session of an anonymous event, bound to the
    // session's event and signed by a key made for that one document.
    (
        "vtc/events/sessions/seats/anonymous/reserve",
        Signer::VtaMade,
        "vta_call vta/pcs/member/attest/0.2 (operation seatReserve, with event set to the \
         session's anonymous event and the payload naming sessionId) on the member's VTA, then \
         vtc_send_signed with the document it returns",
    ),
    (
        "vtc/events/sessions/seats/anonymous/release",
        Signer::VtaMade,
        "vta_call vta/pcs/member/attest/0.2 (operation seatRelease, with event set to the \
         session's anonymous event and the payload naming sessionId) on the member's VTA, then \
         vtc_send_signed with the document it returns",
    ),
    (
        "vtc/events/feedback/enrol",
        Signer::VtaMade,
        "vta_call vta/pcs/member/enrol-request (0.2, with the form) on the member's VTA — it \
         signs the request as the identifier the check-in was recorded under, or on an \
         anonymous event attests — vtc_send_signed with that document, then vta_call \
         vta/pcs/member/enrol-accept with the community's answer",
    ),
    (
        "vtc/events/feedback/anonymous/answer",
        Signer::VtaMade,
        "vta_call vta/pcs/member/attest (0.2, operation feedbackAnswer, with the form) on the \
         member's VTA, then vtc_send_signed with the document it returns",
    ),
    (
        "vtc/events/personas/withdraw",
        Signer::PersonaSigned,
        "vtc_prepare_document with issuer set to the persona's DID, vta_call \
         keys/sign-document on the member's VTA with a key of that persona (proofPurpose \
         authentication), then vtc_send_signed",
    ),
    (
        "vtc/booking/pages/hosts/accept",
        Signer::OwnKey,
        "vtc_prepare_document with issuer set to the member's DID, vta_call \
         keys/sign-document on the member's VTA with a key of that DID (proofPurpose \
         authentication), then vtc_send_signed",
    ),
    (
        "vtc/booking/pages/hosts/leave",
        Signer::OwnKey,
        "vtc_prepare_document with issuer set to the member's DID, vta_call \
         keys/sign-document on the member's VTA with a key of that DID (proofPurpose \
         authentication), then vtc_send_signed",
    ),
    (
        "vtc/events/speakers/accept",
        Signer::OwnKey,
        "vtc_prepare_document with issuer set to the identifier the request names (a \
         persona's DID where the hosts named one), vta_call keys/sign-document on the member's \
         VTA with a key of that DID (proofPurpose authentication), then vtc_send_signed",
    ),
    (
        "vtc/events/speakers/decline",
        Signer::OwnKey,
        "vtc_prepare_document with issuer set to the identifier the request names (a \
         persona's DID where the hosts named one), vta_call keys/sign-document on the member's \
         VTA with a key of that DID (proofPurpose authentication), then vtc_send_signed",
    ),
];

/// The rule for `uri`, if this bridge's key may not sign it.
pub(crate) fn rule_for(uri: &str) -> Option<(Signer, &'static str)> {
    let slug = slug_of(uri)?;
    SIGNER_RULES
        .iter()
        .find(|(s, _, _)| *s == slug)
        .map(|(_, signer, path)| (*signer, *path))
}

/// Whether the bridge speaks with the member portal's delegated key: signed
/// in as a member, with a key that is not the member's own DID.
pub(crate) fn speaks_with_the_portal_key(
    signed_in: Option<(&str, SignInAudience)>,
    agent_did: Option<&str>,
) -> bool {
    matches!(signed_in, Some((subject, SignInAudience::Member)) if Some(subject) != agent_did)
}

/// The local refusal `vtc_call` returns instead of sending `uri`, or `None`
/// when the bridge's key may sign it.
pub(crate) fn refusal(uri: &str, portal_key: bool) -> Option<ToolError> {
    let (signer, path) = rule_for(uri)?;
    let message = match signer {
        Signer::VtaMade => format!(
            "{uri} is not signed by this bridge: the member's VTA makes and signs it, and it is \
             sent unchanged over the community's HTTPS door so nothing names the member beside \
             it. Nothing was sent."
        ),
        Signer::PersonaSigned => format!(
            "{uri} is signed as the persona that registered, not as this bridge. Nothing was \
             sent."
        ),
        Signer::OwnKey if portal_key => format!(
            "{uri} is the member's own act, signed with their own key — never the member \
             portal's delegated key this bridge holds since a member sign-in; the community \
             would answer as if the page did not exist. Nothing was sent."
        ),
        Signer::OwnKey => return None,
    };
    Some(
        ToolError::new("needsAnotherSigner", message)
            .with_next(path)
            .with_details(json!({ "operation": uri, "signer": signer.label() })),
    )
}

/// A fresh `urn:uuid` (version 4) for a document's `id`.
fn fresh_id() -> Result<String, ToolError> {
    let mut b = [0u8; 16];
    getrandom::fill(&mut b).map_err(|e| ToolError::new("failed", format!("randomness: {e}")))?;
    b[6] = (b[6] & 0x0f) | 0x40;
    b[8] = (b[8] & 0x3f) | 0x80;
    let h: String = b.iter().map(|x| format!("{x:02x}")).collect();
    Ok(format!(
        "urn:uuid:{}-{}-{}-{}-{}",
        &h[0..8],
        &h[8..12],
        &h[12..16],
        &h[16..20],
        &h[20..32]
    ))
}

/// The unsigned request document for `operation`, addressed to `community`
/// and naming `issuer` as its signer, after its payload validates against the
/// pinned schema. Nothing is signed or sent.
pub(crate) fn prepare(
    operation: &str,
    payload: Value,
    issuer: &str,
    community: &str,
) -> Result<Value, ToolError> {
    if !issuer.starts_with("did:") {
        return Err(ToolError::new(
            "invalidRequest",
            format!("issuer must be a DID, not '{issuer}'"),
        )
        .with_next("name the DID the document will be signed as: the member's or a persona's."));
    }
    let Some(entry) =
        vti_specs::schema_index::entry(operation).filter(|_| !operation.contains('#'))
    else {
        return Err(ToolError::new(
            "notPinned",
            format!("{operation} is not a Trust Task version this bridge pins"),
        )
        .with_next("call vtc_list_operations for the URIs it can send.")
        .with_details(json!({ "operation": operation })));
    };
    if let Some(schema) = entry.schema {
        trust_tasks_rs::validate::against_schema(schema, &payload).map_err(|e| {
            ToolError::new(
                "invalidRequest",
                format!("the payload does not conform to {operation}: {e}"),
            )
            .with_next(
                "read the schema with vtc_list_operations (detail 'full'); an unset optional \
                 member is absent, never null.",
            )
        })?;
    }
    // Whole seconds, as `issuedAt` is stamped (SPEC §13.1).
    let issued_at = trust_tasks_rs::issued_at_now()
        .format("%Y-%m-%dT%H:%M:%SZ")
        .to_string();
    Ok(json!({
        "id": fresh_id()?,
        "type": operation,
        "issuer": issuer,
        "recipient": community,
        "issuedAt": issued_at,
        "payload": payload,
    }))
}

/// What a document someone else signed must be before it is sent: a pinned
/// request addressed to this community, carrying a proof.
pub(crate) fn check_presigned(document: &Value, community: &str) -> Result<String, ToolError> {
    let operation = document["type"].as_str().unwrap_or_default().to_string();
    if operation.is_empty()
        || operation.contains('#')
        || !vti_specs::schema_index::is_pinned(&operation)
    {
        return Err(ToolError::new(
            "notPinned",
            format!("the document's type '{operation}' is not a request this bridge pins"),
        )
        .with_next("send a request document whose `type` vtc_list_operations lists.")
        .with_details(json!({ "operation": operation })));
    }
    if document["recipient"].as_str() != Some(community) {
        return Err(ToolError::new(
            "invalidRequest",
            format!(
                "the document is addressed to {}, not to this community ({community})",
                document["recipient"]
            ),
        )
        .with_next("build it with vtc_prepare_document, which addresses it to this community."));
    }
    if !document["proof"].is_object() && !document["proof"].is_array() {
        return Err(ToolError::new(
            "invalidRequest",
            "the document carries no proof: sign it first (vta/pcs/member/* or \
             keys/sign-document on the member's VTA)",
        )
        .with_next("sign the document with the member's VTA, then send what it returns."));
    }
    Ok(operation)
}

/// A refusal over the HTTPS door arrives as an HTTP error whose body is the
/// community's `trust-task-error` document; read it as the refusal it is, so
/// the model sees the community's code.
pub(crate) fn as_refusal(e: VtcError) -> VtcError {
    match e {
        VtcError::Http { body, .. }
            if serde_json::from_str::<Value>(&body)
                .ok()
                .is_some_and(|d| d["payload"]["code"].is_string()) =>
        {
            VtcError::Refused { document: body }
        }
        other => other,
    }
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct PrepareDocumentParams {
    /// The Trust Task operation URI (from `vtc_list_operations`).
    pub operation: String,
    /// The operation's request payload, as its schema gives it.
    #[serde(default)]
    pub payload: Option<Value>,
    /// The DID the document will be signed as — the member's own DID, or one
    /// of their persona DIDs.
    pub issuer: String,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct SendSignedParams {
    /// The signed request document, exactly as the member's VTA returned it
    /// (`vta/pcs/member/attest`, `vta/pcs/member/enrol-request`, or
    /// `keys/sign-document`). Sent unchanged.
    pub document: Value,
}

#[tool_router(router = signer_router, vis = "pub(crate)")]
impl VtcMcp {
    #[tool(
        description = "Build the UNSIGNED request document for an operation that someone other \
                       than this bridge must sign — a persona withdrawing its event registration, \
                       or the member's own act (accepting or leaving a team booking page) while \
                       this bridge holds only the member portal's key. Validates the payload \
                       against the pinned schema and addresses the document to this community; \
                       signs and sends nothing. Have the member's VTA sign it (vta-mcp: vta_call \
                       keys/sign-document, proofPurpose 'authentication', a key of the issuer \
                       DID), then send the result with vtc_send_signed. vtc_call names this \
                       path when it refuses such an operation.",
        annotations(
            title = "Prepare a document for another signer",
            read_only_hint = true,
            destructive_hint = false,
            idempotent_hint = false,
            open_world_hint = false
        )
    )]
    async fn vtc_prepare_document(
        &self,
        Parameters(p): Parameters<PrepareDocumentParams>,
        peer: Peer<RoleServer>,
    ) -> Result<CallToolResult, McpError> {
        let payload = p.payload.unwrap_or_else(|| json!({}));
        let call = match self
            .begin(
                "vtc_prepare_document",
                None,
                json!({ "operation": p.operation, "issuer": p.issuer }),
                Some(&peer),
            )
            .await
        {
            Ok(call) => call,
            Err(refused) => return *refused,
        };
        let result = match self.identity.vtc_did.as_deref() {
            Some(community) => prepare(&p.operation, payload, &p.issuer, community).map(|doc| {
                json!({
                    "document": doc,
                    "next": "sign this exact document with the member's VTA (vta_call \
                             keys/sign-document: keyId of the issuer DID, proofPurpose \
                             'authentication'), then pass the signed document to \
                             vtc_send_signed. Do not change it after signing.",
                })
            }),
            None => Err(ToolError::new(
                "notConnected",
                "this bridge does not know its community's DID",
            )
            .with_next("call vtc_status")),
        };
        call.finish(result)
    }

    #[tool(
        description = "Send a request document the member's VTA signed — anonymous or persona \
                       event registration (vta/pcs/member/attest), class enrolment \
                       (vta/pcs/member/enrol-request), or a document from vtc_prepare_document \
                       signed with keys/sign-document — to the community UNCHANGED, over its \
                       HTTPS door and never this bridge's own session, so nothing attributes it \
                       to this bridge's DID. Classified and gated by the document's own type, \
                       as vtc_call is. For an anonymous document, wait a while after the VTA \
                       made it before sending (VTI-EVT-214).",
        annotations(
            title = "Send a document the member's VTA signed",
            read_only_hint = false,
            destructive_hint = true,
            idempotent_hint = false,
            open_world_hint = false
        )
    )]
    async fn vtc_send_signed(
        &self,
        Parameters(p): Parameters<SendSignedParams>,
        peer: Peer<RoleServer>,
    ) -> Result<CallToolResult, McpError> {
        let operation = p.document["type"].as_str().unwrap_or_default().to_string();
        let call = match self
            .begin(
                "vtc_send_signed",
                Some(&operation),
                json!({ "operation": operation, "payload": p.document["payload"] }),
                Some(&peer),
            )
            .await
        {
            Ok(call) => call,
            Err(refused) => return *refused,
        };
        let result = self.send_presigned(&p.document).await;
        call.finish(result)
    }
}

impl VtcMcp {
    /// The body of `vtc_send_signed`, without the MCP plumbing.
    pub(crate) async fn send_presigned(&self, document: &Value) -> Result<Value, ToolError> {
        let client = self.client()?;
        let community = client.vtc_did().to_string();
        let operation = check_presigned(document, &community)?;
        if let Some(refusal) = self.served_refusal(&operation).await {
            return Err(refusal);
        }
        crate::server::outcome(
            self.health
                .observe(client.send_signed_document(document).await)
                .map_err(as_refusal),
        )
    }

    /// `vtc_call`'s local refusal for an operation this bridge's key must not
    /// sign, given who it is signed in as.
    pub(crate) async fn signer_refusal(&self, operation: &str) -> Option<ToolError> {
        let sign_in = self.sign_in.read().await;
        let signed_in = sign_in
            .signed_in
            .as_ref()
            .map(|s| (s.subject.as_str(), s.audience));
        let portal_key = speaks_with_the_portal_key(signed_in, self.identity.agent_did.as_deref());
        refusal(operation, portal_key)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const ANON: &str = "https://trusttasks.org/spec/vtc/events/anonymous/register/0.1";
    const ACCEPT: &str = "https://trusttasks.org/spec/vtc/booking/pages/hosts/accept/0.1";
    const VTC: &str = "did:webvh:community.example";

    #[test]
    fn every_signer_rule_names_a_pinned_task() {
        let pinned: Vec<&str> = vti_specs::schema_index::type_uris()
            .filter(|u| !u.contains('#'))
            .filter_map(slug_of)
            .collect();
        for (slug, _, path) in SIGNER_RULES {
            assert!(pinned.contains(slug), "{slug} is not pinned");
            assert!(!path.is_empty(), "{slug} names no path");
        }
    }

    /// VTI-EVT-214: an anonymous registration is never signed by, or sent over
    /// the session of, the bridge — whatever it is signed in as.
    #[test]
    fn vti_evt_214_anonymous_registration_is_refused_locally_with_the_vta_path() {
        for portal in [false, true] {
            let e = refusal(ANON, portal).expect("refused");
            let body = e.to_json();
            assert_eq!(body["error"], json!("needsAnotherSigner"), "{body}");
            assert!(
                body["next"]
                    .as_str()
                    .unwrap()
                    .contains("vta/pcs/member/attest")
            );
            assert!(body["next"].as_str().unwrap().contains("vtc_send_signed"));
            assert_eq!(body["details"]["signer"], json!("memberVta"));
        }
    }

    /// VTI-BKG-061: accepting a team page is refused locally only where the
    /// bridge holds the portal's delegated key; as the member's own DID it is
    /// sent.
    #[test]
    fn vti_bkg_061_a_host_accepts_with_their_own_key_never_the_portals() {
        assert!(refusal(ACCEPT, false).is_none());
        let body = refusal(ACCEPT, true).expect("refused").to_json();
        assert!(
            body["next"]
                .as_str()
                .unwrap()
                .contains("keys/sign-document")
        );
        assert!(speaks_with_the_portal_key(
            Some(("did:webvh:alice", SignInAudience::Member)),
            Some("did:key:z6Mkbridge")
        ));
        // Signed in as the member with the member's own DID: its own key.
        assert!(!speaks_with_the_portal_key(
            Some(("did:webvh:alice", SignInAudience::Member)),
            Some("did:webvh:alice")
        ));
        // An administrator's console session is not the portal's key.
        assert!(!speaks_with_the_portal_key(
            Some(("did:webvh:alice", SignInAudience::Admin)),
            Some("did:key:z6Mkbridge")
        ));
        assert!(!speaks_with_the_portal_key(
            None,
            Some("did:key:z6Mkbridge")
        ));
    }

    #[test]
    fn an_ordinary_operation_is_signed_by_the_bridge() {
        assert!(
            refusal(
                "https://trusttasks.org/spec/vtc/events/registrations/register/0.3",
                true
            )
            .is_none()
        );
    }

    #[test]
    fn a_prepared_document_is_addressed_unsigned_and_checked() {
        let doc = prepare(
            ACCEPT,
            json!({ "pageId": "bkp_0123456789abcdef" }),
            "did:webvh:alice",
            VTC,
        )
        .expect("prepared");
        assert_eq!(doc["type"], json!(ACCEPT));
        assert_eq!(doc["recipient"], json!(VTC));
        assert_eq!(doc["issuer"], json!("did:webvh:alice"));
        assert!(doc["id"].as_str().unwrap().starts_with("urn:uuid:"));
        assert!(doc.get("proof").is_none());
        // Out of schema: nothing is built.
        let e = prepare(ACCEPT, json!({ "nonsense": 1 }), "did:webvh:alice", VTC).unwrap_err();
        assert_eq!(e.to_json()["error"], json!("invalidRequest"));
        // Not a DID.
        assert!(prepare(ACCEPT, json!({}), "alice", VTC).is_err());
    }

    #[test]
    fn a_presigned_document_must_be_ours_pinned_and_signed() {
        let mut doc = prepare(
            ACCEPT,
            json!({ "pageId": "bkp_0123456789abcdef" }),
            "did:webvh:alice",
            VTC,
        )
        .unwrap();
        assert!(check_presigned(&doc, VTC).is_err(), "unsigned");
        doc["proof"] = json!({ "type": "DataIntegrityProof" });
        assert_eq!(check_presigned(&doc, VTC).unwrap(), ACCEPT);
        assert!(check_presigned(&doc, "did:webvh:another.example").is_err());
        doc["type"] = json!("https://trusttasks.org/spec/vtc/nonsense/9.9");
        assert!(check_presigned(&doc, VTC).is_err());
    }

    #[test]
    fn a_refusal_over_the_door_keeps_the_communitys_code() {
        let body =
            json!({ "payload": { "code": "vtc/events/anonymous/register:eventFull" } }).to_string();
        assert!(matches!(
            as_refusal(VtcError::Http { status: 400, body }),
            VtcError::Refused { .. }
        ));
        assert!(matches!(
            as_refusal(VtcError::Http {
                status: 502,
                body: "bad gateway".into()
            }),
            VtcError::Http { .. }
        ));
    }
}
