//! The network's API: `vtn/*` Trust Tasks (trusttasks.org, `vtn/*/0.1`), sent to
//! [`TRUST_TASKS_PATH`].
//!
//! Every request is a Trust Task document signed by the caller for `authentication`. The
//! proof's signer is the caller: there is no session to sign in to. The network signs its
//! answer for `authentication` in turn, and the client verifies it ([`read_answer`]) with
//! the resolver it was given ([`VtnClient::verifying`]). A Trust Task answer is
//! never evidence of a relationship; the credentials it carries are (`docs/trust-tasks.md`,
//! A19), and the caller verifies those as it would from anywhere else.
//!
//! The payload and response types are the generated ones in [`specs`]
//! (`vti_specs_vtn::vtn`), so a request names its version by its type:
//!
//! ```ignore
//! use vti_vtn::tasks::specs::groups::register::v0_1 as register;
//! let answer: register::Response = client.task(&me, &network_did, &payload).await?;
//! ```

use serde::de::DeserializeOwned;
use serde_json::Value;
use trust_tasks_rs::{Payload, RequestPayload};

use crate::client::{ClientError, Result, VtnClient};
use crate::identity::Party;
use crate::verify::{AUTHENTICATION, KeyResolver, verify_document};

/// The generated `vtn/*` payload and response types, one module per pinned version.
pub use crate::specs;

/// Where a network takes Trust Tasks.
pub const TRUST_TASKS_PATH: &str = "/v1/trust-tasks";

/// The prefix of the framework's error document Type URI, whatever its version.
const ERROR_TYPE_PREFIX: &str = "https://trusttasks.org/spec/trust-task-error/";

/// An unsigned request from `issuer` to `network_did` carrying `payload`.
pub fn request_document<P: Payload>(
    issuer: Option<&str>,
    network_did: &str,
    payload: &P,
) -> Result<Value> {
    crate::request::request_document(issuer, network_did, payload)
        .map_err(|e| ClientError::Unexpected(format!("build {}: {e}", P::TYPE_URI)))
}

/// `payload` as a request signed by `who` for `network_did`. Keep the result when the
/// signed document is itself what is recorded (`vtn/groups/register`: the network binds
/// its acceptance to this document's digest).
pub async fn sign_request<P: Payload>(
    who: &dyn Party,
    network_did: &str,
    payload: &P,
) -> Result<Value> {
    crate::request::sign_request(who, network_did, payload)
        .await
        .map_err(|e| ClientError::Unexpected(format!("sign {}: {e}", P::TYPE_URI)))
}

/// Read a network's answer to `request`: the response payload, or
/// [`ClientError::Refused`] for a `trust-task-error`.
///
/// The answer must be the `#response` of `request`'s type, issued by `network_did` and
/// signed by it for `authentication` ([`ClientError::Unverified`] otherwise), addressed to
/// the requester when there was one, and on the request's thread.
///
/// A refusal is verified when it carries a proof. An unsigned one is still read as a
/// refusal: it grants nothing, and a network answers unsigned when it has no key to sign
/// with yet or signing failed (`vti_trust_task_server::sign_response`).
pub async fn read_answer<R: DeserializeOwned>(
    status: u16,
    body: &[u8],
    request: &Value,
    network_did: &str,
    resolver: &dyn KeyResolver,
) -> Result<R> {
    let answer: Value = serde_json::from_slice(body).map_err(|e| ClientError::Http {
        status,
        message: format!("not a Trust Task document: {e}"),
    })?;
    let member = |name: &str| answer.get(name).and_then(Value::as_str);
    let kind = member("type").unwrap_or_default();
    if member("issuer").is_some_and(|issuer| issuer != network_did) {
        return Err(ClientError::Unexpected(format!(
            "answered by {}, not {network_did}",
            answer["issuer"]
        )));
    }
    if kind.starts_with(ERROR_TYPE_PREFIX) {
        if answer.get("proof").is_some() {
            verify_answer(&answer, network_did, resolver).await?;
        }
        let payload = &answer["payload"];
        return Err(ClientError::Refused {
            status,
            code: payload["code"].as_str().unwrap_or("unknown").to_string(),
            message: payload["message"]
                .as_str()
                .unwrap_or("no message")
                .to_string(),
            details: payload.get("details").cloned(),
        });
    }
    let expected = format!("{}#response", request["type"].as_str().unwrap_or_default());
    if kind != expected {
        return Err(ClientError::Unexpected(format!(
            "answered with {kind:?}, expected {expected}"
        )));
    }
    if member("issuer").is_none() {
        return Err(ClientError::Unverified(format!(
            "{expected} names no issuer"
        )));
    }
    if let Some(requester) = request["issuer"].as_str()
        && member("recipient").is_some_and(|to| to != requester)
    {
        return Err(ClientError::Unexpected(format!(
            "answer addressed to {}, not {requester}",
            answer["recipient"]
        )));
    }
    let thread = request
        .get("threadId")
        .or_else(|| request.get("id"))
        .and_then(Value::as_str);
    if member("threadId").is_some_and(|t| Some(t) != thread) {
        return Err(ClientError::Unexpected(format!(
            "answer is on thread {}, not this request's",
            answer["threadId"]
        )));
    }
    verify_answer(&answer, network_did, resolver).await?;
    serde_json::from_value(answer["payload"].clone())
        .map_err(|e| ClientError::Unexpected(format!("{expected}: {e}")))
}

/// Read an answer under [`crate::client::MAX_FETCHED_BODY`], then [`read_answer`].
async fn read_capped_answer<R: DeserializeOwned>(
    res: std::result::Result<reqwest::Response, reqwest::Error>,
    request: &Value,
    network_did: &str,
    resolver: &dyn KeyResolver,
) -> Result<R> {
    let res = res.map_err(|e| ClientError::Transport(e.to_string()))?;
    let status = res.status().as_u16();
    let body = vta_sdk::http::read_body_capped(res, crate::client::MAX_FETCHED_BODY)
        .await
        .map_err(|e| ClientError::Transport(e.to_string()))?;
    read_answer(status, &body, request, network_did, resolver).await
}

/// `answer` carries `network_did`'s `authentication` proof, and it verifies.
async fn verify_answer(
    answer: &Value,
    network_did: &str,
    resolver: &dyn KeyResolver,
) -> Result<()> {
    verify_document(answer, network_did, AUTHENTICATION, resolver)
        .await
        .map_err(|e| ClientError::Unverified(format!("{network_did}'s proof: {e}")))
}

impl VtnClient {
    /// Send `payload` signed by `who` to the network `network_did` and return its answer.
    ///
    /// `network_did` is the network the caller expects, never what the server claims: the
    /// document names it as `recipient`, so a request cannot be replayed to another network,
    /// and the answer must be signed by it ([`read_answer`]). The client must be
    /// [`VtnClient::verifying`].
    pub async fn task<P: RequestPayload>(
        &self,
        who: &dyn Party,
        network_did: &str,
        payload: &P,
    ) -> Result<P::Response> {
        let request = sign_request(who, network_did, payload).await?;
        self.send_request(&request, network_did).await
    }

    /// Send `payload` unsigned: for a read the network answers anyone
    /// (`[directory] visibility = "public"`).
    pub async fn read_task<P: RequestPayload>(
        &self,
        network_did: &str,
        payload: &P,
    ) -> Result<P::Response> {
        let request = request_document(None, network_did, payload)?;
        self.send_request(&request, network_did).await
    }

    /// Send a request someone already signed (see [`sign_request`]), unchanged, and read
    /// the answer as `R`.
    pub async fn send_request<R: DeserializeOwned>(
        &self,
        request: &Value,
        network_did: &str,
    ) -> Result<R> {
        // This client's own network, named by whoever configured it: its own HTTP client.
        let resolver = self.answer_resolver()?;
        let res = self.http().post(self.task_url()).json(request).send().await;
        read_capped_answer(res, request, network_did, resolver).await
    }

    /// [`Self::send_request`] to another network's Trust Task URL: a relay onward, or a
    /// broadcast to a registered group's endpoint.
    ///
    /// `url` is named by a party, not by whoever configured this client (a group's
    /// registered endpoint), so it is treated as an attacker's, as [`VtnClient::get_url`]
    /// treats a status-list URL (VTN-M1): vetted by [`vta_sdk::http::guard_peer_endpoint`]
    /// (public `https` only, unless [`VtnClient::allow_private_endpoints`]) and sent through
    /// the hardened foreign-fetch client under the same policy: no redirects, no proxy,
    /// every resolved address vetted at connect time, bounded timeouts. The answer is read
    /// under [`crate::client::MAX_FETCHED_BODY`]. Nothing is sent to a refused URL.
    pub async fn send_request_to<R: DeserializeOwned>(
        &self,
        url: &str,
        request: &Value,
        network_did: &str,
    ) -> Result<R> {
        // Checked before sending: a task whose answer cannot be verified is not sent at all.
        let resolver = self.answer_resolver()?;
        let policy = self.foreign_policy();
        vta_sdk::http::guard_peer_endpoint(url, policy)
            .map_err(|e| ClientError::Unexpected(format!("refusing to send to {url}: {e}")))?;
        let res = vta_sdk::http::foreign_fetch_client_for(policy)
            .post(url)
            .json(request)
            .send()
            .await;
        read_capped_answer(res, request, network_did, resolver).await
    }

    /// This network's Trust Task URL.
    pub fn task_url(&self) -> String {
        format!("{}{TRUST_TASKS_PATH}", self.base())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::identity::Identity;
    use crate::verify::{ASSERTION_METHOD, LocalDidKeyResolver};
    use serde_json::json;
    use specs::groups::register::v0_1 as register;

    const NETWORK: &str = "did:example:network";

    fn payload() -> register::Payload {
        serde_json::from_value(json!({
            "role": "clinical",
            "group": "did:example:group",
            "endpoint": "https://community.example/relay",
        }))
        .unwrap()
    }

    #[tokio::test]
    async fn a_request_is_signed_by_the_caller_for_authentication() {
        let me = Identity::generate();
        let doc = sign_request(&me, NETWORK, &payload()).await.unwrap();
        assert_eq!(doc["type"], register::Payload::TYPE_URI);
        assert_eq!(doc["issuer"], me.did());
        assert_eq!(doc["recipient"], NETWORK);
        assert!(doc["issuedAt"].is_string());
        assert_eq!(doc["proof"]["proofPurpose"], AUTHENTICATION);
        verify_document(&doc, me.did(), AUTHENTICATION, &LocalDidKeyResolver)
            .await
            .unwrap();
    }

    fn request() -> Value {
        json!({
            "id": "urn:uuid:1",
            "type": register::Payload::TYPE_URI,
            "issuer": "did:example:me",
            "recipient": "did:example:network",
        })
    }

    /// `answer` as `network` sends it: issued by it, signed for `authentication`.
    async fn signed(network: &Identity, mut answer: Value) -> Vec<u8> {
        answer["issuer"] = json!(network.did());
        let doc = network
            .sign_document_for(answer, AUTHENTICATION)
            .await
            .unwrap();
        serde_json::to_vec(&doc).unwrap()
    }

    fn response() -> Value {
        json!({
            "id": "urn:uuid:2",
            "type": format!("{}#response", register::Payload::TYPE_URI),
            "recipient": "did:example:me",
            "threadId": "urn:uuid:1",
            "payload": { "ok": true },
        })
    }

    async fn read(body: &[u8], network: &str) -> Result<Value> {
        read_answer(200, body, &request(), network, &LocalDidKeyResolver).await
    }

    #[tokio::test]
    async fn an_answer_is_read_from_the_network_on_the_request_thread() {
        let network = Identity::generate();
        let body = signed(&network, response()).await;
        assert_eq!(
            read(&body, network.did()).await.unwrap(),
            json!({ "ok": true })
        );

        let other = Identity::generate();
        assert!(matches!(
            read(&body, other.did()).await,
            Err(ClientError::Unexpected(_))
        ));

        let mut elsewhere = response();
        elsewhere["threadId"] = json!("urn:uuid:9");
        let body = signed(&network, elsewhere).await;
        assert!(read(&body, network.did()).await.is_err());
    }

    #[tokio::test]
    async fn an_answer_must_be_signed_by_the_network_for_authentication() {
        let network = Identity::generate();
        let unverified = |r: Result<Value>| matches!(r, Err(ClientError::Unverified(_)));

        // Unsigned, with or without naming the network.
        let mut unsigned = response();
        assert!(unverified(
            read(&serde_json::to_vec(&unsigned).unwrap(), network.did()).await
        ));
        unsigned["issuer"] = json!(network.did());
        assert!(unverified(
            read(&serde_json::to_vec(&unsigned).unwrap(), network.did()).await
        ));

        // Naming the network, signed by someone else.
        let forger = Identity::generate();
        let mut forged = response();
        forged["issuer"] = json!(network.did());
        let forged = forger
            .sign_document_for(forged, AUTHENTICATION)
            .await
            .unwrap();
        assert!(unverified(
            read(&serde_json::to_vec(&forged).unwrap(), network.did()).await
        ));

        // The network's key, for another purpose.
        let mut asserted = response();
        asserted["issuer"] = json!(network.did());
        let asserted = network
            .sign_document_for(asserted, ASSERTION_METHOD)
            .await
            .unwrap();
        assert!(unverified(
            read(&serde_json::to_vec(&asserted).unwrap(), network.did()).await
        ));

        // Changed after signing.
        let mut tampered: Value =
            serde_json::from_slice(&signed(&network, response()).await).unwrap();
        tampered["payload"]["ok"] = json!(false);
        assert!(unverified(
            read(&serde_json::to_vec(&tampered).unwrap(), network.did()).await
        ));
    }

    fn refusal() -> Value {
        json!({
            "id": "urn:uuid:3",
            "type": "https://trusttasks.org/spec/trust-task-error/0.6",
            "threadId": "urn:uuid:1",
            "payload": {
                "code": "vtn/membership/acknowledge:rolesUnregistered",
                "message": "register a group for clinical first",
                "details": { "roles": ["clinical"] },
            },
        })
    }

    #[tokio::test]
    async fn a_refusal_carries_its_code_and_details() {
        let network = Identity::generate();
        let body = signed(&network, refusal()).await;
        match read_answer::<Value>(409, &body, &request(), network.did(), &LocalDidKeyResolver)
            .await
        {
            Err(ClientError::Refused {
                status,
                code,
                details,
                ..
            }) => {
                assert_eq!(status, 409);
                assert_eq!(code, "vtn/membership/acknowledge:rolesUnregistered");
                assert_eq!(details.unwrap()["roles"][0], "clinical");
            }
            other => panic!("expected a refusal, got {other:?}"),
        }
    }

    #[tokio::test]
    async fn an_unsigned_refusal_is_a_refusal_and_a_forged_one_is_not() {
        let network = Identity::generate();
        let body = serde_json::to_vec(&refusal()).unwrap();
        assert!(matches!(
            read(&body, network.did()).await,
            Err(ClientError::Refused { .. })
        ));

        let mut forged = refusal();
        forged["issuer"] = json!(network.did());
        let forged = Identity::generate()
            .sign_document_for(forged, AUTHENTICATION)
            .await
            .unwrap();
        assert!(matches!(
            read(&serde_json::to_vec(&forged).unwrap(), network.did()).await,
            Err(ClientError::Unverified(_))
        ));
    }

    #[tokio::test]
    async fn a_client_with_no_resolver_sends_no_task() {
        // Nothing listens here: a send would fail as transport, not as unverified.
        let client = VtnClient::new("http://127.0.0.1:9");
        let me = Identity::generate();
        let sent = client.task(&me, "did:example:network", &payload()).await;
        assert!(matches!(sent, Err(ClientError::Unverified(_))), "{sent:?}");
    }

    /// A loopback HTTP server answering every request with `response`; returns its URL and
    /// the request lines it saw.
    async fn listen(response: String) -> (String, std::sync::Arc<std::sync::Mutex<Vec<String>>>) {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        let seen = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        let log = seen.clone();
        tokio::spawn(async move {
            while let Ok((mut sock, _)) = listener.accept().await {
                let mut buf = vec![0u8; 16 * 1024];
                let n = sock.read(&mut buf).await.unwrap_or(0);
                let head = String::from_utf8_lossy(&buf[..n]).to_string();
                log.lock()
                    .unwrap()
                    .push(head.lines().next().unwrap_or_default().to_string());
                let _ = sock.write_all(response.as_bytes()).await;
                let _ = sock.shutdown().await;
            }
        });
        (url, seen)
    }

    fn delivering_client(allow_private: bool) -> VtnClient {
        VtnClient::new("")
            .allow_private_endpoints(allow_private)
            .verifying(std::sync::Arc::new(crate::verify::LocalDidKeyResolver))
    }

    /// VTN-M1: a group's registered endpoint is a party's URL. By default only a public
    /// `https` host is posted to, never loopback, a private network, a metadata address or
    /// plain `http`, and nothing is sent to one refused.
    #[tokio::test]
    async fn send_request_to_refuses_non_public_endpoints_by_default() {
        let (served, seen) = listen("HTTP/1.1 200 OK\r\ncontent-length: 0\r\n\r\n".into()).await;
        let client = delivering_client(false);
        for url in [
            format!("{served}{TRUST_TASKS_PATH}"),
            "http://example.com/v1/trust-tasks".into(),
            "https://127.0.0.1/v1/trust-tasks".into(),
            "https://10.0.0.1/v1/trust-tasks".into(),
            "https://169.254.169.254/latest/meta-data".into(),
            "https://user:pw@example.com/v1/trust-tasks".into(),
        ] {
            let sent = client
                .send_request_to::<Value>(&url, &request(), "did:example:network")
                .await;
            assert!(
                matches!(&sent, Err(ClientError::Unexpected(m)) if m.contains("refusing to send")),
                "{url}: {sent:?}"
            );
            let posted = client.post_url(&url, &request()).await;
            assert!(
                matches!(&posted, Err(ClientError::Unexpected(m)) if m.contains("refusing to send")),
                "{url}: {posted:?}"
            );
        }
        // Even with private endpoints allowed, the metadata address is not.
        let sent = delivering_client(true)
            .send_request_to::<Value>(
                "https://169.254.169.254/latest/meta-data",
                &request(),
                "did:example:network",
            )
            .await;
        assert!(matches!(&sent, Err(ClientError::Unexpected(m)) if m.contains("refusing")));
        assert!(
            seen.lock().unwrap().is_empty(),
            "{:?}",
            seen.lock().unwrap()
        );
    }

    /// VTN-M1: a delivery is not redirected. An endpoint answering `307` (which would
    /// re-POST the body) or `302` to another host gets no second request sent anywhere.
    #[tokio::test]
    async fn send_request_to_does_not_follow_redirects() {
        let (target, target_seen) =
            listen("HTTP/1.1 200 OK\r\ncontent-length: 2\r\n\r\n{}".into()).await;
        for code in ["307 Temporary Redirect", "302 Found"] {
            let (endpoint, endpoint_seen) = listen(format!(
                "HTTP/1.1 {code}\r\nlocation: {target}/internal\r\ncontent-length: 0\r\n\r\n"
            ))
            .await;
            let client = delivering_client(true);
            let sent = client
                .send_request_to::<Value>(
                    &format!("{endpoint}{TRUST_TASKS_PATH}"),
                    &request(),
                    "did:example:network",
                )
                .await;
            assert!(sent.is_err(), "{code}: {sent:?}");
            let posted = client
                .post_url(&format!("{endpoint}/relay"), &request())
                .await;
            assert!(
                matches!(&posted, Err(ClientError::Http { status, .. }) if (300..400).contains(status)),
                "{code}: {posted:?}"
            );
            assert_eq!(endpoint_seen.lock().unwrap().len(), 2, "{code}");
        }
        assert!(
            target_seen.lock().unwrap().is_empty(),
            "redirect followed: {:?}",
            target_seen.lock().unwrap()
        );
    }
}
