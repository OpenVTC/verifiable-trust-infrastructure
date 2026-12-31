//! `cnm storage …` — where the community keeps its rooms' files
//! (`vtc/storage/configs/{list,get}/0.2`, `vtc/storage/credentials/set/0.3`).
//!
//! Reads (`list`, `get`) answer a holder of `vtc.rooms.admin`. `credentials set` is the
//! discouraged fallback for a community with no VTA account: it seals a `sealed`
//! config's long-lived credential **here**, to the community's DID — the X25519
//! derivation of the Ed25519 key its own DID document lists — with `sealed_transfer`,
//! so no transport, relay or log between this terminal and the community can read it.
//! The community keeps it encrypted, shows it only as a fingerprint, and never returns
//! it. It does not protect the credential from whoever operates the community's
//! machine, which must be able to use it. Like every storage change it takes a passkey
//! gesture and is parked for another administrator's approval.

use std::io::Read;
use vta_cli_common::render::shown;

use clap::Subcommand;
use serde_json::{Value, json};
use vta_cli_common::render::{BOLD, DIM, RESET, bin_name, is_json_output, print_json};
use vta_sdk::sealed_transfer::{
    AssertionProof, InMemoryNonceStore, ProducerAssertion, Recipient, SealedPayloadV1,
    StorageCredentialPayload, armor, bundle_digest_multibase, seal_payload_to,
};
use vta_sdk::session::TransportChoice;
use vtc_client::git_ns::task_error;
use vtc_client::{HolderKey, VtcClient, VtcError};
use vti_specs::vtc::storage::configs::{get::v0_2 as get, list::v0_2 as list};
use vti_specs::vtc::storage::credentials::recipient::{
    v0_2 as recipient_v0_2, v0_3 as recipient_v0_3, v0_4 as recipient,
};
use vti_specs::vtc::storage::credentials::set::v0_3 as set;

use crate::git::{is_parked, send_change, signing_key, terminal_safe};
use crate::vtc::{self as vtc_target, VtcTarget};

type CliResult<T = ()> = Result<T, Box<dyn std::error::Error>>;

const LIST: &str = <list::Payload as trust_tasks_rs::Payload>::TYPE_URI;
const GET: &str = <get::Payload as trust_tasks_rs::Payload>::TYPE_URI;
const SET: &str = <set::Payload as trust_tasks_rs::Payload>::TYPE_URI;
const RECIPIENT: &str = <recipient::Payload as trust_tasks_rs::Payload>::TYPE_URI;
/// Asked of a community that does not serve 0.4 yet: the same answer without
/// `mlKem1024Key`.
#[allow(deprecated)] // 0.3, superseded by 0.4; asked only where 0.4 is not served
const RECIPIENT_0_3: &str = <recipient_v0_3::Payload as trust_tasks_rs::Payload>::TYPE_URI;
/// Asked of a community that does not serve 0.3 yet: 0.3's answer, with
/// `verificationMethod` bounded at 1,200 characters.
#[allow(deprecated)] // 0.2, superseded by 0.3; asked only where 0.3 is not served
const RECIPIENT_0_2: &str = <recipient_v0_2::Payload as trust_tasks_rs::Payload>::TYPE_URI;

/// `cnm storage …`
#[derive(Subcommand)]
pub enum StorageCommands {
    /// Every storage config, with what it holds and how it authenticates.
    List,
    /// One storage config.
    Get {
        /// The config's identifier.
        config: String,
    },
    /// A `sealed` config's long-lived credential.
    Credentials {
        #[command(subcommand)]
        command: CredentialCommands,
    },
}

/// `cnm storage credentials …`
#[derive(Subcommand)]
pub enum CredentialCommands {
    /// Seal a `sealed` config's credential to the community and set it. Discouraged:
    /// prefer an external account at the community's VTA. The credential protects
    /// against every administrator, never against whoever operates the community's
    /// machine.
    Set {
        /// The config's identifier.
        #[arg(long)]
        config: String,
        /// A JSON file holding the credential, `-` for standard input: for `s3`
        /// `{"accessKeyId", "secretAccessKey"[, "sessionToken"]}`; for `gcs` the
        /// service-account key file exactly as Google issued it; for `walrus`
        /// `{"suiPrivateKey"}`.
        #[arg(long)]
        file: String,
        /// Why — recorded in the audit trail and shown to the approvers. Never a secret.
        #[arg(long)]
        reason: String,
    },
}

pub async fn run(
    command: StorageCommands,
    keyring_key: &str,
    target: &VtcTarget,
    transport: TransportChoice,
) -> CliResult {
    let vtc = vtc_target::connect_for_tasks(keyring_key, target, transport).await?;
    let outcome = run_task(command, &vtc.client, keyring_key, target).await;
    vtc.client.shutdown().await;
    outcome
}

fn explain(err: VtcError) -> Box<dyn std::error::Error> {
    match task_error(&err) {
        Some((code, message)) => {
            let hint = match code.as_str() {
                "vtc/storage/credentials/set:authNotAllowed" => {
                    "\nThe community's host does not permit `sealed`: its operator sets \
                     `[rooms.files.auth] sealed = true`, or the config moves to a VTA account."
                }
                "vtc/storage/credentials/set:notSealedMode" => {
                    "\nOnly a `sealed` config takes a credential here; a VTA account's is set \
                     at the VTA (`pnm external …`)."
                }
                "permissionDenied" => "\nThis needs `vtc.rooms.admin` on this profile's entry.",
                _ => "",
            };
            format!(
                "the community refused it ({}): {}{hint}",
                terminal_safe(&code),
                terminal_safe(&message)
            )
            .into()
        }
        None => err.to_string().into(),
    }
}

async fn read(
    client: &VtcClient,
    type_uri: &str,
    payload: Value,
    key: &HolderKey,
) -> CliResult<Value> {
    let doc = client.git_ns_sign(type_uri, &payload, key).await?;
    client
        .git_ns_send_signed::<Value>(type_uri, &doc)
        .await
        .map_err(explain)
}

/// How a config authenticates, never the credential.
fn credential_line(c: &Value) -> String {
    match c["status"].as_str().unwrap_or_default() {
        "vta-account" => format!(
            "VTA account {}/{}",
            terminal_safe(c["context"].as_str().unwrap_or("?")),
            terminal_safe(c["account"].as_str().unwrap_or("?"))
        ),
        "ambient" => "this machine's cloud identity".into(),
        "sealed" => format!(
            "stored credential {} (set {}) — recoverable by whoever operates the community's \
             machine",
            terminal_safe(c["fingerprint"].as_str().unwrap_or("?")),
            terminal_safe(c["setAt"].as_str().unwrap_or("?"))
        ),
        "required" => "credential required".into(),
        "notAllowed" => "a mode the community's host no longer permits: change its auth".into(),
        "none" => "none needed".into(),
        other => terminal_safe(other),
    }
}

fn print_config(item: &Value) {
    let c = &item["config"];
    let f = &item["facts"];
    println!(
        "{BOLD}{}{RESET}  {}  {DIM}{} · {}{RESET}",
        terminal_safe(c["id"].as_str().unwrap_or_default()),
        terminal_safe(c["label"].as_str().unwrap_or_default()),
        terminal_safe(c["settings"]["kind"].as_str().unwrap_or_default()),
        terminal_safe(c["state"].as_str().unwrap_or_default()),
    );
    if let Some(role) = c["auth"]["roleArn"].as_str() {
        println!("  {DIM}assumes {}{RESET}", terminal_safe(role));
    }
    println!(
        "  {DIM}{} rooms · {} files · credential: {}{RESET}",
        f["rooms"],
        f["files"],
        credential_line(&f["credential"])
    );
}

/// The Ed25519 key `did`'s own document publishes as its signing key — by role
/// (VTI-KEY-150), so `#key-0` on a did:webvh and the key-state (or attestation)
/// key, published as a JWK under its own id, on a did:webs. The community opens
/// what is sealed to it with this key's X25519 derivation.
async fn community_signing_key(did: &str) -> CliResult<[u8; 32]> {
    let resolver = vta_sdk::resolver::shared_did_resolver_from_env().await?;
    let resolved = resolver.resolve(did).await?;
    let doc = serde_json::to_value(&resolved.doc)?;
    community_ed25519(did, &doc)
}

/// Whom to seal a credential to: the community's ML-KEM-1024 `mlKem1024Key`
/// under the post-quantum sealed transfer v3 when it publishes one
/// (`vtc/storage/credentials/recipient/0.4`), else its X-Wing `kemKey` under v2
/// (`0.4`, `0.3` or `0.2`), otherwise its X25519 key under v1.
///
/// The KEM keys are believed exactly as far as the `recipientKey` beside them: the
/// answer must be the community's own (authenticated transport, or a proof that
/// verifies as its DID over HTTPS), and its `recipientKey` must be the key the
/// community's resolved DID document publishes — the one this command sealed to
/// before. A community that does not serve 0.2 yet gets v1, as before.
async fn community_recipient(
    client: &VtcClient,
    did: &str,
    key: &HolderKey,
) -> CliResult<Recipient> {
    let published = community_signing_key(did).await?;
    let answer: Value = match ask_recipient(client, key).await {
        Ok(v) => v,
        Err(e) if is_unsupported_type(&e) => {
            eprintln!(
                "{DIM}{did} does not publish a post-quantum key yet \
                 (vtc/storage/credentials/recipient/0.2): sealing under version 1{RESET}",
                did = shown(did)
            );
            return Ok(Recipient::X25519(
                vta_sdk::didcomm_light::ed25519_pub_to_x25519_pub(&published)?,
            ));
        }
        Err(e) => return Err(explain(e)),
    };
    let named = answer["recipientKey"].as_str().unwrap_or_default();
    let expected = format!(
        "did:key:{}",
        vta_sdk::did_key::ed25519_multibase_pubkey(&published)
    );
    if named != expected {
        return Err(format!(
            "{did} answers with recipient key {} but its DID document publishes {expected}; \
             nothing was sealed",
            terminal_safe(named)
        )
        .into());
    }
    // The ML-KEM-1024 key first, then X-Wing, then X25519; a published key
    // that does not decode is refused, never sealed with another suite.
    Ok(Recipient::for_published_key(
        &expected,
        answer["kemKey"].as_str(),
        answer["mlKem1024Key"].as_str(),
    )?)
}

/// `vtc/storage/credentials/recipient/0.4`, else `0.3`, else `0.2` from a
/// community that does not serve the newer (`unsupportedType`); each answers
/// as the one before it plus what it adds.
async fn ask_recipient(client: &VtcClient, key: &HolderKey) -> Result<Value, VtcError> {
    for uri in [RECIPIENT, RECIPIENT_0_3] {
        let doc = client.git_ns_sign(uri, &json!({}), key).await?;
        match client.git_ns_send_signed_authenticated(uri, &doc).await {
            Err(e) if is_unsupported_type(&e) => {}
            other => return other,
        }
    }
    let doc = client.git_ns_sign(RECIPIENT_0_2, &json!({}), key).await?;
    client
        .git_ns_send_signed_authenticated(RECIPIENT_0_2, &doc)
        .await
}

/// Whether `err` is the community's own `unsupportedType` refusal, so that a
/// step down to an older version (and with it an older sealing suite) is sound.
///
/// Read from the `code` of the refusal document ([`task_error`]): over HTTPS
/// only a document whose proof verified as the community's is ever a refusal
/// with a code, and over a session the transport authenticated it. Never a
/// substring of a body: an unsigned `400 {"error":"unsupportedType"}` from
/// whoever answers on the wire must not downgrade the seal.
fn is_unsupported_type(err: &VtcError) -> bool {
    task_error(err).is_some_and(|(code, _)| code == "unsupportedType")
}

/// The Ed25519 public key of the signing key `doc`, the community's own
/// document, lists.
fn community_ed25519(did: &str, doc: &Value) -> CliResult<[u8; 32]> {
    // The signing key alone: whether the community can authenticate is not what
    // sealing to it asks.
    let signing = vta_sdk::node_keys::NodeKeyIds::signing_from_document(did, doc)
        .map_err(|e| format!("{did}: {e}"))?;
    vta_sdk::node_keys::ed25519_public_key(did, doc, &signing).ok_or_else(|| {
        format!(
            "{did}'s DID document does not publish its signing key {signing} as an Ed25519 key \
             to seal to"
        )
        .into()
    })
}

/// The `SealedStorageCredential` for `config` of `kind` from the operator's file: read
/// as the generated type, so a malformed one is refused before anything is sealed.
fn cleartext(kind: &str, config: &str, file: Value) -> CliResult<Value> {
    let mut v = match kind {
        "gcs" => json!({ "serviceAccountKey": file }),
        "s3" | "walrus" => file,
        other => return Err(format!("a `{other}` config takes no credential").into()),
    };
    let obj = v
        .as_object_mut()
        .ok_or("the credential file must hold a JSON object")?;
    obj.insert("kind".into(), json!(kind));
    obj.insert("configId".into(), json!(config));
    // Checked against the specification's type; never echoed on failure.
    serde_json::from_value::<set::SealedStorageCredential>(v.clone()).map_err(|_| {
        format!(
            "the file is not a `{kind}` credential: see `{} storage credentials set --help`",
            bin_name()
        )
    })?;
    Ok(v)
}

async fn run_task(
    command: StorageCommands,
    client: &VtcClient,
    keyring_key: &str,
    target: &VtcTarget,
) -> CliResult {
    let (did, key) = signing_key(keyring_key)?;
    match command {
        StorageCommands::List => {
            let v = read(client, LIST, json!({ "limit": 100 }), &key).await?;
            if is_json_output() {
                return Ok(print_json(&v)?);
            }
            for item in v["items"].as_array().cloned().unwrap_or_default() {
                print_config(&item);
            }
            Ok(())
        }
        StorageCommands::Get { config } => {
            let v = read(client, GET, json!({ "configId": config }), &key).await?;
            if is_json_output() {
                return Ok(print_json(&v)?);
            }
            print_config(&v);
            Ok(())
        }
        StorageCommands::Credentials {
            command:
                CredentialCommands::Set {
                    config,
                    file,
                    reason,
                },
        } => {
            let got = read(client, GET, json!({ "configId": config }), &key).await?;
            let kind = got["config"]["settings"]["kind"]
                .as_str()
                .unwrap_or_default()
                .to_string();
            if got["config"]["auth"]["mode"] != "sealed" {
                return Err(format!(
                    "`{}` does not use `sealed` authentication; change its auth first",
                    terminal_safe(&config)
                )
                .into());
            }
            let mut text = String::new();
            if file == "-" {
                std::io::stdin().read_to_string(&mut text)?;
            } else {
                text = std::fs::read_to_string(&file)?;
            }
            let parsed: Value =
                serde_json::from_str(&text).map_err(|_| "the credential file is not JSON")?;
            let cleartext = cleartext(&kind, &config, parsed)?;
            let recipient = community_recipient(client, &target.did, &key).await?;
            let bundle_id = uuid::Uuid::new_v4().into_bytes();
            let bundle = seal_payload_to(
                &recipient,
                bundle_id,
                ProducerAssertion {
                    producer_did: did.clone(),
                    // The request's own proof covers the block and its digest.
                    proof: AssertionProof::PinnedOnly,
                },
                &SealedPayloadV1::StorageCredential(Box::new(StorageCredentialPayload(cleartext))),
                &InMemoryNonceStore::new(),
            )
            .await?;
            let payload = json!({
                "configId": config,
                "sealed": armor::encode(&bundle),
                "digestMultibase": bundle_digest_multibase(&bundle),
                "reason": reason,
            });
            let payload = serde_json::to_value(serde_json::from_value::<set::Payload>(payload)?)?;
            let v = match send_change(client, &target.base, SET, &payload, &did, &key).await {
                Ok(v) => v,
                // Parked for other administrators' approval: not a failure.
                Err(e) if is_parked(&*e) => {
                    println!(
                        "{}\nIt takes effect when they agree. Follow it with `{} actions list`.",
                        terminal_safe(&e.to_string()),
                        bin_name()
                    );
                    return Ok(());
                }
                Err(e) => return Err(e),
            };
            if is_json_output() {
                return Ok(print_json(&v)?);
            }
            match v["credentialState"]["status"].as_str() {
                Some(_) => {
                    println!("Set: {}", credential_line(&v["credentialState"]));
                    if let Some(ok) = v["probeOk"].as_bool() {
                        println!(
                            "Probe with the new credential: {}",
                            if ok { "ok" } else { "failed" }
                        );
                    }
                }
                None => println!("Sent for approval."),
            }
            Ok(())
        }
    }
}

#[cfg(test)]
mod tests {

    /// A community stand-in answering every document with `body`.
    async fn answering(
        body: impl wiremock::Respond + 'static,
    ) -> (wiremock::MockServer, VtcClient, HolderKey) {
        use wiremock::matchers::{method, path};
        let server = wiremock::MockServer::start().await;
        wiremock::Mock::given(method("POST"))
            .and(path("/v1/trust-tasks"))
            .respond_with(body)
            .mount(&server)
            .await;
        let seed = [0x21u8; 32];
        let public = ed25519_dalek::SigningKey::from_bytes(&seed)
            .verifying_key()
            .to_bytes();
        let did = format!(
            "did:key:{}",
            vta_sdk::did_key::ed25519_multibase_pubkey(&public)
        );
        let mut private = vec![0x80, 0x26];
        private.extend_from_slice(&seed);
        let key = HolderKey::from_did_key(
            &did,
            multibase::encode(multibase::Base::Base58Btc, &private),
        )
        .unwrap();
        let client = VtcClient::with_key(
            &format!("{}/v1", server.uri()),
            vtc_client::test_support::CLASSICAL_DID,
            key.clone(),
        );
        (server, client, key)
    }

    /// A forged refusal cannot step the seal down: an unsigned
    /// `400 {"error":"unsupportedType"}` is a bare status whose body nothing
    /// reads, and nothing older (`recipient/0.3`, `0.2`, whose answers carry
    /// weaker keys) is asked.
    #[tokio::test]
    async fn an_unsigned_unsupported_type_refusal_does_not_downgrade_the_seal() {
        let body = wiremock::ResponseTemplate::new(400)
            .set_body_raw(r#"{"error":"unsupportedType"}"#, "application/json");
        let (server, client, key) = answering(body).await;
        let err = ask_recipient(&client, &key).await.unwrap_err();
        assert!(
            matches!(err, VtcError::HttpStatus { status: 400, .. }),
            "{err:?}"
        );
        assert!(!is_unsupported_type(&err));
        let asked = server.received_requests().await.unwrap();
        assert_eq!(asked.len(), 1, "nothing older is asked: {asked:?}");
    }

    /// The VTC's own throttle is unsigned JSON (it refuses before admission,
    /// so it cannot sign). It reads as the `429` it is, and the operator gets
    /// the rate-limit message, not a forgery report.
    #[tokio::test]
    async fn an_unsigned_429_from_the_vtcs_throttle_is_the_throttle() {
        let body = wiremock::ResponseTemplate::new(429).set_body_raw(
            r#"{"error":"rate_limited","limiter":"trust_tasks","message":"slow down","retry_after_secs":3}"#,
            "application/json",
        );
        let (server, client, key) = answering(body).await;
        let err = ask_recipient(&client, &key).await.unwrap_err();
        assert!(
            matches!(err, VtcError::HttpStatus { status: 429, .. }),
            "{err:?}"
        );
        assert!(!is_unsupported_type(&err));
        assert_eq!(server.received_requests().await.unwrap().len(), 1);
        let shown =
            crate::vtc::super_admin_call_error("VTC backup request", err, "did:key:z", "cnm");
        assert!(
            shown.starts_with("the VTC rate-limited VTC backup request (429)"),
            "{shown}"
        );
    }

    /// The same refusal as plain text (a proxy's page) is not the community's
    /// code either: it is passed on as it is, and nothing older is asked.
    #[tokio::test]
    async fn a_plain_text_unsupported_type_body_does_not_downgrade_the_seal() {
        let body = wiremock::ResponseTemplate::new(400).set_body_string("unsupportedType");
        let (server, client, key) = answering(body).await;
        let err = ask_recipient(&client, &key).await.unwrap_err();
        assert!(
            matches!(err, VtcError::HttpStatus { status: 400, .. }),
            "{err:?}"
        );
        assert!(!is_unsupported_type(&err));
        assert_eq!(server.received_requests().await.unwrap().len(), 1);
    }

    /// The community's own, signed `unsupportedType` still steps down to the
    /// version it serves.
    #[tokio::test]
    async fn the_community_s_signed_unsupported_type_steps_down() {
        let refusal = crate::signed_replies::Signed::new(
            400,
            json!({
                "id": "urn:uuid:11111111-1111-4111-8111-111111111111",
                "type": "https://trusttasks.org/spec/trust-task-error/0.6",
                "payload": { "code": "unsupportedType", "message": "not served" },
            }),
        );
        let (server, client, key) = answering(refusal).await;
        let err = ask_recipient(&client, &key).await.unwrap_err();
        assert!(is_unsupported_type(&err), "{err:?}");
        // 0.4, then 0.3, then 0.2: each refusal was the community's own.
        assert_eq!(server.received_requests().await.unwrap().len(), 3);
    }

    /// A did:webs community publishes its signing key as a JWK under its own id;
    /// a did:webvh one as multibase at `#key-0`. Both are found by role.
    #[test]
    fn vti_key_150_the_community_key_is_found_by_role_in_either_shape() {
        use base64::Engine as _;
        let key = [7u8; 32];
        let public = ed25519_dalek::SigningKey::from_bytes(&key)
            .verifying_key()
            .to_bytes();
        let did = "did:webs:vtc.example:EAid";
        let id = format!("{did}#DKey");
        let webs = serde_json::json!({
            "id": did,
            "verificationMethod": [{ "id": id, "type": "JsonWebKey", "publicKeyJwk": {
                "kty": "OKP", "crv": "Ed25519",
                "x": base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(public) } }],
            "authentication": [id], "assertionMethod": [id],
        });
        assert_eq!(community_ed25519(did, &webs).unwrap(), public);

        let did = "did:webvh:QmScid:vtc.example";
        let mb = vta_sdk::did_key::ed25519_multibase_pubkey(&public);
        let webvh = serde_json::json!({
            "id": did,
            "verificationMethod": [{ "id": format!("{did}#key-0"), "type": "Multikey",
                                     "publicKeyMultibase": mb }],
            "assertionMethod": [format!("{did}#key-0")],
        });
        assert_eq!(community_ed25519(did, &webvh).unwrap(), public);
    }

    use super::*;

    #[test]
    fn a_credential_file_is_read_as_the_specification_s_type() {
        let s3 = cleartext(
            "s3",
            "r2",
            json!({ "accessKeyId": "AKID", "secretAccessKey": "s3cret" }),
        )
        .unwrap();
        assert_eq!(s3["kind"], "s3");
        assert_eq!(s3["configId"], "r2");
        let err = cleartext("s3", "r2", json!({ "secretAccessKey": "s3cret" }))
            .unwrap_err()
            .to_string();
        assert!(!err.contains("s3cret"), "{err}");
        assert!(cleartext("local", "x", json!({})).is_err());
        let gcs = cleartext(
            "gcs",
            "g",
            json!({
                "type": "service_account",
                "client_email": "a@b.iam.gserviceaccount.com",
                "private_key_id": "abc",
                "private_key": format!("-----BEGIN PRIVATE KEY-----\n{}\n-----END PRIVATE KEY-----\n", "A".repeat(64)),
            }),
        )
        .unwrap();
        assert_eq!(gcs["serviceAccountKey"]["type"], "service_account");
    }
}
