//! Sign-in in a real Chrome, against the production router.
//!
//! The other tests write the request headers themselves, so none of them can
//! see what a browser sends. Here Chrome loads the provider's own pages under
//! the headers the provider sets, runs its sign-in script and posts its
//! confirmation form; only the wallet is the fake one of `support`.
//!
//! `browser/drive.mjs` drives Chrome and terminates TLS for the run. It needs
//! Node 22, `openssl` and Chrome (`CHROME` names another binary), so the test
//! is ignored by default:
//!
//! ```text
//! cargo test -p vti-oidc-provider --test browser -- --ignored
//! ```

mod support;

use std::io::{BufRead, BufReader, Lines};
use std::net::SocketAddr;
use std::process::{Child, ChildStdout, Command, Stdio};
use std::sync::Arc;

use axum::http::StatusCode;
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD as B64;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use support::*;
use vta_sdk::did_secrets::{DidSecretsBundle, SecretEntry};
use vta_sdk::keys::KeyType;
use vti_common::auth::session::now_epoch;
use vti_oidc_provider::config::{ClientConfig, TokensConfig};
use vti_oidc_provider::keys::ProviderKeyring;
use vti_oidc_provider::op::rows::digest_hex;
use vti_oidc_provider::op::{self, OpSettings, OpState};
use vti_oidc_provider::signer::TokenKeys;
use vti_oidc_provider::signin::{SigninState, routes as signin_routes};

const APP_ORIGIN: &str = "https://app.example.org";
const APP_CB: &str = "https://app.example.org/oidc/callback";
const LINK_HOST: &str = "link.trustoverip.org";

fn bundle() -> DidSecretsBundle {
    let entry = |frag: &str, kt: KeyType, b: u8| {
        let mut bytes = kt.multicodec_private().to_vec();
        bytes.extend_from_slice(&[b; 32]);
        SecretEntry {
            key_id: format!("{SERVICE_DID}#{frag}"),
            key_type: kt,
            private_key_multibase: multibase::encode(multibase::Base::Base58Btc, bytes),
        }
    };
    DidSecretsBundle {
        did: SERVICE_DID.into(),
        secrets: vec![
            entry("key-0", KeyType::Ed25519, 1),
            entry("key-1", KeyType::X25519, 2),
            entry("id-token-es256", KeyType::P256, 3),
            entry("id-token-eddsa", KeyType::Ed25519, 4),
        ],
    }
}

fn app_client() -> ClientConfig {
    ClientConfig {
        client_id: "app-1".into(),
        client_secret_sha256: Some(digest_hex("secret-one-0123456789-0123456789-abcdef")),
        token_endpoint_auth_method: "client_secret_basic".into(),
        redirect_uris: vec![APP_CB.into()],
        require_pkce: true,
        sector_identifier: None,
        id_token_signed_response_alg: "ES256".into(),
        refresh_tokens: false,
        groups: false,
        email: "none".into(),
        synthetic_email_domain: None,
        backchannel_logout_uri: None,
        backchannel_logout_session_required: true,
        backchannel_logout_session_secs: None,
        app_name: None,
    }
}

/// The router `serve` builds, on a loopback port. Returns the port.
async fn serve(h: &Harness) -> u16 {
    let ring = ProviderKeyring::new(bundle()).unwrap();
    let st = Arc::new(OpState::new(
        OpSettings {
            issuer: ORIGIN.into(),
            tokens: TokensConfig::default(),
            clients: vec![app_client()],
            service_did: SERVICE_DID.into(),
            service_name: "Example sign-in".into(),
            link_host: LINK_HOST.into(),
        },
        h.store.clone(),
        h.admission.clone(),
        TokenKeys::from_keyring(&ring).unwrap(),
        ring.subject_secret().clone(),
        h.door.clone(),
    ));
    let signin = Arc::new(SigninState::new(h.door.clone(), LINK_HOST.into()));
    let app = h
        .app
        .clone()
        .merge(signin_routes(signin))
        .merge(op::router(st));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        axum::serve(
            listener,
            app.into_make_service_with_connect_info::<SocketAddr>(),
        )
        .await
        .unwrap();
    });
    port
}

/// `drive.mjs`. Dropping it closes its stdin, at which it kills Chrome.
struct Driver {
    child: Child,
    lines: Option<Lines<BufReader<ChildStdout>>>,
}

impl Driver {
    fn start(args: &Value) -> Self {
        let mut child = Command::new("node")
            .arg(concat!(
                env!("CARGO_MANIFEST_DIR"),
                "/tests/browser/drive.mjs"
            ))
            .arg(args.to_string())
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .expect("node (22 or later) runs the browser half of this test");
        let lines = Some(BufReader::new(child.stdout.take().unwrap()).lines());
        Self { child, lines }
    }

    /// The next line the script prints, which must report `step`.
    async fn next(&mut self, step: &str) -> Value {
        let mut lines = self.lines.take().unwrap();
        let (line, lines) = tokio::task::spawn_blocking(move || (lines.next(), lines))
            .await
            .unwrap();
        self.lines = Some(lines);
        let line = line
            .unwrap_or_else(|| panic!("drive.mjs ended before `{step}`: see its error above"))
            .unwrap();
        let value: Value = serde_json::from_str(&line).unwrap();
        assert_eq!(value["step"], step, "{value}");
        value
    }
}

impl Drop for Driver {
    fn drop(&mut self) {
        drop(self.child.stdin.take());
        let _ = self.child.wait();
    }
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs Chrome, Node 22 and openssl; CI runs it by name"]
async fn a_person_in_chrome_continues_from_the_confirmation_page_to_the_app() {
    let h = harness();
    let port = serve(&h).await;
    let challenge = B64.encode(Sha256::digest(
        "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQ0123456789",
    ));
    let authorize = url::Url::parse_with_params(
        &format!("{ORIGIN}/authorize"),
        [
            ("client_id", "app-1"),
            ("redirect_uri", APP_CB),
            ("response_type", "code"),
            ("scope", "openid"),
            ("state", "st-1"),
            ("nonce", "n-1"),
            ("code_challenge", &challenge),
            ("code_challenge_method", "S256"),
        ],
    )
    .unwrap();
    let mut chrome = Driver::start(&json!({
        "backendPort": port,
        "issuer": ORIGIN,
        "appOrigin": APP_ORIGIN,
        "authorizeUrl": authorize.as_str(),
    }));

    let shown = chrome.next("request").await;
    let id = shown["requestId"].as_str().unwrap();
    let k_a = party(40);
    wallet_claims(&h, &k_a, id).await;
    let number = chrome.next("number").await;
    let approved = wallet_responds(
        &h,
        &k_a,
        id,
        shown["sessionKey"].as_str().unwrap(),
        number["number"].as_str().unwrap(),
        &h.alice,
        now_epoch() + 3600,
    )
    .await;
    assert_eq!(approved.status, StatusCode::OK, "{}", approved.body);

    let result = chrome.next("result").await;
    println!("{result:#}");
    assert_eq!(
        result["resume"]["origin"], ORIGIN,
        "Chrome did not send the provider's own Origin on Continue: {result:#}"
    );
    assert_eq!(result["resume"]["status"], 302, "{result:#}");
    let back = url::Url::parse(result["callback"]["url"].as_str().unwrap()).unwrap();
    let param = |name: &str| back.query_pairs().find(|(k, _)| k == name);
    assert!(param("code").is_some(), "{result:#}");
    assert_eq!(param("state").unwrap().1, "st-1", "{result:#}");
    // Fixing the Origin must not start telling the app where the person was.
    assert_eq!(result["callback"]["referer"], Value::Null, "{result:#}");
}
