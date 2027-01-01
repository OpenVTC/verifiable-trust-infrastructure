//! Invitees on one loopback port, for the tests of what a host's VTA tells them: they record
//! every notification, and answer it when the test lets them.

use std::sync::{Arc, Mutex};
use std::time::Duration;

use serde_json::{Value, json};
use tokio::sync::watch;

use crate::server::AppState;

/// How an invitee answers a notification.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Answers {
    /// Not until this changes.
    NotYet,
    /// With something that is no answer, so the sending failed.
    Refused,
    Accepted,
}

pub(super) struct Invitees {
    pub(super) dids: Vec<String>,
    received: Arc<Mutex<Vec<Value>>>,
    answers: watch::Sender<Answers>,
}

impl Invitees {
    /// `count` invitees `state` can look up and reach.
    pub(super) async fn known_to(state: &mut AppState, count: usize) -> Self {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let received = Arc::new(Mutex::new(Vec::new()));
        let (answers, asked) = watch::channel(Answers::Accepted);
        let log = received.clone();
        let app = axum::Router::new().route(
            "/trust-tasks",
            axum::routing::post(move |bytes: axum::body::Bytes| {
                let (log, mut asked) = (log.clone(), asked.clone());
                async move {
                    log.lock()
                        .unwrap()
                        .push(serde_json::from_slice(&bytes).unwrap());
                    let answer = *asked.wait_for(|a| *a != Answers::NotYet).await.unwrap();
                    match answer {
                        Answers::Accepted => "{}",
                        _ => "no answer",
                    }
                }
            }),
        );
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });

        let mut resolver = affinidi_did_resolver_cache_sdk::DIDCacheClient::new(
            affinidi_did_resolver_cache_sdk::config::DIDCacheConfigBuilder::default().build(),
        )
        .await
        .unwrap();
        let dids: Vec<String> = (0..count)
            .map(|n| format!("did:web:invitee-{n}.example"))
            .collect();
        for did in &dids {
            let doc = json!({
                "@context": ["https://www.w3.org/ns/did/v1"],
                "id": did,
                "service": [{
                    "id": format!("{did}#rest"), "type": "TrustTaskHTTPS",
                    "serviceEndpoint": format!("http://127.0.0.1:{port}"),
                }],
            });
            resolver
                .add_did_document(did, serde_json::from_value(doc).unwrap())
                .await;
        }
        state.did_resolver = Some(resolver);
        Self {
            dids,
            received,
            answers,
        }
    }

    pub(super) fn answer(&self, answers: Answers) {
        self.answers.send_replace(answers);
    }

    /// What was received so far: the invitee, the notification's identifier, its revision and
    /// status.
    pub(super) fn told(&self) -> Vec<(String, String, u64, String)> {
        let received = self.received.lock().unwrap();
        received
            .iter()
            .map(|doc| {
                let n = &doc["payload"]["notification"];
                let text = |v: &Value| v.as_str().unwrap().to_string();
                (
                    text(&n["audience"]),
                    text(&n["notificationId"]),
                    n["revision"].as_u64().unwrap(),
                    text(&n["status"]),
                )
            })
            .collect()
    }

    /// The revision and status of each notification received so far.
    pub(super) fn revisions(&self) -> Vec<(u64, String)> {
        self.told().into_iter().map(|t| (t.2, t.3)).collect()
    }

    /// Wait until `count` notifications were received.
    pub(super) async fn told_of(&self, count: usize) {
        in_time(async {
            while self.received.lock().unwrap().len() < count {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await;
    }
}

/// `f`, which must not wait for an invitee who does not answer.
pub(super) async fn in_time<T>(f: impl Future<Output = T>) -> T {
    tokio::time::timeout(Duration::from_secs(8), f)
        .await
        .expect("it waited for an invitee")
}
