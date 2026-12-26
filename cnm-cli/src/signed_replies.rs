//! A mock community that signs its answers, for the tests that reach it through
//! `VtcClient`: the client believes an HTTPS reply only if it carries a proof by the
//! community's own DID that answers the document it sent, so a canned body is not enough.
//! The community is [`vtc_client::test_support::FakeVtc::classical`], whose DID is
//! [`vtc_client::test_support::CLASSICAL_DID`].

use vtc_client::test_support::FakeVtc;
use wiremock::{Request, Respond, ResponseTemplate};

/// Answers with `status` and `body`, threaded to the request and signed as the fake community.
pub(crate) struct Signed {
    status: u16,
    body: serde_json::Value,
}

impl Signed {
    pub(crate) fn new(status: u16, body: serde_json::Value) -> Self {
        Self { status, body }
    }
}

impl Respond for Signed {
    fn respond(&self, request: &Request) -> ResponseTemplate {
        let (request, body) = (request.body.clone(), self.body.to_string());
        // The mock server runs this on its own runtime, which cannot be entered again, so
        // the (CPU-only) signing runs on a runtime of its own on another thread.
        let sealed = std::thread::spawn(move || {
            tokio::runtime::Builder::new_current_thread()
                .build()
                .expect("a runtime to sign with")
                .block_on(async { FakeVtc::classical().await.seal(&request, &body).await })
        })
        .join()
        .expect("signing the reply");
        ResponseTemplate::new(self.status).set_body_raw(sealed.into_bytes(), "application/json")
    }
}
