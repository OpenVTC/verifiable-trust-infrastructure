//! libFuzzer target for the VC Evidence Profile's verifier (HCP 14,
//! `vta_hcp::vc_evidence`): a credential an HCP client puts in an entry's
//! `evidence`, read and verified before anything about it is trusted.
//!
//! The input is the credential JSON as received. It is run through
//! [`vta_hcp::vc_evidence::verify_credential`]: the form and pinned-context
//! checks, validity, then the `eddsa-rdfc-2022` proof (safe-mode JSON-LD
//! expansion over the bundled contexts and RDFC-1.0 canonicalization) with a
//! `did:key` issuer resolved locally. No status resolver is given, so a
//! `credentialStatus` fails closed without I/O. The input is also run through
//! [`vta_hcp::vc_evidence::verify_proof`] directly, so canonicalization is
//! reached for any issuer shape.
//!
//! The invariant is totality: every input is accepted or refused with a typed
//! [`vta_hcp::vc_evidence::Failure`], never a panic, and nothing is fetched.
//!
//! Seed corpus: `seeds/hcp-vc-evidence/`.
#![no_main]

use std::future::Future;
use std::pin::pin;
use std::sync::Arc;
use std::task::{Context, Poll, Waker};

use libfuzzer_sys::fuzz_target;
use serde_json::Value;
use vta_hcp::vc_evidence::{CredentialSources, verify_credential, verify_proof};
use vta_sdk::trust_task_proof::TrustTaskVmResolver;

/// Drive a future that does no I/O (a `did:key` resolves locally) to its end.
fn block_on<F: Future>(f: F) -> F::Output {
    let mut f = pin!(f);
    let mut cx = Context::from_waker(Waker::noop());
    loop {
        if let Poll::Ready(v) = f.as_mut().poll(&mut cx) {
            return v;
        }
    }
}

fuzz_target!(|data: &[u8]| {
    let Ok(credential) = serde_json::from_slice::<Value>(data) else {
        return;
    };
    let now = chrono::DateTime::parse_from_rfc3339("2026-01-01T00:00:00Z")
        .unwrap()
        .with_timezone(&chrono::Utc);
    let sources = CredentialSources::new(Arc::new(TrustTaskVmResolver::default()), None);
    let _ = block_on(verify_credential(&credential, Some(&sources), now));
    let issuer = credential
        .pointer("/proof/verificationMethod")
        .and_then(Value::as_str)
        .and_then(|vm| vm.split('#').next())
        .unwrap_or("did:key:z6MkrJVnaZkeFzdQyMZu1cgjg7k1pZZ6pvBQ7XJPt4swbTQ2")
        .to_owned();
    let resolver = TrustTaskVmResolver::default();
    let _ = block_on(verify_proof(&credential, &issuer, &resolver, now));
});
