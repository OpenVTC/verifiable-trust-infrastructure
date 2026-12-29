//! A ceremony finishes only from state taken out of its store, once; and
//! RS256 is verified for credentials already held but offered to none.

mod common;

use std::sync::{Arc, Barrier};

use common::*;
use vti_webauthn::rp::ceremony::{self, MemoryStore, Parked, TakeError};
use vti_webauthn::rp::*;

fn authentication(
    rp: &RelyingParty,
    key: &Key,
    pk: &Passkey,
) -> (PasskeyAuthentication, PublicKeyCredential) {
    let (rcr, state) = rp
        .start_passkey_authentication(std::slice::from_ref(pk))
        .unwrap();
    let j = assertion(
        key,
        pk.cred_id(),
        rcr.public_key.challenge.as_slice(),
        &Shape::get(),
    );
    (state, serde_json::from_value(j).unwrap())
}

#[test]
fn a_finished_ceremony_cannot_be_finished_again() {
    let rp = rp();
    let key = Key::ed25519();
    let pk = register(&key, &[3; 16]);
    let (state, cred) = authentication(&rp, &key, &pk);
    let store = MemoryStore::default();
    store.put(b"c", &Parked::new(state, 300));

    let taken = store
        .take_now::<Parked<PasskeyAuthentication>>(b"c")
        .unwrap();
    rp.finish_authentication(taken, &cred).result.unwrap();
    // The replay finds no ceremony: the first finish consumed it.
    assert!(matches!(
        store.take_now::<Parked<PasskeyAuthentication>>(b"c"),
        Err(TakeError::NotFound)
    ));
}

#[test]
fn a_failed_finish_spends_the_ceremony_too() {
    let rp = rp();
    let key = Key::ed25519();
    let pk = register(&key, &[4; 16]);
    let (state, _) = authentication(&rp, &key, &pk);
    let (_, other) = authentication(&rp, &key, &pk);
    let store = MemoryStore::default();
    store.put(b"c", &Parked::new(state, 300));
    let taken = store
        .take_now::<Parked<PasskeyAuthentication>>(b"c")
        .unwrap();
    assert_eq!(
        rp.finish_authentication(taken, &other).result.unwrap_err(),
        WebauthnError::MismatchedChallenge
    );
    assert!(
        store
            .take_now::<Parked<PasskeyAuthentication>>(b"c")
            .is_err()
    );
}

#[test]
fn a_lapsed_ceremony_is_refused_and_gone() {
    let rp = rp();
    let (_, state) = rp
        .start_passkey_registration(uuid::Uuid::from_u128(1), "u", "U", None)
        .unwrap();
    let store = MemoryStore::default();
    store.put(
        b"c",
        &Parked {
            expires_at: 1,
            state,
        },
    );
    assert!(matches!(
        store.take_now::<Parked<PasskeyRegistration>>(b"c"),
        Err(TakeError::Expired)
    ));
    assert!(matches!(
        store.take_now::<Parked<PasskeyRegistration>>(b"c"),
        Err(TakeError::NotFound)
    ));
}

#[test]
fn a_record_of_the_wrong_shape_is_unreadable() {
    let store = MemoryStore::default();
    store.put(
        b"c",
        &serde_json::json!({"expiresAt": u64::MAX, "state": 1}),
    );
    assert!(matches!(
        store.take_now::<Parked<PasskeyRegistration>>(b"c"),
        Err(TakeError::Unreadable(_))
    ));
}

/// Two finishes of one ceremony racing: exactly one gets its state.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn of_concurrent_finishes_exactly_one_succeeds() {
    let rp = Arc::new(rp());
    let key = Key::ed25519();
    let pk = register(&key, &[5; 16]);
    let (state, cred) = authentication(&rp, &key, &pk);
    let store = Arc::new(MemoryStore::default());
    store.put(b"c", &Parked::new(state, 300));
    let cred = Arc::new(cred);
    let barrier = Arc::new(Barrier::new(8));
    let tasks: Vec<_> = (0..8)
        .map(|_| {
            let (rp, store, cred, barrier) =
                (rp.clone(), store.clone(), cred.clone(), barrier.clone());
            tokio::task::spawn_blocking(move || {
                barrier.wait();
                let fut = ceremony::take::<Parked<PasskeyAuthentication>, _>(&*store, b"c");
                let taken = poll_once(fut).ok()?;
                rp.finish_authentication(taken, &cred).result.ok()
            })
        })
        .collect();
    let mut ok = 0;
    for t in tasks {
        ok += usize::from(t.await.unwrap().is_some());
    }
    assert_eq!(ok, 1);
}

/// The store's take never waits: poll it once.
fn poll_once<F: std::future::Future>(f: F) -> F::Output {
    let mut f = std::pin::pin!(f);
    let mut cx = std::task::Context::from_waker(std::task::Waker::noop());
    match f.as_mut().poll(&mut cx) {
        std::task::Poll::Ready(v) => v,
        std::task::Poll::Pending => unreachable!("the memory store never waits"),
    }
}

#[test]
fn a_record_offering_no_gesture_does_not_finish() {
    #[derive(serde::Deserialize)]
    struct Rec {
        #[serde(rename = "expiresAt")]
        expires_at: u64,
    }
    impl ceremony::Ceremony for Rec {
        fn expires_at(&self) -> u64 {
            self.expires_at
        }
    }
    impl ceremony::AuthenticationCeremony for Rec {
        fn authentication(&self) -> Option<&PasskeyAuthentication> {
            None
        }
    }
    let rp = rp();
    let key = Key::ed25519();
    let pk = register(&key, &[6; 16]);
    let (_, cred) = authentication(&rp, &key, &pk);
    let store = MemoryStore::default();
    store.put(b"c", &serde_json::json!({"expiresAt": u64::MAX}));
    let taken = store.take_now::<Rec>(b"c").unwrap();
    assert_eq!(
        rp.finish_authentication(taken, &cred).result.unwrap_err(),
        WebauthnError::NoAuthenticationState
    );
}

/// RS256 is no longer offered, but an RSA passkey registered while it was
/// still signs in.
#[test]
fn a_stored_rs256_credential_still_authenticates() {
    let key = Key::rsa();
    let pk = register_with(
        &key,
        &[7; 16],
        &[CoseAlgorithm::Es256, CoseAlgorithm::Rs256],
        &Shape::create(),
    )
    .unwrap();
    let stored: Passkey = serde_json::from_value(serde_json::to_value(&pk).unwrap()).unwrap();
    assert_eq!(stored.algorithm(), Some(CoseAlgorithm::Rs256));
    authenticate_with(&stored, &key, &Shape::get()).unwrap();
}

#[test]
fn an_rs256_registration_is_refused_as_not_offered() {
    assert!(!DEFAULT_ALGORITHMS.contains(&CoseAlgorithm::Rs256));
    let r = register_with(&Key::rsa(), &[8; 16], &DEFAULT_ALGORITHMS, &Shape::create());
    assert_eq!(r.unwrap_err(), WebauthnError::AlgorithmNotAllowed);
}
