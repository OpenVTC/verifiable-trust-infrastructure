//! The messaging SDK uses no refused own key (#3298 review, M1; VTI-KEY-125,
//! the retired-key rule).
//!
//! `AppState.atm` reads this VTA's own keys inside the SDK — to unpack an
//! authcrypt JWE (`vault/upsert`'s sealed secret), to pack one as the VTA
//! (`vault/release`, `vault/proxy-login`), to authenticate to the mediator
//! (the startup queue recovery). Those reads never pass `own_secret`, so the
//! SDK's resolver is `own_identity::gated_sdk_resolver` over the shared store
//! (`server::init_auth`): while the keys are refused it answers nothing for
//! them. These drive the two vault operations through an ATM built that way.

use affinidi_tdk::common::TDKSharedState;
use affinidi_tdk::common::config::TDKConfig;
use affinidi_tdk::messaging::ATM;
use affinidi_tdk::messaging::config::ATMConfig;
use affinidi_tdk::secrets_resolver::{SecretsResolver as _, ThreadedSecretsResolver};
use serde_json::json;

use vta_service::operations::own_identity;
use vta_service::operations::vault::authcrypt_to_holder;
use vta_service::operations::vault::upsert::{UnsealError, unseal_secret};
use vti_common::auth::authcrypt_test_support::{DidKeyParty, genuine_authcrypt, plaintext_message};

/// The VTA's ATM as `init_auth` builds it: the SDK's resolver is the gate
/// over the shared store, which holds the VTA's own keys.
async fn vta_atm(seed: [u8; 32]) -> (String, ATM, ThreadedSecretsResolver, DidKeyParty) {
    let party = DidKeyParty::from_seed(seed);
    let secrets = vta_sdk::did_key::secrets_from_did_key(&party.did, &seed).expect("did:key");
    let (shared, _task) = ThreadedSecretsResolver::new(None).await;
    shared
        .insert_vec(&[secrets.signing, secrets.key_agreement])
        .await;
    let tdk = TDKSharedState::new(
        TDKConfig::builder()
            .with_load_environment(false)
            .with_secrets_resolver(own_identity::gated_sdk_resolver(shared.clone()).await)
            .build()
            .expect("TDK config"),
    )
    .await
    .expect("TDK");
    let atm = ATM::new(
        ATMConfig::builder().build().expect("ATM config"),
        std::sync::Arc::new(tdk),
    )
    .await
    .expect("ATM");
    (party.did.clone(), atm, shared, party)
}

/// `vault/upsert`'s unseal decrypts nothing with a refused key-agreement key:
/// the handler writes the entry only after the unseal succeeds, so nothing
/// changes either. Once the refusal ends the same envelope opens.
#[tokio::test]
async fn a_refused_key_decrypts_no_sealed_secret() {
    let (vta_did, atm, shared, vta) = vta_atm([0x61; 32]).await;
    let caller = DidKeyParty::from_seed([0x62; 32]);
    let plaintext = plaintext_message(
        "https://trusttasks.org/spec/vault/_shared/0.1/vault-secret",
        &caller.did,
        &vta_did,
        json!({ "secret": "s3cr3t" }),
    );
    let jwe = genuine_authcrypt(&plaintext, &caller, (&vta.kid, &vta.public()));

    own_identity::presume_own_keys_refused(&vta_did, &[]);
    match unseal_secret(&atm, &caller.did, &jwe).await {
        Err(UnsealError::UnpackFailed(_)) => {}
        Ok(_) => panic!("a refused key decrypted a sealed secret"),
        Err(_) => panic!("refused at the unpack, before anything is read"),
    }
    assert!(
        shared.get_secret(&vta.kid).await.is_some(),
        "the key is still held: the gate refused it, nothing else"
    );

    own_identity::clear_own_keys_refused(&vta_did);
    match unseal_secret(&atm, &caller.did, &jwe).await {
        Err(UnsealError::UnpackFailed(e)) => panic!("opens once the refusal ends: {e}"),
        Err(UnsealError::SenderMismatch { .. }) => panic!("binds to its caller"),
        // Opened, or reached the body: decrypted either way.
        _ => {}
    }
}

/// `vault/release` and `vault/proxy-login` pack their answer as the VTA
/// (`authcrypt_to_holder`): with the VTA's keys refused nothing is packed —
/// no authcrypt, and no anoncrypt in its place. Once the refusal ends it packs.
#[tokio::test]
async fn a_refused_key_packs_nothing_for_release_or_proxy_login() {
    let (vta_did, atm, _shared, _vta) = vta_atm([0x63; 32]).await;
    let holder = DidKeyParty::from_seed([0x64; 32]);
    let body = || json!({ "secret": "s3cr3t" });

    own_identity::presume_own_keys_refused(&vta_did, &[]);
    assert!(
        authcrypt_to_holder(
            &atm,
            &vta_did,
            &holder.did,
            vta_service::operations::vault::RELEASE_INNER_MSG_TYPE,
            body(),
        )
        .await
        .is_err(),
        "a refused key packs nothing"
    );

    own_identity::clear_own_keys_refused(&vta_did);
    authcrypt_to_holder(
        &atm,
        &vta_did,
        &holder.did,
        vta_service::operations::vault::RELEASE_INNER_MSG_TYPE,
        body(),
    )
    .await
    .expect("packs once the refusal ends");
}
