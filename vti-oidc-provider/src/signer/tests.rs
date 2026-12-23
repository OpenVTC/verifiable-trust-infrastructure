use vta_signing::VerifyError;
use vta_signing::jws::{verify_jws, verify_jws_ed25519_named};

use super::*;
use crate::keys::test_support::{DID, bundle, bundle_with};
use crate::keys::{ID_TOKEN_ES256, ProviderKeyring, RetirePolicy};

fn keys(salt: u8) -> TokenKeys {
    TokenKeys::from_keyring(&ProviderKeyring::new(bundle(salt)).unwrap()).unwrap()
}

fn claims() -> Value {
    json!({"iss": "https://signin.example.org", "sub": "s", "aud": "app-1", "exp": 2_000, "iat": 1_000})
}

/// The verifying key a JWK publishes, rebuilt the way a relying party would.
fn key_of(jwk: &Value) -> PublicKey {
    let part = |name: &str| URL_SAFE_NO_PAD.decode(jwk[name].as_str().unwrap()).unwrap();
    match jwk["kty"].as_str().unwrap() {
        "OKP" => {
            assert_eq!(jwk["crv"], "Ed25519");
            PublicKey::Ed25519(part("x").try_into().unwrap())
        }
        "EC" => {
            assert_eq!(jwk["crv"], "P-256");
            let (x, y) = (part("x"), part("y"));
            assert_eq!((x.len(), y.len()), (32, 32));
            let mut sec1 = vec![2 + (y[31] & 1)];
            sec1.extend_from_slice(&x);
            PublicKey::P256(sec1.try_into().unwrap())
        }
        other => panic!("unexpected kty {other}"),
    }
}

fn jwk_for<'a>(jwks: &'a Value, kid: &str) -> &'a Value {
    jwks["keys"]
        .as_array()
        .unwrap()
        .iter()
        .find(|k| k["kid"] == kid)
        .unwrap_or_else(|| panic!("no key {kid} in {jwks}"))
}

fn header_of(token: &str) -> Map<String, Value> {
    let part = token.split('.').next().unwrap();
    serde_json::from_slice(&URL_SAFE_NO_PAD.decode(part).unwrap()).unwrap()
}

#[tokio::test]
async fn an_es256_token_verifies_against_the_published_jwk() {
    let keys = keys(10);
    let signer = keys.signer("ES256").unwrap();
    let token = signer.sign(&claims()).await.unwrap();
    let jwks = keys.jwks(1_000);
    let jwk = jwk_for(&jwks, signer.kid());
    assert_eq!(jwk["alg"], "ES256");
    let verified = verify_jws(&token, &key_of(jwk)).expect("verifies");
    assert_eq!(verified.header["alg"], "ES256");
    assert_eq!(verified.header["typ"], "JWT");
    assert_eq!(verified.header["kid"], signer.kid());
    let payload: Value = serde_json::from_slice(&verified.payload).unwrap();
    assert_eq!(payload, claims());
    // Another key's JWK does not verify it.
    let other = keys.signer("EdDSA").unwrap();
    assert!(verify_jws(&token, &key_of(jwk_for(&jwks, other.kid()))).is_err());
}

#[tokio::test]
async fn an_eddsa_token_verifies_against_the_published_jwk() {
    let keys = keys(10);
    let signer = keys.signer("EdDSA").unwrap();
    let token = signer.sign(&claims()).await.unwrap();
    let jwks = keys.jwks(1_000);
    let jwk = jwk_for(&jwks, signer.kid());
    let verified = verify_jws(&token, &key_of(jwk)).expect("verifies");
    assert_eq!(verified.header["alg"], "EdDSA");
    assert_eq!(verified.header["kid"], signer.kid());
    // The EdDSA name does not pass the Ed25519-name verifier.
    assert!(matches!(
        verify_jws_ed25519_named(&token, &key_of(jwk)),
        Err(VerifyError::Algorithm { .. })
    ));
}

#[tokio::test]
async fn a_client_asking_for_ed25519_gets_that_header() {
    let keys = keys(10);
    let signer = keys.signer("Ed25519").unwrap();
    assert_eq!(signer.alg(), "Ed25519");
    let token = signer.sign(&claims()).await.unwrap();
    assert_eq!(header_of(&token)["alg"], "Ed25519");
    let jwks = keys.jwks(1_000);
    let key = key_of(jwk_for(&jwks, signer.kid()));
    verify_jws_ed25519_named(&token, &key).expect("verifies under the Ed25519 name");
    // The default verifier refuses the new name, as step 0b specifies.
    assert!(verify_jws(&token, &key).is_err());
    // Same key as EdDSA: one kid, one JWKS entry.
    assert_eq!(signer.kid(), keys.signer("EdDSA").unwrap().kid());
    let okp = jwks["keys"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|k| k["kty"] == "OKP")
        .count();
    assert_eq!(okp, 1);
}

#[test]
fn kid_changes_when_the_key_changes() {
    let (a, b) = (keys(10), keys(90));
    for alg in ["ES256", "EdDSA"] {
        assert_ne!(a.signer(alg).unwrap().kid(), b.signer(alg).unwrap().kid());
    }
    // The same keys give the same kids; the two keys' kids differ.
    let again = keys(10);
    assert_eq!(
        a.signer("ES256").unwrap().kid(),
        again.signer("ES256").unwrap().kid()
    );
    assert_ne!(
        a.signer("ES256").unwrap().kid(),
        a.signer("EdDSA").unwrap().kid()
    );
}

#[test]
fn the_kid_is_the_rfc_7638_thumbprint() {
    // RFC 8037 Appendix A.3: the thumbprint of the example Ed25519 key.
    let x = "11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo";
    let key = PublicKey::Ed25519(URL_SAFE_NO_PAD.decode(x).unwrap().try_into().unwrap());
    assert_eq!(
        public_jwk(&key).unwrap()["kid"],
        "kPrK_qmxVWaYVA9wwBF6Iuo3vVzz7TxHCTwXBygrS4k"
    );
}

#[test]
fn the_jwks_has_no_private_members() {
    let keys = keys(10);
    let jwks = keys.jwks(1_000);
    let list = jwks["keys"].as_array().unwrap();
    assert_eq!(list.len(), 2);
    for jwk in list {
        for member in jwk.as_object().unwrap().keys() {
            assert!(
                ["kty", "crv", "x", "y", "kid", "use", "alg"].contains(&member.as_str()),
                "unexpected member {member}"
            );
        }
        assert!(jwk.get("d").is_none());
        assert_eq!(jwk["use"], "sig");
    }
    // `alg` only on the P-256 key; the Ed25519 key serves two names.
    let p256 = list.iter().find(|k| k["kty"] == "EC").unwrap();
    let okp = list.iter().find(|k| k["kty"] == "OKP").unwrap();
    assert_eq!(p256["alg"], "ES256");
    assert!(okp.get("alg").is_none());
    // No private key bytes in the document or in a Debug (the ID-token seeds of
    // `bundle(10)` are 12 and 13).
    let text = jwks.to_string() + &format!("{keys:?}");
    for seed in [12u8, 13] {
        assert!(!text.contains(&hex::encode([seed; 32])));
        assert!(!text.contains(&URL_SAFE_NO_PAD.encode([seed; 32])));
    }
}

#[test]
fn a_retired_key_stays_in_the_jwks_until_its_tokens_expire() {
    let mut ring = ProviderKeyring::new(bundle(10)).unwrap();
    let old = TokenKeys::from_keyring(&ring).unwrap();
    let old_kids = [
        old.signer("ES256").unwrap().kid().to_string(),
        old.signer("EdDSA").unwrap().kid().to_string(),
    ];
    ring.import(bundle(50), 1_000, RetirePolicy::KeepFor(300))
        .unwrap();
    let keys = TokenKeys::from_keyring(&ring).unwrap();
    let new_kids = [
        keys.signer("ES256").unwrap().kid().to_string(),
        keys.signer("EdDSA").unwrap().kid().to_string(),
    ];
    assert!(old_kids.iter().all(|k| !new_kids.contains(k)));

    let kids = |now| -> Vec<String> {
        keys.jwks(now)["keys"]
            .as_array()
            .unwrap()
            .iter()
            .map(|k| k["kid"].as_str().unwrap().to_string())
            .collect()
    };
    let during = kids(1_299);
    assert_eq!(during.len(), 4, "{during:?}");
    assert!(old_kids.iter().chain(&new_kids).all(|k| during.contains(k)));
    let after = kids(1_300);
    assert_eq!(after.len(), 2, "{after:?}");
    assert!(new_kids.iter().all(|k| after.contains(k)));
}

#[test]
fn a_retired_key_still_verifies_a_token_signed_before_the_rotation() {
    let mut ring = ProviderKeyring::new(bundle(10)).unwrap();
    let old = TokenKeys::from_keyring(&ring).unwrap();
    let token = futures_lite_block(old.signer("ES256").unwrap().sign(&claims())).unwrap();
    let kid = old.signer("ES256").unwrap().kid().to_string();
    ring.import(bundle(50), 1_000, RetirePolicy::KeepFor(300))
        .unwrap();
    let jwks = TokenKeys::from_keyring(&ring).unwrap().jwks(1_100);
    verify_jws(&token, &key_of(jwk_for(&jwks, &kid))).expect("the retired key verifies it");
}

fn futures_lite_block<T>(f: impl std::future::Future<Output = T>) -> T {
    tokio::runtime::Builder::new_current_thread()
        .build()
        .unwrap()
        .block_on(f)
}

#[test]
fn dropping_the_old_keys_at_once_leaves_only_the_new_ones() {
    let mut ring = ProviderKeyring::new(bundle(10)).unwrap();
    ring.import(bundle(50), 1_000, RetirePolicy::DropNow)
        .unwrap();
    let keys = TokenKeys::from_keyring(&ring).unwrap();
    assert_eq!(keys.jwks(1_000)["keys"].as_array().unwrap().len(), 2);
}

#[tokio::test]
async fn alg_none_is_never_produced() {
    let keys = keys(10);
    for alg in ["none", "None", "NONE", "RS256", "HS256", ""] {
        assert!(keys.signer(alg).is_none(), "{alg:?} has a signer");
    }
    for alg in SIGNING_ALGS {
        let signer = keys.signer(alg).unwrap();
        let token = signer.sign(&claims()).await.unwrap();
        let header = header_of(&token);
        assert_eq!(header["alg"], alg);
        for forbidden in ["jwk", "jku", "x5u", "x5c", "crit"] {
            assert!(header.get(forbidden).is_none());
        }
        let parts: Vec<_> = token.split('.').collect();
        assert_eq!(parts.len(), 3);
        assert!(!parts[2].is_empty(), "an unsecured token has no signature");
    }
    // Claims that are not an object are refused, not signed.
    assert!(
        keys.signer("ES256")
            .unwrap()
            .sign(&json!("x"))
            .await
            .is_err()
    );
}

#[test]
fn a_keyring_missing_an_id_token_key_is_refused_before_any_signer_is_built() {
    assert!(ProviderKeyring::new(bundle_with(DID, 10, &[ID_TOKEN_ES256])).is_err());
}
