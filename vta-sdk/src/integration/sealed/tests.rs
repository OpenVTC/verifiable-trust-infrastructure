use std::sync::Mutex;
use std::time::Duration;

use affinidi_secrets_resolver::secrets::Secret;
use serde_json::json;

use super::*;
use crate::keys::KeyType;
use crate::sealed_transfer::ContextSecretsSealed;

const WEBVH: &str = "did:webvh:QmExample:example.com:service";
const WEB: &str = "did:web:example.com";
const NOW: SystemTime = SystemTime::UNIX_EPOCH;

/// A key made from a seed byte, with its public half.
#[derive(Clone)]
struct Key {
    entry: SecretEntry,
    public: String,
}

fn key_of(did: &str, fragment: &str, key_type: KeyType, seed: u8) -> Key {
    let secret = match key_type {
        KeyType::X25519 => Secret::generate_x25519(None, Some(&[seed; 32])).unwrap(),
        _ => Secret::generate_ed25519(None, Some(&[seed; 32])),
    };
    Key {
        entry: SecretEntry {
            key_id: format!("{did}#{fragment}"),
            key_type,
            private_key_multibase: secret.get_private_keymultibase().unwrap(),
        },
        public: secret.get_public_keymultibase().unwrap(),
    }
}

fn signing(fragment: &str, seed: u8) -> Key {
    key_of(WEBVH, fragment, KeyType::Ed25519, seed)
}

fn agreement(fragment: &str, seed: u8) -> Key {
    key_of(WEBVH, fragment, KeyType::X25519, seed)
}

/// The document of `did`, listing each key under one relationship.
fn document(did: &str, keys: &[(&Key, &str)]) -> Value {
    let mut doc = json!({ "id": did, "verificationMethod": [] });
    for (key, relationship) in keys {
        let id = &key.entry.key_id;
        doc["verificationMethod"]
            .as_array_mut()
            .unwrap()
            .push(json!({
                "id": id, "type": "Multikey", "controller": did, "publicKeyMultibase": key.public,
            }));
        if doc.get(*relationship).is_none() {
            doc[*relationship] = json!([]);
        }
        doc[*relationship].as_array_mut().unwrap().push(json!(id));
    }
    doc
}

/// Mark the `n`th verification method as revoked.
fn revoke(document: &mut Value, n: usize) {
    document["verificationMethod"][n]["revoked"] = json!("1969-12-31T00:00:00Z");
}

fn release_for(did: &str, version: u64, keys: &[(&Key, &str)]) -> ContextSecretsRelease {
    let secrets: Vec<Value> = keys
        .iter()
        .map(|(key, state)| {
            let mut entry = json!({
                "keyId": key.entry.key_id,
                "keyType": key.entry.key_type,
                "privateKeyMultibase": key.entry.private_key_multibase,
                "state": state,
            });
            if *state == "retiring" {
                entry["holdUntil"] = json!("1970-01-01T01:00:00Z");
            }
            entry
        })
        .collect();
    let payload = json!({ "did": did, "bundleVersion": version, "secrets": secrets });
    ContextSecretsRelease::from_cleartext_for_tests(ContextSecretsSealed::new(
        serde_json::from_value(payload).unwrap(),
    ))
    .expect("a test release")
}

fn release(version: u64, keys: &[(&Key, &str)]) -> ContextSecretsRelease {
    release_for(WEBVH, version, keys)
}

fn kept_for(
    did: &str,
    version: Option<u64>,
    in_use: &[&Key],
    aside: &[(&Key, SetAside)],
) -> KeptSecrets {
    KeptSecrets {
        bundle: DidSecretsBundle {
            did: did.into(),
            secrets: in_use.iter().map(|k| k.entry.clone()).collect(),
        },
        bundle_version: version,
        set_aside: aside
            .iter()
            .map(|(k, why)| SetAsideKey::new(k.entry.clone(), *why))
            .collect(),
        released_by: Some(by("ctx")),
        given_up: Vec::new(),
    }
}

fn by(context: &str) -> ReleasedBy {
    ReleasedBy {
        vta: "did:example:vta".into(),
        context: context.into(),
    }
}

fn kept(version: Option<u64>, in_use: &[&Key], aside: &[(&Key, SetAside)]) -> KeptSecrets {
    kept_for(WEBVH, version, in_use, aside)
}

fn hold_ends(secs: u64) -> SetAside {
    SetAside::Retiring {
        hold_until: NOW + Duration::from_secs(secs),
    }
}

fn fragments<'a>(entries: impl Iterator<Item = &'a SecretEntry>) -> Vec<&'a str> {
    entries
        .map(|e| e.key_id.split_once('#').unwrap().1)
        .collect()
}

fn in_use(kept: &KeptSecrets) -> Vec<&str> {
    fragments(kept.bundle.secrets.iter())
}

fn aside(kept: &KeptSecrets) -> Vec<(&str, SetAside)> {
    let ids = fragments(kept.set_aside.iter().map(|k| &k.entry));
    ids.into_iter()
        .zip(kept.set_aside.iter().map(|k| k.why))
        .collect()
}

#[test]
fn a_first_release_is_kept_with_each_keys_state() {
    let (a, b, c) = (signing("a", 1), signing("b", 2), signing("c", 3));
    let release = release(4, &[(&a, "active"), (&b, "staged"), (&c, "retiring")]);
    let doc = document(WEBVH, &[(&a, "authentication")]);
    let settled = settle(None, &release, &doc, true, NOW).unwrap();
    assert!(settled.incomplete.is_none());
    assert_eq!(settled.kept.bundle_version, Some(4));
    assert_eq!(in_use(&settled.kept), ["a"]);
    assert_eq!(
        aside(&settled.kept),
        [("b", SetAside::Staged), ("c", hold_ends(3600))]
    );

    // Past its hold, the retiring key is not kept.
    let later = NOW + Duration::from_secs(3600);
    let settled = settle(None, &release, &doc, true, later).unwrap();
    assert_eq!(aside(&settled.kept), [("b", SetAside::Staged)]);
}

#[test]
fn a_newer_release_ends_the_keys_it_withdraws() {
    let (old, new, retiring) = (signing("old", 1), signing("new", 2), signing("r", 3));
    let held = kept(Some(4), &[&old], &[(&retiring, hold_ends(60))]);
    let doc = document(WEBVH, &[(&new, "authentication")]);

    // Active keys alone say nothing of a retiring one.
    let settled = settle(
        Some(&held),
        &release(5, &[(&new, "active")]),
        &doc,
        true,
        NOW,
    )
    .unwrap();
    assert_eq!(in_use(&settled.kept), ["new"]);
    assert_eq!(aside(&settled.kept), [("r", hold_ends(60))]);
    assert_eq!(settled.kept.bundle_version, Some(5));

    // The holder of record is told all.
    let staged = signing("s", 4);
    let to_holder = release(5, &[(&new, "active"), (&staged, "staged")]);
    let settled = settle(Some(&held), &to_holder, &doc, true, NOW).unwrap();
    assert_eq!(in_use(&settled.kept), ["new"]);
    assert_eq!(aside(&settled.kept), [("s", SetAside::Staged)]);
}

#[test]
fn an_incomplete_release_ends_nothing() {
    let (a, b, staged) = (signing("a", 1), signing("b", 2), signing("s", 3));
    let held = kept(Some(4), &[&a, &b], &[(&staged, SetAside::Staged)]);
    // `b` is listed for something the release's `a` is not listed for.
    let doc = document(WEBVH, &[(&a, "authentication"), (&b, "assertionMethod")]);
    let incomplete = release(5, &[(&a, "active"), (&staged, "retiring")]);
    let settled = settle(Some(&held), &incomplete, &doc, true, NOW).unwrap();
    assert_eq!(
        settled.incomplete.unwrap().missing,
        [b.entry.key_id.as_str()]
    );
    assert_eq!(in_use(&settled.kept), ["a", "b"]);
    assert_eq!(
        aside(&settled.kept),
        [("s", SetAside::Staged)],
        "no key changes its state"
    );
    assert_eq!(settled.kept.bundle_version, Some(4), "not loaded");

    // A document that may be an old one shows nothing.
    let gone = document(WEBVH, &[(&a, "authentication")]);
    let settled = settle(Some(&held), &incomplete, &gone, false, NOW).unwrap();
    assert!(!settled.incomplete.unwrap().document_resolved);
    assert_eq!(in_use(&settled.kept), ["a", "b"]);

    // The current one does.
    let settled = settle(Some(&held), &incomplete, &gone, true, NOW).unwrap();
    assert!(settled.incomplete.is_none());
    assert_eq!(in_use(&settled.kept), ["a"]);
}

/// The new key is used, the missing one only decrypts, and both survive a
/// restart until a later release decides.
#[test]
fn a_new_key_of_the_same_type_takes_the_place_of_a_missing_one() {
    let (old, new, sign) = (agreement("old", 1), agreement("new", 2), signing("sign", 3));
    let held = kept(Some(4), &[&old, &sign], &[]);
    let both = document(
        WEBVH,
        &[
            (&old, "keyAgreement"),
            (&new, "keyAgreement"),
            (&sign, "authentication"),
        ],
    );
    let lacking = release(5, &[(&new, "active")]);
    let settled = settle(Some(&held), &lacking, &both, true, NOW).unwrap();
    assert_eq!(settled.incomplete.as_ref().unwrap().missing.len(), 2);
    assert_eq!(in_use(&settled.kept), ["new", "sign"]);
    assert_eq!(aside(&settled.kept), [("old", SetAside::Superseded)]);
    assert!(settled.kept.set_aside[0].may_decrypt(NOW));

    let stored = serde_json::to_string(&settled.kept).unwrap();
    let held: KeptSecrets = serde_json::from_str(&stored).unwrap();
    let settled = settle(Some(&held), &lacking, &both, true, NOW).unwrap();
    assert_eq!(settled.incomplete.as_ref().unwrap().missing.len(), 2);
    assert_eq!(aside(&settled.kept), [("old", SetAside::Superseded)]);

    let whole = release(6, &[(&new, "active"), (&sign, "active")]);
    let after = document(WEBVH, &[(&new, "keyAgreement"), (&sign, "authentication")]);
    let settled = settle(Some(&held), &whole, &after, true, NOW).unwrap();
    assert!(settled.incomplete.is_none());
    assert_eq!(in_use(&settled.kept), ["new", "sign"]);
    assert!(settled.kept.set_aside.is_empty());

    // It may also bring the old key back.
    let whole = release(6, &[(&new, "active"), (&old, "active"), (&sign, "active")]);
    let settled = settle(Some(&held), &whole, &both, true, NOW).unwrap();
    assert_eq!(in_use(&settled.kept), ["new", "old", "sign"]);
}

#[test]
fn only_a_higher_version_ends_a_key_and_a_lower_one_is_not_installed() {
    let (a, b) = (signing("a", 1), signing("b", 2));
    let held = kept(Some(5), &[&a, &b], &[]);
    let doc = document(WEBVH, &[(&a, "authentication")]);

    let settled = settle(Some(&held), &release(5, &[(&a, "active")]), &doc, true, NOW).unwrap();
    assert_eq!(in_use(&settled.kept), ["a", "b"]);

    let older = settle(Some(&held), &release(4, &[(&a, "active")]), &doc, true, NOW);
    assert!(older.unwrap_err().to_string().contains("older"));

    // Keys from 1.0 have no version, and any release is newer.
    let unversioned = kept(None, &[&a, &b], &[]);
    let release = release(1, &[(&a, "active")]);
    let settled = settle(Some(&unversioned), &release, &doc, true, NOW).unwrap();
    assert_eq!(in_use(&settled.kept), ["a"]);
}

#[test]
fn a_release_that_is_not_the_documents_is_not_installed() {
    let (a, other) = (signing("a", 1), signing("a", 2));
    let doc = document(WEBVH, &[(&other, "authentication")]);
    assert!(settle(None, &release(1, &[(&a, "active")]), &doc, true, NOW).is_err());
}

#[test]
fn a_revoked_key_is_never_used() {
    let (a, b) = (signing("a", 1), signing("b", 2));
    let mut doc = document(WEBVH, &[(&a, "authentication"), (&b, "authentication")]);
    revoke(&mut doc, 1);
    let mut held = kept(Some(4), &[&a, &b], &[]);
    assert!(end_revoked(&mut held, &doc));
    assert_eq!(in_use(&held), ["a"]);
    assert!(held.set_aside.is_empty(), "the DID's log proves it");
    assert!(!end_revoked(&mut held, &doc));
    assert_eq!(held.given_up.len(), 1);
    assert_eq!(held.given_up[0].public, b.public);

    // Nor is one installed that the VTA still calls active.
    let release = release(5, &[(&a, "active"), (&b, "active")]);
    let settled = settle(Some(&held), &release, &doc, true, NOW).unwrap();
    assert_eq!(in_use(&settled.kept), ["a"]);
}

/// Neither an older document nor another id brings it back, also after a
/// restart.
#[test]
fn a_revoked_key_is_barred_for_good() {
    let (a, b) = (signing("a", 1), signing("b", 2));
    let mut doc = document(WEBVH, &[(&a, "authentication"), (&b, "authentication")]);
    let unmarked = doc.clone();
    revoke(&mut doc, 1);
    let release = release(5, &[(&a, "active"), (&b, "active")]);
    // Seen first in a release, or first in what is held.
    let first = settle(None, &release, &doc, true, NOW).unwrap().kept;
    let mut second = kept(Some(4), &[&a, &b], &[]);
    end_revoked(&mut second, &doc);
    for held in [first, second] {
        let stored = serde_json::to_string(&held).unwrap();
        assert!(!stored.contains(&b.entry.private_key_multibase));
        assert!(stored.contains(&format!(r#"{{"public":"{}","why":"revoked"}}"#, b.public)));
        let held: KeptSecrets = serde_json::from_str(&stored).unwrap();
        let settled = settle(Some(&held), &release, &unmarked, true, NOW).unwrap();
        assert_eq!(in_use(&settled.kept), ["a"]);
        assert_eq!(settled.kept.given_up.len(), 1);

        let renamed = signing("c", 2);
        let doc = document(
            WEBVH,
            &[(&a, "authentication"), (&renamed, "authentication")],
        );
        let again = release_for(WEBVH, 6, &[(&a, "active"), (&renamed, "active")]);
        let settled = settle(Some(&held), &again, &doc, true, NOW).unwrap();
        assert_eq!(in_use(&settled.kept), ["a"]);
    }
}

#[test]
fn a_mark_counts_embedded_in_a_relationship_and_under_another_id() {
    let (a, renamed) = (signing("a", 1), signing("z", 1));
    let doc = json!({
        "id": WEBVH,
        "authentication": [{
            "id": renamed.entry.key_id, "type": "Multikey", "controller": WEBVH,
            "publicKeyMultibase": a.public, "revoked": "1969-12-31T00:00:00Z",
        }],
    });
    let mut held = kept(Some(4), &[&a], &[]);
    assert!(end_revoked(&mut held, &doc));
    assert!(!held.has_keys());
}

/// Nobody can show who marked the key, so a `did:web` key is kept, unused,
/// until a release leaves it out.
#[test]
fn a_did_web_key_marked_revoked_is_kept_and_not_used() {
    let a = key_of(WEB, "a", KeyType::Ed25519, 1);
    let b = key_of(WEB, "b", KeyType::Ed25519, 2);
    let mut doc = document(WEB, &[(&a, "authentication"), (&b, "authentication")]);
    revoke(&mut doc, 1);
    let mut held = kept_for(WEB, Some(4), &[&a, &b], &[]);
    assert!(end_revoked(&mut held, &doc));
    assert_eq!(in_use(&held), ["a"]);
    assert_eq!(aside(&held), [("b", SetAside::Revoked)]);
    assert!(held.given_up.is_empty(), "not barred for good");
    assert!(!held.set_aside[0].may_decrypt(NOW));
    assert!(!end_revoked(&mut held, &doc), "said once");

    let still = release_for(WEB, 5, &[(&a, "active"), (&b, "active")]);
    let settled = settle(Some(&held), &still, &doc, true, NOW).unwrap();
    assert_eq!(in_use(&settled.kept), ["a"]);
    assert_eq!(aside(&settled.kept), [("b", SetAside::Revoked)]);

    let without = release_for(WEB, 5, &[(&a, "active")]);
    let settled = settle(Some(&held), &without, &doc, true, NOW).unwrap();
    assert!(settled.incomplete.is_none());
    assert!(settled.kept.set_aside.is_empty());
}

/// What a service had cached before `KeptSecrets`, and what such a service
/// reads of a cache written now.
#[test]
fn the_cache_reads_both_ways() {
    let (a, b) = (signing("a", 1), signing("b", 2));
    let before = kept(None, &[&a], &[]).bundle;
    let text = serde_json::to_string(&before).unwrap();
    let read: KeptSecrets = serde_json::from_str(&text).unwrap();
    assert_eq!(in_use(&read), ["a"]);
    assert!(read.bundle_version.is_none() && read.set_aside.is_empty());
    assert_eq!(serde_json::to_string(&read).unwrap(), text);

    let now = kept(Some(3), &[&a], &[(&b, hold_ends(5))]);
    let text = serde_json::to_string(&now).unwrap();
    let read: DidSecretsBundle = serde_json::from_str(&text).unwrap();
    assert_eq!(fragments(read.secrets.iter()), ["a"]);
    let read: KeptSecrets = serde_json::from_str(&text).unwrap();
    assert_eq!(aside(&read), [("b", hold_ends(5))]);
    assert_eq!(read.bundle_version, Some(3));
    assert!(!format!("{now:?}").contains(&b.entry.private_key_multibase));
}

#[derive(Default)]
struct Memory {
    broken: bool,
    stored: Mutex<Option<KeptSecrets>>,
    cleared: Mutex<bool>,
}

impl SecretCache for Memory {
    async fn store(
        &self,
        secrets: &KeptSecrets,
    ) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
        if self.broken {
            return Err("disk full".into());
        }
        *self.stored.lock().unwrap() = Some(secrets.clone());
        Ok(())
    }
    async fn load(&self) -> Result<Option<KeptSecrets>, Box<dyn std::error::Error + Send + Sync>> {
        Ok(self.stored.lock().unwrap().clone())
    }
    async fn clear(&self) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
        if self.broken {
            return Err("disk full".into());
        }
        *self.cleared.lock().unwrap() = true;
        *self.stored.lock().unwrap() = None;
        Ok(())
    }
}

#[tokio::test]
async fn a_whole_release_is_stored_and_named() {
    let a = signing("a", 1);
    let doc = document(WEBVH, &[(&a, "authentication")]);
    let release = release(5, &[(&a, "active")]);
    for unreadable in [None, Some("locked".to_string())] {
        let readable = unreadable.is_none();
        let cache = Memory::default();
        let document = Ok((doc.clone(), true));
        let (result, reason) = install(
            &cache,
            &by("ctx"),
            None,
            unreadable,
            &release,
            document,
            NOW,
        )
        .await
        .unwrap();
        assert_eq!((result.source, reason), (SecretSource::Vta, None));
        assert!(result.missing.is_empty());
        let stored = cache.stored.lock().unwrap().clone();
        if readable {
            let loaded = result.loaded.unwrap();
            assert_eq!(loaded.bundle_version, 5);
            assert_eq!(loaded.bundle_digest, release.bundle_digest());
            assert_eq!(stored.unwrap().released_by, Some(by("ctx")));
        } else {
            // It is left as it is, and may hold keys the release ended.
            assert!(stored.is_none() && result.loaded.is_none());
            assert_eq!(result.cache_error.as_deref(), Some("locked"));
        }
    }
}

#[tokio::test]
async fn a_missing_key_is_reported_and_the_release_not_named() {
    let (a, b) = (signing("a", 1), signing("b", 2));
    let doc = document(WEBVH, &[(&a, "authentication"), (&b, "assertionMethod")]);
    let cache = Memory::default();
    let held = Some(kept(Some(4), &[&a, &b], &[]));
    let release = release(5, &[(&a, "active")]);
    let (result, _) = install(
        &cache,
        &by("ctx"),
        held,
        None,
        &release,
        Ok((doc, true)),
        NOW,
    )
    .await
    .unwrap();
    assert_eq!(result.missing, [b.entry.key_id.as_str()]);
    assert!(result.loaded.is_none());
    assert_eq!(result.bundle.secrets.len(), 2);
    let stored = cache.stored.lock().unwrap().clone().unwrap();
    assert_eq!(stored.bundle_version, Some(4));
}

#[tokio::test]
async fn without_the_document_the_service_goes_on_with_what_it_holds() {
    let (a, b) = (signing("a", 1), signing("b", 2));
    let release = release(5, &[(&b, "active")]);
    let unread = || Err(VtaError::Protocol("no document".into()));
    let cache = Memory::default();
    let held = Some(kept(Some(4), &[&a], &[]));
    let (result, reason) = install(&cache, &by("ctx"), held, None, &release, unread(), NOW)
        .await
        .unwrap();
    assert_eq!(reason, Some(FallbackReason::NotInstalled));
    assert_eq!(result.source, SecretSource::Cache);
    assert_eq!(fragments(result.bundle.secrets.iter()), ["a"]);
    assert!(cache.stored.lock().unwrap().is_none(), "nothing changed");

    let first = install(&cache, &by("ctx"), None, None, &release, unread(), NOW).await;
    assert!(matches!(first, Err(VtaIntegrationError::Vta(_))));
}

/// The release is refused, and what the document revokes still goes.
#[tokio::test]
async fn a_revoked_key_goes_though_the_release_is_not_installed() {
    let (a, b) = (signing("a", 1), signing("b", 2));
    let mut doc = document(WEBVH, &[(&a, "authentication"), (&b, "authentication")]);
    revoke(&mut doc, 1);
    let cache = Memory::default();
    let held = Some(kept(Some(6), &[&a, &b], &[]));
    let older = release(5, &[(&a, "active")]);
    let (result, reason) = install(&cache, &by("ctx"), held, None, &older, Ok((doc, true)), NOW)
        .await
        .unwrap();
    assert_eq!(reason, Some(FallbackReason::NotInstalled));
    assert_eq!(fragments(result.bundle.secrets.iter()), ["a"]);
    let stored = cache.stored.lock().unwrap().clone().unwrap();
    assert_eq!(in_use(&stored), ["a"]);
}

#[tokio::test]
async fn an_empty_release_ends_what_the_document_no_longer_lists() {
    let (a, r) = (signing("a", 1), signing("r", 2));
    let doc = document(WEBVH, &[]);
    let empty = release(5, &[]);
    let far = SetAside::Retiring {
        hold_until: SystemTime::now() + Duration::from_secs(3600),
    };
    for (aside, cleared) in [(vec![], true), (vec![(&r, far)], false)] {
        let cache = Memory::default();
        let held = Some(kept(Some(4), &[&a], &aside));
        let document = Ok((doc.clone(), true));
        let ended = install(&cache, &by("ctx"), held, None, &empty, document, NOW).await;
        assert!(matches!(
            ended,
            Err(VtaIntegrationError::EmptySecretsBundle(_))
        ));
        assert_eq!(*cache.cleared.lock().unwrap(), cleared);
        // A key on its hold is not lost with the others.
        assert_eq!(cache.stored.lock().unwrap().is_some(), !cleared);
    }
}

/// The one refusal that ends the keys is known however it arrives; no other
/// refusal is taken for it.
#[test]
fn only_the_proven_withdrawal_ends_the_keys() {
    use crate::protocol::matching::Protocol;
    let withdrawn = || VtaError::ContextKeysWithdrawn("ctx".into());
    let lost = || VtaError::DidcommTransport("lost".into());
    let after = |e| VtaError::NotReached {
        attempts: vec![(Protocol::Didcomm, lost()), (Protocol::Rest, e)],
    };
    assert!(keys_withdrawn(&withdrawn()));
    assert!(keys_withdrawn(&after(withdrawn())));
    for other in [lost(), after(lost()), VtaError::Forbidden("no".into())] {
        assert!(!keys_withdrawn(&other), "{other}");
    }
}

/// The VTA refuses or cannot be reached, and the document alone ends a key.
#[tokio::test]
async fn a_key_revoked_in_the_document_goes_without_the_vta() {
    let (a, b) = (signing("a", 1), signing("b", 2));
    let mut doc = document(WEBVH, &[(&a, "authentication"), (&b, "authentication")]);
    revoke(&mut doc, 1);
    for broken in [false, true] {
        let cache = Memory {
            broken,
            ..Memory::default()
        };
        let mut held = kept(Some(4), &[&a, &b], &[]);
        let error = follow_document(&cache, &mut held, Ok((doc.clone(), true)), "ctx").await;
        assert_eq!(error.is_some(), broken);
        let refused = VtaIntegrationError::from(VtaError::Forbidden("no".into()));
        let reason = FallbackReason::AuthDenied;
        let (result, _) = fall_back(Some(held), refused, reason, "ctx", error).unwrap();
        assert_eq!(fragments(result.bundle.secrets.iter()), ["a"]);
        assert_eq!(result.cache_error.is_some(), broken);
        let stored = cache.stored.lock().unwrap().clone();
        assert_eq!(stored.is_some(), !broken);
        assert!(stored.is_none_or(|stored| in_use(&stored) == ["a"]));
    }

    // Unread, it changes nothing.
    let cache = Memory::default();
    let mut held = kept(Some(4), &[&a, &b], &[]);
    let unread = Err(VtaError::Protocol("no document".into()));
    assert!(
        follow_document(&cache, &mut held, unread, "ctx")
            .await
            .is_none()
    );
    assert_eq!(in_use(&held), ["a", "b"]);
    assert!(cache.stored.lock().unwrap().is_none());

    // With no key left, the cause is told.
    let mut held = kept(Some(4), &[&b], &[]);
    follow_document(&cache, &mut held, Ok((doc, true)), "ctx").await;
    let refused = VtaIntegrationError::from(VtaError::Forbidden("no".into()));
    let ended = fall_back(Some(held), refused, FallbackReason::AuthDenied, "ctx", None);
    assert!(matches!(
        ended,
        Err(VtaIntegrationError::Vta(VtaError::Forbidden(_)))
    ));
}

#[tokio::test]
async fn a_withdrawal_destroys_only_what_it_is_about() {
    let (a, r) = (signing("a", 1), signing("r", 2));
    let held = || kept(Some(4), &[&a], &[(&r, hold_ends(60))]);

    let cache = Memory::default();
    assert_eq!(withdraw(&cache, None, &by("ctx")).await, CachedKeys::None);
    let done = withdraw(&cache, Some(held()), &by("ctx")).await;
    assert_eq!(done, CachedKeys::Destroyed);
    assert!(*cache.cleared.lock().unwrap());

    // What was given up is remembered.
    let mut before = held();
    before.give_up("z6MkGone".into());
    withdraw(&cache, Some(before), &by("ctx")).await;
    let stored = cache.stored.lock().unwrap().clone().unwrap();
    assert!(!stored.has_keys() && stored.gave_up("z6MkGone"));

    // Another context's keys, or whose is not known, are kept and not used.
    let mut unknown = held();
    unknown.released_by = None;
    for (held, asked) in [(held(), "other"), (unknown, "ctx")] {
        let done = withdraw(&cache, Some(held), &by(asked)).await;
        assert_eq!(done, CachedKeys::KeptUnused);
        let stored = cache.stored.lock().unwrap().clone().unwrap();
        assert_eq!(
            aside(&stored),
            [("r", SetAside::Halted), ("a", SetAside::Halted)]
        );
        assert!(stored.set_aside.iter().all(|k| !k.may_decrypt(NOW)));
        let lost = VtaIntegrationError::from(VtaError::DidcommTransport("lost".into()));
        let later = fall_back(
            Some(stored.clone()),
            lost,
            FallbackReason::Unreachable,
            "ctx",
            None,
        );
        assert!(later.is_err(), "nor at a later start without the VTA");

        // The same version, released again, brings the key back.
        let doc = document(WEBVH, &[(&a, "authentication")]);
        let again = release(4, &[(&a, "active")]);
        let settled = settle(Some(&stored), &again, &doc, true, NOW).unwrap();
        assert_eq!(in_use(&settled.kept), ["a"]);
        assert_eq!(aside(&settled.kept), [("r", SetAside::Halted)]);
    }

    let broken = Memory {
        broken: true,
        ..Memory::default()
    };
    for asked in ["ctx", "other"] {
        let done = withdraw(&broken, Some(held()), &by(asked)).await;
        assert_eq!(done, CachedKeys::Unchanged("disk full".into()));
        assert!(done.to_string().contains("disk full"));
    }
}

/// Keys of two contexts are nobody's to withdraw, and a version counts only
/// against its own context's.
#[tokio::test]
async fn keys_are_known_by_who_released_them() {
    let (a, b) = (signing("a", 1), signing("b", 2));
    let doc = document(WEBVH, &[(&a, "authentication"), (&b, "assertionMethod")]);
    for (brought, whose) in [
        (vec![(&a, "active")], None),
        (vec![(&a, "active"), (&b, "active")], Some(by("other"))),
    ] {
        let cache = Memory::default();
        let held = Some(kept(Some(9), &[&a, &b], &[]));
        let lower = release(5, &brought);
        let document = Ok((doc.clone(), true));
        let (result, reason) = install(&cache, &by("other"), held, None, &lower, document, NOW)
            .await
            .unwrap();
        assert_eq!(reason, None);
        assert_eq!(result.bundle.secrets.len(), 2);
        let stored = cache.stored.lock().unwrap().clone().unwrap();
        assert_eq!(stored.released_by, whose);
    }
}

#[tokio::test]
async fn a_release_that_could_not_be_stored_is_not_named_as_loaded() {
    let a = signing("a", 1);
    let doc = document(WEBVH, &[(&a, "authentication")]);
    let cache = Memory {
        broken: true,
        ..Memory::default()
    };
    let release = release(5, &[(&a, "active")]);
    let (result, _) = install(
        &cache,
        &by("ctx"),
        None,
        None,
        &release,
        Ok((doc, true)),
        NOW,
    )
    .await
    .unwrap();
    assert!(result.loaded.is_none());
    assert_eq!(result.cache_error.as_deref(), Some("disk full"));
}

/// An operator confirms one missing key without emptying the cache.
#[test]
fn one_key_can_be_forgotten() {
    let (a, b, r) = (signing("a", 1), signing("b", 2), signing("r", 3));
    let mut held = kept(Some(4), &[&a, &b], &[(&r, hold_ends(60))]);
    assert!(held.forget(&b.entry.key_id));
    assert!(!held.forget(&b.entry.key_id));
    assert_eq!(in_use(&held), ["a"]);
    assert_eq!(aside(&held), [("r", hold_ends(60))]);
    assert_eq!(held.bundle_version, Some(4));
}
