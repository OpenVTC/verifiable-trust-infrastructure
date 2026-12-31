//! Template bundles for tests of `bootstrap open`: as a VTA makes them, with a real DID and log, and
//! as someone who holds none of the VTA's keys can make them.

use std::path::PathBuf;
use std::sync::Arc;

use affinidi_secrets_resolver::secrets::Secret;
use didwebvh_rs::Multibase;
use didwebvh_rs::create::{CreateDIDConfig, create_did};
use didwebvh_rs::log_entry::LogEntryMethods;
use didwebvh_rs::parameters::Parameters;
use didwebvh_rs::witness::{Witness, Witnesses};
use serde_json::{Value, json};
use vta_sdk::did_key::ed25519_multibase_pubkey;
use vta_sdk::provision_integration::credential::{
    AdminOfClaim, VtaAuthorizationClaim, VtaAuthorizationParams, issue_vta_authorization_credential,
};
use vta_sdk::sealed_transfer::{
    AssertionProof, AttestationQuoteAssertion, DidSignedAssertion, InMemoryNonceStore,
    ProducerAssertion, SealedPayloadV1, armor, bundle_digest, generate_ed25519_keypair,
};

use crate::sealed_consumer::{
    CreatedRequest, OpenedArmored, create_bootstrap_request, open_armored_bundle_keeping_secret,
};

/// A profile directory of a test, removed at its end.
pub struct Dir(pub PathBuf);

impl Dir {
    #[must_use]
    #[allow(clippy::new_without_default)]
    pub fn new() -> Self {
        let name = format!("vti-bundle-{}", rand::random::<u64>());
        Self(std::env::temp_dir().join(name))
    }

    #[must_use]
    pub fn request(&self) -> CreatedRequest {
        create_bootstrap_request(&self.0, None).unwrap()
    }
}

impl Drop for Dir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// How the maker of a bundle vouches for it.
#[derive(Clone, Copy)]
pub enum Proof {
    Signed,
    Unsigned,
    Attested,
}

/// Who makes a bundle. A test changes one member to make a bundle that is wrong in one way.
#[derive(Clone)]
pub struct Maker {
    /// The VTA DID that the bundle names.
    pub did: String,
    pub document: Value,
    pub log: Option<String>,
    /// The key that signs the VC, and its id.
    pub issuer: (String, [u8; 32]),
    /// The key that signs for the producer, and its id. The producer is the DID in the id.
    pub sealer: (String, [u8; 32]),
    pub proof: Proof,
}

fn document(did: &str, keys: &[(&str, [u8; 32])]) -> Value {
    let id = |name: &str| format!("{did}#{name}");
    let ids: Vec<String> = keys.iter().map(|(name, _)| id(name)).collect();
    let methods: Vec<Value> = keys
        .iter()
        .map(|(name, public)| {
            json!({
                "id": id(name), "type": "Multikey", "controller": did,
                "publicKeyMultibase": ed25519_multibase_pubkey(public),
            })
        })
        .collect();
    json!({
        "@context": ["https://www.w3.org/ns/did/v1"],
        "id": did,
        "verificationMethod": methods,
        "assertionMethod": ids,
        "authentication": [ids[0]],
    })
}

impl Maker {
    /// A VTA with a `did:webvh`, whose document lists a sealed-transfer key.
    pub async fn webvh() -> Self {
        Self::webvh_with("sealed-transfer-0", None).await
    }

    /// [`Self::webvh`], with a log that names a witness.
    pub async fn webvh_witnessed() -> Self {
        let mut witness = Secret::generate_ed25519(None, None);
        let key = witness.get_public_keymultibase().unwrap();
        witness.id = format!("did:key:{key}#{key}");
        Self::webvh_with("sealed-transfer-0", Some(witness)).await
    }

    /// [`Self::webvh`], with another name for the key that signs for the producer.
    pub async fn webvh_sealing_as(sealer: &str) -> Self {
        Self::webvh_with(sealer, None).await
    }

    async fn webvh_with(sealer: &str, witness: Option<Secret>) -> Self {
        let (issuer_seed, issuer) = generate_ed25519_keypair();
        let (sealer_seed, sealer_public) = generate_ed25519_keypair();
        let mut update = Secret::generate_ed25519(None, None);
        let update_key = update.get_public_keymultibase().unwrap();
        update.id = format!("did:key:{update_key}#{update_key}");
        let did_of = |key: &Secret| key.id.split('#').next().unwrap().to_string();
        let mut config = CreateDIDConfig::builder()
            .address("https://vta.example/")
            .authorization_key(update)
            .did_document(document(
                "{DID}",
                &[("key-0", issuer), (sealer, sealer_public)],
            ))
            .parameters(Parameters {
                update_keys: Some(Arc::new(vec![Multibase::new(update_key)])),
                witness: witness.as_ref().map(|witness| {
                    Arc::new(Witnesses::Value {
                        threshold: 1,
                        witnesses: vec![Witness {
                            id: Multibase::new(did_of(witness)),
                        }],
                    })
                }),
                ..Default::default()
            });
        if let Some(witness) = witness {
            config = config.witness_secret(did_of(&witness), witness);
        }
        let config = config.build().unwrap();
        let created = create_did(config).await.unwrap();
        let did = created.did().to_string();
        Self {
            document: created.log_entry().get_did_document().unwrap(),
            log: Some(serde_json::to_string(created.log_entry()).unwrap()),
            issuer: (format!("{did}#key-0"), *issuer_seed),
            sealer: (format!("{did}#{sealer}"), *sealer_seed),
            proof: Proof::Signed,
            did,
        }
    }

    /// A VTA with a `did:key`. It signs for the producer with a key that its DID does not give.
    #[must_use]
    pub fn did_key() -> Self {
        let (issuer_seed, issuer) = generate_ed25519_keypair();
        let multikey = ed25519_multibase_pubkey(&issuer);
        let did = format!("did:key:{multikey}");
        Self {
            document: document(&did, &[(&multikey, issuer)]),
            log: None,
            issuer: (format!("{did}#{multikey}"), *issuer_seed),
            sealer: (
                format!("{did}#sealed-transfer-0"),
                *generate_ed25519_keypair().0,
            ),
            proof: Proof::Signed,
            did,
        }
    }

    /// Someone who knows the VTA's DID and log, and holds none of its keys: every key and the
    /// document are their own.
    #[must_use]
    pub fn imitated(&self) -> Self {
        let (issuer_seed, issuer) = generate_ed25519_keypair();
        let (sealer_seed, sealer) = generate_ed25519_keypair();
        let name = |id: &str| id.split_once('#').unwrap().1.to_string();
        let (issuer_name, sealer_name) = (name(&self.issuer.0), name(&self.sealer.0));
        Self {
            document: document(&self.did, &[(&issuer_name, issuer), (&sealer_name, sealer)]),
            issuer: (self.issuer.0.clone(), *issuer_seed),
            sealer: (self.sealer.0.clone(), *sealer_seed),
            ..self.clone()
        }
    }

    /// [`Self::imitated`], with a throwaway `did:key` as the producer.
    #[must_use]
    pub fn imitated_as_did_key(&self) -> Self {
        let (seed, public) = generate_ed25519_keypair();
        let multikey = ed25519_multibase_pubkey(&public);
        Self {
            sealer: (format!("did:key:{multikey}#{multikey}"), *seed),
            ..self.imitated()
        }
    }

    pub async fn payload(&self) -> SealedPayloadV1 {
        let (id, seed) = &self.issuer;
        let mut secret = Secret::generate_ed25519(Some(id), Some(seed));
        secret.id = id.clone();
        let claim = VtaAuthorizationClaim {
            id: "did:key:zSubject".into(),
            admin_of: AdminOfClaim {
                vta: self.did.clone(),
                context: "prod-mediator".into(),
                role: "admin".into(),
            },
            operator_of: None,
        };
        let vc = issue_vta_authorization_credential(&secret, VtaAuthorizationParams::new(claim))
            .await
            .unwrap();
        serde_json::from_value(json!({ "template_bootstrap": {
            "authorization": vc,
            "secrets": {},
            "config": {
                "template_name": "didcomm-mediator", "template_kind": "mediator",
                "did_document": {}, "outputs": [], "vta_url": "https://vta.example",
                "vta_trust": {
                    "vta_did": self.did,
                    "vta_did_document": self.document,
                    "vta_did_log": self.log,
                },
            },
        }}))
        .unwrap()
    }

    /// A template bundle of this maker, opened with a request of `dir`.
    pub async fn bundle(&self, dir: &Dir) -> OpenedArmored {
        self.seal(dir, &dir.request(), &self.payload().await).await
    }

    /// `payload` in a bundle of this maker, opened with `request`.
    pub async fn seal(
        &self,
        dir: &Dir,
        request: &CreatedRequest,
        payload: &SealedPayloadV1,
    ) -> OpenedArmored {
        use ed25519_dalek::Signer;

        let client = request.request.decode_client_x25519_pub().unwrap();
        let nonce = request.request.decode_nonce().unwrap();
        let message = vta_sdk::sealed_transfer::verify::did_signed_message_for(
            &request.request.recipient().unwrap(),
            &client,
            &nonce,
        );
        let (id, seed) = &self.sealer;
        let did = id.split_once('#').unwrap().0.to_string();
        let proof = match self.proof {
            Proof::Unsigned => AssertionProof::PinnedOnly,
            Proof::Attested => AssertionProof::Attested(AttestationQuoteAssertion {
                format: "aws-nitro-v1".into(),
                quote_b64: "AAAA".into(),
            }),
            Proof::Signed => {
                let signature = ed25519_dalek::SigningKey::from_bytes(seed).sign(&message);
                AssertionProof::DidSigned(DidSignedAssertion {
                    did: did.clone(),
                    signature_b64: multibase::Base::Base64Url.encode(signature.to_bytes()),
                    verification_method: id.clone(),
                })
            }
        };
        let producer = ProducerAssertion {
            producer_did: did,
            proof,
        };
        let bundle = vta_sdk::sealed_transfer::seal_payload_to(
            &request.request.recipient().unwrap(),
            nonce,
            producer,
            payload,
            &InMemoryNonceStore::new(),
        )
        .await
        .unwrap();
        let path = dir.0.join("bundle.armor");
        std::fs::write(&path, armor::encode(&bundle)).unwrap();
        let digest = bundle_digest(&bundle);
        open_armored_bundle_keeping_secret(&path, &dir.0, Some(&digest), false)
            .unwrap()
            .0
    }
}

/// Bundles that name the VTA `did` of `vta` and that it did not make, each with what it is.
pub async fn not_made_by(vta: &Maker, dir: &Dir) -> Vec<(&'static str, OpenedArmored)> {
    let mut lifted = vta.bundle(dir).await;
    lifted.bundle_id = [9; 16];
    let makers = [
        ("a document of its own", vta.imitated()),
        ("signed by a throwaway did:key", vta.imitated_as_did_key()),
        (
            "unsigned",
            Maker {
                proof: Proof::Unsigned,
                ..vta.imitated()
            },
        ),
        (
            "without a log",
            Maker {
                log: None,
                ..vta.imitated()
            },
        ),
        (
            "with the VTA's own document",
            Maker {
                document: vta.document.clone(),
                ..vta.imitated()
            },
        ),
        (
            "attested",
            Maker {
                proof: Proof::Attested,
                ..vta.clone()
            },
        ),
    ];
    let mut bundles = vec![("signed for another request", lifted)];
    for (what, maker) in makers {
        bundles.push((what, maker.bundle(dir).await));
    }
    bundles
}

/// The tests of what a program's `bootstrap open` makes of template bundles. `open` shows a bundle
/// with the digest checked or not and with a pinned VTA DID, and gives what was said and the
/// refusal.
pub async fn check_open(open: impl Fn(&OpenedArmored, bool, &str) -> (String, Option<String>)) {
    let dir = Dir::new();
    let shows = |bundle: &OpenedArmored, digest_checked: bool, vta: &Maker| {
        let (said, refusal) = open(bundle, digest_checked, &vta.did);
        assert_eq!(refusal, None);
        said
    };
    let refuses = |what: &str, bundle: &OpenedArmored, digest_checked: bool, vta: &Maker| {
        let (said, refusal) = open(bundle, digest_checked, &vta.did);
        assert_eq!(said, "", "{what}: nothing of a refused bundle is shown");
        refusal.unwrap_or_else(|| panic!("{what}: not refused"))
    };
    let at = |said: &str, words: &str| {
        said.find(words)
            .unwrap_or_else(|| panic!("{words}: {said}"))
    };

    // All that can be checked is, and is said before what the bundle says of itself.
    let webvh = Maker::webvh().await;
    let own_key = {
        let vta = Maker::did_key();
        Maker {
            sealer: vta.issuer.clone(),
            ..vta
        }
    };
    for vta in [&webvh, &own_key] {
        let bundle = vta.bundle(&dir).await;
        let said = shows(&bundle, true, vta);
        for words in ["✓ VC verified", "✓ Producer's signature verified"] {
            assert!(at(&said, words) < at(&said, "Producer DID"), "{said}");
        }
        assert!(!said.contains("NOT "), "{said}");

        // Without the digest nothing is called verified.
        let said = shows(&bundle, false, vta);
        let first = at(&said, "Digest NOT checked");
        assert!(first < at(&said, "fit the pinned VTA DID"), "{said}");
        assert!(first < at(&said, "Producer DID"), "{said}");
        assert!(!said.contains('✓'), "{said}");
        assert!(!said.contains("nothing vouches"), "{said}");
        let old = said.contains("a key that the VTA has replaced since would pass");
        assert_eq!(old, vta.log.is_some(), "{said}");
    }

    // A signature that cannot be checked: only the digest vouches for the bundle.
    let did_key = Maker::did_key();
    let no_sealer = Maker::webvh_sealing_as("other-0").await;
    let another_name = Maker {
        sealer: webvh.issuer.clone(),
        ..webvh.clone()
    };
    let unsigned = Maker {
        proof: Proof::Unsigned,
        ..webvh.clone()
    };
    let not_checked = "Producer's signature NOT checked";
    for (vta, words) in [
        (&did_key, not_checked),
        (&no_sealer, not_checked),
        (&another_name, not_checked),
        (&unsigned, "holds no signature of its producer"),
    ] {
        let bundle = vta.bundle(&dir).await;
        let said = shows(&bundle, true, vta);
        assert!(at(&said, words) < at(&said, "✓ VC verified"), "{said}");
        assert!(said.contains("Only the digest vouches"), "{said}");
        assert!(!said.contains("✓ Producer"), "{said}");
        let refusal = refuses(words, &bundle, false, vta);
        assert!(refusal.contains("--expect-digest"), "{refusal}");
    }

    // A DID whose document cannot be checked offline. A did:scid signs as its did:webvh.
    let witnessed = Maker::webvh_witnessed().await;
    // Named by its last entry, and not well formed.
    let mut odd = webvh.clone();
    let log = odd.log.as_mut().unwrap();
    let at_last = log.trim_end().rfind('\n').map_or(0, |i| i + 1);
    let mut last: Value = serde_json::from_str(&log[at_last..]).unwrap();
    last["parameters"]["witness"] = json!({ "threshold": "1", "witnesses": [] });
    log.replace_range(at_last.., &last.to_string());
    let scid = Maker {
        did: "did:scid:vh:1:QmA?src=vta.example".into(),
        ..webvh.clone()
    };
    let web = Maker {
        did: "did:web:vta.example".into(),
        sealer: ("did:web:vta.example#key-1".into(), webvh.sealer.1),
        ..webvh.clone()
    };
    let offline = "cannot be checked offline";
    let proofs = "this DID has witnesses; their proofs are not in the bundle";
    for (vta, why) in [
        (&scid, offline),
        (&web, offline),
        (&witnessed, proofs),
        (&odd, proofs),
    ] {
        let bundle = vta.bundle(&dir).await;
        let said = shows(&bundle, true, vta);
        at(&said, "VC and producer's signature NOT verified");
        assert!(said.contains(why), "{said}");
        assert!(said.contains("Only the digest vouches"), "{said}");
        assert!(!said.contains('✓'), "{said}");
        let refusal = refuses("not checkable", &bundle, false, vta);
        assert!(refusal.contains(why), "{refusal}");
        assert!(refusal.contains("--expect-digest"), "{refusal}");
    }

    // Bundles of others, with the digest checked or not.
    for vta in [&webvh, &did_key] {
        for (what, bundle) in not_made_by(vta, &dir).await {
            refuses(what, &bundle, false, vta);
            // The digest vouches for a bundle whose signature cannot be checked.
            if vta.log.is_some() || what != "signed for another request" {
                refuses(what, &bundle, true, vta);
            }
        }
        let other = Maker {
            sealer: Maker::did_key().sealer,
            ..vta.clone()
        };
        let refusal = refuses("another producer", &other.bundle(&dir).await, true, vta);
        assert!(refusal.contains("is signed by did:key:"), "{refusal}");
        let refusal = refuses(
            "another VTA",
            &vta.bundle(&dir).await,
            true,
            &Maker::did_key(),
        );
        assert!(refusal.contains("is of the VTA"), "{refusal}");
    }
}
