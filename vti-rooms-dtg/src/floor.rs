//! Whether an epoch floor is the room's own decision.
//!
//! `EpochFloorAuthority` (`rooms/_shared/0.1`; `rooms/epoch/chain`, `rooms/keys/chain` and
//! `rooms/keys/backfill` 0.3). A floor makes a key holder discard keys for good, so it is
//! raised only on the room's own decision: the signed `rooms/epoch/prune` request that set
//! it, as the host received it. A host's word is not evidence — nothing maps a room to its
//! host, so any party can answer as one — and neither is a member relaying a number.
//!
//! This module holds the checks that need no resolver of the request's own signer: the
//! document is a prune of this room ([`read_prune`]), and its presentation's authority
//! chain confers `admin` at the room's scope on the request's issuer, every link valid at
//! the request's `issuedAt` ([`verify_admin_chain`]). The caller verifies the request's own
//! proof over the document as received, binds its signer to `issuer`, and — where it holds
//! the room's revocation list — checks no credential [`AdminChain::presented`] names is
//! withdrawn.

use std::time::SystemTime;

use dtg_credentials::authority::verify_chain;
use serde_json::Value;
use vti_common::error::AppError;
use vti_rooms::revocation::Presented;

use crate::VerificationKeys;

/// The Type URI prefix of every version of `rooms/epoch/prune`.
pub const PRUNE_TYPE_PREFIX: &str = "https://trusttasks.org/spec/rooms/epoch/prune/";

/// What the shape of a floor authority says, before anything about it is verified.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PruneClaim {
    /// The request's `issuer`: who claims to have pruned.
    pub issuer: String,
    /// The request's `issuedAt`: the instant the presentation must have been valid at.
    pub issued_at: SystemTime,
    /// The floor the prune establishes: `payload.beforeEpoch − 1` (`EpochFloor`, the
    /// off-by-one). Zero when the prune set none.
    pub floor: u32,
    /// The presentation's authority chain, leaf first.
    pub authority: Vec<String>,
}

/// Read `document` as a floor authority for `room_id`: a `rooms/epoch/prune` request
/// (`type` a version of it, `#request` or bare), whose `payload.roomId` is `room_id`, with an
/// `issuer`, an `issuedAt`, a `beforeEpoch` and a presentation carrying an authority chain.
/// Anything else establishes nothing; every refusal is [`AppError::Forbidden`].
pub fn read_prune(document: &Value, room_id: &str) -> Result<PruneClaim, AppError> {
    let refuse = |why: &str| AppError::Forbidden(format!("not a floor authority: {why}"));
    let type_uri = document["type"].as_str().unwrap_or_default();
    let type_uri = type_uri.strip_suffix("#request").unwrap_or(type_uri);
    if !type_uri.starts_with(PRUNE_TYPE_PREFIX) || type_uri.contains('#') {
        return Err(refuse("not a rooms/epoch/prune request"));
    }
    let payload = &document["payload"];
    if payload["roomId"].as_str() != Some(room_id) {
        return Err(refuse("a prune of another room"));
    }
    let issuer = document["issuer"]
        .as_str()
        .filter(|i| i.starts_with("did:"))
        .ok_or_else(|| refuse("no issuer"))?
        .to_string();
    let issued_at = document["issuedAt"]
        .as_str()
        .and_then(vti_rooms::clock::parse_rfc3339)
        .ok_or_else(|| refuse("no issuedAt"))?;
    let before_epoch = payload["beforeEpoch"]
        .as_u64()
        .and_then(|b| u32::try_from(b).ok())
        .ok_or_else(|| refuse("no beforeEpoch"))?;
    let authority: Vec<String> = payload["presentation"]["authority"]
        .as_array()
        .ok_or_else(|| refuse("no authority chain"))?
        .iter()
        .map(|l| l.as_str().map(str::to_string))
        .collect::<Option<_>>()
        .ok_or_else(|| refuse("an authority link that is not a string"))?;
    if authority.is_empty() || authority.len() > vti_rooms::profile::MAX_AUTHORITY_LINKS {
        return Err(refuse("an authority chain of the wrong length"));
    }
    Ok(PruneClaim {
        issuer,
        issued_at,
        floor: before_epoch.saturating_sub(1),
        authority,
    })
}

/// A verified admin chain: what a revocation list matches against it.
#[derive(Debug, Clone)]
pub struct AdminChain {
    /// Every link, leaf first, as a revocation list matches them.
    pub presented: Presented,
}

/// Verify `claim`'s authority chain as conferring `admin` at room `room_id`'s scope on
/// `claim.issuer`, the last link issued by the room, every link valid at
/// `claim.issued_at` — not at the moment of checking: a prune an admin made stays the room's
/// decision after the admin's grant lapses.
pub async fn verify_admin_chain(
    claim: &PruneClaim,
    room_id: &str,
    keys: &dyn VerificationKeys,
) -> Result<AdminChain, AppError> {
    let mut chain = Vec::with_capacity(claim.authority.len());
    for (index, encoded) in claim.authority.iter().enumerate() {
        chain.push(
            crate::open_credential(encoded, &format!("authority credential {index}"), keys)
                .await
                .map_err(|e| AppError::Forbidden(e.to_string()))?,
        );
    }
    verify_chain(
        &chain,
        room_id,
        room_id,
        "admin",
        &claim.issuer,
        claim.issued_at.into(),
    )
    .map_err(|e| {
        AppError::Forbidden(format!(
            "the prune's authority chain does not confer `admin` on `{}` in room `{room_id}` at \
             {}: {e}",
            claim.issuer,
            vti_rooms::clock::rfc3339(claim.issued_at)
        ))
    })?;
    Ok(AdminChain {
        presented: Presented {
            membership: None,
            authority: chain.iter().map(crate::credential_facts).collect(),
        },
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    const ROOM: &str = "did:key:zRoom";

    fn prune(room: &str, before: u64) -> Value {
        json!({
            "id": "urn:uuid:1",
            "type": "https://trusttasks.org/spec/rooms/epoch/prune/0.2",
            "issuer": "did:key:zAdmin",
            "issuedAt": "2026-12-02T00:00:00Z",
            "payload": {
                "roomId": room,
                "beforeEpoch": before,
                "presentation": { "membership": "m", "authority": ["a"] }
            }
        })
    }

    #[test]
    fn a_prune_of_this_room_reads_as_its_floor() {
        let claim = read_prune(&prune(ROOM, 4), ROOM).unwrap();
        assert_eq!(claim.floor, 3);
        assert_eq!(claim.issuer, "did:key:zAdmin");
    }

    #[test]
    fn another_rooms_prune_or_another_task_establishes_nothing() {
        assert!(read_prune(&prune("did:key:zOther", 4), ROOM).is_err());
        let mut other = prune(ROOM, 4);
        other["type"] = json!("https://trusttasks.org/spec/rooms/records/prune/0.2");
        assert!(read_prune(&other, ROOM).is_err());
        let mut response = prune(ROOM, 4);
        response["type"] = json!("https://trusttasks.org/spec/rooms/epoch/prune/0.2#response");
        assert!(read_prune(&response, ROOM).is_err());
        let mut bare = prune(ROOM, 4);
        bare["payload"]["presentation"]["authority"] = json!([]);
        assert!(read_prune(&bare, ROOM).is_err());
    }

    #[test]
    fn a_request_typed_hash_request_reads() {
        let mut d = prune(ROOM, 2);
        d["type"] = json!("https://trusttasks.org/spec/rooms/epoch/prune/0.2#request");
        assert_eq!(read_prune(&d, ROOM).unwrap().floor, 1);
    }
}

#[cfg(all(test, feature = "test-support"))]
mod chain_tests {
    use super::*;
    use crate::test_support::RoomFixture;
    use vti_common::auth::ProofPurpose;
    use vti_rooms::Visibility;

    /// `did:key` resolution: a key is its own document.
    struct DidKeys;

    #[async_trait::async_trait]
    impl VerificationKeys for DidKeys {
        async fn public_key(&self, vm: &str, _purpose: ProofPurpose) -> Result<Vec<u8>, AppError> {
            let did = vm.split('#').next().unwrap_or_default();
            let mb = did
                .strip_prefix("did:key:")
                .ok_or_else(|| AppError::NotFound(format!("not a did:key: {did}")))?;
            vta_sdk::did_key::decode_ed25519_public_key_multibase(mb)
                .map(|k| k.to_vec())
                .map_err(|e| AppError::NotFound(e.to_string()))
        }
    }

    fn prune_by(
        room_id: &str,
        issuer: &str,
        presentation: &vti_rooms::wire::AuthorityPresentation,
    ) -> Value {
        serde_json::json!({
            "id": "urn:uuid:prune",
            "type": "https://trusttasks.org/spec/rooms/epoch/prune/0.2",
            "issuer": issuer,
            "issuedAt": vti_rooms::clock::rfc3339(vti_rooms::clock::now()),
            "payload": {
                "roomId": room_id,
                "beforeEpoch": 4,
                "presentation": presentation,
            }
        })
    }

    /// The owner's chain confers `admin` at the room's scope: their prune is the room's
    /// decision, and sets the floor `beforeEpoch − 1`.
    #[tokio::test]
    async fn the_owners_prune_is_the_rooms_authority() {
        let f = RoomFixture::new(Visibility::Open).await;
        let doc = prune_by(&f.room.room_id, &f.owner.did, &f.as_owner());
        let claim = read_prune(&doc, &f.room.room_id).unwrap();
        assert_eq!(claim.floor, 3);
        let chain = verify_admin_chain(&claim, &f.room.room_id, &DidKeys)
            .await
            .expect("the owner's chain confers admin");
        assert!(!chain.presented.authority.is_empty());
    }

    /// The agent's chain confers `read` only: their prune establishes nothing, and neither
    /// does a chain presented by somebody it was not granted to.
    #[tokio::test]
    async fn a_chain_without_admin_or_for_another_party_establishes_nothing() {
        let f = RoomFixture::new(Visibility::Open).await;
        let agent = prune_by(&f.room.room_id, &f.agent.did, &f.as_agent());
        let claim = read_prune(&agent, &f.room.room_id).unwrap();
        assert!(
            verify_admin_chain(&claim, &f.room.room_id, &DidKeys)
                .await
                .is_err()
        );

        let lifted = prune_by(&f.room.room_id, &f.agent.did, &f.as_owner());
        let claim = read_prune(&lifted, &f.room.room_id).unwrap();
        assert!(
            verify_admin_chain(&claim, &f.room.room_id, &DidKeys)
                .await
                .is_err(),
            "the owner's chain names the owner, not whoever relays it"
        );
    }

    /// Another room's admin is no admin here: the chain must be rooted in this room.
    #[tokio::test]
    async fn another_rooms_admin_establishes_nothing_here() {
        let here = RoomFixture::new(Visibility::Open).await;
        let there = RoomFixture::new(Visibility::Open).await;
        let doc = prune_by(&here.room.room_id, &there.owner.did, &there.as_owner());
        let claim = read_prune(&doc, &here.room.room_id).unwrap();
        assert!(
            verify_admin_chain(&claim, &here.room.room_id, &DidKeys)
                .await
                .is_err()
        );
    }
}
