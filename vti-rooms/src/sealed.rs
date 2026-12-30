//! Sealing and opening records on the `attributed` and `private` tiers.
//!
//! This is where the MLS group layer and the room's task surface meet: a record is sealed
//! under the key [`super::mls::RoomGroup::storage_key`] derives for the current epoch, and
//! the host stores ciphertext it cannot read.
//!
//! # The binding is the interesting part
//!
//! Each record's AEAD associated data commits to `roomId | key | version | epoch`. A host
//! that relocates a sealed record — to another key, another version, another epoch, or
//! another room — produces an authentication failure rather than a readable record. It holds
//! every byte and still cannot move one, which is the property that makes an untrusted host
//! tolerable.
//!
//! This is the same class of defence `vti_common::store::encryption` already applies to
//! keyspace values by binding them to their `(keyspace, key)` location. Repeating it here is
//! deliberate: the reasoning was paid for once and should not have to be rediscovered.
//!
//! # Version is bound before it is known
//!
//! A record's version is assigned by the host, from the room's counter — so a writer does
//! not know it at sealing time. [`SealedRoom::seal_record`] therefore takes the version the
//! writer *intends*, and a caller that lets the host assign a different one will find the
//! record does not open. That is the correct failure: silently accepting whatever version
//! came back would mean the binding commits to nothing.
//!
//! The practical shape is create-only writes (`expected_version: Some(0)`) or a read of the
//! current version before a rewrite — both of which the task surface already supports.
//!
//! # What is deliberately not sealed
//!
//! The record's key, version and epoch travel in the clear: the host needs them to store and
//! serve the right ciphertext. Keys must therefore be **opaque** on these tiers — a key
//! reading `decision/acquire-northwind` defeats the encryption sitting beside it.
//! [`SealedRoom::opaque_key`] mints one.

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD as B64;
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{ChaCha20Poly1305, Key, Nonce};

use openmls::prelude::LeafNodeIndex;

use crate::error::RoomKeyError;
use crate::mls::{MembershipChange, RoomGroup};
use crate::retention::{self, EpochKeyChain};
use crate::wire::{EpochLink, SealedContent};

/// A room whose records are sealed, and the group state that seals them.
///
/// Holds the room's identifier and its [`RoomGroup`] — nothing about *credentials*. That
/// separation is deliberate and it is the reason this type moved out of the client: the
/// credentials a caller presents travel to the host on every request, and the keys never
/// travel anywhere. Pairing them in one struct made a client the only place a room could be
/// opened, which is wrong the moment a VTA has to open one on an agent's behalf.
///
/// The identifier is here because it is bound into every record's associated data, not
/// because this type does anything with it.
pub struct SealedRoom {
    room_id: String,
    group: RoomGroup,
    chain: EpochKeyChain,
}

impl SealedRoom {
    /// Pair a room identifier with its group.
    ///
    /// The chain is anchored at the group's current epoch and holds no links, so this room
    /// opens records from the current epoch only. Feed it [`SealedRoom::add_links`] to reach
    /// the room's history — see [`crate::retention`] for why history needs feeding.
    pub fn new(room_id: impl Into<String>, group: RoomGroup) -> Self {
        let room_id = room_id.into();
        Self {
            chain: EpochKeyChain::new(&room_id),
            room_id,
            group,
        }
    }

    /// Point the chain at the group's current epoch and key.
    ///
    /// Called before every resolution rather than once at construction. The group is the
    /// authority on which epoch this member is at, so asking it each time is what makes the
    /// two impossible to disagree — and it lets a failed exporter surface as the group error
    /// it is, rather than as a record that mysteriously did not open.
    fn reanchor(&mut self) -> Result<(), RoomKeyError> {
        let epoch = self.room_epoch();
        let key = self.group.storage_key()?;
        self.chain.reanchor(epoch, key);
        Ok(())
    }

    /// Add the epoch links a host or an owner served, extending how far back this room
    /// can read.
    ///
    /// Idempotent and order-independent.
    pub fn add_links(&mut self, links: impl IntoIterator<Item = EpochLink>) {
        self.chain.add_links(links);
    }

    /// Every epoch link this room holds, ascending.
    ///
    /// What an owner hands a joining member so they can read what was already there, and
    /// what a host stores on their behalf. Ciphertext: a party holding no epoch key learns
    /// nothing from them.
    pub fn links(&self) -> Vec<EpochLink> {
        self.chain.links()
    }

    /// Apply the room's epoch floor ([`EpochKeyChain::apply_floor`]): forget every rung
    /// numbered at or below it and every key below it, and never derive there again.
    /// Monotonic; returns whether the floor rose.
    pub fn apply_epoch_floor(&mut self, floor: u32) -> bool {
        self.chain.apply_floor(floor)
    }

    /// The epoch floor this room's chain holds, `0` when none has been learnt.
    pub fn epoch_floor(&self) -> u32 {
        self.chain.floor()
    }

    /// The earliest epoch this room can currently open.
    ///
    /// Worth surfacing to a member: on a chained room it should be 1, and anything else
    /// means either links that have not been delivered or history that was deliberately
    /// severed.
    pub fn earliest_readable_epoch(&mut self) -> Result<u32, RoomKeyError> {
        self.reanchor()?;
        Ok(self.chain.earliest_reachable())
    }

    /// The room these keys are for.
    pub fn room_id(&self) -> &str {
        &self.room_id
    }

    /// The group, for membership changes and epoch anchoring.
    pub fn group(&self) -> &RoomGroup {
        &self.group
    }

    /// Add a member from the KeyPackage bytes they sent, keeping the chain intact.
    ///
    /// # Why this exists instead of a `group_mut()`
    ///
    /// Handing out `&mut RoomGroup` let a caller advance the epoch behind the chain's back.
    /// Nothing failed at the time: the group moved on, the chain stayed anchored at the old
    /// epoch with the old key, and the room silently lost the ability to read everything
    /// written before the change — the exact defect the chain exists to fix, reintroduced
    /// one call site at a time. There is no accessor because there is no safe one.
    pub fn add_member(
        &mut self,
        key_package: &[u8],
    ) -> Result<(MembershipChange, Option<EpochLink>), RoomKeyError> {
        let outgoing = self.group.storage_key()?;
        let change = self.group.add_member_from_bytes(key_package)?;
        let link = self.mint_link(outgoing)?;
        self.chain.add_links(link.clone());
        Ok((change, link))
    }

    /// Remove a member and commit, keeping the chain intact.
    ///
    /// Forward-only: the removed member reads nothing sealed after this, and every member
    /// who remains still reads everything sealed before it.
    pub fn remove_member(
        &mut self,
        index: LeafNodeIndex,
    ) -> Result<(MembershipChange, Option<EpochLink>), RoomKeyError> {
        let outgoing = self.group.storage_key()?;
        let change = self.group.remove_member(index)?;
        let link = self.mint_link(outgoing)?;
        self.chain.add_links(link.clone());
        Ok((change, link))
    }

    /// Renew the room — advance its epoch with a commit that changes no membership — keeping
    /// the chain intact.
    ///
    /// `rooms/owner/group/renew/0.2` item 2: the committer updates its own leaf
    /// ([`RoomGroup::self_update`]), and the outgoing epoch's storage key is sealed under the
    /// incoming one, so every member who applies the commit still reads everything sealed
    /// before it. Nobody joins and nobody leaves; the Welcome is always `None`.
    ///
    /// Like its two siblings this advances `self`. A caller that must not move its live
    /// group until a host accepts (remote first) renews a copy restored from a snapshot.
    pub fn renew(&mut self) -> Result<(MembershipChange, Option<EpochLink>), RoomKeyError> {
        let outgoing = self.group.storage_key()?;
        let change = self.group.self_update()?;
        let link = self.mint_link(outgoing)?;
        self.chain.add_links(link.clone());
        Ok((change, link))
    }

    /// Apply a commit another member produced, keeping the chain intact.
    ///
    /// Returns the room epoch after the commit.
    pub fn apply_commit(
        &mut self,
        commit: &[u8],
    ) -> Result<(u32, Option<EpochLink>), RoomKeyError> {
        let outgoing = self.group.storage_key()?;
        let mls_epoch = self.group.apply_commit(commit)?;
        let link = self.mint_link(outgoing)?;
        self.chain.add_links(link.clone());
        let epoch = u32::try_from(mls_epoch + 1)
            .map_err(|_| RoomKeyError::Group(format!("epoch {mls_epoch} exceeds u32")))?;
        Ok((epoch, link))
    }

    /// Seal the outgoing epoch's storage key under the incoming one, bound to this room.
    ///
    /// Called immediately after a merge, while the group is at the new epoch and `outgoing`
    /// still holds the old key — the only moment any party knows both.
    ///
    /// **This lives here rather than on [`RoomGroup`] because a rung is bound to its room.**
    /// `roomId` is in the associated data for the same reason it is in a record's
    /// (`rooms/epoch/chain/0.1`, and `SealedRecord` before it): a rung served under the
    /// wrong room must fail to open rather than rely on two rooms happening to derive
    /// different keys. The group does not know which room it is for, and should not.
    fn mint_link(
        &self,
        outgoing: retention::StorageKey,
    ) -> Result<Option<EpochLink>, RoomKeyError> {
        let epoch = self.room_epoch();
        if epoch < 2 {
            return Ok(None);
        }
        Ok(Some(retention::seal_link(
            &self.room_id,
            epoch,
            &self.group.storage_key()?,
            &outgoing,
        )?))
    }

    /// The room's current epoch, as the host records it.
    ///
    /// MLS epochs start at 0 and the room's start at 1, so this is the MLS epoch plus one.
    /// Kept in one place rather than at each call site: an off-by-one here would seal
    /// records under an epoch the host rejects, and the failure would look like a key
    /// problem rather than an arithmetic one.
    pub fn room_epoch(&self) -> u32 {
        (self.group.epoch() + 1) as u32
    }

    /// A random, opaque record key.
    ///
    /// Sealed tiers require these: a descriptive key is readable by the host and defeats the
    /// encryption beside it. Structured naming belongs *inside* the sealed body.
    pub fn opaque_key() -> String {
        let mut bytes = [0u8; 16];
        getrandom::fill(&mut bytes).expect("OS randomness unavailable");
        B64.encode(bytes)
    }

    /// Seal `plaintext` for `key` at `version`.
    ///
    /// `version` is the version the writer intends the record to take — see the module docs
    /// on why it is bound before the host assigns it.
    pub fn seal_record(
        &self,
        key: &str,
        version: u64,
        plaintext: &[u8],
    ) -> Result<SealedContent, RoomKeyError> {
        let epoch = self.room_epoch();
        let storage_key = self.group.storage_key()?;
        let aad = associated_data(&self.room_id, key, version, epoch);

        let cipher = ChaCha20Poly1305::new(&Key::from(storage_key));
        let mut nonce_bytes = [0u8; 12];
        getrandom::fill(&mut nonce_bytes).expect("OS randomness unavailable");

        let ciphertext = cipher
            .encrypt(
                &Nonce::from(nonce_bytes),
                Payload {
                    msg: plaintext,
                    aad: &aad,
                },
            )
            .map_err(|e| RoomKeyError::Seal(format!("seal record: {e}")))?;

        Ok(SealedContent {
            ciphertext: B64.encode(ciphertext),
            nonce: B64.encode(nonce_bytes),
            epoch,
            version: None,
        })
    }

    /// Open a record the host returned.
    ///
    /// Fails rather than returning wrong bytes if the record was relocated, if the epoch was
    /// relabelled, or if the key for that epoch is not one this member can reach.
    ///
    /// # The epoch is resolved, not assumed
    ///
    /// The key is the one for **the record's own epoch**, walked out of the chain — not the
    /// group's current key. Assuming the current one is what made a room unreadable to
    /// everybody the moment any member was added or removed: a record sealed at epoch 3 was
    /// being opened with epoch 4's key, which is a wrong key rather than a missing one, so
    /// it failed as `DidNotOpen` and read like corruption.
    ///
    /// `&mut self` because resolving walks the chain and memoises what it derives. Opening a
    /// room's history is one walk, not one per record.
    pub fn open_record(
        &mut self,
        key: &str,
        version: u64,
        sealed: &SealedContent,
    ) -> Result<Vec<u8>, RoomKeyError> {
        self.sealed_body(key, sealed)?.open_at(version)
    }

    /// `sealed` with the key of its epoch, ready to be opened at any version.
    ///
    /// For a body whose version is not known, where several are tried: the epoch's key is
    /// walked out of the chain, and the ciphertext decoded, once. What it returns borrows
    /// nothing, so the attempts can be made on another thread. Fails as
    /// [`Self::open_record`] does, except for a body that does not open.
    pub fn sealed_body(
        &mut self,
        key: &str,
        sealed: &SealedContent,
    ) -> Result<SealedBody, RoomKeyError> {
        self.reanchor()?;
        let storage_key = self.chain.key_for(sealed.epoch)?;
        let ciphertext = B64
            .decode(&sealed.ciphertext)
            .map_err(|e| RoomKeyError::Seal(format!("decode ciphertext: {e}")))?;
        let nonce = B64
            .decode(&sealed.nonce)
            .map_err(|e| RoomKeyError::Seal(format!("decode nonce: {e}")))?;
        let nonce = <[u8; 12]>::try_from(nonce.as_slice()).map_err(|_| {
            RoomKeyError::Seal(format!("nonce is {} bytes, expected 12", nonce.len()))
        })?;
        Ok(SealedBody {
            cipher: ChaCha20Poly1305::new(&Key::from(storage_key)),
            nonce: Nonce::from(nonce),
            ciphertext,
            room_id: self.room_id.clone(),
            key: key.to_string(),
            epoch: sealed.epoch,
        })
    }

    /// The key for a file about to be sealed, and the epoch it derives from: always the
    /// current one, exactly as a record is sealed.
    pub fn file_key_for_seal(
        &self,
        file_id: &crate::files::FileId,
    ) -> Result<(crate::files::FileKey, u32), RoomKeyError> {
        let epoch = self.room_epoch();
        let storage_key = self.group.storage_key()?;
        Ok((
            crate::files::derive_file_key(&storage_key, &self.room_id, file_id, u64::from(epoch)),
            epoch,
        ))
    }

    /// The key for a file sealed under `epoch`, walked out of the chain as a record's is.
    ///
    /// Fails with [`RoomKeyError::EpochAhead`] or [`RoomKeyError::EpochUnreachable`] for an
    /// epoch this holder cannot reach — the same two answers `open_record` gives.
    pub fn file_key_for_open(
        &mut self,
        file_id: &crate::files::FileId,
        epoch: u32,
    ) -> Result<crate::files::FileKey, RoomKeyError> {
        self.reanchor()?;
        let storage_key = self.chain.key_for(epoch)?;
        Ok(crate::files::derive_file_key(
            &storage_key,
            &self.room_id,
            file_id,
            u64::from(epoch),
        ))
    }

    /// Where the room's profile written under the **current** epoch is stored, and that
    /// epoch — what a writer seals a profile for (`rooms/keys/profile/write`).
    pub fn profile_key_for_seal(&self) -> Result<(String, u32), RoomKeyError> {
        let epoch = self.room_epoch();
        let storage_key = self.group.storage_key()?;
        Ok((
            crate::profile::derive_profile_key(&storage_key, &self.room_id, u64::from(epoch)),
            epoch,
        ))
    }

    /// Where the room's profile written under `epoch` is stored, walked out of the chain as
    /// a record's key is — what a reader looks at, epoch by epoch, from the current one down
    /// (`rooms/keys/profile/read`). Fails as [`Self::open_record`] does for an epoch this
    /// holder cannot reach.
    pub fn profile_key_for_open(&mut self, epoch: u32) -> Result<String, RoomKeyError> {
        self.reanchor()?;
        let storage_key = self.chain.key_for(epoch)?;
        Ok(crate::profile::derive_profile_key(
            &storage_key,
            &self.room_id,
            u64::from(epoch),
        ))
    }

    /// The value to anchor in the room's witnessed DID log for this epoch.
    ///
    /// A host that forks the group shows different members different commit sequences.
    /// Comparing this against the anchored value is how a member finds out.
    pub fn epoch_anchor(&self) -> Vec<u8> {
        self.group.epoch_authenticator()
    }
}

/// A sealed body and the key of the epoch it was sealed under ([`SealedRoom::sealed_body`]).
/// Holds that key, so it has no `Debug` and is not for keeping.
pub struct SealedBody {
    cipher: ChaCha20Poly1305,
    nonce: Nonce,
    ciphertext: Vec<u8>,
    room_id: String,
    key: String,
    epoch: u32,
}

impl SealedBody {
    /// The body, if it was sealed at `version`; [`RoomKeyError::DidNotOpen`] if not.
    pub fn open_at(&self, version: u64) -> Result<Vec<u8>, RoomKeyError> {
        self.cipher
            .decrypt(
                &self.nonce,
                Payload {
                    msg: &self.ciphertext,
                    aad: &associated_data(&self.room_id, &self.key, version, self.epoch),
                },
            )
            .map_err(|_| RoomKeyError::DidNotOpen)
    }

    /// The version the body says it was sealed at, when it names a whole location: a
    /// `roomId`, a `key` and a `version`, as every signed record body does.
    ///
    /// **A hint, not an answer.** Nothing is authenticated here: whoever chose the
    /// ciphertext chose this number. The body is only what [`Self::open_at`] returns for
    /// it, which fails for a number that is not true. Nothing else of what was read leaves
    /// this function.
    #[must_use]
    pub fn named_version(&self) -> Option<u64> {
        #[derive(serde::Deserialize)]
        struct Named {
            #[serde(rename = "roomId")]
            _room_id: String,
            #[serde(rename = "key")]
            _key: String,
            version: u64,
        }
        let sealed_len = self.ciphertext.len().checked_sub(16)?;
        // The cipher is a key stream XORed onto the text, so applying it again takes it
        // off. The tag this makes is dropped with the buffer: it would authenticate a
        // forged body.
        let text = self
            .cipher
            .encrypt(&self.nonce, &self.ciphertext[..sealed_len])
            .ok()?;
        let named: Named = serde_json::from_slice(&text[..sealed_len]).ok()?;
        Some(named.version)
    }

    /// Bytes of ciphertext: what one attempt has to read.
    #[must_use]
    pub fn ciphertext_len(&self) -> usize {
        self.ciphertext.len()
    }
}

/// `roomId | key | version | epoch`, the associated data a record is bound to.
///
/// Length-prefix-free but unambiguous by construction: `|` cannot appear in a base64url key
/// or in the decimal fields, and `roomId` is a DID. If any of those ever stops holding, this
/// needs length prefixes — the failure mode otherwise is two different records producing the
/// same associated data, which is exactly what the binding exists to prevent.
fn associated_data(room_id: &str, key: &str, version: u64, epoch: u32) -> Vec<u8> {
    format!("{room_id}|{key}|{version}|{epoch}").into_bytes()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn room(did: &str) -> SealedRoom {
        let group = RoomGroup::create("did:key:zAlice").expect("group");
        SealedRoom::new(did, group)
    }

    /// A signed body names where it was sealed, so its version is read off it and then
    /// proven, whatever version the host serves. A body that names none, or is not the
    /// room's, gives none; a name that is not true opens nothing.
    #[test]
    fn a_body_that_names_its_version_is_opened_there() {
        let mut r = room("did:webvh:zRoom");
        let text = br#"{"roomId":"did:webvh:zRoom","key":"k1","version":7,"author":"did:key:zA"}"#;
        let sealed = r.seal_record("k1", 7, text).expect("seal");
        let body = r.sealed_body("k1", &sealed).expect("body");
        assert_eq!(body.named_version(), Some(7));
        assert_eq!(body.open_at(7).expect("opens"), text);

        let lies = r.seal_record("k1", 8, text).expect("seal");
        let body = r.sealed_body("k1", &lies).expect("body");
        assert_eq!(body.named_version(), Some(7));
        assert!(matches!(body.open_at(7), Err(RoomKeyError::DidNotOpen)));

        for text in [&b""[..], b"text", br#"{"version":7}"#] {
            let sealed = r.seal_record("k1", 7, text).expect("seal");
            let body = r.sealed_body("k1", &sealed).expect("body");
            assert_eq!(body.named_version(), None);
        }
        let short = SealedContent {
            ciphertext: B64.encode([0; 15]),
            ..sealed
        };
        let body = r.sealed_body("k1", &short).expect("body");
        assert_eq!(body.named_version(), None);
    }

    /// The profile's location for an epoch is the same whether it is computed to write
    /// (at that epoch) or to read (walked back to it from a later one), and it moves with
    /// every epoch.
    #[test]
    fn the_profile_location_is_the_same_to_writer_and_later_reader() {
        let mut r = room("did:webvh:zRoom");
        let (at_1, epoch) = r.profile_key_for_seal().expect("location");
        assert_eq!(epoch, 1);
        assert_eq!(r.profile_key_for_open(1).expect("same epoch"), at_1);

        r.renew().expect("advance");
        let (at_2, epoch) = r.profile_key_for_seal().expect("location");
        assert_eq!(epoch, 2);
        assert_ne!(at_1, at_2, "one record per epoch, at a different key");
        assert_eq!(
            r.profile_key_for_open(1)
                .expect("walked back through the chain"),
            at_1
        );
    }

    #[test]
    fn a_record_round_trips_under_the_group_key() {
        let mut r = room("did:webvh:zRoom");
        let sealed = r.seal_record("k1", 1, b"a decision").expect("seal");
        let opened = r.open_record("k1", 1, &sealed).expect("open");
        assert_eq!(opened, b"a decision");
    }

    /// The property that makes an untrusted host tolerable: it holds every byte and still
    /// cannot move one.
    #[test]
    fn a_relocated_record_does_not_open() {
        let mut r = room("did:webvh:zRoom");
        let sealed = r.seal_record("k1", 1, b"a decision").expect("seal");

        assert!(
            r.open_record("k2", 1, &sealed).is_err(),
            "moving a record to another key must fail"
        );
        assert!(
            r.open_record("k1", 2, &sealed).is_err(),
            "moving it to another version must fail"
        );

        let mut relabelled = sealed.clone();
        relabelled.epoch += 1;
        assert!(
            r.open_record("k1", 1, &relabelled).is_err(),
            "relabelling the epoch must fail authentication, not decrypt wrongly"
        );

        let mut moved = SealedRoom::new(
            "did:webvh:zOther",
            RoomGroup::create("did:key:zAlice").unwrap(),
        );
        assert!(
            moved.open_record("k1", 1, &sealed).is_err(),
            "moving it to another room must fail"
        );
    }

    #[test]
    fn a_non_member_cannot_open_a_record() {
        let r = room("did:webvh:zRoom");
        let sealed = r.seal_record("k1", 1, b"members only").expect("seal");

        // A different group is a different key, however identical everything else looks.
        let mut outsider = SealedRoom::new(
            "did:webvh:zRoom",
            RoomGroup::create("did:key:zMallory").unwrap(),
        );
        assert!(outsider.open_record("k1", 1, &sealed).is_err());
    }

    #[test]
    fn the_room_epoch_is_the_mls_epoch_plus_one() {
        let r = room("did:webvh:zRoom");
        assert_eq!(r.group().epoch(), 0, "MLS starts at 0");
        assert_eq!(r.room_epoch(), 1, "the room's first epoch is 1");
    }

    #[test]
    fn opaque_keys_are_random_and_carry_no_meaning() {
        let a = SealedRoom::opaque_key();
        let b = SealedRoom::opaque_key();
        assert_ne!(a, b);
        assert!(
            !a.contains('/'),
            "url-safe, so it needs no escaping in a payload"
        );
    }

    /// A file sealed now opens through the chain later, after the group has moved on.
    #[test]
    fn a_file_key_survives_a_membership_change() {
        use crate::files::{Padding, open_file, seal_file};
        let mut r = room("did:webvh:zRoom");
        let id = [5u8; 32];
        let (k, epoch) = r.file_key_for_seal(&id).unwrap();
        let s = seal_file(
            &k,
            crate::files::FileBinding {
                room_id: "did:webvh:zRoom".into(),
                file_id: id,
                epoch: u64::from(epoch),
                segment_size: crate::files::MIN_SEGMENT_SIZE,
            },
            "f",
            None,
            b"a file",
            Padding::None,
        )
        .unwrap();

        let (_bob, kp) = crate::mls::IdentitySnapshot::mint("did:key:zBob").unwrap();
        r.add_member(&kp).unwrap();
        assert_eq!(r.room_epoch(), 2);

        let k_open = r.file_key_for_open(&id, epoch).unwrap();
        assert_eq!(k_open, k);
        assert_eq!(
            open_file(&k_open, "did:webvh:zRoom", &s.file, &s.blob, &s.chunks).unwrap(),
            b"a file"
        );
        assert!(matches!(
            r.file_key_for_open(&id, 3),
            Err(RoomKeyError::EpochAhead { .. })
        ));
    }

    /// A renewal advances the epoch without changing who is in the room: a member who
    /// applies its commit reads what is sealed after it, and what was sealed before still
    /// opens through the link.
    #[test]
    fn a_renewal_advances_the_epoch_and_keeps_history_and_membership() {
        let mut owner = room("did:webvh:zRoom");
        let (bob_id, kp) = crate::mls::IdentitySnapshot::mint("did:key:zBob").unwrap();
        let (change, _) = owner.add_member(&kp).unwrap();
        let mut bob = SealedRoom::new(
            "did:webvh:zRoom",
            RoomGroup::join_from_identity(&bob_id, &change.welcome.unwrap()).unwrap(),
        );
        assert_eq!(bob.room_epoch(), 2);
        let before = owner.seal_record("k1", 1, b"before").unwrap();

        let (renewal, link) = owner.renew().unwrap();
        assert!(renewal.welcome.is_none(), "nobody to welcome");
        assert!(link.is_some(), "the outgoing key is linked");
        assert_eq!(owner.room_epoch(), 3);
        assert_eq!(owner.group().member_count(), 2, "membership unchanged");

        let (epoch, _) = bob.apply_commit(&renewal.commit).unwrap();
        assert_eq!(epoch, 3);
        let after = owner.seal_record("k2", 1, b"after").unwrap();
        assert_eq!(after.epoch, 3);
        assert_eq!(bob.open_record("k2", 1, &after).unwrap(), b"after");
        assert_eq!(bob.open_record("k1", 1, &before).unwrap(), b"before");
        assert_eq!(owner.open_record("k1", 1, &before).unwrap(), b"before");
    }

    /// Sealing twice must not reuse a nonce, or the AEAD's guarantee is gone.
    #[test]
    fn sealing_the_same_plaintext_twice_uses_a_fresh_nonce() {
        let mut r = room("did:webvh:zRoom");
        let a = r.seal_record("k1", 1, b"same").expect("seal");
        let b = r.seal_record("k1", 1, b"same").expect("seal again");
        assert_ne!(a.nonce, b.nonce, "a reused nonce breaks ChaCha20-Poly1305");
        assert_ne!(a.ciphertext, b.ciphertext);
        // Both still open.
        assert_eq!(r.open_record("k1", 1, &a).unwrap(), b"same");
        assert_eq!(r.open_record("k1", 1, &b).unwrap(), b"same");
    }
}
