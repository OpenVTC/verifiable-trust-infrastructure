//! Room-oracle Trust Task client methods (`spec/rooms/keys/{present,open,seal,file-key}`).
//!
//! The two calls a member's own VTA answers about a data room, and the reason a
//! client never holds room credentials or room keys:
//!
//! - [`VtaClient::room_present`] asks the VTA to mint a **presentation** for one
//!   operation — attenuated from the member's own authority, one action, bound
//!   to the caller, four hours ([`VtaClient::room_present_v0_3`] can ask for an
//!   earlier end and name the grant it acts under). The presentation goes to the room's host; the
//!   credentials it was derived from never leave the VTA.
//! - [`VtaClient::room_open`] hands the VTA a sealed record and gets the
//!   plaintext back. The group key stays inside.
//!
//! Both are gated on their own capability (`roomPresent` / `roomOpen`) plus
//! access to the context holding the principal's key. Neither is `Sign`: an
//! agent that may ask for a scoped presentation is not thereby an agent that
//! may sign anything at all with its principal's key.
//!
//! # What this module deliberately does not do
//!
//! Talk to the room's **host**. These are calls to *your* VTA. Posting the
//! resulting presentation to whoever stores the room is a different transport
//! to a different party, and keeping the two apart is what stops a client
//! quietly sending its principal's credentials somewhere they were not minted
//! for.

use serde_json::{Value, json};

use super::VtaClient;
use crate::error::VtaError;
use crate::trust_tasks;

/// Round-trip timeout (seconds) for the room-oracle tasks.
///
/// Both are local work on the VTA — a credential attenuation and a symmetric
/// decrypt — so they are quick, and a long timeout would only mask a VTA that
/// has stopped answering.
const ROOM_TT_TIMEOUT: u64 = 30;

impl VtaClient {
    /// `rooms/keys/present` — mint a presentation for **one** operation.
    ///
    /// `action` is a single room verb (`read`, `write`, `curate`, `admin`);
    /// there is no "everything" value, deliberately.
    ///
    /// **There is nothing to say about who may present it.** The VTA grants the
    /// minted leaf to the caller it authenticated, and a host refuses a chain
    /// whose leaf grants to anyone else — so a presentation minted for this
    /// client is worthless to anybody who captures it, and a parameter naming a
    /// different party would only be a way to get that wrong. There is likewise
    /// nothing to say about the host: the chain is bound to a *room*, which is
    /// what lets a room have more than one host, and binding the *request* to
    /// its destination is the `recipient` member of the document that carries
    /// this, per SPEC.md §4.8.2.
    ///
    /// The reply carries `presentation` (send this to the host) and
    /// `expiresAt`. A request for more than the principal holds fails at the
    /// VTA, in the credential library, rather than producing a presentation the
    /// host will later refuse.
    pub async fn room_present(&self, room_id: &str, action: &str) -> Result<Value, VtaError> {
        let payload = json!({
            "roomId": room_id,
            "action": action,
        });
        self.dispatch_trust_task(
            trust_tasks::TASK_ROOMS_KEYS_PRESENT_0_2,
            payload,
            ROOM_TT_TIMEOUT,
        )
        .await
    }

    /// `rooms/keys/present/0.3` — [`VtaClient::room_present`], optionally asking for a
    /// leaf that ends **earlier** and naming the grant the caller acts under.
    ///
    /// - `valid_until` (RFC 3339): the VTA ends the leaf at the earliest of it, this
    ///   caller's entry's end time for the room, the entry's leaf-lifetime cap and four
    ///   hours. A later value changes nothing; one at or before the VTA's current time is
    ///   refused with `malformedRequest` and nothing is minted.
    /// - `grant_id`: 1 to 128 printable ASCII characters, no whitespace. The VTA records it
    ///   in its audit row of the mint, as an opaque string, and nowhere else: it decides
    ///   nothing and is never placed in the presentation. Make it random — never personal
    ///   data.
    ///
    /// Never falls back to 0.2: a VTA that only serves 0.2 would ignore the earlier end.
    /// Even from a 0.3 VTA, a caller that relies on the narrowing checks the returned
    /// `expiresAt` against what it asked for (*An oracle that does not narrow*).
    pub async fn room_present_v0_3(
        &self,
        room_id: &str,
        action: &str,
        valid_until: Option<&str>,
        grant_id: Option<&str>,
    ) -> Result<Value, VtaError> {
        use vti_specs::rooms::keys::present::v0_3::Payload;
        let mut payload = json!({
            "roomId": room_id,
            "action": action,
        });
        if let Some(until) = valid_until {
            payload["validUntil"] = Value::String(until.to_string());
        }
        if let Some(grant_id) = grant_id {
            payload["grantId"] = Value::String(grant_id.to_string());
        }
        // Checked against the generated type before it leaves: a malformed end or grant
        // identifier is the caller's to fix, not a round trip's.
        let payload: Payload = serde_json::from_value(payload)
            .map_err(|e| VtaError::Validation(format!("rooms/keys/present request: {e}")))?;
        self.dispatch_trust_task(
            trust_tasks::TASK_ROOMS_KEYS_PRESENT_0_3,
            serde_json::to_value(payload)?,
            ROOM_TT_TIMEOUT,
        )
        .await
    }

    /// `rooms/keys/open/0.2` — decrypt one sealed record.
    ///
    /// `version` and the sealed triple must be exactly what the host returned:
    /// the record's AEAD is bound to `roomId | key | version | epoch`, so a
    /// value adjusted in transit does not open. The reply carries `plaintext`
    /// as base64url.
    ///
    /// **An `unknownEpoch` refusal says why in `details.reason`**, and the caller acts on
    /// that, never on the message: `notDelivered` — a commit has not reached the VTA;
    /// deliver it and retry; `beyondChain` — the retained chain does not reach back to the
    /// record's epoch (`details.earliestEpoch`); `removed` — the member was removed at
    /// `details.removedAtEpoch`, and nothing will ever open the record here, so do not
    /// retry.
    pub async fn room_open(
        &self,
        room_id: &str,
        key: &str,
        version: u64,
        ciphertext: &str,
        nonce: &str,
        epoch: u32,
    ) -> Result<Value, VtaError> {
        let payload = json!({
            "roomId": room_id,
            "key": key,
            "version": version,
            "sealed": {
                "ciphertext": ciphertext,
                "nonce": nonce,
                "epoch": epoch,
            },
        });
        self.dispatch_trust_task(
            trust_tasks::TASK_ROOMS_KEYS_OPEN_0_2,
            payload,
            ROOM_TT_TIMEOUT,
        )
        .await
    }

    /// `rooms/keys/seal/0.2` — seal one record body under the room's current
    /// epoch, ready for `rooms/records/put`.
    ///
    /// `plaintext` is the body to seal: on a sealed tier, a `SealedRecordBody`
    /// the writer has already signed. The VTA seals what it is given and signs
    /// nothing; attributing a record is the writer's act.
    ///
    /// `version` is the version the record is **meant** to take, bound into the
    /// associated data. The host assigns versions from a room-wide counter, so
    /// a put that lands at another version does not open; the writer re-seals
    /// at the version the host reports and writes again.
    #[allow(deprecated)] // seal/0.3 is served beside it; this SDK moves to it in a later PR
    pub async fn room_seal(
        &self,
        room_id: &str,
        key: &str,
        version: u64,
        plaintext: &[u8],
    ) -> Result<vti_specs::rooms::keys::seal::v0_2::Response, VtaError> {
        let payload = json!({
            "roomId": room_id,
            "key": key,
            "version": version,
            "plaintext": base64::Engine::encode(
                &base64::engine::general_purpose::URL_SAFE_NO_PAD,
                plaintext,
            ),
        });
        let value = self
            .dispatch_trust_task(
                trust_tasks::TASK_ROOMS_KEYS_SEAL_0_2,
                payload,
                ROOM_TT_TIMEOUT,
            )
            .await?;
        serde_json::from_value(value).map_err(|e| {
            VtaError::Protocol(format!(
                "rooms/keys/seal/0.2 response does not match its schema: {e}"
            ))
        })
    }

    /// `rooms/keys/seal/0.2` — [`VtaClient::room_seal`], with `signAsPrincipal`.
    ///
    /// For the member's **own** client, which holds no key of the member's: `body` is a
    /// `SealedRecordBody` **without** `proof` whose `author` is the member (the persona the
    /// room admitted) and whose `roomId`, `key` and `version` equal these. The VTA signs it
    /// as the member, for `assertionMethod`, then seals the signed body — so the record is
    /// attributed to the member rather than to this client. An agent acting under an
    /// attenuated chain signs its own body and uses [`VtaClient::room_seal`] instead; the
    /// VTA refuses it this flag.
    #[allow(deprecated)] // seal/0.3 is served beside it; this SDK moves to it in a later PR
    pub async fn room_seal_as_principal(
        &self,
        room_id: &str,
        key: &str,
        version: u64,
        body: &[u8],
    ) -> Result<vti_specs::rooms::keys::seal::v0_2::Response, VtaError> {
        let payload = json!({
            "roomId": room_id,
            "key": key,
            "version": version,
            "plaintext": base64::Engine::encode(
                &base64::engine::general_purpose::URL_SAFE_NO_PAD,
                body,
            ),
            "signAsPrincipal": true,
        });
        let value = self
            .dispatch_trust_task(
                trust_tasks::TASK_ROOMS_KEYS_SEAL_0_2,
                payload,
                ROOM_TT_TIMEOUT,
            )
            .await?;
        serde_json::from_value(value).map_err(|e| {
            VtaError::Protocol(format!(
                "rooms/keys/seal/0.2 response does not match its schema: {e}"
            ))
        })
    }

    /// `rooms/keys/act/0.10` — have the VTA complete one host-bound room request, or a reply
    /// to a community's offer of a room, **as the member**, and get it back to send.
    ///
    /// Sent at 0.10 only, whose table completes every type a member's client sends —
    /// the newest version of each host-bound request and of the offer listing among them,
    /// `rooms/records/put/0.4` and `vtc/rooms/memberships/list/0.2` included. A VTA that
    /// does not serve 0.10 answers
    /// [`VtaError::UnsupportedTaskType`], and is upgraded rather than asked at an older
    /// version.
    ///
    /// For an offer type, `issuer` is required — the DID the offer is addressed to — and an
    /// acceptance's `keyPackage` must be the one this VTA minted for the member and the room
    /// with [`VtaClient::room_key_package`], unaltered (act 0.3 producer item 5); any other
    /// is refused `keyPackageNotHeld`. The returned document goes to the community, over its
    /// Trust Task HTTPS endpoint.
    ///
    /// `document` is the room request this client means to send — `id`, `type`, `recipient`
    /// (the host), `issuedAt` and `payload` — with no `proof` and no `presentation` in the
    /// payload; build it with [`unsigned_room_request`]. Set `issuer` to name which member
    /// to act as where the caller may act as more than one in the room, and **always** for
    /// a type that names no room (`rooms/blobs/chunk/0.1`,
    /// `rooms/blobs/upload/{commit,abort}/0.2`): the member whose request opened the
    /// transfer, which the VTA never guesses (act 0.2 producer item 2). The VTA
    /// inserts the member's own authority narrowed to the one action the type needs and
    /// granted to the member, sets `issuer` to the member and signs for `authentication`.
    ///
    /// **Send the returned `document` to its `recipient` unaltered**, and to nobody else.
    /// Nothing in it names this client: the host records the member.
    #[allow(deprecated)] // act/0.11 is served beside it; this SDK moves to it in a later PR
    pub async fn room_act(
        &self,
        document: &vti_specs::rooms::keys::act::v0_10::UnsignedRoomRequest,
    ) -> Result<vti_specs::rooms::keys::act::v0_10::Response, VtaError> {
        self.act_v0_10(json!({ "document": document })).await
    }

    /// `rooms/keys/act/0.10` — have the VTA complete one of a member's requests to a
    /// community about the rooms it offers them ([`is_community_type`]) **as the member**,
    /// and get it back to send to the community unaltered. Build `document` with
    /// [`unsigned_community_request`].
    ///
    /// Sent at 0.10 only: a VTA that does not serve it answers
    /// [`VtaError::UnsupportedTaskType`], and is upgraded rather than asked at an older
    /// version.
    #[allow(deprecated)] // act/0.11 is served beside it; this SDK moves to it in a later PR
    pub async fn room_act_community(
        &self,
        document: &vti_specs::rooms::keys::act::v0_10::UnsignedRoomRequest,
    ) -> Result<vti_specs::rooms::keys::act::v0_10::Response, VtaError> {
        self.act_v0_10(json!({ "document": document })).await
    }

    #[allow(deprecated)] // act/0.11 is served beside it; this SDK moves to it in a later PR
    async fn act_v0_10(
        &self,
        payload: Value,
    ) -> Result<vti_specs::rooms::keys::act::v0_10::Response, VtaError> {
        let value = self
            .dispatch_trust_task(
                trust_tasks::TASK_ROOMS_KEYS_ACT_0_10,
                payload,
                ROOM_TT_TIMEOUT,
            )
            .await?;
        serde_json::from_value(value).map_err(|e| {
            VtaError::Protocol(format!(
                "rooms/keys/act response does not match its schema: {e}"
            ))
        })
    }

    /// `rooms/keys/file-key/0.2` — one file's key, so the caller seals or opens
    /// that file itself and its bytes never pass through the VTA.
    ///
    /// An `unknownEpoch` refusal says why in `details.reason`, as
    /// [`VtaClient::room_open`]'s does; after `removed` the caller does not retry.
    ///
    /// `open_epoch` is `None` to seal (the VTA derives under the room's current
    /// epoch and says which) and the file manifest's `epoch` to open.
    ///
    /// **The key is secret, and opens that file for as long as its ciphertext
    /// exists.** Hold it for one encryption or decryption, never store or log
    /// it, and never hand it to web page script.
    #[allow(deprecated)] // file-key 0.2 is still served; 0.3 adds only `purposeOfUse`, which this call names none of
    pub async fn room_file_key(
        &self,
        room_id: &str,
        file_id: &str,
        open_epoch: Option<u64>,
    ) -> Result<vti_specs::rooms::keys::file_key::v0_2::Response, VtaError> {
        let mut payload = json!({
            "roomId": room_id,
            "fileId": file_id,
            "purpose": if open_epoch.is_some() { "open" } else { "seal" },
        });
        if let Some(epoch) = open_epoch {
            payload["epoch"] = json!(epoch);
        }
        let value = self
            .dispatch_trust_task(
                trust_tasks::TASK_ROOMS_KEYS_FILE_KEY_0_2,
                payload,
                ROOM_TT_TIMEOUT,
            )
            .await?;
        serde_json::from_value(value).map_err(|e| {
            VtaError::Protocol(format!(
                "rooms/keys/file-key response does not match its schema: {e}"
            ))
        })
    }

    /// `rooms/owner/group/create/0.2` (0.1 at a VTA without it) — found a sealed room's group, with the owner as its
    /// only member, in this VTA.
    ///
    /// `signing_key_id` is the room's signing key, as named to the issuance tasks: control
    /// of it is the entitlement. `member` is the DID the owner's leaf identifies — the
    /// subject of their room credentials — and defaults to the caller.
    ///
    /// Register the room with its host first: a refused registration then costs nothing
    /// to retry, and the group starts at room epoch 1, which is what the host records.
    pub async fn room_group_create(
        &self,
        room_id: &str,
        signing_key_id: &str,
        member: Option<&str>,
    ) -> Result<vti_specs::rooms::owner::group::create::v0_2::Response, VtaError> {
        let mut payload = json!({ "roomId": room_id, "signingKeyId": signing_key_id });
        if let Some(m) = member {
            payload["member"] = json!(m);
        }
        let value = self
            .dispatch_rooms_1552(
                trust_tasks::TASK_ROOMS_OWNER_GROUP_CREATE_0_2,
                payload,
                ROOM_TT_TIMEOUT,
            )
            .await?;
        serde_json::from_value(value).map_err(|e| {
            VtaError::Protocol(format!(
                "rooms/owner/group/create response does not match its schema: {e}"
            ))
        })
    }

    /// `rooms/owner/group/add/0.4` (0.3 at a VTA without it) — admit `member` to a room's group from the KeyPackage
    /// their key holder minted (base64url).
    ///
    /// An earlier removal the VTA was still settling, whose revocation list the host refused
    /// when it was delivered again, is refused as
    /// `rooms/owner/group/add:earlierRemovalRefused` (`details`: the earlier `member`, the
    /// host's `code`, `listKept`). Nothing of this admission was done, and repeating it
    /// proceeds. `hostUnreachable` says which step went unanswered (`details.stage`:
    /// `revocation` — that earlier removal's list — or `advance`).
    ///
    /// The VTA advances the room's epoch at `host_did` first, and only then its own group.
    /// The reply carries the **Welcome** (and, where the group needs it, the ratchet tree):
    /// deliver both to the member's key holder with `rooms/keys/welcome`, never through the
    /// host. The VTA answers the identical request again with the same Welcome (item 8) —
    /// but only until its next advance of the room or 24 hours — so still call this inside
    /// [`VtaClient::idempotent`]: the task is
    /// `Keyed`, and a retry carrying the same key gets the first answer back instead of an
    /// `alreadyMember` refusal and a lost Welcome.
    pub async fn room_group_add(
        &self,
        room_id: &str,
        host_did: &str,
        member: &str,
        key_package: &str,
        reason: Option<&str>,
    ) -> Result<vti_specs::rooms::owner::group::add::v0_4::Response, VtaError> {
        let mut payload = json!({
            "roomId": room_id,
            "host": host_did,
            "member": member,
            "keyPackage": key_package,
        });
        if let Some(r) = reason {
            payload["reason"] = json!(r);
        }
        // Two host round trips at most (an earlier admission settled, then the advance),
        // each over whatever transport the host speaks.
        let timeout = ROOM_TT_TIMEOUT * 4;
        let value = self
            .dispatch_rooms_1552(
                trust_tasks::TASK_ROOMS_OWNER_GROUP_ADD_0_4,
                payload,
                timeout,
            )
            .await?;
        serde_json::from_value(value).map_err(|e| {
            VtaError::Protocol(format!(
                "rooms/owner/group/add response does not match its schema: {e}"
            ))
        })
    }

    /// `rooms/owner/group/remove/0.5` (0.4 at a VTA without it) — remove `member` from a sealed room, `attributed` or
    /// `private` (trust-tasks-tf #975).
    ///
    /// On an `attributed` room it **withdraws their credentials at the host at once**: the
    /// VTA signs the room's next revocation list with `signing_key_id` (one `subject` entry
    /// for `member`), delivers it to `host_did` and to each of `mirrors`, and only then
    /// removes their leaf and advances the room. From the answer's `revokedAt` the host
    /// refuses every credential the room issued the member before then — and anything they
    /// delegated; their fresh credentials, if the room re-admits them, are not affected.
    /// `signing_key_id` is required there (`noSigningKey` without it).
    ///
    /// On a `private` room it removes their leaf and advances the room alone, and answers
    /// `withdrawn: false`: such a host cannot be told whom to refuse, so the member's
    /// credentials stay valid there until they expire — opening nothing sealed from the new
    /// epoch on. `signing_key_id`, `mirrors` and `until` are not needed. Never report
    /// `withdrawn: false` as a withdrawal; [`Self::room_owner_revoke`] with a `room` entry
    /// resets every credential the room has issued if that is needed too.
    ///
    /// It recalls nothing the member already read. A removal left pending by an earlier
    /// request is settled safely: when the host refuses its list on redelivery, this request
    /// is refused `rooms/owner/group/remove:earlierRemovalRefused` (`details`: `member`, the
    /// host's `code`, `listKept`), does nothing of its own, and can simply be repeated — the
    /// earlier removal is no longer pending and did not take effect, so remove that member
    /// again if that is still wanted.
    ///
    /// Call inside [`VtaClient::idempotent`]: the task is `Keyed`, and a retry after a lost
    /// reply gets the first answer back instead of a `notMember` refusal that reads as
    /// though the wrong member had been named.
    #[allow(clippy::too_many_arguments)]
    pub async fn room_group_remove(
        &self,
        room_id: &str,
        host_did: &str,
        member: &str,
        signing_key_id: Option<&str>,
        mirrors: &[String],
        until: Option<std::time::SystemTime>,
        reason: Option<&str>,
    ) -> Result<vti_specs::rooms::owner::group::remove::v0_5::Response, VtaError> {
        let mut payload = json!({
            "roomId": room_id,
            "host": host_did,
            "member": member,
        });
        if let Some(k) = signing_key_id {
            payload["signingKeyId"] = json!(k);
        }
        if !mirrors.is_empty() {
            payload["mirrors"] = json!(mirrors);
        }
        if let Some(u) = until {
            let until = crate::tt_time::rfc3339_secs(u)
                .map_err(|e| VtaError::Validation(format!("until: {e}")))?;
            payload["until"] = json!(until);
        }
        if let Some(r) = reason {
            payload["reason"] = json!(r);
        }
        // An earlier advance settled, the tier read, the list delivered, the advance, the
        // mirrors.
        let timeout = ROOM_TT_TIMEOUT * 6;
        let value = self
            .dispatch_rooms_1552(
                trust_tasks::TASK_ROOMS_OWNER_GROUP_REMOVE_0_5,
                payload,
                timeout,
            )
            .await?;
        serde_json::from_value(value).map_err(|e| {
            VtaError::Protocol(format!(
                "rooms/owner/group/remove response does not match its schema: {e}"
            ))
        })
    }

    /// `rooms/owner/revoke/0.2` (0.1 at a VTA without it) — withdraw credentials a room issued: the VTA signs the
    /// room's next revocation list as the room with `signing_key_id`, keeps it, and
    /// delivers it to each of `hosts` (every host serving the room).
    ///
    /// `withdraw` empty signs nothing and re-delivers the list the VTA holds — how a host
    /// the room moved to, or one reported `unreachable`, is brought up to date. A success
    /// says the list is signed and kept; only a delivery whose `outcome` is `accepted` says
    /// a host enforces it. Call inside [`VtaClient::idempotent`]: the task is `Keyed`.
    pub async fn room_owner_revoke(
        &self,
        room_id: &str,
        signing_key_id: &str,
        hosts: &[String],
        withdraw: &[vti_specs::rooms::owner::revoke::v0_2::Withdrawal],
        reason: Option<&str>,
    ) -> Result<vti_specs::rooms::owner::revoke::v0_2::Response, VtaError> {
        let mut payload = json!({
            "roomId": room_id,
            "signingKeyId": signing_key_id,
            "hosts": hosts,
        });
        if !withdraw.is_empty() {
            payload["withdraw"] = serde_json::to_value(withdraw)
                .map_err(|e| VtaError::Validation(format!("rooms/owner/revoke withdraw: {e}")))?;
        }
        if let Some(r) = reason {
            payload["reason"] = json!(r);
        }
        let value = self
            .dispatch_rooms_1552(
                trust_tasks::TASK_ROOMS_OWNER_REVOKE_0_2,
                payload,
                // A read and a delivery per host, at most eight.
                ROOM_TT_TIMEOUT * 8,
            )
            .await?;
        serde_json::from_value(value).map_err(|e| {
            VtaError::Protocol(format!(
                "rooms/owner/revoke response does not match its schema: {e}"
            ))
        })
    }

    /// `rooms/owner/retire/0.1` — retire a room for good (VTI-VTA-021, VTI-KEY-064). The VTA,
    /// which holds the room's keys, records the retirement, signs the room's final revocation
    /// list (every live entry plus one `room` withdrawal) as the room with `signing_key_id`,
    /// delivers it to each of `hosts`, deactivates the room's identifier, stops acting for
    /// the room and destroys its keys. Irreversible.
    ///
    /// A repeat answers from the VTA's record — the same `retiredAt`, list, head and
    /// deactivation, nothing signed again — and delivers the kept list to `hosts` once more,
    /// so the task is `RetrySafe` and needs no [`VtaClient::idempotent`] wrapper. A serverless
    /// room's `deactivation.logEntry` is the line its publisher must append; a hosted one's
    /// `published: false` means the VTA is still publishing it. `reason` stays with the VTA's
    /// caller: it is never kept, signed or published.
    pub async fn room_owner_retire(
        &self,
        room_id: &str,
        signing_key_id: &str,
        hosts: &[String],
        reason: Option<&str>,
    ) -> Result<vti_specs::rooms::owner::retire::v0_1::Response, VtaError> {
        let mut payload = json!({
            "roomId": room_id,
            "signingKeyId": signing_key_id,
            "hosts": hosts,
        });
        if let Some(r) = reason {
            payload["reason"] = json!(r);
        }
        let value = self
            .dispatch_trust_task(
                trust_tasks::TASK_ROOMS_OWNER_RETIRE_0_1,
                payload,
                // A delivery per host (at most eight), a signed entry and a publish.
                ROOM_TT_TIMEOUT * 10,
            )
            .await?;
        serde_json::from_value(value).map_err(|e| {
            VtaError::Protocol(format!(
                "rooms/owner/retire response does not match its schema: {e}"
            ))
        })
    }

    /// `rooms/owner/group/renew/0.3` (0.2 at a VTA without it) — renew a sealed room: advance its group with a
    /// commit that adds and removes nobody, and the room's epoch at `host_did` with it.
    ///
    /// An earlier removal the VTA was still settling is reported as at
    /// [`Self::room_group_add`]: `rooms/owner/group/renew:earlierRemovalRefused`, and
    /// nothing of this renewal done.
    ///
    /// The only correct renewal of an `attributed` or `private` room — a bare
    /// `rooms/epoch/mint` moves the host without the group and leaves every member unable
    /// to write. The VTA advances the host first, and only then its own group. Every
    /// remaining member's key holder must then apply the commit (`rooms/keys/commit`, or
    /// from the host's relay). Call this inside [`VtaClient::idempotent`]: the task is
    /// `Keyed`, and a retry after a lost reply would otherwise renew a second time.
    pub async fn room_group_renew(
        &self,
        room_id: &str,
        host_did: &str,
        reason: Option<&str>,
    ) -> Result<vti_specs::rooms::owner::group::renew::v0_3::Response, VtaError> {
        let mut payload = json!({
            "roomId": room_id,
            "host": host_did,
        });
        if let Some(r) = reason {
            payload["reason"] = json!(r);
        }
        let value = self
            .dispatch_rooms_1552(
                trust_tasks::TASK_ROOMS_OWNER_GROUP_RENEW_0_3,
                payload,
                // As for add: an earlier advance settled, then this one.
                ROOM_TT_TIMEOUT * 4,
            )
            .await?;
        serde_json::from_value(value).map_err(|e| {
            VtaError::Protocol(format!(
                "rooms/owner/group/renew response does not match its schema: {e}"
            ))
        })
    }

    // ── The owner's credential tasks (`rooms/owner/{register,invite,issue-*}`) ──
    //
    // Each payload is built through its generated type, so a value the
    // specification refuses (an empty action list, an over-long key id) is
    // refused here rather than by the VTA.

    /// `rooms/owner/register/0.2` — ask this VTA to register a room with a host
    /// (`rooms/create`), signed **as the owner**, and say whether the room's revocation
    /// list is in force there. A VTA that does not serve 0.2 (`unsupportedType` /
    /// `unsupportedVersion`) is asked at 0.1, whose request is 0.2's.
    ///
    /// `owner_did` must be a DID this VTA holds the signing key for, in a context
    /// the caller acts in — a `did:webvh` it minted, a `did:key` whose key it
    /// holds, or its own DID. `None` means the caller, which works only when the
    /// caller's DID is one of those (a CLI session's `did:key` is not: its key
    /// lives in the client). On a VTC the owner must also be a member of the
    /// community, whose `rooms` policy decides creation against the signer.
    ///
    /// **A `revocation.status` other than `inForce` is a room its host serves without
    /// its withdrawals** — every credential the room withdrew is honoured there — and the
    /// caller MUST treat it so: say so rather than present the room as ready. The VTA goes
    /// on delivering a `pending` list on its own; bring the host up to date at once with
    /// [`Self::room_owner_revoke`] naming it and no withdrawal. Never register again to
    /// repair it.
    ///
    /// Sent at **0.3** when the request states a `record_retention` or a `signal_delay`
    /// (which 0.2 cannot carry), and at 0.2 otherwise — the request 0.2 and 0.3 share, so a
    /// VTA not yet serving 0.3 still registers a room asking nothing new. Neither falls back:
    /// a VTA that does not serve the version sent answers [`VtaError::UnsupportedTaskType`]
    /// and is upgraded rather than asked at an older one, because a room registered without
    /// the settings its owner stated is the failure `rooms/create` 0.3 exists to prevent.
    pub async fn room_owner_register(
        &self,
        request: RoomRegistration<'_>,
    ) -> Result<vti_specs::rooms::owner::register::v0_3::Response, VtaError> {
        let payload = serde_json::to_value(room_register_payload(&request)?)?;
        let task = if request.record_retention.is_some() || request.signal_delay.is_some() {
            trust_tasks::TASK_ROOMS_OWNER_REGISTER_0_3
        } else {
            trust_tasks::TASK_ROOMS_OWNER_REGISTER_0_2
        };
        // One host round trip for the registration and one for the room's list, over
        // whatever transport the host speaks.
        let timeout = ROOM_TT_TIMEOUT * 3;
        let value = self.dispatch_trust_task(task, payload, timeout).await?;
        // 0.3's response is 0.2's.
        parse_response(value, "rooms/owner/register")
    }

    /// `rooms/owner/invite/0.1` — mint a Verifiable Invitation Credential (VIC) in
    /// the room's name, naming `subject`.
    ///
    /// `subject` is the DID that will redeem it at its own key holder
    /// (`rooms/keys/key-package`, then `rooms/keys/welcome`): the key holder checks
    /// the invitation names the party asking. The answer is the only copy of the
    /// credential, so call this inside [`VtaClient::idempotent`] (the task is
    /// `Keyed`).
    pub async fn room_owner_invite(
        &self,
        room_id: &str,
        signing_key_id: &str,
        subject: &str,
        valid_until: Option<std::time::SystemTime>,
    ) -> Result<vti_specs::rooms::owner::invite::v0_1::Response, VtaError> {
        use vti_specs::rooms::owner::invite::v0_1::Payload;
        let payload = Payload::builder()
            .room_id(room_id)
            .signing_key_id(signing_key_id)
            .subject(subject)
            .valid_until(valid_until.map(valid_until_timestamp).transpose()?);
        let payload = Payload::try_from(payload)
            .map_err(|e| VtaError::Validation(format!("rooms/owner/invite request: {e}")))?;
        let value = self
            .dispatch_trust_task(
                trust_tasks::TASK_ROOMS_OWNER_INVITE_0_1,
                serde_json::to_value(payload)?,
                ROOM_TT_TIMEOUT,
            )
            .await?;
        parse_response(value, "rooms/owner/invite")
    }

    /// `rooms/owner/issue-membership/0.1` — mint the Verifiable Membership
    /// Credential (VMC) `subject` presents on every room operation. Call it inside
    /// [`VtaClient::idempotent`] (the task is `Keyed`).
    pub async fn room_owner_issue_membership(
        &self,
        room_id: &str,
        signing_key_id: &str,
        subject: &str,
        valid_until: Option<std::time::SystemTime>,
    ) -> Result<vti_specs::rooms::owner::issue_membership::v0_1::Response, VtaError> {
        use vti_specs::rooms::owner::issue_membership::v0_1::Payload;
        let payload = Payload::builder()
            .room_id(room_id)
            .signing_key_id(signing_key_id)
            .subject(subject)
            .valid_until(valid_until.map(valid_until_timestamp).transpose()?);
        let payload = Payload::try_from(payload).map_err(|e| {
            VtaError::Validation(format!("rooms/owner/issue-membership request: {e}"))
        })?;
        let value = self
            .dispatch_trust_task(
                trust_tasks::TASK_ROOMS_OWNER_ISSUE_MEMBERSHIP_0_1,
                serde_json::to_value(payload)?,
                ROOM_TT_TIMEOUT,
            )
            .await?;
        parse_response(value, "rooms/owner/issue-membership")
    }

    /// `rooms/owner/issue-authority/0.2` — mint a Verifiable Authority Credential
    /// (VAC): a chain root at the room's scope conferring `actions`.
    ///
    /// `valid_until` is required by the specification, not defaulted: a root is
    /// the grant nothing else withdraws, so expiry is how it ends. An empty
    /// `actions` is refused rather than read as "everything". Call it inside
    /// [`VtaClient::idempotent`] (the task is `Keyed`).
    #[allow(deprecated)] // 0.2 is served beside 0.3; a grant stating no purposes needs nothing more
    pub async fn room_owner_issue_authority(
        &self,
        room_id: &str,
        signing_key_id: &str,
        subject: &str,
        actions: Vec<RoomAction>,
        valid_until: std::time::SystemTime,
    ) -> Result<vti_specs::rooms::owner::issue_authority::v0_2::Response, VtaError> {
        let payload =
            room_issue_authority_payload(room_id, signing_key_id, subject, actions, valid_until)?;
        let value = self
            .dispatch_trust_task(
                trust_tasks::TASK_ROOMS_OWNER_ISSUE_AUTHORITY_0_2,
                serde_json::to_value(payload)?,
                ROOM_TT_TIMEOUT,
            )
            .await?;
        parse_response(value, "rooms/owner/issue-authority")
    }

    /// `rooms/owner/issue-authority/0.3` — [`Self::room_owner_issue_authority`], the
    /// credential stating `purposes`: what its subject may use the content it reads under
    /// it for (VTI-ACL-110). The VTA refuses purposes wider than the caller's own entry
    /// grants (VTI-ACL-107). Call it inside [`VtaClient::idempotent`] (the task is `Keyed`).
    #[allow(deprecated)] // the 0.2 payload builder, whose members 0.3 extends
    pub async fn room_owner_issue_authority_for(
        &self,
        room_id: &str,
        signing_key_id: &str,
        subject: &str,
        actions: Vec<RoomAction>,
        valid_until: std::time::SystemTime,
        purposes: &crate::acl::PurposeScope,
    ) -> Result<vti_specs::rooms::owner::issue_authority::v0_3::Response, VtaError> {
        let mut payload = serde_json::to_value(room_issue_authority_payload(
            room_id,
            signing_key_id,
            subject,
            actions,
            valid_until,
        )?)?;
        payload["purposes"] = serde_json::to_value(purposes)?;
        let value = self
            .dispatch_trust_task(
                trust_tasks::TASK_ROOMS_OWNER_ISSUE_AUTHORITY_0_3,
                payload,
                ROOM_TT_TIMEOUT,
            )
            .await?;
        parse_response(value, "rooms/owner/issue-authority")
    }

    // ── The joiner's key-holder tasks (`rooms/keys/{key-package,welcome,commit,list}`) ──

    /// `rooms/keys/key-package/0.2` — the KeyPackage this VTA already holds for the member
    /// the invitation names, in this room and against this invitation, while it is
    /// outstanding (`alreadyMinted: true`), or a new one.
    ///
    /// This is what lets any surface finish an acceptance another began: asked again, the
    /// VTA returns the KeyPackage the community may already have admitted, and the community
    /// answers that acceptance with the Welcome it kept. Converges, so it needs no
    /// idempotency key.
    ///
    /// `invitation` is the VIC as the room issued it (JSON or base64url); it must name a
    /// member the caller may act as. The private half stays in this VTA.
    pub async fn room_key_package(
        &self,
        room_id: &str,
        invitation: &str,
    ) -> Result<vti_specs::rooms::keys::key_package::v0_2::Response, VtaError> {
        use vti_specs::rooms::keys::key_package::v0_2::Payload;
        let payload = Payload::builder().room_id(room_id).invitation(invitation);
        let payload = Payload::try_from(payload)
            .map_err(|e| VtaError::Validation(format!("rooms/keys/key-package request: {e}")))?;
        let value = self
            .dispatch_trust_task(
                trust_tasks::TASK_ROOMS_KEYS_KEY_PACKAGE_0_2,
                serde_json::to_value(payload)?,
                ROOM_TT_TIMEOUT,
            )
            .await?;
        parse_response(value, "rooms/keys/key-package")
    }

    /// `rooms/keys/welcome/0.1` — join a room's group from the Welcome its owner
    /// delivered, consuming the invitation.
    ///
    /// The reply's `epoch` is the **MLS** epoch joined at, per the specification —
    /// one less than the room epoch a host and `rooms/keys/list` report. Call it
    /// inside [`VtaClient::idempotent`] (the task is `Keyed`): a retry that
    /// re-executed would find the group already held and the invitation spent.
    pub async fn room_welcome(
        &self,
        room_id: &str,
        invitation: &str,
        welcome: &str,
        ratchet_tree: Option<&str>,
    ) -> Result<vti_specs::rooms::keys::welcome::v0_1::Response, VtaError> {
        use vti_specs::rooms::keys::welcome::v0_1::Payload;
        let payload = Payload::builder()
            .room_id(room_id)
            .invitation(Some(invitation.to_string()))
            .welcome(welcome)
            .ratchet_tree(ratchet_tree.map(str::to_string));
        let payload = Payload::try_from(payload)
            .map_err(|e| VtaError::Validation(format!("rooms/keys/welcome request: {e}")))?;
        let value = self
            .dispatch_trust_task(
                trust_tasks::TASK_ROOMS_KEYS_WELCOME_0_1,
                serde_json::to_value(payload)?,
                ROOM_TT_TIMEOUT,
            )
            .await?;
        parse_response(value, "rooms/keys/welcome")
    }

    /// `rooms/keys/commit/0.1` — apply one MLS Commit to the room's group this VTA
    /// holds, advancing one epoch.
    ///
    /// `mls_epoch` is the **MLS** epoch the commit produces, per the
    /// specification: a commit a host relays at room epoch `n`
    /// (`rooms/epoch/commits`) produces MLS epoch `n - 1`. Delivering one already
    /// applied answers with the unchanged epoch; one that skips ahead is refused
    /// with the epoch to resume from.
    pub async fn room_commit(
        &self,
        room_id: &str,
        commit: &str,
        mls_epoch: std::num::NonZeroU64,
    ) -> Result<vti_specs::rooms::keys::commit::v0_1::Response, VtaError> {
        use vti_specs::rooms::keys::commit::v0_1::Payload;
        let payload = Payload::builder()
            .room_id(room_id)
            .commit(commit)
            .epoch(mls_epoch);
        let payload = Payload::try_from(payload)
            .map_err(|e| VtaError::Validation(format!("rooms/keys/commit request: {e}")))?;
        let value = self
            .dispatch_trust_task(
                trust_tasks::TASK_ROOMS_KEYS_COMMIT_0_1,
                serde_json::to_value(payload)?,
                ROOM_TT_TIMEOUT,
            )
            .await?;
        parse_response(value, "rooms/keys/commit")
    }

    /// `rooms/keys/backfill/0.2` — have this VTA fetch the room's epoch key chain from its
    /// host and keep it, so records sealed before it joined open.
    ///
    /// The VTA makes the call to the host (named by DID, `rooms/epoch/chain/0.2`), so the
    /// client needs no channel to it. `from_epoch` asks for rungs at or below that epoch; a
    /// long history is walked by calling again below what the last answer reached.
    ///
    /// The VTA applies the room's **epoch floor** the host serves
    /// before answering — it forgets every rung and key below it and never stores them
    /// again — and reports the floor it now holds (`epochFloor`). `earliestReadableEpoch`
    /// equal to it is the room's whole remaining history: the rest was pruned, by a
    /// decision, rather than withheld (trust-tasks-tf #869). The VTA raises its floor only on
    /// the room's authority for it, the admin's prune request the host serves with
    /// `rooms/epoch/chain/0.3`, verified (trust-tasks-tf #1477); 0.2 and 0.3 of this task
    /// behave alike, and this sends 0.2.
    #[allow(deprecated)] // 0.2 is superseded by 0.3 and still served; the request is the same.
    pub async fn room_backfill(
        &self,
        room_id: &str,
        host_did: &str,
        from_epoch: Option<std::num::NonZeroU64>,
    ) -> Result<vti_specs::rooms::keys::backfill::v0_2::Response, VtaError> {
        use vti_specs::rooms::keys::backfill::v0_2::Payload;
        let payload = Payload::builder()
            .room_id(room_id)
            .host(host_did)
            .from_epoch(from_epoch);
        let payload = Payload::try_from(payload)
            .map_err(|e| VtaError::Validation(format!("rooms/keys/backfill request: {e}")))?;
        let value = self
            .dispatch_trust_task(
                trust_tasks::TASK_ROOMS_KEYS_BACKFILL_0_2,
                serde_json::to_value(payload)?,
                ROOM_TT_TIMEOUT,
            )
            .await?;
        parse_response(value, "rooms/keys/backfill")
    }

    /// `rooms/keys/chain/0.2` — hand this VTA rungs fetched from the room's host, and the
    /// room's epoch floor exactly as the host served it with them (`epoch_floor`; relaying
    /// it is a MUST when the host served one). With no `links` it relays the floor alone —
    /// how a member who has just learnt a higher floor tells a key holder that never reads
    /// the chain itself.
    ///
    /// The VTA no longer raises its floor on a 0.2 `epochFloor`, which carries no authority
    /// (`rooms/keys/chain/0.3`, trust-tasks-tf #1477): relay the floor with
    /// [`room_chain_v0_3`](Self::room_chain_v0_3). Rungs are still kept.
    #[allow(deprecated)] // 0.2 is superseded by 0.3 and still served.
    pub async fn room_chain_v0_2(
        &self,
        room_id: &str,
        links: &[serde_json::Value],
        epoch_floor: Option<u32>,
    ) -> Result<vti_specs::rooms::keys::chain::v0_2::Response, VtaError> {
        let mut payload = json!({ "roomId": room_id });
        if !links.is_empty() {
            payload["links"] = json!(links);
        }
        if let Some(floor) = epoch_floor {
            payload["epochFloor"] = json!(floor);
        }
        if links.is_empty() && epoch_floor.is_none() {
            return Err(VtaError::Validation(
                "rooms/keys/chain/0.2 carries rungs, a floor, or both".into(),
            ));
        }
        let value = self
            .dispatch_trust_task(
                trust_tasks::TASK_ROOMS_KEYS_CHAIN_0_2,
                payload,
                ROOM_TT_TIMEOUT,
            )
            .await?;
        parse_response(value, "rooms/keys/chain")
    }

    /// `rooms/keys/chain/0.3` — [`room_chain_v0_2`](Self::room_chain_v0_2), with the room's
    /// authority for the floor: the `epochFloorAuthority` the host served with
    /// `rooms/epoch/chain/0.3`, relayed exactly as received. The VTA verifies it — the room
    /// admin's signed prune of this room — before raising its floor; a floor without it
    /// raises nothing (trust-tasks-tf #1477).
    pub async fn room_chain_v0_3(
        &self,
        room_id: &str,
        links: &[serde_json::Value],
        epoch_floor: Option<u32>,
        epoch_floor_authority: Option<&serde_json::Value>,
    ) -> Result<vti_specs::rooms::keys::chain::v0_3::Response, VtaError> {
        let mut payload = json!({ "roomId": room_id });
        if !links.is_empty() {
            payload["links"] = json!(links);
        }
        if let Some(floor) = epoch_floor {
            payload["epochFloor"] = json!(floor);
        }
        if let Some(authority) = epoch_floor_authority {
            payload["epochFloorAuthority"] = authority.clone();
        }
        if links.is_empty() && epoch_floor.is_none() {
            return Err(VtaError::Validation(
                "rooms/keys/chain/0.3 carries rungs, a floor, or both".into(),
            ));
        }
        let value = self
            .dispatch_trust_task(
                trust_tasks::TASK_ROOMS_KEYS_CHAIN_0_3,
                payload,
                ROOM_TT_TIMEOUT,
            )
            .await?;
        parse_response(value, "rooms/keys/chain")
    }

    /// `rooms/keys/list/0.3` — the rooms this VTA holds a group for, one entry per room
    /// **and member** (each names its `member`), for the members this caller may act as;
    /// with `include_personal`, each entry carries the member's own label
    /// ([`VtaClient::room_label`]) in `personal`, and its read marker in `readMarker`
    /// where the VTA holds one.
    ///
    /// Ask with `include_personal: false` whenever the list will be passed on — to a web
    /// page, a community, a room's host. A label or a read marker is the member's alone,
    /// and a client that never asked for it cannot leak it (`rooms/keys/list` consumer
    /// items 2–3).
    ///
    /// Asked at 0.4 (trust-tasks-tf #1552: each `member` admits a 4,096-character DID), and
    /// at 0.3 of a VTA that does not serve it. A VTA that serves neither
    /// (`unsupportedType` / `unsupportedVersion`) is asked at 0.2, whose request is 0.3's and
    /// whose response is 0.3's without `readMarker`.
    ///
    /// Key custody, never membership: a room whose Welcome never arrived is absent even
    /// where a good membership credential is held.
    pub async fn room_list(
        &self,
        include_personal: bool,
    ) -> Result<vti_specs::rooms::keys::list::v0_4::Response, VtaError> {
        match self.room_list_v0_4(include_personal).await {
            Err(VtaError::UnsupportedTaskType { .. }) => {}
            other => return other,
        }
        #[allow(deprecated)] // 0.2, still served by older VTAs.
        let payload = {
            use vti_specs::rooms::keys::list::v0_2::Payload;
            let mut payload = json!({});
            if include_personal {
                payload["includePersonal"] = Value::Bool(true);
            }
            let payload: Payload = serde_json::from_value(payload)
                .map_err(|e| VtaError::Validation(format!("rooms/keys/list request: {e}")))?;
            serde_json::to_value(payload)?
        };
        #[allow(deprecated)]
        let task = trust_tasks::TASK_ROOMS_KEYS_LIST_0_2;
        let value = self
            .dispatch_trust_task(task, payload, ROOM_TT_TIMEOUT)
            .await?;
        // 0.2's response is 0.3's without `readMarker`.
        parse_response(value, "rooms/keys/list")
    }

    /// `rooms/keys/label/0.2` (0.1 at a VTA without it) — set, change or remove the member's own private name,
    /// description, notes and tags for one room they hold, kept by this VTA and sent
    /// nowhere else.
    ///
    /// `member` is the DID [`VtaClient::room_list`] names beside the room — never
    /// inferred, because a person holding one room as two personas keeps a label for each.
    /// Each detail [`RoomLabelEdit`] gives replaces the stored one, each `remove_*` removes
    /// one, and the rest are unchanged; removing the last one removes the label. Idempotent:
    /// a repeat answers `changed: false`, so a lost reply can simply be asked again.
    pub async fn room_label(
        &self,
        room_id: &str,
        member: &str,
        edit: &RoomLabelEdit,
    ) -> Result<vti_specs::rooms::keys::label::v0_2::Response, VtaError> {
        let payload = room_label_payload(room_id, member, edit)?;
        let value = self
            .dispatch_rooms_1552(
                trust_tasks::TASK_ROOMS_KEYS_LABEL_0_2,
                serde_json::to_value(payload)?,
                ROOM_TT_TIMEOUT,
            )
            .await?;
        parse_response(value, "rooms/keys/label")
    }

    /// `rooms/keys/list/0.3` alone, never falling back to 0.2 — [`VtaClient::room_list`],
    /// with `include_personal` also returning each entry's read marker ([`VtaClient::room_read_marker_set`]) in
    /// `readMarker`, where the VTA holds one. Count unread messages against it; where it is
    /// absent, against the client's own.
    ///
    /// A read marker is the member's alone, as the label is: never pass it, or a read state
    /// derived from it, to a room's host, its owner, another member, a community or a
    /// website.
    #[allow(deprecated)] // 0.3 is superseded by 0.4 and still served
    pub async fn room_list_v0_3(
        &self,
        include_personal: bool,
    ) -> Result<vti_specs::rooms::keys::list::v0_3::Response, VtaError> {
        use vti_specs::rooms::keys::list::v0_3::Payload;
        let mut payload = json!({});
        if include_personal {
            payload["includePersonal"] = Value::Bool(true);
        }
        let payload: Payload = serde_json::from_value(payload)
            .map_err(|e| VtaError::Validation(format!("rooms/keys/list request: {e}")))?;
        let value = self
            .dispatch_trust_task(
                trust_tasks::TASK_ROOMS_KEYS_LIST_0_3,
                serde_json::to_value(payload)?,
                ROOM_TT_TIMEOUT,
            )
            .await?;
        parse_response(value, "rooms/keys/list")
    }

    /// `rooms/keys/list/0.4` — [`VtaClient::room_list_v0_3`], each entry's `member`
    /// admitting a 4,096-character DID (trust-tasks-tf #1552): the one version that lists a
    /// member whose DID is an ML-DSA-65 or -87 `did:key`, which 0.3 leaves out. Asked at
    /// 0.3 of a VTA that does not serve 0.4, and never falling back to 0.2.
    pub async fn room_list_v0_4(
        &self,
        include_personal: bool,
    ) -> Result<vti_specs::rooms::keys::list::v0_4::Response, VtaError> {
        use vti_specs::rooms::keys::list::v0_4::Payload;
        let mut payload = json!({});
        if include_personal {
            payload["includePersonal"] = Value::Bool(true);
        }
        let payload: Payload = serde_json::from_value(payload)
            .map_err(|e| VtaError::Validation(format!("rooms/keys/list request: {e}")))?;
        let value = self
            .dispatch_rooms_1552(
                trust_tasks::TASK_ROOMS_KEYS_LIST_0_4,
                serde_json::to_value(payload)?,
                ROOM_TT_TIMEOUT,
            )
            .await?;
        parse_response(value, "rooms/keys/list")
    }

    /// `rooms/keys/read-marker/set/0.2` (0.1 at a VTA without it) — tell the VTA where `member` has now seen
    /// `room_id`'s conversation up to: `version`, the highest room version shown to them,
    /// and `created_at`, the host's `createdAt` of the newest message shown, exactly as the
    /// host returned it.
    ///
    /// The VTA keeps the further of the marker it holds and this one, so two devices
    /// setting at once agree; `rewind: true` ("mark as unread") takes this one even when it
    /// is behind — `version` `0` and no `created_at` for the whole room. Adopt the
    /// `readMarker` the response returns, whether or not it `moved`. Idempotent: a lost
    /// reply can simply be asked again — but do not retry a forward set issued before a
    /// rewind sent since.
    ///
    /// Set a marker only for what was actually shown to the person, when the view settles,
    /// not per message.
    pub async fn room_read_marker_set(
        &self,
        room_id: &str,
        member: &str,
        version: u64,
        created_at: Option<&str>,
        rewind: bool,
    ) -> Result<vti_specs::rooms::keys::read_marker::set::v0_2::Response, VtaError> {
        let payload = room_read_marker_payload(room_id, member, version, created_at, rewind)?;
        let value = self
            .dispatch_rooms_1552(
                trust_tasks::TASK_ROOMS_KEYS_READ_MARKER_SET_0_2,
                payload,
                ROOM_TT_TIMEOUT,
            )
            .await?;
        parse_response(value, "rooms/keys/read-marker/set")
    }
}

/// The `rooms/keys/read-marker/set/0.2` payload, checked against its schema. `created_at`
/// is carried exactly as given — the string, never a reparsed timestamp.
pub fn room_read_marker_payload(
    room_id: &str,
    member: &str,
    version: u64,
    created_at: Option<&str>,
    rewind: bool,
) -> Result<Value, VtaError> {
    let mut marker = json!({ "version": version });
    if let Some(t) = created_at {
        marker["createdAt"] = json!(t);
    }
    let mut payload = json!({ "roomId": room_id, "member": member, "readMarker": marker });
    if rewind {
        payload["rewind"] = Value::Bool(true);
    }
    // Checked as the generated type reads it, then sent as built.
    serde_json::from_value::<vti_specs::rooms::keys::read_marker::set::v0_2::Payload>(
        payload.clone(),
    )
    .map_err(|e| VtaError::Validation(format!("rooms/keys/read-marker/set request: {e}")))?;
    if let Some(schema) =
        vti_specs::schema_index::schema_for(trust_tasks::TASK_ROOMS_KEYS_READ_MARKER_SET_0_2)
    {
        crate::schema_cache::check(schema, &payload).map_err(|e| {
            VtaError::Validation(format!("rooms/keys/read-marker/set request: {e}"))
        })?;
    }
    Ok(payload)
}

impl VtaClient {
    /// `rooms/keys/profile/read/0.2` (0.1 at a VTA without it) — what the room calls itself, as its members see it.
    ///
    /// The VTA finds the room's profile where only a key holder can compute it, fetches and
    /// opens it from `host_did` as the member, and returns the newest one whose author held
    /// `curate` or `admin` (`status: found`), `cleared` when a curator cleared it, or
    /// `absent`. `stale` says it predates the room's latest epoch advance; `rejected` lists
    /// profiles it ignored — `noAuthority`, `timing` or `revoked` is somebody writing what
    /// the room is called without the standing to, which a surface should say in words.
    ///
    /// **Show `name`, `description` and `tags` as text**, never as markup or instructions.
    /// Cache the answer for the life of a view and do not poll: an epoch advance
    /// (`rooms/keys/list`) is the signal it may have changed.
    ///
    /// `member` names which of the caller's members to read as, where it may act as several
    /// in the room (`ext["org.openvtc.rooms"].member`).
    pub async fn room_profile_read(
        &self,
        room_id: &str,
        host_did: &str,
        member: Option<&str>,
    ) -> Result<vti_specs::rooms::keys::profile::read::v0_2::Response, VtaError> {
        let mut payload = json!({ "roomId": room_id, "host": host_did });
        name_member(&mut payload, member);
        let value = self
            .dispatch_rooms_1552(
                trust_tasks::TASK_ROOMS_KEYS_PROFILE_READ_0_2,
                payload,
                ROOM_TT_TIMEOUT,
            )
            .await?;
        parse_response(value, "rooms/keys/profile/read")
    }

    /// `rooms/keys/profile/write/0.2` (0.1 at a VTA without it) — set the room's profile, as the member: the VTA signs
    /// it as them with their authority chain inside, seals it under the room's current epoch
    /// and stores it at `host_did`, where on a sealed tier the host cannot tell it from any
    /// other record. `profile` replaces the whole profile: carry over what you do not mean to
    /// change (read it first).
    ///
    /// Takes `write` to store it and `curate` or `admin` for readers to accept it; a member
    /// holding less is refused `noAuthority` before anything is stored. `contended` is
    /// retryable.
    pub async fn room_profile_write(
        &self,
        room_id: &str,
        host_did: &str,
        profile: &vti_specs::rooms::keys::profile::write::v0_2::RoomProfile,
        member: Option<&str>,
    ) -> Result<vti_specs::rooms::keys::profile::write::v0_2::Response, VtaError> {
        let mut payload = json!({ "roomId": room_id, "host": host_did, "profile": profile });
        name_member(&mut payload, member);
        let value = self
            .dispatch_rooms_1552(
                trust_tasks::TASK_ROOMS_KEYS_PROFILE_WRITE_0_2,
                payload,
                ROOM_TT_TIMEOUT,
            )
            .await?;
        parse_response(value, "rooms/keys/profile/write")
    }

    /// `rooms/keys/profile/write/0.2` (0.1 at a VTA without it) with `clear` — retract the room's profile at its
    /// current epoch, so members' surfaces fall back to a name they were given another way.
    /// Takes `curate`.
    pub async fn room_profile_clear(
        &self,
        room_id: &str,
        host_did: &str,
        member: Option<&str>,
    ) -> Result<vti_specs::rooms::keys::profile::write::v0_2::Response, VtaError> {
        let mut payload = json!({ "roomId": room_id, "host": host_did, "clear": true });
        name_member(&mut payload, member);
        let value = self
            .dispatch_rooms_1552(
                trust_tasks::TASK_ROOMS_KEYS_PROFILE_WRITE_0_2,
                payload,
                ROOM_TT_TIMEOUT,
            )
            .await?;
        parse_response(value, "rooms/keys/profile/write")
    }
}

/// Name the member a custody task acts as, where the caller may act as several in the room
/// (`ext["org.openvtc.rooms"].member`).
fn name_member(payload: &mut Value, member: Option<&str>) {
    if let Some(m) = member {
        payload["ext"] = json!({ "org.openvtc.rooms": { "member": m } });
    }
}

/// What [`VtaClient::room_label`] changes in a member's personal label for a room.
///
/// A detail left `None` (and its `remove_*` false) is unchanged. Giving a detail and
/// removing it in one edit is refused, as is an edit that changes nothing. The label is
/// plain text the member writes for themselves: never put a secret in it.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RoomLabelEdit {
    /// The member's name for the room: one line, up to 128 characters.
    pub label: Option<String>,
    /// Up to 1000 characters; line breaks allowed.
    pub description: Option<String>,
    /// Up to 4000 characters; line breaks allowed.
    pub notes: Option<String>,
    /// One to sixteen tags of up to 32 characters, replacing the whole set.
    pub tags: Option<Vec<String>>,
    pub remove_label: bool,
    pub remove_description: bool,
    pub remove_notes: bool,
    pub remove_tags: bool,
}

/// The `rooms/keys/label/0.2` request for `edit`, checked against the generated type — so a
/// detail too long, a line break in a name or a tag set out of bounds is refused here, with
/// the schema's reason, rather than at the VTA.
pub fn room_label_payload(
    room_id: &str,
    member: &str,
    edit: &RoomLabelEdit,
) -> Result<vti_specs::rooms::keys::label::v0_2::Payload, VtaError> {
    use vti_specs::rooms::keys::label::v0_2::Payload;
    let mut payload = json!({ "roomId": room_id, "member": member });
    let pairs = [
        (
            "label",
            "removeLabel",
            edit.label.clone().map(Value::String),
            edit.remove_label,
        ),
        (
            "description",
            "removeDescription",
            edit.description.clone().map(Value::String),
            edit.remove_description,
        ),
        (
            "notes",
            "removeNotes",
            edit.notes.clone().map(Value::String),
            edit.remove_notes,
        ),
        (
            "tags",
            "removeTags",
            edit.tags.clone().map(|t| json!(t)),
            edit.remove_tags,
        ),
    ];
    let mut changes = 0;
    for (name, remove, given, removing) in pairs {
        match (given, removing) {
            (Some(_), true) => {
                return Err(VtaError::Validation(format!(
                    "rooms/keys/label: `{name}` is both given and removed"
                )));
            }
            (Some(v), false) => payload[name] = v,
            (None, true) => payload[remove] = Value::Bool(true),
            (None, false) => continue,
        }
        changes += 1;
    }
    if changes == 0 {
        return Err(VtaError::Validation(
            "rooms/keys/label: the edit changes nothing — give a detail or remove one".into(),
        ));
    }
    let payload: Payload = serde_json::from_value(payload)
        .map_err(|e| VtaError::Validation(format!("rooms/keys/label request: {e}")))?;
    // The rules typify cannot carry (`minProperties`, `uniqueItems`, `const: true`).
    if let Some(schema) =
        vti_specs::schema_index::schema_for(trust_tasks::TASK_ROOMS_KEYS_LABEL_0_2)
    {
        crate::schema_cache::check(schema, &serde_json::to_value(&payload)?)
            .map_err(|e| VtaError::Validation(format!("rooms/keys/label request: {e}")))?;
    }
    Ok(payload)
}

/// One room action a VAC confers — the generated `rooms/owner/issue-authority/0.2`
/// item type (`read`, `write`, `curate`, `admin`; parse one with `str::parse`).
pub type RoomAction = vti_specs::rooms::owner::issue_authority::v0_2::PayloadActionsItem;

/// A room's visibility tier, as `rooms/owner/register/0.3` names it (`open`,
/// `attributed`, `private`; parse one with `str::parse`).
pub type RoomVisibility = vti_specs::rooms::owner::register::v0_3::Visibility;

/// Whether a room keeps its history readable across a membership change
/// (`chained`, `fromJoin`; parse one with `str::parse`).
pub type RoomRetentionPolicy = vti_specs::rooms::owner::register::v0_3::RetentionPolicy;

/// Whether a room's host waits a randomised interval before its watch signals
/// (`rooms/_shared/0.2` `SignalDelay`: `randomised`, the default, or `none`, for a room
/// used as a conversation; parse one with `str::parse`).
pub type RoomSignalDelay = vti_specs::rooms::owner::register::v0_3::SignalDelay;

/// How long a room keeps its records, by age (`rooms/_shared/0.2` `RecordRetention`).
pub type RoomRecordRetention = vti_specs::rooms::owner::register::v0_3::RecordRetention;

/// What [`VtaClient::room_owner_register`] asks for.
#[derive(Debug, Clone)]
pub struct RoomRegistration<'a> {
    /// The room's DID — its identity exists already; this asks a host to store it.
    pub room_id: &'a str,
    /// The host to register with, as a DID.
    pub host_did: &'a str,
    /// Fixed for the life of the room.
    pub visibility: RoomVisibility,
    /// The accountable party, whose key signs `rooms/create`. `None` is the caller.
    pub owner_did: Option<&'a str>,
    /// How long the host is asked to hold the room after it lapses.
    pub retention_days: Option<std::num::NonZeroU64>,
    /// Immutable once set; `None` takes the host's default for the life of the room.
    pub retention_policy: Option<RoomRetentionPolicy>,
    /// How long the room keeps its records, by age — changed later with
    /// `rooms/records/retention/set`. `None` states none: no record is ever eligible by
    /// age. Stating one sends 0.3.
    pub record_retention: Option<RoomRecordRetention>,
    /// Whether the host waits a randomised interval before the room's watch signals —
    /// changed later with `rooms/signal-delay/set`. `None` is `randomised`. Stating one
    /// sends 0.3.
    pub signal_delay: Option<RoomSignalDelay>,
}

fn room_register_payload(
    r: &RoomRegistration<'_>,
) -> Result<vti_specs::rooms::owner::register::v0_3::Payload, VtaError> {
    use vti_specs::rooms::owner::register::v0_3::Payload;
    let payload = Payload::builder()
        .room_id(r.room_id)
        .host(r.host_did)
        .visibility(r.visibility)
        .owner_did(r.owner_did.map(str::to_string))
        .retention_days(r.retention_days)
        .retention_policy(r.retention_policy)
        .record_retention(r.record_retention.clone())
        .signal_delay(r.signal_delay);
    Payload::try_from(payload)
        .map_err(|e| VtaError::Validation(format!("rooms/owner/register request: {e}")))
}

/// A caller's `valid_until` in the document's form. Refused, not clamped, if
/// RFC 3339 cannot write it (a year past 9999).
fn valid_until_timestamp(
    valid_until: std::time::SystemTime,
) -> Result<affinidi_time::Rfc3339Timestamp, VtaError> {
    crate::tt_time::to_timestamp(valid_until)
        .map_err(|e| VtaError::Validation(format!("validUntil: {e}")))
}

#[allow(deprecated)] // the 0.2 payload, which 0.3 extends with `purposes`
fn room_issue_authority_payload(
    room_id: &str,
    signing_key_id: &str,
    subject: &str,
    actions: Vec<RoomAction>,
    valid_until: std::time::SystemTime,
) -> Result<vti_specs::rooms::owner::issue_authority::v0_2::Payload, VtaError> {
    use vti_specs::rooms::owner::issue_authority::v0_2::Payload;
    // The schema requires at least one action; say so here, in words, rather than
    // letting "confers nothing" travel to the VTA to be refused.
    if actions.is_empty() {
        return Err(VtaError::Validation(
            "rooms/owner/issue-authority needs at least one action (read, write, curate, admin)"
                .into(),
        ));
    }
    let payload = Payload::builder()
        .room_id(room_id)
        .signing_key_id(signing_key_id)
        .subject(subject)
        .actions(actions)
        .valid_until(valid_until_timestamp(valid_until)?);
    Payload::try_from(payload)
        .map_err(|e| VtaError::Validation(format!("rooms/owner/issue-authority request: {e}")))
}

/// Read a reply through the task's generated response type.
fn parse_response<T: serde::de::DeserializeOwned>(value: Value, task: &str) -> Result<T, VtaError> {
    serde_json::from_value(value)
        .map_err(|e| VtaError::Protocol(format!("{task} response does not match its schema: {e}")))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn registration() -> RoomRegistration<'static> {
        RoomRegistration {
            room_id: "did:webvh:Qm:rooms.example.org:deal",
            host_did: "did:web:vtc.example.org",
            visibility: "attributed".parse().unwrap(),
            owner_did: Some("did:webvh:Qm:example.org:alice"),
            retention_days: std::num::NonZeroU64::new(30),
            retention_policy: Some("chained".parse().unwrap()),
            record_retention: None,
            signal_delay: None,
        }
    }

    /// The register payload goes out in the specification's own member names, and
    /// an absent owner stays absent — the VTA reads absence as "the caller".
    #[test]
    fn a_registration_is_built_through_the_generated_payload() {
        let v = serde_json::to_value(room_register_payload(&registration()).unwrap()).unwrap();
        assert_eq!(
            v,
            json!({
                "roomId": "did:webvh:Qm:rooms.example.org:deal",
                "host": "did:web:vtc.example.org",
                "visibility": "attributed",
                "ownerDid": "did:webvh:Qm:example.org:alice",
                "retentionDays": 30,
                "retentionPolicy": "chained",
            })
        );

        let mut r = registration();
        r.owner_did = None;
        r.retention_days = None;
        r.retention_policy = None;
        let v = serde_json::to_value(room_register_payload(&r).unwrap()).unwrap();
        assert!(v.get("ownerDid").is_none(), "{v}");
        assert!(v.get("retentionPolicy").is_none(), "{v}");
        assert!(v.get("signalDelay").is_none(), "{v}");
    }

    /// 0.3's two members go out as the specification names them, and only when stated.
    #[test]
    fn a_registration_states_its_record_retention_and_signal_delay() {
        let mut r = registration();
        r.signal_delay = Some("none".parse().unwrap());
        r.record_retention =
            Some(serde_json::from_value(json!({ "tombstoneDays": 7, "recordDays": 365 })).unwrap());
        let v = serde_json::to_value(room_register_payload(&r).unwrap()).unwrap();
        assert_eq!(v["signalDelay"], "none");
        assert_eq!(
            v["recordRetention"],
            json!({ "tombstoneDays": 7, "recordDays": 365 })
        );
    }

    /// "Confers nothing" and "confers everything" are the two readings of an empty
    /// action list a careless consumer chooses between. Neither is sent.
    #[test]
    fn an_authority_grant_with_no_action_is_refused_before_it_is_sent() {
        let until = affinidi_time::now() + std::time::Duration::from_secs(86_400 * 30);
        let err =
            room_issue_authority_payload("did:key:zRoom", "key-1", "did:key:zA", vec![], until)
                .expect_err("an empty action list is refused");
        assert!(err.to_string().contains("at least one action"), "{err}");

        let ok = room_issue_authority_payload(
            "did:key:zRoom",
            "key-1",
            "did:key:zA",
            vec!["read".parse().unwrap(), "admin".parse().unwrap()],
            until,
        )
        .unwrap();
        let v = serde_json::to_value(ok).unwrap();
        assert_eq!(v["actions"], json!(["read", "admin"]));
        assert!(
            v["validUntil"].is_string(),
            "validUntil is always sent: {v}"
        );
    }

    /// An action outside the ladder does not parse, so no CLI flag can smuggle one.
    #[test]
    fn only_the_four_room_actions_parse() {
        for a in ["read", "write", "curate", "admin"] {
            assert!(a.parse::<RoomAction>().is_ok(), "{a}");
        }
        assert!("all".parse::<RoomAction>().is_err());
        assert!("Admin".parse::<RoomAction>().is_err());
    }
}

/// An unsigned host-bound room request for [`VtaClient::room_act`]: a fresh `id`, `issuedAt`
/// now, addressed to `host`, carrying `payload` (without `presentation`). `issuer` names the
/// member to act as — never this client's own DID. It is needed where the caller may act as
/// more than one member of the room, and always where `payload` names no room (a download
/// chunk, a direct upload's commit or abort): there it is the member whose request opened
/// the transfer (`rooms/keys/act/0.2` producer item 2).
///
/// A reply to a community's offer (`vtc/rooms/offers/list/{0.1,0.2}`,
/// `vtc/rooms/offers/accept/0.1`) is built the same way, with the community as `host` and
/// `issuer` — always — the DID the offer is addressed to (`rooms/keys/act/0.3` and `0.4`
/// producer item 2).
///
/// # Errors
///
/// [`VtaError::Validation`] when a member does not fit the generated type (a `type` that is
/// neither a room type nor an offer type, a `recipient` or `issuer` that is not a DID), when
/// `payload` names no `roomId` and `issuer` is absent, or when an offer type has no
/// `issuer`.
pub fn unsigned_room_request(
    type_uri: &str,
    host: &str,
    issuer: Option<&str>,
    payload: Value,
) -> Result<vti_specs::rooms::keys::act::v0_10::UnsignedRoomRequest, VtaError> {
    if issuer.is_none() && is_offer_type(type_uri) {
        return Err(VtaError::Validation(format!(
            "`{type_uri}` is a reply to a community's offer: name the DID the offer is \
             addressed to as `issuer`"
        )));
    }
    if issuer.is_none() && payload.get("roomId").is_none() {
        return Err(VtaError::Validation(format!(
            "`{type_uri}` names no room, so the member to act as is the document's `issuer`: \
             name the member whose request opened the transfer"
        )));
    }
    let mut doc = json!({
        "id": format!("urn:uuid:{}", uuid::Uuid::new_v4()),
        "type": type_uri,
        "recipient": host,
        "issuedAt": crate::tt_time::now_rfc3339_secs(),
        "payload": payload,
    });
    if let Some(i) = issuer {
        doc["issuer"] = json!(i);
    }
    serde_json::from_value(doc)
        .map_err(|e| VtaError::Validation(format!("not a room request this can complete: {e}")))
}

/// Whether `type_uri` is an offer type `rooms/keys/act/0.10` completes —
/// `vtc/rooms/offers/list/{0.1,0.2,0.3,0.4}` or `vtc/rooms/offers/accept/0.1`, with or
/// without `#request`. 0.8's table is the specification's, so it still names the
/// superseded listings, though a community serves only 0.4.
#[allow(deprecated)] // rooms/keys/act/0.8's own table names offers/list 0.1–0.3.
pub fn is_offer_type(type_uri: &str) -> bool {
    use trust_tasks_rs::Payload as _;
    use vti_specs::vtc::rooms::offers::{accept, list};
    let bare = type_uri.strip_suffix("#request").unwrap_or(type_uri);
    bare == list::v0_1::Payload::TYPE_URI
        || bare == list::v0_2::Payload::TYPE_URI
        || bare == list::v0_3::Payload::TYPE_URI
        || bare == list::v0_4::Payload::TYPE_URI
        || bare == accept::v0_1::Payload::TYPE_URI
}

/// Whether `type_uri` is one of the community types `rooms/keys/act/0.10` completes —
/// the offer types ([`is_offer_type`]) and `vtc/rooms/memberships/list` at 0.1 and 0.2, with
/// or without `#request`.
#[allow(deprecated)] // rooms/keys/act/0.10's table still names memberships/list 0.1.
pub fn is_community_type(type_uri: &str) -> bool {
    use trust_tasks_rs::Payload as _;
    use vti_specs::vtc::rooms::memberships;
    let bare = type_uri.strip_suffix("#request").unwrap_or(type_uri);
    is_offer_type(bare)
        || bare == memberships::list::v0_1::Payload::TYPE_URI
        || bare == memberships::list::v0_2::Payload::TYPE_URI
}

/// An unsigned request to a community about the rooms it offers the member, for
/// [`VtaClient::room_act_community`]: a fresh `id`, `issuedAt` now, addressed to
/// `community`, `issuer` the DID the community addresses its offers to — always
/// (`rooms/keys/act/0.5` producer item 2).
///
/// # Errors
///
/// [`VtaError::Validation`] when `type_uri` is not one of [`is_community_type`]'s, or a
/// member does not fit the generated type.
pub fn unsigned_community_request(
    type_uri: &str,
    community: &str,
    issuer: &str,
    payload: Value,
) -> Result<vti_specs::rooms::keys::act::v0_10::UnsignedRoomRequest, VtaError> {
    if !is_community_type(type_uri) {
        return Err(VtaError::Validation(format!(
            "`{type_uri}` is not a request to a community about the rooms it offers you"
        )));
    }
    serde_json::from_value(json!({
        "id": format!("urn:uuid:{}", uuid::Uuid::new_v4()),
        "type": type_uri,
        "issuer": issuer,
        "recipient": community,
        "issuedAt": crate::tt_time::now_rfc3339_secs(),
        "payload": payload,
    }))
    .map_err(|e| VtaError::Validation(format!("not a request act completes: {e}")))
}

#[cfg(test)]
mod act_tests {
    use super::*;

    /// What a member's client hands `rooms/keys/act`: no proof, no presentation, and its
    /// own DID nowhere — `issuer` only when it names a member.
    #[test]
    fn an_unsigned_room_request_names_no_one_but_the_host() {
        let doc = unsigned_room_request(
            "https://trusttasks.org/spec/rooms/records/get/0.2",
            "did:key:zHost",
            None,
            json!({ "roomId": "did:key:zRoom", "key": "k" }),
        )
        .expect("a room request");
        let v = serde_json::to_value(&doc).unwrap();
        assert_eq!(v["recipient"], "did:key:zHost");
        assert!(v.get("issuer").is_none());
        assert!(v.get("proof").is_none());
        assert!(v["id"].as_str().unwrap().starts_with("urn:uuid:"));

        let named = unsigned_room_request(
            "https://trusttasks.org/spec/rooms/records/get/0.2",
            "did:key:zHost",
            Some("did:webvh:example.com:people:alice"),
            json!({ "roomId": "did:key:zRoom", "key": "k" }),
        )
        .unwrap();
        assert_eq!(
            serde_json::to_value(&named).unwrap()["issuer"],
            "did:webvh:example.com:people:alice"
        );
    }

    /// The schema's envelope rules hold here, before the VTA is asked: a non-room type and
    /// a recipient that is not a DID are refused.
    #[test]
    fn a_request_that_is_not_a_room_request_is_refused() {
        assert!(
            unsigned_room_request(
                "https://trusttasks.org/spec/keys/sign/0.1",
                "did:key:zHost",
                None,
                json!({}),
            )
            .is_err()
        );
        assert!(
            unsigned_room_request(
                "https://trusttasks.org/spec/rooms/info/0.1",
                "https://host.example",
                None,
                json!({ "roomId": "did:key:zRoom" }),
            )
            .is_err()
        );
    }

    /// `rooms/keys/act/0.3` producer item 2: an offer type names the DID the offer is
    /// addressed to in `issuer`, always.
    #[test]
    fn an_offer_names_its_member() {
        for t in [
            "https://trusttasks.org/spec/vtc/rooms/offers/list/0.1",
            "https://trusttasks.org/spec/vtc/rooms/offers/list/0.2",
            "https://trusttasks.org/spec/vtc/rooms/offers/accept/0.1",
        ] {
            let payload = if t.ends_with("accept/0.1") {
                json!({ "roomId": "did:key:zRoom" })
            } else {
                json!({})
            };
            assert!(is_offer_type(t));
            let err = unsigned_room_request(t, "did:key:zVtc", None, payload.clone())
                .expect_err("no issuer");
            assert!(matches!(err, VtaError::Validation(_)), "{t}: {err}");
            unsigned_room_request(t, "did:key:zVtc", Some("did:key:zAlice"), payload)
                .expect("named");
        }
        // Nothing else of the vtc family is a room request act completes.
        assert!(
            unsigned_room_request(
                "https://trusttasks.org/spec/vtc/rooms/community/members/add/0.2",
                "did:key:zVtc",
                Some("did:key:zAlice"),
                json!({ "roomId": "did:key:zRoom" }),
            )
            .is_err()
        );
    }

    /// `rooms/keys/act/0.10`: the community types, and nothing else of the `vtc` family.
    #[test]
    fn a_community_request_is_one_of_the_community_types() {
        for t in [
            "https://trusttasks.org/spec/vtc/rooms/offers/list/0.1",
            "https://trusttasks.org/spec/vtc/rooms/offers/list/0.2",
            "https://trusttasks.org/spec/vtc/rooms/offers/list/0.3",
            "https://trusttasks.org/spec/vtc/rooms/offers/list/0.4",
            "https://trusttasks.org/spec/vtc/rooms/offers/accept/0.1",
            "https://trusttasks.org/spec/vtc/rooms/memberships/list/0.1",
            "https://trusttasks.org/spec/vtc/rooms/memberships/list/0.2",
        ] {
            assert!(is_community_type(t), "{t}");
            let payload = if t.ends_with("accept/0.1") {
                json!({ "roomId": "did:key:zRoom" })
            } else {
                json!({})
            };
            let v = serde_json::to_value(
                unsigned_community_request(t, "did:key:zVtc", "did:key:zAlice", payload).expect(t),
            )
            .unwrap();
            assert_eq!(v["issuer"], "did:key:zAlice");
            assert_eq!(v["recipient"], "did:key:zVtc");
            assert!(v.get("proof").is_none());
        }
        assert!(
            unsigned_community_request(
                "https://trusttasks.org/spec/vtc/rooms/community/members/list/0.1",
                "did:key:zVtc",
                "did:key:zAlice",
                json!({ "roomId": "did:key:zRoom" }),
            )
            .is_err()
        );
    }

    /// `rooms/keys/act/0.2` producer item 2: a type that names no room carries its member
    /// in `issuer`, always — the VTA refuses to pick one, so the client never asks it to.
    #[test]
    fn a_room_less_request_names_its_member() {
        for (type_uri, payload) in [
            (
                "https://trusttasks.org/spec/rooms/blobs/chunk/0.1",
                json!({ "downloadId": "d", "index": 0 }),
            ),
            (
                "https://trusttasks.org/spec/rooms/blobs/upload/commit/0.2",
                json!({ "uploadId": "u" }),
            ),
            (
                "https://trusttasks.org/spec/rooms/blobs/upload/abort/0.2",
                json!({ "uploadId": "u" }),
            ),
        ] {
            let err = unsigned_room_request(type_uri, "did:key:zHost", None, payload.clone())
                .expect_err("no issuer");
            assert!(matches!(err, VtaError::Validation(_)), "{type_uri}: {err}");
            let named = unsigned_room_request(
                type_uri,
                "did:key:zHost",
                Some("did:webvh:example.com:people:alice"),
                payload,
            )
            .expect("named");
            assert_eq!(
                serde_json::to_value(&named).unwrap()["issuer"],
                "did:webvh:example.com:people:alice"
            );
        }
    }
}

/// `rooms/keys/label` requests and `rooms/keys/list` 0.1 answers read as 0.2.
#[cfg(test)]
mod label_tests {
    use super::*;

    #[test]
    fn a_label_edit_becomes_a_conforming_patch() {
        let edit = RoomLabelEdit {
            label: Some("Northwind tender".into()),
            tags: Some(vec!["work".into(), "bids".into()]),
            remove_description: true,
            ..Default::default()
        };
        let payload = room_label_payload(
            "did:webvh:example.com:rooms:northwind",
            "did:example:alice-work",
            &edit,
        )
        .unwrap();
        assert_eq!(
            serde_json::to_value(payload).unwrap(),
            json!({
                "roomId": "did:webvh:example.com:rooms:northwind",
                "member": "did:example:alice-work",
                "label": "Northwind tender",
                "tags": ["work", "bids"],
                "removeDescription": true,
            })
        );
    }

    #[test]
    fn a_label_edit_that_changes_nothing_or_breaks_the_schema_is_refused() {
        let room = "did:webvh:example.com:rooms:northwind";
        let member = "did:example:alice-work";
        for edit in [
            RoomLabelEdit::default(),
            RoomLabelEdit {
                label: Some("x".into()),
                remove_label: true,
                ..Default::default()
            },
            RoomLabelEdit {
                label: Some("two\nlines".into()),
                ..Default::default()
            },
            RoomLabelEdit {
                label: Some("x".repeat(129)),
                ..Default::default()
            },
            RoomLabelEdit {
                tags: Some(vec![]),
                ..Default::default()
            },
            RoomLabelEdit {
                tags: Some(vec!["same".into(), "same".into()]),
                ..Default::default()
            },
        ] {
            assert!(
                matches!(
                    room_label_payload(room, member, &edit),
                    Err(VtaError::Validation(_))
                ),
                "{edit:?}"
            );
        }
        assert!(
            room_label_payload(
                room,
                "not-a-did",
                &RoomLabelEdit {
                    remove_notes: true,
                    ..Default::default()
                }
            )
            .is_err()
        );
    }
}

/// The version trust-tasks-tf #1552 superseded with `newest` — the same task, its DID
/// members bounded at 2,048 characters rather than 4,096 — or `None` for any other URI.
#[allow(deprecated)] // the superseded versions, asked of a VTA from before #1552
pub(crate) fn before_1552(newest: &str) -> Option<&'static str> {
    use crate::trust_tasks as t;
    Some(match newest {
        t::TASK_ROOMS_KEYS_READ_0_4 => t::TASK_ROOMS_KEYS_READ_0_3,
        t::TASK_ROOMS_KEYS_BROWSE_0_7 => t::TASK_ROOMS_KEYS_BROWSE_0_6,
        t::TASK_ROOMS_KEYS_ACT_0_13 => t::TASK_ROOMS_KEYS_ACT_0_12,
        t::TASK_ROOMS_KEYS_WATCH_0_3 => t::TASK_ROOMS_KEYS_WATCH_0_2,
        t::TASK_ROOMS_KEYS_LIST_0_4 => t::TASK_ROOMS_KEYS_LIST_0_3,
        t::TASK_ROOMS_KEYS_LABEL_0_2 => t::TASK_ROOMS_KEYS_LABEL_0_1,
        t::TASK_ROOMS_KEYS_READ_MARKER_SET_0_2 => t::TASK_ROOMS_KEYS_READ_MARKER_SET_0_1,
        t::TASK_ROOMS_KEYS_PROFILE_READ_0_2 => t::TASK_ROOMS_KEYS_PROFILE_READ_0_1,
        t::TASK_ROOMS_KEYS_PROFILE_WRITE_0_2 => t::TASK_ROOMS_KEYS_PROFILE_WRITE_0_1,
        t::TASK_ROOMS_OWNER_GROUP_CREATE_0_2 => t::TASK_ROOMS_OWNER_GROUP_CREATE_0_1,
        t::TASK_ROOMS_OWNER_GROUP_ADD_0_4 => t::TASK_ROOMS_OWNER_GROUP_ADD_0_3,
        t::TASK_ROOMS_OWNER_GROUP_REMOVE_0_5 => t::TASK_ROOMS_OWNER_GROUP_REMOVE_0_4,
        t::TASK_ROOMS_OWNER_REVOKE_0_2 => t::TASK_ROOMS_OWNER_REVOKE_0_1,
        t::TASK_ROOMS_OWNER_GROUP_RENEW_0_3 => t::TASK_ROOMS_OWNER_GROUP_RENEW_0_2,
        _ => return None,
    })
}

impl VtaClient {
    /// Ask `newest`, one of the `rooms/*` versions trust-tasks-tf #1552 published, and the
    /// version it superseded of a VTA that does not serve it (`unsupportedType` /
    /// `unsupportedVersion`: the VTA did nothing, so asking again is not a retry). The two
    /// differ only in how long a DID they carry: a request naming a DID over 2,048
    /// characters is refused by the older VTA's schema check, never answered as another
    /// member. Each response is read as `newest`'s type, which admits the older one's.
    pub(crate) async fn dispatch_rooms_1552(
        &self,
        newest: &str,
        payload: Value,
        timeout: u64,
    ) -> Result<Value, VtaError> {
        let first = self
            .dispatch_trust_task(newest, payload.clone(), timeout)
            .await;
        match (first, before_1552(newest)) {
            (Err(VtaError::UnsupportedTaskType { .. }), Some(older)) => {
                self.dispatch_trust_task(older, payload, timeout).await
            }
            (other, _) => other,
        }
    }
}

#[cfg(test)]
mod before_1552_tests {
    /// Every pair is the same task: the older version's slug is the newest's.
    #[test]
    fn each_superseded_version_is_the_same_task() {
        use crate::trust_tasks as t;
        for newest in [
            t::TASK_ROOMS_KEYS_READ_0_4,
            t::TASK_ROOMS_KEYS_BROWSE_0_7,
            t::TASK_ROOMS_KEYS_ACT_0_13,
            t::TASK_ROOMS_KEYS_WATCH_0_3,
            t::TASK_ROOMS_KEYS_LIST_0_4,
            t::TASK_ROOMS_KEYS_LABEL_0_2,
            t::TASK_ROOMS_KEYS_READ_MARKER_SET_0_2,
            t::TASK_ROOMS_KEYS_PROFILE_READ_0_2,
            t::TASK_ROOMS_KEYS_PROFILE_WRITE_0_2,
            t::TASK_ROOMS_OWNER_GROUP_CREATE_0_2,
            t::TASK_ROOMS_OWNER_GROUP_ADD_0_4,
            t::TASK_ROOMS_OWNER_GROUP_REMOVE_0_5,
            t::TASK_ROOMS_OWNER_REVOKE_0_2,
            t::TASK_ROOMS_OWNER_GROUP_RENEW_0_3,
        ] {
            let older = super::before_1552(newest).expect(newest);
            let slug = |u: &str| u.rsplit_once('/').map(|(s, _)| s.to_string());
            assert_eq!(slug(newest), slug(older), "{newest} / {older}");
            assert_ne!(newest, older);
        }
    }
}
