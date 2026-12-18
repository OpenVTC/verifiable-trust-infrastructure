//! Caller-supplied request types and result types shared across the
//! `update` submodule.
//!
//! `DerivedWebvhKey` is a phase-1 derive output — produced by
//! [`crate::operations::did_webvh::update::keys::derive_webvh_keys_block`]
//! before the consuming `didwebvh_rs::update_did` call has produced
//! the new log-entry's `version_id`. The handle is installed via
//! [`crate::operations::did_webvh::update::keys::install_derived_webvh_keys`]
//! once the version-id is known.

use std::time::Duration;

use didwebvh_rs::witness::Witnesses;
use serde::{Deserialize, Serialize};
use serde_json::Value;

// Wire types canonically live in vta-sdk per
// `memory::feedback-wire-types-in-sdk`. Re-export from there so
// existing op-layer call sites (and any external `pub use` consumers)
// keep working unchanged.
pub use vta_sdk::protocols::did_management::update::{
    RotateDidWebvhKeysBody as RotateDidWebvhKeysOptions,
    UpdateDidWebvhResultBody as UpdateDidWebvhResult,
};

/// Caller-supplied parameters for
/// [`crate::operations::did_webvh::update::update_did_webvh`].
///
/// This is the **op-layer-internal** representation — `witnesses` is
/// the typed `didwebvh_rs::Witnesses` enum so the update flow can
/// operate on it directly. The wire-format body
/// (`vta_sdk::protocols::did_management::update::UpdateDidWebvhBody`)
/// carries the same shape but with `witnesses: Option<Value>`; route /
/// dispatcher handlers deserialise the SDK body and convert to this
/// struct at intake. Keeping the typed shape internal isolates
/// `didwebvh-rs` as a dependency of the op layer rather than vta-sdk
/// (a leaf crate).
#[derive(Debug, Default, Clone, Serialize, Deserialize, utoipa::ToSchema)]
pub struct UpdateDidWebvhOptions {
    /// New DID document. `None` = keep existing. When `Some`, forces a
    /// parallel rotation of `update_keys` + pre-rotation commitments.
    ///
    /// This is a complete replacement document, not a patch — a shared lock
    /// can serialise log appends but cannot make a prebuilt document current.
    /// So an update carrying a `document` is refused with `Conflict` if the
    /// chain moved between the op's first read and its turn under the per-DID
    /// lock; set [`Self::expected_version_id`] to pin the version the document
    /// was derived from and get the richer precondition (which understands the
    /// unpublished-head heal path) instead.
    #[serde(default)]
    #[schema(value_type = Option<Object>)]
    pub document: Option<Value>,
    /// Override pre-rotation count. `None` = keep current. `Some(0)` =
    /// disable pre-rotation. `Some(n)` = use `n` keys.
    #[serde(default)]
    pub pre_rotation_count: Option<u32>,
    /// New witness configuration. `None` = keep current.
    #[serde(default)]
    #[schema(value_type = Option<Object>)]
    pub witnesses: Option<Witnesses>,
    /// New watcher URLs. `None` = keep current. `Some(vec![])` disables.
    #[serde(default)]
    pub watchers: Option<Vec<String>>,
    /// New TTL in seconds. `None` = keep current.
    #[serde(default)]
    pub ttl: Option<u32>,
    /// Operator-facing label for audit. Optional.
    #[serde(default)]
    pub label: Option<String>,
    /// Optimistic-concurrency precondition. When `Some`, the operation
    /// refuses with `Conflict` if the DID's latest log entry no longer
    /// matches this versionId. Lets a `get → edit → save` flow detect
    /// lost updates instead of silently overwriting another operator's
    /// edits with a chain that's structurally valid but content-wise
    /// based on a stale read. `None` (default) preserves prior
    /// behaviour for scripted callers.
    #[serde(default)]
    pub expected_version_id: Option<String>,
    /// `vta/webvh/dids/update/1.1`: list (`Some(true)`) or remove
    /// (`Some(false)`) the log's did:scid DID URL in `alsoKnownAs`, applied to
    /// [`Self::document`] or, absent one, to the current document. `Some(_)`
    /// also asks for the 1.1 response members and turns an update that would
    /// change nothing into `NoChange`. See `scid_alias`.
    #[serde(default)]
    pub scid_also_known_as: Option<bool>,
    /// `vta/webvh/dids/update/1.4`: `Some(false)` removes every X-Wing
    /// key-agreement method — the derived one of 1.2 and 1.3 included — from
    /// [`Self::document`] or, absent one, the current document. `Some(true)` is
    /// refused `xwingKeyNotOffered`: this VTA offers the sealed transfer
    /// version 3 alone. `Some(_)` also turns an update that would change
    /// nothing into `NoChange`. See `xwing::apply`.
    #[serde(default)]
    pub xwing_key_agreement: Option<bool>,
    /// `vta/webvh/dids/update/1.4`: list (`Some(true)`) an ML-KEM-1024
    /// key-agreement key this VTA mints and holds, or remove (`Some(false)`)
    /// every one — with, in the same entry, the `didcomm/v2;env=pq-hybrid`
    /// profile once none is left. Applied after the X-Wing step, to
    /// [`Self::document`] or, absent one, to the current document. See
    /// `ml_kem::apply`.
    #[serde(default)]
    pub ml_kem_1024_key_agreement: Option<bool>,
    /// `vta/webvh/dids/update/1.4`: add (`Some(true)`) or remove
    /// (`Some(false)`) `didcomm/v2;env=pq-hybrid` on every `DIDCommMessaging`
    /// service, after [`Self::ml_kem_1024_key_agreement`]. On this VTA's own
    /// DID `pq_accept` stays authoritative (see [`Self::own_pq_hybrid`]);
    /// on any other DID the profile is only ever added when asked for, the
    /// caller vouching for whoever receives the DID's DIDComm (audited).
    #[serde(default)]
    pub pq_hybrid_didcomm: Option<bool>,
    /// This VTA's own DID and its `[crypto] pq_hybrid_didcomm` setting, set
    /// by the server — never read from a request. `Some` lets an update of
    /// the VTA's own DID manage the hybrid profile as `did_webvh::pq_accept`
    /// does (present exactly when the setting is on, an ML-KEM-1024 key is
    /// listed and the VTA holds every such key). `None` — a path that does not
    /// know the setting, such as a rotation or a passkey enrolment — leaves the
    /// profile as the document has it on every DID, and refuses
    /// `pq_hybrid_didcomm: Some(true)`, which only a path that can tell the
    /// VTA's own DID from another may grant.
    #[serde(skip)]
    #[schema(ignore)]
    pub own_pq_hybrid: Option<OwnPqHybrid>,
    /// Set only by a caller's `vta/webvh/dids/update/1.4` request, never read
    /// from one. With [`Self::xwing_key_agreement`] absent, `true` refuses a
    /// resulting document that lists an X-Wing method (`derivedXWingKey` /
    /// `sealingKeyNotHeld`, 1.4 X-Wing item 4), so that caller decides.
    /// `false` — every update this VTA makes on its own initiative (a passkey
    /// revocation or cleanup, a service change, a room anchor, the TEE's own
    /// DID) and every 1.0 / 1.1 request, which cannot ask — removes them
    /// instead, as a rotation does: this VTA publishes no X-Wing key, and a
    /// listed one must never stand in the way of, say, withdrawing a
    /// compromised passkey.
    #[serde(skip)]
    #[schema(ignore)]
    pub refuse_unasked_xwing: bool,
}

/// What an update needs to manage the hybrid post-quantum DIDComm profile of
/// this VTA's own DID (`did_webvh::pq_accept`): the DID, as configured, and
/// whether `[crypto] pq_hybrid_didcomm` is on.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OwnPqHybrid {
    /// `vta_did`, as configured (a did:scid VTA's did:scid).
    pub vta_did: String,
    /// `[crypto] pq_hybrid_didcomm`.
    pub enabled: bool,
}

// `UpdateDidWebvhResult` is now an alias for
// `vta_sdk::...::UpdateDidWebvhResultBody` (re-exported above). The
// types had identical fields; consolidating to a single source of
// truth in vta-sdk. Op-layer call sites continue to work via the
// `pub use ... as UpdateDidWebvhResult` re-export.

/// A freshly-derived webvh key. Not yet persisted — the caller installs
/// it via
/// [`crate::operations::did_webvh::update::keys::install_derived_webvh_keys`]
/// after `didwebvh_rs::update_did` returns with the real new
/// `version_id` (the version-id is part of the storage key, and we
/// can't predict the hash component of it).
///
/// The secret itself isn't stored on the struct — webvh handles are
/// re-derivable from `(seed_id, derivation_path)`, so the caller gets
/// what it needs to persist the handle without holding key material
/// across the async boundary.
#[derive(Clone)]
pub(in crate::operations::did_webvh) struct DerivedWebvhKey {
    pub public_key: String,
    pub hash: String,
    pub derivation_path: String,
    pub seed_id: u32,
}

/// Hard cap on per-witness DID resolution. Witnesses are typically
/// `did:key` (self-resolving, instant) but the library also accepts
/// `did:web`-style witnesses. 5s is generous for self-resolving keys
/// and short enough that an unresponsive web resolver doesn't hang the
/// admin's update call.
pub(in crate::operations::did_webvh) const WITNESS_RESOLVE_TIMEOUT: Duration =
    Duration::from_secs(5);

// `RotateDidWebvhKeysOptions` is now an alias for
// `vta_sdk::...::RotateDidWebvhKeysBody` (re-exported above). Same
// fields; consolidating to a single source of truth in vta-sdk.
