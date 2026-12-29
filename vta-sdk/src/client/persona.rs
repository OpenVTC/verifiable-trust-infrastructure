//! Persona Trust Task client methods (`spec/persona/*`).
//!
//! Drives the family through the generic trust-task dispatcher
//! ([`VtaClient::dispatch_trust_task`]) — there are no dedicated REST routes.
//!
//! Bodies are built from the typed [`protocols::persona`] structs rather than
//! `json!` literals, so a schema change surfaces here as a compile error
//! rather than as a payload the VTA rejects at run time.
//!
//! ## Two scopes, and callers should know which they are in
//!
//! Ten of these tasks are **holder-scoped**: the attribute pool, the profiles
//! built over it, correlation analysis, and disclosure history read across
//! every context. The VTA gates them on *unrestricted* authority — an
//! administrator scoped to a single trust context is refused, because the pool
//! is not any context's to read. A client holding a context-scoped credential
//! will get `e.p.msg.forbidden` from every one of them, and that is the
//! boundary working rather than a misconfiguration.
//!
//! Thirteen are **context-scoped** and take a `context_id`.
//!
//! [`persona_renderers_list`](VtaClient::persona_renderers_list) is neither,
//! and deliberately so: it returns the renderer ids this VTA ships and what
//! each one discards, which names nothing about the holder or any context. Any
//! authenticated caller may ask. Gating it as holder-scoped would refuse the
//! callers who most need it — `persona_disclosure_preview` is context-scoped
//! and takes a renderer name, so an application that cannot list renderers
//! cannot choose one, and choosing blind is how a holder discloses through a
//! format that silently drops provenance.
//!
//! ## Disclosure is two calls, on purpose
//!
//! [`persona_disclosure_preview`](VtaClient::persona_disclosure_preview) signs
//! nothing and sends nothing; it returns a `previewId` that
//! [`persona_disclosure_present`](VtaClient::persona_disclosure_present)
//! consumes. There is no single-call form, and adding one would remove the
//! only point at which a human can see what is about to be handed over.

use serde_json::Value;

use super::VtaClient;
use crate::error::VtaError;
use crate::protocols::persona::{
    ContactDocument, LocalProfileEntry, PersonaAttributeDeleteBody, PersonaAttributeListBody,
    PersonaAttributePutBody, PersonaBindingGetBody, PersonaBindingListBody, PersonaBindingSetBody,
    PersonaContactDeleteBody, PersonaContactGetBody, PersonaContactListBody, PersonaContactPutBody,
    PersonaCorrelationAnalyzeBody, PersonaDisclosureHistoryBody, PersonaDisclosurePresentBody,
    PersonaDisclosurePreviewBody, PersonaLocalBindingSetBody, PersonaLocalProfileDeleteBody,
    PersonaLocalProfileGetBody, PersonaLocalProfileListBody, PersonaLocalProfilePutBody,
    PersonaProfileDeleteBody, PersonaProfileGetBody, PersonaProfileListBody, PersonaProfilePutBody,
    PersonaRenderersListBody, ProfileEntry, Provenance, ValueType,
};
use crate::trust_tasks;
use vti_specs::persona::attribute::get::v1_0 as attribute_get;
use vti_specs::persona::claim_types::list::v1_0 as claim_types_list;
use vti_specs::persona::world::delete::v1_0 as world_delete;
use vti_specs::persona::world::list::v1_0 as world_list;
use vti_specs::persona::world::put::v1_1 as world_put;

/// Round-trip timeout (seconds) for persona trust tasks. Matches the
/// application-state and memory slices: these are local store operations, and
/// the two that are not — preview and present — are bounded by the VTA's own
/// credential work rather than by anything a client can wait longer for.
const PERSONA_TT_TIMEOUT: u64 = 30;

/// Serialize a typed body, mapping the (unreachable in practice) failure into
/// a typed SDK error rather than panicking inside a client call.
fn body(value: impl serde::Serialize) -> Result<Value, VtaError> {
    serde_json::to_value(value)
        .map_err(|e| VtaError::Validation(format!("encode persona payload: {e}")))
}

impl VtaClient {
    /// Dispatch at `newest`, or at `earlier` to a VTA that does not serve
    /// `newest` (it answers `UnsupportedTaskType`). For the persona tasks
    /// trust-tasks-tf #1552 widened: the newer version admits a DID of up to
    /// 4,096 characters (an ML-DSA `did:key`) and is otherwise the same task,
    /// request and response, so the older one is the same call with the
    /// narrower bound. A DID only the newer version can carry is refused by
    /// the older one, never truncated.
    async fn dispatch_newest_or(
        &self,
        newest: &str,
        earlier: &str,
        payload: Value,
    ) -> Result<Value, VtaError> {
        match self
            .dispatch_trust_task(newest, payload.clone(), PERSONA_TT_TIMEOUT)
            .await
        {
            Err(VtaError::UnsupportedTaskType { .. }) => {
                self.dispatch_trust_task(earlier, payload, PERSONA_TT_TIMEOUT)
                    .await
            }
            other => other,
        }
    }
}

/// Read a response into its generated type.
///
/// The older methods on this slice return `Value`, because they predate the
/// generated modules. The four that do not — worlds and the claim-type
/// registry — decode here, so a response the specification does not describe
/// is an error at the call rather than a `None` three screens later.
fn decode<T: serde::de::DeserializeOwned>(value: Value) -> Result<T, VtaError> {
    serde_json::from_value(value)
        .map_err(|e| VtaError::Protocol(format!("decode persona response: {e}")))
}

impl VtaClient {
    // -----------------------------------------------------------------------
    // The pool — holder-scoped
    // -----------------------------------------------------------------------

    /// `persona/attribute/put/1.1` — create or update one attribute in the
    /// holder's pool.
    ///
    /// Omit `attribute_id` to create. Supplying one makes a create idempotent;
    /// supplying one that exists is an update, and `expected_version` is the
    /// precondition that keeps two editors from silently overwriting each
    /// other.
    #[allow(clippy::too_many_arguments)]
    pub async fn persona_attribute_put(
        &self,
        claim_type: &str,
        value: Value,
        value_type: ValueType,
        provenance: Provenance,
        label: Option<&str>,
        endorsements: Vec<String>,
        attribute_id: Option<&str>,
        expected_version: Option<u64>,
    ) -> Result<Value, VtaError> {
        let payload = body(PersonaAttributePutBody {
            claim_type: claim_type.to_string(),
            value,
            value_type,
            provenance,
            label: label.map(str::to_string),
            endorsements,
            attribute_id: attribute_id.map(str::to_string),
            expected_version,
            ext: None,
        })?;
        self.dispatch_trust_task(
            trust_tasks::TASK_PERSONA_ATTRIBUTE_PUT_1_1,
            payload,
            PERSONA_TT_TIMEOUT,
        )
        .await
    }

    /// `persona/attribute/list/1.0` — enumerate the pool.
    ///
    /// Metadata-only unless `include_values` is set. That default is the
    /// difference between "how many phone numbers do I hold" and a read of the
    /// holder's identity, so it is opt-in rather than something a caller has
    /// to remember to narrow.
    ///
    /// `include_sensitive` is the second escalation, and only ever widens the
    /// first: values resolving to `sensitivity: high` — a card number, a
    /// passport number, a mobile — are omitted from a listing that asked for
    /// values but not for these.
    /// `persona/attribute/get/1.0` — read one attribute, by identifier.
    ///
    /// The narrow read. Reaching one value through
    /// [`persona_attribute_list`](Self::persona_attribute_list) with a type
    /// prefix returns every attribute sharing that prefix — values included,
    /// for a caller that wanted one of them — and records a listing of the pool
    /// where a decision about one fact belongs.
    ///
    /// `include_value` is false by default here as it is there: the disclosing
    /// path is the one a caller names. A `sensitivity: high` value needs
    /// `include_sensitive` as well.
    ///
    /// `version` reads a retained earlier version — what a disclosure record or
    /// a pinned entry names. A version the holder has purged is
    /// `persona/attribute/get:versionPurged`, never a silent fall back to the
    /// current value.
    pub async fn persona_attribute_get(
        &self,
        attribute_id: &str,
        include_value: bool,
        include_sensitive: bool,
        version: Option<std::num::NonZeroU64>,
    ) -> Result<attribute_get::Response, VtaError> {
        let mut payload = serde_json::json!({ "attributeId": attribute_id });
        if include_value {
            payload["includeValue"] = serde_json::json!(true);
        }
        if include_sensitive {
            payload["includeSensitive"] = serde_json::json!(true);
        }
        if let Some(v) = version {
            payload["version"] = serde_json::json!(v);
        }
        let value = self
            .dispatch_trust_task(
                trust_tasks::TASK_PERSONA_ATTRIBUTE_GET_1_0,
                payload,
                PERSONA_TT_TIMEOUT,
            )
            .await?;
        decode(value)
    }

    pub async fn persona_attribute_list(
        &self,
        type_prefix: Option<&str>,
        include_values: bool,
        include_sensitive: bool,
        include_stale: Option<bool>,
        limit: Option<std::num::NonZeroU64>,
        cursor: Option<&str>,
    ) -> Result<Value, VtaError> {
        let payload = body(PersonaAttributeListBody {
            type_prefix: type_prefix.map(str::to_string),
            include_values: include_values.then_some(true),
            include_sensitive: include_sensitive.then_some(true),
            include_stale,
            limit,
            cursor: cursor.map(str::to_string),
            ext: None,
        })?;
        self.dispatch_trust_task(
            trust_tasks::TASK_PERSONA_ATTRIBUTE_LIST_1_0,
            payload,
            PERSONA_TT_TIMEOUT,
        )
        .await
    }

    /// `persona/attribute/delete/1.0` — remove an attribute.
    ///
    /// Refused while a profile still references it unless `cascade` is set;
    /// the alternative would be profiles quietly presenting a dangling
    /// reference.
    pub async fn persona_attribute_delete(
        &self,
        attribute_id: &str,
        cascade: bool,
        expected_version: Option<u64>,
    ) -> Result<Value, VtaError> {
        let payload = body(PersonaAttributeDeleteBody {
            attribute_id: attribute_id.to_string(),
            cascade: cascade.then_some(true),
            expected_version,
            ext: None,
        })?;
        self.dispatch_trust_task(
            trust_tasks::TASK_PERSONA_ATTRIBUTE_DELETE_1_0,
            payload,
            PERSONA_TT_TIMEOUT,
        )
        .await
    }

    /// `persona/attribute/purge-version/1.0` — permanently remove earlier
    /// versions of an attribute that the VTA kept because a face pins them.
    ///
    /// The holder's override on retention. `versions: None` removes every kept
    /// version; the current one is never removed here (that is
    /// [`persona_attribute_delete`](Self::persona_attribute_delete)). The faces
    /// that pinned a removed version come back in `stalePins`: they now present
    /// nothing for that entry rather than falling back to the current value.
    pub async fn persona_attribute_purge_version(
        &self,
        attribute_id: &str,
        versions: Option<&[u64]>,
    ) -> Result<vti_specs::persona::attribute::purge_version::v1_0::Response, VtaError> {
        let mut payload = serde_json::json!({ "attributeId": attribute_id });
        if let Some(v) = versions {
            payload["versions"] = serde_json::json!(v);
        }
        self.rpc_tt(
            trust_tasks::TASK_PERSONA_ATTRIBUTE_PURGE_VERSION_1_0,
            payload,
            PERSONA_TT_TIMEOUT,
        )
        .await
    }

    /// `persona/attribute/promote/1.1` — make values a context-local face
    /// carries reusable across the holder's faces.
    ///
    /// `entries` are zero-based positions in the face as read at
    /// `expected_version`. The face moves into the pool keeping its id and
    /// every persona that wore it; the step is one-way, so a caller shows the
    /// holder that before sending.
    pub async fn persona_attribute_promote(
        &self,
        context_id: &str,
        profile_id: &str,
        entries: &[u64],
        expected_version: u64,
    ) -> Result<vti_specs::persona::attribute::promote::v1_1::Response, VtaError> {
        self.rpc_tt(
            trust_tasks::TASK_PERSONA_ATTRIBUTE_PROMOTE_1_1,
            serde_json::json!({
                "contextId": context_id,
                "profileId": profile_id,
                "entries": entries,
                "expectedVersion": expected_version,
            }),
            PERSONA_TT_TIMEOUT,
        )
        .await
    }

    // -----------------------------------------------------------------------
    // Profiles — holder-scoped
    // -----------------------------------------------------------------------

    /// `persona/profile/compose/1.2` (or 1.1 from a VTA that predates it) —
    /// compose a face for one context where it is asked for, local by
    /// default, and optionally wear it there.
    ///
    /// Takes the generated payload: a claim is either typed now
    /// (`NewClaim`, `share: local` unless the holder chose to pool it) or an
    /// attribute already held (`HeldClaim`). Where the face lives comes back
    /// in `scope`.
    pub async fn persona_profile_compose(
        &self,
        payload: &vti_specs::persona::profile::compose::v1_2::Payload,
    ) -> Result<vti_specs::persona::profile::compose::v1_2::Response, VtaError> {
        let payload = body(payload)?;
        // 1.2 only widens `personaDid` to 4,096 characters; a 1.1 response is
        // a 1.2 one, so a VTA that predates 1.2 is asked 1.1.
        match self
            .rpc_tt(
                trust_tasks::TASK_PERSONA_PROFILE_COMPOSE_1_2,
                payload.clone(),
                PERSONA_TT_TIMEOUT,
            )
            .await
        {
            Err(VtaError::UnsupportedTaskType { .. }) => {
                self.rpc_tt(
                    trust_tasks::TASK_PERSONA_PROFILE_COMPOSE_1_1,
                    payload,
                    PERSONA_TT_TIMEOUT,
                )
                .await
            }
            other => other,
        }
    }

    /// `persona/profile/put/1.1` — create or update an agent-scoped profile.
    ///
    /// `reach: None` keeps the face's current reach (anywhere, for a new one);
    /// it is the one member a put does not reset by omission.
    pub async fn persona_profile_put(
        &self,
        name: &str,
        entries: Vec<ProfileEntry>,
        credential_refs: Vec<String>,
        reach: Option<vti_specs::persona::profile::put::v1_1::FaceReach>,
        profile_id: Option<&str>,
        expected_version: Option<u64>,
    ) -> Result<Value, VtaError> {
        let payload = body(PersonaProfilePutBody {
            name: name.to_string(),
            entries,
            credential_refs,
            reach,
            profile_id: profile_id.map(str::to_string),
            expected_version,
            ext: None,
        })?;
        self.dispatch_trust_task(
            trust_tasks::TASK_PERSONA_PROFILE_PUT_1_1,
            payload,
            PERSONA_TT_TIMEOUT,
        )
        .await
    }

    /// `persona/profile/get/1.0` — read one profile.
    ///
    /// `resolve` returns the values the profile would present rather than the
    /// references it is built from — which is what a holder needs to answer
    /// "what does this actually show", and what a diff against the pool needs
    /// to answer "has it drifted".
    pub async fn persona_profile_get(
        &self,
        profile_id: &str,
        resolve: bool,
    ) -> Result<Value, VtaError> {
        let payload = body(PersonaProfileGetBody {
            profile_id: profile_id.to_string(),
            resolve: resolve.then_some(true),
            ext: None,
        })?;
        self.dispatch_trust_task(
            trust_tasks::TASK_PERSONA_PROFILE_GET_1_0,
            payload,
            PERSONA_TT_TIMEOUT,
        )
        .await
    }

    /// `persona/profile/list/1.0` — enumerate agent-scoped profiles.
    pub async fn persona_profile_list(
        &self,
        limit: Option<std::num::NonZeroU64>,
        cursor: Option<&str>,
        include_retired: bool,
    ) -> Result<Value, VtaError> {
        let payload = body(PersonaProfileListBody {
            limit,
            cursor: cursor.map(str::to_string),
            include_retired: include_retired.then_some(true),
            ext: None,
        })?;
        self.dispatch_trust_task(
            trust_tasks::TASK_PERSONA_PROFILE_LIST_1_0,
            payload,
            PERSONA_TT_TIMEOUT,
        )
        .await
    }

    /// `persona/profile/delete/1.0` — remove an agent-scoped profile.
    ///
    /// Refused while a persona still presents under it unless `unbind` is set.
    /// A context losing its identity mid-relationship is not something to do
    /// by omission.
    pub async fn persona_profile_delete(
        &self,
        profile_id: &str,
        unbind: bool,
        expected_version: Option<u64>,
    ) -> Result<Value, VtaError> {
        let payload = body(PersonaProfileDeleteBody {
            profile_id: profile_id.to_string(),
            unbind: unbind.then_some(true),
            expected_version,
            ext: None,
        })?;
        self.dispatch_trust_task(
            trust_tasks::TASK_PERSONA_PROFILE_DELETE_1_0,
            payload,
            PERSONA_TT_TIMEOUT,
        )
        .await
    }

    /// `persona/profile/usage/1.0` — where one face is worn now, with its
    /// reach beside the answer. `context_id` names the context of a
    /// context-local face.
    pub async fn persona_profile_usage(
        &self,
        profile_id: &str,
        context_id: Option<&str>,
    ) -> Result<vti_specs::persona::profile::usage::v1_0::Response, VtaError> {
        let mut payload = serde_json::json!({ "profileId": profile_id });
        if let Some(c) = context_id {
            payload["contextId"] = c.into();
        }
        self.rpc_tt(
            trust_tasks::TASK_PERSONA_PROFILE_USAGE_1_0,
            payload,
            PERSONA_TT_TIMEOUT,
        )
        .await
    }

    /// `persona/profile/timeline/1.1` — one page of a face's history, oldest
    /// first. No value and no private label is in it.
    pub async fn persona_profile_timeline(
        &self,
        profile_id: &str,
        context_id: Option<&str>,
        since: Option<&str>,
        cursor: Option<&str>,
        limit: Option<u64>,
    ) -> Result<vti_specs::persona::profile::timeline::v1_1::Response, VtaError> {
        let mut payload = serde_json::json!({ "profileId": profile_id });
        if let Some(c) = context_id {
            payload["contextId"] = c.into();
        }
        if let Some(s) = since {
            payload["since"] = s.into();
        }
        if let Some(c) = cursor {
            payload["cursor"] = c.into();
        }
        if let Some(l) = limit {
            payload["limit"] = l.into();
        }
        self.rpc_tt(
            trust_tasks::TASK_PERSONA_PROFILE_TIMELINE_1_1,
            payload,
            PERSONA_TT_TIMEOUT,
        )
        .await
    }

    /// `persona/profile/retire/1.0` — stop wearing a face anywhere, and keep
    /// it. `context_id` names the context of a context-local face; `None` for
    /// a pool face. Every binding to it is cleared and returned in `unbound`.
    pub async fn persona_profile_retire(
        &self,
        profile_id: &str,
        context_id: Option<&str>,
        expected_version: Option<u64>,
    ) -> Result<vti_specs::persona::profile::retire::v1_0::Response, VtaError> {
        let mut payload = serde_json::json!({ "profileId": profile_id });
        if let Some(c) = context_id {
            payload["contextId"] = c.into();
        }
        if let Some(v) = expected_version {
            payload["expectedVersion"] = v.into();
        }
        self.rpc_tt(
            trust_tasks::TASK_PERSONA_PROFILE_RETIRE_1_0,
            payload,
            PERSONA_TT_TIMEOUT,
        )
        .await
    }

    /// `persona/profile/reinstate/1.0` — make a retired face wearable again.
    /// It is worn nowhere afterwards.
    pub async fn persona_profile_reinstate(
        &self,
        profile_id: &str,
        context_id: Option<&str>,
        expected_version: Option<u64>,
    ) -> Result<vti_specs::persona::profile::reinstate::v1_0::Response, VtaError> {
        let mut payload = serde_json::json!({ "profileId": profile_id });
        if let Some(c) = context_id {
            payload["contextId"] = c.into();
        }
        if let Some(v) = expected_version {
            payload["expectedVersion"] = v.into();
        }
        self.rpc_tt(
            trust_tasks::TASK_PERSONA_PROFILE_REINSTATE_1_0,
            payload,
            PERSONA_TT_TIMEOUT,
        )
        .await
    }

    // -----------------------------------------------------------------------
    // Bindings — context-scoped
    // -----------------------------------------------------------------------

    /// `persona/binding/set/1.1` (or `1.0` from a VTA that predates it) — assign a profile to a persona DID in one
    /// context.
    ///
    /// The push across the boundary. The profile is resolved above the context
    /// and a *materialised* projection is written into it — the context
    /// receives values, never pool identifiers, so nothing inside it can walk
    /// back to the holder's other faces. Pass `profile_id: None` to clear.
    pub async fn persona_binding_set(
        &self,
        context_id: &str,
        persona_did: Option<&str>,
        profile_id: Option<&str>,
        public_entries: Vec<String>,
        label: Option<&str>,
        until: Option<&str>,
        expected_version: Option<u64>,
    ) -> Result<Value, VtaError> {
        let payload = body(PersonaBindingSetBody {
            context_id: context_id.to_string(),
            persona_did: persona_did.map(str::to_string),
            profile_id: profile_id.map(str::to_string),
            public_entries,
            label: label.map(str::to_string),
            until: until.map(str::to_string),
            expected_version,
            ext: None,
        })?;
        self.dispatch_newest_or(
            trust_tasks::TASK_PERSONA_BINDING_SET_1_1,
            trust_tasks::TASK_PERSONA_BINDING_SET_1_0,
            payload,
        )
        .await
    }

    /// `persona/binding/get/1.1` (or `1.0` from a VTA that predates it) — what one persona DID presents in one
    /// context.
    pub async fn persona_binding_get(
        &self,
        context_id: &str,
        persona_did: &str,
    ) -> Result<Value, VtaError> {
        let payload = body(PersonaBindingGetBody {
            context_id: context_id.to_string(),
            persona_did: persona_did.to_string(),
            ext: None,
        })?;
        self.dispatch_newest_or(
            trust_tasks::TASK_PERSONA_BINDING_GET_1_1,
            trust_tasks::TASK_PERSONA_BINDING_GET_1_0,
            payload,
        )
        .await
    }

    /// `persona/binding/list/1.0` — every persona bound in one context.
    pub async fn persona_binding_list(
        &self,
        context_id: &str,
        limit: Option<std::num::NonZeroU64>,
        cursor: Option<&str>,
    ) -> Result<Value, VtaError> {
        let payload = body(PersonaBindingListBody {
            context_id: context_id.to_string(),
            limit,
            cursor: cursor.map(str::to_string),
            ext: None,
        })?;
        self.dispatch_trust_task(
            trust_tasks::TASK_PERSONA_BINDING_LIST_1_0,
            payload,
            PERSONA_TT_TIMEOUT,
        )
        .await
    }

    // -----------------------------------------------------------------------
    // Contacts — context-scoped
    // -----------------------------------------------------------------------

    /// `persona/contact/put/1.3` (or `1.2` from a VTA that predates it) — record what a peer disclosed.
    ///
    /// Writes a new revision rather than overwriting: the previous one is
    /// retained while anything still references it, so "what did they tell me
    /// in March" survives them changing their mind in April.
    pub async fn persona_contact_put(
        &self,
        context_id: &str,
        subject_did: &str,
        known_by_persona: &str,
        document: ContactDocument,
        credential_refs: Vec<String>,
        notes: Option<&str>,
    ) -> Result<Value, VtaError> {
        let payload = body(PersonaContactPutBody {
            context_id: context_id.to_string(),
            subject_did: subject_did.to_string(),
            known_by_persona: known_by_persona.to_string(),
            document,
            credential_refs,
            notes: notes.map(str::to_string),
            ext: None,
        })?;
        self.dispatch_newest_or(
            trust_tasks::TASK_PERSONA_CONTACT_PUT_1_3,
            trust_tasks::TASK_PERSONA_CONTACT_PUT_1_2,
            payload,
        )
        .await
    }

    /// `persona/contact/get/1.1` — read one contact, optionally at an older
    /// revision or with its full history.
    pub async fn persona_contact_get(
        &self,
        context_id: &str,
        contact_id: &str,
        rev: Option<std::num::NonZeroU64>,
        include_history: bool,
    ) -> Result<Value, VtaError> {
        let payload = body(PersonaContactGetBody {
            context_id: context_id.to_string(),
            contact_id: contact_id.to_string(),
            rev,
            include_history: include_history.then_some(true),
            ext: None,
        })?;
        self.dispatch_trust_task(
            trust_tasks::TASK_PERSONA_CONTACT_GET_1_1,
            payload,
            PERSONA_TT_TIMEOUT,
        )
        .await
    }

    /// `persona/contact/list/1.1` — enumerate contacts in one context.
    pub async fn persona_contact_list(
        &self,
        context_id: &str,
        known_by_persona: Option<&str>,
        changed_since: Option<&str>,
        limit: Option<std::num::NonZeroU64>,
        cursor: Option<&str>,
    ) -> Result<Value, VtaError> {
        let payload = body(PersonaContactListBody {
            context_id: context_id.to_string(),
            known_by_persona: known_by_persona.map(str::to_string),
            changed_since: changed_since.map(str::to_string),
            limit,
            cursor: cursor.map(str::to_string),
            ext: None,
        })?;
        self.dispatch_trust_task(
            trust_tasks::TASK_PERSONA_CONTACT_LIST_1_1,
            payload,
            PERSONA_TT_TIMEOUT,
        )
        .await
    }

    /// `persona/contact/delete/1.0` — forget a contact.
    pub async fn persona_contact_delete(
        &self,
        context_id: &str,
        contact_id: &str,
    ) -> Result<Value, VtaError> {
        let payload = body(PersonaContactDeleteBody {
            context_id: context_id.to_string(),
            contact_id: contact_id.to_string(),
            ext: None,
        })?;
        self.dispatch_trust_task(
            trust_tasks::TASK_PERSONA_CONTACT_DELETE_1_0,
            payload,
            PERSONA_TT_TIMEOUT,
        )
        .await
    }

    // -----------------------------------------------------------------------
    // Disclosure — context-scoped, and deliberately two calls
    // -----------------------------------------------------------------------

    /// `persona/disclosure/preview/1.1` (or `1.0` from a VTA that predates it) — what would this disclosure reveal?
    ///
    /// Signs nothing, sends nothing, and is the **only** way to obtain the
    /// `previewId` that
    /// [`persona_disclosure_present`](Self::persona_disclosure_present)
    /// consumes. The response carries what would be disclosed, what the chosen
    /// renderer would *drop*, how much the disclosure would correlate the
    /// holder, and which claims are unusual for the verifier's stated purpose
    /// — the last so a holder reads the line worth reading rather than
    /// clicking through fourteen equal-weighted fields.
    ///
    /// The preview is single-use and short-lived. One approved an hour ago is
    /// not evidence of approval now.
    pub async fn persona_disclosure_preview(
        &self,
        context_id: &str,
        persona_did: &str,
        verifier_did: &str,
        requested_claims: Vec<String>,
        purpose: Option<&str>,
        renderer: Option<&str>,
    ) -> Result<Value, VtaError> {
        let payload = body(PersonaDisclosurePreviewBody {
            context_id: context_id.to_string(),
            persona_did: persona_did.to_string(),
            verifier_did: verifier_did.to_string(),
            requested_claims,
            purpose: purpose.map(str::to_string),
            renderer: renderer.map(str::to_string),
            ext: None,
        })?;
        self.dispatch_newest_or(
            trust_tasks::TASK_PERSONA_DISCLOSURE_PREVIEW_1_1,
            trust_tasks::TASK_PERSONA_DISCLOSURE_PREVIEW_1_0,
            payload,
        )
        .await
    }

    /// `persona/disclosure/present/1.0` — hand over what the preview showed.
    ///
    /// Consumes `preview_id`. A replay is refused rather than riding the
    /// earlier decision, and a claim that went stale between the two calls
    /// refuses the *whole* disclosure rather than quietly presenting a shorter
    /// one than the holder approved.
    pub async fn persona_disclosure_present(
        &self,
        context_id: &str,
        preview_id: &str,
        challenge: Option<&str>,
        mint: Option<Value>,
    ) -> Result<Value, VtaError> {
        let payload = body(PersonaDisclosurePresentBody {
            context_id: context_id.to_string(),
            preview_id: preview_id.to_string(),
            challenge: challenge.map(str::to_string),
            mint,
            ext: None,
        })?;
        self.dispatch_trust_task(
            trust_tasks::TASK_PERSONA_DISCLOSURE_PRESENT_1_0,
            payload,
            PERSONA_TT_TIMEOUT,
        )
        .await
    }

    /// `persona/disclosure/history/1.1` (or `1.0` from a VTA that predates it) — what was disclosed, to whom, when.
    ///
    /// Omitting `context_id` reads across every context, which is a
    /// holder-scoped read and gated as one.
    pub async fn persona_disclosure_history(
        &self,
        context_id: Option<&str>,
        verifier_did: Option<&str>,
        attribute_type: Option<&str>,
        since: Option<&str>,
        limit: Option<std::num::NonZeroU64>,
        cursor: Option<&str>,
    ) -> Result<Value, VtaError> {
        let payload = body(PersonaDisclosureHistoryBody {
            context_id: context_id.map(str::to_string),
            verifier_did: verifier_did.map(str::to_string),
            attribute_type: attribute_type.map(str::to_string),
            since: since.map(str::to_string),
            limit,
            cursor: cursor.map(str::to_string),
            ext: None,
        })?;
        self.dispatch_newest_or(
            trust_tasks::TASK_PERSONA_DISCLOSURE_HISTORY_1_1,
            trust_tasks::TASK_PERSONA_DISCLOSURE_HISTORY_1_0,
            payload,
        )
        .await
    }

    // -----------------------------------------------------------------------
    // Correlation and renderers — holder-scoped
    // -----------------------------------------------------------------------

    /// `persona/correlation/analyze/1.2` — how linkable would this make me?
    ///
    /// Pass a `candidate` to ask before disclosing rather than after — the
    /// answer is worth more then. Note the inversion the response encodes: a
    /// credential presented **whole** correlates *more* than a self-asserted
    /// value, because the issuer's signature is byte-identical at every
    /// verifier, while a derived proof correlates *less* because it differs on
    /// every presentation.
    pub async fn persona_correlation_analyze(
        &self,
        attribute_id: Option<&str>,
        profile_id: Option<&str>,
        candidate: Option<Value>,
    ) -> Result<Value, VtaError> {
        let payload = body(PersonaCorrelationAnalyzeBody {
            attribute_id: attribute_id.map(str::to_string),
            profile_id: profile_id.map(str::to_string),
            candidate,
            ext: None,
        })?;
        self.dispatch_trust_task(
            trust_tasks::TASK_PERSONA_CORRELATION_ANALYZE_1_2,
            payload,
            PERSONA_TT_TIMEOUT,
        )
        .await
    }

    /// `persona/renderers/list/1.0` — the output formats this VTA can produce,
    /// and what each one cannot carry.
    ///
    /// Worth calling before a preview: a renderer that drops provenance turns
    /// "my employer attested this number" into "this number", and a holder is
    /// owed that before choosing, not after.
    pub async fn persona_renderers_list(&self) -> Result<Value, VtaError> {
        let payload = body(PersonaRenderersListBody { ext: None })?;
        self.dispatch_trust_task(
            trust_tasks::TASK_PERSONA_RENDERERS_LIST_1_0,
            payload,
            PERSONA_TT_TIMEOUT,
        )
        .await
    }

    // -----------------------------------------------------------------------
    // Worlds and the claim-type registry
    // -----------------------------------------------------------------------

    /// `persona/world/put/1.1` — name a part of a life, and say which faces
    /// and attributes belong to it.
    ///
    /// **Both lists replace.** Omitting `face_ids` empties the world rather
    /// than leaving it as it was — the specification is explicit that a member
    /// whose absence meant "keep" would make emptying one impossible. Read the
    /// world first and send the list you want to end up with.
    ///
    /// A face belongs to at most one world (`faceAlreadyPlaced`); an attribute
    /// may belong to several, because a mobile number is genuinely both work
    /// and home.
    pub async fn persona_world_put(
        &self,
        payload: world_put::Payload,
    ) -> Result<world_put::Response, VtaError> {
        let value = self
            .dispatch_trust_task(
                trust_tasks::TASK_PERSONA_WORLD_PUT_1_1,
                body(payload)?,
                PERSONA_TT_TIMEOUT,
            )
            .await?;
        decode(value)
    }

    /// `persona/world/list/1.0` — the parts of a life the holder has named.
    ///
    /// `limit` is a page size, never a cap: follow `nextCursor` to the end, or
    /// draw a partial picture of how someone has arranged their identity.
    pub async fn persona_world_list(
        &self,
        payload: world_list::Payload,
    ) -> Result<world_list::Response, VtaError> {
        let value = self
            .dispatch_trust_task(
                trust_tasks::TASK_PERSONA_WORLD_LIST_1_0,
                body(payload)?,
                PERSONA_TT_TIMEOUT,
            )
            .await?;
        decode(value)
    }

    /// `persona/world/delete/1.0` — unname a part of a life.
    ///
    /// Every face and attribute that belonged to it stays exactly where it
    /// was. There is deliberately no cascading form: an arrangement that could
    /// take its members with it is a folder, and a holder who reads it as a
    /// folder is right to be afraid of it. The response's `releasedFaces` is
    /// how many faces now belong to no world — the honest end of a sentence
    /// that would otherwise read only "deleted".
    pub async fn persona_world_delete(
        &self,
        payload: world_delete::Payload,
    ) -> Result<world_delete::Response, VtaError> {
        let value = self
            .dispatch_trust_task(
                trust_tasks::TASK_PERSONA_WORLD_DELETE_1_0,
                body(payload)?,
                PERSONA_TT_TIMEOUT,
            )
            .await?;
        decode(value)
    }

    /// `persona/claim-types/list/1.0` — the claim-type registry this VTA
    /// resolves against.
    ///
    /// Read it rather than shipping a copy: the registry decides what a client
    /// masks on screen and what it gates behind a step-up, and a stale local
    /// table silently shows a value that should have been hidden. Names the
    /// agent's vocabulary, never the holder's data.
    pub async fn persona_claim_types_list(&self) -> Result<claim_types_list::Response, VtaError> {
        let value = self
            .dispatch_trust_task(
                trust_tasks::TASK_PERSONA_CLAIM_TYPES_LIST_1_0,
                body(claim_types_list::Payload::default())?,
                PERSONA_TT_TIMEOUT,
            )
            .await?;
        decode(value)
    }

    // -----------------------------------------------------------------------
    // Context-local profiles and bindings
    // -----------------------------------------------------------------------

    /// `persona/local/profile/put/1.1` — a profile that lives inside one
    /// context.
    ///
    /// Entries are [`LocalProfileEntry`] — inline only. A context-local
    /// profile cannot reference, pin or override a pool attribute, because
    /// there is nowhere in the type to name one.
    pub async fn persona_local_profile_put(
        &self,
        context_id: &str,
        name: &str,
        entries: Vec<LocalProfileEntry>,
        profile_id: Option<&str>,
        expected_version: Option<u64>,
    ) -> Result<Value, VtaError> {
        let payload = body(PersonaLocalProfilePutBody {
            context_id: context_id.to_string(),
            name: name.to_string(),
            entries,
            profile_id: profile_id.map(str::to_string),
            expected_version,
            ext: None,
        })?;
        self.dispatch_trust_task(
            trust_tasks::TASK_PERSONA_LOCAL_PROFILE_PUT_1_1,
            payload,
            PERSONA_TT_TIMEOUT,
        )
        .await
    }

    /// `persona/local/profile/get/1.0` — read one context-local profile.
    pub async fn persona_local_profile_get(
        &self,
        context_id: &str,
        profile_id: &str,
    ) -> Result<Value, VtaError> {
        let payload = body(PersonaLocalProfileGetBody {
            context_id: context_id.to_string(),
            profile_id: profile_id.to_string(),
            ext: None,
        })?;
        self.dispatch_trust_task(
            trust_tasks::TASK_PERSONA_LOCAL_PROFILE_GET_1_0,
            payload,
            PERSONA_TT_TIMEOUT,
        )
        .await
    }

    /// `persona/local/profile/list/1.0` — enumerate one context's own
    /// profiles.
    pub async fn persona_local_profile_list(
        &self,
        context_id: &str,
        limit: Option<std::num::NonZeroU64>,
        cursor: Option<&str>,
    ) -> Result<Value, VtaError> {
        let payload = body(PersonaLocalProfileListBody {
            context_id: context_id.to_string(),
            limit,
            cursor: cursor.map(str::to_string),
            ext: None,
        })?;
        self.dispatch_trust_task(
            trust_tasks::TASK_PERSONA_LOCAL_PROFILE_LIST_1_0,
            payload,
            PERSONA_TT_TIMEOUT,
        )
        .await
    }

    /// `persona/local/profile/delete/1.0` — remove a context-local profile.
    pub async fn persona_local_profile_delete(
        &self,
        context_id: &str,
        profile_id: &str,
        unbind: bool,
    ) -> Result<Value, VtaError> {
        let payload = body(PersonaLocalProfileDeleteBody {
            context_id: context_id.to_string(),
            profile_id: profile_id.to_string(),
            unbind: unbind.then_some(true),
            ext: None,
        })?;
        self.dispatch_trust_task(
            trust_tasks::TASK_PERSONA_LOCAL_PROFILE_DELETE_1_0,
            payload,
            PERSONA_TT_TIMEOUT,
        )
        .await
    }

    /// `persona/local/binding/set/1.1` (or `1.0` from a VTA that predates it) — bind a persona DID to a
    /// context-local profile.
    ///
    /// The counterpart to [`persona_binding_set`](Self::persona_binding_set)
    /// for an identity that never existed above the context. There is no pool
    /// read on this path at all.
    pub async fn persona_local_binding_set(
        &self,
        context_id: &str,
        persona_did: &str,
        profile_id: Option<&str>,
        label: Option<&str>,
        until: Option<&str>,
        expected_version: Option<u64>,
    ) -> Result<Value, VtaError> {
        let payload = body(PersonaLocalBindingSetBody {
            context_id: context_id.to_string(),
            persona_did: persona_did.to_string(),
            profile_id: profile_id.map(str::to_string),
            label: label.map(str::to_string),
            until: until.map(str::to_string),
            expected_version,
            ext: None,
        })?;
        self.dispatch_newest_or(
            trust_tasks::TASK_PERSONA_LOCAL_BINDING_SET_1_1,
            trust_tasks::TASK_PERSONA_LOCAL_BINDING_SET_1_0,
            payload,
        )
        .await
    }
}
