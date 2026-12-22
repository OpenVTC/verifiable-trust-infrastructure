//! The capability gates every key operation passes before it touches key
//! material: export, sign, mint, and whether the caller may name a key at all.
//! Other operations import them (`ensure_may_*`, `require_key_nameable`).

use super::*;

/// The caller's stored ACL entry, for a capability gate.
///
/// `Ok(None)` means the caller has no entry and its role decides — the
/// process-local synthesized identities (the offline CLI's `cli:<channel>`
/// sentinel) and nothing else reach here without one. A store error **refuses**:
/// an unreadable entry must not become a grant, and the caller is told only that
/// the capability could not be confirmed while the operator gets the reason.
pub(super) async fn entry_for_capability_gate(
    acl_ks: &KeyspaceHandle,
    auth: &AuthClaims,
    what: &str,
    capability: &str,
) -> Result<Option<vti_common::acl::AclEntry>, AppError> {
    vti_common::acl::get_acl_entry(acl_ks, &auth.did)
        .await
        .map_err(|e| {
            tracing::error!(
                error = %e, did = %auth.did, capability,
                "could not read the ACL entry for a capability check; refusing"
            );
            AppError::Forbidden(format!(
                "{what} denied: could not confirm that {} carries the {capability} capability",
                auth.did
            ))
        })
}

/// Whether `entry` (or, with none, the caller's role) carries `cap` — the role's
/// set narrowed by the entry's own list, as every capability gate reads it.
pub(super) fn entry_or_role_has(
    entry: Option<&vti_common::acl::AclEntry>,
    auth: &AuthClaims,
    cap: Capability,
) -> bool {
    match entry {
        Some(entry) => vti_common::acl::entry_has_capability(entry, cap),
        None => vti_common::acl::role_has_capability(&auth.role, cap),
    }
}

/// The export gate: the caller must hold [`Capability::KeyExport`] (VTI-VTA-003).
///
/// This is the one implementation of it, and it lives here — in the operation,
/// not in a handler — because the export surface is reachable over REST, DIDComm
/// and the Trust-Task spine (itself carried over HTTPS, DIDComm and TSP). It used
/// to be applied by the `keys/export-secret` handler alone, so the same export
/// over `GET /keys/{id}/secret` or DIDComm `get-key-secret` checked only the
/// admin *role*: an admin narrowed without `key-export` could still take a key by
/// choosing a different transport. Checked in the operation, a transport added
/// later cannot be wired without it.
///
/// Reads the caller's **entry**, so a narrowing that removes `key-export` binds
/// the very next export. Runs before the key or context is looked up, so a
/// refused caller learns nothing about which ids exist.
///
/// The refusal names the exact command that fixes it — the caller is often a
/// service logging at boot, and the person reading that log is the one who has
/// to run it.
pub(crate) async fn ensure_may_export(
    acl_ks: &KeyspaceHandle,
    auth: &AuthClaims,
    what: &str,
) -> Result<(), AppError> {
    let entry = entry_for_capability_gate(acl_ks, auth, what, "key-export").await?;
    if entry_or_role_has(entry.as_ref(), auth, Capability::KeyExport) {
        return Ok(());
    }
    Err(AppError::Forbidden(format!(
        "{what} denied: {} does not carry the key-export capability. Releasing a \
         private key is an export, and VTI-VTA-003 gates export on a capability \
         distinct from using the key; only an admin derives it, so a service that \
         holds a context's keys must be an admin scoped to that context. {}",
        auth.did,
        key_export_fix(entry.as_ref(), &auth.did)
    )))
}

/// What entitled a caller to release a context's secrets; recorded in the
/// audit row of each key released.
///
/// A token: its field is private to this module, so the only way to hold one is
/// to have passed [`context_release_authority`]. A function taking one has been
/// told the gate ran.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ReleaseAuthority {
    kind: AuthorityKind,
    /// The one context an owner's authority covers; `None` for `key-export`.
    context: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum AuthorityKind {
    KeyExport,
    ContextOwner,
}

impl ReleaseAuthority {
    /// The audit `detail` for a row written under this authority.
    pub(crate) fn audit_detail(&self) -> &'static str {
        match self.kind {
            AuthorityKind::KeyExport => "authority=key-export",
            AuthorityKind::ContextOwner => "authority=context-owner",
        }
    }

    /// The token for a caller that has just passed [`ensure_may_export`]. Only the
    /// `keys` module can make it, so the per-key door that did gate can.
    pub(super) fn key_export() -> Self {
        Self {
            kind: AuthorityKind::KeyExport,
            context: None,
        }
    }

    /// Whether this is the context owner's narrower authority.
    pub(crate) fn is_owner(&self) -> bool {
        self.kind == AuthorityKind::ContextOwner
    }

    /// The context an owner's authority is bound to.
    pub(crate) fn owned_context(&self) -> Option<&str> {
        self.context.as_deref()
    }

    /// A token without the gate, for tests of what is done under one.
    #[cfg(test)]
    pub(crate) fn for_test(owner: bool, context: &str) -> Self {
        Self {
            kind: if owner {
                AuthorityKind::ContextOwner
            } else {
                AuthorityKind::KeyExport
            },
            context: owner.then(|| context.to_string()),
        }
    }
}

/// Whether `auth` is the **owner** of exactly `context_id`, for the one act of
/// releasing that context DID's operating secrets (`vta/contexts/secrets`): it
/// is the recorded provisioner ([`crate::contexts::context_provisioner`]) of
/// that context, still reaches it, and still holds [`Capability::ContextCreate`].
///
/// Narrow by construction:
///
/// - only a context created under `context-create` has a provisioner, so a
///   context an administrator made (or one that predates the record) has no
///   owner here and stays admin-only;
/// - the context itself and nothing else: not a descendant, parent or sibling,
///   whoever made them;
/// - a role that derives `key-export` is excluded: an admin narrowed without
///   it was refused on purpose, and being a provisioner must not undo that;
/// - a store error answers `false`.
pub(crate) async fn is_context_owner(
    contexts_ks: &KeyspaceHandle,
    acl_ks: &KeyspaceHandle,
    auth: &AuthClaims,
    context_id: &str,
) -> bool {
    if auth.require_context(context_id).is_err()
        || vti_common::acl::role_has_capability(&auth.role, Capability::KeyExport)
        || !crate::operations::acl::caller_has_capability(acl_ks, auth, Capability::ContextCreate)
            .await
    {
        return false;
    }
    match crate::contexts::context_provisioner(contexts_ks, context_id).await {
        Ok(provisioner) => provisioner.as_deref() == Some(auth.did.as_str()),
        Err(e) => {
            tracing::error!(
                error = %e, did = %auth.did, context = %context_id,
                "could not read a context's provisioner; refusing"
            );
            false
        }
    }
}

/// The authority under which `auth` may release `context_id`'s secrets:
/// [`ensure_may_export`], or else ownership of that context.
///
/// Used only by `vta/contexts/secrets`. Every other export (`keys/export-secret`,
/// the seed and mnemonic, provisioning) keeps [`ensure_may_export`] alone. A
/// caller that is neither gets the `key-export` refusal unchanged, so nothing is
/// learned about which contexts have owners.
pub(crate) async fn context_release_authority(
    acl_ks: &KeyspaceHandle,
    contexts_ks: &KeyspaceHandle,
    auth: &AuthClaims,
    what: &str,
    context_id: &str,
) -> Result<ReleaseAuthority, AppError> {
    let refusal = match ensure_may_export(acl_ks, auth, what).await {
        Ok(()) => return Ok(ReleaseAuthority::key_export()),
        Err(e @ AppError::Forbidden(_)) => e,
        Err(e) => return Err(e),
    };
    if is_context_owner(contexts_ks, acl_ks, auth, context_id).await {
        return Ok(ReleaseAuthority {
            kind: AuthorityKind::ContextOwner,
            context: Some(context_id.to_string()),
        });
    }
    Err(refusal)
}

/// The generic signing-oracle gate: the caller must hold [`Capability::Sign`].
///
/// `Sign` is "the capability to use the key" VTI-VTA-003 distinguishes export
/// from, and the capability VTI-VTA-007 distinguishes from the constrained
/// signing grants (`sign-trust-task`, `room-present`, …). Every role that can
/// reach the oracle derives it, so an un-narrowed entry loses nothing; what this
/// adds is that an operator who narrowed `sign` away from an entry gets the
/// refusal they asked for — before, the role floor was the only check, and the
/// narrowing was silently ignored on every transport.
pub(crate) async fn ensure_may_sign(
    acl_ks: &KeyspaceHandle,
    auth: &AuthClaims,
    what: &str,
) -> Result<(), AppError> {
    ensure_may_sign_caller(acl_ks, auth, what).await.map(drop)
}

/// [`ensure_may_sign`], returning the caller's row it read so the rest of a
/// signature (gate 4) uses the same one instead of reading it again.
pub(super) async fn ensure_may_sign_caller(
    acl_ks: &KeyspaceHandle,
    auth: &AuthClaims,
    what: &str,
) -> Result<CallerAcl, AppError> {
    let entry = entry_for_capability_gate(acl_ks, auth, what, "sign").await?;
    if entry_or_role_has(entry.as_ref(), auth, Capability::Sign) {
        return Ok(CallerAcl(entry));
    }
    Err(AppError::Forbidden(format!(
        "{what} denied: {} does not carry the sign capability",
        auth.did
    )))
}

/// The caller's own ACL row, read once per signature and shared by gate 0
/// ([`ensure_may_sign`]) and gate 4 ([`require_key_in_caller_scope`]).
///
/// Holding one means the read happened. There is no "not loaded yet" state for
/// a gate to mistake for "no row", which is the trap an
/// `Option<Option<AclEntry>>` sets: a caller passing `Some(None)` for a lookup
/// it skipped would silently pass gate 4. Inside, `None` is a caller with no
/// row, which gate 4 treats as nothing to narrow (see its docs).
#[derive(Debug)]
pub(super) struct CallerAcl(Option<vti_common::acl::AclEntry>);

impl CallerAcl {
    /// Read the caller's row. Read errors propagate: a gate that cannot see
    /// the row refuses rather than passes.
    pub(super) async fn read(acl_ks: &KeyspaceHandle, auth: &AuthClaims) -> Result<Self, AppError> {
        Ok(Self(
            vti_common::acl::get_acl_entry(acl_ks, &auth.did).await?,
        ))
    }
}

/// The key-creation gate: the caller must hold [`Capability::KeyMint`].
///
/// `key-mint` is the capability that gates "creating new keys within scope"
/// (VTI spec Appendix C.2), and VTI-ACL-030 makes the entry's effective set —
/// the role's ceiling narrowed by its own list — what decides. `keys/create`
/// used to check the admin *role* instead, at both of its surfaces (the Trust
/// Task handler and `POST /keys`), which was wrong in both directions: an
/// `initiator`, whose ceiling carries `KeyMint`, was refused (Keyring VTI-23 —
/// a least-privilege manager could not mint a persona's keys), and an admin
/// narrowed without `key-mint` was let through.
///
/// Here, in the operation, for the reason [`ensure_may_export`] gives: a
/// transport added later cannot be wired without it. `webvh/dids/create`
/// applies the same capability (`did_webvh::ensure_may_mint`); the context
/// check in [`create_key`] still bounds *where*, and key custody still refuses
/// a caller-chosen derivation path to anyone but a super-admin.
pub(crate) async fn ensure_may_mint_key(
    acl_ks: &KeyspaceHandle,
    auth: &AuthClaims,
    what: &str,
) -> Result<(), AppError> {
    let entry = entry_for_capability_gate(acl_ks, auth, what, "key-mint").await?;
    if entry_or_role_has(entry.as_ref(), auth, Capability::KeyMint) {
        return Ok(());
    }
    Err(AppError::Forbidden(format!(
        "{what} denied: {} does not carry the key-mint capability",
        auth.did
    )))
}

/// The command an operator runs so `did` may export.
///
/// Built from the caller's stored entry, because the right command depends on it:
///
/// - **no entry** — create one, as an admin of the context;
/// - **a non-admin with a context scope** — `change-role` to admin, which keeps the scope
///   (and, like any admin grant, confers the rest of what an admin of that context holds);
/// - **a non-admin with no context** — scope it first: promoting an entry with no contexts
///   would make it a *super*-admin, so that is never suggested;
/// - **an admin narrowed without `key-export`** — re-state the narrowing with `key-export`
///   added, rather than suggesting `--capabilities-all`, which would also undo whatever
///   else the narrowing deliberately removed.
pub(super) fn key_export_fix(entry: Option<&vti_common::acl::AclEntry>, did: &str) -> String {
    use vta_sdk::acl::ActScope;

    let Some(entry) = entry else {
        return format!(
            "Grant it with: pnm acl create --did {did} --role admin --contexts <CONTEXT>"
        );
    };
    if entry.role != crate::acl::Role::Admin {
        let promote = format!(
            "pnm acl change-role --did {did} --from {} --to admin",
            entry.role
        );
        let narrowed = restated_narrowing(entry);
        return match (entry.act_scope(), narrowed) {
            (ActScope::Contexts(_), None) => format!("Grant it with: {promote}"),
            (ActScope::Contexts(_), Some(caps)) => {
                format!("Grant it with: {promote} && pnm acl update {did} --capabilities {caps}")
            }
            // Authorized nowhere (or, defensively, anything else): scope first.
            _ => format!(
                "Scope it to the context first, then promote it: \
                 pnm acl update {did} --contexts <CONTEXT> && {promote}"
            ),
        };
    }
    match restated_narrowing(entry) {
        Some(caps) => format!("Grant it with: pnm acl update {did} --capabilities {caps}"),
        // An un-narrowed admin derives `KeyExport`, so reaching here means something other
        // than the narrowing withheld it — say what to look at rather than guess a command.
        None => format!("Inspect the entry with: pnm acl get {did}"),
    }
}

/// The entry's stored capability list with `key-export` added, as the comma-separated
/// value `pnm acl update --capabilities` takes — or `None` when the entry is not narrowed.
///
/// `--capabilities` *replaces* the list, so the command has to carry every name already
/// there; a bare `--capabilities key-export` would narrow an admin to that one power.
pub(super) fn restated_narrowing(entry: &vti_common::acl::AclEntry) -> Option<String> {
    if entry.capabilities.is_empty() {
        return None;
    }
    let name = |c: &Capability| {
        serde_json::to_value(c)
            .ok()
            .and_then(|v| v.as_str().map(str::to_string))
    };
    let mut names: Vec<String> = entry.capabilities.iter().filter_map(name).collect();
    if let Some(key_export) = name(&Capability::KeyExport)
        && !names.contains(&key_export)
    {
        names.push(key_export);
    }
    Some(names.join(","))
}

/// The refusal of a key the caller may not reach, as
/// [`load_record_in_caller_scope`] gives it.
pub(crate) fn key_out_of_reach(key_id: &str) -> AppError {
    AppError::Forbidden(format!("key `{key_id}` is not within the caller's scope"))
}

/// The refusal of a key that does not exist, given only to a caller who can
/// reach every key.
pub(crate) fn key_absent(key_id: &str) -> AppError {
    AppError::NotFound(format!("key {key_id} not found"))
}

/// Whether `err` is [`load_record_in_caller_scope`]'s answer for `key_id` —
/// absent or out of reach — so a `keys/*` 0.2 door can answer both with the
/// one `keys:notFound` its specification requires (CONVENTIONS §6.4).
pub(crate) fn is_key_unreachable(err: &AppError, key_id: &str) -> bool {
    match (err, key_out_of_reach(key_id), key_absent(key_id)) {
        (AppError::Forbidden(m), AppError::Forbidden(reach), _) => *m == reach,
        (AppError::NotFound(m), _, AppError::NotFound(absent)) => *m == absent,
        _ => false,
    }
}

/// Load the record `key_id` names **for a caller**, answering "absent" and
/// "not yours" identically.
///
/// A caller whose scope is restricted learns nothing about ids outside it: a
/// key that does not exist and a key in a context it cannot act in get the same
/// refusal, with a message that names neither the key's context nor whether it
/// exists. Only a super-admin — who can reach every key — is told a key is
/// absent. Without this, `keys/export-secret` and `keys/sign` were an existence
/// oracle for every key id in the VTA, and their "no access to context: X"
/// refusal also named the context the key lived in.
pub(crate) async fn load_record_in_caller_scope(
    keys_ks: &KeyspaceHandle,
    auth: &AuthClaims,
    key_id: &str,
) -> Result<KeyRecord, AppError> {
    let out_of_reach = || key_out_of_reach(key_id);
    let mut record: Option<KeyRecord> = keys_ks.get(keys::store_key(key_id)).await?;
    // A free-standing name not stored as given is looked up in the caller's
    // own namespace, and nowhere else (`keys/_shared/0.2` CONVENTIONS §6.3,
    // VTI-B084): every door that takes a key id — not only `keys/*` — reaches
    // a key the caller created by the name it was given. The `keys/*` doors
    // resolve before they get here, and hand over a storage id.
    if record.is_none()
        && !vta_keys::owner::is_did_url(key_id)
        && let Some(handle) = vta_keys::owner::handle_of(keys_ks, &auth.did, None).await?
    {
        record = keys_ks
            .get(keys::store_key(&vta_keys::owner::storage_id(
                &handle, key_id,
            )))
            .await?;
    }
    let Some(record) = record else {
        return Err(if auth.is_super_admin() {
            key_absent(key_id)
        } else {
            out_of_reach()
        });
    };
    let reachable = match record.context_id.as_deref() {
        Some(ctx) => auth.has_context_access(ctx),
        None => auth.is_super_admin(),
    };
    if !reachable {
        return Err(out_of_reach());
    }
    Ok(record)
}

/// Whether `auth` may name `key_id` as [`sign_payload`] would let it — the key
/// is in the caller's scope, active, in a context the caller can act in, and
/// inside the caller's own key filter — without signing anything.
///
/// For an act whose entitlement is *control of a key* but which produces no
/// signature: founding a room's group (`rooms/owner/group/create`) is the same
/// gate as issuing the room's credentials, and burning a signature (and a
/// context's daily quota) only to prove the caller could have signed would be
/// a side effect with no purpose. The context policy's signing limit is not
/// consulted for the same reason: nothing is signed.
pub(crate) async fn require_key_nameable(
    keys_ks: &KeyspaceHandle,
    acl_ks: &KeyspaceHandle,
    auth: &AuthClaims,
    key_id: &str,
) -> Result<KeyRecord, AppError> {
    let record = load_record_in_caller_scope(keys_ks, auth, key_id).await?;
    if record.status != KeyStatus::Active {
        return Err(AppError::Validation(format!("key `{key_id}` is revoked")));
    }
    if let Some(ref ctx) = record.context_id {
        auth.require_context(ctx)?;
        let caller = CallerAcl::read(acl_ks, auth).await?;
        // The filter names keys as their owners do (VTI-B084).
        require_key_in_caller_scope(&caller, vta_keys::owner::wire_name(&record))?;
    }
    Ok(record)
}

/// Gate 4 of [`sign_payload`] (#818): the **actor-scoped** key filter.
///
/// Loads the caller's stored ACL row and asks its [`KeyScope`] whether
/// `key_id` is within the entry's `allowed_keys`. Complements the
/// resource-bound `ContextPolicy.signable_keys` (which binds every actor,
/// super-admin included); this one binds *this caller*, and only ever
/// narrows what the context gates already allowed.
///
/// Reads the store rather than the JWT deliberately: an operator narrowing
/// an entry's `allowed_keys` is a privilege reduction, and reading the row
/// live means the reduction binds the subject's **next** sign request — no
/// session revocation, no waiting out an access-token TTL (the trap the
/// VTC's `is_privilege_reduction` path exists to close for claims-borne
/// authority).
///
/// A caller with **no ACL row** passes: the only callers that reach here
/// without one are process-local synthesized identities (the offline CLI's
/// `cli:<channel>` sentinel), whose trust boundary is the OS, and a row
/// deleted mid-session — for whom this preserves today's behaviour exactly
/// (`None` on every existing row is byte-identical, and absence of a row
/// carries no `allowed_keys` to enforce). The decode goes through
/// [`AclEntry::key_scope`], never a bare emptiness test: `Some(∅)` means
/// authorized on **no** keys, the opposite of `None`.
///
/// [`KeyScope`]: vti_common::acl::KeyScope
/// [`AclEntry::key_scope`]: vti_common::acl::AclEntry::key_scope
///
/// `caller` is the row this signature read once (at gate 0 when it ran), so
/// both gates judge the same version of it.
pub(super) fn require_key_in_caller_scope(
    caller: &CallerAcl,
    key_id: &str,
) -> Result<(), AppError> {
    let Some(entry) = caller.0.as_ref() else {
        return Ok(());
    };
    if entry.key_scope().allows(key_id) {
        return Ok(());
    }
    Err(AppError::Forbidden(format!(
        "signing key {key_id} is not in the caller's allowed keys"
    )))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::contexts::create_context;
    use crate::operations::keys::test_support::*;
    use vti_common::acl::Role;

    /// An `initiator` carries `key-mint`, so it creates a key in its own
    /// context. Before, `keys/create` demanded the admin role on both of its
    /// surfaces.
    #[tokio::test]
    async fn vti_23_an_initiator_holding_key_mint_creates_a_key_in_its_context() {
        let h = TestHarness::new().await;
        let auth = scoped_caller(&h, "did:key:zManager", Role::Initiator, vec![]).await;
        let key = create_as(&h, &auth, "test-ctx")
            .await
            .expect("an initiator derives key-mint");
        let record: KeyRecord = h
            .keys_ks
            .get(keys::store_key(&key.key_id))
            .await
            .unwrap()
            .expect("the key exists");
        assert_eq!(record.context_id.as_deref(), Some("test-ctx"));
    }

    /// `key-mint` decides whether; the context scope still decides where.
    #[tokio::test]
    async fn vti_23_key_mint_does_not_reach_outside_the_callers_context() {
        let h = TestHarness::new().await;
        create_context(&h.contexts_ks, "other-ctx", "Other")
            .await
            .expect("create context");
        let auth = scoped_caller(&h, "did:key:zManager", Role::Initiator, vec![]).await;
        let err = create_as(&h, &auth, "other-ctx")
            .await
            .expect_err("another context is out of reach");
        assert!(matches!(err, AppError::Forbidden(_)), "{err:?}");
    }

    /// The entry is read: an admin narrowed without `key-mint` is refused — the
    /// role check let it through — and so is a role whose ceiling lacks it.
    #[tokio::test]
    async fn vti_23_key_create_is_refused_without_key_mint() {
        let h = TestHarness::new().await;
        let narrowed = scoped_caller(
            &h,
            "did:key:zNarrowedAdmin",
            Role::Admin,
            vec![Capability::Sign],
        )
        .await;
        let reader = scoped_caller(&h, "did:key:zReader", Role::Reader, vec![]).await;
        for auth in [narrowed, reader] {
            let err = create_as(&h, &auth, "test-ctx")
                .await
                .expect_err("no key-mint, no key");
            assert!(
                matches!(&err, AppError::Forbidden(m) if m.contains("key-mint")),
                "{}: {err:?}",
                auth.did
            );
        }
    }

    /// A caller holding `key-export` — an admin of the key's context — takes a
    /// key from its context over an end-to-end channel.
    #[tokio::test]
    async fn vti_23_a_holder_of_key_export_exports_a_key_in_its_context() {
        let h = TestHarness::new().await;
        let record = mint_derived(&h, "k-persona").await;
        let auth = scoped_caller(&h, "did:key:zCtxAdmin", Role::Admin, vec![]).await;
        let out = export(
            &h,
            &h.audit,
            &auth,
            "k-persona",
            ExportChannel::EndToEnd("didcomm"),
        )
        .await
        .expect("an admin of the key's context holds key-export");
        assert_eq!(out.key_id, record.key_id);
    }

    /// An `initiator` holds `sign` and not `key-export`, so it is refused on
    /// every channel, at the gate, naming the capability rather than a role.
    #[tokio::test]
    async fn vti_23_an_initiator_is_refused_export_at_the_key_export_gate() {
        let h = TestHarness::new().await;
        mint_derived(&h, "k-persona").await;
        let auth = scoped_caller(&h, "did:key:zManager", Role::Initiator, vec![]).await;
        for channel in every_channel() {
            let err = export(&h, &h.audit, &auth, "k-persona", channel)
                .await
                .expect_err("an initiator does not carry key-export");
            assert!(
                matches!(&err, AppError::Forbidden(m)
                    if m.contains("key-export") && !m.contains("admin role required")),
                "{channel:?}: {err:?}"
            );
        }
    }

    // ── the context owner releases its own context's keys ────────────────

    /// Store `id` as a context cloned from `test-ctx`, recording `provisioner`
    /// as its creator under `context-create` when given.
    async fn add_context(h: &TestHarness, id: &str, provisioner: Option<&str>) {
        let mut record = crate::contexts::get_context(&h.contexts_ks, "test-ctx")
            .await
            .unwrap()
            .expect("the harness context");
        record.id = id.to_string();
        let stored = match provisioner {
            Some(did) => {
                crate::contexts::store_new_provisioned_context(&h.contexts_ks, &record, did).await
            }
            None => crate::contexts::store_new_context(&h.contexts_ks, &record).await,
        };
        assert!(stored.expect("store the context"), "{id} is new");
    }

    async fn mint_in(h: &TestHarness, context: &str, key_id: &str) {
        create_key(
            &h.keys_ks,
            &h.internal_ks,
            &h.contexts_ks,
            &h.engine,
            &h.audit,
            &h.acl_ks,
            &h.super_admin_auth(),
            CreateKeyParams {
                owner_handle: None,
                internal: false,
                key_type: KeyType::Ed25519,
                derivation_path: None,
                key_id: Some(key_id.to_string()),
                mnemonic: None,
                label: None,
                context_id: Some(context.to_string()),
            },
            "test",
        )
        .await
        .expect("mint a key");
    }

    /// A caller on `role` scoped to `contexts`, holding `capabilities`.
    async fn caller_in(
        h: &TestHarness,
        did: &str,
        role: Role,
        contexts: &[&str],
        capabilities: Vec<Capability>,
    ) -> AuthClaims {
        let auth = AuthClaims {
            did: did.to_string(),
            role: role.clone(),
            allowed_contexts: contexts.iter().map(|c| (*c).to_string()).collect(),
            session_id: format!("{did}-session"),
            access_expires_at: 0,
            issued_at: 0,
            amr: Vec::new(),
            acr: String::new(),
        };
        vti_common::acl::store_acl_entry(
            &h.acl_ks,
            &vti_common::acl::AclEntry::new(did, role, "did:key:zRoot")
                .with_contexts(auth.allowed_contexts.clone())
                .with_capabilities(capabilities),
        )
        .await
        .expect("store the caller's entry");
        auth
    }

    const OWNER: &str = "did:key:zOwner";

    /// Tree: `gw` (admin-made), `gw/a` (OWNER's), `gw/a/sub` (admin-made),
    /// `gw/a/sub2` (another provisioner's), `gw/ab` (another provisioner's, a
    /// look-alike of `gw/a`), `gw/b` (another provisioner's), `other` (unrelated).
    async fn owner_tree(h: &TestHarness) {
        add_context(h, "gw", None).await;
        add_context(h, "gw/a", Some(OWNER)).await;
        add_context(h, "gw/a/sub", None).await;
        add_context(h, "gw/a/sub2", Some("did:key:zOther")).await;
        add_context(h, "gw/ab", Some("did:key:zOther")).await;
        add_context(h, "gw/b", Some("did:key:zOther")).await;
        add_context(h, "other", None).await;
        mint_in(h, "gw/a", "k-a").await;
    }

    async fn owner_auth(h: &TestHarness) -> AuthClaims {
        caller_in(
            h,
            OWNER,
            Role::Initiator,
            &["gw"],
            vec![Capability::ContextCreate],
        )
        .await
    }

    async fn authority_for(
        h: &TestHarness,
        auth: &AuthClaims,
        context: &str,
    ) -> Result<ReleaseAuthority, AppError> {
        context_release_authority(
            &h.acl_ks,
            &h.contexts_ks,
            auth,
            "vta/contexts/secrets",
            context,
        )
        .await
    }

    /// VTI-VTA-003: the recorded provisioner of a context releases that context.
    #[tokio::test]
    async fn vti_vta_003_the_owner_releases_its_own_context() {
        let h = TestHarness::new().await;
        owner_tree(&h).await;
        let auth = owner_auth(&h).await;
        assert_eq!(
            authority_for(&h, &auth, "gw/a").await.unwrap(),
            ReleaseAuthority::for_test(true, "gw/a")
        );
    }

    /// Exactly that context: not a descendant (made by an admin or by another
    /// provisioner), not a parent, a sibling, a look-alike prefix or an
    /// unrelated context. Each is the plain `key-export` refusal.
    #[tokio::test]
    async fn vti_vta_003_ownership_is_exactly_the_one_context() {
        let h = TestHarness::new().await;
        owner_tree(&h).await;
        let auth = owner_auth(&h).await;
        for ctx in [
            "gw",
            "gw/a/sub",
            "gw/a/sub2",
            "gw/ab",
            "gw/b",
            "other",
            "gw/nope",
        ] {
            let err = authority_for(&h, &auth, ctx).await.expect_err(ctx);
            assert!(
                matches!(&err, AppError::Forbidden(m) if m.contains("key-export")),
                "{ctx}: {err:?}"
            );
        }
        // And the look-alike cannot be reached through `gw/a`'s ownership the
        // other way round: an owner of `gw/ab` does not own `gw/a`.
        let neighbour = caller_in(
            &h,
            "did:key:zOther",
            Role::Initiator,
            &["gw"],
            vec![Capability::ContextCreate],
        )
        .await;
        authority_for(&h, &neighbour, "gw/a")
            .await
            .expect_err("owner of gw/ab does not own gw/a");
    }

    /// A scoped initiator that did not create the context, or that no longer
    /// holds `context-create`, is a non-owner.
    #[tokio::test]
    async fn vti_vta_003_a_non_owner_initiator_is_refused() {
        let h = TestHarness::new().await;
        owner_tree(&h).await;
        let stranger = caller_in(
            &h,
            "did:key:zStranger",
            Role::Initiator,
            &["gw"],
            vec![Capability::ContextCreate],
        )
        .await;
        let lapsed = caller_in(&h, OWNER, Role::Initiator, &["gw"], vec![Capability::Sign]).await;
        for auth in [stranger, lapsed] {
            let err = authority_for(&h, &auth, "gw/a")
                .await
                .expect_err("not the owner");
            assert!(
                matches!(err, AppError::Forbidden(_)),
                "{}: {err:?}",
                auth.did
            );
        }
    }

    /// An admin narrowed without `key-export` stays refused even as the
    /// provisioner: the owner path never undoes a narrowing.
    #[tokio::test]
    async fn vti_vta_003_a_narrowed_admin_owner_stays_refused() {
        let h = TestHarness::new().await;
        owner_tree(&h).await;
        let auth = caller_in(
            &h,
            OWNER,
            Role::Admin,
            &["gw"],
            vec![Capability::ContextCreate, Capability::Sign],
        )
        .await;
        authority_for(&h, &auth, "gw/a")
            .await
            .expect_err("narrowed away");
    }

    /// The owner path opens nothing else: no per-key `keys/export-secret`, no
    /// REST, no mnemonic.
    #[tokio::test]
    async fn vti_vta_003_the_owner_has_no_per_key_door_and_no_mnemonic() {
        let h = TestHarness::new().await;
        owner_tree(&h).await;
        let auth = owner_auth(&h).await;
        for channel in every_channel() {
            let err = export(&h, &h.audit, &auth, "k-a", channel)
                .await
                .expect_err("keys/export-secret stays key-export only");
            assert!(
                matches!(&err, AppError::Forbidden(m) if m.contains("key-export")),
                "{channel:?}: {err:?}"
            );
        }
        let err = ensure_may_export(&h.acl_ks, &auth, "attestation/mnemonic-export")
            .await
            .expect_err("the mnemonic stays admin-only");
        assert!(matches!(err, AppError::Forbidden(_)), "{err:?}");
    }

    /// Admins are unchanged: authority is `key-export`, owner or not.
    #[tokio::test]
    async fn vti_vta_003_an_admin_keeps_key_export_authority() {
        let h = TestHarness::new().await;
        owner_tree(&h).await;
        let auth = caller_in(&h, "did:key:zAdmin", Role::Admin, &["gw"], vec![]).await;
        assert_eq!(
            authority_for(&h, &auth, "gw/b").await.unwrap(),
            ReleaseAuthority::for_test(false, "")
        );
        export(
            &h,
            &h.audit,
            &auth,
            "k-a",
            ExportChannel::EndToEnd("didcomm"),
        )
        .await
        .expect("an admin of gw exports a key of gw/a");
    }
}
