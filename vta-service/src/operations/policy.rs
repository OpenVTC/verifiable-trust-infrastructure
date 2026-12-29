//! Runtime Policy Decision Point management — the operations behind the
//! canonical `policy/{list,get,upsert,delete}` Trust Tasks.
//!
//! Before this, the VTA had no runtime policy surface: policy rows were written
//! only by the boot installer, and the sole operator control was editing
//! `config.toml` and restarting. That is why the declarative approvals model
//! now lives in a policy row — it is the first thing that needed to be editable
//! at runtime over whatever transport the VTA actually advertises.
//!
//! # Why writing policy is super-admin, and gateable
//!
//! Whoever can write policy can delete the rule that gates them, so `upsert` and
//! `delete` are super-admin. They are deliberately **not** exempt from the PDP
//! gate: an operator who wants two-person control over changes to the gate
//! itself gets it by writing a `consent` rule for `policy/upsert/0.3`, and that
//! is a feature worth having.
//!
//! The lockout that arrangement risks — approvers whose keys are gone — is
//! answered by the offline break-glass (`vta approvals …`, direct keyspace
//! access with the daemon stopped), not by making the surface ungateable. The
//! same trade the mnemonic-export guard and the Mode-B carve-out make: keep the
//! online path strict, keep one physical-possession escape hatch.

use vta_policy::approvals;
use vta_policy::storage;
use vta_policy::types::PolicyModule;

use vta_sdk::protocols::policy_management::{
    DeletePolicyResultBody, GetPolicyResultBody, ListPoliciesResultBody, PolicyModuleView,
    UpsertPolicyBody, UpsertPolicyResultBody,
};

use crate::auth::AuthClaims;
use crate::error::AppError;
use crate::store::KeyspaceHandle;

/// Default page size for `policy/list` when the caller names none.
const DEFAULT_PAGE_SIZE: usize = 50;
/// Ceiling on `limit`, so one call can't be asked to serialize the world.
const MAX_PAGE_SIZE: usize = 200;

fn now_rfc3339() -> String {
    vta_sdk::tt_time::now_rfc3339_offset()
}

fn view(row: PolicyModule) -> PolicyModuleView {
    PolicyModuleView {
        id: row.id,
        name: row.name,
        description: row.description,
        module: row.module,
        applies_to: row.applies_to,
        priority: row.priority,
        enabled: row.enabled,
        version: row.version,
        created_at: row.created_at,
        updated_at: row.updated_at,
        ext: row.ext,
    }
}

/// Whether `auth` may read a policy row. A super-admin reads every row. Anyone
/// else reads the rows that govern them: a global row (empty `applies_to`) and a
/// row naming a context they may act in. A row that applies only to other
/// contexts is not theirs to read (VTI-CTX-002). The admin role alone used to
/// show every context's rules, the defences of tenants the caller has no
/// authority over.
fn policy_visible_to(auth: &AuthClaims, applies_to: &[String]) -> bool {
    auth.is_super_admin()
        || applies_to.is_empty()
        || applies_to.iter().any(|c| auth.has_context_access(c))
}

/// The bytes a `policy/list` cursor is bound to: the caller and the filters.
///
/// A cursor names a position in one caller's view of one filtered listing, so
/// resuming it under another filter set, or as another caller, is refused as a
/// cursor this maintainer did not issue (`policy/list/0.3`). Length-prefixed so
/// that no two filter sets serialise to the same bytes.
fn list_cursor_binding(caller_did: &str, context_id: Option<&str>, enabled_only: bool) -> Vec<u8> {
    let mut out = b"policy/list".to_vec();
    for field in [
        caller_did,
        context_id.unwrap_or(""),
        if enabled_only { "1" } else { "0" },
    ] {
        out.extend_from_slice(&(field.len() as u32).to_be_bytes());
        out.extend_from_slice(field.as_bytes());
    }
    out
}

/// A row's position in the listing order (priority descending, then id), as
/// the bytes a cursor carries: the priority with its sign bit flipped and
/// inverted, so a byte-wise ascending comparison is priority descending, then
/// the id.
fn list_position(priority: i32, id: &str) -> Vec<u8> {
    let mut out = (!((priority as u32) ^ 0x8000_0000)).to_be_bytes().to_vec();
    out.extend_from_slice(id.as_bytes());
    out
}

/// `policy/list/0.3`. Auth: admin (reading policy is not a secret-bearing act,
/// but it does disclose the shape of the VTA's defences).
///
/// Pages by an opaque cursor signed under this keyspace's
/// [`vti_common::pagination::CursorKey`] and bound to the caller and filters:
/// `nextCursor` is present iff more matching rows remain, and a cursor this
/// maintainer did not issue for this listing is refused.
pub async fn list_policies(
    policy_ks: &KeyspaceHandle,
    auth: &AuthClaims,
    context_id: Option<&str>,
    enabled_only: bool,
    cursor: Option<&str>,
    limit: Option<u64>,
    channel: &str,
) -> Result<ListPoliciesResultBody, AppError> {
    auth.require_manage()?;

    let cursor_key = vti_common::pagination::CursorKey::new(policy_ks.clone())
        .get()
        .await?;
    let binding = list_cursor_binding(&auth.did, context_id, enabled_only);
    let resume_after = match cursor {
        Some(wire) => Some(
            vti_common::pagination::Cursor::decode_bound(wire, &cursor_key, &binding)?.last_key,
        ),
        None => None,
    };

    let mut rows = storage::list_policies(policy_ks).await?;
    // Deterministic order: priority desc (the order they actually evaluate in),
    // then id, so paging is stable across calls.
    rows.sort_by(|a, b| b.priority.cmp(&a.priority).then_with(|| a.id.cmp(&b.id)));

    let mut matching: Vec<PolicyModule> = rows
        .into_iter()
        .filter(|r| policy_visible_to(auth, &r.applies_to))
        .filter(|r| !enabled_only || r.enabled)
        .filter(|r| match context_id {
            // An unscoped policy applies everywhere, so it matches every
            // context filter — filtering it out would misreport what governs
            // that context.
            Some(ctx) => r.applies_to.is_empty() || r.applies_to.iter().any(|c| c == ctx),
            None => true,
        })
        .collect();

    if let Some(after) = &resume_after {
        matching.retain(|r| list_position(r.priority, &r.id).as_slice() > after.as_slice());
    }

    let limit = limit
        .map(|n| (n as usize).clamp(1, MAX_PAGE_SIZE))
        .unwrap_or(DEFAULT_PAGE_SIZE);
    let more = matching.len() > limit;
    matching.truncate(limit);
    let next_cursor = if more {
        matching.last().map(|r| {
            vti_common::pagination::Cursor::new(list_position(r.priority, &r.id), 0)
                .encode_bound(&cursor_key, &binding)
        })
    } else {
        None
    };

    tracing::info!(
        channel,
        caller = %auth.did,
        count = matching.len(),
        more,
        "policy list"
    );
    Ok(ListPoliciesResultBody {
        policies: matching.into_iter().map(view).collect(),
        next_cursor,
    })
}

/// `policy/get/0.1`. Auth: admin or initiator, limited to rows it may read
/// ([`policy_visible_to`]).
pub async fn get_policy(
    policy_ks: &KeyspaceHandle,
    auth: &AuthClaims,
    id: &str,
    channel: &str,
) -> Result<GetPolicyResultBody, AppError> {
    auth.require_manage()?;
    // A row outside the caller's reach answers exactly as a missing one does,
    // so `get` cannot be used to discover another context's rules.
    let row = storage::get_policy(policy_ks, id)
        .await?
        .filter(|r| policy_visible_to(auth, &r.applies_to))
        .ok_or_else(|| AppError::NotFound(format!("policy `{id}` not found")))?;
    tracing::info!(channel, caller = %auth.did, policy = id, "policy get");
    Ok(GetPolicyResultBody { policy: view(row) })
}

/// `policy/upsert/0.3`. Auth: super-admin.
///
/// Order of checks is deliberate: authorize, then validate the *content*, then
/// take the optimistic-concurrency decision, then write. A caller with a stale
/// `expectedVersion` and a broken module should hear about the broken module —
/// it is the thing they can fix without re-reading state.
pub async fn upsert_policy(
    policy_ks: &KeyspaceHandle,
    audit: &vta_audit::SharedAuditSink,
    auth: &AuthClaims,
    req: UpsertPolicyBody,
    channel: &str,
) -> Result<UpsertPolicyResultBody, AppError> {
    auth.require_super_admin()?;

    let id = req
        .id
        .clone()
        .unwrap_or_else(|| uuid::Uuid::new_v4().to_string());

    // A module that does not compile is skipped at load time with an error log,
    // which silently un-gates every task it named. Refuse it at the door.
    vta_policy::compile(&req.module, &id)
        .map_err(|e| AppError::Validation(format!("policy `{id}` does not compile: {e}")))?;

    // The reserved declarative row and the declarative `ext` marker must imply
    // each other. Without both guards, an operator could either overwrite the
    // approvals row with unrelated Rego (leaving `pnm approvals list` reporting
    // rules that no longer decide anything) or stand up a second row claiming
    // to be the model.
    let declares = approvals::is_declarative(&req.ext);
    let is_reserved = id == vta_sdk::approvals::DECLARATIVE_POLICY_ID;
    match (is_reserved, declares) {
        (true, true) => {
            let model = approvals::verify_declarative_row(&req.ext, &req.module)?;
            // A rule naming a retired version would never match: refuse it and
            // name the version that replaced it, rather than store a gate that
            // cannot fire.
            if let Some((old, new)) = approvals::retired_task_type_in(&model) {
                return Err(AppError::Validation(format!(
                    "rule names `{old}`, which this VTA no longer serves, so it would never \
                     match. Name `{new}` instead: `pnm approvals remove {old}` then \
                     `pnm approvals require {new} …`"
                )));
            }
        }
        (true, false) => {
            return Err(AppError::Validation(format!(
                "policy id `{id}` is reserved for the declarative approvals model and must carry \
                 its rules in ext[\"{}\"]. Manage it with `pnm approvals`, or use a different id \
                 for hand-authored Rego.",
                vta_sdk::approvals::EXT_KEY_RULES,
            )));
        }
        (false, true) => {
            return Err(AppError::Validation(format!(
                "only the reserved policy id `{}` may carry ext[\"{}\"]; a second declarative row \
                 would make it ambiguous which rules are in force",
                vta_sdk::approvals::DECLARATIVE_POLICY_ID,
                vta_sdk::approvals::EXT_KEY_RULES,
            )));
        }
        (false, false) => {}
    }

    let existing = storage::get_policy(policy_ks, &id).await?;
    if let Some(expected) = req.expected_version {
        let current = existing.as_ref().map_or(0, |r| r.version);
        if expected != current {
            return Err(AppError::Conflict(format!(
                "policy `{id}` is at version {current}, not the expected {expected} — it changed \
                 since you read it. Re-read it and re-apply your change."
            )));
        }
    }

    let now = now_rfc3339();
    let was_created = existing.is_none();
    let row = PolicyModule {
        id: id.clone(),
        name: req.name,
        description: req.description,
        module: req.module,
        applies_to: req.applies_to,
        priority: req.priority.unwrap_or(0),
        enabled: req.enabled,
        version: existing.as_ref().map_or(1, |r| r.version + 1),
        created_at: existing
            .as_ref()
            .map_or_else(|| now.clone(), |r| r.created_at.clone()),
        updated_at: now,
        ext: req.ext,
    };
    storage::store_policy(policy_ks, &row).await?;

    crate::audit::record(
        audit,
        "policy.upsert",
        &auth.did,
        Some(&id),
        "success",
        Some(channel),
        None,
    )
    .await
    .ok();
    tracing::info!(
        channel, caller = %auth.did, policy = %id, version = row.version, was_created,
        "policy upserted"
    );

    Ok(UpsertPolicyResultBody {
        policy: view(row),
        was_created,
    })
}

/// `policy/delete/0.1`. Auth: super-admin.
pub async fn delete_policy(
    policy_ks: &KeyspaceHandle,
    audit: &vta_audit::SharedAuditSink,
    auth: &AuthClaims,
    id: &str,
    expected_version: Option<u64>,
    reason: Option<&str>,
    channel: &str,
) -> Result<DeletePolicyResultBody, AppError> {
    auth.require_super_admin()?;

    // The boot-installed baseline is what every task the operator's own
    // policies do not name falls through to. Deleting it turns the PDP's
    // default-deny into the answer for all of them the moment enforcement is
    // on — and it is only reinstalled when the keyspace is *empty*, so the
    // mistake does not heal on restart.
    if id == vta_policy::defaults::DEFAULT_POLICY_ID {
        return Err(AppError::Validation(format!(
            "`{id}` is the baseline every unmatched task falls through to; deleting it would \
             make the PDP deny them all once enforcement is on, and it is not reinstalled while \
             other policies exist. Disable it (`enabled: false`) if you mean to stop it firing."
        )));
    }

    let existing = storage::get_policy(policy_ks, id)
        .await?
        .ok_or_else(|| AppError::NotFound(format!("policy `{id}` not found")))?;
    if let Some(expected) = expected_version
        && expected != existing.version
    {
        return Err(AppError::Conflict(format!(
            "policy `{id}` is at version {}, not the expected {expected}",
            existing.version
        )));
    }

    let deleted_at = now_rfc3339();
    storage::delete_policy(policy_ks, id).await?;
    crate::audit::record_with_detail(
        audit,
        "policy.delete",
        &auth.did,
        Some(id),
        "success",
        Some(channel),
        None,
        reason,
    )
    .await
    .ok();
    tracing::info!(channel, caller = %auth.did, policy = id, "policy deleted");

    Ok(DeletePolicyResultBody {
        id: id.to_string(),
        deleted_at,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::acl::Role;
    use crate::store::Store;
    use vta_sdk::approvals::{ApprovalRule, DECLARATIVE_POLICY_ID, synthesize_rego};
    use vti_common::config::StoreConfig;

    const ACL_GRANT: &str = "https://trusttasks.org/spec/acl/grant/0.3";
    const HAND_REGO: &str =
        "package vta.policy\nimport rego.v1\ndecision := {\"decision\": \"allow\"}";

    async fn keyspaces() -> (
        KeyspaceHandle,
        vta_audit::SharedAuditSink,
        tempfile::TempDir,
    ) {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::open(&StoreConfig {
            data_dir: dir.path().to_path_buf(),
        })
        .unwrap()
        .with_layouts(crate::keyspaces::layouts::LAYOUTS);
        (
            store.keyspace(vta_keyspaces::POLICY).unwrap(),
            vta_audit::shared_keyspace_sink(store.keyspace(vta_keyspaces::AUDIT).unwrap()),
            dir,
        )
    }

    fn super_admin() -> AuthClaims {
        AuthClaims {
            did: "did:key:zSuperAdmin".into(),
            role: Role::Admin,
            allowed_contexts: Vec::new(),
            session_id: "test-session".into(),
            access_expires_at: 0,
            issued_at: 0,
            amr: Vec::new(),
            acr: String::new(),
        }
    }

    fn admin_only() -> AuthClaims {
        AuthClaims {
            allowed_contexts: vec!["ctx-a".into()],
            ..super_admin()
        }
    }

    fn declarative_body(rules: &[ApprovalRule], module: Option<&str>) -> UpsertPolicyBody {
        UpsertPolicyBody {
            id: Some(DECLARATIVE_POLICY_ID.into()),
            name: "Declarative approvals".into(),
            description: None,
            module: module.map_or_else(|| synthesize_rego(rules), str::to_string),
            applies_to: vec![],
            priority: Some(vta_sdk::approvals::DECLARATIVE_POLICY_PRIORITY),
            enabled: true,
            expected_version: None,
            ext: serde_json::json!({
                vta_sdk::approvals::EXT_KEY_RULES: rules,
                vta_sdk::approvals::EXT_KEY_APPROVER_SETS: {},
            }),
        }
    }

    #[tokio::test]
    async fn a_declarative_row_whose_module_matches_its_rules_is_accepted() {
        let (policy_ks, audit, _d) = keyspaces().await;
        let rules = vec![ApprovalRule::reauth(ACL_GRANT)];
        let out = upsert_policy(
            &policy_ks,
            &audit,
            &super_admin(),
            declarative_body(&rules, None),
            "test",
        )
        .await
        .expect("matching row accepted");
        assert!(out.was_created);
        assert_eq!(out.policy.version, 1);
    }

    /// A rule naming a task version this VTA no longer serves would never match,
    /// so storing it would be a gate that cannot fire. Refused, naming the
    /// version that replaced it.
    #[tokio::test]
    async fn a_rule_naming_a_retired_task_version_is_refused() {
        let (policy_ks, audit, _d) = keyspaces().await;
        let rules = vec![ApprovalRule::reauth(
            "https://trusttasks.org/spec/policy/upsert/0.2",
        )];
        let err = upsert_policy(
            &policy_ks,
            &audit,
            &super_admin(),
            declarative_body(&rules, None),
            "test",
        )
        .await
        .expect_err("a retired task version must be refused");
        assert!(
            matches!(err, AppError::Validation(ref m)
                if m.contains("no longer serves") && m.contains("policy/upsert/0.3")),
            "{err:?}"
        );
    }

    /// The check the whole declarative design rests on: rules that say one
    /// thing and Rego that does another must not be storable, or everything
    /// `pnm approvals list` prints is advisory rather than true.
    #[tokio::test]
    async fn a_declarative_row_whose_module_contradicts_its_rules_is_refused() {
        let (policy_ks, audit, _d) = keyspaces().await;
        let rules = vec![ApprovalRule::reauth(ACL_GRANT)];
        let err = upsert_policy(
            &policy_ks,
            &audit,
            &super_admin(),
            declarative_body(&rules, Some(HAND_REGO)),
            "test",
        )
        .await
        .expect_err("module/rules mismatch must be refused");
        assert!(
            matches!(err, AppError::Validation(ref s) if s.contains("synthesizes to")),
            "got {err:?}"
        );
    }

    /// Overwriting the reserved row with unrelated Rego would leave the
    /// approvals surface reporting rules that no longer decide anything.
    #[tokio::test]
    async fn the_reserved_id_cannot_hold_hand_authored_rego() {
        let (policy_ks, audit, _d) = keyspaces().await;
        let err = upsert_policy(
            &policy_ks,
            &audit,
            &super_admin(),
            UpsertPolicyBody {
                ext: serde_json::Value::Null,
                ..declarative_body(&[], Some(HAND_REGO))
            },
            "test",
        )
        .await
        .expect_err("reserved id without declarative ext must be refused");
        assert!(
            matches!(err, AppError::Validation(ref s) if s.contains("reserved")),
            "got {err:?}"
        );
    }

    /// And the converse: a second row claiming to be the model would make it
    /// ambiguous which rules are in force.
    #[tokio::test]
    async fn only_the_reserved_id_may_carry_declarative_ext() {
        let (policy_ks, audit, _d) = keyspaces().await;
        let rules = vec![ApprovalRule::reauth(ACL_GRANT)];
        let err = upsert_policy(
            &policy_ks,
            &audit,
            &super_admin(),
            UpsertPolicyBody {
                id: Some("impostor".into()),
                ..declarative_body(&rules, None)
            },
            "test",
        )
        .await
        .expect_err("a non-reserved row carrying the rules ext must be refused");
        assert!(
            matches!(err, AppError::Validation(ref s) if s.contains("reserved policy id")),
            "got {err:?}"
        );
    }

    #[tokio::test]
    async fn a_module_that_does_not_compile_is_refused() {
        let (policy_ks, audit, _d) = keyspaces().await;
        let err = upsert_policy(
            &policy_ks,
            &audit,
            &super_admin(),
            UpsertPolicyBody {
                id: Some("broken".into()),
                ext: serde_json::Value::Null,
                ..declarative_body(&[], Some("this is not rego {{{"))
            },
            "test",
        )
        .await
        .expect_err("uncompilable Rego must not seat");
        assert!(
            matches!(err, AppError::Validation(ref s) if s.contains("does not compile")),
            "got {err:?}"
        );
    }

    /// Whoever can write policy can delete the rule that gates them.
    /// VTI-CTX-002: a scoped caller reads the policy that governs it (global
    /// rows and its own contexts'), never another context's. `get` answers a
    /// row outside its reach as NotFound, so it cannot probe for them.
    #[tokio::test]
    async fn a_scoped_caller_reads_only_the_policy_that_governs_it() {
        let (policy_ks, audit, _d) = keyspaces().await;
        for (id, applies_to) in [
            ("global", vec![]),
            ("for-a", vec!["ctx-a".to_string()]),
            ("for-b", vec!["ctx-b".to_string()]),
        ] {
            upsert_policy(
                &policy_ks,
                &audit,
                &super_admin(),
                UpsertPolicyBody {
                    id: Some(id.into()),
                    name: id.into(),
                    description: None,
                    module: HAND_REGO.into(),
                    applies_to,
                    priority: Some(10),
                    enabled: true,
                    expected_version: None,
                    ext: serde_json::json!({}),
                },
                "test",
            )
            .await
            .expect("seed policy");
        }

        let ids = async |auth: &AuthClaims| {
            let mut v: Vec<String> =
                list_policies(&policy_ks, auth, None, false, None, None, "test")
                    .await
                    .unwrap()
                    .policies
                    .into_iter()
                    .map(|p| p.id)
                    .collect();
            v.sort();
            v
        };
        let scoped = ids(&admin_only()).await;
        assert!(scoped.contains(&"global".to_string()), "{scoped:?}");
        assert!(scoped.contains(&"for-a".to_string()), "{scoped:?}");
        assert!(!scoped.contains(&"for-b".to_string()), "{scoped:?}");
        assert!(ids(&super_admin()).await.contains(&"for-b".to_string()));

        let err = get_policy(&policy_ks, &admin_only(), "for-b", "test")
            .await
            .expect_err("another context's policy is not visible");
        assert!(matches!(err, AppError::NotFound(_)), "{err:?}");
        assert!(
            get_policy(&policy_ks, &admin_only(), "for-a", "test")
                .await
                .is_ok()
        );
    }

    /// `policy/list/0.3` pages by cursor: `nextCursor` is present iff more
    /// matching rows remain, the pages partition the listing in its order
    /// (priority descending, then id), and a cursor is refused under other
    /// filters or another caller — "refuse a cursor it did not issue".
    #[tokio::test]
    async fn list_pages_by_a_cursor_bound_to_its_filters() {
        let (policy_ks, audit, _d) = keyspaces().await;
        for (id, priority) in [("a", 5), ("b", 20), ("c", 5), ("d", -3), ("e", 20)] {
            upsert_policy(
                &policy_ks,
                &audit,
                &super_admin(),
                UpsertPolicyBody {
                    id: Some(id.into()),
                    name: id.into(),
                    description: None,
                    module: HAND_REGO.into(),
                    applies_to: vec![],
                    priority: Some(priority),
                    enabled: true,
                    expected_version: None,
                    ext: serde_json::json!({}),
                },
                "test",
            )
            .await
            .expect("seed policy");
        }

        let mut seen = Vec::new();
        let mut cursor: Option<String> = None;
        loop {
            let page = list_policies(
                &policy_ks,
                &super_admin(),
                None,
                false,
                cursor.as_deref(),
                Some(2),
                "test",
            )
            .await
            .expect("page");
            assert!(page.policies.len() <= 2);
            seen.extend(page.policies.into_iter().map(|p| p.id));
            match page.next_cursor {
                Some(next) => cursor = Some(next),
                None => break,
            }
        }
        // Includes the baseline row the installer may have left, so compare
        // only the order of the rows seeded here.
        let ours: Vec<&str> = seen
            .iter()
            .map(String::as_str)
            .filter(|id| ["a", "b", "c", "d", "e"].contains(id))
            .collect();
        assert_eq!(ours, ["b", "e", "a", "c", "d"], "{seen:?}");
        let unique: std::collections::BTreeSet<_> = seen.iter().collect();
        assert_eq!(unique.len(), seen.len(), "no row repeats across pages");

        let first = list_policies(
            &policy_ks,
            &super_admin(),
            None,
            false,
            None,
            Some(1),
            "test",
        )
        .await
        .unwrap();
        let next = first.next_cursor.expect("more rows remain");
        let err = list_policies(
            &policy_ks,
            &super_admin(),
            None,
            true,
            Some(&next),
            Some(1),
            "test",
        )
        .await
        .expect_err("a cursor must not carry across a filter change");
        assert!(matches!(err, AppError::InvalidCursor), "{err:?}");
        let err = list_policies(
            &policy_ks,
            &admin_only_as("did:key:zSomeoneElse"),
            None,
            false,
            Some(&next),
            Some(1),
            "test",
        )
        .await
        .expect_err("a cursor is not another caller's");
        assert!(matches!(err, AppError::InvalidCursor), "{err:?}");
    }

    fn admin_only_as(did: &str) -> AuthClaims {
        AuthClaims {
            did: did.into(),
            ..super_admin()
        }
    }

    #[tokio::test]
    async fn writing_policy_is_super_admin_only() {
        let (policy_ks, audit, _d) = keyspaces().await;
        let err = upsert_policy(
            &policy_ks,
            &audit,
            &admin_only(),
            declarative_body(&[ApprovalRule::reauth(ACL_GRANT)], None),
            "test",
        )
        .await
        .expect_err("a context-scoped admin must not write policy");
        assert!(matches!(err, AppError::Forbidden(_)), "got {err:?}");
    }

    #[tokio::test]
    async fn a_stale_expected_version_conflicts() {
        let (policy_ks, audit, _d) = keyspaces().await;
        let rules = vec![ApprovalRule::reauth(ACL_GRANT)];
        upsert_policy(
            &policy_ks,
            &audit,
            &super_admin(),
            declarative_body(&rules, None),
            "test",
        )
        .await
        .unwrap();

        let err = upsert_policy(
            &policy_ks,
            &audit,
            &super_admin(),
            UpsertPolicyBody {
                // The row is at 1 now; a second operator still holding 0.
                expected_version: Some(0),
                ..declarative_body(&rules, None)
            },
            "test",
        )
        .await
        .expect_err("a stale version must conflict, not silently overwrite");
        assert!(matches!(err, AppError::Conflict(_)), "got {err:?}");
    }

    /// Deleting the baseline would make the PDP deny every task the operator's
    /// own policies do not name, and it is not reinstalled while other rows
    /// exist.
    #[tokio::test]
    async fn the_baseline_cannot_be_deleted() {
        let (policy_ks, audit, _d) = keyspaces().await;
        vta_policy::install_default_policy(&policy_ks, "2026-08-09T00:00:00Z")
            .await
            .unwrap();
        let err = delete_policy(
            &policy_ks,
            &audit,
            &super_admin(),
            vta_policy::defaults::DEFAULT_POLICY_ID,
            None,
            None,
            "test",
        )
        .await
        .expect_err("the baseline must not be deletable");
        assert!(
            matches!(err, AppError::Validation(ref s) if s.contains("baseline")),
            "got {err:?}"
        );
    }
}
