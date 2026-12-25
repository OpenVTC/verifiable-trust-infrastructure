//! Server half of the declarative approvals model.
//!
//! The model itself — [`ApprovalRule`], the approver sets, and the Rego
//! synthesizer — lives in `vta_sdk::approvals` so the CLI and the VTA derive
//! from one implementation. This module is what the VTA adds on top: reading
//! the reserved policy row, checking a submitted row against the rules it
//! claims to encode, and building the row when seeding a fresh install.
//!
//! # The byte-compare
//!
//! Canonical `policy/upsert` treats `module` as client-authored and
//! authoritative, so the VTA must not synthesize over what a caller sent. It
//! instead re-derives the module from `ext["openvtc.approvals"]` and rejects the
//! write unless the two are byte-identical ([`verify_declarative_row`]).
//!
//! The alternative — trusting `module` and treating `ext` as decoration — would
//! mean the rules an operator reads back through `pnm approvals list` need not
//! describe the Rego that actually decides. This check is what makes the
//! declarative view *true* rather than advisory.

use vta_sdk::approvals::{
    ApprovalRule, ApprovalsError, ApproverSets, DECLARATIVE_POLICY_ID, DECLARATIVE_POLICY_NAME,
    DECLARATIVE_POLICY_PRIORITY, EXT_KEY_APPROVER_SETS, EXT_KEY_RULES, applicable_rule,
    synthesize_rego, validate,
};
use vti_common::error::AppError;
use vti_common::store::KeyspaceHandle;

use super::storage;
use super::types::PolicyModule;

/// The declarative approvals model as stored on the reserved policy row.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct DeclarativeModel {
    pub rules: Vec<ApprovalRule>,
    pub approver_sets: ApproverSets,
}

impl DeclarativeModel {
    /// The rule governing `type_uri` in `context_id`, if any (VTI-APV-001).
    ///
    /// A scoped rule covers each context it names and every descendant of one;
    /// the rule naming the deepest such context wins, and an unscoped rule
    /// applies only where no scoped rule does
    /// ([`vta_sdk::approvals::applicable_rule`], the precedence the synthesized
    /// module encodes).
    pub fn rule_for(&self, type_uri: &str, context_id: &str) -> Option<&ApprovalRule> {
        applicable_rule(&self.rules, type_uri, context_id)
    }

    /// Members of a named approver set. Absent or empty both read as "nobody",
    /// which the gate treats as fail-closed.
    pub fn approver_set(&self, name: &str) -> &[String] {
        self.approver_sets.get(name).map_or(&[], Vec::as_slice)
    }
}

fn ext_field<T: serde::de::DeserializeOwned + Default>(
    ext: &serde_json::Value,
    key: &str,
) -> Result<T, AppError> {
    match ext.get(key) {
        None | Some(serde_json::Value::Null) => Ok(T::default()),
        Some(v) => serde_json::from_value(v.clone()).map_err(|e| {
            AppError::Validation(format!(
                "policy ext[\"{key}\"] is not the expected shape: {e}"
            ))
        }),
    }
}

/// Whether `ext` marks a row as carrying the declarative model.
///
/// Keyed on the rules member alone: a row with approver sets but no rules is
/// still declarative (an operator staging sets before the rules that use them).
pub fn is_declarative(ext: &serde_json::Value) -> bool {
    ext.get(EXT_KEY_RULES).is_some_and(|v| !v.is_null())
}

/// Parse the declarative model out of a row's `ext`.
pub fn model_from_ext(ext: &serde_json::Value) -> Result<DeclarativeModel, AppError> {
    Ok(DeclarativeModel {
        rules: ext_field(ext, EXT_KEY_RULES)?,
        approver_sets: ext_field(ext, EXT_KEY_APPROVER_SETS)?,
    })
}

/// Render a model back into the `ext` object a policy row carries.
pub fn model_to_ext(model: &DeclarativeModel) -> serde_json::Value {
    serde_json::json!({
        EXT_KEY_RULES: model.rules,
        EXT_KEY_APPROVER_SETS: model.approver_sets,
    })
}

fn map_validation(e: ApprovalsError) -> AppError {
    AppError::Validation(e.to_string())
}

/// Validate a submitted declarative row: the rules must be coherent, and
/// `module` must be exactly what those rules synthesize to.
///
/// Returns the parsed model so the caller does not deserialize twice.
pub fn verify_declarative_row(
    ext: &serde_json::Value,
    module: &str,
) -> Result<DeclarativeModel, AppError> {
    let model = model_from_ext(ext)?;
    validate(&model.rules, &model.approver_sets).map_err(map_validation)?;

    let expected = synthesize_rego(&model.rules);
    if module != expected {
        return Err(AppError::Validation(format!(
            "the submitted `module` is not what ext[\"{EXT_KEY_RULES}\"] synthesizes to, so the \
             rules would not describe the policy that decides. Regenerate it from the rules \
             (the CLI does this for you) rather than editing the Rego by hand. Expected {} \
             bytes, got {}.",
            expected.len(),
            module.len(),
        )));
    }
    Ok(model)
}

/// Build the reserved policy row for `model`.
///
/// `version` is the caller's business (an upsert increments; a seed starts at
/// 1), as are the timestamps — this crate takes no clock.
pub fn declarative_row(
    model: &DeclarativeModel,
    version: u64,
    now_rfc3339: &str,
    created_at: &str,
) -> PolicyModule {
    PolicyModule {
        id: DECLARATIVE_POLICY_ID.to_string(),
        name: DECLARATIVE_POLICY_NAME.to_string(),
        description: Some(
            "Declarative approval rules (which tasks need re-authentication or consent). \
             Managed with `pnm approvals`; the Rego module is derived from the rules and \
             verified on write."
                .to_string(),
        ),
        module: synthesize_rego(&model.rules),
        applies_to: Vec::new(),
        priority: DECLARATIVE_POLICY_PRIORITY,
        enabled: true,
        version,
        created_at: created_at.to_string(),
        updated_at: now_rfc3339.to_string(),
        ext: model_to_ext(model),
    }
}

/// Task types this VTA no longer serves, each with the version that replaced
/// it.
///
/// An approval rule names a task by its exact versioned Type URI (the
/// synthesized Rego compares `input.request.typeUri` for equality), so a rule
/// left naming a version the VTA stopped serving would never match again: the
/// task it was written to gate would run ungated, with nothing to say so. That
/// is a gate failing **open** on an upgrade. [`migrate_retired_task_types`]
/// moves such rules to the successor at boot, and the policy write path refuses
/// a new rule naming a retired type ([`retired_task_type_in`]).
///
/// Extend this table whenever a dispatched task version is retired.
pub const RETIRED_TASK_TYPES: &[(&str, &str)] = &[
    (
        "https://trusttasks.org/spec/acl/change-role/0.1",
        "https://trusttasks.org/spec/acl/change-role/0.3",
    ),
    (
        "https://trusttasks.org/spec/acl/change-role/0.2",
        "https://trusttasks.org/spec/acl/change-role/0.3",
    ),
    (
        "https://trusttasks.org/spec/acl/grant/0.1",
        "https://trusttasks.org/spec/acl/grant/0.3",
    ),
    (
        "https://trusttasks.org/spec/acl/grant/0.2",
        "https://trusttasks.org/spec/acl/grant/0.3",
    ),
    (
        "https://trusttasks.org/spec/acl/list/0.1",
        "https://trusttasks.org/spec/acl/list/0.4",
    ),
    (
        "https://trusttasks.org/spec/acl/list/0.3",
        "https://trusttasks.org/spec/acl/list/0.4",
    ),
    (
        "https://trusttasks.org/spec/acl/revoke/0.1",
        "https://trusttasks.org/spec/acl/revoke/0.3",
    ),
    (
        "https://trusttasks.org/spec/acl/revoke/0.2",
        "https://trusttasks.org/spec/acl/revoke/0.3",
    ),
    (
        "https://trusttasks.org/spec/acl/show/0.1",
        "https://trusttasks.org/spec/acl/show/0.3",
    ),
    (
        "https://trusttasks.org/spec/acl/show/0.2",
        "https://trusttasks.org/spec/acl/show/0.3",
    ),
    (
        "https://trusttasks.org/spec/acl/update/0.1",
        "https://trusttasks.org/spec/acl/update/0.3",
    ),
    (
        "https://trusttasks.org/spec/acl/update/0.2",
        "https://trusttasks.org/spec/acl/update/0.3",
    ),
    (
        "https://trusttasks.org/spec/audit/list/0.1",
        "https://trusttasks.org/spec/audit/list/0.2",
    ),
    (
        "https://trusttasks.org/spec/auth/authenticate/0.1",
        "https://trusttasks.org/spec/auth/authenticate/0.3",
    ),
    (
        "https://trusttasks.org/spec/auth/authenticate/0.2",
        "https://trusttasks.org/spec/auth/authenticate/0.3",
    ),
    (
        "https://trusttasks.org/spec/auth/step-up/approve-response/0.1",
        "https://trusttasks.org/spec/auth/step-up/approve-response/0.7",
    ),
    (
        "https://trusttasks.org/spec/auth/step-up/approve-response/0.2",
        "https://trusttasks.org/spec/auth/step-up/approve-response/0.7",
    ),
    (
        "https://trusttasks.org/spec/auth/step-up/approve-response/0.3",
        "https://trusttasks.org/spec/auth/step-up/approve-response/0.7",
    ),
    (
        "https://trusttasks.org/spec/auth/step-up/approve-response/0.4",
        "https://trusttasks.org/spec/auth/step-up/approve-response/0.7",
    ),
    (
        "https://trusttasks.org/spec/auth/step-up/approve-response/0.5",
        "https://trusttasks.org/spec/auth/step-up/approve-response/0.7",
    ),
    (
        "https://trusttasks.org/spec/auth/step-up/approve-response/0.6",
        "https://trusttasks.org/spec/auth/step-up/approve-response/0.7",
    ),
    (
        "https://trusttasks.org/spec/policy/list/0.2",
        "https://trusttasks.org/spec/policy/list/0.3",
    ),
    (
        "https://trusttasks.org/spec/policy/upsert/0.2",
        "https://trusttasks.org/spec/policy/upsert/0.3",
    ),
    (
        "https://trusttasks.org/spec/task-consent/decision/0.1",
        "https://trusttasks.org/spec/task-consent/decision/0.2",
    ),
    (
        "https://trusttasks.org/spec/trust-task-discovery/0.1",
        "https://trusttasks.org/spec/trust-task-discovery/0.3",
    ),
];

/// The version that replaced `task_type`, when it names a retired one.
pub fn successor_of(task_type: &str) -> Option<&'static str> {
    RETIRED_TASK_TYPES
        .iter()
        .find(|(old, _)| *old == task_type)
        .map(|(_, new)| *new)
}

/// The first rule in `model` naming a retired task type, with its successor.
pub fn retired_task_type_in(model: &DeclarativeModel) -> Option<(&str, &'static str)> {
    model
        .rules
        .iter()
        .find_map(|r| successor_of(&r.task_type).map(|new| (r.task_type.as_str(), new)))
}

/// Move every declarative rule naming a retired task type to its successor,
/// rewriting the reserved row (new version, re-synthesized module). Returns the
/// `(old, new)` pairs moved; empty when nothing named a retired type, in which
/// case nothing is written.
///
/// Run at boot, after the row is seeded, so neither a stored row nor a config
/// seed written against an older release leaves a gate that can no longer
/// fire. The moved model is validated and its module compile-checked before it
/// is written: if the move would make two rules collide (an operator who had
/// written rules for both versions), the row is left as it is and the error is
/// returned, so the operator is told at boot rather than discovering it later.
pub async fn migrate_retired_task_types(
    policy_ks: &KeyspaceHandle,
    now_rfc3339: &str,
) -> Result<Vec<(String, String)>, AppError> {
    let Some(row) = storage::get_policy(policy_ks, DECLARATIVE_POLICY_ID).await? else {
        return Ok(Vec::new());
    };
    let mut model = model_from_ext(&row.ext)?;
    let mut moved = Vec::new();
    for rule in &mut model.rules {
        if let Some(new) = successor_of(&rule.task_type) {
            moved.push((rule.task_type.clone(), new.to_string()));
            rule.task_type = new.to_string();
        }
    }
    if moved.is_empty() {
        return Ok(moved);
    }
    validate(&model.rules, &model.approver_sets).map_err(|e| {
        AppError::Validation(format!(
            "approval rules name task versions this VTA no longer serves ({}), and moving them \
             to the current versions would make them invalid: {e}. Edit the rules with `pnm \
             approvals` so each names a current version",
            moved
                .iter()
                .map(|(old, new)| format!("{old} → {new}"))
                .collect::<Vec<_>>()
                .join(", ")
        ))
    })?;
    let migrated = declarative_row(&model, row.version + 1, now_rfc3339, &row.created_at);
    super::engine::compile(&migrated.module, DECLARATIVE_POLICY_ID)?;
    storage::store_policy(policy_ks, &migrated).await?;
    Ok(moved)
}

/// Re-derive the reserved row's module from its rules when the stored module is
/// not what this release synthesizes, rewriting the row (new version). Returns
/// whether it wrote.
///
/// The rules in `ext` are authoritative and the module only their rendering,
/// so a rendering that changed between releases — scoped rules now covering
/// descendant contexts and yielding to deeper scopes (VTI-APV-001) — must
/// reach a row written before it, or that row would go on deciding by the old
/// guards. Run at boot. A model this release refuses is left as it is and the
/// error returned, so boot reports it rather than silently rewriting it.
pub async fn resynthesize_stale_module(
    policy_ks: &KeyspaceHandle,
    now_rfc3339: &str,
) -> Result<bool, AppError> {
    let Some(row) = storage::get_policy(policy_ks, DECLARATIVE_POLICY_ID).await? else {
        return Ok(false);
    };
    if !is_declarative(&row.ext) {
        return Ok(false);
    }
    let model = model_from_ext(&row.ext)?;
    if row.module == synthesize_rego(&model.rules) {
        return Ok(false);
    }
    validate(&model.rules, &model.approver_sets).map_err(|e| {
        AppError::Validation(format!(
            "the stored approval rules no longer validate, so their module was not \
             re-derived: {e}. Edit the rules with `pnm approvals`"
        ))
    })?;
    let mut rewritten = declarative_row(&model, row.version + 1, now_rfc3339, &row.created_at);
    // Keep what the row carried beyond the model (enabled, applies_to,
    // priority, description): only the module is re-derived.
    rewritten.enabled = row.enabled;
    rewritten.applies_to = row.applies_to.clone();
    rewritten.priority = row.priority;
    rewritten.description = row.description.clone();
    super::engine::compile(&rewritten.module, DECLARATIVE_POLICY_ID)?;
    storage::store_policy(policy_ks, &rewritten).await?;
    Ok(true)
}

/// Read the declarative model from the policy keyspace.
///
/// A missing row is an empty model, not an error: a VTA that has never had an
/// approval rule gates nothing, which is the shipping default.
pub async fn load(policy_ks: &KeyspaceHandle) -> Result<DeclarativeModel, AppError> {
    match storage::get_policy(policy_ks, DECLARATIVE_POLICY_ID).await? {
        Some(row) => model_from_ext(&row.ext),
        None => Ok(DeclarativeModel::default()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::engine;
    use crate::types::{
        Consumer, Discloses, Disposition, Exposure, PolicyInput, PolicyRequest, SideEffectLevel,
    };
    use vta_sdk::approvals::Requires;

    const ACL_GRANT: &str = "https://trusttasks.org/spec/acl/grant/0.3";
    const WEBVH_UPDATE: &str = "https://trusttasks.org/spec/vta/webvh/dids/update/1.0";

    fn model(rules: Vec<ApprovalRule>, sets: &[(&str, &[&str])]) -> DeclarativeModel {
        DeclarativeModel {
            rules,
            approver_sets: sets
                .iter()
                .map(|(k, v)| {
                    (
                        k.to_string(),
                        v.iter().map(|s| s.to_string()).collect::<Vec<_>>(),
                    )
                })
                .collect(),
        }
    }

    fn input(type_uri: &str, context_id: &str) -> PolicyInput {
        PolicyInput {
            request: PolicyRequest {
                type_uri: type_uri.to_string(),
                kind: None,
                subject: None,
                payload_digest: None,
                side_effects: SideEffectLevel::Mutating,
                exposure: Exposure {
                    discloses: Discloses::None,
                    acts_as_subject: false,
                },
            },
            site: None,
            context_id: context_id.to_string(),
            consumer: Consumer {
                did: "did:key:zRequester".to_string(),
                kind: None,
                device_id: None,
                last_user_verification_at: None,
                network_class: None,
                acr: Some("aal1".to_string()),
                amr: vec!["did".to_string()],
            },
        }
    }

    /// The whole design rests on the synthesized module being valid Rego. A
    /// generator that emits text regorus rejects would fail closed at the gate
    /// (a policy that won't compile is skipped), silently un-gating every task
    /// it named — so this compiles AND evaluates.
    #[test]
    fn synthesized_module_compiles_and_decides() {
        let mut consent = ApprovalRule::consent(WEBVH_UPDATE, "ops");
        consent.min_approvals = Some(2);
        consent.exclude_requester = Some(true);
        let m = model(
            vec![ApprovalRule::reauth(ACL_GRANT), consent],
            &[("ops", &["did:key:zA", "did:key:zB"])],
        );

        let compiled = engine::compile(&synthesize_rego(&m.rules), "test")
            .expect("synthesized module must compile");

        let d = engine::evaluate_decision(&compiled, &input(ACL_GRANT, "ctx"))
            .unwrap()
            .expect("reauth rule must fire");
        assert_eq!(d.decision, Disposition::RequireStepUp);

        let d = engine::evaluate_decision(&compiled, &input(WEBVH_UPDATE, "ctx"))
            .unwrap()
            .expect("consent rule must fire");
        assert_eq!(d.decision, Disposition::RequireConsent);
        let rc = d.require_consent.expect("requireConsent carrier");
        assert_eq!(rc.approver_set, "ops");
        assert_eq!(rc.min_approvals, 2);
        assert!(rc.exclude_requester);

        // A task the model does not name: the module abstains so the baseline
        // underneath decides.
        assert!(
            engine::evaluate_decision(
                &compiled,
                &input("https://trusttasks.org/spec/acl/list/0.4", "ctx")
            )
            .unwrap()
            .is_none()
        );
    }

    /// Context scoping must actually scope — a rule bound to `openvtc` must not
    /// gate the same task in another context.
    #[test]
    fn context_scoped_rules_compile_and_only_fire_in_scope() {
        let mut scoped = ApprovalRule::reauth(ACL_GRANT);
        scoped.contexts = vec!["openvtc".into(), "other".into()];
        let m = model(vec![scoped], &[]);
        let compiled = engine::compile(&synthesize_rego(&m.rules), "test").unwrap();

        for ctx in ["openvtc", "other"] {
            assert!(
                engine::evaluate_decision(&compiled, &input(ACL_GRANT, ctx))
                    .unwrap()
                    .is_some(),
                "rule should fire in {ctx}"
            );
        }
        assert!(
            engine::evaluate_decision(&compiled, &input(ACL_GRANT, "elsewhere"))
                .unwrap()
                .is_none()
        );
    }

    /// Two disjoint scoped rules for one task type are legal, and each must
    /// compile into a module whose complete rules never both fire.
    #[test]
    fn disjoint_scoped_rules_do_not_conflict_at_eval() {
        let mut a = ApprovalRule::reauth(ACL_GRANT);
        a.contexts = vec!["x".into()];
        let mut b = ApprovalRule::consent(ACL_GRANT, "ops");
        b.contexts = vec!["y".into()];
        let m = model(vec![a, b], &[("ops", &["did:key:zA"])]);
        let compiled = engine::compile(&synthesize_rego(&m.rules), "test").unwrap();

        assert_eq!(
            engine::evaluate_decision(&compiled, &input(ACL_GRANT, "x"))
                .unwrap()
                .unwrap()
                .decision,
            Disposition::RequireStepUp
        );
        assert_eq!(
            engine::evaluate_decision(&compiled, &input(ACL_GRANT, "y"))
                .unwrap()
                .unwrap()
                .decision,
            Disposition::RequireConsent
        );
    }

    fn evaluate(compiled: &engine::CompiledPolicy, ctx: &str) -> Option<Disposition> {
        engine::evaluate_decision(compiled, &input(ACL_GRANT, ctx))
            .unwrap()
            .map(|d| d.decision)
    }

    /// VTI-APV-001: a scoped rule covers descendants (segment-wise), the
    /// deepest scope wins, and the unscoped rule decides only outside every
    /// scope — in the Rego that decides, not just in the lookup.
    #[test]
    fn vti_apv_001_scoped_rules_cover_descendants_and_the_deepest_wins() {
        let mut outer = ApprovalRule::consent(ACL_GRANT, "ops");
        outer.contexts = vec!["acme".into()];
        let mut inner = ApprovalRule::reauth(ACL_GRANT);
        inner.contexts = vec!["acme/eng".into()];
        let mut deepest = ApprovalRule::consent(ACL_GRANT, "ops");
        deepest.contexts = vec!["acme/eng/secure".into()];
        // The unscoped rule is a consent rule that names a second set, so it
        // is told apart from `outer` by the set it names.
        let unscoped = ApprovalRule::consent(ACL_GRANT, "fallback");
        let m = model(
            vec![unscoped, outer, inner, deepest],
            &[("ops", &["did:key:zA"]), ("fallback", &["did:key:zB"])],
        );
        validate(&m.rules, &m.approver_sets).expect("APV-009 allows this model");
        let compiled = engine::compile(&synthesize_rego(&m.rules), "test").unwrap();

        let set_at = |ctx: &str| {
            engine::evaluate_decision(&compiled, &input(ACL_GRANT, ctx))
                .unwrap()
                .and_then(|d| d.require_consent)
                .map(|rc| rc.approver_set)
        };
        assert_eq!(set_at("acme").as_deref(), Some("ops"));
        assert_eq!(set_at("acme/ops/x").as_deref(), Some("ops"));
        assert_eq!(
            evaluate(&compiled, "acme/eng"),
            Some(Disposition::RequireStepUp)
        );
        assert_eq!(
            evaluate(&compiled, "acme/eng/x"),
            Some(Disposition::RequireStepUp)
        );
        assert_eq!(set_at("acme/eng/secure/y").as_deref(), Some("ops"));
        assert_eq!(set_at("acme-evil").as_deref(), Some("fallback"));
        assert_eq!(set_at("default").as_deref(), Some("fallback"));

        // The lookup the CLI's `explain` and the gate's reporting use agrees
        // with the module, context by context.
        for ctx in [
            "acme",
            "acme/ops/x",
            "acme/eng",
            "acme/eng/x",
            "acme/eng/secure",
            "acme/eng/secure/y",
            "acme-evil",
            "default",
        ] {
            let rule = m.rule_for(ACL_GRANT, ctx).expect("a rule applies");
            let d = engine::evaluate_decision(&compiled, &input(ACL_GRANT, ctx))
                .unwrap()
                .expect("the module decides");
            match rule.requires {
                Requires::Reauth => assert_eq!(d.decision, Disposition::RequireStepUp, "{ctx}"),
                Requires::Consent => assert_eq!(
                    d.require_consent.map(|rc| rc.approver_set),
                    rule.approver_set.clone(),
                    "{ctx}"
                ),
            }
        }
    }

    /// A row stored by an earlier release (scoped rules matched exactly) is
    /// re-derived at boot, keeping the row's own settings.
    #[tokio::test]
    async fn a_stale_module_is_resynthesized_at_boot() {
        let dir = tempfile::tempdir().unwrap();
        let store = vti_common::store::Store::open(&vta_config::StoreConfig {
            data_dir: dir.path().to_path_buf(),
        })
        .unwrap()
        .with_layouts(vta_keyspaces::layouts::LAYOUTS);
        let ks = store.keyspace(vta_keyspaces::POLICY).unwrap();

        let mut scoped = ApprovalRule::reauth(ACL_GRANT);
        scoped.contexts = vec!["acme".into()];
        let m = model(vec![scoped], &[]);
        let mut row = declarative_row(&m, 3, "2026-08-09T00:00:00Z", "2026-08-01T00:00:00Z");
        row.module = "package vta.policy\n\nimport rego.v1\n\ndecision := {\"decision\": \
                      \"requireStepUp\"} if {\n\tinput.request.typeUri == \"x\"\n\tinput.contextId \
                      in {\"acme\"}\n}\n"
            .to_string();
        row.priority = 250;
        storage::store_policy(&ks, &row).await.unwrap();

        assert!(
            resynthesize_stale_module(&ks, "2026-12-22T00:00:00Z")
                .await
                .unwrap()
        );
        let after = storage::get_policy(&ks, DECLARATIVE_POLICY_ID)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(after.module, synthesize_rego(&m.rules));
        assert_eq!(after.version, 4);
        assert_eq!(after.priority, 250);
        assert_eq!(after.created_at, "2026-08-01T00:00:00Z");
        verify_declarative_row(&after.ext, &after.module).unwrap();

        // Idempotent.
        assert!(
            !resynthesize_stale_module(&ks, "2026-12-23T00:00:00Z")
                .await
                .unwrap()
        );
    }

    #[test]
    fn a_matching_row_verifies_and_round_trips() {
        let m = model(vec![ApprovalRule::reauth(ACL_GRANT)], &[]);
        let row = declarative_row(&m, 1, "2026-08-09T00:00:00Z", "2026-08-09T00:00:00Z");
        assert!(is_declarative(&row.ext));
        assert_eq!(verify_declarative_row(&row.ext, &row.module).unwrap(), m);
    }

    /// The defect this check exists to stop: rules that say one thing, Rego
    /// that does another.
    #[test]
    fn a_row_whose_module_does_not_match_its_rules_is_refused() {
        let m = model(vec![ApprovalRule::reauth(ACL_GRANT)], &[]);
        let tampered = "package vta.policy\n\nimport rego.v1\n\ndecision := {\"decision\": \
                        \"allow\"} if true\n";
        let err = verify_declarative_row(&model_to_ext(&m), tampered).unwrap_err();
        assert!(
            matches!(err, AppError::Validation(ref s) if s.contains("synthesizes to")),
            "got {err:?}"
        );
    }

    /// Validation runs before the byte-compare, so an incoherent rule set is
    /// reported as the modelling error it is rather than as a module mismatch.
    #[test]
    fn an_unsatisfiable_rule_is_refused_before_the_byte_compare() {
        let m = model(vec![ApprovalRule::consent(WEBVH_UPDATE, "nobody")], &[]);
        let module = synthesize_rego(&m.rules);
        let err = verify_declarative_row(&model_to_ext(&m), &module).unwrap_err();
        assert!(
            matches!(err, AppError::Validation(ref s) if s.contains("not defined")),
            "got {err:?}"
        );
    }

    #[test]
    fn rule_lookup_prefers_a_scoped_rule_over_an_unscoped_one() {
        let mut scoped = ApprovalRule::consent(ACL_GRANT, "ops");
        scoped.contexts = vec!["openvtc".into()];
        let m = model(
            vec![ApprovalRule::reauth(ACL_GRANT), scoped],
            &[("ops", &["did:key:zA"])],
        );
        assert_eq!(
            m.rule_for(ACL_GRANT, "openvtc").unwrap().requires,
            Requires::Consent
        );
        assert_eq!(
            m.rule_for(ACL_GRANT, "elsewhere").unwrap().requires,
            Requires::Reauth
        );
        assert!(m.rule_for(WEBVH_UPDATE, "openvtc").is_none());
    }

    #[test]
    fn a_row_without_the_rules_member_is_not_declarative() {
        assert!(!is_declarative(&serde_json::json!({})));
        assert!(!is_declarative(&serde_json::json!({ EXT_KEY_RULES: null })));
        assert!(is_declarative(&serde_json::json!({ EXT_KEY_RULES: [] })));
    }

    #[test]
    fn malformed_ext_is_a_validation_error_not_a_panic() {
        let err =
            model_from_ext(&serde_json::json!({ EXT_KEY_RULES: "not-an-array" })).unwrap_err();
        assert!(matches!(err, AppError::Validation(_)), "got {err:?}");
    }
}
