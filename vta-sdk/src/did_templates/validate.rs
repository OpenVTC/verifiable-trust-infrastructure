//! Structural + semantic validation for [`DidTemplate`].
//!
//! Runs automatically on `from_json` / `load_file` / `load_embedded`. Also
//! exposed via [`DidTemplate::validate`] for CLI linters that want to re-check
//! a template without re-parsing.

use std::collections::HashSet;

use serde_json::Value;

use super::{
    DidTemplate, RESERVED_VARS, SCHEMA_VERSION_MAX, SCHEMA_VERSION_MIN, TemplateError,
    render::walk_placeholders,
};

pub(super) fn validate(tpl: &DidTemplate) -> Result<(), TemplateError> {
    check_schema_version(tpl)?;
    check_name(&tpl.name)?;
    check_kind(&tpl.kind)?;
    check_reserved_vars(tpl)?;
    check_var_overlap(tpl)?;
    check_slot_vars_not_declared(tpl)?;
    check_document_has_id_placeholder(&tpl.document)?;
    check_placeholders_declared(tpl)?;
    check_key_slots(tpl)?;
    check_key_roles(tpl)?;
    Ok(())
}

/// A key-role template (`schemaVersion` 3; CONVENTIONS §4 item 1): a
/// non-empty `keyRoles` layout, one per role, no `keys` block, and a document
/// with no key member and no key placeholder. Any other template carries no
/// `keyRoles`.
fn check_key_roles(tpl: &DidTemplate) -> Result<(), TemplateError> {
    if !tpl.is_key_role() {
        if tpl.key_roles.is_some() {
            return Err(TemplateError::Invalid(format!(
                "`keyRoles` requires schemaVersion {}, but this template declares {}",
                super::SCHEMA_VERSION_KEY_ROLES,
                tpl.schema_version
            )));
        }
        // A single-key template renders a single-key identity: its document
        // declares no key roles and no assurance level. Either would claim a
        // custody the single-key create path does not give; a key-role
        // identity is created by `vta/dids/create` from a schemaVersion 3
        // template (VTI-KEY-195, VTI-KEY-197).
        if let Value::Object(members) = &tpl.document
            && let Some(member) = ["keyRoles", "keyAssurance"]
                .iter()
                .find(|m| members.contains_key(**m))
        {
            return Err(TemplateError::Invalid(format!(
                "a schemaVersion {} template's document declares no `{member}`: a key-role \
                 identity comes from a schemaVersion {} template through vta/dids/create",
                tpl.schema_version,
                super::SCHEMA_VERSION_KEY_ROLES
            )));
        }
        return Ok(());
    }
    if tpl.keys.is_some() {
        return Err(TemplateError::Invalid(
            "a key-role template (schemaVersion 3) carries `keyRoles`, never `keys`".into(),
        ));
    }
    let Some(layouts) = tpl.key_roles.as_ref().filter(|l| !l.is_empty()) else {
        return Err(TemplateError::Invalid(
            "a key-role template (schemaVersion 3) requires a non-empty `keyRoles` layout".into(),
        ));
    };
    let mut roles = HashSet::new();
    for layout in layouts {
        let role = layout.role.to_string();
        if !roles.insert(role.clone()) {
            return Err(TemplateError::Invalid(format!(
                "`keyRoles` lists role '{role}' twice; a template carries one layout per role"
            )));
        }
        if layout.algorithms.is_empty() {
            return Err(TemplateError::Invalid(format!(
                "`keyRoles` layout '{role}' names no algorithm"
            )));
        }
        let mut seen = HashSet::new();
        for algorithm in &layout.algorithms {
            if !seen.insert(algorithm.to_string()) {
                return Err(TemplateError::Invalid(format!(
                    "`keyRoles` layout '{role}' names '{algorithm}' twice"
                )));
            }
        }
    }
    if let Value::Object(members) = &tpl.document
        && let Some(member) = super::KEY_MEMBERS
            .iter()
            .find(|m| members.contains_key(**m))
    {
        return Err(TemplateError::Invalid(format!(
            "a key-role template's document carries no key member, and this one has \
             `{member}`: the VTA renders every key member from `keyRoles`"
        )));
    }
    let mut used = HashSet::new();
    walk_placeholders(&tpl.document, &mut used);
    if let Some(var) = used
        .iter()
        .find(|v| v.ends_with("_KEY_MB") || v.ends_with("_KEY_JWK"))
    {
        return Err(TemplateError::Invalid(format!(
            "a key-role template's document names no key, and this one uses `{{{var}}}`: the \
             VTA renders every key member from `keyRoles`"
        )));
    }
    Ok(())
}

/// The rules for an X-Wing key-agreement slot (see [`super::XWING_ALGORITHM`]).
fn check_xwing_slot(
    tpl: &DidTemplate,
    declared: &std::collections::BTreeMap<String, super::KeySlot>,
    slot: &str,
    spec: &super::KeySlot,
) -> Result<(), TemplateError> {
    if spec.purpose != super::KeyPurpose::KeyAgreement {
        return Err(TemplateError::Invalid(format!(
            "key slot '{slot}' names '{}', which only a keyAgreement slot may",
            super::XWING_ALGORITHM
        )));
    }
    if spec.algorithms.len() != 1 {
        return Err(TemplateError::Invalid(format!(
            "key slot '{slot}' names '{}' with other algorithms; an X-Wing slot names it alone, \
             since its method type is post-quantum and a classical key cannot stand in for it",
            super::XWING_ALGORITHM
        )));
    }
    if slot == super::SLOT_KA {
        return Err(TemplateError::Invalid(format!(
            "the '{}' slot is the DID's X25519 key-agreement key; declare the X-Wing key as a \
             slot of its own, derived from it",
            super::SLOT_KA
        )));
    }
    let ka_is_x25519 = declared
        .get(super::SLOT_KA)
        .is_some_and(|ka| ka.algorithms.iter().any(|a| a == "x25519"));
    if !ka_is_x25519 {
        return Err(TemplateError::Invalid(format!(
            "key slot '{slot}' is an X-Wing key, which is derived from the X25519 '{}' slot, and \
             template '{}' declares no such slot",
            super::SLOT_KA,
            tpl.name
        )));
    }
    if declared
        .iter()
        .any(|(other, s)| other != slot && s.algorithms.iter().any(|a| a == super::XWING_ALGORITHM))
    {
        return Err(TemplateError::Invalid(
            "a template declares at most one X-Wing key-agreement slot".into(),
        ));
    }
    Ok(())
}

/// The `keys` block: only at `schemaVersion` 2+, and every slot must name at
/// least one algorithm this build recognises.
fn check_key_slots(tpl: &DidTemplate) -> Result<(), TemplateError> {
    let Some(declared) = &tpl.keys else {
        return Ok(());
    };

    if tpl.schema_version < super::SCHEMA_VERSION_KEYS_BLOCK {
        return Err(TemplateError::Invalid(format!(
            "`keys` requires schemaVersion {} or later, but this template declares {}; a v1 \
             template's keys are the implicit Ed25519/X25519 pair",
            super::SCHEMA_VERSION_KEYS_BLOCK,
            tpl.schema_version,
        )));
    }

    let mut used = HashSet::new();
    walk_placeholders(&tpl.document, &mut used);

    for (slot, spec) in declared {
        if slot.is_empty()
            || !slot
                .chars()
                .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-')
        {
            return Err(TemplateError::Invalid(format!(
                "key slot '{slot}' must match [a-z0-9-]+ — the name becomes the placeholder \
                 `{{{}}}`",
                DidTemplate::slot_var(slot),
            )));
        }

        // An empty list is refused rather than read as "anything". A template
        // expressing no preference would inherit whatever the implementation
        // defaulted to, which is how a deployment meant to be post-quantum
        // quietly mints classical keys.
        if spec.algorithms.is_empty() {
            return Err(TemplateError::Invalid(format!(
                "key slot '{slot}' names no algorithms; list them most-preferred first"
            )));
        }

        // An X-Wing key-agreement slot (`keys/_shared/0.2` CONVENTIONS §7):
        // derived from the `ka` slot's X25519 secret rather than minted at a
        // path of its own, so it needs that slot, names `xwing` alone (there is
        // no classical fallback for a key whose method type is post-quantum),
        // and is published as an `XWingKeyAgreementKey2026` method.
        if spec.algorithms.iter().any(|a| a == super::XWING_ALGORITHM) {
            check_xwing_slot(tpl, declared, slot, spec)?;
            if !used.contains(&DidTemplate::slot_var(slot)) {
                return Err(TemplateError::Invalid(format!(
                    "key slot '{slot}' is declared but `{{{}}}` does not appear in the \
                     document, so the X-Wing key would never be published",
                    DidTemplate::slot_var(slot)
                )));
            }
            continue;
        }

        for algorithm in &spec.algorithms {
            let parsed: Result<crate::keys::KeyType, _> =
                serde_json::from_value(serde_json::Value::String(algorithm.clone()));
            let Ok(key_type) = parsed else {
                return Err(TemplateError::Invalid(format!(
                    "key slot '{slot}' names algorithm '{algorithm}', which this build does not \
                     know"
                )));
            };

            // A signing algorithm cannot agree a key and vice versa. Caught
            // here because the alternative is a DID document that looks
            // well-formed and whose `keyAgreement` entry nothing can use.
            // ML-KEM-1024 only in a second key-agreement slot: the `ka` slot
            // stays X25519, so a classical sender still has a key to use.
            let usable = match spec.purpose {
                super::KeyPurpose::Signing => !matches!(
                    key_type,
                    crate::keys::KeyType::X25519 | crate::keys::KeyType::MlKem1024
                ),
                super::KeyPurpose::KeyAgreement => match key_type {
                    crate::keys::KeyType::X25519 => true,
                    crate::keys::KeyType::MlKem1024 => slot != super::SLOT_KA,
                    _ => false,
                },
            };
            if !usable {
                return Err(TemplateError::Invalid(format!(
                    "key slot '{slot}' is declared for {:?} but names '{algorithm}', which \
                     cannot serve that purpose",
                    spec.purpose,
                )));
            }
        }

        // A declared slot that the document never uses is the failure this
        // block exists to prevent, wearing a different hat: the template
        // announces a post-quantum key, the VTA mints one, and the DID document
        // does not publish it — so every verifier still sees only the classical
        // key and the deployment believes it migrated.
        //
        // Minting a key nothing publishes is also a silent cost: it consumes a
        // derivation path forever.
        let var = DidTemplate::slot_var(slot);
        let jwk_var = DidTemplate::slot_var_jwk(slot);
        let published = used.contains(&var) || used.contains(&jwk_var);
        if !spec.publish {
            // Only the `did:webvh` update key may stay out of the document: it
            // is named in the log's `updateKeys`, which is where a resolver
            // finds it. Any other unpublished key is minted for nothing.
            if slot != super::SLOT_SIGNING {
                return Err(TemplateError::Invalid(format!(
                    "key slot '{slot}' sets `publish: false`, which only the \
                     '{}' slot (the did:webvh update key) may do; an unpublished key in any \
                     other slot would be minted and never usable",
                    super::SLOT_SIGNING
                )));
            }
            if published {
                return Err(TemplateError::Invalid(format!(
                    "key slot '{slot}' sets `publish: false` but the document uses \
                     `{{{var}}}` or `{{{jwk_var}}}`; remove the placeholder or the flag"
                )));
            }
            continue;
        }
        if !published {
            return Err(TemplateError::Invalid(format!(
                "key slot '{slot}' is declared but neither `{{{var}}}` nor `{{{jwk_var}}}` \
                 appears in the document, so the key would be minted and never published"
            )));
        }
    }

    // And the converse: a slot placeholder in the document that no slot
    // declares would render as an unsubstituted literal.
    for var in &used {
        let Some(slot) = var
            .strip_suffix("_KEY_MB")
            .or_else(|| var.strip_suffix("_KEY_JWK"))
        else {
            continue;
        };
        let slot = slot.to_ascii_lowercase().replace('_', "-");
        if !declared.contains_key(&slot) {
            return Err(TemplateError::Invalid(format!(
                "document uses `{{{var}}}` but no key slot '{slot}' is declared"
            )));
        }
    }
    Ok(())
}

fn check_schema_version(tpl: &DidTemplate) -> Result<(), TemplateError> {
    if tpl.schema_version < SCHEMA_VERSION_MIN || tpl.schema_version > SCHEMA_VERSION_MAX {
        return Err(TemplateError::UnsupportedSchema {
            found: tpl.schema_version,
            min: SCHEMA_VERSION_MIN,
            max: SCHEMA_VERSION_MAX,
        });
    }
    Ok(())
}

fn check_name(name: &str) -> Result<(), TemplateError> {
    if name.is_empty() || name.len() > 64 {
        return Err(TemplateError::Invalid(format!(
            "name '{name}' must be 1..=64 characters"
        )));
    }
    if !name
        .chars()
        .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-')
    {
        return Err(TemplateError::Invalid(format!(
            "name '{name}' must match [a-z0-9-]+"
        )));
    }
    Ok(())
}

fn check_kind(kind: &str) -> Result<(), TemplateError> {
    if kind.is_empty() {
        return Err(TemplateError::Invalid("kind must not be empty".into()));
    }
    Ok(())
}

fn check_reserved_vars(tpl: &DidTemplate) -> Result<(), TemplateError> {
    let reserved: HashSet<&str> = RESERVED_VARS.iter().copied().collect();
    for v in &tpl.required_vars {
        if reserved.contains(v.as_str()) {
            return Err(TemplateError::ReservedVar(v.clone()));
        }
    }
    for k in tpl.optional_vars.keys() {
        if reserved.contains(k.as_str()) {
            return Err(TemplateError::ReservedVar(k.clone()));
        }
    }
    Ok(())
}

/// A key slot's placeholder must not also be declared as a template variable.
///
/// Declaring it is worse than any error it replaces, and the failure is silent
/// and permanent. `optionalVars` supplies a *default*, and the renderer
/// substitutes a default for any name the caller did not supply — so a slot var
/// with a default renders that literal wherever the document publishes the key.
/// The result is a `verificationMethod` whose `publicKeyMultibase` is the
/// author's placeholder string, inside `assertionMethod`, written into a
/// write-once `did:webvh` log that cannot afterwards be corrected.
///
/// `check_key_slots` already refuses a slot the document never publishes — the
/// converse failure, a key minted and thrown away. This is the same failure
/// wearing the other hat: a key published and never minted. Both exist so that
/// what the template declares and what the DID document carries cannot come
/// apart.
///
/// For a v1 template this is unreachable: `SIGNING_KEY_MB` and `KA_KEY_MB` are
/// in [`RESERVED_VARS`], so `check_reserved_vars` — which runs first — refuses
/// them with `ReservedVar` and that error is unchanged.
fn check_slot_vars_not_declared(tpl: &DidTemplate) -> Result<(), TemplateError> {
    let slots = tpl.key_slots();
    for var in slots
        .keys()
        .flat_map(|slot| [DidTemplate::slot_var(slot), DidTemplate::slot_var_jwk(slot)])
    {
        let slot = var
            .trim_end_matches("_KEY_MB")
            .trim_end_matches("_KEY_JWK")
            .to_ascii_lowercase()
            .replace('_', "-");
        let declared_required = tpl.required_vars.contains(&var);
        let declared_optional = tpl.optional_vars.contains_key(&var);
        if !declared_required && !declared_optional {
            continue;
        }
        let where_ = if declared_required {
            "requiredVars"
        } else {
            "optionalVars"
        };
        return Err(TemplateError::Invalid(format!(
            "key slot '{slot}' supplies `{{{var}}}`, so `{var}` must not also appear in              {where_}. The minting flow substitutes the key it actually minted; a declared              value shadows it, and the DID document then publishes that literal as a              verification method — in a log that cannot be re-signed. Remove it: a slot's              placeholder needs no declaration."
        )));
    }
    Ok(())
}

fn check_var_overlap(tpl: &DidTemplate) -> Result<(), TemplateError> {
    let required: HashSet<&str> = tpl.required_vars.iter().map(String::as_str).collect();
    for k in tpl.optional_vars.keys() {
        if required.contains(k.as_str()) {
            return Err(TemplateError::Invalid(format!(
                "variable '{k}' appears in both requiredVars and optionalVars"
            )));
        }
    }
    Ok(())
}

fn check_document_has_id_placeholder(doc: &Value) -> Result<(), TemplateError> {
    let id = doc.get("id").and_then(Value::as_str).ok_or_else(|| {
        TemplateError::Invalid(
            "document.id is missing or not a string — must be the `{DID}` placeholder".into(),
        )
    })?;
    if !id.contains("{DID}") {
        return Err(TemplateError::Invalid(format!(
            "document.id ('{id}') must contain the `{{DID}}` placeholder"
        )));
    }
    Ok(())
}

/// Every placeholder found in the document must be either declared (required
/// or optional) or a reserved ambient name. Unknown placeholders fail fast at
/// validation time rather than silently producing an unresolved render error.
fn check_placeholders_declared(tpl: &DidTemplate) -> Result<(), TemplateError> {
    let declared: HashSet<String> = tpl
        .required_vars
        .iter()
        .cloned()
        .chain(tpl.optional_vars.keys().cloned())
        .chain(RESERVED_VARS.iter().map(|s| s.to_string()))
        // A declared key slot's placeholder is ambient — the minting flow
        // supplies it, so requiring the author to declare it would be asking
        // them to declare a value they cannot know. For a v1 template these
        // are `SIGNING_KEY_MB` / `KA_KEY_MB`, already in `RESERVED_VARS`, so
        // this adds nothing there; it is what lets a v2 template name a third
        // slot at all.
        .chain(tpl.slot_vars())
        .collect();

    let mut found = HashSet::new();
    walk_placeholders(&tpl.document, &mut found);

    let mut undeclared: Vec<String> = found.difference(&declared).cloned().collect();
    if undeclared.is_empty() {
        return Ok(());
    }
    undeclared.sort();

    // A name shaped like a key slot's is not a missing variable declaration —
    // it is a missing *slot*, and the generic advice below would send the
    // author to declare it, which `check_slot_vars_not_declared` refuses and
    // which used to publish the declared literal as a verification method.
    // `check_key_slots` says this properly, but only for a template that has a
    // `keys` block at all and only after this check has already run, so the
    // author would read the wrong advice first.
    if let Some(var) = undeclared
        .iter()
        .find(|v| v.ends_with("_KEY_MB") || v.ends_with("_KEY_JWK"))
    {
        let slot = var
            .trim_end_matches("_KEY_MB")
            .trim_end_matches("_KEY_JWK")
            .to_ascii_lowercase()
            .replace('_', "-");
        return Err(TemplateError::Invalid(format!(
            "document uses `{{{var}}}` but no key slot '{slot}' is declared. Declare it in              `keys` (schemaVersion {}+) — not in requiredVars or optionalVars, where a value              would shadow the key the VTA mints.",
            super::SCHEMA_VERSION_KEYS_BLOCK,
        )));
    }

    Err(TemplateError::Invalid(format!(
        "undeclared placeholder(s) {{ {} }} in document — add them to requiredVars or optionalVars",
        undeclared.join(", ")
    )))
}
