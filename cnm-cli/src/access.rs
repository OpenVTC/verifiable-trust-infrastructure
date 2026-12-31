//! `cnm access …` — the community's own access-control list, on its VTC.
//!
//! Not `cnm acl`, which administers the community's **VTA**. This is the VTC's
//! ACL: who may administer the community, and with what — the list the admin
//! console shows under *Access control*.
//!
//! Administration is role-based (`docs/05-design-notes/vtc-admin-roles.md`):
//! an entry holds an **administrative role** (`community-admin`, `moderator`,
//! `vetting-lead`, `repo-manager`, `credential-officer`, `auditor`, `approver`)
//! whose ceiling `--capability` may narrow, optionally to a resource
//! (`git.repo.manage@git-ns:github.com/acme`). `list`, `show`, `grant` and
//! `update` speak `acl/*/0.2`; `change-role` moves the **community** role
//! (`member`, `moderator`, `issuer`, `admin`) with `vtc/members/role/set/0.1`,
//! and `revoke` removes an entry.
//!
//! Every verb is a canonical `acl/*` Trust Task, signed with this profile's own
//! key. They reach the VTC over TSP when it advertises it, else DIDComm, else
//! a signed document over HTTPS (`--transport` pins one), through the connect
//! helper `cnm git` and `cnm backup` share
//! ([`vtc_target::connect_for_tasks`]). The VTC authorizes each from the
//! signer's own ACL entry at the moment it runs.

use std::time::{Duration, SystemTime};
use vta_cli_common::render::shown;

use clap::Subcommand;
use serde_json::Value;
use vta_cli_common::render::{DIM, GREEN, RESET, YELLOW, bin_name, is_json_output, print_json};
use vta_sdk::session::TransportChoice;
use vtc_client::acl::{AclGrant, AclListFilter, AclUpdate};
use vtc_client::{HolderKey, VtcError};

use crate::auth;
use crate::vtc::{self as vtc_target, Connected, VtcTarget};

type CliResult<T = ()> = Result<T, Box<dyn std::error::Error>>;

#[derive(Subcommand)]
pub enum AccessCommands {
    /// Authorize another key — your AI assistant's `vtc-mcp` bridge, say — to
    /// act with your administrative standing, as a signing-key delegation of
    /// this profile's identity (`auth/signing-key/authorize/0.1`).
    ///
    /// Prints the signed authorization, which the key's holder sends inside
    /// its own `auth/signing-key/enroll/0.2` (`vtc_enrol_signing_key` in
    /// vtc-mcp). It creates no access-control entry and confers nothing of its
    /// own: the key acts with this identity's standing, read at every call,
    /// never approves anything or answers a step-up, expires within 30 days,
    /// and is revoked on its own. Single-use, and only the holder of that key
    /// can use it. Makes no network call.
    ///
    ///   cnm access authorize-key did:key:z6Mk… --label "vtc-mcp laptop"
    AuthorizeKey {
        /// The `did:key` of the key to authorize (the bridge prints its own:
        /// `vtc_enrol_signing_key` with no authorization, or `vtc_status`).
        signing_key_did: String,
        /// A label for the key, shown in the console's list of your keys.
        #[arg(long)]
        label: Option<String>,
        /// Ask for the delegation to lapse after this long: N[s|m|h|d|w]. The
        /// community caps it at 30 days, and uses its default when omitted.
        #[arg(long)]
        expires: Option<String>,
        /// Revoke this active key of yours in the same step (for an identity at
        /// the community's cap on active keys).
        #[arg(long)]
        replaces: Option<String>,
        /// How long the authorization itself may wait before the key's holder
        /// sends it: N[s|m|h|d|w], default 1h.
        #[arg(long, default_value = "1h")]
        valid_for: String,
        /// Write it to this file (0600) instead of stdout.
        #[arg(long)]
        out: Option<std::path::PathBuf>,
    },
    /// List the entries you may see.
    List {
        /// Only entries with this administrative role (`member` for none).
        #[arg(long = "admin-role")]
        admin_role: Option<String>,
        /// Only entries holding this capability (e.g. vtc.roles.assign).
        #[arg(long)]
        capability: Option<String>,
        /// Only entries holding a capability at a qualifier related to this
        /// resource (e.g. git-ns:github.com/acme), read in `--direction`.
        #[arg(long)]
        resource: Option<String>,
        /// How `--resource` reads: actingIn (default), subtree, any.
        #[arg(long, requires = "resource")]
        direction: Option<String>,
        /// Only subjects starting with this prefix.
        #[arg(long)]
        subject_prefix: Option<String>,
    },
    /// Show one entry.
    Show {
        /// The subject DID.
        subject: String,
    },
    /// Write the entry a subject should hold (create, or restate at its
    /// current role).
    Grant {
        /// The subject DID.
        subject: String,
        /// The administrative role: community-admin, moderator, vetting-lead,
        /// repo-manager, credential-officer, auditor, approver — or member for
        /// none.
        #[arg(long = "admin-role")]
        admin_role: String,
        /// Narrow the role's ceiling to this capability, optionally at a
        /// resource (cap@resource). Repeatable. Omitted: the full ceiling.
        /// Granting an authority-conferring capability (vtc.roles.assign,
        /// vtc.config.admin, …) needs another holder's consent.
        #[arg(long = "capability")]
        capabilities: Vec<String>,
        /// Let the subject approve others' actions within its role.
        #[arg(long)]
        approve: bool,
        /// Grant approve authority only — no act authority (the
        /// least-privilege approver).
        #[arg(long)]
        approve_only: bool,
        /// The community role, when it should differ from the one the
        /// administrative role implies.
        #[arg(long)]
        community_role: Option<String>,
        /// A human-readable label.
        #[arg(long)]
        label: Option<String>,
        /// Expire the entry after this long: N[s|m|h|d|w].
        #[arg(long)]
        expires: Option<String>,
        /// Why, recorded with the change.
        #[arg(long)]
        reason: Option<String>,
    },
    /// Amend an existing entry's capabilities, approve authority, label or
    /// expiry. Never its role.
    Update {
        /// The subject DID.
        subject: String,
        /// Replace the capability set: cap or cap@resource, repeatable.
        #[arg(long = "capability", conflicts_with = "full_ceiling")]
        capabilities: Vec<String>,
        /// Return the entry to its role's full ceiling.
        #[arg(long)]
        full_ceiling: bool,
        /// Set whether the subject may approve: true or false.
        #[arg(long)]
        approve: Option<bool>,
        /// Set the label.
        #[arg(long, conflicts_with = "clear_label")]
        label: Option<String>,
        /// Remove the label.
        #[arg(long)]
        clear_label: bool,
        /// Expire the entry after this long from now: N[s|m|h|d|w].
        #[arg(long, conflicts_with = "permanent")]
        expires: Option<String>,
        /// Remove the expiry, making the entry permanent.
        #[arg(long)]
        permanent: bool,
        /// Why, recorded with the change.
        #[arg(long)]
        reason: Option<String>,
    },
    /// Move a subject's community role (member, moderator, issuer, admin) —
    /// with the administrative role it implies — with
    /// `vtc/members/role/set/0.1`; `--from` must be its current role.
    ChangeRole {
        /// The subject DID.
        subject: String,
        /// The role it holds now.
        #[arg(long = "from")]
        from_role: String,
        /// The role to move it to.
        #[arg(long = "to")]
        to_role: String,
        /// Why, recorded with the change.
        #[arg(long)]
        reason: Option<String>,
    },
    /// Remove a subject's entry.
    ///
    /// Removing another unrestricted administrator when nobody else can
    /// consent waits out a cooling-off (`acl.removal_cooling_off`, default
    /// 24 h), during which they are suspended: their entry authorizes nothing,
    /// and cancelling restores it. In single-administrator mode, `--now`
    /// removes them at once instead — or, with `--action`, lands that open
    /// cooling-off now — after you type their DID (or the action id) to
    /// confirm and make a passkey gesture bound to the immediate removal.
    Revoke {
        /// The subject DID.
        subject: String,
        /// Why, recorded with the change.
        #[arg(long)]
        reason: Option<String>,
        /// Single-administrator mode only: remove now, without the
        /// cooling-off.
        #[arg(long)]
        now: bool,
        /// With `--now`: the open cooling-off of this same removal to land
        /// now. Send the same `--reason` it was raised with.
        #[arg(long, requires = "now")]
        action: Option<String>,
        /// With `--now`: the confirmation, typed in advance — the subject's
        /// DID, or the `--action` id. Prompted for when omitted on a terminal.
        #[arg(long, requires = "now")]
        confirm: Option<String>,
    },
}

/// What the operator typed to confirm a removal now: `--confirm`, or a
/// prompt on a terminal. Checked here as well as by the VTC, so a slip costs
/// neither a gesture nor a round trip.
fn confirm_now(subject: &str, action: Option<&str>, given: Option<String>) -> CliResult<String> {
    use std::io::IsTerminal as _;
    let typed = match given {
        Some(c) => c,
        None if std::io::stderr().is_terminal() => {
            eprintln!(
                "This removes {subject} {}, without the cooling-off — single-administrator mode.",
                if action.is_some() {
                    "now, landing the open cooling-off"
                } else {
                    "now"
                },
                subject = shown(subject)
            );
            dialoguer::Input::<String>::new()
                .with_prompt(match action {
                    Some(_) => "Type the subject's DID, or the action id, to confirm",
                    None => "Type the subject's DID to confirm",
                })
                .interact_text()?
        }
        None => {
            return Err(
                "removing now needs a typed confirmation: pass `--confirm <the subject's DID>`"
                    .into(),
            );
        }
    };
    let typed = typed.trim().to_string();
    if typed != subject && action.is_none_or(|a| typed != a) {
        return Err("the confirmation does not match — nothing was removed".into());
    }
    Ok(typed)
}

/// Run one `cnm access` command.
///
/// Every verb is an `acl/*` Trust Task, and they all go the one way, through
/// the connect helper `cnm git` and `cnm backup` share
/// ([`vtc_target::connect_for_tasks`]): over TSP when the VTC advertises it,
/// else DIDComm, else a signed document over HTTPS — `transport`
/// (`--transport`) pins one. The session is closed on every path out.
pub async fn run(
    command: AccessCommands,
    keyring_key: &str,
    target: &VtcTarget,
    transport: TransportChoice,
) -> CliResult {
    // Signing an authorization needs this profile's key and the community's
    // DID, and no connection.
    if let AccessCommands::AuthorizeKey {
        signing_key_did,
        label,
        expires,
        replaces,
        valid_for,
        out,
    } = command
    {
        let key = signing_key(keyring_key)?;
        let doc = authorize_key_document(
            &key,
            &target.did,
            &signing_key_did,
            label.as_deref(),
            expires.as_deref(),
            replaces.as_deref(),
            &valid_for,
            affinidi_time::now(),
        )
        .await?;
        let text = serde_json::to_string_pretty(&doc)?;
        match out {
            Some(path) => {
                write_private(&path, &text)?;
                eprintln!(
                    "Authorization for {signing_key_did} to act as {} written to {}.\nHand it to \
                     the key's holder (vtc-mcp: vtc_enrol_signing_key with this file). It is \
                     single-use and only that key can use it.",
                    shown(key.holder_did()),
                    path.display()
                );
            }
            None => print_json(&doc)?,
        }
        return Ok(());
    }
    let vtc = vtc_target::connect_for_tasks(keyring_key, target, transport).await?;
    let outcome = run_command(command, &vtc, keyring_key).await;
    vtc.client.shutdown().await;
    outcome
}

/// `auth/signing-key/authorize/0.1`'s Type URI.
const AUTHORIZE_TYPE: &str = "https://trusttasks.org/spec/auth/signing-key/authorize/0.1";

/// A duration flag, through the one parser both CLIs use
/// (`vta_cli_common::duration`, #2589): `N[s|m|h|d|w]`, or seconds.
fn parse_duration(s: &str) -> CliResult<Duration> {
    let secs = vta_cli_common::duration::parse_duration_secs(s)?;
    // chrono's `TimeDelta` held at most `i64::MAX` milliseconds.
    if secs > i64::MAX as u64 / 1000 {
        return Err(format!("`{s}` is too long").into());
    }
    Ok(Duration::from_secs(secs))
}

/// `now + duration` for the flag `s`, refused rather than overflowing.
fn after(now: SystemTime, s: &str) -> CliResult<SystemTime> {
    now.checked_add(parse_duration(s)?)
        .filter(|at| vta_sdk::tt_time::rfc3339_secs(*at).is_ok())
        .ok_or_else(|| format!("`{s}` is too long").into())
}

/// The identity's signed terms of one signing-key enrolment: exactly the
/// payload the key's `enroll/0.2` will carry beside it. The document states
/// its own `expiresAt` so it is still accepted after the time it takes to
/// reach the key's holder (the community honours a stated expiry up to its
/// 30-day horizon, in place of its ten-minute maximum age).
#[allow(clippy::too_many_arguments)]
async fn authorize_key_document(
    key: &HolderKey,
    vtc_did: &str,
    signing_key_did: &str,
    label: Option<&str>,
    expires: Option<&str>,
    replaces: Option<&str>,
    valid_for: &str,
    now: SystemTime,
) -> CliResult<serde_json::Value> {
    if !signing_key_did.starts_with("did:key:") {
        return Err(format!(
            "`{signing_key_did}` is not a did:key; a signing key is named by its own did:key"
        )
        .into());
    }
    if signing_key_did == key.holder_did() {
        return Err("a key cannot be authorized to act as itself".into());
    }
    let mut terms = serde_json::json!({
        "identityDid": key.holder_did(),
        "signingKeyDid": signing_key_did,
        "scope": "console",
    });
    if let Some(label) = label {
        terms["deviceLabel"] = serde_json::json!(label);
    }
    if let Some(expires) = expires {
        let at = after(now, expires)?;
        terms["expiresAt"] = serde_json::json!(vta_sdk::tt_time::stamp_secs(at));
    }
    if let Some(replaces) = replaces {
        terms["replaces"] = serde_json::json!(replaces);
    }
    let mut doc =
        vta_sdk::trust_task_sign::build_unsigned(AUTHORIZE_TYPE, terms, key.holder_did(), vtc_did)
            .map_err(|e| format!("could not build the authorization: {e}"))?;
    doc.issued_at = Some(vta_sdk::tt_time::stamp(now));
    doc.expires_at = Some(vta_sdk::tt_time::stamp(after(now, valid_for)?));
    vta_sdk::trust_task_sign::sign_in_place_with(&mut doc, key)
        .await
        .map_err(|e| format!("could not sign the authorization: {e}"))?;
    Ok(serde_json::to_value(&doc)?)
}

/// Write `text` to `path`, owner-only.
fn write_private(path: &std::path::Path, text: &str) -> CliResult {
    use std::io::Write;
    let mut options = std::fs::OpenOptions::new();
    options.create(true).truncate(true).write(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut file = options.open(path)?;
    file.write_all(text.as_bytes())?;
    Ok(())
}

/// This profile's key, as the signer of `acl/*` documents.
pub(crate) fn signing_key(keyring_key: &str) -> CliResult<HolderKey> {
    auth::loaded_session(keyring_key).ok_or_else(|| {
        format!(
            "no stored identity for this community profile. Run `{} setup` first.",
            bin_name()
        )
    })?;
    // The stored identity's holder key: a did:key's, or a post-quantum
    // did:peer's proof-set key.
    auth::store()
        .holder_key(keyring_key)
        .ok_or("no stored identity for this community profile")?
        .map_err(|e| format!("this profile's key cannot sign: {e}").into())
}

async fn run_command(command: AccessCommands, vtc: &Connected, keyring_key: &str) -> CliResult {
    let key = signing_key(keyring_key)?;
    let fail = |e: VtcError| access_error(vtc, e);
    match command {
        // Handled in `run`, before any connection.
        AccessCommands::AuthorizeKey { .. } => {}
        AccessCommands::List {
            admin_role,
            capability,
            resource,
            direction,
            subject_prefix,
        } => {
            let direction = match (&resource, direction) {
                (Some(_), None) => Some("actingIn".to_string()),
                (_, d) => d,
            };
            let filter = AclListFilter {
                role: admin_role,
                capability,
                resource,
                direction,
                subject_prefix,
                ..Default::default()
            };
            let entries = vtc.client.acl_list_all(&filter, &key).await.map_err(fail)?;
            let values: Vec<Value> = entries
                .iter()
                .map(serde_json::to_value)
                .collect::<Result<_, _>>()?;
            if is_json_output() {
                print_json(&values)?;
            } else if values.is_empty() {
                println!("{DIM}no entries{RESET}");
            } else {
                for v in &values {
                    print_entry(v);
                }
            }
        }
        AccessCommands::Show { subject } => {
            let entry = vtc.client.acl_show(&subject, &key).await.map_err(fail)?;
            let entry = serde_json::to_value(&entry)?;
            if entry["entry"].is_null() && !is_json_output() {
                println!(
                    "{DIM}{subject} holds no entry{RESET}",
                    subject = shown(&subject)
                );
            } else {
                report(&entry, "entry")?;
            }
        }
        AccessCommands::Grant {
            subject,
            admin_role,
            capabilities,
            approve,
            approve_only,
            community_role,
            label,
            expires,
            reason,
        } => {
            let grant = AclGrant {
                subject,
                admin_role,
                // No --capability: the role's full ceiling. Approve-only: none.
                capabilities: if approve_only {
                    Some(Vec::new())
                } else {
                    Some(capabilities).filter(|c| !c.is_empty())
                },
                approve: approve || approve_only,
                act: !approve_only,
                community_role,
                label,
                expires_at: expires.as_deref().map(expiry_from_now).transpose()?,
                reason,
            };
            let granted = vtc.client.acl_grant(&grant, &key).await.map_err(fail)?;
            report(&serde_json::to_value(&granted)?, "granted")?;
        }
        AccessCommands::Update {
            subject,
            capabilities,
            full_ceiling,
            approve,
            label,
            clear_label,
            expires,
            permanent,
            reason,
        } => {
            let update = AclUpdate {
                subject,
                label: if clear_label {
                    Some(None)
                } else {
                    label.map(Some)
                },
                capabilities: if full_ceiling {
                    Some(None)
                } else {
                    Some(capabilities).filter(|c| !c.is_empty()).map(Some)
                },
                approve,
                expires_at: if permanent {
                    Some(None)
                } else {
                    expires
                        .as_deref()
                        .map(expiry_from_now)
                        .transpose()?
                        .map(Some)
                },
                reason,
            };
            let updated = vtc.client.acl_update(&update, &key).await.map_err(fail)?;
            report(&serde_json::to_value(&updated)?, "updated")?;
        }
        AccessCommands::ChangeRole {
            subject,
            from_role,
            to_role,
            reason,
        } => {
            let changed = vtc
                .client
                .members_role_set(&subject, &from_role, &to_role, reason.as_deref(), &key)
                .await
                .map_err(fail)?;
            report(&serde_json::to_value(&changed)?, "role changed")?;
        }
        AccessCommands::Revoke {
            subject,
            reason,
            now,
            action,
            confirm,
        } => {
            let revoked = if now {
                let typed = confirm_now(&subject, action.as_deref(), confirm)?;
                vtc.client
                    .acl_revoke_now(&subject, &typed, action.as_deref(), reason.as_deref(), &key)
                    .await
            } else {
                vtc.client
                    .acl_revoke(&subject, reason.as_deref(), &key)
                    .await
            }
            .map_err(fail)?;
            let v = serde_json::to_value(&revoked)?;
            if is_json_output() {
                print_json(&v)?;
            } else {
                println!(
                    "{GREEN}revoked{RESET} {subject} — the entry is removed",
                    subject = shown(&subject)
                );
            }
        }
    }
    Ok(())
}

/// `now + duration` for an `--expires` value.
fn expiry_from_now(s: &str) -> CliResult<SystemTime> {
    let too_far = || format!("--expires {s} is too far away");
    let secs = vta_cli_common::duration::parse_duration_secs(s)?;
    affinidi_time::now()
        .checked_add(Duration::from_secs(secs))
        .filter(|at| vta_sdk::tt_time::rfc3339_offset(*at).is_ok())
        .ok_or_else(|| too_far().into())
}

/// Print a `{entry: …}` reply, or its JSON.
fn report(reply: &Value, verb: &str) -> CliResult {
    if is_json_output() {
        print_json(reply)?;
    } else {
        println!("{GREEN}{verb}{RESET}");
        print_entry(&reply["entry"]);
    }
    Ok(())
}

/// One line per entry: subject, administrative role, and what it may do —
/// "everything" only for a community administrator holding its full ceiling,
/// "nothing" for no administrative role or no act authority (the #746 class:
/// two different authorities never print alike).
fn print_entry(e: &Value) {
    let s = |k: &str| e.get(k).and_then(Value::as_str);
    let role = s("role").unwrap_or("?");
    let acts = e["act"]["scope"] == "all";
    let holds = match e["capabilities"]["scope"].as_str() {
        _ if role == "member" => "nothing".to_string(),
        _ if !acts => "acts nowhere (approves only)".to_string(),
        Some("ceiling") if role == "community-admin" => "everything".to_string(),
        Some("ceiling") => format!("the {role} ceiling"),
        Some("none") => "nothing".to_string(),
        Some("listed") => e["capabilities"]["grants"]
            .as_array()
            .map(|g| {
                g.iter()
                    .map(|g| match g["resource"].as_str() {
                        Some(r) => format!("{}@{r}", g["capability"].as_str().unwrap_or("?")),
                        None => g["capability"].as_str().unwrap_or("?").to_string(),
                    })
                    .collect::<Vec<_>>()
                    .join(", ")
            })
            .unwrap_or_default(),
        _ => "?".to_string(),
    };
    let community = e["ext"]["org.openvtc"]["communityRole"]
        .as_str()
        .map(|c| format!("  {DIM}community role {}{RESET}", shown(c)))
        .unwrap_or_default();
    let scopes = shown(&holds);
    // A cooling-off reduction is open: the entry authorizes nothing until it
    // lands or is cancelled (`vtc-action-list.md` §8.2).
    let suspended = e["ext"]["org.openvtc"]["suspended"]["landsAt"]
        .as_str()
        .map(|t| format!("  {YELLOW}suspended — removal lands {}{RESET}", shown(t)))
        .unwrap_or_default();
    println!(
        "  {}  {role}  {scopes}{community}{}{}{suspended}",
        shown(s("subject").unwrap_or("?")),
        s("label")
            .map(|l| format!("  \"{}\"", shown(l)))
            .unwrap_or_default(),
        s("expiresAt")
            .map(|t| format!("  {DIM}expires {}{RESET}", shown(t)))
            .unwrap_or_default(),
        role = shown(role)
    );
}

/// What to tell the operator when the VTC refuses.
///
/// A refusal that needs a passkey gesture or another administrator's consent
/// carries the ceremony in its `details`; the operator completes it in the
/// admin console, then re-runs the same command.
fn access_error(vtc: &Connected, err: VtcError) -> Box<dyn std::error::Error> {
    // Not a failure: parked for other administrators' approval, and it
    // completes itself when enough approve (VTI-APV-017).
    if let VtcError::Parked { action_id, message } = &err {
        if message.contains("cooling-off") {
            return format!(
                "{message}\n  Nothing more to send: it lands by itself. Follow it with `{bin} \
                 actions show {action_id}`, or withdraw it with `{bin} actions cancel \
                 {action_id}`. In single-administrator mode, `{bin} access revoke <subject> \
                 --now --action {action_id}` lands it now.",
                bin = bin_name()
            )
            .into();
        }
        return format!(
            "{message}\n  Nothing more to send: it runs when the approvals land. Follow it with \
             `{bin} actions show {action_id}`, or withdraw it with `{bin} actions cancel \
             {action_id}`.",
            bin = bin_name()
        )
        .into();
    }
    let text = err.to_string();
    if text.contains("stepUpRequest") || text.contains("passkey gesture") {
        return format!(
            "the VTC needs a passkey gesture from {} before it makes this change. Approve it in \
             the admin console, then run the same command again.\n({text})",
            vtc.client_did
        )
        .into();
    }
    format!("the VTC refused {}: {text}", vtc.client_did).into()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn profile_key(seed: u8) -> HolderKey {
        let signing = ed25519_dalek::SigningKey::from_bytes(&[seed; 32]);
        let did = format!(
            "did:key:{}",
            vta_sdk::did_key::ed25519_multibase_pubkey(&signing.verifying_key().to_bytes())
        );
        let private = multibase::encode(multibase::Base::Base58Btc, signing.to_bytes());
        HolderKey::from_did_key(&did, private).unwrap()
    }

    /// The authorization is the identity's signed terms, addressed to the
    /// community, alive long enough to reach the key's holder, and exactly
    /// the payload an `enroll/0.2` for that key carries.
    #[tokio::test]
    async fn an_authorization_is_the_identitys_signed_terms() {
        let identity = profile_key(1);
        let bridge = profile_key(2);
        let now = affinidi_time::parse_rfc3339("2026-11-07T00:00:00Z").unwrap();
        let doc = authorize_key_document(
            &identity,
            "did:web:vtc.example.com",
            bridge.holder_did(),
            Some("vtc-mcp laptop"),
            Some("30d"),
            None,
            "1h",
            now,
        )
        .await
        .unwrap();
        assert_eq!(doc["type"], AUTHORIZE_TYPE);
        assert_eq!(doc["issuer"], identity.holder_did());
        assert_eq!(doc["recipient"], "did:web:vtc.example.com");
        assert_eq!(doc["expiresAt"], "2026-11-07T01:00:00Z");
        assert!(doc["proof"].is_object());
        let terms = &doc["payload"];
        assert_eq!(terms["identityDid"], identity.holder_did());
        assert_eq!(terms["signingKeyDid"], bridge.holder_did());
        assert_eq!(terms["scope"], "console");
        assert_eq!(terms["deviceLabel"], "vtc-mcp laptop");
        assert_eq!(terms["expiresAt"], "2026-12-07T00:00:00Z");
        assert!(terms.get("replaces").is_none());
        // The terms satisfy the specification's schema for the enrolment.
        vti_specs::schema_index::schema_for(AUTHORIZE_TYPE)
            .map(|s| trust_tasks_rs::validate::against_schema(s, terms).unwrap())
            .expect("authorize/0.1 is pinned");
    }

    #[tokio::test]
    async fn an_authorization_refuses_what_could_never_enrol() {
        let identity = profile_key(1);
        let now = affinidi_time::now();
        for (did, why) in [
            ("did:webvh:abc:example.com:x", "not a did:key"),
            (identity.holder_did(), "act as itself"),
        ] {
            let err =
                authorize_key_document(&identity, "did:web:v", did, None, None, None, "1h", now)
                    .await
                    .unwrap_err()
                    .to_string();
            assert!(err.contains(why), "{err}");
        }
        assert!(parse_duration("30x").is_err());
        assert_eq!(
            parse_duration("2w").unwrap(),
            Duration::from_secs(14 * 24 * 3600)
        );
        assert!(
            after(now, "999999999999w").is_err(),
            "refused, never a panic"
        );
    }

    /// `--now` proceeds only on the subject's DID typed back — or, landing an
    /// open cooling-off, its action id (`vtc-action-list.md` §8.5).
    #[test]
    fn remove_now_needs_the_subject_or_the_action_typed_back() {
        let did = "did:key:zSubject";
        assert_eq!(
            confirm_now(did, None, Some(format!(" {did} "))).unwrap(),
            did
        );
        assert!(confirm_now(did, None, Some("did:key:zOther".into())).is_err());
        assert!(confirm_now(did, None, Some("act-1".into())).is_err());
        assert_eq!(
            confirm_now(did, Some("act-1"), Some("act-1".into())).unwrap(),
            "act-1"
        );
        assert_eq!(
            confirm_now(did, Some("act-1"), Some(did.into())).unwrap(),
            did
        );
    }
}
