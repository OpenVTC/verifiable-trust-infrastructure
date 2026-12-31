//! What `dids upgrade` and `dids posture` take beyond their bare request: the
//! raise's `--layout` (`role=alg[,alg]`, checked against `vta-key-roles`'
//! registry before anything is sent), and, when the VTA refuses a change of a
//! DID held outside it (`vta/dids:heldElsewhere`, VTI-KEY-233), the command
//! to run again with `--acknowledge-holder-break`, verbatim. The last is for
//! `dids ml-kem-key` too.

use crate::render::{OwnText, own_text};
use vta_sdk::error::VtaError;
use vta_sdk::specs::vta::dids::create::v1_5 as registry_types;
use vta_sdk::specs::vta::dids::upgrade::v1_5::RoleLayout;

/// What a holder break is, shared by the commands' long help.
macro_rules! holder_break_what {
    () => {
        "A holder break: the DID's document changes before a holder of its keys \
         outside this VTA has the new ones. A DID the VTA provisioned for a service \
         (the did-hosting service, a mediator, a VTC) or whose secrets were exported \
         is held: the service decrypts and signs with its own copies. The holder \
         should hold the new keys before the document changes (VTI-KEY-228), and \
         this VTA cannot yet deliver them first, so it refuses the change \
         (`heldElsewhere`) unless you acknowledge the break (VTI-KEY-233). Then \
         re-deliver the keys yourself straight after the change (`pnm contexts \
         reprovision --id <context> --recipient <request.json>`, installed at the \
         holder); until the holder has them, messages encrypted to keys it lacks \
         fail. Every use is audited."
    };
}

/// `dids upgrade --acknowledge-holder-break`'s long help.
pub const UPGRADE_HOLDER_BREAK_HELP: &str = concat!(
    holder_break_what!(),
    " Never honoured for the mediator this VTA connects through (VTI-KEY-231), or \
     with `--previous-keys revoke`, which would leave the holder no key of a role \
     (VTI-KEY-230): that change is offline only."
);

/// `dids ml-kem-key --acknowledge-holder-break`'s long help.
pub const ML_KEM_HOLDER_BREAK_HELP: &str = concat!(
    holder_break_what!(),
    " On the mediator this VTA connects through it counts for `--list` alone, and \
     only while the hybrid profile is not advertised (VTI-KEY-231)."
);

/// `dids posture --acknowledge-holder-break`'s long help.
pub const POSTURE_HOLDER_BREAK_HELP: &str = concat!(
    holder_break_what!(),
    " Never honoured for the mediator this VTA connects through (VTI-KEY-231)."
);

/// One `--layout` value, `role=alg[,alg]` (`operational=ed25519,mldsa65`):
/// a role from `vta-key-roles`' registry that a raise mints, and algorithms
/// that suit it (CONVENTIONS §2.2), each named once.
pub fn parse_role_layout(value: &str) -> Result<RoleLayout, String> {
    let (role, algorithms) = value.split_once('=').ok_or_else(|| {
        format!("`{value}` is not role=alg[,alg] (e.g. operational=ed25519,mldsa65)")
    })?;
    let role = role.trim();
    let registration = vta_key_roles::registry::registration_by_name(role).ok_or_else(|| {
        format!(
            "`{role}` is not a key role; a raise mints {}",
            RAISED_ROLES.join(", ")
        )
    })?;
    if !RAISED_ROLES.contains(&role) {
        return Err(format!(
            "a raise does not mint `{role}` keys: it names {}",
            RAISED_ROLES.join(", ")
        ));
    }
    let suits = || {
        registration
            .key_types()
            .iter()
            .map(ToString::to_string)
            .collect::<Vec<_>>()
            .join(", ")
    };
    let mut names: Vec<&str> = Vec::new();
    for name in algorithms.split(',').map(str::trim) {
        if name.is_empty() {
            return Err(format!("`{value}` names an empty algorithm"));
        }
        let key_type: registry_types::KeyType =
            serde_json::from_value(serde_json::Value::from(name))
                .map_err(|_| format!("`{name}` is not an algorithm; `{role}` takes {}", suits()))?;
        if !registration.accepts(key_type) {
            return Err(format!(
                "`{name}` does not suit the `{role}` role; it takes {}",
                suits()
            ));
        }
        if names.contains(&name) {
            return Err(format!("`{name}` is named twice for `{role}`"));
        }
        names.push(name);
    }
    serde_json::from_value(serde_json::json!({ "role": role, "algorithms": names }))
        .map_err(|e| format!("`{value}`: {e}"))
}

/// The roles a raise's layout may name (`vta/dids/upgrade` `layout`): never
/// `update` (the raise's own successor) or `authenticator`.
const RAISED_ROLES: [&str; 3] = ["attestation", "operational", "messaging"];

/// The whole `--layout`: each role once, and `operational` and `messaging`
/// both named, as the VTA requires (`vta/dids:notApplicableToRole`).
pub fn check_raise_layout(layout: &[RoleLayout]) -> Result<(), String> {
    let mut seen = Vec::new();
    for entry in layout {
        let role = entry.role.to_string();
        if seen.contains(&role) {
            return Err(format!(
                "`{role}` is given twice in --layout; name each role once"
            ));
        }
        seen.push(role);
    }
    for required in ["operational", "messaging"] {
        if !seen.iter().any(|r| r == required) {
            return Err(format!(
                "--layout names `operational` and `messaging`; it has no `{required}`"
            ));
        }
    }
    Ok(())
}

/// The `--layout` arguments that give `layout` back.
pub fn layout_args(layout: &[RoleLayout]) -> Vec<String> {
    layout
        .iter()
        .map(|l| {
            let algorithms: Vec<String> = l.algorithms.iter().map(ToString::to_string).collect();
            format!("{}={}", l.role, algorithms.join(","))
        })
        .collect()
}

/// The VTA's refusal of a change that would strand a holder of the DID's
/// keys outside it (`vta/dids:heldElsewhere`, and `vta/webvh:heldElsewhere` for
/// `dids ml-kem-key`): the declared code at a
/// `vta/dids/_shared/0.6` §22 version, or before it a conflict whose message
/// names the code.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct HeldElsewhere {
    /// Whether `--acknowledge-holder-break` overrides it. Not when the change
    /// would leave the holder no key of a role (VTI-KEY-230) or strand the
    /// VTA's own transport (VTI-KEY-231): §22.4, where the acknowledgement is
    /// never honoured and the change is offline only.
    pub overridable: bool,
    /// The order to follow instead (`details.safeSequence`), when sent.
    pub safe_sequence: Option<String>,
}

/// What marks a held-key refusal as one no acknowledgement overrides: the
/// requirement it cites, or the VTA's "no online path" advice
/// (`holder_guard::OFFLINE`). A §22 version that does not declare
/// `lastKeyOfRole` (`upgrade/1.5` with `previousKeys: revoke`) answers
/// `heldElsewhere` for it, so the code alone does not say.
pub(crate) const NO_OVERRIDE_MARKERS: [&str; 3] =
    ["VTI-KEY-230", "VTI-KEY-231", "There is no online path"];

/// `error` read as a [`HeldElsewhere`] refusal, or `None` for anything else.
pub fn held_elsewhere(error: &VtaError) -> Option<HeldElsewhere> {
    const CODES: [&str; 2] = ["vta/dids:heldElsewhere", "vta/webvh:heldElsewhere"];
    let (text, details) = match error {
        VtaError::Rejected {
            code,
            message,
            details,
        } if CODES.contains(&code.as_str()) => (message.as_str(), details.clone()),
        VtaError::Conflict(body) if CODES.iter().any(|c| body.contains(c)) => (
            body.as_str(),
            serde_json::from_str::<serde_json::Value>(body)
                .ok()
                .and_then(|v| v.get("details").cloned()),
        ),
        _ => return None,
    };
    let safe_sequence = details
        .as_ref()
        .and_then(|d| d.get("safeSequence"))
        .and_then(serde_json::Value::as_str)
        .map(str::to_string);
    let marked = |t: &str| NO_OVERRIDE_MARKERS.iter().any(|m| t.contains(m));
    let overridable = !marked(text) && !safe_sequence.as_deref().is_some_and(marked);
    Some(HeldElsewhere {
        overridable,
        safe_sequence,
    })
}

const ACK_FLAG: &str = "--acknowledge-holder-break";

/// The command the operator ran (`argv`), to print again with
/// `--acknowledge-holder-break`: every word they gave — global `--vta` /
/// `--url`, `--yes`, `--approve` — and nothing they did not, each quoted for
/// a POSIX shell, the binary named `bin`. `None` when `argv` is not a run of
/// one of `subcommands` (a caller other than the CLI's own command line).
pub fn rerun_acknowledged(argv: &[String], bin: &str, subcommands: &[&str]) -> Option<String> {
    let rest = argv.get(1..)?;
    if !rest.iter().any(|w| subcommands.contains(&w.as_str())) {
        return None;
    }
    let mut words = vec![bin.to_string()];
    words.extend(rest.iter().map(|w| shell_quote(w)));
    if !rest.iter().any(|w| w == ACK_FLAG) {
        words.push(ACK_FLAG.into());
    }
    Some(words.join(" "))
}

/// `pnm did-mgmt dids upgrade`'s arguments, to rebuild the command when the
/// command line is not at hand ([`rerun_acknowledged`] is preferred).
pub struct UpgradeArgs<'a> {
    pub did: &'a str,
    pub to_level: u8,
    pub previous_keys: &'a str,
    pub compromised_since: Option<&'a str>,
    pub layout: Option<&'a [RoleLayout]>,
    pub reason: Option<&'a str>,
}

impl UpgradeArgs<'_> {
    /// The command with `--acknowledge-holder-break`; `--level` and
    /// `--previous-keys` only where they differ from their defaults (`2`,
    /// `keep`).
    pub fn acknowledged(&self, bin: &str) -> String {
        let mut words = vec![
            bin.to_string(),
            "did-mgmt".into(),
            "dids".into(),
            "upgrade".into(),
        ];
        flag(&mut words, "--did", self.did);
        if self.to_level != 2 {
            flag(&mut words, "--level", &self.to_level.to_string());
        }
        if self.previous_keys != "keep" {
            flag(&mut words, "--previous-keys", self.previous_keys);
        }
        if let Some(t) = self.compromised_since {
            flag(&mut words, "--compromised-since", t);
        }
        if let Some(layout) = self.layout.filter(|l| !l.is_empty()) {
            words.push("--layout".into());
            words.extend(layout_args(layout).iter().map(|a| shell_quote(a)));
        }
        if let Some(r) = self.reason {
            flag(&mut words, "--reason", r);
        }
        words.push(ACK_FLAG.into());
        words.join(" ")
    }
}

/// `pnm did-mgmt dids posture`'s arguments, as [`UpgradeArgs`].
pub struct PostureArgs<'a> {
    pub did: &'a str,
    pub posture: &'a str,
    pub attestation_key_type: Option<&'a str>,
    pub reason: Option<&'a str>,
}

impl PostureArgs<'_> {
    /// The command with `--acknowledge-holder-break`.
    pub fn acknowledged(&self, bin: &str) -> String {
        let mut words = vec![
            bin.to_string(),
            "did-mgmt".into(),
            "dids".into(),
            "posture".into(),
        ];
        flag(&mut words, "--did", self.did);
        words.push(shell_quote(self.posture));
        if let Some(t) = self.attestation_key_type {
            flag(&mut words, "--attestation-key-type", t);
        }
        if let Some(r) = self.reason {
            flag(&mut words, "--reason", r);
        }
        words.push(ACK_FLAG.into());
        words.join(" ")
    }
}

/// `name value`, or `name=value` where the value starts with `-` and would
/// otherwise read as a flag.
fn flag(words: &mut Vec<String>, name: &str, value: &str) {
    if value.starts_with('-') {
        words.push(shell_quote(&format!("{name}={value}")));
    } else {
        words.push(name.into());
        words.push(shell_quote(value));
    }
}

/// What to tell the operator when `error` is a held-key refusal: the command
/// again with the acknowledgement where it overrides the refusal and was not
/// given; where it cannot (VTI-KEY-230, VTI-KEY-231), that there is no online
/// override, and the order to follow instead.
pub fn holder_break_fix(error: &VtaError, acknowledged: bool, command: &str) -> Option<OwnText> {
    let held = held_elsewhere(error)?;
    let safe = held
        .safe_sequence
        .as_deref()
        .map(|s| own_text!("\n  Safe sequence: {s}"))
        .unwrap_or_default();
    if !held.overridable {
        let mut fix = own_text!(
            "The DID's keys are held outside this VTA, and this change would leave the holder \
             no key it uses; `{ACK_FLAG}` does not override that (VTI-KEY-230, \
             VTI-KEY-231), and there is no online path."
        );
        fix.add(&safe);
        return Some(fix);
    }
    if acknowledged {
        return None;
    }
    let mut fix = own_text!(
        "The DID's keys are held outside this VTA, and the change would leave the holder \
         without keys it uses until it has the new ones."
    );
    fix.add(&safe);
    fix.add(&own_text!(
        "\n  To apply it anyway, then \
         re-deliver the keys to the holder (`pnm contexts reprovision --id <context> \
         --recipient <request.json>`):\n  {command}"
    ));
    Some(fix)
}

/// `word` as one POSIX shell word: unchanged when it is plainly safe, single-
/// quoted otherwise.
fn shell_quote(word: &str) -> String {
    let safe = !word.is_empty()
        && word
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || "_@%+=:,./-".contains(c));
    if safe {
        word.to_string()
    } else {
        format!("'{}'", word.replace('\'', r"'\''"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn layout(values: &[&str]) -> Vec<RoleLayout> {
        values
            .iter()
            .map(|v| parse_role_layout(v).unwrap())
            .collect()
    }

    /// A hybrid post-quantum raise of a service DID: each role's algorithms,
    /// in order, as `vta/dids/upgrade/1.5` reads them.
    #[test]
    fn a_hybrid_layout_parses_role_by_role() {
        let l = layout(&[
            "operational=ed25519,mldsa65",
            "messaging=x25519,mlkem768x25519,mlkem1024",
        ]);
        assert_eq!(
            serde_json::to_value(&l).unwrap(),
            serde_json::json!([
                { "role": "operational", "algorithms": ["ed25519", "mldsa65"] },
                { "role": "messaging", "algorithms": ["x25519", "mlkem768x25519", "mlkem1024"] },
            ])
        );
        check_raise_layout(&l).unwrap();
        assert_eq!(
            layout_args(&l),
            [
                "operational=ed25519,mldsa65",
                "messaging=x25519,mlkem768x25519,mlkem1024"
            ]
        );
    }

    /// The registry decides (CONVENTIONS §2.2): a key-agreement algorithm
    /// never signs, a signing one never agrees keys, and `update` and
    /// `authenticator` are never a raise's to mint.
    #[test]
    fn the_registry_refuses_what_a_role_cannot_take() {
        for (value, says) in [
            ("operational=x25519", "does not suit"),
            ("messaging=ed25519", "does not suit"),
            ("attestation=mlkem1024", "does not suit"),
            ("operational=rsa", "not an algorithm"),
            ("update=ed25519", "does not mint `update`"),
            ("authenticator=ed25519", "does not mint `authenticator`"),
            ("signing=ed25519", "not a key role"),
            ("operational", "not role=alg"),
            ("operational=", "empty algorithm"),
            ("operational=ed25519,ed25519", "named twice"),
        ] {
            let e = parse_role_layout(value).unwrap_err();
            assert!(e.contains(says), "{value}: {e}");
        }
    }

    #[test]
    fn a_layout_names_operational_and_messaging_once_each() {
        let e = check_raise_layout(&layout(&["operational=ed25519"])).unwrap_err();
        assert!(e.contains("no `messaging`"), "{e}");
        let e = check_raise_layout(&layout(&[
            "operational=ed25519",
            "messaging=x25519",
            "operational=mldsa65",
        ]))
        .unwrap_err();
        assert!(e.contains("twice"), "{e}");
    }

    /// CLAUDE.md, *Operator errors should suggest the fix*: the refusal of a
    /// held DID prints the command run again, verbatim, with the
    /// acknowledgement — and nothing once it was already given.
    #[test]
    fn a_held_elsewhere_refusal_prints_the_acknowledged_command() {
        let l = layout(&[
            "operational=ed25519,mldsa65",
            "messaging=x25519,mlkem768x25519,mlkem1024",
        ]);
        let args = UpgradeArgs {
            did: "did:webvh:Qm1:hosting.example",
            to_level: 2,
            previous_keys: "keep",
            compromised_since: None,
            layout: Some(&l),
            reason: Some("hybrid keys for the host"),
        };
        let command = args.acknowledged("pnm");
        assert_eq!(
            command,
            "pnm did-mgmt dids upgrade --did did:webvh:Qm1:hosting.example \
             --layout operational=ed25519,mldsa65 \
             messaging=x25519,mlkem768x25519,mlkem1024 --reason 'hybrid keys for the host' \
             --acknowledge-holder-break"
        );
        let refused = VtaError::Rejected {
            code: "vta/dids:heldElsewhere".into(),
            message: "held".into(),
            details: None,
        };
        let fix = holder_break_fix(&refused, false, &command).unwrap();
        assert!(fix.ends_with(&command), "{fix}");
        crate::test_support::commands_can_be_copied(&fix.to_print(true));
        assert!(holder_break_fix(&refused, true, &command).is_none());
        let before_22 = VtaError::Conflict("vta/dids:heldElsewhere: did:webvh:x".into());
        assert!(holder_break_fix(&before_22, false, &command).is_some());
        let strand = VtaError::Rejected {
            code: "vta/dids:wouldStrandTransport".into(),
            message: "mediator".into(),
            details: None,
        };
        assert!(
            holder_break_fix(&strand, false, &command).is_none(),
            "no acknowledgement overrides the VTA's own transport"
        );

        let posture = PostureArgs {
            did: "did:webvh:Qm1:hosting.example",
            posture: "hybrid",
            attestation_key_type: Some("mldsa65"),
            reason: None,
        };
        assert_eq!(
            posture.acknowledged("pnm"),
            "pnm did-mgmt dids posture --did did:webvh:Qm1:hosting.example hybrid \
             --attestation-key-type mldsa65 --acknowledge-holder-break"
        );
    }

    /// VTI-KEY-230, §22.4: `upgrade/1.5` answers `heldElsewhere` for a raise
    /// with `previousKeys: revoke` on a held DID (the last key of every role),
    /// and no acknowledgement overrides it. The fix offers no override — even
    /// to an operator who gave one — and prints the safe sequence instead.
    #[test]
    fn a_last_key_held_elsewhere_refusal_offers_no_override() {
        let command = "pnm did-mgmt dids upgrade --did did:webvh:x --previous-keys revoke \
                       --compromised-since 2026-12-01T00:00:00Z --acknowledge-holder-break";
        let last_key = VtaError::Rejected {
            code: "vta/dids:heldElsewhere".into(),
            message: "did:webvh:x's keys are held outside this VTA (provisioned), and the raise \
                      revokes every level-1 key: it would leave the holder no key of that type \
                      in the role (VTI-KEY-230). Add a second key to the role first and let \
                      the holder load it, or revoke offline. There is no online path: stop \
                      the VTA ..."
                .into(),
            details: Some(serde_json::json!({
                "holders": [{ "kind": "provisioned" }],
                "safeSequence": "Add a second key to the role first and let the holder load \
                                 it, or revoke offline.",
            })),
        };
        let held = held_elsewhere(&last_key).unwrap();
        assert!(!held.overridable);
        for acknowledged in [false, true] {
            let fix = holder_break_fix(&last_key, acknowledged, command).unwrap();
            assert!(!fix.contains(command), "{fix}");
            assert!(fix.contains("does not override"), "{fix}");
            assert!(
                fix.contains("Safe sequence: Add a second key to the role first"),
                "{fix}"
            );
        }

        // The planned break carries its safe sequence beside the override.
        let planned = VtaError::Rejected {
            code: "vta/dids:heldElsewhere".into(),
            message: "did:webvh:x's keys are held outside this VTA (provisioned), and the raise \
                      replaces them; ... To proceed anyway, re-send with \
                      `acknowledgeHolderBreak: true` (VTI-KEY-233)"
                .into(),
            details: Some(serde_json::json!({
                "holders": [{ "kind": "provisioned" }],
                "safeSequence": "Until the VTA supports overlap for a raise, apply it, then \
                                 re-deliver the keys to the holder at once.",
            })),
        };
        assert!(held_elsewhere(&planned).unwrap().overridable);
        let fix = holder_break_fix(&planned, false, command).unwrap();
        assert!(
            fix.contains("Safe sequence: Until the VTA supports overlap"),
            "{fix}"
        );
        assert!(fix.ends_with(command), "{fix}");
    }

    /// The command printed again is the one run: global flags, `--yes` and
    /// `--approve` kept, nothing added but the acknowledgement, each word
    /// quoted, and only for the subcommand it reruns.
    #[test]
    fn the_command_line_is_printed_again_as_given() {
        let argv: Vec<String> = [
            "/usr/local/bin/pnm",
            "--vta",
            "prod",
            "did-mgmt",
            "dids",
            "upgrade",
            "--did",
            "did:webvh:x:h.example",
            "--layout",
            "operational=ed25519,mldsa65",
            "messaging=x25519,mlkem768x25519",
            "--reason",
            "pq for the host",
            "--yes",
            "--approve",
        ]
        .map(String::from)
        .to_vec();
        assert_eq!(
            rerun_acknowledged(&argv, "pnm", &["upgrade", "upgrade-did"]).unwrap(),
            "pnm --vta prod did-mgmt dids upgrade --did did:webvh:x:h.example --layout \
             operational=ed25519,mldsa65 messaging=x25519,mlkem768x25519 --reason \
             'pq for the host' --yes --approve --acknowledge-holder-break"
        );
        let mut given = argv.clone();
        given.push("--acknowledge-holder-break".into());
        assert!(
            rerun_acknowledged(&given, "pnm", &["upgrade"])
                .unwrap()
                .matches("--acknowledge-holder-break")
                .count()
                == 1
        );
        assert!(rerun_acknowledged(&argv, "pnm", &["posture"]).is_none());
        assert!(rerun_acknowledged(&[], "pnm", &["upgrade"]).is_none());
    }

    /// A value starting with `-` is printed as `--flag=value`, so it does not
    /// read as a flag.
    #[test]
    fn a_value_starting_with_a_dash_is_joined_to_its_flag() {
        let args = UpgradeArgs {
            did: "did:webvh:x",
            to_level: 2,
            previous_keys: "retire",
            compromised_since: None,
            layout: None,
            reason: Some("-- urgent"),
        };
        assert_eq!(
            args.acknowledged("pnm"),
            "pnm did-mgmt dids upgrade --did did:webvh:x --previous-keys retire \
             '--reason=-- urgent' --acknowledge-holder-break"
        );
    }

    #[test]
    fn shell_words_are_quoted_only_when_needed() {
        assert_eq!(
            shell_quote("did:webvh:a:b.example"),
            "did:webvh:a:b.example"
        );
        assert_eq!(shell_quote("it's"), r"'it'\''s'");
        assert_eq!(shell_quote(""), "''");
    }
}
