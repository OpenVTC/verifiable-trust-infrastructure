//! What `dids upgrade` and `dids posture` take beyond their bare request: the
//! raise's `--layout` (`role=alg[,alg]`, checked against `vta-key-roles`'
//! registry before anything is sent), and, when the VTA refuses a change of a
//! DID held outside it (`vta/dids:heldElsewhere`, VTI-KEY-233), the command
//! to run again with `--acknowledge-holder-break`, verbatim.

use vta_sdk::error::VtaError;
use vta_sdk::specs::vta::dids::create::v1_5 as registry_types;
use vta_sdk::specs::vta::dids::upgrade::v1_5::RoleLayout;

/// The help shared by both commands' `--acknowledge-holder-break`.
pub const HOLDER_BREAK_HELP: &str = "\
A holder break: the DID's document changes before a holder of its keys \
outside this VTA has the new ones. A DID the VTA provisioned for a service \
(the did-hosting service, a mediator, a VTC) or whose secrets were exported \
is held: the service decrypts and signs with its own copies. The holder must \
be given the new keys before senders use the new document, and this VTA \
cannot yet deliver them first (VTI-KEY-228), so it refuses the change \
(`heldElsewhere`) unless you acknowledge the break (VTI-KEY-233). Then deliver \
the keys yourself straight after the change (`vta contexts reprovision`, or \
the service's own re-provisioning); until the holder has them, messages \
encrypted to keys it lacks fail. Every use is audited. Never honoured for the \
mediator this VTA connects through, or with `--previous-keys revoke`.";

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

/// Whether `error` is the VTA's refusal of a change that would strand a holder
/// of the DID's keys outside it, the one `--acknowledge-holder-break`
/// overrides: the declared `vta/dids:heldElsewhere` (a `vta/dids/_shared/0.6`
/// §22 version) or, before it, a conflict whose message names the code.
pub fn is_held_elsewhere(error: &VtaError) -> bool {
    const CODE: &str = "vta/dids:heldElsewhere";
    match error {
        VtaError::Rejected { code, .. } => code == CODE,
        VtaError::Conflict(body) => body.contains(CODE),
        _ => false,
    }
}

/// `pnm did-mgmt dids upgrade`'s arguments, to print the corrected command.
pub struct UpgradeArgs<'a> {
    pub did: &'a str,
    pub to_level: u8,
    pub previous_keys: &'a str,
    pub compromised_since: Option<&'a str>,
    pub layout: Option<&'a [RoleLayout]>,
    pub reason: Option<&'a str>,
}

impl UpgradeArgs<'_> {
    /// The command, verbatim, with `--acknowledge-holder-break`.
    pub fn acknowledged(&self, bin: &str) -> String {
        let mut words = vec![
            bin.to_string(),
            "did-mgmt".into(),
            "dids".into(),
            "upgrade".into(),
            "--did".into(),
            shell_quote(self.did),
            "--level".into(),
            self.to_level.to_string(),
            "--previous-keys".into(),
            shell_quote(self.previous_keys),
        ];
        if let Some(t) = self.compromised_since {
            words.extend(["--compromised-since".into(), shell_quote(t)]);
        }
        if let Some(layout) = self.layout.filter(|l| !l.is_empty()) {
            words.push("--layout".into());
            words.extend(layout_args(layout).iter().map(|a| shell_quote(a)));
        }
        if let Some(r) = self.reason {
            words.extend(["--reason".into(), shell_quote(r)]);
        }
        words.push("--acknowledge-holder-break".into());
        words.join(" ")
    }
}

/// `pnm did-mgmt dids posture`'s arguments, to print the corrected command.
pub struct PostureArgs<'a> {
    pub did: &'a str,
    pub posture: &'a str,
    pub attestation_key_type: Option<&'a str>,
    pub reason: Option<&'a str>,
}

impl PostureArgs<'_> {
    /// The command, verbatim, with `--acknowledge-holder-break`.
    pub fn acknowledged(&self, bin: &str) -> String {
        let mut words = vec![
            bin.to_string(),
            "did-mgmt".into(),
            "dids".into(),
            "posture".into(),
            "--did".into(),
            shell_quote(self.did),
            shell_quote(self.posture),
        ];
        if let Some(t) = self.attestation_key_type {
            words.extend(["--attestation-key-type".into(), shell_quote(t)]);
        }
        if let Some(r) = self.reason {
            words.extend(["--reason".into(), shell_quote(r)]);
        }
        words.push("--acknowledge-holder-break".into());
        words.join(" ")
    }
}

/// What to tell the operator when `error` is a held-key refusal the
/// acknowledgement overrides and they did not give it: the corrected command.
pub fn holder_break_fix(error: &VtaError, acknowledged: bool, command: &str) -> Option<String> {
    (!acknowledged && is_held_elsewhere(error)).then(|| {
        format!(
            "The DID's keys are held outside this VTA, and the change would leave the holder \
             without keys it uses. To apply it anyway, then give the holder its new keys \
             (`vta contexts reprovision`):\n  {command}"
        )
    })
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
            "pnm did-mgmt dids upgrade --did did:webvh:Qm1:hosting.example --level 2 \
             --previous-keys keep --layout operational=ed25519,mldsa65 \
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
