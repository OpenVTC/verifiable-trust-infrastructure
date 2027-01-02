//! `pnm did-mgmt role-keys …`: the commands and their dispatch.

use clap::Subcommand;
use vta_cli_common::commands::did_role_keys as role_keys;
use vta_sdk::client::{AddRoleKeyRequest, RetireRoleKeyRequest, RevokeRoleKeyRequest};
use vta_sdk::prelude::*;

/// `pnm did-mgmt role-keys {…}`.
#[derive(Subcommand)]
pub(crate) enum RoleKeyCommands {
    /// Add one more key to a role; the role's other keys stay in use. The
    /// preview is shown first; nothing changes until you confirm and approve.
    ///
    /// Senders may use the new key as soon as it is published. Where a service
    /// holds this DID's keys, give it the new one right after.
    Add {
        /// The DID (a level-2 key-role identity).
        #[arg(long)]
        did: String,
        /// The role the key joins.
        #[arg(value_parser = ["attestation", "operational", "messaging"])]
        role: String,
        /// The new key's algorithm: ed25519 to replace a VTC's signing key
        /// (operational), x25519 for its messaging key.
        #[arg(long)]
        key_type: String,
        /// Reason recorded in the audit trail.
        #[arg(long)]
        reason: Option<String>,
        /// Needed when a service holds this DID's keys itself: it does not have
        /// the new one until you let it take it, right after. See `--help`.
        #[arg(long, long_help = role_keys::ADD_HOLDER_BREAK_HELP)]
        acknowledge_holder_break: bool,
        /// Skip the "Publish?" confirmation prompt (the preview is still
        /// shown).
        #[arg(long = "yes", short = 'y')]
        yes: bool,
        /// Answer the step-up the VTA asks of this client without asking
        /// "Approve this change?". An identity with a passkey still approves
        /// with the passkey.
        #[arg(long)]
        approve: bool,
    },
    /// Retire one key: it leaves the role and the document. The normal way to
    /// end a key you have replaced.
    ///
    /// Where a service holds this DID's keys, let it take the new key first.
    /// The last key of a role is never retired. For a key that may be in
    /// someone else's hands, use `revoke`.
    Retire {
        /// The DID (a level-2 key-role identity).
        #[arg(long)]
        did: String,
        /// The role the key is in.
        #[arg(value_parser = ["attestation", "operational", "messaging"])]
        role: String,
        /// The key: its full id in the DID document (did:…#key-…).
        #[arg(long)]
        key: String,
        /// Reason recorded in the audit trail.
        #[arg(long)]
        reason: Option<String>,
        /// Retire it although a service holds this DID's keys and the VTA
        /// cannot see which one it uses. You are asked whether the service
        /// already uses the new key. See `--help`.
        #[arg(
            long,
            value_enum,
            value_name = "STATEMENT",
            num_args = 0..=1,
            require_equals = true,
            default_missing_value = "ask",
            long_help = role_keys::RETIRE_HOLDER_BREAK_HELP,
        )]
        acknowledge_holder_break: Option<role_keys::HolderStatement>,
        /// Skip the "Publish?" confirmation prompt (the preview is still
        /// shown).
        #[arg(long = "yes", short = 'y')]
        yes: bool,
        /// Answer the step-up without asking "Approve this change?".
        #[arg(long)]
        approve: bool,
    },
    /// Revoke one key, only where it may have leaked: this publishes that claim.
    ///
    /// The document keeps the key, marked as possibly in other hands since the
    /// time you give, and everyone who reads the document sees it. It cannot be
    /// undone. To end a key you have merely replaced, use `retire`.
    ///
    /// Where it is the last key of a role that a service uses, the VTA refuses:
    /// add a key and let the service take it first.
    Revoke {
        /// The DID (a level-2 key-role identity).
        #[arg(long)]
        did: String,
        /// The role the key is in.
        #[arg(value_parser = ["attestation", "operational", "messaging"])]
        role: String,
        /// The key: its full id in the DID document (did:…#key-…).
        #[arg(long)]
        key: String,
        /// Since when the key may have been in other hands (RFC 3339, for
        /// example 2026-12-01T00:00:00Z). It is published. Err early; where you
        /// cannot tell, the time the key was first published.
        #[arg(long)]
        compromised_since: String,
        /// Reason recorded in the audit trail.
        #[arg(long)]
        reason: Option<String>,
        /// Skip the "Publish?" confirmation prompt (the preview is still
        /// shown).
        #[arg(long = "yes", short = 'y')]
        yes: bool,
        /// Answer the step-up without asking "Approve this change?".
        #[arg(long)]
        approve: bool,
    },
}

pub async fn run(
    client: &VtaClient,
    command: RoleKeyCommands,
) -> Result<(), Box<dyn std::error::Error>> {
    match command {
        RoleKeyCommands::Add {
            did,
            role,
            key_type,
            reason,
            acknowledge_holder_break,
            yes,
            approve,
        } => {
            let mut request = AddRoleKeyRequest::new(did, role, key_type);
            request.reason = reason;
            request.acknowledge_holder_break = acknowledge_holder_break;
            role_keys::cmd_role_key_add(client, request, yes, approve).await
        }
        RoleKeyCommands::Retire {
            did,
            role,
            key,
            reason,
            acknowledge_holder_break,
            yes,
            approve,
        } => {
            let mut request = RetireRoleKeyRequest::new(did, role, key);
            request.reason = reason;
            role_keys::cmd_role_key_retire(client, request, acknowledge_holder_break, yes, approve)
                .await
        }
        RoleKeyCommands::Revoke {
            did,
            role,
            key,
            compromised_since,
            reason,
            yes,
            approve,
        } => {
            let mut request = RevokeRoleKeyRequest::new(did, role, key, compromised_since);
            request.reason = reason;
            role_keys::cmd_role_key_revoke(client, request, yes, approve).await
        }
    }
}

#[cfg(test)]
mod tests {
    use crate::cli::Cli;
    use clap::Parser;

    /// Each command parses; a role it does not take, or a revocation without
    /// its time, is refused before anything is sent.
    #[test]
    fn role_key_commands_parse() {
        const DID: &str = "did:webvh:x:h.example";
        const KEY: &str = "did:webvh:x:h.example#key-2";
        let base = ["pnm", "did-mgmt", "role-keys"];
        let parses = |words: &[&str]| Cli::try_parse_from(base.iter().chain(words)).is_ok();
        let add = |role| ["add", "--did", DID, role, "--key-type", "ed25519"];
        assert!(parses(&add("operational")));
        assert!(!parses(&add("update")));
        let held = [&add("operational")[..], &["--acknowledge-holder-break"]].concat();
        assert!(parses(&held));
        assert!(!parses(&["add", "--did", DID, "messaging"]));
        let retire = ["retire", "--did", DID, "messaging", "--key", KEY];
        assert!(parses(&retire));
        let with = |flag| parses(&[&retire[..], &[flag, "--yes"]].concat());
        assert!(with("--acknowledge-holder-break"));
        assert!(with("--acknowledge-holder-break=switched"));
        assert!(with("--acknowledge-holder-break=not-switched"));
        assert!(!with("--acknowledge-holder-break=perhaps"));
        assert!(!parses(&["retire", "--did", DID, "messaging"]));
        assert!(!parses(&["retire", "--did", DID, "update", "--key", KEY]));
        let revoke = ["revoke", "--did", DID, "messaging", "--key", KEY];
        assert!(!parses(&revoke));
        let mut timed = revoke.to_vec();
        timed.extend(["--compromised-since", "2026-12-01T00:00:00Z"]);
        assert!(parses(&timed));
    }
}
