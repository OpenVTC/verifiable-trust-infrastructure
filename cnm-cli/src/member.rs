//! `cnm member …` — the batch-1 member-facing VTC verbs, served as signed
//! Trust Tasks by the community's VTC (`vtc/members/{renew,rotate,
//! rotate-challenge,personhood/revoke}`, `vtc/relationships/{list,publish,
//! revoke}`, `vtc/endorsements/issue`).
//!
//! Every verb here is dispatched by the VTC's spine
//! (`trust_tasks::member_tasks`, #1809) and reached the way `cnm access`
//! reaches its ACL verbs ([`vtc_target::connect_for_tasks`]): signed with
//! this profile's own key, over TSP when the VTC advertises it, else
//! DIDComm, else a signed document over HTTPS (`--transport` pins one). The
//! VTC authorizes each verb from the signer's own ACL row at the moment it
//! runs — a member acting on their own membership and relationships, or an
//! administrator / issuer where the specification names one.

use clap::Subcommand;
use serde_json::Value;
use vta_cli_common::render::{DIM, GREEN, RESET, is_json_output, print_json};
use vta_sdk::session::TransportChoice;
use vtc_client::election_disclosure::plain as shown;
use vtc_client::{RotationReason, VtcClient, VtcError};

use crate::vtc::{self as vtc_target, VtcTarget};

type CliResult<T = ()> = Result<T, Box<dyn std::error::Error>>;

#[derive(Subcommand)]
pub enum MemberCommands {
    /// Renew your own membership: re-issues your VMC + role credential.
    Renew,

    /// Rotate your own DID — a two-step, dual-signed ceremony.
    Rotate {
        #[command(subcommand)]
        command: RotateCommands,
    },

    /// Clear a member's personhood flag. The subject themselves, or an
    /// administrator.
    RevokePersonhood {
        /// The member DID whose personhood is revoked.
        did: String,
    },

    /// Verifiable Relationship Credentials (VRCs) between members.
    Relationships {
        #[command(subcommand)]
        command: RelationshipCommands,
    },

    /// Issue a community statement (a DTG Verifiable Statement Credential)
    /// under a registered predicate — a Verifiable Endorsement Credential for
    /// `https://registry.trustoverip.org/dtg/vsc/endorses/1`. Admin or Issuer.
    ///
    /// `--type https://registry.trustoverip.org/dtg/vsc/vetted/1` records the
    /// community's own identity check — the statement the default personhood
    /// policy accepts. Its claim is the `vetted/1` object value and names this
    /// community, e.g. `{"community":"<community DID>","method":"inPerson",
    /// "claimsVerified":["name.legal"],"livenessConfirmed":true,
    /// "declaredRelationship":"none"}`.
    Endorse {
        /// The DID the statement is about.
        subject: String,
        /// The registered predicate IRI (`credentialSubject.predicate`).
        #[arg(long = "type")]
        type_uri: String,
        /// The claim body, as a JSON object (`credentialSubject.object.value`).
        #[arg(long)]
        claim: String,
        /// Override the community's default validity (30 days): N[s|m|h|d|w].
        /// `--expires`, as every lapsing grant spells it (#2589); `--valid-for`
        /// is the older name.
        #[arg(long = "expires", visible_alias = "valid-for", value_name = "DURATION")]
        valid_for: Option<String>,
        /// With `--type …/vetted/1`: the person's uniqueness pseudonym, bound
        /// to the subject server-side (`ext.org.openvtc.uniqueness`) so the
        /// community's one-membership-per-person rule is satisfied by this
        /// check. Never written into the credential.
        #[arg(long)]
        uniqueness_pseudonym: Option<String>,
    },
}

#[derive(Subcommand)]
pub enum RotateCommands {
    /// Open a rotation ceremony and print the challenge to sign.
    Challenge {
        /// Why you're rotating: routine, compromise, device-loss, migration
        /// or unspecified (the default when omitted).
        #[arg(long)]
        reason: Option<String>,
    },

    /// Complete a rotation opened by `challenge`.
    ///
    /// `old-signature` and `new-signature` are each a hex-encoded Ed25519
    /// signature over the domain tag `challenge` printed
    /// (`signingPayloadHex`, decoded from hex) followed by the compact JSON
    /// `{"rotationId":…,"oldDid":…,"newDid":…,"expiresAt":…}` —
    /// `canonicalTemplate` with `newDid` filled in and `expiresAt` as Unix
    /// seconds. Compute them with the old and new DID's own keys; this
    /// command only carries the finished ceremony to the VTC, since the new
    /// key is not one this profile holds.
    Finish {
        #[arg(long)]
        rotation_id: String,
        #[arg(long)]
        old_did: String,
        #[arg(long)]
        new_did: String,
        #[arg(long)]
        old_signature: String,
        #[arg(long)]
        new_signature: String,
    },
}

#[derive(Subcommand)]
pub enum RelationshipCommands {
    /// List the Verifiable Relationship Credentials naming a member.
    List {
        /// The member DID.
        did: String,
    },

    /// Publish a self-issued Verifiable Relationship Credential.
    Publish {
        /// Path to the signed VRC, as JSON.
        vrc_file: String,
        /// Path to a proof-of-possession document, when the VRC's `issuer`
        /// is not your own membership DID (a pairwise relationship DID).
        #[arg(long)]
        pop_file: Option<String>,
    },

    /// Revoke a relationship credential you issued (or, as an administrator,
    /// any). Any other caller gets the same "not found" a missing id would.
    Revoke {
        /// The relationship (VRC) id.
        id: String,
        /// Path to a `VrcRevokeAuthorization` proof-of-possession document,
        /// when the edge's `issuerDid` is not your own membership DID (a
        /// pairwise relationship DID).
        #[arg(long)]
        pop_file: Option<String>,
    },
}

/// Run one `cnm member` command. Every verb is a signed Trust Task.
pub async fn run(
    command: MemberCommands,
    keyring_key: &str,
    target: &VtcTarget,
    transport: TransportChoice,
) -> CliResult {
    let vtc = vtc_target::connect_for_tasks(keyring_key, target, transport).await?;
    let outcome = run_command(command, &vtc.client).await;
    vtc.client.shutdown().await;
    outcome
}

async fn run_command(command: MemberCommands, vtc: &VtcClient) -> CliResult {
    match command {
        MemberCommands::Renew => {
            let renewed = vtc.renew().await.map_err(member_error)?;
            report(&serde_json::to_value(&renewed)?, "renewed")
        }
        MemberCommands::Rotate { command } => run_rotate(command, vtc).await,
        MemberCommands::RevokePersonhood { did } => {
            let revoked = vtc.revoke_personhood(&did).await.map_err(member_error)?;
            report(&serde_json::to_value(&revoked)?, "personhood revoked")
        }
        MemberCommands::Relationships { command } => run_relationships(command, vtc).await,
        MemberCommands::Endorse {
            subject,
            type_uri,
            claim,
            valid_for,
            uniqueness_pseudonym,
        } => {
            let claim: Value = serde_json::from_str(&claim)
                .map_err(|e| format!("--claim is not valid JSON: {e}"))?;
            let valid_for_seconds = valid_for
                .as_deref()
                .map(vta_cli_common::duration::parse_duration_secs)
                .transpose()?;
            let ext = uniqueness_pseudonym.map(|pseudonym| {
                serde_json::json!({ "org.openvtc.uniqueness": { "pseudonym": pseudonym } })
            });
            let issued = vtc
                .issue_endorsement_with_ext(&subject, &type_uri, claim, valid_for_seconds, ext)
                .await
                .map_err(member_error)?;
            report(&serde_json::to_value(&issued)?, "issued")
        }
    }
}

async fn run_rotate(command: RotateCommands, vtc: &VtcClient) -> CliResult {
    match command {
        RotateCommands::Challenge { reason } => {
            let reason = reason.as_deref().map(parse_reason).transpose()?;
            let challenge = vtc.rotate_challenge(reason).await.map_err(member_error)?;
            report(
                &serde_json::to_value(&challenge)?,
                "rotation challenge opened",
            )
        }
        RotateCommands::Finish {
            rotation_id,
            old_did,
            new_did,
            old_signature,
            new_signature,
        } => {
            let rotated = vtc
                .rotate(
                    &rotation_id,
                    &old_did,
                    &new_did,
                    &old_signature,
                    &new_signature,
                )
                .await
                .map_err(member_error)?;
            report(&serde_json::to_value(&rotated)?, "rotated")
        }
    }
}

async fn run_relationships(command: RelationshipCommands, vtc: &VtcClient) -> CliResult {
    match command {
        RelationshipCommands::List { did } => {
            let items = vtc.list_relationships(&did).await.map_err(member_error)?;
            if is_json_output() {
                print_json(&items)?;
            } else if items.is_empty() {
                println!("{DIM}no relationships.{RESET}");
            } else {
                for r in &items {
                    println!(
                        "{}  {} -> {}  {DIM}({}){RESET}",
                        shown(&r.id),
                        shown(&r.issuer_did),
                        shown(&r.subject_did),
                        shown(&r.created_at)
                    );
                }
            }
            Ok(())
        }
        RelationshipCommands::Publish { vrc_file, pop_file } => {
            let vrc: Value = serde_json::from_str(&std::fs::read_to_string(&vrc_file)?)?;
            let pop = pop_file
                .map(|p| -> CliResult<Value> {
                    Ok(serde_json::from_str(&std::fs::read_to_string(&p)?)?)
                })
                .transpose()?;
            let published = vtc
                .publish_relationship(vrc, pop)
                .await
                .map_err(member_error)?;
            report(&serde_json::to_value(&published)?, "published")
        }
        RelationshipCommands::Revoke { id, pop_file } => {
            let pop = pop_file
                .map(|p| -> CliResult<Value> {
                    Ok(serde_json::from_str(&std::fs::read_to_string(&p)?)?)
                })
                .transpose()?;
            let revoked = vtc
                .revoke_relationship(&id, pop)
                .await
                .map_err(member_error)?;
            report(&serde_json::to_value(&revoked)?, "revoked")
        }
    }
}

fn parse_reason(s: &str) -> CliResult<RotationReason> {
    Ok(match s {
        "routine" => RotationReason::Routine,
        "compromise" => RotationReason::Compromise,
        "device-loss" | "deviceLoss" => RotationReason::DeviceLoss,
        "migration" => RotationReason::Migration,
        "unspecified" => RotationReason::Unspecified,
        other => {
            return Err(format!(
                "--reason must be one of routine, compromise, device-loss, migration, \
                 unspecified (got `{other}`)"
            )
            .into());
        }
    })
}

/// Print a reply as pretty JSON, or its structured form under `--json`.
fn report(value: &Value, verb: &str) -> CliResult {
    if is_json_output() {
        print_json(value)?;
    } else {
        println!("{GREEN}{verb}{RESET}");
        println!(
            "{}",
            vta_cli_common::render::json_for_terminal(&serde_json::to_string_pretty(value)?)
        );
    }
    Ok(())
}

fn member_error(err: VtcError) -> Box<dyn std::error::Error> {
    err.to_string().into()
}
