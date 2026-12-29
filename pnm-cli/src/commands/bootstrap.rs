//! Dispatch for `pnm bootstrap …`.
//!
//! Bootstrap is split across two main-loop phases:
//!
//! - [`run_offline`] handles `request`, `open`, `claim-did`, `connect`,
//!   and `provision-request` — none of which need an authenticated
//!   `VtaClient`. It returns `None` when the subcommand is the
//!   authenticated `provision-integration`, signalling the caller
//!   to fall through to the post-auth dispatch.
//! - [`run_authed`] handles `provision-integration`, which bridges
//!   to a JWT-gated REST endpoint.

use vta_sdk::client::VtaClient;

use crate::bootstrap;
use crate::bootstrap_claim;
use crate::cli::{BootstrapCommands, ClaimDidCommands};
use crate::config::PnmConfig;

pub(crate) async fn run_offline(
    command: &BootstrapCommands,
    pnm_config: &mut PnmConfig,
) -> Option<Result<(), Box<dyn std::error::Error>>> {
    match command {
        BootstrapCommands::Request {
            out,
            label,
            classical,
            suite,
            no_admin_grant,
        } => Some(
            bootstrap::run_request(
                out.clone(),
                label.clone(),
                if *classical {
                    vta_cli_common::sealed_consumer::SuiteArg::V1
                } else {
                    suite.unwrap_or_default()
                },
                !*no_admin_grant,
            )
            .await,
        ),
        BootstrapCommands::Open {
            bundle,
            out,
            force,
            expect_digest,
            no_verify_digest,
            expect_vta_did,
        } => Some(
            bootstrap::run_open(
                bundle.clone(),
                out.clone(),
                *force,
                expect_digest.clone(),
                *no_verify_digest,
                expect_vta_did.clone(),
            )
            .await,
        ),
        BootstrapCommands::ClaimDid { command } => Some(match command {
            ClaimDidCommands::Create { slug } => bootstrap_claim::run_create(slug.as_deref()).await,
            ClaimDidCommands::Show { slug } => bootstrap_claim::run_show(slug).await,
            ClaimDidCommands::Discard { claim_did, slug } => {
                bootstrap_claim::run_discard(claim_did.as_deref(), slug.as_deref()).await
            }
        }),
        BootstrapCommands::Connect {
            vta_did,
            vta_url,
            expect_pcr0,
            no_verify_pcr0,
            expect_pcr8,
            expect_key_arn,
            claim_did,
            slug,
        } => Some(
            bootstrap::run_connect(
                vta_did.clone(),
                vta_url.clone(),
                *no_verify_pcr0,
                expect_pcr0.clone(),
                expect_pcr8.clone(),
                expect_key_arn.clone(),
                claim_did.clone(),
                slug.clone(),
                pnm_config,
            )
            .await,
        ),
        BootstrapCommands::ProvisionRequest {
            template,
            vars,
            context_hint,
            admin_template,
            validity_hours,
            label,
            suite,
            out,
        } => Some(
            bootstrap::run_provision_request(
                template.clone(),
                vars.clone(),
                context_hint.clone(),
                admin_template.clone(),
                *validity_hours,
                *suite,
                label.clone(),
                out.clone(),
            )
            .await,
        ),
        // Authed — handled by `run_authed`.
        BootstrapCommands::ProvisionIntegration { .. } => None,
    }
}

pub(crate) async fn run_authed(
    client: &VtaClient,
    command: BootstrapCommands,
) -> Result<(), Box<dyn std::error::Error>> {
    match command {
        BootstrapCommands::ProvisionIntegration {
            request,
            context,
            assertion,
            vc_validity_seconds,
            out,
            create_context,
            admin_scope,
        } => {
            bootstrap::run_provision_integration(
                client,
                request,
                context,
                assertion,
                vc_validity_seconds,
                out,
                create_context,
                admin_scope,
            )
            .await
        }
        BootstrapCommands::Request { .. }
        | BootstrapCommands::Open { .. }
        | BootstrapCommands::ClaimDid { .. }
        | BootstrapCommands::Connect { .. }
        | BootstrapCommands::ProvisionRequest { .. } => unreachable!(
            "offline bootstrap subcommands run via run_offline; reaching run_authed is a bug"
        ),
    }
}
