//! `vtc members reissue` — new membership credentials for every member, after a
//! key rotation that ended the old ones. Run it on a **stopped** VTC, after `vtc
//! keys refresh`.
//!
//! This only records the run: the VTC issues and sends the credentials once it
//! runs again ([`crate::members::reissue`], which says who gets what). There is
//! no remote command, since no published Trust Task asks for this.

use std::path::PathBuf;
use std::time::SystemTime;

use serde_json::Value;
use vti_common::terminal::shown;

use crate::config::AppConfig;
use crate::credentials::LocalSigner;
use crate::keys::seed_store::create_secret_store;
use crate::members::reissue::{self, State};
use crate::setup::VtcKeyBundle;
use crate::setup::bundle::{additional_signing_secrets, own_key_material};
use crate::setup::refresh::{signs_credentials, signs_with};
use crate::store::at_rest::AtRestStore;
use crate::store::keyspaces;
use crate::store::offline::open_offline;

type CliResult = Result<(), Box<dyn std::error::Error>>;

/// `vtc members reissue [--yes]`.
pub async fn run_reissue(config_path: Option<PathBuf>, yes: bool) -> CliResult {
    let config = AppConfig::load(config_path)?;
    let did = config
        .vtc_did
        .clone()
        .ok_or("this VTC has no DID yet; run `vtc setup` first")?;
    let secret_store = create_secret_store(&config)
        .map_err(|e| format!("failed to construct the secret store: {e}"))?;
    let stored = secret_store
        .get()
        .await
        .map_err(|e| format!("failed to read the stored key bundle: {e}"))?
        .ok_or("the secret store holds no key bundle; run `vtc setup` first")?;
    let bundle = VtcKeyBundle::from_secret_store_bytes(&stored)?;
    let document = crate::keys_cli::own_document(&config, &did).await?;
    check_signer(&did, &bundle, &document)?;
    let signer = additional_signing_secrets(&bundle)?.into_iter().fold(
        LocalSigner::for_own_keys(did.clone(), &own_key_material(&did, &stored)?),
        LocalSigner::with_additional_key,
    );

    // Also refuses while the VTC runs.
    let store =
        AtRestStore::offline(open_offline(&config.store)?, &config, secret_store.as_ref()).await?;
    let community = store.keyspace(keyspaces::COMMUNITY)?;
    let plan = reissue::plan(&store.keyspace(keyspaces::MEMBERS)?, &community, &signer).await?;

    println!("Members who hold a membership credential:");
    println!("  new credentials        {}", plan.to_issue());
    println!("  sent again             {}", plan.to_send());
    println!("  nothing to do          {}", plan.current());
    if plan.to_issue() + plan.to_send() == 0 {
        println!();
        println!(
            "Every member holds a credential signed with the key that this VTC has now. Nothing \
             was started."
        );
        reissue::not_due(&community).await?;
        store.persist().await?;
        return Ok(());
    }
    if !yes {
        println!();
        println!("Nothing was started. Run this again with --yes to start.");
        return Ok(());
    }
    reissue::begin(&community, &plan, SystemTime::now()).await?;
    store.persist().await?;
    println!();
    println!("Recorded. Start the VTC: it issues and sends them, at most 100 members a minute.");
    println!("Members who are offline get them when they are back, for 30 days.");
    println!(
        "Every member has to acknowledge the new credential; ask for it in the console. \
         Endorsements, invitations and badges are not issued again by this."
    );
    println!(
        "To see who is missing: the console's dashboard, or `vtc members reissue --status` with \
         the VTC stopped."
    );
    Ok(())
}

/// Refuse where new credentials would be of no use.
fn check_signer(did: &str, bundle: &VtcKeyBundle, document: &Value) -> CliResult {
    if !signs_credentials(document) {
        return Err(format!(
            "{did} is not at key assurance level 1: its VTA signs the credentials, with a key \
             that `vtc keys refresh` does not replace, so those the members hold stay valid"
        )
        .into());
    }
    if !signs_with(bundle, document) {
        return Err(format!(
            "{did}'s document does not list the key this VTC signs with, so nobody would accept \
             a new credential. Take over the current keys first: `vtc keys request`, then `vtc \
             keys refresh`"
        )
        .into());
    }
    Ok(())
}

/// `vtc members reissue --status`: everyone who is not done, and why.
pub async fn run_status(config_path: Option<PathBuf>) -> CliResult {
    let config = AppConfig::load(config_path)?;
    let store = AtRestStore::offline_from_config(open_offline(&config.store)?, &config).await?;
    let community = store.keyspace(keyspaces::COMMUNITY)?;
    let Some(run) = reissue::current(&community).await? else {
        println!("No run is recorded. Start one with `vtc members reissue`.");
        return Ok(());
    };
    let p = &run.progress;
    println!("Started   {}", crate::clock::display(p.started_at));
    match p.finished_at {
        Some(at) => println!("Finished  {}", crate::clock::display(at)),
        None => println!("Not finished: it goes on when the VTC runs."),
    }
    println!("Done      {}", p.done);
    println!("Open      {}", p.open);
    println!("Missing   {}", p.missing);
    for (did, row) in reissue::rows(&community, run.id).await? {
        let what = match row.state {
            State::Waiting => "not issued yet",
            State::Issued => "issued, not sent yet",
            State::Sent => "sent, not seen to arrive yet",
            State::Missing(reason) => reason.text(),
            State::Done | State::Left => continue,
        };
        println!("  {}  {what}", shown(&did));
    }
    if p.missing > 0 {
        println!();
        println!(
            "A member who is missing can renew their membership themselves. Running `vtc members \
             reissue` again sends to those whom it did not reach."
        );
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    const DID: &str = "did:webvh:QmX:vtc.example";

    fn document(bundle: &VtcKeyBundle) -> Value {
        json!({
            "id": DID,
            "verificationMethod": [{
                "id": bundle.ed25519_key_id, "type": "Multikey", "controller": DID,
                "publicKeyMultibase": bundle.ed25519_public_multibase,
            }],
            "authentication": [bundle.ed25519_key_id],
            "assertionMethod": [bundle.ed25519_key_id],
        })
    }

    #[test]
    fn credentials_are_issued_again_only_under_a_key_others_accept() {
        let held = crate::setup::bundle::bundle_from_raw(DID, &[1; 32], &[2; 32]);
        let rotated = crate::setup::bundle::bundle_from_raw(DID, &[3; 32], &[2; 32]);
        check_signer(DID, &held, &document(&held)).unwrap();
        let err = check_signer(DID, &held, &document(&rotated)).unwrap_err();
        assert!(err.to_string().contains("vtc keys refresh"), "{err}");

        let mut by_role = document(&held);
        by_role["keyAssurance"] = json!(2);
        by_role["keyRoles"] = json!({ "operational": [held.ed25519_key_id] });
        let err = check_signer(DID, &held, &by_role).unwrap_err();
        assert!(err.to_string().contains("level 1"), "{err}");
    }
}
