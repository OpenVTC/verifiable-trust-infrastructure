//! What the community's personhood marks rest on, read and mended on the host.
//!
//! `vtc personhood {list,release}` — direct access to the store with the daemon
//! stopped, as `vtc acl` has. Not for TEE deployments (the store lives behind
//! the vsock proxy there).
//!
//! `list` reads the whole store, so nothing is left out for being on a later
//! page. `release` removes a pseudonym binding, which the running service does
//! only when a member is purged or the statement that made it is revoked: a
//! binding made in error would otherwise hold for as long as the member stays.

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::time::SystemTime;

use vti_common::error::AppError;
use vti_common::store::KeyspaceHandle;

use crate::config::AppConfig;
use crate::endorsements::Endorsement;
use crate::install::{InstallTokenStore, PendingBreakGlassAcl};
use crate::members::pseudonym::{self, Binding};
use crate::store::keyspaces;

type CliResult = Result<(), Box<dyn std::error::Error>>;

/// The types the community's own identity check has been recorded under: a
/// `vetted/1` statement now, and the two forms earlier releases issued.
const IDENTITY_CHECK_TYPES: [&str; 3] = [
    dtg_credentials::VETTED_V1,
    "IdentityVerificationCredential",
    "IdentityVerification",
];

/// One member with a personhood mark, a pseudonym binding, or both.
#[derive(Default)]
struct Standing {
    marked: bool,
    asserted_at: Option<SystemTime>,
    checks: Vec<Endorsement>,
    bindings: Vec<Binding>,
}

impl Standing {
    /// Whether one of the community's own identity checks was in force when
    /// personhood was asserted.
    fn check_in_force(&self) -> bool {
        self.asserted_at.is_some_and(|at| {
            self.checks.iter().any(|c| {
                c.created_at <= at
                    && c.revoked_at.is_none_or(|r| r > at)
                    && c.valid_until.is_none_or(|v| v > at)
            })
        })
    }
}

/// Every member with a mark or a binding, by DID.
async fn standings(
    members_ks: &KeyspaceHandle,
    endorsements_ks: &KeyspaceHandle,
) -> Result<BTreeMap<String, Standing>, AppError> {
    let mut out: BTreeMap<String, Standing> = BTreeMap::new();
    for m in crate::members::list_members(members_ks).await? {
        if m.personhood {
            let s = out.entry(m.did).or_default();
            s.marked = true;
            s.asserted_at = m.personhood_asserted_at;
        }
    }
    for b in pseudonym::bindings(members_ks).await? {
        out.entry(b.claim.member_did.clone())
            .or_default()
            .bindings
            .push(b);
    }
    // A statement names the DID the member had when it was made.
    let moves = crate::members::moves::Moves::of_members(members_ks).await?;
    let names = out.keys().cloned().collect();
    for ty in IDENTITY_CHECK_TYPES {
        for row in crate::endorsements::endorsements_by_type(endorsements_ks, ty).await? {
            let member = moves.now(&row.subject_did, row.created_at, &names);
            if let Some(s) = out.get_mut(&member) {
                s.checks.push(row);
            }
        }
    }
    Ok(out)
}

fn day(at: SystemTime) -> String {
    crate::clock::display(at).to_string()
}

fn source(b: &Binding) -> String {
    match b.claim.endorsement_id {
        Some(id) => format!("statement {id}"),
        None => "identity provider".into(),
    }
}

/// `vtc personhood list` — every member who carries the personhood mark or
/// holds a pseudonym binding, with the community's own identity checks of them.
pub async fn run_list(config_path: Option<PathBuf>) -> CliResult {
    let config = AppConfig::load(config_path)?;
    let store = crate::store::at_rest::AtRestStore::offline_from_config(
        crate::store::offline::open_offline(&config.store)?,
        &config,
    )
    .await?;
    let all = standings(
        &store.keyspace(keyspaces::MEMBERS)?,
        &store.keyspace(keyspaces::ENDORSEMENTS)?,
    )
    .await?;
    if all.is_empty() {
        println!("No member carries a personhood mark or holds a pseudonym binding.");
        return Ok(());
    }
    for (did, s) in &all {
        println!("{did}");
        match (s.marked, s.asserted_at) {
            (true, Some(at)) => println!("    personhood: asserted {}", day(at)),
            (true, None) => println!("    personhood: asserted, date not recorded"),
            (false, _) => println!("    personhood: no mark"),
        }
        for c in &s.checks {
            let end = match (c.revoked_at, c.valid_until) {
                (Some(at), _) => format!(", revoked {}", day(at)),
                (None, Some(at)) => format!(", valid until {}", day(at)),
                (None, None) => String::new(),
            };
            println!(
                "    identity check {}: {}, issued {}{end}",
                c.id,
                c.endorsement_type,
                day(c.created_at)
            );
        }
        if s.marked && !s.check_in_force() {
            println!("    NO identity check by this community was in force when it was asserted");
        }
        for b in &s.bindings {
            println!(
                "    binding {}: from {}, bound {}",
                b.id,
                source(b),
                day(b.claim.claimed_at)
            );
        }
    }
    let marked = all.values().filter(|s| s.marked).count();
    let without = all
        .values()
        .filter(|s| s.marked && !s.check_in_force())
        .count();
    println!(
        "\n{marked} member(s) with the personhood mark, {without} of them without an identity \
         check by this community in force at the time."
    );
    Ok(())
}

/// `vtc personhood release` — remove a member's pseudonym bindings: the one
/// `binding` names, or all of them.
///
/// The daemon audits it on its next start, from a record left here first, so a
/// release cut short is audited and can be repeated.
pub async fn run_release(
    config_path: Option<PathBuf>,
    did: String,
    binding: Option<String>,
    all: bool,
) -> CliResult {
    if binding.is_some() == all {
        return Err("pass --binding <id> from `vtc personhood list`, or --all".into());
    }
    let config = AppConfig::load(config_path)?;
    let store = crate::store::at_rest::AtRestStore::offline_from_config(
        crate::store::offline::open_offline(&config.store)?,
        &config,
    )
    .await?;
    let members_ks = store.keyspace(keyspaces::MEMBERS)?;

    let mut chosen = pseudonym::bindings(&members_ks).await?;
    chosen.retain(|b| b.claim.member_did == did && binding.as_ref().is_none_or(|id| b.id == *id));
    if chosen.is_empty() {
        return Err(match binding {
            Some(id) => format!("{did} holds no binding {id}"),
            None => format!("{did} holds no binding"),
        }
        .into());
    }

    InstallTokenStore::new(store.keyspace(keyspaces::INSTALL)?)
        .record_break_glass(&PendingBreakGlassAcl {
            command: "vtc personhood release".into(),
            action: pseudonym::RELEASE_ACTION.into(),
            did: did.clone(),
            role: String::new(),
            contexts: chosen.iter().map(source).collect(),
            operator_hostname: gethostname::gethostname().to_string_lossy().into_owned(),
            invoked_at: SystemTime::now(),
            admins: Vec::new(),
        })
        .await?;
    for b in chosen {
        let (id, from) = (b.id.clone(), source(&b));
        if !pseudonym::release_binding(&members_ks, b).await? {
            return Err(format!("binding {id} changed while it was being released").into());
        }
        println!("Released binding {id} of {did} (from {from}).");
    }
    store.persist().await?;

    if crate::members::get_member(&members_ks, &did)
        .await?
        .is_some_and(|m| m.personhood)
    {
        println!(
            "{did} still carries the personhood mark. Start the daemon, then \
             `cnm member revoke-personhood` takes it away."
        );
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::members::Member;

    fn check(ty: &str, issued: SystemTime) -> Endorsement {
        let id = uuid::Uuid::new_v4();
        serde_json::from_value(serde_json::json!({
            "id": id,
            "endorsementType": ty,
            "issuerDid": "did:key:zCommunity",
            "subjectDid": "did:key:zMember",
            "claim": {},
            "statusListIndex": 4,
            "credentialId": format!("urn:uuid:{id}"),
            "createdAt": "2026-01-01T00:00:00Z",
        }))
        .map(|e| Endorsement {
            created_at: issued,
            ..e
        })
        .unwrap()
    }

    /// A mark rests on a check of ours when one was issued before it and was
    /// neither revoked nor expired then, whichever type it was recorded under.
    #[tokio::test]
    async fn a_mark_is_matched_with_the_check_in_force_when_it_was_given() {
        let vtc = crate::test_support::TestVtc::builder().build().await;
        let (members, rows) = (&vtc.state.members_ks, &vtc.state.endorsements_ks);
        let asserted = SystemTime::now() - crate::clock::days(10);
        let mut member = Member::fresh("did:key:zMember");
        member.personhood = true;
        member.personhood_asserted_at = Some(asserted);
        crate::members::store_member(members, &member)
            .await
            .unwrap();
        for (why, end, in_force) in [
            ("issued before", None, true),
            ("issued after", Some((-1, None, None)), false),
            ("revoked before", Some((5, Some(1), None)), false),
            ("revoked after", Some((5, Some(-1), None)), true),
            ("expired before", Some((5, None, Some(1))), false),
        ] {
            for ty in IDENTITY_CHECK_TYPES {
                let (issued, revoked, until) = end.unwrap_or((5, None, None));
                let before = |days: i64| {
                    if days < 0 {
                        asserted + crate::clock::days(1)
                    } else {
                        asserted - crate::clock::days(days)
                    }
                };
                let mut row = check(ty, before(issued));
                row.revoked_at = revoked.map(before);
                row.valid_until = until.map(before);
                crate::endorsements::store_endorsement(rows, &row)
                    .await
                    .unwrap();
                let all = standings(members, rows).await.unwrap();
                assert_eq!(
                    all["did:key:zMember"].check_in_force(),
                    in_force,
                    "{why}: {ty}"
                );
                crate::endorsements::delete_endorsement(rows, row.id)
                    .await
                    .unwrap();
            }
        }
        let other = check(
            "https://example.com/other",
            asserted - crate::clock::days(1),
        );
        crate::endorsements::store_endorsement(rows, &other)
            .await
            .unwrap();
        let all = standings(members, rows).await.unwrap();
        assert!(!all["did:key:zMember"].check_in_force());
    }

    /// A member's checks stay theirs when they change their DID.
    #[tokio::test]
    async fn a_mark_is_matched_with_a_check_made_under_an_earlier_did() {
        let vtc = crate::test_support::TestVtc::builder().build().await;
        let (members, rows) = (&vtc.state.members_ks, &vtc.state.endorsements_ks);
        let asserted = SystemTime::now() - crate::clock::days(1);
        let mut member = Member::fresh("did:key:zMember");
        member.personhood = true;
        member.personhood_asserted_at = Some(asserted);
        crate::members::store_member(members, &member)
            .await
            .unwrap();
        let row = check(
            dtg_credentials::VETTED_V1,
            SystemTime::now() - crate::clock::days(2),
        );
        crate::endorsements::store_endorsement(rows, &row)
            .await
            .unwrap();
        crate::members::storage::move_member(members, "did:key:zMember", "did:key:zMoved")
            .await
            .unwrap();
        let all = standings(members, rows).await.unwrap();
        assert_eq!(all.len(), 1);
        assert!(all["did:key:zMoved"].check_in_force());
    }
}
