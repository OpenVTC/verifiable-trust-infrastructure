//! Which held credentials the holder accepted.
//!
//! Any party may send this VTA a credential (`credential-exchange/issue`), and
//! it is kept. Only one that the holder has a part in counts as theirs: a
//! client deposited it, this VTA obtained it, or it is the membership or role
//! credential of a community that this VTA signed a join request to, about the
//! DID that asked and in the context of that DID.
//!
//! A join counts while the request or the membership stands: for
//! [`REQUEST_STANDS_SECS`] after it was signed, then while the membership
//! credential that answered it is neither revoked nor deleted, and a further
//! [`REQUEST_STANDS_SECS`] after it ended, so that a renewal may come late. A
//! signed withdrawal or departure ends it. This VTA is not told of a refusal.

use serde_json::Value;
use tokio::sync::Mutex;
use trust_tasks_rs::TypeUri;
use vta_sdk::did_scid::identity;
use vta_sdk::protocols::members::{AUTHORITY_CREDENTIAL_TYPE, MEMBERSHIP_CREDENTIAL_TYPE};
use vta_vault::{CredentialStatus, IndexField, StoredCredential, joins, storage};
use vti_common::error::AppError;
use vti_common::store::KeyspaceHandle;

/// The most credentials that arrived from any one sender and wait here.
pub const MAX_ARRIVED_PER_SENDER: usize = 256;
/// The most credentials that arrived, from every sender together. A community
/// that the holder has a part in is held to its own bound only.
pub const MAX_ARRIVED: usize = 4096;
/// How long an unanswered request, or an ended membership, still counts.
pub const REQUEST_STANDS_SECS: i64 = 30 * 86_400;

/// Serialises the changes of one join record.
static JOINS: Mutex<()> = Mutex::const_new(());

/// How the holder came to accept a credential.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Accepted {
    /// A client deposited it, or this VTA obtained it.
    Deposited,
    /// The holder asked its issuer for the membership, as a DID held in
    /// `context`.
    Asked { context: Option<String> },
}

/// How the holder accepted `credential`; `None` for one that only arrived.
pub async fn accepted(
    vault: &KeyspaceHandle,
    credential: &StoredCredential,
) -> Result<Option<Accepted>, AppError> {
    if credential.is_accepted() {
        return Ok(Some(Accepted::Deposited));
    }
    if !is_membership(credential) && !is_role(credential) {
        return Ok(None);
    }
    let Some((community, applicant)) = parties(credential) else {
        return Ok(None);
    };
    let Some(join) = joins::get(vault, &community, &applicant).await? else {
        return Ok(None);
    };
    Ok(stands(vault, &join).await?.then_some(Accepted::Asked {
        context: join.context_id,
    }))
}

/// Whether `credential` counts for the holder in `context`, or in any context
/// when `None`.
pub async fn counts_in(
    vault: &KeyspaceHandle,
    credential: &StoredCredential,
    context: Option<&str>,
) -> Result<bool, AppError> {
    Ok(match accepted(vault, credential).await? {
        None => false,
        Some(Accepted::Deposited) => true,
        Some(Accepted::Asked { context: asked_in }) => {
            context.is_none() || asked_in.as_deref() == context
        }
    })
}

fn parties(credential: &StoredCredential) -> Option<(String, String)> {
    let issuer = credential.issuer_did.as_deref()?;
    let subject = credential.subject_did.as_deref()?;
    Some((identity(issuer), identity(subject)))
}

/// Whether `credential` carries exactly the type `name`: as itself, or as the
/// last part of a type URL (an SD-JWT's `vct`).
fn has_type(credential: &StoredCredential, name: &str) -> bool {
    credential
        .types
        .iter()
        .any(|t| t.rsplit(['/', '#']).next() == Some(name))
}

fn is_membership(credential: &StoredCredential) -> bool {
    has_type(credential, MEMBERSHIP_CREDENTIAL_TYPE)
        && !has_type(credential, AUTHORITY_CREDENTIAL_TYPE)
}

/// A role as a community grants it: its own authority at first hand
/// (`vta_sdk::vetting::eligibility::community_roles`), and nothing beside roles.
fn is_role(credential: &StoredCredential) -> bool {
    if !has_type(credential, AUTHORITY_CREDENTIAL_TYPE) {
        return false;
    }
    let body: Value = serde_json::from_slice(&credential.body).unwrap_or_default();
    let Some(authority) = body.pointer("/credentialSubject/authority") else {
        return false;
    };
    authority.get("scope").and_then(Value::as_str) == credential.issuer_did.as_deref()
        && authority.get("parent").is_none_or(Value::is_null)
        && authority
            .get("actions")
            .and_then(Value::as_array)
            .is_some_and(|actions| {
                !actions.is_empty()
                    && actions
                        .iter()
                        .all(|a| a.as_str().is_some_and(|a| a.starts_with("role:")))
            })
}

fn now() -> i64 {
    crate::clock::unix_secs(crate::clock::now())
}

fn unix(t: &str) -> Option<i64> {
    crate::clock::parse(t).map(crate::clock::unix_secs)
}

/// Whether `credential` is neither revoked nor past its end, as far as this VTA
/// knows. An end that cannot be read counts as past.
pub fn has_not_ended(credential: &StoredCredential) -> bool {
    !matches!(
        credential.effective_status(crate::clock::now()),
        CredentialStatus::Revoked | CredentialStatus::Expired
    )
}

/// When `credential` was issued, then when it ends, to tell which is newer.
fn issued(credential: &StoredCredential) -> (i64, i64) {
    let at = |t: &Option<String>, none| t.as_deref().and_then(unix).unwrap_or(none);
    (
        at(&credential.valid_from, i64::MIN),
        at(&credential.valid_until, i64::MAX),
    )
}

async fn stands(vault: &KeyspaceHandle, join: &joins::Join) -> Result<bool, AppError> {
    let asked = join
        .asked_at
        .is_some_and(|at| now() < at.saturating_add(REQUEST_STANDS_SECS));
    Ok(asked || standing_membership(vault, join).await?.is_some())
}

/// The membership credential that answered `join`, while it stands.
async fn standing_membership(
    vault: &KeyspaceHandle,
    join: &joins::Join,
) -> Result<Option<StoredCredential>, AppError> {
    let Some(id) = &join.membership else {
        return Ok(None);
    };
    Ok(storage::get(vault, id).await?.filter(|held| {
        let late = held.valid_until.as_deref().is_some_and(|t| {
            unix(t).is_none_or(|until| now() >= until.saturating_add(REQUEST_STANDS_SECS))
        });
        held.is_active() && held.status != CredentialStatus::Revoked && !late
    }))
}

/// Follow what `signed` asks of a community, once it is signed as a DID held in
/// `context` and before it is released: a request to join or to renew counts
/// from now, and one to withdraw or to leave ends that. Called by each door that
/// signs a document as one of this VTA's DIDs.
pub async fn follow_signed(
    vault: &KeyspaceHandle,
    signed: &Value,
    context: Option<&str>,
) -> Result<(), AppError> {
    let member = |k: &str| signed.get(k).and_then(Value::as_str);
    let Some(task) = member("type")
        .and_then(|t| t.parse::<TypeUri>().ok())
        .filter(|t| !t.is_response())
    else {
        return Ok(());
    };
    let (Some(community), Some(applicant)) = (member("recipient"), member("issuer")) else {
        return Ok(());
    };
    let (community, applicant) = (identity(community), identity(applicant));
    match task.slug() {
        "vtc/join-requests/submit" | "vtc/join-requests/supplement" | "vtc/members/renew" => {
            let _one = JOINS.lock().await;
            let join = joins::Join {
                context_id: context.map(str::to_string),
                asked_at: Some(now()),
                membership: joins::get(vault, &community, &applicant)
                    .await?
                    .and_then(|j| j.membership),
            };
            joins::put(vault, &community, &applicant, &join).await
        }
        "vtc/join-requests/withdraw" | "vtc/members/self-remove" => {
            let _one = JOINS.lock().await;
            joins::forget(vault, &community, &applicant).await
        }
        _ => Ok(()),
    }
}

/// Settle `credential`, just stored from `sender`: whether it stays. One too
/// many is removed again, so nothing that was held gives way to it, and
/// deposited credentials are not counted. One that could not be settled is
/// removed too, since its sender is told that it failed.
pub async fn keep_arrived(
    vault: &KeyspaceHandle,
    credential: &StoredCredential,
    sender: &str,
) -> Result<bool, AppError> {
    let kept = settle(vault, credential, sender).await;
    if !matches!(kept, Ok(true))
        && let Err(e) = storage::delete(vault, &credential.id).await
    {
        tracing::error!(
            credential = %credential.id,
            error = %e,
            "a credential that was not accepted from its sender could not be removed"
        );
    }
    kept
}

async fn settle(
    vault: &KeyspaceHandle,
    credential: &StoredCredential,
    sender: &str,
) -> Result<bool, AppError> {
    let from_issuer = credential.issuer_did.as_deref().map(identity) == Some(identity(sender));
    let asked = accepted(vault, credential).await?.is_some();
    let (from_sender, in_all) = storage::count_arrived(vault, sender).await?;
    let room = from_sender <= MAX_ARRIVED_PER_SENDER
        && (in_all <= MAX_ARRIVED
            || from_issuer && (asked || deposited_from(vault, credential).await?));
    if !room {
        tracing::warn!(
            %sender,
            from_sender,
            in_all,
            "a credential was not kept: too many that nobody accepted wait here; purge some"
        );
        return Ok(false);
    }
    if asked && from_issuer && is_membership(credential) {
        note_answer(vault, credential).await?;
    }
    Ok(true)
}

/// Note `credential`, which its issuer sent, as the answer to the request: if it
/// is in force, and newer than the one noted before or that one no longer stands.
async fn note_answer(
    vault: &KeyspaceHandle,
    credential: &StoredCredential,
) -> Result<(), AppError> {
    let begun = credential
        .valid_from
        .as_deref()
        .is_none_or(|t| unix(t).is_some_and(|from| from <= now()));
    if !begun || !has_not_ended(credential) {
        return Ok(());
    }
    let Some((community, applicant)) = parties(credential) else {
        return Ok(());
    };
    let _one = JOINS.lock().await;
    let Some(join) = joins::get(vault, &community, &applicant).await? else {
        return Ok(());
    };
    if let Some(before) = standing_membership(vault, &join).await?
        && issued(credential) <= issued(&before)
    {
        return Ok(());
    }
    let join = joins::Join {
        asked_at: None,
        membership: Some(credential.id.clone()),
        ..join
    };
    joins::put(vault, &community, &applicant, &join).await
}

/// Whether the holder keeps a deposited credential of the same issuer.
async fn deposited_from(
    vault: &KeyspaceHandle,
    credential: &StoredCredential,
) -> Result<bool, AppError> {
    let Some(issuer) = credential.issuer_did.as_deref() else {
        return Ok(false);
    };
    let held = storage::find_by_index(vault, IndexField::IssuerDid, issuer).await?;
    Ok(held.iter().any(|c| c.is_active() && c.is_accepted()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use vta_vault::CredentialPurpose;

    const COMMUNITY: &str = "did:example:community";
    const APPLICANT: &str = "did:example:applicant";
    const HOME: Option<&str> = Some("home");

    async fn vault() -> (crate::server::AppState, tempfile::TempDir) {
        crate::test_support::build_signing_test_app_state().await
    }

    async fn sign(vault: &KeyspaceHandle, task: &str) {
        let signed = json!({
            "type": format!("https://trusttasks.org/spec/{task}"),
            "issuer": APPLICANT,
            "recipient": COMMUNITY,
        });
        follow_signed(vault, &signed, HOME).await.unwrap();
    }

    /// A credential of `type_tag` as the community sent it.
    fn sent(id: &str, type_tag: &str, purpose: Option<&str>, body: Value) -> StoredCredential {
        serde_json::from_value(json!({
            "id": id,
            "format": "eddsa-jcs-2022",
            "types": ["VerifiableCredential", type_tag],
            "issuerDid": COMMUNITY,
            "subjectDid": APPLICANT,
            "purpose": purpose,
            "status": "valid",
            "receivedAt": "2026-01-01T00:00:00Z",
            "source": COMMUNITY,
            "body": serde_json::to_vec(&body).unwrap(),
        }))
        .unwrap()
    }

    fn membership(id: &str) -> StoredCredential {
        sent(id, "MembershipCredential", Some("membership"), json!({}))
    }

    async fn arrive(vault: &KeyspaceHandle, credential: &StoredCredential) {
        storage::put(vault, credential).await.unwrap();
        assert!(keep_arrived(vault, credential, COMMUNITY).await.unwrap());
    }

    async fn counts(vault: &KeyspaceHandle, credential: &StoredCredential) -> bool {
        counts_in(vault, credential, HOME).await.unwrap()
    }

    fn days_ago(days: u64) -> String {
        crate::clock::rfc3339_secs(
            crate::clock::now() - std::time::Duration::from_secs(days * 86_400),
        )
    }

    #[tokio::test]
    async fn a_join_counts_for_membership_and_role_in_its_own_context() {
        let (state, _dir) = vault().await;
        let vault = &state.vault_ks;
        let role = |actions: Value| {
            let body = json!({ "credentialSubject": { "authority": { "scope": COMMUNITY, "actions": actions } } });
            sent("role", "AuthorityCredential", None, body)
        };
        assert!(!counts(vault, &membership("m")).await, "nobody asked");
        sign(vault, "vtc/join-requests/submit/0.3").await;
        assert!(counts(vault, &membership("m")).await);
        assert!(counts(vault, &role(json!(["role:member"]))).await);
        assert!(!counts(vault, &role(json!(["role:member", "sign"]))).await);
        assert!(!counts(vault, &role(json!([]))).await);
        let other = sent("o", "RelationshipCredential", None, json!({}));
        assert!(!counts(vault, &other).await);

        let there = counts_in(vault, &membership("m"), Some("elsewhere")).await;
        assert!(!there.unwrap());
        assert!(counts_in(vault, &membership("m"), None).await.unwrap());
        let mut about_another = membership("m");
        about_another.subject_did = Some("did:example:another".into());
        assert!(!counts(vault, &about_another).await);
    }

    #[tokio::test]
    async fn a_withdrawal_or_a_departure_ends_what_a_join_gave() {
        let (state, _dir) = vault().await;
        let vault = &state.vault_ks;
        for ends in [
            "vtc/join-requests/withdraw/0.1",
            "vtc/members/self-remove/0.1",
        ] {
            sign(vault, "vtc/join-requests/submit/0.3").await;
            arrive(vault, &membership("m")).await;
            assert!(counts(vault, &membership("m")).await);
            sign(vault, ends).await;
            assert!(!counts(vault, &membership("m")).await, "{ends}");
            arrive(vault, &membership("again")).await;
            assert!(!counts(vault, &membership("again")).await, "{ends}");
        }
    }

    #[tokio::test]
    async fn a_join_stands_as_long_as_the_request_or_the_membership() {
        let (state, _dir) = vault().await;
        let vault = &state.vault_ks;
        // Unanswered: for its time.
        let old = joins::Join {
            context_id: HOME.map(str::to_string),
            asked_at: Some(crate::clock::unix_secs(crate::clock::now()) - REQUEST_STANDS_SECS - 1),
            membership: None,
        };
        joins::put(vault, COMMUNITY, APPLICANT, &old).await.unwrap();
        assert!(!counts(vault, &membership("m")).await);
        // What comes too late does not renew it.
        arrive(vault, &membership("late")).await;
        assert!(!counts(vault, &membership("m")).await);

        // Answered: as long as the membership, and somewhat longer for a renewal.
        sign(vault, "vtc/members/renew/0.1").await;
        let mut held = membership("m");
        arrive(vault, &held).await;
        let join = joins::get(vault, COMMUNITY, APPLICANT)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(
            (join.asked_at, join.membership.as_deref()),
            (None, Some("m"))
        );
        for (ended, stands) in [(20, true), (40, false)] {
            held.valid_until = Some(days_ago(ended));
            storage::put(vault, &held).await.unwrap();
            assert_eq!(counts(vault, &membership("next")).await, stands, "{ended}");
        }
        held.valid_until = None;
        held.status = CredentialStatus::Revoked;
        storage::put(vault, &held).await.unwrap();
        assert!(!counts(vault, &membership("next")).await, "revoked");
        held.status = CredentialStatus::Valid;
        storage::put(vault, &held).await.unwrap();
        assert!(counts(vault, &membership("next")).await);
        storage::delete(vault, "m").await.unwrap();
        assert!(!counts(vault, &membership("next")).await, "deleted");
    }

    /// Strangers cannot use up what a community that was asked may send, and it
    /// has a bound of its own. What a client deleted takes up no room.
    #[tokio::test]
    async fn a_community_that_was_asked_has_room_of_its_own() {
        let (state, _dir) = vault().await;
        let vault = &state.vault_ks;
        let fill = async |sender: &str, n: usize| {
            for i in 0..n {
                let mut c = membership(&format!("{sender}-{i}"));
                c.issuer_did = Some(sender.to_string());
                c.source = Some(sender.to_string());
                storage::put(vault, &c).await.unwrap();
            }
        };
        fill("did:example:many", MAX_ARRIVED).await;
        let first = membership("first");
        storage::put(vault, &first).await.unwrap();
        assert!(!keep_arrived(vault, &first, COMMUNITY).await.unwrap());
        assert!(storage::get(vault, "first").await.unwrap().is_none());

        sign(vault, "vtc/join-requests/submit/0.3").await;
        // Not for a credential of the community that somebody else sends.
        let mut passed_on = membership("passed-on");
        passed_on.source = Some("did:example:other".into());
        storage::put(vault, &passed_on).await.unwrap();
        assert!(
            !keep_arrived(vault, &passed_on, "did:example:other")
                .await
                .unwrap()
        );

        arrive(vault, &first).await;
        fill(COMMUNITY, MAX_ARRIVED_PER_SENDER - 1).await;
        let next = membership("next");
        storage::put(vault, &next).await.unwrap();
        assert!(!keep_arrived(vault, &next, COMMUNITY).await.unwrap());

        let mut gone = storage::get(vault, &format!("{COMMUNITY}-0"))
            .await
            .unwrap()
            .unwrap();
        gone.soft_delete("2026-01-01T00:00:00Z", "2099-01-01T00:00:00Z")
            .unwrap();
        storage::put(vault, &gone).await.unwrap();
        storage::put(vault, &next).await.unwrap();
        assert!(keep_arrived(vault, &next, COMMUNITY).await.unwrap());
    }

    /// A membership credential in force from `from` days ago to `until` days ago
    /// (none for no end).
    fn membership_of(id: &str, from: u64, until: Option<u64>) -> StoredCredential {
        let mut c = membership(id);
        c.valid_from = Some(days_ago(from));
        c.valid_until = until.map(days_ago);
        c
    }

    async fn noted(vault: &KeyspaceHandle) -> (bool, Option<String>) {
        let join = joins::get(vault, COMMUNITY, APPLICANT)
            .await
            .unwrap()
            .unwrap();
        (join.asked_at.is_some(), join.membership)
    }

    /// A late or repeated copy of the membership before a renewal does not take
    /// the place of the renewed one.
    #[tokio::test]
    async fn an_older_membership_does_not_replace_the_one_that_answered() {
        let (state, _dir) = vault().await;
        let vault = &state.vault_ks;
        sign(vault, "vtc/join-requests/submit/0.3").await;
        let first = membership_of("first", 20, None);
        arrive(vault, &first).await;
        sign(vault, "vtc/members/renew/0.1").await;
        // The same second as the first: made on its own it can be one later.
        let mut again = membership_of("again", 20, None);
        again.valid_from = first.valid_from.clone();
        arrive(vault, &again).await;
        assert_eq!(
            noted(vault).await,
            (true, Some("first".into())),
            "still asked"
        );
        arrive(vault, &membership_of("renewed", 1, None)).await;
        assert_eq!(noted(vault).await, (false, Some("renewed".into())));

        let late = membership_of("late", 20, None);
        arrive(vault, &late).await;
        assert_eq!(noted(vault).await, (false, Some("renewed".into())));
        storage::delete(vault, "late").await.unwrap();
        assert!(counts(vault, &membership("next")).await);

        // One that no longer stands gives way.
        storage::delete(vault, "renewed").await.unwrap();
        arrive(vault, &membership_of("replaced", 20, None)).await;
        assert_eq!(
            noted(vault).await.1,
            Some("renewed".into()),
            "nothing asked"
        );
        sign(vault, "vtc/members/renew/0.1").await;
        arrive(vault, &membership_of("replacement", 20, None)).await;
        assert_eq!(noted(vault).await, (false, Some("replacement".into())));
    }

    /// Only the community answers a request, and only with a membership in force.
    #[tokio::test]
    async fn an_ended_or_passed_on_membership_does_not_answer_a_request() {
        let (state, _dir) = vault().await;
        let vault = &state.vault_ks;
        sign(vault, "vtc/join-requests/submit/0.3").await;
        let other = "did:example:other";
        for (id, until, sender) in [
            ("ended-passed-on", Some(40), other),
            ("passed-on", None, other),
            ("ended", Some(40), COMMUNITY),
        ] {
            let mut c = membership_of(id, 60, until);
            c.source = Some(sender.to_string());
            storage::put(vault, &c).await.unwrap();
            assert!(keep_arrived(vault, &c, sender).await.unwrap());
            assert_eq!(noted(vault).await, (true, None), "{id}");
            assert!(counts(vault, &membership("answer")).await, "{id}");
        }
        arrive(vault, &membership_of("answer", 1, None)).await;
        assert_eq!(noted(vault).await, (false, Some("answer".into())));
    }

    /// The exact types decide, not a part of a type's name.
    #[tokio::test]
    async fn only_the_exact_types_are_a_membership_or_a_role() {
        let (state, _dir) = vault().await;
        let vault = &state.vault_ks;
        sign(vault, "vtc/join-requests/submit/0.3").await;
        let authority = |scope: &str, action: &str| {
            json!({ "credentialSubject": { "authority": {
                "scope": scope, "actions": [action], "maxAttenuation": 0,
            } } })
        };
        let own = authority(COMMUNITY, "role:member");
        let role = |body: &Value| sent("r", "AuthorityCredential", None, body.clone());
        assert!(counts(vault, &role(&own)).await);
        assert!(!counts(vault, &role(&authority("did:example:other", "role:member"))).await);
        let mut derived = own.clone();
        derived["credentialSubject"]["authority"]["parent"] = json!("urn:uuid:parent");
        assert!(!counts(vault, &role(&derived)).await);

        let mut signs = role(&authority(COMMUNITY, "sign"));
        for (named, purpose) in [
            ("ExampleRoleCredential", CredentialPurpose::Role),
            ("MembershipCredential", CredentialPurpose::Membership),
        ] {
            signs.types.push(named.into());
            signs.purpose = Some(purpose);
            assert!(!counts(vault, &signs).await, "{named}");
        }
        for (named, purpose) in [
            ("ExampleRoleCredential", "role"),
            ("ExampleMembershipCredential", "membership"),
        ] {
            let c = sent("n", named, Some(purpose), json!({}));
            assert!(!counts(vault, &c).await, "{named}");
        }
        let vct = "https://openvtc.org/credentials/MembershipCredential";
        assert!(counts(vault, &sent("v", vct, Some("membership"), json!({}))).await);
    }

    /// The sender is told that it failed, so nothing is kept.
    #[tokio::test]
    async fn a_credential_that_could_not_be_settled_is_not_kept() {
        let (state, _dir) = vault().await;
        let vault = &state.vault_ks;
        vault
            .insert_raw(
                format!("joined:{COMMUNITY}\0{APPLICANT}"),
                b"not a record".to_vec(),
            )
            .await
            .unwrap();
        let c = membership("m");
        storage::put(vault, &c).await.unwrap();
        assert!(keep_arrived(vault, &c, COMMUNITY).await.is_err());
        assert!(storage::get(vault, "m").await.unwrap().is_none());
    }

    /// A membership that ended gives its community no standing, deposited or not.
    #[tokio::test]
    async fn an_ended_membership_gives_no_standing() {
        let (state, _dir) = vault().await;
        let vault = &state.vault_ks;
        sign(vault, "vtc/join-requests/submit/0.3").await;
        for deposited in [true, false] {
            for (until, stands) in [(None, true), (Some(1), false)] {
                let mut c = membership_of("m", 60, until);
                c.accepted = deposited;
                storage::put(vault, &c).await.unwrap();
                let standing =
                    crate::operations::notifications::standing_of(&state, COMMUNITY, "home")
                        .await
                        .unwrap();
                assert_eq!(standing.is_some(), stands, "{deposited} {until:?}");
            }
        }
    }
}
