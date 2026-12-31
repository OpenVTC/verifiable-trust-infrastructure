//! Moving a member to a new key (`acl/swap-key`, `vtc/members/rotate`) while
//! something else acts on them, and what follows the entry.

use std::time::Duration;

use serde_json::json;
use vti_common::error::AppError;
use vti_rooms_dtg::test_support::Party;

use crate::acl::delegation::{self, DelegationReview};
use crate::acl::{AdminAuthority, AdminRole, VtcAclEntry, VtcRole, get_acl_entry, store_acl_entry};
use crate::ceremony::EffectPlan;
use crate::groups::bindings;
use crate::members::{Member, get_member, pseudonym, store_member};
use crate::server::AppState;
use crate::test_support::{TEST_VTC_DID, TestVtc};

/// Long enough for a task to run until it waits for a lock the test holds.
const SETTLE: Duration = Duration::from_millis(700);

pub(crate) async fn vtc() -> TestVtc {
    TestVtc::builder()
        .vtc_did(TEST_VTC_DID)
        .with_public_url("https://vtc.example.com")
        .with_audit(true)
        .with_signers(true)
        .build()
        .await
}

/// A member with an entry of `authority` and a member record.
async fn member(state: &AppState, authority: AdminAuthority) -> Party {
    let p = Party::new();
    let role = VtcRole::implied_by(authority.admin_role.as_ref());
    let entry = VtcAclEntry::new(&p.did, role, authority, "did:key:vtc-install");
    store_acl_entry(&state.acl_ks, &entry).await.unwrap();
    store_member(&state.members_ks, &Member::fresh(&p.did))
        .await
        .unwrap();
    p
}

fn signing_key(p: &Party) -> ed25519_dalek::SigningKey {
    let (_, bytes) = multibase::decode(&p.secret_multibase).unwrap();
    ed25519_dalek::SigningKey::from_bytes(&bytes[..32].try_into().unwrap())
}

/// `from` moves its own entry to `to` with `acl/swap-key`.
pub(crate) async fn swap(state: &AppState, from: &Party, to: &Party) -> Result<(), String> {
    let proof = vta_sdk::protocols::acl_management::swap::build_swap_presentation(
        &signing_key(to),
        &to.did,
        TEST_VTC_DID,
        crate::auth::session::now_epoch(),
        300,
        None,
    );
    crate::acl::ops::swap_key(
        state,
        &from.did,
        &from.did,
        &to.did,
        Some(&json!(proof)),
        None,
    )
    .await
    .map(|_| ())
    .map_err(|e| format!("{e:?}"))
}

/// `from` moves to `to` with `vtc/members/rotate`.
pub(crate) async fn rotate(state: &AppState, from: &Party, to: &Party) -> Result<(), String> {
    let body = rotation(state, from, to).await?;
    send_rotation(state, from, &body).await
}

/// What `from` sends to move to `to`, over a fresh challenge.
async fn rotation(state: &AppState, from: &Party, to: &Party) -> Result<serde_json::Value, String> {
    use crate::members::ops::rotate::{canonical_signing_bytes, challenge_inner};
    use ed25519_dalek::Signer as _;
    let challenge = challenge_inner(state, &from.did, None)
        .await
        .map_err(|e| format!("{e:?}"))?;
    let payload = canonical_signing_bytes(
        challenge.rotation_id,
        &from.did,
        &to.did,
        crate::clock::unix_secs(challenge.expires_at),
    )
    .unwrap();
    let sig = |p: &Party| hex::encode(signing_key(p).sign(&payload).to_bytes());
    Ok(json!({
        "rotationId": challenge.rotation_id.to_string(),
        "oldDid": from.did,
        "newDid": to.did,
        "oldSignature": sig(from),
        "newSignature": sig(to),
    }))
}

async fn send_rotation(
    state: &AppState,
    from: &Party,
    body: &serde_json::Value,
) -> Result<(), String> {
    let body = serde_json::from_value(body.clone()).unwrap();
    crate::members::ops::rotate::rotate_inner(state, &from.did, &body)
        .await
        .map(|_| ())
        .map_err(|e| format!("{e:?}"))
}

pub(crate) async fn move_by(swapped: bool, state: &AppState, from: &Party, to: &Party) {
    let moved = if swapped {
        swap(state, from, to).await
    } else {
        rotate(state, from, to).await
    };
    moved.unwrap();
}

/// A removal decided on the DID a member is just leaving finds nobody under it:
/// it is refused as such, never carried out in part and reported as a removal.
///
/// The removal waits for the admin set while the entry moves, so it runs as
/// soon as the move lets go of it.
#[tokio::test]
async fn a_removal_during_a_move_finds_the_member_under_one_did() {
    for swapped in [true, false] {
        let vtc = vtc().await;
        let state = &vtc.state;
        let _other = member(state, AdminAuthority::community_admin()).await;
        let m = member(state, AdminAuthority::none()).await;
        let new = Party::new();

        let issuance = state.elections.hold_issuance().await.unwrap();
        let moving = async { move_by(swapped, state, &m, &new).await };
        let removing = async {
            tokio::time::sleep(SETTLE).await;
            // The move has made its first checks and waits for `issuance`.
            let admin_set = crate::ceremony::lock_admin_set().await;
            drop(issuance);
            tokio::time::sleep(SETTLE).await;
            // The move now waits for the admin set, first in line.
            let plan = EffectPlan::Depart {
                subject: m.did.clone(),
                disposition: Some("tombstone".into()),
            };
            let removal = crate::ceremony::apply(state, plan, "did:key:zRemover");
            let release = async {
                tokio::time::sleep(SETTLE).await;
                drop(admin_set);
            };
            tokio::join!(removal, release).0
        };
        let ((), removal) = tokio::join!(moving, removing);

        assert!(
            matches!(removal, Err(AppError::NotFound(_))),
            "swapped {swapped}: {removal:?}"
        );
        assert!(
            get_acl_entry(&state.acl_ks, &new.did)
                .await
                .unwrap()
                .is_some()
        );
        let now = get_member(&state.members_ks, &new.did)
            .await
            .unwrap()
            .expect("the member record followed");
        assert!(!now.is_removed(), "swapped {swapped}");
        assert!(
            get_member(&state.members_ks, &m.did)
                .await
                .unwrap()
                .is_none()
        );
    }
}

/// A DID that already has a member record, a former member's included, takes
/// nobody's entry: refused before anything moves.
#[tokio::test]
async fn a_did_with_a_member_record_takes_no_entry() {
    let vtc = vtc().await;
    let state = &vtc.state;
    let m = member(state, AdminAuthority::none()).await;
    let former = Party::new();
    let mut record = Member::fresh(&former.did);
    record.tombstone();
    store_member(&state.members_ks, &record).await.unwrap();

    assert!(swap(state, &m, &former).await.is_err());
    assert!(rotate(state, &m, &former).await.is_err());
    assert!(
        get_acl_entry(&state.acl_ks, &m.did)
            .await
            .unwrap()
            .is_some()
    );
    assert!(
        get_acl_entry(&state.acl_ks, &former.did)
            .await
            .unwrap()
            .is_none()
    );
}

/// Put `subject`'s grant from `granter` under review.
async fn under_review(state: &AppState, subject: &str, granter: &str) {
    let mut entry = get_acl_entry(&state.acl_ks, subject)
        .await
        .unwrap()
        .unwrap();
    entry.delegated_by = Some(granter.into());
    store_acl_entry(&state.acl_ks, &entry).await.unwrap();
    let review = DelegationReview {
        subject: subject.into(),
        granter: granter.into(),
        raised_at: 1,
        deadline: u64::MAX,
    };
    state
        .admin_actions_ks
        .insert(format!("delegation-review:{subject}"), &review)
        .await
        .unwrap();
}

/// An approver whose authority was withdrawn before the grant is written
/// re-affirms nothing.
#[tokio::test]
async fn an_approver_demoted_meanwhile_reaffirms_nothing() {
    let vtc = vtc().await;
    let state = &vtc.state;
    let _other = member(state, AdminAuthority::community_admin()).await;
    let approver = member(state, AdminAuthority::community_admin()).await;
    let subject = member(state, AdminAuthority::for_role(AdminRole::Moderator)).await;
    let granter = "did:key:zGone";
    under_review(state, &subject.did, granter).await;

    let entry_lock = crate::acl::storage::lock_acl_entry(&subject.did).await;
    let subjects = [subject.did.clone()];
    let approvers = [approver.did.clone()];
    let reaffirming = delegation::reaffirm(state, granter, &subjects, &approvers);
    let demoting = async {
        // The review waits for the entry it is about.
        tokio::time::sleep(SETTLE).await;
        let mut entry = get_acl_entry(&state.acl_ks, &approver.did)
            .await
            .unwrap()
            .unwrap();
        entry.admin = AdminAuthority::none();
        store_acl_entry(&state.acl_ks, &entry).await.unwrap();
        drop(entry_lock);
    };
    let (out, ()) = tokio::join!(reaffirming, demoting);

    assert_eq!(out.unwrap()["notCovered"], json!([subject.did]));
    let entry = get_acl_entry(&state.acl_ks, &subject.did)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(entry.delegated_by.as_deref(), Some(granter));
}

/// What a rotation re-points is written back only as it is stored: a review
/// closed or a binding deleted while it runs does not come back.
#[tokio::test]
async fn what_ends_during_a_rotation_does_not_come_back() {
    const N: usize = 200;
    let vtc = vtc().await;
    let state = &vtc.state;
    let dir = state.directory.ks();
    let (old, new) = ("did:key:zOldGranter", "did:key:zNewGranter");
    for n in 0..N {
        let review = DelegationReview {
            subject: format!("did:key:zS{n:03}"),
            granter: old.into(),
            raised_at: 1,
            deadline: u64::MAX,
        };
        state
            .admin_actions_ks
            .insert(format!("delegation-review:{}", review.subject), &review)
            .await
            .unwrap();
        let binding = bindings::Binding {
            binding_id: format!("gb_{n:03}"),
            group_id: "g".into(),
            binding: json!({}),
            state: bindings::Binding::ACTIVE.into(),
            created_at: std::time::SystemTime::now(),
            created_by: old.into(),
            reason: String::new(),
            delegated_by: None,
        };
        bindings::put(dir, &binding).await.unwrap();
    }
    let ending = async {
        for n in (0..N).rev() {
            delegation::clear(state, &format!("did:key:zS{n:03}"))
                .await
                .unwrap();
            bindings::delete(dir, "g", &format!("gb_{n:03}"))
                .await
                .unwrap();
        }
    };
    let (repointed, ()) = tokio::join!(delegation::repoint(state, old, new), ending);
    repointed.unwrap();
    assert_eq!(delegation::list(state).await.unwrap(), []);
    assert_eq!(bindings::all(dir).await.unwrap(), []);
}

/// The directory card follows a member to the new key under its own identifier,
/// whichever task moves them, and a DID that has a card takes no other's.
#[tokio::test]
async fn the_directory_card_follows_the_entry() {
    use crate::directory::cards;
    for swapped in [true, false] {
        let vtc = vtc().await;
        let state = &vtc.state;
        let ks = state.directory.ks();
        let settings = state.directory.settings();
        let m = member(state, AdminAuthority::none()).await;
        let (new, taken) = (Party::new(), Party::new());
        let card = cards::ensure(ks, &m.did, &settings, None).await.unwrap();
        cards::ensure(ks, &taken.did, &settings, None)
            .await
            .unwrap();

        let refused = if swapped {
            swap(state, &m, &taken).await
        } else {
            rotate(state, &m, &taken).await
        };
        assert!(refused.is_err());
        assert!(
            get_acl_entry(&state.acl_ks, &m.did)
                .await
                .unwrap()
                .is_some()
        );

        move_by(swapped, state, &m, &new).await;
        assert_eq!(
            cards::entry_of(ks, &new.did).await.unwrap(),
            Some(card.entry_id)
        );
        assert_eq!(cards::entry_of(ks, &m.did).await.unwrap(), None);
    }
}

/// `from`'s move to `to`, interrupted right after the entry moved, ten minutes
/// ago.
async fn interrupted(state: &AppState, from: &Party, to: &Party) {
    let mut entry = get_acl_entry(&state.acl_ks, &from.did)
        .await
        .unwrap()
        .unwrap();
    entry.did = to.did.clone();
    crate::acl::move_acl_entry(&state.acl_ks, &from.did, None, &entry)
        .await
        .unwrap();
    for (key, raw) in state
        .acl_ks
        .prefix_iter_raw(b"move-pending:".to_vec())
        .await
        .unwrap()
    {
        let mut row: serde_json::Value = serde_json::from_slice(&raw).unwrap();
        row["at"] = json!(row["at"].as_u64().unwrap() - 600);
        let raw = serde_json::to_vec(&row).unwrap();
        state.acl_ks.insert_raw(key, raw).await.unwrap();
    }
}

/// What an interrupted move left behind follows the entry, and the move is in
/// the audit log once.
#[tokio::test]
async fn an_interrupted_move_is_completed() {
    let vtc = vtc().await;
    let state = &vtc.state;
    let (m, new) = (member(state, AdminAuthority::none()).await, Party::new());
    interrupted(state, &m, &new).await;
    for _ in 0..2 {
        crate::admin_actions::sweep_once(state).await.unwrap();
        let moved = get_member(&state.members_ks, &new.did).await.unwrap();
        assert!(moved.is_some(), "the member record followed");
        let left = get_member(&state.members_ks, &m.did).await.unwrap();
        assert!(left.is_none());
        let history = crate::audit_index::member_history(&state.audit_ks, &state.audit_index_ks);
        let moves = history.await.unwrap().moves;
        let moves: Vec<_> = moves.iter().map(|m| (&m.from, &m.to)).collect();
        assert_eq!(moves, [(&m.did, &new.did)]);
    }
}

/// Removed before the move was completed, the member leaves altogether.
#[tokio::test]
async fn a_member_removed_after_an_interrupted_move_leaves_nothing_behind() {
    let vtc = vtc().await;
    let state = &vtc.state;
    let (m, new) = (member(state, AdminAuthority::none()).await, Party::new());
    interrupted(state, &m, &new).await;
    let plan = EffectPlan::Depart {
        subject: new.did.clone(),
        disposition: Some("purge".into()),
    };
    crate::ceremony::apply(state, plan, "did:key:zRemover")
        .await
        .unwrap();
    crate::admin_actions::sweep_once(state).await.unwrap();
    for did in [&m.did, &new.did] {
        assert!(get_member(&state.members_ks, did).await.unwrap().is_none());
    }
}

/// A move that ran to its end leaves nothing to complete.
#[tokio::test]
async fn a_completed_move_is_settled() {
    let vtc = vtc().await;
    let state = &vtc.state;
    for swapped in [true, false] {
        let (m, new) = (member(state, AdminAuthority::none()).await, Party::new());
        move_by(swapped, state, &m, &new).await;
        let left = state.acl_ks.prefix_keys(b"move-pending:".to_vec()).await;
        assert!(left.unwrap().is_empty(), "swapped {swapped}");
    }
}

const COMMUNITY: &str = TEST_VTC_DID;

/// Bind `person` to `member` as an accepted provider's credential does, or as
/// a statement of the community's own does.
async fn bind(
    state: &AppState,
    person: &str,
    member: &str,
    statement: Option<uuid::Uuid>,
) -> Result<(), AppError> {
    let ks = &state.members_ks;
    match statement {
        None => pseudonym::claim(ks, COMMUNITY, person, member).await,
        Some(id) => pseudonym::claim_for_statement(ks, COMMUNITY, person, member, id)
            .await
            .map(|_| ()),
    }
}

async fn bound_to(state: &AppState, person: &str) -> Option<pseudonym::PseudonymClaim> {
    pseudonym::holder(&state.members_ks, COMMUNITY, person)
        .await
        .unwrap()
}

/// A member's personhood bindings follow them to a new DID, whichever task
/// moves them: one membership per person holds as before, and what released a
/// binding still does.
#[tokio::test]
async fn personhood_bindings_follow_the_member() {
    for swapped in [true, false] {
        let vtc = vtc().await;
        let state = &vtc.state;
        let m = member(state, AdminAuthority::none()).await;
        let other = member(state, AdminAuthority::none()).await;
        let new = Party::new();
        let statement = uuid::Uuid::new_v4();
        bind(state, "p-1", &m.did, None).await.unwrap();
        bind(state, "p-2", &m.did, Some(statement)).await.unwrap();
        bind(state, "p-other", &other.did, None).await.unwrap();
        let before = [bound_to(state, "p-1").await, bound_to(state, "p-2").await];

        move_by(swapped, state, &m, &new).await;

        for (person, before) in ["p-1", "p-2"].into_iter().zip(before) {
            let expected = pseudonym::PseudonymClaim {
                member_did: new.did.clone(),
                ..before.unwrap()
            };
            assert_eq!(bound_to(state, person).await, Some(expected));
            bind(state, person, &new.did, None).await.expect("theirs");
            bind(state, person, &other.did, None)
                .await
                .expect_err("one membership per person");
        }
        assert!(
            !pseudonym::is_bound(&state.members_ks, &m.did)
                .await
                .unwrap()
        );
        assert_eq!(
            bound_to(state, "p-other").await.unwrap().member_did,
            other.did
        );
    }
}

/// Revoking a statement releases the binding it made, wherever its member is.
#[tokio::test]
async fn a_statement_releases_its_binding_after_a_move() {
    let vtc = vtc().await;
    let state = &vtc.state;
    let (m, new) = (member(state, AdminAuthority::none()).await, Party::new());
    let statement = uuid::Uuid::new_v4();
    bind(state, "p-1", &m.did, Some(statement)).await.unwrap();
    move_by(true, state, &m, &new).await;
    let freed = pseudonym::release_for_statement(&state.members_ks, statement).await;
    assert_eq!(freed.unwrap(), 1);
    assert!(bound_to(state, "p-1").await.is_none());
}

/// Whoever has a DID after a member left it has none of that member's
/// bindings, and purging them releases only their own.
#[tokio::test]
async fn the_next_holder_of_a_did_has_no_binding_from_it() {
    let vtc = vtc().await;
    let state = &vtc.state;
    let _admin = member(state, AdminAuthority::community_admin()).await;
    let (m, new) = (member(state, AdminAuthority::none()).await, Party::new());
    bind(state, "p-1", &m.did, None).await.unwrap();
    move_by(false, state, &m, &new).await;
    let depart = |did: &str, disposition: &str| EffectPlan::Depart {
        subject: did.into(),
        disposition: Some(disposition.into()),
    };
    // The DID is free for another entry once this one is gone.
    crate::ceremony::apply(state, depart(&new.did, "tombstone"), "did:key:zRemover")
        .await
        .unwrap();

    let entry = VtcAclEntry::new(
        &m.did,
        VtcRole::Member,
        AdminAuthority::none(),
        "did:key:vtc-install",
    );
    store_acl_entry(&state.acl_ks, &entry).await.unwrap();
    store_member(&state.members_ks, &Member::fresh(&m.did))
        .await
        .unwrap();
    assert!(
        !pseudonym::is_bound(&state.members_ks, &m.did)
            .await
            .unwrap()
    );
    bind(state, "p-1", &m.did, None)
        .await
        .expect_err("somebody else's");
    bind(state, "p-2", &m.did, None).await.expect("their own");

    crate::ceremony::apply(state, depart(&m.did, "purge"), "did:key:zRemover")
        .await
        .unwrap();
    assert!(bound_to(state, "p-2").await.is_none());
    assert_eq!(bound_to(state, "p-1").await.unwrap().member_did, new.did);
}

/// A move that is refused leaves the bindings where they were, and one back to
/// the DID the member had takes them back.
#[tokio::test]
async fn bindings_stay_on_a_refused_move_and_return_on_one_back() {
    for swapped in [true, false] {
        let vtc = vtc().await;
        let state = &vtc.state;
        let m = member(state, AdminAuthority::none()).await;
        let (new, former) = (Party::new(), Party::new());
        let mut record = Member::fresh(&former.did);
        record.tombstone();
        store_member(&state.members_ks, &record).await.unwrap();
        bind(state, "p-1", &m.did, None).await.unwrap();

        let refused = if swapped {
            swap(state, &m, &former).await
        } else {
            rotate(state, &m, &former).await
        };
        assert!(refused.is_err());
        assert_eq!(bound_to(state, "p-1").await.unwrap().member_did, m.did);

        move_by(swapped, state, &m, &new).await;
        move_by(swapped, state, &new, &m).await;
        assert_eq!(bound_to(state, "p-1").await.unwrap().member_did, m.did);
    }
}

/// A member record that is there already keeps both the record and the bindings
/// where they are: they move together or not at all.
#[tokio::test]
async fn bindings_move_with_the_member_record_or_not_at_all() {
    use crate::members::storage::{MemberMove, move_member};
    let vtc = vtc().await;
    let ks = &vtc.state.members_ks;
    let (old, taken) = ("did:key:zOld", "did:key:zTaken");
    for did in [old, taken] {
        store_member(ks, &Member::fresh(did)).await.unwrap();
    }
    bind(&vtc.state, "p-1", old, None).await.unwrap();
    let moved = move_member(ks, old, taken).await.unwrap();
    assert_eq!(moved, MemberMove::TargetExists);
    assert_eq!(bound_to(&vtc.state, "p-1").await.unwrap().member_did, old);

    // An entry of the access list alone has no record, and may have a binding.
    ks.remove(format!("members:{old}")).await.unwrap();
    let moved = move_member(ks, old, "did:key:zNew").await.unwrap();
    assert_eq!(moved, MemberMove::NoMember);
    let held = bound_to(&vtc.state, "p-1").await.unwrap();
    assert_eq!(held.member_did, "did:key:zNew");
}

/// Interrupted right after the entry moved, the bindings follow when the move
/// is completed, once; purged before that, the member leaves none behind.
#[tokio::test]
async fn bindings_follow_when_an_interrupted_move_is_completed() {
    for purged in [false, true] {
        let vtc = vtc().await;
        let state = &vtc.state;
        let (m, new) = (member(state, AdminAuthority::none()).await, Party::new());
        bind(state, "p-1", &m.did, None).await.unwrap();
        interrupted(state, &m, &new).await;
        assert_eq!(bound_to(state, "p-1").await.unwrap().member_did, m.did);
        if purged {
            let plan = EffectPlan::Depart {
                subject: new.did.clone(),
                disposition: Some("purge".into()),
            };
            crate::ceremony::apply(state, plan, "did:key:zRemover")
                .await
                .unwrap();
        }
        for _ in 0..2 {
            crate::admin_actions::sweep_once(state).await.unwrap();
            let held = bound_to(state, "p-1").await.map(|c| c.member_did);
            assert_eq!(held, (!purged).then(|| new.did.clone()));
        }
    }
}

/// A binding the new DID has already is kept beside those that arrive.
#[tokio::test]
async fn bindings_that_meet_are_all_kept() {
    let vtc = vtc().await;
    let state = &vtc.state;
    let (m, new) = (member(state, AdminAuthority::none()).await, Party::new());
    let statement = uuid::Uuid::new_v4();
    bind(state, "p-1", &m.did, None).await.unwrap();
    bind(state, "p-2", &new.did, Some(statement)).await.unwrap();
    let there = bound_to(state, "p-2").await;
    move_by(true, state, &m, &new).await;
    assert_eq!(bound_to(state, "p-1").await.unwrap().member_did, new.did);
    assert_eq!(bound_to(state, "p-2").await, there);
    let freed = pseudonym::release_for_member(&state.members_ks, &new.did).await;
    assert_eq!(freed.unwrap(), 2);
}

/// A statement revoked while its member moves releases the binding all the same,
/// and does not keep the member from moving.
#[tokio::test]
async fn a_binding_released_during_a_move_does_not_come_back() {
    const N: usize = 30;
    let vtc = vtc().await;
    let ks = &vtc.state.members_ks;
    let (old, new) = ("did:key:zOld", "did:key:zNew");
    store_member(ks, &Member::fresh(old)).await.unwrap();
    let statements: Vec<_> = (0..N).map(|_| uuid::Uuid::new_v4()).collect();
    for (n, id) in statements.iter().enumerate() {
        bind(&vtc.state, &format!("p-{n}"), old, Some(*id))
            .await
            .unwrap();
    }
    let releasing = async {
        for id in &statements {
            let freed = pseudonym::release_for_statement(ks, *id).await;
            assert_eq!(freed.unwrap(), 1);
        }
    };
    let moving = async {
        tokio::task::yield_now().await;
        crate::members::storage::move_member(ks, old, new).await
    };
    let (moved, ()) = tokio::join!(moving, releasing);
    moved.expect("the member moves");
    assert!(get_member(ks, new).await.unwrap().is_some());
    for did in [old, new] {
        assert!(!pseudonym::is_bound(ks, did).await.unwrap());
    }
}

/// Releasing a statement's binding waits for a member who is moving: read before
/// the move and removed after it, the binding would no longer be found.
#[tokio::test]
async fn a_statements_release_waits_for_a_move() {
    let vtc = vtc().await;
    let ks = &vtc.state.members_ks;
    let statement = uuid::Uuid::new_v4();
    bind(&vtc.state, "p", "did:key:zHolder", Some(statement))
        .await
        .unwrap();
    let moving = crate::members::storage::edit_lock().await;
    let release = pseudonym::release_for_statement(ks, statement);
    tokio::pin!(release);
    let early = tokio::time::timeout(std::time::Duration::from_millis(200), &mut release).await;
    assert!(early.is_err(), "{early:?}");
    drop(moving);
    assert_eq!(release.await.unwrap(), 1);
}

/// Refused while a backup is restored, a rotation has not spent its challenge: the same request is
/// accepted afterwards.
#[tokio::test]
async fn a_rotation_refused_during_a_restore_can_be_sent_again() {
    let vtc = vtc().await;
    let state = &vtc.state;
    let (m, new) = (member(state, AdminAuthority::none()).await, Party::new());
    let body = rotation(state, &m, &new).await.unwrap();
    let restore = state.elections.restore().await;
    let refused = send_rotation(state, &m, &body).await.unwrap_err();
    assert!(refused.contains("restored from a backup"), "{refused}");
    restore.nothing_replaced();
    drop(restore);
    send_rotation(state, &m, &body).await.unwrap();
    assert!(
        get_member(&state.members_ks, &new.did)
            .await
            .unwrap()
            .is_some()
    );
}
