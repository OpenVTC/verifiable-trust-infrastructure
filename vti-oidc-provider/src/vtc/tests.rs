//! Admission, cache and fail-closed behaviour over a scripted [`MemberSource`]
//! (note §13). The real wire (paging, `notFound`, transports) is exercised
//! against an in-process VTC in `tests/vtc.rs`.

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime};

use super::*;
use crate::admission::{Admission, Decision, Standing};

const ALICE: &str = "did:webvh:QmAlice:people.example.org:alice";
const BOB: &str = "did:webvh:QmBob:people.example.org:bob";

#[derive(Default)]
struct Script {
    members: Vec<Member>,
    list_error: Option<SourceError>,
    show_error: Option<SourceError>,
    /// `show` answers about this DID instead of the one asked.
    show_as: Option<String>,
    hang_show: bool,
}

#[derive(Clone, Default)]
struct Fake(Arc<Mutex<Script>>);

fn member(did: &str, role: &str) -> Member {
    Member {
        did: did.into(),
        role: role.into(),
        joined_at: SystemTime::UNIX_EPOCH + Duration::from_secs(1_000),
        status_list_index: Some(1),
    }
}

impl Fake {
    fn with(members: &[(&str, &str)]) -> Self {
        let f = Self::default();
        f.0.lock().unwrap().members = members.iter().map(|(d, r)| member(d, r)).collect();
        f
    }
    fn set(&self, f: impl FnOnce(&mut Script)) {
        f(&mut self.0.lock().unwrap());
    }
}

#[async_trait::async_trait]
impl MemberSource for Fake {
    async fn list(&self) -> Result<Vec<Member>, SourceError> {
        let s = self.0.lock().unwrap();
        match &s.list_error {
            Some(e) => Err(e.clone()),
            None => Ok(s.members.clone()),
        }
    }
    async fn show(&self, did: &str) -> Result<Option<Member>, SourceError> {
        let (hang, out) = {
            let s = self.0.lock().unwrap();
            if let Some(e) = &s.show_error {
                (s.hang_show, Err(e.clone()))
            } else {
                let found = s.members.iter().find(|m| m.did == did).cloned();
                let found = match (&s.show_as, found) {
                    (Some(other), Some(mut m)) => {
                        m.did = other.clone();
                        Some(m)
                    }
                    (_, found) => found,
                };
                (s.hang_show, Ok(found))
            }
        };
        if hang {
            std::future::pending::<()>().await;
        }
        out
    }
}

fn settings() -> VtcSettings {
    VtcSettings {
        refresh: Duration::from_secs(60),
        max_age: Duration::from_secs(600),
        request_timeout: Duration::from_millis(200),
        refresh_timeout: Duration::from_secs(5),
        admit_roles: None,
        group_map: BTreeMap::new(),
        decide_cache: Duration::ZERO,
    }
}

/// A [`VtcMembers`] that owns the directory its ledger lives in.
struct Rig {
    members: VtcMembers,
    ks: vti_common::store::KeyspaceHandle,
    _dir: tempfile::TempDir,
}

impl std::ops::Deref for Rig {
    type Target = VtcMembers;
    fn deref(&self) -> &VtcMembers {
        &self.members
    }
}

fn rig(fake: &Fake, settings: VtcSettings, file: Vec<continuity::ContinuityEntry>) -> Rig {
    let dir = tempfile::tempdir().unwrap();
    let ks = crate::store::ProviderStore::open(dir.path())
        .unwrap()
        .vtc_subjects()
        .clone();
    let members = VtcMembers::new(
        Box::new(fake.clone()),
        settings,
        ContinuityStore::new(ks.clone(), file),
    );
    Rig {
        members,
        ks,
        _dir: dir,
    }
}

fn admission(fake: &Fake) -> Rig {
    rig(fake, settings(), Vec::new())
}

#[tokio::test]
async fn a_listed_member_signs_in() {
    let fake = Fake::with(&[(ALICE, "member")]);
    let a = admission(&fake);
    assert!(a.refresh().await);
    assert!(a.known(ALICE));
    assert_eq!(
        a.decide(ALICE).await,
        Ok(Decision::Admit {
            groups: vec!["member".into()],
            subject_key: ALICE.into()
        })
    );
    assert_eq!(a.standing(ALICE), Standing::Admitted);
    assert!(a.ready().is_ok());
}

#[tokio::test]
async fn an_unlisted_did_is_refused_at_every_step() {
    let fake = Fake::with(&[(ALICE, "member")]);
    let a = admission(&fake);
    a.refresh().await;
    assert!(!a.known(BOB));
    assert_eq!(a.decide(BOB).await, Ok(Decision::Refuse));
    assert_eq!(a.standing(BOB), Standing::Withdrawn);
}

#[tokio::test]
async fn a_member_removed_at_the_vtc_is_refused_at_the_next_decide_before_any_refresh() {
    let fake = Fake::with(&[(ALICE, "member")]);
    let a = admission(&fake);
    a.refresh().await;
    assert!(a.decide(ALICE).await.is_ok());
    fake.set(|s| s.members.clear());
    // The snapshot still lists Alice (known is local) but decide is live.
    assert!(a.known(ALICE));
    assert_eq!(a.decide(ALICE).await, Ok(Decision::Refuse));
    // The next refresh removes her from the snapshot: a definite withdrawal.
    a.refresh().await;
    assert!(!a.known(ALICE));
    assert_eq!(a.standing(ALICE), Standing::Withdrawn);
}

#[tokio::test]
async fn an_application_role_is_refused() {
    let fake = Fake::with(&[(ALICE, "application")]);
    let a = admission(&fake);
    a.refresh().await;
    assert!(!a.known(ALICE));
    assert_eq!(a.decide(ALICE).await, Ok(Decision::Refuse));
    assert_eq!(a.standing(ALICE), Standing::Withdrawn);
}

#[tokio::test]
async fn a_role_outside_admit_roles_is_refused() {
    let fake = Fake::with(&[(ALICE, "member"), (BOB, "moderator")]);
    let mut s = settings();
    s.admit_roles = Some(["moderator".to_string()].into());
    let a = rig(&fake, s, Vec::new());
    a.refresh().await;
    assert_eq!(a.decide(ALICE).await, Ok(Decision::Refuse));
    assert!(!a.known(ALICE) && a.known(BOB));
    assert!(matches!(a.decide(BOB).await, Ok(Decision::Admit { .. })));
}

#[tokio::test]
async fn groups_are_the_role_through_the_map() {
    let fake = Fake::with(&[
        (ALICE, "custom:editor"),
        (BOB, "moderator"),
        ("did:key:z6MkCarol", "issuer"),
    ]);
    let mut s = settings();
    s.group_map = BTreeMap::from([
        ("custom:editor".to_string(), "editors".to_string()),
        ("moderator".to_string(), String::new()),
    ]);
    let a = rig(&fake, s, Vec::new());
    let groups = |d: Decision| match d {
        Decision::Admit { groups, .. } => groups,
        Decision::Refuse => panic!("refused"),
    };
    assert_eq!(groups(a.decide(ALICE).await.unwrap()), ["editors"]);
    assert!(groups(a.decide(BOB).await.unwrap()).is_empty());
    assert_eq!(
        groups(a.decide("did:key:z6MkCarol").await.unwrap()),
        ["issuer"]
    );
}

#[tokio::test]
async fn a_role_that_is_not_a_role_is_unavailable_not_admitted() {
    let fake = Fake::with(&[(ALICE, "custom:Evil Role")]);
    let a = admission(&fake);
    assert!(a.decide(ALICE).await.is_err());
}

#[tokio::test]
async fn known_is_false_before_the_first_refresh() {
    let fake = Fake::with(&[(ALICE, "member")]);
    let a = admission(&fake);
    assert!(!a.known(ALICE));
    assert_eq!(a.standing(ALICE), Standing::Unknown);
    assert!(a.ready().is_err());
    // decide works at once.
    assert!(matches!(a.decide(ALICE).await, Ok(Decision::Admit { .. })));
}

#[tokio::test]
async fn known_is_false_when_the_snapshot_is_older_than_max_age() {
    let fake = Fake::with(&[(ALICE, "member")]);
    let a = admission(&fake);
    a.refresh().await;
    let now = Instant::now();
    assert!(a.cache().is_fresh_at(now));
    let later = now + Duration::from_secs(601);
    assert!(!a.cache().is_fresh_at(later));
    assert_eq!(a.cache().lookup_at(ALICE, later), cache::Lookup::Stale);
    assert!(a.ready_at(later).is_err());
}

#[tokio::test]
async fn an_old_snapshot_is_unknown() {
    let fake = Fake::with(&[(ALICE, "member")]);
    let a = admission(&fake);
    a.refresh().await;
    // The snapshot's own age decides `standing`; a stale lookup is Unknown.
    let later = Instant::now() + Duration::from_secs(1_000);
    assert_eq!(a.cache().lookup_at(BOB, later), cache::Lookup::Stale);
}

#[tokio::test]
async fn a_partial_walk_leaves_the_old_snapshot() {
    let fake = Fake::with(&[(ALICE, "member")]);
    let a = admission(&fake);
    a.refresh().await;
    fake.set(|s| {
        s.members = vec![member(BOB, "member")];
        s.list_error = Some(SourceError::Failed("page 2 failed".into()));
    });
    assert!(!a.refresh().await);
    assert!(a.known(ALICE) && !a.known(BOB));
}

#[tokio::test]
async fn a_new_member_is_known_after_a_refresh_not_before() {
    let fake = Fake::with(&[(ALICE, "member")]);
    let a = admission(&fake);
    a.refresh().await;
    fake.set(|s| s.members.push(member(BOB, "member")));
    assert!(!a.known(BOB));
    a.refresh().await;
    assert!(a.known(BOB));
}

#[tokio::test]
async fn a_rotated_away_did_is_withdrawn() {
    let fake = Fake::with(&[(ALICE, "member")]);
    let a = admission(&fake);
    a.refresh().await;
    // The VTC moved the row to a new DID: the old one is no longer listed.
    fake.set(|s| s.members = vec![member(BOB, "member")]);
    a.refresh().await;
    assert_eq!(a.standing(ALICE), Standing::Withdrawn);
    assert_eq!(a.standing(BOB), Standing::Admitted);
}

#[tokio::test]
async fn a_did_with_a_fragment_is_the_same_member() {
    let fake = Fake::with(&[(ALICE, "member")]);
    let a = admission(&fake);
    a.refresh().await;
    assert!(a.known(&format!("{ALICE}#key-0")));
    assert!(matches!(
        a.decide(&format!("{ALICE}#key-0")).await,
        Ok(Decision::Admit { .. })
    ));
}

#[tokio::test]
async fn a_timeout_is_unavailable() {
    let fake = Fake::with(&[(ALICE, "member")]);
    fake.set(|s| {
        s.show_error = Some(SourceError::Failed("never".into()));
        s.hang_show = true;
    });
    let a = admission(&fake);
    assert!(a.decide(ALICE).await.is_err());
}

#[tokio::test]
async fn permission_denied_is_unavailable_not_refusal() {
    let fake = Fake::with(&[(ALICE, "member")]);
    let a = admission(&fake);
    a.refresh().await;
    fake.set(|s| {
        s.show_error = Some(SourceError::Denied("permissionDenied".into()));
        s.list_error = Some(SourceError::Denied("permissionDenied".into()));
    });
    assert!(a.decide(ALICE).await.is_err());
    assert!(!a.refresh().await);
    // Not ready, and the reason names the entry.
    assert!(a.ready().unwrap_err().contains("own entry"));
    // The snapshot is not read as "everyone left".
    assert_eq!(a.standing(ALICE), Standing::Admitted);
}

#[tokio::test]
async fn a_reply_about_another_did_is_unavailable() {
    let fake = Fake::with(&[(ALICE, "member")]);
    fake.set(|s| s.show_as = Some(BOB.into()));
    let a = admission(&fake);
    let err = a.decide(ALICE).await.unwrap_err();
    assert!(err.0.contains("different DID"), "{err}");
}

#[tokio::test]
async fn unreachable_vtc_refuses_every_sign_in_and_is_not_ready() {
    let fake = Fake::with(&[(ALICE, "member")]);
    let a = admission(&fake);
    a.refresh().await;
    fake.set(|s| {
        s.show_error = Some(SourceError::Failed("connection refused".into()));
        s.list_error = Some(SourceError::Failed("connection refused".into()));
    });
    for _ in 0..5 {
        assert!(a.decide(ALICE).await.is_err());
    }
    assert!(!a.refresh().await);
    assert!(a.ready().is_err());
    // A definite answer afterwards clears the failure count.
    fake.set(|s| s.show_error = None);
    assert!(a.decide(ALICE).await.is_ok());
    assert!(a.ready().is_ok());
}

#[tokio::test]
async fn the_decide_cache_is_off_by_default_and_never_outlives_the_list() {
    let fake = Fake::with(&[(ALICE, "member")]);
    let mut s = settings();
    s.decide_cache = Duration::from_secs(30);
    let a = rig(&fake, s, Vec::new());
    a.refresh().await;
    assert!(a.decide(ALICE).await.is_ok());
    // Removed at the VTC; the cache would answer Admit...
    fake.set(|s| s.members.clear());
    assert!(matches!(a.decide(ALICE).await, Ok(Decision::Admit { .. })));
    // ...until a refresh no longer lists the DID.
    a.refresh().await;
    assert_eq!(a.decide(ALICE).await, Ok(Decision::Refuse));
}

#[tokio::test]
async fn a_roster_label_or_extension_never_reaches_a_claim() {
    // The reduction happens in the adapter (`Member` has no such fields); the
    // Debug of a member names the DID and role only.
    let shown = format!("{:?}", member(ALICE, "member"));
    assert!(
        !shown.contains("1000") && !shown.contains("status_list_index"),
        "{shown}"
    );
}

#[test]
fn the_configured_transport_maps_to_the_clients_choice() {
    use crate::config::VtcTransportChoice as C;
    use vta_sdk::session::TransportChoice as T;
    assert_eq!(adapter::transport_choice(C::Auto), T::Auto);
    assert_eq!(adapter::transport_choice(C::Tsp), T::Tsp);
    assert_eq!(adapter::transport_choice(C::Didcomm), T::Didcomm);
    assert_eq!(adapter::transport_choice(C::Https), T::Rest);
}

/// The declined reason tells the operator what happened and what to do, in
/// plain words, and still carries the reason code for a log search.
fn assert_plain_conflict(text: &str) {
    assert!(text.contains("cannot sign in yet"), "{text}");
    assert!(text.contains("[[continuity]]"), "{text}");
    assert!(text.contains("continuity_file"), "{text}");
    assert!(text.contains("remove themselves"), "{text}");
    assert!(text.contains("subject_conflict"), "{text}");
}

#[test]
fn a_subject_conflict_says_plainly_how_to_fix_it() {
    let text = continuity::ResolveError::Conflict("the DID belongs to another member").to_string();
    assert_plain_conflict(&text);
    assert!(text.contains("the DID belongs to another member"), "{text}");
}

#[test]
fn a_refused_tsp_session_under_auto_says_it_is_deliberate_and_names_the_setting() {
    let e = vtc_client::VtcError::NoTransport {
        vtc_did: "did:webvh:QmV:vtc.example.org".into(),
        detail: "the community advertises TSP or DIDComm but no session could be opened (TSP via \
                 did:webvh:QmM:m.example.org: refused)"
            .into(),
    };
    let text = adapter::explain_connect_error(crate::config::VtcTransportChoice::Auto, &e);
    assert!(
        text.contains("TSP via did:webvh:QmM"),
        "the cause is kept: {text}"
    );
    assert!(text.contains("on purpose"), "{text}");
    assert!(text.contains("[vtc] transport"), "{text}");
    assert!(text.contains("provider.toml"), "{text}");
    // A pinned transport, or any other error, is left as it was.
    assert_eq!(
        adapter::explain_connect_error(crate::config::VtcTransportChoice::Tsp, &e),
        e.to_string()
    );
    let other = vtc_client::VtcError::Session("boom".into());
    assert_eq!(
        adapter::explain_connect_error(crate::config::VtcTransportChoice::Auto, &other),
        other.to_string()
    );
}

// ---- continuity (note §5) ----

const ALICE2: &str = "did:webvh:QmAlice2:people.example.org:alice";
const OLD: &str = "did:key:z6MkOldAlice";

fn at(did: &str, slot: Option<u32>, joined: u64) -> Member {
    Member {
        did: did.into(),
        role: "member".into(),
        joined_at: SystemTime::UNIX_EPOCH + Duration::from_secs(joined),
        status_list_index: slot,
    }
}

fn entry(did: &str, previous: &[&str]) -> continuity::ContinuityEntry {
    continuity::ContinuityEntry {
        did: did.into(),
        previous_dids: previous.iter().map(|d| d.to_string()).collect(),
    }
}

async fn key_of(a: &VtcMembers, did: &str) -> Result<String, String> {
    match a.decide(did).await {
        Ok(Decision::Admit { subject_key, .. }) => Ok(subject_key),
        other => Err(format!("{other:?}")),
    }
}

#[tokio::test]
async fn a_rotation_keeps_the_sub_with_no_operator_step() {
    let fake = Fake::default();
    fake.set(|s| s.members = vec![at(ALICE, Some(7), 1_000)]);
    let a = admission(&fake);
    a.refresh().await;
    let before = a.cache().continuity_of(ALICE).unwrap();
    assert_eq!(key_of(&a, ALICE).await, Ok(ALICE.to_string()));
    // The VTC moves the row to a new DID, keeping the join time and the slot.
    fake.set(|s| s.members = vec![at(ALICE2, Some(7), 1_000)]);
    a.refresh().await;
    assert_eq!(a.cache().continuity_of(ALICE2), Some(before));
    assert_eq!(key_of(&a, ALICE2).await, Ok(ALICE.to_string()));
}

#[tokio::test]
async fn a_rotation_is_followed_while_the_provider_was_down() {
    let fake = Fake::default();
    fake.set(|s| s.members = vec![at(ALICE, Some(7), 1_000)]);
    let a = admission(&fake);
    assert_eq!(key_of(&a, ALICE).await, Ok(ALICE.to_string()));
    // A restart: a new instance over the same ledger, which never saw the
    // rotation happen and has no list. `show` alone carries the two values.
    fake.set(|s| s.members = vec![at(ALICE2, Some(7), 1_000)]);
    let again = VtcMembers::new(
        Box::new(fake.clone()),
        settings(),
        ContinuityStore::new(a.ks.clone(), Vec::new()),
    );
    assert_eq!(key_of(&again, ALICE2).await, Ok(ALICE.to_string()));
}

#[tokio::test]
async fn a_member_without_a_slot_gets_a_new_sub_on_rotation() {
    let fake = Fake::default();
    fake.set(|s| s.members = vec![at(ALICE, None, 1_000)]);
    let a = admission(&fake);
    assert_eq!(key_of(&a, ALICE).await, Ok(ALICE.to_string()));
    fake.set(|s| s.members = vec![at(ALICE2, None, 1_000)]);
    assert_eq!(key_of(&a, ALICE2).await, Ok(ALICE2.to_string()));
}

#[tokio::test]
async fn the_operator_file_supplies_the_subject_key_for_a_member_without_a_slot() {
    let fake = Fake::default();
    fake.set(|s| s.members = vec![at(ALICE2, None, 1_000)]);
    let a = rig(&fake, settings(), vec![entry(ALICE2, &[OLD])]);
    assert_eq!(key_of(&a, ALICE2).await, Ok(OLD.to_string()));
}

#[tokio::test]
async fn a_member_moved_from_the_allow_list_keeps_their_sub() {
    // The allow list's rule: the oldest DID is the key. The file says the same.
    let fake = Fake::default();
    fake.set(|s| s.members = vec![at(ALICE2, Some(3), 1_000)]);
    let a = rig(&fake, settings(), vec![entry(ALICE2, &[OLD, ALICE])]);
    assert_eq!(key_of(&a, ALICE2).await, Ok(OLD.to_string()));
}

#[tokio::test]
async fn a_file_entry_contradicting_the_ledger_fails_closed() {
    let fake = Fake::default();
    fake.set(|s| s.members = vec![at(ALICE, Some(7), 1_000)]);
    let a = admission(&fake);
    assert_eq!(key_of(&a, ALICE).await, Ok(ALICE.to_string()));
    let contradicting = VtcMembers::new(
        Box::new(fake.clone()),
        settings(),
        ContinuityStore::new(a.ks.clone(), vec![entry(ALICE, &[OLD])]),
    );
    let refused = contradicting.decide(ALICE).await.unwrap_err();
    assert_plain_conflict(&refused.0);
}

#[tokio::test]
async fn a_did_that_is_another_members_old_did_is_refused() {
    let fake = Fake::default();
    fake.set(|s| s.members = vec![at(ALICE, Some(7), 1_000)]);
    let a = admission(&fake);
    assert_eq!(key_of(&a, ALICE).await, Ok(ALICE.to_string()));
    fake.set(|s| s.members = vec![at(ALICE2, Some(7), 1_000)]);
    assert_eq!(key_of(&a, ALICE2).await, Ok(ALICE.to_string()));
    // Someone else (another slot) now presents Alice's first DID.
    fake.set(|s| s.members = vec![at(ALICE, Some(9), 2_000)]);
    let refused = a.decide(ALICE).await.unwrap_err();
    assert_plain_conflict(&refused.0);
}

#[tokio::test]
async fn the_ledger_stores_no_slot_in_clear() {
    let fake = Fake::default();
    fake.set(|s| s.members = vec![at(ALICE, Some(7_654_321), 1_700_000_123)]);
    let a = admission(&fake);
    assert!(key_of(&a, ALICE).await.is_ok());
    let rows = a.ks.prefix_iter_raw(Vec::<u8>::new()).await.unwrap();
    assert!(!rows.is_empty());
    for (k, v) in rows {
        let text = format!(
            "{}{}",
            String::from_utf8_lossy(&k),
            String::from_utf8_lossy(&v)
        );
        assert!(
            !text.contains("7654321") && !text.contains("1700000123"),
            "{text}"
        );
    }
}

#[test]
fn the_continuity_file_refuses_a_did_listed_twice() {
    let raw = r#"
[[continuity]]
did = "did:webvh:QmA:example.org:a"
previous_dids = ["did:key:z6MkOne"]
[[continuity]]
did = "did:webvh:QmB:example.org:b"
previous_dids = ["did:key:z6MkOne"]
"#;
    assert!(
        continuity::parse_continuity_file(raw)
            .unwrap_err()
            .contains("more than once")
    );
    assert!(continuity::parse_continuity_file("[[continuity]]\ndid = \"x\"\n").is_err());
    assert!(continuity::parse_continuity_file("").unwrap().is_empty());
}

// ---- coverage review additions: the ledger's remaining conflict branches ----

fn ledger() -> ContinuityStore {
    let fake = Fake::default();
    ContinuityStore::new(admission(&fake).ks.clone(), Vec::new())
}

fn joined(secs: u64) -> SystemTime {
    SystemTime::UNIX_EPOCH + Duration::from_secs(secs)
}

#[tokio::test]
async fn a_member_who_moves_to_a_did_another_member_holds_is_refused() {
    // Known continuity, but the DID it now presents is tied to someone else.
    let ledger = ledger();
    assert_eq!(
        ledger.resolve(ALICE, joined(1_000), Some(7)).await.unwrap(),
        ALICE
    );
    assert_eq!(
        ledger.resolve(BOB, joined(2_000), Some(9)).await.unwrap(),
        BOB
    );
    let err = ledger
        .resolve(ALICE, joined(2_000), Some(9))
        .await
        .unwrap_err();
    assert_eq!(
        err,
        continuity::ResolveError::Conflict("the DID belongs to another member")
    );
}

#[tokio::test]
async fn a_slotless_member_who_gains_a_slot_keeps_the_sub_and_a_contradicting_file_fails_closed() {
    let fake = Fake::default();
    let ks = admission(&fake).ks.clone();
    let with_file = ContinuityStore::new(ks.clone(), vec![entry(ALICE2, &[OLD])]);
    // First seen with no slot: the operator file names OLD as the key.
    assert_eq!(
        with_file
            .resolve(ALICE2, joined(1_000), None)
            .await
            .unwrap(),
        OLD
    );
    // Later the VTC gives the member a slot: same person, same sub.
    assert_eq!(
        with_file
            .resolve(ALICE2, joined(1_000), Some(5))
            .await
            .unwrap(),
        OLD
    );
    // Without a file the inherited key is still the one the ledger holds.
    let no_file = ContinuityStore::new(ks.clone(), Vec::new());
    assert_eq!(
        no_file
            .resolve(ALICE2, joined(1_000), Some(5))
            .await
            .unwrap(),
        OLD
    );
    // A file that now names another key for a slot upgrade contradicts the ledger.
    let ks2 = admission(&Fake::default()).ks.clone();
    let first = ContinuityStore::new(ks2.clone(), vec![entry(ALICE2, &[OLD])]);
    first.resolve(ALICE2, joined(1_000), None).await.unwrap();
    let changed = ContinuityStore::new(ks2, vec![entry(ALICE2, &[ALICE])]);
    let err = changed
        .resolve(ALICE2, joined(1_000), Some(5))
        .await
        .unwrap_err();
    assert_eq!(
        err,
        continuity::ResolveError::Conflict("the continuity file contradicts the ledger")
    );
}

#[tokio::test]
async fn a_file_cannot_hand_a_member_the_subject_key_of_another_member() {
    let fake = Fake::default();
    let ks = admission(&fake).ks.clone();
    // Carol is a member under OLD itself.
    let plain = ContinuityStore::new(ks.clone(), Vec::new());
    assert_eq!(plain.resolve(OLD, joined(1_000), None).await.unwrap(), OLD);
    // A file that says Alice2's key is OLD would merge two people's subs.
    let merged = ContinuityStore::new(ks, vec![entry(ALICE2, &[OLD])]);
    let err = merged
        .resolve(ALICE2, joined(2_000), None)
        .await
        .unwrap_err();
    assert_eq!(
        err,
        continuity::ResolveError::Conflict("the subject DID belongs to another member")
    );
}

#[tokio::test]
async fn a_long_rotation_history_keeps_the_first_did_as_the_key() {
    let ledger = ledger();
    let first = format!("did:key:z6MkRot{:03}", 0);
    assert_eq!(
        ledger
            .resolve(&first, joined(1_000), Some(1))
            .await
            .unwrap(),
        first
    );
    // More rotations than the ledger keeps; the key must stay the first DID.
    for n in 1..=80 {
        let did = format!("did:key:z6MkRot{n:03}");
        assert_eq!(
            ledger.resolve(&did, joined(1_000), Some(1)).await.unwrap(),
            first,
            "rotation {n}"
        );
    }
    assert_eq!(
        ledger
            .resolve(&first, joined(1_000), Some(1))
            .await
            .unwrap(),
        first
    );
}

// ---- review of #3449: a member who leaves and rejoins ----
//
// What the VTC does on a rejoin (vtc-service on origin/main): the admission
// ceremony's `create_membership` (ceremony/execute.rs:346-392) writes
// `Member::fresh` (members/mod.rs:228-231: `joined_at` = now, no slot), then
// allocates a new revocation-list slot (execute.rs:364-365, :391). A
// tombstone keeps the old `joined_at` (members/mod.rs:332-337) but the rejoin
// overwrites the row. So both values are new, the continuity id is new, and
// the `d:` row still names the old one.

#[tokio::test]
async fn a_member_who_rejoins_with_the_same_did_is_refused_by_default() {
    let ledger = ledger();
    assert_eq!(
        ledger.resolve(ALICE, joined(1_000), Some(7)).await.unwrap(),
        ALICE
    );
    // The VTC gave the returning member a new join time and a new slot.
    let err = ledger
        .resolve(ALICE, joined(9_000), Some(12))
        .await
        .unwrap_err();
    assert_eq!(
        err,
        continuity::ResolveError::Conflict("the DID belongs to another member")
    );
}

#[tokio::test]
async fn the_operator_can_say_a_rejoining_member_is_the_same_person() {
    let fake = Fake::default();
    fake.set(|s| s.members = vec![at(ALICE, Some(7), 1_000)]);
    let first = admission(&fake);
    assert_eq!(key_of(&first, ALICE).await, Ok(ALICE.to_string()));
    first.refresh().await;
    let sub_before = first.cache().continuity_of(ALICE);
    assert!(sub_before.is_some());

    // Alice leaves and rejoins: new join time, new slot.
    fake.set(|s| s.members = vec![at(ALICE, Some(12), 9_000)]);
    let refused = VtcMembers::new(
        Box::new(fake.clone()),
        settings(),
        ContinuityStore::new(first.ks.clone(), Vec::new()),
    );
    assert_plain_conflict(&refused.decide(ALICE).await.unwrap_err().0);

    // The operator's file says "same person": the entry names the key.
    let allowed = VtcMembers::new(
        Box::new(fake.clone()),
        settings(),
        ContinuityStore::new(first.ks.clone(), vec![entry(ALICE, &[])]),
    );
    assert_eq!(key_of(&allowed, ALICE).await, Ok(ALICE.to_string()));
    // And it holds: the ledger now names the new continuity for the DID.
    assert_eq!(key_of(&allowed, ALICE).await, Ok(ALICE.to_string()));
    allowed.refresh().await;
    let sub_after = allowed.cache().continuity_of(ALICE);
    assert!(sub_after.is_some());
    assert_ne!(sub_after, sub_before);
}

#[tokio::test]
async fn the_operator_override_keeps_the_key_of_a_member_who_rotated_then_rejoined() {
    let ledger_ks = admission(&Fake::default()).ks.clone();
    let plain = ContinuityStore::new(ledger_ks.clone(), Vec::new());
    assert_eq!(
        plain.resolve(ALICE, joined(1_000), Some(7)).await.unwrap(),
        ALICE
    );
    // Rotated to ALICE2 (same join time and slot): the key stays ALICE.
    assert_eq!(
        plain.resolve(ALICE2, joined(1_000), Some(7)).await.unwrap(),
        ALICE
    );
    // Leaves and rejoins under ALICE2 with a new join time and slot.
    let err = plain
        .resolve(ALICE2, joined(9_000), Some(12))
        .await
        .unwrap_err();
    assert_eq!(
        err,
        continuity::ResolveError::Conflict("the DID belongs to another member")
    );
    let said = ContinuityStore::new(ledger_ks, vec![entry(ALICE2, &[ALICE])]);
    assert_eq!(
        said.resolve(ALICE2, joined(9_000), Some(12)).await.unwrap(),
        ALICE
    );
    assert_eq!(
        said.resolve(ALICE2, joined(9_000), Some(12)).await.unwrap(),
        ALICE
    );
}

#[tokio::test]
async fn the_operator_override_cannot_move_a_did_to_another_members_key() {
    let ks = admission(&Fake::default()).ks.clone();
    let plain = ContinuityStore::new(ks.clone(), Vec::new());
    assert_eq!(
        plain.resolve(ALICE, joined(1_000), Some(7)).await.unwrap(),
        ALICE
    );
    assert_eq!(
        plain.resolve(BOB, joined(2_000), Some(8)).await.unwrap(),
        BOB
    );
    // An entry that says ALICE's returning continuity is BOB's person does not
    // match what the ledger holds for ALICE: still refused.
    let wrong = ContinuityStore::new(ks, vec![entry(ALICE, &[BOB])]);
    let err = wrong
        .resolve(ALICE, joined(9_000), Some(12))
        .await
        .unwrap_err();
    assert!(
        matches!(err, continuity::ResolveError::Conflict(_)),
        "{err:?}"
    );
}

#[tokio::test]
async fn a_refresh_after_the_vtc_recovers_turns_readiness_back_on() {
    // Behind a load balancer a provider that is not ready gets no sign-in, so
    // only the refresh loop can bring it back.
    let fake = Fake::with(&[(ALICE, "member")]);
    let a = admission(&fake);
    a.refresh().await;
    fake.set(|s| s.show_error = Some(SourceError::Failed("connection refused".into())));
    for _ in 0..5 {
        assert!(a.decide(ALICE).await.is_err());
    }
    assert!(a.ready().is_err());
    assert!(a.refresh().await);
    assert!(a.ready().is_ok());
}
