use std::time::{Duration, UNIX_EPOCH};

use super::*;

const ALICE: &str = "did:webvh:QmAlice:people.example.org:alice";
const BOB: &str = "did:webvh:QmBob:people.example.org:bob";
const OLD1: &str = "did:key:z6MkOldest";
const OLD2: &str = "did:key:z6MkNewer";

const LIST: &str = r#"
[[allow]]
did = "did:webvh:QmAlice:people.example.org:alice"
groups = ["editors", "staff"]
previous_dids = ["did:key:z6MkOldest", "did:key:z6MkNewer"]

[[allow]]
did = "did:webvh:QmBob:people.example.org:bob"
"#;

/// Write `text` and give the file a modification time of `secs` after the epoch,
/// so a rewrite within one clock tick still reads as a change.
fn write_at(path: &std::path::Path, text: &str, secs: u64) {
    std::fs::write(path, text).unwrap();
    let file = std::fs::File::options().write(true).open(path).unwrap();
    file.set_modified(UNIX_EPOCH + Duration::from_secs(secs))
        .unwrap();
}

#[tokio::test]
async fn an_empty_allow_list_admits_nobody() {
    // No file configured, a file that does not exist, and a file with no entry.
    let dir = tempfile::tempdir().unwrap();
    let empty = dir.path().join("empty.toml");
    std::fs::write(&empty, "# nobody yet\n").unwrap();
    for list in [
        AllowList::new(None),
        AllowList::new(Some(empty)),
        AllowList::from_entries(Vec::new()),
    ] {
        assert!(list.is_empty());
        assert!(list.load_error().is_none());
        assert!(!list.known(ALICE));
        assert_eq!(list.decide(ALICE).await, Ok(Decision::Refuse));
    }
    // A configured file that does not exist admits nobody either, but it cannot
    // say that anyone was removed.
    let absent = AllowList::new(Some(dir.path().join("absent.toml")));
    assert!(absent.is_empty());
    assert!(!absent.known(ALICE));
    assert!(absent.decide(ALICE).await.is_err());
}

#[tokio::test]
async fn known_is_true_only_for_a_listed_did() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("allow.toml");
    write_at(&path, LIST, 1_000);
    let list = AllowList::new(Some(path));
    assert!(list.known(ALICE));
    assert!(list.known(BOB));
    assert!(!list.known("did:webvh:QmEve:people.example.org:eve"));
    assert!(!list.known(""));
    assert_eq!(list.len(), 2);
}

#[test]
fn a_did_added_to_the_allow_file_while_serving_can_sign_in() {
    // `known` is the first gate at `prove`: it must see the file as it is now,
    // not as it was when the provider started.
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("allow.toml");
    write_at(
        &path,
        "[[allow]]\ndid = \"did:webvh:QmBob:people.example.org:bob\"\n",
        1_000,
    );
    let list = AllowList::new(Some(path.clone()));
    assert!(list.known(BOB));
    assert!(!list.known(ALICE));
    write_at(&path, LIST, 2_000);
    assert!(
        list.known(ALICE),
        "a DID added while serving is known at once"
    );
    // A removal is seen too.
    write_at(&path, "# nobody\n", 3_000);
    assert!(!list.known(ALICE));
}

#[test]
fn a_did_added_while_serving_is_refused_if_the_file_no_longer_parses() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("allow.toml");
    write_at(&path, "# nobody yet\n", 1_000);
    let list = AllowList::new(Some(path.clone()));
    assert!(!list.known(ALICE));
    write_at(&path, "[[allow]]\ndid = \n not toml", 2_000);
    assert!(!list.known(ALICE), "fail closed on an unparsable file");
    assert!(list.load_error().is_some());
}

#[tokio::test]
async fn a_previous_did_is_not_admitted() {
    let list = AllowList::from_entries(parse_allow_list(LIST).unwrap());
    for old in [OLD1, OLD2] {
        assert!(!list.known(old));
        assert_eq!(list.decide(old).await, Ok(Decision::Refuse));
    }
}

#[test]
fn a_did_listed_twice_is_refused_at_load() {
    let twice = r#"
[[allow]]
did = "did:webvh:QmAlice:people.example.org:alice"
[[allow]]
did = "did:webvh:QmAlice:people.example.org:alice"
"#;
    let err = parse_allow_list(twice).unwrap_err();
    assert!(err.contains("more than once"), "{err}");

    // As `did` in one entry and `previous_dids` in another, and within one entry.
    let across = r#"
[[allow]]
did = "did:webvh:QmAlice:people.example.org:alice"
[[allow]]
did = "did:webvh:QmBob:people.example.org:bob"
previous_dids = ["did:webvh:QmAlice:people.example.org:alice"]
"#;
    assert!(
        parse_allow_list(across)
            .unwrap_err()
            .contains("more than once")
    );
    let within = r#"
[[allow]]
did = "did:webvh:QmAlice:people.example.org:alice"
previous_dids = ["did:webvh:QmAlice:people.example.org:alice"]
"#;
    assert!(
        parse_allow_list(within)
            .unwrap_err()
            .contains("more than once")
    );

    // At load, the whole list is refused, not just the second entry.
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("allow.toml");
    std::fs::write(&path, twice).unwrap();
    let list = AllowList::new(Some(path));
    assert!(list.load_error().is_some());
    assert!(!list.known(ALICE));
}

#[tokio::test]
async fn subject_key_is_the_oldest_previous_did() {
    let list = AllowList::from_entries(parse_allow_list(LIST).unwrap());
    assert_eq!(
        list.decide(ALICE).await,
        Ok(Decision::Admit {
            groups: vec!["editors".into(), "staff".into()],
            subject_key: OLD1.into(),
        })
    );
    // No previous DID: the subject key is the DID itself, and there are no groups.
    assert_eq!(
        list.decide(BOB).await,
        Ok(Decision::Admit {
            groups: Vec::new(),
            subject_key: BOB.into(),
        })
    );
}

#[tokio::test]
async fn vti_ses_021_a_did_removed_from_the_file_is_refused_at_the_next_decide() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("allow.toml");
    write_at(&path, LIST, 1_000);
    let list = AllowList::new(Some(path.clone()));
    assert!(matches!(list.decide(BOB).await, Ok(Decision::Admit { .. })));

    // Bob is removed. `known` is local and may lag until the next look;
    // `decide` reads the current file.
    write_at(
        &path,
        "[[allow]]\ndid = \"did:webvh:QmAlice:people.example.org:alice\"\n",
        2_000,
    );
    assert_eq!(list.decide(BOB).await, Ok(Decision::Refuse));
    assert!(!list.known(BOB));
    assert!(list.known(ALICE));

    // And added back: the same call admits again.
    write_at(&path, LIST, 3_000);
    assert!(matches!(list.decide(BOB).await, Ok(Decision::Admit { .. })));

    // Deleting the file admits nobody.
    std::fs::remove_file(&path).unwrap();
    assert!(list.decide(ALICE).await.is_err());
}

#[tokio::test]
async fn a_corrupt_allow_file_makes_decide_unavailable() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("allow.toml");
    write_at(&path, LIST, 1_000);
    let list = AllowList::new(Some(path.clone()));
    assert!(matches!(
        list.decide(ALICE).await,
        Ok(Decision::Admit { .. })
    ));

    write_at(&path, "[[allow]\ndid = ", 2_000);
    let err = list.decide(ALICE).await.unwrap_err();
    assert!(err.0.contains("does not parse"), "{err}");
    // Everyone is refused, including people who were admitted a moment ago, and
    // `known` fails closed too.
    assert!(list.decide(BOB).await.is_err());
    assert!(!list.known(ALICE));
    assert!(list.load_error().is_some());

    // An unknown key is as bad as a syntax error: a typo must not widen or
    // narrow the list in silence.
    write_at(
        &path,
        "[[allow]]\ndid = \"did:webvh:QmAlice:people.example.org:alice\"\ngroup = [\"x\"]\n",
        3_000,
    );
    assert!(list.decide(ALICE).await.is_err());

    // A valid file puts it right.
    write_at(&path, LIST, 4_000);
    assert!(matches!(
        list.decide(ALICE).await,
        Ok(Decision::Admit { .. })
    ));
    assert!(list.load_error().is_none());
}

#[test]
fn entries_are_checked_for_shape() {
    for bad in [
        "[[allow]]\ndid = \"alice\"\n",
        "[[allow]]\ndid = \" did:webvh:QmA:x.example:a\"\n",
        "[[allow]]\ndid = \"did:webvh:QmA:x.example:a\"\ngroups = [\"\"]\n",
        "[[allow]]\ndid = \"did:webvh:QmA:x.example:a\"\ngroups = [\"a\\nb\"]\n",
        "[[allow]]\n",
        "allow = 3\n",
    ] {
        assert!(parse_allow_list(bad).is_err(), "{bad:?}");
    }
}

#[test]
fn unavailable_reads_as_a_refusal_with_its_reason() {
    let shown = Unavailable("the file is gone".into()).to_string();
    assert!(shown.contains("the file is gone"), "{shown}");
}

#[tokio::test]
async fn the_allow_list_standing_matches() {
    let list = AllowList::from_entries(parse_allow_list(LIST).unwrap());
    assert_eq!(list.standing(ALICE), Standing::Admitted);
    assert_eq!(list.standing(BOB), Standing::Admitted);
    // A parsed list that does not name the DID has withdrawn it, and so has
    // one that lists it only as a previous DID (it is not admitted).
    assert_eq!(list.standing("did:key:z6MkNobody"), Standing::Withdrawn);
    assert_eq!(list.standing(OLD1), Standing::Withdrawn);
    // An empty list is a definite "nobody".
    assert_eq!(AllowList::new(None).standing(ALICE), Standing::Withdrawn);

    // A file that stops parsing cannot say: never a withdrawal.
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("allow.toml");
    write_at(&path, LIST, 1_000);
    let list = AllowList::new(Some(path.clone()));
    assert_eq!(list.standing(ALICE), Standing::Admitted);
    write_at(&path, "[[allow]\nnot toml", 2_000);
    list.refresh();
    assert_eq!(list.standing(ALICE), Standing::Unknown);
    assert_eq!(list.standing("did:key:z6MkNobody"), Standing::Unknown);
}

#[tokio::test]
async fn a_configured_file_that_is_absent_or_cannot_be_checked_never_withdraws_anyone() {
    // Review of #3449: `stamp_of` turned every metadata error into "no file",
    // which read as a valid empty list, so `standing` said `Withdrawn` for
    // everyone and the sweeper logged them all out.
    let dir = tempfile::tempdir().unwrap();

    // Absent from the start: sign-ins are refused, but the list cannot say that
    // anyone left.
    let absent = AllowList::new(Some(dir.path().join("absent.toml")));
    assert_eq!(absent.standing(ALICE), Standing::Unknown);
    assert!(!absent.known(ALICE));
    assert!(absent.decide(ALICE).await.is_err());
    // No file configured at all is still a definite "nobody".
    assert_eq!(AllowList::new(None).standing(ALICE), Standing::Withdrawn);

    // Briefly absent while the file is replaced (a rename-over is atomic, a
    // remove-then-write is not).
    let path = dir.path().join("allow.toml");
    write_at(&path, LIST, 1_000);
    let list = AllowList::new(Some(path.clone()));
    assert_eq!(list.standing(ALICE), Standing::Admitted);
    std::fs::remove_file(&path).unwrap();
    assert_eq!(list.standing(ALICE), Standing::Unknown);
    assert_eq!(list.standing(BOB), Standing::Unknown);
    assert!(!list.known(ALICE));
    assert!(list.decide(ALICE).await.is_err());
    write_at(&path, LIST, 2_000);
    assert_eq!(list.standing(ALICE), Standing::Admitted);
    assert!(matches!(
        list.decide(ALICE).await,
        Ok(Decision::Admit { .. })
    ));
    // A replacement that really removes a person is still a withdrawal.
    write_at(&path, "", 3_000);
    assert_eq!(list.standing(ALICE), Standing::Withdrawn);

    // A mount error: a path component that is not a directory (ENOTDIR).
    let blocker = dir.path().join("blocker");
    std::fs::write(&blocker, "x").unwrap();
    let broken = AllowList::new(Some(blocker.join("allow.toml")));
    assert_eq!(broken.standing(ALICE), Standing::Unknown);
    assert!(!broken.known(ALICE));
    let err = broken.decide(ALICE).await.unwrap_err();
    assert!(err.0.contains("cannot check"), "{err}");
    assert!(broken.load_error().is_some());
}

#[cfg(unix)]
#[tokio::test]
async fn a_permission_error_on_the_allow_file_never_withdraws_anyone() {
    use std::os::unix::fs::PermissionsExt;
    let dir = tempfile::tempdir().unwrap();
    let sub = dir.path().join("sub");
    std::fs::create_dir(&sub).unwrap();
    let path = sub.join("allow.toml");
    write_at(&path, LIST, 1_000);
    let list = AllowList::new(Some(path.clone()));
    assert_eq!(list.standing(ALICE), Standing::Admitted);

    std::fs::set_permissions(&sub, std::fs::Permissions::from_mode(0o000)).unwrap();
    // Root ignores directory modes: nothing to test then.
    if std::fs::metadata(&path).is_err() {
        assert_eq!(list.standing(ALICE), Standing::Unknown);
        assert_eq!(list.standing(BOB), Standing::Unknown);
        assert!(!list.known(ALICE));
        assert!(list.decide(ALICE).await.is_err());
    }
    std::fs::set_permissions(&sub, std::fs::Permissions::from_mode(0o755)).unwrap();
    assert_eq!(list.standing(ALICE), Standing::Admitted);
}

#[test]
fn the_allow_list_standing_sees_an_edit_with_no_sign_in_between() {
    // The logout sweeper asks `standing` when nobody is signing in, so it must
    // look at the file itself (a stat, a read only after a change).
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("allow.toml");
    write_at(&path, LIST, 1_000);
    let list = AllowList::new(Some(path.clone()));
    assert_eq!(list.standing(ALICE), Standing::Admitted);
    write_at(&path, "", 2_000);
    assert_eq!(list.standing(ALICE), Standing::Withdrawn);
    write_at(&path, LIST, 3_000);
    assert_eq!(list.standing(ALICE), Standing::Admitted);
}

#[test]
fn an_admission_that_does_not_say_is_unknown() {
    struct Silent;
    #[async_trait::async_trait]
    impl Admission for Silent {
        fn known(&self, _did: &str) -> bool {
            false
        }
        async fn decide(&self, _did: &str) -> Result<Decision, Unavailable> {
            Ok(Decision::Refuse)
        }
    }
    assert_eq!(Silent.standing(ALICE), Standing::Unknown);
}
