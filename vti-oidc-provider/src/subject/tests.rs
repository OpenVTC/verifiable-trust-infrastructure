use super::*;
use crate::admission::{AllowList, Decision};

#[test]
fn one_sector_gets_one_subject() {
    let secret = SubjectSecret::generate();
    let a = pairwise_sub(&secret, "app.example.org", "did:key:z6MkAlice");
    let b = pairwise_sub(&secret, "app.example.org", "did:key:z6MkAlice");
    assert_eq!(a, b);
    assert_eq!(a.len(), 43);
    assert!(!a.contains("did:"), "the sub must not carry the DID");
    // Another person in the sector, and another secret, differ.
    assert_ne!(
        a,
        pairwise_sub(&secret, "app.example.org", "did:key:z6MkBob")
    );
    assert_ne!(
        a,
        pairwise_sub(
            &SubjectSecret::generate(),
            "app.example.org",
            "did:key:z6MkAlice"
        )
    );
}

#[test]
fn oidc_core_8_1_two_sectors_get_different_subjects() {
    let secret = SubjectSecret::generate();
    let a = pairwise_sub(&secret, "one.example.org", "did:key:z6MkAlice");
    let b = pairwise_sub(&secret, "two.example.org", "did:key:z6MkAlice");
    assert_ne!(a, b);
    // The separator keeps ("ab", "c") apart from ("a", "bc").
    assert_ne!(
        pairwise_sub(&secret, "ab", "c"),
        pairwise_sub(&secret, "a", "bc")
    );
}

#[test]
fn synthetic_email_is_unique_per_subject() {
    let secret = SubjectSecret::generate();
    let a = pairwise_sub(&secret, "one.example.org", "did:key:z6MkAlice");
    let b = pairwise_sub(&secret, "two.example.org", "did:key:z6MkAlice");
    let c = pairwise_sub(&secret, "one.example.org", "did:key:z6MkBob");
    let emails = [
        synthetic_email(&a, "mail.example.org"),
        synthetic_email(&b, "mail.example.org"),
        synthetic_email(&c, "mail.example.org"),
    ];
    assert_eq!(emails[0], synthetic_email(&a, "mail.example.org"));
    assert_ne!(emails[0], emails[1]);
    assert_ne!(emails[0], emails[2]);
    assert_ne!(emails[1], emails[2]);
    for e in &emails {
        let local = e.strip_suffix("@mail.example.org").unwrap();
        let hexpart = local.strip_prefix("u-").unwrap();
        assert_eq!(hexpart.len(), 32);
        assert!(
            hexpart
                .chars()
                .all(|c| c.is_ascii_digit() || ('a'..='f').contains(&c))
        );
    }
    // The local part is the first 16 bytes of the MAC the sub encodes.
    let bytes = URL_SAFE_NO_PAD.decode(&a).unwrap();
    assert_eq!(
        emails[0],
        format!("u-{}@mail.example.org", hex::encode(&bytes[..16]))
    );
    // A sub that is not ours still gives a well-formed address.
    assert_eq!(
        synthetic_email("!", "d.example").len(),
        "u-".len() + 32 + "@d.example".len()
    );
}

#[tokio::test]
async fn a_rotated_did_keeps_its_subject_through_previous_dids() {
    use crate::admission::{Admission as _, parse_allow_list};
    let list = |text: &str| AllowList::from_entries(parse_allow_list(text).unwrap());
    let secret = SubjectSecret::generate();
    let sector = "app.example.org";
    let sub_of = |list: AllowList, did: &'static str| {
        let secret = secret.clone();
        async move {
            let Decision::Admit { subject_key, .. } = list.decide(did).await.unwrap() else {
                panic!("{did} is admitted");
            };
            pairwise_sub(&secret, sector, &subject_key)
        }
    };

    let before = sub_of(
        list("[[allow]]\ndid = \"did:key:z6MkOld\"\n"),
        "did:key:z6MkOld",
    )
    .await;
    // The person rotates: the operator moves the old DID into previous_dids.
    let after = sub_of(
        list("[[allow]]\ndid = \"did:key:z6MkNew\"\nprevious_dids = [\"did:key:z6MkOld\"]\n"),
        "did:key:z6MkNew",
    )
    .await;
    assert_eq!(before, after);
}
