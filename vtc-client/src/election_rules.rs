//! Which rules an election runs under, read from the answer that describes it, and the few checks
//! a voter's or a trustee's client makes itself (CONVENTIONS §10 of `voting/_shared/0.1`).
//!
//! An election registered under `voting/election/register/0.5` has a crowd floor, commits its
//! casts until close and is published in batches (VTI-VOT-054, 061, 066). Its answer carries
//! `crowdFloor` — `vtc/elections/show/0.9` item 11, `voting/election/show/0.5` — and no other
//! election's does. That is what decides which task versions a client uses for it, once, before
//! anything else is done: [`ElectionRules::read`] refuses an answer that contradicts itself, so
//! that an election is never handled under weaker rules than it was registered with.

use serde_json::{Map, Value};
use sha2::{Digest, Sha256};
use vti_rooms::merkle::{Hash, to_multibase};
use vti_specs::vtc::elections::show::v0_7 as show_0_7;

use crate::election_disclosure::{self, written_as_published};
use crate::elections::show;

pub use vti_rooms::merkle::{from_multibase, inclusion_proof, root_of};

/// The least crowd floor of an election that is not a small group vote (VTI-VOT-066).
pub const MIN_CROWD_FLOOR: u64 = 10;
/// The crowd floor of a small group vote, and of nothing else (VTI-VOT-067).
pub const SMALL_GROUP_CROWD_FLOOR: u64 = 2;

/// The rules an election runs under, from its registration.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ElectionRules {
    /// Registered under `voting/election/register/0.4` or earlier.
    Earlier,
    /// Registered under `voting/election/register/0.5`.
    V0_5 {
        /// Nothing of the election is disclosed unless at least this many tickets are issued.
        crowd_floor: u64,
        /// A small group vote: no secrecy level hides a ballot in it (VTI-VOT-067).
        small_group: bool,
    },
}

impl ElectionRules {
    /// The rules of the election a `vtc/elections/show` answer describes, at any version, where it
    /// is an answer about `election_id` of `community`: the ones that were asked for.
    ///
    /// # Errors
    /// Where the manifest is another election's or another community's; where it carries a digest
    /// in place of a text ([`withholds_text`]) or a key that names two questions or two options
    /// ([`distinct_keys`]); where it is not written as its specification has it, with a state there
    /// is not, say, or a number in another form ([`written_as_published`]); as [`Self::read`]; where
    /// the disclosure contradicts the manifest ([`election_disclosure::agrees`]); and where
    /// `disclosure.ballotSecrecy`, by which the community says that a small group vote is not
    /// secret, is missing from one or present for any other election (`vtc/elections/show/0.9`,
    /// VTI-VOT-067). Such an answer is malformed: nothing is done on it.
    pub fn shown(shown: &Value, election_id: &str, community: &str) -> Result<Self, String> {
        names_election(&shown["manifest"], election_id, community)?;
        if withholds_text(&shown["manifest"]) {
            return Err(
                "the community does not show what the election asks, only a digest of it \
                 (VTI-VOT-014)"
                    .into(),
            );
        }
        distinct_keys(&shown["manifest"])?;
        let rules = Self::read(
            &shown["manifest"],
            shown["manifestDigest"].as_str().unwrap_or_default(),
            shown.get("crowdFloor"),
        )?;
        election_disclosure::agrees(&shown["manifest"], &shown["disclosure"])?;
        if shown.get("crowdFloor").is_some() {
            written_as_published::<show::Response>(shown)?;
        } else {
            // Kept for the elections `show/0.9` does not carry.
            #[allow(deprecated)]
            written_as_published::<show_0_7::Response>(shown)?;
        }
        match (
            rules.small_group(),
            shown["disclosure"].get("ballotSecrecy"),
        ) {
            (true, Some(Value::Bool(false))) | (false, None) => Ok(rules),
            (true, _) => Err(
                "the election is a small group vote, and the community does not say \
                 that it is not secret (VTI-VOT-067)"
                    .into(),
            ),
            (false, Some(_)) => Err("the community answers as it does for a small group vote \
                 alone, and the manifest is not one's (VTI-VOT-067)"
                .into()),
        }
    }

    /// The rules of the election with `manifest` (whole, or its projection without text),
    /// `digest` and, where the answer carries one, `crowd_floor`.
    ///
    /// # Errors
    /// Why the three cannot all be true of one election: a floor beside a digest that is not the
    /// projection's, a floor the manifest does not admit, or no floor beside a digest that is not
    /// the whole manifest's. Only that digest makes an election an earlier one: an answer is never
    /// taken for one because it leaves something out.
    pub fn read(
        manifest: &Value,
        digest: &str,
        crowd_floor: Option<&Value>,
    ) -> Result<Self, String> {
        let small_group = match manifest.get("smallGroup") {
            None | Some(Value::Bool(false)) => false,
            Some(Value::Bool(true)) => true,
            Some(_) => return Err("the manifest's smallGroup is not true or false".into()),
        };
        let Some(floor) = crowd_floor else {
            if small_group || carries_text_digest(manifest) {
                return Err(FLOOR_UNSAID.into());
            }
            if digest_of(manifest)? == digest {
                return Ok(Self::Earlier);
            }
            let newer = projection(manifest)
                .and_then(|p| digest_of(&p))
                .is_ok_and(|d| d == digest);
            return Err(if newer { FLOOR_UNSAID } else { OTHER_DIGEST }.into());
        };
        let crowd_floor = floor
            .as_u64()
            .ok_or("the answer's crowdFloor is not a number")?;
        if digest_of(&projection(manifest)?)? != digest {
            return Err(OTHER_DIGEST.into());
        }
        let admitted = if small_group {
            crowd_floor == SMALL_GROUP_CROWD_FLOOR
        } else {
            crowd_floor >= MIN_CROWD_FLOOR
        };
        if !admitted {
            return Err(format!(
                "a crowd floor of {crowd_floor} is not one {} may have (VTI-VOT-066, VTI-VOT-067)",
                if small_group {
                    "a small group vote"
                } else {
                    "an election that is not a small group vote"
                }
            ));
        }
        Ok(Self::V0_5 {
            crowd_floor,
            small_group,
        })
    }

    /// Whether the election was registered under `voting/election/register/0.4` or earlier.
    #[must_use]
    pub fn is_earlier(self) -> bool {
        self == Self::Earlier
    }

    /// The crowd floor, where the election has one.
    #[must_use]
    pub fn crowd_floor(self) -> Option<u64> {
        match self {
            Self::Earlier => None,
            Self::V0_5 { crowd_floor, .. } => Some(crowd_floor),
        }
    }

    /// Whether it is a small group vote (VTI-VOT-067).
    #[must_use]
    pub fn small_group(self) -> bool {
        matches!(
            self,
            Self::V0_5 {
                small_group: true,
                ..
            }
        )
    }
}

const FLOOR_UNSAID: &str = "the answer describes an election registered under \
                            voting/election/register/0.5 and does not say its crowd floor";
const OTHER_DIGEST: &str = "the manifest digest is not that of the manifest shown (VTI-VOT-011)";

/// Whether `manifest`, or its projection, is `election_id`'s of `community`.
///
/// # Errors
/// That it is not: nothing is shown, signed or cast on an answer about another election.
pub fn names_election(manifest: &Value, election_id: &str, community: &str) -> Result<(), String> {
    if manifest["electionId"] != election_id || manifest["community"] != community {
        return Err("the manifest is another election's than the one asked for".into());
    }
    Ok(())
}

/// Whether `manifest` carries a digest in place of a text, as its projection does: any member
/// whose name ends in `Digest`, wherever it is. The projection has the whole manifest's digest, so
/// the digest does not tell the two apart: a member is shown the texts, or nothing.
#[must_use]
pub fn withholds_text(manifest: &Value) -> bool {
    match manifest {
        Value::Object(o) => o
            .iter()
            .any(|(name, v)| name.ends_with("Digest") || withholds_text(v)),
        Value::Array(a) => a.iter().any(withholds_text),
        _ => false,
    }
}

/// Whether each question, and each option of one, is the only one its key names. An answer says
/// no more than the key, so a voter could not tell which of two it stands for.
///
/// # Errors
/// Which key is repeated, or that one cannot be shown as it is.
pub fn distinct_keys(manifest: &Value) -> Result<(), String> {
    fn distinct(of: &Value, what: &str) -> Result<(), String> {
        let mut seen = std::collections::BTreeSet::new();
        for item in of.as_array().into_iter().flatten() {
            let key = item["key"].as_str().unwrap_or_default();
            if key.is_empty() || election_disclosure::plain(key) != key {
                return Err(format!("the manifest has {what} with no readable key"));
            }
            if !seen.insert(key) {
                return Err(format!("the manifest has {what} key twice: {key}"));
            }
        }
        Ok(())
    }
    distinct(&manifest["questions"], "a question")?;
    for q in manifest["questions"].as_array().into_iter().flatten() {
        distinct(&q["options"], "an option")?;
    }
    Ok(())
}

/// What stands in for the wording of a question or an option the manifest gives none.
pub const NO_WORDING: &str = "(no wording given)";

/// The wording of a question (`text`) or an option (`label`), never its key: a key is only ever
/// shown as one. Not escaped for a terminal.
#[must_use]
pub fn wording<'a>(of: &'a Value, member: &str) -> &'a str {
    of[member]
        .as_str()
        .filter(|t| !t.trim().is_empty())
        .unwrap_or(NO_WORDING)
}

/// Whether the manifest, or its projection, asks a question answered in writing.
#[must_use]
pub fn asks_text(manifest: &Value) -> bool {
    manifest["questions"]
        .as_array()
        .into_iter()
        .flatten()
        .any(|q| q["type"] == "text")
}

/// What a person is told of a small group vote before anything else of it, and by itself
/// (CONVENTIONS §10.5): one sentence a line. It never calls the vote secret, private or anonymous.
#[must_use]
pub fn small_group_warning(manifest: &Value) -> Vec<&'static str> {
    let mut lines = vec![
        "SMALL GROUP VOTE: THIS VOTE IS NOT SECRET.",
        "So few people can vote in this election that others may work out how each voted.",
        "If only two people vote, each learns from the result how the other voted.",
    ];
    if asks_text(manifest) {
        lines.push("It asks for a written answer: what is written may show who wrote it.");
    }
    lines
}

/// A manifest's texts, each with the member its digest takes the place of it under.
const TEXTS: [(&str, &str); 4] = [
    ("title", "titleDigest"),
    ("description", "descriptionDigest"),
    ("text", "textDigest"),
    ("label", "labelDigest"),
];

fn members(manifest: &mut Value, mut f: impl FnMut(&mut Map<String, Value>)) -> Result<(), String> {
    const SHAPE: &str = "the manifest has not a manifest's shape";
    let m = manifest.as_object_mut().ok_or(SHAPE)?;
    f(m);
    let questions = m
        .get_mut("questions")
        .and_then(Value::as_array_mut)
        .ok_or(SHAPE)?;
    for q in questions {
        let q = q.as_object_mut().ok_or(SHAPE)?;
        f(q);
        for o in q
            .get_mut("options")
            .and_then(Value::as_array_mut)
            .into_iter()
            .flatten()
        {
            f(o.as_object_mut().ok_or(SHAPE)?);
        }
    }
    Ok(())
}

/// The manifest with each text replaced by its digest (VTI-VOT-012, CONVENTIONS §10.1); the
/// projection of a projection is itself.
fn projection(manifest: &Value) -> Result<Value, String> {
    let mut p = manifest.clone();
    let mut both = false;
    members(&mut p, |o| {
        for (text, digest) in TEXTS {
            let Some(Value::String(t)) = o.get(text) else {
                continue;
            };
            let d = to_multibase(&Sha256::digest(t.as_bytes()).into());
            o.remove(text);
            both |= o.insert(digest.into(), Value::String(d)).is_some();
        }
    })?;
    if both {
        return Err("the manifest carries both a text and its digest".into());
    }
    Ok(p)
}

fn carries_text_digest(manifest: &Value) -> bool {
    let mut found = false;
    let _ = members(&mut manifest.clone(), |o| {
        found |= TEXTS.iter().any(|(_, d)| o.contains_key(*d));
    });
    found
}

fn jcs(v: &Value) -> Result<Vec<u8>, String> {
    serde_json_canonicalizer::to_vec(v).map_err(|e| e.to_string())
}

pub(crate) fn digest_of(v: &Value) -> Result<String, String> {
    Ok(to_multibase(&Sha256::digest(jcs(v)?).into()))
}

/// A board entry's RFC 9162 leaf hash, as a head's root covers it (CONVENTIONS §3.8).
///
/// # Errors
/// If the entry cannot be canonicalized.
pub fn entry_leaf(entry: &Value) -> Result<Hash, String> {
    let mut h = Sha256::new();
    h.update([0x00]);
    h.update(jcs(entry)?);
    Ok(h.finalize().into())
}

fn node(left: &Hash, right: &Hash) -> Hash {
    let mut h = Sha256::new();
    h.update([0x01]);
    h.update(left);
    h.update(right);
    h.finalize().into()
}

/// RFC 9162 §2.1.4.2: whether `path` proves that the board of `second` entries with root
/// `second_root` extends the one of `first` entries with root `first_root` (VTI-VOT-051).
#[must_use]
pub fn verify_consistency(
    first: u64,
    second: u64,
    first_root: &Hash,
    second_root: &Hash,
    path: &[Hash],
) -> bool {
    if first == 0 || first > second {
        return false;
    }
    if first == second {
        return path.is_empty() && first_root == second_root;
    }
    let mut path = path.to_vec();
    if first.is_power_of_two() {
        path.insert(0, *first_root);
    }
    let Some((head, rest)) = path.split_first() else {
        return false;
    };
    let (mut f, mut s) = (first - 1, second - 1);
    while f & 1 == 1 {
        f >>= 1;
        s >>= 1;
    }
    let (mut fr, mut sr) = (*head, *head);
    for c in rest {
        if s == 0 {
            return false;
        }
        if f & 1 == 1 || f == s {
            fr = node(c, &fr);
            sr = node(c, &sr);
            while f & 1 == 0 && f != 0 {
                f >>= 1;
                s >>= 1;
            }
        } else {
            sr = node(&sr, c);
        }
        f >>= 1;
        s >>= 1;
    }
    s == 0 && fr == *first_root && sr == *second_root
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use serde_json::json;

    pub(crate) fn manifest() -> Value {
        json!({
            "electionId": "agm", "community": "did:web:c", "title": "AGM",
            "ballotBox": "did:web:b", "secrecy": "open", "revote": "replace", "binding": false,
            "roll": { "rule": "members" }, "board": { "visibility": "private", "auditors": [] },
            "registrationOpensAt": "2026-01-01T00:00:00Z",
            "votingOpensAt": "2026-01-02T00:00:00Z", "votingClosesAt": "2026-01-03T00:00:00Z",
            "allowEarlyClose": false, "resultsBeforeClose": false, "textReleaseThreshold": 10,
            "questions": [{ "key": "chair", "type": "choice", "text": "Who?", "optional": false,
                "minSelections": 1, "maxSelections": 1,
                "options": [{ "key": "a", "label": "Ann" }, { "key": "b" }] }],
        })
    }

    /// A `show` answer about the election `m`, whose digest is `digest`.
    pub(crate) fn answer(m: &Value, digest: &str) -> Value {
        json!({
            "manifest": m, "manifestDigest": digest, "state": "voting", "checkpoints": [],
            "parameters": { "suite": "ps-ddh-bls12381", "votingKey": "z2D" },
            "disclosure": { "ballotBox": "did:web:b", "ballotBoxOperator": "Ballots Ltd",
                "sameOperator": false, "boardVisibility": "private", "auditors": [],
                "revote": "replace", "coercionResistance": false },
        })
    }

    /// Nothing covers the state of an election, and its digest does not see how a number is
    /// written: an answer that is not written as published is refused, with a floor and without.
    #[test]
    fn an_answer_that_is_not_written_as_published_is_refused() {
        for floor in [None, Some(10)] {
            let of = |m: &Value| {
                let mut a = answer(
                    m,
                    &floor.map_or_else(|| digest_of(m).unwrap(), |_| projected(m)),
                );
                if let Some(f) = floor {
                    a["crowdFloor"] = json!(f);
                }
                a
            };
            let shown = |a: &Value| ElectionRules::shown(a, "agm", "did:web:c");
            shown(&of(&manifest())).unwrap();
            for state in ["voting\u{1b}[2J", "open", ""] {
                let mut a = of(&manifest());
                a["state"] = json!(state);
                assert!(
                    shown(&a).unwrap_err().contains("specification"),
                    "{state:?}"
                );
            }
            for (member, v) in [
                ("textReleaseThreshold", json!(10.0)),
                ("votingClosesAt", json!("soon")),
            ] {
                let mut m = manifest();
                m[member] = v;
                assert!(shown(&of(&m)).unwrap_err().contains("specification"), "{m}");
            }
        }
    }

    fn projected(m: &Value) -> String {
        digest_of(&projection(m).unwrap()).unwrap()
    }

    #[test]
    fn a_crowd_floor_marks_an_election_registered_under_0_5() {
        let m = manifest();
        let d = projected(&m);
        assert_eq!(
            ElectionRules::read(&m, &d, Some(&json!(10))).unwrap(),
            ElectionRules::V0_5 {
                crowd_floor: 10,
                small_group: false
            }
        );
        // The same digest from the projection itself.
        let p = projection(&m).unwrap();
        assert_eq!(p["titleDigest"].as_str().unwrap().len(), 47);
        assert!(p.get("title").is_none());
        assert!(ElectionRules::read(&p, &d, Some(&json!(10))).is_ok());
        assert!(
            ElectionRules::read(&m, &digest_of(&m).unwrap(), None)
                .unwrap()
                .is_earlier()
        );
    }

    /// A floor that is not the manifest's to have, or beside another manifest's digest.
    #[test]
    fn a_floor_the_election_cannot_have_is_refused() {
        let mut m = manifest();
        let d = projected(&m);
        for floor in [json!(2), json!(9), json!("10"), json!(0)] {
            assert!(
                ElectionRules::read(&m, &d, Some(&floor)).is_err(),
                "{floor}"
            );
        }
        assert!(
            ElectionRules::read(&m, &digest_of(&m).unwrap(), Some(&json!(10)))
                .unwrap_err()
                .contains("VTI-VOT-011")
        );
        m["smallGroup"] = json!(true);
        let d = projected(&m);
        assert!(ElectionRules::read(&m, &d, Some(&json!(10))).is_err());
        assert!(
            ElectionRules::read(&m, &d, Some(&json!(2)))
                .unwrap()
                .small_group()
        );
    }

    /// `vtc/elections/show/0.9`: the manifest, the floor and the disclosure say the same of
    /// whether the election is a small group vote, or the answer is malformed.
    #[test]
    fn vti_vot_067_an_answer_that_disagrees_about_a_small_group_vote_is_refused() {
        let answer = |small: Option<bool>, floor: Option<u64>, secrecy: Option<Value>| {
            let mut m = manifest();
            if let Some(s) = small {
                m["smallGroup"] = json!(s);
            }
            let mut a = super::tests::answer(&m, &projected(&m));
            if let Some(f) = floor {
                a["crowdFloor"] = json!(f);
            }
            if let Some(s) = secrecy {
                a["disclosure"]["ballotSecrecy"] = s;
            }
            ElectionRules::shown(&a, "agm", "did:web:c")
        };
        let not_secret = || Some(json!(false));
        assert!(
            answer(Some(true), Some(2), not_secret())
                .unwrap()
                .small_group()
        );
        for small in [None, Some(false)] {
            assert!(
                !answer(small, Some(10), None).unwrap().small_group(),
                "{small:?}"
            );
            // Not a small group vote, and said to be one; or with one's floor.
            assert!(answer(small, Some(10), not_secret()).is_err());
            assert!(answer(small, Some(9), None).is_err());
            assert!(answer(small, None, None).is_err());
        }
        // A small group vote whose voters are not told; are told otherwise; or with another floor.
        assert!(answer(Some(true), Some(2), None).is_err());
        assert!(answer(Some(true), Some(2), Some(json!(true))).is_err());
        assert!(answer(Some(true), Some(2), Some(Value::Null)).is_err());
        assert!(answer(Some(true), Some(10), not_secret()).is_err());
        assert!(answer(Some(true), None, not_secret()).is_err());
        // An earlier election says nothing of it.
        let m = manifest();
        let mut a = super::tests::answer(&m, &digest_of(&m).unwrap());
        let shown = |a: &Value| ElectionRules::shown(a, "agm", "did:web:c");
        assert!(shown(&a).unwrap().is_earlier());
        a["disclosure"]["ballotSecrecy"] = json!(false);
        assert!(shown(&a).is_err());
    }

    /// An election of the newer rules shown without its floor is never taken for an earlier one.
    #[test]
    fn a_newer_election_shown_without_its_floor_is_refused() {
        let m = manifest();
        assert!(ElectionRules::read(&m, &projected(&m), None).is_err());
        let p = projection(&m).unwrap();
        assert!(ElectionRules::read(&p, &projected(&m), None).is_err());
        let mut small = manifest();
        small["smallGroup"] = json!(true);
        assert!(ElectionRules::read(&small, "zAny", None).is_err());
        assert!(ElectionRules::read(&small, &digest_of(&small).unwrap(), None).is_err());
        assert!(ElectionRules::read(&p, &digest_of(&p).unwrap(), None).is_err());
    }

    /// An election is an earlier one by the digest of its whole manifest, and by nothing else.
    #[test]
    fn vti_vot_011_without_a_floor_only_the_whole_manifests_digest_makes_an_earlier_election() {
        let m = manifest();
        let mut other = manifest();
        other["title"] = json!("Another");
        for digest in ["", "zAny", &digest_of(&other).unwrap(), &projected(&other)] {
            assert!(ElectionRules::read(&m, digest, None).is_err(), "{digest}");
        }
        assert!(ElectionRules::read(&Value::Null, "", None).is_err());
        assert!(
            ElectionRules::read(&m, &digest_of(&m).unwrap(), None)
                .unwrap()
                .is_earlier()
        );
    }

    /// An answer about another election, or another community's, is not the one asked for.
    #[test]
    fn an_answer_about_another_election_is_refused() {
        let m = manifest();
        let a = answer(&m, &digest_of(&m).unwrap());
        assert!(ElectionRules::shown(&a, "agm", "did:web:c").is_ok());
        assert!(ElectionRules::shown(&a, "agm-2", "did:web:c").is_err());
        assert!(ElectionRules::shown(&a, "agm", "did:web:other").is_err());
    }

    /// A digest in place of a text leaves the manifest's digest as it is, so the answer is refused
    /// for carrying one, wherever it is.
    #[test]
    fn vti_vot_014_an_answer_with_a_digest_in_place_of_a_text_is_refused() {
        let m = manifest();
        let digest = projected(&m);
        let shown = |m: &Value| {
            let mut a = answer(m, &digest);
            a["crowdFloor"] = json!(10);
            ElectionRules::shown(&a, "agm", "did:web:c")
        };
        shown(&m).unwrap();
        let whole = projection(&m).unwrap();
        assert_eq!(projected(&whole), projected(&m));
        assert!(shown(&whole).unwrap_err().contains("only a digest"));
        let mut one = m.clone();
        let o = one["questions"][0]["options"][0].as_object_mut().unwrap();
        o.remove("label");
        o.insert("labelDigest".into(), json!("zAny"));
        assert!(shown(&one).unwrap_err().contains("only a digest"));
        let mut title = m;
        title["titleDigest"] = json!("zAny");
        assert!(shown(&title).unwrap_err().contains("only a digest"));
    }

    #[test]
    fn a_key_is_never_the_wording() {
        let o = json!({ "key": "yes", "label": " " });
        assert_eq!(wording(&o, "label"), NO_WORDING);
        assert_eq!(wording(&json!({ "key": "yes" }), "label"), NO_WORDING);
        assert_eq!(wording(&json!({ "label": "Yes" }), "label"), "Yes");
    }

    /// Every pair of sizes up to 17, by proofs made as RFC 9162 §2.1.4.1 defines them.
    #[test]
    fn a_consistency_proof_holds_for_its_two_trees_alone() {
        fn split(n: usize) -> usize {
            1 << (usize::BITS - 1 - (n - 1).leading_zeros())
        }
        fn subproof(m: usize, d: &[Hash], b: bool, out: &mut Vec<Hash>) {
            if m == d.len() {
                if !b {
                    out.push(root_of(d));
                }
                return;
            }
            let k = split(d.len());
            if m <= k {
                subproof(m, &d[..k], b, out);
                out.push(root_of(&d[k..]));
            } else {
                subproof(m - k, &d[k..], false, out);
                out.push(root_of(&d[..k]));
            }
        }
        let leaves: Vec<Hash> = (0..17)
            .map(|i| entry_leaf(&json!({ "kind": "x", "i": i })).unwrap())
            .collect();
        for second in 1..=leaves.len() {
            for first in 1..=second {
                let mut path = Vec::new();
                subproof(first, &leaves[..second], true, &mut path);
                let (a, b) = (root_of(&leaves[..first]), root_of(&leaves[..second]));
                let holds = |p: &[Hash], a: &Hash, b: &Hash| {
                    verify_consistency(first as u64, second as u64, a, b, p)
                };
                assert!(holds(&path, &a, &b), "{first} → {second}");
                assert!(!holds(&path, &[9; 32], &b), "{first} → {second}");
                assert!(!holds(&path, &a, &[9; 32]), "{first} → {second}");
                let mut longer = path.clone();
                longer.push([1; 32]);
                assert!(!holds(&longer, &a, &b), "{first} → {second}");
            }
        }
        assert!(!verify_consistency(0, 1, &[0; 32], &[0; 32], &[]));
    }

    #[test]
    fn a_key_that_names_two_questions_or_options_is_refused() {
        let ok = json!({ "questions": [{ "key": "carry", "options": [{ "key": "yes" }, { "key": "no" }] },
            { "key": "why" }] });
        distinct_keys(&ok).unwrap();
        for (at, key) in [
            ("/questions/0/options/1/key", "yes"),
            ("/questions/0/options/1/key", "yes\u{200b}"),
            ("/questions/0/options/1/key", ""),
            ("/questions/1/key", "carry"),
        ] {
            let mut m = ok.clone();
            *m.pointer_mut(at).unwrap() = json!(key);
            assert!(distinct_keys(&m).is_err(), "{m}");
        }
    }
}
