//! What an election's manifest states, and what only the community says of it (VTI-VOT-090).
//!
//! A `vtc/elections/show` answer carries the manifest, which the digest a ticket and a ballot are
//! bound to covers, and beside it the community's `disclosure`, which nothing covers. Whatever
//! both state is taken from the manifest, and an answer whose disclosure contradicts it is
//! refused ([`agrees`]). What no manifest states — who runs the ballot box, what the community
//! calls the party a roll names — is shown as the community's own statement.

use serde_json::Value;
use sha2::{Digest as _, Sha256};

use crate::elections::show;

/// The digest of `manifest`, taken here rather than read from the answer that shows it: the
/// multibase SHA-256 multihash of its RFC 8785 canonical form (VTI-VOT-011).
///
/// # Errors
/// That it has no canonical form.
pub fn manifest_digest(manifest: &Value) -> Result<String, String> {
    let jcs = serde_json_canonicalizer::to_vec(manifest).map_err(|e| e.to_string())?;
    let mut hash = vec![0x12, 0x20];
    hash.extend_from_slice(&Sha256::digest(jcs));
    Ok(multibase::encode(multibase::Base::Base58Btc, hash))
}

/// Whether `shown`, a `vtc/elections/show` answer as received, describes `election_id` of
/// `community` and holds together: its digest is that of the manifest it carries, no key names two
/// questions or two options, and its disclosure contradicts nothing ([`agrees`]). It has to read as
/// the published answer does, so that its state is one there is, its dates are dates, and a number
/// is written as one ([`written_as_published`]).
///
/// # Errors
/// Why not: nothing is shown, signed or cast on such an answer (VTI-VOT-011, VTI-VOT-090).
#[allow(deprecated)] // show 0.7 is what this client sends
pub fn holds_together(shown: &Value, election_id: &str, community: &str) -> Result<(), String> {
    let manifest = &shown["manifest"];
    if manifest["electionId"] != election_id || manifest["community"] != community {
        return Err("the manifest is another election's than the one asked for".into());
    }
    if shown["manifestDigest"] != manifest_digest(manifest)? {
        return Err("the manifest digest is not that of the manifest shown (VTI-VOT-011)".into());
    }
    written_as_published::<show::Response>(shown)?;
    distinct_keys(manifest)?;
    agrees(manifest, &shown["disclosure"])
}

/// Whether `answer` reads as `T`, the published form of its task's answer. The digest does not see
/// how a number is written (`1.0` has the digest of `1`), and nothing covers what stands beside the
/// manifest, such as the state of the election.
///
/// # Errors
/// What cannot be read.
pub fn written_as_published<T: serde::de::DeserializeOwned>(answer: &Value) -> Result<(), String> {
    T::deserialize(answer).map(|_| ()).map_err(|e| {
        let why = plain(&e.to_string());
        format!("the answer is not written as its specification has it: {why}")
    })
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
            if key.is_empty() || plain(key) != key {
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

/// Whether `disclosure` says nothing `manifest` contradicts.
///
/// # Errors
/// What the two do not agree on: nothing is shown, signed or cast on such an answer.
pub fn agrees(manifest: &Value, disclosure: &Value) -> Result<(), String> {
    if !disclosure.is_object() {
        return Err("it does not say how the election is run".into());
    }
    let against = |what: &str| {
        Err(format!(
            "the community and the election's manifest do not agree on {what} (VTI-VOT-090)"
        ))
    };
    let stated = [
        (
            "ballotBox",
            &manifest["ballotBox"],
            "which ballot box it uses",
        ),
        (
            "revote",
            &manifest["revote"],
            "whether a vote can be changed",
        ),
        (
            "boardVisibility",
            &manifest["board"]["visibility"],
            "who reads its board",
        ),
        (
            "auditors",
            &manifest["board"]["auditors"],
            "who its auditors are",
        ),
        ("trustees", &manifest["trustees"], "who its trustees are"),
    ];
    for (member, fact, what) in stated {
        if disclosure.get(member).is_some_and(|said| said != fact) {
            return against(what);
        }
    }
    if let Some(said) = disclosure.get("rollCredential") {
        let party = roll_party(manifest);
        let kind = said.get("memberOfKind");
        let itself = kind.is_some_and(|k| k == "thisCommunity");
        if party.is_none()
            || said["memberOf"].as_str() != party
            || (kind.is_some() && itself != (manifest["community"].as_str() == party))
        {
            return against("whose membership credential counts");
        }
    }
    Ok(())
}

/// The DID whose membership credential admits a voter, under a credential roll; `None` under every
/// other rule.
#[must_use]
pub fn roll_party(manifest: &Value) -> Option<&str> {
    let roll = &manifest["roll"];
    (roll["rule"] == "credential")
        .then(|| roll["memberOf"].as_str())
        .flatten()
}

/// How the party a credential roll names is spoken of: always by the DID the manifest names, whose
/// credential is the one presented, with what the community calls it marked as its word. Not
/// escaped for a terminal. `None` under every other rule.
#[must_use]
pub fn roll_party_words(manifest: &Value, disclosure: &Value) -> Option<String> {
    let did = roll_party(manifest)?;
    if manifest["community"] == did {
        return Some(format!("this community ({did})"));
    }
    let said = &disclosure["rollCredential"];
    let name = said["memberOfName"]
        .as_str()
        .map(str::trim)
        .filter(|n| !n.is_empty())
        .map(|n| format!("is called \"{n}\""));
    let kind = match said["memberOfKind"].as_str() {
        Some("communityGroup") => Some("is one of its groups".to_string()),
        Some("memberParty") => Some("is itself a member of it".to_string()),
        _ => None,
    };
    let says: Vec<String> = [name, kind].into_iter().flatten().collect();
    Some(if says.is_empty() {
        did.to_string()
    } else {
        format!("{did} (which this community says {})", says.join(" and "))
    })
}

/// `text` on one line, without the characters that could move, hide or reorder what a terminal
/// shows: each run of white space is one space.
#[must_use]
pub fn plain(text: &str) -> String {
    let shown: String = text
        .chars()
        .filter(|c| c.is_whitespace() || !hidden(*c))
        .collect();
    shown.split_whitespace().collect::<Vec<_>>().join(" ")
}

/// `value` with every string in it, and every member's name, [`plain`]: what an answer from another
/// party is shown from. For display only; what is signed or sent on is the answer as received.
#[must_use]
pub fn plain_json(value: &Value) -> Value {
    match value {
        Value::String(s) => Value::String(plain(s)),
        Value::Array(items) => items.iter().map(plain_json).collect(),
        Value::Object(members) => members
            .iter()
            .map(|(k, v)| (plain(k), plain_json(v)))
            .collect(),
        other => other.clone(),
    }
}

/// Whether `c` shows nothing, looks blank, or changes how the text around it is read: whatever
/// [`char::escape_debug`] escapes (controls, format characters, separators, private and unassigned
/// code points) but a combining mark, the rest of Unicode's Default_Ignorable_Code_Point, and the
/// blank symbols.
#[must_use]
pub fn hidden(c: char) -> bool {
    if c.is_ascii() {
        return c.is_ascii_control();
    }
    matches!(c, '\u{34f}' | '\u{115f}' | '\u{1160}' | '\u{17b4}' | '\u{17b5}'
        | '\u{180b}'..='\u{180f}' | '\u{3164}' | '\u{fe00}'..='\u{fe0f}' | '\u{ffa0}'
        | '\u{e0100}'..='\u{e01ef}' | '\u{2800}' | '\u{1d159}')
        || (c.escape_debug().ne([c]) && !unicode_normalization::char::is_combining_mark(c))
}

/// Who runs the ballot box, in the community's words: the operator it names, and whether it says
/// that operator is not its own. Where it does not say so, the two are taken for one.
#[must_use]
pub fn operator(disclosure: &Value) -> (&str, bool) {
    let named = disclosure["ballotBoxOperator"]
        .as_str()
        .filter(|o| !o.trim().is_empty());
    (
        named.unwrap_or("unknown"),
        disclosure["sameOperator"] == false,
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    const COMMUNITY: &str = "did:web:community.example";
    const PARTY: &str = "did:web:party.example";

    fn manifest(member_of: &str) -> Value {
        json!({
            "community": COMMUNITY, "ballotBox": "did:web:box.example", "revote": "replace",
            "board": { "visibility": "private", "auditors": ["did:web:auditor.example"] },
            "trustees": { "threshold": 2, "dids": ["did:a", "did:b"] },
            "roll": { "rule": "credential", "memberOf": member_of },
        })
    }

    fn disclosure(m: &Value, kind: &str) -> Value {
        json!({
            "ballotBox": m["ballotBox"], "revote": m["revote"],
            "boardVisibility": m["board"]["visibility"], "auditors": m["board"]["auditors"],
            "trustees": m["trustees"], "ballotBoxOperator": "Ballots Ltd", "sameOperator": false,
            "rollCredential": { "memberOf": m["roll"]["memberOf"], "memberOfKind": kind },
        })
    }

    #[test]
    fn vti_vot_090_a_disclosure_that_contradicts_the_manifest_is_refused() {
        let m = manifest(PARTY);
        let d = disclosure(&m, "memberParty");
        agrees(&m, &d).unwrap();
        agrees(&m, &json!({})).unwrap();
        assert!(agrees(&m, &Value::Null).is_err());
        for (member, other) in [
            ("ballotBox", json!("did:web:other.example")),
            ("revote", json!("refuse")),
            ("boardVisibility", json!("public")),
            ("auditors", json!([])),
            (
                "trustees",
                json!({ "threshold": 1, "dids": ["did:a", "did:b"] }),
            ),
            ("rollCredential", json!({ "memberOf": COMMUNITY })),
            (
                "rollCredential",
                json!({ "memberOf": PARTY, "memberOfKind": "thisCommunity" }),
            ),
            ("rollCredential", json!(null)),
        ] {
            let mut said = d.clone();
            said[member] = other;
            assert!(agrees(&m, &said).is_err(), "{said}");
        }
        // Its own members, and it says another party's; and a roll that is not a credential one.
        let own = manifest(COMMUNITY);
        agrees(&own, &disclosure(&own, "thisCommunity")).unwrap();
        assert!(agrees(&own, &disclosure(&own, "memberParty")).is_err());
        let mut members = m.clone();
        members["roll"] = json!({ "rule": "members" });
        assert!(agrees(&members, &d).is_err());
        let mut open = m.clone();
        open.as_object_mut().unwrap().remove("trustees");
        assert!(agrees(&open, &d).is_err());
    }

    #[test]
    fn vti_vot_090_a_rolls_party_is_named_by_its_did_and_the_rest_is_the_communitys_word() {
        let m = manifest(PARTY);
        let mut d = disclosure(&m, "communityGroup");
        d["rollCredential"]["memberOfName"] = json!("Engineering");
        let words = roll_party_words(&m, &d).unwrap();
        assert!(words.starts_with(PARTY), "{words}");
        assert!(
            words
                .contains("this community says is called \"Engineering\" and is one of its groups"),
            "{words}"
        );
        assert_eq!(roll_party_words(&m, &json!({})).unwrap(), PARTY);
        // "This community" comes from the manifest alone.
        d["rollCredential"]["memberOfKind"] = json!("thisCommunity");
        assert!(
            !roll_party_words(&m, &d)
                .unwrap()
                .starts_with("this community")
        );
        let own = manifest(COMMUNITY);
        assert!(
            roll_party_words(&own, &json!({}))
                .unwrap()
                .starts_with("this community")
        );
        assert_eq!(
            roll_party_words(&json!({ "roll": { "rule": "members" } }), &d),
            None
        );
    }

    #[test]
    fn a_communitys_text_cannot_move_or_reorder_what_is_shown() {
        assert_eq!(plain("a\u{1b}[2J\u{202e}b\n"), "a[2Jb");
        for c in "\u{7f}\u{9b}\u{ad}\u{34f}\u{61c}\u{115f}\u{180e}\u{200b}\u{2066}\u{2800}\u{3164}\
                  \u{e000}\u{fe0f}\u{feff}\u{ffa0}\u{fff9}\u{1d173}\u{e0041}\u{e0101}"
            .chars()
        {
            assert!(hidden(c), "{c:?}");
            assert_eq!(plain(&format!("Y{c}es")), "Yes");
        }
        // Text in any script, its combining marks, and quotes stay as written.
        for text in [
            "O'Hara \"yes\" \\",
            "Zoe\u{308}",
            "\u{0939}\u{093f}\u{0928}\u{094d}",
            "\u{4f60}\u{597d}",
            "\u{1f600}",
        ] {
            assert_eq!(plain(text), text);
        }
        let all = plain_json(&json!({ "a\u{1b}": ["b\u{9b}", { "c": "d\n" }, 1] }));
        assert_eq!(all, json!({ "a": ["b", { "c": "d" }, 1] }));
        assert_eq!(
            plain(" Yes\u{61c}\n   \t\u{a0}\u{2028}No\u{200b} "),
            "Yes No"
        );
    }

    fn shown() -> Value {
        let mut m = manifest(COMMUNITY);
        let more = json!({
            "electionId": "agm", "secrecy": "talliedEncrypted", "binding": false,
            "registrationOpensAt": "2026-01-01T00:00:00Z",
            "votingOpensAt": "2026-01-02T00:00:00Z", "votingClosesAt": "2026-01-03T00:00:00Z",
            "allowEarlyClose": false, "resultsBeforeClose": false, "textReleaseThreshold": 1,
            "questions": [{ "key": "carry", "type": "choice", "text": "Carry it?",
                "minSelections": 1, "maxSelections": 1, "optional": false,
                "options": [{ "key": "yes", "label": "Yes" }, { "key": "no", "label": "No" }] }],
        });
        for (k, v) in more.as_object().unwrap() {
            m[k] = v.clone();
        }
        let mut d = disclosure(&m, "thisCommunity");
        d["coercionResistance"] = json!(false);
        json!({ "state": "voting", "manifestDigest": manifest_digest(&m).unwrap(),
            "parameters": { "suite": "ps-ddh-bls12381", "votingKey": "z2D" },
            "disclosure": d, "checkpoints": [], "manifest": m })
    }

    /// Nothing beside the manifest is covered by its digest, nor how a number in it is written.
    #[test]
    fn an_answer_that_is_not_written_as_published_is_refused() {
        let with = |member: &str, v: Value| {
            let mut s = shown();
            s[member] = v;
            s
        };
        let in_manifest = |member: &str, v: Value| {
            let mut s = shown();
            s["manifest"][member] = v;
            s["manifestDigest"] = json!(manifest_digest(&s["manifest"]).unwrap());
            s
        };
        let whole = in_manifest("textReleaseThreshold", json!(1.0));
        assert_eq!(whole["manifestDigest"], shown()["manifestDigest"]);
        for bad in [
            with("state", json!("voting\u{1b}[2J")),
            with("state", json!("open")),
            with("state", Value::Null),
            with("state", json!(["voting"])),
            with("title", json!("another")),
            in_manifest("votingOpensAt", json!("tomorrow")),
            in_manifest("votingClosesAt", json!("2026-01-03T00:00:00Z\u{1b}[2J")),
            in_manifest("votingClosesAt", Value::Null),
            whole,
        ] {
            let e = holds_together(&bad, "agm", COMMUNITY).unwrap_err();
            assert!(e.contains("specification") && !e.contains('\u{1b}'), "{e}");
        }
    }

    #[test]
    fn vti_vot_011_wording_under_another_manifests_digest_is_refused() {
        let ok = shown();
        holds_together(&ok, "agm", COMMUNITY).unwrap();
        assert!(holds_together(&ok, "other", COMMUNITY).is_err());
        assert!(holds_together(&ok, "agm", PARTY).is_err());
        // The true digest beside other wording.
        let mut relabelled = ok.clone();
        relabelled["manifest"]["questions"][0]["options"][0]["label"] = json!("No");
        let e = holds_together(&relabelled, "agm", COMMUNITY).unwrap_err();
        assert!(e.contains("digest"), "{e}");
    }

    #[test]
    fn a_key_that_names_two_questions_or_options_is_refused() {
        let ok = shown()["manifest"].clone();
        distinct_keys(&ok).unwrap();
        let option = |key: &str| {
            let mut m = ok.clone();
            m["questions"][0]["options"][1]["key"] = json!(key);
            m
        };
        for m in [option("yes"), option("yes\u{200b}"), option("")] {
            assert!(distinct_keys(&m).is_err(), "{m}");
        }
        let mut twice = ok.clone();
        twice["questions"] = json!([ok["questions"][0], ok["questions"][0]]);
        assert!(distinct_keys(&twice).is_err());
    }

    #[test]
    fn an_operator_the_community_does_not_say_is_another_is_taken_for_its_own() {
        assert_eq!(operator(&json!({})), ("unknown", false));
        let said = json!({ "ballotBoxOperator": "Ballots Ltd", "sameOperator": false });
        assert_eq!(operator(&said), ("Ballots Ltd", true));
    }
}
