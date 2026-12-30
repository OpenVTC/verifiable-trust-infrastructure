//! Which rules an election runs under, and what `voting/election/register/0.5` asks of its
//! manifest: the crowd floor and small group votes (VTI-VOT-066, VTI-VOT-067), and the digest
//! taken over the manifest's projection without text (VTI-VOT-011, VTI-VOT-012).
//!
//! A [`RuleSet`] is a property of the election, fixed by the registration that created it and kept
//! with it. It is never read off the version of a later request: one naming an older task version
//! would otherwise be a way around the newer rules (CONVENTIONS §10).
//!
//! The crowd floors are defined here alone.

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use sha2::{Digest, Sha256};
use vti_specs::voting::election::register::{
    v0_4::{Manifest, Question},
    v0_5,
};

use crate::rules::{self, RuleError, digest_from_multibase, digest_multibase};

/// The least crowd floor of an election that is not a small group vote (VTI-CRD-053). A
/// deployment may state a higher one, never a lower.
pub const MIN_CROWD_FLOOR: u64 = 10;
/// The crowd floor of a small group vote, and of nothing else (VTI-VOT-067).
pub const SMALL_GROUP_CROWD_FLOOR: u64 = 2;
/// The highest crowd floor `voting/election/register/0.5`'s schema admits.
pub const MAX_CROWD_FLOOR: u64 = 1_000_000;
/// The least `textReleaseThreshold` of a small group vote that asks a text question
/// (VTI-VOT-065). For any other election it is 1, which the schema holds.
pub const SMALL_GROUP_MIN_TEXT_THRESHOLD: u64 = 2;

/// The rules an election runs under, from its registration.
///
/// Stored by presence: an election kept without a rule set is [`RuleSet::Earlier`], which has no
/// stored form of its own and fails to serialize. Keep it as `#[serde(default, skip_serializing_if
/// = "RuleSet::is_earlier")]`. A stored rule set this build does not know fails to parse.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(tag = "register")]
#[non_exhaustive]
pub enum RuleSet {
    /// Registered under `voting/election/register/0.4` or earlier: no crowd floor and no ticket
    /// count, and the digest is over the whole manifest.
    #[default]
    #[serde(skip)]
    Earlier,
    /// Registered under `voting/election/register/0.5`.
    #[serde(rename = "0.5")]
    V0_5(CrowdRules),
}

impl RuleSet {
    #[must_use]
    pub fn is_earlier(&self) -> bool {
        matches!(self, Self::Earlier)
    }
}

/// An election's crowd floor, and whether it is a small group vote. The two always agree
/// (VTI-VOT-067): a floor of 2 for a small group vote, at least 10 for any other election.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", try_from = "CrowdRulesFields")]
pub struct CrowdRules {
    crowd_floor: u64,
    small_group: bool,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct CrowdRulesFields {
    crowd_floor: u64,
    small_group: bool,
}

impl TryFrom<CrowdRulesFields> for CrowdRules {
    type Error = RuleError;
    fn try_from(f: CrowdRulesFields) -> Result<Self, RuleError> {
        Self::new(f.crowd_floor, f.small_group)
    }
}

impl CrowdRules {
    fn new(crowd_floor: u64, small_group: bool) -> Result<Self, RuleError> {
        if small_group && crowd_floor != SMALL_GROUP_CROWD_FLOOR {
            return Err(bad(format!(
                "a small group vote's crowdFloor is {SMALL_GROUP_CROWD_FLOOR}, not {crowd_floor} \
                 (VTI-VOT-067)"
            )));
        }
        if !small_group && !(MIN_CROWD_FLOOR..=MAX_CROWD_FLOOR).contains(&crowd_floor) {
            return Err(bad(format!(
                "crowdFloor is {crowd_floor}; it is {MIN_CROWD_FLOOR} to {MAX_CROWD_FLOOR} unless \
                 the manifest is a small group vote's (VTI-VOT-066)"
            )));
        }
        Ok(Self {
            crowd_floor,
            small_group,
        })
    }

    /// The rules of an election registered with `manifest` (whole, or its projection) and
    /// `crowd_floor`.
    ///
    /// # Errors
    /// [`RuleError::InvalidManifest`] if the floor is not one the manifest admits.
    pub fn registered(manifest: &Value, crowd_floor: u64) -> Result<Self, RuleError> {
        Self::new(crowd_floor, states_small_group(manifest)?)
    }

    /// The rules a party holds an election to by the floor its own deployment states: what a
    /// community registers it with, and what a trustee checks the ticket count against whatever
    /// floor was registered (VTI-VOT-066). `deployment_floor` is raised to [`MIN_CROWD_FLOOR`]
    /// and, for a small group vote, does not apply.
    ///
    /// `manifest` is the caller's own: for a trustee, the one whose digest it recorded when it
    /// enrolled (VTI-VOT-067).
    ///
    /// # Errors
    /// [`RuleError::InvalidManifest`] if `smallGroup` is not a boolean, or the floor is above
    /// [`MAX_CROWD_FLOOR`].
    pub fn for_deployment(manifest: &Value, deployment_floor: u64) -> Result<Self, RuleError> {
        let small_group = states_small_group(manifest)?;
        let floor = if small_group {
            SMALL_GROUP_CROWD_FLOOR
        } else {
            deployment_floor.max(MIN_CROWD_FLOOR)
        };
        Self::new(floor, small_group)
    }

    /// The least number of tickets issued for which anything of the election is disclosed.
    #[must_use]
    pub fn crowd_floor(self) -> u64 {
        self.crowd_floor
    }

    /// Whether the election is a small group vote (VTI-VOT-067).
    #[must_use]
    pub fn small_group(self) -> bool {
        self.small_group
    }
}

/// Whether `manifest` states that it is a small group vote's. Absent, it is not one.
fn states_small_group(manifest: &Value) -> Result<bool, RuleError> {
    match manifest.get("smallGroup") {
        None => Ok(false),
        Some(Value::Bool(b)) => Ok(*b),
        Some(_) => Err(bad("smallGroup is not a boolean")),
    }
}

fn bad(why: impl Into<String>) -> RuleError {
    RuleError::InvalidManifest(why.into())
}

/// The digest an election run under `rules` is known by, from its manifest as received: the whole
/// manifest's ([`rules::manifest_digest`]) before `voting/election/register/0.5`, its
/// projection's under it, whether `manifest` is the whole one or already the projection.
///
/// # Errors
/// [`RuleError::Serialization`] if the value cannot be canonicalized; under 0.5 also as
/// [`project`].
pub fn election_digest(rules: &RuleSet, manifest: &Value) -> Result<[u8; 32], RuleError> {
    match rules {
        RuleSet::Earlier => rules::manifest_digest(manifest),
        RuleSet::V0_5(_) => rules::manifest_digest(&project(manifest)?),
    }
}

/// A manifest's texts, each with the member its digest takes the place of it under.
const TITLE: (&str, &str) = ("title", "titleDigest");
const DESCRIPTION: (&str, &str) = ("description", "descriptionDigest");
const TEXT: (&str, &str) = ("text", "textDigest");
const LABEL: (&str, &str) = ("label", "labelDigest");

fn object(v: &mut Value) -> Result<&mut Map<String, Value>, RuleError> {
    v.as_object_mut()
        .ok_or_else(|| bad("the manifest, a question or an option is not an object"))
}

/// Run `f` on every member that is one of the manifest's texts, or may be: the object, the
/// text's name and its digest's.
fn each_text(
    manifest: &mut Value,
    mut f: impl FnMut(&mut Map<String, Value>, (&str, &str)) -> Result<(), RuleError>,
) -> Result<(), RuleError> {
    let m = object(manifest)?;
    f(m, TITLE)?;
    f(m, DESCRIPTION)?;
    let questions = m
        .get_mut("questions")
        .and_then(Value::as_array_mut)
        .ok_or_else(|| bad("questions is not an array"))?;
    for q in questions {
        let q = object(q)?;
        f(q, TEXT)?;
        let Some(options) = q.get_mut("options") else {
            continue;
        };
        for o in options
            .as_array_mut()
            .ok_or_else(|| bad("options is not an array"))?
        {
            f(object(o)?, LABEL)?;
        }
    }
    Ok(())
}

/// The manifest's projection without text (CONVENTIONS §10.1): each text replaced by the
/// multihash of its UTF-8 bytes exactly as received, and nothing else changed — a member this
/// build does not know included. A projection's projection is itself.
///
/// # Errors
/// [`RuleError::InvalidManifest`] if the value has not a manifest's shape, carries both a text and
/// its digest, or carries a digest in any but its one encoding.
pub fn project(manifest: &Value) -> Result<Value, RuleError> {
    let mut projection = manifest.clone();
    each_text(&mut projection, |object, (text, digest)| {
        if let Some(d) = object.get(digest) {
            let canonical = d.as_str().is_some_and(|d| {
                digest_from_multibase(d).is_some_and(|b| digest_multibase(&b) == d)
            });
            if !canonical {
                return Err(bad(format!("{digest} is not a text's digest")));
            }
            if object.contains_key(text) {
                return Err(bad(format!("both {text} and {digest}")));
            }
        }
        match object.remove(text) {
            None => {}
            Some(Value::String(t)) => {
                let d: [u8; 32] = Sha256::digest(t.as_bytes()).into();
                object.insert(digest.into(), Value::String(digest_multibase(&d)));
            }
            Some(_) => return Err(bad(format!("{text} is not text"))),
        }
        Ok(())
    })?;
    Ok(projection)
}

/// Whether `manifest` carries a digest in place of a text, as its projection does: any member
/// whose name ends in `Digest`, wherever it is. The projection has the whole manifest's digest
/// (VTI-VOT-011), so the digest does not tell the two apart, and only the whole one says what a
/// voter is asked.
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

/// The manifest of an election run under `rules`, in the typed form this crate's checks and the
/// tally read. Under 0.5 that form carries neither texts nor `smallGroup`: a ballot box may hold
/// only the projection, and [`CrowdRules::small_group`] says the other.
///
/// # Errors
/// [`RuleError::InvalidManifest`] if it does not read as a manifest of those rules, or, under 0.5,
/// as a projection.
pub fn read_manifest(rules: &RuleSet, manifest: &Value) -> Result<Manifest, RuleError> {
    let parse = |v: Value| serde_json::from_value(v).map_err(|e| bad(e.to_string()));
    if rules.is_earlier() {
        return parse(manifest.clone());
    }
    if let Err(whole) = v0_5::Manifest::deserialize(manifest)
        && let Err(projection) = v0_5::ManifestProjection::deserialize(manifest)
    {
        return Err(bad(format!(
            "neither a manifest ({whole}) nor a projection ({projection})"
        )));
    }
    let mut bare = manifest.clone();
    each_text(&mut bare, |object, (text, digest)| {
        object.remove(text);
        object.remove(digest);
        Ok(())
    })?;
    if let Value::Object(m) = &mut bare {
        m.remove("smallGroup");
    }
    parse(bare)
}

/// What `voting/election/register/0.5` asks of a manifest (or its projection) and the crowd floor
/// it is registered with (its consumer items 4 and 5), beside the digest ([`election_digest`]) and
/// the clock ([`rules::check_not_closed`]): [`rules::check_manifest`]'s rules, no result before
/// close under any roll rule or secrecy level (VTI-VOT-066), and a small group vote's floor and
/// text threshold (VTI-VOT-067). `ballot_box` is the checking service's own DID, when it is one.
/// Returns the rules the election then runs under, and its manifest as [`read_manifest`] reads it.
///
/// The caller validates the request against its schema first.
///
/// # Errors
/// As [`rules::check_manifest`]; [`RuleError::InvalidManifest`] naming the first rule broken.
pub fn check_registration(
    manifest: &Value,
    crowd_floor: u64,
    ballot_box: Option<&str>,
) -> Result<(CrowdRules, Manifest), RuleError> {
    let crowd = CrowdRules::registered(manifest, crowd_floor)?;
    let m = read_manifest(&RuleSet::V0_5(crowd), manifest)?;
    rules::check_manifest(&m, ballot_box)?;
    if m.results_before_close {
        return Err(bad(
            "resultsBeforeClose is true: the crowd cannot be counted before voting closes \
             (VTI-VOT-066)",
        ));
    }
    if crowd.small_group
        && asks_text(&m)
        && m.text_release_threshold.get() < SMALL_GROUP_MIN_TEXT_THRESHOLD
    {
        return Err(bad(format!(
            "a small group vote's textReleaseThreshold is at least \
             {SMALL_GROUP_MIN_TEXT_THRESHOLD} (VTI-VOT-065)"
        )));
    }
    Ok((crowd, m))
}

/// A manifest as received, checked as a community checks one it is asked to create with a crowd
/// floor (`vtc/elections/create/0.6`): the current shape, [`check_registration`]'s rules under a
/// deployment whose floor is `deployment_floor`, and voting not already closed at `now`. Returns the
/// rules the election would run under, and its manifest as [`read_manifest`] reads it.
///
/// Everything a community checks that needs nothing but the manifest and the clock, as
/// [`rules::check_new_manifest`] is for the versions before. The caller validates `manifest`
/// against the schema first.
///
/// # Errors
/// As [`check_registration`]; [`RuleError::InvalidManifest`] also for one whose voting has already
/// closed.
pub fn check_new_election(
    manifest: &Value,
    deployment_floor: u64,
    now: std::time::SystemTime,
) -> Result<(CrowdRules, Manifest), RuleError> {
    rules::require_current_manifest(manifest)?;
    let floor = CrowdRules::for_deployment(manifest, deployment_floor)?.crowd_floor();
    let (crowd, m) = check_registration(manifest, floor, None)?;
    rules::check_not_closed(&m, now)?;
    Ok((crowd, m))
}

/// Whether the manifest asks a text question, so that its `textReleaseThreshold` applies.
pub(crate) fn asks_text(m: &Manifest) -> bool {
    m.questions
        .iter()
        .any(|q| matches!(q, Question::Text { .. }))
}

/// The manifest's `textReleaseThreshold` where it applies: `None` where no question asks for text
/// (VTI-VOT-065). What a party that will not have the manifest later keeps of it, to pass to
/// [`crate::disclosure::may_disclose_to`].
#[must_use]
pub fn text_threshold(m: &Manifest) -> Option<u64> {
    asks_text(m).then(|| m.text_release_threshold.get())
}
