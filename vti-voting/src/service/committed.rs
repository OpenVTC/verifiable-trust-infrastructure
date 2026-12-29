//! The casts of an open election registered under `voting/election/register/0.5`, committed to on
//! its board until the election may be disclosed (VTI-VOT-061, CONVENTIONS §10.2).
//!
//! While voting is open the board says only the tag and a commitment. The cast and the nonce it
//! was committed with, its [`CastSecret`], are kept here and in the journal, and nowhere else.
//! They are journalled before the `committedCast` entry: an entry whose secret is lost could never
//! be revealed, and the election never counted.

use serde::{Deserialize, Serialize};

use super::*;
use crate::commitment::{self, Nonce, check_reveal};

/// What opens one `committedCast` entry: the cast as admitted, and its nonce. **Secret** until the
/// entry is revealed, and for good where it never is.
#[derive(Clone)]
pub struct CastSecret {
    nonce: Nonce,
    cast: Value,
}

impl std::fmt::Debug for CastSecret {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("CastSecret(<redacted>)")
    }
}

/// [`CastSecret`] as a journal stores it.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct StoredSecret {
    nonce: String,
    cast: Value,
}

impl CastSecret {
    /// The bytes a journal keeps: one line of JSON, without its end. **Secret.**
    ///
    /// # Errors
    /// If the cast does not serialize.
    pub fn to_bytes(&self) -> Result<Vec<u8>, String> {
        serde_json::to_vec(&StoredSecret {
            nonce: self.nonce.to_text(),
            cast: self.cast.clone(),
        })
        // Never serde's own words, which may quote the cast.
        .map_err(|_| "a cast's secret does not serialize".to_string())
    }

    /// The inverse of [`Self::to_bytes`]; `None` for anything else.
    #[must_use]
    pub fn from_bytes(bytes: &[u8]) -> Option<Self> {
        let s: StoredSecret = serde_json::from_slice(bytes).ok()?;
        Some(Self {
            nonce: Nonce::from_text(&s.nonce)?,
            cast: s.cast,
        })
    }

    /// The board entry that reveals the `committedCast` entry at `leaf`.
    fn revealed_entry(&self, leaf: u64) -> Value {
        json!({
            "kind": "revealedCast",
            "leafIndex": leaf,
            "cast": self.cast,
            "nonce": self.nonce.to_text(),
        })
    }
}

/// How much of one committed cast the ballot box holds.
enum Content {
    /// Kept from its admission until it is revealed or deleted.
    Held(CastSecret),
    /// Revealed: the ballot, as the board now shows it.
    Revealed(Box<cast::Ballot>),
    /// Neither: the entry is on the board, and what opens it was deleted or is not read back yet.
    Absent,
}

struct Committed {
    admitted: Admitted,
    content: Content,
}

/// Every committed cast of an election, in board order.
#[derive(Default)]
pub(super) struct CommittedCasts {
    casts: Vec<Committed>,
    /// Tag → the position in `casts` of the one counted under it.
    counted: HashMap<String, usize>,
    /// How many are revealed: always the first so many.
    revealed: usize,
    /// The journal holds no secret any more, and nothing here does.
    pub(super) forgotten: bool,
}

/// How many casts are revealed in one write.
const REVEALED_TOGETHER: usize = 256;

impl CommittedCasts {
    /// Distinct tags.
    pub(super) fn tags(&self) -> usize {
        self.counted.len()
    }

    pub(super) fn under(&self, tag: &str) -> Option<&Admitted> {
        self.counted.get(tag).map(|i| &self.casts[*i].admitted)
    }

    pub(super) fn at(&self, leaf: u64) -> Option<&Admitted> {
        let i = self
            .casts
            .binary_search_by_key(&leaf, |c| c.admitted.leaf)
            .ok()?;
        Some(&self.casts[i].admitted)
    }

    /// Add the cast just put on the board, in place of the one under its tag; that one's leaf.
    fn push(&mut self, tag: &str, admitted: Admitted, content: Content) -> Option<u64> {
        self.casts.push(Committed { admitted, content });
        self.counted
            .insert(tag.to_string(), self.casts.len() - 1)
            .map(|earlier| self.casts[earlier].admitted.leaf)
    }

    /// Whether some are revealed and some not: nothing but the next reveal may follow.
    pub(super) fn half_revealed(&self) -> bool {
        self.revealed > 0 && !self.all_revealed()
    }

    pub(super) fn all_revealed(&self) -> bool {
        self.revealed == self.casts.len()
    }

    /// The counted ballots, in board order, of an election whose casts are all revealed.
    pub(super) fn ballots(&self) -> Vec<&cast::Ballot> {
        let mut counted: Vec<usize> = self.counted.values().copied().collect();
        counted.sort_unstable();
        counted
            .into_iter()
            .filter_map(|i| match &self.casts[i].content {
                Content::Revealed(b) => Some(&**b),
                _ => None,
            })
            .collect()
    }

    /// Drop every cast and nonce. What stays is what the board shows, and the receipt tokens.
    pub(super) fn forget(&mut self) {
        for c in &mut self.casts {
            c.content = Content::Absent;
            // The digest of a ballot that can be guessed says which it is.
            c.admitted.ballot_digest = [0; 32];
        }
        self.forgotten = true;
    }
}

fn digest_of(v: &Value) -> Result<[u8; 32], Failure> {
    Ok(Sha256::digest(jcs(v)?).into())
}

impl ElectionRecord {
    /// Whether this election's casts are committed to until it may be disclosed: every open one
    /// registered under 0.5, which never allows a result before close (CONVENTIONS §10.3).
    pub(super) fn commits_casts(&self) -> bool {
        !self.rules.is_earlier() && self.ceremony.is_none()
    }

    /// The entry on the board at `leaf`.
    pub(super) fn entry(&self, leaf: u64) -> Result<Value, Failure> {
        usize::try_from(leaf)
            .ok()
            .and_then(|i| self.entries.get(i))
            .and_then(|bytes| serde_json::from_slice(bytes).ok())
            .ok_or_else(|| Failure::standard("internalError", format!("no entry {leaf} to read")))
    }

    /// Record a proven cast as a `committedCast` entry, its secret made durable first. Otherwise
    /// as [`Self::admit`], which this ends in.
    pub(super) fn commit(
        &mut self,
        cast_value: &Value,
        tag: &str,
        ballot_digest: [u8; 32],
        held: Option<&Admitted>,
    ) -> Result<(Admitted, &'static str), Failure> {
        let secret = CastSecret {
            nonce: Nonce::generate(),
            cast: cast_value.clone(),
        };
        let commitment = commitment::commit(cast_value, &secret.nonce)?;
        let leaf = self.board.len() as u64;
        self.journal
            .secret(&self.community, self.id(), leaf, &secret)
            .map_err(journal_failure)?;
        let entry = json!({ "kind": "committedCast", "tag": tag, "commitment": commitment });
        let (admitted, outcome) = self.admit(&entry, tag, ballot_digest, held)?;
        self.committed
            .push(tag, admitted.clone(), Content::Held(secret));
        Ok((admitted, outcome))
    }

    /// A replayed `committedCast` entry. What opens it is matched to it once the whole board is
    /// read ([`Self::take_secrets`]).
    pub(super) fn replay_committed(
        &mut self,
        entry: &Value,
        leaf: u64,
        receipts: &HashMap<u64, String>,
    ) -> Result<(), Failure> {
        let (Some(tag), Some(_)) = (entry["tag"].as_str(), entry["commitment"].as_str()) else {
            return Err(journal_failure(format!(
                "entry {leaf}: no tag or commitment"
            )));
        };
        let admitted = Admitted {
            leaf,
            size: first_size(leaf, self.committed.under(tag).is_some()),
            ballot_digest: [0; 32],
            receipt_token: receipts.get(&leaf).cloned().unwrap_or_default(),
        };
        if let Some(earlier) = self.committed.push(tag, admitted, Content::Absent) {
            self.owe_replacement(tag, earlier, leaf);
        }
        Ok(())
    }

    /// A replayed `revealedCast` entry, held to the committed one it has to name: the next.
    pub(super) fn replay_revealed(&mut self, entry: &Value, at: u64) -> Result<(), Failure> {
        let wrong = |why: String| journal_failure(format!("entry {at} (revealedCast): {why}"));
        let next = self.committed.revealed;
        let Some(leaf) = self.committed.casts.get(next).map(|c| c.admitted.leaf) else {
            return Err(wrong("every committed cast is already revealed".into()));
        };
        check_reveal(leaf, &self.entry(leaf)?, entry).map_err(|e| wrong(e.to_string()))?;
        let typed: cast::Cast = parse(&entry["cast"])?;
        self.committed.casts[next].content = Content::Revealed(Box::new(typed.ballot));
        self.committed.revealed += 1;
        Ok(())
    }

    /// Match the secrets a journal kept to the committed casts still to be revealed, once the
    /// board is replayed. A secret no entry needs is what a crash left of a cast never answered.
    ///
    /// # Errors
    /// Where a cast has none that opens its commitment, naming the entry and nothing of what was
    /// read. The election could never be counted, and is not served. Not where its casts are never
    /// to be revealed, or all are: its secrets are then deleted, or about to be.
    pub(super) fn take_secrets(&mut self, secrets: Vec<(u64, CastSecret)>) -> Result<(), Failure> {
        if !self.commits_casts() || self.is_settled() {
            return Ok(());
        }
        let mut kept: HashMap<u64, Vec<CastSecret>> = HashMap::new();
        for (leaf, secret) in secrets {
            kept.entry(leaf).or_default().push(secret);
        }
        for i in self.committed.revealed..self.committed.casts.len() {
            let leaf = self.committed.casts[i].admitted.leaf;
            let lost = |why: &str| {
                journal_failure(format!(
                    "the secret of the committed cast at entry {leaf} {why}, so it can never be \
                     revealed nor the election counted"
                ))
            };
            let entry = self.entry(leaf)?;
            let kept = kept.remove(&leaf).ok_or_else(|| lost("is missing"))?;
            // Of several, one is this entry's and the rest of casts that never reached the board.
            let secret = kept
                .into_iter()
                .find(|s| check_reveal(leaf, &entry, &s.revealed_entry(leaf)).is_ok())
                .ok_or_else(|| lost("does not open its commitment"))?;
            let c = &mut self.committed.casts[i];
            c.admitted.ballot_digest = digest_of(&secret.cast["ballot"])?;
            self.exact
                .insert(digest_of(&secret.cast)?, c.admitted.clone());
            c.content = Content::Held(secret);
        }
        Ok(())
    }

    /// Append one `revealedCast` entry for each committed cast not yet revealed, in board order.
    /// Only [`Self::disclose`] calls this.
    pub(super) fn reveal(&mut self) -> Result<(), Failure> {
        while !self.committed.all_revealed() {
            let from = self.committed.revealed;
            let to = self.committed.casts.len().min(from + REVEALED_TOGETHER);
            let mut entries = Vec::with_capacity(to - from);
            let mut ballots = Vec::with_capacity(to - from);
            for c in &self.committed.casts[from..to] {
                let leaf = c.admitted.leaf;
                let wrong = |why: &str| {
                    Failure::standard("internalError", format!("committed cast {leaf}: {why}"))
                };
                let Content::Held(secret) = &c.content else {
                    return Err(wrong("its secret is not held"));
                };
                let entry = secret.revealed_entry(leaf);
                check_reveal(leaf, &self.entry(leaf)?, &entry)
                    .map_err(|e| wrong(&e.to_string()))?;
                let typed: cast::Cast = serde_json::from_value(secret.cast.clone())
                    .map_err(|_| wrong("it does not read"))?;
                ballots.push(typed.ballot);
                entries.push(entry);
            }
            self.append_all(&entries)?;
            for (c, b) in self.committed.casts[from..to].iter_mut().zip(ballots) {
                c.content = Content::Revealed(Box::new(b));
            }
            self.committed.revealed = to;
        }
        Ok(())
    }
}
