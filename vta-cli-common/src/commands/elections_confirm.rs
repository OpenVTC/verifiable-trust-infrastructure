//! What a voter confirms before `pnm elections vote` takes a ticket or sends anything: that the
//! election shown is the one they mean, and that the answers, by their labels, are theirs.

// What another party wrote reaches the terminal through `tell!` and `tell_err!` alone.
#![deny(clippy::print_stdout, clippy::print_stderr)]

use std::io::{IsTerminal as _, Write as _};

use serde_json::{Value, json};
use vtc_client::election_disclosure::{plain, plain_json};

use super::elections::{CliResult, key, wording};
use crate::render::is_json_output;
use crate::tell_err;

/// Puts a question to the voter and returns what they typed.
pub type Ask<'a> = Box<dyn FnMut(&str) -> std::io::Result<String> + 'a>;

/// How a voter confirms one `vote`: the manifest digest they name, and who is asked.
pub struct VoteConfirmation<'a> {
    digest: Option<&'a str>,
    yes: bool,
    ask: Option<Ask<'a>>,
}

impl<'a> VoteConfirmation<'a> {
    /// From `--yes` and `--manifest-digest`: the voter is asked where stdin and stderr, on which
    /// the question is put, are terminals and the output is not JSON.
    #[must_use]
    pub fn from_flags(yes: bool, digest: Option<&'a str>) -> Self {
        let terminal =
            std::io::stdin().is_terminal() && std::io::stderr().is_terminal() && !is_json_output();
        let ask = terminal.then(|| Box::new(read_line) as Ask<'a>);
        Self::new(yes, digest, ask)
    }

    /// `ask` is `None` where there is nobody to ask.
    #[must_use]
    pub fn new(yes: bool, digest: Option<&'a str>, ask: Option<Ask<'a>>) -> Self {
        Self { digest, yes, ask }
    }

    /// Whether there is any confirmation to be had: somebody to ask, or a digest named by whoever
    /// read the election before. `--yes` skips the question and does not say which election, so it
    /// takes a digest wherever it is given.
    ///
    /// # Errors
    /// That there is neither, and how to name one: nothing is read or sent.
    pub(super) fn can_be_had(&self) -> CliResult {
        let why = match (self.digest, &self.ask, self.yes) {
            (Some(_), ..) | (None, Some(_), false) => return Ok(()),
            (None, Some(_), true) => "--yes leaves the question out",
            (None, None, _) => {
                "nobody can be asked to confirm this vote here (stdin or stderr is no terminal, or \
                 the output is JSON)"
            }
        };
        Err(format!(
            "{why}, so the vote needs the election's manifest digest. Read the election with \
             `pnm elections show <id>`, and add --manifest-digest with the digest it prints \
             (`manifestDigest` with --json). Nothing was sent"
        )
        .into())
    }

    /// Hold the election shown to the digest the voter named, if they named one.
    ///
    /// # Errors
    /// That its digest is another: nothing is asked of the VTA or sent.
    pub(super) fn holds_to(&self, shown: &Value) -> CliResult {
        match self.digest {
            Some(named) if shown["manifestDigest"] != named => Err(format!(
                "the community now shows this election with the manifest digest {}, not {named}: \
                 what it asks, or how it is run, is not what you named. No ticket was taken and \
                 nothing was sent. Read it again with `pnm elections show`",
                plain(shown["manifestDigest"].as_str().unwrap_or_default())
            )
            .into()),
            _ => Ok(()),
        }
    }

    /// Show the voter their answers, by the wording of the election as `shown`, and go on only if
    /// they say yes. With `--yes`, or a digest named where there is nobody to ask, it goes on.
    ///
    /// # Errors
    /// That they did not say yes, or that `ballot` cannot be shown as answers to the election.
    pub(super) fn confirm(&mut self, shown: &Value, ballot: &Value) -> CliResult {
        self.can_be_had()?;
        let Some(ask) = self.ask.as_mut().filter(|_| !self.yes) else {
            return Ok(());
        };
        let shown = &plain_json(shown);
        let m = &shown["manifest"];
        tell_err!(
            "\nYour answers in {} (manifest digest {}):",
            brief(&wording(m, "title")),
            plain(shown["manifestDigest"].as_str().unwrap_or_default())
        );
        for line in answer_lines(m, ballot)? {
            tell_err!("{line}");
        }
        let typed = ask("Go on with these answers? [y/N] ")?;
        if matches!(typed.trim().to_ascii_lowercase().as_str(), "y" | "yes") {
            return Ok(());
        }
        Err("not confirmed: no ticket was taken and nothing was sent".into())
    }
}

fn read_line(prompt: &str) -> std::io::Result<String> {
    let mut err = std::io::stderr();
    write!(err, "{prompt}")?;
    err.flush()?;
    let mut line = String::new();
    std::io::stdin().read_line(&mut line)?;
    Ok(line)
}

/// The most characters of one wording the confirmation repeats.
const BRIEF: usize = 200;

/// `text`, or its beginning and its end where it is long, saying what is left out: so many words
/// would push the answers off the screen, and they stand above in full.
fn brief(text: &str) -> String {
    let all: Vec<char> = text.chars().collect();
    if all.len() <= BRIEF {
        return text.to_string();
    }
    let (from, to) = (BRIEF * 3 / 4, all.len() - BRIEF / 4);
    format!(
        "{} [shortened: {} characters left out here, shown in full above] {}",
        all[..from].iter().collect::<String>().trim_end(),
        to - from,
        all[to..].iter().collect::<String>().trim_start()
    )
}

/// `ballot` as its voter reads it: each question's wording, and what is answered by its label.
fn answer_lines(manifest: &Value, ballot: &Value) -> Result<Vec<String>, String> {
    let questions = manifest["questions"].as_array();
    let questions = questions.map(Vec::as_slice).unwrap_or_default();
    let answers = ballot["answers"].as_array();
    let answers = answers
        .filter(|a| !a.is_empty())
        .ok_or("the ballot holds no answers")?;
    let mut lines = Vec::new();
    for a in answers {
        let q = questions
            .iter()
            .find(|q| q["key"].is_string() && q["key"] == a["question"])
            .ok_or_else(|| {
                let asked = plain(a["question"].as_str().unwrap_or_default());
                format!("the election asks no question {asked}")
            })?;
        lines.push(format!(
            "  {}  (question {})",
            brief(&wording(q, "text")),
            key(q)
        ));
        let label = |of: &Value| {
            q["options"]
                .as_array()
                .into_iter()
                .flatten()
                .find(|o| o["key"].is_string() && o["key"] == *of)
                .map(|o| {
                    format!(
                        "-> {}  ({}={})",
                        brief(&wording(o, "label")),
                        key(q),
                        key(o)
                    )
                })
                .ok_or_else(|| {
                    let named = plain(of.as_str().unwrap_or_default());
                    format!("question {} has no option {named}", key(q))
                })
        };
        // Exactly one member beside `question` (the ballot's schema).
        let mut given = a
            .as_object()
            .into_iter()
            .flatten()
            .filter(|(k, _)| *k != "question");
        match (given.next(), given.next()) {
            (Some((kind, Value::Array(keys))), None) if kind == "choice" || kind == "ranking" => {
                if keys.is_empty() {
                    lines.push("    none of the options".into());
                }
                for (n, o) in keys.iter().enumerate() {
                    let place = if kind == "ranking" {
                        format!("{}. ", n + 1)
                    } else {
                        String::new()
                    };
                    lines.push(format!("    {place}{}", label(o)?));
                }
            }
            (Some((kind, Value::Object(scores))), None) if kind == "scores" => {
                for (o, score) in scores {
                    lines.push(format!("    {score} {}", label(&json!(o))?));
                }
            }
            (Some((kind, Value::String(text))), None) if kind == "text" => {
                lines.push(format!("    \"{}\"", brief(&plain(text))));
            }
            (Some((kind, Value::Bool(true))), None) if kind == "abstain" => {
                lines.push("    left unanswered".into());
            }
            _ => {
                return Err(format!(
                    "the ballot's answer to question {} cannot be read",
                    key(q)
                ));
            }
        }
    }
    Ok(lines)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn shown(yes: &str) -> Value {
        json!({ "manifestDigest": "zNow", "manifest": { "title": "AGM", "questions": [
            { "key": "carry", "type": "choice", "text": "Carry it?",
              "options": [{ "key": "yes", "label": yes }, { "key": "no" }] },
            { "key": "order", "type": "ranking", "text": "Order",
              "options": [{ "key": "a", "label": "Ann" }, { "key": "b", "label": "Bo" }] },
            { "key": "why", "type": "text", "text": "Why?" },
        ] } })
    }

    fn ballot() -> Value {
        json!({ "answers": [{ "question": "carry", "choice": ["yes"] }] })
    }

    /// The voter reads the label their answer stands for, and only a yes goes on.
    #[test]
    fn vti_vot_090_the_answers_are_confirmed_by_their_labels() {
        let lines = answer_lines(&shown("No,\u{a0} \n reject it")["manifest"], &ballot()).unwrap();
        assert_eq!(lines[0], "  Carry it?  (question carry)");
        assert_eq!(lines[1], "    -> No, reject it  (carry=yes)");
        for (typed, goes) in [
            ("y\n", true),
            ("YES", true),
            ("", false),
            ("n", false),
            ("yess", false),
        ] {
            let ask: Ask = Box::new(move |_| Ok(typed.to_string()));
            let mut by = VoteConfirmation::new(false, None, Some(ask));
            assert_eq!(
                by.confirm(&shown("Yes"), &ballot()).is_ok(),
                goes,
                "{typed:?}"
            );
        }
        // --yes goes on without a question, and then only with a digest: at a terminal too.
        let never =
            || Some(Box::new(|_: &str| -> std::io::Result<String> { panic!("asked") }) as Ask);
        let mut by = VoteConfirmation::new(true, Some("zNow"), never());
        by.confirm(&shown("Yes"), &ballot()).unwrap();
        let mut by = VoteConfirmation::new(true, None, never());
        let e = by.can_be_had().unwrap_err().to_string();
        assert!(
            e.contains("--yes") && e.contains("--manifest-digest"),
            "{e}"
        );
        assert!(by.confirm(&shown("Yes"), &ballot()).is_err());
    }

    /// A long wording leaves the answers in sight, keeps its end, and says it is shortened.
    #[test]
    fn a_long_wording_is_shortened_and_says_so() {
        let long = format!("Yes {}, but not now", "and more ".repeat(500));
        let lines = answer_lines(&shown(&long)["manifest"], &ballot()).unwrap();
        assert!(lines[1].len() < 2 * BRIEF, "{}", lines[1]);
        for part in [
            "-> Yes and more",
            "shortened: ",
            "but not now",
            "(carry=yes)",
        ] {
            assert!(lines[1].contains(part), "{}", lines[1]);
        }
        let ends = "x".repeat(BRIEF);
        assert_eq!(brief(&ends), ends);
    }

    /// Whatever the election says, the question is put after lines that are only text.
    #[test]
    fn no_string_of_an_election_reaches_the_question_as_more_than_text() {
        let confirm = |shown: &Value| {
            let ask: Ask = Box::new(|_| Ok("y".into()));
            let b = json!({ "answers": [{ "question": shown["manifest"]["questions"][0]["key"],
                "choice": [shown["manifest"]["questions"][0]["options"][0]["key"]] }] });
            let _ = VoteConfirmation::new(false, None, Some(ask)).confirm(shown, &b);
        };
        crate::test_support::shows_only_text(&shown("Yes"), confirm);
    }

    /// Where nobody can be asked, only a digest named goes on: --yes does not stand for one.
    #[test]
    fn vti_vot_011_a_script_names_the_election_it_votes_in() {
        for yes in [false, true] {
            let mut by = VoteConfirmation::new(yes, None, None);
            let e = by.can_be_had().unwrap_err().to_string();
            assert!(
                e.contains("--manifest-digest") && e.contains("elections show"),
                "{e}"
            );
            assert!(by.confirm(&shown("Yes"), &ballot()).is_err());
            let mut by = VoteConfirmation::new(yes, Some("zNow"), None);
            by.can_be_had().unwrap();
            by.confirm(&shown("Yes"), &ballot()).unwrap();
        }
    }

    #[test]
    fn every_kind_of_answer_is_shown_and_none_is_passed_over() {
        let m = &shown("Yes")["manifest"];
        let all = json!({ "answers": [
            { "question": "order", "ranking": ["b", "a"] },
            { "question": "why", "text": "Because\u{1b}[2J" },
            { "question": "carry", "abstain": true },
            { "question": "order", "scores": { "a": 3 } },
        ] });
        let lines = answer_lines(m, &all).unwrap().join("\n");
        for part in [
            "1. -> Bo  (order=b)",
            "2. -> Ann  (order=a)",
            "\"Because[2J\"",
            "left unanswered",
            "3 -> Ann",
        ] {
            assert!(lines.contains(part), "{lines}");
        }
        for (a, why) in [
            (
                json!({ "question": "carry", "choice": ["maybe"] }),
                "no option maybe",
            ),
            (
                json!({ "question": "other", "choice": ["yes"] }),
                "no question other",
            ),
            (
                json!({ "question": "carry", "choice": ["yes"], "text": "x" }),
                "cannot be read",
            ),
            (json!({ "question": "carry" }), "cannot be read"),
        ] {
            let e = answer_lines(m, &json!({ "answers": [a] })).unwrap_err();
            assert!(e.contains(why), "{e}");
        }
        assert!(answer_lines(m, &json!({})).is_err());
    }

    /// VTI-VOT-011: a digest named is the one shown, or nothing goes on.
    #[test]
    fn vti_vot_011_another_digest_than_the_one_named_is_refused() {
        let by = |d| VoteConfirmation::new(true, d, None);
        by(None).holds_to(&shown("Yes")).unwrap();
        by(Some("zNow")).holds_to(&shown("Yes")).unwrap();
        let e = by(Some("zThen")).holds_to(&shown("Yes")).unwrap_err();
        assert!(e.to_string().contains("nothing was sent"), "{e}");
    }
}
