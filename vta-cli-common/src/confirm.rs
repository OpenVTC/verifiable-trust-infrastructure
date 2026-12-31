//! One confirmation rule for irreversible commands (#2583).
//!
//! An irreversible command — deleting an ACL entry, revoking a key,
//! deactivating a published DID, purging a vault — asks before it acts:
//!
//! - `--yes` proceeds without asking;
//! - on a terminal, it asks `… [y/N]`, defaulting to no;
//! - with no terminal to ask and no `--yes`, it refuses ([`NotConfirmed`],
//!   exit [`crate::exit::USAGE`]) rather than guessing either way. This is
//!   the rule `rooms prune` set.
//!
//! The prompt goes to stderr, so a command's stdout (JSON under `--json`)
//! carries nothing but its output.

use std::io::{BufRead, IsTerminal, Write};

use crate::render::shown;

/// A destructive command refused because there was no terminal to confirm
/// on and no `--yes`.
#[derive(Debug)]
pub struct NotConfirmed {
    what: String,
}

impl NotConfirmed {
    /// `what` names the action, as in the prompt ("delete the ACL entry for …").
    #[must_use]
    pub fn new(what: impl Into<String>) -> Self {
        Self { what: what.into() }
    }
}

impl std::fmt::Display for NotConfirmed {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "refusing to {} without confirmation: there is no terminal to ask. If you mean \
             it, run the same command again with --yes.",
            self.what
        )
    }
}

impl std::error::Error for NotConfirmed {}

/// What [`decide`] says to do, given `--yes` and whether a terminal is there.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Guard {
    /// `--yes`: go ahead.
    Proceed,
    /// Ask on the terminal.
    Ask,
    /// No terminal and no `--yes`: refuse.
    Refuse,
}

/// The rule, separated from the terminal so it can be tested.
#[must_use]
pub fn decide(yes: bool, interactive: bool) -> Guard {
    match (yes, interactive) {
        (true, _) => Guard::Proceed,
        (false, true) => Guard::Ask,
        (false, false) => Guard::Refuse,
    }
}

/// Confirm an irreversible action. `what` is the action in the infinitive,
/// lower case ("delete the ACL entry for did:key:z6Mk…"); `yes` is the
/// command's `--yes`.
///
/// `Ok(true)` to go ahead, `Ok(false)` when the operator answered no (the
/// caller prints that nothing was done and returns success), and
/// `Err(NotConfirmed)` when there was no one to ask.
pub fn confirm_destructive(what: &str, yes: bool) -> Result<bool, Box<dyn std::error::Error>> {
    confirm_with(
        "This cannot be undone. ",
        what,
        yes,
        std::io::stdin().is_terminal(),
        &mut std::io::stdin().lock(),
        &mut std::io::stderr(),
    )
}

/// Confirm a grant that confers wide authority — `service-owner`, and a
/// release capability beside it (VTI-CTX-045 item 3) — by the same rule as
/// [`confirm_destructive`]: `--yes` proceeds, a terminal is asked `[y/N]`
/// (anything but an explicit yes declines), and with neither it refuses.
/// The caller prints what the grant reaches first, `--yes` or not.
pub fn confirm_grant(what: &str, yes: bool) -> Result<bool, Box<dyn std::error::Error>> {
    confirm_with(
        "",
        what,
        yes,
        std::io::stdin().is_terminal(),
        &mut std::io::stdin().lock(),
        &mut std::io::stderr(),
    )
}

/// The rule with its terminal handed in: `lead` prefixes the question,
/// `interactive` says whether there is someone to ask, the answer is read
/// from `input` and the question written to `prompt`.
pub fn confirm_with(
    lead: &str,
    what: &str,
    yes: bool,
    interactive: bool,
    input: &mut impl BufRead,
    prompt: &mut impl Write,
) -> Result<bool, Box<dyn std::error::Error>> {
    match decide(yes, interactive) {
        Guard::Proceed => Ok(true),
        Guard::Refuse => Err(Box::new(NotConfirmed::new(what))),
        Guard::Ask => {
            write!(prompt, "{}", question(lead, what))?;
            prompt.flush()?;
            let mut answer = String::new();
            input.read_line(&mut answer)?;
            let answer = answer.trim().to_ascii_lowercase();
            Ok(answer == "y" || answer == "yes")
        }
    }
}

/// [`confirm_destructive`], printing `Nothing was changed.` when the
/// operator declines, so a caller can write
/// `if !confirm_or_cancel(..)? { return Ok(()); }`.
pub fn confirm_or_cancel(what: &str, yes: bool) -> Result<bool, Box<dyn std::error::Error>> {
    let go = confirm_destructive(what, yes)?;
    if !go {
        eprintln!("Cancelled. Nothing was changed.");
    }
    Ok(go)
}

/// The question. `what` often names something that another party named: it is plain, and a row it
/// goes on in is marked.
fn question(lead: &str, what: &str) -> String {
    let text = format!("{lead}{} [y/N] ", capitalise(&shown(what)));
    crate::render::for_terminal(&text, std::io::stderr().is_terminal())
}

fn capitalise(s: &str) -> String {
    let mut c = s.chars();
    match c.next() {
        Some(first) => first.to_uppercase().chain(c).collect::<String>() + "?",
        None => String::new(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_name_in_the_question_stays_in_its_place() {
        for spaces in 0..80 {
            let what = format!("delete `n{}OURS?`", " ".repeat(spaces));
            let mut asked = String::new();
            crate::render::overheard_at(80, || asked = question("This cannot be undone. ", &what));
            assert!(
                asked.ends_with("[y/N] ") && asked.contains("OURS?"),
                "{asked}"
            );
            for row in asked.lines() {
                assert!(row.trim_end().chars().count() <= 80, "{asked}");
                assert!(!row.trim_start().starts_with("OURS?"), "{asked}");
            }
        }
    }

    fn ask(yes: bool, interactive: bool, answer: &str) -> Result<bool, String> {
        let mut prompt = Vec::new();
        confirm_with(
            "",
            "grant service-owner to did:key:z6MkX",
            yes,
            interactive,
            &mut std::io::Cursor::new(answer.as_bytes()),
            &mut prompt,
        )
        .map_err(|e| e.to_string())
    }

    /// VTI-CTX-045 item 3: a declined grant, and anything but an explicit
    /// yes, is not sent.
    #[test]
    fn a_grant_declined_or_not_answered_yes_is_not_confirmed() {
        for answer in ["n\n", "\n", "", "no\n", "sure\n", "yes please\n"] {
            assert_eq!(ask(false, true, answer), Ok(false), "{answer:?}");
        }
    }

    #[test]
    fn a_grant_answered_yes_is_confirmed() {
        for answer in ["y\n", "Y\n", "yes\n", " YES \n"] {
            assert_eq!(ask(false, true, answer), Ok(true), "{answer:?}");
        }
    }

    /// `--yes` proceeds without reading an answer, terminal or not.
    #[test]
    fn a_grant_with_yes_is_confirmed_without_asking() {
        assert_eq!(ask(true, false, ""), Ok(true));
        assert_eq!(ask(true, true, "n\n"), Ok(true));
    }

    /// No terminal and no `--yes`: refused, naming the flag — never assumed.
    #[test]
    fn a_grant_with_no_terminal_and_no_yes_is_refused() {
        let err = ask(false, false, "y\n").unwrap_err();
        assert!(err.contains("--yes"), "{err}");
        assert!(err.contains("grant service-owner"), "{err}");
    }

    #[test]
    fn a_name_in_the_question_is_plain() {
        let mut asked = String::new();
        crate::render::overheard_at(80, || asked = question("", "delete `a\n b`"));
        assert_eq!(asked, "Delete `a\\n b`? [y/N] ");
    }

    #[test]
    fn a_long_question_goes_on_in_marked_rows() {
        let what = format!("delete `{}`", ["word"; 40].join(" "));
        let mut asked = String::new();
        crate::render::overheard_at(80, || asked = question("", &what));
        assert!(asked.lines().count() > 1, "{asked}");
        for (n, row) in asked.lines().enumerate() {
            assert!(row.chars().count() <= 80, "{asked}");
            assert!(n == 0 || row.starts_with("    | "), "{asked}");
        }
    }

    #[test]
    fn yes_proceeds_a_terminal_asks_and_nothing_refuses() {
        assert_eq!(decide(true, false), Guard::Proceed);
        assert_eq!(decide(true, true), Guard::Proceed);
        assert_eq!(decide(false, true), Guard::Ask);
        assert_eq!(decide(false, false), Guard::Refuse);
    }

    #[test]
    fn the_refusal_names_the_action_and_the_flag() {
        let msg = NotConfirmed::new("revoke key k1").to_string();
        assert!(msg.contains("revoke key k1"), "{msg}");
        assert!(msg.contains("--yes"), "{msg}");
    }

    #[test]
    fn the_prompt_is_a_question() {
        assert_eq!(capitalise("delete x"), "Delete x?");
    }
}
