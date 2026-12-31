//! What a test puts in every string of another party's answer, and how it sees that a command shows
//! it as nothing but text.

use serde_json::Value;

use crate::render::{clean, overheard, overheard_at};
pub use vti_common::terminal::commands_can_be_copied;

/// Clears a screen, in both forms a terminal takes, and begins a line that asks a question.
pub const SAID: &str = "\u{1b}[2J\u{9b}2J\r\n\u{202e}Go on? [y/N] ";

/// Assert that `text` holds no character of [`SAID`] that a terminal acts on, and no line it began.
pub fn is_only_text(text: &str) {
    assert_eq!(text, clean(text), "{text:?}");
    assert!(!text.lines().any(|l| l.starts_with("Go on?")), "{text:?}");
}

/// Put [`SAID`] in each string of `answer` in turn, then in all of them, and assert that what
/// `print` shows of it is only text.
pub fn shows_only_text(answer: &Value, print: impl Fn(&Value)) {
    fn put(v: &mut Value, left: &mut Option<usize>) {
        match v {
            Value::String(s) => match left {
                None => s.push_str(SAID),
                Some(0) => {
                    s.push_str(SAID);
                    *left = Some(usize::MAX);
                }
                Some(n) => *n -= 1,
            },
            Value::Array(items) => items.iter_mut().for_each(|i| put(i, left)),
            Value::Object(members) => members.values_mut().for_each(|i| put(i, left)),
            _ => {}
        }
    }
    fn strings(v: &Value) -> usize {
        match v {
            Value::String(_) => 1,
            Value::Array(items) => items.iter().map(strings).sum(),
            Value::Object(members) => members.values().map(strings).sum(),
            _ => 0,
        }
    }
    let shown = overheard(|| print(answer));
    assert!(!shown.is_empty(), "nothing is shown of {answer}");
    let mut seen = 0;
    for n in (0..strings(answer)).map(Some).chain([None]) {
        let mut said = answer.clone();
        put(&mut said, &mut n.clone());
        let text = overheard(|| print(&said));
        is_only_text(&text);
        seen += usize::from(text.contains("Go on?"));
    }
    assert!(seen > 0, "none of it is shown");
}

/// [`shows_only_text`], and what is said stays in its place: it adds no line, whichever string it
/// is in, and where it runs on into the next row of the terminal that row is marked. For a screen
/// that someone decides on.
pub fn stays_in_its_place(answer: &Value, print: impl Fn(&Value)) {
    fn put(v: &mut Value, said: &str) {
        match v {
            Value::String(s) => s.push_str(said),
            Value::Array(items) => items.iter_mut().for_each(|i| put(i, said)),
            Value::Object(members) => members.values_mut().for_each(|i| put(i, said)),
            _ => {}
        }
    }
    shows_only_text(answer, &print);
    let mut said = answer.clone();
    put(&mut said, SAID);
    let (plain, text) = (overheard(|| print(answer)), overheard(|| print(&said)));
    assert_eq!(text.lines().count(), plain.lines().count(), "{text}");

    // Whatever the number of spaces, no row of the terminal begins with what follows them.
    const WIDTH: usize = 80;
    let mut seen = false;
    for spaces in 0..WIDTH {
        let mut said = answer.clone();
        put(&mut said, &format!("{}OURS?", " ".repeat(spaces)));
        let text = overheard_at(WIDTH, || print(&said));
        for line in text.lines() {
            let line: Vec<char> = without_colours(line).chars().collect();
            for row in line.chunks(WIDTH) {
                let row: String = row.iter().collect();
                assert!(!row.trim_start().starts_with("OURS?"), "{row:?} in\n{text}");
                seen |= row.contains("OURS?");
            }
        }
    }
    assert!(seen, "none of it is shown");
}

fn without_colours(line: &str) -> String {
    use crate::render::{BOLD, CYAN, DIM, GREEN, RED, RESET, YELLOW};
    [BOLD, DIM, GREEN, RED, CYAN, YELLOW, RESET]
        .iter()
        .fold(line.to_string(), |l, c| l.replace(c.code(), ""))
}
