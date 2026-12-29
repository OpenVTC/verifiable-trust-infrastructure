//! What a test puts in every string of another party's answer, and how it sees that a command shows
//! it as nothing but text.

use serde_json::Value;

use crate::render::{clean, overheard};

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
