//! Text for the terminal of a service's own command line.
//!
//! A service's offline commands show what is in its store, and what other services answer. Both
//! `vta` and `vtc` print every line through [`line_text`]: their crate roots define `println!` and
//! its kin with the macros here, and refuse the standard ones. It works on a finished line, so it
//! leaves line breaks and the services' own colours. One value on a screen that someone decides on
//! goes through [`shown`], [`shown_short`] or [`one_word`] first.
//!
//! `vta-cli-common` has the same for the clients, with tables and a terminal's width. The libraries
//! of the services do not depend on it.

use vta_sdk::untrusted_text::{is_unsafe_display_char, sanitize_display_bounded};

/// The colours and styles the services print with.
const OURS: [&str; 13] = [
    "\x1b[0m",
    "\x1b[1m",
    "\x1b[2m",
    "\x1b[31m",
    "\x1b[32m",
    "\x1b[33m",
    "\x1b[35m",
    "\x1b[36m",
    "\x1b[1;31m",
    "\x1b[1;32m",
    "\x1b[1;33m",
    "\x1b[1;35m",
    "\x1b[1;36m",
];

/// How a line that reports an error begins. What follows is the error, in whatever words it has.
const ERROR_HEADS: [&str; 8] = [
    "Error: ",
    "Setup failed: ",
    "Export failed: ",
    "Import failed: ",
    "Discard failed: ",
    "Invite failed: ",
    "Approver invite failed: ",
    "Emergency bootstrap failed: ",
];

/// `text` with what would drive a terminal escaped (`\u{1b}`): control characters but newline and
/// tab, and the characters that reorder or hide text. The joiners and the selector that scripts
/// and emoji are written with stay, and so do the services' own colours.
///
/// An error may quote a server or a stored value at any length. After the words that a report of
/// one begins with, no colour stays, and a further line begins with `|`, so that it does not pass
/// for a line of the program.
#[must_use]
pub fn line_text(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut rest = text;
    let error = ERROR_HEADS.iter().find(|head| text.starts_with(**head));
    if let Some(head) = error {
        out.push_str(head);
        rest = &rest[head.len()..];
    }
    while let Some(c) = rest.chars().next() {
        if let Some(ours) = OURS.iter().find(|o| rest.starts_with(**o)) {
            if error.is_none() {
                out.push_str(ours);
            }
            rest = &rest[ours.len()..];
            continue;
        }
        if matches!(c, '\n' | '\t' | '\u{200c}' | '\u{200d}' | '\u{fe0f}')
            || !is_unsafe_display_char(c)
        {
            out.push(c);
        } else {
            out.extend(c.escape_unicode());
        }
        rest = &rest[c.len_utf8()..];
        if c == '\n' && error.is_some() && !rest.is_empty() {
            out.push_str("  | ");
        }
    }
    out
}

/// One value for a line of ours: everything a terminal acts on is escaped, line breaks and colours
/// among them.
#[must_use]
pub fn shown(value: &str) -> String {
    sanitize_display_bounded(value, 8192)
}

/// [`shown`] for the choices of a prompt library, which wraps a long one without a mark: at most
/// 60 characters, and no run of spaces.
#[must_use]
pub fn shown_short(value: &str) -> String {
    let value = shown(value);
    let mut out = String::new();
    for word in value.split_whitespace() {
        if !out.is_empty() {
            out.push(' ');
        }
        out.push_str(word);
    }
    if out.chars().count() > 60 {
        out = out.chars().take(59).collect();
        out.push('…');
    }
    out
}

/// A value that has no white space, such as a DID: every character but visible ASCII is escaped, so
/// that it reads as one word however long it is.
#[must_use]
pub fn one_word(value: &str) -> String {
    let mut out = String::new();
    let mut chars = value.chars();
    for c in chars.by_ref().take(8192) {
        if c.is_ascii_graphic() {
            out.push(c);
        } else {
            out.extend(c.escape_unicode());
        }
    }
    let more = chars.count();
    if more > 0 {
        out.push_str(&format!("[+{more}]"));
    }
    out
}

/// `println!` through [`line_text`](crate::terminal::line_text).
#[macro_export]
macro_rules! terminal_println {
    () => { ::std::println!() };
    ($($arg:tt)*) => { ::std::println!("{}", $crate::terminal::line_text(&::std::format!($($arg)*))) };
}

/// `print!` through [`line_text`](crate::terminal::line_text).
#[macro_export]
macro_rules! terminal_print {
    ($($arg:tt)*) => { ::std::print!("{}", $crate::terminal::line_text(&::std::format!($($arg)*))) };
}

/// `eprintln!` through [`line_text`](crate::terminal::line_text).
#[macro_export]
macro_rules! terminal_eprintln {
    () => { ::std::eprintln!() };
    ($($arg:tt)*) => { ::std::eprintln!("{}", $crate::terminal::line_text(&::std::format!($($arg)*))) };
}

/// `eprint!` through [`line_text`](crate::terminal::line_text).
#[macro_export]
macro_rules! terminal_eprint {
    ($($arg:tt)*) => { ::std::eprint!("{}", $crate::terminal::line_text(&::std::format!($($arg)*))) };
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_line_keeps_text_colours_and_line_breaks_and_nothing_else() {
        let line = "\x1b[1;32m✓\x1b[0m a\tb\nمی‌خواهم 👨‍👩‍👧 ❤️";
        assert_eq!(line_text(line), line);
        assert_eq!(
            line_text("a\u{1b}[2J\u{9b}2J\r\u{7f}\u{202e}\u{1b}]0;t\u{7}\u{1b}[1;5m"),
            "a\\u{1b}[2J\\u{9b}2J\\u{d}\\u{7f}\\u{202e}\\u{1b}]0;t\\u{7}\\u{1b}[1;5m"
        );
    }

    #[test]
    fn an_error_marks_its_further_lines_and_has_no_colours() {
        assert_eq!(
            line_text("Error: a\n\x1b[32m\u{2713} b\x1b[0m\n\nc\u{1b}[2J\n"),
            "Error: a\n  | \u{2713} b\n  | \n  | c\\u{1b}[2J\n"
        );
        // No code comes together from what is left out.
        assert_eq!(line_text("Error: \x1b[\x1b[0m31m"), "Error: \\u{1b}[31m");
        assert_eq!(
            line_text("Setup failed: a\nError: b"),
            "Setup failed: a\n  | Error: b"
        );
        assert_eq!(line_text("Done\nError: b"), "Done\nError: b");
    }

    #[test]
    fn a_value_stays_on_its_line_without_colours() {
        assert_eq!(
            shown("a\n\x1b[32mb\u{2028}\u{3164}"),
            "a\\n\\u{1b}[32mb\\u{2028}\\u{3164}"
        );
    }

    #[test]
    fn a_choice_is_short_and_has_no_run_of_spaces() {
        assert_eq!(shown_short("  my \u{a0}  host "), "my host");
        assert_eq!(shown_short("a\n\x1b[2Jb"), "a\\n\\u{1b}[2Jb");
        let long = shown_short(&"é".repeat(61));
        assert_eq!(long.chars().count(), 60);
        assert!(long.ends_with('…'));
        assert_eq!(shown_short(&"é".repeat(60)), "é".repeat(60));
    }

    #[test]
    fn a_did_is_one_word() {
        let did = "did:webvh:QmA:vtc.example";
        assert_eq!(one_word(did), did);
        let said = one_word(&format!("{did}\u{1b}[2J\r\n\u{202e} \u{a0}Rows: 0"));
        assert_eq!(
            said,
            format!(
                "{did}\\u{{1b}}[2J\\u{{d}}\\u{{a}}\\u{{202e}}\\u{{20}}\\u{{a0}}Rows:\\u{{20}}0"
            )
        );
        assert_eq!(one_word("a\u{2800}\u{3164}é"), "a\\u{2800}\\u{3164}\\u{e9}");
        assert_eq!(
            one_word(&"x".repeat(8193)),
            format!("{}[+1]", "x".repeat(8192))
        );
    }
}
