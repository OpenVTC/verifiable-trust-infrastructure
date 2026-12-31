//! Every line this crate prints may hold what is in the store or what another service wrote, so
//! the four print macros go through [`line_text`] in the whole crate. This module stands before the
//! others at both roots, `lib.rs` and `main.rs`, which is what puts the macros in scope there.
//! Output that is data goes through `::std`.

use vta_sdk::untrusted_text::is_unsafe_display_char;

#[allow(unused_macros)]
macro_rules! println {
    () => { ::std::println!() };
    ($($arg:tt)*) => { ::std::println!("{}", $crate::print_macros::line_text(&::std::format!($($arg)*))) };
}
#[allow(unused_macros)]
macro_rules! print {
    ($($arg:tt)*) => { ::std::print!("{}", $crate::print_macros::line_text(&::std::format!($($arg)*))) };
}
#[allow(unused_macros)]
macro_rules! eprintln {
    () => { ::std::eprintln!() };
    ($($arg:tt)*) => { ::std::eprintln!("{}", $crate::print_macros::line_text(&::std::format!($($arg)*))) };
}
#[allow(unused_macros)]
macro_rules! eprint {
    ($($arg:tt)*) => { ::std::eprint!("{}", $crate::print_macros::line_text(&::std::format!($($arg)*))) };
}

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
#[allow(dead_code)] // The library may print nothing without the CLI features.
pub(crate) fn line_text(text: &str) -> String {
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

/// A value for the choices of a prompt library, which wraps a long one without a mark: on one line, at most
/// 60 characters, and no run of spaces.
#[must_use]
#[allow(dead_code)] // Used by the library alone.
pub(crate) fn shown_short(value: &str) -> String {
    let value = vta_sdk::untrusted_text::sanitize_display_bounded(value, 8192);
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
    fn a_choice_is_short_and_has_no_run_of_spaces() {
        assert_eq!(shown_short("  my \u{a0}  host "), "my host");
        assert_eq!(shown_short("a\n\x1b[2Jb"), "a\\n\\u{1b}[2Jb");
        let long = shown_short(&"é".repeat(61));
        assert_eq!(long.chars().count(), 60);
        assert!(long.ends_with('…'));
        assert_eq!(shown_short(&"é".repeat(60)), "é".repeat(60));
    }
}
