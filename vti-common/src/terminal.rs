//! Text for the terminal of a service's own command line.
//!
//! A service's offline commands show what is in its store, and what other services answer. Both
//! `vta` and `vtc` print every line with the macros here: their crate roots define `println!` and
//! its kin that way, and refuse the standard ones. What goes to a file or a pipe is the text as it
//! is ([`on_stream`]). On a terminal nothing in it can drive the terminal ([`line_text`]), and a
//! line break stays as it is where the format string has it, but is marked where a value brought it
//! ([`finished_line`]). One value on a screen that someone decides on goes through [`shown`],
//! [`shown_short`] or [`one_word`] first. Text of several lines that a service wrote itself goes
//! through [`print_own`]. A service's log goes through [`LogWriter`], wherever it is written.
//!
//! `vta-cli-common` has the same for the clients, with tables and a terminal's width. The libraries
//! of the services do not depend on it.

use std::io::IsTerminal as _;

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
const ERROR_HEADS: [&str; 9] = [
    "Error: ",
    "error: ",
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
    finished_line(text, usize::MAX)
}

/// [`line_text`] for a line whose format string has `own` line breaks. If the line has more, a
/// value brought one: then, as in an error, no colour stays and every further line is marked.
/// The macros here count for themselves.
#[must_use]
pub fn finished_line(text: &str, own: usize) -> String {
    let head = ERROR_HEADS.iter().find(|head| text.starts_with(**head));
    let head = head.map_or("", |head| *head);
    if head.is_empty() && text.matches('\n').count() <= own {
        return escaped(text, true, false);
    }
    format!("{head}{}", escaped(&text[head.len()..], false, true))
}

/// [`finished_line`] on a terminal. A file or a pipe gets the text as it is, for the program or the
/// person that reads it there.
#[must_use]
pub fn on_stream(text: &str, own: usize, terminal: bool) -> String {
    if terminal {
        finished_line(text, own)
    } else {
        text.to_string()
    }
}

/// [`on_stream`] for stdout.
#[doc(hidden)]
#[must_use]
pub fn on_stdout(text: &str, own: usize) -> String {
    on_stream(text, own, std::io::stdout().is_terminal())
}

/// [`on_stream`] for stderr.
#[doc(hidden)]
#[must_use]
pub fn on_stderr(text: &str, own: usize) -> String {
    on_stream(text, own, std::io::stderr().is_terminal())
}

/// A line that reports an error under a heading of our own: our colours stay, and every further
/// line is marked.
#[must_use]
pub fn error_line(text: &str) -> String {
    escaped(text, true, true)
}

/// The most blanks in a row that an error keeps, so that what comes after them is not moved to
/// where it looks like a line of its own.
const BLANKS: usize = 16;

fn escaped(text: &str, colours: bool, quoted: bool) -> String {
    let mut out = String::with_capacity(text.len());
    let mut rest = text;
    let mut blanks = 0;
    while let Some(c) = rest.chars().next() {
        if let Some(ours) = OURS.iter().find(|o| rest.starts_with(**o)) {
            if colours {
                out.push_str(ours);
            }
            rest = &rest[ours.len()..];
            continue;
        }
        blanks = if c.is_whitespace() && c != '\n' {
            blanks + 1
        } else {
            0
        };
        if quoted && blanks > BLANKS {
            rest = &rest[c.len_utf8()..];
            continue;
        }
        if matches!(c, '\n' | '\t' | '\u{200c}' | '\u{200d}' | '\u{fe0f}')
            || !is_unsafe_display_char(c)
        {
            out.push(c);
        } else {
            out.extend(c.escape_default());
        }
        rest = &rest[c.len_utf8()..];
        if c == '\n' && quoted && !rest.is_empty() {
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

/// Text of several lines that this program puts together, for [`print_own`]. It is made with
/// [`own_text!`](crate::own_text) alone, which marks a line break that a value brings, or of a JSON
/// text.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct OwnText {
    /// For a terminal.
    shown: String,
    /// For a file or a pipe.
    as_is: String,
}

impl OwnText {
    /// What the macro makes: see [`finished_line`].
    #[doc(hidden)]
    #[must_use]
    pub fn of(text: &str, own: usize) -> Self {
        Self {
            shown: finished_line(text, own),
            as_is: text.to_string(),
        }
    }

    /// `value` over several lines.
    ///
    /// # Errors
    ///
    /// If `value` cannot be written as JSON.
    pub fn json<T: serde::Serialize + ?Sized>(value: &T) -> serde_json::Result<Self> {
        let as_is = serde_json::to_string_pretty(value)?;
        Ok(Self {
            shown: json_text(&as_is),
            as_is,
        })
    }

    /// What [`print_own`] prints, on a terminal or not.
    #[doc(hidden)]
    #[must_use]
    pub fn to_print(&self, terminal: bool) -> String {
        let mut out = if terminal {
            self.shown.clone()
        } else {
            self.as_is.clone()
        };
        if !out.ends_with('\n') {
            out.push('\n');
        }
        out
    }

    /// Put `more` at the end.
    pub fn add(&mut self, more: &Self) {
        self.shown.push_str(&more.shown);
        self.as_is.push_str(&more.as_is);
    }
}

/// The text for a terminal.
impl std::ops::Deref for OwnText {
    type Target = str;

    fn deref(&self) -> &str {
        &self.shown
    }
}

impl std::fmt::Display for OwnText {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.shown)
    }
}

/// `format!` for an [`OwnText`](crate::terminal::OwnText).
#[doc(hidden)]
#[macro_export]
macro_rules! own_text {
    ($($arg:tt)*) => { $crate::terminal_line!($crate::terminal::OwnText::of; $($arg)*) };
}

/// Print to stdout text of several lines that this program put together, and a line break if it
/// does not end with one.
#[allow(clippy::print_stdout)]
pub fn print_own(text: &OwnText) {
    ::std::print!("{}", text.to_print(std::io::stdout().is_terminal()));
}

/// The last word of a command that may run unattended, on stderr. Its reader may be a journal, which
/// is a log, so it is cleaned and marked wherever it goes ([`finished_line`]).
#[doc(hidden)]
#[allow(clippy::print_stderr)]
pub fn report_failure(text: &str) {
    ::std::eprintln!("{}", finished_line(text, 0));
}

/// [`print_own`] to stderr.
#[allow(clippy::print_stderr)]
pub fn eprint_own(text: &OwnText) {
    ::std::eprint!("{}", text.to_print(std::io::stderr().is_terminal()));
}

/// For a test of a text with commands that a person copies: that no line of one has the mark. The
/// line after a trailing `\\` would be a pipe then, and the command another one.
#[cfg(any(test, feature = "test-support"))]
#[doc(hidden)]
pub fn commands_can_be_copied(text: &str) {
    let mut goes_on = false;
    let mut commands = 0;
    for line in text.lines() {
        let marked = line.trim_start().starts_with("| ");
        let command = ["pnm ", "cnm ", "vta ", "vtc "]
            .iter()
            .any(|name| line.trim_start_matches([' ', '|']).starts_with(name));
        assert!(!(marked && (command || goes_on)), "{line:?} in\n{text}");
        commands += usize::from(command);
        goes_on = line.ends_with('\\');
    }
    assert!(commands > 0, "no command in\n{text}");
}

/// Where a service or a client writes its log: each event through the same cleaning as a printed
/// line. A log quotes what others sent, so a further line of an event is marked.
///
/// The formatter hands over one event in one piece. It has to be told `with_ansi(false)`: its colour
/// codes cannot be told from those in a field that another party chose, which it writes as they
/// are, so every code is escaped here. A code can also hide text.
pub struct LogWriter<W> {
    to: W,
    json: bool,
}

impl<W: std::io::Write> LogWriter<W> {
    /// For a log of plain text.
    pub fn new(to: W) -> Self {
        Self { to, json: false }
    }

    /// For a log of one JSON object a line, which stays one.
    pub fn json(to: W) -> Self {
        Self { to, json: true }
    }
}

impl<W: std::io::Write> std::io::Write for LogWriter<W> {
    fn write(&mut self, event: &[u8]) -> std::io::Result<usize> {
        let text = String::from_utf8_lossy(event);
        let text = if self.json {
            json_text(&text)
        } else {
            text_event(&text)
        };
        self.to.write_all(text.as_bytes())?;
        Ok(event.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        self.to.flush()
    }
}

fn text_event(event: &str) -> String {
    let mut out = String::with_capacity(event.len());
    let mut chars = event.chars().peekable();
    while let Some(c) = chars.next() {
        if c == '\n' || c == '\t' || !is_unsafe_display_char(c) {
            out.push(c);
        } else {
            out.extend(c.escape_unicode());
        }
        if c == '\n' && chars.peek().is_some() {
            out.push_str("  | ");
        }
    }
    out
}

/// Such a character stands only in a string of a JSON text, where it can be written as `\\u` too.
fn json_text(json: &str) -> String {
    let mut out = String::with_capacity(json.len());
    for c in json.chars() {
        if c == '\n' || !is_unsafe_display_char(c) {
            out.push(c);
        } else {
            for unit in c.encode_utf16(&mut [0; 2]) {
                out.push_str(&format!("\\u{unit:04x}"));
            }
        }
    }
    out
}

/// Calls a function with a formatted text and the number of line breaks in its format string.
#[doc(hidden)]
#[macro_export]
macro_rules! terminal_line {
    ($then:path; $fmt:literal $($rest:tt)*) => {
        $then(&::std::format!($fmt $($rest)*), $fmt.matches('\n').count())
    };
    ($then:path; $($arg:tt)*) => { $then(&::std::format!($($arg)*), 0) };
}

/// `println!` through [`on_stream`](crate::terminal::on_stream).
#[doc(hidden)]
#[macro_export]
macro_rules! terminal_println {
    () => { ::std::println!() };
    ($($arg:tt)*) => { ::std::println!("{}", $crate::terminal_line!($crate::terminal::on_stdout; $($arg)*)) };
}

/// `print!` through [`on_stream`](crate::terminal::on_stream).
#[doc(hidden)]
#[macro_export]
macro_rules! terminal_print {
    ($($arg:tt)*) => { ::std::print!("{}", $crate::terminal_line!($crate::terminal::on_stdout; $($arg)*)) };
}

/// `eprintln!` through [`on_stream`](crate::terminal::on_stream).
#[doc(hidden)]
#[macro_export]
macro_rules! terminal_eprintln {
    () => { ::std::eprintln!() };
    ($($arg:tt)*) => { ::std::eprintln!("{}", $crate::terminal_line!($crate::terminal::on_stderr; $($arg)*)) };
}

/// `eprint!` through [`on_stream`](crate::terminal::on_stream).
#[doc(hidden)]
#[macro_export]
macro_rules! terminal_eprint {
    ($($arg:tt)*) => { ::std::eprint!("{}", $crate::terminal_line!($crate::terminal::on_stderr; $($arg)*)) };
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
            "a\\u{1b}[2J\\u{9b}2J\\r\\u{7f}\\u{202e}\\u{1b}]0;t\\u{7}\\u{1b}[1;5m"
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
    fn a_line_break_that_a_value_brings_is_marked() {
        let value = "a\n\x1b[32m\u{2713} b\x1b[0m";
        assert_eq!(
            terminal_line!(finished_line; "x: {value}"),
            "x: a\n  | \u{2713} b"
        );
        assert_eq!(
            terminal_line!(finished_line; "x: {}\n", value),
            "x: a\n  | \u{2713} b\n"
        );
        assert_eq!(
            terminal_line!(finished_line; "{value}"),
            "a\n  | \u{2713} b"
        );
        assert_eq!(
            terminal_line!(finished_line; "\x1b[32mx\x1b[0m: {}\ny", 1),
            "\x1b[32mx\x1b[0m: 1\ny"
        );
        assert_eq!(
            terminal_line!(finished_line; concat!("a", "{}"), "\nb"),
            "a\n  | b"
        );
    }

    #[test]
    fn an_error_keeps_no_long_run_of_blanks() {
        let line = format!("Error: a{}b c", " \t\u{a0}".repeat(100));
        let said = line_text(&line);
        assert_eq!(
            said.chars().filter(|c| c.is_whitespace()).count(),
            1 + BLANKS + 1
        );
        assert!(said.ends_with("b c"), "{said}");
        let table = format!("a{}b", " ".repeat(100));
        assert_eq!(line_text(&table), table);
    }

    #[test]
    fn own_text_marks_the_line_break_of_a_value() {
        let value = "a\n\x1b[32mb";
        let mut text = own_text!("{}:\n", 1);
        text.add(&own_text!("  {value}\n"));
        text.add(&own_text!("  c\n"));
        assert_eq!(&*text, "1:\n  a\n  | b\n  c\n");
        let json = serde_json::json!({ "a\n": ["\u{9b}"] });
        assert_eq!(
            &*OwnText::json(&json).unwrap(),
            "{\n  \"a\\n\": [\n    \"\\u009b\"\n  ]\n}"
        );
    }

    #[test]
    fn a_file_gets_the_text_as_it_is() {
        let value = "a\r\n\x1b[32mb\u{202e}";
        assert_eq!(on_stream(value, 0, false), value);
        assert_eq!(on_stream("a\nb", 0, true), "a\n  | b");
        let mut text = own_text!("Error: {value}\n");
        text.add(&own_text!("own\nown"));
        assert_eq!(text.to_print(false), format!("Error: {value}\nown\nown\n"));
        assert_eq!(
            text.to_print(true),
            "Error: a\\r\n  | b\\u{202e}\nown\nown\n"
        );
        let json = OwnText::json("\u{9b}").unwrap();
        assert_eq!(json.to_print(false), "\"\u{9b}\"\n");
        assert_eq!(json.to_print(true), "\"\\u009b\"\n");
    }

    #[test]
    fn a_command_with_a_mark_is_found() {
        let command = "  pnm acl create --did d \\\n    --role admin";
        commands_can_be_copied(&own_text!("  pnm acl create --did d \\\n    --role admin"));
        let marked = own_text!("{command}");
        assert!(std::panic::catch_unwind(|| commands_can_be_copied(&marked)).is_err());
    }

    #[test]
    fn an_error_under_our_heading_keeps_our_colours() {
        assert_eq!(
            error_line("\x1b[31mx\x1b[0m a\nb"),
            "\x1b[31mx\x1b[0m a\n  | b"
        );
    }

    fn logged(json: bool, event: &str) -> String {
        use std::io::Write;
        let mut to = Vec::new();
        let mut log = LogWriter { to: &mut to, json };
        log.write_all(event.as_bytes()).unwrap();
        String::from_utf8(to).unwrap()
    }

    #[test]
    fn a_further_line_of_a_log_event_is_marked() {
        assert_eq!(
            logged(
                false,
                "ERROR a\tb\n\u{2713} c\x1b[2J\x1b[8m\x1b[0m\u{202e}\n"
            ),
            "ERROR a\tb\n  | \u{2713} c\\u{1b}[2J\\u{1b}[8m\\u{1b}[0m\\u{202e}\n"
        );
        assert_eq!(logged(false, " INFO up\n"), " INFO up\n");
    }

    #[test]
    fn a_log_event_in_json_stays_the_same_value() {
        let event = serde_json::json!({ "m": "a\n\u{9b}2J\u{202e}\u{e0001}é" });
        let said = logged(true, &format!("{event}\n"));
        assert!(
            !said.trim_end().chars().any(is_unsafe_display_char),
            "{said}"
        );
        assert_eq!(
            serde_json::from_str::<serde_json::Value>(&said).unwrap(),
            event
        );
    }

    #[test]
    fn a_value_stays_on_its_line_without_colours() {
        assert_eq!(shown("a\n\x1b[32mb\u{2028}"), "a\\n\\u{1b}[32mb\\u{2028}");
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
