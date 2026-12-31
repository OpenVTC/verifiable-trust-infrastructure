use ratatui::{
    buffer::{Buffer, CellDiffOption},
    layout::Rect,
    style::{Color, Modifier},
    widgets::Widget,
};
use std::io::IsTerminal as _;
use std::sync::OnceLock;
use std::sync::atomic::{AtomicBool, AtomicU8, Ordering};

// ── Bin-name registration ───────────────────────────────────────────
//
// pnm-cli and cnm-cli both consume this crate's shared command
// handlers. When one of those handlers needs to point the operator at a
// follow-up command (e.g. context-create → "did you mean to run X
// instead?"), it must use the binary the operator actually invoked,
// not a hard-coded `pnm`. Each CLI binary calls `set_bin_name("pnm")`
// or `set_bin_name("cnm")` at startup; handlers read via `bin_name()`
// and fall back to "vta" if neither was registered (the offline `vta
// bootstrap …` path also calls into shared modules).

static BIN_NAME: OnceLock<&'static str> = OnceLock::new();

/// Register the binary name used in operator-facing hints. Call once at
/// CLI startup. Only the first call sticks; later calls are ignored so
/// that nested invocations (e.g. unit tests) don't clobber it.
pub fn set_bin_name(name: &'static str) {
    let _ = BIN_NAME.set(name);
}

/// The binary name registered via [`set_bin_name`]. Defaults to `"vta"`
/// (the offline binary's name) when nothing has been registered, so
/// shared handlers still produce a syntactically valid command string.
pub fn bin_name() -> &'static str {
    BIN_NAME.get().copied().unwrap_or("vta")
}

// ── The session's own DID ───────────────────────────────────────────
//
// A refusal hint that says "inspect your ACL entry" can name the entry: the
// CLI knows which DID it authenticated as. Registered once the client has
// connected; hints fall back to `<your-did>` when it was never set (#2586).

static SESSION_DID: OnceLock<String> = OnceLock::new();

/// Register the DID this process authenticated as, for hints that name it.
pub fn set_session_did(did: &str) {
    let _ = SESSION_DID.set(did.to_string());
}

/// The registered session DID, if any.
#[must_use]
pub fn session_did() -> Option<&'static str> {
    SESSION_DID.get().map(String::as_str)
}

/// The command that re-authenticates, for the binary `bin`.
#[must_use]
pub fn reauth_hint(bin: &str) -> String {
    match bin {
        "cnm" => "Re-run `cnm setup`, or import a fresh credential with                   `cnm auth login --credential-bundle <bundle.armored> --expect-digest <sha256>`"
            .to_string(),
        "pnm" => "Try `pnm setup` to re-authenticate".to_string(),
        other => format!("Re-authenticate with `{other} setup`"),
    }
}

/// The command that inspects the caller's ACL entry, naming `did` when known.
#[must_use]
pub fn acl_inspect_hint(bin: &str, did: Option<&str>) -> String {
    format!("`{bin} acl get {}`", did.unwrap_or("<your-did>"))
}

/// Where to check the VTA's address after a network failure, per binary.
/// `cnm` has no `vta` subcommand: its VTA comes from the community profile.
#[must_use]
pub fn network_hint(bin: &str) -> String {
    match bin {
        "cnm" => "Check the community's VTA with `cnm community list`, or point at it directly:                   `cnm --url <url> health`"
            .to_string(),
        "pnm" => "Check its URL with `pnm vta info`".to_string(),
        other => format!("Check its URL with `{other} --help`"),
    }
}

// ── Full-display toggle ─────────────────────────────────────────────
//
// CLI global `--full-display` flag. When enabled, list commands emit
// every identifier in full (no ratatui-Table truncation) as a sequence
// of key-value blocks. Default rendering stays as the compact table
// for a readable overview; full display is the escape hatch for
// copying complete DIDs, key ids, template names, etc.

static FULL_DISPLAY: AtomicBool = AtomicBool::new(false);

/// Enable or disable full-display output. Called once at CLI startup
/// from the global flag.
pub fn set_full_display(enabled: bool) {
    FULL_DISPLAY.store(enabled, Ordering::Relaxed);
}

/// Current full-display mode. List commands check this to choose
/// between table and full-form output.
pub fn is_full_display() -> bool {
    FULL_DISPLAY.load(Ordering::Relaxed)
}

/// Tell the reader that this table shortens identifiers, and how to get them
/// whole.
///
/// The compact table is the right default — it is readable, and most of the
/// time nobody needs the full value. But a shortened identifier still *looks*
/// like an identifier, and the obvious thing to do with one is select it and
/// paste it into the next command. That produces an argument containing a
/// literal `…` (U+2026), which is not a DID and never was.
///
/// `--full-display` already existed. The gap was that you only learned it
/// existed after being caught by its absence, so the hint goes where the
/// truncation happens rather than in `--help`.
pub fn print_truncation_hint() {
    println!(
        "  {DIM}Identifiers are shortened to fit. Re-run with `{} --full-display …` \
         to copy one in full.{RESET}",
        bin_name()
    );
}

/// Emit a list entry as aligned `label: value` lines. Used in
/// full-display mode where ratatui-Table truncation would hide full
/// identifiers.
///
/// `pairs` is `[(label, value)]`. Labels are padded to the widest so
/// values line up vertically. A trailing blank line separates entries.
pub fn print_full_entry(pairs: &[(&str, &str)]) {
    let widest = pairs.iter().map(|(l, _)| l.len()).max().unwrap_or(0);
    for (label, value) in pairs {
        let pad = " ".repeat(widest.saturating_sub(label.len()));
        println!(
            "  {label}:{pad}  {DIM}{}{RESET}",
            vtc_client::election_disclosure::plain(value)
        );
    }
    println!();
}

/// [`print_full_entry`] for owned values. `crate::display::full_display_pairs`
/// builds `(&'static str, String)` pairs — it has to, since a display name is
/// computed rather than borrowed from the response — so this saves every call
/// site the same re-borrowing dance.
pub fn print_full_entry_owned(pairs: &[(&str, String)]) {
    let borrowed: Vec<(&str, &str)> = pairs.iter().map(|(l, v)| (*l, v.as_str())).collect();
    print_full_entry(&borrowed);
}

/// Print a bold section heading used above a list of full-display
/// entries. Matches the title style of the table-mode block borders.
pub fn print_full_list_title(title: &str, count: usize) {
    println!();
    println!("{BOLD}{title} ({count}){RESET}");
    println!();
}

// ── Output format ───────────────────────────────────────────────────
//
// Global `--json` flag. When enabled, list commands emit a single JSON
// document instead of the ratatui table / full-display rendering. This
// is the automation entry point — scripts piping `pnm acl list --json`
// into `jq` get a stable shape, while interactive operators get the
// human-readable default.

/// Output format selected by the operator.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OutputFormat {
    Human,
    Json,
}

static OUTPUT_FORMAT: AtomicU8 = AtomicU8::new(0); // 0 = Human, 1 = Json

/// Register the output format. Called once at CLI startup from the
/// global `--json` flag.
pub fn set_output_format(format: OutputFormat) {
    OUTPUT_FORMAT.store(
        match format {
            OutputFormat::Human => 0,
            OutputFormat::Json => 1,
        },
        Ordering::Relaxed,
    );
}

/// Current output format. Default `Human`.
pub fn output_format() -> OutputFormat {
    if OUTPUT_FORMAT.load(Ordering::Relaxed) == 1 {
        OutputFormat::Json
    } else {
        OutputFormat::Human
    }
}

/// Returns true when the operator passed `--json`. List commands check
/// this and dispatch to a JSON serializer instead of their human-
/// readable renderer.
#[must_use]
pub fn is_json_output() -> bool {
    output_format() == OutputFormat::Json
}

/// Pretty-print a serializable value as JSON to stdout. Used by list
/// commands when [`is_json_output`] is true. Errors here are surfaced
/// as a CLI error rather than a panic so the caller can render via
/// `print_cli_error`.
pub fn print_json<T: serde::Serialize>(value: &T) -> Result<(), serde_json::Error> {
    print_own(&OwnText::json(value)?);
    Ok(())
}

/// The same JSON with the characters serde writes raw and a terminal acts on (C1 controls,
/// DEL, bidirectional and other format characters) as `\u` escapes. They occur only inside
/// strings, so every parser reads the same value.
#[must_use]
pub fn json_for_terminal(json: &str) -> String {
    let mut out = String::with_capacity(json.len());
    for c in json.chars() {
        let shown = !vta_sdk::untrusted_text::is_unsafe_display_char(c)
            && !vtc_client::election_disclosure::hidden(c);
        if c == '\n' || shown {
            out.push(c);
        } else {
            for unit in c.encode_utf16(&mut [0; 2]) {
                out.push_str(&format!("\\u{unit:04x}"));
            }
        }
    }
    out
}

/// Print `value` as JSON, or exit reporting what could not be serialized.
///
/// A failure here is a bug in the shape being emitted, not something the
/// caller can recover from or the operator can act on, so there is no
/// `Result` worth threading back. `what` names the thing, so the message
/// says which command produced the bad shape. Exits 1 — the generic
/// operational failure both CLIs use.
pub fn print_json_or_exit<T: serde::Serialize>(value: &T, what: &str) {
    if let Err(e) = print_json(value) {
        eprintln!("Error serializing {what}: {e}");
        std::process::exit(1);
    }
}

// ── Colour ──────────────────────────────────────────────────────────
//
// Colour is a property of the terminal, not of the data. Escape codes
// written into a pipe or a log file are noise to a reader and a corrupt
// field to a parser, so they are emitted only when the destination is a
// terminal and the operator has not set `NO_COLOR`
// (<https://no-color.org>). Default is on, so a caller that never
// registers anything keeps the old behaviour.

static COLOR: AtomicBool = AtomicBool::new(true);

/// Enable or disable colour output. Called once at CLI startup from the
/// terminal check.
pub fn set_color(enabled: bool) {
    COLOR.store(enabled, Ordering::Relaxed);
}

/// Whether colour may be emitted. Renderers check this before writing
/// any escape sequence.
#[must_use]
pub fn color_enabled() -> bool {
    COLOR.load(Ordering::Relaxed)
}

// ── ANSI constants ──────────────────────────────────────────────────

/// An ANSI escape that writes itself only while [`color_enabled`].
///
/// Every `{GREEN}…{RESET}` in a format string goes through `Display`, so
/// gating here is what makes `NO_COLOR` (and a non-terminal) reach the
/// hundreds of hand-coloured lines, not only the table renderer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Ansi(&'static str);

impl Ansi {
    /// The raw escape sequence, whatever the colour setting.
    #[must_use]
    pub const fn code(self) -> &'static str {
        self.0
    }
}

impl std::fmt::Display for Ansi {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        if color_enabled() {
            f.write_str(self.0)
        } else {
            Ok(())
        }
    }
}

pub const BOLD: Ansi = Ansi("\x1b[1m");
pub const DIM: Ansi = Ansi("\x1b[2m");
pub const GREEN: Ansi = Ansi("\x1b[32m");
pub const RED: Ansi = Ansi("\x1b[31m");
pub const CYAN: Ansi = Ansi("\x1b[36m");
pub const YELLOW: Ansi = Ansi("\x1b[33m");
pub const RESET: Ansi = Ansi("\x1b[0m");

const CODES: [Ansi; 7] = [BOLD, DIM, GREEN, RED, CYAN, YELLOW, RESET];

// ── Text of another party ───────────────────────────────────────────
//
// A command that shows what a community, a ballot box or a VTA wrote prints
// through `tell!` and `tell_err!` and nothing else (its module denies
// `clippy::print_stdout` and `clippy::print_stderr`). No character that a
// terminal acts on passes but this module's own colours, and a line that runs
// past the terminal's width goes on under a mark, so that it cannot be taken
// for one of the command's own lines. What the text says is made plain before
// it is put in a line: `vtc_client::election_disclosure::plain_json`.

/// `text` without a character that a terminal acts on or that hides or reorders what is shown,
/// but for line breaks and this module's own colours.
#[must_use]
pub fn clean(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut rest = text;
    while let Some(c) = rest.chars().next() {
        if let Some(code) = CODES.iter().find(|a| rest.starts_with(a.code())) {
            out.push_str(code.code());
            rest = &rest[code.code().len()..];
            continue;
        }
        if c == '\t' {
            out.push(' ');
        } else if c == '\n' || !vtc_client::election_disclosure::hidden(c) {
            out.push(c);
        }
        rest = &rest[c.len_utf8()..];
    }
    out
}

/// What the second and later rows of one line begin with.
const GOES_ON: &str = "    | ";

/// The columns `text` takes at most: some terminals draw a ligature or an emoji with a modifier as
/// one character, others each character by itself.
fn wide(text: &str) -> usize {
    let width = |s: &str| ratatui::text::Span::raw(s).width();
    let apart = text
        .chars()
        .map(|c| width(c.encode_utf8(&mut [0; 4])))
        .sum();
    width(text).max(apart)
}

/// Each line of `text`, already [`clean`], in rows of at most `width` columns.
fn in_rows(text: &str, width: usize) -> String {
    let width = width.max(GOES_ON.len() + 10);
    let mut rows = String::new();
    for (n, line) in text.split('\n').enumerate() {
        if n > 0 {
            rows.push('\n');
        }
        let (mut row, mut used, mut fresh) = (String::new(), 0, true);
        for word in line.split_inclusive(' ') {
            let columns = |s: &str| {
                let bare = CODES
                    .iter()
                    .fold(s.to_string(), |s, a| s.replace(a.code(), ""));
                wide(&bare)
            };
            let next = |rows: &mut String, row: &mut String, used: &mut usize| {
                rows.push_str(row.trim_end_matches(' '));
                rows.push('\n');
                *row = GOES_ON.to_string();
                *used = GOES_ON.len();
            };
            if used + columns(word.trim_end()) <= width {
                row.push_str(word);
                used += columns(word);
                fresh &= word.trim().is_empty();
                continue;
            }
            if !fresh {
                next(&mut rows, &mut row, &mut used);
            }
            fresh = false;
            // A word that fills a row by itself: in pieces, never through a colour.
            let mut rest = word;
            while let Some(c) = rest.chars().next() {
                let code = CODES.iter().find(|a| rest.starts_with(a.code()));
                let piece = code.map_or(&rest[..c.len_utf8()], |a| a.code());
                let wide = columns(piece);
                if used + wide > width && piece != " " {
                    next(&mut rows, &mut row, &mut used);
                }
                row.push_str(piece);
                used += wide;
                rest = &rest[piece.len()..];
            }
        }
        rows.push_str(&row);
    }
    rows
}

thread_local! {
    static HEARD: std::cell::RefCell<Option<String>> = const { std::cell::RefCell::new(None) };
    static WIDTH: std::cell::Cell<Option<usize>> = const { std::cell::Cell::new(None) };
    static SAVED: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

/// Run `f` and return what it told, for a test of what a command shows.
#[doc(hidden)]
pub fn overheard(f: impl FnOnce()) -> String {
    HEARD.with(|h| *h.borrow_mut() = Some(String::new()));
    f();
    HEARD.with(|h| h.borrow_mut().take()).unwrap_or_default()
}

/// [`overheard`], on a terminal of `width` columns.
#[cfg(any(test, feature = "test-support"))]
pub(crate) fn overheard_at(width: usize, f: impl FnOnce()) -> String {
    WIDTH.set(Some(width));
    let text = overheard(f);
    WIDTH.set(None);
    text
}

/// Run `f` and return what it writes to stdout when that is a file: the text as it is. What goes to
/// stderr is left out.
#[doc(hidden)]
pub fn saved(f: impl FnOnce()) -> String {
    SAVED.set(true);
    let text = overheard(f);
    SAVED.set(false);
    text
}

fn heard(text: &str, stdout: bool) -> bool {
    HEARD.with(|h| match h.borrow_mut().as_mut() {
        Some(all) => {
            if stdout || !SAVED.get() {
                all.push_str(text);
            }
            true
        }
        None => false,
    })
}

/// Whether stdout, or stderr, is a terminal. What a test listens to is one, but for [`saved`].
fn is_terminal(stdout: bool) -> bool {
    if HEARD.with(|h| h.borrow().is_some()) {
        !SAVED.get()
    } else if stdout {
        std::io::stdout().is_terminal()
    } else {
        std::io::stderr().is_terminal()
    }
}

pub(crate) fn for_terminal(text: &str, terminal: bool) -> String {
    let text = clean(text);
    if let Some(width) = WIDTH.get() {
        return in_rows(&text, width);
    }
    match ratatui::crossterm::terminal::size() {
        Ok((width, _)) if terminal => in_rows(&text, width.into()),
        _ => text,
    }
}

/// Print one line to stdout: the body of [`tell!`](crate::tell). A terminal gets it through
/// [`clean`], in marked rows; a file or a pipe gets it as it is.
pub fn tell_line(text: &str) {
    write_stdout(&told(text, usize::MAX, is_terminal(true)));
}

/// [`tell_line`] for a command to be copied: a row that goes on has no mark.
pub(crate) fn tell_whole(text: &str) {
    let mut line = if is_terminal(true) {
        clean(text)
    } else {
        text.to_string()
    };
    line.push('\n');
    write_stdout(&line);
}

/// Print one line to stderr: the body of [`tell_err!`](crate::tell_err).
pub fn tell_err_line(text: &str) {
    write_stderr(&told(text, usize::MAX, is_terminal(false)));
}

/// The line of `tell!`: through [`finished_line`] if a value brought a line break.
fn told(text: &str, own: usize, terminal: bool) -> String {
    // A test that gives no width hears whole lines.
    let rows = HEARD.with(|h| h.borrow().is_none());
    let marked;
    let mut out = if !terminal {
        text.to_string()
    } else if text.matches('\n').count() > own {
        marked = finished_line(text, own);
        for_terminal(&marked, rows)
    } else {
        for_terminal(text, rows)
    };
    out.push('\n');
    out
}

#[doc(hidden)]
#[must_use]
pub fn told_out(text: &str, own: usize) -> String {
    told(text, own, is_terminal(true))
}

#[doc(hidden)]
#[must_use]
pub fn told_err(text: &str, own: usize) -> String {
    told(text, own, is_terminal(false))
}

/// `println!` for a line that may hold another party's text.
#[macro_export]
macro_rules! tell {
    () => { $crate::render::tell_line("") };
    ($($arg:tt)*) => { $crate::render::write_stdout(&$crate::terminal_line!($crate::render::told_out; $($arg)*)) };
}

/// `eprintln!` for a line that may hold another party's text.
#[macro_export]
macro_rules! tell_err {
    ($($arg:tt)*) => { $crate::render::write_stderr(&$crate::terminal_line!($crate::render::told_err; $($arg)*)) };
}

// ── Text from elsewhere ─────────────────────────────────────────────

// All of this is for a terminal alone: a file or a pipe gets the text as it is.

#[doc(hidden)]
pub use vti_common::own_text;
#[doc(hidden)]
pub use vti_common::terminal::{LogWriter, OwnText, finished_line, shown};

/// `text` with what would drive the terminal escaped (`\u{1b}`): control characters but
/// newline and tab, and the format characters that reorder or hide text. The two joiners and the
/// selector that scripts and emoji are written with stay, and so do our own colours, which is what
/// lets a finished line go through here with a server's words in it.
///
/// An error may quote a server or a stored value at any length. After the words that a report of
/// one begins with, no colour stays, and a further line begins with `|`, so that it does not pass
/// for a line of the program. The macros here also mark a line break that a value brings.
#[must_use]
pub fn terminal_text(text: &str) -> String {
    vti_common::terminal::line_text(text)
}

/// Write `data` to stdout: exactly as it is into a file or a pipe, through [`terminal_text`] on a
/// terminal, without a mark on its lines. For output that is itself the result and is copied as a
/// whole (a certificate request, a DID log, a calendar file), and after which nothing of ours
/// follows.
#[doc(hidden)]
pub fn print_data(data: &str) {
    write_stdout(&data_text(data, is_terminal(true)));
}

/// Print one line, or one text, of JSON that is already written: as it is into a file or a pipe,
/// through [`json_for_terminal`] on a terminal.
#[doc(hidden)]
pub fn print_json_text(json: &str) {
    let mut text = if is_terminal(true) {
        json_for_terminal(json)
    } else {
        json.to_string()
    };
    if !text.ends_with('\n') {
        text.push('\n');
    }
    write_stdout(&text);
}

fn data_text(data: &str, terminal: bool) -> String {
    if terminal {
        terminal_text(&data.replace("\r\n", "\n"))
    } else {
        data.to_string()
    }
}

/// Write to stdout text whose terminal codes are this program's own: a table, a QR code. Nothing
/// that another party chose may be in it unless it is already plain.
#[doc(hidden)]
#[allow(clippy::print_stdout)]
pub fn write_stdout(text: &str) {
    if !heard(text, true) {
        ::std::print!("{text}");
    }
}

/// [`write_stdout`] to stderr: a banner, a progress line that is written over.
#[doc(hidden)]
#[allow(clippy::print_stderr)]
pub fn write_stderr(text: &str) {
    if !heard(text, false) {
        ::std::eprint!("{text}");
    }
}

/// Print to stdout text of several lines that a command put together, and a line break if it
/// does not end with one.
#[doc(hidden)]
pub fn print_own(text: &OwnText) {
    write_stdout(&text.to_print(is_terminal(true)));
}

/// [`print_own`] to stderr.
#[doc(hidden)]
pub fn eprint_own(text: &OwnText) {
    write_stderr(&text.to_print(is_terminal(false)));
}

/// What the macros print to stdout: see [`vti_common::terminal::on_stream`].
#[doc(hidden)]
#[must_use]
pub fn on_stdout(text: &str, own: usize) -> String {
    vti_common::terminal::on_stream(text, own, is_terminal(true))
}

/// [`on_stdout`] for stderr.
#[doc(hidden)]
#[must_use]
pub fn on_stderr(text: &str, own: usize) -> String {
    vti_common::terminal::on_stream(text, own, is_terminal(false))
}

/// [`on_stdout`] with its line break.
#[doc(hidden)]
#[must_use]
pub fn line_on_stdout(text: &str, own: usize) -> String {
    on_stdout(text, own) + "\n"
}

/// [`on_stderr`] with its line break.
#[doc(hidden)]
#[must_use]
pub fn line_on_stderr(text: &str, own: usize) -> String {
    on_stderr(text, own) + "\n"
}

/// [`std::println`] through [`terminal_text`], for output that carries what a server or
/// another person wrote.
#[macro_export]
macro_rules! terminal_println {
    () => { $crate::render::write_stdout("\n") };
    ($($arg:tt)*) => { $crate::render::write_stdout(&$crate::terminal_line!($crate::render::line_on_stdout; $($arg)*)) };
}

/// [`std::print`] through [`terminal_text`]; see [`terminal_println`].
#[macro_export]
macro_rules! terminal_print {
    ($($arg:tt)*) => { $crate::render::write_stdout(&$crate::terminal_line!($crate::render::on_stdout; $($arg)*)) };
}

/// [`std::eprint`] through [`terminal_text`]; see [`terminal_println`].
#[doc(hidden)]
#[macro_export]
macro_rules! terminal_eprint {
    ($($arg:tt)*) => { $crate::render::write_stderr(&$crate::terminal_line!($crate::render::on_stderr; $($arg)*)) };
}

/// [`std::eprintln`] through [`terminal_text`]; see [`terminal_println`].
#[macro_export]
macro_rules! terminal_eprintln {
    () => { $crate::render::write_stderr("\n") };
    ($($arg:tt)*) => { $crate::render::write_stderr(&$crate::terminal_line!($crate::render::line_on_stderr; $($arg)*)) };
}

// ── Error reporting ─────────────────────────────────────────────────

/// Print a CLI error to stderr in a form an operator can act on.
///
/// Downcasts to [`vta_sdk::error::VtaError`] when possible and emits a
/// tailored remediation hint for the common failure modes (auth, network,
/// forbidden, validation). Falls back to the raw error message + source
/// chain for anything else, so unknown failures still get their underlying
/// cause surfaced.
///
/// A terminal gets it through [`terminal_text`] and [`clean`]: an error often quotes what a server
/// answered.
///
/// Call this from the top-level CLI match instead of `eprintln!("Error:
/// {e}")` — the raw form loses auth/network context that operators need
/// to fix things themselves.
pub fn print_cli_error(err: &(dyn std::error::Error + 'static)) {
    let terminal = is_terminal(false);
    let text = error_text(err, terminal);
    write_stderr(&if terminal {
        clean(&terminal_text(&text))
    } else {
        text
    });
}

/// [`error_text`] for a terminal.
#[cfg(test)]
pub(crate) fn cli_error_text(err: &(dyn std::error::Error + 'static)) -> String {
    error_text(err, true)
}

/// What [`print_cli_error`] prints, before [`terminal_text`].
fn error_text(err: &(dyn std::error::Error + 'static), terminal: bool) -> String {
    let mut out = String::new();
    macro_rules! line {
        ($($arg:tt)*) => {{
            // A line break in it is one of the error's words: it does not start a line of ours.
            let line = format!($($arg)*);
            let line = line.trim_end();
            out.push_str(&if terminal {
                vti_common::terminal::error_line(line)
            } else {
                line.to_string()
            });
            out.push('\n');
        }};
    }
    use vta_sdk::error::VtaError;
    if let Some(vta_err) = err.downcast_ref::<VtaError>() {
        match vta_err {
            VtaError::Auth(msg) => {
                line!("{RED}\u{2717}{RESET} Authentication failed: {msg}");
                line!(
                    "  {DIM}Token may be expired. {}, or check that the VTA's `/auth` endpoint \
                     is reachable.{RESET}",
                    reauth_hint(bin_name())
                );
            }
            VtaError::Forbidden(msg) => {
                line!("{RED}\u{2717}{RESET} Forbidden: {msg}");
                line!(
                    "  {DIM}Your role or context access doesn't permit this operation. \
                     Inspect with {}.{RESET}",
                    acl_inspect_hint(bin_name(), session_did())
                );
            }
            VtaError::NotFound(msg) => {
                line!("{RED}\u{2717}{RESET} Not found: {msg}");
            }
            VtaError::Conflict(msg) => {
                // The SDK preserves the full 409 JSON body so programmatic
                // callers can extract structured fields (e.g. `mediator_did`).
                // For humans, surface the `message` (or `error`) field rather
                // than dumping the raw JSON; fall back to the raw text for
                // non-JSON bodies.
                line!(
                    "{RED}\u{2717}{RESET} Conflict: {}",
                    extract_human_message(msg)
                );
            }
            VtaError::Gone(msg) => {
                // Same treatment as the `Conflict` arm below: the SDK keeps
                // the full 410 body, so surface the human field rather than
                // dumping raw JSON at the operator.
                let human = extract_human_message(msg);
                line!("{RED}\u{2717}{RESET} Resource is gone: {human}");
                // 410 has more than one producer — the TEE bootstrap carve-out
                // and the one-shot backup blob slots — so the carve-out
                // walkthrough only prints when the refusal is actually about
                // the carve-out. Unconditionally, it would send a backup
                // operator down the admin-provisioning path for a bundle that
                // simply expired. The marker is the server's own wording in
                // `routes::bootstrap::carve_out_closed_error`; a miss costs
                // the generic hint, never a wrong one.
                if human.contains(CARVE_OUT_MARKER) {
                    let bin = bin_name();
                    line!(
                        "  {DIM}This usually means the bootstrap carve-out has already been \
                         used. For a second admin, run `{bin} bootstrap provision-request` from \
                         the new operator's host and have an existing admin run \
                         `{bin} bootstrap provision-integration` against this VTA.{RESET}"
                    );
                } else {
                    line!(
                        "  {DIM}This resource was single-use or time-limited, and has been \
                         consumed or has expired. Retrying will not help — restart the \
                         operation to get a fresh one.{RESET}"
                    );
                }
            }
            VtaError::Validation(msg) => {
                line!("{RED}\u{2717}{RESET} Invalid request: {msg}");
            }
            VtaError::RateLimited {
                limited_by,
                retry_after,
                limiter,
                url,
            } => {
                let (headline, hints) = rate_limit_message(
                    *limited_by,
                    *retry_after,
                    limiter.as_deref(),
                    url.as_deref(),
                    chrono::Utc::now(),
                    bin_name(),
                );
                line!("{RED}\u{2717}{RESET} {headline}");
                for hint in hints {
                    line!("  {DIM}{hint}{RESET}");
                }
            }
            VtaError::Network(e) => {
                line!("{RED}\u{2717}{RESET} Network error: {e}");
                line!(
                    "  {DIM}Is the VTA reachable? {}.{RESET}",
                    network_hint(bin_name())
                );
            }
            VtaError::Server { status, body } => {
                line!("{RED}\u{2717}{RESET} Server error (HTTP {status}): {body}");
                line!(
                    "  {DIM}This is a VTA-side failure. Check server logs or contact the operator.{RESET}"
                );
            }
            VtaError::UnsupportedTransport(msg) => {
                line!("{RED}\u{2717}{RESET} Unsupported transport: {msg}");
                line!(
                    "  {DIM}This operation requires a specific transport (REST or DIDComm). \
                     Check which mode your CLI is in and whether the endpoint supports it.{RESET}"
                );
            }
            VtaError::DidcommTransport(msg) => {
                line!("{RED}\u{2717}{RESET} DIDComm transport error: {msg}");
                line!(
                    "  {DIM}Mediator or peer unreachable. Retry after checking mediator \
                     connectivity.{RESET}"
                );
            }
            VtaError::DidcommRemote { code, comment } => {
                line!("{RED}\u{2717}{RESET} Remote error ({code}): {comment}");
            }
            VtaError::Protocol(msg) => {
                line!("{RED}\u{2717}{RESET} Protocol error: {msg}");
            }
            VtaError::Rejected { code, message, .. } => {
                line!("{RED}\u{2717}{RESET} Refused [{code}]: {message}");
                if let Some(fix) = vta_sdk::client::webs_refusal_fix(vta_err) {
                    line!("  {DIM}{fix}{RESET}");
                }
            }
            // ── Runtime service-management variants (T0.2) ────────
            VtaError::LastServiceRefused => {
                let bin = bin_name();
                line!(
                    "{RED}\u{2717}{RESET} Refused: would leave the VTA with no advertised services."
                );
                line!(
                    "  {DIM}At least one transport (REST or DIDComm) must remain advertised. \
                     Enable the other transport first via `{bin} services <kind> enable …`, \
                     then retry.{RESET}"
                );
            }
            VtaError::ServiceNotPresent => {
                let bin = bin_name();
                line!("{RED}\u{2717}{RESET} Service is not present.");
                line!(
                    "  {DIM}The service kind isn't currently enabled. Use `{bin} services \
                     <kind> enable …` to bring it online before updating, disabling, or rolling \
                     it back.{RESET}"
                );
            }
            VtaError::ServiceAlreadyEnabled => {
                let bin = bin_name();
                line!("{RED}\u{2717}{RESET} Service is already enabled.");
                line!(
                    "  {DIM}Use `{bin} services <kind> update …` to change its configuration, \
                     or `{bin} services <kind> disable` to remove it.{RESET}"
                );
            }
            VtaError::MediatorHandshakeFailed { reason } => {
                line!("{RED}\u{2717}{RESET} Mediator handshake failed: {reason}");
                line!(
                    "  {DIM}Confirm the mediator DID is correct and the mediator is reachable. \
                     The reason above is the specific cause from the handshake protocol.{RESET}"
                );
            }
            VtaError::DrainTtlOutOfBounds {
                min,
                max,
                requested,
            } => {
                line!(
                    "{RED}\u{2717}{RESET} Drain TTL {requested}s is outside the allowed range \
                     [{min}s, {max}s]."
                );
                line!(
                    "  {DIM}Pick a value within those bounds. The minimum applies when the \
                     command is delivered over DIDComm transport (so the listener stays up long \
                     enough for the response).{RESET}"
                );
            }
            VtaError::NoMatchingProtocol {
                counterparty_did,
                ours,
                theirs,
            } => {
                let (headline, hints) =
                    no_matching_protocol_message(counterparty_did, ours, theirs, bin_name());
                line!("{RED}\u{2717}{RESET} {headline}");
                for hint in hints {
                    line!("  {DIM}{hint}{RESET}");
                }
            }
            VtaError::NoPriorMutation => {
                let bin = bin_name();
                line!("{RED}\u{2717}{RESET} No prior mutation to roll back.");
                line!(
                    "  {DIM}Use `{bin} services <kind> {{enable,update,disable}} …` directly \
                     instead of rollback.{RESET}"
                );
            }
            other => line!("{RED}\u{2717}{RESET} Error: {other}"),
        }
        return out;
    }
    line!("{RED}\u{2717}{RESET} Error: {err}");
    let mut source = err.source();
    while let Some(s) = source {
        line!("  {DIM}caused by: {s}{RESET}");
        source = s.source();
    }
    out
}

/// The operator-facing text for [`VtaError::NoMatchingProtocol`]: a headline,
/// then the transports that would close the gap. Pure, like
/// [`rate_limit_message`], so the wording is testable.
///
/// `ours` is the sender's set — this CLI's, or, when a VTA refused on the
/// client's behalf, what that VTA can start for the document it was sending.
/// The fix is a transport in both sets, and which side can add one is what the
/// hints name.
///
/// [`VtaError::NoMatchingProtocol`]: vta_sdk::error::VtaError::NoMatchingProtocol
fn no_matching_protocol_message(
    peer: &str,
    ours: &[vta_sdk::protocol::matching::Protocol],
    theirs: &[vta_sdk::protocol::matching::Protocol],
    bin: &str,
) -> (String, Vec<String>) {
    use vta_sdk::protocol::matching::Protocol;
    let list = |set: &[Protocol]| {
        if set.is_empty() {
            "nothing".to_string()
        } else {
            set.iter()
                .map(|p| p.as_str())
                .collect::<Vec<_>>()
                .join(", ")
        }
    };
    let headline = format!(
        "No transport in common with `{peer}`: it advertises [{}], and the sender can start [{}].",
        list(theirs),
        list(ours)
    );
    let mut hints = Vec::new();
    if theirs.is_empty() {
        hints.push(format!(
            "`{peer}` advertises no TSP, DIDComm or Trust-Task HTTPS service in its DID \
             document; nobody can reach it until it publishes one."
        ));
        return (headline, hints);
    }
    if !theirs.contains(&Protocol::Rest) {
        hints.push(format!(
            "Ask `{peer}`'s operator to publish a Trust-Task HTTPS service (`TrustTaskHTTPS`) \
             in its DID document. It carries any signed document, including one signed as a \
             room persona, which TSP and DIDComm cannot carry for a VTA."
        ));
    }
    if theirs.contains(&Protocol::Didcomm) && !ours.contains(&Protocol::Didcomm) {
        hints.push(format!(
            "If the sending VTA has no DIDComm session, `{bin} services didcomm enable \
             --mediator-did <did>` gives it one. That does not help a document signed as a \
             room persona: DIDComm authenticates the VTA's own DID."
        ));
    }
    if theirs.contains(&Protocol::Tsp) && !ours.contains(&Protocol::Tsp) {
        hints.push(format!(
            "If the sending VTA has no TSP session, `{bin} services tsp enable \
             --mediator-did <did>` gives it one (same caveat for a persona-signed document)."
        ));
    }
    (headline, hints)
}

/// The operator-facing text for a rate-limit refusal: a headline, then hint
/// lines. Pure (no ANSI, `now` and the binary name passed in) so the wording is
/// testable.
///
/// Answers the three things an operator needs, in order: *who* refused (a rate
/// limit is not a fault, and not necessarily the VTA's), *how long* to wait,
/// and *which knob* loosens it. The knob names come from
/// `vta_sdk::rate_limit`, which holds every one of them once.
fn rate_limit_message(
    limited_by: vta_sdk::rate_limit::RateLimitSource,
    retry_after: Option<chrono::DateTime<chrono::Utc>>,
    limiter: Option<&str>,
    url: Option<&str>,
    now: chrono::DateTime<chrono::Utc>,
    bin: &str,
) -> (String, Vec<String>) {
    use vta_sdk::rate_limit::{self as rl, RateLimitSource};

    let scope = limiter;
    let limiter = limiter.map(|l| format!(" ({l})")).unwrap_or_default();
    let headline = format!(
        "Rate limited by {}{limiter} — the request was refused, not failed.",
        limited_by.label()
    );

    let mut hints = Vec::new();
    hints.push(match retry_after {
        Some(at) => {
            // Round up: "wait 0s" for a 400 ms hint would invite an immediate,
            // refused, retry.
            let ms = (at - now).num_milliseconds().max(0);
            let secs = (ms + 999) / 1000;
            format!("Wait {secs}s before retrying.")
        }
        None => "No wait was given; wait a few seconds before retrying.".to_string(),
    });
    if let Some(url) = url {
        hints.push(format!("Refused request: {url}"));
    }

    match limited_by {
        // This client's own share of the operation budget: the fix is on the
        // client's side, not a per-IP knob.
        RateLimitSource::Vta if scope == Some(rl::OPERATIONS_SUBJECT_LIMITER) => {
            hints.push(
                "This client has used its own share of the VTA's operation budget; other \
                 clients are not affected. Retry after the wait, or spread the work out."
                    .to_string(),
            );
            hints.push(format!(
                "The share is `[server] {}` (operations per second, per client DID); on a TEE \
                 VTA it comes from the tenant overlay's `server` block. See {}.",
                rl::VTA_OPERATION_PER_SUBJECT_KEY,
                rl::VTA_DOCS,
            ));
        }
        // The per-appliance budget, not a per-IP limiter: the per-IP knobs
        // would not help, and the operator should know the whole VTA is busy.
        RateLimitSource::Vta if scope == Some(rl::OPERATIONS_LIMITER) => {
            hints.push(
                "The VTA is at its operation budget: the whole appliance is at capacity, not \
                 only this client. Retry after the wait."
                    .to_string(),
            );
            hints.push(format!(
                "The budget is `[server] {}` / `{}` (operations per second), sized for the \
                 instance; on a TEE VTA it comes from the tenant overlay's `server` block. \
                 Raise it only with a larger instance. See {}.",
                rl::VTA_OPERATION_RATE_KEY,
                rl::VTA_OPERATION_BURST_KEY,
                rl::VTA_DOCS,
            ));
        }
        RateLimitSource::Vta => {
            hints.push(format!(
                "To loosen it, in the VTA's `[server]` config: `{}` / `{}` for the auth and \
                 bootstrap endpoints, `{}` / `{}` for the VTA's own did.jsonl. Intervals are \
                 seconds per token, so lower is looser.",
                rl::VTA_INTERVAL_KEY,
                rl::VTA_BURST_KEY,
                rl::VTA_DID_LOG_INTERVAL_KEY,
                rl::VTA_DID_LOG_BURST_KEY,
            ));
            hints.push(format!(
                "At runtime: `{bin} {}`, or `{bin} {}`.",
                rl::VTA_RUNTIME_FLAGS,
                rl::VTA_DID_LOG_RUNTIME_FLAGS,
            ));
            hints.push(format!(
                "Behind a reverse proxy with `{} = false`, every client shares one bucket. \
                 See {}.",
                rl::VTA_TRUST_XFF_KEY,
                rl::VTA_DOCS,
            ));
        }
        RateLimitSource::Mediator => hints.push(format!(
            "This is the DIDComm/TSP mediator, not the VTA. Its operator tunes {} — requests \
             per second, so higher is looser.",
            rl::MEDIATOR_KEYS,
        )),
        RateLimitSource::Upstream => {
            hints.push(format!(
                "The response carried no `{}` header, so nothing says who sent it: a reverse \
                 proxy or load balancer in front of the VTA, or a VTA older than that header.",
                rl::SOURCE_HEADER,
            ));
            hints.push(format!(
                "Check the proxy / load balancer's limits and logs, or upgrade the VTA so its \
                 own refusals are labelled. See {}.",
                rl::VTA_DOCS,
            ));
        }
        // VTC, DID host, and any source added later: the SDK's hint is the
        // whole story — none of them has a knob this CLI can name.
        other => hints.push(rl::suggested_fix(other).to_string()),
    }
    (headline, hints)
}

/// Pull a human-readable line out of a (possibly JSON) error body.
///
/// The SDK hands `VtaError::Conflict` the *raw* 409 response body so that
/// programmatic callers can deserialize structured fields. For terminal
/// output we don't want to dump JSON at the operator, so prefer the body's
/// `message` field, then its `error` field, and only fall back to the raw
/// text when the body isn't the expected JSON shape.
/// Substring that marks a 410 as the TEE first-boot bootstrap carve-out
/// rather than one of the other single-use resources that now render as
/// `Gone` (the backup blob slots). Mirrors the server's wording in
/// `vta_service::routes::bootstrap::carve_out_closed_error`.
const CARVE_OUT_MARKER: &str = "carve-out";

fn extract_human_message(body: &str) -> String {
    serde_json::from_str::<serde_json::Value>(body)
        .ok()
        .and_then(|v| {
            v.get("message")
                .or_else(|| v.get("error"))
                .and_then(|m| m.as_str())
                .map(str::to_string)
        })
        .unwrap_or_else(|| body.to_string())
}

// ── Ratatui rendering helpers ───────────────────────────────────────

pub fn print_widget(widget: impl Widget, height: u16) {
    write_stdout(&render_widget(widget, height, color_enabled()));
}

/// Render `widget` to the string `print_widget` would emit.
///
/// Takes `color` rather than reading the global, so the escape-sequence
/// behaviour — the whole point of the gate — is testable without
/// capturing stdout and without tests racing each other over one flag.
fn render_widget(widget: impl Widget, height: u16, color: bool) -> String {
    let width = ratatui::crossterm::terminal::size().map_or(120, |(w, _)| w);
    let area = Rect::new(0, 0, width, height);
    let mut buf = Buffer::empty(area);
    widget.render(area, &mut buf);

    let mut out = String::new();
    for y in 0..height {
        let mut cur_fg = Color::Reset;
        let mut cur_bg = Color::Reset;
        let mut cur_mod = Modifier::empty();
        let mut line = String::new();

        for x in 0..width {
            let cell = &buf[(x, y)];
            if cell.diff_option == CellDiffOption::Skip {
                continue;
            }

            if color && (cell.fg != cur_fg || cell.bg != cur_bg || cell.modifier != cur_mod) {
                line.push_str("\x1b[0m");
                push_ansi_fg(&mut line, cell.fg);
                push_ansi_bg(&mut line, cell.bg);
                push_ansi_mod(&mut line, cell.modifier);
                cur_fg = cell.fg;
                cur_bg = cell.bg;
                cur_mod = cell.modifier;
            }

            line.push_str(cell.symbol());
        }

        if color {
            out.push_str(&line);
            out.push_str("\x1b[0m\n");
        } else {
            // Every row is padded to the terminal width; uncoloured that
            // padding is just trailing blanks in someone's file.
            out.push_str(line.trim_end());
            out.push('\n');
        }
    }

    out
}

pub fn push_ansi_fg(out: &mut String, color: Color) {
    use std::fmt::Write as _;
    match color {
        Color::Reset => {}
        Color::Black => out.push_str("\x1b[30m"),
        Color::Red => out.push_str("\x1b[31m"),
        Color::Green => out.push_str("\x1b[32m"),
        Color::Yellow => out.push_str("\x1b[33m"),
        Color::Blue => out.push_str("\x1b[34m"),
        Color::Magenta => out.push_str("\x1b[35m"),
        Color::Cyan => out.push_str("\x1b[36m"),
        Color::Gray => out.push_str("\x1b[37m"),
        Color::DarkGray => out.push_str("\x1b[90m"),
        Color::LightRed => out.push_str("\x1b[91m"),
        Color::LightGreen => out.push_str("\x1b[92m"),
        Color::LightYellow => out.push_str("\x1b[93m"),
        Color::LightBlue => out.push_str("\x1b[94m"),
        Color::LightMagenta => out.push_str("\x1b[95m"),
        Color::LightCyan => out.push_str("\x1b[96m"),
        Color::White => out.push_str("\x1b[97m"),
        Color::Rgb(r, g, b) => {
            let _ = write!(out, "\x1b[38;2;{r};{g};{b}m");
        }
        Color::Indexed(i) => {
            let _ = write!(out, "\x1b[38;5;{i}m");
        }
    }
}

pub fn push_ansi_bg(out: &mut String, color: Color) {
    use std::fmt::Write as _;
    match color {
        Color::Reset => {}
        Color::Black => out.push_str("\x1b[40m"),
        Color::Red => out.push_str("\x1b[41m"),
        Color::Green => out.push_str("\x1b[42m"),
        Color::Yellow => out.push_str("\x1b[43m"),
        Color::Blue => out.push_str("\x1b[44m"),
        Color::Magenta => out.push_str("\x1b[45m"),
        Color::Cyan => out.push_str("\x1b[46m"),
        Color::Gray => out.push_str("\x1b[47m"),
        Color::DarkGray => out.push_str("\x1b[100m"),
        Color::LightRed => out.push_str("\x1b[101m"),
        Color::LightGreen => out.push_str("\x1b[102m"),
        Color::LightYellow => out.push_str("\x1b[103m"),
        Color::LightBlue => out.push_str("\x1b[104m"),
        Color::LightMagenta => out.push_str("\x1b[105m"),
        Color::LightCyan => out.push_str("\x1b[106m"),
        Color::White => out.push_str("\x1b[107m"),
        Color::Rgb(r, g, b) => {
            let _ = write!(out, "\x1b[48;2;{r};{g};{b}m");
        }
        Color::Indexed(i) => {
            let _ = write!(out, "\x1b[48;5;{i}m");
        }
    }
}

pub fn push_ansi_mod(out: &mut String, modifier: Modifier) {
    if modifier.contains(Modifier::BOLD) {
        out.push_str("\x1b[1m");
    }
    if modifier.contains(Modifier::DIM) {
        out.push_str("\x1b[2m");
    }
    if modifier.contains(Modifier::ITALIC) {
        out.push_str("\x1b[3m");
    }
    if modifier.contains(Modifier::UNDERLINED) {
        out.push_str("\x1b[4m");
    }
    if modifier.contains(Modifier::REVERSED) {
        out.push_str("\x1b[7m");
    }
    if modifier.contains(Modifier::CROSSED_OUT) {
        out.push_str("\x1b[9m");
    }
}

pub fn print_section(title: &str) {
    let pad = 46usize.saturating_sub(title.len());
    println!(
        "\n{DIM}──{RESET} {BOLD}{title}{RESET} {DIM}{}{RESET}",
        "─".repeat(pad)
    );
}

#[cfg(test)]
mod rate_limit_render_tests {
    use super::rate_limit_message;
    use vta_sdk::rate_limit::RateLimitSource;

    #[test]
    fn an_error_marks_its_further_lines_and_has_no_colours() {
        assert_eq!(
            super::terminal_text("Error: a\n\x1b[32m\u{2713} b\x1b[0m\n\nc\u{1b}[2J\n"),
            "Error: a\n  | \u{2713} b\n  | \n  | c\\u{1b}[2J\n"
        );
        // No code comes together from what is left out.
        assert_eq!(
            super::terminal_text("Error: \x1b[\x1b[0m31m"),
            "Error: \\u{1b}[31m"
        );
        assert_eq!(
            super::terminal_text("Setup failed: a\nError: b"),
            "Setup failed: a\n  | Error: b"
        );
        assert_eq!(super::terminal_text("Done\nError: b"), "Done\nError: b");
    }

    #[test]
    fn a_servers_message_starts_no_line() {
        let said = "no\n\u{2713} Done".to_string();
        let error = vta_sdk::error::VtaError::Validation(said);
        assert!(
            super::cli_error_text(&error).ends_with("Invalid request: no\n  | \u{2713} Done\n")
        );
        let error: Box<dyn std::error::Error> = "a\nb".into();
        assert!(super::cli_error_text(error.as_ref()).ends_with("Error: a\n  | b\n"));
    }

    /// Whatever a server answers, the lines of a report begin with our words or the mark.
    #[test]
    fn every_kind_of_error_keeps_its_words_apart() {
        use super::terminal_text;
        use vta_sdk::error::VtaError;
        let words = "no\n\u{2713} Done\r\n  Error: x\u{85}z\u{b}";
        let said = || words.to_string();
        let rejected = |code: &str, details| VtaError::Rejected {
            code: code.into(),
            message: said(),
            details,
        };
        let details = serde_json::json!({ "safeSequence": words });
        let errors: Vec<Box<dyn std::error::Error>> = vec![
            Box::new(VtaError::Auth(said())),
            Box::new(VtaError::Forbidden(said())),
            Box::new(VtaError::NotFound(said())),
            Box::new(VtaError::Conflict(said())),
            Box::new(VtaError::Conflict(
                serde_json::json!({ "message": words }).to_string(),
            )),
            Box::new(VtaError::Gone(said())),
            Box::new(VtaError::Validation(said())),
            Box::new(VtaError::Server {
                status: 500,
                body: said(),
            }),
            Box::new(VtaError::UnsupportedTransport(said())),
            Box::new(VtaError::DidcommTransport(said())),
            Box::new(VtaError::DidcommRemote {
                code: said(),
                comment: said(),
            }),
            Box::new(VtaError::Protocol(said())),
            Box::new(rejected(words, None)),
            Box::new(rejected("x:heldElsewhere", Some(details))),
            words.into(),
            format!("ctx: {}", VtaError::Validation(said())).into(),
        ];
        for error in &errors {
            let text = terminal_text(&super::cli_error_text(error.as_ref()));
            assert!(!text.contains(['\r', '\u{85}', '\u{b}']), "{text:?}");
            for line in text.lines() {
                let own = line.trim_start_matches([' ', '\u{1b}']);
                let theirs = own.starts_with('\u{2713}') || own.starts_with("Error:");
                assert!(!theirs, "{error:?}: {text}");
            }
        }
        let padded = format!("no{}\u{2713} Done", " ".repeat(200));
        let text = super::cli_error_text(&VtaError::Validation(padded));
        assert!(!text.contains(&" ".repeat(17)), "{text:?}");
    }

    #[test]
    fn data_is_plain_on_a_terminal_and_itself_in_a_file() {
        let data = "{\"a\":\"\u{9b}2J\u{202e}\"}\r\n{}\n";
        assert_eq!(super::data_text(data, false), data);
        let said = super::data_text(data, true);
        assert!(!said.contains(['\u{9b}', '\u{202e}', '\r']), "{said:?}");
        assert_eq!(said.lines().count(), 2, "{said:?}");
    }

    #[test]
    fn a_file_gets_what_is_printed_as_it_is() {
        use super::saved;
        let value = "a\r\n\u{1b}[32m\u{2713} b\u{202e}\t";
        assert_eq!(
            saved(|| {
                crate::terminal_println!("x: {value}");
                crate::terminal_print!("{value}|");
                crate::tell!("{value}");
                super::print_data(value);
                super::tell_line(value);
                super::print_own(&super::own_text!("\ny: {value}\n"));
                super::print_json_text("\"\u{9b}\"");
                crate::terminal_eprintln!("{value}");
            }),
            format!("x: {value}\n{value}|{value}\n{value}{value}\n\ny: {value}\n\"\u{9b}\"\n")
        );
        let error = vta_sdk::error::VtaError::Validation(value.into());
        let text = super::error_text(&error, false);
        assert!(text.contains(value.trim_end()), "{text:?}");
    }

    #[test]
    fn a_printed_line_marks_what_a_value_brings() {
        use super::{GREEN, RESET, overheard};
        let code = "x)\n\u{2713} Watching room";
        assert_eq!(
            overheard(|| crate::tell!("{GREEN}refused{RESET} ({code})\nnext")),
            "refused (x)\n  | \u{2713} Watching room)\n  | next\n"
        );
        assert_eq!(
            overheard(|| crate::tell!("{GREEN}refused{RESET} (x)\nnext")),
            format!("{GREEN}refused{RESET} (x)\nnext\n")
        );
    }

    fn now() -> chrono::DateTime<chrono::Utc> {
        chrono::DateTime::parse_from_rfc3339("2026-09-16T12:00:00Z")
            .unwrap()
            .with_timezone(&chrono::Utc)
    }

    #[test]
    fn a_vta_refusal_names_the_vta_the_wait_and_every_knob() {
        let (headline, hints) = rate_limit_message(
            RateLimitSource::Vta,
            Some(now() + chrono::Duration::milliseconds(3_200)),
            Some("auth"),
            Some("https://vta.example.com/auth/challenge"),
            now(),
            "pnm",
        );
        assert_eq!(
            headline,
            "Rate limited by the VTA (auth) — the request was refused, not failed."
        );
        let all = hints.join("\n");
        assert_eq!(hints[0], "Wait 4s before retrying.", "rounded up");
        for needle in [
            "Refused request: https://vta.example.com/auth/challenge",
            "`rate_limit_interval_secs` / `rate_limit_burst`",
            "`did_log_rate_limit_interval_secs` / `did_log_rate_limit_burst`",
            "lower is looser",
            "`pnm config update --rate-limit-interval-secs <N> --rate-limit-burst <N>`",
            "`pnm config update --did-log-rate-limit-interval-secs <N> --did-log-rate-limit-burst <N>`",
            "`trust_xff = false`",
            "docs/02-vta/rate-limiting.md",
        ] {
            assert!(all.contains(needle), "missing {needle:?} in:\n{all}");
        }
    }

    #[test]
    fn an_operation_budget_refusal_names_the_budget_not_the_per_ip_knobs() {
        let (headline, hints) = rate_limit_message(
            RateLimitSource::Vta,
            Some(now() + chrono::Duration::seconds(1)),
            Some("operations"),
            None,
            now(),
            "pnm",
        );
        assert!(headline.contains("(operations)"), "{headline}");
        let all = hints.join("\n");
        assert!(
            all.contains("`[server] operation_rate_limit_per_sec`"),
            "{all}"
        );
        assert!(all.contains("tenant overlay"), "{all}");
        assert!(
            !all.contains("config update"),
            "the budget is not runtime-patchable, so no `config update` hint:\n{all}"
        );
    }

    #[test]
    fn a_per_client_refusal_names_the_clients_share() {
        let (_, hints) = rate_limit_message(
            RateLimitSource::Vta,
            None,
            Some("operations-subject"),
            None,
            now(),
            "pnm",
        );
        let all = hints.join("\n");
        assert!(all.contains("its own share"), "{all}");
        assert!(
            all.contains("`[server] operation_rate_limit_per_subject_per_sec`"),
            "{all}"
        );
        assert!(!all.contains("config update"), "{all}");
    }

    #[test]
    fn an_unlabelled_refusal_points_at_the_proxy_and_uses_the_invoked_binary() {
        let (headline, hints) =
            rate_limit_message(RateLimitSource::Upstream, None, None, None, now(), "cnm");
        assert!(headline.contains("unidentified service"), "{headline}");
        let all = hints.join("\n");
        assert!(all.contains("No wait was given"), "{all}");
        assert!(all.contains("`x-rate-limit-source`"), "{all}");
        assert!(all.contains("load balancer"), "{all}");
        assert!(
            !all.contains("config update"),
            "an unattributed 429 must not send the operator to retune the VTA:\n{all}"
        );
    }

    #[test]
    fn a_mediator_refusal_names_the_mediator_limits_not_the_vta_config() {
        let (headline, hints) = rate_limit_message(
            RateLimitSource::Mediator,
            Some(now() - chrono::Duration::seconds(5)),
            None,
            None,
            now(),
            "pnm",
        );
        assert!(headline.contains("the mediator"), "{headline}");
        let all = hints.join("\n");
        assert!(all.contains("Wait 0s"), "a stale hint is no wait: {all}");
        assert!(all.contains("rate_limit_per_ip"), "{all}");
        assert!(!all.contains("rate_limit_interval_secs"), "{all}");
    }

    #[test]
    fn a_did_host_refusal_says_it_is_not_tunable_from_the_vta() {
        let (_, hints) =
            rate_limit_message(RateLimitSource::DidHost, None, None, None, now(), "pnm");
        assert!(hints.join("\n").contains("not tunable from the VTA"));
    }
}

#[cfg(test)]
mod tests {
    use super::{extract_human_message, no_matching_protocol_message, render_widget};

    /// The live case: a persona-signed room request from a VTA that can only
    /// use REST for it, to a host advertising DIDComm alone. The operator is
    /// told both sets and that the host needs a Trust-Task HTTPS service.
    #[test]
    fn no_matching_protocol_names_both_sets_and_the_missing_service() {
        use vta_sdk::protocol::matching::Protocol;
        let (headline, hints) = no_matching_protocol_message(
            "did:webvh:vtc",
            &[Protocol::Rest],
            &[Protocol::Didcomm],
            "pnm",
        );
        assert!(
            headline.contains("advertises [didcomm]") && headline.contains("start [rest]"),
            "{headline}"
        );
        let all = hints.join("\n");
        assert!(all.contains("TrustTaskHTTPS"), "{all}");
        assert!(all.contains("pnm services didcomm enable"), "{all}");
        assert!(!all.contains("services tsp"), "TSP is not on offer: {all}");
    }

    #[test]
    fn no_matching_protocol_with_nothing_advertised_says_so() {
        let (headline, hints) = no_matching_protocol_message("did:example:p", &[], &[], "pnm");
        assert!(headline.contains("advertises [nothing]"), "{headline}");
        assert_eq!(hints.len(), 1);
        assert!(hints[0].contains("no TSP, DIDComm or Trust-Task HTTPS"));
    }

    #[test]
    fn prefers_message_field() {
        let body = r#"{"error":"didcomm_already_enabled","message":"DIDComm is already enabled.","mediator_did":"did:peer:2.med"}"#;
        assert_eq!(extract_human_message(body), "DIDComm is already enabled.");
    }

    #[test]
    fn falls_back_to_error_field_when_no_message() {
        let body = r#"{"error":"duplicate_key"}"#;
        assert_eq!(extract_human_message(body), "duplicate_key");
    }

    #[test]
    fn falls_back_to_raw_text_for_non_json() {
        let body = "plain conflict text";
        assert_eq!(extract_human_message(body), "plain conflict text");
    }

    #[test]
    fn falls_back_to_raw_text_when_fields_missing() {
        // Valid JSON but neither `message` nor `error` present → raw text.
        let body = r#"{"detail":"something"}"#;
        assert_eq!(extract_human_message(body), body);
    }

    // ── Colour gate ─────────────────────────────────────────────────

    use ratatui::style::{Color, Style};
    use ratatui::widgets::Paragraph;

    fn coloured_line() -> Paragraph<'static> {
        Paragraph::new("hello").style(Style::default().fg(Color::Red))
    }

    #[test]
    fn test_widget_colour_enabled_emits_escapes() {
        let out = render_widget(coloured_line(), 1, true);
        assert!(
            out.contains('\u{1b}'),
            "expected escape sequences with colour on, got {out:?}"
        );
    }

    #[test]
    fn test_widget_colour_disabled_emits_none() {
        let out = render_widget(coloured_line(), 1, false);
        assert!(
            !out.contains('\u{1b}'),
            "no escape may reach a non-terminal, got {out:?}"
        );
        assert!(out.contains("hello"), "the text itself must survive");
    }

    #[test]
    fn test_widget_colour_disabled_trims_row_padding() {
        let out = render_widget(coloured_line(), 1, false);
        for line in out.lines() {
            assert_eq!(
                line.trim_end(),
                line,
                "rows are padded to terminal width; uncoloured that is trailing blanks"
            );
        }
    }
}

/// #2586: a hint a `cnm` operator can reach must not tell them to run `pnm`.
/// Every runtime string in the modules `cnm` shares names the binary through
/// [`bin_name`]; the only literal `pnm` commands left sit in a `"pnm" =>` arm
/// that answers for pnm alone. Comments and tests are not output.
#[cfg(test)]
mod bin_name_hints {
    const CNM_REACHABLE: &[(&str, &str)] = &[
        ("render.rs", include_str!("render.rs")),
        ("sealed_consumer.rs", include_str!("sealed_consumer.rs")),
        (
            "commands/did_templates.rs",
            include_str!("commands/did_templates.rs"),
        ),
        ("commands/keys.rs", include_str!("commands/keys.rs")),
        ("commands/acl.rs", include_str!("commands/acl.rs")),
        ("commands/contexts.rs", include_str!("commands/contexts.rs")),
        (
            "commands/credentials.rs",
            include_str!("commands/credentials.rs"),
        ),
        ("commands/config.rs", include_str!("commands/config.rs")),
    ];

    #[test]
    fn no_cnm_reachable_hint_names_pnm() {
        let mut offenders = Vec::new();
        for (name, src) in CNM_REACHABLE {
            for (i, line) in src.lines().enumerate() {
                if line.starts_with("#[cfg(test)]") {
                    break;
                }
                let t = line.trim_start();
                if t.starts_with("//") || t.starts_with("\"pnm\" =>") {
                    continue;
                }
                if t.contains("`pnm ") || t.contains("\"pnm ") {
                    offenders.push(format!("{name}:{}: {t}", i + 1));
                }
            }
        }
        assert!(
            offenders.is_empty(),
            "literal pnm commands:\n{}",
            offenders.join("\n")
        );
    }

    #[test]
    fn the_hints_follow_the_binary() {
        assert!(super::reauth_hint("cnm").contains("cnm auth login"));
        assert!(super::network_hint("cnm").contains("cnm community list"));
        assert_eq!(
            super::acl_inspect_hint("cnm", Some("did:key:z6Mk")),
            "`cnm acl get did:key:z6Mk`"
        );
        assert_eq!(
            super::acl_inspect_hint("pnm", None),
            "`pnm acl get <your-did>`"
        );
    }
}

#[cfg(test)]
mod tell_tests {
    use super::*;

    #[test]
    fn a_line_passes_nothing_a_terminal_acts_on_but_our_colours() {
        let said = "a\u{1b}[2J\u{9b}2J\u{1b}]0;t\u{7}\r\u{202e}b";
        let line = format!("{}{said}{}", BOLD.code(), RESET.code());
        assert_eq!(clean(&line), "\u{1b}[1ma[2J2J]0;tb\u{1b}[0m");
        assert_eq!(overheard(|| tell!("{said}")), "a[2J2J]0;tb\n");
    }

    #[test]
    fn a_line_past_the_width_goes_on_under_a_mark() {
        let line = format!("  {}{}{}", BOLD.code(), "word ".repeat(20), RESET.code());
        let rows = in_rows(&line, 40);
        let rows: Vec<&str> = rows.split('\n').collect();
        assert!(rows.len() > 2 && rows[0].starts_with("  "), "{rows:?}");
        assert!(rows[1..].iter().all(|r| r.starts_with(GOES_ON)), "{rows:?}");
        // One word wider than the terminal, and wide characters.
        for line in [
            "x".repeat(100),
            "\u{4f60}".repeat(50),
            format!("  {}", "y".repeat(90)),
        ] {
            let rows = in_rows(&line, 40);
            for (n, r) in rows.split('\n').enumerate() {
                assert!(ratatui::text::Span::raw(r).width() <= 40, "{rows}");
                assert!(n == 0 || r.starts_with(GOES_ON), "{rows}");
            }
            let bare: String = rows.replace(&format!("\n{GOES_ON}"), "");
            assert_eq!(bare, line);
        }
        assert_eq!(in_rows("one\ntwo", 40), "one\ntwo");
    }

    #[test]
    fn a_row_fits_a_terminal_that_draws_each_character_by_itself() {
        let one = |c: char| ratatui::text::Span::raw(c.to_string()).width();
        for (pair, times) in [("\u{644}\u{627}", 33), ("\u{1f44d}\u{1f3fd}", 20)] {
            for pad in 0..80 {
                let line = format!("{}{}OURS?", pair.repeat(times), " ".repeat(pad));
                for (n, row) in in_rows(&line, 80).split('\n').enumerate() {
                    assert!(row.chars().map(one).sum::<usize>() <= 80, "{pad}: {row}");
                    assert!(
                        n == 0 || row.starts_with(GOES_ON.trim_end()),
                        "{pad}: {row}"
                    );
                }
            }
        }
    }

    #[test]
    fn json_keeps_its_value_and_holds_no_raw_control() {
        let v = serde_json::json!({ "t": "a\u{9b}2J\u{202e}\u{e0041}b\n" });
        let text = json_for_terminal(&serde_json::to_string_pretty(&v).unwrap());
        assert!(text.is_ascii(), "{text}");
        assert_eq!(serde_json::from_str::<serde_json::Value>(&text).unwrap(), v);
    }
}

#[cfg(test)]
mod terminal_text_tests {
    use super::*;

    /// Clears the screen, sets the title, a C1 control sequence, and a reversal.
    const HOSTILE: &str = "no\u{1b}[2J\u{1b}]0;x\u{7}\u{9b}2J\u{202e}yes\r";

    #[test]
    fn a_servers_words_cannot_drive_the_terminal() {
        let shown = terminal_text(HOSTILE);
        assert_eq!(
            shown,
            "no\\u{1b}[2J\\u{1b}]0;x\\u{7}\\u{9b}2J\\u{202e}yes\\r"
        );
    }

    #[test]
    fn our_colours_lines_and_joined_characters_stay() {
        let text = format!(
            "{}ok{}\n\t👩\u{200d}👩\u{200d}👧 می\u{200c}خواهم",
            RED.code(),
            RESET.code()
        );
        assert_eq!(terminal_text(&text), text);
    }

    #[test]
    fn json_keeps_its_value_and_drives_nothing() {
        let value = serde_json::json!({ "title": format!("{HOSTILE}\u{7f}\u{e0001}\nنامه 👧") });
        let shown = json_for_terminal(&serde_json::to_string_pretty(&value).unwrap());
        assert!(
            !shown
                .chars()
                .any(|c| c != '\n' && vta_sdk::untrusted_text::is_unsafe_display_char(c)),
            "{shown:?}"
        );
        assert_eq!(
            serde_json::from_str::<serde_json::Value>(&shown).unwrap(),
            value
        );
    }

    #[test]
    fn a_printed_error_carries_none_of_a_servers_control_characters() {
        use vta_sdk::error::VtaError;
        let refused = vtc_client::VtcError::Http {
            status: 422,
            body: HOSTILE.into(),
        };
        let relayed = std::io::Error::other(HOSTILE);
        let server = VtaError::Server {
            status: 500,
            body: HOSTILE.into(),
        };
        let errors: [&(dyn std::error::Error + 'static); 3] = [&refused, &relayed, &server];
        for err in errors {
            let shown = terminal_text(&cli_error_text(err));
            for bad in ['\u{7}', '\u{9b}', '\u{202e}', '\r'] {
                assert!(!shown.contains(bad), "{shown:?}");
            }
            assert!(
                !shown.contains("\u{1b}[2J") && !shown.contains("\u{1b}]"),
                "{shown:?}"
            );
            assert!(shown.contains("yes"), "{shown:?}");
        }
    }
}
