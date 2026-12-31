//! Untrusted text made safe to print to a terminal or write into a log.
//!
//! Strings that arrive from elsewhere — a server's error message, a DID a
//! caller chose, a field of an imported backup file, a value another context
//! member stored — can carry characters a terminal or a log reader acts on:
//!
//! * **Control characters** (Unicode Cc: C0, DEL, C1). `ESC` starts ANSI CSI
//!   and OSC sequences that clear the screen, move the cursor over a warning,
//!   retitle the window or plant a hyperlink; `CR`/`LF` split one log record
//!   into two, the second one forged (CWE-117, CWE-150).
//! * **Format characters** (Unicode Cf). They print as nothing, yet the bidi
//!   overrides and isolates (U+202A–202E, U+2066–2069) reorder what follows
//!   and the zero-width ones hide in plain sight, so a hostile value can make
//!   one DID or URL read as another.
//!
//! [`sanitize_display`] is the one helper every CLI print and tracing field
//! that echoes such text goes through. It escapes those characters visibly
//! (`\n`, `\u{1b}`, `\u{202e}`) rather than dropping them, so the reader can
//! see that something was there, and bounds the length so a megabyte value
//! cannot flood a terminal or a log line.
//!
//! Pure and dependency-free, so it is available under every feature set.

/// The default bound, in characters, [`sanitize_display`] keeps of its input.
/// Long enough for any DID, URL or error message a person reads; short enough
/// that one field cannot flood a terminal or a log record.
pub const DEFAULT_MAX_DISPLAY_CHARS: usize = 512;

/// Escape control and format characters and bound the length to
/// [`DEFAULT_MAX_DISPLAY_CHARS`]. See the [module docs](self).
pub fn sanitize_display(s: &str) -> String {
    sanitize_display_bounded(s, DEFAULT_MAX_DISPLAY_CHARS)
}

/// [`sanitize_display`] with an explicit bound, in characters of the input.
///
/// When the input is longer than `max_chars`, the first `max_chars`
/// characters are kept (escaped) and a marker naming how many were dropped is
/// appended, so a truncated value never passes for the whole of it.
pub fn sanitize_display_bounded(s: &str, max_chars: usize) -> String {
    let mut out = String::with_capacity(s.len().min(max_chars.saturating_mul(4)));
    let mut chars = s.chars();
    for c in chars.by_ref().take(max_chars) {
        push_escaped(&mut out, c);
    }
    let dropped = chars.count();
    if dropped > 0 {
        out.push_str(&format!("…[+{dropped} chars]"));
    }
    out
}

/// Whether `c` must not reach a terminal or a log line as-is: a control
/// character (Unicode Cc), a format character (Unicode Cf), or a line or paragraph separator.
pub fn is_unsafe_display_char(c: char) -> bool {
    c.is_control() || is_format_char(c) || matches!(c, '\u{2028}' | '\u{2029}')
}

fn push_escaped(out: &mut String, c: char) {
    if !is_unsafe_display_char(c) {
        out.push(c);
        return;
    }
    match c {
        '\n' => out.push_str("\\n"),
        '\r' => out.push_str("\\r"),
        '\t' => out.push_str("\\t"),
        c => out.push_str(&format!("\\u{{{:x}}}", u32::from(c))),
    }
}

/// Unicode general category Cf (Format), as of Unicode 16. `std` has no
/// category lookup; the set is small and changes rarely.
fn is_format_char(c: char) -> bool {
    matches!(
        u32::from(c),
        0x00AD
            | 0x0600..=0x0605
            | 0x061C
            | 0x06DD
            | 0x070F
            | 0x0890..=0x0891
            | 0x08E2
            | 0x180E
            | 0x200B..=0x200F
            | 0x202A..=0x202E
            | 0x2060..=0x2064
            | 0x2066..=0x206F
            | 0xFEFF
            | 0xFFF9..=0xFFFB
            | 0x110BD
            | 0x110CD
            | 0x13430..=0x1343F
            | 0x1BCA0..=0x1BCA3
            | 0x1D173..=0x1D17A
            | 0xE0001
            | 0xE0020..=0xE007F
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn plain_text_passes_through_unchanged() {
        let s = "did:web:example.com#key-1 — ünïcödé ok";
        assert_eq!(sanitize_display(s), s);
    }

    #[test]
    fn line_and_paragraph_separators_are_escaped() {
        assert_eq!(
            sanitize_display("a\u{2028}b\u{2029}"),
            "a\\u{2028}b\\u{2029}"
        );
    }

    #[test]
    fn ansi_csi_and_osc_sequences_are_escaped() {
        let s = "a\u{1b}[2J\u{1b}]8;;https://evil.example\u{7}b";
        let out = sanitize_display(s);
        assert!(!out.chars().any(|c| c.is_control()), "{out:?}");
        assert_eq!(out, "a\\u{1b}[2J\\u{1b}]8;;https://evil.example\\u{7}b");
    }

    #[test]
    fn newlines_cannot_forge_a_second_log_line() {
        let out = sanitize_display("did:x\nINFO forged line\r\n");
        assert_eq!(out, "did:x\\nINFO forged line\\r\\n");
    }

    #[test]
    fn c1_controls_and_del_are_escaped() {
        let out = sanitize_display("x\u{9b}31m\u{7f}y");
        assert_eq!(out, "x\\u{9b}31m\\u{7f}y");
    }

    #[test]
    fn bidi_overrides_and_zero_width_characters_are_escaped() {
        let out = sanitize_display("pay\u{202e}lagel\u{2066}\u{200b}\u{feff}");
        assert!(!out.chars().any(is_unsafe_display_char), "{out:?}");
        assert!(
            out.contains("\\u{202e}") && out.contains("\\u{200b}"),
            "{out:?}"
        );
    }

    #[test]
    fn long_input_is_bounded_and_marked() {
        let s = "a".repeat(DEFAULT_MAX_DISPLAY_CHARS + 10);
        let out = sanitize_display(&s);
        assert!(out.starts_with(&"a".repeat(DEFAULT_MAX_DISPLAY_CHARS)));
        assert!(out.ends_with("…[+10 chars]"), "{out}");
    }

    #[test]
    fn bound_counts_characters_not_bytes() {
        assert_eq!(sanitize_display_bounded("éééé", 4), "éééé");
        assert_eq!(sanitize_display_bounded("ééééé", 4), "éééé…[+1 chars]");
        assert_eq!(sanitize_display_bounded("", 0), "");
        assert_eq!(sanitize_display_bounded("x", 0), "…[+1 chars]");
    }
}
