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
//! * **Line and paragraph separators, and characters that show nothing or look blank** without being
//!   either of the above: variation selectors, Hangul fillers, the braille blank, tag characters.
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
/// character (Unicode Cc), a format character (Unicode Cf), a line or
/// paragraph separator, or a character that shows nothing or looks blank.
///
/// The one list everything that shows or accepts such text starts from. Text
/// in any script or with emoji needs three of them, U+200C, U+200D and U+FE0F:
/// a caller that keeps running text rather than one value allows those.
pub fn is_unsafe_display_char(c: char) -> bool {
    c.is_control() || is_format_char(c) || is_unseen_char(c)
}

/// The line and paragraph separators, what else Unicode says to ignore where it
/// cannot be shown (Default_Ignorable_Code_Point), and the blank symbols.
fn is_unseen_char(c: char) -> bool {
    matches!(
        u32::from(c),
        0x034F
            | 0x115F..=0x1160
            | 0x17B4..=0x17B5
            | 0x180B..=0x180F
            | 0x2028..=0x2029
            | 0x2065
            | 0x2800
            | 0x3164
            | 0xFE00..=0xFE0F
            | 0xFFA0
            | 0xFFF0..=0xFFF8
            | 0x1D159
            | 0xE0000..=0xE0FFF
    )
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
    fn separators_and_characters_that_show_nothing_are_escaped() {
        for c in "\u{2028}\u{2029}\u{34f}\u{115f}\u{1160}\u{17b4}\u{180b}\u{180f}\u{2065}\u{2800}\
                  \u{3164}\u{fe00}\u{fe0f}\u{ffa0}\u{fff0}\u{1d159}\u{e0000}\u{e0080}\u{e0100}\u{e01ef}"
            .chars()
        {
            assert_eq!(
                sanitize_display(&c.to_string()),
                format!("\\u{{{:x}}}", u32::from(c))
            );
        }
        let text = "e\u{301} — 名前 العضوية \u{1f468}";
        assert_eq!(sanitize_display(text), text);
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
