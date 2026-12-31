//! Private to the library and to `vtc`, which both declare it.

/// A value that has no white space, such as a DID, for a line on the terminal: every character
/// but visible ASCII is escaped, so that it reads as one word however long it is.
pub(crate) fn one_word(did: &str) -> String {
    let mut out = String::new();
    let mut chars = did.chars();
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

#[cfg(test)]
mod tests {
    use super::*;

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
