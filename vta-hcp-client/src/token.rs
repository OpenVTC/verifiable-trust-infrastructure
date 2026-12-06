//! The access token, and the scrub every answer passes through (HCP 10.5).

use serde_json::Value;
use zeroize::Zeroizing;

/// An HCP access token: zeroed when dropped, never printed, never handed out.
pub(crate) struct Token(Zeroizing<String>);

impl Token {
    pub(crate) fn new(text: impl Into<String>) -> Self {
        Self(Zeroizing::new(text.into()))
    }

    pub(crate) fn expose(&self) -> &str {
        &self.0
    }

    /// A second copy, for one request, so the state lock is not held across
    /// the round trip that presents it.
    pub(crate) fn duplicate(&self) -> Self {
        Self::new(self.expose())
    }
}

/// Written by hand so the token never reaches a log.
impl std::fmt::Debug for Token {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Token(<redacted>)")
    }
}

/// Remove every `accessToken` member from `value`, and replace any string
/// containing `token`'s text, wherever it is. Applied to everything the client
/// returns, so no answer — whatever it carries — can hand a token to a model or
/// a log. Public so a host can put its own output through the same scrub.
pub fn scrub(value: &mut Value, token: Option<&str>) {
    match value {
        Value::Object(map) => {
            map.remove("accessToken");
            for v in map.values_mut() {
                scrub(v, token);
            }
        }
        Value::Array(items) => {
            for v in items {
                scrub(v, token);
            }
        }
        Value::String(s) => {
            if let Some(token) = token
                && !token.is_empty()
                && s.contains(token)
            {
                *s = "<redacted>".to_string();
            }
        }
        _ => {}
    }
}

/// `text` with `token` scrubbed out of it: a message can quote what was sent.
pub(crate) fn scrub_text(text: &str, token: Option<&str>) -> String {
    let mut value = Value::String(text.to_string());
    scrub(&mut value, token);
    match value {
        Value::String(s) => s,
        _ => String::new(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    const TOKEN: &str = "hcp_at_9f8e7d6c5b4a39281706f5e4d3c2b1a0";

    #[test]
    fn the_token_is_never_printed() {
        let token = Token::new(TOKEN);
        assert!(!format!("{token:?}").contains(TOKEN));
    }

    #[test]
    fn scrub_removes_the_member_and_the_text() {
        let mut v = json!({
            "accessToken": TOKEN,
            "nested": [{ "accessToken": "x" }, format!("prefix {TOKEN} suffix")],
            "keep": "fine",
        });
        scrub(&mut v, Some(TOKEN));
        assert_eq!(v, json!({ "nested": [{}, "<redacted>"], "keep": "fine" }));
        assert_eq!(
            scrub_text(&format!("bad {TOKEN}"), Some(TOKEN)),
            "<redacted>"
        );
        assert_eq!(scrub_text("fine", Some(TOKEN)), "fine");
    }
}
