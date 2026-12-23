//! Connection details the handlers cannot read from a document: the client
//! address, `User-Agent`, `Origin` and `Host`, and any cookies a successful
//! `redeem` asks the door to set. Only the HTTPS door supplies them
//! ([`HttpContext::scope`]), so `request` and `redeem` are HTTPS-only.

use std::net::IpAddr;
use std::sync::Arc;

/// What the HTTPS door knows about the connection a document arrived on, and
/// the cookies a handler asks it to set. Absent on every other transport.
pub struct HttpContext {
    pub client_ip: IpAddr,
    pub user_agent: Option<String>,
    pub origin: Option<String>,
    pub host: Option<String>,
    /// Cookies the request carried, as `(name, value)`. Never printed.
    cookies: Vec<(String, String)>,
    set_cookies: std::sync::Mutex<Vec<String>>,
}

/// The request carried two cookies of one name, so which one counts is
/// ambiguous. The door answers such a request without a context.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DuplicateCookie {
    pub name: String,
}

impl std::fmt::Display for DuplicateCookie {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "the request carries two cookies named {}", self.name)
    }
}

impl std::error::Error for DuplicateCookie {}

// Written by hand so a cookie value (a session or binding secret) never
// reaches a log through `{:?}`; only the names are shown.
impl std::fmt::Debug for HttpContext {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let names: Vec<&str> = self.cookies.iter().map(|(n, _)| n.as_str()).collect();
        f.debug_struct("HttpContext")
            .field("client_ip", &self.client_ip)
            .field("user_agent", &self.user_agent)
            .field("origin", &self.origin)
            .field("host", &self.host)
            .field("cookie_names", &names)
            .finish_non_exhaustive()
    }
}

tokio::task_local! {
    static HTTP: Arc<HttpContext>;
}

impl HttpContext {
    pub fn new(
        client_ip: IpAddr,
        user_agent: Option<String>,
        origin: Option<String>,
        host: Option<String>,
    ) -> Arc<Self> {
        Arc::new(Self {
            client_ip,
            user_agent,
            origin,
            host,
            cookies: Vec::new(),
            set_cookies: std::sync::Mutex::new(Vec::new()),
        })
    }

    /// Like [`HttpContext::new`], and also carries the request's cookies.
    /// `cookie_headers` are the values of the request's `Cookie` header(s),
    /// each of the form `a=b; c=d`. Two cookies of one name, in one header or
    /// across headers, are refused: which one counts would be a guess.
    /// Pieces that are not `name=value` are ignored.
    pub fn with_cookies<'a>(
        client_ip: IpAddr,
        user_agent: Option<String>,
        origin: Option<String>,
        host: Option<String>,
        cookie_headers: impl IntoIterator<Item = &'a str>,
    ) -> Result<Arc<Self>, DuplicateCookie> {
        let mut cookies: Vec<(String, String)> = Vec::new();
        for header in cookie_headers {
            for piece in header.split(';') {
                let Some((name, value)) = piece.trim().split_once('=') else {
                    continue;
                };
                let name = name.trim();
                if name.is_empty() {
                    continue;
                }
                if cookies.iter().any(|(n, _)| n == name) {
                    return Err(DuplicateCookie {
                        name: name.to_string(),
                    });
                }
                cookies.push((name.to_string(), value.trim().to_string()));
            }
        }
        Ok(Arc::new(Self {
            client_ip,
            user_agent,
            origin,
            host,
            cookies,
            set_cookies: std::sync::Mutex::new(Vec::new()),
        }))
    }

    /// The value of the request's cookie `name`, if it carried one.
    pub fn cookie(&self, name: &str) -> Option<&str> {
        self.cookies
            .iter()
            .find(|(n, _)| n == name)
            .map(|(_, v)| v.as_str())
    }

    /// Run `fut` with `ctx` visible to the `auth/oob` handlers.
    pub async fn scope<F: std::future::Future>(ctx: Arc<Self>, fut: F) -> F::Output {
        HTTP.scope(ctx, fut).await
    }

    /// The context of the document being handled, if it came over HTTPS.
    pub fn current() -> Option<Arc<Self>> {
        HTTP.try_with(Arc::clone).ok()
    }

    /// Ask the door to send these `Set-Cookie` values with the response. A
    /// host that issues no cookies never calls it.
    pub fn set_cookies(&self, cookies: impl IntoIterator<Item = String>) {
        self.set_cookies
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .extend(cookies);
    }

    /// The cookies a handler asked for, once.
    pub fn take_cookies(&self) -> Vec<String> {
        std::mem::take(&mut *self.set_cookies.lock().unwrap_or_else(|p| p.into_inner()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ip() -> IpAddr {
        IpAddr::from([127, 0, 0, 1])
    }

    #[test]
    fn a_context_returns_the_cookie_it_was_built_with() {
        let ctx = HttpContext::with_cookies(
            ip(),
            None,
            None,
            None,
            ["theme=dark; vti_bind=abc123", "other=x"],
        )
        .unwrap();
        assert_eq!(ctx.cookie("vti_bind"), Some("abc123"));
        assert_eq!(ctx.cookie("theme"), Some("dark"));
        assert_eq!(ctx.cookie("other"), Some("x"));
        assert_eq!(ctx.cookie("missing"), None);
    }

    #[test]
    fn new_carries_no_cookies() {
        let ctx = HttpContext::new(ip(), None, None, None);
        assert_eq!(ctx.cookie("vti_bind"), None);
    }

    #[test]
    fn two_cookies_of_one_name_are_refused() {
        let same_header = HttpContext::with_cookies(ip(), None, None, None, ["a=1; a=2"]);
        assert_eq!(same_header.err().map(|e| e.name), Some("a".to_string()));
        let two_headers = HttpContext::with_cookies(ip(), None, None, None, ["a=1", "b=2; a=1"]);
        assert!(two_headers.is_err());
    }

    #[test]
    fn pieces_that_are_not_name_value_pairs_are_ignored_and_the_rest_still_count() {
        // No `=`, an empty name, stray separators and padding: none of them
        // is a cookie, none is an error, and the real ones survive.
        let ctx = HttpContext::with_cookies(
            ip(),
            None,
            None,
            None,
            ["junk; =orphan; ;; a=1 ;  b = 2 ; c=x=y; d="],
        )
        .unwrap();
        assert_eq!(ctx.cookie("junk"), None);
        assert_eq!(ctx.cookie(""), None);
        assert_eq!(ctx.cookie("a"), Some("1"));
        assert_eq!(ctx.cookie("b"), Some("2"));
        // The value keeps everything after the first `=`.
        assert_eq!(ctx.cookie("c"), Some("x=y"));
        assert_eq!(ctx.cookie("d"), Some(""));
    }

    #[test]
    fn cookie_names_are_case_sensitive_and_a_suffix_is_not_the_name() {
        let ctx = HttpContext::with_cookies(
            ip(),
            None,
            None,
            None,
            ["X__Host-bind=evil; __host-bind=lower"],
        )
        .unwrap();
        assert_eq!(ctx.cookie("__Host-bind"), None);
        assert_eq!(ctx.cookie("__host-bind"), Some("lower"));
        assert_eq!(ctx.cookie("X__Host-bind"), Some("evil"));
        // Two names that differ only in case are two cookies, not a duplicate.
        assert!(HttpContext::with_cookies(ip(), None, None, None, ["A=1; a=2"]).is_ok());
    }

    #[test]
    fn debug_prints_no_cookie_value() {
        let ctx =
            HttpContext::with_cookies(ip(), None, None, None, ["vti_bind=s3cr3t-value"]).unwrap();
        let shown = format!("{ctx:?}");
        assert!(!shown.contains("s3cr3t-value"), "{shown}");
    }
}
