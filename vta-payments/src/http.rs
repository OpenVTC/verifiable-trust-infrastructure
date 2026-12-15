//! The one way an adapter reaches the network.
//!
//! The core holds no HTTP client. An adapter that speaks HTTP takes an
//! [`HttpFetch`], which `vta-service` implements over the workspace's guarded
//! client (timeouts, no private addresses, a capped body). Tests script one.

use std::fmt;

use async_trait::async_trait;

/// A request to a seller or a provider.
#[derive(Clone, PartialEq, Eq)]
pub struct HttpRequest {
    /// `GET` or `POST`.
    pub method: &'static str,
    /// The address. An implementation refuses anything but `https`.
    pub url: String,
    /// The header fields. A value may be a credential: never logged.
    pub headers: Vec<(String, String)>,
    /// The body.
    pub body: Vec<u8>,
}

impl fmt::Debug for HttpRequest {
    /// Names the header fields and withholds their values: one may pay.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let names: Vec<&str> = self.headers.iter().map(|(name, _)| name.as_str()).collect();
        f.debug_struct("HttpRequest")
            .field("method", &self.method)
            .field("url", &self.url)
            .field("headers", &names)
            .field("body_len", &self.body.len())
            .finish()
    }
}

/// An answer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HttpResponse {
    /// The status code.
    pub status: u16,
    /// The header fields, one entry per line received, so a field sent
    /// several times appears several times.
    pub headers: Vec<(String, String)>,
    /// The body, capped by the implementation.
    pub body: Vec<u8>,
}

impl HttpResponse {
    /// Every value of a header field, matched without regard to case.
    pub fn header_values<'a>(&'a self, name: &'a str) -> impl Iterator<Item = &'a str> {
        self.headers
            .iter()
            .filter(move |(field, _)| field.eq_ignore_ascii_case(name))
            .map(|(_, value)| value.as_str())
    }
}

/// The request got no answer.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum HttpError {
    /// The address is not allowed: not `https`, or a private address.
    #[error("the address is not allowed")]
    Refused,
    /// No answer arrived. If the request could move money, whether it did is
    /// not known.
    #[error("no answer")]
    NoAnswer,
    /// The answer was larger than the cap.
    #[error("the answer was too large")]
    TooLarge,
}

/// Sends one request and returns its answer, following no redirect.
#[async_trait]
pub trait HttpFetch: Send + Sync {
    /// Sends `request`.
    async fn send(&self, request: HttpRequest) -> Result<HttpResponse, HttpError>;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_requests_debug_output_withholds_header_values() {
        let request = HttpRequest {
            method: "GET",
            url: "https://seller.example/x".to_owned(),
            headers: vec![("Authorization".to_owned(), "Payment c2VjcmV0".to_owned())],
            body: Vec::new(),
        };
        let printed = format!("{request:?}");
        assert!(printed.contains("Authorization"));
        assert!(!printed.contains("c2VjcmV0"), "{printed}");
    }

    #[test]
    fn header_values_match_without_regard_to_case_and_keep_repeats() {
        let response = HttpResponse {
            status: 402,
            headers: vec![
                ("www-authenticate".to_owned(), "a".to_owned()),
                ("WWW-Authenticate".to_owned(), "b".to_owned()),
                ("content-type".to_owned(), "c".to_owned()),
            ],
            body: Vec::new(),
        };
        let values: Vec<&str> = response.header_values("WWW-Authenticate").collect();
        assert_eq!(values, ["a", "b"]);
    }
}
