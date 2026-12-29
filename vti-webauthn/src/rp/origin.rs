//! The relying party's origin, and matching a client's against it.

use url::{Origin, Url};

/// The one origin a relying party accepts ceremonies from.
///
/// Matching is on the origin tuple (scheme, host, port; WHATWG URL
/// §"origin"), so `https://vtc.example.com`, `https://vtc.example.com:443`
/// and `https://VTC.example.com/` are the same origin and
/// `http://vtc.example.com`, `https://vtc.example.com:8443` and
/// `https://a.vtc.example.com` are not. Browsers send the canonical
/// serialisation; the tuple comparison only spares a non-browser client that
/// wrote a default port or a trailing slash.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RpOrigin {
    origin: Origin,
}

impl RpOrigin {
    /// The origin of `url`. `None` if it is opaque (no scheme/host/port
    /// tuple — `data:`, `file:` and the like).
    pub fn from_url(url: &Url) -> Option<Self> {
        let origin = url.origin();
        origin.is_tuple().then_some(Self { origin })
    }

    /// Whether `presented` (a `clientDataJSON` origin) is this origin.
    pub fn matches(&self, presented: &str) -> bool {
        match Url::parse(presented) {
            // An origin has no path, query, fragment or credentials; a value
            // carrying any is not an origin, whatever its tuple.
            Ok(u)
                if u.path() == "/"
                    && u.query().is_none()
                    && u.fragment().is_none()
                    && u.username().is_empty()
                    && u.password().is_none() =>
            {
                let o = u.origin();
                o.is_tuple() && o == self.origin
            }
            Ok(_) => false,
            Err(_) => false,
        }
    }

    /// The canonical serialisation, e.g. `https://vtc.example.com`.
    pub fn serialize(&self) -> String {
        self.origin.ascii_serialization()
    }
}
