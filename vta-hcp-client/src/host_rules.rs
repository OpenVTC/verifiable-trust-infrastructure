//! The host rules of the VTI links specification (VTI-LNK-060) applied to a
//! DID and to the hosts its document names, before the client contacts either.
//!
//! A host is a DNS name of at least two labels and at most 253 characters, no
//! trailing dot, each label 1 to 63 of `a-z`, `0-9` and `-` (not beginning or
//! ending with `-`), the last label not all digits; never an IP address in any
//! form WHATWG host parsing turns into one, never with a port, never
//! `localhost` or a name under `localhost`, `local` or `home.arpa`.
//!
//! The rules apply to the host a DID names (the domain segment of `did:web`
//! `did:webs` and `did:webvh`, percent-decoded, and the `src` host of
//! `did:scid:vh:1`), and to every endpoint host the client contacts. Only a
//! method known to name no host (`did:key`, `did:peer`) has nothing to check;
//! every other method, and any `did:scid` form other than `vh:1`, is refused,
//! because its text cannot be read for a host. These checks are made on the
//! text of the DID **before it is resolved**: resolving a `did:web` is itself a
//! contact, so a DID that breaks the rules is never fetched.

use serde_json::Value;

use crate::one_scan::percent_decode;

/// Whether `host` meets the host rules (VTI-LNK-060).
pub fn host_is_allowed(host: &str) -> bool {
    let labels: Vec<&str> = host.split('.').collect();
    let label_ok = |l: &&str| {
        !l.is_empty()
            && l.len() <= 63
            && !l.starts_with('-')
            && !l.ends_with('-')
            && l.bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
    };
    if host.len() > 253
        || labels.len() < 2
        || !labels.iter().all(label_ok)
        || labels
            .last()
            .is_some_and(|l| l.bytes().all(|b| b.is_ascii_digit()))
        || host == "localhost"
        || [".localhost", ".local", ".home.arpa"]
            .iter()
            .any(|suffix| host.ends_with(suffix))
        || host == "home.arpa"
    {
        return false;
    }
    // A name WHATWG parsing turns into an address (`0x7f.0x1`, `0300.0250.1`)
    // is not a DNS name, whatever its labels look like.
    matches!(
        url::Url::parse(&format!("https://{host}/"))
            .ok()
            .and_then(|u| u.host().map(|h| matches!(h, url::Host::Domain(_)))),
        Some(true)
    )
}

/// The host a DID names, or `None` for a DID that names none (only the
/// methods known to name no host: `did:key`, `did:peer`). `Err` for a method
/// whose host cannot be read from its text, and for every method not known.
fn did_host(did: &str) -> Result<Option<String>, ()> {
    let decode = |s: &str| percent_decode(s).ok_or(());
    // did:web:<domain>[:path…] and did:webs:<domain>[:path…]:<aid>: the domain
    // is the first segment either way.
    if let Some(rest) = did
        .strip_prefix("did:web:")
        .or_else(|| did.strip_prefix("did:webs:"))
    {
        let domain = rest.split(':').next().unwrap_or_default();
        return decode(domain).map(Some);
    }
    if let Some(rest) = did.strip_prefix("did:webvh:") {
        // did:webvh:<scid>:<domain>[:path…]
        let mut parts = rest.split(':');
        parts.next();
        let domain = parts.next().ok_or(())?;
        return decode(domain).map(Some);
    }
    if let Some(rest) = did.strip_prefix("did:scid:vh:1:") {
        // did:scid:vh:1:<scid>?src=<url>
        let query = rest.split_once('?').map(|(_, q)| q).ok_or(())?;
        let src = query
            .split('&')
            .find_map(|p| p.strip_prefix("src="))
            .ok_or(())?;
        let src = decode(src)?;
        let url = url::Url::parse(&src).map_err(|_| ())?;
        // A port is a refusal (it is not a bare host), so keep it visible.
        let host = url.host_str().ok_or(())?;
        return Ok(Some(match url.port() {
            Some(p) => format!("{host}:{p}"),
            None => host.to_string(),
        }));
    }
    // Methods known to name no host. Anything else (an unknown method, another
    // did:scid form, a mediator's DID in a method added later) is refused.
    if did.strip_prefix("did:key:").is_some_and(|r| !r.is_empty())
        || did.strip_prefix("did:peer:").is_some_and(|r| !r.is_empty())
    {
        return Ok(None);
    }
    Err(())
}

/// Whether `did` meets the host rules: a DID that names a host must name an
/// allowed one; a DID of a method known to name none passes; any other DID is
/// refused. Checked on the text, so a DID
/// that fails is never resolved.
pub fn did_is_allowed(did: &str) -> bool {
    match did_host(did) {
        Ok(None) => true,
        Ok(Some(host)) => host_is_allowed(&host),
        Err(()) => false,
    }
}

/// The endpoint hosts a DID document names: every `serviceEndpoint` that is a
/// URL (`http`, `https`, `ws`, `wss`), as a string or as a `uri` member of an
/// object, or of an array of either. A DID endpoint (a mediator) is returned
/// by [`endpoint_dids`] instead.
fn endpoint_values(doc: &Value) -> Vec<String> {
    fn collect(v: &Value, out: &mut Vec<String>) {
        match v {
            Value::String(s) => out.push(s.clone()),
            Value::Array(a) => a.iter().for_each(|x| collect(x, out)),
            Value::Object(o) => {
                if let Some(uri) = o.get("uri") {
                    collect(uri, out);
                }
            }
            _ => {}
        }
    }
    let mut out = Vec::new();
    if let Some(services) = doc.get("service").and_then(Value::as_array) {
        for service in services {
            if let Some(endpoint) = service.get("serviceEndpoint") {
                collect(endpoint, &mut out);
            }
        }
    }
    out
}

/// The DIDs a document's service endpoints name (a mediator, for TSP and
/// DIDComm).
pub fn endpoint_dids(doc: &Value) -> Vec<String> {
    endpoint_values(doc)
        .into_iter()
        .filter(|e| e.starts_with("did:"))
        .collect()
}

/// Whether every URL endpoint in `doc` has an allowed host. A URL that does
/// not parse, or has no host or a port, fails.
pub fn endpoints_are_allowed(doc: &Value) -> bool {
    endpoint_values(doc)
        .into_iter()
        .filter(|e| !e.starts_with("did:"))
        .all(|e| {
            let Ok(url) = url::Url::parse(&e) else {
                return false;
            };
            matches!(url.scheme(), "http" | "https" | "ws" | "wss")
                && url.port().is_none()
                && url.username().is_empty()
                && url.host_str().is_some_and(host_is_allowed)
        })
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    /// VTI-LNK-060, the hosts it names as failing and the ones it accepts.
    #[test]
    fn the_host_rules_of_vti_lnk_060() {
        for ok in ["vta.example.org", "a-b.example.com", "x1.y2.example"] {
            assert!(host_is_allowed(ok), "{ok}");
        }
        for bad in [
            "localhost",
            "vta.localhost",
            "printer.local",
            "router.home.arpa",
            "home.arpa",
            "example",
            "example.org:8443",
            "Example.org",
            "example.org.",
            "-a.example.org",
            "a-.example.org",
            "a_b.example.org",
            "1.2.3.4",
            "10.0.0.1",
            "example.123",
            "0x7f.0x1",
            "[::1]",
            "",
            &"a.".repeat(130),
        ] {
            assert!(!host_is_allowed(bad), "{bad}");
        }
    }

    /// The DIDs the specification names: `did:web:localhost` and
    /// `did:web:example.com%3A8443` both fail; DIDs with no host pass.
    #[test]
    fn a_did_is_checked_on_its_text() {
        for ok in [
            "did:web:vta.example.org",
            "did:web:vta.example.org:users:alice",
            "did:webvh:QmScid:vta.example.org",
            "did:webvh:QmScid:vta.example.org:path",
            "did:scid:vh:1:QmScid?src=https%3A%2F%2Fvta.example.org%2Fa",
            "did:key:z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK",
            "did:peer:2.Vz6Mk.Ez6LS",
        ] {
            assert!(did_is_allowed(ok), "{ok}");
        }
        for bad in [
            "did:web:localhost",
            "did:web:example.com%3A8443",
            "did:web:10.0.0.1",
            "did:web:",
            "did:web:%zz",
            "did:webvh:QmScid:localhost",
            "did:webvh:QmScid",
            "did:scid:vh:1:QmScid?src=http%3A%2F%2Flocalhost%3A8000%2Fa",
            "did:scid:vh:1:QmScid",
        ] {
            assert!(!did_is_allowed(bad), "{bad}");
        }
    }

    /// VTI-LNK-060 and every DID method that names a host: `did:webs` names
    /// one, so it is checked like `did:web`; a method the rules do not know is
    /// refused rather than passed as a DID with no host.
    #[test]
    fn a_did_that_names_a_host_is_never_passed_unchecked() {
        for ok in [
            "did:webs:vta.example.org:EAbc123",
            "did:webs:vta.example.org:users:alice:EAbc123",
        ] {
            assert!(did_is_allowed(ok), "{ok}");
        }
        for bad in [
            // did:webs names a host, so the host rules apply to it.
            "did:webs:localhost:EAbc123",
            "did:webs:localhost%3A8000:EAbc123",
            "did:webs:10.0.0.1:EAbc123",
            "did:webs:192.168.1.5:users:alice:EAbc123",
            "did:webs:router.home.arpa:EAbc123",
            "did:webs:vta.example.org%3A8443:EAbc123",
            "did:webs:",
            "did:webs:%zz:EAbc123",
            // A mediator named by a document is a DID like any other.
            "did:webs:mediator.localhost:EAbc123",
            // Another did:scid form than vh:1 is not read, so it is refused.
            "did:scid:vh:2:QmScid?src=https%3A%2F%2Fvta.example.org%2Fa",
            "did:scid:v2:QmScid?src=http%3A%2F%2Flocalhost%2Fa",
            "did:scid:QmScid",
            // A method the rules do not know may name any host.
            "did:ethr:0xb9c5714089478a327f09197987f16f9e5d936e8a",
            "did:example:localhost",
            "did:unknown:10.0.0.1",
            "did:",
            "did:key",
            "did:peer",
            "not a did",
            "",
        ] {
            assert!(!did_is_allowed(bad), "{bad}");
        }
    }

    /// A mediator DID in a document's endpoints is refused by the same rule.
    #[test]
    fn a_mediator_did_that_names_an_internal_host_is_refused() {
        let doc = json!({ "service": [
            { "type": "TSPTransport", "serviceEndpoint": "did:webs:localhost:EAbc123" },
            { "type": "DIDCommMessaging", "serviceEndpoint": [{ "uri": "did:unknown:10.0.0.1" }] },
        ]});
        let dids = endpoint_dids(&doc);
        assert_eq!(dids.len(), 2);
        assert!(dids.iter().all(|d| !did_is_allowed(d)));
    }

    #[test]
    fn endpoints_are_read_from_a_document() {
        let doc = json!({ "service": [
            { "type": "TSPTransport", "serviceEndpoint": "did:web:mediator.example.org" },
            { "type": "DIDCommMessaging", "serviceEndpoint": [{ "uri": "did:web:other.example.org" }] },
            { "type": "VTARest", "serviceEndpoint": "https://vta.example.org/api" },
        ]});
        assert_eq!(
            endpoint_dids(&doc),
            vec!["did:web:mediator.example.org", "did:web:other.example.org"]
        );
        assert!(endpoints_are_allowed(&doc));
        for url in [
            "https://127.0.0.1/api",
            "https://vta.example.org:8443/api",
            "https://localhost/api",
            "ftp://vta.example.org/",
            "not a url",
        ] {
            let bad = json!({ "service": [{ "type": "VTARest", "serviceEndpoint": url }] });
            assert!(!endpoints_are_allowed(&bad), "{url}");
        }
    }
}
