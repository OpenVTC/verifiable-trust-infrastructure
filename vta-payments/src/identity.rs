//! The agent-identity interface: signing the VTA's outbound requests so a
//! seller can recognise who is asking.
//!
//! Web Bot Auth (HTTP message signatures, RFC 9421) is the first; a card
//! network's own agent directory is another (payments.md §3). The adapter
//! says which parts of a request are covered and builds the headers. The key
//! is the VTA's, and signing goes through its audited signing door: the same
//! prepare and finish shape as `vta-signing`.

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

use crate::model::RailId;

/// An agent-identity scheme's description of itself.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct IdentityDescriptor {
    /// The adapter's identifier, in reverse-domain form.
    pub id: RailId,
    /// The scheme version the adapter is pinned to.
    pub version: String,
}

/// The parts of an outbound request a signature covers.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OutboundRequest {
    /// The method, upper case.
    pub method: String,
    /// The host and port the request goes to.
    pub authority: String,
    /// The path and query.
    pub path: String,
    /// The `Content-Digest` of the body, when there is one.
    pub content_digest: Option<String>,
    /// When the signature is made.
    pub created: DateTime<Utc>,
    /// The identifier of the signing key, as the seller resolves it.
    pub key_id: String,
}

/// A request ready to be signed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PreparedSignature {
    /// The bytes the key signs.
    pub signing_input: Vec<u8>,
    /// What the adapter needs to finish, opaque to the caller.
    pub state: String,
}

/// Signs outbound requests under one identity scheme.
pub trait AgentIdentity: Send + Sync {
    /// What this scheme adapter is.
    fn describe(&self) -> IdentityDescriptor;

    /// The bytes to sign for `request`.
    fn prepare(&self, request: &OutboundRequest) -> PreparedSignature;

    /// The headers to add, given the signature over the prepared bytes.
    fn finish(&self, prepared: PreparedSignature, signature: &[u8]) -> Vec<(String, String)>;
}
