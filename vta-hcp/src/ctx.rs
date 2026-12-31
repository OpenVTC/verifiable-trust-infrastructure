//! What an HCP operation runs with: [`HcpCtx`], and the facts the spine
//! proved about the request ([`RequestOrigin`], [`ManagementAuthority`]).
//!
//! Requirements: HCP 3.2.3 (the Management Client), 5.4; VTI-ACL-001 (a party
//! with no ACL entry acts here with zero authority, the divergence of hcp.md
//! §12); the suite's questions 22, 53 and 56.
//!
//! The spine (`vta-service/src/trust_tasks/hcp.rs`, task A8) authenticates;
//! this crate decides. The spine verifies the transport sender (TSP or DIDComm
//! authcrypt) and the document proof, then builds a [`RequestOrigin`] carrying
//! what it proved and nothing it did not: a request with no proof has no
//! proven issuer, and the per-request check refuses it when it carries a token
//! (the suite's question 53; hcp.md §4.2, "A proof on every token-carrying
//! request").
//!
//! The Context Client is admitted with no ACL entry and zero authority
//! (hcp.md §4.3, §11 decision 6): nothing in a [`RequestOrigin`] is authority.
//! Authority is a [`VerifiedGrant`](crate::VerifiedGrant), from a token, or a
//! [`ManagementAuthority`], from the enrolled admin DID (§4.4).
//!
//! The `subject.id` and disclosure-`ref` secrets are reached only through key
//! custody (hcp.md §3; the root `CLAUDE.md`, "Key custody"): this crate sees
//! [`HcpKeys`], which `vta-service` implements over
//! `operations::key_custody`, and never the secret.

use std::fmt;

use async_trait::async_trait;
use serde::{Deserialize, Serialize};
use std::time::{Instant, SystemTime};
use vta_audit::SharedAuditSink;

use crate::error::{HcpError, NotPermittedCause};
use crate::model::{EntryId, GrantId};
use crate::policy::HcpPolicy;
use crate::store::HcpStores;
use crate::vc_evidence::CredentialSources;

/// A verifiable identifier (a DID) as the VTA compares it: exactly, octet for
/// octet. A client's VID is its `client.id` (the suite's question 23).
#[derive(Clone, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(transparent)]
pub struct Vid(String);

impl Vid {
    /// Wrap an identifier as the spine received it.
    #[must_use]
    pub fn new(vid: impl Into<String>) -> Self {
        Self(vid.into())
    }

    /// The identifier.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Debug for Vid {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Vid({})", self.0)
    }
}

impl fmt::Display for Vid {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// The transport a request arrived over. Recorded on every audit row (the
/// `channel` of a `VtaOperation`), because the same request under the same
/// authority must reach the same decision on every transport.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
#[non_exhaustive]
pub enum Transport {
    /// TSP 1.0 under the `tsp/0.3` binding: sealed and signed by the sender.
    Tsp,
    /// DIDComm v2 authcrypt.
    Didcomm,
    /// REST. `hcp/*` is refused over REST in V0 (hcp.md §4.2, §11 decision 5);
    /// the variant exists so the refusal can be audited with its channel.
    Rest,
}

impl Transport {
    /// The audit `channel` string.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Tsp => "tsp",
            Self::Didcomm => "didcomm",
            Self::Rest => "rest",
        }
    }
}

/// What the spine proved about one `hcp/*` request document. Facts, not
/// authority.
#[derive(Debug, Clone)]
pub struct RequestOrigin {
    sender: Vid,
    proven_issuer: Option<Vid>,
    transport: Transport,
    document_id: String,
    thread_id: Option<String>,
}

impl RequestOrigin {
    /// Built by the spine after the transport and proof checks.
    ///
    /// - `sender`: the transport-authenticated sender (TSP `VID_sndr`, the
    ///   DIDComm authcrypt `skid`'s DID).
    /// - `proven_issuer`: the document's `issuer`, **only** when its `proof`
    ///   verified for `authentication` under that issuer's DID document;
    ///   `None` when the document carried no proof.
    /// - `document_id`, `thread_id`: the document's `id` and `threadId`.
    #[must_use]
    pub fn new(
        sender: Vid,
        proven_issuer: Option<Vid>,
        transport: Transport,
        document_id: impl Into<String>,
        thread_id: Option<String>,
    ) -> Self {
        Self {
            sender,
            proven_issuer,
            transport,
            document_id: document_id.into(),
            thread_id,
        }
    }

    /// The transport-authenticated sender.
    #[must_use]
    pub fn sender(&self) -> &Vid {
        &self.sender
    }

    /// The proven `issuer`, or `None` for a request with no proof.
    #[must_use]
    pub fn proven_issuer(&self) -> Option<&Vid> {
        self.proven_issuer.as_ref()
    }

    /// The transport.
    #[must_use]
    pub fn transport(&self) -> Transport {
        self.transport
    }

    /// The document's `id`.
    #[must_use]
    pub fn document_id(&self) -> &str {
        &self.document_id
    }

    /// The document's `threadId`, if it set one.
    #[must_use]
    pub fn thread_id(&self) -> Option<&str> {
        self.thread_id.as_deref()
    }
}

/// The person's Management Client acting with no `accessToken` (hcp.md §4.4,
/// §11 decision 7; the suite's question 56): Keyring, as the admin DID the
/// person enrolled.
///
/// Built by [`ManagementAuthority::from_listed_key`] (the sender is the proven
/// `issuer`, a key on the Management Client list) or
/// [`ManagementAuthority::from_enrolled_admin`] (its one-key form), which hold
/// the rule. The spine supplies the list after its ACL check
/// (the admin role through `act_scope()` and `require_capability`); any other
/// issuer is refused `permissionDenied` with the fixed message.
#[derive(Debug)]
pub struct ManagementAuthority {
    admin: Vid,
    /// The DID the person's own `subject.id` is derived from: the list's
    /// anchor ([`crate::model::ManagementClientRecord::person`]), the same
    /// whichever key acts.
    person: Vid,
    /// Established by a Management Client token, not by the request's proof
    /// alone ([`Self::by_management_token`]).
    by_token: bool,
}

impl ManagementAuthority {
    /// The Management Client, when `origin`'s sender and proven issuer are
    /// both `enrolled_admin`; otherwise [`HcpError::NotPermitted`]. A request
    /// with no proof is [`HcpError::ProofRequired`].
    pub fn from_enrolled_admin(
        origin: &RequestOrigin,
        enrolled_admin: &Vid,
    ) -> Result<Self, HcpError> {
        let Some(issuer) = origin.proven_issuer() else {
            return Err(HcpError::ProofRequired);
        };
        if origin.sender() != enrolled_admin || issuer != enrolled_admin {
            return Err(HcpError::NotPermitted(
                NotPermittedCause::NotManagementClient,
            ));
        }
        Ok(Self {
            admin: enrolled_admin.clone(),
            person: enrolled_admin.clone(),
            by_token: false,
        })
    }

    /// The Management Client, when `origin`'s sender and proven issuer are
    /// one key on `listed`, the Management Client list in effect (the suite's
    /// `hcp/management-client/set`, Definitions: any listed key qualifies
    /// where the issuer must be the Management Client in effect); `person` is
    /// the list's anchor. Otherwise [`HcpError::NotPermitted`]; with no
    /// proof, [`HcpError::ProofRequired`].
    pub fn from_listed_key(
        origin: &RequestOrigin,
        listed: &[Vid],
        person: &Vid,
    ) -> Result<Self, HcpError> {
        let Some(issuer) = origin.proven_issuer() else {
            return Err(HcpError::ProofRequired);
        };
        if origin.sender() != issuer || !listed.contains(issuer) {
            return Err(HcpError::NotPermitted(
                NotPermittedCause::NotManagementClient,
            ));
        }
        Ok(Self {
            admin: issuer.clone(),
            person: person.clone(),
            by_token: false,
        })
    }

    /// The Management Client a [`crate::management::authority`] check found
    /// presenting a live Management Client token minted for it, sent and
    /// proven by it, and still the enrolled admin DID. Only that check calls
    /// this.
    pub(crate) fn from_management_token(enrolled_admin: Vid, person: Vid) -> Self {
        Self {
            admin: enrolled_admin,
            person,
            by_token: true,
        }
    }

    /// Whether the request presented a Management Client token, verified by
    /// [`crate::management::authority`]. A governance request carrying an
    /// `accessToken` is honoured only then: any other token is a Context
    /// Client's (HCP 6.1.9).
    #[must_use]
    pub fn by_management_token(&self) -> bool {
        self.by_token
    }

    /// The admin DID, for the audit row's actor: the key that acted.
    #[must_use]
    pub fn admin(&self) -> &Vid {
        &self.admin
    }

    /// The DID the person's own `subject.id` is derived from.
    #[must_use]
    pub fn person(&self) -> &Vid {
        &self.person
    }
}

/// The HCP secrets, behind key custody.
///
/// `vta-service` implements this over `operations::key_custody`, so the
/// secrets are derived and used there and never cross into this crate. Each
/// output is a keyed hash: pairwise for `subject.id`, grant-scoped for `ref`.
#[async_trait]
pub trait HcpKeys: Send + Sync {
    /// The person's `subject.id` as `client` sees it: an HMAC of the client VID
    /// under the per-instance secret, so two clients see two identifiers and
    /// cannot correlate the person (hcp.md §3, §11 decision 2).
    async fn pairwise_subject_id(&self, client: &Vid) -> Result<String, HcpError>;

    /// A disclosure's `ref` (HCP 7.4): an HMAC of the entry under the grant, so
    /// two grants cannot correlate the same entry (hcp.md §6; task A4).
    async fn disclosure_ref(&self, grant: &GrantId, entry: &EntryId) -> Result<String, HcpError>;
}

/// Whether the party a request came from still stands, asked again after a wait
/// on another party. The spine holds what the answer is read from.
#[async_trait]
pub trait Standing: Send + Sync {
    /// Refuse when the access the sender had as the request started has changed.
    /// `by` is the Management Client the request acts as, where it acts as one:
    /// it must still be on the list in effect.
    async fn recheck(&self, by: Option<&ManagementAuthority>) -> Result<(), HcpError>;
}

/// Everything one HCP operation may touch.
///
/// One per request, built by the spine. Fields are private so the set can
/// grow without breaking a task module; each has an accessor.
pub struct HcpCtx<'a> {
    stores: &'a HcpStores,
    audit: &'a SharedAuditSink,
    keys: &'a dyn HcpKeys,
    policy: &'a HcpPolicy,
    origin: &'a RequestOrigin,
    now: SystemTime,
    /// When `now` was read, to tell the time later in the request.
    started: Instant,
    credentials: Option<CredentialSources>,
    standing: Option<Box<dyn Standing + 'a>>,
}

impl<'a> HcpCtx<'a> {
    /// Assemble the context for one request. `now` is read once, so every
    /// check and every row of one request agree on the time.
    #[must_use]
    pub fn new(
        stores: &'a HcpStores,
        audit: &'a SharedAuditSink,
        keys: &'a dyn HcpKeys,
        policy: &'a HcpPolicy,
        origin: &'a RequestOrigin,
        now: SystemTime,
    ) -> Self {
        Self {
            stores,
            audit,
            keys,
            policy,
            origin,
            now,
            started: Instant::now(),
            credentials: None,
            standing: None,
        }
    }

    /// The same context, verifying VC Evidence credentials (HCP 14) with
    /// `sources`. Without them a credential fails its verification method,
    /// so a content credential is refused (fail closed).
    #[must_use]
    pub fn with_credentials(mut self, sources: CredentialSources) -> Self {
        self.credentials = Some(sources);
        self
    }

    /// The same context, asking `standing` about the request's sender again
    /// after a wait. Without it an operation that has to ask is refused.
    #[must_use]
    pub fn with_standing(mut self, standing: impl Standing + 'a) -> Self {
        self.standing = Some(Box::new(standing));
        self
    }

    /// [`Standing::recheck`]; a refusal where the spine supplied none.
    pub(crate) async fn recheck_sender(
        &self,
        by: Option<&ManagementAuthority>,
    ) -> Result<(), HcpError> {
        match &self.standing {
            Some(standing) => standing.recheck(by).await,
            None => Err(HcpError::Internal(
                "the sender's standing was asked for, and the request was given none".into(),
            )),
        }
    }

    /// The time as it is by now: [`Self::now`], and what has passed since.
    pub(crate) fn time(&self) -> SystemTime {
        crate::clock::add(self.now, self.started.elapsed())
    }

    /// What VC Evidence credentials are verified with, where the spine
    /// supplied it.
    #[must_use]
    pub fn credentials(&self) -> Option<&CredentialSources> {
        self.credentials.as_ref()
    }

    /// The HCP keyspaces.
    #[must_use]
    pub fn stores(&self) -> &'a HcpStores {
        self.stores
    }

    /// The chained audit sink. Write through [`crate::events`], never here
    /// directly, so every row carries an `hcp.*` action and reaches the index.
    #[must_use]
    pub fn audit(&self) -> &'a SharedAuditSink {
        self.audit
    }

    /// The custody-backed HCP secrets.
    #[must_use]
    pub fn keys(&self) -> &'a dyn HcpKeys {
        self.keys
    }

    /// The provider policy.
    #[must_use]
    pub fn policy(&self) -> &'a HcpPolicy {
        self.policy
    }

    /// What the spine proved about the request.
    #[must_use]
    pub fn origin(&self) -> &'a RequestOrigin {
        self.origin
    }

    /// The request's one reading of the clock.
    #[must_use]
    pub fn now(&self) -> SystemTime {
        self.now
    }
}
