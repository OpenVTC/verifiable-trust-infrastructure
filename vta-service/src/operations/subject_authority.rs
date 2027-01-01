//! Authority over an access-control subject whose keys, or whose DID document,
//! this VTA keeps.
//!
//! A DID with an entry here is authenticated by the keys its document lists. To
//! hold one of those keys, or to choose one, is therefore to hold the entry's
//! authority. Being an administrator of the context a key or a DID sits in is
//! not that authority: the entry may reach further than the context. So these
//! operations ask, besides their own gates, that the caller could itself write
//! the subject's entry (`operations::acl::caller_could_write`), the comparison
//! [`standing_documents`](super::standing_documents) makes for a signature:
//!
//! - the release of a private key ([`require_authority_over_key`]), for every
//!   subject the key acts for;
//! - a change to a `did:webvh` document this VTA keeps that brings a key, a
//!   relationship or a controller the document did not have ([`brought_in`],
//!   [`require_authority_over_did`]). A removal, a service, and a key this VTA
//!   generates for the change itself are not the caller's keys, and are
//!   untouched.
//!
//! - the deletion of a DID, whose entry goes with it
//!   ([`require_authority_over_did`]), and of a context, with which entries go
//!   that may approve elsewhere ([`require_authority_over_removed`]).
//!
//! What reaches every subject at once, or gives authority over all of this VTA
//! that outlasts the caller's own entry, asks for the authority to write the
//! widest entry ([`require_authority_over_all`]): a backup, a restore, the root
//! seed's mnemonic, a new root seed, the policies with their approver sets, a consent that
//! belongs to no context, and the global DID templates, whose document may list
//! a key.
//!
//! This VTA's own DID counts as the widest subject for the release of a key,
//! with an entry or without: who holds one of its keys speaks as this VTA. Its
//! document is `operations::key_authority`'s to guard.
//!
//! A subject that is the caller itself, and a DID that is no subject, ask
//! nothing more. The on-host operator, who can open the store, is held to
//! neither. Refusals say nothing of the subject's entry, and are audited under
//! the caller as security alerts.
//!
//! # Who is a subject, and which side says so
//!
//! Contexts are apart: what one context's administrator writes must not stop
//! another's. So a link between a DID or a key and a subject counts only where
//! the side it would restrict states it, or an entry that side's administrator,
//! or a wider one, had to write.
//!
//! | Link | Counts when | Who confirms |
//! |---|---|---|
//! | a DID and its entry | always | the DID is the entry's subject |
//! | a DID and its `did:webvh`, `did:scid`, `did:web`, `did:webs` and `did:keri` forms | always | the DID, whose identifier has them |
//! | a DID and a name under `alsoKnownAs`, or an earlier identifier of its log | a document of **that** DID states it, or once did | the DID. The same name in another DID's document, or another DID at the same address, says nothing of it |
//! | a DID and an approver set ([`Approvers`]) naming it | always, as the widest entry | an administrator of everything wrote the set |
//! | a key and the DID that is the key (`did:key`, `did:jwk`, `did:peer:0`) | always | the key |
//! | a key and the DID a record of it is, or was, named for | always | the key's record |
//! | a key and the DID a record's label names | for the key of that record alone | the key's record |
//! | a key and a DID whose document or log lists it, or once did, where both are, or were, in one context | always | the key's context |
//! | a key and a DID that carries it among others (`did:peer:2`, `did:peer:4`), which anyone can make of a public key | as the row below | as below |
//! | a key and a DID whose document or log lists it, kept in another context, or without a record | for an entry under that DID's own identifier that [reaches the key's context](reaches) | whoever wrote the entry has authority there |
//! | a key and a document, or a subject, that cannot be read | as the row above | as above |
//!
//! An entry for a DID, or for a key's own `did:key`, that another context's
//! administrator wrote does count: it gives that DID authority there, which its
//! key would give away.
//!
//! So a document elsewhere that lists a key of this context holds its release
//! only where the entry it would give away has authority here. A document that
//! lists another context's key was given that key by its own side, which chose
//! to trust whoever keeps it.
//!
//! # What was so still counts
//!
//! A DID's log can be replaced, its record moved, a key's record renamed, and
//! any of them deleted; the key stays what it was. So what each stated is kept
//! ([`vta_support::ties`]): a DID keeps every name and key it stated and every
//! context its record was in, and a key every name and context a record of it
//! had. A key is what it holds ([`SameKey`]): one public key, its X25519 form,
//! or one derivation path of one seed, over all its records. A log with an entry
//! that cannot be read may have listed any key.
//!
//! # What this does not do
//!
//! - It does not take back a key released before its subject had the entry.
//! - A DID held elsewhere, with an entry here, may list a key kept here. The
//!   release of that key is refused only where the entry reaches the key's
//!   context. A grant warns of the keys it can see
//!   (`operations::subject_exposure`).
//! - It keeps a key from another context's administrator unless that context
//!   already holds the private key.
//! - Revoking or removing a wider subject's key asks for nothing more than the
//!   context's administrator: it takes authority away. It has an audit row.
//! - A service that has its own keys released at its start, and whose DID names
//!   its former DID under `alsoKnownAs`, is held to the former DID's entry too.
//!   Remove that entry once the service has moved.
//!
//! An entry that cannot be read, of a subject that counts, refuses; and so do
//! approver sets that cannot be read.

use std::collections::{BTreeMap, BTreeSet};

use serde_json::Value;
use vta_sdk::keys::KeyRecord;
use vta_support::ties::{self, KeyTie, Stated, identity};
use vti_common::acl::{AclEntry, ActScope, ApproveScope, Role};
use vti_common::context_path::is_ancestor_or_self;
use vti_common::store::KeyspaceHandle;

use super::approvers::Approvers;
use super::persona::PersonaStores;
use super::standing_documents::{ACL_ROW_PREFIX, bare, canonical, same_identity, web_form};
use crate::auth::AuthClaims;
use crate::error::AppError;

/// The audit action of a refusal.
pub(crate) const SUBJECT_REFUSED_ACTION: &str = "subject.authority-refused";

/// The audit action of a key ended by one who could not write the entry of the
/// subject it acted for ([`note_ended`]).
pub(crate) const SUBJECT_ENDED_ACTION: &str = "subject.keys-ended";

/// The verification relationships of a DID document.
#[cfg(feature = "webvh")]
const RELATIONSHIPS: [&str; 5] = [
    "authentication",
    "assertionMethod",
    "keyAgreement",
    "capabilityInvocation",
    "capabilityDelegation",
];

/// Refuse to release `record`'s private key to `auth` where it acts for an
/// access-control subject whose entry `auth` could not write, or for this VTA
/// where `auth` is not an administrator of all of it whose entry is not
/// narrowed.
pub(crate) async fn require_authority_over_key(
    acl_ks: &KeyspaceHandle,
    stores: PersonaStores<'_>,
    audit: &vta_audit::SharedAuditSink,
    auth: &AuthClaims,
    record: &KeyRecord,
    channel: &str,
) -> Result<(), AppError> {
    if auth.is_local_cli_principal() {
        return Ok(());
    }
    let judged = match super::key_authority::own_dids(auth).await {
        Ok(own) => refused_subject_of_key(acl_ks, stores, auth, record, &own).await,
        Err(e) => Err(e),
    };
    if refusal(judged, auth, &record.key_id, "key release", channel, audit).await {
        return Err(AppError::Forbidden(format!(
            "key `{}` is not released to this caller: that needs authority beyond \
             administration of its context",
            record.key_id
        )));
    }
    Ok(())
}

/// Refuse `door`, an operation that gives `did` a key of the caller's choosing,
/// where `did` is an access-control subject whose entry `auth` could not write.
/// `subjects` is `None` for a caller that cannot reach them, which is refused.
#[cfg(feature = "webvh")]
pub(crate) async fn require_authority_over_did(
    subjects: Option<Subjects>,
    audit: &vta_audit::SharedAuditSink,
    auth: &AuthClaims,
    did: &str,
    door: &str,
    channel: &str,
) -> Result<(), AppError> {
    if auth.is_local_cli_principal()
        || same_identity(did, &auth.did)
        || crate::auth::standing::under_way(did)
    {
        return Ok(());
    }
    let judged = match subjects {
        Some(subjects) => refused_entry_of(&subjects, auth, did).await,
        None => Ok(Some("the subjects are not at hand".into())),
    };
    if refusal(judged, auth, did, door, channel, audit).await {
        return Err(AppError::Forbidden(format!(
            "{door} is not open to this caller for {did}: that needs authority beyond \
             administration of its context"
        )));
    }
    Ok(())
}

/// Refuse to delete `contexts` to a caller that could not write an entry that
/// goes with them, where that entry may approve in another context: it goes with
/// the last context it acts in, and takes that authority along.
pub(crate) async fn require_authority_over_removed(
    acl_ks: &KeyspaceHandle,
    auth: &AuthClaims,
    contexts: &[String],
    channel: &str,
) -> Result<(), AppError> {
    if auth.is_local_cli_principal() {
        return Ok(());
    }
    let goes = |of: &[String]| of.iter().all(|c| contexts.contains(c));
    let mut removed = entries(acl_ks, |s| !same_identity(s, &auth.did)).await?;
    removed.retain(|e| {
        !e.allowed_contexts.is_empty()
            && goes(&e.allowed_contexts)
            && match &e.approve_scope {
                ApproveScope::None => false,
                ApproveScope::All => true,
                ApproveScope::Contexts(of) => !goes(of),
            }
    });
    let removed: Vec<_> = removed
        .into_iter()
        .map(|entry| (entry, "goes with the context".to_string()))
        .collect();
    let Some(why) = refused_entry(acl_ks, auth, &removed).await? else {
        return Ok(());
    };
    tracing::error!(
        audit = true,
        security_alert = true,
        did = %auth.did,
        contexts = contexts.join(","),
        why,
        channel,
        "refused: a context deletion that removes an entry with authority elsewhere",
    );
    Err(AppError::Forbidden(
        "the context is not deleted by this caller: an access-control entry that goes with it \
         has authority in other contexts too. An administrator of those removes the entry first, \
         or deletes the context"
            .into(),
    ))
}

/// Refuse `door`, which gives the caller every subject's authority at once, to
/// one that could not write the widest entry: an unrestricted administrator
/// whose own entry is narrowed, by a key filter, a capability list or an expiry.
/// A step-up its entry asks for is answered before it gets here, and narrows
/// nothing.
pub(crate) async fn require_authority_over_all(
    state: &crate::server::AppState,
    auth: &AuthClaims,
    door: &str,
    channel: &str,
) -> Result<(), AppError> {
    if auth.is_local_cli_principal() {
        return Ok(());
    }
    let judged = async {
        let mut all = widest("did:any:subject");
        all.step_up_require = vti_common::acl::get_acl_entry(&state.acl_ks, &auth.did)
            .await?
            .and_then(|me| me.step_up_require);
        refused_entry(&state.acl_ks, auth, &[(all, "every subject".into())]).await
    }
    .await;
    if refusal(judged, auth, "vta", door, channel, &state.audit_sink).await {
        return Err(AppError::Forbidden(format!(
            "{door} is not open to this caller: it reaches all of this VTA, and needs an \
             administrator whose own entry is not narrowed"
        )));
    }
    Ok(())
}

/// Whether `me` is an administrator of everything whose entry nothing narrows:
/// one that could write the widest entry, as [`require_authority_over_all`]
/// asks.
pub(crate) fn is_not_narrowed(me: &AclEntry) -> bool {
    let mut all = widest("did:any:subject");
    all.step_up_require = me.step_up_require;
    super::acl::could_write(me, &all)
}

/// Audit and log a refusal; `false` when `judged` admits. The rows name the
/// subject and what ties it to `resource`; they belong to no context, so only
/// one who reads the whole audit log sees them, and the caller's answer says
/// neither.
async fn refusal(
    judged: Result<Option<String>, AppError>,
    auth: &AuthClaims,
    resource: &str,
    door: &str,
    channel: &str,
    audit: &vta_audit::SharedAuditSink,
) -> bool {
    let why = match judged {
        Ok(None) => return false,
        Ok(Some(why)) => format!("the caller could not write the entry of {why}"),
        // Unreadable: refused as any other, the cause kept for the log alone.
        Err(e) => {
            tracing::warn!(error = %e, "a subject's access-control entry could not be judged");
            "the subject's entry could not be judged".to_string()
        }
    };
    tracing::error!(
        audit = true,
        security_alert = true,
        did = %auth.did,
        resource,
        door,
        why,
        channel,
        "refused: the keys of an access-control subject",
    );
    crate::audit::record_with_detail_best_effort(
        audit,
        SUBJECT_REFUSED_ACTION,
        &auth.did,
        Some(resource),
        "denied",
        Some(channel),
        None,
        Some(&format!("door={door}: {why}")),
    )
    .await;
    true
}

/// Record that `auth` ended a key of `resource`, a subject whose entry it could
/// not write. It is allowed: it takes away and gives nothing, and a context's
/// administrator must be able to end a key kept there. The subject may no
/// longer be able to sign in, which whoever wrote its entry should learn.
pub(crate) async fn note_ended(
    judged: Result<Option<String>, AppError>,
    auth: &AuthClaims,
    resource: &str,
    door: &str,
    channel: &str,
    audit: &vta_audit::SharedAuditSink,
) {
    if auth.is_local_cli_principal() {
        return;
    }
    let why = match judged {
        Ok(None) => return,
        Ok(Some(why)) => format!("the caller could not write the entry of {why}"),
        Err(e) => format!("the subject's entry could not be judged: {e}"),
    };
    tracing::warn!(did = %auth.did, resource, door, why, channel, "a wider subject's key was ended");
    crate::audit::record_with_detail_best_effort(
        audit,
        SUBJECT_ENDED_ACTION,
        &auth.did,
        Some(resource),
        "success",
        Some(channel),
        None,
        Some(&format!("door={door}: {why}")),
    )
    .await;
}

/// What says who the subjects are, for [`require_authority_over_did`].
#[cfg(feature = "webvh")]
pub(crate) struct Subjects {
    acl_ks: KeyspaceHandle,
    approvers: Approvers,
    webvh_ks: KeyspaceHandle,
    webs_ks: KeyspaceHandle,
}

#[cfg(feature = "webvh")]
impl Subjects {
    /// Those of the running service over `handle`'s store. `None` where they
    /// cannot be reached, which [`require_authority_over_did`] refuses.
    pub(crate) fn beside(handle: &KeyspaceHandle) -> Option<Self> {
        let approvers = Approvers::beside(handle)?;
        let open = |name: &str| {
            handle
                .sibling(name)
                .inspect_err(|e| tracing::error!(error = %e, "keyspace {name} did not open"))
                .ok()
        };
        Some(Self {
            acl_ks: open(crate::keyspaces::ACL)?,
            approvers,
            webvh_ks: open(crate::keyspaces::WEBVH)?,
            webs_ks: open(crate::keyspaces::WEBS)?,
        })
    }
}

/// The first entry `did` has here, under any name it has, that `auth` could not
/// write, and what ties it to the DID. `None` where there is none.
#[cfg(feature = "webvh")]
pub(crate) async fn refused_entry_of(
    subjects: &Subjects,
    auth: &AuthClaims,
    did: &str,
) -> Result<Option<String>, AppError> {
    let held = HeldDocuments::load(Some(&subjects.webvh_ks), Some(&subjects.webs_ks)).await?;
    let entries = entries_of(
        &subjects.acl_ks,
        Some(&subjects.approvers),
        &held,
        auth,
        did,
    )
    .await?;
    refused_entry(&subjects.acl_ks, auth, &entries).await
}

/// An entry a DID or a key is judged by, and what ties it to them.
pub(super) type Tied = (AclEntry, String);

/// The entries `did` is judged by, under every name it has or had: those
/// stored, besides the caller's own, and the widest where an approver set names
/// it.
pub(super) async fn entries_of(
    acl_ks: &KeyspaceHandle,
    approvers: Option<&Approvers>,
    held: &HeldDocuments,
    auth: &AuthClaims,
    did: &str,
) -> Result<Vec<Tied>, AppError> {
    let names = held.names(did);
    judged(acl_ks, approvers, auth, &BTreeSet::new(), |s| {
        named_in(s, &names).then(|| (Counts::Always, format!("a name of {did}")))
    })
    .await
}

fn named_in(subject: &str, names: &BTreeSet<String>) -> bool {
    own_names(subject).iter().any(|name| names.contains(name))
}

/// Which entries of a subject count (module docs).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Counts {
    Always,
    /// Those that [reach](reaches) the key's context.
    Reaching,
}

/// Whether `entry` has authority, to act or to approve, in a context, and so
/// was written by someone with authority there, for any of the contexts a key
/// is or was kept in. A key without one is an unrestricted administrator's, and
/// only an unrestricted entry reaches it.
fn reaches(entry: &AclEntry, kept_in: &BTreeSet<String>) -> bool {
    let within = |contexts: &[String]| {
        contexts
            .iter()
            .any(|c| kept_in.iter().any(|of| is_ancestor_or_self(c, of)))
    };
    (match entry.act_scope() {
        ActScope::All => true,
        ActScope::Contexts(contexts) => within(&contexts),
        ActScope::None => false,
    }) || match &entry.approve_scope {
        ApproveScope::All => true,
        ApproveScope::Contexts(contexts) => within(contexts),
        ApproveScope::None => false,
    }
}

/// The entries of the subjects `counts` names, besides the caller itself, each
/// with the tie `counts` gives. `kept_in` are the contexts an entry that
/// [`Counts::Reaching`] must reach one of.
async fn judged(
    acl_ks: &KeyspaceHandle,
    approvers: Option<&Approvers>,
    auth: &AuthClaims,
    kept_in: &BTreeSet<String>,
    counts: impl Fn(&str) -> Option<(Counts, String)>,
) -> Result<Vec<Tied>, AppError> {
    let counts = |s: &str| match same_identity(s, &auth.did) {
        true => None,
        false => counts(s),
    };
    let mut out = Vec::new();
    for entry in entries(acl_ks, |s| counts(s).is_some()).await? {
        if let Some((when, tie)) = counts(&entry.did)
            && (when == Counts::Always || reaches(&entry, kept_in))
        {
            out.push((entry, tie));
        }
    }
    let named = approvers
        .ok_or_else(|| AppError::Internal("the approver sets are not at hand".into()))?
        .named()
        .await?;
    // An approver set is an unrestricted administrator's, and reaches all.
    out.extend(named.iter().filter_map(|did| {
        let (_, tie) = counts(did)?;
        Some((widest(did), format!("{tie}, and named by an approver set")))
    }));
    Ok(out)
}

/// An entry no other reaches further than.
pub(super) fn widest(did: &str) -> AclEntry {
    AclEntry::new(did, Role::Admin, did).with_approve_scope(ApproveScope::All)
}

/// The names that are `did` and no other DID, in one spelling.
fn own_names(did: &str) -> Vec<String> {
    let did = bare(did);
    let mut names = vec![canonical(did)];
    if let Some((_, aid)) = did
        .strip_prefix("did:webs:")
        .and_then(|rest| rest.rsplit_once(':'))
    {
        names.push(format!("did:keri:{aid}"));
    }
    // The short form of a `did:peer:4`, which its long form begins with.
    if let Some((short, _)) = did
        .strip_prefix("did:peer:4")
        .and_then(|rest| rest.split_once(':'))
    {
        names.push(format!("did:peer:4{short}"));
    }
    if names[0].starts_with("did:web:") {
        names[0].make_ascii_lowercase();
    }
    names
}

/// Whether `did` is one key and nothing else.
fn is_one_key(did: &str) -> bool {
    ["did:key:", "did:jwk:", "did:peer:0"]
        .iter()
        .any(|method| did.starts_with(method))
}

/// The `did:web` form of a method that has one. A second DID at the same
/// address has the same, so it finds both and is not what makes them one.
fn web_name(did: &str) -> Option<String> {
    let web = match bare(did).strip_prefix("did:webs:") {
        Some(rest) => Some(format!("did:web:{rest}")),
        None => web_form(did),
    };
    web.map(|name| name.to_ascii_lowercase())
}

/// The DID documents this VTA keeps, and all that any DID it keeps, or ever
/// kept, has stated ([`vta_support::ties`]).
#[derive(Default)]
pub(super) struct HeldDocuments {
    kept: Vec<HeldDocument>,
    /// By [`identity`].
    ever: BTreeMap<String, Ever>,
}

/// A document kept now.
pub(super) struct HeldDocument {
    /// The DID it is kept under.
    pub(super) did: String,
    /// The context its record is in; `None` where a log has no record.
    pub(super) context: Option<String>,
    /// `None` where it cannot be read.
    pub(super) document: Option<Value>,
}

/// What one DID has stated, in every entry of its log and in what was kept of
/// one that went.
#[derive(Default)]
struct Ever {
    /// The DID as it is and was kept.
    dids: BTreeSet<String>,
    /// Every context its record is or was in.
    contexts: BTreeSet<String>,
    stated: Stated,
}

impl Ever {
    fn add(&mut self, did: String, context: Option<String>, stated: &Stated) {
        self.dids.insert(did);
        self.contexts.extend(context);
        self.stated.merge(stated);
    }

    /// Every name of the DID, those it stated included.
    fn names(&self) -> BTreeSet<String> {
        let named = self.dids.iter().chain(&self.stated.names);
        named.flat_map(|name| forms(name)).collect()
    }

    /// Whether some entry or document of it lists the key, or let it authorize
    /// an entry. What cannot be read could list any key.
    fn lists(&self, key: &SameKey) -> bool {
        let Some(material) = &key.material else {
            return true;
        };
        self.stated.unreadable
            || stated_key(&self.stated.keys, material)
            || self
                .stated
                .update_keys
                .iter()
                .any(|k| multikey_is(k, material) == Some(true))
            || self
                .stated
                .next_key_hashes
                .iter()
                .any(|hash| key.hashes.contains(hash))
    }
}

/// Every form of `did`'s own identifier.
fn forms(did: &str) -> BTreeSet<String> {
    own_names(did).into_iter().chain(web_name(did)).collect()
}

impl HeldDocuments {
    pub(super) async fn of(stores: PersonaStores<'_>) -> Result<Self, AppError> {
        #[cfg(feature = "webvh")]
        let webvh_ks = Some(stores.webvh_ks);
        #[cfg(not(feature = "webvh"))]
        let webvh_ks = None;
        #[cfg(feature = "webs")]
        let webs_ks = Some(stores.webs_ks);
        #[cfg(not(feature = "webs"))]
        let webs_ks = None;
        let _ = stores;
        Self::load(webvh_ks, webs_ks).await
    }

    async fn load(
        webvh_ks: Option<&KeyspaceHandle>,
        webs_ks: Option<&KeyspaceHandle>,
    ) -> Result<Self, AppError> {
        let mut held = Self::default();
        for ks in [webvh_ks, webs_ks].into_iter().flatten() {
            for tie in ties::all(ks).await? {
                held.ever(&tie.did)
                    .add(tie.did.clone(), tie.context, &tie.stated);
            }
        }
        #[cfg(feature = "webvh")]
        if let Some(webvh_ks) = webvh_ks {
            use crate::operations::did_webvh::log_authority::logs;
            let mut contexts: BTreeMap<String, String> = crate::webvh_store::list_dids(webvh_ks)
                .await?
                .into_iter()
                .map(|record| (record.did, record.context_id))
                .collect();
            for (did, log) in logs(webvh_ks).await? {
                let context = contexts.remove(&did);
                let document = std::str::from_utf8(&log).ok().and_then(|log| {
                    crate::operations::protocol::document::current_document_from_log(log).ok()
                });
                held.ever(&did)
                    .add(did.clone(), context.clone(), &Stated::of_log(&log));
                held.kept.push(HeldDocument {
                    did,
                    context,
                    document,
                });
            }
            for (did, context) in contexts {
                held.ever(&did)
                    .add(did.clone(), Some(context), &Stated::default());
            }
        }
        #[cfg(feature = "webs")]
        if let Some(webs_ks) = webs_ks {
            for record in crate::webs_store::list(webs_ks).await? {
                let document = crate::webs_store::document_of(&record).ok();
                let mut stated = Stated::default();
                match &document {
                    Some(document) => stated.add_document(document),
                    None => stated.unreadable = true,
                }
                let context = Some(record.context_id);
                held.ever(&record.did)
                    .add(record.did.clone(), context.clone(), &stated);
                held.kept.push(HeldDocument {
                    did: record.did,
                    context,
                    document,
                });
            }
        }
        Ok(held)
    }

    fn ever(&mut self, did: &str) -> &mut Ever {
        self.ever.entry(identity(did)).or_default()
    }

    /// The documents kept for `did`, and for a `did:web` those kept at its
    /// address: what a grant to it is told of. Not a rule of authority.
    pub(super) fn documents_of(&self, did: &str) -> impl Iterator<Item = &HeldDocument> {
        let at = canonical(did)
            .starts_with("did:web:")
            .then(|| bare(did).to_ascii_lowercase());
        self.kept.iter().filter(move |d| {
            identity(&d.did) == identity(did) || at.is_some() && web_name(&d.did) == at
        })
    }

    /// Every name `did` goes or went by: the forms of its identifier, and what
    /// its own log or document has stated.
    fn names(&self, did: &str) -> BTreeSet<String> {
        let mut names = forms(did);
        if let Some(ever) = self.ever.get(&identity(did)) {
            names.extend(ever.names());
        }
        names
    }
}

/// The first of `entries` that `auth` could not write: its subject, and what
/// ties it. For the log and the audit row, never for the caller.
pub(super) async fn refused_entry(
    acl_ks: &KeyspaceHandle,
    auth: &AuthClaims,
    entries: &[Tied],
) -> Result<Option<String>, AppError> {
    for (entry, tie) in entries {
        if !super::acl::caller_could_write(acl_ks, auth, entry).await? {
            return Ok(Some(format!("{}: {tie}", entry.did)));
        }
    }
    Ok(None)
}

/// The entries of the subjects `wanted` names. By row key, not through a
/// listing: that one passes over a row it cannot decode, and here such a row
/// must refuse.
pub(super) async fn entries(
    acl_ks: &KeyspaceHandle,
    wanted: impl Fn(&str) -> bool,
) -> Result<Vec<AclEntry>, AppError> {
    let mut out = Vec::new();
    for (key, value) in acl_ks.prefix_iter_raw(ACL_ROW_PREFIX).await? {
        let key = String::from_utf8_lossy(&key);
        if key.strip_prefix(ACL_ROW_PREFIX).is_some_and(&wanted) {
            out.push(serde_json::from_slice(&value)?);
        }
    }
    Ok(out)
}

/// The first entry of a subject `record`'s key acts for that `auth` could not
/// write, and what ties it to the key; and where the key acts for one of `own`,
/// this VTA's own DIDs, that DID, if `auth`'s entry is narrowed in any way.
/// `None` where there is neither.
pub(crate) async fn refused_subject_of_key(
    acl_ks: &KeyspaceHandle,
    stores: PersonaStores<'_>,
    auth: &AuthClaims,
    record: &KeyRecord,
    own: &[String],
) -> Result<Option<String>, AppError> {
    let held = HeldDocuments::of(stores).await?;
    let key = SameKey::of(stores.keys_ks, record).await?;
    let names = names_of(&held, record, &key);
    let acts_for = |s: &str| {
        // The key carried in the subject itself; `None` where that cannot be
        // read, on either side.
        let carries = key.material.as_ref().and_then(|m| subject_decodes_to(s, m));
        let named = |names: &BTreeMap<String, String>| {
            own_names(s)
                .iter()
                .find_map(|name| names.get(name))
                .cloned()
        };
        if let Some(tie) = named(&names.confirmed) {
            Some((Counts::Always, tie))
        } else if carries == Some(true) && is_one_key(s) {
            Some((Counts::Always, "it is the key".into()))
        } else if let Some(tie) = named(&names.listed) {
            Some((Counts::Reaching, tie))
        } else if carries != Some(false) {
            Some((Counts::Reaching, "it carries the key, or could".into()))
        } else {
            None
        }
    };
    let approvers = stores.approvers();
    let entries = judged(acl_ks, approvers.as_ref(), auth, &key.contexts, acts_for).await?;
    if let Some(refused) = refused_entry(acl_ks, auth, &entries).await? {
        return Ok(Some(refused));
    }
    let Some((did, (_, tie))) = own.iter().find_map(|o| Some((o, acts_for(o)?))) else {
        return Ok(None);
    };
    let me = vti_common::acl::get_acl_entry(acl_ks, &auth.did).await?;
    Ok(
        match auth.is_super_admin() && me.as_ref().is_some_and(is_not_narrowed) {
            true => None,
            false => Some(format!("{did}: this VTA's own DID, {tie}")),
        },
    )
}

/// [`refused_subject_of_key`] of the key kept as `key_id`, for [`note_ended`].
/// `None` where `auth` could not end it: there is nothing to say of it.
pub(crate) async fn of_key_to_end(
    state: &crate::server::AppState,
    auth: &AuthClaims,
    key_id: &str,
) -> Option<Result<Option<String>, AppError>> {
    let record: KeyRecord = state
        .keys_ks
        .get(crate::keys::store_key(key_id))
        .await
        .ok()??;
    match &record.context_id {
        Some(context) if auth.has_context_access(context) => {}
        None if auth.is_super_admin() => {}
        _ => return None,
    }
    let stores = PersonaStores::from_state(state);
    Some(refused_subject_of_key(&state.acl_ks, stores, auth, &record, &[]).await)
}

/// A key, over every record this VTA has or had of it. A record is one of its
/// names; the key is what it holds.
struct SameKey {
    /// Every public form of it; `None` where the record's cannot be read, and
    /// then it could be any key.
    material: Option<KeyMaterial>,
    /// What a log commits to it by.
    hashes: BTreeSet<String>,
    /// Every context it is or was kept in.
    contexts: BTreeSet<String>,
    /// Its records, the one judged among them.
    records: Vec<KeyTie>,
}

impl SameKey {
    /// `record`'s key: every record of the same public key, or of the X25519
    /// form of it, and every one derived by the same path from the same seed.
    /// The path gives one secret whatever type of key is made of it. A record
    /// that does not say its seed is taken to be of the same.
    async fn of(keys_ks: &KeyspaceHandle, record: &KeyRecord) -> Result<Self, AppError> {
        let mut rest: Vec<KeyTie> = keys_ks
            .prefix_iter_raw(crate::keys::store_key(""))
            .await?
            .iter()
            // One that cannot be read is no key any door releases.
            .filter_map(|(_, raw)| serde_json::from_slice::<KeyRecord>(raw).ok())
            .map(|record| KeyTie::from(&record))
            .collect();
        rest.extend(ties::all_keys(keys_ks).await?);
        let path = |tie: &KeyTie| {
            let path = tie.derivation_path.as_deref()?;
            Some(match vta_keys::custody::parse_path(path) {
                Ok(path) => path.to_string(),
                Err(_) => path.to_string(),
            })
        };
        let mut rest: Vec<_> = rest
            .into_iter()
            .map(|tie| (KeyMaterial::of_tie(&tie), path(&tie), tie))
            .collect();
        let judged = KeyTie::from(record);
        let material = KeyMaterial::of_tie(&judged);
        let mut paths = vec![(path(&judged), judged.seed_id)];
        let mut out = Self {
            hashes: BTreeSet::new(),
            contexts: BTreeSet::new(),
            records: vec![judged],
            material,
        };
        // One found may lead to another: a path to a public key, and that to
        // the record of it under another path.
        loop {
            let (same, other): (Vec<_>, Vec<_>) = rest.into_iter().partition(|(of, path, tie)| {
                out.material
                    .as_ref()
                    .zip(of.as_ref())
                    .is_some_and(|(a, b)| a.shares(b))
                    || path.is_some()
                        && paths.iter().any(|(p, seed)| {
                            p == path
                                && (seed.is_none() || tie.seed_id.is_none() || *seed == tie.seed_id)
                        })
            });
            rest = other;
            if same.is_empty() {
                break;
            }
            for (of, path, tie) in same {
                if let (Some(material), Some(of)) = (&mut out.material, of) {
                    material.add(of);
                }
                paths.push((path, tie.seed_id));
                out.records.push(tie);
            }
        }
        for tie in &out.records {
            out.contexts.extend(tie.context_id.clone());
            #[cfg(feature = "webvh")]
            out.hashes.extend(
                affinidi_tdk::secrets_resolver::secrets::Secret::base58_hash_string(
                    &tie.public_key,
                )
                .ok(),
            );
        }
        Ok(out)
    }
}

/// The names of the DIDs a key acts for (module docs), each with what ties it.
#[derive(Default)]
struct KeyNames {
    /// By what the key's own side states.
    confirmed: BTreeMap<String, String>,
    /// By what a document or log kept elsewhere states: that DID's own
    /// identifier alone, never a name the document claims.
    listed: BTreeMap<String, String>,
}

/// The DID a label names a method of.
fn labelled(label: &str) -> Option<&str> {
    label
        .split_whitespace()
        .find(|word| word.starts_with("did:") && word.contains('#'))
}

/// Every name of the DIDs `record`'s key acts for: the one it is by itself,
/// each a record of it is or was named for, and each whose log it could
/// authorize an entry of or whose document lists it, or did.
fn names_of(held: &HeldDocuments, record: &KeyRecord, key: &SameKey) -> KeyNames {
    let mut names = KeyNames::default();
    let mut confirm = |did: &str, tie: String| {
        for name in held.names(did) {
            names.confirmed.entry(name).or_insert_with(|| tie.clone());
        }
    };
    for tie in &key.records {
        for did in key_identifiers_of(tie).unwrap_or_default() {
            confirm(&did, "it is the key".into());
        }
        if tie.key_id.starts_with("did:") {
            confirm(
                &tie.key_id,
                format!("the key is or was kept as {}", tie.key_id),
            );
        }
        // A label is free text, so it speaks for the record that carries it and
        // for no other of the key.
        if tie.key_id == record.key_id
            && let Some(named) = tie.label.as_deref().and_then(labelled)
        {
            confirm(named, format!("the key's label is {named}"));
        }
    }
    for ever in held.ever.values().filter(|ever| ever.lists(key)) {
        let did = ever.dids.first().map_or("a DID", String::as_str);
        let tie = match ever.stated.unreadable {
            true => format!("not all of what {did} stated can be read"),
            false => format!("{did} lists the key, or did"),
        };
        let (into, of) = match ever.contexts.is_disjoint(&key.contexts) {
            false => (&mut names.confirmed, ever.names()),
            true => (
                &mut names.listed,
                ever.dids.iter().flat_map(|did| own_names(did)).collect(),
            ),
        };
        for name in of {
            into.entry(name).or_insert_with(|| tie.clone());
        }
    }
    names
}

/// Say in the log that `did`, kept in `context`, starts to list a key another
/// context keeps: that context's administrators hold a key of the DID from now
/// on, and the DID's entry holds the release of theirs where it reaches them.
#[cfg(feature = "webvh")]
pub(crate) async fn warn_of_keys_kept_elsewhere(
    keys_ks: &KeyspaceHandle,
    did: &str,
    context: &str,
    before: Option<&Value>,
    after: &Value,
) {
    let stated = |document: Option<&Value>| {
        let mut stated = Stated::default();
        if let Some(document) = document {
            stated.add_document(document);
        }
        stated.keys
    };
    let (before, mut new) = (stated(before), stated(Some(after)));
    new.retain(|key| !before.contains(key));
    if new.is_empty() {
        return;
    }
    let rows = match keys_ks.prefix_iter_raw(crate::keys::store_key("")).await {
        Ok(rows) => rows,
        Err(e) => {
            tracing::warn!(did, error = %e, "whether another context keeps a key a DID now lists could not be read");
            return;
        }
    };
    for (_, raw) in rows {
        let Ok(record) = serde_json::from_slice::<KeyRecord>(&raw) else {
            continue;
        };
        if record.context_id.as_deref() != Some(context)
            && KeyMaterial::of(&record).is_some_and(|m| stated_key(&new, &m))
        {
            tracing::warn!(
                did,
                context,
                key_id = %record.key_id,
                kept_in = record.context_id.as_deref().unwrap_or("-"),
                "a DID document starts to list a key kept in another context"
            );
        }
    }
}

/// The key's public key without its multicodec header (an unsigned varint, of
/// up to four bytes for a private-use code such as `mlkem768x25519`'s), as the
/// other forms carry it.
fn strip_multicodec(bytes: &[u8]) -> Option<&[u8]> {
    let header = bytes.iter().position(|b| b & 0x80 == 0)? + 1;
    if header > 4 || header >= bytes.len() {
        return None;
    }
    Some(&bytes[header..])
}

/// The key material subjects are compared with: the key's public key, and
/// for an Ed25519 key the X25519 key derived from it, which is the same key
/// in its key-agreement form.
#[derive(Debug)]
pub(super) struct KeyMaterial {
    forms: Vec<Vec<u8>>,
}

impl KeyMaterial {
    /// `None` when the record's public key cannot be read: the condition is
    /// then unestablished, which refuses.
    pub(super) fn of(record: &vta_sdk::keys::KeyRecord) -> Option<Self> {
        Self::of_key(&record.public_key, Some(&record.key_type))
    }

    pub(super) fn of_tie(tie: &vta_support::ties::KeyTie) -> Option<Self> {
        Self::of_key(&tie.public_key, tie.key_type.as_ref())
    }

    fn of_key(public_key: &str, key_type: Option<&vta_sdk::keys::KeyType>) -> Option<Self> {
        use vta_sdk::keys::KeyType;
        let (_, bytes) = vta_sdk::bounded_multibase::decode(public_key).ok()?;
        // An earlier version stored these two types without their header, as
        // the key's 32 bytes alone.
        let bare = bytes.len() == 32
            && matches!(key_type, None | Some(KeyType::Ed25519 | KeyType::X25519));
        let raw = match bare {
            true => bytes.clone(),
            false => strip_multicodec(&bytes)?.to_vec(),
        };
        let mut forms = vec![raw.clone()];
        let ed25519 = match key_type {
            Some(key_type) => *key_type == KeyType::Ed25519,
            None => bare || bytes.starts_with(&[0xed, 0x01]),
        };
        if ed25519 {
            let pk: [u8; 32] = raw.as_slice().try_into().ok()?;
            match affinidi_crypto::did_key::ed25519_pub_to_x25519_bytes(&pk) {
                Ok(x) => forms.push(x.to_vec()),
                Err(_) if key_type.is_none() => {}
                Err(_) => return None,
            }
        }
        Some(Self { forms })
    }

    /// The public forms of the key, without a header.
    #[cfg(feature = "webvh")]
    pub(super) fn into_forms(self) -> Vec<Vec<u8>> {
        self.forms
    }

    /// Whether the two are one key, in one form or the other.
    pub(super) fn shares(&self, other: &Self) -> bool {
        self.forms.iter().any(|form| other.is(form))
    }

    /// Take in the forms of `other`, a record of the same key.
    pub(super) fn add(&mut self, other: Self) {
        for form in other.forms {
            if !self.is(&form) {
                self.forms.push(form);
            }
        }
    }

    fn is(&self, raw: &[u8]) -> bool {
        self.forms.iter().any(|f| f.as_slice() == raw)
    }
}

/// The `did:key` identifiers of `record`'s key, looked up as ACL subjects
///: its public key as stored and in each multibase a
/// `did:key` may write it in, and for an Ed25519 key the X25519 `did:key`
/// (`z6LS…`) of the same key. `None` when the public key cannot be read.
pub(super) fn key_identifiers(record: &vta_sdk::keys::KeyRecord) -> Option<Vec<String>> {
    key_identifiers_of(&record.into())
}

/// [`key_identifiers`] of what is kept of a record.
pub(super) fn key_identifiers_of(tie: &vta_support::ties::KeyTie) -> Option<Vec<String>> {
    use vta_sdk::keys::KeyType;
    let mb = tie.public_key.as_str();
    let (_, bytes) = vta_sdk::bounded_multibase::decode(mb).ok()?;
    let mut encodings: Vec<Vec<u8>> = vec![match (bytes.len(), &tie.key_type) {
        (32, Some(KeyType::Ed25519)) => [&[0xed, 0x01], bytes.as_slice()].concat(),
        (32, Some(KeyType::X25519)) => [&[0xec, 0x01], bytes.as_slice()].concat(),
        _ => bytes,
    }];
    let material = KeyMaterial::of_tie(tie)?;
    if let Some(x) = material.forms.get(1) {
        let mut b = vec![0xec, 0x01];
        b.extend_from_slice(x);
        encodings.push(b);
    }
    let mut forms = vec![format!("did:key:{mb}")];
    for b in &encodings {
        for base in [multibase::Base::Base58Btc, multibase::Base::Base64Url] {
            let f = format!("did:key:{}", multibase::encode(base, b));
            if !forms.contains(&f) {
                forms.push(f);
            }
        }
    }
    Some(forms)
}

/// Whether `subject` can be compared with a key at all: every DID, unless it is
/// of a method that carries its keys in the identifier and they cannot be read
/// from it. The short form of a `did:peer:4`, a hash alone, is one that cannot,
/// and nobody signs in as it: a resolver needs the long form.
pub(super) fn subject_decodes(subject: &str) -> bool {
    subject_decodes_to(subject, &KeyMaterial { forms: Vec::new() }).is_some()
}

/// Whether the DID document `document` holds the key `material` is, wherever
/// in it the key is written. Key material of a form this does not read names no
/// key.
pub(super) fn document_names_key(document: &serde_json::Value, material: &KeyMaterial) -> bool {
    let mut stated = vta_support::ties::Stated::default();
    stated.add_document(document);
    stated_key(&stated.keys, material)
}

/// The bytes of a key as [`stated_key`] is given it, without a header: a
/// multikey, or a JWK of one coordinate.
#[cfg(feature = "webvh")]
pub(super) fn key_bytes(key: &serde_json::Value) -> Option<Vec<u8>> {
    use base64::Engine as _;
    match key.as_str() {
        Some(multikey) => {
            let (_, bytes) = vta_sdk::bounded_multibase::decode(multikey).ok()?;
            strip_multicodec(&bytes).map(<[u8]>::to_vec)
        }
        None if key.get("y").is_some() => None,
        None => base64::engine::general_purpose::URL_SAFE_NO_PAD
            .decode(key.get("x")?.as_str()?.trim_end_matches('='))
            .ok(),
    }
}

/// Whether the key `material` is, is one of `keys`, as
/// [`Stated::keys`](vta_support::ties::Stated::keys) has them.
pub(super) fn stated_key(keys: &[serde_json::Value], material: &KeyMaterial) -> bool {
    keys.iter().any(|key| {
        match key.as_str() {
            Some(multikey) => multikey_is(multikey, material),
            None => jwk_value_names(key, material),
        }
        .unwrap_or(false)
    })
}

/// Whether `subject` names the key `material` is: `None` when the
/// subject is of a decoded method and cannot be decoded.
pub(super) fn subject_decodes_to(subject: &str, material: &KeyMaterial) -> Option<bool> {
    if let Some(rest) = subject.strip_prefix("did:jwk:") {
        jwk_names(rest, material)
    } else if let Some(rest) = subject.strip_prefix("did:peer:0") {
        multikey_is(rest, material)
    } else if let Some(rest) = subject.strip_prefix("did:peer:2") {
        peer2_names(rest, material)
    } else if let Some(rest) = subject.strip_prefix("did:peer:4") {
        peer4_names(rest, material)
    } else {
        Some(false)
    }
}

/// A multibase multicodec key (`z6Mk…`): `Some(true)` when it is the key.
pub(super) fn multikey_is(encoded: &str, material: &KeyMaterial) -> Option<bool> {
    let (_, bytes) = vta_sdk::bounded_multibase::decode(bare(encoded)).ok()?;
    Some(material.is(strip_multicodec(&bytes)?))
}

/// A `did:peer:2` body: `.`-separated elements, each a purpose letter and a
/// multikey, or `S` and a service.
fn peer2_names(body: &str, material: &KeyMaterial) -> Option<bool> {
    let mut any = false;
    for element in bare(body).split('.').filter(|e| !e.is_empty()) {
        let mut chars = element.chars();
        let purpose = chars.next()?;
        if purpose == 'S' {
            continue;
        }
        if !matches!(purpose, 'A' | 'E' | 'V' | 'I' | 'D') {
            return None;
        }
        any |= multikey_is(chars.as_str(), material)?;
    }
    Some(any)
}

/// A `did:peer:4`: only the long form (`<hash>:<encoded document>`) carries
/// keys; the short form is a hash, which cannot be decoded.
fn peer4_names(body: &str, material: &KeyMaterial) -> Option<bool> {
    let (_, document) = bare(body).split_once(':')?;
    let (_, bytes) = vta_sdk::bounded_multibase::decode(document).ok()?;
    let doc: serde_json::Value = serde_json::from_slice(strip_multicodec(&bytes)?).ok()?;
    let mut keys = Vec::new();
    collect_key_material(&doc, &mut keys);
    let mut any = false;
    for k in keys {
        any |= match k {
            KeyText::Multibase(mb) => multikey_is(&mb, material)?,
            KeyText::Jwk(jwk) => jwk_value_names(&jwk, material)?,
        };
    }
    Some(any)
}

enum KeyText {
    Multibase(String),
    Jwk(serde_json::Value),
}

fn collect_key_material(v: &serde_json::Value, out: &mut Vec<KeyText>) {
    match v {
        serde_json::Value::Object(map) => {
            for (k, v) in map {
                match (k.as_str(), v) {
                    ("publicKeyMultibase", serde_json::Value::String(s)) => {
                        out.push(KeyText::Multibase(s.clone()))
                    }
                    ("publicKeyJwk", jwk @ serde_json::Value::Object(_)) => {
                        out.push(KeyText::Jwk(jwk.clone()))
                    }
                    _ => collect_key_material(v, out),
                }
            }
        }
        serde_json::Value::Array(items) => {
            for i in items {
                collect_key_material(i, out);
            }
        }
        _ => {}
    }
}

/// A `did:jwk` body: base64url of the JWK.
fn jwk_names(body: &str, material: &KeyMaterial) -> Option<bool> {
    use base64::Engine as _;
    let json = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(bare(body).trim_end_matches('='))
        .ok()?;
    let jwk: serde_json::Value = serde_json::from_slice(&json).ok()?;
    jwk_value_names(&jwk, material)
}

/// A JWK by its key material, whatever its member order or `kty`: an OKP's
/// `x`, an EC key's `x` and `y` (either point encoding), an AKP's `pub` (an
/// ML-DSA key, or any other algorithm written in that key type).
fn jwk_value_names(jwk: &serde_json::Value, material: &KeyMaterial) -> Option<bool> {
    use base64::Engine as _;
    let member = |name: &str| -> Option<Option<Vec<u8>>> {
        match jwk.get(name) {
            None => Some(None),
            Some(serde_json::Value::String(v)) => base64::engine::general_purpose::URL_SAFE_NO_PAD
                .decode(v.trim_end_matches('='))
                .ok()
                .map(Some),
            Some(_) => None,
        }
    };
    let (x, y, public) = (member("x")?, member("y")?, member("pub")?);
    if x.is_none() && public.is_none() {
        return None;
    }
    if public.as_deref().is_some_and(|p| material.is(p))
        || (y.is_none() && x.as_deref().is_some_and(|x| material.is(x)))
    {
        return Some(true);
    }
    if let (Some(x), Some(y)) = (&x, &y) {
        let mut uncompressed = vec![0x04];
        uncompressed.extend_from_slice(x);
        uncompressed.extend_from_slice(y);
        let mut compressed = vec![if y.last()? & 1 == 0 { 0x02 } else { 0x03 }];
        compressed.extend_from_slice(x);
        if material.is(&uncompressed) || material.is(&compressed) {
            return Some(true);
        }
    }
    Some(false)
}

/// The contexts that keep a key some DID kept here lists or listed, by the
/// DID's [`identity`], where none of the DID's own contexts keeps it. Such a
/// key is held back for the DID's entry only where that entry reaches the key's
/// context: whether the DID was ever the key's own, nothing here says.
#[cfg(feature = "webvh")]
pub(crate) async fn keys_listed_from_elsewhere(
    webvh_ks: &KeyspaceHandle,
    keys_ks: &KeyspaceHandle,
) -> Result<BTreeMap<String, BTreeSet<String>>, AppError> {
    let mut kept_in: BTreeMap<Vec<u8>, BTreeSet<String>> = BTreeMap::new();
    let mut add = |tie: KeyTie| {
        let forms = KeyMaterial::of_tie(&tie).map(KeyMaterial::into_forms);
        for (form, context) in forms
            .into_iter()
            .flatten()
            .zip(std::iter::repeat(tie.context_id))
        {
            kept_in.entry(form).or_default().extend(context);
        }
    };
    for (_, raw) in keys_ks.prefix_iter_raw(crate::keys::store_key("")).await? {
        if let Ok(record) = serde_json::from_slice::<KeyRecord>(&raw) {
            add(KeyTie::from(&record));
        }
    }
    ties::all_keys(keys_ks).await?.into_iter().for_each(add);
    let mut out: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    for (did, ever) in HeldDocuments::load(Some(webvh_ks), None).await?.ever {
        for form in ever.stated.keys.iter().filter_map(key_bytes) {
            if let Some(contexts) = kept_in.get(&form)
                && !contexts.is_empty()
                && contexts.is_disjoint(&ever.contexts)
            {
                out.entry(did.clone())
                    .or_default()
                    .extend(contexts.iter().cloned());
            }
        }
    }
    Ok(out)
}

/// What `after` states of `did`'s keys that `before` did not: a verification
/// method, a relationship of one, or a controller. Empty for a change that only
/// removes, or that touches none of them.
#[cfg(feature = "webvh")]
pub(crate) fn brought_in(before: &Value, after: &Value, did: &str) -> Vec<String> {
    key_statements(after, did)
        .difference(&key_statements(before, did))
        .cloned()
        .collect()
}

/// Every statement `document` makes about the keys of `did`, in one spelling.
#[cfg(feature = "webvh")]
fn key_statements(document: &Value, did: &str) -> BTreeSet<String> {
    let absolute = |id: &str| match id.starts_with('#') {
        true => format!("{did}{id}"),
        false => id.to_string(),
    };
    let method = |vm: &Value| -> String {
        let id = vm.get("id").and_then(Value::as_str).map(absolute);
        let controller = vm.get("controller").and_then(Value::as_str).unwrap_or(did);
        // A method this cannot read as a key is stated whole.
        let key: Vec<(&String, &Value)> = vm
            .as_object()
            .into_iter()
            .flatten()
            .filter(|(k, _)| k.starts_with("publicKey") || *k == "blockchainAccountId")
            .collect();
        match (id, key.is_empty()) {
            (Some(id), false) => format!(
                "method {id} {} {controller} {}",
                vm.get("type").unwrap_or(&Value::Null),
                Value::Array(key.iter().map(|(k, v)| serde_json::json!([k, v])).collect())
            ),
            _ => format!("method {vm}"),
        }
    };
    let list = |member: &str| -> Vec<&Value> {
        match document.get(member) {
            Some(Value::Array(items)) => items.iter().collect(),
            Some(Value::Null) | None => Vec::new(),
            Some(one) => vec![one],
        }
    };
    let mut out = BTreeSet::new();
    for vm in list("verificationMethod") {
        out.insert(method(vm));
    }
    for relationship in RELATIONSHIPS {
        for entry in list(relationship) {
            let id = match entry {
                Value::String(id) => absolute(id),
                embedded => {
                    out.insert(method(embedded));
                    embedded
                        .get("id")
                        .and_then(Value::as_str)
                        .map(absolute)
                        .unwrap_or_else(|| embedded.to_string())
                }
            };
            out.insert(format!("{relationship} {id}"));
        }
    }
    for controller in list("controller") {
        if controller.as_str() != Some(did) {
            out.insert(format!("controller {controller}"));
        }
    }
    out
}

#[cfg(all(test, feature = "webvh"))]
mod tests {
    use super::*;
    use serde_json::json;

    const DID: &str = "did:webvh:Qm:subject.example";

    fn document() -> Value {
        json!({
            "id": DID,
            "verificationMethod": [
                { "id": "#key-0", "type": "Multikey", "controller": DID, "publicKeyMultibase": "z6MkA" },
                { "id": "#key-1", "type": "Multikey", "controller": DID, "publicKeyMultibase": "z6LSB" },
            ],
            "authentication": ["#key-0"],
            "keyAgreement": ["#key-1"],
            "service": [{ "id": "#s", "type": "S", "serviceEndpoint": "https://a.example" }],
        })
    }

    fn changed(edit: impl Fn(&mut Value)) -> usize {
        let mut after = document();
        edit(&mut after);
        brought_in(&document(), &after, DID).len()
    }

    /// Only what gives the DID a key, a use of one, or a controller counts.
    #[test]
    fn a_key_a_relationship_and_a_controller_are_brought_in() {
        for (what, n, edit) in [
            (
                "a method",
                1,
                (|d: &mut Value| {
                    d["verificationMethod"].as_array_mut().unwrap().push(
                        json!({ "id": "#n", "type": "Multikey", "publicKeyMultibase": "z6MkN" }),
                    )
                }) as fn(&mut Value),
            ),
            ("another key under the same id", 1, |d| {
                d["verificationMethod"][0]["publicKeyMultibase"] = json!("z6MkN")
            }),
            ("a relationship of a listed method", 1, |d| {
                d["authentication"] = json!(["#key-0", "#key-1"])
            }),
            ("a method embedded in a relationship", 2, |d| {
                d["authentication"] = json!(["#key-0", { "id": "#n", "publicKeyJwk": {} }])
            }),
            ("a relationship written as one value", 1, |d| {
                d["assertionMethod"] = json!("#key-0")
            }),
            ("a controller", 1, |d| {
                d["controller"] = json!("did:web:other.example")
            }),
            ("a method of an unknown form", 1, |d| {
                d["verificationMethod"]
                    .as_array_mut()
                    .unwrap()
                    .push(json!({ "id": "#n" }))
            }),
        ] {
            assert_eq!(changed(edit), n, "{what}");
        }
    }

    /// A DID goes by the forms of its identifier and by what its own document
    /// states. What another document claims, or another DID at the same
    /// address, gives it no name.
    #[test]
    fn a_did_has_the_names_its_own_document_states() {
        let a = "did:webvh:QmA:shared.example";
        let b = "did:webvh:QmB:shared.example";
        let c = "did:webs:keri.example:dids:EAID";
        let mut held = HeldDocuments::default();
        for (did, also) in [
            (a, json!(["did:web:alias.example"])),
            (b, json!([])),
            (c, json!(["did:scid:vh:1:QmA?src=shared.example"])),
        ] {
            let document = json!({ "id": did, "alsoKnownAs": also });
            let mut stated = Stated::default();
            stated.add_document(&document);
            held.ever(did).add(did.into(), Some("home".into()), &stated);
            held.kept.push(HeldDocument {
                did: did.into(),
                context: Some("home".into()),
                document: Some(document),
            });
        }
        // What `a` stated once, where it was hosted before.
        let mut before = Stated::default();
        before.add_document(&json!({ "id": "did:webvh:QmA:before.example" }));
        held.ever("did:webvh:QmA:before.example").add(
            "did:webvh:QmA:before.example".into(),
            Some("old".into()),
            &before,
        );
        let names = |did: &str| held.names(did);
        let set = |names: &[&str]| names.iter().map(|n| n.to_string()).collect::<BTreeSet<_>>();
        let of_a = set(&[
            "scid:QmA",
            "did:web:shared.example",
            "did:web:alias.example",
            "did:web:before.example",
        ]);
        assert_eq!(names(a), of_a);
        // `c` claims to be `a`: that is a name of `c` alone.
        assert_eq!(
            names(c),
            set(&[
                "did:keri:EAID",
                "did:web:keri.example:dids:eaid",
                c,
                "scid:QmA",
            ])
        );
        assert_eq!(names(b), set(&["scid:QmB", "did:web:shared.example"]));
        assert_eq!(
            names("did:web:Alias.example"),
            set(&["did:web:alias.example"])
        );

        let kept =
            |did: &str| -> BTreeSet<&str> { held.documents_of(did).map(|d| &*d.did).collect() };
        assert_eq!(kept(a), BTreeSet::from([a]));
        assert_eq!(kept("did:scid:vh:1:QmA"), BTreeSet::from([a]));
        assert_eq!(kept("did:keri:EAID"), BTreeSet::from([c]));
        assert_eq!(kept("did:web:Shared.example"), BTreeSet::from([a, b]));
        assert_eq!(kept("did:web:alias.example"), BTreeSet::new());
    }

    /// An entry reaches the contexts it can act or approve in, and below.
    #[test]
    fn an_entry_reaches_where_it_has_authority() {
        let entry = |contexts: &[&str]| {
            AclEntry::new("did:key:z6MkS", Role::Reader, "t")
                .with_contexts(contexts.iter().map(|c| c.to_string()).collect())
        };
        let reach = |entry: &AclEntry, kept_in: Option<&str>| {
            reaches(entry, &kept_in.map(str::to_string).into_iter().collect())
        };
        let two = BTreeSet::from(["b".to_string(), "c".to_string()]);
        assert!(reaches(&entry(&["c"]), &two), "any context the key was in");
        assert!(reach(&entry(&["a"]), Some("a")));
        assert!(reach(&entry(&["a"]), Some("a/b")));
        assert!(!reach(&entry(&["a/b"]), Some("a")));
        assert!(!reach(&entry(&["a"]), None));
        assert!(!reach(&entry(&[]), Some("a")));
        assert!(reach(&widest("did:key:z6MkS"), None));
        let approver =
            entry(&["b"]).with_approve_scope(ApproveScope::Contexts(vec!["a".to_string()]));
        assert!(reach(&approver, Some("a")));
        assert!(reach(
            &entry(&["b"]).with_approve_scope(ApproveScope::All),
            Some("a")
        ));
    }

    #[test]
    fn a_removal_a_service_and_another_spelling_bring_in_nothing() {
        for (what, edit) in [
            ("nothing", (|_: &mut Value| {}) as fn(&mut Value)),
            ("a service", |d| d["service"] = json!([])),
            ("a removal", |d| {
                d["verificationMethod"].as_array_mut().unwrap().pop();
                d["keyAgreement"] = json!([]);
            }),
            ("absolute ids", |d| {
                d["verificationMethod"][0]["id"] = json!(format!("{DID}#key-0"));
                d["authentication"] = json!([format!("{DID}#key-0")]);
            }),
            ("itself as controller", |d| d["controller"] = json!(DID)),
        ] {
            assert_eq!(changed(edit), 0, "{what}");
        }
    }

    fn record(
        id: &str,
        public: &str,
        key_type: vta_sdk::keys::KeyType,
        context: &str,
    ) -> KeyRecord {
        serde_json::from_value(json!({
            "keyId": id, "publicKey": public, "keyType": key_type, "status": "revoked",
            "derivationPath": "", "origin": "imported", "contextId": context,
            "createdAt": "2026-05-12T00:00:00Z", "updatedAt": "2026-05-12T00:00:00Z",
        }))
        .unwrap()
    }

    /// A row kept for a key that cannot be read could be of any key: no guard
    /// that asks whose a key is goes on without it.
    #[tokio::test]
    async fn an_unreadable_row_of_a_kept_key_refuses_every_key() {
        use vta_sdk::keys::KeyType;
        let ts = crate::test_support::open_test_store().await;
        let (did, _) = crate::test_support::did_for_seed(7);
        let key = record(
            "did:web:a.example#k",
            did.trim_start_matches("did:key:"),
            KeyType::Ed25519,
            "c",
        );
        assert!(SameKey::of(&ts.keys_ks, &key).await.is_ok());
        ts.keys_ks
            .insert_raw("ties:key:broken", b"{".to_vec())
            .await
            .unwrap();
        assert!(SameKey::of(&ts.keys_ks, &key).await.is_err());
    }

    /// A key is what it holds, over every record of it kept or deleted: the
    /// same public key, its X25519 form, or the same path of the same seed,
    /// whatever type of key was made there. A label speaks for its own record.
    #[tokio::test]
    async fn a_key_is_one_over_every_record_of_it() {
        use vta_sdk::keys::{KeyOrigin, KeyType};
        let ts = crate::test_support::open_test_store().await;
        let public = |seed: u8| {
            let (did, _) = crate::test_support::did_for_seed(seed);
            did.strip_prefix("did:key:").unwrap().to_string()
        };
        let (ed, other) = (public(1), public(2));
        let raw = vta_sdk::bounded_multibase::decode(&ed).unwrap().1[2..].to_vec();
        let x =
            affinidi_crypto::did_key::ed25519_pub_to_x25519_bytes(&raw.clone().try_into().unwrap())
                .unwrap();
        let b58 = |bytes: Vec<u8>| multibase::encode(multibase::Base::Base58Btc, bytes);
        let of_type = |header: [u8; 2], key: &[u8]| b58([&header[..], key].concat());

        let at = |mut record: KeyRecord, path: &str, seed: Option<u32>| {
            record.origin = KeyOrigin::Derived;
            record.derivation_path = path.into();
            record.seed_id = seed;
            record
        };
        let mine = at(
            record("mine", &ed, KeyType::Ed25519, "c-mine"),
            "m/26'/2'/0'",
            Some(1),
        );
        let mut kept = vec![
            record(
                "did:web:x.example#k",
                &of_type([0xec, 0x01], &x),
                KeyType::X25519,
                "c-x",
            ),
            // As an earlier version stored it, without its header.
            record(
                "did:web:raw.example#k",
                &b58(raw),
                KeyType::Ed25519,
                "c-raw",
            ),
            at(
                record("did:web:path.example#k", "zP", KeyType::P256, "c-path"),
                "m/26'/2'/0'",
                Some(1),
            ),
            at(
                record("did:web:seed.example#k", &other, KeyType::Ed25519, "c-seed"),
                "m/26'/2'/0'",
                Some(2),
            ),
            record(
                "did:web:other.example#k",
                &other,
                KeyType::Ed25519,
                "c-other",
            ),
        ];
        kept[0].label = Some("did:web:label.example#k".into());
        for record in &kept {
            ts.keys_ks
                .insert(crate::keys::store_key(&record.key_id), record)
                .await
                .unwrap();
        }
        let of = |record: KeyRecord| {
            let keys_ks = ts.keys_ks.clone();
            async move {
                let key = SameKey::of(&keys_ks, &record).await.unwrap();
                let names = names_of(&HeldDocuments::default(), &record, &key);
                let names: BTreeSet<String> = names
                    .confirmed
                    .into_keys()
                    .filter_map(|n| {
                        Some(n.strip_prefix("did:web:")?.strip_suffix(".example")?.into())
                    })
                    .collect();
                (key.contexts, names)
            }
        };
        let set = |of: &[&str]| of.iter().map(|s| s.to_string()).collect::<BTreeSet<_>>();
        let contexts = set(&["c-mine", "c-path", "c-raw", "c-x"]);
        assert_eq!(
            of(mine.clone()).await,
            (contexts, set(&["path", "raw", "x"]))
        );
        // From the X25519 record, whose own label counts too.
        let (contexts, names) = of(kept[0].clone()).await;
        assert!(contexts.is_superset(&set(&["c-raw", "c-x"])));
        assert!(names.is_superset(&set(&["label", "raw", "x"])), "{names:?}");
        // A record that does not say its seed could be of any.
        let seedless = at(mine.clone(), "m/26'/2'/0'", None);
        assert!(of(seedless).await.0.contains("c-seed"));

        // Deleting the records leaves what they said.
        for record in &kept {
            crate::operations::key_custody::delete_key_record(&ts.keys_ks, &record.key_id)
                .await
                .unwrap();
        }
        let after = of(mine).await;
        assert_eq!(after.0, set(&["c-mine", "c-path", "c-raw", "c-x"]));
        assert_eq!(after.1, set(&["path", "raw", "x"]));
    }
}
