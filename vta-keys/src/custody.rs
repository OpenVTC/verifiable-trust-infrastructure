//! # Key custody: the rules for the master seed, and the only door to a key.
//!
//! **Read this before writing any code that loads the seed, builds a BIP-32
//! root, or derives a key.**
//!
//! Every key the VTA derives is a pure function of the master seed and a
//! derivation path. So deriving a key at a path is as sensitive as holding the
//! key. Whoever can choose the path can hold any key the VTA has ever minted:
//! another tenant's, the VTA's own signing key, the `did:webvh` update key
//! that controls the VTA's identifier. Authorization therefore has to cover the
//! *path*, not just the operation. FTL-29904 and the holes found alongside it
//! were all this one mistake:
//!
//! - seed listing and rotation were gated on the admin *role*, so a
//!   context-scoped admin could rotate the instance-wide seed;
//! - `keys/create` accepted a caller-chosen path and recorded the key under the
//!   caller's own context, so a tenant could derive another context's key (or
//!   the VTA's) and then export it, because the scope check reads the record's
//!   context, which the caller had just chosen;
//! - `keys/derive-and-sign` signed at any path for any admin.
//!
//! ## The rules
//!
//! 1. **Seed state is instance-wide.** Listing, rotating or otherwise touching
//!    seed generations requires unrestricted act authority (a super-admin,
//!    VTI-ACL-022). The specification assigns seed administration to no
//!    narrower authority, and where it is silent a node refuses (VTI-ACL-092).
//! 2. **Root derivation material never leaves the VTA** except through the
//!    backup mechanism (VTI-VTA-001, VTI-KEY-033). Nothing here returns seed
//!    bytes or a BIP-32 root to a caller.
//! 3. **A context's key is derived from that context's base, and from no other
//!    context's** (VTI-KEY-030, VTI-KEY-032). A path belongs to the context
//!    with the *deepest* base strictly above it; see [`owning_context`]. A key
//!    record's `context_id` must name that owner.
//! 4. **Only a super-admin may choose a path.** Every other caller gets one
//!    allocated under the context's base. A super-admin's chosen path is still
//!    held to rule 3: authority to choose is not authority to mislabel.
//! 5. **The delegated-identity subtree [`DELEGATED_IDENTITY_ROOT`] is
//!    sign-only.** `keys/derive-and-sign*` may derive there and nowhere else,
//!    and no key record may ever be created there, so an identity in that subtree
//!    can be used without persisting or exporting its key.
//! 6. **Rules are checked where the key is *used*, not only where it is
//!    created.** A record that violates rule 3 (written by an older build,
//!    restored from a backup, or planted before this module existed) is refused
//!    at derivation time by [`authorize_record_derivation`], so a bad record is
//!    inert rather than exploitable.
//! 7. **A key referenced by id from a context-scoped resource must be in that
//!    context's subtree** ([`check_key_in_scope`]). Loading a key "internally"
//!    (without a caller's claims) is safe only when the *key id* is fixed by the
//!    VTA, such as `{vta_did}#key-0`. When the id comes from stored data a caller
//!    wrote (a vault entry's `signingKeyId`), the loader must hold the key to
//!    the resource's context. Otherwise a vault entry naming the VTA's own key
//!    makes the VTA sign as itself for whoever wrote the entry.
//!
//! 8. **The instance-secret subtree [`INSTANCE_SECRET_ROOT`] is
//!    reserved.** Each instance secret is a domain-separated hash of one fixed
//!    node in it ([`InstanceSecret`]), so it needs no stored secret and
//!    survives a restore with the seed. No key record may be created there
//!    (refused like rule 5) and `keys/derive-and-sign*` cannot reach it
//!    (rule 5 confines it to [`DELEGATED_IDENTITY_ROOT`]), so the node itself
//!    never leaves the VTA.
//! 9. **An existing key is recorded again only in the context that owns it**
//!    ([`check_key_of_context`]). Naming a key for a new record (a new DID's
//!    verification method) must not move it into another context: the new
//!    record would carry a path from the source context's hierarchy under the
//!    target's holders. Export applies the same owner test to a stored record.
//!    Ownership is evaluated against the contexts that exist at the time of the
//!    check, read whole: an unreadable context row refuses, never skips.
//!
//! ## The doors
//!
//! | Need | Use |
//! |---|---|
//! | Derive the key a stored [`KeyRecord`] names | [`authorize_record_derivation`] → [`AuthorizedRecordDerivation::load`] → [`RecordKey`] |
//! | Accept a caller-chosen path for a new record | [`check_explicit_key_path`] |
//! | Sign as a delegated identity (no record) | [`check_delegated_identity_path`] |
//! | Derive a PCS member key's seed | [`authorize_pcs_derivation`] → [`AuthorizedPcsDerivation::seed`] |
//! | Derive a member's events key's seed (VTI-EVT-212, its own domain) | [`authorize_pcs_derivation`] → [`AuthorizedPcsDerivation::events_seed`] |
//! | Search a context's PCS member keys for one identifier | [`authorize_pcs_search`] → [`AuthorizedPcsSearch::find`] (bounded by [`PCS_SEARCH_MAX_DERIVATIONS`]) |
//! | Derive an instance secret (the HCP `subject.id` and `ref` keys) | [`derive_instance_secret`] → a domain-separated 32-byte key |
//! | Delegated-identity key at an authorized path | [`derive_delegated_identity_key`] |
//! | An imported key's secret | [`KeyEngine::imported_secret`] |
//! | A key the VTA recorded outside the key store, at a path inside its context's base (a did:webvh authorization key, a rotated method) | [`derive_secret_in_base`] |
//! | Raw seed bytes | [`crate::seeds::load_seed_bytes`]. **Restricted:** see below |
//!
//! Every door takes the [`KeyEngine`], not a `SeedStore`: the engine loads the
//! seed for a door and hands it to nothing else (`KeyEngine::load_seed` is
//! crate-private), so code given an engine can reach keys only through here.
//!
//! [`RecordKey`] deliberately holds its BIP-32 root privately and exposes only
//! derivations at the record's own path, so a caller given one cannot derive
//! anywhere else.
//!
//! `load_seed_bytes`, `SeedStore::get` and `ExtendedSigningKey::from_seed` are
//! the raw primitives. They remain public because boot, setup, rotation,
//! backup and the offline CLIs legitimately need the whole seed. In
//! `vta-service` a census test (`key_custody_census`) pins every production
//! call site. A new one fails the build until it is reviewed and listed with
//! its reason. **Do not add a raw call site in anything a network caller can
//! reach.** Go through these doors, or add a new one here, where the rules
//! above are enforced once.

use std::fmt;

use p256::elliptic_curve::sec1::ToSec1Point;

use affinidi_tdk::secrets_resolver::secrets::Secret;
use vti_common::error::{AppError, key_derivation_error};
use vti_common::slip10::{ChildIndex, DerivationPath, ExtendedSigningKey};
use vti_common::store::KeyspaceHandle;
use zeroize::Zeroizing;

use crate::derivation::{Bip32Extension, P256Secret};
use crate::engine::KeyEngine;
use crate::{KeyOrigin, KeyRecord, KeyType, encode_private_multibase, encode_public_multibase};

/// The subtree reserved for delegated identities that `keys/derive-and-sign*`
/// signs as without persisting a key record. For example, a fleet manager's
/// per-VTA super-admin is at `m/26'/9'/<idx>'`. Rule 5 in the module
/// documentation.
pub const DELEGATED_IDENTITY_ROOT: &str = "m/26'/9'";

/// The subtree reserved for instance secrets: keys the VTA derives for its own
/// use and never as a key record or a signature (rule 8). See
/// [`derive_instance_secret`].
pub const INSTANCE_SECRET_ROOT: &str = "m/26'/10'";

/// Why a derivation was refused. Every variant is a security refusal and
/// converts to [`AppError::Forbidden`]. Callers that can see a violation should
/// also report it (audit plus a `security_alert` log). `vta-service`'s
/// `operations::key_custody` does both.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum CustodyViolation {
    /// The path does not parse as a BIP-32 path.
    UnparseablePath { path: String, reason: String },
    /// A delegated-identity signature was requested outside
    /// [`DELEGATED_IDENTITY_ROOT`], or at a non-hardened index.
    OutsideDelegatedRoot { path: String },
    /// A key record was requested inside [`DELEGATED_IDENTITY_ROOT`].
    InsideDelegatedRoot { path: String },
    /// A key record was requested (or presented for derivation) inside
    /// [`INSTANCE_SECRET_ROOT`]. Rule 8.
    InsideInstanceSecretRoot { path: String },
    /// The path belongs to a different context than the one the key would be
    /// recorded under (or to a context when the key would be context-less, or
    /// to none when it names one).
    ForeignPath {
        path: String,
        requested_context: Option<String>,
        owning_context: Option<String>,
    },
    /// A stored record names a context whose base does not contain its path.
    RecordOutsideContext {
        key_id: String,
        path: String,
        context_id: String,
        context_base: String,
    },
    /// A stored record names a context that no longer exists, so its
    /// containment cannot be established. Fails closed.
    RecordContextMissing { key_id: String, context_id: String },
    /// A record whose origin is not `Derived` was presented for derivation.
    NotDerived { key_id: String },
    /// A key recorded outside the key store (a did:webvh authorization key's
    /// handle, a rotated method's path) lies outside the base of the context
    /// that holds it.
    OutsideBase { path: String, base: String },
    /// A key referenced from a context-scoped resource (e.g. a vault entry's
    /// `signingKeyId`) is not in that resource's context or a descendant of it.
    /// Rule 7.
    KeyOutsideScope {
        key_id: String,
        record_context: Option<String>,
        scope_context: String,
    },
    /// A key named to serve a new record in `target_context` (an existing key
    /// given as a new DID's verification method) is not that context's own:
    /// its record names another context, or none. Rule 9.
    KeyOfAnotherContext {
        key_id: String,
        record_context: Option<String>,
        target_context: String,
    },
    /// A stored record's derivation path is not owned (rule 3) by the context
    /// the record names, though it may lie inside that context's base: a
    /// descendant's key recorded under its ancestor. Rule 9, at use or release.
    RecordPathNotOwned { key_id: String, context_id: String },
}

impl fmt::Display for CustodyViolation {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::UnparseablePath { path, reason } => {
                write!(
                    f,
                    "derivation path `{path}` is not a valid BIP-32 path: {reason}"
                )
            }
            Self::OutsideDelegatedRoot { path } => write!(
                f,
                "derive-and-sign is confined to the delegated-identity subtree \
                 {DELEGATED_IDENTITY_ROOT} (all indexes hardened); `{path}` is outside it"
            ),
            Self::InsideDelegatedRoot { path } => write!(
                f,
                "`{path}` is inside the delegated-identity subtree \
                 {DELEGATED_IDENTITY_ROOT}, which is sign-only: no key record may be \
                 created there. Use keys/derive-and-sign instead"
            ),
            Self::InsideInstanceSecretRoot { path } => write!(
                f,
                "`{path}` is inside the instance-secret subtree {INSTANCE_SECRET_ROOT}, \
                 which is reserved: no key record may be created or derived there"
            ),
            Self::ForeignPath {
                path,
                requested_context,
                owning_context,
            } => write!(
                f,
                "derivation path `{path}` belongs to {} and cannot be recorded under {}. \
                 A key must be derived from its own context's base (VTI-KEY-030, \
                 VTI-KEY-032); omit the path to have one allocated",
                describe_context(owning_context.as_deref()),
                describe_context(requested_context.as_deref()),
            ),
            Self::RecordOutsideContext {
                key_id,
                path,
                context_id,
                context_base,
            } => write!(
                f,
                "key `{key_id}` is recorded under context `{context_id}` (base \
                 {context_base}) but its derivation path `{path}` is outside that base; \
                 refusing to derive it (VTI-KEY-032)"
            ),
            Self::RecordContextMissing { key_id, context_id } => write!(
                f,
                "key `{key_id}` names context `{context_id}`, which does not exist; \
                 refusing to derive it"
            ),
            Self::NotDerived { key_id } => {
                write!(f, "key `{key_id}` is not a derived key")
            }
            Self::OutsideBase { path, base } => write!(
                f,
                "derivation path `{path}` is outside the context base `{base}` that holds it; \
                 refusing to derive it"
            ),
            Self::KeyOutsideScope {
                key_id,
                record_context,
                scope_context,
            } => write!(
                f,
                "key `{key_id}` belongs to {} and cannot be used on behalf of context \
                 `{scope_context}`: a key referenced from a context-scoped resource must \
                 be in that context or a descendant of it (VTI-CTX-002)",
                describe_context(record_context.as_deref()),
            ),
            Self::KeyOfAnotherContext {
                key_id,
                record_context,
                target_context,
            } => write!(
                f,
                "key `{key_id}` belongs to {} and cannot be recorded under context \
                 `{target_context}`: an existing key serves a new record only in the context \
                 whose key hierarchy it was derived from (VTI-KEY-030, VTI-KEY-032). Mint a \
                 key in `{target_context}` instead",
                describe_context(record_context.as_deref()),
            ),
            Self::RecordPathNotOwned { key_id, context_id } => write!(
                f,
                "key `{key_id}` is recorded under context `{context_id}`, but its derivation \
                 path is not that context's own; refusing it (VTI-KEY-032)"
            ),
        }
    }
}

fn describe_context(ctx: Option<&str>) -> String {
    match ctx {
        Some(c) => format!("context `{c}`"),
        None => "no context".to_string(),
    }
}

impl std::error::Error for CustodyViolation {}

impl From<CustodyViolation> for AppError {
    fn from(v: CustodyViolation) -> Self {
        AppError::Forbidden(v.to_string())
    }
}

/// Parse a derivation path, reporting a failure as a [`CustodyViolation`].
pub fn parse_path(path: &str) -> Result<DerivationPath, CustodyViolation> {
    path.parse::<DerivationPath>()
        .map_err(|e| CustodyViolation::UnparseablePath {
            path: path.to_string(),
            reason: e.to_string(),
        })
}

/// `true` when `path` lies **strictly** below `base`, comparing whole indexes.
///
/// Never compare path *strings* by prefix: `m/26'/2'/1'` is a string prefix of
/// `m/26'/2'/10'/0'`, which belongs to a different context.
pub fn is_strictly_within(base: &DerivationPath, path: &DerivationPath) -> bool {
    let (b, p) = (base.path(), path.path());
    p.len() > b.len() && p[..b.len()] == *b
}

/// The context that owns `path`: the one whose base is the **deepest** base
/// strictly above it.
///
/// Deepest, because child contexts nest under their parent's base
/// (VTI-CTX-022). A path under a child's base is the child's, not the
/// parent's, even though it is also under the parent's base. Strictly, because
/// a parent's allocator issues `{parent}/<n>'`, which is also a child's *base*
/// (not a key inside the child). Such a key has no chain code in any export,
/// so the child's keys cannot be reached from it.
///
/// `contexts` yields `(context_id, base_path)`. An unparseable base is skipped:
/// it cannot contain anything, and refusing every derivation because one
/// context record is corrupt would turn one bad row into a VTA-wide outage.
pub fn owning_context<'a, I>(path: &DerivationPath, contexts: I) -> Option<&'a str>
where
    I: IntoIterator<Item = (&'a str, &'a str)>,
{
    let mut best: Option<(&'a str, usize)> = None;
    for (id, base) in contexts {
        let Ok(base) = base.parse::<DerivationPath>() else {
            continue;
        };
        if is_strictly_within(&base, path) && best.is_none_or(|(_, depth)| base.len() > depth) {
            best = Some((id, base.len()));
        }
    }
    best.map(|(id, _)| id)
}

/// Check a caller-chosen path for a **new key record** against rules 3–5.
///
/// The caller must already have established that the requester is a
/// super-admin (rule 4); this checks only that the path is one the record may
/// honestly carry. `context_id` is the context the record will be stored
/// under; `contexts` is every context's `(id, base_path)`.
pub fn check_explicit_key_path<'a, I>(
    path: &str,
    context_id: Option<&str>,
    contexts: I,
) -> Result<DerivationPath, CustodyViolation>
where
    I: IntoIterator<Item = (&'a str, &'a str)>,
{
    let parsed = parse_path(path)?;
    let delegated = parse_path(DELEGATED_IDENTITY_ROOT).expect("constant path parses");
    if parsed == delegated || is_strictly_within(&delegated, &parsed) {
        return Err(CustodyViolation::InsideDelegatedRoot {
            path: path.to_string(),
        });
    }
    if is_in_instance_secret_root(&parsed) {
        return Err(CustodyViolation::InsideInstanceSecretRoot {
            path: path.to_string(),
        });
    }
    let owner = owning_context(&parsed, contexts);
    if owner != context_id {
        return Err(CustodyViolation::ForeignPath {
            path: path.to_string(),
            requested_context: context_id.map(str::to_string),
            owning_context: owner.map(str::to_string),
        });
    }
    Ok(parsed)
}

/// Check a path for a delegated-identity signature (`keys/derive-and-sign*`):
/// strictly inside [`DELEGATED_IDENTITY_ROOT`], every index hardened. Rule 5.
///
/// Hardened-only, because a non-hardened child's key can be computed from its
/// parent's extended public key plus the child's private key. Ed25519 SLIP-0010
/// refuses non-hardened derivation anyway, but the rule is stated here rather
/// than inherited from a library's choice.
pub fn check_delegated_identity_path(path: &str) -> Result<DerivationPath, CustodyViolation> {
    let parsed = parse_path(path)?;
    let root = parse_path(DELEGATED_IDENTITY_ROOT).expect("constant path parses");
    let hardened = parsed.path().iter().all(|i| i.is_hardened());
    if !is_strictly_within(&root, &parsed) || !hardened {
        return Err(CustodyViolation::OutsideDelegatedRoot {
            path: path.to_string(),
        });
    }
    Ok(parsed)
}

/// Derive a delegated identity's Ed25519 signing key (seed form) at `path`,
/// which [`check_delegated_identity_path`] confines to
/// [`DELEGATED_IDENTITY_ROOT`] here as well as wherever the caller checked it.
/// The seed and root are dropped (zeroized) before this returns; only the key
/// at `path` leaves. The caller authorizes the *actor* (super-admin, audited)
/// before asking.
pub async fn derive_delegated_identity_key(
    keys_ks: &KeyspaceHandle,
    engine: &KeyEngine,
    path: &str,
) -> Result<Zeroizing<[u8; 32]>, AppError> {
    let parsed = check_delegated_identity_path(path)?;
    let seed = engine
        .load_seed(keys_ks, None)
        .await
        .map_err(|e| AppError::Internal(format!("{e}")))?;
    let root = ExtendedSigningKey::from_seed(&seed)
        .map_err(|e| key_derivation_error(format!("failed to create BIP-32 root key: {e}")))?;
    let node = root
        .derive(&parsed)
        .map_err(|e| key_derivation_error(format!("derivation failed: {e}")))?;
    Ok(Zeroizing::new(*node.signing_key.as_bytes()))
}

/// Rule 7: a key referenced from a resource in `scope_context` must be in
/// that context or one of its descendants. A context-less key (the VTA's own)
/// is never in scope for a context-scoped resource.
///
/// Context ids are paths (`acme/eng`), compared segment by segment with
/// [`vta_sdk::context_path::is_ancestor_or_self`], so `acme` does not cover
/// `acme-evil`.
pub fn check_key_in_scope(record: &KeyRecord, scope_context: &str) -> Result<(), CustodyViolation> {
    match record.context_id.as_deref() {
        Some(key_ctx) if vta_sdk::context_path::is_ancestor_or_self(scope_context, key_ctx) => {
            Ok(())
        }
        other => Err(CustodyViolation::KeyOutsideScope {
            key_id: record.key_id.clone(),
            record_context: other.map(str::to_string),
            scope_context: scope_context.to_string(),
        }),
    }
}

/// Rule 9: an existing key may be recorded again (as a new DID's verification
/// method, say) only in the context that owns it: its record must name
/// `context_id`, and a derived key's path must belong to `context_id` by rule 3
/// (the deepest base strictly above it).
///
/// Checking the record's context alone is not enough. A caller that reaches two
/// contexts could otherwise plant a record in one whose key derives from the
/// other's hierarchy, and every later per-context use, release or export of the
/// first would act on the second's key. Rule 6 catches a path outside the
/// record's base at derivation time, but a child context's path sits inside its
/// parent's base, so only the owner test here refuses that copy.
///
/// Also what an export applies to a stored record against its own context
/// (`context_id` = the record's), so a record that rule 6 would pass but rule 3
/// does not is never released.
///
/// `contexts` yields every context's `(id, base_path)`, as they exist **now**:
/// ownership is evaluated against the current set of contexts, so the caller
/// must read it whole (a skipped, unreadable child would hand its paths to its
/// parent) and in the same request. A non-derived record (imported) has no
/// path to check; its record's context is the whole test.
pub fn check_key_of_context<'a, I>(
    record: &KeyRecord,
    context_id: &str,
    contexts: I,
) -> Result<(), CustodyViolation>
where
    I: IntoIterator<Item = (&'a str, &'a str)>,
{
    if record.context_id.as_deref() != Some(context_id) {
        return Err(CustodyViolation::KeyOfAnotherContext {
            key_id: record.key_id.clone(),
            record_context: record.context_id.clone(),
            target_context: context_id.to_string(),
        });
    }
    if record.origin == KeyOrigin::Derived {
        let path = parse_path(&record.derivation_path)?;
        // Neither reserved subtree is any context's base, so `owning_context`
        // answers `None` there and the comparison below refuses it.
        if owning_context(&path, contexts) != Some(context_id) {
            return Err(CustodyViolation::RecordPathNotOwned {
                key_id: record.key_id.clone(),
                context_id: context_id.to_string(),
            });
        }
    }
    Ok(())
}

/// A stored record whose derivation is authorized by the custody rules.
/// Constructed only by [`authorize_record_derivation`], so holding one proves
/// the containment check ran.
#[derive(Debug)]
pub struct AuthorizedRecordDerivation {
    path: DerivationPath,
    path_str: String,
    key_type: KeyType,
    seed_id: Option<u32>,
}

/// Rule 6: authorize deriving the key a stored record names.
///
/// `context_base` is the base path of `record.context_id`'s context, or `None`
/// when that context was not found. For a context-less record pass `None`: its
/// callers are super-admin-only surfaces, and this check does not widen them.
///
/// This checks the record against its own context's base, which is cheap
/// enough to run on every signature. The stricter descendant rule (a path
/// inside a *child* context's subtree) is enforced where records are created,
/// and by the boot-time scan. A parent's authority covers its descendants
/// (VTI-CTX-017), so a record that breaks only that rule does not widen anyone's
/// reach.
pub fn authorize_record_derivation(
    record: &KeyRecord,
    context_base: Option<&str>,
) -> Result<AuthorizedRecordDerivation, CustodyViolation> {
    if record.origin != KeyOrigin::Derived {
        return Err(CustodyViolation::NotDerived {
            key_id: record.key_id.clone(),
        });
    }
    let path = parse_path(&record.derivation_path)?;
    if is_in_instance_secret_root(&path) {
        return Err(CustodyViolation::InsideInstanceSecretRoot {
            path: record.derivation_path.clone(),
        });
    }
    if let Some(ctx) = record.context_id.as_deref() {
        let Some(base_str) = context_base else {
            return Err(CustodyViolation::RecordContextMissing {
                key_id: record.key_id.clone(),
                context_id: ctx.to_string(),
            });
        };
        let within = parse_path(base_str)
            .map(|base| is_strictly_within(&base, &path))
            .unwrap_or(false);
        if !within {
            return Err(CustodyViolation::RecordOutsideContext {
                key_id: record.key_id.clone(),
                path: record.derivation_path.clone(),
                context_id: ctx.to_string(),
                context_base: base_str.to_string(),
            });
        }
    }
    Ok(AuthorizedRecordDerivation {
        path,
        path_str: record.derivation_path.clone(),
        key_type: record.key_type.clone(),
        seed_id: record.seed_id,
    })
}

impl AuthorizedRecordDerivation {
    /// Load the record's seed generation and return its key. The seed bytes
    /// are dropped (and zeroized) before this returns.
    pub async fn load(
        self,
        keys_ks: &KeyspaceHandle,
        engine: &KeyEngine,
    ) -> Result<RecordKey, AppError> {
        let seed = engine
            .load_seed(keys_ks, self.seed_id)
            .await
            .map_err(|e| AppError::Internal(format!("{e}")))?;
        let root = ExtendedSigningKey::from_seed(&seed)
            .map_err(|e| key_derivation_error(format!("failed to create BIP-32 root key: {e}")))?;
        Ok(RecordKey {
            root,
            path: self.path,
            path_str: self.path_str,
            key_type: self.key_type,
        })
    }
}

/// The domain tag of a PCS member key's seed. A new use of a derived node gets a
/// new tag, never this one.
pub const PCS_MEMBER_KEY_DOMAIN: &[u8] = b"vta/pcs/member-key/v1\0";

/// The domain tag of a member's **events** key's seed (`vta/pcs/member/*`,
/// VTI-EVT-212): the key a member's class credentials for anonymous and persona
/// registration are bound to. Its own tag, so it is never the hidden-vetting key
/// even at the same node — the specification requires it be derived for this
/// purpose alone.
pub const PCS_EVENTS_KEY_DOMAIN: &[u8] = b"vta/pcs/events-key/v1\0";

/// A hidden-vetting (PCS) member key's derivation, authorized: its path is
/// strictly inside the base of the context it belongs to. Constructed only by
/// [`authorize_pcs_derivation`], so holding one proves rules 3 and 6 were
/// checked at the point of use.
///
/// A PCS key is not a [`KeyRecord`]: it is a BLS12-381 scalar, no other task may
/// use it, and nothing may export it. Its path is allocated under the context's
/// base from the same counter key records use, so no record can ever be given
/// the same path, and the engine state that names the path is what owns it.
#[derive(Debug)]
pub struct AuthorizedPcsDerivation {
    path: DerivationPath,
    seed_id: Option<u32>,
}

/// Rules 3 and 6 for a PCS member key (`vta/pcs/*`): authorize deriving the key
/// at `path` for the context whose base is `context_base`.
///
/// Refuses a path that is not strictly inside the base, so engine state naming
/// a path outside its own context — written by an older build, restored, or
/// planted — is inert rather than a way to reach another context's key.
pub fn authorize_pcs_derivation(
    path: &str,
    context_id: &str,
    context_base: &str,
    seed_id: Option<u32>,
) -> Result<AuthorizedPcsDerivation, CustodyViolation> {
    let parsed = parse_path(path)?;
    let within = parse_path(context_base)
        .map(|base| is_strictly_within(&base, &parsed))
        .unwrap_or(false);
    if !within {
        return Err(CustodyViolation::ForeignPath {
            path: path.to_string(),
            requested_context: Some(context_id.to_string()),
            owning_context: None,
        });
    }
    Ok(AuthorizedPcsDerivation {
        path: parsed,
        seed_id,
    })
}

impl AuthorizedPcsDerivation {
    /// The 32-byte seed the PCS engine builds the member's key pair from:
    /// SHA-256 of [`PCS_MEMBER_KEY_DOMAIN`] and the SLIP-0010 node at the path.
    /// Domain-separated, so the PCS key and an Ed25519 key at the same node are
    /// unrelated values. The seed bytes and the node are dropped (and zeroized)
    /// before this returns.
    pub async fn seed(
        self,
        keys_ks: &KeyspaceHandle,
        engine: &KeyEngine,
    ) -> Result<Zeroizing<[u8; 32]>, AppError> {
        Ok(pcs_member_seed_of(&self.node(keys_ks, engine).await?))
    }

    /// The 32-byte seed a member's **events** engine builds its key from
    /// (VTI-EVT-212): SHA-256 of [`PCS_EVENTS_KEY_DOMAIN`] and the node — never
    /// the hidden-vetting seed [`Self::seed`] gives the same node.
    pub async fn events_seed(
        self,
        keys_ks: &KeyspaceHandle,
        engine: &KeyEngine,
    ) -> Result<Zeroizing<[u8; 32]>, AppError> {
        Ok(domain_seed_of(
            PCS_EVENTS_KEY_DOMAIN,
            &self.node(keys_ks, engine).await?,
        ))
    }

    /// The SLIP-0010 node at the authorized path. Private: only a domain-separated
    /// hash of it ever leaves this module.
    async fn node(
        self,
        keys_ks: &KeyspaceHandle,
        engine: &KeyEngine,
    ) -> Result<ExtendedSigningKey, AppError> {
        let seed = engine
            .load_seed(keys_ks, self.seed_id)
            .await
            .map_err(|e| AppError::Internal(format!("{e}")))?;
        let root = ExtendedSigningKey::from_seed(&seed)
            .map_err(|e| key_derivation_error(format!("failed to create BIP-32 root key: {e}")))?;
        root.derive(&self.path)
            .map_err(|e| key_derivation_error(format!("derivation failed: {e}")))
    }
}

/// SHA-256 of [`PCS_MEMBER_KEY_DOMAIN`] and the SLIP-0010 node: a PCS member
/// key's seed. The one place the domain separation is computed.
fn pcs_member_seed_of(node: &ExtendedSigningKey) -> Zeroizing<[u8; 32]> {
    domain_seed_of(PCS_MEMBER_KEY_DOMAIN, node)
}

fn domain_seed_of(domain: &[u8], node: &ExtendedSigningKey) -> Zeroizing<[u8; 32]> {
    use sha2::{Digest, Sha256};
    let node_bytes = Zeroizing::new(*node.signing_key.as_bytes());
    let mut hasher = Sha256::new();
    hasher.update(domain);
    hasher.update(node_bytes.as_slice());
    Zeroizing::new(hasher.finalize().into())
}

/// `path` is [`INSTANCE_SECRET_ROOT`] or below it.
fn is_in_instance_secret_root(path: &DerivationPath) -> bool {
    parse_path(INSTANCE_SECRET_ROOT)
        .map(|root| *path == root || is_strictly_within(&root, path))
        .unwrap_or(true)
}

/// An instance secret: a 32-byte key the VTA derives for its own use from a
/// fixed node in [`INSTANCE_SECRET_ROOT`], under a domain tag of its own
/// (rule 8). Each variant names its node and its tag; two secrets never share
/// a tag, and no tag is shared with any other derived-node use
/// ([`PCS_MEMBER_KEY_DOMAIN`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum InstanceSecret {
    /// The HCP pairwise `subject.id` key (hcp.md §3): `subject.id` is an HMAC
    /// of the client VID under it, so each client sees a different identifier.
    HcpSubjectId,
    /// The HCP disclosure-`ref` key (hcp.md §6): a `ref` is an HMAC of the
    /// entry under the grant, so two grants cannot correlate an entry.
    HcpDisclosureRef,
}

impl InstanceSecret {
    /// The node the secret is derived from. Both HCP keys share the HCP node
    /// and differ by their tag.
    pub const fn path(self) -> &'static str {
        match self {
            Self::HcpSubjectId | Self::HcpDisclosureRef => "m/26'/10'/0'",
        }
    }

    /// The domain tag hashed before the node.
    pub const fn domain(self) -> &'static [u8] {
        match self {
            Self::HcpSubjectId => b"vta/hcp/subject-id/v1\0",
            Self::HcpDisclosureRef => b"vta/hcp/disclosure-ref/v1\0",
        }
    }
}

/// Rule 8: derive `which` from the first seed generation: SHA-256 of its
/// domain tag and the SLIP-0010 node at its fixed path, so the secret and an
/// Ed25519 key at that node are unrelated values. The seed bytes and the node
/// are dropped (and zeroized) before this returns.
///
/// The path is fixed by `which`, never by a caller, so there is nothing to
/// authorize beyond the caller's own reason to hold the secret. It is derived
/// from generation 0 (as a record with no `seed_id` is), so it survives a seed
/// rotation, and a backup and restore, unchanged.
pub async fn derive_instance_secret(
    keys_ks: &KeyspaceHandle,
    engine: &KeyEngine,
    which: InstanceSecret,
) -> Result<Zeroizing<[u8; 32]>, AppError> {
    use sha2::{Digest, Sha256};
    let path = parse_path(which.path()).map_err(AppError::from)?;
    let seed = engine
        .load_seed(keys_ks, None)
        .await
        .map_err(|e| AppError::Internal(format!("{e}")))?;
    let root = ExtendedSigningKey::from_seed(&seed)
        .map_err(|e| key_derivation_error(format!("failed to create BIP-32 root key: {e}")))?;
    let node = root
        .derive(&path)
        .map_err(|e| key_derivation_error(format!("derivation failed: {e}")))?;
    let node_bytes = Zeroizing::new(*node.signing_key.as_bytes());
    let mut hasher = Sha256::new();
    hasher.update(which.domain());
    hasher.update(node_bytes.as_slice());
    Ok(Zeroizing::new(hasher.finalize().into()))
}

/// Whether the key at `path` is of the context whose keys lie under `base`.
pub fn lies_in_base(base: &str, path: &str) -> Result<bool, CustodyViolation> {
    Ok(is_strictly_within(&parse_path(base)?, &parse_path(path)?))
}

/// A key at `path`, which must lie strictly inside `base`: rule 6 for keys
/// the VTA allocated under a context's base and recorded outside the key store
/// (a did:webvh authorization key's handle, a rotated verification method's
/// path), where there is no [`KeyRecord`] for [`authorize_record_derivation`].
///
/// `base` is the holding context's base as stored, never a value from a
/// request; `seed_id` the generation the key was minted from (`None`: the
/// active one). A path outside `base`, or inside the reserved instance-secret
/// subtree, is refused before the seed is read.
pub async fn derive_secret_in_base(
    keys_ks: &KeyspaceHandle,
    engine: &KeyEngine,
    seed_id: Option<u32>,
    base: &str,
    path: &str,
    key_type: &KeyType,
) -> Result<Secret, AppError> {
    let parsed = parse_path(path).map_err(AppError::from)?;
    if is_in_instance_secret_root(&parsed) {
        return Err(CustodyViolation::InsideInstanceSecretRoot {
            path: path.to_string(),
        }
        .into());
    }
    if !lies_in_base(base, path)? {
        return Err(CustodyViolation::OutsideBase {
            path: path.to_string(),
            base: base.to_string(),
        }
        .into());
    }
    let seed = engine
        .load_seed(keys_ks, seed_id)
        .await
        .map_err(crate::engine::seed_load_error)?;
    let root = ExtendedSigningKey::from_seed(&seed)
        .map_err(|e| key_derivation_error(format!("failed to create BIP-32 root key: {e}")))?;
    match key_type {
        KeyType::Ed25519 => root.derive_ed25519(path),
        KeyType::X25519 => root.derive_x25519(path),
        KeyType::MlDsa44 => root.derive_ml_dsa_44(path),
        KeyType::MlDsa65 => root.derive_ml_dsa_65(path),
        KeyType::MlDsa87 => root.derive_ml_dsa_87(path),
        KeyType::MlKem1024 => root.derive_ml_kem_1024(path),
        KeyType::MlKem768X25519 => root.derive_mlkem768_x25519(path),
        other => Err(AppError::Validation(format!(
            "a {other} key cannot be derived as a resolver secret"
        ))),
    }
}

/// The most PCS member keys one [`AuthorizedPcsSearch`] derives: candidate
/// paths times seed generations, after the paths other engines hold are set
/// aside. `vta/pcs/vetter/recover` states this bound.
///
/// Each candidate costs one hardened SLIP-0010 step, a hash and the scheme's
/// key generation (a G1 scalar multiplication), so the whole search stays well
/// under a second. A context whose counter has handed out more paths than this
/// is refused rather than searched in part: a partial search would answer "not
/// found" for a key it never looked at.
pub const PCS_SEARCH_MAX_DERIVATIONS: u64 = 4096;

/// A search over the PCS member keys a context can derive, authorized: every
/// candidate is `{context base}/{i}'` for an `i` the context's path counter has
/// handed out, so nothing outside the context's base is ever derived (rules 3
/// and 6). Constructed only by [`authorize_pcs_search`].
///
/// The search is the bulk counterpart of [`AuthorizedPcsDerivation`], for
/// `vta/pcs/vetter/recover`: it loads each seed generation once, never returns
/// a seed, a key or a node, and reports only *which* candidate matched, so the
/// caller can record the path where [`AuthorizedPcsDerivation`] will rebuild it.
#[derive(Debug)]
pub struct AuthorizedPcsSearch {
    base: DerivationPath,
    base_str: String,
    count: u32,
    /// The branches below the base a restore drew, each with its counter.
    branches: Vec<(u32, u32)>,
}

/// What an [`AuthorizedPcsSearch`] found.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PcsSearchOutcome {
    /// The candidate the predicate accepted: its path and seed generation.
    Found { path: String, seed_id: u32 },
    /// No candidate matched. `derived` is how many were derived.
    NotFound { derived: u64 },
    /// More candidates than [`PCS_SEARCH_MAX_DERIVATIONS`]; nothing was derived.
    TooMany { candidates: u64 },
}

/// Rules 3 and 6 for a search over a context's PCS member keys: authorize
/// deriving `{context_base}/{i}'` for every `i < count`, where `count` is the
/// context's path counter (`paths::peek_path_counter`).
pub fn authorize_pcs_search(
    context_id: &str,
    context_base: &str,
    count: u32,
) -> Result<AuthorizedPcsSearch, CustodyViolation> {
    let base = parse_path(context_base).map_err(|_| CustodyViolation::ForeignPath {
        path: context_base.to_string(),
        requested_context: Some(context_id.to_string()),
        owning_context: None,
    })?;
    // A context's base is never the master node: a search there would cover
    // every top-level subtree, the delegated-identity root included.
    if base.is_empty() {
        return Err(CustodyViolation::ForeignPath {
            path: context_base.to_string(),
            requested_context: Some(context_id.to_string()),
            owning_context: None,
        });
    }
    Ok(AuthorizedPcsSearch {
        base,
        base_str: context_base.to_string(),
        count,
        branches: Vec::new(),
    })
}

impl AuthorizedPcsSearch {
    /// Search `{base}/{branch}'/{i}'` for every `i < count` too: what the
    /// context handed out below a branch a restore drew
    /// (`paths::counted_bases`). A number that is no branch is left out.
    #[must_use]
    pub fn and_branch(mut self, branch: u32, count: u32) -> Self {
        if vti_common::store::branch::is_branch(branch) {
            self.branches.push((branch, count));
        }
        self
    }

    /// Search every seed generation the VTA still holds for the candidate
    /// whose PCS member seed `matches` accepts, skipping the paths in `skip`
    /// (keys other engines hold). The first match wins.
    ///
    /// A retired generation whose archive cannot be read is skipped with a
    /// warning: what cannot be loaded is not held. The active generation
    /// failing to load is an error.
    pub async fn find<F>(
        self,
        keys_ks: &KeyspaceHandle,
        engine: &KeyEngine,
        skip: &std::collections::HashSet<String>,
        matches: F,
    ) -> Result<PcsSearchOutcome, AppError>
    where
        F: Fn(&[u8; 32]) -> bool + Send + 'static,
    {
        let active = crate::seeds::get_active_seed_id(keys_ks)
            .await
            .map_err(|e| AppError::Internal(format!("active seed id: {e}")))?;
        let mut generations: Vec<u32> = crate::seeds::list_seed_records(keys_ks)
            .await
            .map_err(|e| AppError::Internal(format!("seed records: {e}")))?
            .into_iter()
            .map(|r| r.id)
            .collect();
        generations.push(active);
        generations.sort_unstable();
        generations.dedup();
        // Newest first: a lost record is likelier to name a recent generation.
        generations.reverse();

        // The base's own paths, then each branch's.
        let mut ranges = vec![(None, self.base_str.clone(), self.count)];
        for (branch, count) in self.branches {
            let base = crate::paths::path_at(&self.base_str, branch);
            ranges.push((Some(branch), base, count));
        }
        // Counted before any path is spelled out: a count may be large.
        let least = ranges
            .iter()
            .map(|(_, _, count)| u64::from(*count))
            .sum::<u64>()
            .saturating_sub(skip.len() as u64)
            .saturating_mul(generations.len() as u64);
        if least > PCS_SEARCH_MAX_DERIVATIONS {
            return Ok(PcsSearchOutcome::TooMany { candidates: least });
        }
        let ranges: Vec<(Option<u32>, String, Vec<u32>)> = ranges
            .into_iter()
            .map(|(branch, base, count)| {
                let indices = (0..count)
                    .filter(|i| !skip.contains(&crate::paths::path_at(&base, *i)))
                    .collect();
                (branch, base, indices)
            })
            .collect();
        let per_generation: usize = ranges.iter().map(|(_, _, indices)| indices.len()).sum();
        let candidates = per_generation as u64 * generations.len() as u64;
        if candidates > PCS_SEARCH_MAX_DERIVATIONS {
            return Ok(PcsSearchOutcome::TooMany { candidates });
        }

        // Each generation's node at the context's base. The root is dropped
        // (and zeroized) as soon as the base node is derived from it.
        let mut bases = Vec::with_capacity(generations.len());
        for seed_id in generations {
            let seed = match engine.load_seed(keys_ks, Some(seed_id)).await {
                Ok(s) => s,
                Err(e) if seed_id != active => {
                    tracing::warn!(
                        seed_id,
                        error = %e,
                        "PCS key search: a retired seed generation cannot be loaded; skipped"
                    );
                    continue;
                }
                Err(e) => return Err(AppError::Internal(format!("{e}"))),
            };
            let root = ExtendedSigningKey::from_seed(&seed).map_err(|e| {
                key_derivation_error(format!("failed to create BIP-32 root key: {e}"))
            })?;
            let node = root
                .derive(&self.base)
                .map_err(|e| key_derivation_error(format!("derivation failed: {e}")))?;
            bases.push((seed_id, node));
        }

        tokio::task::spawn_blocking(move || {
            let step = |node: &ExtendedSigningKey, i: u32| {
                let child = ChildIndex::hardened(i)
                    .map_err(|e| key_derivation_error(format!("index {i}: {e}")))?;
                node.derive_child(child)
                    .map_err(|e| key_derivation_error(format!("derivation failed: {e}")))
            };
            let mut derived = 0u64;
            for (seed_id, context_node) in &bases {
                for (branch, base, indices) in &ranges {
                    let below = branch.map(|b| step(context_node, b)).transpose()?;
                    let node = below.as_ref().unwrap_or(context_node);
                    for &i in indices {
                        let leaf = step(node, i)?;
                        derived += 1;
                        let seed = pcs_member_seed_of(&leaf);
                        if matches(&seed) {
                            return Ok(PcsSearchOutcome::Found {
                                path: crate::paths::path_at(base, i),
                                seed_id: *seed_id,
                            });
                        }
                    }
                }
            }
            Ok(PcsSearchOutcome::NotFound { derived })
        })
        .await
        .map_err(|e| AppError::Internal(format!("PCS key search: {e}")))?
    }
}

/// The key material for exactly one authorized record.
///
/// The BIP-32 root is private and every method derives at the record's own
/// path, so code handed a `RecordKey` cannot reach any other key. Don't add an
/// accessor for the root or a method taking a path; that would reopen
/// the hole this type exists to close.
pub struct RecordKey {
    root: ExtendedSigningKey,
    path: DerivationPath,
    path_str: String,
    key_type: KeyType,
}

impl fmt::Debug for RecordKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RecordKey")
            .field("path", &self.path_str)
            .field("key_type", &self.key_type)
            .finish_non_exhaustive()
    }
}

impl RecordKey {
    /// The record's key type.
    pub fn key_type(&self) -> &KeyType {
        &self.key_type
    }

    /// The raw 32-byte Ed25519 signing key (seed form) at the record's path.
    /// This is the SLIP-0010 node, whatever the record's `key_type` says. Callers
    /// that need a typed key should check `key_type` first.
    pub fn ed25519_signing_key_bytes(&self) -> Result<Zeroizing<[u8; 32]>, AppError> {
        let node = self
            .root
            .derive(&self.path)
            .map_err(|e| key_derivation_error(format!("derivation failed: {e}")))?;
        Ok(Zeroizing::new(*node.signing_key.as_bytes()))
    }

    /// Ed25519 [`Secret`] at the record's path.
    pub fn ed25519_secret(&self) -> Result<Secret, AppError> {
        self.root.derive_ed25519(&self.path_str)
    }

    /// X25519 [`Secret`] at the record's path.
    pub fn x25519_secret(&self) -> Result<Secret, AppError> {
        self.root.derive_x25519(&self.path_str)
    }

    /// ML-KEM-1024 [`Secret`] at the record's path: the key-agreement secret
    /// that opens the hybrid post-quantum DIDComm envelope addressed to the
    /// record's key. Refused for a record of any other type, since the
    /// derivation would otherwise mint an ML-KEM key the record never named.
    pub fn ml_kem_1024_secret(&self) -> Result<Secret, AppError> {
        if self.key_type != KeyType::MlKem1024 {
            return Err(AppError::Validation(format!(
                "the record is a {} key, not an ML-KEM-1024 one",
                self.key_type
            )));
        }
        self.root.derive_ml_kem_1024(&self.path_str)
    }

    /// P-256 secret at the record's path.
    pub fn p256_secret(&self) -> Result<P256Secret, AppError> {
        self.root.derive_p256(&self.path_str)
    }

    /// Sign `message` with the record's key, as its key type says: EdDSA for
    /// Ed25519, ES256 for P-256, ML-DSA-44 / -65 / -87 (pure, empty context)
    /// for an ML-DSA key, from the same seed its public key was derived from.
    /// The secret is built in zeroizing memory and dropped here; only the
    /// signature leaves. Any other key type is refused.
    pub fn sign_message(&self, message: &[u8]) -> Result<Vec<u8>, AppError> {
        let ml_dsa = |set, algorithm| -> Result<vta_signing::SigningSecret, AppError> {
            let seed = crate::derivation::ml_dsa_seed(&self.root, &self.path_str, set)?;
            vta_signing::SigningSecret::ml_dsa_from_seed(algorithm, seed.as_slice())
                .map_err(|e| AppError::Internal(format!("invalid ML-DSA seed: {e}")))
        };
        let secret = match self.key_type {
            KeyType::MlDsa44 => ml_dsa(
                crate::derivation::MlDsaSet::MlDsa44,
                vta_signing::Algorithm::MlDsa44,
            )?,
            KeyType::MlDsa65 => ml_dsa(
                crate::derivation::MlDsaSet::MlDsa65,
                vta_signing::Algorithm::MlDsa65,
            )?,
            KeyType::MlDsa87 => ml_dsa(
                crate::derivation::MlDsaSet::MlDsa87,
                vta_signing::Algorithm::MlDsa87,
            )?,
            KeyType::P256 => {
                vta_signing::SigningSecret::from_p256_secret(&self.p256_secret()?.secret_key)
            }
            KeyType::Ed25519 => {
                let bytes = self.ed25519_signing_key_bytes()?;
                vta_signing::SigningSecret::ed25519_from_slice(bytes.as_slice())
                    .map_err(|e| AppError::Internal(format!("invalid Ed25519 key: {e}")))?
            }
            ref other => {
                return Err(AppError::Validation(format!(
                    "signing with a {other} key is not supported"
                )));
            }
        };
        Ok(secret.sign_message(message))
    }

    /// `(public, private)` multibase for the record's key type. This is the one
    /// place the per-type encoding for export lives.
    pub fn multibase_pair(&self) -> Result<(String, Zeroizing<String>), AppError> {
        let (public, private) = match self.key_type {
            KeyType::Ed25519 => secret_pair(self.root.derive_ed25519(&self.path_str)?)?,
            KeyType::X25519 => secret_pair(self.root.derive_x25519(&self.path_str)?)?,
            KeyType::MlDsa44 => secret_pair(self.root.derive_ml_dsa_44(&self.path_str)?)?,
            KeyType::MlDsa65 => secret_pair(self.root.derive_ml_dsa_65(&self.path_str)?)?,
            KeyType::MlDsa87 => secret_pair(self.root.derive_ml_dsa_87(&self.path_str)?)?,
            KeyType::MlKem1024 => secret_pair(self.root.derive_ml_kem_1024(&self.path_str)?)?,
            // No private multicodec exists (keys/_shared/0.5 §10.4): the seed
            // is exported unprefixed under `KeyType::private_multibase_base`.
            KeyType::MlKem768X25519 => {
                let seed = crate::derivation::mlkem768_x25519_seed(&self.root, &self.path_str)?;
                let secret = Secret::generate_mlkem768_x25519(None, Some(&seed));
                let public = secret
                    .get_public_keymultibase()
                    .map_err(|e| AppError::Internal(format!("{e}")))?;
                (
                    public,
                    encode_private_multibase(&KeyType::MlKem768X25519, seed.as_slice()),
                )
            }
            KeyType::P256 => {
                let p256 = self.root.derive_p256(&self.path_str)?;
                let point = p256.secret_key.public_key().to_sec1_point(true);
                (
                    encode_public_multibase(&KeyType::P256, point.as_bytes()),
                    encode_private_multibase(&KeyType::P256, &p256.secret_key.to_bytes()),
                )
            }
            // `KeyType` is `#[non_exhaustive]`. Refuse rather than fall back:
            // each arm above uses a scheme-specific derivation and there is no
            // generic one, so a wildcard could only mislabel another algorithm's key.
            ref other => {
                return Err(AppError::Validation(format!(
                    "key derivation does not support {other} yet"
                )));
            }
        };
        Ok((public, Zeroizing::new(private)))
    }
}

fn secret_pair(secret: Secret) -> Result<(String, String), AppError> {
    let public = secret
        .get_public_keymultibase()
        .map_err(|e| AppError::Internal(format!("{e}")))?;
    let private = secret
        .get_private_keymultibase()
        .map_err(|e| AppError::Internal(format!("{e}")))?;
    Ok((public, private))
}

/// Every index hardened, e.g. for a path a caller supplies. Exposed for
/// callers that want to state the requirement without re-implementing it.
pub fn is_fully_hardened(path: &DerivationPath) -> bool {
    path.path().iter().all(|i: &ChildIndex| i.is_hardened())
}

#[cfg(test)]
mod tests {
    use super::*;
    use vta_sdk::keys::KeyStatus;

    fn p(s: &str) -> DerivationPath {
        s.parse().unwrap()
    }

    const CONTEXTS: &[(&str, &str)] = &[
        ("vta", "m/26'/2'/0'"),
        ("tenant-a", "m/26'/2'/1'"),
        ("tenant-a-child", "m/26'/2'/1'/0'"),
        ("tenant-j", "m/26'/2'/10'"),
    ];

    fn record(ctx: Option<&str>, path: &str) -> KeyRecord {
        KeyRecord {
            owner: None,
            owner_handle: None,
            key_id: "k".into(),
            derivation_path: path.into(),
            key_type: KeyType::Ed25519,
            status: KeyStatus::Active,
            public_key: String::new(),
            label: None,
            context_id: ctx.map(str::to_string),
            exportable: None,
            seed_id: Some(0),
            origin: KeyOrigin::Derived,
            purpose: None,
            created_at: affinidi_time::now(),
            updated_at: affinidi_time::now(),
        }
    }

    #[test]
    fn containment_compares_indexes_not_strings() {
        // "m/26'/2'/1'" is a string prefix of "m/26'/2'/10'/0'".
        assert!(!is_strictly_within(
            &p("m/26'/2'/1'"),
            &p("m/26'/2'/10'/0'")
        ));
        assert!(is_strictly_within(&p("m/26'/2'/1'"), &p("m/26'/2'/1'/0'")));
        assert!(!is_strictly_within(&p("m/26'/2'/1'"), &p("m/26'/2'/1'")));
    }

    #[test]
    fn owner_is_the_deepest_strict_base() {
        let it = || CONTEXTS.iter().copied();
        assert_eq!(owning_context(&p("m/26'/2'/1'/5'"), it()), Some("tenant-a"));
        assert_eq!(
            owning_context(&p("m/26'/2'/1'/0'/3'"), it()),
            Some("tenant-a-child")
        );
        // The parent's allocator hands out `{parent}/0'`, which is the child's
        // *base*, and still the parent's key.
        assert_eq!(owning_context(&p("m/26'/2'/1'/0'"), it()), Some("tenant-a"));
        assert_eq!(
            owning_context(&p("m/26'/2'/10'/0'"), it()),
            Some("tenant-j")
        );
        assert_eq!(owning_context(&p("m/26'/0'/0'/0'"), it()), None);
    }

    /// VTI-KEY-032: a tenant cannot record another context's path, or a
    /// context-less (VTA) path, under its own context.
    #[test]
    fn vti_key_032_explicit_path_must_belong_to_the_requested_context() {
        let it = || CONTEXTS.iter().copied();
        assert!(check_explicit_key_path("m/26'/2'/1'/7'", Some("tenant-a"), it()).is_ok());
        for (path, ctx) in [
            ("m/26'/2'/0'/0'", Some("tenant-a")),    // the VTA context's key
            ("m/26'/0'/0'/0'", Some("tenant-a")),    // a context-less VTA path
            ("m/26'/2'/1'/0'/2'", Some("tenant-a")), // a child's key
            ("m/26'/2'/1'/7'", None),                // context-less record shadowing a context key
        ] {
            assert!(
                matches!(
                    check_explicit_key_path(path, ctx, it()),
                    Err(CustodyViolation::ForeignPath { .. })
                ),
                "{path} under {ctx:?} must be refused"
            );
        }
    }

    #[test]
    fn no_record_may_be_created_in_the_delegated_subtree() {
        for path in ["m/26'/9'", "m/26'/9'/0'"] {
            assert!(matches!(
                check_explicit_key_path(path, None, CONTEXTS.iter().copied()),
                Err(CustodyViolation::InsideDelegatedRoot { .. })
            ));
        }
    }

    #[test]
    fn delegated_signing_is_confined_to_its_subtree_and_hardened() {
        assert!(check_delegated_identity_path("m/26'/9'/0'").is_ok());
        assert!(check_delegated_identity_path("m/26'/9'/3'/1'").is_ok());
        for bad in [
            "m/26'/9'",
            "m/26'/2'/0'/0'",
            "m/26'/0'/0'/0'",
            "m/26'/9'/0",
            "nonsense",
        ] {
            assert!(check_delegated_identity_path(bad).is_err(), "{bad}");
        }
    }

    /// Rule 6: a record planted before these checks is refused at use.
    #[test]
    fn a_record_outside_its_context_is_refused_at_use() {
        let planted = record(Some("tenant-a"), "m/26'/0'/0'/0'");
        assert!(matches!(
            authorize_record_derivation(&planted, Some("m/26'/2'/1'")),
            Err(CustodyViolation::RecordOutsideContext { .. })
        ));
        let honest = record(Some("tenant-a"), "m/26'/2'/1'/4'");
        assert!(authorize_record_derivation(&honest, Some("m/26'/2'/1'")).is_ok());
        // Missing context fails closed.
        assert!(matches!(
            authorize_record_derivation(&honest, None),
            Err(CustodyViolation::RecordContextMissing { .. })
        ));
        // Context-less records are left to their (super-admin-only) callers.
        assert!(authorize_record_derivation(&record(None, "m/26'/0'/0'/0'"), None).is_ok());
    }

    /// Rule 9: a key named for a new record in a context must be that
    /// context's own, by its record and by the owner of its path.
    #[test]
    fn rule_9_an_existing_key_is_recorded_again_only_in_its_own_context() {
        let it = || CONTEXTS.iter().copied();
        let own = record(Some("tenant-a"), "m/26'/2'/1'/4'");
        assert!(check_key_of_context(&own, "tenant-a", it()).is_ok());

        // Another context's key, recorded under that context.
        assert!(matches!(
            check_key_of_context(
                &record(Some("tenant-j"), "m/26'/2'/10'/0'"),
                "tenant-a",
                it()
            ),
            Err(CustodyViolation::KeyOfAnotherContext { .. })
        ));
        // A child's key into its parent: inside the parent's base, so rule 6
        // would pass a copy; the record names the child, and is refused.
        assert!(matches!(
            check_key_of_context(
                &record(Some("tenant-a-child"), "m/26'/2'/1'/0'/2'"),
                "tenant-a",
                it()
            ),
            Err(CustodyViolation::KeyOfAnotherContext { .. })
        ));
        // A context-less (the VTA's) key into a tenant.
        assert!(matches!(
            check_key_of_context(&record(None, "m/26'/0'/0'/0'"), "tenant-a", it()),
            Err(CustodyViolation::KeyOfAnotherContext { .. })
        ));
        // A record already planted with a child's path under the parent: its
        // context matches, its path's owner does not.
        assert!(matches!(
            check_key_of_context(
                &record(Some("tenant-a"), "m/26'/2'/1'/0'/2'"),
                "tenant-a",
                it()
            ),
            Err(CustodyViolation::RecordPathNotOwned { .. })
        ));
        // An imported key has no path: its record's context decides.
        let mut imported = record(Some("tenant-a"), "");
        imported.origin = KeyOrigin::Imported;
        assert!(check_key_of_context(&imported, "tenant-a", it()).is_ok());
        assert!(check_key_of_context(&imported, "tenant-j", it()).is_err());
    }

    /// Rule 7: a vault entry in `acme` may name a key in `acme` or below, never
    /// the VTA's context-less key, a sibling's, or a lookalike's.
    #[test]
    fn a_referenced_key_must_be_in_the_resources_subtree() {
        assert!(check_key_in_scope(&record(Some("acme"), "x"), "acme").is_ok());
        assert!(check_key_in_scope(&record(Some("acme/eng"), "x"), "acme").is_ok());
        for key_ctx in [None, Some("vta"), Some("acme-evil"), Some("other")] {
            assert!(
                matches!(
                    check_key_in_scope(&record(key_ctx, "x"), "acme"),
                    Err(CustodyViolation::KeyOutsideScope { .. })
                ),
                "{key_ctx:?}"
            );
        }
        // A child-scoped resource does not reach its parent's keys.
        assert!(check_key_in_scope(&record(Some("acme"), "x"), "acme/eng").is_err());
    }

    #[test]
    fn non_derived_records_are_refused() {
        let mut r = record(None, "internal");
        r.origin = KeyOrigin::Imported;
        assert!(matches!(
            authorize_record_derivation(&r, None),
            Err(CustodyViolation::NotDerived { .. })
        ));
    }

    /// A PCS member key may be derived only strictly inside its own context's
    /// base: never at the base itself, never under a sibling context, never in
    /// the delegated-identity subtree. Rules 3 and 6, checked at the point of use.
    #[test]
    fn a_pcs_key_derives_only_inside_its_own_contexts_base() {
        let base = "m/26'/2'/4'";
        assert!(authorize_pcs_derivation("m/26'/2'/4'/7'", "acme", base, None).is_ok());
        for path in ["m/26'/2'/4'", "m/26'/2'/5'/7'", "m/26'/9'/1'", "not a path"] {
            assert!(
                authorize_pcs_derivation(path, "acme", base, None).is_err(),
                "{path} must be refused"
            );
        }
    }

    /// A key search is authorized only over a real context base: never the
    /// master node, never a path that does not parse.
    #[test]
    fn a_pcs_search_needs_a_context_base() {
        assert!(authorize_pcs_search("acme", "m/26'/2'/4'", 12).is_ok());
        for base in ["m", "not a path"] {
            assert!(
                authorize_pcs_search("acme", base, 12).is_err(),
                "{base} must be refused"
            );
        }
    }

    /// Rule 8: no key record may be created, or derived, in the
    /// instance-secret subtree, so the node behind an instance secret never
    /// leaves the VTA.
    #[test]
    fn no_key_record_lives_in_the_instance_secret_root() {
        for path in ["m/26'/10'", "m/26'/10'/0'", "m/26'/10'/0'/3'"] {
            assert!(
                matches!(
                    check_explicit_key_path(path, None, CONTEXTS.iter().copied()),
                    Err(CustodyViolation::InsideInstanceSecretRoot { .. })
                ),
                "{path} must be refused"
            );
            let rec = record(None, path);
            assert!(matches!(
                authorize_record_derivation(&rec, None),
                Err(CustodyViolation::InsideInstanceSecretRoot { .. })
            ));
        }
        assert!(check_explicit_key_path("m/26'/11'/0'", None, CONTEXTS.iter().copied()).is_ok());
        for which in [
            InstanceSecret::HcpSubjectId,
            InstanceSecret::HcpDisclosureRef,
        ] {
            assert!(is_in_instance_secret_root(&p(which.path())));
            assert_ne!(which.domain(), PCS_MEMBER_KEY_DOMAIN);
        }
        assert_ne!(
            InstanceSecret::HcpSubjectId.domain(),
            InstanceSecret::HcpDisclosureRef.domain()
        );
    }

    /// Rule 8: an instance secret is a pure function of the seed and its
    /// variant, and is neither the node's Ed25519 key nor the other secret.
    #[tokio::test]
    async fn an_instance_secret_is_stable_and_domain_separated() {
        type Fut<'a, T> =
            std::pin::Pin<Box<dyn std::future::Future<Output = Result<T, AppError>> + Send + 'a>>;
        struct Mem(Vec<u8>);
        impl crate::seed_store::SeedStore for Mem {
            fn get(&self) -> Fut<'_, Option<Vec<u8>>> {
                let s = self.0.clone();
                Box::pin(async move { Ok(Some(s)) })
            }
            fn set(&self, _: &[u8]) -> Fut<'_, ()> {
                Box::pin(async { Ok(()) })
            }
        }
        let dir = tempfile::tempdir().unwrap();
        let store = vti_common::store::Store::open(&vti_common::config::StoreConfig {
            data_dir: dir.path().to_path_buf(),
        })
        .unwrap()
        .with_layouts(vta_keyspaces::layouts::LAYOUTS);
        let keys = store.keyspace("keys").unwrap();
        let seed = KeyEngine::new(std::sync::Arc::new(Mem(vec![7u8; 32])));
        let a = derive_instance_secret(&keys, &seed, InstanceSecret::HcpSubjectId)
            .await
            .unwrap();
        let again = derive_instance_secret(&keys, &seed, InstanceSecret::HcpSubjectId)
            .await
            .unwrap();
        let r = derive_instance_secret(&keys, &seed, InstanceSecret::HcpDisclosureRef)
            .await
            .unwrap();
        assert_eq!(*a, *again);
        assert_ne!(*a, *r);
        let node = ExtendedSigningKey::from_seed(&[7u8; 32])
            .unwrap()
            .derive(&p(InstanceSecret::HcpSubjectId.path()))
            .unwrap();
        assert_ne!(*a, *node.signing_key.as_bytes());
        let other_seed = KeyEngine::new(std::sync::Arc::new(Mem(vec![8u8; 32])));
        let other = derive_instance_secret(&keys, &other_seed, InstanceSecret::HcpSubjectId)
            .await
            .unwrap();
        assert_ne!(*a, *other);
    }

    /// A record key signs inside custody: the Ed25519 and P-256 signatures it
    /// returns verify against the key at the record's path, and a key type it
    /// cannot sign with is refused rather than signed with the wrong scheme.
    #[tokio::test]
    async fn a_record_key_signs_with_its_own_key_and_type() {
        type Fut<'a, T> =
            std::pin::Pin<Box<dyn std::future::Future<Output = Result<T, AppError>> + Send + 'a>>;
        struct Mem(Vec<u8>);
        impl crate::seed_store::SeedStore for Mem {
            fn get(&self) -> Fut<'_, Option<Vec<u8>>> {
                let s = self.0.clone();
                Box::pin(async move { Ok(Some(s)) })
            }
            fn set(&self, _: &[u8]) -> Fut<'_, ()> {
                Box::pin(async { Ok(()) })
            }
        }
        let dir = tempfile::tempdir().unwrap();
        let store = vti_common::store::Store::open(&vti_common::config::StoreConfig {
            data_dir: dir.path().to_path_buf(),
        })
        .unwrap()
        .with_layouts(vta_keyspaces::layouts::LAYOUTS);
        let keys = store.keyspace("keys").unwrap();
        let engine = KeyEngine::new(std::sync::Arc::new(Mem(vec![7u8; 32])));
        let root = ExtendedSigningKey::from_seed(&[7u8; 32]).unwrap();
        let path = "m/26'/2'/1'/4'";
        let message = b"the bytes a caller asked to have signed";

        let mut ed = record(None, path);
        ed.key_type = KeyType::Ed25519;
        let sig = authorize_record_derivation(&ed, None)
            .unwrap()
            .load(&keys, &engine)
            .await
            .unwrap()
            .sign_message(message)
            .unwrap();
        let node = root.derive(&p(path)).unwrap();
        let vk = ed25519_dalek::SigningKey::from_bytes(node.signing_key.as_bytes()).verifying_key();
        vk.verify_strict(
            message,
            &ed25519_dalek::Signature::from_slice(&sig).unwrap(),
        )
        .expect("the Ed25519 signature verifies under the record's key");

        let mut ec = record(None, path);
        ec.key_type = KeyType::P256;
        let sig = authorize_record_derivation(&ec, None)
            .unwrap()
            .load(&keys, &engine)
            .await
            .unwrap()
            .sign_message(message)
            .unwrap();
        let secret = root.derive_p256(path).unwrap().secret_key;
        let vk = p256::ecdsa::VerifyingKey::from(secret.public_key());
        use p256::ecdsa::signature::Verifier as _;
        vk.verify(message, &p256::ecdsa::Signature::from_slice(&sig).unwrap())
            .expect("the ES256 signature verifies under the record's key");

        // ML-DSA: the signature verifies under the public key the record's
        // derivation publishes (`multibase_pair`, through `affinidi-crypto`),
        // so the signing seed and the published key cannot disagree.
        for (key_type, algorithm) in [
            (KeyType::MlDsa44, vta_signing::Algorithm::MlDsa44),
            (KeyType::MlDsa65, vta_signing::Algorithm::MlDsa65),
            (KeyType::MlDsa87, vta_signing::Algorithm::MlDsa87),
        ] {
            let mut pq = record(None, path);
            pq.key_type = key_type.clone();
            let key = authorize_record_derivation(&pq, None)
                .unwrap()
                .load(&keys, &engine)
                .await
                .unwrap();
            let sig = key.sign_message(message).unwrap();
            let (public, _) = key.multibase_pair().unwrap();
            let public = vta_signing::PublicKey::from_did_key(&public).unwrap();
            assert_eq!(public.algorithm(), algorithm);
            public
                .verify(message, &sig)
                .unwrap_or_else(|e| panic!("the {key_type} signature verifies: {e}"));
            assert_eq!(
                public.verify(b"other bytes", &sig),
                Err(vta_signing::VerifyError::Signature)
            );
        }

        let mut x = record(None, path);
        x.key_type = KeyType::X25519;
        let err = authorize_record_derivation(&x, None)
            .unwrap()
            .load(&keys, &engine)
            .await
            .unwrap()
            .sign_message(message)
            .unwrap_err();
        assert!(matches!(err, AppError::Validation(_)), "{err}");
    }

    /// `derive_secret_in_base` derives only inside the stored base, and never
    /// in the instance-secret subtree; inside, it is the plain derivation.
    #[tokio::test]
    async fn a_key_outside_its_context_base_is_refused() {
        type Fut<'a, T> =
            std::pin::Pin<Box<dyn std::future::Future<Output = Result<T, AppError>> + Send + 'a>>;
        struct Mem(Vec<u8>);
        impl crate::seed_store::SeedStore for Mem {
            fn get(&self) -> Fut<'_, Option<Vec<u8>>> {
                let s = self.0.clone();
                Box::pin(async move { Ok(Some(s)) })
            }
            fn set(&self, _: &[u8]) -> Fut<'_, ()> {
                Box::pin(async { Ok(()) })
            }
        }
        let dir = tempfile::tempdir().unwrap();
        let store = vti_common::store::Store::open(&vti_common::config::StoreConfig {
            data_dir: dir.path().to_path_buf(),
        })
        .unwrap()
        .with_layouts(vta_keyspaces::layouts::LAYOUTS);
        let keys = store.keyspace("keys").unwrap();
        let engine = KeyEngine::new(std::sync::Arc::new(Mem(vec![7u8; 32])));
        let base = "m/26'/2'/1'";

        let inside = derive_secret_in_base(
            &keys,
            &engine,
            None,
            base,
            "m/26'/2'/1'/4'",
            &KeyType::Ed25519,
        )
        .await
        .unwrap();
        let expected = ExtendedSigningKey::from_seed(&[7u8; 32])
            .unwrap()
            .derive_ed25519("m/26'/2'/1'/4'")
            .unwrap();
        assert_eq!(inside.get_private_bytes(), expected.get_private_bytes());

        // Another context's key: a string prefix of the base is not inside it.
        for path in ["m/26'/2'/10'/0'", "m/26'/2'/1'", "m/26'/2'/0'/3'"] {
            let err = derive_secret_in_base(&keys, &engine, None, base, path, &KeyType::Ed25519)
                .await
                .unwrap_err();
            assert!(matches!(err, AppError::Forbidden(_)), "{path}: {err}");
        }
        let err = derive_secret_in_base(
            &keys,
            &engine,
            None,
            "m/26'",
            &format!("{}/0'", INSTANCE_SECRET_ROOT),
            &KeyType::Ed25519,
        )
        .await
        .unwrap_err();
        assert!(matches!(err, AppError::Forbidden(_)), "{err}");
    }
    /// A retired seed generation whose archive no longer decrypts is a key derivation error —
    /// deterministic — never `Internal`, which a caller reads as a read that may succeed if
    /// retried.
    #[tokio::test]
    async fn an_undecryptable_seed_generation_is_a_derivation_error() {
        type Fut<'a, T> =
            std::pin::Pin<Box<dyn std::future::Future<Output = Result<T, AppError>> + Send + 'a>>;
        struct Mem(Vec<u8>);
        impl crate::seed_store::SeedStore for Mem {
            fn get(&self) -> Fut<'_, Option<Vec<u8>>> {
                let s = self.0.clone();
                Box::pin(async move { Ok(Some(s)) })
            }
            fn set(&self, _: &[u8]) -> Fut<'_, ()> {
                Box::pin(async { Ok(()) })
            }
        }
        let dir = tempfile::tempdir().unwrap();
        let store = vti_common::store::Store::open(&vti_common::config::StoreConfig {
            data_dir: dir.path().to_path_buf(),
        })
        .unwrap()
        .with_layouts(vta_keyspaces::layouts::LAYOUTS);
        let keys = store.keyspace("keys").unwrap();
        let engine = KeyEngine::new(std::sync::Arc::new(Mem(vec![7u8; 32])));
        // Generation 1 active; generation 0 retired, archived under some other seed's KEK.
        crate::seeds::set_active_seed_id(&keys, 1).await.unwrap();
        let salt = crate::imported::get_or_create_salt(&keys).await.unwrap();
        crate::seeds::save_seed_record(
            &keys,
            &crate::seeds::SeedRecord {
                id: 0,
                seed_hex: None,
                seed_enc: Some(
                    crate::seeds::encrypt_archived_seed(&[0xEEu8; 32], &salt, 0, &[0u8; 32])
                        .unwrap(),
                ),
                created_at: affinidi_time::now(),
                retired_at: Some(affinidi_time::now()),
            },
        )
        .await
        .unwrap();
        let err = derive_secret_in_base(
            &keys,
            &engine,
            Some(0),
            "m/26'/2'/1'",
            "m/26'/2'/1'/4'",
            &KeyType::Ed25519,
        )
        .await
        .unwrap_err();
        assert!(!matches!(err, AppError::Internal(_)), "{err}");
        assert!(err.to_string().contains("key derivation error"), "{err}");
    }
}
