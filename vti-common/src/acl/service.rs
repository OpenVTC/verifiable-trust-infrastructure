//! Services (VTI-CTX-039 – VTI-CTX-042): whether an entry stands within one.
//!
//! A **service owner** holds [`Capability::ServiceOwner`] on an entry whose act
//! scope is exactly one context, its service root. A **sub-service** is an
//! entry a service owner wrote as a delegation ([`AclEntry::sub_service`]):
//! act scope exactly one context, a strict descendant of its writer's. Its
//! authority — and every additive capability it carries without unrestricted
//! act authority (VTI-CTX-042 item 2) — lasts only while its writer's entry is
//! live and still a service owner whose reach holds it (VTI-ACL-071), at every
//! level up to the service root.
//!
//! Reach is decided when each request is answered, from the entries and the
//! context path, and anything that cannot be read refuses (VTI-CTX-040 item 3).

use super::departure::{Writer, find_writer};
use super::{AclEntry, ActScope, Capability, holds_service_owner};
use crate::context_path::is_ancestor_or_self;
use crate::error::AppError;
use crate::store::KeyspaceHandle;

/// The longest chain of sub-service delegations followed up to a service root
/// before the answer is "does not stand". Deeper chains exist only by a bug or
/// a cycle; a context path is bounded far below this.
pub const MAX_DELEGATION_DEPTH: usize = 32;

/// The one context an entry's act scope names, if it names exactly one.
#[must_use]
pub fn single_context(entry: &AclEntry) -> Option<&str> {
    match entry.act_scope() {
        ActScope::Contexts(cs) if cs.len() == 1 => {
            entry.allowed_contexts.first().map(String::as_str)
        }
        _ => None,
    }
}

/// Whether `inner` is a strict descendant of `outer` (never `outer` itself).
#[must_use]
pub fn strictly_beneath(outer: &str, inner: &str) -> bool {
    outer != inner && is_ancestor_or_self(outer, inner)
}

/// Whether `entry`, as a sub-service delegation, still stands at `now`: for an
/// entry that is not one, `true` (nothing here limits it). For one, its writer
/// is found by entry id and must confer authority, hold `service-owner`, name
/// one context strictly above the entry's, and stand itself, up to an entry
/// that is no sub-service (the service root's owner, granted by name).
///
/// Fails closed: a writer that cannot be read is an error; one missing, held
/// by two rows, or past [`MAX_DELEGATION_DEPTH`] does not stand.
pub async fn delegation_stands(
    acl: &KeyspaceHandle,
    entry: &AclEntry,
    now: u64,
) -> Result<bool, AppError> {
    let mut current = entry.clone();
    for _ in 0..MAX_DELEGATION_DEPTH {
        if !current.sub_service {
            return Ok(true);
        }
        let Some(context) = single_context(&current).map(str::to_string) else {
            return Ok(false);
        };
        let writer = match find_writer(acl, &current).await? {
            Writer::Found(w) => *w,
            Writer::NotRecorded | Writer::Missing | Writer::Ambiguous => return Ok(false),
        };
        if !writer.confers_authority(now) || !holds_service_owner(&writer) {
            return Ok(false);
        }
        match single_context(&writer) {
            Some(above) if strictly_beneath(above, &context) => {}
            _ => return Ok(false),
        }
        current = writer;
    }
    Ok(false)
}

/// Whether `entry` stands as a **service owner** at `now`: it confers
/// authority, holds [`Capability::ServiceOwner`], names one context (its
/// service root), and, if it is itself a sub-service, its delegation stands.
/// Its service root is returned.
pub async fn service_root_of(
    acl: &KeyspaceHandle,
    entry: &AclEntry,
    now: u64,
) -> Result<Option<String>, AppError> {
    if !entry.confers_authority(now) || !holds_service_owner(entry) {
        return Ok(None);
    }
    let Some(root) = single_context(entry).map(str::to_string) else {
        return Ok(None);
    };
    if !delegation_stands(acl, entry, now).await? {
        return Ok(None);
    }
    Ok(Some(root))
}

/// The additive capabilities a sub-service delegation may carry without
/// unrestricted act authority, where its writer holds each (VTI-CTX-042 item
/// 2).
pub const DELEGABLE_IN_SERVICE: &[Capability] = &[
    Capability::ServiceOwner,
    Capability::ContextMessagingRelease,
    Capability::ContextSecretsRelease,
    Capability::ContextDidCreate,
];

/// Whether `entry` holds `cap` by its stored list and, if it is a sub-service,
/// every writer up to the service root still does (VTI-ACL-053: a delegation
/// holds no authority its writer does not). For a delegation that carried
/// `cap`, a writer that has since lost it takes it from the delegation too —
/// at use, not only when the delegation was written.
///
/// Says nothing of whether the chain *stands* — that is
/// [`delegation_stands`], which a caller asks as well. Fails closed as it
/// does: an unreadable writer is an error; one missing, held by two rows, or
/// past [`MAX_DELEGATION_DEPTH`] does not hold it.
pub async fn chain_holds(
    acl: &KeyspaceHandle,
    entry: &AclEntry,
    cap: Capability,
) -> Result<bool, AppError> {
    if !entry.capabilities.contains(&cap) {
        return Ok(false);
    }
    let mut current = entry.clone();
    for _ in 0..MAX_DELEGATION_DEPTH {
        if !current.sub_service {
            return Ok(true);
        }
        let writer = match find_writer(acl, &current).await? {
            Writer::Found(w) => *w,
            Writer::NotRecorded | Writer::Missing | Writer::Ambiguous => return Ok(false),
        };
        if !writer.capabilities.contains(&cap) {
            return Ok(false);
        }
        current = writer;
    }
    Ok(false)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::acl::{Role, store_acl_entry};
    use crate::config::StoreConfig;
    use crate::store::Store;

    fn temp_acl() -> (tempfile::TempDir, KeyspaceHandle) {
        let dir = tempfile::tempdir().expect("tempdir");
        let store = Store::open(&StoreConfig {
            data_dir: dir.path().to_path_buf(),
        })
        .expect("open store");
        let acl = store.keyspace("acl").expect("acl keyspace");
        (dir, acl)
    }

    fn owner(did: &str, root: &str) -> AclEntry {
        AclEntry::new(did, Role::Initiator, "test")
            .with_contexts(vec![root.to_string()])
            .with_capabilities(vec![Capability::ServiceOwner])
    }

    fn sub(did: &str, ctx: &str, writer: &AclEntry) -> AclEntry {
        let mut e = AclEntry::new(did, Role::Application, "test")
            .with_contexts(vec![ctx.to_string()])
            .written_by(writer);
        e.sub_service = true;
        e
    }

    #[tokio::test]
    async fn vti_ctx_042_a_delegation_stands_while_its_writer_owns_the_service() {
        let (_dir, acl) = temp_acl();
        let o = owner("did:key:zOwner", "svc");
        store_acl_entry(&acl, &o).await.unwrap();
        let s = sub("did:key:zSub", "svc/a", &o);
        assert!(delegation_stands(&acl, &s, 0).await.unwrap());
        // Nested: a sub-service that carries service-owner delegates again.
        let mut s2 = s.clone().with_capabilities(vec![Capability::ServiceOwner]);
        s2.role = Role::Initiator;
        store_acl_entry(&acl, &s2).await.unwrap();
        let s3 = sub("did:key:zSub3", "svc/a/b", &s2);
        assert!(delegation_stands(&acl, &s3, 0).await.unwrap());
        assert_eq!(
            service_root_of(&acl, &s2, 0).await.unwrap().as_deref(),
            Some("svc/a")
        );
    }

    #[tokio::test]
    async fn vti_acl_071_a_delegation_lapses_when_its_writer_loses_service_owner() {
        let (_dir, acl) = temp_acl();
        let o = owner("did:key:zOwner", "svc");
        store_acl_entry(&acl, &o).await.unwrap();
        let s = sub("did:key:zSub", "svc/a", &o);
        let narrowed = o.clone().with_capabilities(vec![]);
        store_acl_entry(&acl, &narrowed).await.unwrap();
        assert!(!delegation_stands(&acl, &s, 0).await.unwrap());
    }

    #[tokio::test]
    async fn vti_ctx_040_a_delegation_never_reaches_its_writers_context_or_a_sibling() {
        let (_dir, acl) = temp_acl();
        let o = owner("did:key:zOwner", "svc");
        store_acl_entry(&acl, &o).await.unwrap();
        assert!(
            !delegation_stands(&acl, &sub("did:key:zA", "svc", &o), 0)
                .await
                .unwrap()
        );
        assert!(
            !delegation_stands(&acl, &sub("did:key:zB", "other/a", &o), 0)
                .await
                .unwrap()
        );
        assert!(
            !delegation_stands(&acl, &sub("did:key:zC", "svcx", &o), 0)
                .await
                .unwrap()
        );
    }

    #[tokio::test]
    async fn vti_acl_071_a_delegation_whose_writer_is_gone_does_not_stand() {
        let (_dir, acl) = temp_acl();
        let o = owner("did:key:zOwner", "svc");
        let s = sub("did:key:zSub", "svc/a", &o);
        assert!(!delegation_stands(&acl, &s, 0).await.unwrap());
    }

    /// VTI-CTX-043 item 1, VTI-ACL-053: a sub-service holds
    /// `context-did-create` only while every writer up to the root still does.
    #[tokio::test]
    async fn vti_ctx_043_a_delegated_capability_lapses_when_a_writer_loses_it() {
        let (_dir, acl) = temp_acl();
        let o = owner("did:key:zOwner", "svc")
            .with_capabilities(vec![Capability::ServiceOwner, Capability::ContextDidCreate]);
        store_acl_entry(&acl, &o).await.unwrap();
        let s =
            sub("did:key:zSub", "svc/a", &o).with_capabilities(vec![Capability::ContextDidCreate]);
        assert!(
            chain_holds(&acl, &o, Capability::ContextDidCreate)
                .await
                .unwrap()
        );
        assert!(
            chain_holds(&acl, &s, Capability::ContextDidCreate)
                .await
                .unwrap()
        );

        // Not named on the entry: not held, whatever the writer holds.
        let bare = sub("did:key:zBare", "svc/b", &o);
        assert!(
            !chain_holds(&acl, &bare, Capability::ContextDidCreate)
                .await
                .unwrap()
        );

        // The writer loses it: the delegation does too.
        let narrowed = o.clone().with_capabilities(vec![Capability::ServiceOwner]);
        store_acl_entry(&acl, &narrowed).await.unwrap();
        assert!(
            !chain_holds(&acl, &s, Capability::ContextDidCreate)
                .await
                .unwrap()
        );
    }

    #[tokio::test]
    async fn vti_ctx_043_a_delegation_whose_writer_is_gone_holds_nothing() {
        let (_dir, acl) = temp_acl();
        let o = owner("did:key:zOwner", "svc")
            .with_capabilities(vec![Capability::ServiceOwner, Capability::ContextDidCreate]);
        let s =
            sub("did:key:zSub", "svc/a", &o).with_capabilities(vec![Capability::ContextDidCreate]);
        assert!(
            !chain_holds(&acl, &s, Capability::ContextDidCreate)
                .await
                .unwrap()
        );
    }
}
