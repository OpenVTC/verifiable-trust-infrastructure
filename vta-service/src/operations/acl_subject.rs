//! VTI-KEY-021 at the ACL: an entry's subject is never a DID document's key.
//!
//! "A key authorized for one purpose MUST NOT be used for another." A key the
//! VTA holds as a verification method (or update key) of a DID document is
//! authorized to act **as that DID**. Its own `did:key` names the same key
//! material, so an ACL entry for that `did:key` would make the DID's key a
//! second identity's credential — an administrator's, typically, as a
//! reprovision that offered a registry DID's `#key-0` once did (#3198).
//!
//! Every path that writes an entry for a subject — `acl/grant`, the hand-off
//! rollover, `acl/swap-key`'s new subject, provision-integration's admin grant,
//! and the offline `vta` surfaces — asks [`refuse_a_did_documents_key`] first.
//! The question is answered from the key's recorded purpose
//! ([`vta_sdk::keys::KeyPurpose`]), never from its label or id, so a DID's key
//! renamed to look free-standing is still refused.
//!
//! Allowed, because none of them is another DID's key: a `did:key` the VTA
//! minted as an admin credential or as an integration's identity
//! (`did:key:<mb>#<mb>`), a free-standing key, and every key the VTA does not
//! hold — above all a `did:key` the client minted itself (VTI-CLT-001).

use tracing::error;

use crate::error::AppError;
use crate::keys::KeyRecord;
use crate::store::{KeyspaceHandle, ScanOpts};

/// Audit action for a subject refused because its key is a DID document's.
pub const SUBJECT_REFUSED_ACTION: &str = "acl.subject_refused";

/// Records one page of the scan reads.
const PAGE: usize = 512;

/// The key record of a DID document this VTA holds whose key is `subject`'s
/// own, if `subject` is a `did:key` and there is one. Any status: a revoked
/// verification method's key is still that DID's key.
///
/// A linear scan, as `find_key_by_public_multibase` is: the keyspace is indexed
/// by key id, and ACL writes are rare.
pub async fn did_document_key_of(
    keys_ks: &KeyspaceHandle,
    subject: &str,
) -> Result<Option<KeyRecord>, AppError> {
    let Some(rest) = subject.strip_prefix("did:key:") else {
        return Ok(None);
    };
    let public_key = rest.split_once('#').map_or(rest, |(id, _)| id);
    if public_key.is_empty() {
        return Ok(None);
    }
    let mut pages = keys_ks.scan_pager(ScanOpts::new(crate::keys::store_key(""), PAGE));
    loop {
        let pairs = pages.next_page().await?;
        if pairs.is_empty() {
            return Ok(None);
        }
        for (_, raw) in pairs {
            let Ok(record) = serde_json::from_slice::<KeyRecord>(&raw) else {
                continue;
            };
            if record.public_key == public_key && record.is_bound_to_a_did_document() {
                return Ok(Some(record));
            }
        }
    }
}

/// Refuse an ACL entry for `subject` when its key is a DID document's key the
/// VTA holds (module docs), auditing the refusal; `Ok` otherwise.
///
/// The error names the fix — a credential of its own — and not the DID whose
/// key it is: the caller may not be entitled to learn which identity holds it.
pub async fn refuse_a_did_documents_key(
    keys_ks: &KeyspaceHandle,
    audit: &vta_audit::SharedAuditSink,
    actor: &str,
    subject: &str,
    channel: &str,
) -> Result<(), AppError> {
    let Some(record) = did_document_key_of(keys_ks, subject).await? else {
        return Ok(());
    };
    let purpose = record
        .effective_purpose()
        .map_or_else(|| "unknown".to_string(), |p| p.to_string());
    error!(
        audit = true,
        security_alert = true,
        actor,
        subject,
        key_id = %record.key_id,
        %purpose,
        channel,
        "refused an ACL entry whose subject is a DID document's key (VTI-KEY-021)"
    );
    let detail = format!(
        "VTI-KEY-021: the subject's key is {} ({purpose})",
        record.key_id
    );
    vta_audit::record_with_detail_best_effort(
        audit,
        SUBJECT_REFUSED_ACTION,
        actor,
        Some(subject),
        "denied",
        Some(channel),
        record.context_id.as_deref(),
        Some(&detail),
    )
    .await;
    Err(AppError::Validation(refusal_message(subject)))
}

/// The operator-facing refusal, with the fix.
pub fn refusal_message(subject: &str) -> String {
    format!(
        "{subject} is the key of a DID document this VTA holds (a verification method or \
         update key); VTI-KEY-021 forbids using it as an ACL subject's credential. Give the \
         subject a key of its own instead: mint a did:key locally and grant that \
         (`pnm acl create --did <new did:key> ...`), or reprovision the context without \
         `--admin-key` (`pnm contexts reprovision <context>`), which mints one"
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use vta_sdk::keys::{KeyOrigin, KeyPurpose, KeyStatus, KeyType};
    use vta_sdk::protocols::audit_management::list::AuditLogEntry;
    use vti_common::config::StoreConfig;
    use vti_common::store::Store;

    const MB: &str = "z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK";

    struct H {
        _dir: tempfile::TempDir,
        keys_ks: KeyspaceHandle,
        audit_ks: KeyspaceHandle,
        audit: vta_audit::SharedAuditSink,
    }

    fn harness() -> H {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::open(&StoreConfig {
            data_dir: dir.path().to_path_buf(),
        })
        .unwrap()
        .with_layouts(crate::keyspaces::layouts::LAYOUTS);
        let keys_ks = store.keyspace(crate::keyspaces::KEYS).unwrap();
        let audit_ks = store.keyspace(crate::keyspaces::AUDIT).unwrap();
        let audit = vta_audit::shared_keyspace_sink(audit_ks.clone());
        H {
            _dir: dir,
            keys_ks,
            audit_ks,
            audit,
        }
    }

    async fn hold(h: &H, key_id: &str, purpose: Option<KeyPurpose>, status: KeyStatus) {
        let now = chrono::Utc::now();
        let record = KeyRecord {
            owner: None,
            owner_handle: None,
            key_id: key_id.into(),
            derivation_path: "m/26'/2'/1'/0'".into(),
            key_type: KeyType::Ed25519,
            status,
            public_key: MB.into(),
            label: Some("admin".into()),
            context_id: Some("trust-registry".into()),
            seed_id: None,
            exportable: None,
            origin: KeyOrigin::Derived,
            purpose,
            created_at: std::time::SystemTime::from(now),
            updated_at: std::time::SystemTime::from(now),
        };
        h.keys_ks
            .insert(crate::keys::store_key(key_id), &record)
            .await
            .unwrap();
    }

    async fn refused_rows(h: &H) -> Vec<AuditLogEntry> {
        h.audit_ks
            .prefix_iter_raw("log:")
            .await
            .unwrap()
            .into_iter()
            .filter_map(|(_, v)| serde_json::from_slice::<AuditLogEntry>(&v).ok())
            .filter(|e| e.action == SUBJECT_REFUSED_ACTION && e.outcome == "denied")
            .collect()
    }

    fn subject() -> String {
        format!("did:key:{MB}")
    }

    /// The tester's case (#3198): the registry DID's `#key-0`, as an admin
    /// `did:key`, is refused, audited, and the error says what to do instead.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn vti_key_021_a_dids_verification_method_is_never_an_acl_subject() {
        let h = harness();
        hold(
            &h,
            "did:webvh:QmScid:registry.example#key-0",
            Some(KeyPurpose::DidVerificationMethod),
            KeyStatus::Active,
        )
        .await;
        let err =
            refuse_a_did_documents_key(&h.keys_ks, &h.audit, "did:key:zAdmin", &subject(), "t")
                .await
                .expect_err("a DID's key is refused");
        let AppError::Validation(msg) = err else {
            panic!("a validation refusal, got {err:?}")
        };
        assert!(
            msg.contains("VTI-KEY-021") && msg.contains("pnm acl create"),
            "{msg}"
        );
        assert!(
            !msg.contains("registry.example"),
            "the refusal does not name the DID whose key it is: {msg}"
        );
        let rows = refused_rows(&h).await;
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].resource.as_deref(), Some(subject().as_str()));
    }

    /// Decided by the recorded purpose: a DID's key renamed to look
    /// free-standing, an update key, and a revoked verification method are all
    /// still a DID's; a legacy unmarked DID URL record is read by its id.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn vti_key_021_the_recorded_purpose_decides_not_the_id_or_status() {
        for (key_id, purpose, status) in [
            (
                "looks-free-standing",
                Some(KeyPurpose::DidVerificationMethod),
                KeyStatus::Active,
            ),
            (
                "did:webvh:QmS:x.example#pre-rotation-0",
                Some(KeyPurpose::DidUpdate),
                KeyStatus::Active,
            ),
            (
                "did:webvh:QmS:x.example#key-0@2",
                Some(KeyPurpose::DidVerificationMethod),
                KeyStatus::Revoked,
            ),
            ("did:webvh:QmS:x.example#key-0", None, KeyStatus::Active),
        ] {
            let h = harness();
            hold(&h, key_id, purpose, status).await;
            assert!(
                refuse_a_did_documents_key(&h.keys_ks, &h.audit, "a", &subject(), "t")
                    .await
                    .is_err(),
                "{key_id} is a DID's key"
            );
        }
    }

    /// A did:key minted as an admin credential or as an identity of its own,
    /// a free-standing key, an unmarked `did:key:<mb>#<mb>` record, and a key
    /// the VTA does not hold at all are all allowed — as is a subject that is
    /// not a `did:key`.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn credentials_of_their_own_are_allowed() {
        let own = format!("{}#{MB}", subject());
        for (key_id, purpose) in [
            (own.as_str(), Some(KeyPurpose::AdminCredential)),
            (own.as_str(), Some(KeyPurpose::DidKeyIdentity)),
            (own.as_str(), None),
            ("admin-reprovision-key", Some(KeyPurpose::FreeStanding)),
            ("legacy-bare", None),
        ] {
            let h = harness();
            hold(&h, key_id, purpose, KeyStatus::Active).await;
            refuse_a_did_documents_key(&h.keys_ks, &h.audit, "a", &subject(), "t")
                .await
                .unwrap_or_else(|e| panic!("{key_id} ({purpose:?}) is allowed: {e}"));
            assert!(refused_rows(&h).await.is_empty());
        }
        let h = harness();
        hold(
            &h,
            "did:webvh:QmS:x.example#key-0",
            Some(KeyPurpose::DidVerificationMethod),
            KeyStatus::Active,
        )
        .await;
        for other in ["did:key:z6MkOther", "did:webvh:QmS:x.example"] {
            refuse_a_did_documents_key(&h.keys_ks, &h.audit, "a", other, "t")
                .await
                .expect("not this key's did:key");
        }
    }
}
