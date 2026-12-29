//! Whose key an access-control entry's subject may be.
//!
//! An entry names its subject by a DID, and some DIDs are a key or carry one. A
//! key the VTA keeps in a context is for that context's administrators to give
//! out, so an entry for it is written only by one of them
//! ([`refuse_a_key_of_another_context`]).

use tracing::error;

use super::subject_authority::{KeyMaterial, multikey_is, subject_decodes_to};
use crate::auth::AuthClaims;
use crate::error::AppError;
use crate::keys::KeyRecord;
use crate::store::KeyspaceHandle;

/// Audit action for a subject refused because of whose key it is.
pub const SUBJECT_REFUSED_ACTION: &str = "acl.subject_refused";

/// Refuse an ACL entry for `subject` where its key is one the VTA keeps in a
/// context `auth` does not administer, auditing the refusal; `Ok` otherwise.
///
/// Such a key is another administrator's to give out. A `did:key` is the usual
/// subject of an entry, and so is one minted here as an administrator's own
/// credential, so only the context the key is kept in decides. An unrestricted
/// administrator holds every context.
///
/// The error does not say where the key is kept.
pub async fn refuse_a_key_of_another_context(
    keys_ks: &KeyspaceHandle,
    audit: &vta_audit::SharedAuditSink,
    auth: &AuthClaims,
    subject: &str,
    channel: &str,
) -> Result<(), AppError> {
    if auth.is_super_admin() || auth.is_local_cli_principal() {
        return Ok(());
    }
    // Any status: a revoked key is still that context's.
    let found = keys_ks
        .prefix_iter_raw(crate::keys::store_key(""))
        .await?
        .iter()
        .filter_map(|(_, raw)| serde_json::from_slice::<KeyRecord>(raw).ok())
        .find(|record| {
            let administered = record
                .context_id
                .as_deref()
                .is_some_and(|c| auth.has_context_access(c));
            !administered && carries(subject, record)
        });
    let Some(record) = found else {
        return Ok(());
    };
    error!(
        audit = true,
        security_alert = true,
        actor = %auth.did,
        subject,
        key_id = %record.key_id,
        channel,
        "refused an ACL entry whose subject is a key of another context"
    );
    let detail = format!("the subject's key is {}, of another context", record.key_id);
    vta_audit::record_with_detail_best_effort(
        audit,
        SUBJECT_REFUSED_ACTION,
        &auth.did,
        Some(subject),
        "denied",
        Some(channel),
        record.context_id.as_deref(),
        Some(&detail),
    )
    .await;
    Err(AppError::Forbidden(format!(
        "{subject} is a key this VTA keeps in a context you do not administer, so an entry for it \
         is not yours to write. Give the subject a key of its own, or have an administrator of \
         that context too, or an unrestricted one, write the entry"
    )))
}

/// Whether `subject` is, or its DID itself carries, `record`'s key.
fn carries(subject: &str, record: &KeyRecord) -> bool {
    let Some(material) = KeyMaterial::of(record) else {
        return false;
    };
    match subject.strip_prefix("did:key:") {
        Some(key) => multikey_is(key, &material),
        None => subject_decodes_to(subject, &material),
    }
    .unwrap_or(false)
}

#[cfg(test)]
mod tests {
    use super::*;
    use vta_sdk::keys::KeyType;
    use vti_common::config::StoreConfig;
    use vti_common::store::Store;

    const MB: &str = "z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK";

    struct H {
        _dir: tempfile::TempDir,
        keys_ks: KeyspaceHandle,
        audit: vta_audit::SharedAuditSink,
    }

    fn harness() -> H {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::open(&StoreConfig {
            data_dir: dir.path().to_path_buf(),
        })
        .unwrap();
        let keys_ks = store.keyspace(crate::keyspaces::KEYS).unwrap();
        let audit_ks = store.keyspace(crate::keyspaces::AUDIT).unwrap();
        let audit = vta_audit::shared_keyspace_sink(audit_ks);
        H {
            _dir: dir,
            keys_ks,
            audit,
        }
    }

    fn subject() -> String {
        format!("did:key:{MB}")
    }

    fn admin_of(contexts: &[&str]) -> AuthClaims {
        AuthClaims {
            did: "did:key:zAdmin".into(),
            role: vti_common::acl::Role::Admin,
            allowed_contexts: contexts.iter().map(|c| c.to_string()).collect(),
            ..Default::default()
        }
    }

    /// A key kept in a context the caller does not administer is not its to
    /// make a subject, under any DID that is or carries it.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_key_of_another_context_is_refused_to_its_neighbour_alone() {
        let jwk = {
            use base64::Engine as _;
            let b64 = base64::engine::general_purpose::URL_SAFE_NO_PAD;
            let (_, bytes) = multibase::decode(MB).unwrap();
            let x = b64.encode(&bytes[2..]);
            b64.encode(format!(r#"{{"crv":"Ed25519","kty":"OKP","x":"{x}"}}"#))
        };
        let h = harness();
        crate::keys::save_key_record(
            &h.keys_ks,
            "their-key",
            "m/26'/2'/1'/0'",
            KeyType::Ed25519,
            MB,
            "theirs",
            Some("trust-registry"),
            None,
        )
        .await
        .unwrap();
        for name in [
            subject(),
            format!("did:peer:0{MB}"),
            format!("did:peer:2.V{MB}"),
            format!("did:jwk:{jwk}"),
        ] {
            let ask = |auth: AuthClaims| {
                let (h, name) = (&h, name.clone());
                async move {
                    refuse_a_key_of_another_context(&h.keys_ks, &h.audit, &auth, &name, "t").await
                }
            };
            let refused = ask(admin_of(&["neighbour"])).await.expect_err(&name);
            assert!(!refused.to_string().contains("trust-registry"), "{refused}");
            for holder in [
                admin_of(&["trust-registry"]),
                admin_of(&["neighbour", "trust-registry"]),
                admin_of(&[]),
            ] {
                ask(holder).await.expect("administers the key's context");
            }
        }
        refuse_a_key_of_another_context(
            &h.keys_ks,
            &h.audit,
            &admin_of(&["neighbour"]),
            "did:key:z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doX",
            "t",
        )
        .await
        .expect("a key kept nowhere here");
    }
}
