//! CRUD helpers for [`super::JoinRequest`].
//!
//! `join_requests:<uuid>` key shape. The UUID-keyed shape (rather
//! than DID-keyed) is plan §D8: a join request has an ID before
//! the applicant DID is admitted to the community.

use std::time::SystemTime;
use uuid::Uuid;
use vtc_audit::AuditKey;
use vti_common::error::AppError;
use vti_common::pagination::{Cursor, Paginated, paginate};
use vti_common::store::KeyspaceHandle;

use super::JoinRequest;

/// Hard cap on the bytes-on-disk size of `JoinRequest.vp`. The
/// route layer enforces this at submit time so an adversary
/// can't fill the keyspace with multi-megabyte VPs.
pub const JOIN_REQUEST_VP_MAX_BYTES: usize = 256 * 1024;

/// Hard cap on `JoinRequest.extensions`.
pub const JOIN_REQUEST_EXTENSIONS_MAX_BYTES: usize = 16 * 1024;

/// The most credentials one presentation may carry, wherever the community reads
/// one: a join request, a personhood assertion, a directory card, a member of
/// another community asking to be recognised. Each can cost a DID resolution and a status list
/// fetch; an honest presentation carries a few.
pub(crate) const MAX_CREDENTIALS_PER_PRESENTATION: usize = 32;

/// Refuse `presentations`, the parts of one answer, when together they carry
/// more than [`MAX_CREDENTIALS_PER_PRESENTATION`] credentials. Reads the
/// documents only: one with no `verifiableCredential` list is one credential.
pub(crate) fn refuse_excess_credentials<'a>(
    presentations: impl IntoIterator<Item = &'a serde_json::Value>,
) -> Result<(), String> {
    let count: usize = presentations
        .into_iter()
        .map(|p| {
            p.get("verifiableCredential")
                .and_then(serde_json::Value::as_array)
                .map_or(1, Vec::len)
        })
        .sum();
    if count > MAX_CREDENTIALS_PER_PRESENTATION {
        return Err(format!(
            "the presentation carries {count} credentials; at most \
             {MAX_CREDENTIALS_PER_PRESENTATION} are accepted"
        ));
    }
    Ok(())
}

const PREFIX: &[u8] = b"join_requests:";

fn key(id: Uuid) -> Vec<u8> {
    let mut k = PREFIX.to_vec();
    k.extend_from_slice(id.as_hyphenated().to_string().as_bytes());
    k
}

fn decode(bytes: &[u8]) -> Result<JoinRequest, AppError> {
    serde_json::from_slice(bytes)
        .map_err(|e| AppError::Internal(format!("JoinRequest decode: {e}")))
}

pub async fn get_join_request(
    ks: &KeyspaceHandle,
    id: Uuid,
) -> Result<Option<JoinRequest>, AppError> {
    let raw = ks.get_raw(key(id)).await?;
    match raw {
        Some(bytes) => Ok(Some(decode(&bytes)?)),
        None => Ok(None),
    }
}

pub async fn store_join_request(
    ks: &KeyspaceHandle,
    request: &JoinRequest,
) -> Result<(), AppError> {
    let vp_bytes = serde_json::to_vec(&request.vp)
        .map_err(|e| AppError::Internal(format!("JoinRequest vp serialize: {e}")))?;
    if vp_bytes.len() > JOIN_REQUEST_VP_MAX_BYTES {
        return Err(AppError::Validation(format!(
            "join request VP exceeds {} bytes (got {})",
            JOIN_REQUEST_VP_MAX_BYTES,
            vp_bytes.len(),
        )));
    }
    let extensions_bytes = serde_json::to_vec(&request.extensions)
        .map_err(|e| AppError::Internal(format!("JoinRequest extensions serialize: {e}")))?;
    if extensions_bytes.len() > JOIN_REQUEST_EXTENSIONS_MAX_BYTES {
        return Err(AppError::Validation(format!(
            "join request extensions exceeds {} bytes (got {})",
            JOIN_REQUEST_EXTENSIONS_MAX_BYTES,
            extensions_bytes.len(),
        )));
    }
    ks.insert(
        String::from_utf8(key(request.id)).expect("key is ASCII"),
        request,
    )
    .await?;
    // Created, decided, withdrawn, supplemented: every change to a request is
    // a store here (`crate::admin_events`).
    crate::admin_events::notify(crate::admin_events::Topic::JoinRequests);
    Ok(())
}

/// Delete a join request and the vetting facts recorded for it.
pub async fn delete_join_request(ks: &KeyspaceHandle, id: Uuid) -> Result<(), AppError> {
    ks.remove(vetting_facts_key(id)).await?;
    ks.remove(credential_resends_key(id)).await?;
    ks.remove(criterion_key(id)).await?;
    ks.remove(wallet_evidence_key(id)).await?;
    ks.remove(key(id)).await?;
    crate::admin_events::notify(crate::admin_events::Topic::JoinRequests);
    Ok(())
}

/// Key prefix of the criterion record kept for a join request. Distinct from
/// [`PREFIX`], so a request listing never reads one.
const CRITERION_PREFIX: &[u8] = b"join_criterion:";

fn criterion_key(id: Uuid) -> Vec<u8> {
    let mut k = CRITERION_PREFIX.to_vec();
    k.extend_from_slice(id.as_hyphenated().to_string().as_bytes());
    k
}

/// Which criterion, and which version of it, a join was decided under, and so
/// what a supplement re-decides it under.
///
/// The record decision rule 4 of `vtc/join-requests/submit/0.3` requires.
///
/// Kept beside the request rather than on it, for the reason
/// [`StoredVettingFacts`] is: the request row is a published wire shape.
/// Deleted with the request.
#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct StoredCriterion {
    /// The join request.
    pub request_id: Uuid,
    /// The criterion as the decision read it.
    pub criterion: crate::join::criteria::CriterionFact,
    /// When the decision was taken.
    #[serde(with = "affinidi_time::serde_rfc3339")]
    pub decided_at: SystemTime,
}

/// Record the criterion a join request was decided under.
pub async fn store_criterion(
    ks: &KeyspaceHandle,
    request_id: Uuid,
    criterion: &crate::join::criteria::CriterionFact,
    decided_at: SystemTime,
) -> Result<(), AppError> {
    let row = StoredCriterion {
        request_id,
        criterion: criterion.clone(),
        decided_at,
    };
    ks.insert(
        String::from_utf8(criterion_key(request_id)).expect("key is ASCII"),
        &row,
    )
    .await
}

/// The criterion a join request was decided under, if recorded.
pub async fn get_criterion(
    ks: &KeyspaceHandle,
    request_id: Uuid,
) -> Result<Option<StoredCriterion>, AppError> {
    match ks.get_raw(criterion_key(request_id)).await? {
        Some(bytes) => serde_json::from_slice(&bytes)
            .map(Some)
            .map_err(|e| AppError::Internal(format!("join criterion record decode: {e}"))),
        None => Ok(None),
    }
}

/// Key prefix of the wallet evidence recorded on a join request. Distinct from
/// [`PREFIX`], so a request listing never reads one.
const WALLET_EVIDENCE_PREFIX: &[u8] = b"join_wallet:";

fn wallet_evidence_key(id: Uuid) -> Vec<u8> {
    let mut k = WALLET_EVIDENCE_PREFIX.to_vec();
    k.extend_from_slice(id.as_hyphenated().to_string().as_bytes());
    k
}

/// One wallet session's verified presentation, recorded on the join request
/// it is evidence for.
///
/// A storage record, never on the wire: the wallet-session start
/// specification's consumer rule 11 says the evidence lives on the request.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct WalletEvidenceItem {
    /// The session that collected it.
    pub session_id: String,
    /// The criterion version it was collected for, and the only one it counts
    /// toward.
    pub requirements_digest: String,
    /// The wallet's holder key — beside the applicant, never as them.
    pub holder: String,
    /// What was presented, claims included.
    pub credentials: Vec<crate::oid4vp::session::EvidenceCredential>,
    #[serde(with = "affinidi_time::serde_rfc3339")]
    pub presented_at: SystemTime,
}

/// The wallet evidence a join request carries. Kept beside the request rather
/// than on it, as [`StoredVettingFacts`] is; deleted with it.
#[derive(Debug, Clone, Default, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct StoredWalletEvidence {
    pub items: Vec<WalletEvidenceItem>,
}

impl StoredWalletEvidence {
    /// Every recorded credential, each scoped to its own criterion. An
    /// `ldp_vc` whose subject is not the holder that presented it is left out:
    /// a session answered today refuses one, and evidence recorded earlier is
    /// read by the same rule.
    pub fn presented(&self) -> Vec<crate::join::criteria::PresentedCredential> {
        self.items
            .iter()
            .flat_map(|i| {
                let own: Vec<_> = i
                    .credentials
                    .iter()
                    .filter(|c| {
                        c.format != crate::join::criteria::LDP_VC_FORMAT
                            || crate::credentials::exchange::subject_is(&c.claims, &i.holder)
                    })
                    .cloned()
                    .collect();
                crate::join::criteria::presented_from_wallet(&i.requirements_digest, &own)
            })
            .collect()
    }
}

/// The wallet evidence recorded on a join request (empty when none).
pub async fn get_wallet_evidence(
    ks: &KeyspaceHandle,
    request_id: Uuid,
) -> Result<StoredWalletEvidence, AppError> {
    match ks.get_raw(wallet_evidence_key(request_id)).await? {
        Some(bytes) => serde_json::from_slice(&bytes)
            .map_err(|e| AppError::Internal(format!("join wallet evidence decode: {e}"))),
        None => Ok(StoredWalletEvidence::default()),
    }
}

/// Record a wallet session's evidence on a join request. A session already
/// recorded there is not recorded twice.
pub async fn add_wallet_evidence(
    ks: &KeyspaceHandle,
    request_id: Uuid,
    item: WalletEvidenceItem,
) -> Result<(), AppError> {
    let mut stored = get_wallet_evidence(ks, request_id).await?;
    if stored.items.iter().any(|i| i.session_id == item.session_id) {
        return Ok(());
    }
    stored.items.push(item);
    ks.insert(
        String::from_utf8(wallet_evidence_key(request_id)).expect("key is ASCII"),
        &stored,
    )
    .await
}

/// Key prefix of the credential re-delivery record for a join request
/// ([`CredentialResends`]). Distinct from [`PREFIX`], so a request listing
/// never reads one.
const CREDENTIAL_RESENDS_PREFIX: &[u8] = b"join_resend:";

fn credential_resends_key(id: Uuid) -> Vec<u8> {
    let mut k = CREDENTIAL_RESENDS_PREFIX.to_vec();
    k.extend_from_slice(id.as_hyphenated().to_string().as_bytes());
    k
}

/// The community's own count of credential re-deliveries it has honoured for
/// one join request, kept for their rate limit. Never on the wire.
///
/// An applicant asks for a re-delivery with the status poll's
/// `resendCredentials` flag; this records how often that was honoured and when
/// last. A row of its own rather than a member of [`JoinRequest`], which is the
/// canonical `JoinRequest` component on the admin surface: this is the
/// community's bookkeeping, not part of the request.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CredentialResends {
    /// Re-deliveries honoured so far.
    pub count: u32,
    /// When the last one was honoured.
    #[serde(with = "affinidi_time::serde_rfc3339")]
    pub last_at: SystemTime,
}

/// The re-delivery record for `request_id`, if any re-delivery was honoured.
pub async fn get_credential_resends(
    ks: &KeyspaceHandle,
    request_id: Uuid,
) -> Result<Option<CredentialResends>, AppError> {
    ks.get(credential_resends_key(request_id)).await
}

/// Record a re-delivery honoured for `request_id`.
pub async fn store_credential_resends(
    ks: &KeyspaceHandle,
    request_id: Uuid,
    resends: &CredentialResends,
) -> Result<(), AppError> {
    ks.insert(
        String::from_utf8(credential_resends_key(request_id)).expect("key is ASCII"),
        resends,
    )
    .await
}

/// Key prefix of the vetting facts recorded for a join request. Distinct from
/// [`PREFIX`], so a request listing never reads one.
const VETTING_FACTS_PREFIX: &[u8] = b"join_vetting:";

fn vetting_facts_key(id: Uuid) -> Vec<u8> {
    let mut k = VETTING_FACTS_PREFIX.to_vec();
    k.extend_from_slice(id.as_hyphenated().to_string().as_bytes());
    k
}

/// What the community established about a join request's vetting evidence
/// when it decided the request — the facts the policy read.
///
/// Kept beside the request rather than on it: the request row is a published
/// wire shape (`vtc/join-requests/show/0.1`), and these are the host's working
/// record. They answer `GET /v1/join-requests/{id}/vetting`, tell the vetter
/// sweep how a member was admitted, and let a withdrawn statement be traced to
/// the admissions it counted toward. Deleted with the request.
#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct StoredVettingFacts {
    /// The join request.
    pub request_id: Uuid,
    /// The facts, as the policy read them.
    pub facts: crate::vetting::VettingFacts,
    /// When they were recorded.
    #[serde(with = "affinidi_time::serde_rfc3339")]
    pub recorded_at: SystemTime,
}

/// Record the vetting facts a join request was decided on.
pub async fn store_vetting_facts(
    ks: &KeyspaceHandle,
    request_id: Uuid,
    facts: &crate::vetting::VettingFacts,
    recorded_at: SystemTime,
) -> Result<(), AppError> {
    let row = StoredVettingFacts {
        request_id,
        facts: facts.clone(),
        recorded_at,
    };
    ks.insert(
        String::from_utf8(vetting_facts_key(request_id)).expect("key is ASCII"),
        &row,
    )
    .await
}

/// The vetting facts recorded for a join request, if any.
pub async fn get_vetting_facts(
    ks: &KeyspaceHandle,
    request_id: Uuid,
) -> Result<Option<StoredVettingFacts>, AppError> {
    match ks.get_raw(vetting_facts_key(request_id)).await? {
        Some(bytes) => serde_json::from_slice(&bytes)
            .map(Some)
            .map_err(|e| AppError::Internal(format!("join vetting facts decode: {e}"))),
        None => Ok(None),
    }
}

/// Whole-keyspace walk — used by the retention sweeper. Routes use
/// [`list_join_requests_paginated`] instead.
pub async fn list_join_requests(ks: &KeyspaceHandle) -> Result<Vec<JoinRequest>, AppError> {
    let raw = ks.prefix_iter_raw(PREFIX.to_vec()).await?;
    let mut out = Vec::with_capacity(raw.len());
    for (_k, v) in raw {
        match decode(&v) {
            Ok(r) => out.push(r),
            Err(err) => tracing::warn!(error = %err, "skipping unparseable join_request row"),
        }
    }
    Ok(out)
}

pub async fn list_join_requests_paginated(
    ks: &KeyspaceHandle,
    audit_key: &AuditKey,
    cursor: Option<&Cursor>,
    limit: usize,
) -> Result<Paginated<JoinRequest>, AppError> {
    list_join_requests_filtered(ks, audit_key, cursor, limit, |_| true).await
}

/// One page of the join requests `keep` admits, the filter applied **before**
/// paging: the cursor walks the filtered set, so a page of pending requests
/// is never empty while a pending request lies further on, and
/// `totalEstimate` is the exact number the filter admits
/// (`vtc/join-requests/list/0.2`). Exact because it is free here — the page
/// is cut from the keyspace already held in memory. A row that does not
/// decode is skipped and logged, never fatal.
pub async fn list_join_requests_filtered(
    ks: &KeyspaceHandle,
    audit_key: &AuditKey,
    cursor: Option<&Cursor>,
    limit: usize,
    keep: impl Fn(&JoinRequest) -> bool,
) -> Result<Paginated<JoinRequest>, AppError> {
    let mut pairs = ks.prefix_iter_raw(PREFIX.to_vec()).await?;
    pairs.sort_by(|(a, _), (b, _)| a.cmp(b));
    let snapshot_id: u64 = pairs.len() as u64;
    pairs.retain(|(_, v)| match decode(v) {
        Ok(r) => keep(&r),
        Err(err) => {
            tracing::warn!(error = %err, "skipping unparseable join_request row");
            false
        }
    });
    let total = pairs.len() as u64;
    let mut page = paginate(pairs, cursor, limit, &audit_key.key, snapshot_id, decode)?;
    page.total_estimate = Some(total);
    Ok(page)
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use crate::join::JoinStatus;
    use vti_common::config::StoreConfig;
    use vti_common::store::Store;

    async fn temp_ks() -> (KeyspaceHandle, tempfile::TempDir) {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::open(&StoreConfig {
            data_dir: dir.path().to_path_buf(),
        })
        .unwrap();
        let ks = store.keyspace("join_requests").unwrap();
        (ks, dir)
    }

    fn fresh(applicant: &str) -> JoinRequest {
        JoinRequest::new(applicant, serde_json::json!({"vp":"placeholder"}))
    }

    /// Recorded evidence is read by the rule a session answers under: an
    /// `ldp_vc` counts when its subject is the holder that presented it. An
    /// SD-JWT VC is bound by its confirmation key, whatever its claims say.
    #[test]
    fn recorded_wallet_evidence_counts_only_for_its_subject() {
        use crate::join::criteria::{LDP_VC_FORMAT, SD_JWT_VC_FORMAT};
        let credential = |format: &str, claims| crate::oid4vp::session::EvidenceCredential {
            credential_query_id: "q".into(),
            format: format.into(),
            issuer: "did:web:issuer.example".into(),
            vct: Some("EmployeeCredential".into()),
            claims,
            issuer_authority_key_ids: Vec::new(),
        };
        let counted = |c| {
            StoredWalletEvidence {
                items: vec![WalletEvidenceItem {
                    session_id: "s".into(),
                    requirements_digest: "zD".into(),
                    holder: "did:key:zHolder".into(),
                    credentials: vec![c],
                    presented_at: vti_rooms::clock::now(),
                }],
            }
            .presented()
            .len()
        };
        let about = |id: &str| serde_json::json!({ "id": id });
        for (format, claims, expected) in [
            (LDP_VC_FORMAT, about("did:key:zHolder"), 1),
            (LDP_VC_FORMAT, about("did:key:zHolder#zHolder"), 1),
            (LDP_VC_FORMAT, about("did:key:zOther"), 0),
            (LDP_VC_FORMAT, serde_json::json!({}), 0),
            (SD_JWT_VC_FORMAT, serde_json::json!({}), 1),
        ] {
            assert_eq!(
                counted(credential(format, claims.clone())),
                expected,
                "{format} {claims}"
            );
        }
    }

    #[tokio::test]
    async fn round_trip() {
        let (ks, _dir) = temp_ks().await;
        let r = fresh("did:key:zApplicant");
        store_join_request(&ks, &r).await.unwrap();
        let got = get_join_request(&ks, r.id).await.unwrap().unwrap();
        assert_eq!(got, r);
    }

    #[tokio::test]
    async fn list_returns_every_request() {
        let (ks, _dir) = temp_ks().await;
        for did in ["did:key:zA", "did:key:zB", "did:key:zC"] {
            store_join_request(&ks, &fresh(did)).await.unwrap();
        }
        let list = list_join_requests(&ks).await.unwrap();
        assert_eq!(list.len(), 3);
    }

    #[tokio::test]
    async fn delete_is_idempotent() {
        let (ks, _dir) = temp_ks().await;
        let r = fresh("did:key:z");
        store_join_request(&ks, &r).await.unwrap();
        delete_join_request(&ks, r.id).await.unwrap();
        delete_join_request(&ks, r.id).await.unwrap();
        assert!(get_join_request(&ks, r.id).await.unwrap().is_none());
    }

    #[tokio::test]
    async fn vp_size_limit_enforced() {
        let (ks, _dir) = temp_ks().await;
        let big = "a".repeat(JOIN_REQUEST_VP_MAX_BYTES + 1);
        let mut r = fresh("did:key:zBig");
        r.vp = serde_json::json!(big);
        let err = store_join_request(&ks, &r).await.expect_err("size hit");
        assert!(matches!(err, AppError::Validation(_)));
    }

    #[test]
    fn join_status_lowercase_wire() {
        let r = JoinRequest {
            status: JoinStatus::Pending,
            ..fresh("did:key:z")
        };
        let json = serde_json::to_value(&r).unwrap();
        assert_eq!(json["status"], "pending");
    }
}

#[cfg(test)]
mod chrono_fixtures {
    use super::*;

    /// Reads `json` as chrono wrote it and writes it back: it must come out unchanged.
    fn round_trips<T: serde::Serialize + serde::de::DeserializeOwned>(json: &str) {
        let parsed: T = serde_json::from_str(json).expect(json);
        assert_eq!(serde_json::to_string(&parsed).unwrap(), json);
    }

    #[test]
    fn stored_join_records_written_by_chrono_round_trip() {
        round_trips::<CredentialResends>(
            r#"{"count":2,"lastAt":"2026-03-04T05:06:07.123456789Z"}"#,
        );
    }
}
