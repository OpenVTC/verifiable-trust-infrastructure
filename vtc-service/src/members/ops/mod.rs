//! `/v1/members/*` route handlers.
//!
//! Spec §5.2 + §10.1–10.4. Phase 1 shape per
//! `tasks/vtc-mvp/phase-1-todo.md` M1.4–M1.6:
//!
//! - `GET /v1/members` — paginated list.
//! - `GET /v1/members/{did}` — single member.
//! - `GET /v1/members/{did}/credentials` — that member's credential bodies
//!   (`vtc/members/credentials/0.1`, see `credentials.rs`).
//! - `PATCH /v1/members/{did}` — profile fields and non-admin role
//!   changes. `role: admin` is refused here with the task's declared
//!   `adminRoleForbidden`; promotion is the signed `vtc/members/role/set/0.1`,
//!   behind the passkey gesture the role-change ceremony's host invariant
//!   demands. See `update.rs`.
//!
//! The fused `POST /v1/members/{did}/promote-to-admin/{start,finish}`
//! pair is **gone**: it ran a second implementation of passkey UV
//! inline with the role change. See `update.rs` for the history.
//!
//! All endpoints require `AdminAuth` in Phase 1 (the auth layer
//! still uses vti-common's Role taxonomy until M1.10 introduces
//! non-Admin authenticated sessions; the Member-role policy
//! surface is Phase 2+).

pub mod credentials;
pub mod personhood;
pub mod read;
pub mod relationships;
pub mod remove;
pub mod renew;
pub mod request_vmc;
pub mod rotate;
pub mod update;

/// Remove every rotation and personhood challenge whose life has ended: one
/// that nobody came back for would stay, with the member's DID in it. A storage
/// bound: each read already treats an expired row as absent.
pub(crate) async fn sweep_expired_challenges(
    passkey_ks: &vti_common::store::KeyspaceHandle,
    now: std::time::SystemTime,
) -> Result<usize, vti_common::error::AppError> {
    #[derive(serde::Deserialize)]
    #[serde(rename_all = "camelCase")]
    struct Expiring {
        #[serde(with = "affinidi_time::serde_rfc3339")]
        expires_at: std::time::SystemTime,
    }
    let mut removed = 0;
    for prefix in [rotate::ROTATION_PREFIX, personhood::CHALLENGE_PREFIX] {
        for (key, value) in passkey_ks.prefix_iter_raw(prefix.to_vec()).await? {
            let lapsed = serde_json::from_slice::<Expiring>(&value)
                .map(|e| now > e.expires_at)
                // A row this build cannot read authorizes nothing either.
                .unwrap_or(true);
            if lapsed {
                passkey_ks.remove(key).await?;
                removed += 1;
            }
        }
    }
    Ok(removed)
}
