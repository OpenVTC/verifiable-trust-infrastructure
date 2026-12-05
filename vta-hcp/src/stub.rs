//! [`StubHcp`]: an [`HcpProvider`] that answers every served task from
//! fixtures, so the spine wiring (A8) and the clients' fakes can be built
//! before the task modules (A3–A6) land (hcp-plan.md §3.4, "A8 starts on
//! `StubHcp`").
//!
//! Requirements it keeps for real: HCP 4.2 and 6.2.2 (the per-request check
//! and tombstones), 6.1.3 (no grant past 24 hours), VTI-AUD-003 (audit before
//! the state change). What it fakes is listed below. `VtaHcp` delegates
//! nothing to it: it is kept as the clients' fakes and for tests
//! (`vta-hcp/CLAUDE.md`), and `vta-service` never installs it.
//!
//! The stub is honest about authority: the per-request check, the token store,
//! the grants and the tombstones are the real ones, so a stub grant's token is
//! refused exactly as a real one is once revoked or expired. What it fixes are
//! the task behaviours:
//!
//! - `hcp/grants/request` is approved at once (no hold, no consent): a real
//!   grant and a token are stored. A resubmission on the same (`threadId`,
//!   `issuer`) within the hour gets the same grant and a newly minted token,
//!   and no second `grant.issued`; after the hour, or once the grant is
//!   revoked, `permissionDenied`.
//! - `hcp/entries/query` answers one fixture disclosure under the grant.
//! - `hcp/entries/create` stores the entry and answers it as a disclosure.
//! - `hcp/grants/revoke` tombstones the grant; a repeat succeeds with no second
//!   event; an unknown grant, or a token-carrying request, is
//!   `permissionDenied`. No notice.
//! - `hcp/audit/read` and `hcp/disclosures/summary` answer their fixtures.
//! - `hcp/directives/set` stores the directive as the real provider does
//!   (A7): a directive has no behaviour worth faking.
//! - The H1 tasks (`hcp/entries/{get,revise,withdraw}`,
//!   `hcp/grants/{read-own,relinquish}`, `hcp/shares/report`) run the real
//!   provider's modules over the stub's stored grants and entries: each is a
//!   rule over stored state, with nothing worth faking either.
//!
//! Every fixture validates against its task's pinned response schema
//! (`stub_fixtures_validate_against_their_pinned_schemas`).

#![allow(deprecated)] // the stub serves the superseded versions, still served.

use async_trait::async_trait;
use chrono::{DateTime, Duration, Timelike, Utc};

use crate::check::VerifiedGrant;
use crate::ctx::{HcpCtx, ManagementAuthority};
use crate::error::{HcpError, NotPermittedCause};
use crate::events::{self, EventOutcome, HcpEvent, HcpEventKind};
use crate::model::{
    ClientRegistration, ConsentEvidence, EntryAuthorRecord, EntryId, EntryRecord, GrantId,
    GrantRecord, HoldKey, HoldRecord, HoldState, NoticeId, TokenRecord, Tombstone,
};
use crate::policy::MAX_TEMPORARY_GRANT;
use crate::provider::{
    ConsentDecision, EntryAuthor, GrantRequest, GrantRequestOutcome, HcpProvider, IssuedGrant,
    NoticeAnswer, RevokeOutcome,
};
use crate::token::AccessToken;
use crate::wire::{
    audit_read, directives_set, disclosures_summary, entries_create, entries_get, entries_query,
    entries_revise, entries_withdraw, grants_read_own, grants_relinquish, grants_revoke,
    shares_report,
};

/// The consent modality the stub records: no person was asked.
pub const STUB_MODALITY: &str = "stub";

/// The fixture provider.
#[derive(Debug, Default, Clone, Copy)]
pub struct StubHcp;

/// `t` truncated to whole seconds: the suite gives `tokenExpiresAt` "in whole
/// seconds", and it equals the grant's `expiresAt`.
fn whole_seconds(t: DateTime<Utc>) -> DateTime<Utc> {
    t.with_nanosecond(0).unwrap_or(t)
}

fn std_to_chrono(d: std::time::Duration) -> Duration {
    Duration::from_std(d).unwrap_or(Duration::MAX)
}

/// Mint a token under `grant`, store its hash, and wrap the response.
async fn issue(ctx: &HcpCtx<'_>, record: &GrantRecord) -> Result<IssuedGrant, HcpError> {
    let token = AccessToken::mint();
    ctx.stores()
        .insert_token(
            &token.hash(),
            &TokenRecord {
                grant_id: record.grant_id(),
                minted_at: ctx.now(),
            },
        )
        .await?;
    let token_expires_at = record
        .expires_at()
        .ok_or_else(|| HcpError::Internal("stub grants are temporary".into()))?;
    let grant = record
        .wire_grant()
        .and_then(serde_json::from_value)
        .map_err(|e| HcpError::Internal(format!("stub grant: {e}")))?;
    Ok(IssuedGrant {
        grant,
        token,
        token_expires_at,
        election: None,
    })
}

#[async_trait]
impl HcpProvider for StubHcp {
    async fn request_grant(
        &self,
        ctx: &HcpCtx<'_>,
        request: GrantRequest<'_>,
    ) -> Result<GrantRequestOutcome, HcpError> {
        let origin = ctx.origin();
        let Some(issuer) = origin.proven_issuer() else {
            return Err(HcpError::ProofRequired);
        };
        let Some(thread_id) = origin.thread_id() else {
            return Err(HcpError::Malformed("a grant request carries a threadId"));
        };
        let key = HoldKey {
            thread_id: thread_id.to_owned(),
            issuer: issuer.clone(),
        };
        let stores = ctx.stores();

        // A document on this thread from another issuer (rule 3).
        if stores
            .holds_on_thread(thread_id)
            .await?
            .iter()
            .any(|h| h.key.issuer != *issuer)
        {
            return Err(HcpError::NotPermitted(
                NotPermittedCause::ForeignIssuerOnThread,
            ));
        }

        // A resubmission: the same grant and a new token within the hour.
        if let Some(hold) = stores.hold(&key).await? {
            if hold.payload_digest != request.payload_digest {
                return Err(HcpError::Malformed(
                    "a resubmission carries the held request's payload unchanged",
                ));
            }
            let HoldState::Approved { grant_id } = &hold.state else {
                return Err(HcpError::NotPermitted(NotPermittedCause::ThreadEnded));
            };
            let Some(record) = stores.grant(grant_id).await? else {
                return Err(HcpError::NotPermitted(NotPermittedCause::ThreadEnded));
            };
            let window_end = record.first_response_at + std_to_chrono(ctx.policy().resubmit_window);
            let ended = stores.tombstone(grant_id).await?.is_some()
                || ctx.now() >= window_end
                || record.expires_at().is_none_or(|e| ctx.now() >= e);
            if ended {
                return Err(HcpError::NotPermitted(NotPermittedCause::ThreadEnded));
            }
            return Ok(GrantRequestOutcome::Issued(Box::new(
                issue(ctx, &record).await?,
            )));
        }

        // A first submission, approved at once.
        let now = ctx.now();
        let lifetime = request
            .payload
            .expires_in
            .and_then(|s| u64::try_from(s).ok())
            .map(std::time::Duration::from_secs)
            .unwrap_or(ctx.policy().default_grant_lifetime)
            .min(MAX_TEMPORARY_GRANT);
        let expires_at = whole_seconds(now + std_to_chrono(lifetime));
        let registration = match stores.client(issuer).await? {
            Some(r) => r,
            None => {
                let reg = ClientRegistration {
                    client: issuer.clone(),
                    name: fixtures::CLIENT_NAME.to_owned(),
                    operator: fixtures::operator(ctx.policy())?,
                    notice_vid: issuer.clone(),
                    registered_at: now,
                };
                stores.register_client(&reg).await?;
                reg
            }
        };
        let subject_id = ctx.keys().pairwise_subject_id(issuer).await?;
        let grant_id = GrantId::mint();
        let grant = fixtures::grant(
            &grant_id,
            &registration,
            &subject_id,
            &request.payload.access,
            ctx.policy(),
            whole_seconds(now),
            expires_at,
        )?;
        let record = GrantRecord {
            grant,
            client: issuer.clone(),
            hold: key.clone(),
            consent: ConsentEvidence {
                modality: STUB_MODALITY.to_owned(),
                acr: None,
                decided_at: now,
            },
            first_response_at: now,
            election: None,
        };

        // Audit before the state change (VTI-AUD-003).
        events::record(
            ctx,
            &HcpEvent::new(HcpEventKind::GrantIssued, EventOutcome::Success)
                .with_grant(&grant_id)
                .with_client(issuer)
                .with_consent(STUB_MODALITY, None),
        )
        .await?;
        if !stores.insert_grant(&record).await? {
            return Err(HcpError::Internal("grant id collision".into()));
        }
        stores
            .put_hold(&HoldRecord {
                key,
                payload_digest: request.payload_digest.to_owned(),
                payload: request.payload.clone(),
                received_at: now,
                expires_at: now + std_to_chrono(ctx.policy().hold_lifetime),
                state: HoldState::Approved { grant_id },
                elect_by: None,
            })
            .await?;
        Ok(GrantRequestOutcome::Issued(Box::new(
            issue(ctx, &record).await?,
        )))
    }

    async fn record_decision(
        &self,
        _ctx: &HcpCtx<'_>,
        _hold: &HoldKey,
        _decision: ConsentDecision,
    ) -> Result<(), HcpError> {
        // The stub never holds, so there is no decision to take.
        Ok(())
    }

    async fn query_entries(
        &self,
        ctx: &HcpCtx<'_>,
        grant: &VerifiedGrant,
        payload: &entries_query::Payload,
    ) -> Result<entries_query::Response, HcpError> {
        let entry = EntryId::new(fixtures::ENTRY_ID);
        let r#ref = ctx.keys().disclosure_ref(&grant.grant_id(), &entry).await?;
        let use_until = fixtures::use_until(ctx.now(), grant.expires_at());
        events::record(
            ctx,
            &HcpEvent::new(HcpEventKind::ContextRead, EventOutcome::Success)
                .with_grant(&grant.grant_id())
                .with_client(grant.client())
                .with_purpose(payload.purpose.0.clone())
                .with_categories(grant.categories().to_vec())
                .with_refs(vec![r#ref.clone()])
                .with_use_until(use_until),
        )
        .await?;
        fixtures::query_response(&r#ref, grant.categories(), use_until, ctx.now())
    }

    async fn create_entry(
        &self,
        ctx: &HcpCtx<'_>,
        author: EntryAuthor,
        payload: entries_create::Payload,
    ) -> Result<entries_create::Response, HcpError> {
        let id = EntryId::mint();
        let (author, grant_id, client, use_until) = match &author {
            EntryAuthor::Grant(g) => (
                EntryAuthorRecord::Client {
                    client: g.client().clone(),
                    grant_id: g.grant_id(),
                },
                g.grant_id(),
                Some(g.client().clone()),
                fixtures::use_until(ctx.now(), g.expires_at()),
            ),
            EntryAuthor::Person(m) => (
                EntryAuthorRecord::Person {
                    admin: m.admin().clone(),
                },
                // The person's own write is under no grant; its `ref` is
                // scoped to the entry alone.
                GrantId::new(fixtures::PERSON_SCOPE),
                None,
                fixtures::use_until(ctx.now(), None),
            ),
            #[allow(unreachable_patterns)]
            _ => return Err(HcpError::Internal("unknown entry author".into())),
        };
        let categories: Vec<String> = payload
            .classification
            .categories
            .iter()
            .map(|c| c.as_str().to_owned())
            .collect();
        let r#ref = ctx.keys().disclosure_ref(&grant_id, &id).await?;
        let mut ev = HcpEvent::new(HcpEventKind::ContextCreated, EventOutcome::Success)
            .with_categories(categories.clone())
            .with_refs(vec![r#ref.clone()]);
        if let Some(c) = &client {
            ev = ev.with_grant(&grant_id).with_client(c);
        }
        events::record(ctx, &ev).await?;
        let record = EntryRecord::new(id, payload, author, ctx.now());
        if !ctx.stores().insert_entry(&record).await? {
            return Err(HcpError::Internal("entry id collision".into()));
        }
        fixtures::create_response(&r#ref, &categories, use_until)
    }

    async fn revoke_grant(
        &self,
        ctx: &HcpCtx<'_>,
        by: &ManagementAuthority,
        payload: &grants_revoke::Payload,
    ) -> Result<RevokeOutcome, HcpError> {
        let grant_id = GrantId::new(payload.grant_id.to_string());
        let refused = |cause| {
            let err = HcpError::NotPermitted(cause);
            let ev = HcpEvent::denied(HcpEventKind::GrantRevoked, &err).with_grant(&grant_id);
            (err, ev)
        };
        let stores = ctx.stores();
        let failure = if payload.access_token.is_some() {
            Some(refused(NotPermittedCause::ContextClientOnGovernance))
        } else if stores.grant(&grant_id).await?.is_none() {
            Some(refused(NotPermittedCause::UnknownGrant))
        } else {
            None
        };
        if let Some((err, ev)) = failure {
            events::record_best_effort(ctx, &ev).await;
            return Err(err);
        }
        let revoked_now = stores
            .insert_tombstone(&Tombstone {
                grant_id: grant_id.clone(),
                revoked_at: ctx.now(),
                revoked_by: by.admin().clone(),
            })
            .await?;
        if revoked_now {
            // Never refused for want of an audit row (HCP 6.2.1).
            events::record_best_effort(
                ctx,
                &HcpEvent::new(HcpEventKind::GrantRevoked, EventOutcome::Success)
                    .with_grant(&grant_id),
            )
            .await;
        }
        Ok(RevokeOutcome {
            revoked_now,
            notice: None,
        })
    }

    async fn notice_answered(
        &self,
        ctx: &HcpCtx<'_>,
        notice: &NoticeId,
        answer: NoticeAnswer,
    ) -> Result<(), HcpError> {
        let outcome = match answer {
            NoticeAnswer::Acknowledged => EventOutcome::Delivered,
            _ => EventOutcome::Abandoned,
        };
        events::record_best_effort(
            ctx,
            &HcpEvent::new(HcpEventKind::RevocationNotified, outcome).with_notice(notice),
        )
        .await;
        Ok(())
    }

    async fn read_audit(
        &self,
        ctx: &HcpCtx<'_>,
        _by: &ManagementAuthority,
        _payload: &audit_read::Payload,
    ) -> Result<audit_read::Response, HcpError> {
        fixtures::audit_response(ctx.policy(), ctx.now())
    }

    async fn disclosures_summary(
        &self,
        ctx: &HcpCtx<'_>,
        _by: &ManagementAuthority,
        _payload: &disclosures_summary::Payload,
    ) -> Result<disclosures_summary::Response, HcpError> {
        fixtures::summary_response(ctx.policy(), ctx.now())
    }

    async fn set_directive(
        &self,
        ctx: &HcpCtx<'_>,
        by: &ManagementAuthority,
        payload: &directives_set::Payload,
    ) -> Result<directives_set::Response, HcpError> {
        crate::directives::set(ctx, by, payload).await
    }

    #[allow(deprecated)] // 0.1 is superseded by 0.2 and still served (a Context Client's token path).
    async fn get_entry(
        &self,
        ctx: &HcpCtx<'_>,
        grant: &VerifiedGrant,
        payload: &entries_get::Payload,
    ) -> Result<entries_get::Response, HcpError> {
        crate::entry_ops::get(ctx, grant, payload).await
    }

    #[allow(deprecated)] // 0.1 is superseded by 0.2 and still served (a Context Client's token path).
    async fn revise_entry(
        &self,
        ctx: &HcpCtx<'_>,
        grant: &VerifiedGrant,
        payload: &entries_revise::Payload,
    ) -> Result<entries_revise::Response, HcpError> {
        crate::entry_ops::revise(ctx, grant, payload).await
    }

    #[allow(deprecated)] // 0.1 is superseded by 0.2 and still served (a Context Client's token path).
    async fn withdraw_entry(
        &self,
        ctx: &HcpCtx<'_>,
        grant: &VerifiedGrant,
        payload: &entries_withdraw::Payload,
    ) -> Result<entries_withdraw::Response, HcpError> {
        crate::entry_ops::withdraw(ctx, grant, payload).await
    }

    async fn read_own_grant(
        &self,
        ctx: &HcpCtx<'_>,
        grant: &VerifiedGrant,
    ) -> Result<grants_read_own::Response, HcpError> {
        crate::own_grant::read_own(ctx, grant).await
    }

    async fn relinquish_grant(
        &self,
        ctx: &HcpCtx<'_>,
        grant: &VerifiedGrant,
        payload: &grants_relinquish::Payload,
    ) -> Result<grants_relinquish::Response, HcpError> {
        crate::own_grant::relinquish(ctx, grant, payload).await
    }

    async fn report_share(
        &self,
        ctx: &HcpCtx<'_>,
        grant: &VerifiedGrant,
        payload: &shares_report::Payload,
    ) -> Result<shares_report::Response, HcpError> {
        crate::shares::report(ctx, grant, payload).await
    }
}

/// The stub's canned answers, built as JSON and read through the generated
/// types, so each is exactly what its task's schema admits.
pub mod fixtures {
    use chrono::{DateTime, Duration, Utc};
    use serde_json::{Value, json};

    use crate::error::HcpError;
    use crate::model::{ClientRegistration, GrantId};
    use crate::policy::{HcpPolicy, NO_ENDPOINT_USE_UNTIL};
    use crate::wire::{
        audit_read, disclosures_summary, entries_create, entries_query, grants_request,
    };

    /// The name the stub registers a client under.
    pub const CLIENT_NAME: &str = "HCP demo agent";
    /// The Client Operator when the policy names none.
    pub const OPERATOR_ID: &str = "https://operator.example";
    /// The operator's name when the policy names none.
    pub const OPERATOR_NAME: &str = "Example operator";
    /// The fixture entry a query discloses.
    pub const ENTRY_ID: &str = "urn:uuid:00000000-0000-4000-8000-000000000001";
    /// The fixture grant the audit and summary fixtures name.
    pub const GRANT_ID: &str = "urn:uuid:00000000-0000-4000-8000-000000000002";
    /// The scope of a `ref` for the person's own write, which is under no grant.
    pub const PERSON_SCOPE: &str = "urn:vti:hcp:person";
    /// The purpose used when a request names none.
    pub const DEFAULT_PURPOSE: &str =
        "https://registry.trustoverip.org/dtg/purpose/task-execution/1";
    /// The provider id when the policy names none.
    pub const PROVIDER_ID: &str = "did:example:vta";
    /// The content profile of a fixture disclosure.
    pub const TEXT_PROFILE: &str = "https://hcp.example/spec/content/text";

    fn read<T: serde::de::DeserializeOwned>(what: &str, v: Value) -> Result<T, HcpError> {
        serde_json::from_value(v).map_err(|e| HcpError::Internal(format!("{what} fixture: {e}")))
    }

    fn at(t: DateTime<Utc>) -> String {
        t.to_rfc3339_opts(chrono::SecondsFormat::Secs, true)
    }

    /// The Client Operator: the policy's, else the fixture's.
    pub fn operator(policy: &HcpPolicy) -> Result<grants_request::Named, HcpError> {
        match &policy.client_operator {
            Some(n) => Ok(n.clone()),
            None => read(
                "operator",
                json!({ "id": OPERATOR_ID, "name": OPERATOR_NAME }),
            ),
        }
    }

    /// A disclosure's `useUntil`: an hour (the cap for a client with no
    /// notification endpoint, HCP 7.6), never past the grant.
    #[must_use]
    pub fn use_until(now: DateTime<Utc>, grant_expires: Option<DateTime<Utc>>) -> DateTime<Utc> {
        let cap = now + Duration::from_std(NO_ENDPOINT_USE_UNTIL).unwrap_or(Duration::hours(1));
        grant_expires.map_or(cap, |e| e.min(cap))
    }

    /// A temporary grant for `client`, as the person approved `access`
    /// (approve as asked, hcp.md §4.1), issued at `now`, expiring at
    /// `expires_at`. A request detail naming no purpose gets the policy's
    /// first configured purpose, else [`DEFAULT_PURPOSE`].
    pub fn grant(
        grant_id: &GrantId,
        client: &ClientRegistration,
        subject_id: &str,
        access: &[grants_request::AccessRequest],
        policy: &HcpPolicy,
        now: DateTime<Utc>,
        expires_at: DateTime<Utc>,
    ) -> Result<grants_request::Grant, HcpError> {
        let fallback = policy.purposes.first().map_or_else(
            || json!({ "code": DEFAULT_PURPOSE, "description": "Carry out a task for the person" }),
            |p| json!({ "code": p.code, "description": p.description }),
        );
        let mut details = Vec::with_capacity(access.len());
        for a in access {
            let mut d = serde_json::to_value(a)
                .map_err(|e| HcpError::Internal(format!("access detail: {e}")))?;
            if let Some(obj) = d.as_object_mut() {
                let named = obj
                    .get("purposes")
                    .and_then(Value::as_array)
                    .is_some_and(|p| !p.is_empty());
                if !named {
                    obj.insert("purposes".into(), json!([fallback.clone()]));
                }
            }
            details.push(d);
        }
        read(
            "grant",
            json!({
                "grantId": grant_id.as_str(),
                "subject": { "id": subject_id },
                "authorizingPrincipal": { "id": subject_id },
                "client": {
                    "id": client.client.as_str(),
                    "name": client.name,
                    "operator": client.operator,
                },
                "access": details,
                "grantType": "temporary",
                "issuedAt": at(now),
                "expiresAt": at(expires_at),
                "status": "active",
            }),
        )
    }

    fn disclosure(r#ref: &str, categories: &[String], use_until: DateTime<Utc>) -> Value {
        let categories: Vec<&str> = if categories.is_empty() {
            vec!["preferences"]
        } else {
            categories.iter().map(String::as_str).collect()
        };
        json!({
            "ref": r#ref,
            "version": 1,
            "content": { "profile": TEXT_PROFILE, "value": "Prefers a window seat" },
            "assertion": { "declarationType": "person-declared" },
            "classification": { "categories": categories },
            "standing": { "assurance": "authenticated", "confirmed": false },
            "useUntil": at(use_until),
        })
    }

    /// One `person-declared` disclosure under `ref`, ordered `lexical`.
    pub fn query_response(
        r#ref: &str,
        categories: &[String],
        use_until: DateTime<Utc>,
        now: DateTime<Utc>,
    ) -> Result<entries_query::Response, HcpError> {
        read(
            "query response",
            json!({
                "entries": [disclosure(r#ref, categories, use_until)],
                "retrievalId": GrantId::mint().as_str(),
                "minimization": { "method": "lexical" },
                "categoriesSearched": categories,
                "directives": null,
                "respondedAt": at(now),
            }),
        )
    }

    /// The created entry, as the disclosure the writer may read back.
    pub fn create_response(
        r#ref: &str,
        categories: &[String],
        use_until: DateTime<Utc>,
    ) -> Result<entries_create::Response, HcpError> {
        read(
            "create response",
            json!({ "entry": disclosure(r#ref, categories, use_until) }),
        )
    }

    /// An audit page with one `grant.issued` event.
    pub fn audit_response(
        policy: &HcpPolicy,
        now: DateTime<Utc>,
    ) -> Result<audit_read::Response, HcpError> {
        let provider = policy.provider_id.as_deref().unwrap_or(PROVIDER_ID);
        read(
            "audit response",
            json!({
                "events": [{
                    "eventId": GrantId::mint().as_str(),
                    "eventType": "grant.issued",
                    "timestamp": at(now),
                    "participants": {
                        "initiator": { "role": "management-client", "id": provider },
                        "provider": { "id": provider },
                    },
                    "entryId": null,
                    "relatedEntryId": null,
                    "purpose": DEFAULT_PURPOSE,
                    "purposeDescription": null,
                    "grantId": GRANT_ID,
                }],
            }),
        )
    }

    /// A summary with one client, notification `none`.
    pub fn summary_response(
        policy: &HcpPolicy,
        now: DateTime<Utc>,
    ) -> Result<disclosures_summary::Response, HcpError> {
        let operator = operator(policy)?;
        read(
            "summary response",
            json!({
                "clients": [{
                    "client": {
                        "id": "did:example:agent",
                        "name": CLIENT_NAME,
                        "operator": operator,
                    },
                    "grants": [{ "grantId": GRANT_ID, "status": "active" }],
                    "categories": ["preferences"],
                    "purposes": [DEFAULT_PURPOSE],
                    "entries": 1,
                    "retrievals": 1,
                    "firstAt": at(now),
                    "lastAt": at(now),
                    "usableUntil": null,
                    "notification": "none",
                }],
            }),
        )
    }
}
