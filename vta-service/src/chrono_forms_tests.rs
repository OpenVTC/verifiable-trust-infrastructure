//! Stored and wire records whose instants moved from chrono's `DateTime<Utc>` to
//! `SystemTime`: each record as chrono's serde wrote it (`Z`, no fraction or 3, 6 or 9
//! digits) is read and written again byte for byte, so nothing already stored or sent
//! reads or hashes differently.

use crate::clock::assert_chrono_forms_round_trip as round_trips;

#[test]
fn hosting_account_records_keep_their_form() {
    round_trips::<crate::hosting_account::HostingAccountRecord>(
        r#"{"serverId":"s","serverDid":"did:web:h","domain":"h.example","registeredAt":"{T}","checkedAt":"{T}","renewedAt":"{T}","lastNotice":{"stage":"t-7","receivedAt":"{T}"}}"#,
    );
    round_trips::<crate::hosting_account::HostingAccountRecord>(
        r#"{"serverId":"s","serverDid":"did:web:h","domain":"h.example","registeredAt":"{T}"}"#,
    );
}

#[test]
fn witness_session_records_keep_their_form() {
    round_trips::<crate::operations::witness::SessionRecord>(
        r#"{"sessionId":"s","witness":"did:w","relationshipDid":"did:r","counterpartyDid":"did:c","relationshipThreadId":"t","sessionDocument":{},"relationshipCredential":{"id":"c","digest":"d"},"relationshipCredentialObjectDigest":"o","expiresAt":"{T}"}"#,
    );
    round_trips::<crate::operations::witness::AcceptedStub>(
        r#"{"sessionId":"s","witness":"did:w","relationshipDid":"did:r","credentialId":"c","vwcDigestMultibase":"z","expiresAt":"{T}"}"#,
    );
}

#[cfg(feature = "hcp")]
#[test]
fn erased_markers_keep_their_form() {
    round_trips::<crate::operations::hcp_one_store::ErasedMarker>(
        r#"{"id":"e","at":"{T}","context_id":"c","key":"k","up_to":3}"#,
    );
    round_trips::<crate::operations::hcp_one_store::ErasedMarker>(r#"{"id":"e"}"#);
}

#[test]
fn pcs_records_keep_their_form() {
    round_trips::<crate::operations::pcs_trustee::TrusteeRecord>(
        r#"{"contextId":"c","community":"did:v","electionId":"e","trustee":"did:t","index":1,"threshold":2,"trustees":3,"manifestDigest":"m","ballotBox":"did:b","votingCloses":"{T}","path":"m/1","seedId":0,"transportKey":{},"dealt":false,"keyHeld":true,"createdAt":"{T}"}"#,
    );
    round_trips::<crate::operations::pcs_voter::VoterRecord>(
        r#"{"contextId":"c","community":"did:v","electionId":"e","manifestDigest":"m","votingKey":"k","ballotBox":"did:b","votingCloses":"{T}","suite":"s","path":"m/1","seedId":0,"id":"i","request":{},"ticketHeld":false,"createdAt":"{T}"}"#,
    );
    round_trips::<crate::operations::pcs::VetterRecord>(
        r#"{"contextId":"c","community":"did:v","memberDid":"did:m","suite":"s","path":"m/1","seedId":0,"id":"i","createdAt":"{T}"}"#,
    );
    round_trips::<crate::operations::pcs::ApplicationRecord>(
        r#"{"applicationId":"a","contextId":"c","community":"did:v","joinDid":"did:j","suite":"s","path":"m/1","seedId":0,"id":"i","createdAt":"{T}"}"#,
    );
    round_trips::<crate::operations::pcs_member::MemberRecord>(
        r#"{"contextId":"c","community":"did:v","memberDid":"did:m","suite":"s","path":"m/1","seedId":0,"id":"i","createdAt":"{T}"}"#,
    );
}

#[test]
fn held_notifications_keep_their_form() {
    round_trips::<crate::operations::notifications::HeldRecord>(
        r#"{"recordId":"r","contextId":"c","addressee":"did:a","originator":"did:o","relayedBy":[],"deliveredBy":"did:d","notification":{},"revision":1,"kind":"event","heldBy":"did:h","withdrawn":false,"validUntil":"{T}","state":"dismissed","receivedAt":"{T}","dismissedAt":"{T}","lapsedAt":"{T}","document":{}}"#,
    );
    round_trips::<crate::operations::notifications::HeldRecord>(
        r#"{"recordId":"r","contextId":"c","addressee":"did:a","originator":"did:o","relayedBy":[],"deliveredBy":"did:d","notification":{},"revision":1,"kind":"event","heldBy":"did:h","withdrawn":false,"state":"active","receivedAt":"{T}","document":{}}"#,
    );
}

#[test]
fn collection_records_keep_their_form() {
    use crate::operations::collection as c;
    round_trips::<c::ClaimRecord>(
        r#"{"contextId":"c","logDid":"did:l","claimant":"did:c","grantedAt":"{T}","endsAt":"{T}","releasedBy":"did:c"}"#,
    );
    round_trips::<c::ConflictRecord>(
        r#"{"contextId":"c","logDid":"did:l","since":"{T}","closures":5}"#,
    );
    round_trips::<c::ContextSetting>(
        r#"{"contextId":"c","collectByDefault":true,"changedBy":"did:a","changedAt":"{T}"}"#,
    );
    round_trips::<c::BackfillRecord>(r#"{"ranAt":"{T}","recorded":["did:x"]}"#);
}

#[test]
fn drain_entries_keep_their_form() {
    round_trips::<crate::messaging::drain_store::PersistedDrainEntry>(
        r#"{"mediator_did":"did:m","endpoint":"https://m.example","drains_until":"{T}"}"#,
    );
}

#[test]
fn webvh_key_handles_keep_their_form() {
    round_trips::<crate::operations::did_webvh::webvh_keys::WebvhKeyHandle>(
        r#"{"scid":"Q","version_id":"1-Q","hash":"h","public_key":"z6Mk","derivation_path":"m/1","seed_id":null,"role":"update_key","label":"l","created_at":"{T}"}"#,
    );
}

#[test]
fn mediator_reports_keep_their_form() {
    round_trips::<crate::operations::protocol::report::MediatorReport>(
        r#"{"since":"{T}","until":"{T}","mediators":[{"mediator_did":"did:m","inbound_count":2,"first_seen":"{T}","last_seen":"{T}"}],"senders":[{"sender_did":"did:s","last_seen_mediator":"did:m","last_seen_at":"{T}"}]}"#,
    );
    round_trips::<crate::operations::protocol::report::MediatorReport>(
        r#"{"since":null,"until":"{T}","mediators":[],"senders":[]}"#,
    );
}

/// Operator-visible text keeps chrono's `Display` form for an instant.
#[test]
fn errors_show_instants_as_chrono_did() {
    let at = crate::clock::parse("2026-12-13T05:00:00.5Z").unwrap();
    assert_eq!(
        crate::messaging::registry::RegistryError::DrainDeadlineInPast(at).to_string(),
        "drain deadline must be in the future (got `2026-12-13 05:00:00.500 UTC`)"
    );
    let whole = crate::clock::parse("2026-12-13T05:00:00Z").unwrap();
    assert_eq!(
        crate::messaging::registry::RegistryError::DrainDeadlineInPast(whole).to_string(),
        "drain deadline must be in the future (got `2026-12-13 05:00:00 UTC`)"
    );
}
