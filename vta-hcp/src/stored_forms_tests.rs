//! The stored, wire and audited forms of every record with an instant, as
//! chrono's serde wrote them before the crate moved to `SystemTime`: each
//! fixture is read back and written again byte for byte, so a row written
//! before the move still reads, and a row written after it is the same text.
//! The instants cover every fraction chrono wrote (none, 3, 6 or 9 digits).

use std::time::{Duration, SystemTime, UNIX_EPOCH};

use serde::Serialize;
use serde::de::DeserializeOwned;

use crate::context_sources::ContextSourcesRecord;
use crate::events::{HcpEvent, IndexRow};
use crate::model::{
    ClientRegistration, ConfirmationRecord, EntryRecord, FetchedRequest, GrantRecord, HoldRecord,
    ManagementClientRecord, ManagementTokenRecord, NoticeRecord, RemovalNoticeDelivery,
    TokenRecord, Tombstone,
};

/// `2026-12-16T09:30:15Z` plus `nanos`.
fn at(nanos: u32) -> SystemTime {
    UNIX_EPOCH + Duration::new(1_797_413_415, nanos)
}

/// Read `json` as `T`, and write it again: the same bytes.
fn round_trip<T: Serialize + DeserializeOwned>(json: &str) -> T {
    let record: T = serde_json::from_str(json).unwrap();
    assert_eq!(serde_json::to_string(&record).unwrap(), json);
    record
}

#[test]
fn a_grant_record_reads_and_writes_as_chrono_wrote_it() {
    let json = r#"{"grant":{"access":[{"actions":["read","write"],"categories":["preferences"],"purposes":[{"code":"https://registry.trustoverip.org/dtg/purpose/task-execution/1","description":"Book travel"}],"type":"https://hcp.example/spec/authorization/context-access"}],"authorizingPrincipal":{"id":"urn:vti:hcp:subject:a88ccac2660ed8d8cbd5d8526cf7fa145a0789a3281e9ce92e25a9a9c87d4463"},"client":{"id":"did:webvh:QmAgent:agent.example","name":"HCP demo agent","operator":{"id":"https://operator.example","name":"Example operator"}},"expiresAt":"2026-12-16T13:30:15Z","grantId":"urn:uuid:d57fe4d8-acae-4a45-a56c-d04499205cb2","grantType":"temporary","issuedAt":"2026-12-16T09:30:15Z","status":"active","subject":{"id":"urn:vti:hcp:subject:a88ccac2660ed8d8cbd5d8526cf7fa145a0789a3281e9ce92e25a9a9c87d4463"}},"client":"did:webvh:QmAgent:agent.example","hold":{"threadId":"t-fixture","issuer":"did:webvh:QmAgent:agent.example"},"consent":{"modality":"stub","acr":null,"decidedAt":"2026-12-16T09:30:15.123456789Z"},"firstResponseAt":"2026-12-16T09:30:15.500Z"}"#;
    let record: GrantRecord = round_trip(json);
    assert_eq!(record.consent.decided_at, at(123_456_789));
    assert_eq!(record.first_response_at, at(500_000_000));
    assert_eq!(record.expires_at(), Some(at(0) + Duration::from_hours(4)));
}

#[test]
fn a_client_token_and_tombstone_read_and_write_as_chrono_wrote_them() {
    let reg: ClientRegistration = round_trip(
        r#"{"client":"did:webvh:QmAgent:agent.example","name":"HCP demo agent","operator":{"id":"https://operator.example","name":"Example operator"},"noticeVid":"did:webvh:QmAgent:agent.example","registeredAt":"2026-12-16T09:30:15.000123Z"}"#,
    );
    assert_eq!(reg.registered_at, at(123_000));
    let token: TokenRecord =
        round_trip(r#"{"grantId":"urn:uuid:g","mintedAt":"2026-12-16T09:30:15Z"}"#);
    assert_eq!(token.minted_at, at(0));
    let mgmt: ManagementTokenRecord = round_trip(
        r#"{"managementClient":"did:key:z6MkAdmin","mintedAt":"2026-12-16T09:30:15.123456789Z","expiresAt":"2026-12-16T10:30:15.123456789Z"}"#,
    );
    assert_eq!(mgmt.expires_at, at(123_456_789) + Duration::from_hours(1));
    let tomb: Tombstone = round_trip(
        r#"{"grantId":"urn:uuid:g","revokedAt":"2026-12-16T09:30:15.500Z","revokedBy":"did:key:z6MkAdmin"}"#,
    );
    assert_eq!(tomb.revoked_at, at(500_000_000));
}

#[test]
fn a_hold_and_a_fetched_request_read_and_write_as_chrono_wrote_them() {
    let hold: HoldRecord = round_trip(
        r#"{"key":{"threadId":"t-1","issuer":"did:key:z6MkAgent"},"payloadDigest":"digest-1","payload":{"access":[{"actions":["read"],"categories":["preferences"],"purposes":[{"code":"https://registry.trustoverip.org/dtg/purpose/task-execution/1","description":"Book travel"}],"type":"https://hcp.example/spec/authorization/context-access"}],"grantType":"persistent"},"receivedAt":"2026-12-16T09:30:15.123456789Z","expiresAt":"2026-12-16T09:35:15Z","state":{"state":"awaitingElection","evidence":{"modality":"task-consent","acr":"passkey","decidedAt":"2026-12-16T09:31:15.500Z"}},"electBy":"2026-12-16T09:40:15Z"}"#,
    );
    assert_eq!(hold.received_at, at(123_456_789));
    assert_eq!(hold.elect_by, Some(at(0) + Duration::from_mins(10)));
    // A hold with no `electBy` writes none.
    round_trip::<HoldRecord>(
        r#"{"key":{"threadId":"t-2","issuer":"did:key:z6MkAgent"},"payloadDigest":"digest-2","payload":{"access":[{"actions":["read"],"categories":["preferences"],"purposes":[{"code":"https://registry.trustoverip.org/dtg/purpose/task-execution/1","description":"Book travel"}],"type":"https://hcp.example/spec/authorization/context-access"}]},"receivedAt":"2026-12-16T09:30:15Z","expiresAt":"2026-12-16T09:35:15Z","state":{"state":"ended","end":"timedOut"}}"#,
    );
    for delivery in [
        r#"{"state":"pushing","thread":"push-1","grant_id":"urn:uuid:g","first_at":"2026-12-16T09:30:15.000123Z"}"#,
        r#"{"state":"acknowledged","thread":"push-1","grant_id":"urn:uuid:g","at":"2026-12-16T09:30:15.500Z"}"#,
        r#"{"state":"refused","thread":"push-1","at":"2026-12-16T09:30:15Z"}"#,
    ] {
        let fetched: FetchedRequest = round_trip(&format!(
            r#"{{"key":{{"threadId":"t-1","issuer":"did:peer:2.site"}},"requestType":"https://trusttasks.org/hcp/grants/request/0.2","askedBy":"did:key:z6MkAdmin","fetchedAt":"2026-12-16T09:30:15.123456789Z","delivery":{delivery}}}"#
        ));
        assert_eq!(fetched.fetched_at, at(123_456_789));
    }
}

#[test]
fn an_entry_and_its_confirmation_read_and_write_as_chrono_wrote_them() {
    let entry: EntryRecord = round_trip(
        r#"{"id":"urn:uuid:entry","version":2,"write":{"assertion":{"declarationType":"person-declared"},"classification":{"categories":["preferences"]},"content":{"profile":"https://hcp.example/spec/content/text/1.0","value":"Vegetarian"},"record":{"provenance":{"source":"person-input"}},"schema":"https://hcp.example/spec/entry/2.0","subject":{"id":"urn:x:subject"}},"author":{"kind":"person","admin":"did:key:z6MkAdmin"},"createdAt":"2026-12-16T09:30:15.500Z","versionRecordedAt":"2026-12-16T09:30:15.123456789Z","status":"active","confirmations":[{"disposition":"confirmed","confirmedBy":"urn:x:subject","confirmedAt":"2026-12-16T09:30:15.000123Z"}]}"#,
    );
    assert_eq!(entry.created_at, at(500_000_000));
    assert_eq!(entry.recorded_at(), at(123_456_789));
    assert_eq!(entry.confirmations[0].confirmed_at, at(123_000));
    round_trip::<ConfirmationRecord>(
        r#"{"disposition":"rejected","confirmedBy":"urn:x:subject","confirmedAt":"2026-12-16T09:30:15Z","confirmedWith":"did:key:z6MkPhone"}"#,
    );
}

#[test]
fn a_notice_reads_and_writes_as_chrono_wrote_it() {
    for state in [
        r#"{"state":"pending","attempts":2}"#,
        r#"{"state":"delivered","at":"2026-12-16T09:30:15.500Z"}"#,
        r#"{"state":"abandoned","at":"2026-12-17T09:30:15Z"}"#,
    ] {
        let notice: NoticeRecord = round_trip(&format!(
            r#"{{"noticeId":"urn:uuid:n","grantId":"urn:uuid:g","client":"did:key:z6MkAgent","noticeVid":"did:key:z6MkAgent","revokedAt":"2026-12-16T09:30:15.123456789Z","firstAttemptAt":"2026-12-16T09:30:15.000123Z","state":{state},"delivery":{{"attempts":2,"lastAttemptAt":"2026-12-16T09:31:15Z","lastOutcome":"collected"}}}}"#
        ));
        assert_eq!(notice.revoked_at, at(123_456_789));
        assert_eq!(
            notice.delivery.last_attempt_at,
            Some(at(0) + Duration::from_mins(1))
        );
    }
}

#[test]
fn the_management_client_list_and_its_notices_read_and_write_as_chrono_wrote_them() {
    let record: ManagementClientRecord = round_trip(
        r#"{"keys":[{"did":"did:key:z6MkPhone","addedAt":"2026-12-16T09:30:15.500Z","addedBy":"did:key:z6MkLaptop"}],"primary":"did:key:z6MkPhone","person":"did:key:z6MkLaptop","history":[{"did":"did:key:z6MkLaptop","from":"2026-12-16T09:30:15Z","until":"2026-12-16T09:30:15.123456789Z","addedBy":"did:key:z6MkLaptop","removedBy":"did:key:z6MkPhone","compromisedSince":"2026-12-16T09:30:15.000123Z"},{"did":"did:key:z6MkPhone","from":"2026-12-16T09:30:15.500Z","addedBy":"did:key:z6MkLaptop"}],"changedBy":"did:key:z6MkPhone","changedAt":"2026-12-16T09:30:15.123456789Z","request":{"id":"urn:uuid:r"},"pending":[{"did":"did:key:z6MkTablet","requestedBy":"did:key:z6MkPhone","requestedAt":"2026-12-16T09:30:15Z","effectiveAt":"2026-12-18T09:30:15Z","compromised":true,"compromisedSince":"2026-12-16T09:30:15.500Z","heldSince":"2026-12-16T09:30:15.000123Z"}]}"#,
    );
    assert_eq!(record.changed_at, at(123_456_789));
    assert_eq!(record.history[0].until, Some(at(123_456_789)));
    assert_eq!(
        record.pending[0].effective_at,
        at(0) + Duration::from_hours(48)
    );
    let notice: RemovalNoticeDelivery = round_trip(
        r#"{"noticeId":"urn:uuid:n","threadId":"t-n","recipient":"did:key:z6MkPhone","firstAttemptAt":"2026-12-16T09:30:15.500Z","givesUpAt":"2026-12-17T09:30:15.500Z","state":"pending","payload":{"action":"requested"}}"#,
    );
    assert_eq!(
        notice.gives_up_at,
        at(500_000_000) + Duration::from_hours(24)
    );
}

/// A list stored before it named keys (one `did`, `setAt`) still reads.
#[test]
fn a_single_did_management_client_record_still_reads() {
    let record: ManagementClientRecord = serde_json::from_str(
        r#"{"did":"did:key:z6MkLaptop","setBy":"did:key:z6MkLaptop","setAt":"2026-12-16T09:30:15.500Z","request":{}}"#,
    )
    .unwrap();
    assert_eq!(record.changed_at, at(500_000_000));
    assert_eq!(record.keys[0].added_at, at(500_000_000));
}

#[test]
fn the_context_sources_setting_reads_and_writes_as_chrono_wrote_it() {
    let record: ContextSourcesRecord = round_trip(
        r#"{"sources":[{"contextId":"memory","prefixes":[{"prefix":"travel/","category":"preferences"}],"defaultCategory":"preferences"}],"setBy":"did:key:z6MkAdmin","setAt":"2026-12-16T09:30:15.000123Z"}"#,
    );
    assert_eq!(record.set_at, at(123_000));
}

/// An HCP event is what the audit chain hashes and the index keeps: its text
/// must not move by a byte.
#[test]
fn an_hcp_event_and_its_index_row_read_and_write_as_chrono_wrote_them() {
    let event = r#"{"eventId":"00000000-0000-4000-8000-000000000001","at":"2026-12-16T09:30:15.123456789Z","kind":"ContextRead","outcome":"success","grantId":"urn:uuid:g","client":"did:key:z6MkAgent","useUntil":"2026-12-16T10:30:15Z","disclosed":[{"entryId":"urn:uuid:entry","version":1,"useUntil":"2026-12-16T10:30:15Z","categories":["preferences"]}],"share":{"domain":"airline.example","name":"Airline","sharedAt":"2026-12-16T09:30:15.500Z","permitted":true}}"#;
    let read: HcpEvent = round_trip(event);
    assert_eq!(read.at, Some(at(123_456_789)));
    assert_eq!(read.use_until, Some(at(0) + Duration::from_hours(1)));
    assert_eq!(read.disclosed[0].use_until, at(0) + Duration::from_hours(1));
    // An event with no instant writes `"at":null`, as chrono's did.
    round_trip::<HcpEvent>(
        r#"{"eventId":"00000000-0000-4000-8000-000000000002","at":null,"kind":"GrantIssued","outcome":"denied"}"#,
    );
    round_trip::<IndexRow>(&format!(
        r#"{{"actor":"did:key:z6MkAgent","channel":"tsp","event":{event}}}"#
    ));
}
