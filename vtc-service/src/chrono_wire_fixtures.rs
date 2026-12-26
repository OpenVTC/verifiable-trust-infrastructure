//! Records written while this crate kept time with chrono still read, and
//! write back exactly as they were.
//!
//! chrono's serde wrote an instant as RFC 3339 in UTC with `Z` and as many
//! fraction digits as the value needed (none, 3, 6 or 9). Every fixture below
//! is such a record, as stored or answered before the move to `SystemTime`,
//! with timestamps at each of those precisions: each must deserialize and
//! serialize to the same JSON, every timestamp byte for byte.

use serde::Serialize;
use serde::de::DeserializeOwned;
use serde_json::Value;

/// `fixture` reads as `T` and writes back as the same JSON.
fn round_trips<T: Serialize + DeserializeOwned>(fixture: &str) {
    let before: Value = serde_json::from_str(fixture).expect("the fixture is JSON");
    let record: T = serde_json::from_value(before.clone()).expect("a chrono-written record reads");
    let after = serde_json::to_value(&record).expect("the record writes");
    assert_eq!(
        after, before,
        "the record does not write back as chrono wrote it"
    );
}

#[test]
fn a_member_record_round_trips() {
    round_trips::<crate::members::Member>(
        r#"{"did":"did:key:z6MkMember","joinedAt":"2026-03-01T10:00:00.123456789Z",
            "statusListIndex":7,"publishConsent":true,"departurePreference":"tombstone",
            "currentVmcId":"urn:uuid:vmc","currentRoleVacId":null,"extensions":{},
            "removedAt":null,"personhood":true,"personhoodAssertedAt":"2026-03-02T11:30:00Z",
            "reciprocalVcId":null,"acceptedAt":"2026-03-01T10:00:01.500Z",
            "joinedViaInvitation":false,"memberVmcId":null,
            "memberVmcReceivedAt":"2026-03-01T10:00:02.250Z","memberVmcBound":false}"#,
    );
}

#[test]
fn an_endorsement_row_round_trips() {
    round_trips::<crate::endorsements::Endorsement>(
        r#"{"id":"6f1c2b0e-8d7a-4c1e-9a55-0d3b2f1e4a77","endorsementType":"vetted",
            "issuerDid":"did:webvh:vtc","subjectDid":"did:key:zCarol","claim":{"role":"vetter"},
            "statusListIndex":3,"credentialId":"urn:uuid:c","createdAt":"2026-01-05T08:09:10.123Z",
            "revokedAt":null,"validUntil":"2027-01-05T08:09:10Z"}"#,
    );
}

#[test]
fn an_approver_round_trips() {
    round_trips::<crate::acl::approver::ApproverRecord>(
        r#"{"approverDid":"did:key:zApprover","subject":"did:key:zAdmin","label":"phone",
            "enrolledAt":"2026-04-01T00:00:00Z","enrolledVia":"invite","anchor":"invite:abc",
            "lastUsedAt":"2026-04-02T12:34:56.789012Z","revokedAt":"2026-05-01T00:00:00.100Z",
            "revokedBy":"did:key:zOther"}"#,
    );
}

#[test]
fn a_resource_grant_round_trips() {
    round_trips::<crate::acl::resource_grant::ResourceGrant>(
        r#"{"capability":"vtc.groups.manage","resource":"group:grp_eng",
            "delegatedBy":"did:key:zAdmin","grantedAt":"2026-10-01T00:00:00Z",
            "expiresAt":"2026-11-01T00:00:00.000001Z","subjectWasMember":true,
            "granterWasMember":true}"#,
    );
}

#[test]
fn a_group_and_a_membership_round_trip() {
    round_trips::<crate::groups::Group>(
        r#"{"groupId":"grp_eng","groupDid":"did:webvh:grp","signingKeyId":"k","name":"Engineering",
            "kind":"static","joinPolicy":"closed","visibility":"members","showMembers":"members",
            "issuesCredentials":true,"authority":{"credentialId":"urn:uuid:a",
            "validUntil":"2027-02-03T04:05:06.007Z","statusListIndex":9},
            "createdAt":"2026-02-03T04:05:06Z","updatedAt":"2026-02-03T04:05:06.123456Z"}"#,
    );
    round_trips::<crate::groups::Membership>(
        r#"{"groupId":"grp_eng","entryId":"dir_x","source":"added",
            "since":"2026-02-03T04:05:06.999999999Z","state":"active","credentialId":"urn:uuid:m",
            "credentialValidUntil":"2026-08-03T04:05:06Z"}"#,
    );
}

#[test]
fn an_administrators_note_round_trips_with_its_follow_up_date() {
    round_trips::<crate::directory::notes::Note>(
        r#"{"noteId":"note_1","entryId":"dir_x","author":"did:key:zAdmin",
            "createdAt":"2026-06-07T08:09:10.110Z","text":"Call back","followUp":"2026-07-01"}"#,
    );
}

#[test]
fn a_badge_and_an_award_round_trip() {
    round_trips::<crate::badges::Badge>(
        r#"{"badgeId":"bdg_1","kind":"community","name":"Helper","description":"Helps",
            "image":{"digest":"sha256:00"},"repeatable":false,"requestable":false,"listed":true,
            "shareableOutside":true,"groupId":"grp_bdg","state":"retired",
            "createdAt":"2026-01-01T00:00:00Z","updatedAt":"2026-01-02T00:00:00.500Z",
            "retiredAt":"2026-01-03T00:00:00.000000005Z"}"#,
    );
    round_trips::<crate::badges::Award>(
        r#"{"awardId":"awd_1","badgeId":"bdg_1","entryId":"dir_x","givenBy":"dir_y",
            "state":"accepted","offeredAt":"2026-01-04T00:00:00Z",
            "decidedAt":"2026-01-05T06:07:08.090Z","expiresAt":"2026-02-04T00:00:00Z"}"#,
    );
}

#[test]
fn bookings_round_trip() {
    round_trips::<crate::resources::Booking>(
        r#"{"bookingId":"rbk_1","resourceId":"res_1","start":"2026-09-01T09:00:00Z",
            "end":"2026-09-01T10:30:00Z","eventId":"evt_1","tier":"members","status":"confirmed",
            "bookerId":"dir_x","createdAt":"2026-08-01T12:00:00.123Z",
            "updatedAt":"2026-08-01T12:00:00.123456Z"}"#,
    );
    round_trips::<crate::booking::Booking>(
        r#"{"bookingId":"bkg_1","pageId":"bkp_1","meetingTypeId":"mt_1","eventId":"evt_2",
            "tier":"known","bookerId":"did:key:zKnown","bookerDid":"did:key:zKnown",
            "createdAt":"2026-08-02T00:00:00Z","updatedAt":"2026-08-02T00:00:00.000000001Z"}"#,
    );
}

#[test]
fn an_event_registration_round_trips() {
    round_trips::<crate::community_events::Registration>(
        r#"{"registrationId":"reg_1","eventId":"evt_1","entryId":"dir_x","status":"waitlisted",
            "guests":1,"waitlistedAt":"2026-11-01T18:00:00.250Z","roster":"hidden",
            "eventSequence":2,"createdAt":"2026-10-31T18:00:00Z",
            "updatedAt":"2026-11-01T18:00:00.250Z"}"#,
    );
}

#[test]
fn a_console_key_delegation_round_trips() {
    round_trips::<crate::acl::console_key::ConsoleKeyDelegation>(
        r#"{"consoleDid":"did:key:zConsole","adminDid":"did:key:zAdmin","scope":"console",
            "label":"laptop","createdAt":"2026-12-01T00:00:00Z",
            "expiresAt":"2026-12-31T00:00:00.123Z","lastUsedAt":"2026-12-02T03:04:05.678901Z"}"#,
    );
}
