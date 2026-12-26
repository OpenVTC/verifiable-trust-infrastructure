//! OpenAPI schemas for published Trust Task types a service serves over REST
//! (feature `openapi`).
//!
//! A generated type is foreign to every crate that serves it, so `ToSchema`
//! cannot be derived on it — and a local struct describing it would be exactly
//! the hand-written copy the generated types exist to remove. The schema comes
//! from the specification instead. Each type below wraps one generated type
//! transparently — the JSON on the wire is the generated type's own — and
//! documents it by rendering the JSON Schema that type embeds as OpenAPI
//! components.
//!
//! A handler takes and returns `Json<Wrapper>`, and its `#[utoipa::path]` names
//! the wrapper as the body, so the document describes what the specification
//! publishes rather than what someone transcribed from it. A field of a local
//! admin type can point at one with `#[schema(value_type = …)]`.
//!
//! ## Component names
//!
//! The task's slug and version, then the definition:
//! `VtcVettingVettersListV0_1Payload`, `VtcVettingVettersListV0_1ListedVetter`.
//!
//! A wrapper outlives the version it documents: removing one is a breaking change to this
//! crate, so a superseded version's wrapper stays (its generated type deprecated) until a
//! breaking release drops it, and a service lists the current one.
//! Two specifications that each define a `VetterEvent` cannot collide, and a
//! reader can tell which specification a component came from.
//!
//! ## What the rendering carries
//!
//! Structure and bounds: types, members, `required`, `additionalProperties`,
//! `oneOf`/`anyOf`/`allOf`, `enum`/`const`, `format`, patterns, lengths, item
//! counts and numeric ranges. JSON Schema keywords utoipa's model has no field
//! for — `dependentSchemas`, `dependentRequired`, `not`, `propertyNames` — are
//! not rendered; a service enforces them at runtime through
//! [`crate::protocols::vetting::CheckShape`].
//!
//! ## Exposing another type
//!
//! Add a line to the [`spec_types!`] table: the wrapper's name, the generated
//! type, and — for a type that is a `$defs` entry of another type's schema rather
//! than a payload or response itself — the carrier and the definition's name.

// Superseded versions' wrappers are kept (see above); their types are deprecated.
#![allow(deprecated)]
use std::borrow::Cow;
use std::ops::{Deref, DerefMut};

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use utoipa::openapi::schema::{
    AdditionalProperties, AllOfBuilder, AnyOfBuilder, ArrayBuilder, ObjectBuilder, OneOfBuilder,
    Schema, SchemaFormat, SchemaType, Type,
};
use utoipa::openapi::{Ref, RefOr};

use crate::protocols::vetting::vetters;
use vti_specs::credential_exchange;
use vti_specs::did_management::did::register;
use vti_specs::git_ns::view as git_ns_view;
use vti_specs::vtc::badges;
use vti_specs::vtc::boards;
use vti_specs::vtc::booking;
use vti_specs::vtc::config;
use vti_specs::vtc::directory;
use vti_specs::vtc::endorsement_types;
use vti_specs::vtc::events;
use vti_specs::vtc::groups;
use vti_specs::vtc::invitations::deliver as invitation_deliver;
use vti_specs::vtc::join_requests::manifest;
use vti_specs::vtc::members::credentials as member_credentials;
use vti_specs::vtc::networks;
use vti_specs::vtc::registry::{records, sync_jobs};
use vti_specs::vtc::resources;
use vti_specs::vtc::rooms::{
    community as rooms_community, get as rooms_get, limits::set as rooms_limits_set,
    storage::assign as rooms_storage_assign, storage::migrate as rooms_storage_migrate,
    usage as rooms_usage,
};
use vti_specs::vtc::schemas::accepts;
use vti_specs::vtc::storage::configs as storage_configs;
use vti_specs::vtc::storage::credentials::recipient as storage_credentials_recipient;
use vti_specs::vtc::storage::credentials::set as storage_credentials_set;

/// Transparent wrappers documenting generated types, one per line.
macro_rules! spec_types {
    ($(
        $(#[$doc:meta])*
        $name:ident($ty:ty) $(in $carrier:ty as $definition:literal)?;
    )+) => {
        $(
            $(#[$doc])*
            #[derive(Debug, Clone, Serialize, Deserialize)]
            #[serde(transparent)]
            pub struct $name(pub $ty);

            impl $name {
                /// The wrapped value.
                pub fn into_inner(self) -> $ty {
                    self.0
                }
            }

            impl From<$ty> for $name {
                fn from(value: $ty) -> Self {
                    Self(value)
                }
            }

            impl Deref for $name {
                type Target = $ty;
                fn deref(&self) -> &$ty {
                    &self.0
                }
            }

            impl DerefMut for $name {
                fn deref_mut(&mut self) -> &mut $ty {
                    &mut self.0
                }
            }

            impl utoipa::PartialSchema for $name {
                fn schema() -> RefOr<Schema> {
                    spec_types!(@rendered $ty $(, $carrier, $definition)?).schema
                }
            }

            impl utoipa::ToSchema for $name {
                fn name() -> Cow<'static, str> {
                    Cow::Owned(spec_types!(@rendered $ty $(, $carrier, $definition)?).name)
                }

                fn schemas(schemas: &mut Vec<(String, RefOr<Schema>)>) {
                    schemas.extend(
                        spec_types!(@rendered $ty $(, $carrier, $definition)?).definitions,
                    );
                }
            }
        )+
    };
    (@rendered $ty:ty) => {
        rendered::<$ty>(None)
    };
    (@rendered $ty:ty, $carrier:ty, $definition:literal) => {
        rendered::<$carrier>(Some($definition))
    };
}

spec_types! {
    /// `vtc/invitations/deliver/0.1` payload.
    InvitationDeliver01Payload(invitation_deliver::v0_1::Payload);
    /// `vtc/invitations/deliver/0.1#response`.
    InvitationDeliver01Response(invitation_deliver::v0_1::Response);
    /// `credential-exchange/request/0.1` payload — also the body of a VTC's
    /// `POST /v1/credential-exchange/request`, which redeems an offer over HTTPS.
    CredentialRequest01Payload(credential_exchange::request::v0_1::Payload);
    /// `credential-exchange/issue/0.1` payload — the answer to a request, returned
    /// as the HTTPS response where a messaging binding would send it on-thread.
    CredentialIssue01Payload(credential_exchange::issue::v0_1::Payload);
    /// `did-management/did/register/0.1` payload — also the body of a VTC's
    /// `POST /v1/admin/did/register`, which installs its own self-hosted log.
    DidRegister01Payload(register::v0_1::Payload);
    /// `did-management/did/register/0.1#response`.
    DidRegister01Response(register::v0_1::Response);
    /// `vtc/vetting/vetters/grant/0.1` payload.
    VetterGrant01Payload(vetters::grant::v0_1::Payload);
    /// `vtc/vetting/vetters/grant/0.1#response`.
    VetterGrant01Response(vetters::grant::v0_1::Response);
    /// `vtc/vetting/vetters/list/0.1` payload.
    VetterList01Payload(vetters::list::v0_1::Payload);
    /// `vtc/vetting/vetters/list/0.1#response`.
    VetterList01Response(vetters::list::v0_1::Response);
    /// `vtc/vetting/vetters/show/0.1` payload.
    VetterShow01Payload(vetters::show::v0_1::Payload);
    /// `vtc/vetting/vetters/show/0.1#response`.
    VetterShow01Response(vetters::show::v0_1::Response);
    /// `vtc/vetting/vetters/resend/0.2#response`.
    VetterResend02Response(vetters::resend::v0_2::Response);
    /// `vtc/endorsement-types/register/0.1` payload.
    EndorsementTypeRegister01Payload(endorsement_types::register::v0_1::Payload);
    /// `vtc/endorsement-types/delete/0.1#response`.
    EndorsementTypeDelete01Response(endorsement_types::delete::v0_1::Response);
    /// `vtc/vetting/vetters/profile/0.1`'s `VettingMethod`.
    VetterProfile01VettingMethod(vetters::profile::v0_1::VettingMethod)
        in vetters::profile::v0_1::Payload as "VettingMethod";
    /// `vtc/join-requests/manifest/0.4#response` — the criteria, and the
    /// directory's disclosure statement.
    JoinManifest04Response(manifest::v0_4::Response);
    /// `vtc/schemas/accepts/register/0.2` payload — one join criterion as an
    /// administrator states it.
    AcceptsRegister02Payload(accepts::register::v0_2::Payload);
    /// `vtc/schemas/accepts/list/0.2#response` — the criteria as stored.
    AcceptsList02Response(accepts::list::v0_2::Response);
    /// `vtc/join-requests/manifest/0.4`'s `VettingRequirements`.
    JoinManifest04VettingRequirements(manifest::v0_4::VettingRequirements)
        in manifest::v0_4::Response as "VettingRequirements";
    /// `vtc/join-requests/manifest/0.4`'s `CommunityBranding` — also the body of a
    /// VTC's `GET`/`PUT /v1/community/branding`.
    JoinManifest04CommunityBranding(manifest::v0_4::CommunityBranding)
        in manifest::v0_4::Response as "CommunityBranding";
    /// One entry of `vtc/join-requests/manifest/0.4`'s `requestedAttributes` —
    /// also the item of a VTC's `GET`/`PUT /v1/community/requested-attributes`.
    /// Declared inline in the specification, so rendered from its pointer.
    JoinManifest04RequestedAttribute(manifest::v0_4::ResponseRequestedAttributesItem)
        in manifest::v0_4::Response
        as "RequestedAttribute@/$defs/Response/properties/requestedAttributes/items";
    /// `vtc/registry/sync-jobs/list/0.2` payload.
    RegistrySyncJobsList02Payload(sync_jobs::list::v0_2::Payload);
    /// `vtc/registry/sync-jobs/list/0.2#response`.
    RegistrySyncJobsList02Response(sync_jobs::list::v0_2::Response);
    /// `vtc/registry/sync-jobs/retry/0.2` payload: exactly one of `jobId`,
    /// `allFailed` or `allWaiting`; a pending job waiting out its backoff is
    /// eligible, a held one never.
    RegistrySyncJobsRetry02Payload(sync_jobs::retry::v0_2::Payload);
    /// `vtc/registry/sync-jobs/retry/0.2#response`.
    RegistrySyncJobsRetry02Response(sync_jobs::retry::v0_2::Response);
    /// `vtc/registry/sync-jobs/discard/0.1` payload.
    RegistrySyncJobsDiscard01Payload(sync_jobs::discard::v0_1::Payload);
    /// `vtc/registry/sync-jobs/discard/0.1#response`.
    RegistrySyncJobsDiscard01Response(sync_jobs::discard::v0_1::Response);
    /// `vtc/registry/records/list/0.2` payload.
    RegistryRecordsList02Payload(records::list::v0_2::Payload);
    /// `vtc/registry/records/list/0.2#response`.
    RegistryRecordsList02Response(records::list::v0_2::Response);
    /// `vtc/members/credentials/0.1#response` — the membership pair's bodies
    /// for one member, plus whether the acknowledgement is bound to the grant.
    MemberCredentials01Response(member_credentials::v0_1::Response);
    /// `vtc/rooms/get/0.3#response` — one hosted room's host record (instants as
    /// RFC 3339 strings), storage placement, limits and usage, with the room's
    /// migration as `vtc/rooms/storage/migrate/0.3` reports it.
    RoomsGet03Response(rooms_get::v0_3::Response);
    /// `vtc/rooms/usage/0.1` payload — grouping, filter, sort and page.
    RoomsUsage01Payload(rooms_usage::v0_1::Payload);
    /// `vtc/rooms/usage/0.1#response` — one page of usage rows.
    RoomsUsage01Response(rooms_usage::v0_1::Response);
    /// `vtc/rooms/limits/set/0.1` payload — an override, or the clearing of one.
    RoomsLimitsSet01Payload(rooms_limits_set::v0_1::Payload);
    /// `vtc/rooms/limits/set/0.1#response` — the limits after the change.
    RoomsLimitsSet01Response(rooms_limits_set::v0_1::Response);
    /// `vtc/rooms/storage/assign/0.2` payload — point a room at another config.
    RoomsStorageAssign02Payload(rooms_storage_assign::v0_2::Payload);
    /// `vtc/rooms/storage/assign/0.2#response`.
    RoomsStorageAssign02Response(rooms_storage_assign::v0_2::Response);
    /// `vtc/rooms/storage/migrate/0.3` payload — move a room's existing files onto its
    /// assigned config.
    RoomsStorageMigrate03Payload(rooms_storage_migrate::v0_3::Payload);
    /// `vtc/rooms/storage/migrate/0.3#response` — the migration, its progress, and
    /// why and until when it is paused or waiting.
    RoomsStorageMigrate03Response(rooms_storage_migrate::v0_3::Response);
    /// `vtc/rooms/community/create/0.4` payload — a room the community itself
    /// owns: its label, description, tags, tier, retention and the reason recorded
    /// with it.
    RoomsCommunityCreate04Payload(rooms_community::create::v0_4::Payload);
    /// `vtc/rooms/community/create/0.4#response` — the room as the community owns
    /// it, with its details, and whether its profile was written (`roomProfile`).
    RoomsCommunityCreate04Response(rooms_community::create::v0_4::Response);
    /// `vtc/rooms/community/create/0.5` payload — as 0.4, and the room's signal delay
    /// (`randomised` when absent).
    RoomsCommunityCreate05Payload(rooms_community::create::v0_5::Payload);
    /// `vtc/rooms/community/create/0.5#response` — as 0.4, and the signal delay the room
    /// was created with.
    RoomsCommunityCreate05Response(rooms_community::create::v0_5::Response);
    /// `vtc/rooms/community/create/0.6` payload — as 0.5, and the record members the
    /// room's profile is to list (none when absent).
    RoomsCommunityCreate06Payload(rooms_community::create::v0_6::Payload);
    /// `vtc/rooms/community/create/0.6#response` — as 0.5, and the record members
    /// requested, when any were.
    RoomsCommunityCreate06Response(rooms_community::create::v0_6::Response);
    /// `vtc/rooms/community/list/0.4` payload — a page, optionally only the rooms
    /// carrying one tag, or in the given states.
    RoomsCommunityList04Payload(rooms_community::list::v0_4::Payload);
    /// `vtc/rooms/community/list/0.4#response` — one page of the rooms the
    /// community owns, with their details and their state (`status`).
    RoomsCommunityList04Response(rooms_community::list::v0_4::Response);
    /// `vtc/rooms/community/get/0.4#response` — one room the community owns, with
    /// its details and its state (`status`).
    RoomsCommunityGet04Response(rooms_community::get::v0_4::Response);
    /// `vtc/rooms/community/get/0.5#response` — as 0.4, and the room's signal delay.
    RoomsCommunityGet05Response(rooms_community::get::v0_5::Response);
    /// `vtc/rooms/community/get/0.6#response` — as 0.5, and the record members the room's
    /// profile listed at the community's last write.
    RoomsCommunityGet06Response(rooms_community::get::v0_6::Response);
    /// `vtc/rooms/community/archive/0.1` payload — archive a room read-only or with
    /// no access, and why.
    RoomsCommunityArchive01Payload(rooms_community::archive::v0_1::Payload);
    /// `vtc/rooms/community/archive/0.1#response` — the room, whether it changed, the
    /// offers withdrawn, and the revocation list in force where credentials were withdrawn.
    RoomsCommunityArchive01Response(rooms_community::archive::v0_1::Response);
    /// `vtc/rooms/community/unarchive/0.1` payload.
    RoomsCommunityUnarchive01Payload(rooms_community::unarchive::v0_1::Payload);
    /// `vtc/rooms/community/unarchive/0.1#response` — the room, and whether it changed.
    RoomsCommunityUnarchive01Response(rooms_community::unarchive::v0_1::Response);
    /// `vtc/rooms/community/remove/0.1` payload — remove an archived room after a grace
    /// period, or at once.
    RoomsCommunityRemove01Payload(rooms_community::remove::v0_1::Payload);
    /// `vtc/rooms/community/remove/0.1#response` — the room, scheduled for removal or
    /// being purged.
    RoomsCommunityRemove01Response(rooms_community::remove::v0_1::Response);
    /// `vtc/rooms/community/removal/cancel/0.1` payload.
    RoomsCommunityRemovalCancel01Payload(rooms_community::removal::cancel::v0_1::Payload);
    /// `vtc/rooms/community/removal/cancel/0.1#response` — the room, archived with no
    /// access again.
    RoomsCommunityRemovalCancel01Response(rooms_community::removal::cancel::v0_1::Response);
    /// `vtc/rooms/community/list/0.5` payload — as 0.4.
    RoomsCommunityList05Payload(rooms_community::list::v0_5::Payload);
    /// `vtc/rooms/community/list/0.5#response` — as 0.4, each room's `status` carrying
    /// the removal it is under and its retirement (VTI-APV-025).
    RoomsCommunityList05Response(rooms_community::list::v0_5::Response);
    /// `vtc/rooms/community/get/0.7#response` — as 0.6, the room's `status` carrying the
    /// removal it is under and its retirement.
    RoomsCommunityGet07Response(rooms_community::get::v0_7::Response);
    /// `vtc/rooms/community/remove/0.2` payload — remove an archived room no sooner than
    /// the community's stated minimum, or ask for it sooner (an expedited removal).
    RoomsCommunityRemove02Payload(rooms_community::remove::v0_2::Payload);
    /// `vtc/rooms/community/remove/0.2#response` — the room, with the removal it is under.
    RoomsCommunityRemove02Response(rooms_community::remove::v0_2::Response);
    /// `vtc/rooms/community/removal/cancel/0.2` payload.
    RoomsCommunityRemovalCancel02Payload(rooms_community::removal::cancel::v0_2::Payload);
    /// `vtc/rooms/community/removal/cancel/0.2#response` — the room, archived with no
    /// access again.
    RoomsCommunityRemovalCancel02Response(rooms_community::removal::cancel::v0_2::Response);
    /// `vtc/rooms/community/removal/settings/show/0.1#response` — the community's
    /// room-removal settings: the minimum, the default and a pending lowering.
    RoomsCommunityRemovalSettingsShow01Response(
        rooms_community::removal::settings::show::v0_1::Response
    );
    /// `vtc/rooms/community/removal/settings/update/0.1` payload.
    RoomsCommunityRemovalSettingsUpdate01Payload(
        rooms_community::removal::settings::update::v0_1::Payload
    );
    /// `vtc/rooms/community/removal/settings/update/0.1#response` — the settings as they
    /// now stand.
    RoomsCommunityRemovalSettingsUpdate01Response(
        rooms_community::removal::settings::update::v0_1::Response
    );
    /// `vtc/rooms/community/update/0.3` payload — a room's new label, description
    /// or tags, and the reason recorded with them; a new label or description is
    /// also written into the room as its profile.
    RoomsCommunityUpdate03Payload(rooms_community::update::v0_3::Payload);
    /// `vtc/rooms/community/update/0.3#response` — the room, whether the request
    /// changed it, and its profile's state (`roomProfile`).
    RoomsCommunityUpdate03Response(rooms_community::update::v0_3::Response);
    /// `vtc/rooms/community/update/0.4` payload — as 0.3, and the room's signal delay.
    RoomsCommunityUpdate04Payload(rooms_community::update::v0_4::Payload);
    /// `vtc/rooms/community/update/0.4#response` — as 0.3, and the room's signal delay
    /// as it now stands.
    RoomsCommunityUpdate04Response(rooms_community::update::v0_4::Response);
    /// `vtc/rooms/community/update/0.5` payload — as 0.4, and the record members the
    /// room's profile is to list (`recordMembers`, or `removeRecordMembers`).
    RoomsCommunityUpdate05Payload(rooms_community::update::v0_5::Payload);
    /// `vtc/rooms/community/update/0.5#response` — as 0.4.
    RoomsCommunityUpdate05Response(rooms_community::update::v0_5::Response);
    /// `vtc/rooms/community/members/add/0.2` payload — admit an active member
    /// with actions, an expiry and a reason.
    RoomsCommunityMembersAdd02Payload(rooms_community::members::add::v0_2::Payload);
    /// `vtc/rooms/community/members/add/0.2#response` — the member's record.
    RoomsCommunityMembersAdd02Response(rooms_community::members::add::v0_2::Response);
    /// `vtc/rooms/community/members/remove/0.2` payload.
    RoomsCommunityMembersRemove02Payload(rooms_community::members::remove::v0_2::Payload);
    /// `vtc/rooms/community/members/remove/0.2#response` — the member's record; on
    /// `open` and `attributed` rooms the revocation list in force at the room's host and
    /// the withdrawal's time; on a sealed tier the first epoch sealed without them.
    RoomsCommunityMembersRemove02Response(rooms_community::members::remove::v0_2::Response);
    /// `vtc/directory/fields/list/0.1` payload.
    DirectoryFieldsList01Payload(directory::fields::list::v0_1::Payload);
    /// `vtc/directory/fields/list/0.1#response` — the schema and the listing default.
    DirectoryFieldsList01Response(directory::fields::list::v0_1::Response);
    /// `vtc/directory/fields/define/0.1` payload — a new community field.
    DirectoryFieldsDefine01Payload(directory::fields::define::v0_1::Payload);
    /// `vtc/directory/fields/define/0.1#response`.
    DirectoryFieldsDefine01Response(directory::fields::define::v0_1::Response);
    /// `vtc/directory/fields/update/0.1` payload — the members of a field to change.
    DirectoryFieldsUpdate01Payload(directory::fields::update::v0_1::Payload);
    /// `vtc/directory/fields/update/0.1#response`.
    DirectoryFieldsUpdate01Response(directory::fields::update::v0_1::Response);
    /// `vtc/directory/fields/retire/0.1` payload.
    DirectoryFieldsRetire01Payload(directory::fields::retire::v0_1::Payload);
    /// `vtc/directory/fields/retire/0.1#response` — the field, with its purge date.
    DirectoryFieldsRetire01Response(directory::fields::retire::v0_1::Response);
    /// `vtc/directory/card/assert/0.1` payload — administrator-asserted values.
    DirectoryCardAssert01Payload(directory::card::assert::v0_1::Payload);
    /// `vtc/directory/card/assert/0.1#response` — which fields were written.
    DirectoryCardAssert01Response(directory::card::assert::v0_1::Response);
    /// `vtc/directory/entries/list/0.2` payload — browse, search and filter.
    DirectoryEntriesList02Payload(directory::entries::list::v0_2::Payload);
    /// `vtc/directory/entries/list/0.2#response` — one page of projected entries and facets.
    DirectoryEntriesList02Response(directory::entries::list::v0_2::Response);
    /// `vtc/directory/entries/show/0.1` payload — by entry or, for administrators, by DID.
    DirectoryEntriesShow01Payload(directory::entries::show::v0_1::Payload);
    /// `vtc/directory/entries/show/0.1#response` — one projected entry.
    DirectoryEntriesShow01Response(directory::entries::show::v0_1::Response);
    /// `vtc/directory/query/0.1` payload — one member, addressed by DID.
    DirectoryQuery01Payload(directory::query::v0_1::Payload);
    /// `vtc/directory/query/0.1#response` — that member's projection, when they show
    /// their DID to the caller.
    DirectoryQuery01Response(directory::query::v0_1::Response);
    /// `vtc/directory/query/0.2` payload — one member, addressed by DID.
    DirectoryQuery02Payload(directory::query::v0_2::Payload);
    /// `vtc/directory/query/0.2#response` — as 0.1, and the member's directory entry.
    DirectoryQuery02Response(directory::query::v0_2::Response);
    /// `vtc/directory/card/show/0.1` payload.
    DirectoryCardShow01Payload(directory::card::show::v0_1::Payload);
    /// `vtc/directory/card/show/0.1#response` — the member's own card, whole.
    DirectoryCardShow01Response(directory::card::show::v0_1::Response);
    /// `vtc/directory/card/update/0.1` payload — the member's values, visibilities and discoverability.
    DirectoryCardUpdate01Payload(directory::card::update::v0_1::Payload);
    /// `vtc/directory/card/update/0.1#response` — the card as it now stands.
    DirectoryCardUpdate01Response(directory::card::update::v0_1::Response);
    /// `vtc/directory/disclosure/0.1` payload.
    DirectoryDisclosure01Payload(directory::disclosure::v0_1::Payload);
    /// `vtc/directory/disclosure/0.1#response` — what the directory would
    /// disclose about a member, and to whom.
    DirectoryDisclosure01Response(directory::disclosure::v0_1::Response);
    /// `vtc/directory/images/upload/0.1` payload — one picture, base64url.
    DirectoryImagesUpload01Payload(directory::images::upload::v0_1::Payload);
    /// `vtc/directory/images/upload/0.1#response` — the stored picture's reference.
    DirectoryImagesUpload01Response(directory::images::upload::v0_1::Response);
    /// `vtc/directory/images/get/0.1` payload — an entry and its picture field.
    DirectoryImagesGet01Payload(directory::images::get::v0_1::Payload);
    /// `vtc/directory/images/get/0.1#response` — the picture, where the projection shows it.
    DirectoryImagesGet01Response(directory::images::get::v0_1::Response);
    /// `vtc/directory/card/publish/0.1` payload — the member's signed external card.
    DirectoryCardPublish01Payload(directory::card::publish::v0_1::Payload);
    /// `vtc/directory/card/publish/0.1#response` — where the external card stands.
    DirectoryCardPublish01Response(directory::card::publish::v0_1::Response);
    /// `vtc/directory/card/public/0.1` payload — an entry, and the card expected.
    DirectoryCardPublic01Payload(directory::card::public::v0_1::Payload);
    /// `vtc/directory/card/public/0.1#response` — the card exactly as its member signed it.
    DirectoryCardPublic01Response(directory::card::public::v0_1::Response);
    /// `vtc/networks/list/0.2` payload — which memberships to list.
    NetworksList02Payload(networks::list::v0_2::Payload);
    /// `vtc/networks/list/0.2#response` — the community's network memberships.
    NetworksList02Response(networks::list::v0_2::Response);
    /// `vtc/networks/show/0.2` payload — one membership, by network DID.
    NetworksShow02Payload(networks::show::v0_2::Payload);
    /// `vtc/networks/show/0.2#response` — the membership and its credentials.
    NetworksShow02Response(networks::show::v0_2::Response);
    /// `vtc/networks/preview/0.1` payload — the network to read before joining.
    NetworksPreview01Payload(networks::preview::v0_1::Payload);
    /// `vtc/networks/preview/0.1#response` — the network, and where the community stands.
    NetworksPreview01Response(networks::preview::v0_1::Response);
    /// `vtc/networks/join/0.2` payload — accept a network's listing.
    NetworksJoin02Payload(networks::join::v0_2::Payload);
    /// `vtc/networks/join/0.2#response` — the membership as it now stands.
    NetworksJoin02Response(networks::join::v0_2::Response);
    /// `vtc/networks/leave/0.2` payload — depart a network.
    NetworksLeave02Payload(networks::leave::v0_2::Payload);
    /// `vtc/networks/leave/0.2#response` — the membership as it now stands.
    NetworksLeave02Response(networks::leave::v0_2::Response);
    /// `vtc/networks/repudiate/0.2` payload — reject a network's listing.
    NetworksRepudiate02Payload(networks::repudiate::v0_2::Payload);
    /// `vtc/networks/repudiate/0.2#response` — the membership as it now stands.
    NetworksRepudiate02Response(networks::repudiate::v0_2::Response);
    /// `vtc/groups/create/0.1` payload — a new static group.
    GroupsCreate01Payload(groups::create::v0_1::Payload);
    /// `vtc/groups/create/0.1#response` — the group as stored.
    GroupsCreate01Response(groups::create::v0_1::Response);
    /// `vtc/groups/update/0.1` payload — a group's settings.
    GroupsUpdate01Payload(groups::update::v0_1::Payload);
    /// `vtc/groups/update/0.1#response` — the group as it now stands.
    GroupsUpdate01Response(groups::update::v0_1::Response);
    /// `vtc/groups/delete/0.1` payload — the group to delete, and why.
    GroupsDelete01Payload(groups::delete::v0_1::Payload);
    /// `vtc/groups/delete/0.1#response` — whether the group is gone.
    GroupsDelete01Response(groups::delete::v0_1::Response);
    /// `vtc/groups/list/0.2` payload — which groups to list.
    GroupsList02Payload(groups::list::v0_2::Payload);
    /// `vtc/groups/list/0.2#response` — the groups the caller may see.
    GroupsList02Response(groups::list::v0_2::Response);
    /// `vtc/groups/show/0.1` payload — one group.
    GroupsShow01Payload(groups::show::v0_1::Payload);
    /// `vtc/groups/show/0.1#response` — the group as the caller may see it.
    GroupsShow01Response(groups::show::v0_1::Response);
    /// `vtc/groups/members/add/0.1` payload — adding a member.
    GroupsMembersAdd01Payload(groups::members::add::v0_1::Payload);
    /// `vtc/groups/members/add/0.1#response` — the membership, and the credential offered.
    GroupsMembersAdd01Response(groups::members::add::v0_1::Response);
    /// `vtc/groups/members/remove/0.1` payload — removing a member.
    GroupsMembersRemove01Payload(groups::members::remove::v0_1::Payload);
    /// `vtc/groups/members/remove/0.1#response` — the membership ended.
    GroupsMembersRemove01Response(groups::members::remove::v0_1::Response);
    /// `vtc/groups/members/list/0.2` payload — one group's members.
    GroupsMembersList02Payload(groups::members::list::v0_2::Payload);
    /// `vtc/groups/members/list/0.2#response` — the members the caller may see.
    GroupsMembersList02Response(groups::members::list::v0_2::Response);
    /// `vtc/groups/join/0.1` payload — joining or asking to.
    GroupsJoin01Payload(groups::join::v0_1::Payload);
    /// `vtc/groups/join/0.1#response` — what came of it.
    GroupsJoin01Response(groups::join::v0_1::Response);
    /// `vtc/groups/leave/0.1` payload — leaving, or withdrawing a request.
    GroupsLeave01Payload(groups::leave::v0_1::Payload);
    /// `vtc/groups/leave/0.1#response` — what came of it.
    GroupsLeave01Response(groups::leave::v0_1::Response);
    /// `vtc/boards/create/0.1` payload — creating a board.
    BoardsCreate01Payload(boards::create::v0_1::Payload);
    /// `vtc/boards/create/0.1#response` — the board as created.
    BoardsCreate01Response(boards::create::v0_1::Response);
    /// `vtc/boards/update/0.1` payload — changing, closing or archiving a board.
    BoardsUpdate01Payload(boards::update::v0_1::Payload);
    /// `vtc/boards/update/0.1#response` — the board as changed.
    BoardsUpdate01Response(boards::update::v0_1::Response);
    /// `vtc/boards/delete/0.1` payload — the closed board to delete, and why.
    BoardsDelete01Payload(boards::delete::v0_1::Payload);
    /// `vtc/boards/delete/0.1#response` — what was removed, and when the tombstones go.
    BoardsDelete01Response(boards::delete::v0_1::Response);
    /// `vtc/boards/facilitators/add/0.1` payload — appointing a board's facilitator.
    BoardsFacilitatorsAdd01Payload(boards::facilitators::add::v0_1::Payload);
    /// `vtc/boards/facilitators/add/0.1#response` — the board's appointed facilitators.
    BoardsFacilitatorsAdd01Response(boards::facilitators::add::v0_1::Response);
    /// `vtc/boards/facilitators/remove/0.1` payload — ending a facilitator's appointment.
    BoardsFacilitatorsRemove01Payload(boards::facilitators::remove::v0_1::Payload);
    /// `vtc/boards/facilitators/remove/0.1#response` — the board's appointed facilitators.
    BoardsFacilitatorsRemove01Response(boards::facilitators::remove::v0_1::Response);
    /// `vtc/boards/facilitators/list/0.1` payload — the board whose facilitators to read.
    BoardsFacilitatorsList01Payload(boards::facilitators::list::v0_1::Payload);
    /// `vtc/boards/facilitators/list/0.1#response` — each appointment, by entry.
    BoardsFacilitatorsList01Response(boards::facilitators::list::v0_1::Response);
    /// `vtc/boards/list/0.1` payload — the boards the caller may see.
    BoardsList01Payload(boards::list::v0_1::Payload);
    /// `vtc/boards/list/0.1#response` — the boards.
    BoardsList01Response(boards::list::v0_1::Response);
    /// `vtc/boards/show/0.1` payload — one board and its ideas.
    BoardsShow01Payload(boards::show::v0_1::Payload);
    /// `vtc/boards/show/0.1#response` — the board and a page of its ideas.
    BoardsShow01Response(boards::show::v0_1::Response);
    /// `vtc/boards/ideas/propose/0.1` payload — proposing an idea.
    BoardsIdeasPropose01Payload(boards::ideas::propose::v0_1::Payload);
    /// `vtc/boards/ideas/propose/0.1#response` — the idea as proposed.
    BoardsIdeasPropose01Response(boards::ideas::propose::v0_1::Response);
    /// `vtc/boards/ideas/update/0.1` payload — changing one's own proposed idea.
    BoardsIdeasUpdate01Payload(boards::ideas::update::v0_1::Payload);
    /// `vtc/boards/ideas/update/0.1#response` — the idea as changed.
    BoardsIdeasUpdate01Response(boards::ideas::update::v0_1::Response);
    /// `vtc/boards/ideas/withdraw/0.1` payload — withdrawing one's own proposed idea.
    BoardsIdeasWithdraw01Payload(boards::ideas::withdraw::v0_1::Payload);
    /// `vtc/boards/ideas/withdraw/0.1#response` — the idea, withdrawn.
    BoardsIdeasWithdraw01Response(boards::ideas::withdraw::v0_1::Response);
    /// `vtc/boards/ideas/decide/0.1` payload — a facilitator accepting, declining, merging or reopening an idea.
    BoardsIdeasDecide01Payload(boards::ideas::decide::v0_1::Payload);
    /// `vtc/boards/ideas/decide/0.1#response` — the idea as decided.
    BoardsIdeasDecide01Response(boards::ideas::decide::v0_1::Response);
    /// `vtc/boards/ideas/select/0.1` payload — a facilitator selecting a tallied idea or not.
    BoardsIdeasSelect01Payload(boards::ideas::select::v0_1::Payload);
    /// `vtc/boards/ideas/select/0.1#response` — the idea, with the result it was decided with.
    BoardsIdeasSelect01Response(boards::ideas::select::v0_1::Response);
    /// `vtc/boards/notes/add/0.1` payload — adding a note to a board or an idea.
    BoardsNotesAdd01Payload(boards::notes::add::v0_1::Payload);
    /// `vtc/boards/notes/add/0.1#response` — the note.
    BoardsNotesAdd01Response(boards::notes::add::v0_1::Response);
    /// `vtc/boards/notes/list/0.1` payload — a board's or an idea's notes.
    BoardsNotesList01Payload(boards::notes::list::v0_1::Payload);
    /// `vtc/boards/notes/list/0.1#response` — the notes the caller may read.
    BoardsNotesList01Response(boards::notes::list::v0_1::Response);
    /// `vtc/boards/notes/withdraw/0.1` payload — withdrawing one's own note.
    BoardsNotesWithdraw01Payload(boards::notes::withdraw::v0_1::Payload);
    /// `vtc/boards/notes/withdraw/0.1#response` — the note, withdrawn.
    BoardsNotesWithdraw01Response(boards::notes::withdraw::v0_1::Response);
    /// `vtc/boards/notes/hide/0.1` payload — a facilitator hiding or showing a note.
    BoardsNotesHide01Payload(boards::notes::hide::v0_1::Payload);
    /// `vtc/boards/notes/hide/0.1#response` — the note.
    BoardsNotesHide01Response(boards::notes::hide::v0_1::Response);
    /// `vtc/badges/settings/show/0.1` payload — the community's badge settings.
    BadgesSettingsShow01Payload(badges::settings::show::v0_1::Payload);
    /// `vtc/badges/settings/show/0.1#response`.
    BadgesSettingsShow01Response(badges::settings::show::v0_1::Response);
    /// `vtc/badges/settings/update/0.1` payload — changing the badge settings.
    BadgesSettingsUpdate01Payload(badges::settings::update::v0_1::Payload);
    /// `vtc/badges/settings/update/0.1#response`.
    BadgesSettingsUpdate01Response(badges::settings::update::v0_1::Response);
    /// `vtc/badges/create/0.1` payload — defining a badge.
    BadgesCreate01Payload(badges::create::v0_1::Payload);
    /// `vtc/badges/create/0.1#response`.
    BadgesCreate01Response(badges::create::v0_1::Response);
    /// `vtc/badges/update/0.1` payload — changing a badge.
    BadgesUpdate01Payload(badges::update::v0_1::Payload);
    /// `vtc/badges/update/0.1#response`.
    BadgesUpdate01Response(badges::update::v0_1::Response);
    /// `vtc/badges/retire/0.1` payload — retiring a badge.
    BadgesRetire01Payload(badges::retire::v0_1::Payload);
    /// `vtc/badges/retire/0.1#response`.
    BadgesRetire01Response(badges::retire::v0_1::Response);
    /// `vtc/badges/promote/0.1` payload — turning a kudos badge into a community badge.
    BadgesPromote01Payload(badges::promote::v0_1::Payload);
    /// `vtc/badges/promote/0.1#response`.
    BadgesPromote01Response(badges::promote::v0_1::Response);
    /// `vtc/badges/list/0.1` payload — the badges the signer may see.
    BadgesList01Payload(badges::list::v0_1::Payload);
    /// `vtc/badges/list/0.1#response`.
    BadgesList01Response(badges::list::v0_1::Response);
    /// `vtc/badges/show/0.1` payload — one badge as the signer sees it.
    BadgesShow01Payload(badges::show::v0_1::Payload);
    /// `vtc/badges/show/0.1#response`.
    BadgesShow01Response(badges::show::v0_1::Response);
    /// `vtc/badges/images/upload/0.1` payload — a badge picture, re-encoded and stored.
    BadgesImagesUpload01Payload(badges::images::upload::v0_1::Payload);
    /// `vtc/badges/images/upload/0.1#response`.
    BadgesImagesUpload01Response(badges::images::upload::v0_1::Response);
    /// `vtc/badges/images/get/0.1` payload — a badge's picture.
    BadgesImagesGet01Payload(badges::images::get::v0_1::Payload);
    /// `vtc/badges/images/get/0.1#response`.
    BadgesImagesGet01Response(badges::images::get::v0_1::Response);
    /// `vtc/badges/awards/offer/0.1` payload — offering a community badge.
    BadgesAwardsOffer01Payload(badges::awards::offer::v0_1::Payload);
    /// `vtc/badges/awards/offer/0.1#response`.
    BadgesAwardsOffer01Response(badges::awards::offer::v0_1::Response);
    /// `vtc/badges/awards/withdraw/0.1` payload — withdrawing an open offer.
    BadgesAwardsWithdraw01Payload(badges::awards::withdraw::v0_1::Payload);
    /// `vtc/badges/awards/withdraw/0.1#response`.
    BadgesAwardsWithdraw01Response(badges::awards::withdraw::v0_1::Response);
    /// `vtc/badges/awards/revoke/0.1` payload — taking an accepted award back.
    BadgesAwardsRevoke01Payload(badges::awards::revoke::v0_1::Payload);
    /// `vtc/badges/awards/revoke/0.1#response`.
    BadgesAwardsRevoke01Response(badges::awards::revoke::v0_1::Response);
    /// `vtc/badges/claims/create/0.1` payload — issuing a claim code for an event.
    BadgesClaimsCreate01Payload(badges::claims::create::v0_1::Payload);
    /// `vtc/badges/claims/create/0.1#response`.
    BadgesClaimsCreate01Response(badges::claims::create::v0_1::Response);
    /// `vtc/badges/claims/list/0.1` payload — a badge's claim codes, never a code.
    BadgesClaimsList01Payload(badges::claims::list::v0_1::Payload);
    /// `vtc/badges/claims/list/0.1#response`.
    BadgesClaimsList01Response(badges::claims::list::v0_1::Response);
    /// `vtc/badges/claims/withdraw/0.1` payload — a claim code admits no one more.
    BadgesClaimsWithdraw01Payload(badges::claims::withdraw::v0_1::Payload);
    /// `vtc/badges/claims/withdraw/0.1#response`.
    BadgesClaimsWithdraw01Response(badges::claims::withdraw::v0_1::Response);
    /// `vtc/badges/claims/redeem/0.1` payload — a member claims the badge with a code.
    BadgesClaimsRedeem01Payload(badges::claims::redeem::v0_1::Payload);
    /// `vtc/badges/claims/redeem/0.1#response`.
    BadgesClaimsRedeem01Response(badges::claims::redeem::v0_1::Response);
    /// `vtc/badges/awards/share/0.1` payload — the holder shows an award outside.
    BadgesAwardsShare01Payload(badges::awards::share::v0_1::Payload);
    /// `vtc/badges/awards/share/0.1#response`.
    BadgesAwardsShare01Response(badges::awards::share::v0_1::Response);
    /// `vtc/badges/awards/unshare/0.1` payload — the holder stops showing it.
    BadgesAwardsUnshare01Payload(badges::awards::unshare::v0_1::Payload);
    /// `vtc/badges/awards/unshare/0.1#response`.
    BadgesAwardsUnshare01Response(badges::awards::unshare::v0_1::Response);
    /// `vtc/badges/awards/list/0.1` payload — a badge's awards, to its owners.
    BadgesAwardsList01Payload(badges::awards::list::v0_1::Payload);
    /// `vtc/badges/awards/list/0.1#response`.
    BadgesAwardsList01Response(badges::awards::list::v0_1::Response);
    /// `vtc/badges/holders/list/0.1` payload — a badge's holders.
    BadgesHoldersList01Payload(badges::holders::list::v0_1::Payload);
    /// `vtc/badges/holders/list/0.1#response`.
    BadgesHoldersList01Response(badges::holders::list::v0_1::Response);
    /// `vtc/events/calendars/create/0.2` payload — a calendar made.
    EventsCalendarsCreate02Payload(events::calendars::create::v0_2::Payload);
    /// `vtc/events/calendars/create/0.2#response`.
    EventsCalendarsCreate02Response(events::calendars::create::v0_2::Response);
    /// `vtc/events/calendars/update/0.2` payload — a calendar changed or archived.
    EventsCalendarsUpdate02Payload(events::calendars::update::v0_2::Payload);
    /// `vtc/events/calendars/update/0.2#response`.
    EventsCalendarsUpdate02Response(events::calendars::update::v0_2::Response);
    /// `vtc/events/calendars/list/0.2` payload — the calendars the signer may see.
    EventsCalendarsList02Payload(events::calendars::list::v0_2::Payload);
    /// `vtc/events/calendars/list/0.2#response`.
    EventsCalendarsList02Response(events::calendars::list::v0_2::Response);
    /// `vtc/events/create/0.4` payload — a draft event.
    EventsCreate03Payload(events::create::v0_4::Payload);
    /// `vtc/events/create/0.4#response`.
    EventsCreate03Response(events::create::v0_4::Response);
    /// `vtc/events/update/0.4` payload — an event changed.
    EventsUpdate03Payload(events::update::v0_4::Payload);
    /// `vtc/events/update/0.4#response`.
    EventsUpdate03Response(events::update::v0_4::Response);
    /// `vtc/events/publish/0.4` payload — a draft published.
    EventsPublish03Payload(events::publish::v0_4::Payload);
    /// `vtc/events/publish/0.4#response`.
    EventsPublish03Response(events::publish::v0_4::Response);
    /// `vtc/events/cancel/0.4` payload — a published event cancelled.
    EventsCancel03Payload(events::cancel::v0_4::Payload);
    /// `vtc/events/cancel/0.4#response`.
    EventsCancel03Response(events::cancel::v0_4::Response);
    /// `vtc/events/delete/0.1` payload — a draft deleted.
    EventsDelete01Payload(events::delete::v0_1::Payload);
    /// `vtc/events/delete/0.1#response`.
    EventsDelete01Response(events::delete::v0_1::Response);
    /// `vtc/events/show/0.5` payload — one event as the signer may see it.
    EventsShow03Payload(events::show::v0_5::Payload);
    /// `vtc/events/show/0.5#response`.
    EventsShow03Response(events::show::v0_5::Response);
    /// `vtc/events/list/0.5` payload — the events the signer may see.
    EventsList03Payload(events::list::v0_5::Payload);
    /// `vtc/events/list/0.5#response`.
    EventsList03Response(events::list::v0_5::Response);
    /// `vtc/events/mine/list/0.3` payload — the signer's own registrations.
    EventsMineList02Payload(events::mine::list::v0_3::Payload);
    /// `vtc/events/mine/list/0.3#response`.
    EventsMineList02Response(events::mine::list::v0_3::Response);
    /// `vtc/events/access/show/0.2` payload — where an event happens, to a registrant going.
    EventsAccessShow01Payload(events::access::show::v0_2::Payload);
    /// `vtc/events/access/show/0.2#response`.
    EventsAccessShow01Response(events::access::show::v0_2::Response);
    /// `vtc/events/registrations/register/0.3` payload — registering, or changing a registration.
    EventsRegistrationsRegister02Payload(events::registrations::register::v0_3::Payload);
    /// `vtc/events/registrations/register/0.3#response`.
    EventsRegistrationsRegister02Response(events::registrations::register::v0_3::Response);
    /// `vtc/events/registrations/withdraw/0.3` payload — withdrawing a registration.
    EventsRegistrationsWithdraw02Payload(events::registrations::withdraw::v0_3::Payload);
    /// `vtc/events/registrations/withdraw/0.3#response`.
    EventsRegistrationsWithdraw02Response(events::registrations::withdraw::v0_3::Response);
    /// `vtc/events/registrations/list/0.4` payload — an event's registrations or roster.
    EventsRegistrationsList02Payload(events::registrations::list::v0_4::Payload);
    /// `vtc/events/registrations/list/0.4#response`.
    EventsRegistrationsList02Response(events::registrations::list::v0_4::Response);
    /// `vtc/events/registrations/decide/0.3` payload — a host decides a pending registration.
    EventsRegistrationsDecide02Payload(events::registrations::decide::v0_3::Payload);
    /// `vtc/events/registrations/decide/0.3#response`.
    EventsRegistrationsDecide02Response(events::registrations::decide::v0_3::Response);
    /// `vtc/events/registrations/remove/0.3` payload — a host removes a registration.
    EventsRegistrationsRemove02Payload(events::registrations::remove::v0_3::Payload);
    /// `vtc/events/registrations/remove/0.3#response`.
    EventsRegistrationsRemove02Response(events::registrations::remove::v0_3::Response);
    /// `vtc/events/hosts/appoint/0.1` payload — appointing a host.
    EventsHostsAppoint01Payload(events::hosts::appoint::v0_1::Payload);
    /// `vtc/events/hosts/appoint/0.1#response`.
    EventsHostsAppoint01Response(events::hosts::appoint::v0_1::Response);
    /// `vtc/events/hosts/remove/0.1` payload — removing a host.
    EventsHostsRemove01Payload(events::hosts::remove::v0_1::Payload);
    /// `vtc/events/hosts/remove/0.1#response`.
    EventsHostsRemove01Response(events::hosts::remove::v0_1::Response);
    /// `vtc/events/hosts/list/0.1` payload — an event's hosts.
    EventsHostsList01Payload(events::hosts::list::v0_1::Payload);
    /// `vtc/events/hosts/list/0.1#response`.
    EventsHostsList01Response(events::hosts::list::v0_1::Response);
    /// `vtc/events/report/0.1` payload — a member reports an event.
    EventsReport01Payload(events::report::v0_1::Payload);
    /// `vtc/events/report/0.1#response`.
    EventsReport01Response(events::report::v0_1::Response);
    /// `vtc/events/invitations/send/0.1` payload — inviting members.
    EventsInvitationsSend01Payload(events::invitations::send::v0_1::Payload);
    /// `vtc/events/invitations/send/0.1#response`.
    EventsInvitationsSend01Response(events::invitations::send::v0_1::Response);
    /// `vtc/events/invitations/list/0.1` payload — an event's invitations, or the signer's own.
    EventsInvitationsList01Payload(events::invitations::list::v0_1::Payload);
    /// `vtc/events/invitations/list/0.1#response`.
    EventsInvitationsList01Response(events::invitations::list::v0_1::Response);
    /// `vtc/events/invitations/respond/0.1` payload — an invitee answers.
    EventsInvitationsRespond01Payload(events::invitations::respond::v0_1::Payload);
    /// `vtc/events/invitations/respond/0.1#response`.
    EventsInvitationsRespond01Response(events::invitations::respond::v0_1::Response);
    /// `vtc/events/invitations/revoke/0.1` payload — a host revokes an invitation.
    EventsInvitationsRevoke01Payload(events::invitations::revoke::v0_1::Payload);
    /// `vtc/events/invitations/revoke/0.1#response`.
    EventsInvitationsRevoke01Response(events::invitations::revoke::v0_1::Response);
    /// `vtc/events/invitations/links/create/0.2` payload — an invitation link made.
    EventsInvitationsLinksCreate02Payload(events::invitations::links::create::v0_2::Payload);
    /// `vtc/events/invitations/links/create/0.2#response`.
    EventsInvitationsLinksCreate02Response(events::invitations::links::create::v0_2::Response);
    /// `vtc/events/invitations/links/revoke/0.1` payload — an invitation link revoked.
    EventsInvitationsLinksRevoke01Payload(events::invitations::links::revoke::v0_1::Payload);
    /// `vtc/events/invitations/links/revoke/0.1#response`.
    EventsInvitationsLinksRevoke01Response(events::invitations::links::revoke::v0_1::Response);
    /// `vtc/events/invitations/links/redeem/0.1` payload — a member redeems a link.
    EventsInvitationsLinksRedeem01Payload(events::invitations::links::redeem::v0_1::Payload);
    /// `vtc/events/invitations/links/redeem/0.1#response`.
    EventsInvitationsLinksRedeem01Response(events::invitations::links::redeem::v0_1::Response);
    /// `vtc/events/checkin/challenge/0.2` payload — a door challenge for door staff.
    EventsCheckinChallenge01Payload(events::checkin::challenge::v0_2::Payload);
    /// `vtc/events/checkin/challenge/0.2#response`.
    EventsCheckinChallenge01Response(events::checkin::challenge::v0_2::Response);
    /// `vtc/events/checkin/record/0.2` payload — a check-in recorded.
    EventsCheckinRecord01Payload(events::checkin::record::v0_2::Payload);
    /// `vtc/events/checkin/record/0.2#response`.
    EventsCheckinRecord01Response(events::checkin::record::v0_2::Response);
    /// `vtc/events/checkin/list/0.2` payload — an event's check-ins.
    EventsCheckinList01Payload(events::checkin::list::v0_2::Payload);
    /// `vtc/events/checkin/list/0.2#response`.
    EventsCheckinList01Response(events::checkin::list::v0_2::Response);
    /// `vtc/events/occurrences/update/0.1` payload — one occurrence of a series changed.
    EventsOccurrencesUpdate01Payload(events::occurrences::update::v0_1::Payload);
    /// `vtc/events/occurrences/update/0.1#response`.
    EventsOccurrencesUpdate01Response(events::occurrences::update::v0_1::Response);
    /// `vtc/events/series/split/0.1` payload — a series changed from one occurrence onward.
    EventsSeriesSplit01Payload(events::series::split::v0_1::Payload);
    /// `vtc/events/series/split/0.1#response`.
    EventsSeriesSplit01Response(events::series::split::v0_1::Response);
    /// `vtc/events/tickets/show/0.1` payload — the signer's own ticket.
    EventsTicketsShow01Payload(events::tickets::show::v0_1::Payload);
    /// `vtc/events/tickets/show/0.1#response`.
    EventsTicketsShow01Response(events::tickets::show::v0_1::Response);
    /// `vtc/events/attendance/show/0.1` payload — the signer's own attendance.
    EventsAttendanceShow01Payload(events::attendance::show::v0_1::Payload);
    /// `vtc/events/attendance/show/0.1#response`.
    EventsAttendanceShow01Response(events::attendance::show::v0_1::Response);
    /// `vtc/events/guests/register/0.1` payload — a guest registers.
    EventsGuestsRegister01Payload(events::guests::register::v0_1::Payload);
    /// `vtc/events/guests/register/0.1#response`.
    EventsGuestsRegister01Response(events::guests::register::v0_1::Response);
    /// `vtc/events/guests/withdraw/0.1` payload — a guest withdraws.
    EventsGuestsWithdraw01Payload(events::guests::withdraw::v0_1::Payload);
    /// `vtc/events/guests/withdraw/0.1#response`.
    EventsGuestsWithdraw01Response(events::guests::withdraw::v0_1::Response);
    /// `vtc/events/optouts/set/0.1` payload — opting out of invitations, or back in.
    EventsOptoutsSet01Payload(events::optouts::set::v0_1::Payload);
    /// `vtc/events/optouts/set/0.1#response`.
    EventsOptoutsSet01Response(events::optouts::set::v0_1::Response);
    /// `vtc/events/optouts/list/0.1` payload — the signer's opt-outs.
    EventsOptoutsList01Payload(events::optouts::list::v0_1::Payload);
    /// `vtc/events/optouts/list/0.1#response`.
    EventsOptoutsList01Response(events::optouts::list::v0_1::Response);
    /// `vtc/events/announcements/send/0.1` payload — a host posts an announcement.
    EventsAnnouncementsSend01Payload(events::announcements::send::v0_1::Payload);
    /// `vtc/events/announcements/send/0.1#response`.
    EventsAnnouncementsSend01Response(events::announcements::send::v0_1::Response);
    /// `vtc/events/announcements/list/0.1` payload — an event's announcements.
    EventsAnnouncementsList01Payload(events::announcements::list::v0_1::Payload);
    /// `vtc/events/announcements/list/0.1#response`.
    EventsAnnouncementsList01Response(events::announcements::list::v0_1::Response);
    /// `vtc/booking/bookings/book/0.1` payload — booking booked.
    BookingBookingsBook01Payload(booking::bookings::book::v0_1::Payload);
    /// `vtc/booking/bookings/book/0.1#response`.
    BookingBookingsBook01Response(booking::bookings::book::v0_1::Response);
    /// `vtc/booking/bookings/cancel/0.1` payload — booking cancelled.
    BookingBookingsCancel01Payload(booking::bookings::cancel::v0_1::Payload);
    /// `vtc/booking/bookings/cancel/0.1#response`.
    BookingBookingsCancel01Response(booking::bookings::cancel::v0_1::Response);
    /// `vtc/booking/bookings/list/0.1` payload — bookings listed.
    BookingBookingsList01Payload(booking::bookings::list::v0_1::Payload);
    /// `vtc/booking/bookings/list/0.1#response`.
    BookingBookingsList01Response(booking::bookings::list::v0_1::Response);
    /// `vtc/booking/bookings/reschedule/0.1` payload — booking rescheduled.
    BookingBookingsReschedule01Payload(booking::bookings::reschedule::v0_1::Payload);
    /// `vtc/booking/bookings/reschedule/0.1#response`.
    BookingBookingsReschedule01Response(booking::bookings::reschedule::v0_1::Response);
    /// `vtc/booking/busy/put/0.1` payload — busy time supplied.
    BookingBusyPut01Payload(booking::busy::put::v0_1::Payload);
    /// `vtc/booking/busy/put/0.1#response`.
    BookingBusyPut01Response(booking::busy::put::v0_1::Response);
    /// `vtc/booking/pages/create/0.2` payload — booking page made.
    BookingPagesCreate02Payload(booking::pages::create::v0_2::Payload);
    /// `vtc/booking/pages/create/0.2#response`.
    BookingPagesCreate02Response(booking::pages::create::v0_2::Response);
    /// `vtc/booking/pages/delete/0.1` payload — booking page deleted.
    BookingPagesDelete01Payload(booking::pages::delete::v0_1::Payload);
    /// `vtc/booking/pages/delete/0.1#response`.
    BookingPagesDelete01Response(booking::pages::delete::v0_1::Response);
    /// `vtc/booking/pages/hosts/accept/0.1` payload — an invitee hosts a team page.
    BookingPagesHostsAccept01Payload(booking::pages::hosts::accept::v0_1::Payload);
    /// `vtc/booking/pages/hosts/accept/0.1#response`.
    BookingPagesHostsAccept01Response(booking::pages::hosts::accept::v0_1::Response);
    /// `vtc/booking/pages/hosts/leave/0.1` payload — a host leaves a team page.
    BookingPagesHostsLeave01Payload(booking::pages::hosts::leave::v0_1::Payload);
    /// `vtc/booking/pages/hosts/leave/0.1#response`.
    BookingPagesHostsLeave01Response(booking::pages::hosts::leave::v0_1::Response);
    /// `vtc/booking/pages/list/0.2` payload — booking pages listed.
    BookingPagesList02Payload(booking::pages::list::v0_2::Payload);
    /// `vtc/booking/pages/list/0.2#response`.
    BookingPagesList02Response(booking::pages::list::v0_2::Response);
    /// `vtc/booking/pages/show/0.2` payload — one booking page.
    BookingPagesShow02Payload(booking::pages::show::v0_2::Payload);
    /// `vtc/booking/pages/show/0.2#response`.
    BookingPagesShow02Response(booking::pages::show::v0_2::Response);
    /// `vtc/booking/pages/update/0.2` payload — booking page changed.
    BookingPagesUpdate02Payload(booking::pages::update::v0_2::Payload);
    /// `vtc/booking/pages/update/0.2#response`.
    BookingPagesUpdate02Response(booking::pages::update::v0_2::Response);
    /// `vtc/booking/slots/list/0.1` payload — a booking page's open slots.
    BookingSlotsList01Payload(booking::slots::list::v0_1::Payload);
    /// `vtc/booking/slots/list/0.1#response`.
    BookingSlotsList01Response(booking::slots::list::v0_1::Response);
    /// `vtc/resources/create/0.2` payload — a resource made.
    ResourcesCreate02Payload(resources::create::v0_2::Payload);
    /// `vtc/resources/create/0.2#response`.
    ResourcesCreate02Response(resources::create::v0_2::Response);
    /// `vtc/resources/update/0.2` payload — a resource changed.
    ResourcesUpdate02Payload(resources::update::v0_2::Payload);
    /// `vtc/resources/update/0.2#response`.
    ResourcesUpdate02Response(resources::update::v0_2::Response);
    /// `vtc/resources/retire/0.1` payload — a resource retired.
    ResourcesRetire01Payload(resources::retire::v0_1::Payload);
    /// `vtc/resources/retire/0.1#response`.
    ResourcesRetire01Response(resources::retire::v0_1::Response);
    /// `vtc/resources/show/0.2` payload — one resource.
    ResourcesShow02Payload(resources::show::v0_2::Payload);
    /// `vtc/resources/show/0.2#response`.
    ResourcesShow02Response(resources::show::v0_2::Response);
    /// `vtc/resources/list/0.2` payload — resources listed.
    ResourcesList02Payload(resources::list::v0_2::Payload);
    /// `vtc/resources/list/0.2#response`.
    ResourcesList02Response(resources::list::v0_2::Response);
    /// `vtc/resources/slots/list/0.1` payload — a resource's free slots.
    ResourcesSlotsList01Payload(resources::slots::list::v0_1::Payload);
    /// `vtc/resources/slots/list/0.1#response`.
    ResourcesSlotsList01Response(resources::slots::list::v0_1::Response);
    /// `vtc/resources/bookings/book/0.1` payload — a resource booked.
    ResourcesBookingsBook01Payload(resources::bookings::book::v0_1::Payload);
    /// `vtc/resources/bookings/book/0.1#response`.
    ResourcesBookingsBook01Response(resources::bookings::book::v0_1::Response);
    /// `vtc/resources/bookings/decide/0.1` payload — a resource booking decided.
    ResourcesBookingsDecide01Payload(resources::bookings::decide::v0_1::Payload);
    /// `vtc/resources/bookings/decide/0.1#response`.
    ResourcesBookingsDecide01Response(resources::bookings::decide::v0_1::Response);
    /// `vtc/resources/bookings/cancel/0.1` payload — a resource booking cancelled.
    ResourcesBookingsCancel01Payload(resources::bookings::cancel::v0_1::Payload);
    /// `vtc/resources/bookings/cancel/0.1#response`.
    ResourcesBookingsCancel01Response(resources::bookings::cancel::v0_1::Response);
    /// `vtc/resources/bookings/list/0.1` payload — resource bookings listed.
    ResourcesBookingsList01Payload(resources::bookings::list::v0_1::Payload);
    /// `vtc/resources/bookings/list/0.1#response`.
    ResourcesBookingsList01Response(resources::bookings::list::v0_1::Response);
    /// `vtc/events/attachments/add/0.1` payload — something attached to an event.
    EventsAttachmentsAdd01Payload(events::attachments::add::v0_1::Payload);
    /// `vtc/events/attachments/add/0.1#response`.
    EventsAttachmentsAdd01Response(events::attachments::add::v0_1::Response);
    /// `vtc/events/attachments/enter/0.1` payload — a registrant enters an opt-in room.
    EventsAttachmentsEnter01Payload(events::attachments::enter::v0_1::Payload);
    /// `vtc/events/attachments/enter/0.1#response`.
    EventsAttachmentsEnter01Response(events::attachments::enter::v0_1::Response);
    /// `vtc/events/attachments/leave/0.1` payload — a registrant leaves an opt-in room.
    EventsAttachmentsLeave01Payload(events::attachments::leave::v0_1::Payload);
    /// `vtc/events/attachments/leave/0.1#response`.
    EventsAttachmentsLeave01Response(events::attachments::leave::v0_1::Response);
    /// `vtc/events/attachments/list/0.1` payload — an event's attachments.
    EventsAttachmentsList01Payload(events::attachments::list::v0_1::Payload);
    /// `vtc/events/attachments/list/0.1#response`.
    EventsAttachmentsList01Response(events::attachments::list::v0_1::Response);
    /// `vtc/events/attachments/remove/0.1` payload — an attachment removed.
    EventsAttachmentsRemove01Payload(events::attachments::remove::v0_1::Payload);
    /// `vtc/events/attachments/remove/0.1#response`.
    EventsAttachmentsRemove01Response(events::attachments::remove::v0_1::Response);
    /// `vtc/events/feedback/answer/0.1` payload — a respondent's feedback answer, changed or withdrawn.
    EventsFeedbackAnswer01Payload(events::feedback::answer::v0_1::Payload);
    /// `vtc/events/feedback/answer/0.1#response`.
    EventsFeedbackAnswer01Response(events::feedback::answer::v0_1::Response);
    /// `vtc/events/feedback/close/0.1` payload — a feedback form closed.
    EventsFeedbackClose01Payload(events::feedback::close::v0_1::Payload);
    /// `vtc/events/feedback/close/0.1#response`.
    EventsFeedbackClose01Response(events::feedback::close::v0_1::Response);
    /// `vtc/events/feedback/create/0.1` payload — a feedback form made.
    EventsFeedbackCreate01Payload(events::feedback::create::v0_1::Payload);
    /// `vtc/events/feedback/create/0.1#response`.
    EventsFeedbackCreate01Response(events::feedback::create::v0_1::Response);
    /// `vtc/events/feedback/results/0.1` payload — a feedback form's results.
    EventsFeedbackResults01Payload(events::feedback::results::v0_1::Payload);
    /// `vtc/events/feedback/results/0.1#response`.
    EventsFeedbackResults01Response(events::feedback::results::v0_1::Response);
    /// `vtc/events/feedback/show/0.1` payload — a feedback form, or an event's forms.
    EventsFeedbackShow01Payload(events::feedback::show::v0_1::Payload);
    /// `vtc/events/feedback/show/0.1#response`.
    EventsFeedbackShow01Response(events::feedback::show::v0_1::Response);
    /// `vtc/events/sessions/create/0.1` payload — a session added to an event's programme.
    EventsSessionsCreate01Payload(events::sessions::create::v0_1::Payload);
    /// `vtc/events/sessions/create/0.1#response`.
    EventsSessionsCreate01Response(events::sessions::create::v0_1::Response);
    /// `vtc/events/sessions/list/0.1` payload — an event's sessions.
    EventsSessionsList01Payload(events::sessions::list::v0_1::Payload);
    /// `vtc/events/sessions/list/0.1#response`.
    EventsSessionsList01Response(events::sessions::list::v0_1::Response);
    /// `vtc/events/sessions/remove/0.1` payload — a session removed.
    EventsSessionsRemove01Payload(events::sessions::remove::v0_1::Payload);
    /// `vtc/events/sessions/remove/0.1#response`.
    EventsSessionsRemove01Response(events::sessions::remove::v0_1::Response);
    /// `vtc/events/sessions/seats/release/0.1` payload — a seat in a session released.
    EventsSessionsSeatsRelease01Payload(events::sessions::seats::release::v0_1::Payload);
    /// `vtc/events/sessions/seats/release/0.1#response`.
    EventsSessionsSeatsRelease01Response(events::sessions::seats::release::v0_1::Response);
    /// `vtc/events/sessions/seats/reserve/0.1` payload — a seat in a session reserved.
    EventsSessionsSeatsReserve01Payload(events::sessions::seats::reserve::v0_1::Payload);
    /// `vtc/events/sessions/seats/reserve/0.1#response`.
    EventsSessionsSeatsReserve01Response(events::sessions::seats::reserve::v0_1::Response);
    /// `vtc/events/sessions/show/0.1` payload — one session.
    EventsSessionsShow01Payload(events::sessions::show::v0_1::Payload);
    /// `vtc/events/sessions/show/0.1#response`.
    EventsSessionsShow01Response(events::sessions::show::v0_1::Response);
    /// `vtc/events/sessions/update/0.1` payload — a session changed.
    EventsSessionsUpdate01Payload(events::sessions::update::v0_1::Payload);
    /// `vtc/events/sessions/update/0.1#response`.
    EventsSessionsUpdate01Response(events::sessions::update::v0_1::Response);
    /// `vtc/events/speakers/accept/0.1` payload — a speaker accepts.
    EventsSpeakersAccept01Payload(events::speakers::accept::v0_1::Payload);
    /// `vtc/events/speakers/accept/0.1#response`.
    EventsSpeakersAccept01Response(events::speakers::accept::v0_1::Response);
    /// `vtc/events/speakers/appoint/0.1` payload — a speaker asked.
    EventsSpeakersAppoint01Payload(events::speakers::appoint::v0_1::Payload);
    /// `vtc/events/speakers/appoint/0.1#response`.
    EventsSpeakersAppoint01Response(events::speakers::appoint::v0_1::Response);
    /// `vtc/events/speakers/decline/0.1` payload — a speaker declines or steps down.
    EventsSpeakersDecline01Payload(events::speakers::decline::v0_1::Payload);
    /// `vtc/events/speakers/decline/0.1#response`.
    EventsSpeakersDecline01Response(events::speakers::decline::v0_1::Response);
    /// `vtc/events/speakers/list/0.1` payload — an event's speakers, or the caller's own requests.
    EventsSpeakersList01Payload(events::speakers::list::v0_1::Payload);
    /// `vtc/events/speakers/list/0.1#response`.
    EventsSpeakersList01Response(events::speakers::list::v0_1::Response);
    /// `vtc/events/speakers/remove/0.1` payload — a speaker's request ended by the hosts.
    EventsSpeakersRemove01Payload(events::speakers::remove::v0_1::Payload);
    /// `vtc/events/speakers/remove/0.1#response`.
    EventsSpeakersRemove01Response(events::speakers::remove::v0_1::Response);
    /// `vtc/events/meeting/actions/add/0.1` payload — an action item added.
    EventsMeetingActionsAdd01Payload(events::meeting::actions::add::v0_1::Payload);
    /// `vtc/events/meeting/actions/add/0.1#response`.
    EventsMeetingActionsAdd01Response(events::meeting::actions::add::v0_1::Response);
    /// `vtc/events/meeting/actions/list/0.1` payload — action items.
    EventsMeetingActionsList01Payload(events::meeting::actions::list::v0_1::Payload);
    /// `vtc/events/meeting/actions/list/0.1#response`.
    EventsMeetingActionsList01Response(events::meeting::actions::list::v0_1::Response);
    /// `vtc/events/meeting/actions/update/0.1` payload — an action item changed.
    EventsMeetingActionsUpdate01Payload(events::meeting::actions::update::v0_1::Payload);
    /// `vtc/events/meeting/actions/update/0.1#response`.
    EventsMeetingActionsUpdate01Response(events::meeting::actions::update::v0_1::Response);
    /// `vtc/events/meeting/agenda/update/0.1` payload — a meeting's agenda changed.
    EventsMeetingAgendaUpdate01Payload(events::meeting::agenda::update::v0_1::Payload);
    /// `vtc/events/meeting/agenda/update/0.1#response`.
    EventsMeetingAgendaUpdate01Response(events::meeting::agenda::update::v0_1::Response);
    /// `vtc/events/meeting/minutes/approve/0.1` payload — minutes approved.
    EventsMeetingMinutesApprove01Payload(events::meeting::minutes::approve::v0_1::Payload);
    /// `vtc/events/meeting/minutes/approve/0.1#response`.
    EventsMeetingMinutesApprove01Response(events::meeting::minutes::approve::v0_1::Response);
    /// `vtc/events/meeting/minutes/record/0.1` payload — minutes recorded.
    EventsMeetingMinutesRecord01Payload(events::meeting::minutes::record::v0_1::Payload);
    /// `vtc/events/meeting/minutes/record/0.1#response`.
    EventsMeetingMinutesRecord01Response(events::meeting::minutes::record::v0_1::Response);
    /// `vtc/events/meeting/motions/open/0.1` payload — a motion opened.
    EventsMeetingMotionsOpen01Payload(events::meeting::motions::open::v0_1::Payload);
    /// `vtc/events/meeting/motions/open/0.1#response`.
    EventsMeetingMotionsOpen01Response(events::meeting::motions::open::v0_1::Response);
    /// `vtc/events/meeting/quorum/set/0.1` payload — a meeting's quorum set.
    EventsMeetingQuorumSet01Payload(events::meeting::quorum::set::v0_1::Payload);
    /// `vtc/events/meeting/quorum/set/0.1#response`.
    EventsMeetingQuorumSet01Response(events::meeting::quorum::set::v0_1::Response);
    /// `vtc/events/meeting/quorum/show/0.1` payload — a meeting's quorum.
    EventsMeetingQuorumShow01Payload(events::meeting::quorum::show::v0_1::Payload);
    /// `vtc/events/meeting/quorum/show/0.1#response`.
    EventsMeetingQuorumShow01Response(events::meeting::quorum::show::v0_1::Response);
    /// `vtc/events/meeting/roles/appoint/0.1` payload — a chair or secretary appointed.
    EventsMeetingRolesAppoint01Payload(events::meeting::roles::appoint::v0_1::Payload);
    /// `vtc/events/meeting/roles/appoint/0.1#response`.
    EventsMeetingRolesAppoint01Response(events::meeting::roles::appoint::v0_1::Response);
    /// `vtc/events/meeting/roles/remove/0.1` payload — a chair or secretary removed.
    EventsMeetingRolesRemove01Payload(events::meeting::roles::remove::v0_1::Payload);
    /// `vtc/events/meeting/roles/remove/0.1#response`.
    EventsMeetingRolesRemove01Response(events::meeting::roles::remove::v0_1::Response);
    /// `vtc/events/meeting/show/0.1` payload — one meeting.
    EventsMeetingShow01Payload(events::meeting::show::v0_1::Payload);
    /// `vtc/events/meeting/show/0.1#response`.
    EventsMeetingShow01Response(events::meeting::show::v0_1::Response);
    /// `vtc/events/polls/answer/0.2` payload — a poll answered, by the member or their agent.
    EventsPollsAnswer02Payload(events::polls::answer::v0_2::Payload);
    /// `vtc/events/polls/answer/0.2#response`.
    EventsPollsAnswer02Response(events::polls::answer::v0_2::Response);
    /// `vtc/events/polls/close/0.1` payload — a poll closed.
    EventsPollsClose01Payload(events::polls::close::v0_1::Payload);
    /// `vtc/events/polls/close/0.1#response`.
    EventsPollsClose01Response(events::polls::close::v0_1::Response);
    /// `vtc/events/polls/create/0.1` payload — a scheduling poll made.
    EventsPollsCreate01Payload(events::polls::create::v0_1::Payload);
    /// `vtc/events/polls/create/0.1#response`.
    EventsPollsCreate01Response(events::polls::create::v0_1::Response);
    /// `vtc/events/polls/show/0.2` payload — one poll.
    EventsPollsShow02Payload(events::polls::show::v0_2::Payload);
    /// `vtc/events/polls/show/0.2#response`.
    EventsPollsShow02Response(events::polls::show::v0_2::Response);
    /// `vtc/events/publication/set/0.1` payload — an event's public page set.
    EventsPublicationSet01Payload(events::publication::set::v0_1::Payload);
    /// `vtc/events/publication/set/0.1#response`.
    EventsPublicationSet01Response(events::publication::set::v0_1::Response);
    /// `vtc/badges/wall/show/0.1` payload — a member's badge wall.
    BadgesWallShow01Payload(badges::wall::show::v0_1::Payload);
    /// `vtc/badges/wall/show/0.1#response`.
    BadgesWallShow01Response(badges::wall::show::v0_1::Response);
    /// `vtc/badges/mine/list/0.1` payload — the signer's own badges and offers.
    BadgesMineList01Payload(badges::mine::list::v0_1::Payload);
    /// `vtc/badges/mine/list/0.1#response`.
    BadgesMineList01Response(badges::mine::list::v0_1::Response);
    /// `vtc/badges/mine/accept/0.1` payload — accepting an offer.
    BadgesMineAccept01Payload(badges::mine::accept::v0_1::Payload);
    /// `vtc/badges/mine/accept/0.1#response`.
    BadgesMineAccept01Response(badges::mine::accept::v0_1::Response);
    /// `vtc/badges/mine/decline/0.1` payload — declining an offer.
    BadgesMineDecline01Payload(badges::mine::decline::v0_1::Payload);
    /// `vtc/badges/mine/decline/0.1#response`.
    BadgesMineDecline01Response(badges::mine::decline::v0_1::Response);
    /// `vtc/badges/mine/hide/0.1` payload — hiding a held badge from the portal.
    BadgesMineHide01Payload(badges::mine::hide::v0_1::Payload);
    /// `vtc/badges/mine/hide/0.1#response`.
    BadgesMineHide01Response(badges::mine::hide::v0_1::Response);
    /// `vtc/badges/mine/show/0.1` payload — showing a hidden badge again.
    BadgesMineShow01Payload(badges::mine::show::v0_1::Payload);
    /// `vtc/badges/mine/show/0.1#response`.
    BadgesMineShow01Response(badges::mine::show::v0_1::Response);
    /// `vtc/badges/mine/arrange/0.1` payload — ordering and pinning the wall.
    BadgesMineArrange01Payload(badges::mine::arrange::v0_1::Payload);
    /// `vtc/badges/mine/arrange/0.1#response`.
    BadgesMineArrange01Response(badges::mine::arrange::v0_1::Response);
    /// `vtc/badges/kudos/give/0.1` payload — giving a kudos badge.
    BadgesKudosGive01Payload(badges::kudos::give::v0_1::Payload);
    /// `vtc/badges/kudos/give/0.1#response`.
    BadgesKudosGive01Response(badges::kudos::give::v0_1::Response);
    /// `vtc/badges/kudos/list/0.1` payload — kudos given and received.
    BadgesKudosList01Payload(badges::kudos::list::v0_1::Payload);
    /// `vtc/badges/kudos/list/0.1#response`.
    BadgesKudosList01Response(badges::kudos::list::v0_1::Response);
    /// `vtc/groups/requests/list/0.2` payload — requests to the caller's groups.
    GroupsRequestsList02Payload(groups::requests::list::v0_2::Payload);
    /// `vtc/groups/requests/list/0.2#response` — the requests.
    GroupsRequestsList02Response(groups::requests::list::v0_2::Response);
    /// `vtc/groups/requests/decide/0.1` payload — a decision on a request.
    GroupsRequestsDecide01Payload(groups::requests::decide::v0_1::Payload);
    /// `vtc/groups/requests/decide/0.1#response` — the request, and the membership it made.
    GroupsRequestsDecide01Response(groups::requests::decide::v0_1::Response);
    /// `vtc/groups/managers/add/0.1` payload — appointing a group's manager.
    GroupsManagersAdd01Payload(groups::managers::add::v0_1::Payload);
    /// `vtc/groups/managers/add/0.1#response` — the group's managers.
    GroupsManagersAdd01Response(groups::managers::add::v0_1::Response);
    /// `vtc/groups/managers/remove/0.1` payload — ending a manager's appointment.
    GroupsManagersRemove01Payload(groups::managers::remove::v0_1::Payload);
    /// `vtc/groups/managers/remove/0.1#response` — the group's managers.
    GroupsManagersRemove01Response(groups::managers::remove::v0_1::Response);
    /// `vtc/config/did-hosting/list/0.1` payload — nothing to filter by.
    ConfigDidHostingList01Payload(config::did_hosting::list::v0_1::Payload);
    /// `vtc/config/did-hosting/list/0.1#response` — the hosting servers the
    /// community's VTA can publish its identities through.
    ConfigDidHostingList01Response(config::did_hosting::list::v0_1::Response);
    /// `vtc/groups/bindings/add/0.1` payload — binding a group to a room.
    GroupsBindingsAdd01Payload(groups::bindings::add::v0_1::Payload);
    /// `vtc/groups/bindings/add/0.1#response` — the binding recorded.
    GroupsBindingsAdd01Response(groups::bindings::add::v0_1::Response);
    /// `vtc/groups/bindings/remove/0.1` payload — ending a binding, and why.
    GroupsBindingsRemove01Payload(groups::bindings::remove::v0_1::Payload);
    /// `vtc/groups/bindings/remove/0.1#response` — where its removal stands.
    GroupsBindingsRemove01Response(groups::bindings::remove::v0_1::Response);
    /// `vtc/groups/bindings/list/0.1` payload — one group's bindings.
    GroupsBindingsList01Payload(groups::bindings::list::v0_1::Payload);
    /// `vtc/groups/bindings/list/0.1#response` — the group's bindings.
    GroupsBindingsList01Response(groups::bindings::list::v0_1::Response);
    /// `vtc/directory/card/present/0.1` payload — the fields a presentation fills.
    DirectoryCardPresent01Payload(directory::card::present::v0_1::Payload);
    /// `vtc/directory/card/present/0.1#response` — each field's verified value.
    DirectoryCardPresent01Response(directory::card::present::v0_1::Response);
    /// `vtc/directory/notes/append/0.1` payload — a note about a member, or a redaction.
    DirectoryNotesAppend01Payload(directory::notes::append::v0_1::Payload);
    /// `vtc/directory/notes/append/0.1#response` — the note as stored.
    DirectoryNotesAppend01Response(directory::notes::append::v0_1::Response);
    /// `vtc/directory/notes/list/0.2` payload — one member's notes, a page at a time.
    DirectoryNotesList02Payload(directory::notes::list::v0_2::Payload);
    /// `vtc/directory/notes/list/0.2#response` — notes newest first, redacted text withheld.
    DirectoryNotesList02Response(directory::notes::list::v0_2::Response);
    /// `vtc/directory/notes/export/0.1` payload — one member's notes, and why.
    DirectoryNotesExport01Payload(directory::notes::export::v0_1::Payload);
    /// `vtc/directory/notes/export/0.1#response` — every note as written.
    DirectoryNotesExport01Response(directory::notes::export::v0_1::Response);
    /// `vtc/directory/export/0.2` payload — the whole directory, and why.
    DirectoryExport02Payload(directory::export::v0_2::Payload);
    /// `vtc/directory/export/0.2#response` — one page of JSContact cards.
    DirectoryExport02Response(directory::export::v0_2::Response);
    /// `vtc/rooms/community/members/list/0.2` payload.
    RoomsCommunityMembersList02Payload(rooms_community::members::list::v0_2::Payload);
    /// `vtc/rooms/community/members/list/0.2#response` — one page of a room's
    /// members, offered, admitted, suspended or removed.
    RoomsCommunityMembersList02Response(rooms_community::members::list::v0_2::Response);
    /// `vtc/storage/configs/list/0.2#response` — with `roleArn` and `notAllowed`.
    StorageConfigsList02Response(storage_configs::list::v0_2::Response);
    /// `vtc/storage/configs/get/0.2#response` — one config, its facts and rooms.
    StorageConfigsGet02Response(storage_configs::get::v0_2::Response);
    /// `vtc/storage/configs/create/0.3` payload. Carries no secret.
    StorageConfigsCreate03Payload(storage_configs::create::v0_3::Payload);
    /// `vtc/storage/configs/create/0.3#response`.
    StorageConfigsCreate03Response(storage_configs::create::v0_3::Response);
    /// `vtc/storage/configs/update/0.3` payload.
    StorageConfigsUpdate03Payload(storage_configs::update::v0_3::Payload);
    /// `vtc/storage/configs/update/0.3#response`.
    StorageConfigsUpdate03Response(storage_configs::update::v0_3::Response);
    /// `vtc/storage/configs/retire/0.3#response`.
    StorageConfigsRetire03Response(storage_configs::retire::v0_3::Response);
    /// `vtc/storage/configs/probe/0.1#response` — each step of a canary round trip.
    StorageConfigsProbe01Response(storage_configs::probe::v0_1::Response);
    /// `vtc/storage/credentials/set/0.3` payload — a `sealed` config's credential, sealed
    /// to the community in the administrator's own client. Never carries it in the clear.
    StorageCredentialsSet03Payload(storage_credentials_set::v0_3::Payload);
    /// `vtc/storage/credentials/set/0.3#response` — the config's credential state, by
    /// fingerprint, and the probe's outcome.
    StorageCredentialsSet03Response(storage_credentials_set::v0_3::Response);
    /// `vtc/storage/credentials/set/0.3`'s `SealedCredentialCleartext` — what a producer
    /// seals inside the block. Never a payload member, never sent unsealed.
    StorageCredentialsSet03Cleartext(storage_credentials_set::v0_3::SealedCredentialCleartext)
        in storage_credentials_set::v0_3::Payload as "SealedCredentialCleartext";
    /// `vtc/storage/credentials/recipient/0.1#response` — the key a sealed credential is
    /// sealed to, as its `did:key`, and the verification method publishing it.
    StorageCredentialsRecipient01Response(storage_credentials_recipient::v0_1::Response);
    /// `vtc/storage/credentials/recipient/0.2#response` — 0.1's answer plus `kemKey`, the
    /// community's X-Wing key for the post-quantum sealed transfer v2.
    StorageCredentialsRecipient02Response(storage_credentials_recipient::v0_2::Response);
    /// `vtc/storage/credentials/recipient/0.4#response` — 0.3's answer plus
    /// `mlKem1024Key`, the community's ML-KEM-1024 key for the post-quantum sealed
    /// transfer v3.
    StorageCredentialsRecipient04Response(storage_credentials_recipient::v0_4::Response);
    /// `git-ns/view/0.6#response` — namespaces, repositories and recorded git
    /// rights.
    GitNsView06Response(git_ns_view::v0_6::Response);
    /// `git-ns/view/0.6`'s `RepoSummary` — one repository as the VTC records it.
    GitNsView06RepoSummary(git_ns_view::v0_6::RepoSummary)
        in git_ns_view::v0_6::Response as "RepoSummary";
    /// `git-ns/view/0.6`'s `RightRecord` — one recorded git right.
    GitNsView06RightRecord(git_ns_view::v0_6::RightRecord)
        in git_ns_view::v0_6::Response as "RightRecord";
    /// `git-ns/view/0.6`'s `GitNamespace` — the VTC's binding to one owner on
    /// one forge.
    GitNsView06GitNamespace(git_ns_view::v0_6::GitNamespace)
        in git_ns_view::v0_6::Response as "GitNamespace";
    /// `git-ns/view/0.6`'s `DriftItem` — one difference between the forge
    /// and the projection.
    GitNsView06DriftItem(git_ns_view::v0_6::DriftItem)
        in git_ns_view::v0_6::Response as "DriftItem";
    /// `git-ns/view/0.7#response` — 0.6's, over `git-ns/_shared/0.7`, whose
    /// DIDs admit 4,096 characters (an ML-DSA-65 or -87 `did:key`).
    GitNsView07Response(git_ns_view::v0_7::Response);
    /// `git-ns/view/0.7`'s `RepoSummary` — one repository as the VTC records it.
    GitNsView07RepoSummary(git_ns_view::v0_7::RepoSummary)
        in git_ns_view::v0_7::Response as "RepoSummary";
    /// `git-ns/view/0.7`'s `RightRecord` — one recorded git right.
    GitNsView07RightRecord(git_ns_view::v0_7::RightRecord)
        in git_ns_view::v0_7::Response as "RightRecord";
    /// `git-ns/view/0.7`'s `GitNamespace` — the VTC's binding to one owner on
    /// one forge.
    GitNsView07GitNamespace(git_ns_view::v0_7::GitNamespace)
        in git_ns_view::v0_7::Response as "GitNamespace";
    /// `git-ns/view/0.7`'s `DriftItem` — one difference between the forge
    /// and the projection.
    GitNsView07DriftItem(git_ns_view::v0_7::DriftItem)
        in git_ns_view::v0_7::Response as "DriftItem";
}

/// One type's component, and every other definition of its schema, which the
/// component may refer to.
struct Rendered {
    name: String,
    schema: RefOr<Schema>,
    definitions: Vec<(String, RefOr<Schema>)>,
}

/// Render the type `definition` names in `C`'s embedded schema — or, when it
/// names none, `C` itself.
///
/// `definition` is a `$defs` name, or `Name@<json-pointer>` for a type the
/// specification declares inline rather than as a named definition (an array's
/// item type, say). The node is still taken from `C`'s own published schema, so
/// the document cannot drift from the specification; the name before `@` is
/// only what the component is called.
fn rendered<C: trust_tasks_rs::Payload>(definition: Option<&str>) -> Rendered {
    let prefix = component_prefix(C::TYPE_URI);
    let schema: Value = C::PAYLOAD_SCHEMA
        .and_then(|s| serde_json::from_str(s).ok())
        .unwrap_or(Value::Bool(true));
    let definitions = schema
        .get("$defs")
        .and_then(Value::as_object)
        .cloned()
        .unwrap_or_default();

    // A named definition; else the definition a response schema's root refers
    // to; else the root itself, which is a payload.
    let own = definition.map(str::to_string).or_else(|| {
        schema
            .get("$ref")
            .and_then(Value::as_str)
            .and_then(|r| r.strip_prefix("#/$defs/"))
            .map(str::to_string)
    });
    if let Some((label, pointer)) = own.as_deref().and_then(|d| d.split_once('@')) {
        return Rendered {
            name: format!("{prefix}{label}"),
            schema: convert(
                schema.pointer(pointer).unwrap_or(&Value::Bool(true)),
                &prefix,
            ),
            definitions: definitions
                .iter()
                .map(|(definition, node)| (format!("{prefix}{definition}"), convert(node, &prefix)))
                .collect(),
        };
    }
    let (name, node) = match &own {
        Some(definition) => (
            format!("{prefix}{definition}"),
            definitions
                .get(definition)
                .cloned()
                .unwrap_or(Value::Bool(true)),
        ),
        None => (format!("{prefix}Payload"), schema.clone()),
    };

    Rendered {
        name,
        schema: convert(&node, &prefix),
        definitions: definitions
            .iter()
            .filter(|(definition, _)| own.as_deref() != Some(definition.as_str()))
            .map(|(definition, node)| (format!("{prefix}{definition}"), convert(node, &prefix)))
            .collect(),
    }
}

/// `https://trusttasks.org/spec/vtc/join-requests/manifest/0.4#response` →
/// `VtcJoinRequestsManifestV0_4`.
fn component_prefix(type_uri: &str) -> String {
    let path = type_uri.split('#').next().unwrap_or(type_uri);
    let path = path.split_once("/spec/").map_or(path, |(_, p)| p);
    let mut segments: Vec<&str> = path.split('/').collect();
    let version = segments.pop().unwrap_or_default();
    let mut out = String::new();
    for word in segments.iter().flat_map(|s| s.split('-')) {
        let mut chars = word.chars();
        if let Some(first) = chars.next() {
            out.extend(first.to_uppercase());
            out.push_str(chars.as_str());
        }
    }
    out.push('V');
    out.push_str(&version.replace('.', "_"));
    out
}

fn convert(node: &Value, prefix: &str) -> RefOr<Schema> {
    let Some(obj) = node.as_object() else {
        // `true`: anything.
        return RefOr::T(Schema::Object(
            ObjectBuilder::new()
                .schema_type(SchemaType::AnyValue)
                .build(),
        ));
    };
    let description = obj.get("description").and_then(Value::as_str);

    if let Some(target) = obj.get("$ref").and_then(Value::as_str) {
        let name = target
            .strip_prefix("#/$defs/")
            .map_or_else(|| target.to_string(), |d| format!("{prefix}{d}"));
        return RefOr::Ref(Ref::from_schema_name(name));
    }
    // A `oneOf` beside an object's own `properties` only says which of them must be present
    // (`oneOf: [{required: [a]}, {required: [b]}]`): render the object and the choice
    // together, rather than the choice alone, which drops every property.
    if obj.contains_key("oneOf") && obj.contains_key("properties") {
        let mut rest = obj.clone();
        let choice = rest.remove("oneOf").unwrap_or(Value::Null);
        rest.remove("description");
        let choice = Value::Object(Map::from_iter([("oneOf".to_string(), choice)]));
        return RefOr::T(Schema::AllOf(
            AllOfBuilder::new()
                .description(description)
                .item(convert(&Value::Object(rest), prefix))
                .item(convert(&choice, prefix))
                .build(),
        ));
    }
    if let Some(items) = obj.get("oneOf").and_then(Value::as_array) {
        let builder = items
            .iter()
            .fold(OneOfBuilder::new().description(description), |b, item| {
                b.item(convert(item, prefix))
            });
        return RefOr::T(Schema::OneOf(builder.build()));
    }
    if let Some(items) = obj.get("anyOf").and_then(Value::as_array) {
        let builder = items
            .iter()
            .fold(AnyOfBuilder::new().description(description), |b, item| {
                b.item(convert(item, prefix))
            });
        return RefOr::T(Schema::AnyOf(builder.build()));
    }
    if let Some(items) = obj.get("allOf").and_then(Value::as_array) {
        let builder = items
            .iter()
            .fold(AllOfBuilder::new().description(description), |b, item| {
                b.item(convert(item, prefix))
            });
        return RefOr::T(Schema::AllOf(builder.build()));
    }

    match obj.get("type").and_then(Value::as_str) {
        Some("object") => object(obj, description, prefix),
        Some("array") => array(obj, description, prefix),
        None if obj.contains_key("properties") => object(obj, description, prefix),
        Some("string") => scalar(obj, description, SchemaType::Type(Type::String)),
        Some("integer") => scalar(obj, description, SchemaType::Type(Type::Integer)),
        Some("number") => scalar(obj, description, SchemaType::Type(Type::Number)),
        Some("boolean") => scalar(obj, description, SchemaType::Type(Type::Boolean)),
        _ => scalar(obj, description, SchemaType::AnyValue),
    }
}

fn object(obj: &Map<String, Value>, description: Option<&str>, prefix: &str) -> RefOr<Schema> {
    let mut b = ObjectBuilder::new()
        .schema_type(SchemaType::Type(Type::Object))
        .description(description);
    if let Some(properties) = obj.get("properties").and_then(Value::as_object) {
        for (name, property) in properties {
            b = b.property(name, convert(property, prefix));
        }
    }
    for required in obj
        .get("required")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(Value::as_str)
    {
        b = b.required(required);
    }
    match obj.get("additionalProperties") {
        Some(Value::Bool(allowed)) => {
            b = b.additional_properties(Some(AdditionalProperties::<Schema>::FreeForm(*allowed)));
        }
        Some(schema @ Value::Object(_)) => {
            b = b.additional_properties(Some(AdditionalProperties::RefOr(convert(schema, prefix))));
        }
        _ => {}
    }
    b = b.min_properties(count(obj, "minProperties"));
    RefOr::T(Schema::Object(b.build()))
}

fn array(obj: &Map<String, Value>, description: Option<&str>, prefix: &str) -> RefOr<Schema> {
    let mut b = ArrayBuilder::new().description(description);
    if let Some(items) = obj.get("items") {
        b = b.items(convert(items, prefix));
    }
    b = b
        .min_items(count(obj, "minItems"))
        .max_items(count(obj, "maxItems"))
        .unique_items(obj.get("uniqueItems") == Some(&Value::Bool(true)));
    RefOr::T(Schema::Array(b.build()))
}

fn scalar(
    obj: &Map<String, Value>,
    description: Option<&str>,
    schema_type: SchemaType,
) -> RefOr<Schema> {
    let mut b = ObjectBuilder::new()
        .schema_type(schema_type)
        .description(description)
        .format(
            obj.get("format")
                .and_then(Value::as_str)
                .map(|f| SchemaFormat::Custom(f.to_string())),
        )
        .pattern(obj.get("pattern").and_then(Value::as_str))
        .min_length(count(obj, "minLength"))
        .max_length(count(obj, "maxLength"))
        .minimum(number(obj, "minimum"))
        .maximum(number(obj, "maximum"));
    if let Some(values) = obj.get("enum").and_then(Value::as_array) {
        b = b.enum_values(Some(values.iter().cloned()));
    } else if let Some(value) = obj.get("const") {
        b = b.enum_values(Some([value.clone()]));
    }
    RefOr::T(Schema::Object(b.build()))
}

fn count(obj: &Map<String, Value>, keyword: &str) -> Option<usize> {
    obj.get(keyword)
        .and_then(Value::as_u64)
        .and_then(|n| usize::try_from(n).ok())
}

fn number(obj: &Map<String, Value>, keyword: &str) -> Option<utoipa::Number> {
    let value = obj.get(keyword)?;
    value
        .as_u64()
        .and_then(|n| usize::try_from(n).ok())
        .map(utoipa::Number::UInt)
        .or_else(|| {
            value
                .as_i64()
                .and_then(|n| isize::try_from(n).ok())
                .map(utoipa::Number::Int)
        })
        .or_else(|| value.as_f64().map(utoipa::Number::Float))
}

#[cfg(test)]
mod tests {
    use super::*;
    use utoipa::{PartialSchema, ToSchema};

    fn every_ref(value: &Value, out: &mut Vec<String>) {
        match value {
            Value::Object(map) => {
                if let Some(Value::String(r)) = map.get("$ref") {
                    out.push(r.clone());
                }
                map.values().for_each(|v| every_ref(v, out));
            }
            Value::Array(items) => items.iter().for_each(|v| every_ref(v, out)),
            _ => {}
        }
    }

    #[test]
    fn components_are_named_for_their_specification() {
        assert_eq!(
            component_prefix("https://trusttasks.org/spec/vtc/join-requests/manifest/0.4#response"),
            "VtcJoinRequestsManifestV0_4"
        );
        assert_eq!(
            VetterList01Response::name(),
            "VtcVettingVettersListV0_1Response"
        );
        assert_eq!(
            VetterGrant01Payload::name(),
            "VtcVettingVettersGrantV0_1Payload"
        );
        assert_eq!(
            JoinManifest04VettingRequirements::name(),
            "VtcJoinRequestsManifestV0_4VettingRequirements"
        );
    }

    /// Every reference resolves to a component the type brings with it, so a
    /// document built from these has no dangling `$ref` and no JSON Schema
    /// `$defs` pointer OpenAPI cannot follow.
    #[test]
    fn every_reference_resolves_to_a_component_the_type_brings() {
        fn check<T: ToSchema>() {
            let mut components = vec![(T::name().into_owned(), <T as PartialSchema>::schema())];
            T::schemas(&mut components);
            let names: Vec<&str> = components.iter().map(|(n, _)| n.as_str()).collect();
            let mut refs = Vec::new();
            for (_, schema) in &components {
                every_ref(&serde_json::to_value(schema).unwrap(), &mut refs);
            }
            assert!(components.len() > 1 || refs.is_empty());
            for r in refs {
                let name = r
                    .strip_prefix("#/components/schemas/")
                    .unwrap_or_else(|| panic!("{r} is not a component reference"));
                assert!(names.contains(&name), "{r} dangles");
            }
        }
        check::<VetterGrant01Payload>();
        check::<VetterGrant01Response>();
        check::<VetterList01Payload>();
        check::<VetterList01Response>();
        check::<VetterShow01Payload>();
        check::<VetterShow01Response>();
        check::<VetterResend02Response>();
        check::<EndorsementTypeDelete01Response>();
        check::<VetterProfile01VettingMethod>();
        check::<JoinManifest04Response>();
        check::<AcceptsRegister02Payload>();
        check::<AcceptsList02Response>();
        check::<JoinManifest04VettingRequirements>();
        check::<JoinManifest04CommunityBranding>();
        check::<JoinManifest04RequestedAttribute>();
        check::<RegistrySyncJobsList02Payload>();
        check::<RegistrySyncJobsList02Response>();
        check::<RegistrySyncJobsRetry02Payload>();
        check::<RegistrySyncJobsRetry02Response>();
        check::<RegistrySyncJobsDiscard01Payload>();
        check::<RegistrySyncJobsDiscard01Response>();
        check::<RegistryRecordsList02Payload>();
        check::<RegistryRecordsList02Response>();
        check::<DirectoryFieldsList01Payload>();
        check::<DirectoryFieldsList01Response>();
        check::<DirectoryFieldsDefine01Payload>();
        check::<DirectoryFieldsDefine01Response>();
        check::<DirectoryFieldsUpdate01Payload>();
        check::<DirectoryFieldsUpdate01Response>();
        check::<DirectoryFieldsRetire01Payload>();
        check::<DirectoryFieldsRetire01Response>();
        check::<DirectoryCardAssert01Payload>();
        check::<DirectoryCardAssert01Response>();
        check::<DirectoryEntriesList02Payload>();
        check::<DirectoryEntriesList02Response>();
        check::<DirectoryEntriesShow01Payload>();
        check::<DirectoryEntriesShow01Response>();
        check::<DirectoryQuery01Payload>();
        check::<DirectoryQuery01Response>();
        check::<DirectoryQuery02Payload>();
        check::<DirectoryQuery02Response>();
        check::<DirectoryCardShow01Payload>();
        check::<DirectoryCardShow01Response>();
        check::<DirectoryCardUpdate01Payload>();
        check::<DirectoryCardUpdate01Response>();
        check::<DirectoryDisclosure01Payload>();
        check::<DirectoryDisclosure01Response>();
        check::<DirectoryImagesUpload01Payload>();
        check::<DirectoryImagesUpload01Response>();
        check::<DirectoryImagesGet01Payload>();
        check::<DirectoryImagesGet01Response>();
        check::<DirectoryCardPublish01Payload>();
        check::<DirectoryCardPublish01Response>();
        check::<DirectoryCardPublic01Payload>();
        check::<DirectoryCardPublic01Response>();
        check::<GroupsCreate01Payload>();
        check::<GroupsCreate01Response>();
        check::<GroupsUpdate01Payload>();
        check::<GroupsUpdate01Response>();
        check::<GroupsDelete01Payload>();
        check::<GroupsDelete01Response>();
        check::<GroupsList02Payload>();
        check::<GroupsList02Response>();
        check::<GroupsShow01Payload>();
        check::<GroupsShow01Response>();
        check::<GroupsMembersAdd01Payload>();
        check::<GroupsMembersAdd01Response>();
        check::<GroupsMembersRemove01Payload>();
        check::<GroupsMembersRemove01Response>();
        check::<GroupsMembersList02Payload>();
        check::<GroupsMembersList02Response>();
        check::<GroupsJoin01Payload>();
        check::<GroupsJoin01Response>();
        check::<GroupsLeave01Payload>();
        check::<GroupsLeave01Response>();
        check::<BoardsCreate01Payload>();
        check::<BoardsCreate01Response>();
        check::<BoardsUpdate01Payload>();
        check::<BoardsUpdate01Response>();
        check::<BoardsDelete01Payload>();
        check::<BoardsDelete01Response>();
        check::<BoardsFacilitatorsAdd01Payload>();
        check::<BoardsFacilitatorsAdd01Response>();
        check::<BoardsFacilitatorsRemove01Payload>();
        check::<BoardsFacilitatorsRemove01Response>();
        check::<BoardsFacilitatorsList01Payload>();
        check::<BoardsFacilitatorsList01Response>();
        check::<BoardsList01Payload>();
        check::<BoardsList01Response>();
        check::<BoardsShow01Payload>();
        check::<BoardsShow01Response>();
        check::<BoardsIdeasPropose01Payload>();
        check::<BoardsIdeasPropose01Response>();
        check::<BoardsIdeasUpdate01Payload>();
        check::<BoardsIdeasUpdate01Response>();
        check::<BoardsIdeasWithdraw01Payload>();
        check::<BoardsIdeasWithdraw01Response>();
        check::<BoardsIdeasDecide01Payload>();
        check::<BoardsIdeasDecide01Response>();
        check::<BoardsIdeasSelect01Payload>();
        check::<BoardsIdeasSelect01Response>();
        check::<BoardsNotesAdd01Payload>();
        check::<BoardsNotesAdd01Response>();
        check::<BoardsNotesList01Payload>();
        check::<BoardsNotesList01Response>();
        check::<BoardsNotesWithdraw01Payload>();
        check::<BoardsNotesWithdraw01Response>();
        check::<BoardsNotesHide01Payload>();
        check::<BoardsNotesHide01Response>();
        check::<BadgesSettingsShow01Payload>();
        check::<BadgesSettingsShow01Response>();
        check::<BadgesSettingsUpdate01Payload>();
        check::<BadgesSettingsUpdate01Response>();
        check::<BadgesCreate01Payload>();
        check::<BadgesCreate01Response>();
        check::<BadgesUpdate01Payload>();
        check::<BadgesUpdate01Response>();
        check::<BadgesRetire01Payload>();
        check::<BadgesRetire01Response>();
        check::<BadgesPromote01Payload>();
        check::<BadgesPromote01Response>();
        check::<BadgesList01Payload>();
        check::<BadgesList01Response>();
        check::<BadgesShow01Payload>();
        check::<BadgesShow01Response>();
        check::<BadgesImagesUpload01Payload>();
        check::<BadgesImagesUpload01Response>();
        check::<BadgesImagesGet01Payload>();
        check::<BadgesImagesGet01Response>();
        check::<BadgesAwardsOffer01Payload>();
        check::<BadgesAwardsOffer01Response>();
        check::<BadgesAwardsWithdraw01Payload>();
        check::<BadgesAwardsWithdraw01Response>();
        check::<BadgesAwardsRevoke01Payload>();
        check::<BadgesAwardsRevoke01Response>();
        check::<BadgesClaimsCreate01Payload>();
        check::<BadgesClaimsCreate01Response>();
        check::<BadgesClaimsList01Payload>();
        check::<BadgesClaimsList01Response>();
        check::<BadgesClaimsWithdraw01Payload>();
        check::<BadgesClaimsWithdraw01Response>();
        check::<BadgesClaimsRedeem01Payload>();
        check::<BadgesClaimsRedeem01Response>();
        check::<BadgesAwardsShare01Payload>();
        check::<BadgesAwardsShare01Response>();
        check::<BadgesAwardsUnshare01Payload>();
        check::<BadgesAwardsUnshare01Response>();
        check::<BadgesAwardsList01Payload>();
        check::<BadgesAwardsList01Response>();
        check::<BadgesHoldersList01Payload>();
        check::<BadgesHoldersList01Response>();
        check::<EventsCalendarsCreate02Payload>();
        check::<EventsCalendarsCreate02Response>();
        check::<EventsCalendarsUpdate02Payload>();
        check::<EventsCalendarsUpdate02Response>();
        check::<EventsCalendarsList02Payload>();
        check::<EventsCalendarsList02Response>();
        check::<EventsCreate03Payload>();
        check::<EventsCreate03Response>();
        check::<EventsUpdate03Payload>();
        check::<EventsUpdate03Response>();
        check::<EventsPublish03Payload>();
        check::<EventsPublish03Response>();
        check::<EventsCancel03Payload>();
        check::<EventsCancel03Response>();
        check::<EventsDelete01Payload>();
        check::<EventsDelete01Response>();
        check::<EventsShow03Payload>();
        check::<EventsShow03Response>();
        check::<EventsList03Payload>();
        check::<EventsList03Response>();
        check::<EventsMineList02Payload>();
        check::<EventsMineList02Response>();
        check::<EventsAccessShow01Payload>();
        check::<EventsAccessShow01Response>();
        check::<EventsRegistrationsRegister02Payload>();
        check::<EventsRegistrationsRegister02Response>();
        check::<EventsRegistrationsWithdraw02Payload>();
        check::<EventsRegistrationsWithdraw02Response>();
        check::<EventsRegistrationsList02Payload>();
        check::<EventsRegistrationsList02Response>();
        check::<EventsRegistrationsDecide02Payload>();
        check::<EventsRegistrationsDecide02Response>();
        check::<EventsRegistrationsRemove02Payload>();
        check::<EventsRegistrationsRemove02Response>();
        check::<EventsHostsAppoint01Payload>();
        check::<EventsHostsAppoint01Response>();
        check::<EventsHostsRemove01Payload>();
        check::<EventsHostsRemove01Response>();
        check::<EventsHostsList01Payload>();
        check::<EventsHostsList01Response>();
        check::<EventsReport01Payload>();
        check::<EventsReport01Response>();
        check::<EventsInvitationsSend01Payload>();
        check::<EventsInvitationsSend01Response>();
        check::<EventsInvitationsList01Payload>();
        check::<EventsInvitationsList01Response>();
        check::<EventsInvitationsRespond01Payload>();
        check::<EventsInvitationsRespond01Response>();
        check::<EventsInvitationsRevoke01Payload>();
        check::<EventsInvitationsRevoke01Response>();
        check::<EventsInvitationsLinksCreate02Payload>();
        check::<EventsInvitationsLinksCreate02Response>();
        check::<EventsInvitationsLinksRevoke01Payload>();
        check::<EventsInvitationsLinksRevoke01Response>();
        check::<EventsInvitationsLinksRedeem01Payload>();
        check::<EventsInvitationsLinksRedeem01Response>();
        check::<EventsOptoutsSet01Payload>();
        check::<EventsOptoutsSet01Response>();
        check::<EventsOptoutsList01Payload>();
        check::<EventsOptoutsList01Response>();
        check::<EventsAnnouncementsSend01Payload>();
        check::<EventsAnnouncementsSend01Response>();
        check::<EventsAnnouncementsList01Payload>();
        check::<EventsAnnouncementsList01Response>();
        check::<EventsCheckinChallenge01Payload>();
        check::<EventsCheckinChallenge01Response>();
        check::<EventsCheckinRecord01Payload>();
        check::<EventsCheckinRecord01Response>();
        check::<EventsCheckinList01Payload>();
        check::<EventsCheckinList01Response>();
        check::<EventsOccurrencesUpdate01Payload>();
        check::<EventsOccurrencesUpdate01Response>();
        check::<EventsSeriesSplit01Payload>();
        check::<EventsSeriesSplit01Response>();
        check::<EventsTicketsShow01Payload>();
        check::<EventsTicketsShow01Response>();
        check::<EventsAttendanceShow01Payload>();
        check::<EventsAttendanceShow01Response>();
        check::<EventsGuestsRegister01Payload>();
        check::<EventsGuestsRegister01Response>();
        check::<EventsGuestsWithdraw01Payload>();
        check::<EventsGuestsWithdraw01Response>();
        check::<BookingBookingsBook01Payload>();
        check::<BookingBookingsBook01Response>();
        check::<BookingBookingsCancel01Payload>();
        check::<BookingBookingsCancel01Response>();
        check::<BookingBookingsList01Payload>();
        check::<BookingBookingsList01Response>();
        check::<BookingBookingsReschedule01Payload>();
        check::<BookingBookingsReschedule01Response>();
        check::<BookingBusyPut01Payload>();
        check::<BookingBusyPut01Response>();
        check::<BookingPagesCreate02Payload>();
        check::<BookingPagesCreate02Response>();
        check::<BookingPagesDelete01Payload>();
        check::<BookingPagesDelete01Response>();
        check::<BookingPagesHostsAccept01Payload>();
        check::<BookingPagesHostsAccept01Response>();
        check::<BookingPagesHostsLeave01Payload>();
        check::<BookingPagesHostsLeave01Response>();
        check::<BookingPagesList02Payload>();
        check::<BookingPagesList02Response>();
        check::<BookingPagesShow02Payload>();
        check::<BookingPagesShow02Response>();
        check::<BookingPagesUpdate02Payload>();
        check::<BookingPagesUpdate02Response>();
        check::<BookingSlotsList01Payload>();
        check::<BookingSlotsList01Response>();
        check::<ResourcesCreate02Payload>();
        check::<ResourcesCreate02Response>();
        check::<ResourcesUpdate02Payload>();
        check::<ResourcesUpdate02Response>();
        check::<ResourcesRetire01Payload>();
        check::<ResourcesRetire01Response>();
        check::<ResourcesShow02Payload>();
        check::<ResourcesShow02Response>();
        check::<ResourcesList02Payload>();
        check::<ResourcesList02Response>();
        check::<ResourcesSlotsList01Payload>();
        check::<ResourcesSlotsList01Response>();
        check::<ResourcesBookingsBook01Payload>();
        check::<ResourcesBookingsBook01Response>();
        check::<ResourcesBookingsDecide01Payload>();
        check::<ResourcesBookingsDecide01Response>();
        check::<ResourcesBookingsCancel01Payload>();
        check::<ResourcesBookingsCancel01Response>();
        check::<ResourcesBookingsList01Payload>();
        check::<ResourcesBookingsList01Response>();
        check::<EventsAttachmentsAdd01Payload>();
        check::<EventsAttachmentsAdd01Response>();
        check::<EventsAttachmentsEnter01Payload>();
        check::<EventsAttachmentsEnter01Response>();
        check::<EventsAttachmentsLeave01Payload>();
        check::<EventsAttachmentsLeave01Response>();
        check::<EventsAttachmentsList01Payload>();
        check::<EventsAttachmentsList01Response>();
        check::<EventsAttachmentsRemove01Payload>();
        check::<EventsAttachmentsRemove01Response>();
        check::<EventsFeedbackAnswer01Payload>();
        check::<EventsFeedbackAnswer01Response>();
        check::<EventsFeedbackClose01Payload>();
        check::<EventsFeedbackClose01Response>();
        check::<EventsFeedbackCreate01Payload>();
        check::<EventsFeedbackCreate01Response>();
        check::<EventsFeedbackResults01Payload>();
        check::<EventsFeedbackResults01Response>();
        check::<EventsFeedbackShow01Payload>();
        check::<EventsFeedbackShow01Response>();
        check::<EventsSessionsCreate01Payload>();
        check::<EventsSessionsCreate01Response>();
        check::<EventsSessionsList01Payload>();
        check::<EventsSessionsList01Response>();
        check::<EventsSessionsRemove01Payload>();
        check::<EventsSessionsRemove01Response>();
        check::<EventsSessionsSeatsRelease01Payload>();
        check::<EventsSessionsSeatsRelease01Response>();
        check::<EventsSessionsSeatsReserve01Payload>();
        check::<EventsSessionsSeatsReserve01Response>();
        check::<EventsSessionsShow01Payload>();
        check::<EventsSessionsShow01Response>();
        check::<EventsSessionsUpdate01Payload>();
        check::<EventsSessionsUpdate01Response>();
        check::<EventsSpeakersAccept01Payload>();
        check::<EventsSpeakersAccept01Response>();
        check::<EventsSpeakersAppoint01Payload>();
        check::<EventsSpeakersAppoint01Response>();
        check::<EventsSpeakersDecline01Payload>();
        check::<EventsSpeakersDecline01Response>();
        check::<EventsSpeakersList01Payload>();
        check::<EventsSpeakersList01Response>();
        check::<EventsSpeakersRemove01Payload>();
        check::<EventsSpeakersRemove01Response>();
        check::<EventsMeetingActionsAdd01Payload>();
        check::<EventsMeetingActionsAdd01Response>();
        check::<EventsMeetingActionsList01Payload>();
        check::<EventsMeetingActionsList01Response>();
        check::<EventsMeetingActionsUpdate01Payload>();
        check::<EventsMeetingActionsUpdate01Response>();
        check::<EventsMeetingAgendaUpdate01Payload>();
        check::<EventsMeetingAgendaUpdate01Response>();
        check::<EventsMeetingMinutesApprove01Payload>();
        check::<EventsMeetingMinutesApprove01Response>();
        check::<EventsMeetingMinutesRecord01Payload>();
        check::<EventsMeetingMinutesRecord01Response>();
        check::<EventsMeetingMotionsOpen01Payload>();
        check::<EventsMeetingMotionsOpen01Response>();
        check::<EventsMeetingQuorumSet01Payload>();
        check::<EventsMeetingQuorumSet01Response>();
        check::<EventsMeetingQuorumShow01Payload>();
        check::<EventsMeetingQuorumShow01Response>();
        check::<EventsMeetingRolesAppoint01Payload>();
        check::<EventsMeetingRolesAppoint01Response>();
        check::<EventsMeetingRolesRemove01Payload>();
        check::<EventsMeetingRolesRemove01Response>();
        check::<EventsMeetingShow01Payload>();
        check::<EventsMeetingShow01Response>();
        check::<EventsPollsAnswer02Payload>();
        check::<EventsPollsAnswer02Response>();
        check::<EventsPollsClose01Payload>();
        check::<EventsPollsClose01Response>();
        check::<EventsPollsCreate01Payload>();
        check::<EventsPollsCreate01Response>();
        check::<EventsPollsShow02Payload>();
        check::<EventsPollsShow02Response>();
        check::<EventsPublicationSet01Payload>();
        check::<EventsPublicationSet01Response>();
        check::<BadgesWallShow01Payload>();
        check::<BadgesWallShow01Response>();
        check::<BadgesMineList01Payload>();
        check::<BadgesMineList01Response>();
        check::<BadgesMineAccept01Payload>();
        check::<BadgesMineAccept01Response>();
        check::<BadgesMineDecline01Payload>();
        check::<BadgesMineDecline01Response>();
        check::<BadgesMineHide01Payload>();
        check::<BadgesMineHide01Response>();
        check::<BadgesMineShow01Payload>();
        check::<BadgesMineShow01Response>();
        check::<BadgesMineArrange01Payload>();
        check::<BadgesMineArrange01Response>();
        check::<BadgesKudosGive01Payload>();
        check::<BadgesKudosGive01Response>();
        check::<BadgesKudosList01Payload>();
        check::<BadgesKudosList01Response>();
        check::<GroupsRequestsList02Payload>();
        check::<GroupsRequestsList02Response>();
        check::<GroupsRequestsDecide01Payload>();
        check::<GroupsRequestsDecide01Response>();
        check::<GroupsManagersAdd01Payload>();
        check::<GroupsManagersAdd01Response>();
        check::<GroupsManagersRemove01Payload>();
        check::<GroupsManagersRemove01Response>();
        check::<DirectoryCardPresent01Payload>();
        check::<DirectoryCardPresent01Response>();
        check::<DirectoryNotesAppend01Payload>();
        check::<DirectoryNotesAppend01Response>();
        check::<DirectoryNotesList02Payload>();
        check::<DirectoryNotesList02Response>();
        check::<DirectoryNotesExport01Payload>();
        check::<DirectoryNotesExport01Response>();
        check::<DirectoryExport02Payload>();
        check::<DirectoryExport02Response>();
    }

    #[test]
    fn a_rendered_schema_keeps_the_specifications_bounds() {
        let mut components = Vec::new();
        VetterList01Response::schemas(&mut components);
        let listed = components
            .iter()
            .find(|(n, _)| n == "VtcVettingVettersListV0_1ListedVetter")
            .map(|(_, s)| serde_json::to_value(s).unwrap())
            .expect("ListedVetter is a component");
        assert_eq!(listed["additionalProperties"], false);
        assert!(
            listed["required"]
                .as_array()
                .unwrap()
                .contains(&Value::from("vetterDid"))
        );
        assert_eq!(listed["properties"]["languages"]["maxItems"], 16);
        assert_eq!(listed["properties"]["vetterDid"]["pattern"], "^did:");

        let root = serde_json::to_value(VetterGrant01Payload::schema()).unwrap();
        assert_eq!(root["properties"]["validitySeconds"]["minimum"], 86_400);
        assert_eq!(root["required"], serde_json::json!(["memberDid"]));
    }

    #[test]
    fn a_wrapper_is_invisible_on_the_wire() {
        let json = serde_json::json!({ "memberDid": "did:key:zCarol" });
        let wrapped: VetterGrant01Payload = serde_json::from_value(json.clone()).unwrap();
        assert_eq!(wrapped.member_did.as_str(), "did:key:zCarol");
        assert_eq!(serde_json::to_value(&wrapped).unwrap(), json);
    }
}
