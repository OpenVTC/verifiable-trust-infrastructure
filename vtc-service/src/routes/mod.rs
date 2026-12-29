#[cfg(feature = "admin-ui")]
mod admin_ui;
pub mod auth;
pub(crate) mod community;
pub(crate) mod credential_exchange;
pub(crate) mod did_log;
pub(crate) mod events_public;
pub(crate) mod health;
pub(crate) mod member_portal;
pub(crate) mod oid4vp;
pub(crate) mod rooms;
pub(crate) mod status_lists;
pub mod trust_tasks;

use axum::Router;
use axum::extract::DefaultBodyLimit;
use axum::http::StatusCode;
use axum::response::IntoResponse;
use axum::routing::{any, delete, get, post};
use ipnetwork::IpNetwork;

use utoipa::OpenApi;
use utoipa_axum::router::OpenApiRouter;
use utoipa_axum::routes;
use vti_common::rate_limit::TrustedProxyKeyExtractor;
use vti_common::trust_task::{TrustTask, task_routes};

use crate::config::RoutingConfig;
use crate::server::AppState;

/// OpenAPI document root for the VTC REST surface.
///
/// As in the VTA, the router is the single source of truth for *paths*: each
/// handler annotated with `#[utoipa::path]` and registered via
/// `routes!()` — wrapped in [`task_routes`] so the per-route Trust-Task header
/// validation is preserved — contributes its operation to the served
/// `/openapi.json`. This struct only seeds document metadata + the security
/// scheme.
#[derive(OpenApi)]
#[openapi(
    info(
        title = "Verifiable Trust Community (VTC) API",
        description = "Community lifecycle, ACL, audit, policy, credentials, \
                       endorsements, and cross-community recognition REST surface \
                       of a Verifiable Trust Community.",
        version = env!("CARGO_PKG_VERSION"),
    ),
    modifiers(&SecurityAddon),
    // Schemas reachable *only* from a query parameter. utoipa collects
    // schemas transitively from `request_body` and `body =`, but not through
    // an `IntoParams` field, so a `params(...)`-only type is referenced by the
    // document and absent from its components — a dangling `$ref`, which
    // `no_dangling_refs` below fails on and `openapi-typescript` refuses to
    // generate from at all.
    //
    // And the `git-ns/*` administrator reads' response bodies, which no route
    // returns — they are Trust Task responses on the document endpoint
    // (`git_ns::admin_reads`) — but which the admin console's wire types are
    // generated from, so no shape is written twice.
    //
    // Likewise the admin verbs with no route at all — signed documents only —
    // whose shapes the console's signed calls are typed by.
    components(schemas(
        crate::git_ns::admin_reads::GitNsNamespaceList,
        crate::git_ns::admin_reads::GitNsRepoList,
        crate::git_ns::admin_reads::GitNsRightList,
        crate::git_ns::admin_reads::GitNsDepartedGrants,
        crate::git_ns::admin_reads::GitNsJobList,
        crate::git_ns::admin_reads::GitNsProjection,
        crate::git_ns::admin_reads::GitNsAccountList,
        crate::git_ns::admin_reads::GitNsActivity,
        // A repository's drift, as `git-ns/view/0.7`'s `repos[].sync` carries it.
        vta_sdk::openapi::GitNsView07DriftItem,
        crate::acl::ops::AclEntryEnvelope,
        vta_sdk::openapi::VetterList01Payload,
        vta_sdk::openapi::VetterList01Response,
        vta_sdk::openapi::EndorsementTypeRegister01Payload,
        crate::endorsement_types::ops::RegisterResponse,
        vta_sdk::openapi::EndorsementTypeDelete01Response,
        // The operational verbs the console signs (`trust_tasks::admin_tasks`).
        health::DiagnosticsResponse,
        vta_sdk::openapi::RegistrySyncJobsList02Response,
        vta_sdk::openapi::RegistrySyncJobsRetry02Response,
        vta_sdk::openapi::RegistrySyncJobsDiscard01Response,
        vta_sdk::openapi::RegistryRecordsList02Response,
        // The room-hosting administrator's reads and limit override
        // (`trust_tasks::room_admin_tasks`), signed documents only.
        vta_sdk::openapi::RoomsGet03Response,
        vta_sdk::openapi::RoomsUsage01Payload,
        vta_sdk::openapi::RoomsUsage01Response,
        vta_sdk::openapi::RoomsLimitsSet01Payload,
        vta_sdk::openapi::RoomsLimitsSet01Response,
        // Rooms the community itself owns (`trust_tasks::community_room_tasks`),
        // signed documents only.
        vta_sdk::openapi::RoomsCommunityCreate06Payload,
        vta_sdk::openapi::RoomsCommunityCreate06Response,
        vta_sdk::openapi::RoomsCommunityList04Payload,
        vta_sdk::openapi::RoomsCommunityList04Response,
        vta_sdk::openapi::RoomsCommunityGet06Response,
        vta_sdk::openapi::RoomsCommunityArchive01Payload,
        vta_sdk::openapi::RoomsCommunityArchive01Response,
        vta_sdk::openapi::RoomsCommunityUnarchive01Payload,
        vta_sdk::openapi::RoomsCommunityUnarchive01Response,
        vta_sdk::openapi::RoomsCommunityRemove01Payload,
        vta_sdk::openapi::RoomsCommunityRemove01Response,
        vta_sdk::openapi::RoomsCommunityList05Payload,
        vta_sdk::openapi::RoomsCommunityList05Response,
        vta_sdk::openapi::RoomsCommunityGet07Response,
        vta_sdk::openapi::RoomsCommunityRemove02Payload,
        vta_sdk::openapi::RoomsCommunityRemove02Response,
        vta_sdk::openapi::RoomsCommunityRemovalCancel02Payload,
        vta_sdk::openapi::RoomsCommunityRemovalCancel02Response,
        vta_sdk::openapi::RoomsCommunityRemovalSettingsShow01Response,
        vta_sdk::openapi::RoomsCommunityRemovalSettingsUpdate01Payload,
        vta_sdk::openapi::RoomsCommunityRemovalSettingsUpdate01Response,
        vta_sdk::openapi::RoomsCommunityRemovalCancel01Payload,
        vta_sdk::openapi::RoomsCommunityRemovalCancel01Response,
        vta_sdk::openapi::RoomsCommunityUpdate05Payload,
        vta_sdk::openapi::RoomsCommunityUpdate05Response,
        vta_sdk::openapi::RoomsCommunityMembersAdd02Payload,
        vta_sdk::openapi::RoomsCommunityMembersAdd02Response,
        vta_sdk::openapi::RoomsCommunityMembersRemove02Payload,
        vta_sdk::openapi::RoomsCommunityMembersRemove02Response,
        // The member directory the console administers (`trust_tasks::directory_tasks`).
        vta_sdk::openapi::DirectoryFieldsList01Payload,
        vta_sdk::openapi::DirectoryFieldsList01Response,
        vta_sdk::openapi::DirectoryFieldsDefine01Payload,
        vta_sdk::openapi::DirectoryFieldsDefine01Response,
        vta_sdk::openapi::DirectoryFieldsUpdate01Payload,
        vta_sdk::openapi::DirectoryFieldsUpdate01Response,
        vta_sdk::openapi::DirectoryFieldsRetire01Payload,
        vta_sdk::openapi::DirectoryFieldsRetire01Response,
        vta_sdk::openapi::DirectoryCardAssert01Payload,
        vta_sdk::openapi::DirectoryCardAssert01Response,
        vta_sdk::openapi::DirectoryEntriesList02Payload,
        vta_sdk::openapi::DirectoryEntriesList02Response,
        vta_sdk::openapi::DirectoryEntriesShow01Payload,
        vta_sdk::openapi::DirectoryEntriesShow01Response,
        vta_sdk::openapi::DirectoryQuery01Payload,
        vta_sdk::openapi::DirectoryQuery01Response,
        vta_sdk::openapi::DirectoryQuery02Payload,
        vta_sdk::openapi::DirectoryQuery02Response,
        vta_sdk::openapi::DirectoryCardShow01Payload,
        vta_sdk::openapi::DirectoryCardShow01Response,
        vta_sdk::openapi::DirectoryCardUpdate01Payload,
        vta_sdk::openapi::DirectoryCardUpdate01Response,
        vta_sdk::openapi::DirectoryDisclosure01Payload,
        vta_sdk::openapi::DirectoryDisclosure01Response,
        vta_sdk::openapi::DirectoryImagesUpload01Payload,
        vta_sdk::openapi::DirectoryImagesUpload01Response,
        vta_sdk::openapi::DirectoryImagesGet01Payload,
        vta_sdk::openapi::DirectoryImagesGet01Response,
        vta_sdk::openapi::DirectoryCardPublish01Payload,
        vta_sdk::openapi::DirectoryCardPublish01Response,
        vta_sdk::openapi::DirectoryCardPublic01Payload,
        vta_sdk::openapi::DirectoryCardPublic01Response,
        vta_sdk::openapi::GroupsCreate01Payload,
        vta_sdk::openapi::GroupsCreate01Response,
        vta_sdk::openapi::GroupsUpdate01Payload,
        vta_sdk::openapi::GroupsUpdate01Response,
        vta_sdk::openapi::GroupsDelete01Payload,
        vta_sdk::openapi::GroupsDelete01Response,
        vta_sdk::openapi::GroupsList02Payload,
        // A community's network memberships (`trust_tasks::network_tasks`), signed
        // documents only.
        vta_sdk::openapi::NetworksList02Payload,
        vta_sdk::openapi::NetworksList02Response,
        vta_sdk::openapi::NetworksShow02Payload,
        vta_sdk::openapi::NetworksShow02Response,
        vta_sdk::openapi::NetworksPreview01Payload,
        vta_sdk::openapi::NetworksPreview01Response,
        vta_sdk::openapi::NetworksJoin02Payload,
        vta_sdk::openapi::NetworksJoin02Response,
        vta_sdk::openapi::NetworksLeave02Payload,
        vta_sdk::openapi::NetworksLeave02Response,
        vta_sdk::openapi::NetworksRepudiate02Payload,
        vta_sdk::openapi::NetworksRepudiate02Response,
        vta_sdk::openapi::GroupsList02Response,
        vta_sdk::openapi::GroupsShow01Payload,
        vta_sdk::openapi::GroupsShow01Response,
        vta_sdk::openapi::GroupsMembersAdd01Payload,
        vta_sdk::openapi::GroupsMembersAdd01Response,
        vta_sdk::openapi::GroupsMembersRemove01Payload,
        vta_sdk::openapi::GroupsMembersRemove01Response,
        vta_sdk::openapi::GroupsMembersList02Payload,
        vta_sdk::openapi::GroupsMembersList02Response,
        vta_sdk::openapi::GroupsJoin01Payload,
        vta_sdk::openapi::GroupsJoin01Response,
        vta_sdk::openapi::GroupsLeave01Payload,
        vta_sdk::openapi::GroupsLeave01Response,
        vta_sdk::openapi::BoardsCreate01Payload,
        vta_sdk::openapi::BoardsCreate01Response,
        vta_sdk::openapi::BoardsUpdate01Payload,
        vta_sdk::openapi::BoardsUpdate01Response,
        vta_sdk::openapi::BoardsDelete01Payload,
        vta_sdk::openapi::BoardsDelete01Response,
        vta_sdk::openapi::BoardsFacilitatorsAdd01Payload,
        vta_sdk::openapi::BoardsFacilitatorsAdd01Response,
        vta_sdk::openapi::BoardsFacilitatorsRemove01Payload,
        vta_sdk::openapi::BoardsFacilitatorsRemove01Response,
        vta_sdk::openapi::BoardsFacilitatorsList01Payload,
        vta_sdk::openapi::BoardsFacilitatorsList01Response,
        vta_sdk::openapi::BoardsList01Payload,
        vta_sdk::openapi::BoardsList01Response,
        vta_sdk::openapi::BoardsShow01Payload,
        vta_sdk::openapi::BoardsShow01Response,
        vta_sdk::openapi::BoardsIdeasPropose01Payload,
        vta_sdk::openapi::BoardsIdeasPropose01Response,
        vta_sdk::openapi::BoardsIdeasUpdate01Payload,
        vta_sdk::openapi::BoardsIdeasUpdate01Response,
        vta_sdk::openapi::BoardsIdeasWithdraw01Payload,
        vta_sdk::openapi::BoardsIdeasWithdraw01Response,
        vta_sdk::openapi::BoardsIdeasDecide01Payload,
        vta_sdk::openapi::BoardsIdeasDecide01Response,
        vta_sdk::openapi::BoardsIdeasSelect01Payload,
        vta_sdk::openapi::BoardsIdeasSelect01Response,
        vta_sdk::openapi::BoardsNotesAdd01Payload,
        vta_sdk::openapi::BoardsNotesAdd01Response,
        vta_sdk::openapi::BoardsNotesList01Payload,
        vta_sdk::openapi::BoardsNotesList01Response,
        vta_sdk::openapi::BoardsNotesWithdraw01Payload,
        vta_sdk::openapi::BoardsNotesWithdraw01Response,
        vta_sdk::openapi::BoardsNotesHide01Payload,
        vta_sdk::openapi::BoardsNotesHide01Response,
        vta_sdk::openapi::BadgesSettingsShow01Payload,
        vta_sdk::openapi::BadgesSettingsShow01Response,
        vta_sdk::openapi::BadgesSettingsUpdate01Payload,
        vta_sdk::openapi::BadgesSettingsUpdate01Response,
        vta_sdk::openapi::BadgesCreate01Payload,
        vta_sdk::openapi::BadgesCreate01Response,
        vta_sdk::openapi::BadgesUpdate01Payload,
        vta_sdk::openapi::BadgesUpdate01Response,
        vta_sdk::openapi::BadgesRetire01Payload,
        vta_sdk::openapi::BadgesRetire01Response,
        vta_sdk::openapi::BadgesPromote01Payload,
        vta_sdk::openapi::BadgesPromote01Response,
        vta_sdk::openapi::BadgesList01Payload,
        vta_sdk::openapi::BadgesList01Response,
        vta_sdk::openapi::BadgesShow01Payload,
        vta_sdk::openapi::BadgesShow01Response,
        vta_sdk::openapi::BadgesImagesUpload01Payload,
        vta_sdk::openapi::BadgesImagesUpload01Response,
        vta_sdk::openapi::BadgesImagesGet01Payload,
        vta_sdk::openapi::BadgesImagesGet01Response,
        vta_sdk::openapi::BadgesAwardsOffer01Payload,
        vta_sdk::openapi::BadgesAwardsOffer01Response,
        vta_sdk::openapi::BadgesAwardsWithdraw01Payload,
        vta_sdk::openapi::BadgesAwardsWithdraw01Response,
        vta_sdk::openapi::BadgesAwardsRevoke01Payload,
        vta_sdk::openapi::BadgesAwardsRevoke01Response,
        vta_sdk::openapi::BadgesClaimsCreate01Payload,
        vta_sdk::openapi::BadgesClaimsCreate01Response,
        vta_sdk::openapi::BadgesClaimsList01Payload,
        vta_sdk::openapi::BadgesClaimsList01Response,
        vta_sdk::openapi::BadgesClaimsWithdraw01Payload,
        vta_sdk::openapi::BadgesClaimsWithdraw01Response,
        vta_sdk::openapi::BadgesClaimsRedeem01Payload,
        vta_sdk::openapi::BadgesClaimsRedeem01Response,
        vta_sdk::openapi::BadgesAwardsShare01Payload,
        vta_sdk::openapi::BadgesAwardsShare01Response,
        vta_sdk::openapi::BadgesAwardsUnshare01Payload,
        vta_sdk::openapi::BadgesAwardsUnshare01Response,
        vta_sdk::openapi::BadgesAwardsList01Payload,
        vta_sdk::openapi::BadgesAwardsList01Response,
        vta_sdk::openapi::BadgesHoldersList01Payload,
        vta_sdk::openapi::BadgesHoldersList01Response,
        vta_sdk::openapi::EventsCalendarsCreate02Payload,
        vta_sdk::openapi::EventsCalendarsCreate02Response,
        vta_sdk::openapi::EventsCalendarsUpdate02Payload,
        vta_sdk::openapi::EventsCalendarsUpdate02Response,
        vta_sdk::openapi::EventsCalendarsList02Payload,
        vta_sdk::openapi::EventsCalendarsList02Response,
        vta_sdk::openapi::EventsCreate03Payload,
        vta_sdk::openapi::EventsCreate03Response,
        vta_sdk::openapi::EventsUpdate03Payload,
        vta_sdk::openapi::EventsUpdate03Response,
        vta_sdk::openapi::EventsPublish03Payload,
        vta_sdk::openapi::EventsPublish03Response,
        vta_sdk::openapi::EventsCancel03Payload,
        vta_sdk::openapi::EventsCancel03Response,
        vta_sdk::openapi::EventsDelete01Payload,
        vta_sdk::openapi::EventsDelete01Response,
        vta_sdk::openapi::EventsShow03Payload,
        vta_sdk::openapi::EventsShow03Response,
        vta_sdk::openapi::EventsList03Payload,
        vta_sdk::openapi::EventsList03Response,
        vta_sdk::openapi::EventsMineList02Payload,
        vta_sdk::openapi::EventsMineList02Response,
        vta_sdk::openapi::EventsAccessShow01Payload,
        vta_sdk::openapi::EventsAccessShow01Response,
        vta_sdk::openapi::EventsRegistrationsRegister02Payload,
        vta_sdk::openapi::EventsRegistrationsRegister02Response,
        vta_sdk::openapi::EventsRegistrationsWithdraw02Payload,
        vta_sdk::openapi::EventsRegistrationsWithdraw02Response,
        vta_sdk::openapi::EventsRegistrationsList02Payload,
        vta_sdk::openapi::EventsRegistrationsList02Response,
        vta_sdk::openapi::EventsRegistrationsDecide02Payload,
        vta_sdk::openapi::EventsRegistrationsDecide02Response,
        vta_sdk::openapi::EventsRegistrationsRemove02Payload,
        vta_sdk::openapi::EventsRegistrationsRemove02Response,
        vta_sdk::openapi::EventsHostsAppoint01Payload,
        vta_sdk::openapi::EventsHostsAppoint01Response,
        vta_sdk::openapi::EventsHostsRemove01Payload,
        vta_sdk::openapi::EventsHostsRemove01Response,
        vta_sdk::openapi::EventsHostsList01Payload,
        vta_sdk::openapi::EventsHostsList01Response,
        vta_sdk::openapi::EventsReport01Payload,
        vta_sdk::openapi::EventsReport01Response,
        vta_sdk::openapi::EventsInvitationsSend01Payload,
        vta_sdk::openapi::EventsInvitationsSend01Response,
        vta_sdk::openapi::EventsInvitationsList01Payload,
        vta_sdk::openapi::EventsInvitationsList01Response,
        vta_sdk::openapi::EventsInvitationsRespond01Payload,
        vta_sdk::openapi::EventsInvitationsRespond01Response,
        vta_sdk::openapi::EventsInvitationsRevoke01Payload,
        vta_sdk::openapi::EventsInvitationsRevoke01Response,
        vta_sdk::openapi::EventsInvitationsLinksCreate02Payload,
        vta_sdk::openapi::EventsInvitationsLinksCreate02Response,
        vta_sdk::openapi::EventsInvitationsLinksRevoke01Payload,
        vta_sdk::openapi::EventsInvitationsLinksRevoke01Response,
        vta_sdk::openapi::EventsInvitationsLinksRedeem01Payload,
        vta_sdk::openapi::EventsInvitationsLinksRedeem01Response,
        vta_sdk::openapi::EventsCheckinChallenge01Payload,
        vta_sdk::openapi::EventsCheckinChallenge01Response,
        vta_sdk::openapi::EventsCheckinRecord01Payload,
        vta_sdk::openapi::EventsCheckinRecord01Response,
        vta_sdk::openapi::EventsCheckinList01Payload,
        vta_sdk::openapi::EventsCheckinList01Response,
        vta_sdk::openapi::EventsOccurrencesUpdate01Payload,
        vta_sdk::openapi::EventsOccurrencesUpdate01Response,
        vta_sdk::openapi::EventsSeriesSplit01Payload,
        vta_sdk::openapi::EventsSeriesSplit01Response,
        vta_sdk::openapi::EventsTicketsShow01Payload,
        vta_sdk::openapi::EventsTicketsShow01Response,
        vta_sdk::openapi::EventsAttendanceShow01Payload,
        vta_sdk::openapi::EventsAttendanceShow01Response,
        vta_sdk::openapi::EventsGuestsRegister01Payload,
        vta_sdk::openapi::EventsGuestsRegister01Response,
        vta_sdk::openapi::EventsGuestsWithdraw01Payload,
        vta_sdk::openapi::EventsGuestsWithdraw01Response,
        vta_sdk::openapi::EventsOptoutsSet01Payload,
        vta_sdk::openapi::EventsOptoutsSet01Response,
        vta_sdk::openapi::EventsOptoutsList01Payload,
        vta_sdk::openapi::EventsOptoutsList01Response,
        vta_sdk::openapi::EventsAnnouncementsSend01Payload,
        vta_sdk::openapi::EventsAnnouncementsSend01Response,
        vta_sdk::openapi::EventsAnnouncementsList01Payload,
        vta_sdk::openapi::EventsAnnouncementsList01Response,
        vta_sdk::openapi::BookingBookingsBook01Payload,
        vta_sdk::openapi::BookingBookingsBook01Response,
        vta_sdk::openapi::BookingBookingsCancel01Payload,
        vta_sdk::openapi::BookingBookingsCancel01Response,
        vta_sdk::openapi::BookingBookingsList01Payload,
        vta_sdk::openapi::BookingBookingsList01Response,
        vta_sdk::openapi::BookingBookingsReschedule01Payload,
        vta_sdk::openapi::BookingBookingsReschedule01Response,
        vta_sdk::openapi::BookingBusyPut01Payload,
        vta_sdk::openapi::BookingBusyPut01Response,
        vta_sdk::openapi::BookingPagesCreate02Payload,
        vta_sdk::openapi::BookingPagesCreate02Response,
        vta_sdk::openapi::BookingPagesDelete01Payload,
        vta_sdk::openapi::BookingPagesDelete01Response,
        vta_sdk::openapi::BookingPagesHostsAccept01Payload,
        vta_sdk::openapi::BookingPagesHostsAccept01Response,
        vta_sdk::openapi::BookingPagesHostsLeave01Payload,
        vta_sdk::openapi::BookingPagesHostsLeave01Response,
        vta_sdk::openapi::BookingPagesList02Payload,
        vta_sdk::openapi::BookingPagesList02Response,
        vta_sdk::openapi::BookingPagesShow02Payload,
        vta_sdk::openapi::BookingPagesShow02Response,
        vta_sdk::openapi::BookingPagesUpdate02Payload,
        vta_sdk::openapi::BookingPagesUpdate02Response,
        vta_sdk::openapi::BookingSlotsList01Payload,
        vta_sdk::openapi::BookingSlotsList01Response,
        vta_sdk::openapi::ResourcesCreate02Payload,
        vta_sdk::openapi::ResourcesCreate02Response,
        vta_sdk::openapi::ResourcesUpdate02Payload,
        vta_sdk::openapi::ResourcesUpdate02Response,
        vta_sdk::openapi::ResourcesRetire01Payload,
        vta_sdk::openapi::ResourcesRetire01Response,
        vta_sdk::openapi::ResourcesShow02Payload,
        vta_sdk::openapi::ResourcesShow02Response,
        vta_sdk::openapi::ResourcesList02Payload,
        vta_sdk::openapi::ResourcesList02Response,
        vta_sdk::openapi::ResourcesSlotsList01Payload,
        vta_sdk::openapi::ResourcesSlotsList01Response,
        vta_sdk::openapi::ResourcesBookingsBook01Payload,
        vta_sdk::openapi::ResourcesBookingsBook01Response,
        vta_sdk::openapi::ResourcesBookingsDecide01Payload,
        vta_sdk::openapi::ResourcesBookingsDecide01Response,
        vta_sdk::openapi::ResourcesBookingsCancel01Payload,
        vta_sdk::openapi::ResourcesBookingsCancel01Response,
        vta_sdk::openapi::ResourcesBookingsList01Payload,
        vta_sdk::openapi::ResourcesBookingsList01Response,
        vta_sdk::openapi::EventsAttachmentsAdd01Payload,
        vta_sdk::openapi::EventsAttachmentsAdd01Response,
        vta_sdk::openapi::EventsAttachmentsEnter01Payload,
        vta_sdk::openapi::EventsAttachmentsEnter01Response,
        vta_sdk::openapi::EventsAttachmentsLeave01Payload,
        vta_sdk::openapi::EventsAttachmentsLeave01Response,
        vta_sdk::openapi::EventsAttachmentsList01Payload,
        vta_sdk::openapi::EventsAttachmentsList01Response,
        vta_sdk::openapi::EventsAttachmentsRemove01Payload,
        vta_sdk::openapi::EventsAttachmentsRemove01Response,
        vta_sdk::openapi::EventsMeetingActionsAdd01Payload,
        vta_sdk::openapi::EventsMeetingActionsAdd01Response,
        vta_sdk::openapi::EventsMeetingActionsList01Payload,
        vta_sdk::openapi::EventsMeetingActionsList01Response,
        vta_sdk::openapi::EventsMeetingActionsUpdate01Payload,
        vta_sdk::openapi::EventsMeetingActionsUpdate01Response,
        vta_sdk::openapi::EventsMeetingAgendaUpdate01Payload,
        vta_sdk::openapi::EventsMeetingAgendaUpdate01Response,
        vta_sdk::openapi::EventsMeetingMinutesApprove01Payload,
        vta_sdk::openapi::EventsMeetingMinutesApprove01Response,
        vta_sdk::openapi::EventsMeetingMinutesRecord01Payload,
        vta_sdk::openapi::EventsMeetingMinutesRecord01Response,
        vta_sdk::openapi::EventsMeetingMotionsOpen01Payload,
        vta_sdk::openapi::EventsMeetingMotionsOpen01Response,
        vta_sdk::openapi::EventsMeetingQuorumSet01Payload,
        vta_sdk::openapi::EventsMeetingQuorumSet01Response,
        vta_sdk::openapi::EventsMeetingQuorumShow01Payload,
        vta_sdk::openapi::EventsMeetingQuorumShow01Response,
        vta_sdk::openapi::EventsMeetingRolesAppoint01Payload,
        vta_sdk::openapi::EventsMeetingRolesAppoint01Response,
        vta_sdk::openapi::EventsMeetingRolesRemove01Payload,
        vta_sdk::openapi::EventsMeetingRolesRemove01Response,
        vta_sdk::openapi::EventsFeedbackAnswer01Payload,
        vta_sdk::openapi::EventsFeedbackAnswer01Response,
        vta_sdk::openapi::EventsFeedbackClose01Payload,
        vta_sdk::openapi::EventsFeedbackClose01Response,
        vta_sdk::openapi::EventsFeedbackCreate01Payload,
        vta_sdk::openapi::EventsFeedbackCreate01Response,
        vta_sdk::openapi::EventsFeedbackResults01Payload,
        vta_sdk::openapi::EventsFeedbackResults01Response,
        vta_sdk::openapi::EventsFeedbackShow01Payload,
        vta_sdk::openapi::EventsFeedbackShow01Response,
        vta_sdk::openapi::EventsSessionsCreate01Payload,
        vta_sdk::openapi::EventsSessionsCreate01Response,
        vta_sdk::openapi::EventsSessionsList01Payload,
        vta_sdk::openapi::EventsSessionsList01Response,
        vta_sdk::openapi::EventsSessionsRemove01Payload,
        vta_sdk::openapi::EventsSessionsRemove01Response,
        vta_sdk::openapi::EventsSessionsSeatsRelease01Payload,
        vta_sdk::openapi::EventsSessionsSeatsRelease01Response,
        vta_sdk::openapi::EventsSessionsSeatsReserve01Payload,
        vta_sdk::openapi::EventsSessionsSeatsReserve01Response,
        vta_sdk::openapi::EventsSessionsShow01Payload,
        vta_sdk::openapi::EventsSessionsShow01Response,
        vta_sdk::openapi::EventsSessionsUpdate01Payload,
        vta_sdk::openapi::EventsSessionsUpdate01Response,
        vta_sdk::openapi::EventsSpeakersAccept01Payload,
        vta_sdk::openapi::EventsSpeakersAccept01Response,
        vta_sdk::openapi::EventsSpeakersAppoint01Payload,
        vta_sdk::openapi::EventsSpeakersAppoint01Response,
        vta_sdk::openapi::EventsSpeakersDecline01Payload,
        vta_sdk::openapi::EventsSpeakersDecline01Response,
        vta_sdk::openapi::EventsSpeakersList01Payload,
        vta_sdk::openapi::EventsSpeakersList01Response,
        vta_sdk::openapi::EventsSpeakersRemove01Payload,
        vta_sdk::openapi::EventsSpeakersRemove01Response,
        vta_sdk::openapi::EventsMeetingShow01Payload,
        vta_sdk::openapi::EventsMeetingShow01Response,
        vta_sdk::openapi::EventsPollsAnswer02Payload,
        vta_sdk::openapi::EventsPollsAnswer02Response,
        vta_sdk::openapi::EventsPollsClose01Payload,
        vta_sdk::openapi::EventsPollsClose01Response,
        vta_sdk::openapi::EventsPollsCreate01Payload,
        vta_sdk::openapi::EventsPollsCreate01Response,
        vta_sdk::openapi::EventsPollsShow02Payload,
        vta_sdk::openapi::EventsPollsShow02Response,
        vta_sdk::openapi::EventsPublicationSet01Payload,
        vta_sdk::openapi::EventsPublicationSet01Response,
        vta_sdk::openapi::BadgesWallShow01Payload,
        vta_sdk::openapi::BadgesWallShow01Response,
        vta_sdk::openapi::BadgesMineList01Payload,
        vta_sdk::openapi::BadgesMineList01Response,
        vta_sdk::openapi::BadgesMineAccept01Payload,
        vta_sdk::openapi::BadgesMineAccept01Response,
        vta_sdk::openapi::BadgesMineDecline01Payload,
        vta_sdk::openapi::BadgesMineDecline01Response,
        vta_sdk::openapi::BadgesMineHide01Payload,
        vta_sdk::openapi::BadgesMineHide01Response,
        vta_sdk::openapi::BadgesMineShow01Payload,
        vta_sdk::openapi::BadgesMineShow01Response,
        vta_sdk::openapi::BadgesMineArrange01Payload,
        vta_sdk::openapi::BadgesMineArrange01Response,
        vta_sdk::openapi::BadgesKudosGive01Payload,
        vta_sdk::openapi::BadgesKudosGive01Response,
        vta_sdk::openapi::BadgesKudosList01Payload,
        vta_sdk::openapi::BadgesKudosList01Response,
        vta_sdk::openapi::GroupsRequestsList02Payload,
        vta_sdk::openapi::GroupsRequestsList02Response,
        vta_sdk::openapi::GroupsRequestsDecide01Payload,
        vta_sdk::openapi::GroupsRequestsDecide01Response,
        vta_sdk::openapi::GroupsManagersAdd01Payload,
        vta_sdk::openapi::GroupsManagersAdd01Response,
        vta_sdk::openapi::GroupsManagersRemove01Payload,
        vta_sdk::openapi::GroupsManagersRemove01Response,
        vta_sdk::openapi::ConfigDidHostingList01Payload,
        vta_sdk::openapi::ConfigDidHostingList01Response,
        vta_sdk::openapi::GroupsBindingsAdd01Payload,
        vta_sdk::openapi::GroupsBindingsAdd01Response,
        vta_sdk::openapi::GroupsBindingsRemove01Payload,
        vta_sdk::openapi::GroupsBindingsRemove01Response,
        vta_sdk::openapi::GroupsBindingsList01Payload,
        vta_sdk::openapi::GroupsBindingsList01Response,
        vta_sdk::openapi::DirectoryCardPresent01Payload,
        vta_sdk::openapi::DirectoryCardPresent01Response,
        vta_sdk::openapi::DirectoryNotesAppend01Payload,
        vta_sdk::openapi::DirectoryNotesAppend01Response,
        vta_sdk::openapi::DirectoryNotesList02Payload,
        vta_sdk::openapi::DirectoryNotesList02Response,
        vta_sdk::openapi::DirectoryNotesExport01Payload,
        vta_sdk::openapi::DirectoryNotesExport01Response,
        vta_sdk::openapi::DirectoryExport02Payload,
        vta_sdk::openapi::DirectoryExport02Response,
        vta_sdk::openapi::RoomsCommunityMembersList02Payload,
        vta_sdk::openapi::RoomsCommunityMembersList02Response,
        // Where rooms' files are kept (`trust_tasks::storage_tasks`), signed
        // documents only.
        vta_sdk::openapi::RoomsStorageAssign02Payload,
        vta_sdk::openapi::RoomsStorageAssign02Response,
        vta_sdk::openapi::RoomsStorageMigrate03Payload,
        vta_sdk::openapi::RoomsStorageMigrate03Response,
        vta_sdk::openapi::StorageConfigsList02Response,
        vta_sdk::openapi::StorageConfigsGet02Response,
        vta_sdk::openapi::StorageConfigsCreate03Payload,
        vta_sdk::openapi::StorageConfigsCreate03Response,
        vta_sdk::openapi::StorageCredentialsSet03Payload,
        vta_sdk::openapi::StorageCredentialsSet03Response,
        vta_sdk::openapi::StorageCredentialsSet03Cleartext,
        vta_sdk::openapi::StorageCredentialsRecipient01Response,
        vta_sdk::openapi::StorageCredentialsRecipient02Response,
        vta_sdk::openapi::StorageCredentialsRecipient04Response,
        vta_sdk::openapi::StorageConfigsUpdate03Payload,
        vta_sdk::openapi::StorageConfigsUpdate03Response,
        vta_sdk::openapi::StorageConfigsRetire03Response,
        vta_sdk::openapi::StorageConfigsProbe01Response,
        crate::audit_ops::AuditListResponse,
        crate::config_store::EffectiveConfig,
        crate::community::ops::config::PatchResponse,
        crate::community::ops::config::ReloadResponse,
        crate::community::ops::config::RestartResponse,
        crate::install::ops::invites::ListInvitesResponse,
        crate::install::ops::invites::CreateInviteResponse,
        crate::install::ops::invites::RevokeInviteResponse,
        auth::SessionListResponse,
        auth::RevokeSessionResponse,
        // The console's bearer → cookie bridge and an administrator's own
        // passkeys (`trust_tasks::{admin_session_tasks,admin_passkey_tasks}`),
        // signed documents only since #1641's last batch.
        auth::AdminSessionResponse,
        auth::WhoamiResponse,
        auth::SessionView,
        crate::auth::admin_passkeys::ListResponse,
        crate::auth::admin_passkeys::RegisteredCredential,
        // A passkey's attestation record, as the listings carry it (the
        // console's admin-list and member-portal views read it too).
        crate::passkey_attestation::PasskeyListingExt,
        crate::passkey_attestation::PasskeyListingWebauthnExt,
        crate::passkey_attestation::PasskeyRequirementStatus,
        crate::passkey_attestation::PasskeyRequirementRole,
        crate::passkey_attestation::PasskeyRequirementLevel,
        // The member portal's passkey listing (`GET /v1/member/passkeys`).
        crate::routes::member_portal::MemberPasskey,
        crate::routes::member_portal::ListedMemberPasskey,
        crate::passkey_attestation::PasskeyAttestation,
        crate::passkey_attestation::PasskeyAttestationTrust,
        crate::passkey_attestation::PasskeyAttestationReason,
        crate::passkey_attestation::PasskeyAttestationType,
        crate::passkey_attestation::PasskeyAttestationTrustSource,
        crate::auth::admin_passkeys::RegisterStartResponse,
        crate::auth::admin_passkeys::RegisterFinishResponse,
        crate::auth::admin_passkeys::RevokeStartResponse,
        crate::auth::admin_passkeys::RevokeFinishResponse,
        // The community verbs the console signs (`trust_tasks::community_tasks`).
        crate::community::ops::profile::CommunityProfileResponse,
        crate::ceremony::listing::CeremonyListResponse,
        vti_common::pagination::Paginated<crate::endorsement_types::EndorsementType>,
        crate::recognition::admin::RecognitionCheck,
        crate::members::ops::read::RemovedMembersResponse,
        crate::members::ops::read::MemberEnvelope,
        crate::members::ops::request_vmc::RequestVmcResponse,
        crate::join::ops::read::JoinRequestEnvelope,
        crate::relationships::ops::RelationshipsGraph,
        crate::join::invitations::IssueInvitationResponse,
        crate::join::invitations::InvitationListResponse,
        crate::join::invitations::RevokeResponse,
        vta_sdk::openapi::InvitationDeliver01Payload,
        vta_sdk::openapi::InvitationDeliver01Response,
        // The verbs whose shapes are documented for codegen though every
        // bearer route is gone: the roster and join queue, a member's
        // credentials, the join decision, a vetter grant, and the policy log.
        vti_common::pagination::Paginated<crate::members::ops::read::MemberResponse>,
        vti_common::pagination::Paginated<crate::join::JoinRequest>,
        vta_sdk::openapi::MemberCredentials01Response,
        crate::join::ops::decide::DecideResponse,
        vta_sdk::openapi::VetterGrant01Response,
        crate::policy::ops::read::PolicyListResponse,
        crate::policy::ops::read::PolicyModuleResponse,
        crate::policy::ops::admin::UploadResponse,
        crate::policy::PolicyPurpose,
        // The administration surfaces the console signs (`trust_tasks::surface_tasks`).
        crate::join::ops::read::JoinRequestVettingResponse,
        crate::join::ops::read::JoinRequestVetting,
        crate::join::ops::read::JoinRequestVettingStatement,
        // The join criteria, as the console registers and lists them
        // (`vtc/schemas/accepts/{register,list}/0.2`) and as applicants read
        // them (`vtc/join-requests/manifest/0.4`).
        vta_sdk::openapi::AcceptsRegister02Payload,
        vta_sdk::openapi::AcceptsList02Response,
        vta_sdk::openapi::JoinManifest04Response,
        rooms::HostedRoom,
        // The custom-endorsement reads/revoke the console signs
        // (`vtc/endorsements/{list,show,revoke}/0.1`) — bearer REST routes for
        // all three had no caller once the spine dispatched them (tt-tf#689)
        // and were removed.
        crate::endorsements::ops::EndorsementRow,
        vti_common::pagination::Paginated<crate::endorsements::ops::EndorsementRow>,
        crate::endorsements::ops::EndorsementEnvelope,
        crate::endorsements::ops::RevokeResponse,
        // The admin resend-on-behalf the console signs
        // (`vtc/vetting/vetters/resend/0.2`) — its admin-only bearer REST
        // route had no caller once the spine dispatched it (tt-tf#689) and
        // was removed.
        vta_sdk::openapi::VetterResend02Response,
        // The vetting admin reads the console signs
        // (`vtc/vetting/vetters/grants/list/0.1`, `vtc/vetting/auto-grant/
        // {show,update}/0.1`, `vtc/vetting/revocations/list/0.1`,
        // `trust_tasks::surface_tasks`) — their admin-only bearer REST routes
        // had no caller left once `vtc-client` and the admin console signed
        // them instead, so nothing else forces these shapes into the spec any
        // more; the admin-ui's generated wire types still need them.
        vta_sdk::protocols::vetting::VetterGrantRow,
        vta_sdk::protocols::vetting::VetterProfileSummary,
        vta_sdk::protocols::vetting::GrantOrigin,
        vta_sdk::protocols::vetting::AutoGrantStatus,
        vta_sdk::protocols::vetting::AutoGrantConfig,
        vta_sdk::protocols::vetting::AutoGrantSweep,
        crate::vetting::ops::VettingRevocationRow,
        crate::vetting::ops::RevocationReviewState,
    )),
)]
pub struct ApiDoc;

/// The schemas of the `website` feature, kept out of [`ApiDoc`] because its
/// derive cannot leave out single schemas by feature.
#[cfg(feature = "website")]
#[derive(OpenApi)]
#[openapi(components(schemas(
    // The website admin verbs the console signs
    // (`vtc/website/{files/list,files/delete,generations/list,rollback}/0.1`,
    // `trust_tasks::website_tasks`) — every bearer REST route for these had
    // no caller once vtc-client/cnm-cli/admin-ui moved onto the signed door.
    crate::website::ops::files::ListResponse,
    crate::website::ops::files::FileEntry,
    crate::website::ops::files::DeleteResponse,
    crate::website::ops::generations::GenerationsResponse,
    crate::website::ops::generations::GenerationRow,
    crate::website::ops::generations::RollbackResponse,
)))]
struct WebsiteSchemas;

/// The document the routes are added to: [`ApiDoc`] and the schemas of the
/// features in this build.
fn api_doc() -> utoipa::openapi::OpenApi {
    #[allow(unused_mut)]
    let mut doc = ApiDoc::openapi();
    #[cfg(feature = "website")]
    doc.merge(WebsiteSchemas::openapi());
    doc
}

/// Registers the `bearer_jwt` HTTP-bearer security scheme referenced by
/// authenticated operations' `security(("bearer_jwt" = []))`.
struct SecurityAddon;

impl utoipa::Modify for SecurityAddon {
    fn modify(&self, openapi: &mut utoipa::openapi::OpenApi) {
        use utoipa::openapi::security::{HttpAuthScheme, HttpBuilder, SecurityScheme};
        let components = openapi.components.get_or_insert_with(Default::default);
        components.add_security_scheme(
            "bearer_jwt",
            SecurityScheme::Http(
                HttpBuilder::new()
                    .scheme(HttpAuthScheme::Bearer)
                    .bearer_format("JWT")
                    .build(),
            ),
        );
    }
}

/// Serve the assembled OpenAPI document as JSON at `GET /openapi.json`.
/// Unauthenticated by design — it describes the API shape, not any secret.
async fn serve_openapi(api: utoipa::openapi::OpenApi) -> axum::Json<utoipa::openapi::OpenApi> {
    axum::Json(api)
}

/// The assembled OpenAPI document describing the VTC REST surface.
///
/// Built from the same [`build_api_chain`] assembly that wires the live
/// routes — every handler registered via [`task_routes`]`(routes!(...))`
/// contributes its operation — so the document cannot drift from what the
/// service serves. The API surface is nested under the `/v1` mount exactly as
/// [`assemble`] mounts the live router; `OpenApiRouter::nest` composes the
/// documented paths the same way. Served at `GET /openapi.json`.
///
pub fn openapi_spec() -> utoipa::openapi::OpenApi {
    OpenApiRouter::<AppState>::with_openapi(api_doc())
        .nest("/v1", build_api_chain(&RoutingConfig::default(), &[]))
        .split_for_parts()
        .1
}

/// Global API surface body cap (Phase 5 M5.1.4 — §14.4 runtime
/// guard). Matches the VTA's `MAX_BODY_SIZE`. Website management
/// routes (M5.5) override per-route with larger caps via
/// `DefaultBodyLimit::disable() + RequestBodyLimitLayer::new(...)`.
pub const MAX_BODY_SIZE: usize = 1024 * 1024;

/// Tighter body cap for unauthenticated routes. Aligned with
/// `vta-service`'s `UNAUTH_BODY_SIZE` — generous enough for a
/// JWE / sealed-transfer envelope but small enough to reject 1 MB
/// blob floods that the rate limiter alone cannot starve out.
pub const UNAUTH_BODY_SIZE: usize = 64 * 1024;

/// Attach the static Trust-Task URL gate to a `routes!(...)` group in one call.
///
/// Collapses the former two-step `let <name> = TrustTask::new(<url>).expect(...)`
/// declaration + `task_routes(routes!(handler), <name>)` usage into a single
/// `tt(routes!(handler), <url>)`, so each mount reads as "handler(s) → their
/// Trust-Task URL" on one line and the URL lives at the route, not in a separate
/// block at the top of the builder.
fn tt(
    routes: utoipa_axum::router::UtoipaMethodRouter<AppState>,
    url: &'static str,
) -> utoipa_axum::router::UtoipaMethodRouter<AppState> {
    task_routes(routes, TrustTask::new(url).expect("static Trust-Task URL"))
}

/// Build the public router with default routing (path mode, `/v1`
/// API mount, `/admin` UX placeholder, `/` website fallback).
///
/// Convenience wrapper around [`router_with`] for integration-test
/// fixtures and any caller that doesn't carry a [`RoutingConfig`].
/// Production startup goes through [`router_with`] from `server.rs`
/// so operator-supplied mount overrides take effect.
pub fn router() -> Router<AppState> {
    #[cfg(feature = "website")]
    {
        router_with(&RoutingConfig::default(), Default::default())
    }
    #[cfg(not(feature = "website"))]
    {
        router_with(&RoutingConfig::default())
    }
}

/// Build the public router with operator-supplied routing config
/// (Phase 5 M5.1.1). Three logical surfaces under one
/// [`axum::Router`]:
///
/// - **API** (`routing.api.mount`, default `/v1`): the existing
///   [`TrustTaskRouter`]-built handler set. Every mutating + read
///   handler the daemon ships lives here. Phase 5 keeps handler
///   attach order identical to Phase 0–4; only the prefix moves
///   from inline `/v1/...` literals to a single `nest` boundary.
/// - **Admin UX** (`routing.admin_ui.mount`, default `/admin`):
///   placeholder router that returns 503 until M5.7 lands the
///   baked SPA. The mount is reserved so cookie-scope isolation
///   (§9.3) doesn't have to wait for the SPA to exist.
/// - **Website** (`routing.website.mount`, default `/`):
///   placeholder fallback that returns 503 until M5.4 lands the
///   filesystem-backed static handler. When the website mount is
///   `/`, attached as a catch-all fallback; otherwise nested.
///
/// `/health` is the **single** Trust-Task-exempt endpoint — kept
/// at the parent-router root (above every nest boundary) so
/// monitoring integration stays trivial regardless of routing
/// mode.
#[cfg(feature = "website")]
pub fn router_with(
    routing: &RoutingConfig,
    website: crate::website::WebsiteSource,
) -> Router<AppState> {
    router_with_inner(routing, website, &[])
}

/// The router, with the per-IP limiters attributing clients through
/// `trust_xff_cidrs`.
///
/// # Panics
///
/// If `trust_xff_cidrs` holds a range covering every address (`0.0.0.0/0`,
/// `::/0`). Configuration loading refuses one, so only a list built in code
/// can reach this.
#[cfg(feature = "website")]
pub fn router_with_xff(
    routing: &RoutingConfig,
    website: crate::website::WebsiteSource,
    trust_xff_cidrs: &[IpNetwork],
) -> Router<AppState> {
    router_with_inner(routing, website, trust_xff_cidrs)
}

#[cfg(not(feature = "website"))]
pub fn router_with(routing: &RoutingConfig) -> Router<AppState> {
    router_with_inner(routing, &[])
}

/// The router, with the per-IP limiters attributing clients through
/// `trust_xff_cidrs`.
///
/// # Panics
///
/// If `trust_xff_cidrs` holds a range covering every address (`0.0.0.0/0`,
/// `::/0`). Configuration loading refuses one, so only a list built in code
/// can reach this.
#[cfg(not(feature = "website"))]
pub fn router_with_xff(routing: &RoutingConfig, trust_xff_cidrs: &[IpNetwork]) -> Router<AppState> {
    router_with_inner(routing, trust_xff_cidrs)
}

#[cfg(not(feature = "website"))]
fn router_with_inner(routing: &RoutingConfig, trust_xff_cidrs: &[IpNetwork]) -> Router<AppState> {
    // `build_api_chain` returns an `OpenApiRouter` (the single source of truth
    // for both routes and `/openapi.json`); split off the served axum `Router`
    // for `assemble` to nest. The OpenAPI document is rebuilt from the same
    // assembly by [`openapi_spec`] (which `assemble` serves), so the two cannot
    // drift.
    let api_chain = build_api_chain(routing, trust_xff_cidrs)
        .split_for_parts()
        .0;
    with_csrf(assemble(routing, api_chain))
}

#[cfg(feature = "website")]
fn router_with_inner(
    routing: &RoutingConfig,
    website: crate::website::WebsiteSource,
    trust_xff_cidrs: &[IpNetwork],
) -> Router<AppState> {
    let api_chain = build_api_chain(routing, trust_xff_cidrs)
        .split_for_parts()
        .0;
    with_csrf(assemble_with_website(routing, api_chain, website))
}

/// Attach the CSRF double-submit + `Sec-Fetch-Site` middleware
/// (Phase 5 M5.2.2). Applied here in the canonical router builder
/// — not in `server.rs` — so every integration test exercises CSRF
/// exactly as production does (P3.2). The matcher in `routing::csrf`
/// compares against the post-nest URI, so the layer must sit outside
/// the `/v1` nest, which it does (the assembled router is the full
/// path surface). `server.rs` wraps this with host-dispatch / CORS /
/// trace / timeout, leaving the inner→outer ordering identical to the
/// previous in-`server.rs` placement.
fn with_csrf(app: Router<AppState>) -> Router<AppState> {
    app.layer(axum::middleware::from_fn(crate::routing::csrf::enforce))
}

/// Build the merged API+unauth surface. Identical shape regardless
/// of the `website` feature; `routing` is currently unused inside
/// the chain (the API mount prefix is applied by [`assemble`] /
/// [`assemble_with_website`]) but threaded through so a future
/// per-mount override can land without changing this function's
/// signature.
fn build_api_chain(
    _routing: &RoutingConfig,
    trust_xff_cidrs: &[IpNetwork],
) -> OpenApiRouter<AppState> {
    // Canonical cross-cutting auth tasks from trusttasks-tf. The legacy
    // openvtc/vtc/auth/legacy/* slugs were VTC-specific reimplementations
    // of primitives that VTA + did-hosting also have; consolidating here
    // so a multi-service deployment can use one client library.
    // Browser-SPA convenience surface: `sign-out`
    // revokes the session and clears the browser cookies in one trip; it
    // is on the unauthenticated chain because it also answers a session
    // that has already ended.
    // Audit log list — super-admin only since envelopes carry
    // plaintext DIDs.
    // Admin invites — REST surface for `vtc admin invite`. Single
    // Trust Task covers GET + POST on `/admin/invites` (same Phase-0
    // workaround community/profile + admin/config use); DELETE on
    // `/admin/invites/{jti}` has its own Trust Task since it's on a
    // distinct mount.
    // `members_update` (`members/update/1.0`) shares the
    // `members/{did}` mount with `show` for now — TrustTaskRouter
    // doesn't support per-method Trust-Task selectors yet
    // (same Phase-0 workaround `admin/config` + `community/profile`
    // use). When that lands, split show + update.
    // `members_admin_remove` (`members/admin-remove/1.0`) shares
    // the `members/{did}` mount with show + update for now —
    // TrustTaskRouter doesn't support per-method Trust-Task
    // selectors yet. The standalone task exists on disk +
    // index.json so the soft-gate surface stays complete.
    // POST + GET share `/v1/join-requests`, each carrying its own Trust
    // Task. The earlier note here said enforcement had to collapse onto
    // `submit` until TrustTaskRouter gained per-method selectors; that
    // was mistaken — `task_routes` layers the *method* router and axum
    // merges same-path routers per method, so both verbs are enforced
    // independently.
    // The unauthenticated `/join-requests` POST submit and `/status` move to
    // `build_unauth_routes` (P0.5) so the governor + 64 KiB cap apply; their
    // Trust Tasks are declared there. (`accept` is gone — retired upstream,
    // folded into `members/vmc` + `requestId`.) The admin GET list shares the
    // `/join-requests` path with the governed POST but carries its own
    // `join-requests/list/0.2` task (axum merges same-path method routers
    // per method).
    // Policies (Phase 2 M2.3). Three distinct Trust Tasks for the
    // three POST endpoints — upload, activate, test — so SIEM
    // filters + soft-gate consumers can target each precisely.
    // Phase 4 M4.3 + M4.4 — personhood lifecycle.
    // `members_personhood_revoke` (`members/personhood/revoke/1.0`)
    // exists on disk + in index.json so the soft-gate surface
    // stays complete, but the DELETE method shares the
    // `members/personhood/assert/1.0` mount at the router
    // layer pending per-method selectors. Same workaround as
    // `members/{did}` show + update + admin-remove.
    // Phase 4 M4.6 — VRC trust-graph endpoints.
    // Phase 4 M4.8 — endorsement type registry + custom
    // endorsement CRUD. Each verb carries its own canonical
    // task (same-path verbs are enforced per method — see
    // `vti_common::trust_task::openapi`).
    // `endorsements_show` + `endorsements_revoke` share the
    // `endorsements/{id}` mount with the Trust Task header
    // pinned to the `show` variant. Standalone tasks ship on
    // disk + in index.json so the soft-gate surface stays
    // complete (same workaround as members/{did}, etc.).
    // Phase 3 M3.8 — trust-registry reconciler diagnostics.
    // Admin-gated (not super-admin) so on-call ops can read
    // queue depth + RTBF-batched + failed counts without the
    // super-admin role.
    // Phase 3 M3.10 — cross-community session mint. The Trust
    // Task declaration moved to `build_unauth_routes` so the
    // handler sits behind the per-IP limiter + the 64 KB body
    // cap — it's an unauthenticated endpoint that does DID
    // resolution + outbound HTTP fetch + Rego policy eval +
    // session-JWT mint, all driven by attacker-controlled VAC/VMC
    // JSON, and it was previously exposed on the 1 MB / no-rate-
    // limit main chain.
    // Read endpoints (M2.4). GET /v1/policies and
    // GET /v1/policies/{id} share their mounts with the POST
    // /v1/policies upload and POST /v1/policies/{id}/activate
    // endpoints respectively — TrustTaskRouter doesn't yet support
    // per-method selectors (same workaround community/profile,
    // admin/config, members/{did}, join-requests use). The
    // standalone `policies/list/1.0` + `policies/show/1.0` Trust
    // Tasks exist on disk + in index.json so the soft-gate
    // surface stays complete; the wire enforcement collapses to
    // the POST task on the shared mount.

    let api = OpenApiRouter::<AppState>::new()
        // The git namespace family has no REST route at all: every mutation
        // and every read — the administrator's view, the namespace and
        // repository listings, the break-glass list, each repository's
        // drift, the rights lists, the bridge job queue, the Trust Registry
        // projection, the linked-account roster and the activity feed alike
        // — is a signed `git-ns/*` Trust Task on the document endpoint
        // (`git_ns::admin_reads`, `git_ns::tasks`), authorized by the
        // signer's own git rights or ACL capability.
        // BitstringStatusList publication (M2.11). Trust-Task-
        // exempt — external verifiers don't carry our extension
        // header (same rationale as `did.jsonl`).
        .routes(routes!(status_lists::show))
        // Auth routes. `POST /v1/auth/{challenge,authenticate,refresh}`
        // are unauthenticated and live in `build_unauth_routes` so the
        // per-IP limiter + tighter body cap apply. The two
        // session-management endpoints below are authenticated and
        // stay on the main chain.
        //
        // The session listing and revocation are the signed
        // `auth/sessions/list/0.1` and `auth/revoke-session/0.2`, served by the
        // spine (`trust_tasks::admin_tasks`) on every transport; neither has a
        // route. Nor has `auth/whoami/0.1`: it is answered on the spine
        // (`trust_tasks::whoami_tasks`) for the key a sign-in bound to the
        // session, never for a cookie (#1641).
        //
        // Sign-out is on the unauthenticated chain (`build_unauth_routes`):
        // it answers a caller whose session has already ended.
        // Audit log (super-admin only): `audit/list` and `audit/verify` are
        // signed documents only.
        // Config lives at `/v1/admin/config` on canonical `config/{show,patch}`.
        // The pre-MVP `GET, PATCH /v1/config` surface is gone (#710): every field
        // it carried has a canonical owner — `vtc_did` / `vtc_name` /
        // `vtc_description` on `vtc/community/profile/{show,update}`,
        // `public_url` in the config-store overlay reached through
        // `config/{show,patch}`.
        // The ACL has no route: the five `acl/*` tasks are signed documents
        // served only at `POST /v1/trust-tasks` (`trust_tasks::acl_tasks`),
        // on every transport.
        //
        // Community profile. The read (`vtc/community/profile/show/0.1`) and the
        // edit (`vtc/community/profile/update/0.1`) are signed documents only.
        // Public read of the community profile. Trust-Task-exempt and
        // unauthenticated — visitors landing on the default public
        // website need the community's name + description + DIDs to
        // render before any session exists. Curated subset only (no
        // extensions, no registry status).
        .routes(routes!(community::profile::get_public_profile))
        // The community DID as a QR code, for a wallet to scan off the landing
        // page. Public for the same reason as the profile: it is the same DID.
        .routes(routes!(community::did_qr::get_did_qr))
        // The logo the community stored (`vtc/community/logo/update/0.1`),
        // served from its own origin because its pages admit images from
        // nowhere else. Public for the same reason as the profile.
        .routes(routes!(community::logo::get_logo))
        // Community branding (`vtc/community/branding/{show,update}/0.1`) and
        // what the community asks an applicant to tell it about themselves
        // (`vtc/community/requested-attributes/{show,update}/0.1`), both
        // published on `join-requests/manifest/0.4`, are signed documents
        // only now (`trust_tasks::surface_tasks`) — their admin-only bearer
        // REST mounts had no caller left once `vtc-client` and the admin
        // console signed them instead.
        // Whether the join manifest answers a caller this community cannot
        // identify (`vtc/community/join-discovery/{show,update}/0.1`) — not a
        // member of the profile, whose `show` response is a published schema
        // that permits no new ones. A signed document only, with no route.
        // The runtime configuration (`config/{show,patch,reload,restart}/0.1`)
        // has no route: each is a signed document served by the spine
        // (`trust_tasks::admin_tasks`) on every transport.
        // Export / import (`vtc/config/{export,import}/0.1`) have no route
        // here: both declare `proof` REQUIRED and are served only as signed
        // documents at `POST /v1/trust-tasks` (#1641 phase 2, batch 3). Their
        // bearer routes were removed rather than kept transitional, because no
        // client called them.
        // Install claim (`vtc/install/claim/{start,finish}/0.2`) and admin
        // bootstrap (`vtc/admin/bootstrap/0.1`, M0.6.2 — closes the install
        // carve-out and writes the first admin ACL entry) are signed
        // documents only now (`trust_tasks::install_tasks`): each verb's own
        // bearer artifact (the install JWT, the `registrationId` `start`
        // minted, the setup-session JWT) is the credential, so no proof is
        // required and no REST route binds them. Their dedicated,
        // `Trust-Task`-header-gated REST mounts had no caller once the admin
        // console signed the documents instead.
        // An administrator's own passkeys (M0.6.3) — `auth/passkey/list/0.1`,
        // `enroll/{start,finish}/0.2`, `revoke/{start,finish}/0.1` — have no
        // route: each declares `proof` REQUIRED and is served only as a signed
        // document by the spine (`trust_tasks::admin_passkey_tasks`), on every
        // transport. The `/v1/admin/passkeys/*` bearer routes were removed
        // with #1641's last batch, once the console signed them.
        // Members' step-up passkeys (`crate::step_up_passkey`) have no route
        // here: issuing, redeeming, revoking and an administrator's listing
        // (`auth/passkey/admin-list/0.1`) are Trust Tasks served only by the
        // spine (`trust_tasks::step_up_passkey_tasks`), on every transport.
        // The console's signing keys are `auth/signing-key/*` on the spine
        // (`trust_tasks::signing_key_tasks`), and have no route.
        // Admin invites (`vtc/admin/invites/{list,create,revoke}/0.1`) have no
        // route: each is a signed document served by the spine
        // (`trust_tasks::admin_tasks`) on every transport.
        // A self-hosted community's own DID log (Keyring VTI-35) is the signed
        // `did-management/did/register/0.1` document only — see
        // `admin::did_register`.
        // Directory ceremony (read-only field projection via the
        // ceremony decision pipeline).
        // Ceremony registry — the admin-UI renders its flow + simulator
        // from these manifests (purpose / fields / facts template).
        // Members (Phase 1 M1.4–M1.6). The roster (`vtc/members/list/0.2`) is a
        // signed document only.
        // Departed (tombstoned/historical) members. The literal `/removed`
        // must precede the `/{did}` catchall so axum's path-trie doesn't route
        // "removed" as a DID. The purge (`vtc/members/purge/0.1`) and a
        // member's own departure (`vtc/members/self-remove/0.1`) have no
        // route: both are signed documents only.
        // Renewal (M2.13) is a signed document only
        // (`vtc/members/renew/0.1`, `trust_tasks::member_tasks`); the bearer
        // REST route it once also served had no caller once the spine
        // dispatched it (#1809) and was removed.
        //
        // DID rotation (M2.15.1) is likewise a signed document only —
        // `vtc/members/rotate-challenge/0.1` opens the two-step ceremony,
        // `vtc/members/rotate/0.1` applies the co-signed swap atomically —
        // for the same reason.
        // Reciprocal-VMC request — ask an active member to issue + send the
        // member → community half of the membership pair. The member replies
        // asynchronously over the `members/vmc/1.0` DIDComm surface.
        // Phase 4 M4.3 + M4.4 — personhood lifecycle. The challenge, the
        // assertion and the revoke are all signed documents only
        // (`vtc/members/personhood/{challenge,assert,revoke}/0.1`); the
        // revoke's bearer REST route had no caller once the spine dispatched
        // it (#1809) and was removed.
        // Phase 4 M4.6 — the VRC trust-graph member list
        // (`vtc/relationships/list/0.3`) is a signed document only; its
        // bearer REST route lost its last caller (the admin console) when
        // that console moved onto the signed door and was removed.
        // #1215 — the membership pair's bodies for one member
        // (`vtc/members/credentials/0.1`) is a signed document only.
        // Admin connections-graph view — the member-relationship (VRC) graph.
        //
        // Relationship revoke (`vtc/relationships/{revoke/0.1,revoke/0.2}`) is
        // a signed document only. `0.1` kept a bearer REST route because it
        // could reach only two of the three capacities the bearer route
        // authorized — the edge's own issuer, or an administrator — and not
        // the third: a `VrcRevokeAuthorization` proving control of a pairwise
        // relationship DID. `0.2` (trustoverip/dtgwg-trust-tasks-tf#689) adds
        // that as an optional `pop` bound to the document's own `id` rather
        // than to a REST session, so the signed door now reaches all three
        // and the REST route was removed (see `trust_tasks::member_tasks`'s
        // `handle_relationships_revoke_v0_2`).
        // Suspend and restore (#1079) are `vtc/relationships/{suspend,restore}`
        // on the spine (`trust_tasks::surface_tasks`), and have no route.
        // The persona annotation (VPC, #1067) has no route: it had no Trust
        // Task specification and no caller, and how a VPC binds to an edge is
        // still open upstream (trustoverip/dtgwg-cred-spec#9). Stored edges
        // keep their `persona` field; see
        // `docs/05-design-notes/vpc-persona-annotation.md`.
        // Phase 4 M4.8.1 — operator-uploaded endorsement type registry. The
        // listing is REST; `register` and `delete` are signed documents only.
        // The community schema store (Issues + Accepts registry) is
        // `vtc/schemas/*` on the spine, and has no route.
        // Phase 4 M4.8.2-4 — custom endorsement issuance, retrieval and
        // revocation (`vtc/endorsements/{issue,list,show,revoke}/0.1`) are
        // all signed documents only now: each bearer REST route had no
        // caller once the spine dispatched it and was removed (issuance,
        // #1809; retrieval and revocation, tt-tf#689).
        // Invitation Credential (VIC) issuance + listing — the operator side of
        // the VIC auto-join ceremony. Admin / Moderator / Issuer. POST + GET on
        // /invitations share the `issue/1.0` mount; the standalone `list/1.0`
        // task is declared on disk for the soft-gate surface.
        // Split per method, as with admin/invites above: issuance returns a
        // bearer credential, listing must never re-disclose one. The old
        // shared `issue/1.0` mount could not state both contracts.
        // Revoke an outstanding invitation (flips its revocation bit).
        // Get an issued invitation to the DID it admits: push an offer to it,
        // or return the offer for a QR code (Keyring VTI-21 / VTI-32).
        // Recognition (trust-graph) lookup — admin window into TRQP recognise.
        // Naming vetters (`vtc/vetting/vetters/grant/0.1`, OpenVTC vetting
        // design §10) is a signed document only, withdrawn through
        // endorsements/revoke.
        // The vetter registry's admin surface. Resend
        // (`vtc/vetting/vetters/resend/0.2`) is a signed document only:
        // `0.1` enforces the task a vetter sends for themselves, `0.2` adds
        // the `memberDid` an administrator names to resend on a vetter's
        // behalf (tt-tf#689) — what let the admin-only REST resend route
        // retire. The grant listing (`vtc/vetting/vetters/grants/list/0.1`),
        // the automatic-grant configuration
        // (`vtc/vetting/auto-grant/{show,update}/0.1`) and the withdrawal
        // notices (`vtc/vetting/revocations/list/0.1`) are signed documents
        // only too now (`trust_tasks::surface_tasks`) — their admin-only
        // bearer REST mounts had no caller left once `vtc-client` and the
        // admin console signed them instead.
        // The public listing (`vtc/vetting/vetters/list/0.1`) has no route:
        // the console sends the same signed document an applicant does.
        // The by-DID lookup the listing cannot answer (`vetters/show/0.1`,
        // #1651) is a signed document only.
        ;
    // Hidden-vetter admission (development branch `zkp-pcs`): derive this
    // community's PCS keys and publish them on a criterion. Was admin REST
    // here; it is `vtc/vetting/hidden/publish/0.1` now, on the spine like
    // every other admin verb, behind the same `vetting-pcs` feature.
    // A member's update and removal (`vtc/members/{update,admin-remove}/0.1`)
    // are signed documents only.
    // Join requests (Phase 1 M1.7–M1.10). The admin queue
    // (`vtc/join-requests/list/0.2`) and its decision
    // (`vtc/join-requests/decide/0.1`) are signed documents only.
    // The vetting facts a request was decided on — admin REST with no Trust
    // Task of its own.
    // The join manifest has no route: the console reads it as the signed
    // `vtc/join-requests/manifest/0.4` document applicants send.
    // (Manifest discovery moved to the single `POST /v1/trust-tasks`
    // document endpoint — `join-requests/manifest/1.0` is now a Trust
    // Task verb, no longer a bespoke GET.)
    // The administrator's credential query (`vtc/join-requests/query`),
    // a join request's vetting facts (`vtc/join-requests/vetting/show`) and
    // the host's rooms (`vtc/rooms/list`) are served on the spine, and
    // have no route.
    // Policies: every verb is a signed document only
    // (`trust_tasks::policy_tasks`).

    // Phase 5 M5.5 — public-website management. Every verb is a signed
    // document now (`trust_tasks::website_tasks`): the chunked upload,
    // deploy and ranged reads already were; the listing, delete, generation
    // history and rollback verbs join them here. None has a REST route —
    // their dedicated, `Trust-Task`-header-gated mounts had no caller once
    // the admin console signed the documents instead, and nothing in this
    // repository (no admin-ui page, no `cnm`/`vtc-client` command) called
    // them either.

    // P3.9 — encrypted backup / restore has no route: a backup is the
    // `vtc/backup/export` + `backup/*` Trust Tasks, over TSP or DIDComm only.

    // The member portal's session-gated routes (`MemberAuth`): off the
    // governor, like every other authenticated route — the session is the gate.
    //
    // And the sign-in pages' config, which needs no session but is no work to
    // serve: public settings and the cached DID self-check. Every load of the
    // member portal's and the console's sign-in page reads it before it makes a
    // code. Behind the per-IP governor it shared one small bucket with the code
    // request, the redeem polls and the wallet's own claim, prove and respond
    // from the same address, so a few sign-ins or reloads in a minute left the
    // next page load refused and the page fell back to a button.
    let api = api
        .route("/member/sign-in/config", get(member_portal::sign_in_config))
        .route("/member/me", get(member_portal::me))
        .route("/member/passkeys", get(member_portal::list_passkeys))
        .route(
            "/member/passkeys/register/start",
            post(member_portal::register_start),
        )
        .route(
            "/member/passkeys/register/finish",
            post(member_portal::register_finish),
        )
        .route(
            "/member/passkeys/{credential_id}",
            delete(member_portal::remove_passkey),
        );

    let api = api
        // §14.4 — every authenticated API route inherits the 1 MiB
        // global body cap. The per-route overrides above for
        // `/v1/website/*` apply first; this layer
        // is the default for everything else.
        .layer(DefaultBodyLimit::max(MAX_BODY_SIZE));

    // Unauthenticated routes — tighter body cap + per-IP governor.
    let unauth = build_unauth_routes(trust_xff_cidrs);
    api.merge(unauth)
}

/// Build the unauthenticated sub-router: POST routes that drive expensive
/// crypto against attacker-controlled bytes, plus the single Trust Task
/// document endpoint (`POST /trust-tasks`), which now also carries
/// `auth/challenge`, `auth/authenticate` and pre-session install/recognise
/// verbs that used to have dedicated mounts here.
///
/// - `POST /auth/refresh` (also the admin console's cookie session renewal)
/// - `POST /trust-tasks`
///
/// Layers:
/// - [`UNAUTH_BODY_SIZE`] body cap (tighter than the 1 MiB main
///   API cap — generous enough for a JWE / sealed-transfer
///   envelope, small enough to reject blob floods).
/// - Per-IP limit keyed by [`TrustedProxyKeyExtractor`] (the peer address
///   when `trust_xff_cidrs` is empty, an IPv6 client's `/64`): a burst of 10,
///   then one request every 5 s. A refusal is a `429` in the shape
///   [`crate::routing::rate_limit`] defines, reporting limiter `unauth`.
fn build_unauth_routes(trust_xff_cidrs: &[IpNetwork]) -> OpenApiRouter<AppState> {
    // Canonical cross-cutting auth tasks from trusttasks-tf.
    //
    // Bearer→cookie bridge: `vtc/auth/admin-session/0.2`, now a signed
    // document only (`trust_tasks::admin_session_tasks`, #1641). The fused
    // `/v1/auth/admin-login` that authenticated and set cookies in one call
    // was removed in #710, since it re-implemented `POST /v1/auth/` to add a
    // side-effect this task already provides.
    // Browser-friendly passkey login — one canonical spec serves both
    // initial login and AAL step-up, selected by the start payload's
    // `purpose` field (0.2's camelCase `stepUp`). Login is genuinely
    // unauthenticated; step-up authenticates the caller inside the
    // handler, which is why both live on this chain.
    // Phase 3 M3.10 — cross-community session mint. Sits in the
    // unauth chain (not the main API chain) so the per-IP limiter
    // + 64 KB body cap apply: the handler runs DID resolution,
    // outbound HTTP fetch of the foreign `statusListCredential`
    // URL, Rego policy eval, and a session JWT mint, all driven by
    // attacker-supplied JSON. Behind the rate limit, a sustained
    // SSRF / CPU-amplification probe is throttled to one request
    // every 5 s per source IP after a burst of 10.
    // Step 1 of the recognise flow — issues the single-use challenge nonce the
    // holder binds into the VP presented to `/auth/recognise`. Same unauth
    // chain (governor + body cap) as the other challenge endpoints.
    // P0.5 — the unauthenticated join-request POSTs (submit / status, plus
    // the member-facing `members/vmc` delivery that closes an approved join)
    // do the same attacker-driven crypto as recognise (Ed25519 holder-binding
    // verify, reciprocal-VC counter-sign verify, Rego eval) but were left on
    // the 1 MiB / no-limiter main chain. Move them here so the governor + 64
    // KiB cap apply. The admin GET list + show + POST decide and the
    // public GET manifest stay on the `api` chain.

    // `TrustedProxyKeyExtractor` needs `ConnectInfo` to identify the peer. In
    // production the `axum::serve` call in `server.rs` wires
    // `into_make_service_with_connect_info` so it's always present; in
    // integration tests built on `Router::oneshot` it is not, and the
    // extractor refuses every request. A synthetic-`ConnectInfo` middleware
    // inserts a `127.0.0.1` placeholder **only when missing** so those calls
    // take the peer-IP path.
    //
    // It is layered **only when nothing is trusted**, and that condition is
    // the whole safety argument: a synthesised peer is a manufactured anchor,
    // and with a non-empty trust list it could land *inside* a trusted CIDR —
    // at which point a request with no peer at all would be allowed to name
    // its own rate-limit bucket through `X-Forwarded-For`. With an empty list
    // no address is trusted, so the placeholder can only ever be keyed on
    // directly. A configured VTC therefore keeps the fail-closed behaviour
    // (no peer → refused), which is what production sees anyway.
    let synth_connect_info = trust_xff_cidrs.is_empty().then(|| {
        axum::middleware::from_fn(vti_common::rate_limit::insert_default_connect_info_if_missing)
    });

    let unauth_router = OpenApiRouter::<AppState>::new()
        // Redeem a credential offer over HTTPS — for a holder with no messaging
        // service, such as an invitee who scanned a delivered offer. The
        // key-binding proof inside is the authority; the governor and body cap
        // bound what an unauthenticated caller can make it verify.
        .routes(tt(
            routes!(credential_exchange::request),
            <vti_specs::credential_exchange::request::v0_1::Payload as trust_tasks_rs::Payload>::TYPE_URI,
        ))
        // `auth/challenge/0.1` and `auth/authenticate/0.3`'s dedicated,
        // `Trust-Task`-header-gated REST mounts had no caller left once
        // `vta_sdk::auth_light` (shared by the VTA client and `cnm
        // vetting`'s bearer-session login, `VtcClient::connect`) switched to
        // signing `auth/challenge/0.1` / `authenticate/0.3` documents against
        // `POST /v1/trust-tasks` instead (#1858) — the same door
        // `trust_tasks::auth_tasks` dispatches `0.3` on. See
        // that module's doc for the pre-session dispatch this family gets.
        // VTA-wallet login surface. The browser wallet extension drives
        // the SIOPv2 round-trip itself and posts to `<base>/auth/challenge`
        // + `<base>/auth/` with **no** `Trust-Task` header (the op `type`
        // rides in the body). These header-exempt aliases reuse the same
        // `challenge` / `authenticate` handlers — the latter's SIOP branch
        // handles the wallet's `id_token` envelope. The admin-UI points the
        // wallet at `<origin>/v1/wallet` so it lands here, leaving the
        // Trust-Task-gated `/auth/*` routes above untouched for DIDComm and
        // CLI clients. Mirrors did-hosting-control's header-less auth.
        .route("/wallet/auth/challenge", post(auth::challenge))
        .route("/wallet/auth/", post(auth::authenticate))
        // Completes the wallet's loop. Without this alias the extension could
        // log in header-free above but had to send a `Trust-Task` header (or,
        // before the REST fast-path, an authcrypt DIDComm envelope) to spend
        // the refresh token it was just handed — so it re-ran the whole SIOP
        // round-trip on every access-token expiry instead. Same handler; the
        // op `type` rides in the body exactly as it does on `/wallet/auth/`.
        .route("/wallet/auth/refresh", post(auth::refresh))
        // `auth/refresh/0.2`'s dedicated REST mount stays: it is also the
        // admin console's own **cookie**-bound session renewal
        // (`vtc_admin_refresh`), which has no signed-document equivalent — a
        // browser cookie carries no DID key to sign with. The spine's
        // `auth/refresh/0.2` (`trust_tasks::auth_tasks`) is the signed-document
        // path beside it for TSP/DIDComm/HTTPS callers that hold a key; see that
        // module's doc for the full argument.
        .routes(tt(
            routes!(auth::refresh),
            "https://trusttasks.org/spec/auth/refresh/0.2",
        ))
        // Sign-out ends the browser's cookie session: it clears the cookie
        // pair `auth/admin-session` set, which no Trust Task describes. It had
        // borrowed `revoke-session`, whose request names a session or a
        // subject and whose response counts them; sign-out takes neither and
        // answers `204`. It carries no binding, and goes when the cookie
        // session does. It lives here, behind the governor, because a caller
        // whose session already ended gets `204` too — a console left open
        // past its access token still holds a refresh cookie only this
        // response can clear.
        .routes(routes!(auth::sign_out))
        // The member portal's sign-in surface (`crate::member_portal`): the
        // wallet's header-less SIOP round-trip at `<origin>/v1/member/wallet`,
        // the portal passkey ceremony, and the cookie session. Unbound for the
        // reason the console's wallet aliases and sign-out are — browser
        // plumbing, documented in `member_portal`'s route module — and here,
        // behind the governor, because none of them requires a session.
        .route(
            "/member/wallet/auth/challenge",
            post(member_portal::wallet_challenge),
        )
        .route(
            "/member/wallet/auth/",
            post(member_portal::wallet_authenticate),
        )
        .route(
            "/member/wallet/auth/refresh",
            post(member_portal::wallet_refresh),
        )
        .route("/member/session", post(member_portal::session))
        .route("/member/auth/refresh", post(member_portal::cookie_refresh))
        .route("/member/sign-out", post(member_portal::sign_out))
        .route(
            "/member/passkey-login/start",
            post(member_portal::passkey_login_start),
        )
        .route(
            "/member/passkey-login/finish",
            post(member_portal::passkey_login_finish),
        )
        // A wallet's two OpenID4VP calls for a wallet session (#1988): fetch
        // the signed request object, post the encrypted response. A declared
        // foreign-protocol exception (VTI-OPS-095) — the wallet speaks
        // OpenID4VP and signs no Trust Task; the session is opened and read
        // through `vtc/join-requests/wallet-session/*` — or, for an event's door,
        // `vtc/events/checkin/ticket-session/*` (VTI-EVT-173). Unbound, and behind
        // the governor. The response reads its own body against
        // `[oid4vp] max_response_bytes`, not this chain's cap.
        .routes(routes!(oid4vp::request_object))
        .routes(routes!(oid4vp::response))
        // The community's public event pages (VTI-EVT-280 – 282): the events made public, as
        // an iCalendar feed and as schema.org data for its website. Read without a Trust Task
        // by calendar applications and search engines, so unauthenticated, and behind the
        // governor: each read projects every public event.
        .routes(routes!(events_public::public_ics))
        .routes(routes!(events_public::public_json_ld))
        // The bearer → cookie bridge (`vtc/auth/admin-session/0.2`) has no
        // route: its specification declares `proof` REQUIRED, so it is served
        // only as a signed document on `POST /v1/trust-tasks`
        // (`trust_tasks::admin_session_tasks`), signed by the access token's
        // subject, which sets the cookies there (#1641).
        .routes(tt(
            routes!(auth::passkey_login_start),
            "https://trusttasks.org/spec/auth/passkey/login/start/0.2",
        ))
        .routes(tt(
            routes!(auth::passkey_login_finish),
            "https://trusttasks.org/spec/auth/passkey/login/finish/0.2",
        ))
        // Install claim (`vtc/install/claim/{start,finish}/0.2`) and
        // cross-community recognition (`vtc/auth/recognise/{challenge/0.1,
        // 0.2}`) are signed documents only now (`trust_tasks::install_tasks`,
        // `trust_tasks::recognise_tasks`); their dedicated, `Trust-Task`-
        // header-gated REST mounts had no caller left (recognise never had one
        // in this workspace; the admin console signs install/claim + bootstrap
        // instead).
        //
        // `vtc/relationships/publish/0.2` (publishing a relationship edge,
        // authenticated by the Trust Task document's own proof rather than a
        // bearer token, #1084) was already served on the spine
        // (`trust_tasks::member_tasks::handle_relationships_publish`) —
        // `vtc-client` has signed it since #1845, and its bearer route
        // (`relationships::ops::publish`, the twin `publish_inner` also
        // calls) had no caller left either.
        // The single Trust Task document endpoint (P0.5: governed unauth
        // chain). The holder-facing join ceremony verbs (submit/request,
        // manifest, status) all arrive here as Trust Task documents
        // and are routed internally by document `type`; the holder is
        // authenticated by the document's `eddsa-jcs-2022` proof. No
        // `Trust-Task` header gate — the document's own `type` is the
        // identity.
        //
        // Admin verbs **are** routed here since #1641 phase 2, starting with
        // the member ones. "Unauthenticated" is a property of the transport,
        // not of the authority: the spine holds a document to the proof,
        // recipient, freshness and replay rules its specification declares, and
        // the verb reads the *verified signer's* ACL entry. See
        // `trust_tasks::admin_signer`.
        //
        // Its body cap is not `UNAUTH_BODY_SIZE`: each Trust Task type declares
        // its own largest document (`crate::trust_tasks::size`, 64 KiB unless
        // its specification needs more, and only while it is served), and the
        // spine refuses a document over its type's limit before parsing it.
        // The route admits the largest any served type accepts, so that check
        // is the one that decides.
        .layer(DefaultBodyLimit::max(UNAUTH_BODY_SIZE));

    // One extractor covers both cases: with an empty CIDR list
    // `TrustedProxyKeyExtractor` trusts nothing and so keys on the socket
    // peer, which is exactly peer-address keying. Branching on the list only
    // to pick between two behaviours that already coincide is a chance to get
    // the arms the wrong way round for no gain.
    let extractor = TrustedProxyKeyExtractor::new(trust_xff_cidrs.to_vec())
        .expect("trust_xff_cidrs holds no catch-all range");
    // A burst of 10, then one request every 5 s, per address.
    let unauth =
        affinidi_rate_limit::RateLimiterState::per_period(std::time::Duration::from_secs(5), 10)
            .with_source(crate::routing::rate_limit::RATE_LIMIT_SOURCE)
            .with_limiter_name(crate::routing::rate_limit::UNAUTH_LIMITER);
    // `/trust-tasks` is not behind this layer: it charges a document to one
    // of several budgets depending on who signed it
    // (`routing::trust_task_admission`). Anonymous documents still pay this
    // limiter's own state, so an address has one anonymous budget across the
    // whole chain, not one here and another on `/trust-tasks`.
    let limits = crate::routing::trust_task_admission::TrustTaskLimits::new(unauth, extractor);
    let unauth_router = unauth_router
        .layer(axum::middleware::from_fn_with_state(
            limits.clone(),
            crate::routing::trust_task_admission::unauthenticated,
        ))
        .merge(
            OpenApiRouter::<AppState>::new()
                .routes(routes!(trust_tasks::dispatch))
                .layer(axum::middleware::from_fn_with_state(
                    limits,
                    crate::routing::trust_task_admission::client_address,
                ))
                .layer(DefaultBodyLimit::max(
                    crate::trust_tasks::size::largest_max_document_bytes(),
                )),
        );
    match synth_connect_info {
        Some(layer) => unauth_router.layer(layer),
        None => unauth_router,
    }
}

/// Build the public router from the API sub-router + placeholder
/// admin/website surfaces. Extracted so unit tests can exercise
/// nest behaviour without rebuilding the full TrustTaskRouter.
///
/// Only used by the no-`website`-feature build path; the
/// feature build always flows through [`assemble_with_website`].
#[cfg_attr(feature = "website", allow(dead_code))]
fn assemble(routing: &RoutingConfig, api: Router<AppState>) -> Router<AppState> {
    use axum::middleware::from_fn;

    use crate::routing::security_headers::security_headers;

    // Admin UX + website sub-routers serve HTML/JS to a browser;
    // both get the default CSP + `X-Content-Type-Options: nosniff`
    // layer (Phase 5 M5.3.2). The API sub-router is a JSON wire
    // surface and is intentionally excluded — CSP is browser-only.
    let admin_placeholder: Router<AppState> = Router::new()
        .fallback(any(placeholder_503))
        .layer(from_fn(security_headers));
    let website_placeholder: Router<AppState> = Router::new()
        .fallback(any(placeholder_503))
        .layer(from_fn(security_headers));

    let spec = openapi_spec();
    let mut app: Router<AppState> = Router::new()
        // `/health` is the single Trust-Task-exempt endpoint;
        // attached at the parent-router root so monitoring works
        // identically across path mode and subdomain mode (the
        // operator just curls `/health` on whichever host the
        // daemon is reachable on).
        .route("/health", get(health::health))
        // Orchestrator probes (`vti_common::health`): liveness answers 503
        // only once the store is poisoned; readiness while the store is
        // unavailable. Parent root, like `/health`.
        .route("/livez", get(health::livez))
        .route("/readyz", get(health::readyz))
        // Machine-readable API description for black-box conformance / fuzz
        // tooling. Unauthenticated (API shape, not secrets); served at the
        // parent root like `/health`.
        .route("/openapi.json", get(move || serve_openapi(spec.clone())))
        // `did:webvh` log publication. Mounted at the parent root
        // (above the `/v1` nest) because a serverless VTC's DID,
        // `did:webvh:<scid>:<host>`, resolves to
        // `https://<host>/.well-known/did.jsonl` by the did:webvh
        // convention — the log has to live at that exact URL for the
        // VTC's own DID to be resolvable. The VTC hosts exactly one
        // DID, its own. See `tasks/vtc-mvp/vta-driven-keys.md` §10.
        .route("/.well-known/did.jsonl", get(did_log::did_log))
        // The logs of the room identities this community minted serverless
        // (`rooms::community`): a room it owns resolves to
        // `https://<host>/room-dids/<id>/did.jsonl`. Public, like the line above.
        .route(
            "/room-dids/{id}/did.jsonl",
            get(crate::rooms::community::serve_room_did_log),
        )
        .route(
            "/group-dids/{id}/did.jsonl",
            get(crate::groups::identity::serve_group_did_log),
        )
        // The public artefacts of a badge its holders may show outside (VTI-BDG-051):
        // the Achievement document and the picture its credentials name. Public, like
        // the identity logs above; a badge kept inside answers 404.
        .route(
            "/badges/{id}",
            get(crate::badges::public::serve_achievement),
        )
        .route(
            "/badges/{id}/image",
            get(crate::badges::public::serve_image),
        )
        // A holder's share of one award (VTI-BDG-070): unguessable, public, 404 once stopped.
        .route(
            "/badges/shared/{token}",
            get(crate::badges::public::serve_shared),
        )
        .route(
            "/badges/shared/{token}/image.png",
            get(crate::badges::public::serve_shared_image),
        )
        // API surface — existing TrustTaskRouter result nested at
        // the configured mount.
        .nest(&routing.api.mount, api);

    // Admin UX surface. The cookie-scope guard in
    // `validate_routing` already refuses admin_ui at `/`; here we
    // just trust the prior validation.
    app = app.nest(&routing.admin_ui.mount, admin_placeholder);

    // Website surface. axum 0.8 refuses `nest("/", ...)`; when the
    // mount is the root, merge instead so the placeholder's
    // fallback (with security headers attached) becomes the
    // parent's fallback. Non-root mounts use the regular nest path.
    if routing.website.mount == "/" {
        app = app.merge(website_placeholder);
    } else {
        app = app.nest(&routing.website.mount, website_placeholder);
    }

    app
}

/// Production assembly: same as [`assemble`] but **replaces** the
/// website 503 placeholder with the real static handler when a
/// [`crate::website::WebsiteState`] is provided.
///
/// Mirrors the no-state path's nest/merge logic exactly so the
/// route-priority semantics don't drift between the two builds.
#[cfg(feature = "website")]
pub fn assemble_with_website(
    routing: &RoutingConfig,
    api: Router<AppState>,
    website: crate::website::WebsiteSource,
) -> Router<AppState> {
    use axum::middleware::from_fn;

    use crate::routing::security_headers::security_headers;

    // Admin UX sub-router. Phase 5 M5.7 ships the real handler
    // when `admin-ui` is on AND `admin_ui.mode = "embedded"`.
    // External mode + the no-feature build fall back to the 503
    // placeholder.
    //
    // We use explicit `route("/")` + `route("/{*path}")` rather
    // than `Router::fallback`, because axum 0.8 doesn't propagate
    // the nested router's fallback through `Router::merge` of a
    // sibling router (the website surface) — the website
    // fallback ends up intercepting requests to `/admin/*`. Two
    // wildcard routes cover every reachable path.
    #[cfg(feature = "admin-ui")]
    let admin: Router<AppState> = Router::new()
        .route("/build-info.json", get(admin_ui::build_info))
        .route("/plugins.json", get(admin_ui::plugins_manifest))
        .route("/plugins/{id}/{*rel_path}", get(admin_ui::plugin_asset))
        .route("/", get(admin_ui::serve_spa))
        .route("/{*path}", get(admin_ui::serve_spa))
        .layer(from_fn(security_headers));
    #[cfg(not(feature = "admin-ui"))]
    let admin: Router<AppState> = Router::new()
        .route("/", any(placeholder_503))
        .route("/{*path}", any(placeholder_503))
        .layer(from_fn(security_headers));

    // Website sub-router. Three dispatch paths, same rationale for
    // explicit wildcard routes as the admin block above.
    //
    // - Operator configured `website.root_dir` → serve from the
    //   filesystem via the M5.4 handler (`Filesystem`).
    // - Operator configured `website.landing_dir` → serve their
    //   landing page from disk, re-read per request (`Landing`).
    // - Neither → serve the in-tree default landing page from
    //   `vtc-service/website-default/` (`BuiltIn`). This is the
    //   freshly-installed-daemon out-of-the-box experience.
    //
    // All share the security-headers layer so the default
    // CSP applies uniformly.
    // Built as `Router<()>` (state baked in via `with_state` for
    // the root_dir branch; the landing branches are state-less)
    // so the parent `Router<AppState>` can mount it
    // via `fallback_service` / `nest_service`. axum 0.8's `merge`
    // doesn't preserve nested-router precedence when the merged
    // router has a wildcard `route("/{*path}")` — the website's
    // wildcard scores higher than the admin nest, so `/admin/*`
    // ends up routed to the website. The service-level mount
    // sidesteps that.
    let website: axum::Router<()> = match website {
        crate::website::WebsiteSource::Filesystem(state) => Router::new()
            .route("/", get(crate::website::serve))
            .route("/{*path}", get(crate::website::serve))
            .layer(from_fn(security_headers))
            .with_state(state),
        crate::website::WebsiteSource::Landing(dir) => {
            let dir = std::sync::Arc::new(dir);
            let handler = move |req: axum::extract::Request| {
                let dir = dir.clone();
                async move { crate::website::default_site::serve_dir(&dir, req).await }
            };
            Router::new()
                .route("/", get(handler.clone()))
                .route("/{*path}", get(handler))
                .layer(from_fn(security_headers))
        }
        crate::website::WebsiteSource::BuiltIn => Router::new()
            .route("/", get(crate::website::default_site::serve))
            .route("/{*path}", get(crate::website::default_site::serve))
            .layer(from_fn(security_headers)),
    };

    let spec = openapi_spec();
    let mut app: Router<AppState> = Router::new()
        .route("/health", get(health::health))
        // Orchestrator probes (`vti_common::health`): liveness answers 503
        // only once the store is poisoned; readiness while the store is
        // unavailable. Parent root, like `/health`.
        .route("/livez", get(health::livez))
        .route("/readyz", get(health::readyz))
        // Machine-readable API description — see the matching comment in
        // `assemble`.
        .route("/openapi.json", get(move || serve_openapi(spec.clone())))
        // `did:webvh` log publication — see the matching comment in
        // `assemble`. Parent-root mount so a serverless VTC's
        // `did:webvh:<scid>:<host>` resolves to
        // `https://<host>/.well-known/did.jsonl`, the URL we serve.
        .route("/.well-known/did.jsonl", get(did_log::did_log))
        .route(
            "/room-dids/{id}/did.jsonl",
            get(crate::rooms::community::serve_room_did_log),
        )
        .route(
            "/group-dids/{id}/did.jsonl",
            get(crate::groups::identity::serve_group_did_log),
        )
        // The public artefacts of a badge its holders may show outside (VTI-BDG-051):
        // the Achievement document and the picture its credentials name. Public, like
        // the identity logs above; a badge kept inside answers 404.
        .route(
            "/badges/{id}",
            get(crate::badges::public::serve_achievement),
        )
        .route(
            "/badges/{id}/image",
            get(crate::badges::public::serve_image),
        )
        // A holder's share of one award (VTI-BDG-070): unguessable, public, 404 once stopped.
        .route(
            "/badges/shared/{token}",
            get(crate::badges::public::serve_shared),
        )
        .route(
            "/badges/shared/{token}/image.png",
            get(crate::badges::public::serve_shared_image),
        )
        .nest(&routing.api.mount, api);
    app = app.nest(&routing.admin_ui.mount, admin);
    // axum 0.8's `nest("/admin", inner)` registers `/admin` (bare)
    // and `/admin/{*rest}` (sub-paths). Neither matches `/admin/`
    // exactly — that path has no characters after the slash, so the
    // wildcard fails — and the request falls through to the website
    // fallback. Operators routinely paste `/admin/` into a browser,
    // so we register the trailing-slash form explicitly to point at
    // the same SPA handler.
    let admin_slash = format!("{}/", routing.admin_ui.mount.trim_end_matches('/'));
    #[cfg(feature = "admin-ui")]
    {
        app = app.route(admin_slash.as_str(), get(admin_ui::serve_spa));
    }
    // The member portal (`/members/*`): its own bundle beside the console's,
    // under the same security headers. Fixed path — the public site links to
    // it — and registered before the website fallback, so it takes precedence
    // over an operator site's own `/members` path. `/members/` is registered
    // explicitly for the reason `/admin/` is above.
    #[cfg(feature = "admin-ui")]
    {
        let members: Router<AppState> = Router::new()
            .route("/", get(admin_ui::serve_members_spa))
            .route("/{*path}", get(admin_ui::serve_members_spa))
            .layer(from_fn(security_headers));
        app = app.nest("/members", members);
        app = app.route("/members/", get(admin_ui::serve_members_spa));
    }
    #[cfg(not(feature = "admin-ui"))]
    {
        app = app.route(admin_slash.as_str(), any(placeholder_503));
    }
    if routing.website.mount == "/" {
        app = app.fallback_service(website);
    } else {
        app = app.nest_service(&routing.website.mount, website);
    }
    app
}

/// Placeholder 503 handler used by the admin sub-router when the
/// `admin-ui` feature is off, and by the website sub-router in
/// the no-`website`-feature build.
#[cfg_attr(all(feature = "website", feature = "admin-ui"), allow(dead_code))]
async fn placeholder_503() -> impl IntoResponse {
    (
        StatusCode::SERVICE_UNAVAILABLE,
        "surface not yet implemented",
    )
}

#[cfg(test)]
mod openapi_tests {
    use super::*;

    #[test]
    fn openapi_spec_documents_the_bearer_scheme_and_the_signed_verbs_shapes() {
        let spec = openapi_spec();
        assert_eq!(spec.info.title, "Verifiable Trust Community (VTC) API");
        // The bearer scheme is present, and the response schema of a verb
        // served only as a signed document is still published: the console's
        // wire types are generated from it.
        let components = spec.components.as_ref().expect("components present");
        assert!(components.security_schemes.contains_key("bearer_jwt"));
        assert!(
            components.schemas.contains_key("DiagnosticsResponse"),
            "DiagnosticsResponse schema must be emitted"
        );
    }

    /// REST routes that are not public, health or WebAuthn-ceremony routes,
    /// paired with the reason they still have a dedicated REST mount instead
    /// of being Trust-Task-document only.
    ///
    /// This, together with [`is_public_health_or_webauthn`], replaces a path
    /// floor (`paths.len() >= N`) and an ever-growing "must not exist" list of
    /// every verb that has ever migrated off REST. Both needed an edit on
    /// every migration even though nothing broke; this needs one only when a
    /// route is *added* (or a REST-only reason changes), which is exactly the
    /// moment a conscious decision should be recorded.
    const REST_EXCEPTIONS: &[(&str, &str, &str)] = &[
        (
            "POST",
            "/v1/auth/refresh",
            "the admin console's cookie-bound session renewal; it has no signed-document equivalent",
        ),
        (
            "POST",
            "/v1/auth/sign-out",
            "clears the console's cookie session; a browser action, not a protocol verb",
        ),
        (
            "POST",
            "/v1/credential-exchange/request",
            "redeems a credential offer; the key-binding proof is the authority, kept on its own              governed mount alongside the generic Trust Task door",
        ),
        (
            "POST",
            "/v1/trust-tasks",
            "the generic Trust Task document endpoint itself",
        ),
        (
            "GET",
            "/v1/oid4vp/request/{session}",
            "OpenID4VP request_uri: a swiyu / EUDI wallet fetches the signed request object; the              wallet signs no Trust Task (VTI-OPS-095). Its twin is              vtc/join-requests/wallet-session/start/0.1",
        ),
        (
            "POST",
            "/v1/oid4vp/response/{session}",
            "OpenID4VP response_uri: the wallet posts its encrypted direct_post.jwt answer              (VTI-OPS-095). Its twin is vtc/join-requests/wallet-session/status/0.1",
        ),
        (
            "GET",
            "/v1/events/public.ics",
            "the public calendar feed (iCalendar, RFC 5545): read by calendar applications,              which sign nothing (VTI-EVT-282). Its twin is vtc/events/publication/set/0.1",
        ),
        (
            "GET",
            "/v1/events/public.jsonld",
            "the public events as schema.org data for the community's website, read by              browsers and search engines without a Trust Task (VTI-EVT-282)",
        ),
    ];

    /// A WebAuthn ceremony step: the browser's `navigator.credentials` API
    /// round-trips through `fetch`, so these can never be signed documents —
    /// there is no key to sign with until the ceremony mints or proves one.
    fn is_public_health_or_webauthn(method: &str, path: &str) -> bool {
        const PUBLIC: &[(&str, &str)] = &[
            ("GET", "/v1/community/public-profile"),
            ("GET", "/v1/community/did-qr.svg"),
            ("GET", "/v1/community/logo"),
            ("GET", "/v1/status-lists/{purpose}"),
        ];
        PUBLIC.contains(&(method, path))
            || path.starts_with("/v1/health")
            || path.contains("passkey")
    }

    /// Every REST route this service mounts is either a deliberate, reasoned
    /// exception ([`REST_EXCEPTIONS`]) or self-evidently fine
    /// ([`is_public_health_or_webauthn`]). A route that is neither — a new
    /// one nobody reasoned about, or an old one regressing back from
    /// Trust-Task-only — fails here by name.
    #[test]
    fn every_mounted_rest_route_is_justified() {
        let spec = openapi_spec();
        let mut unjustified = Vec::new();
        for (path, item) in &spec.paths.paths {
            for (method, op) in [
                ("GET", &item.get),
                ("POST", &item.post),
                ("PATCH", &item.patch),
                ("DELETE", &item.delete),
                ("PUT", &item.put),
            ] {
                if op.is_none() {
                    continue;
                }
                if is_public_health_or_webauthn(method, path) {
                    continue;
                }
                if REST_EXCEPTIONS
                    .iter()
                    .any(|(m, p, _)| *m == method && *p == path)
                {
                    continue;
                }
                unjustified.push(format!("{method} {path}"));
            }
        }
        unjustified.sort();
        assert!(
            unjustified.is_empty(),
            "these REST routes are mounted but not reasoned about — add each to              REST_EXCEPTIONS with the reason it still needs a dedicated REST mount, or confirm              it belongs in `is_public_health_or_webauthn` and extend that instead:\n  {}",
            unjustified.join("\n  ")
        );

        let stale: Vec<&str> = REST_EXCEPTIONS
            .iter()
            .filter(|(m, p, _)| {
                spec.paths
                    .paths
                    .get(*p)
                    .is_none_or(|item| op_for(item, m).is_none())
            })
            .map(|(_, p, _)| *p)
            .collect();
        assert!(
            stale.is_empty(),
            "REST_EXCEPTIONS entries for routes that are no longer mounted — remove them:              {stale:?}"
        );
    }

    fn op_for<'a>(
        item: &'a utoipa::openapi::path::PathItem,
        method: &str,
    ) -> Option<&'a utoipa::openapi::path::Operation> {
        match method {
            "GET" => item.get.as_ref(),
            "POST" => item.post.as_ref(),
            "PATCH" => item.patch.as_ref(),
            "DELETE" => item.delete.as_ref(),
            "PUT" => item.put.as_ref(),
            _ => None,
        }
    }

    // ── Route-posture backstop (P2.6) ──────────────────────────────────────
    //
    // The router is assembled across two chains (`build_api_chain`,
    // `build_unauth_routes`) and auth posture is enforced by per-handler
    // extractors, so whether a route is authenticated — and, if not, whether it
    // sits behind the rate-limiter — isn't locally legible at any one site. That
    // is exactly how the P0.5 misplacement slipped in (attacker-driven crypto
    // POSTs left on the unauthenticated 1 MiB / no-limiter main chain).
    //
    // These tests turn the OpenAPI spec (the route inventory + each op's
    // `security` requirement) into a posture assertion: **every** unauthenticated
    // operation must be explicitly classified as either governed (the
    // rate-limited, 64 KiB `build_unauth_routes` chain) or an approved public
    // exception. A new unauthenticated route fails the suite until it is
    // classified, and a route that flips its auth gate breaks the matching
    // allowlist — making the P0.5 regression class impossible to land silently.

    /// Unauthenticated operations that ride the governed chain
    /// (`build_unauth_routes`): per-IP rate limit + [`UNAUTH_BODY_SIZE`]
    /// body cap. Attacker-driven crypto / IO belongs here.
    const GOVERNED_UNAUTH: &[(&str, &str)] = &[
        // `auth/refresh/0.2` keeps its dedicated mount: it is also the admin
        // console's cookie-bound session renewal, which has no
        // signed-document equivalent. `auth/challenge/0.1` and
        // `auth/authenticate/0.3` lost theirs — `vta_sdk::auth_light` (and
        // `cnm vetting`'s bearer-session login through it) now signs
        // `auth/challenge/0.1` / `authenticate/0.3` documents against the
        // single Trust Task endpoint below instead (#1858). First-admin
        // onboarding (`install/claim/*`, `admin/bootstrap`) and
        // cross-community recognition (`auth/recognise/*`) moved there too —
        // neither has a dedicated REST mount any more.
        ("POST", "/v1/auth/refresh"),
        ("POST", "/v1/auth/passkey-login/start"),
        ("POST", "/v1/auth/passkey-login/finish"),
        // The single Trust Task document endpoint — the holder-facing join
        // ceremony (submit/accept/manifest/status) dispatches internally by
        // document `type`, and so, since this batch, does every pre-session
        // install/bootstrap/recognise verb (plus `auth/authenticate/{0.2,0.3}`
        // and `auth/refresh/0.2`, alongside the `auth/*` REST mounts above).
        ("POST", "/v1/trust-tasks"),
        // Redeem a credential offer over HTTPS (`credential-exchange/request`):
        // the key-binding proof is the authority, and the governor + body cap
        // bound what an unauthenticated caller can make it verify.
        ("POST", "/v1/credential-exchange/request"),
        // A wallet's OpenID4VP calls for a wallet session: unauthenticated by
        // the protocol, so behind the governor. The session id is unguessable
        // and single-use, and the response decrypts only under its key.
        ("GET", "/v1/oid4vp/request/{session}"),
        ("POST", "/v1/oid4vp/response/{session}"),
        // The public event pages (VTI-EVT-282): unauthenticated by design, and each read
        // projects every public event, so behind the governor.
        ("GET", "/v1/events/public.ics"),
        ("GET", "/v1/events/public.jsonld"),
    ];

    /// Unauthenticated operations intentionally left OFF the governed chain
    /// (public reads). Each is a deliberate decision recorded here so a *new*
    /// unauthenticated route can't quietly join this set.
    const PUBLIC_UNGOVERNED: &[(&str, &str)] = &[
        // Public, cacheable community metadata — no secrets, cheap to serve.
        ("GET", "/v1/community/public-profile"),
        // The community DID as an SVG QR code — the same public DID, drawn.
        ("GET", "/v1/community/did-qr.svg"),
        // The community's stored logo — public by design, served from memory
        // against a small record read, 304 on a matching ETag. Pages load it
        // on every navigation, which the unauth governor's 1-per-5-s refill
        // would break.
        ("GET", "/v1/community/logo"),
        // (The join manifest is now the `join-requests/manifest/1.0` Trust
        // Task verb on `POST /v1/trust-tasks`, not a bespoke public GET.)
        // Verifier-facing status list — public by the W3C BitstringStatusList
        // model. Served from the stored signed copy: a request never signs and
        // never waits for a signature (`status_list::publish::serve`), so it
        // costs a keyspace read; verifiers poll it, often from one address.
        ("GET", "/v1/status-lists/{purpose}"),
    ];

    /// Collect every documented operation as `(METHOD, path, secured)` where
    /// `secured` reflects the op's OpenAPI `security` requirement (bearer JWT).
    fn documented_ops() -> Vec<(&'static str, String, bool)> {
        let spec = openapi_spec();
        let mut ops = Vec::new();
        for (path, item) in &spec.paths.paths {
            for (method, op) in [
                ("GET", &item.get),
                ("POST", &item.post),
                ("PATCH", &item.patch),
                ("DELETE", &item.delete),
                ("PUT", &item.put),
            ] {
                if let Some(op) = op {
                    let secured = op.security.as_ref().map(|s| !s.is_empty()).unwrap_or(false);
                    ops.push((method, path.clone(), secured));
                }
            }
        }
        ops
    }

    fn in_allowlist(list: &[(&str, &str)], method: &str, path: &str) -> bool {
        list.iter().any(|(m, p)| *m == method && *p == path)
    }

    /// The core P0.5 backstop: every unauthenticated operation is classified,
    /// and every authenticated operation stays off the governed unauth chain.
    #[test]
    fn every_unauthenticated_route_is_classified() {
        for (method, path, secured) in documented_ops() {
            let governed = in_allowlist(GOVERNED_UNAUTH, method, &path);
            let public = in_allowlist(PUBLIC_UNGOVERNED, method, &path);
            if secured {
                assert!(
                    !governed,
                    "{method} {path} requires a bearer JWT but is listed on the unauthenticated \
                     governed chain — an authenticated route must not sit in GOVERNED_UNAUTH"
                );
            } else {
                assert!(
                    governed || public,
                    "{method} {path} is UNAUTHENTICATED but unclassified — add it to the governed \
                     unauth chain (GOVERNED_UNAUTH) or, if it is a deliberate public endpoint, to \
                     PUBLIC_UNGOVERNED. (This is the P0.5 backstop: an unauth route must never \
                     silently land on the 1 MiB no-limiter main chain.)"
                );
                assert!(
                    !(governed && public),
                    "{method} {path} is in both GOVERNED_UNAUTH and PUBLIC_UNGOVERNED — pick one"
                );
            }
        }
    }

    /// The allowlists can't drift: every entry must still be a documented,
    /// unauthenticated operation (so a removed/renamed/now-authenticated route
    /// can't leave a stale exception behind).
    #[test]
    fn posture_allowlists_have_no_stale_entries() {
        let ops = documented_ops();
        let is_unauth_op = |method: &str, path: &str| {
            ops.iter()
                .any(|(m, p, secured)| *m == method && p == path && !secured)
        };
        for (method, path) in GOVERNED_UNAUTH.iter().chain(PUBLIC_UNGOVERNED) {
            assert!(
                is_unauth_op(method, path),
                "posture allowlist entry {method} {path} is not a documented unauthenticated \
                 operation — remove it or fix the path/method"
            );
        }
    }
}
