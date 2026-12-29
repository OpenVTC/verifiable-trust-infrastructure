// Bookable resources, run from the console (`vtc/resources/…`; docs/03-vtc/resources.md).
//
// A resource — a room, a projector, a van — is a booking page whose host is the community. Its
// managers (`vtc.resources.manage`) create, change and retire it, see and rotate its guest link,
// read its bookings and decide the ones waiting; an event's host books it for the event. Every act
// here is signed by this browser's console key: a manager's act and a booking for an event take
// the signer's own key, never a member portal's (VTI-RES-063).

import { postSignedRead, postSignedTrustTask } from "./api";
import type {
  ResourcesBookPayload,
  ResourcesBookResponse,
  ResourcesBookingsListPayload,
  ResourcesBookingsListResponse,
  ResourcesCancelResponse,
  ResourcesCreatePayload,
  ResourcesCreateResponse,
  ResourcesDecideResponse,
  ResourcesListResponse,
  ResourcesRetireResponse,
  ResourcesShowResponse,
  ResourcesUpdatePayload,
  ResourcesUpdateResponse,
} from "./wire-types";

export const RESOURCES_CREATE = "https://trusttasks.org/spec/vtc/resources/create/0.2";
export const RESOURCES_UPDATE = "https://trusttasks.org/spec/vtc/resources/update/0.2";
export const RESOURCES_RETIRE = "https://trusttasks.org/spec/vtc/resources/retire/0.1";
export const RESOURCES_SHOW = "https://trusttasks.org/spec/vtc/resources/show/0.2";
export const RESOURCES_LIST = "https://trusttasks.org/spec/vtc/resources/list/0.2";
export const RESOURCES_BOOK = "https://trusttasks.org/spec/vtc/resources/bookings/book/0.1";
export const RESOURCES_DECIDE = "https://trusttasks.org/spec/vtc/resources/bookings/decide/0.1";
export const RESOURCES_CANCEL = "https://trusttasks.org/spec/vtc/resources/bookings/cancel/0.1";
export const RESOURCES_BOOKINGS = "https://trusttasks.org/spec/vtc/resources/bookings/list/0.1";

export type Resource = ResourcesShowResponse["resource"];
export type ResourceDraft = ResourcesCreatePayload;
export type ResourceKind = ResourceDraft["kind"];
export type ResourceUse = NonNullable<ResourceDraft["use"]>;
export type ResourceTierRule = NonNullable<ResourceDraft["tiers"]>[number];
export type ResourceTier = ResourceTierRule["tier"];
export type ResourceWindow = ResourceDraft["availability"]["weekly"][number];
export type ResourceBooking = ResourcesBookingsListResponse["bookings"][number];
export type ResourceBookingStatus = ResourceBooking["status"];

export const RESOURCES_KEY = ["resources"] as const;

export const listResources = (includeRetired = false) =>
  postSignedRead<ResourcesListResponse>(RESOURCES_LIST, includeRetired ? { includeRetired } : {}).then((r) => r.resources);

export const showResource = (resourceId: string) =>
  postSignedRead<ResourcesShowResponse>(RESOURCES_SHOW, { resourceId }).then((r) => r.resource);

export const createResource = (p: ResourceDraft) =>
  postSignedTrustTask<ResourcesCreateResponse>(RESOURCES_CREATE, p).then((r) => r.resource);

export const updateResource = (p: ResourcesUpdatePayload) =>
  postSignedTrustTask<ResourcesUpdateResponse>(RESOURCES_UPDATE, p).then((r) => r.resource);

/** Issue a new guest link and revoke the old one at once (VTI-RES-014). */
export const rotateResourceLink = (resourceId: string) =>
  postSignedTrustTask<ResourcesUpdateResponse>(RESOURCES_UPDATE, { resourceId, rotateLink: true }).then((r) => r.resource);

export const retireResource = (resourceId: string, reason?: string) =>
  postSignedTrustTask<ResourcesRetireResponse>(RESOURCES_RETIRE, { resourceId, ...(reason ? { reason } : {}) });

export const listResourceBookings = (p: ResourcesBookingsListPayload) =>
  postSignedRead<ResourcesBookingsListResponse>(RESOURCES_BOOKINGS, p).then((r) => r.bookings);

/** A manager approves or declines a booking waiting for them (VTI-RES-022). */
export const decideResourceBooking = (bookingId: string, decision: "approve" | "decline", reason?: string) =>
  postSignedTrustTask<ResourcesDecideResponse>(RESOURCES_DECIDE, { bookingId, decision, ...(reason ? { reason } : {}) }).then(
    (r) => r.booking,
  );

export const cancelResourceBooking = (bookingId: string, reason?: string) =>
  postSignedTrustTask<ResourcesCancelResponse>(RESOURCES_CANCEL, { bookingId, ...(reason ? { reason } : {}) }).then((r) => r.booking);

/** An event's host books a resource for the event: it takes the event's span, or one occurrence's
 *  (VTI-RES-020). */
export const bookResourceForEvent = (resourceId: string, eventId: string, occurrence?: string) =>
  postSignedTrustTask<ResourcesBookResponse>(RESOURCES_BOOK, {
    resourceId,
    eventId,
    ...(occurrence ? { occurrence } : {}),
  } satisfies ResourcesBookPayload).then((r) => r.booking);

export const KIND_LABEL: Record<ResourceKind, string> = {
  room: "Room",
  equipment: "Equipment",
  vehicle: "Vehicle",
  other: "Other",
};

export const USE_LABEL: Record<ResourceUse, string> = {
  both: "Events and standalone",
  events: "Events only",
  standalone: "Standalone only",
};

export const TIER_LABEL: Record<ResourceTier, string> = {
  members: "Members",
  known: "Known parties",
  guests: "Guests",
};

export const TIER_DETAIL: Record<ResourceTier, string> = {
  members: "Active members of this community.",
  known: "Members of partner communities, or parties with a relationship in force.",
  guests: "Anyone else, through the resource's guest link.",
};

export const STATUS_LABEL: Record<ResourceBookingStatus, string> = {
  pending: "Waiting for a manager",
  confirmed: "Confirmed",
  declined: "Declined",
  cancelled: "Cancelled",
  released: "Released",
};
