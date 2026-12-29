// A member's side of bookable resources (`vtc/resources/…`; docs/03-vtc/resources.md).
//
// Signed by this browser's portal key for the member, which the community accepts for a member's
// own standalone booking and its cancellation, and for reading the resources the member may book
// (VTI-RES-011, 020, 024, 063). Managing a resource and booking one for an event take the
// member's own key — the console, not this portal.

import type {
  ResourcesBookResponse,
  ResourcesBookingsListResponse,
  ResourcesCancelResponse,
  ResourcesListResponse,
  ResourcesShowResponse,
  ResourcesSlotsListResponse,
} from "@/lib/wire-types";

import { send } from "./directory-api";

export const RESOURCES_LIST_TASK = "https://trusttasks.org/spec/vtc/resources/list/0.2";
export const RESOURCES_SHOW_TASK = "https://trusttasks.org/spec/vtc/resources/show/0.2";
export const RESOURCE_SLOTS_TASK = "https://trusttasks.org/spec/vtc/resources/slots/list/0.1";
export const RESOURCE_BOOK_TASK = "https://trusttasks.org/spec/vtc/resources/bookings/book/0.1";
export const RESOURCE_BOOKINGS_TASK = "https://trusttasks.org/spec/vtc/resources/bookings/list/0.1";
export const RESOURCE_CANCEL_TASK = "https://trusttasks.org/spec/vtc/resources/bookings/cancel/0.1";

export type Resource = ResourcesShowResponse["resource"];
export type ResourceSlot = NonNullable<ResourcesSlotsListResponse["slots"]>[number];
export type ResourceBooking = ResourcesBookingsListResponse["bookings"][number];

export const resourcesHref = "#/resources";
export const resourceHref = (resourceId: string) => `#/resources/${encodeURIComponent(resourceId)}`;

const iso = (d: Date) => d.toISOString().replace(/\.\d{3}Z$/, "Z");

/** The resources the member may book on their own (VTI-RES-011, 012). */
export const listBookableResources = () =>
  send<ResourcesListResponse>(RESOURCES_LIST_TASK, {}).then((r) => r.resources.filter((x) => x.status !== "retired" && x.use !== "events"));

export const showResource = (resourceId: string) => send<ResourcesShowResponse>(RESOURCES_SHOW_TASK, { resourceId }).then((r) => r.resource);

/** Free slots of `lengthMinutes` over the next `days` days. Nobody is told why a time is not free
 *  (VTI-RES-052). */
export function listResourceSlots(resourceId: string, lengthMinutes: number, days = 14) {
  const from = new Date();
  const to = new Date(from.getTime() + days * 86400_000);
  return send<ResourcesSlotsListResponse>(RESOURCE_SLOTS_TASK, { resourceId, lengthMinutes, from: iso(from), to: iso(to) });
}

/** A standalone booking: it becomes an unlisted event in the member's own calendar (VTI-RES-023). */
export const bookResource = (resourceId: string, start: string, end: string, title?: string) =>
  send<ResourcesBookResponse>(RESOURCE_BOOK_TASK, { resourceId, start, end, ...(title ? { title } : {}) });

/** The member's own resource bookings. */
export const listMyResourceBookings = () =>
  send<ResourcesBookingsListResponse>(RESOURCE_BOOKINGS_TASK, { mine: true }).then((r) => r.bookings);

export const cancelResourceBooking = (bookingId: string) => send<ResourcesCancelResponse>(RESOURCE_CANCEL_TASK, { bookingId });

export const BOOKING_WORDS: Record<ResourceBooking["status"], string> = {
  pending: "Waiting for a manager",
  confirmed: "Booked",
  declined: "Declined",
  cancelled: "Cancelled",
  released: "Released",
};
