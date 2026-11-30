// A member's side of meetings, attachments, scheduling polls and booking pages
// (`vtc/events/meeting/…`, `vtc/events/attachments/…`, `vtc/events/polls/…`, `vtc/booking/…`).
//
// Signed by this browser's portal key for the member, which the community accepts only for the
// member's own acts and reads: reading a meeting, changing the status of an action item assigned
// to them (VTI-EVT-266), entering and leaving an opt-in room as the identifier they registered by
// (VTI-EVT-246), answering a poll (VTI-EVT-271), and booking, rescheduling and cancelling as a
// booker (VTI-BKG-030 – 052). Running a meeting, attaching things and keeping a booking page take
// the member's own key (VTI-EVT-095, VTI-BKG-001) — the console, not this portal — and so does
// accepting or leaving a team page's hosting (VTI-BKG-061, 066): this portal shows an invitation
// and sends the member to the console to answer it.

import type {
  BookingBookPayload,
  BookingBookResponse,
  BookingCancelResponse,
  BookingListResponse,
  BookingPagesListResponse,
  BookingPagesShowResponse,
  BookingRescheduleResponse,
  BookingSlotsListResponse,
  EventAttachmentsEnterResponse,
  EventAttachmentsLeaveResponse,
  EventAttachmentsListResponse,
  EventPollsAnswerPayload,
  EventPollsAnswerResponse,
  EventPollsShowResponse,
  MeetingActionsListResponse,
  MeetingActionsUpdateResponse,
  MeetingShowResponse,
} from "@/lib/wire-types";

import { send } from "./directory-api";

export const MEETING_SHOW_TASK = "https://trusttasks.org/spec/vtc/events/meeting/show/0.1";
export const ACTIONS_LIST_TASK = "https://trusttasks.org/spec/vtc/events/meeting/actions/list/0.1";
export const ACTIONS_UPDATE_TASK = "https://trusttasks.org/spec/vtc/events/meeting/actions/update/0.1";
export const ATTACHMENTS_LIST_TASK = "https://trusttasks.org/spec/vtc/events/attachments/list/0.1";
export const ATTACHMENTS_ENTER_TASK = "https://trusttasks.org/spec/vtc/events/attachments/enter/0.1";
export const ATTACHMENTS_LEAVE_TASK = "https://trusttasks.org/spec/vtc/events/attachments/leave/0.1";
export const POLLS_SHOW_TASK = "https://trusttasks.org/spec/vtc/events/polls/show/0.1";
export const POLLS_ANSWER_TASK = "https://trusttasks.org/spec/vtc/events/polls/answer/0.1";
export const PAGES_LIST_TASK = "https://trusttasks.org/spec/vtc/booking/pages/list/0.2";
export const PAGES_SHOW_TASK = "https://trusttasks.org/spec/vtc/booking/pages/show/0.2";
export const SLOTS_TASK = "https://trusttasks.org/spec/vtc/booking/slots/list/0.1";
export const BOOK_TASK = "https://trusttasks.org/spec/vtc/booking/bookings/book/0.1";
export const BOOKINGS_TASK = "https://trusttasks.org/spec/vtc/booking/bookings/list/0.1";
export const RESCHEDULE_TASK = "https://trusttasks.org/spec/vtc/booking/bookings/reschedule/0.1";
export const CANCEL_TASK = "https://trusttasks.org/spec/vtc/booking/bookings/cancel/0.1";

export type Meeting = MeetingShowResponse;
export type ActionItem = MeetingActionsListResponse["items"][number];
export type ActionStatus = ActionItem["status"];
export type Attachment = EventAttachmentsListResponse["items"][number];
export type PollView = EventPollsShowResponse;
export type PollChoice = EventPollsAnswerPayload["answers"][string];
export type BookingPage = BookingPagesShowResponse["page"];
export type BookingTier = NonNullable<BookingPagesShowResponse["tier"]>;
export type Slot = BookingSlotsListResponse["slots"][number];
export type Booking = BookingListResponse["items"][number];

export const pollHref = (pollId: string) => `#/events/polls/${encodeURIComponent(pollId)}`;
export const bookHref = "#/book";
export const bookingPageHref = (pageId: string) => `#/book/${encodeURIComponent(pageId)}`;

const iso = (d: Date) => d.toISOString().replace(/\.\d{3}Z$/, "Z");

// ── meetings ─────────────────────────────────────────────────────────────

export const showMeeting = (eventId: string) => send<MeetingShowResponse>(MEETING_SHOW_TASK, { eventId });

/** The member's own action items, across every meeting (VTI-EVT-267). */
export const listMyActions = () =>
  send<MeetingActionsListResponse>(ACTIONS_LIST_TASK, { assignedToMe: true, limit: 100 }).then((r) => r.items);

/** An assignee changes only the status (VTI-EVT-266). */
export const setActionStatus = (actionId: string, status: ActionStatus) =>
  send<MeetingActionsUpdateResponse>(ACTIONS_UPDATE_TASK, { actionId, status }).then((r) => r.action);

// ── attachments ──────────────────────────────────────────────────────────

export const listAttachments = (eventId: string) =>
  send<EventAttachmentsListResponse>(ATTACHMENTS_LIST_TASK, { eventId }).then((r) => r.items);

/** The SHA-256 of the disclosure text the member was shown, as `enter` names it (VTI-EVT-246):
 *  base64url, unpadded, over the text's UTF-8 bytes. */
export async function disclosureDigest(text: string): Promise<string> {
  const bytes = new Uint8Array(await crypto.subtle.digest("SHA-256", new TextEncoder().encode(text)));
  let bin = "";
  for (const b of bytes) bin += String.fromCharCode(b);
  return btoa(bin).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

export const enterRoom = async (eventId: string, attachmentId: string, disclosure: string) =>
  send<EventAttachmentsEnterResponse>(ATTACHMENTS_ENTER_TASK, {
    eventId,
    attachmentId,
    disclosureDigest: await disclosureDigest(disclosure),
  });

export const leaveRoom = (eventId: string, attachmentId: string) =>
  send<EventAttachmentsLeaveResponse>(ATTACHMENTS_LEAVE_TASK, { eventId, attachmentId });

// ── polls ────────────────────────────────────────────────────────────────

export const showPoll = (pollId: string) => send<EventPollsShowResponse>(POLLS_SHOW_TASK, { pollId });

/** A new answer replaces the member's earlier one (VTI-EVT-271). */
export const answerPoll = (pollId: string, answers: Record<string, PollChoice>) =>
  send<EventPollsAnswerResponse>(POLLS_ANSWER_TASK, { pollId, answers });

export const CHOICE_WORDS: Record<PollChoice, string> = { yes: "Yes", ifNeedBe: "If need be", no: "No" };

// ── booking pages ────────────────────────────────────────────────────────

/** The pages a tier admits the member to, and their own (VTI-BKG-020). */
export const listPages = () => send<BookingPagesListResponse>(PAGES_LIST_TASK, { limit: 100 }).then((r) => r.items);

export const showPage = (pageId: string) => send<BookingPagesShowResponse>(PAGES_SHOW_TASK, { pageId });

/** The team pages the member is invited to host and has not accepted (VTI-BKG-061): from the
 *  community's own record (`pages/list` `mine`), by the member's own directory entry. Only the
 *  community and each page's identifier are shown until the member opens one (VTI-BKG-069). */
export async function listHostingInvitations(myEntryId: string): Promise<string[]> {
  const r = await send<BookingPagesListResponse>(PAGES_LIST_TASK, { mine: true, limit: 100 });
  return r.items
    .filter((p) => p.host !== myEntryId && p.team?.hosts.some((h) => h.entryId === myEntryId && h.state === "invited"))
    .map((p) => p.pageId);
}

/** Where the member accepts or declines an invitation to host: the console, which signs with the
 *  member's own key. Accepting is never signed with this portal's key (VTI-BKG-061). */
export const consoleBookingPageHref = (pageId: string) => `/admin/events/booking/${encodeURIComponent(pageId)}`;

export const TEAM_MODE_WORDS: Record<NonNullable<BookingPage["team"]>["mode"], string> = {
  roundRobin: "One of its hosts, chosen by the community",
  collective: "All of its hosts together",
};

/** The open slots of one meeting type over the next `days` days. Nobody is told why a slot is
 *  missing (VTI-BKG-041). */
export function listSlots(pageId: string, meetingTypeId: string, days = 14) {
  const from = new Date();
  const to = new Date(from.getTime() + days * 86400_000);
  return send<BookingSlotsListResponse>(SLOTS_TASK, { pageId, meetingTypeId, from: iso(from), to: iso(to) });
}

export const book = (p: BookingBookPayload) => send<BookingBookResponse>(BOOK_TASK, p);

/** The member's own bookings, as a booker. */
export const listMyBookings = () =>
  send<BookingListResponse>(BOOKINGS_TASK, { role: "booker", limit: 100 }).then((r) => r.items);

export const reschedule = (bookingId: string, start: string) =>
  send<BookingRescheduleResponse>(RESCHEDULE_TASK, { bookingId, start });

export const cancelBooking = (bookingId: string, reason?: string) =>
  send<BookingCancelResponse>(CANCEL_TASK, { bookingId, ...(reason ? { reason } : {}) });

export const TIER_WORDS: Record<BookingTier, string> = {
  members: "As a member",
  known: "As a known party",
  guests: "As a guest",
};
