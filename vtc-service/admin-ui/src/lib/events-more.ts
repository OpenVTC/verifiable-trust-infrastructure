// Meetings, attachments, scheduling polls, public pages and booking pages, run from the console
// (`vtc/events/meeting/…`, `vtc/events/attachments/…`, `vtc/events/polls/…`,
// `vtc/events/publication/set`, `vtc/booking/…`; docs/03-vtc/events.md, docs/03-vtc/booking.md).
//
// Every act here is signed by this browser's console key: the community refuses a member
// portal's delegated key for each of them (VTI-EVT-095, VTI-BKG-001). A booking page is kept by
// its host, as themselves — the console's operator, for their own pages only.

import { postSignedRead, postSignedTrustTask } from "./api";
import type {
  BookingCancelResponse,
  BookingListResponse,
  BookingPagesCreatePayload,
  BookingPagesCreateResponse,
  BookingPagesDeleteResponse,
  BookingPagesHostsAcceptResponse,
  BookingPagesHostsLeaveResponse,
  BookingPagesListResponse,
  BookingPagesShowResponse,
  BookingPagesUpdatePayload,
  BookingPagesUpdateResponse,
  DirectoryCardShowResponse,
  EventAttachmentsAddPayload,
  EventAttachmentsAddResponse,
  EventAttachmentsListResponse,
  EventAttachmentsRemoveResponse,
  EventPollsCloseResponse,
  EventPollsCreatePayload,
  EventPollsCreateResponse,
  EventPollsShowResponse,
  EventPublicationSetResponse,
  MeetingActionsAddPayload,
  MeetingActionsAddResponse,
  MeetingActionsListResponse,
  MeetingActionsUpdatePayload,
  MeetingActionsUpdateResponse,
  MeetingAgendaUpdatePayload,
  MeetingAgendaUpdateResponse,
  MeetingMinutesApproveResponse,
  MeetingMinutesRecordResponse,
  MeetingMotionsOpenPayload,
  MeetingMotionsOpenResponse,
  MeetingQuorumSetPayload,
  MeetingQuorumSetResponse,
  MeetingRolesAppointResponse,
  MeetingRolesRemoveResponse,
  MeetingShowResponse,
} from "./wire-types";

export const MEETING_SHOW = "https://trusttasks.org/spec/vtc/events/meeting/show/0.1";
export const MEETING_AGENDA = "https://trusttasks.org/spec/vtc/events/meeting/agenda/update/0.1";
export const MEETING_ROLES_APPOINT = "https://trusttasks.org/spec/vtc/events/meeting/roles/appoint/0.1";
export const MEETING_ROLES_REMOVE = "https://trusttasks.org/spec/vtc/events/meeting/roles/remove/0.1";
export const MEETING_QUORUM_SET = "https://trusttasks.org/spec/vtc/events/meeting/quorum/set/0.1";
export const MEETING_MOTIONS_OPEN = "https://trusttasks.org/spec/vtc/events/meeting/motions/open/0.1";
export const MEETING_MINUTES_RECORD = "https://trusttasks.org/spec/vtc/events/meeting/minutes/record/0.1";
export const MEETING_MINUTES_APPROVE = "https://trusttasks.org/spec/vtc/events/meeting/minutes/approve/0.1";
export const MEETING_ACTIONS_ADD = "https://trusttasks.org/spec/vtc/events/meeting/actions/add/0.1";
export const MEETING_ACTIONS_UPDATE = "https://trusttasks.org/spec/vtc/events/meeting/actions/update/0.1";
export const MEETING_ACTIONS_LIST = "https://trusttasks.org/spec/vtc/events/meeting/actions/list/0.1";
export const ATTACHMENTS_ADD = "https://trusttasks.org/spec/vtc/events/attachments/add/0.1";
export const ATTACHMENTS_REMOVE = "https://trusttasks.org/spec/vtc/events/attachments/remove/0.1";
export const ATTACHMENTS_LIST = "https://trusttasks.org/spec/vtc/events/attachments/list/0.1";
export const POLLS_CREATE = "https://trusttasks.org/spec/vtc/events/polls/create/0.1";
export const POLLS_SHOW = "https://trusttasks.org/spec/vtc/events/polls/show/0.1";
export const POLLS_CLOSE = "https://trusttasks.org/spec/vtc/events/polls/close/0.1";
export const PUBLICATION_SET = "https://trusttasks.org/spec/vtc/events/publication/set/0.1";
export const BOOKING_PAGES_CREATE = "https://trusttasks.org/spec/vtc/booking/pages/create/0.2";
export const BOOKING_PAGES_UPDATE = "https://trusttasks.org/spec/vtc/booking/pages/update/0.2";
export const BOOKING_PAGES_DELETE = "https://trusttasks.org/spec/vtc/booking/pages/delete/0.1";
export const BOOKING_PAGES_LIST = "https://trusttasks.org/spec/vtc/booking/pages/list/0.2";
export const BOOKING_PAGES_SHOW = "https://trusttasks.org/spec/vtc/booking/pages/show/0.2";
export const BOOKING_HOSTS_ACCEPT = "https://trusttasks.org/spec/vtc/booking/pages/hosts/accept/0.1";
export const BOOKING_HOSTS_LEAVE = "https://trusttasks.org/spec/vtc/booking/pages/hosts/leave/0.1";
export const DIRECTORY_CARD_SHOW = "https://trusttasks.org/spec/vtc/directory/card/show/0.1";
export const BOOKINGS_LIST = "https://trusttasks.org/spec/vtc/booking/bookings/list/0.1";
export const BOOKINGS_CANCEL = "https://trusttasks.org/spec/vtc/booking/bookings/cancel/0.1";

export type Meeting = MeetingShowResponse;
export type AgendaItem = MeetingShowResponse["agenda"][number];
export type AgendaDraft = MeetingAgendaUpdatePayload["agenda"][number];
export type Motion = MeetingShowResponse["motions"][number];
export type Minutes = NonNullable<MeetingShowResponse["minutes"]>;
export type QuorumRule = NonNullable<MeetingShowResponse["quorumRule"]>;
export type ActionItem = MeetingActionsListResponse["items"][number];
export type ActionStatus = ActionItem["status"];
export type MeetingRole = "chair" | "secretary";
export type MotionTemplate = MeetingMotionsOpenPayload["template"];
export type Attachment = EventAttachmentsListResponse["items"][number];
export type AttachmentKind = Attachment["kind"];
export type Poll = EventPollsShowResponse["poll"];
export type PollTally = EventPollsShowResponse["tallies"][number];
export type PollDraft = EventPollsCreatePayload;
export type BookingPage = BookingPagesShowResponse["page"];
export type BookingPageDraft = BookingPagesCreatePayload;
export type MeetingType = BookingPageDraft["meetingTypes"][number];
export type TierRule = MeetingType["tiers"][number];
export type Tier = TierRule["tier"];
export type WeeklyWindow = BookingPageDraft["availability"]["weekly"][number];
export type Weekday = WeeklyWindow["day"];
export type Booking = BookingListResponse["items"][number];
export type BookingTeam = NonNullable<BookingPage["team"]>;
export type TeamMode = BookingTeam["mode"];
export type TeamHost = BookingTeam["hosts"][number];
/** The signer's place on a page: its owner, an accepted host, or invited to host (VTI-BKG-061). */
export type PageStanding = "owner" | "host" | "invited";

export const MEETING_KEY = ["events", "meeting"] as const;
export const BOOKING_KEY = ["booking"] as const;

const PAGE = 100;
const MAX_PAGES = 20;

// ── Meetings (VTI-EVT-255 – 268) ─────────────────────────────────────────

export const showMeeting = (eventId: string) => postSignedRead<MeetingShowResponse>(MEETING_SHOW, { eventId });

export const updateAgenda = (eventId: string, agenda: AgendaDraft[]) =>
  postSignedTrustTask<MeetingAgendaUpdateResponse>(MEETING_AGENDA, { eventId, agenda });

export const appointRole = (eventId: string, role: MeetingRole, entryId: string) =>
  postSignedTrustTask<MeetingRolesAppointResponse>(MEETING_ROLES_APPOINT, { eventId, role, entryId });

export const removeRole = (eventId: string, role: MeetingRole) =>
  postSignedTrustTask<MeetingRolesRemoveResponse>(MEETING_ROLES_REMOVE, { eventId, role });

export const setQuorum = (eventId: string, quorumRule: MeetingQuorumSetPayload["quorumRule"]) =>
  postSignedTrustTask<MeetingQuorumSetResponse>(MEETING_QUORUM_SET, { eventId, quorumRule });

export const openMotion = (p: MeetingMotionsOpenPayload) =>
  postSignedTrustTask<MeetingMotionsOpenResponse>(MEETING_MOTIONS_OPEN, p).then((r) => r.motion);

export const recordMinutes = (eventId: string, text: string) =>
  postSignedTrustTask<MeetingMinutesRecordResponse>(MEETING_MINUTES_RECORD, { eventId, text }).then((r) => r.minutes);

export const approveMinutes = (eventId: string) =>
  postSignedTrustTask<MeetingMinutesApproveResponse>(MEETING_MINUTES_APPROVE, { eventId }).then((r) => r.minutes);

export const addAction = (p: MeetingActionsAddPayload) =>
  postSignedTrustTask<MeetingActionsAddResponse>(MEETING_ACTIONS_ADD, p).then((r) => r.action);

export const updateAction = (p: MeetingActionsUpdatePayload) =>
  postSignedTrustTask<MeetingActionsUpdateResponse>(MEETING_ACTIONS_UPDATE, p).then((r) => r.action);

export async function listMeetingActions(eventId: string): Promise<ActionItem[]> {
  const out: ActionItem[] = [];
  let cursor: string | undefined;
  for (let i = 0; i < MAX_PAGES; i++) {
    const page = await postSignedRead<MeetingActionsListResponse>(MEETING_ACTIONS_LIST, {
      eventId,
      limit: PAGE,
      ...(cursor ? { cursor } : {}),
    });
    out.push(...page.items);
    cursor = page.nextCursor;
    if (!cursor) break;
  }
  return out;
}

/** A yes / no / abstain motion: the template a meeting's motion states for its election
 *  (VTI-EVT-262). Sealed, one vote per voter that a later one replaces, results only at close. */
export function motionTemplate(ballotBox: string, question: string, textReleaseThreshold: number): MotionTemplate {
  return {
    ballotBox,
    allowEarlyClose: true,
    resultsBeforeClose: false,
    revote: "replace",
    secrecy: "sealed",
    textReleaseThreshold,
    board: { auditors: [], visibility: "private" },
    questions: [
      {
        type: "choice",
        key: "motion",
        text: question,
        optional: false,
        minSelections: 1,
        maxSelections: 1,
        options: [
          { key: "yes", label: "Yes" },
          { key: "no", label: "No" },
          { key: "abstain", label: "Abstain" },
        ],
      },
    ],
  };
}

export const ACTION_STATUS_LABEL: Record<ActionStatus, string> = {
  open: "Open",
  done: "Done",
  dropped: "Dropped",
};

// ── Attachments (VTI-EVT-240 – 246) ──────────────────────────────────────

export const listAttachments = (eventId: string) =>
  postSignedRead<EventAttachmentsListResponse>(ATTACHMENTS_LIST, { eventId }).then((r) => r.items);

export const addAttachment = (p: EventAttachmentsAddPayload) =>
  postSignedTrustTask<EventAttachmentsAddResponse>(ATTACHMENTS_ADD, p).then((r) => r.attachment);

export const removeAttachment = (attachmentId: string) =>
  postSignedTrustTask<EventAttachmentsRemoveResponse>(ATTACHMENTS_REMOVE, { attachmentId });

export const ATTACHMENT_KIND_LABEL: Record<AttachmentKind, string> = {
  room: "Room",
  optInRoom: "Opt-in room",
  board: "Board",
  election: "Election",
  material: "Material",
};

// ── Scheduling polls (VTI-EVT-270 – 273) ─────────────────────────────────

export const createPoll = (p: PollDraft) => postSignedTrustTask<EventPollsCreateResponse>(POLLS_CREATE, p).then((r) => r.poll);
export const showPoll = (pollId: string) => postSignedRead<EventPollsShowResponse>(POLLS_SHOW, { pollId });
export const closePoll = (pollId: string, chosenSlotId?: string, createEvent = false) =>
  postSignedTrustTask<EventPollsCloseResponse>(POLLS_CLOSE, {
    pollId,
    ...(chosenSlotId ? { chosenSlotId, createEvent } : {}),
  }).then((r) => r.poll);

/** The polls this browser made, newest first: there is no listing task, so the console keeps the
 *  identifiers it was answered with. Per-browser only, and safe to lose. */
const POLLS_STORE = "vtc.console.polls";
export function rememberedPolls(): string[] {
  try {
    const raw = window.localStorage.getItem(POLLS_STORE);
    const ids = raw ? (JSON.parse(raw) as unknown) : [];
    return Array.isArray(ids) ? ids.filter((x): x is string => typeof x === "string") : [];
  } catch {
    return [];
  }
}
export function rememberPoll(pollId: string) {
  try {
    const ids = [pollId, ...rememberedPolls().filter((id) => id !== pollId)].slice(0, 50);
    window.localStorage.setItem(POLLS_STORE, JSON.stringify(ids));
  } catch {
    // Not remembered; the poll is still reachable by its identifier.
  }
}

// ── Public pages (VTI-EVT-280 – 282) ─────────────────────────────────────

export const setEventPublic = (eventId: string, isPublic: boolean) =>
  postSignedTrustTask<EventPublicationSetResponse>(PUBLICATION_SET, { eventId, public: isPublic });

// ── Booking pages (VTI-BKG-001 – 053) ────────────────────────────────────

export async function listMyPages(): Promise<BookingPage[]> {
  const out: BookingPage[] = [];
  let cursor: string | undefined;
  for (let i = 0; i < MAX_PAGES; i++) {
    const page = await postSignedRead<BookingPagesListResponse>(BOOKING_PAGES_LIST, {
      mine: true,
      limit: PAGE,
      ...(cursor ? { cursor } : {}),
    });
    out.push(...page.items);
    cursor = page.nextCursor;
    if (!cursor) break;
  }
  return out;
}

export const showPage = (pageId: string) => postSignedRead<BookingPagesShowResponse>(BOOKING_PAGES_SHOW, { pageId }).then((r) => r.page);
export const createPage = (p: BookingPageDraft) =>
  postSignedTrustTask<BookingPagesCreateResponse>(BOOKING_PAGES_CREATE, p).then((r) => r.page);
export const updatePage = (p: BookingPagesUpdatePayload) =>
  postSignedTrustTask<BookingPagesUpdateResponse>(BOOKING_PAGES_UPDATE, p).then((r) => r.page);
export const deletePage = (pageId: string, reason?: string) =>
  postSignedTrustTask<BookingPagesDeleteResponse>(BOOKING_PAGES_DELETE, { pageId, ...(reason ? { reason } : {}) });

export async function listHostBookings(pageId: string): Promise<Booking[]> {
  const out: Booking[] = [];
  let cursor: string | undefined;
  for (let i = 0; i < MAX_PAGES; i++) {
    const page = await postSignedRead<BookingListResponse>(BOOKINGS_LIST, {
      role: "host",
      pageId,
      limit: PAGE,
      ...(cursor ? { cursor } : {}),
    });
    out.push(...page.items);
    cursor = page.nextCursor;
    if (!cursor) break;
  }
  return out;
}

/** The signer's own directory entry: who they are on a page's team. `null` where the community
 *  answers no card for them. */
export const myEntryId = () =>
  postSignedRead<DirectoryCardShowResponse>(DIRECTORY_CARD_SHOW, {})
    .then((r) => r.card.entryId)
    .catch(() => null);

/** The signer's standing on a page, from the page as the community answers it: the owner is its
 *  `host`; the others are its team's hosts, each `invited` or `accepted` (VTI-BKG-060, 061). */
export function standingOn(page: BookingPage, me: string | null | undefined): PageStanding | null {
  if (!me) return null;
  if (page.host === me) return "owner";
  const h = page.team?.hosts.find((x) => x.entryId === me);
  if (!h) return null;
  return h.state === "accepted" ? "host" : "invited";
}

/** Accept an invitation to host a team page, signed with this console's key — the member's own,
 *  never a portal's (VTI-BKG-061). */
export const acceptHosting = (pageId: string) =>
  postSignedTrustTask<BookingPagesHostsAcceptResponse>(BOOKING_HOSTS_ACCEPT, { pageId });

/** Stop hosting a team page, or decline an invitation to; the owner cannot (VTI-BKG-066). */
export const leaveHosting = (pageId: string) =>
  postSignedTrustTask<BookingPagesHostsLeaveResponse>(BOOKING_HOSTS_LEAVE, { pageId });

/** The host cancels a booking on their page, at any time (VTI-BKG-052). */
export const cancelBooking = (bookingId: string, reason?: string) =>
  postSignedTrustTask<BookingCancelResponse>(BOOKINGS_CANCEL, { bookingId, ...(reason ? { reason } : {}) });

export const MODE_LABEL: Record<TeamMode, string> = {
  roundRobin: "Round robin",
  collective: "Everyone together",
};

export const MODE_DETAIL: Record<TeamMode, string> = {
  roundRobin: "Each booking goes to one host who is free, chosen by the community — the booker never chooses.",
  collective: "A slot is offered only when every host is free, and the booking includes them all.",
};

export const TIER_LABEL: Record<Tier, string> = {
  members: "Members",
  known: "Known parties",
  guests: "Guests",
};

export const TIER_DETAIL: Record<Tier, string> = {
  members: "Active members of this community.",
  known: "Members of partner communities, or parties with a relationship in force.",
  guests: "Anyone else, through the page's link. Their requests wait for you.",
};

export const WEEKDAYS: Weekday[] = ["monday", "tuesday", "wednesday", "thursday", "friday", "saturday", "sunday"];
