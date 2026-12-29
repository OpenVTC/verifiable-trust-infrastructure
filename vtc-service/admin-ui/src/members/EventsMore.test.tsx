// The portal's meeting, attachments, scheduling-poll and booking screens: an opt-in room entered
// against the digest of what it discloses (VTI-EVT-246), an action item's status changed by its
// assignee (VTI-EVT-266), a poll answered (VTI-EVT-271), a slot booked and a booking cancelled
// (VTI-BKG-030, 052), and the routes that reach them.

import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { ConfirmDialogProvider } from "@/components/ConfirmDialog";
import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";

const send = vi.fn();
vi.mock("./directory-api", async (orig) => ({
  ...(await orig<typeof import("./directory-api")>()),
  send: (...a: unknown[]) => send(...a),
  // The module's own readers call its unmocked `send`; route them through the mock as well.
  showCard: () => send("https://trusttasks.org/spec/vtc/directory/card/show/0.1", {}),
  showEntry: (entryId: string) => send("https://trusttasks.org/spec/vtc/directory/entries/show/0.1", { entryId }),
}));

import { AttachmentsPanel, BookPage, BookingPageView, MeetingPanel, MyActions, PollPage } from "./EventsMore";
import {
  ACTIONS_LIST_TASK,
  ACTIONS_UPDATE_TASK,
  ATTACHMENTS_ENTER_TASK,
  ATTACHMENTS_LIST_TASK,
  BOOKINGS_TASK,
  BOOK_TASK,
  CANCEL_TASK,
  MEETING_SHOW_TASK,
  PAGES_LIST_TASK,
  PAGES_SHOW_TASK,
  POLLS_ANSWER_TASK,
  POLLS_SHOW_TASK,
  SLOTS_TASK,
  disclosureDigest,
} from "./events-more-api";
import type { CommunityEvent, MyRegistration } from "./events-api";
import { CARD_SHOW_TASK, ENTRIES_SHOW_TASK } from "./directory-api";
import { routeOf } from "./Portal";

const EVENT_ID = "evt_W5k2N8xRb3Qz7TpLAAAAAA";
const ENTRY = "dir_Q7m2K9xVb4Tz8LpRAAAAAA";
const POLL = "pol_AGM2026TimesPoll01";
const PAGE = "bkp_AAAAAAAAAAAAAAAAAAAAAA";
const ATT = "att_AAAAAAAAAAAAAAAAAAAAAA";

const ev = {
  eventId: EVENT_ID,
  calendarId: "cal_C0mmunityCalendarAAAA",
  kind: "meeting",
  status: "published",
  title: "Annual meeting",
  when: { start: "2099-11-30T18:30:00", timeZone: "Europe/London", duration: "PT1H" },
  audience: { scope: "members" },
  registration: { mode: "open" },
  roster: "hidden",
  listed: true,
  sequence: 0,
  createdAt: "2099-11-01T09:00:00Z",
  updatedAt: "2099-11-01T09:00:00Z",
} as unknown as CommunityEvent;

const going = {
  registrationId: "reg_R3g1stration00000AAAA",
  eventId: EVENT_ID,
  entryId: ENTRY,
  status: "going",
  guests: 0,
  roster: "hidden",
  eventSequence: 0,
  createdAt: "2099-11-02T09:00:00Z",
  updatedAt: "2099-11-02T09:00:00Z",
} as unknown as MyRegistration;

function answer(table: Record<string, unknown | ((payload: unknown) => unknown)>) {
  send.mockImplementation(async (type: string, payload: unknown) => {
    if (!(type in table)) throw new Error(`unexpected ${type}`);
    const a = table[type];
    return typeof a === "function" ? (a as (p: unknown) => unknown)(payload) : a;
  });
}

const sent = (type: string) => send.mock.calls.filter((c) => c[0] === type).map((c) => c[1]);

function renderPage(ui: React.ReactElement) {
  const qc = new QueryClient({ defaultOptions: { queries: { retry: false }, mutations: { retry: false } } });
  return render(
    <QueryClientProvider client={qc}>
      <ConfirmDialogProvider look="portal">{ui}</ConfirmDialogProvider>
    </QueryClientProvider>,
  );
}

afterEach(() => send.mockReset());

describe("routes", () => {
  it("reaches a poll, the booking pages and one page", () => {
    expect(routeOf(`#/events/polls/${POLL}`)).toEqual({ page: "poll", pollId: POLL });
    expect(routeOf("#/book")).toEqual({ page: "book" });
    expect(routeOf(`#/book/${PAGE}`)).toEqual({ page: "booking-page", pageId: PAGE });
    expect(routeOf("#/book/not-a-page")).toEqual({ page: "home" });
  });
});

describe("a meeting in the portal", () => {
  it("shows the agenda, the quorum and approved minutes, read only", async () => {
    answer({
      [MEETING_SHOW_TASK]: {
        eventId: EVENT_ID,
        chair: ENTRY,
        agenda: [{ itemId: "itm_1", title: "Budget", timeboxMinutes: 20 }],
        motions: [{ motionId: "mot_1", electionId: "el-1", title: "Adopt the budget", openedAt: "2099-11-30T19:00:00Z" }],
        quorum: { present: 7, required: 5, met: true },
        minutes: { state: "approved", recordedAt: "2099-12-01T09:00:00Z", text: "The budget was adopted." },
      },
    });
    renderPage(<MeetingPanel eventId={EVENT_ID} />);
    expect(await screen.findByText("Budget")).toBeTruthy();
    expect(screen.getByText(/7 present of 5 required — met/)).toBeTruthy();
    expect(screen.getByRole("link", { name: /Adopt the budget/ }).getAttribute("href")).toBe("#/elections/el-1");
    expect(screen.getByText("The budget was adopted.")).toBeTruthy();
    expect(screen.queryByRole("button")).toBeNull();
  });
});

describe("an opt-in room", () => {
  it("is entered against the digest of the disclosure shown (VTI-EVT-246)", async () => {
    const disclosure = "Your name is shown to the others in the room.";
    answer({
      [ATTACHMENTS_LIST_TASK]: {
        eventId: EVENT_ID,
        items: [{ attachmentId: ATT, eventId: EVENT_ID, kind: "optInRoom", roomId: "did:webvh:QmRoom:r.example.com", disclosure, attachedAt: "2099-11-01T09:00:00Z" }],
      },
      [ATTACHMENTS_ENTER_TASK]: { attachment: { attachmentId: ATT, eventId: EVENT_ID, kind: "optInRoom", attachedAt: "2099-11-01T09:00:00Z" }, changed: true },
    });
    renderPage(<AttachmentsPanel ev={ev} mine={going} />);
    expect(await screen.findByText(disclosure)).toBeTruthy();
    fireEvent.click(screen.getByRole("button", { name: /Enter/ }));
    expect(await screen.findByText(/You entered/)).toBeTruthy();
    expect(sent(ATTACHMENTS_ENTER_TASK)).toEqual([{ eventId: EVENT_ID, attachmentId: ATT, disclosureDigest: await disclosureDigest(disclosure) }]);
  });

  it("offers no entry to a member who is not going", async () => {
    answer({
      [ATTACHMENTS_LIST_TASK]: {
        eventId: EVENT_ID,
        items: [{ attachmentId: ATT, eventId: EVENT_ID, kind: "optInRoom", disclosure: "x", attachedAt: "2099-11-01T09:00:00Z" }],
      },
    });
    renderPage(<AttachmentsPanel ev={ev} />);
    expect(await screen.findByText(/Nobody, not even the hosts/)).toBeTruthy();
    expect(screen.queryByRole("button", { name: /Enter/ })).toBeNull();
  });

  it("computes the digest as the community does: SHA-256, base64url, unpadded", async () => {
    // SHA-256("abc"), as `community_events::attachments::disclosure_digest` encodes it.
    expect(await disclosureDigest("abc")).toBe("ungWv48Bz-pBQUDeXa4iI7ADYaOWF3qctBD_YfIAFa0");
  });
});

describe("the member's action items", () => {
  it("changes only the status (VTI-EVT-266)", async () => {
    answer({
      [ACTIONS_LIST_TASK]: {
        items: [{ actionId: "act_1", eventId: EVENT_ID, title: "Send the minutes", assignee: ENTRY, status: "open", createdAt: "2099-12-01T09:00:00Z", updatedAt: "2099-12-01T09:00:00Z" }],
      },
      [ACTIONS_UPDATE_TASK]: { action: {} },
    });
    renderPage(<MyActions />);
    fireEvent.change(await screen.findByLabelText("Status of Send the minutes"), { target: { value: "done" } });
    await waitFor(() => expect(sent(ACTIONS_UPDATE_TASK)).toEqual([{ actionId: "act_1", status: "done" }]));
    expect(sent(ACTIONS_LIST_TASK)[0]).toMatchObject({ assignedToMe: true });
  });
});

describe("a scheduling poll", () => {
  it("is answered per time, the answers sent together (VTI-EVT-271)", async () => {
    answer({
      [POLLS_SHOW_TASK]: {
        poll: {
          pollId: POLL,
          calendarId: "cal_C0mmunityCalendarAAAA",
          title: "When should we meet?",
          state: "open",
          voters: "hidden",
          audience: { scope: "members" },
          createdAt: "2099-11-01T09:00:00Z",
          slots: [
            { slotId: "s1", when: { start: "2099-12-01T18:00:00", timeZone: "Europe/London", duration: "PT1H" } },
            { slotId: "s2", when: { start: "2099-12-02T18:00:00", timeZone: "Europe/London", duration: "PT1H" } },
          ],
        },
        tallies: [],
      },
      [POLLS_ANSWER_TASK]: { pollId: POLL, myAnswers: {} },
    });
    renderPage(<PollPage pollId={POLL} />);
    expect(await screen.findByText(/only the counts/)).toBeTruthy();
    const yes = screen.getAllByLabelText("Yes");
    const no = screen.getAllByLabelText("No");
    fireEvent.click(yes[0]!);
    fireEvent.click(no[1]!);
    fireEvent.click(screen.getByRole("button", { name: "Save my answers" }));
    await waitFor(() => expect(sent(POLLS_ANSWER_TASK)).toEqual([{ pollId: POLL, answers: { s1: "yes", s2: "no" } }]));
  });
});

describe("booking", () => {
  const page = {
    pageId: PAGE,
    title: "Office hours",
    host: ENTRY,
    availability: { timeZone: "Europe/London", weekly: [] },
    meetingTypes: [{ meetingTypeId: "call", title: "A call", lengthMinutes: 30, tiers: [{ tier: "members" }] }],
    createdAt: "2099-11-01T09:00:00Z",
    updatedAt: "2099-11-01T09:00:00Z",
  };

  it("books an open slot as a member (VTI-BKG-030)", async () => {
    answer({
      [PAGES_SHOW_TASK]: { page, tier: "members" },
      [SLOTS_TASK]: { meetingTypeId: "call", tier: "members", timeZone: "Europe/London", slots: [{ start: "2099-12-01T14:00:00Z", end: "2099-12-01T14:30:00Z" }] },
      [BOOK_TASK]: {
        booking: { bookingId: "bkg_1", pageId: PAGE, meetingTypeId: "call", eventId: EVENT_ID, start: "2099-12-01T14:00:00Z", end: "2099-12-01T14:30:00Z", status: "going", tier: "members", createdAt: "x", updatedAt: "x" },
        event: { eventId: EVENT_ID },
        registration: {},
      },
    });
    renderPage(<BookingPageView pageId={PAGE} />);
    expect(await screen.findByRole("heading", { name: "Office hours" })).toBeTruthy();
    const slot = await screen.findByRole("group", { name: "Open times" });
    fireEvent.click(slot.querySelector("button")!);
    fireEvent.click(await screen.findByRole("button", { name: /^Book / }));
    expect(await screen.findByRole("heading", { name: "Booked" })).toBeTruthy();
    expect(sent(BOOK_TASK)).toEqual([{ pageId: PAGE, meetingTypeId: "call", start: "2099-12-01T14:00:00Z" }]);
  });

  it("lists the member's bookings and cancels one (VTI-BKG-052)", async () => {
    answer({
      [PAGES_LIST_TASK]: { items: [page] },
      [BOOKINGS_TASK]: {
        items: [{ bookingId: "bkg_1", pageId: PAGE, meetingTypeId: "call", eventId: EVENT_ID, start: "2099-12-01T14:00:00Z", end: "2099-12-01T14:30:00Z", status: "pending", tier: "members", createdAt: "x", updatedAt: "x" }],
      },
      [CANCEL_TASK]: { booking: {}, changed: true },
    });
    renderPage(<BookPage />);
    expect(await screen.findByText(/waiting for the host/)).toBeTruthy();
    expect(screen.getByRole("link", { name: /Office hours/ }).getAttribute("href")).toBe(`#/book/${PAGE}`);
    fireEvent.click(screen.getByRole("button", { name: "Cancel" }));
    fireEvent.click(await screen.findByRole("button", { name: "Cancel booking" }));
    await waitFor(() => expect(sent(CANCEL_TASK)).toEqual([{ bookingId: "bkg_1" }]));
    expect(sent(BOOKINGS_TASK)[0]).toMatchObject({ role: "booker" });
  });
});

describe("team booking pages in the portal", () => {
  const OWNER = "dir_R8n3L0yWc5Ua9MqSAAAAAA";
  const HOST = "dir_S9o4M1zXd6Vb0NrTAAAAAA";
  const INVITEE = "dir_T0p5N2aYe7Wc1OsUAAAAAA";
  const teamPage = (team: object) => ({
    pageId: PAGE,
    title: "Board office hours",
    host: OWNER,
    availability: { timeZone: "Europe/London", weekly: [] },
    meetingTypes: [{ meetingTypeId: "call", title: "A call", lengthMinutes: 30, tiers: [{ tier: "members" }] }],
    team,
    createdAt: "2099-11-01T09:00:00Z",
    updatedAt: "2099-11-01T09:00:00Z",
  });

  it("shows an invitation to host by the page's identifier alone, answered in the console (VTI-BKG-061, 069)", async () => {
    answer({
      [CARD_SHOW_TASK]: { card: { entryId: ENTRY, fields: {} }, missingRequired: [] },
      [PAGES_LIST_TASK]: (p: unknown) =>
        (p as { mine?: boolean }).mine
          ? { items: [teamPage({ mode: "roundRobin", hosts: [{ entryId: ENTRY, state: "invited" }] })] }
          : { items: [] },
      [BOOKINGS_TASK]: { items: [] },
    });
    renderPage(<BookPage />);
    expect(await screen.findByRole("heading", { name: "Invited to host a booking page" })).toBeTruthy();
    expect(screen.getByText(PAGE)).toBeTruthy();
    expect(screen.queryByText("Board office hours")).toBeNull();
    expect(screen.getByRole("link", { name: "Answer in the console" }).getAttribute("href")).toBe(`/admin/events/booking/${PAGE}`);
    expect(screen.getByRole("link", { name: "Open the page" }).getAttribute("href")).toBe(`#/book/${PAGE}`);
    expect(sent(PAGES_LIST_TASK)).toContainEqual({ mine: true, limit: 100 });
  });

  it("shows a booker a collective page's accepted hosts, never one invited (VTI-BKG-060, 064)", async () => {
    answer({
      [CARD_SHOW_TASK]: { card: { entryId: ENTRY, fields: {} }, missingRequired: [] },
      [PAGES_SHOW_TASK]: {
        page: teamPage({
          mode: "collective",
          hosts: [
            { entryId: HOST, state: "accepted" },
            { entryId: INVITEE, state: "invited" },
          ],
        }),
        tier: "members",
      },
      [ENTRIES_SHOW_TASK]: (p: unknown) => ({ entry: { entryId: (p as { entryId: string }).entryId, fields: { displayName: "Grace Hopper" } } }),
      [SLOTS_TASK]: { meetingTypeId: "call", tier: "members", timeZone: "Europe/London", slots: [] },
    });
    renderPage(<BookingPageView pageId={PAGE} />);
    expect(await screen.findByText(/all of its hosts together/)).toBeTruthy();
    expect(await screen.findByText("Grace Hopper")).toBeTruthy();
    expect(sent(ENTRIES_SHOW_TASK)).toEqual([{ entryId: HOST }]);
  });
});
