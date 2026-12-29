// The console's meeting, attachments, scheduling-poll and booking-page screens: a meeting's
// chair appointed and agenda saved (VTI-EVT-256, 257), an opt-in room attached to a hidden
// roster (VTI-EVT-244), a poll closed into a draft (VTI-EVT-273), and a booking page made with
// the tiers it offers (VTI-BKG-001, 010).

import { fireEvent, screen, waitFor, within } from "@testing-library/react";
import { describe, expect, it, vi } from "vitest";

import { CALENDARS_LIST, HOSTS_LIST, SHOW } from "@/lib/events";
import {
  ATTACHMENTS_ADD,
  ATTACHMENTS_LIST,
  BOOKING_HOSTS_ACCEPT,
  BOOKING_HOSTS_LEAVE,
  BOOKING_PAGES_CREATE,
  BOOKING_PAGES_LIST,
  BOOKING_PAGES_SHOW,
  BOOKINGS_LIST,
  DIRECTORY_CARD_SHOW,
  MEETING_ACTIONS_LIST,
  MEETING_AGENDA,
  MEETING_ROLES_APPOINT,
  MEETING_SHOW,
  POLLS_CLOSE,
  POLLS_SHOW,
} from "@/lib/events-more";
import { Events } from "@/plugins/events";
import { NAME_BOOK_ROUTES, mockFetch, renderWithProviders, sentPayloads, taskRoute, whoamiWith } from "@/test/render";

vi.mock("@/lib/api", async (original) => ({
  ...(await original<typeof import("@/lib/api")>()),
  postSignedRead: (await import("@/test/signed-read")).unsignedRead,
  postSignedTrustTask: (await import("@/test/signed-read")).unsignedTask,
  vtcDid: async () => "did:webvh:QmCommunity:vtc.example.com",
}));

const EVENT_ID = "evt_W5k2N8xRb3Qz7TpLAAAAAA";
const CAL = "cal_C0mmunityCalendarAAAA";
const ENTRY = "dir_Q7m2K9xVb4Tz8LpRAAAAAA";
const POLL = "pol_AGM2026TimesPoll01";
const PAGE = "bkp_AAAAAAAAAAAAAAAAAAAAAA";
const ENTRIES = "https://trusttasks.org/spec/vtc/directory/entries/list/0.2";
const BADGES_LIST = "https://trusttasks.org/spec/vtc/badges/list/0.1";

function event(extra: object = {}) {
  return {
    eventId: EVENT_ID,
    calendarId: CAL,
    kind: "meeting",
    status: "published",
    title: "Annual meeting",
    when: { start: "2099-11-30T18:30:00", timeZone: "Europe/London", duration: "PT1H30M" },
    audience: { scope: "members" },
    registration: { mode: "open" },
    roster: "hidden",
    listed: true,
    sequence: 1,
    goingCount: { exact: 3 },
    createdAt: "2099-11-01T09:00:00Z",
    updatedAt: "2099-11-01T09:00:00Z",
    ...extra,
  };
}

const ROUTES = [
  ...NAME_BOOK_ROUTES,
  taskRoute(CALENDARS_LIST, { items: [{ calendarId: CAL, name: "Community", community: true, state: "active", createdAt: "2099-01-01T00:00:00Z" }] }),
  taskRoute(BADGES_LIST, { items: [] }),
  taskRoute(ENTRIES, {
    items: [{ entryId: ENTRY, fields: { displayName: "Ada Lovelace", did: "did:key:z6MkAda" } }],
  }),
  taskRoute(HOSTS_LIST, { eventId: EVENT_ID, hosts: [] }),
];

const openEvent = (routes: ReturnType<typeof taskRoute>[]) => {
  const requests = mockFetch([...ROUTES, taskRoute(SHOW, { event: event() }), ...routes]);
  renderWithProviders(<Events />, { route: `/events/${EVENT_ID}`, path: "/events/*", whoami: whoamiWith(["vtc.events.manage"]) });
  return requests;
};

describe("a meeting in the console", () => {
  it("offers the Meeting tab for a meeting, and saves its agenda", async () => {
    const requests = openEvent([
      taskRoute(MEETING_SHOW, { eventId: EVENT_ID, agenda: [{ itemId: "itm_1", title: "Welcome" }], motions: [] }),
      taskRoute(MEETING_ACTIONS_LIST, { items: [] }),
      taskRoute(MEETING_AGENDA, { eventId: EVENT_ID, agenda: [] }),
    ]);
    fireEvent.click(await screen.findByRole("tab", { name: "Meeting" }));
    const first = await screen.findByLabelText("Agenda item 1");
    expect((first as HTMLInputElement).value).toBe("Welcome");
    fireEvent.click(screen.getByRole("button", { name: /Add an item/ }));
    fireEvent.change(screen.getByLabelText("Agenda item 2"), { target: { value: "Budget" } });
    fireEvent.click(screen.getByRole("button", { name: "Save agenda" }));
    await waitFor(() => expect(sentPayloads(requests, MEETING_AGENDA)).toHaveLength(1));
    const sent = sentPayloads(requests, MEETING_AGENDA)[0] as { agenda: { title: string; itemId?: string }[] };
    expect(sent.agenda.map((a) => a.title)).toEqual(["Welcome", "Budget"]);
    expect(sent.agenda[0]!.itemId).toBe("itm_1");
  });

  it("appoints a chair found by name (VTI-EVT-257)", async () => {
    const requests = openEvent([
      taskRoute(MEETING_SHOW, { eventId: EVENT_ID, agenda: [], motions: [] }),
      taskRoute(MEETING_ACTIONS_LIST, { items: [] }),
      taskRoute(MEETING_ROLES_APPOINT, { eventId: EVENT_ID, chair: ENTRY }),
    ]);
    fireEvent.click(await screen.findByRole("tab", { name: "Meeting" }));
    const search = (await screen.findAllByPlaceholderText(/Find a member/))[0]!;
    fireEvent.change(search, { target: { value: "Ada" } });
    fireEvent.click((await screen.findAllByRole("button", { name: /Choose/ }))[0]!);
    await waitFor(() => expect(sentPayloads(requests, MEETING_ROLES_APPOINT)).toEqual([{ eventId: EVENT_ID, role: "chair", entryId: ENTRY }]));
  });

  it("offers no Meeting tab for an event that is not a meeting", async () => {
    mockFetch([...ROUTES, taskRoute(SHOW, { event: event({ kind: "event" }) })]);
    renderWithProviders(<Events />, { route: `/events/${EVENT_ID}`, path: "/events/*", whoami: whoamiWith(["vtc.events.manage"]) });
    expect(await screen.findByRole("tab", { name: "Attachments" })).toBeTruthy();
    expect(screen.queryByRole("tab", { name: "Meeting" })).toBeNull();
  });
});

describe("attachments in the console", () => {
  it("attaches an opt-in room to a hidden roster with what entering discloses (VTI-EVT-244)", async () => {
    const requests = openEvent([
      taskRoute(ATTACHMENTS_LIST, { eventId: EVENT_ID, items: [] }),
      taskRoute(ATTACHMENTS_ADD, { attachment: { attachmentId: "att_AAAAAAAAAAAAAAAAAAAAAA", eventId: EVENT_ID, kind: "optInRoom", attachedAt: "2099-11-01T09:00:00Z" } }),
    ]);
    fireEvent.click(await screen.findByRole("tab", { name: "Attachments" }));
    expect(await screen.findByText("Nothing is attached")).toBeTruthy();
    const kind = screen.getByLabelText("Kind") as HTMLSelectElement;
    expect([...kind.options].map((o) => o.value)).not.toContain("room");
    fireEvent.change(screen.getByPlaceholderText("did:…"), { target: { value: "did:webvh:QmRoom:rooms.example.com" } });
    fireEvent.change(screen.getByLabelText("What entering discloses"), { target: { value: "Your persona's name is shown in the room." } });
    fireEvent.click(screen.getByRole("button", { name: /Attach$/ }));
    await waitFor(() =>
      expect(sentPayloads(requests, ATTACHMENTS_ADD)).toEqual([
        { eventId: EVENT_ID, kind: "optInRoom", roomId: "did:webvh:QmRoom:rooms.example.com", disclosure: "Your persona's name is shown in the room." },
      ]),
    );
  });
});

describe("scheduling polls in the console", () => {
  it("shows a poll's counts and closes it into a draft at the chosen time (VTI-EVT-273)", async () => {
    const poll = {
      pollId: POLL,
      calendarId: CAL,
      title: "When should we meet?",
      state: "open",
      voters: "hostsOnly",
      kind: "meeting",
      audience: { scope: "members" },
      createdAt: "2099-11-01T09:00:00Z",
      slots: [
        { slotId: "s1", when: { start: "2099-12-01T18:00:00", timeZone: "Europe/London", duration: "PT1H" } },
        { slotId: "s2", when: { start: "2099-12-02T18:00:00", timeZone: "Europe/London", duration: "PT1H" } },
      ],
    };
    const requests = mockFetch([
      ...ROUTES,
      taskRoute(POLLS_SHOW, { poll, tallies: [{ slotId: "s2", yes: 4, ifNeedBe: 1, no: 0 }] }),
      taskRoute(POLLS_CLOSE, { poll: { ...poll, state: "closed", chosenSlotId: "s2" } }),
    ]);
    renderWithProviders(<Events />, { route: `/events/polls/${POLL}`, path: "/events/*", whoami: whoamiWith(["vtc.events.manage"]) });
    expect((await screen.findAllByText("When should we meet?")).length).toBeGreaterThan(0);
    expect(screen.getByText("4")).toBeTruthy();
    fireEvent.click(screen.getAllByRole("radio")[1]!);
    fireEvent.click(screen.getByRole("button", { name: "Close poll" }));
    fireEvent.click(await screen.findByRole("button", { name: "Close" }));
    await waitFor(() => expect(sentPayloads(requests, POLLS_CLOSE)).toEqual([{ pollId: POLL, chosenSlotId: "s2", createEvent: true }]));
  });
});

describe("booking pages in the console", () => {
  it("lists the operator's own pages", async () => {
    const requests = mockFetch([
      ...ROUTES,
      taskRoute(BOOKING_PAGES_LIST, {
        items: [
          {
            pageId: PAGE,
            title: "Book a call with me",
            host: ENTRY,
            availability: { timeZone: "Europe/London", weekly: [] },
            meetingTypes: [{ meetingTypeId: "call", title: "A call", lengthMinutes: 30, tiers: [{ tier: "members" }] }],
            createdAt: "2099-11-01T09:00:00Z",
            updatedAt: "2099-11-01T09:00:00Z",
          },
        ],
      }),
    ]);
    renderWithProviders(<Events />, { route: "/events/booking", path: "/events/*", whoami: whoamiWith(["vtc.events.manage"]) });
    expect(await screen.findByRole("link", { name: "Book a call with me" })).toBeTruthy();
    expect(screen.getByText("A call (30 min)")).toBeTruthy();
    expect(sentPayloads(requests, BOOKING_PAGES_LIST)[0]).toMatchObject({ mine: true });
  });

  it("makes a page whose meeting is offered to members and to guests, who wait for approval (VTI-BKG-010)", async () => {
    const requests = mockFetch([
      ...ROUTES,
      taskRoute(BOOKING_PAGES_CREATE, {
        page: {
          pageId: PAGE,
          title: "Office hours",
          host: ENTRY,
          availability: { timeZone: "Europe/London", weekly: [] },
          meetingTypes: [],
          createdAt: "2099-11-01T09:00:00Z",
          updatedAt: "2099-11-01T09:00:00Z",
        },
      }),
      taskRoute(BOOKING_PAGES_SHOW, {
        page: {
          pageId: PAGE,
          title: "Office hours",
          host: ENTRY,
          availability: { timeZone: "Europe/London", weekly: [] },
          meetingTypes: [],
          createdAt: "2099-11-01T09:00:00Z",
          updatedAt: "2099-11-01T09:00:00Z",
        },
      }),
      taskRoute(BOOKINGS_LIST, { items: [] }),
    ]);
    renderWithProviders(<Events />, { route: "/events/booking/new", path: "/events/*", whoami: whoamiWith(["vtc.events.manage"]) });
    fireEvent.change(await screen.findByPlaceholderText("Book a call with me"), { target: { value: "Office hours" } });
    fireEvent.click(screen.getByLabelText(/^Guests/));
    fireEvent.click(screen.getByRole("button", { name: "Create page" }));
    await waitFor(() => expect(sentPayloads(requests, BOOKING_PAGES_CREATE)).toHaveLength(1));
    const sent = sentPayloads(requests, BOOKING_PAGES_CREATE)[0] as { title: string; meetingTypes: { tiers: { tier: string; approvalRequired?: boolean }[] }[] };
    expect(sent.title).toBe("Office hours");
    expect(sent.meetingTypes[0]!.tiers).toEqual([{ tier: "members" }, { tier: "guests", approvalRequired: true }]);
  });
});

describe("team booking pages in the console", () => {
  const OTHER = "dir_R8n3L0yWc5Ua9MqSAAAAAA";
  const card = (entryId: string) => ({ card: { entryId, fields: {} }, missingRequired: [] });
  const teamPage = (extra: object = {}) => ({
    pageId: PAGE,
    title: "Office hours with the team",
    host: OTHER,
    availability: { timeZone: "Europe/London", weekly: [] },
    meetingTypes: [{ meetingTypeId: "call", title: "A call", lengthMinutes: 30, tiers: [{ tier: "members" }] }],
    team: { mode: "roundRobin", hosts: [{ entryId: ENTRY, state: "invited" }] },
    createdAt: "2099-11-01T09:00:00Z",
    updatedAt: "2099-11-01T09:00:00Z",
    ...extra,
  });

  it("shows an invitation to host and accepts it with this console's key (VTI-BKG-061)", async () => {
    const requests = mockFetch([
      ...ROUTES,
      taskRoute(DIRECTORY_CARD_SHOW, card(ENTRY)),
      taskRoute(BOOKING_PAGES_LIST, { items: [teamPage()] }),
      taskRoute(BOOKING_HOSTS_ACCEPT, { changed: true, page: teamPage({ team: { mode: "roundRobin", hosts: [{ entryId: ENTRY, state: "accepted" }] } }) }),
    ]);
    renderWithProviders(<Events />, { route: "/events/booking", path: "/events/*", whoami: whoamiWith(["vtc.events.manage"]) });
    expect(await screen.findByRole("heading", { name: "Invitations to host" })).toBeTruthy();
    fireEvent.click(screen.getByRole("button", { name: "Accept" }));
    await waitFor(() => expect(sentPayloads(requests, BOOKING_HOSTS_ACCEPT)).toEqual([{ pageId: PAGE }]));
  });

  it("makes a collective team page inviting a member (VTI-BKG-060)", async () => {
    const requests = mockFetch([
      taskRoute(ENTRIES, {
        items: [
          { entryId: ENTRY, fields: { displayName: "Ada Lovelace", did: "did:key:z6MkAda" } },
          { entryId: OTHER, fields: { displayName: "Grace Hopper", did: "did:key:z6MkGrace" } },
        ],
      }),
      ...ROUTES,
      taskRoute(DIRECTORY_CARD_SHOW, card(ENTRY)),
      taskRoute(BOOKING_PAGES_CREATE, { page: teamPage({ host: ENTRY, team: { mode: "collective", hosts: [{ entryId: OTHER, state: "invited" }] } }) }),
      taskRoute(BOOKING_PAGES_SHOW, { page: teamPage({ host: ENTRY, team: { mode: "collective", hosts: [{ entryId: OTHER, state: "invited" }] } }) }),
      taskRoute(BOOKINGS_LIST, { items: [] }),
    ]);
    renderWithProviders(<Events />, { route: "/events/booking/new", path: "/events/*", whoami: whoamiWith(["vtc.events.manage"]) });
    fireEvent.change(await screen.findByPlaceholderText("Book a call with me"), { target: { value: "Office hours" } });
    fireEvent.click(screen.getByLabelText("Host this page with other members"));
    fireEvent.click(screen.getByLabelText(/^Everyone together/));
    const create = screen.getByRole("button", { name: "Create page" }) as HTMLButtonElement;
    expect(create.disabled).toBe(true); // a team page names at least one invitee
    fireEvent.change(screen.getByPlaceholderText("Find a member by name or DID…"), { target: { value: "Grace" } });
    fireEvent.click(await screen.findByRole("button", { name: "Choose" }));
    fireEvent.click(screen.getByRole("button", { name: "Create page" }));
    await waitFor(() => expect(sentPayloads(requests, BOOKING_PAGES_CREATE)).toHaveLength(1));
    expect(sentPayloads(requests, BOOKING_PAGES_CREATE)[0]).toMatchObject({ team: { mode: "collective", invite: [OTHER] } });
  });

  it("lets a host stop hosting a page they do not own, without its editor (VTI-BKG-062, 066)", async () => {
    const page = teamPage({ team: { mode: "roundRobin", hosts: [{ entryId: ENTRY, state: "accepted" }] } });
    const requests = mockFetch([
      ...ROUTES,
      taskRoute(DIRECTORY_CARD_SHOW, card(ENTRY)),
      taskRoute(BOOKING_PAGES_SHOW, { page }),
      taskRoute(BOOKINGS_LIST, { items: [] }),
      taskRoute(BOOKING_HOSTS_LEAVE, { changed: true, bookingsReassigned: 2, bookingsCancelled: 0 }),
    ]);
    renderWithProviders(<Events />, { route: `/events/booking/${PAGE}`, path: "/events/*", whoami: whoamiWith(["vtc.events.manage"]) });
    fireEvent.click(await screen.findByRole("button", { name: /Stop hosting/ }));
    expect(screen.queryByRole("button", { name: "Save page" })).toBeNull();
    const dialog = await screen.findByRole("dialog");
    fireEvent.click(within(dialog).getByRole("button", { name: "Stop hosting" }));
    await waitFor(() => expect(sentPayloads(requests, BOOKING_HOSTS_LEAVE)).toEqual([{ pageId: PAGE }]));
  });
});
