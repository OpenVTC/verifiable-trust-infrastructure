// The console's bookable-resource screens: a resource made with the guests tier, its guest link
// shown to its manager and rotated (VTI-RES-013, 014), a booking waiting for a manager approved
// (VTI-RES-022), and a resource booked for an event by its host (VTI-RES-020).

import { fireEvent, screen, waitFor, within } from "@testing-library/react";
import { describe, expect, it, vi } from "vitest";

import { CALENDARS_LIST, HOSTS_LIST, SHOW } from "@/lib/events";
import {
  RESOURCES_BOOK,
  RESOURCES_BOOKINGS,
  RESOURCES_CREATE,
  RESOURCES_DECIDE,
  RESOURCES_LIST,
  RESOURCES_SHOW,
  RESOURCES_UPDATE,
} from "@/lib/resources";
import { Events } from "@/plugins/events";
import { NAME_BOOK_ROUTES, mockFetch, renderWithProviders, sentPayloads, taskRoute, whoamiWith } from "@/test/render";

vi.mock("@/lib/api", async (original) => ({
  ...(await original<typeof import("@/lib/api")>()),
  postSignedRead: (await import("@/test/signed-read")).unsignedRead,
  postSignedTrustTask: (await import("@/test/signed-read")).unsignedTask,
  vtcDid: async () => "did:webvh:QmCommunity:vtc.example.com",
}));

const RES = "res_W5k2N8xRb3Qz7TpLAAAAAA";
const EVENT_ID = "evt_W5k2N8xRb3Qz7TpLAAAAAA";
const CAL = "cal_C0mmunityCalendarAAAA";
const BOOKING = "rbk_Q7m2K9xVb4Tz8LpRAAAAAA";
const LINK = "https://vtc.example.com/t#_from=did:webvh:QmCommunity:vtc.example.com&_id=CODEaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";

function resource(extra: object = {}) {
  return {
    resourceId: RES,
    name: "Workshop",
    kind: "room",
    status: "active",
    use: "both",
    capacity: 20,
    availability: { timeZone: "Europe/London", weekly: [{ day: "monday", startTime: "08:00", endTime: "20:00" }] },
    tiers: [{ tier: "members" }, { tier: "guests", approvalRequired: true }],
    link: LINK,
    createdAt: "2099-11-01T09:00:00Z",
    updatedAt: "2099-11-01T09:00:00Z",
    ...extra,
  };
}

function booking(extra: object = {}) {
  return {
    bookingId: BOOKING,
    resourceId: RES,
    start: "2099-12-01T10:00:00Z",
    end: "2099-12-01T11:00:00Z",
    tier: "guests",
    status: "pending",
    standalone: true,
    bookerDid: "did:key:z6MkGuest",
    createdAt: "2099-11-01T09:00:00Z",
    updatedAt: "2099-11-01T09:00:00Z",
    ...extra,
  };
}

const ROUTES = [...NAME_BOOK_ROUTES];
const manager = whoamiWith(["vtc.events.manage", "vtc.resources.manage"]);

describe("resources in the console", () => {
  it("lists the resources", async () => {
    mockFetch([...ROUTES, taskRoute(RESOURCES_LIST, { resources: [resource()] })]);
    renderWithProviders(<Events />, { route: "/events/resources", path: "/events/*", whoami: manager });
    expect(await screen.findByRole("link", { name: "Workshop" })).toBeTruthy();
    expect(screen.getByText("Events and standalone")).toBeTruthy();
  });

  it("makes a room offered to members and guests (VTI-RES-011, 013)", async () => {
    const requests = mockFetch([
      ...ROUTES,
      taskRoute(RESOURCES_CREATE, { resource: resource() }),
      taskRoute(RESOURCES_SHOW, { resource: resource() }),
      taskRoute(RESOURCES_BOOKINGS, { bookings: [] }),
    ]);
    renderWithProviders(<Events />, { route: "/events/resources/new", path: "/events/*", whoami: manager });
    fireEvent.change(await screen.findByPlaceholderText("Workshop"), { target: { value: "Workshop" } });
    fireEvent.click(screen.getByLabelText(/^Guests/));
    fireEvent.click(screen.getByRole("button", { name: "Create resource" }));
    await waitFor(() => expect(sentPayloads(requests, RESOURCES_CREATE)).toHaveLength(1));
    const sent = sentPayloads(requests, RESOURCES_CREATE)[0] as { name: string; kind: string; tiers: { tier: string }[] };
    expect(sent.name).toBe("Workshop");
    expect(sent.kind).toBe("room");
    expect(sent.tiers.map((t) => t.tier)).toEqual(["members", "guests"]);
  });

  it("shows its manager the guest link and rotates it (VTI-RES-013, 014)", async () => {
    const requests = mockFetch([
      ...ROUTES,
      taskRoute(RESOURCES_SHOW, { resource: resource() }),
      taskRoute(RESOURCES_BOOKINGS, { bookings: [] }),
      taskRoute(RESOURCES_UPDATE, { resource: resource({ link: `${LINK}x` }) }),
    ]);
    renderWithProviders(<Events />, { route: `/events/resources/${RES}`, path: "/events/*", whoami: manager });
    expect(await screen.findByText(LINK)).toBeTruthy();
    fireEvent.click(screen.getByRole("button", { name: /New link/ }));
    const dialog = await screen.findByRole("dialog");
    fireEvent.click(within(dialog).getByRole("button", { name: "Issue a new link" }));
    await waitFor(() => expect(sentPayloads(requests, RESOURCES_UPDATE)).toEqual([{ resourceId: RES, rotateLink: true }]));
  });

  it("approves a booking waiting for a manager (VTI-RES-022)", async () => {
    const requests = mockFetch([
      ...ROUTES,
      taskRoute(RESOURCES_SHOW, { resource: resource() }),
      taskRoute(RESOURCES_BOOKINGS, { bookings: [booking()] }),
      taskRoute(RESOURCES_DECIDE, { booking: booking({ status: "confirmed" }) }),
    ]);
    renderWithProviders(<Events />, { route: `/events/resources/${RES}`, path: "/events/*", whoami: manager });
    expect(await screen.findByText("Waiting for a manager")).toBeTruthy();
    fireEvent.click(screen.getByRole("button", { name: "Approve" }));
    await waitFor(() => expect(sentPayloads(requests, RESOURCES_DECIDE)).toEqual([{ bookingId: BOOKING, decision: "approve" }]));
  });
});

describe("booking a resource for an event", () => {
  it("lets the event's host book a room for it (VTI-RES-020)", async () => {
    const requests = mockFetch([
      ...ROUTES,
      taskRoute(CALENDARS_LIST, { items: [{ calendarId: CAL, name: "Community", community: true, state: "active", createdAt: "2099-01-01T00:00:00Z" }] }),
      taskRoute(HOSTS_LIST, { eventId: EVENT_ID, hosts: [] }),
      taskRoute(SHOW, {
        event: {
          eventId: EVENT_ID,
          calendarId: CAL,
          kind: "event",
          status: "published",
          title: "Soldering night",
          when: { start: "2099-12-01T18:30:00", timeZone: "Europe/London", duration: "PT2H" },
          audience: { scope: "members" },
          registration: { mode: "open" },
          roster: "hidden",
          listed: true,
          sequence: 1,
          goingCount: { exact: 3 },
          createdAt: "2099-11-01T09:00:00Z",
          updatedAt: "2099-11-01T09:00:00Z",
        },
      }),
      taskRoute(RESOURCES_LIST, { resources: [resource({ link: undefined })] }),
      taskRoute(RESOURCES_BOOKINGS, { bookings: [] }),
      taskRoute(RESOURCES_BOOK, { booking: booking({ status: "confirmed", standalone: false, eventId: EVENT_ID, tier: "members" }) }),
    ]);
    renderWithProviders(<Events />, { route: `/events/${EVENT_ID}`, path: "/events/*", whoami: manager });
    const picker = await screen.findByLabelText("Book a resource");
    fireEvent.change(picker, { target: { value: RES } });
    fireEvent.click(screen.getByRole("button", { name: /Book for this event/ }));
    await waitFor(() => expect(sentPayloads(requests, RESOURCES_BOOK)).toEqual([{ resourceId: RES, eventId: EVENT_ID }]));
  });
});
