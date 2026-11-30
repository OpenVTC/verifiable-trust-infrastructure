// The portal's bookable resources: the routes that reach them, a free time booked standalone
// (VTI-RES-023), and the member's own booking cancelled (VTI-RES-024).

import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { ConfirmDialogProvider } from "@/components/ConfirmDialog";
import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";

const send = vi.fn();
vi.mock("./directory-api", async (orig) => ({
  ...(await orig<typeof import("./directory-api")>()),
  send: (...a: unknown[]) => send(...a),
}));

import { ResourceView, ResourcesHome } from "./Resources";
import {
  RESOURCES_LIST_TASK,
  RESOURCES_SHOW_TASK,
  RESOURCE_BOOKINGS_TASK,
  RESOURCE_BOOK_TASK,
  RESOURCE_CANCEL_TASK,
  RESOURCE_SLOTS_TASK,
} from "./resources-api";
import { routeOf } from "./Portal";

const RES = "res_W5k2N8xRb3Qz7TpLAAAAAA";
const EVENT_ID = "evt_W5k2N8xRb3Qz7TpLAAAAAA";

const resource = {
  resourceId: RES,
  name: "Workshop",
  kind: "room",
  status: "active",
  use: "both",
  capacity: 20,
  placeSummary: "Ground floor",
  availability: { timeZone: "Europe/London", weekly: [] },
  tiers: [{ tier: "members" }],
  createdAt: "2099-11-01T09:00:00Z",
  updatedAt: "2099-11-01T09:00:00Z",
};

const booked = {
  bookingId: "rbk_1",
  resourceId: RES,
  start: "2099-12-01T10:00:00Z",
  end: "2099-12-01T11:00:00Z",
  tier: "members",
  status: "confirmed",
  standalone: true,
  eventId: EVENT_ID,
  createdAt: "2099-11-01T09:00:00Z",
  updatedAt: "2099-11-01T09:00:00Z",
};

function answer(table: Record<string, unknown>) {
  send.mockImplementation(async (type: string) => {
    if (!(type in table)) throw new Error(`unexpected ${type}`);
    return table[type];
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

describe("resources in the portal", () => {
  it("routes #/resources and #/resources/<resourceId>", () => {
    expect(routeOf("#/resources")).toEqual({ page: "resources" });
    expect(routeOf(`#/resources/${RES}`)).toEqual({ page: "resource", resourceId: RES });
    expect(routeOf("#/resources/not-a-resource")).toEqual({ page: "home" });
  });

  it("books a free time standalone (VTI-RES-023)", async () => {
    answer({
      [RESOURCES_SHOW_TASK]: { resource },
      [RESOURCE_SLOTS_TASK]: {
        resourceId: RES,
        timeZone: "Europe/London",
        booked: [],
        slots: [{ start: "2099-12-01T10:00:00Z", end: "2099-12-01T11:00:00Z" }],
      },
      [RESOURCE_BOOK_TASK]: { booking: booked, event: { eventId: EVENT_ID } },
    });
    renderPage(<ResourceView resourceId={RES} />);
    expect(await screen.findByRole("heading", { name: "Workshop" })).toBeTruthy();
    const slots = await screen.findByRole("group", { name: "Free times" });
    fireEvent.click(slots.querySelector("button")!);
    fireEvent.click(await screen.findByRole("button", { name: /^Book / }));
    expect(await screen.findByRole("heading", { name: "Booked" })).toBeTruthy();
    expect(sent(RESOURCE_BOOK_TASK)).toEqual([{ resourceId: RES, start: "2099-12-01T10:00:00Z", end: "2099-12-01T11:00:00Z" }]);
  });

  it("lists the member's bookings and cancels one (VTI-RES-024)", async () => {
    answer({
      [RESOURCES_LIST_TASK]: { resources: [resource] },
      [RESOURCE_BOOKINGS_TASK]: { bookings: [booked] },
      [RESOURCE_CANCEL_TASK]: { booking: { ...booked, status: "cancelled" } },
    });
    renderPage(<ResourcesHome />);
    expect(await screen.findByRole("link", { name: /Workshop/ })).toBeTruthy();
    fireEvent.click(await screen.findByRole("button", { name: "Cancel" }));
    fireEvent.click(await screen.findByRole("button", { name: "Cancel booking" }));
    await waitFor(() => expect(sent(RESOURCE_CANCEL_TASK)).toEqual([{ bookingId: "rbk_1" }]));
  });
});
