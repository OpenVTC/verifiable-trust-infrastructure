// The portal's community payment cards: read only. The cards open to the member's groups by
// brand and last four, and instructions for paying from the member's own agent — the page
// never sends a payment (its sign-in key may read `payments/community/mine` and nothing else).

import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { render, screen } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";

const send = vi.fn();
vi.mock("./directory-api", async (orig) => ({
  ...(await orig<typeof import("./directory-api")>()),
  send: (...a: unknown[]) => send(...a),
}));

import { GROUPS_LIST_TASK } from "./groups-api";
import { PaymentsHome } from "./Payments";
import { PAYMENTS_MINE_TASK, PAYMENTS_PAY_TASK } from "./payments-api";
import { routeOf } from "./Portal";

const GROUP = "grp_W5k2N8xRb3Qz7TpLAAAAAA";
const card = {
  cardId: "ins_TeamTeamTeam",
  label: "Team card",
  brand: "visa",
  lastFour: "4242",
  status: "active",
  groupId: GROUP,
  notAfter: "2099-03-01T00:00:00Z",
};

function answer(cards: unknown[]) {
  send.mockImplementation(async (type: string) => {
    if (type === PAYMENTS_MINE_TASK) return { cards };
    if (type === GROUPS_LIST_TASK) return { items: [{ group: { groupId: GROUP, name: "Team" }, myMembership: "member" }] };
    throw new Error(`unexpected ${type}`);
  });
}

function renderPage() {
  const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  return render(
    <QueryClientProvider client={qc}>
      <PaymentsHome />
    </QueryClientProvider>,
  );
}

afterEach(() => send.mockReset());

describe("payment cards in the portal", () => {
  it("routes #/payments", () => {
    expect(routeOf("#/payments")).toEqual({ page: "payments" });
  });

  it("shows a card by brand and last four, and how to pay from the member's own agent", async () => {
    answer([card]);
    renderPage();
    expect(await screen.findByText("Team card")).toBeTruthy();
    expect(screen.getByText(/visa ···· 4242 · for Team/)).toBeTruthy();
    expect(screen.getByText(/legal review is pending/)).toBeTruthy();
    expect(screen.getByRole("heading", { name: "How to pay" })).toBeTruthy();
    expect(screen.getByText(/"cardId": "ins_TeamTeamTeam"/)).toBeTruthy();
    // Nothing but reads was sent: the page never pays.
    expect(send.mock.calls.map((c) => c[0])).not.toContain(PAYMENTS_PAY_TASK);
    expect(new Set(send.mock.calls.map((c) => c[0]))).toEqual(new Set([PAYMENTS_MINE_TASK, GROUPS_LIST_TASK]));
  });

  it("says so when no card is open to the member, with no instructions", async () => {
    answer([]);
    renderPage();
    expect(await screen.findByText("No card is open to a group you are in.")).toBeTruthy();
    expect(screen.queryByRole("heading", { name: "How to pay" })).toBeNull();
  });
});
