// The portal's community payment cards: the cards open to the member's groups by brand and
// last four, and paying with one — with a ceiling, and only after the member approves on their
// own device (the community's step-up hand-off), the identical request sent again.

import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";

const send = vi.fn();
vi.mock("./api", async (orig) => ({
  ...(await orig<typeof import("./api")>()),
  vtcDid: async () => "did:web:community.example",
}));
vi.mock("./directory-api", async (orig) => ({
  ...(await orig<typeof import("./directory-api")>()),
  send: (...a: unknown[]) => send(...a),
}));

import { GROUPS_LIST_TASK } from "./groups-api";
import { PaymentsHome } from "./Payments";
import { DirectoryError } from "./directory-api";
import {
  PAYMENTS_APPROVERS_LIST_TASK,
  PAYMENTS_APPROVERS_REVOKE_TASK,
  PAYMENTS_MINE_TASK,
  PAYMENTS_PAY_TASK,
} from "./payments-api";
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

const DEVICE = "did:key:z6MkpTHR8VNsBxYAAWHut2Geadd9jSwuBV8xRoAnwWsdvktH";
let devices: unknown[] = [];

function answer(cards: unknown[]) {
  send.mockImplementation(async (type: string, payload: { approverDid?: string }) => {
    if (type === PAYMENTS_MINE_TASK) return { cards };
    if (type === PAYMENTS_APPROVERS_LIST_TASK) return { approvers: devices };
    if (type === PAYMENTS_APPROVERS_REVOKE_TASK) {
      const gone = devices.find((d) => (d as { approverDid: string }).approverDid === payload.approverDid);
      devices = devices.filter((d) => d !== gone);
      return { approver: gone };
    }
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

afterEach(() => {
  send.mockReset();
  devices = [];
});

describe("payment cards in the portal", () => {
  it("routes #/payments", () => {
    expect(routeOf("#/payments")).toEqual({ page: "payments" });
  });

  it("shows a card by brand and last four, and sends nothing but reads until asked to pay", async () => {
    answer([card]);
    renderPage();
    expect(await screen.findByText("Team card")).toBeTruthy();
    expect(screen.getByText(/visa ···· 4242 · for Team/)).toBeTruthy();
    expect(screen.getByText(/legal review is pending/)).toBeTruthy();
    expect(screen.getByRole("heading", { name: "How paying works" })).toBeTruthy();
    expect(new Set(send.mock.calls.map((c) => c[0]))).toEqual(
      new Set([PAYMENTS_MINE_TASK, GROUPS_LIST_TASK, PAYMENTS_APPROVERS_LIST_TASK]),
    );
  });

  it("pays with a ceiling, shows the wallet's code, and sends the identical request again", async () => {
    let asked = 0;
    const handoff = {
      stepUpRequest: { reason: "Pay up to 25.00 USD at https://shop.example/x with Team card (visa ···· 4242) for Team" },
      stepUpHandoff: {
        handle: "A".repeat(22),
        expiresAt: new Date(Date.now() + 120_000).toISOString(),
        show: "https://trusttasks.org/spec/auth/step-up/requests/show/0.1",
      },
    };
    send.mockImplementation(async (type: string) => {
      if (type === PAYMENTS_MINE_TASK) return { cards: [card] };
      if (type === GROUPS_LIST_TASK) return { items: [{ group: { groupId: GROUP, name: "Team" }, myMembership: "member" }] };
      if (type === PAYMENTS_PAY_TASK) {
        asked += 1;
        if (asked === 1) throw new DirectoryError("permissionDenied", "step-up required", handoff);
        return { payment: { reference: "x", state: "captured" }, next: "paid" };
      }
      throw new Error(`unexpected ${type}`);
    });
    renderPage();
    fireEvent.click(await screen.findByRole("button", { name: "Pay with this card" }));
    fireEvent.change(screen.getByLabelText("What you are buying"), { target: { value: "https://shop.example/x" } });
    fireEvent.change(screen.getByLabelText("The most you agree to pay"), { target: { value: "25" } });
    fireEvent.click(screen.getByRole("button", { name: "Pay" }));

    expect(await screen.findByText(/Pay up to 25.00 USD/)).toBeTruthy();
    expect(screen.getByRole("link", { name: "Open it in your wallet" }).getAttribute("href")).toContain("_type=/vti/flow/step-up/0.1");
    fireEvent.click(screen.getByRole("button", { name: /I approved it/ }));
    expect(await screen.findByText(/Paid\./)).toBeTruthy();

    const pays = send.mock.calls.filter((c) => c[0] === PAYMENTS_PAY_TASK).map((c) => c[1]);
    expect(pays).toHaveLength(2);
    expect(pays[1]).toEqual(pays[0]);
    expect(pays[0]).toMatchObject({
      cardId: card.cardId,
      groupId: GROUP,
      target: "https://shop.example/x",
      maxAmount: { amount: 2500, currency: "USD" },
    });
  });

  it("refuses to ask without a seller and a ceiling", async () => {
    answer([card]);
    renderPage();
    fireEvent.click(await screen.findByRole("button", { name: "Pay with this card" }));
    fireEvent.click(screen.getByRole("button", { name: "Pay" }));
    await waitFor(() => expect(screen.getByText(/seller's https:\/\/ address/)).toBeTruthy());
    expect(send.mock.calls.map((c) => c[0])).not.toContain(PAYMENTS_PAY_TASK);
  });

  it("lists the member's approval devices, removes one, and never enrols one here", async () => {
    devices = [{ approverDid: DEVICE, label: "Keyring — phone", enrolledAt: "2026-12-18T12:01:00Z" }];
    answer([card]);
    renderPage();
    expect(await screen.findByText("Keyring — phone")).toBeTruthy();
    expect(screen.getByText(/add one from your\s+wallet app/)).toBeTruthy();
    fireEvent.click(screen.getByRole("button", { name: "Remove" }));
    await waitFor(() => expect(screen.getByText(/You have none yet/)).toBeTruthy());
    expect(send.mock.calls.find((c) => c[0] === PAYMENTS_APPROVERS_REVOKE_TASK)?.[1]).toEqual({ approverDid: DEVICE });
    expect(send.mock.calls.map((c) => c[0]).some((t) => String(t).includes("approvers/enrol"))).toBe(false);
  });

  it("offers to add this browser's wallet only where the wallet can, and lists it after", async () => {
    type W = { vtaWallet?: unknown };
    const enrolApprover = vi.fn(async () => {
      const added = { approverDid: DEVICE, label: "Browser wallet", enrolledAt: "2026-12-18T12:01:00Z" };
      devices = [added];
      return added;
    });
    answer([card]);
    const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } });
    const view = render(
      <QueryClientProvider client={qc}>
        <PaymentsHome hostDid="did:web:community.example" member="did:key:z6MkMember" />
      </QueryClientProvider>,
    );
    expect(await screen.findByText(/You have none yet/)).toBeTruthy();
    expect(screen.queryByRole("button", { name: "Add this browser's wallet" })).toBeNull();
    view.unmount();

    (window as unknown as W).vtaWallet = { payments: { enrolApprover } };
    try {
      render(
        <QueryClientProvider client={new QueryClient({ defaultOptions: { queries: { retry: false } } })}>
          <PaymentsHome hostDid="did:web:community.example" member="did:key:z6MkMember" />
        </QueryClientProvider>,
      );
      fireEvent.click(await screen.findByRole("button", { name: "Add this browser's wallet" }));
      expect(await screen.findByText("Browser wallet")).toBeTruthy();
      expect(enrolApprover).toHaveBeenCalledWith({
        hostDid: "did:web:community.example",
        member: "did:key:z6MkMember",
        label: "Browser wallet",
      });
      // The page never signs an enrolment itself.
      expect(send.mock.calls.map((c) => c[0]).some((t) => String(t).includes("approvers/enrol"))).toBe(false);
    } finally {
      delete (window as unknown as W).vtaWallet;
    }
  });

  it("says so when no card is open to the member, with no instructions", async () => {
    answer([]);
    renderPage();
    expect(await screen.findByText("No card is open to a group you are in.")).toBeTruthy();
    expect(screen.queryByRole("heading", { name: "How paying works" })).toBeNull();
  });
});
