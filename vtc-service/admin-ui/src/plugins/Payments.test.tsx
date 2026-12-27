// The console's Payment cards page (`payments/community/*/0.1`): shown only when
// discovery says the build serves it, always under the liability warning; a card
// shown by brand and last four only; a freeze sent at once; a waiting payment
// approved by one governor.

import { fireEvent, screen, waitFor } from "@testing-library/react";
import { describe, expect, it, vi } from "vitest";

import { GROUPS_LIST_TASK } from "@/lib/groups";
import { PAYMENTS_TASK, authorizeCard, limitsProblem, readReturnedAddress, startingLimits } from "@/lib/payments-api";
import { postSignedWithStepUp } from "@/lib/signed-act";
import { Payments } from "@/plugins/payments";
import {
  NAME_BOOK_ROUTES,
  mockFetch,
  renderWithProviders,
  sentPayloads,
  taskRoute,
  whoamiWith,
  type MockRoute,
} from "@/test/render";

vi.mock("@/lib/api", async (original) => ({
  ...(await original<typeof import("@/lib/api")>()),
  postSignedRead: (await import("@/test/signed-read")).unsignedRead,
  postSignedTrustTask: (await import("@/test/signed-read")).unsignedTask,
}));
vi.mock("@/lib/signed-act", async (original) => ({
  ...(await original<typeof import("@/lib/signed-act")>()),
  postSignedWithStepUp: vi.fn((await import("@/test/signed-read")).unsignedTask),
}));

const DISCOVERY = "https://trusttasks.org/spec/trust-task-discovery/0.3";
const CARD = "ins_TeamTeamTeam";
const GROUP_ID = "grp_W5k2N8xRb3Qz7TpLAAAAAA";
const MEMBER = "did:key:z6MkMember";

const policy = { lines: [startingLimits("USD", 5_000, 20_000, 10)] };
const card = {
  cardId: CARD,
  label: "Team card",
  brand: "visa",
  lastFour: "4242",
  status: "active",
  policy,
  groups: [
    {
      groupId: GROUP_ID,
      mandateId: "man_1",
      policy,
      sellers: { kind: "anyVerified" },
      notAfter: "2027-03-01T00:00:00Z",
      openedAt: "2026-12-01T00:00:00Z",
    },
  ],
};
const waiting = {
  payment: {
    reference: "vtc-abc",
    state: "awaitingApproval",
    requestedAt: "2026-12-17T10:00:00Z",
    updatedAt: "2026-12-17T10:00:00Z",
    target: "https://shop.example.com/item",
    amount: { amount: 12_000, currency: "USD" },
    seller: { id: "shop.example.com", displayName: "Shop" },
  },
  member: MEMBER,
  groupId: GROUP_ID,
  memberReference: "order-9",
};

function routes(served = true, extra: MockRoute[] = []): MockRoute[] {
  return [
    ...NAME_BOOK_ROUTES,
    taskRoute(DISCOVERY, { supportedTypes: served ? [PAYMENTS_TASK.list] : [] }),
    taskRoute(PAYMENTS_TASK.list, { cards: [card] }),
    taskRoute(PAYMENTS_TASK.transactions, { payments: [waiting] }),
    taskRoute(GROUPS_LIST_TASK, { items: [{ group: { groupId: GROUP_ID, name: "Team" }, myMembership: "none" }] }),
    ...extra,
  ];
}

const GOVERNOR = whoamiWith(["vtc.payments.manage"]);

describe("the Payment cards page", () => {
  it("says so when the build does not serve community cards, under the warning", async () => {
    mockFetch(routes(false));
    renderWithProviders(<Payments />, { route: "/payments", path: "/payments/*", whoami: GOVERNOR });
    expect(await screen.findByText("Not in this build")).toBeTruthy();
    expect(screen.getByText(/not settled/)).toBeTruthy();
  });

  it("lists cards by brand and last four only", async () => {
    mockFetch(routes());
    renderWithProviders(<Payments />, { route: "/payments", path: "/payments/*", whoami: GOVERNOR });
    expect(await screen.findByText("Team card")).toBeTruthy();
    expect(screen.getByText("visa ···· 4242")).toBeTruthy();
    expect(screen.getByText(/not settled/)).toBeTruthy();
    expect(screen.getByRole("heading", { name: "Enrol a card" })).toBeTruthy();
  });

  it("sends a return address only when one is given", async () => {
    const requests = mockFetch(routes(true, [taskRoute(PAYMENTS_TASK.enrol, { card })]));
    renderWithProviders(<Payments />, { route: "/payments", path: "/payments/*", whoami: GOVERNOR });
    fireEvent.change(await screen.findByLabelText(/^Name/), { target: { value: "Link" } });
    fireEvent.click(screen.getByRole("button", { name: "Enrol" }));
    await waitFor(() => expect(sentPayloads(requests, PAYMENTS_TASK.enrol)).toHaveLength(1));
    expect(sentPayloads(requests, PAYMENTS_TASK.enrol)[0]).not.toHaveProperty("redirectUri");

    fireEvent.change(screen.getByLabelText(/^Return address/), {
      target: { value: "https://keyring.example/linked" },
    });
    await waitFor(() => expect(screen.getByRole("button", { name: "Enrol" })).toHaveProperty("disabled", false));
    fireEvent.click(screen.getByRole("button", { name: "Enrol" }));
    await waitFor(() => expect(sentPayloads(requests, PAYMENTS_TASK.enrol)).toHaveLength(2));
    expect(sentPayloads(requests, PAYMENTS_TASK.enrol)[1]).toHaveProperty(
      "redirectUri",
      "https://keyring.example/linked",
    );
  });

  it("freezes at once and approves a waiting payment", async () => {
    const requests = mockFetch(
      routes(true, [
        taskRoute(PAYMENTS_TASK.freeze, { card: { ...card, status: "frozen" }, credentialsRevoked: 1 }),
        taskRoute(PAYMENTS_TASK.decide, { payment: { ...waiting, payment: { ...waiting.payment, state: "captured" } } }),
      ]),
    );
    renderWithProviders(<Payments />, { route: `/payments/${CARD}`, path: "/payments/*", whoami: GOVERNOR });
    fireEvent.click(await screen.findByRole("button", { name: "Freeze now" }));
    await waitFor(() => expect(sentPayloads(requests, PAYMENTS_TASK.freeze)).toEqual([{ cardId: CARD }]));

    fireEvent.click(await screen.findByRole("button", { name: "Approve" }));
    await waitFor(() =>
      expect(sentPayloads(requests, PAYMENTS_TASK.decide)).toEqual([
        { cardId: CARD, reference: "vtc-abc", decision: "approve" },
      ]),
    );
  });
});

describe("finishing a link", () => {
  const STATE = "kT9xQ2mV7pL4sR8wZ1nB5cD3";
  const CODE = "acd_ThisIsTheOneTimeCode";
  const PAGE = `https://login.link.com/auth?redirect_uri=${encodeURIComponent("https://keyring.example/linked")}&state=${STATE}`;
  const RETURNED = `https://keyring.example/linked?state=${STATE}&code=${CODE}`;
  const pending = { ...card, brand: undefined, lastFour: undefined, status: "pending", groups: [], ownerActionUrl: PAGE };

  it("sends the state and code once, and keeps the address nowhere", async () => {
    const requests = mockFetch([
      taskRoute(PAYMENTS_TASK.authorize, { card: { ...pending, status: "active" } }),
      taskRoute(PAYMENTS_TASK.list, { cards: [pending] }),
      ...routes(),
    ]);
    renderWithProviders(<Payments />, { route: `/payments/${CARD}`, path: "/payments/*", whoami: GOVERNOR });
    const page = await screen.findByRole("link", { name: "Open the provider's page" });
    expect(page.getAttribute("href")).toBe(PAGE);
    const field = (await screen.findByLabelText(/^Address of the page/)) as HTMLInputElement;
    expect(field.type).toBe("password");
    const before = window.location.href;
    fireEvent.change(field, { target: { value: RETURNED } });
    fireEvent.click(screen.getByRole("button", { name: "Finish linking" }));
    expect(field.value).toBe("");
    await waitFor(() =>
      expect(sentPayloads(requests, PAYMENTS_TASK.authorize)).toEqual([{ cardId: CARD, state: STATE, code: CODE }]),
    );
    expect(window.location.href).toBe(before);
    expect(document.body.innerHTML).not.toContain(CODE);
    expect(JSON.stringify({ ...localStorage }) + JSON.stringify({ ...sessionStorage })).not.toContain(CODE);
  });

  it("offers it to nobody the community gave no page to", async () => {
    mockFetch([taskRoute(PAYMENTS_TASK.list, { cards: [{ ...pending, ownerActionUrl: undefined }] }), ...routes()]);
    renderWithProviders(<Payments />, { route: `/payments/${CARD}`, path: "/payments/*", whoami: GOVERNOR });
    expect(await screen.findByText("Waiting for the card to be linked")).toBeTruthy();
    expect(screen.queryByRole("button", { name: "Finish linking" })).toBeNull();
  });

  it("reads only the page's own return address and state, and quotes neither", () => {
    expect(readReturnedAddress(` ${RETURNED} `, PAGE)).toEqual({ state: STATE, code: CODE });
    for (const wrong of [
      "not an address",
      PAGE,
      RETURNED.replace("keyring.example", "evil.example"),
      RETURNED.replace("/linked", "/other"),
      RETURNED.replace("https:", "http:"),
      RETURNED.replace(STATE, "another-state-entirely"),
      `${RETURNED}&code=second`,
      `${RETURNED}&error=access_denied`,
      RETURNED.replace(`&code=${CODE}`, ""),
    ]) {
      let said = "";
      try {
        readReturnedAddress(wrong, PAGE);
      } catch (e) {
        said = (e as Error).message;
      }
      expect(said, wrong).not.toBe("");
      expect(said).not.toContain(CODE);
      expect(said).not.toContain(STATE);
    }
  });

  it("throws a refusal without the document that carried the code", async () => {
    vi.mocked(postSignedWithStepUp).mockRejectedValueOnce({
      status: 422,
      code: "payments:authorizationRefused",
      message: "refused",
      document: { payload: { code: CODE } },
    });
    const refusal = await authorizeCard(CARD, { state: STATE, code: CODE }, async () => true).catch((e: unknown) => e);
    expect(refusal).toMatchObject({ code: "payments:authorizationRefused" });
    expect(JSON.stringify(refusal)).not.toContain(CODE);
  });
});

describe("limits", () => {
  it("are refused before sending when a payment exceeds a day", () => {
    expect(limitsProblem(startingLimits("USD", 5_000, 20_000, 10))).toBeNull();
    expect(limitsProblem(startingLimits("USD", 30_000, 20_000, 10))).toMatch(/more than a day/);
    expect(limitsProblem(startingLimits("US", 1, 2, 1))).toMatch(/three-letter/);
  });
});
