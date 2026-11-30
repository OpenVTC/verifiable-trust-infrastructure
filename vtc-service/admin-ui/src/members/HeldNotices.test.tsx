// The member's held notifications in the portal (VTI-NTF-064 – 077): read only through the
// member's wallet (`window.vtaWallet.notifications`), shown only as a kind and an identifier, and
// an invitation to host or to speak answered only through the wallet, never this page's key.

import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";

const send = vi.fn(async (..._a: unknown[]): Promise<unknown> => {
  throw new Error("no portal reads in this test");
});
vi.mock("./directory-api", async (orig) => ({
  ...(await orig<typeof import("./directory-api")>()),
  send: (...a: unknown[]) => send(...a),
}));

import { HeldNotices } from "./HeldNotices";
import { notificationsAttention } from "./home-status";
import {
  declinedInWallet,
  heldListOf,
  hrefFor,
  staleInWallet,
  standing,
  walletNotifications,
  type PageHeldNotification,
} from "./wallet-notifications";

const HOST = "did:webvh:QmHost:acme.example";
const ME = "did:key:z6MkMember";

function held(over: Partial<PageHeldNotification> = {}): PageHeldNotification {
  return {
    recordId: "ntf_1",
    kind: "event",
    subjectId: "evt_AAAAAAAAAAAAAAAA",
    openWith: "https://trusttasks.org/spec/vtc/events/show/0.5",
    audience: ME,
    status: "available",
    receivedAt: "2026-11-30T10:00:00Z",
    dismissed: false,
    answerable: false,
    ...over,
  };
}

function withWallet(list: unknown, answer = vi.fn(async () => ({}))) {
  const w = { notifications: { list: vi.fn(async () => list), answer } };
  (window as { vtaWallet?: unknown }).vtaWallet = w;
  return w;
}

function renderWith(ui: React.ReactElement) {
  const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  qc.setQueryData(["member-me"], { did: ME, community: { did: HOST, name: "Acme" } });
  return render(<QueryClientProvider client={qc}>{ui}</QueryClientProvider>);
}

afterEach(() => {
  delete (window as { vtaWallet?: unknown }).vtaWallet;
  vi.clearAllMocks();
});

describe("wallet-notifications", () => {
  it("is absent without a wallet that offers both methods", () => {
    expect(walletNotifications()).toBeNull();
    (window as { vtaWallet?: unknown }).vtaWallet = { notifications: { list: () => [] } };
    expect(walletNotifications()).toBeNull();
  });

  it("keeps only the reference fields of the kinds this page shows", () => {
    const list = heldListOf({
      notifications: [
        { ...held(), originator: "did:key:zSender", extra: 1 },
        held({ recordId: "ntf_2", kind: "election" as never }),
        { recordId: "ntf_3" },
      ],
    });
    expect(list).toHaveLength(1);
    expect(list[0]).not.toHaveProperty("originator");
    expect(list[0]).not.toHaveProperty("extra");
    expect(heldListOf([held()])).toHaveLength(1);
  });

  it("acts only on standing notifications, one per thing, latest first", () => {
    const now = Date.parse("2026-12-01T00:00:00Z");
    const got = standing(
      [
        held({ recordId: "a", receivedAt: "2026-11-30T09:00:00Z" }),
        held({ recordId: "b", receivedAt: "2026-11-30T11:00:00Z" }),
        held({ recordId: "c", subjectId: "pol_x", kind: "schedulingPoll", status: "withdrawn" }),
        held({ recordId: "d", subjectId: "fbk_x", kind: "eventFeedback", dismissed: true }),
        held({ recordId: "e", subjectId: "evt_old", validUntil: "2026-11-01T00:00:00Z" }),
      ],
      undefined,
      now,
    );
    expect(got.map((n) => n.recordId)).toEqual(["b"]);
  });

  it("opens each kind on its community page; a request to speak has none", () => {
    expect(hrefFor({ kind: "event", subjectId: "evt_1" })).toBe("#/events/evt_1");
    expect(hrefFor({ kind: "bookingHost", subjectId: "bkp_1" })).toBe("#/book/bkp_1");
    expect(hrefFor({ kind: "schedulingPoll", subjectId: "pol_1" })).toBe("#/events/polls/pol_1");
    expect(hrefFor({ kind: "eventFeedback", subjectId: "fbk_1" })).toBe("#/events/feedback/fbk_1");
    expect(hrefFor({ kind: "eventSpeaker", subjectId: "spk_1" })).toBeNull();
  });

  it("reads the wallet's codes for a choice made in its window and a stale notification", () => {
    expect(declinedInWallet({ code: "declined", message: "x" })).toBe(true);
    expect(declinedInWallet({ code: "notFound", message: "x" })).toBe(false);
    expect(staleInWallet({ code: "notFound", message: "x" })).toBe(true);
    expect(declinedInWallet(new Error("You did not answer the invitation. declined"))).toBe(true);
  });

  it("puts standing notifications on the home page's attention list", () => {
    const items = notificationsAttention({ data: [held(), held({ recordId: "s", kind: "eventSpeaker", subjectId: "spk_1" })], isPending: false, isError: false });
    expect(items.map((a) => a.href)).toEqual(["#/events/evt_AAAAAAAAAAAAAAAA", "#/events"]);
    expect(notificationsAttention(null)).toEqual([]);
  });
});

describe("HeldNotices", () => {
  it("shows nothing without a wallet", () => {
    const { container } = renderWith(<HeldNotices kinds={["event"]} />);
    expect(container.innerHTML).toBe("");
  });

  it("shows a notification only by its kind and identifier, less those the page already shows", async () => {
    const w = withWallet({ notifications: [held(), held({ recordId: "ntf_2", subjectId: "evt_BBBBBBBBBBBBBBBB" })] });
    renderWith(<HeldNotices kinds={["event"]} exclude={new Set(["evt_BBBBBBBBBBBBBBBB"])} />);
    expect(await screen.findByText("evt_AAAAAAAAAAAAAAAA")).toBeTruthy();
    expect(screen.queryByText("evt_BBBBBBBBBBBBBBBB")).toBeNull();
    expect(screen.getByRole("link", { name: "Open" }).getAttribute("href")).toBe("#/events/evt_AAAAAAAAAAAAAAAA");
    expect(w.notifications.list).toHaveBeenCalledWith({ hostDid: HOST, member: ME });
    expect(send).not.toHaveBeenCalled();
  });

  it("answers an invitation to speak through the wallet, never the portal's key", async () => {
    const answer = vi.fn(async () => ({ kind: "eventSpeaker", subjectId: "spk_1", answer: "accepted" }));
    withWallet({ notifications: [held({ recordId: "ntf_s", kind: "eventSpeaker", subjectId: "spk_1", answerable: true })] }, answer);
    renderWith(<HeldNotices kinds={["eventSpeaker"]} />);
    fireEvent.click(await screen.findByRole("button", { name: /Accept/ }));
    await waitFor(() => expect(answer).toHaveBeenCalledWith({ hostDid: HOST, recordId: "ntf_s", accept: true, member: ME }));
    expect(send).not.toHaveBeenCalled();
  });

  it("says nothing when the member declines in the wallet's window", async () => {
    const answer = vi.fn(async () => {
      throw Object.assign(new Error("You did not answer the invitation."), { code: "declined" });
    });
    withWallet({ notifications: [held({ kind: "bookingHost", subjectId: "bkp_1", answerable: true })] }, answer);
    renderWith(<HeldNotices kinds={["bookingHost"]} />);
    fireEvent.click(await screen.findByRole("button", { name: /Decline/ }));
    await waitFor(() => expect(answer).toHaveBeenCalled());
    expect(screen.queryByRole("alert")).toBeNull();
  });

  it("points to the console when the wallet cannot answer it", async () => {
    withWallet({ notifications: [held({ kind: "bookingHost", subjectId: "bkp_1", answerable: false })] });
    renderWith(<HeldNotices kinds={["bookingHost"]} />);
    const link = await screen.findByRole("link", { name: "Answer in the console" });
    expect(link.getAttribute("href")).toBe("/admin/events/booking/bkp_1");
  });
});
