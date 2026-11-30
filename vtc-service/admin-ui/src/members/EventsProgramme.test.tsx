// The portal's programme and feedback panels: a seat reserved as the member (VTI-EVT-308), none
// offered on an anonymous event (VTI-EVT-309), only accepted speakers named (VTI-EVT-305), a
// hosts-only form answered with a rating (VTI-EVT-294), and an anonymous form sent to the wallet
// (VTI-EVT-295).

import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";

const send = vi.fn();
vi.mock("./directory-api", async (orig) => ({
  ...(await orig<typeof import("./directory-api")>()),
  send: (...a: unknown[]) => send(...a),
}));

import { FeedbackPanel, ProgrammePanel } from "./EventsProgramme";
import { FEEDBACK_ANSWER_TASK, FEEDBACK_SHOW_TASK, SEATS_RESERVE_TASK, SESSIONS_LIST_TASK } from "./events-programme-api";
import type { CommunityEvent, MyRegistration } from "./events-api";

const EVENT_ID = "evt_W5k2N8xRb3Qz7TpLAAAAAA";
const SESSION = "ses_AAAAAAAAAAAAAAAAAAAAAA";
const FORM = "fbf_AAAAAAAAAAAAAAAAAAAAAA";

const ev = (extra: object = {}) =>
  ({
    eventId: EVENT_ID,
    calendarId: "cal_C0mmunityCalendarAAAA",
    kind: "event",
    status: "published",
    title: "Build night",
    when: { start: "2099-11-30T18:00:00", timeZone: "Europe/London", duration: "PT3H" },
    audience: { scope: "members" },
    registration: { mode: "open" },
    roster: "visible",
    listed: true,
    sequence: 0,
    createdAt: "2099-11-01T09:00:00Z",
    updatedAt: "2099-11-01T09:00:00Z",
    ...extra,
  }) as unknown as CommunityEvent;

const going = {
  registrationId: "reg_R3g1stration00000AAAA",
  eventId: EVENT_ID,
  entryId: "dir_Q7m2K9xVb4Tz8LpRAAAAAA",
  status: "going",
  guests: 0,
  roster: "visible",
  eventSequence: 0,
  createdAt: "2099-11-02T09:00:00Z",
  updatedAt: "2099-11-02T09:00:00Z",
} as unknown as MyRegistration;

const session = {
  sessionId: SESSION,
  eventId: EVENT_ID,
  title: "Workshop",
  startsAfterMinutes: 60,
  durationMinutes: 60,
  startsAt: "2099-11-30T19:00:00Z",
  endsAt: "2099-11-30T20:00:00Z",
  status: "scheduled",
  seats: { capacity: 20, taken: { exact: 3 } },
  speakers: [
    { speakerId: "spk_A", sessionId: SESSION, identifier: "did:key:z6MkAda", state: "accepted", displayName: "Ada" },
    { speakerId: "spk_B", sessionId: SESSION, identifier: "did:key:z6MkBob", state: "invited" },
  ],
};

function answer(table: Record<string, unknown>) {
  send.mockImplementation(async (type: string) => {
    if (!(type in table)) throw new Error(`unexpected ${type}`);
    return table[type];
  });
}
const sent = (type: string) => send.mock.calls.filter((c) => c[0] === type).map((c) => c[1]);

function renderPanel(ui: React.ReactElement) {
  const qc = new QueryClient({ defaultOptions: { queries: { retry: false }, mutations: { retry: false } } });
  return render(<QueryClientProvider client={qc}>{ui}</QueryClientProvider>);
}

afterEach(() => send.mockReset());

describe("the programme in the portal", () => {
  it("names only accepted speakers and reserves a seat as the member (VTI-EVT-305, 308)", async () => {
    answer({
      [SESSIONS_LIST_TASK]: { items: [session] },
      [SEATS_RESERVE_TASK]: { changed: true, session: { ...session, seats: { ...session.seats, mine: true } } },
    });
    renderPanel(<ProgrammePanel ev={ev()} mine={going} />);
    expect(await screen.findByText("Workshop")).toBeTruthy();
    expect(screen.getByText("with Ada")).toBeTruthy();
    expect(screen.queryByText(/Bob|z6MkBob/)).toBeNull();
    fireEvent.click(screen.getByRole("button", { name: "Reserve a seat" }));
    await waitFor(() => expect(sent(SEATS_RESERVE_TASK)).toEqual([{ sessionId: SESSION }]));
    expect(await screen.findByText("Seat reserved.")).toBeTruthy();
  });

  it("offers no seat button on an anonymous event (VTI-EVT-309)", async () => {
    answer({ [SESSIONS_LIST_TASK]: { items: [session] } });
    renderPanel(<ProgrammePanel ev={ev({ roster: "anonymous" })} mine={going} />);
    expect(await screen.findByText("Workshop")).toBeTruthy();
    expect(screen.queryByRole("button", { name: "Reserve a seat" })).toBeNull();
    expect(screen.getByText(/reserved from your wallet/)).toBeTruthy();
  });
});

describe("feedback in the portal", () => {
  const form = {
    formId: FORM,
    eventId: EVENT_ID,
    mode: "hostsOnly",
    state: "open",
    closesAt: "2099-12-30T21:00:00Z",
    questions: [{ questionId: "q1", label: "How was it?", kind: "rating", scale: 5, required: true }],
  };

  it("answers a hosts-only form with a rating (VTI-EVT-294)", async () => {
    answer({ [FEEDBACK_SHOW_TASK]: { forms: [form] }, [FEEDBACK_ANSWER_TASK]: { formId: FORM, answered: true } });
    renderPanel(<FeedbackPanel ev={ev()} />);
    expect(await screen.findByText(/never who gave them/)).toBeTruthy();
    fireEvent.click(screen.getByRole("radio", { name: "4" }));
    fireEvent.click(screen.getByRole("button", { name: "Send my answer" }));
    await waitFor(() => expect(sent(FEEDBACK_ANSWER_TASK)).toEqual([{ formId: FORM, answers: { q1: 4 } }]));
  });

  it("sends an anonymous form to the wallet, never answering it here (VTI-EVT-295)", async () => {
    answer({ [FEEDBACK_SHOW_TASK]: { forms: [{ ...form, mode: "anonymous" }] } });
    renderPanel(<FeedbackPanel ev={ev()} />);
    expect(await screen.findByText("Open your wallet to answer this form.")).toBeTruthy();
    expect(screen.queryByRole("button", { name: "Send my answer" })).toBeNull();
  });
});
