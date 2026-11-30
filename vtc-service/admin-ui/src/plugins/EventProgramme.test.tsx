// The console's feedback-form and programme screens: a form made with its mode fixed and a rating
// question (VTI-EVT-290, 291), results rendered as the community answers them (VTI-EVT-297), a
// session added within the event's span (VTI-EVT-300, 301), a speaker asked (VTI-EVT-305), and a
// request to speak accepted under a name (VTI-EVT-305).

import { fireEvent, screen, waitFor } from "@testing-library/react";
import { describe, expect, it, vi } from "vitest";

import { CALENDARS_LIST, HOSTS_LIST, SHOW } from "@/lib/events";
import {
  FEEDBACK_CREATE,
  FEEDBACK_RESULTS,
  FEEDBACK_SHOW,
  SESSIONS_CREATE,
  SESSIONS_LIST,
  SPEAKERS_ACCEPT,
  SPEAKERS_APPOINT,
  SPEAKERS_LIST,
} from "@/lib/events-programme";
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
const FORM = "fbf_AAAAAAAAAAAAAAAAAAAAAA";
const SESSION = "ses_AAAAAAAAAAAAAAAAAAAAAA";
const SPEAKER = "spk_AAAAAAAAAAAAAAAAAAAAAA";
const BADGES_LIST = "https://trusttasks.org/spec/vtc/badges/list/0.1";
const ENTRIES = "https://trusttasks.org/spec/vtc/directory/entries/list/0.2";

function event(extra: object = {}) {
  return {
    eventId: EVENT_ID,
    calendarId: CAL,
    kind: "event",
    status: "published",
    title: "Build night",
    when: { start: "2099-11-30T18:00:00", timeZone: "Europe/London", duration: "PT3H" },
    audience: { scope: "members" },
    registration: { mode: "open" },
    roster: "visible",
    listed: true,
    sequence: 1,
    goingCount: { exact: 12 },
    createdAt: "2099-11-01T09:00:00Z",
    updatedAt: "2099-11-01T09:00:00Z",
    ...extra,
  };
}

const ROUTES = [
  ...NAME_BOOK_ROUTES,
  taskRoute(CALENDARS_LIST, { items: [{ calendarId: CAL, name: "Community", community: true, state: "active", createdAt: "2099-01-01T00:00:00Z" }] }),
  taskRoute(BADGES_LIST, { items: [] }),
  taskRoute(ENTRIES, { items: [] }),
  taskRoute(HOSTS_LIST, { eventId: EVENT_ID, hosts: [] }),
];

const openEvent = (routes: ReturnType<typeof taskRoute>[], extra: object = {}) => {
  const requests = mockFetch([...ROUTES, taskRoute(SHOW, { event: event(extra) }), ...routes]);
  renderWithProviders(<Events />, { route: `/events/${EVENT_ID}`, path: "/events/*", whoami: whoamiWith(["vtc.events.manage"]) });
  return requests;
};

const form = (extra: object = {}) => ({
  formId: FORM,
  eventId: EVENT_ID,
  mode: "hostsOnly",
  state: "open",
  closesAt: "2099-12-30T21:00:00Z",
  questions: [{ questionId: "q1", label: "How was it?", kind: "rating", scale: 5 }],
  ...extra,
});

describe("feedback forms in the console", () => {
  it("makes a form with its mode and a rating question (VTI-EVT-290, 291)", async () => {
    const requests = openEvent([taskRoute(FEEDBACK_SHOW, { forms: [] }), taskRoute(FEEDBACK_CREATE, { form: form() })]);
    fireEvent.click(await screen.findByRole("tab", { name: "Feedback" }));
    expect(await screen.findByText("No feedback form yet")).toBeTruthy();
    fireEvent.change(screen.getByLabelText("Feedback question 1"), { target: { value: "How was it?" } });
    fireEvent.change(screen.getByLabelText("Mode"), { target: { value: "hostsOnly" } });
    fireEvent.click(screen.getByRole("button", { name: /Add a question/ }));
    fireEvent.change(screen.getByLabelText("Feedback question 2"), { target: { value: "Anything else?" } });
    fireEvent.click(screen.getByRole("button", { name: "Make the form" }));
    await waitFor(() => expect(sentPayloads(requests, FEEDBACK_CREATE)).toHaveLength(1));
    expect(sentPayloads(requests, FEEDBACK_CREATE)[0]).toEqual({
      eventId: EVENT_ID,
      mode: "hostsOnly",
      questions: [
        { questionId: "q1", label: "How was it?", kind: "rating", scale: 5 },
        { questionId: "q2", label: "Anything else?", kind: "text" },
      ],
    });
  });

  it("renders results exactly as answered, and says when they are withheld (VTI-EVT-297)", async () => {
    openEvent([
      taskRoute(FEEDBACK_SHOW, { forms: [form()] }),
      taskRoute(FEEDBACK_RESULTS, { results: { formId: FORM, state: "open", answers: 4, questions: [] } }),
    ]);
    fireEvent.click(await screen.findByRole("tab", { name: "Feedback" }));
    fireEvent.click(await screen.findByRole("button", { name: "Results" }));
    expect(await screen.findByText(/Results are given once the form closes/)).toBeTruthy();
  });

  it("shows counts and texts from a closed form without naming anyone", async () => {
    openEvent([
      taskRoute(FEEDBACK_SHOW, { forms: [form({ state: "closed" })] }),
      taskRoute(FEEDBACK_RESULTS, {
        results: {
          formId: FORM,
          state: "closed",
          answers: 2,
          questions: [{ questionId: "q1", answered: 2, counts: { "4": 1, "5": 1 } }],
        },
      }),
    ]);
    fireEvent.click(await screen.findByRole("tab", { name: "Feedback" }));
    fireEvent.click(await screen.findByRole("button", { name: "Results" }));
    expect(await screen.findByText("5: 1")).toBeTruthy();
    expect(screen.queryByRole("button", { name: "Close the form" })).toBeNull();
  });
});

describe("the programme in the console", () => {
  it("adds a session within the event and asks a speaker (VTI-EVT-300, 305)", async () => {
    const session = {
      sessionId: SESSION,
      eventId: EVENT_ID,
      title: "Opening",
      startsAfterMinutes: 0,
      durationMinutes: 30,
      startsAt: "2099-11-30T18:00:00Z",
      endsAt: "2099-11-30T18:30:00Z",
      status: "scheduled",
    };
    const requests = openEvent([
      taskRoute(SESSIONS_LIST, { items: [session] }),
      taskRoute(SESSIONS_CREATE, { session }),
      taskRoute(SPEAKERS_APPOINT, {
        speaker: { speakerId: SPEAKER, sessionId: SESSION, identifier: "did:key:z6MkSpeaker", state: "invited" },
      }),
    ]);
    fireEvent.click(await screen.findByRole("tab", { name: "Programme" }));
    expect(await screen.findByText("Opening")).toBeTruthy();
    fireEvent.change(screen.getByLabelText("Title"), { target: { value: "Lightning talks" } });
    fireEvent.change(screen.getByLabelText("Starts, minutes after the event starts"), { target: { value: "60" } });
    fireEvent.change(screen.getByLabelText("Lasts, minutes"), { target: { value: "45" } });
    fireEvent.change(screen.getByLabelText(/Seats/), { target: { value: "40" } });
    fireEvent.click(screen.getByRole("button", { name: "Add the session" }));
    await waitFor(() =>
      expect(sentPayloads(requests, SESSIONS_CREATE)).toEqual([
        { eventId: EVENT_ID, title: "Lightning talks", startsAfterMinutes: 60, durationMinutes: 45, capacity: 40 },
      ]),
    );
    fireEvent.click(screen.getByRole("button", { name: /Ask a speaker/ }));
    fireEvent.change(screen.getByLabelText("Speaker's identifier for Opening"), { target: { value: "did:key:z6MkSpeaker" } });
    fireEvent.click(screen.getByRole("button", { name: "Ask" }));
    await waitFor(() => expect(sentPayloads(requests, SPEAKERS_APPOINT)).toEqual([{ sessionId: SESSION, identifier: "did:key:z6MkSpeaker" }]));
  });

  it("refuses a session running past the event's end", async () => {
    openEvent([taskRoute(SESSIONS_LIST, { items: [] })]);
    fireEvent.click(await screen.findByRole("tab", { name: "Programme" }));
    fireEvent.change(await screen.findByLabelText("Title"), { target: { value: "Late" } });
    fireEvent.change(screen.getByLabelText("Starts, minutes after the event starts"), { target: { value: "170" } });
    fireEvent.change(screen.getByLabelText("Lasts, minutes"), { target: { value: "30" } });
    expect(screen.getByText(/must run within the event \(180 minutes\)/)).toBeTruthy();
    expect((screen.getByRole("button", { name: "Add the session" }) as HTMLButtonElement).disabled).toBe(true);
  });

  it("offers no Programme tab for a series", async () => {
    openEvent([], { recurrence: { frequency: "weekly", count: 4 } });
    expect(await screen.findByRole("tab", { name: "Feedback" })).toBeTruthy();
    expect(screen.queryByRole("tab", { name: "Programme" })).toBeNull();
  });
});

describe("requests to speak in the console", () => {
  it("accepts a request under the name given (VTI-EVT-305)", async () => {
    const requests = mockFetch([
      ...ROUTES,
      taskRoute(SPEAKERS_LIST, {
        items: [{ speakerId: SPEAKER, sessionId: SESSION, eventId: EVENT_ID, identifier: "did:key:z6MkMe", state: "invited" }],
      }),
      taskRoute(SPEAKERS_ACCEPT, {
        changed: true,
        speaker: { speakerId: SPEAKER, sessionId: SESSION, identifier: "did:key:z6MkMe", state: "accepted", displayName: "Ada" },
      }),
    ]);
    renderWithProviders(<Events />, { route: "/events/speaking", path: "/events/*", whoami: whoamiWith([]) });
    fireEvent.change(await screen.findByLabelText("Name on the programme"), { target: { value: "Ada" } });
    fireEvent.click(screen.getByRole("button", { name: /Accept/ }));
    await waitFor(() => expect(sentPayloads(requests, SPEAKERS_ACCEPT)).toEqual([{ speakerId: SPEAKER, displayName: "Ada" }]));
    expect(sentPayloads(requests, SPEAKERS_LIST)[0]).toMatchObject({ mine: true });
  });
});
