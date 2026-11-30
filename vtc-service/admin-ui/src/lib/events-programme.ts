// Feedback forms and an event's programme, run from the console
// (`vtc/events/feedback/…`, `vtc/events/sessions/…`, `vtc/events/speakers/…`;
// docs/03-vtc/events.md).
//
// Every act is signed by this browser's console key: making, closing and reading the results of a
// feedback form are a host's (VTI-EVT-290, 297), keeping the programme and asking speakers are a
// host's (VTI-EVT-300, 305), and a speaker accepts or declines as the identifier the request names
// (VTI-EVT-305) — never a portal key. What the community withholds stays withheld: results under
// `hostsOnly` and `anonymous` come only after the form closes, and seat holders only where the
// roster is `visible` (VTI-EVT-310).

import { postSignedRead, postSignedTrustTask } from "./api";
import type {
  FeedbackCloseResponse,
  FeedbackCreatePayload,
  FeedbackCreateResponse,
  FeedbackResultsResponse,
  FeedbackShowResponse,
  SessionsCreatePayload,
  SessionsCreateResponse,
  SessionsListResponse,
  SessionsRemoveResponse,
  SessionsUpdatePayload,
  SessionsUpdateResponse,
  SpeakersAcceptResponse,
  SpeakersAppointResponse,
  SpeakersDeclineResponse,
  SpeakersListResponse,
  SpeakersRemoveResponse,
} from "@/lib/wire-types";

export const FEEDBACK_CREATE = "https://trusttasks.org/spec/vtc/events/feedback/create/0.1";
export const FEEDBACK_SHOW = "https://trusttasks.org/spec/vtc/events/feedback/show/0.1";
export const FEEDBACK_CLOSE = "https://trusttasks.org/spec/vtc/events/feedback/close/0.1";
export const FEEDBACK_RESULTS = "https://trusttasks.org/spec/vtc/events/feedback/results/0.1";
export const SESSIONS_CREATE = "https://trusttasks.org/spec/vtc/events/sessions/create/0.1";
export const SESSIONS_UPDATE = "https://trusttasks.org/spec/vtc/events/sessions/update/0.1";
export const SESSIONS_REMOVE = "https://trusttasks.org/spec/vtc/events/sessions/remove/0.1";
export const SESSIONS_LIST = "https://trusttasks.org/spec/vtc/events/sessions/list/0.1";
export const SPEAKERS_APPOINT = "https://trusttasks.org/spec/vtc/events/speakers/appoint/0.1";
export const SPEAKERS_REMOVE = "https://trusttasks.org/spec/vtc/events/speakers/remove/0.1";
export const SPEAKERS_ACCEPT = "https://trusttasks.org/spec/vtc/events/speakers/accept/0.1";
export const SPEAKERS_DECLINE = "https://trusttasks.org/spec/vtc/events/speakers/decline/0.1";
export const SPEAKERS_LIST = "https://trusttasks.org/spec/vtc/events/speakers/list/0.1";

export type FeedbackForm = FeedbackShowResponse["forms"][number];
export type FeedbackDraft = FeedbackCreatePayload;
export type FeedbackQuestion = FeedbackDraft["questions"][number];
export type FeedbackQuestionKind = FeedbackQuestion["kind"];
export type FeedbackMode = FeedbackForm["mode"];
export type FeedbackState = FeedbackForm["state"];
export type FeedbackResults = FeedbackResultsResponse["results"];
export type Session = SessionsListResponse["items"][number];
export type SessionDraft = SessionsCreatePayload;
export type SessionChange = SessionsUpdatePayload;
export type Speaker = SpeakersListResponse["items"][number];

export const PROGRAMME_KEY = ["events", "programme"] as const;
export const FEEDBACK_KEY = ["events", "feedback"] as const;

const PAGE = 100;
const MAX_PAGES = 20;

export const MODE_WORDS: Record<FeedbackMode, string> = {
  identified: "Identified",
  hostsOnly: "Hosts only",
  anonymous: "Anonymous",
};

export const MODE_EXPLAINED: Record<FeedbackMode, string> = {
  identified: "The hosts see who gave each answer.",
  hostsOnly: "The hosts see the answers without who gave them, and only once the form closes.",
  anonymous:
    "Answered from each respondent's agent with a proof, so nobody — the community included — can tell who wrote what. Results come only once the form closes, and the form opens only with enough check-ins.",
};

export const STATE_WORDS: Record<FeedbackState, string> = {
  waiting: "Opens when the event ends",
  open: "Open",
  belowFloor: "Too few check-ins to open anonymously",
  closed: "Closed",
};

export const KIND_WORDS: Record<FeedbackQuestionKind, string> = {
  text: "Text",
  choice: "Choice",
  boolean: "Yes / no",
  rating: "Rating",
};

// ── feedback forms (VTI-EVT-290 – 299) ───────────────────────────────────

export const listForms = (eventId: string) =>
  postSignedRead<FeedbackShowResponse>(FEEDBACK_SHOW, { eventId }).then((r) => r.forms);

export const createForm = (p: FeedbackDraft) =>
  postSignedTrustTask<FeedbackCreateResponse>(FEEDBACK_CREATE, p).then((r) => r.form);

export const closeForm = (formId: string) =>
  postSignedTrustTask<FeedbackCloseResponse>(FEEDBACK_CLOSE, { formId }).then((r) => r.form);

export const formResults = (formId: string) =>
  postSignedRead<FeedbackResultsResponse>(FEEDBACK_RESULTS, { formId }).then((r) => r.results);

/** A question as the editor starts it: the next free id, text, not required. */
export function blankQuestion(existing: FeedbackQuestion[]): FeedbackQuestion {
  let n = existing.length + 1;
  while (existing.some((q) => q.questionId === `q${n}`)) n++;
  return { questionId: `q${n}`, label: "", kind: "text", required: false };
}

/** A question cleaned for sending: choices only on `choice`, a scale only on `rating`. */
export function cleanQuestion(q: FeedbackQuestion): FeedbackQuestion {
  const out: FeedbackQuestion = { questionId: q.questionId, label: q.label.trim(), kind: q.kind };
  if (q.required) out.required = true;
  if (q.kind === "choice") out.choices = (q.choices ?? []).map((c) => c.trim()).filter(Boolean);
  if (q.kind === "rating") out.scale = q.scale ?? 5;
  return out;
}

/** Whether a draft's questions are ready to send. */
export function questionsReady(questions: FeedbackQuestion[]): boolean {
  return (
    questions.length > 0 &&
    questions.every((q) => q.label.trim() && (q.kind !== "choice" || (q.choices ?? []).filter((c) => c.trim()).length >= 2))
  );
}

// ── the programme (VTI-EVT-300 – 312) ────────────────────────────────────

export async function listSessions(eventId: string): Promise<Session[]> {
  const out: Session[] = [];
  let cursor: string | undefined;
  for (let i = 0; i < MAX_PAGES; i++) {
    const page = await postSignedRead<SessionsListResponse>(SESSIONS_LIST, {
      eventId,
      limit: PAGE,
      ...(cursor ? { cursor } : {}),
    });
    out.push(...page.items);
    cursor = page.nextCursor;
    if (!cursor) break;
  }
  return out;
}

export const createSession = (p: SessionDraft) =>
  postSignedTrustTask<SessionsCreateResponse>(SESSIONS_CREATE, p).then((r) => r.session);

export const updateSession = (p: SessionChange) =>
  postSignedTrustTask<SessionsUpdateResponse>(SESSIONS_UPDATE, p).then((r) => r.session);

export const removeSession = (sessionId: string) =>
  postSignedTrustTask<SessionsRemoveResponse>(SESSIONS_REMOVE, { sessionId });

export const appointSpeaker = (sessionId: string, identifier: string) =>
  postSignedTrustTask<SpeakersAppointResponse>(SPEAKERS_APPOINT, { sessionId, identifier }).then((r) => r.speaker);

export const removeSpeaker = (speakerId: string) =>
  postSignedTrustTask<SpeakersRemoveResponse>(SPEAKERS_REMOVE, { speakerId });

/** The requests to speak made to the identifier this console signs as (VTI-EVT-305). */
export async function listMySpeaking(): Promise<Speaker[]> {
  const out: Speaker[] = [];
  let cursor: string | undefined;
  for (let i = 0; i < MAX_PAGES; i++) {
    const page = await postSignedRead<SpeakersListResponse>(SPEAKERS_LIST, {
      mine: true,
      limit: PAGE,
      ...(cursor ? { cursor } : {}),
    });
    out.push(...page.items);
    cursor = page.nextCursor;
    if (!cursor) break;
  }
  return out;
}

export const acceptSpeaking = (speakerId: string, displayName: string) =>
  postSignedTrustTask<SpeakersAcceptResponse>(SPEAKERS_ACCEPT, { speakerId, displayName }).then((r) => r.speaker);

export const declineSpeaking = (speakerId: string) =>
  postSignedTrustTask<SpeakersDeclineResponse>(SPEAKERS_DECLINE, { speakerId });

/** A session's clock time, from the instant the community answered. */
export const sessionTime = (s: Session) => {
  const fmt = (iso: string) => new Date(iso).toLocaleTimeString(undefined, { hour: "2-digit", minute: "2-digit" });
  return `${fmt(s.startsAt)}–${fmt(s.endsAt)}`;
};

/** What the hosts may say about a session's seats: holders only on a visible roster. */
export function seatsLine(s: Session): string | null {
  const seats = s.seats;
  if (!seats) return null;
  const taken = seats.taken.exact ?? (seats.taken.fewerThan !== undefined ? `fewer than ${seats.taken.fewerThan}` : "?");
  return `${taken} of ${seats.capacity} seats${seats.full ? " — full" : ""}`;
}
