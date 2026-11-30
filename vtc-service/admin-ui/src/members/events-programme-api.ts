// A member's side of feedback forms and an event's programme (`vtc/events/feedback/…`,
// `vtc/events/sessions/…`).
//
// Signed by this browser's portal key for the member, which the community accepts only for the
// member's own acts and reads: reading the forms they may answer and answering an `identified` or
// `hostsOnly` one (VTI-EVT-293, 294), reading the programme, and reserving or releasing a seat as
// the member (VTI-EVT-308). An `anonymous` form is answered, and an anonymous event's seat taken,
// from the member's own agent with a proof (VTI-EVT-295, 309) — never here — and a speaker accepts
// or declines as the identifier they were asked as (VTI-EVT-305), from the console or their agent.

import type {
  FeedbackAnswerPayload,
  FeedbackAnswerResponse,
  FeedbackShowResponse,
  SessionsListResponse,
  SessionsSeatsReleaseResponse,
  SessionsSeatsReserveResponse,
} from "@/lib/wire-types";

import { send } from "./directory-api";

export const FEEDBACK_SHOW_TASK = "https://trusttasks.org/spec/vtc/events/feedback/show/0.1";
export const FEEDBACK_ANSWER_TASK = "https://trusttasks.org/spec/vtc/events/feedback/answer/0.1";
export const SESSIONS_LIST_TASK = "https://trusttasks.org/spec/vtc/events/sessions/list/0.1";
export const SEATS_RESERVE_TASK = "https://trusttasks.org/spec/vtc/events/sessions/seats/reserve/0.1";
export const SEATS_RELEASE_TASK = "https://trusttasks.org/spec/vtc/events/sessions/seats/release/0.1";

export type FeedbackForm = FeedbackShowResponse["forms"][number];
export type FeedbackAnswers = NonNullable<FeedbackAnswerPayload["answers"]>;
export type FeedbackAnswerValue = FeedbackAnswers[string];
export type Session = SessionsListResponse["items"][number];

/** The forms of an event the member may see (VTI-EVT-292). */
export const listForms = (eventId: string) =>
  send<FeedbackShowResponse>(FEEDBACK_SHOW_TASK, { eventId }).then((r) => r.forms);

/** One form by its identifier — what an `eventFeedback` notification names (VTI-NTF-076) — read
 *  from the community when the member opens it. `null` when the community shows them none. */
export const showForm = (formId: string) =>
  send<FeedbackShowResponse>(FEEDBACK_SHOW_TASK, { formId }).then((r) => r.forms[0] ?? null);

/** The member's answer, replacing any earlier one (VTI-EVT-294). */
export const answerForm = (formId: string, answers: FeedbackAnswers) =>
  send<FeedbackAnswerResponse>(FEEDBACK_ANSWER_TASK, { formId, answers });

/** The member withdraws their answer. */
export const withdrawAnswer = (formId: string) =>
  send<FeedbackAnswerResponse>(FEEDBACK_ANSWER_TASK, { formId, withdraw: true });

/** One page of an event's programme. */
export const listSessions = (eventId: string) =>
  send<SessionsListResponse>(SESSIONS_LIST_TASK, { eventId, limit: 200 }).then((r) => r.items);

export const reserveSeat = (sessionId: string) =>
  send<SessionsSeatsReserveResponse>(SEATS_RESERVE_TASK, { sessionId });

export const releaseSeat = (sessionId: string) =>
  send<SessionsSeatsReleaseResponse>(SEATS_RELEASE_TASK, { sessionId });

/** The console page where a speaker answers a request to speak. */
export const consoleSpeakingHref = "/admin/events/speaking";
