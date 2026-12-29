// The portal's feedback-form and programme panels on an event page (`#/events/<id>`).
//
//   + the programme: sessions with their times, tracks, places and accepted speakers, and a
//     seat to reserve or release where a session has seats (VTI-EVT-300 – 310)
//   + feedback: a form the member may answer, their own answer, changing or withdrawing it
//     (VTI-EVT-290 – 299)
//
// Signed by this browser's portal key for the member (see `events-programme-api.ts`). An
// anonymous form is answered, and an anonymous event's seat reserved, from the member's own agent,
// never here; a speaker answers a request to speak from the console or their agent.

import { useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { ListOrdered, MessageSquareText, Mic } from "lucide-react";

import { DirectoryError } from "./directory-api";
import { eventHref, eventsHref, type CommunityEvent, type MyRegistration } from "./events-api";
import { Crumbs } from "./member-card";
import {
  answerForm,
  consoleSpeakingHref,
  listForms,
  listSessions,
  releaseSeat,
  reserveSeat,
  showForm,
  withdrawAnswer,
  type FeedbackAnswerValue,
  type FeedbackAnswers,
  type FeedbackForm,
  type Session,
} from "./events-programme-api";

const KEY = ["events", "programme"] as const;

function refusal(error: unknown): string {
  if (error instanceof DirectoryError) return error.message;
  return error instanceof Error ? error.message : "The community did not answer.";
}

const clock = (iso: string) => new Date(iso).toLocaleTimeString(undefined, { hour: "2-digit", minute: "2-digit" });

// ─── the programme ────────────────────────────────────────────────────────

/** An event's sessions as the member may see them. A seat is reserved as the member's membership;
 *  a persona's registration, or any registration on an anonymous event, reserves from the agent. */
export function ProgrammePanel({ ev, mine }: { ev: CommunityEvent; mine?: MyRegistration }) {
  const q = useQuery({ queryKey: [...KEY, "sessions", ev.eventId], queryFn: () => listSessions(ev.eventId), retry: false });
  if (!q.isSuccess || q.data.length === 0) return null;
  const going = mine?.status === "going";
  const canSeat = going && !mine?.registrantDid && ev.roster !== "anonymous";
  return (
    <section className="card ev-programme" aria-label="Programme">
      <h2>
        <ListOrdered size={15} aria-hidden="true" /> Programme
      </h2>
      <ol>
        {q.data.map((s) => (
          <SessionRow key={s.sessionId} ev={ev} s={s} canSeat={canSeat} going={going} />
        ))}
      </ol>
      {going && !canSeat && q.data.some((s) => s.seats) && (
        <p className="muted">
          {ev.roster === "anonymous"
            ? "Seats at an anonymous event are reserved from your wallet, with a proof that keeps you unnamed."
            : "You registered under another identifier, so seats are reserved from your wallet as that identifier."}
        </p>
      )}
      <p className="muted">
        <Mic size={13} aria-hidden="true" /> Asked to speak? Accept or decline from <a href={consoleSpeakingHref}>the console</a> or
        your wallet, as the identifier you were asked as. You're named only once you accept.
      </p>
    </section>
  );
}

function SessionRow({ ev, s, canSeat, going }: { ev: CommunityEvent; s: Session; canSeat: boolean; going: boolean }) {
  const qc = useQueryClient();
  const [said, setSaid] = useState<string | null>(null);
  const refresh = () => void qc.invalidateQueries({ queryKey: [...KEY, "sessions", ev.eventId] });
  const reserve = useMutation({
    mutationFn: () => reserveSeat(s.sessionId),
    onSuccess: (r) => {
      setSaid(r.changed ? "Seat reserved." : "You already had a seat.");
      refresh();
    },
    onError: (e) => setSaid(refusal(e)),
  });
  const release = useMutation({
    mutationFn: () => releaseSeat(s.sessionId),
    onSuccess: (r) => {
      setSaid(r.changed ? "Seat released." : "You had no seat.");
      refresh();
    },
    onError: (e) => setSaid(refusal(e)),
  });
  const speakers = (s.speakers ?? []).filter((sp) => sp.state === "accepted");
  const seats = s.seats;
  return (
    <li className={s.status === "cancelled" ? "muted" : undefined}>
      <strong>{s.title}</strong>{" "}
      <span className="muted">
        {clock(s.startsAt)}–{clock(s.endsAt)}
        {s.track ? ` · ${s.track}` : ""}
        {s.placeSummary ? ` · ${s.placeSummary}` : ""}
        {s.status === "cancelled" ? " · cancelled" : ""}
      </span>
      {speakers.length > 0 && <div className="muted">with {speakers.map((sp) => sp.displayName ?? sp.identifier).join(", ")}</div>}
      {s.description && <p>{s.description}</p>}
      {seats && s.status !== "cancelled" && (
        <div className="ev-rsvp-actions">
          <span className="muted">
            {seats.mine ? "You have a seat. " : ""}
            {seats.full ? "Full." : `${seats.capacity} seats.`}
          </span>
          {canSeat &&
            (seats.mine ? (
              <button type="button" className="btn btn-ghost btn-sm" disabled={release.isPending} onClick={() => release.mutate()}>
                Release my seat
              </button>
            ) : (
              <button type="button" className="btn btn-primary btn-sm" disabled={seats.full || reserve.isPending} onClick={() => reserve.mutate()}>
                Reserve a seat
              </button>
            ))}
          {!going && <span className="muted">Registrants going reserve seats.</span>}
        </div>
      )}
      {said && (
        <p className="muted" role="status">
          {said}
        </p>
      )}
    </li>
  );
}

// ─── feedback ─────────────────────────────────────────────────────────────

/** The event's feedback forms the member may see (VTI-EVT-290 – 299). */
export function FeedbackPanel({ ev }: { ev: CommunityEvent }) {
  const q = useQuery({ queryKey: [...KEY, "feedback", ev.eventId], queryFn: () => listForms(ev.eventId), retry: false });
  if (!q.isSuccess || q.data.length === 0) return null;
  return (
    <section className="card ev-feedback" aria-label="Feedback">
      <h2>
        <MessageSquareText size={15} aria-hidden="true" /> Feedback
      </h2>
      {q.data.map((f) => (
        <FormView key={f.formId} ev={ev} form={f} />
      ))}
    </section>
  );
}

const MODE_NOTE: Record<FeedbackForm["mode"], string> = {
  identified: "The hosts see that this answer is yours.",
  hostsOnly: "The hosts see the answers, never who gave them, and only once the form closes.",
  anonymous: "Answered from your wallet with a proof: nobody, the community included, can tell which answer is yours.",
};

function FormView({ ev, form }: { ev: CommunityEvent; form: FeedbackForm }) {
  const qc = useQueryClient();
  const [answers, setAnswers] = useState<Record<string, FeedbackAnswerValue>>(() => ({ ...(form.myAnswers ?? {}) }));
  const [said, setSaid] = useState<string | null>(null);
  const refresh = () => void qc.invalidateQueries({ queryKey: [...KEY, "feedback", ev.eventId] });
  const send = useMutation({
    mutationFn: () => answerForm(form.formId, answers as FeedbackAnswers),
    onSuccess: () => {
      setSaid("Thank you — your answer is in.");
      refresh();
    },
    onError: (e) => setSaid(refusal(e)),
  });
  const withdraw = useMutation({
    mutationFn: () => withdrawAnswer(form.formId),
    onSuccess: () => {
      setAnswers({});
      setSaid("Your answer is withdrawn.");
      refresh();
    },
    onError: (e) => setSaid(refusal(e)),
  });
  const open = form.state === "open";
  const ready = form.questions.every((q) => !q.required || (answers[q.questionId] !== undefined && answers[q.questionId] !== ""));
  return (
    <div className="ev-feedback-form">
      <h3>{form.title ?? "How was it?"}</h3>
      <p className="muted">
        {MODE_NOTE[form.mode]}{" "}
        {form.state === "waiting" && "It opens when the event ends."}
        {form.state === "closed" && "It is closed."}
        {form.state === "belowFloor" && "Too few people checked in for it to open anonymously."}
      </p>
      {form.mode === "anonymous" ? (
        open && <p className="muted">Open your wallet to answer this form.</p>
      ) : (
        open && (
          <>
            {form.questions.map((q) => (
              <label key={q.questionId} className="ev-question-answer">
                <span>
                  {q.label}
                  {q.required ? " *" : ""}
                </span>
                {q.kind === "text" && (
                  <textarea
                    rows={2}
                    maxLength={2000}
                    value={(answers[q.questionId] as string | undefined) ?? ""}
                    onChange={(e) => setAnswers({ ...answers, [q.questionId]: e.target.value })}
                  />
                )}
                {q.kind === "choice" && (
                  <select value={(answers[q.questionId] as string | undefined) ?? ""} onChange={(e) => setAnswers({ ...answers, [q.questionId]: e.target.value })}>
                    <option value="">—</option>
                    {(q.choices ?? []).map((c) => (
                      <option key={c} value={c}>
                        {c}
                      </option>
                    ))}
                  </select>
                )}
                {q.kind === "boolean" && (
                  <select
                    value={answers[q.questionId] === undefined ? "" : String(answers[q.questionId])}
                    onChange={(e) => setAnswers({ ...answers, [q.questionId]: e.target.value === "true" })}
                  >
                    <option value="">—</option>
                    <option value="true">Yes</option>
                    <option value="false">No</option>
                  </select>
                )}
                {q.kind === "rating" && (
                  <span className="ev-rating" role="radiogroup" aria-label={q.label}>
                    {Array.from({ length: q.scale ?? 5 }, (_, i) => i + 1).map((n) => (
                      <button
                        key={n}
                        type="button"
                        role="radio"
                        aria-checked={answers[q.questionId] === n}
                        className={answers[q.questionId] === n ? "btn btn-primary btn-sm" : "btn btn-ghost btn-sm"}
                        onClick={() => setAnswers({ ...answers, [q.questionId]: n })}
                      >
                        {n}
                      </button>
                    ))}
                  </span>
                )}
              </label>
            ))}
            <div className="ev-rsvp-actions">
              <button
                type="button"
                className="btn btn-primary btn-sm"
                disabled={!ready || Object.keys(answers).length === 0 || send.isPending}
                onClick={() => send.mutate()}
              >
                {form.answered ? "Change my answer" : "Send my answer"}
              </button>
              {form.answered && (
                <button type="button" className="btn btn-ghost btn-sm" disabled={withdraw.isPending} onClick={() => withdraw.mutate()}>
                  Withdraw my answer
                </button>
              )}
            </div>
          </>
        )
      )}
      {said && (
        <p className="muted" role="status">
          {said}
        </p>
      )}
    </div>
  );
}

/** `#/events/feedback/<formId>`: a form an `eventFeedback` notification named (VTI-NTF-076),
 *  read from the community only now that the member opened it, and answered on its event's page. */
export function FeedbackFormPage({ formId }: { formId: string }) {
  const q = useQuery({ queryKey: [...KEY, "form", formId], queryFn: () => showForm(formId), retry: false });
  return (
    <main className="home" id="main">
      <Crumbs trail={[{ label: "Events", href: eventsHref }, { label: "Feedback" }]} />
      <h1>
        <MessageSquareText size={18} aria-hidden="true" /> Feedback
      </h1>
      {q.isPending && <p className="muted">Loading…</p>}
      {q.isError && (
        <p className="alert alert-error" role="alert">
          {refusal(q.error)}
        </p>
      )}
      {q.isSuccess && q.data === null && <p className="muted">The community shows you no such form.</p>}
      {q.isSuccess && q.data && (
        <section className="card ev-feedback">
          <h2>{q.data.title ?? "A feedback form"}</h2>
          <p className="muted">{MODE_NOTE[q.data.mode]}</p>
          <p>
            <a className="btn btn-primary btn-sm" href={eventHref(q.data.eventId)}>
              Answer it on the event&rsquo;s page
            </a>
          </p>
        </section>
      )}
    </main>
  );
}
