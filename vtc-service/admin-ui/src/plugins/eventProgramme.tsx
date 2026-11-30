// The console's feedback-form and programme screens (`vtc/events/feedback/…`,
// `vtc/events/sessions/…`, `vtc/events/speakers/…`; docs/03-vtc/events.md).
//
//   /events/:id (Feedback tab)  make a form, see its state, close it, read its results
//   /events/:id (Programme tab) sessions within the event, their speakers and seats
//   /events/speaking            requests to speak made to the identifier this console signs as
//
// Every act is signed by this browser's console key (VTI-EVT-290, 300, 305). Results and seat
// holders are rendered exactly as the community answers them: results under `hostsOnly` and
// `anonymous` come only after the form closes (VTI-EVT-297), and seat holders only on a `visible`
// roster (VTI-EVT-310).

import { useState } from "react";
import { Link } from "react-router-dom";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Check, Mic, Plus, Trash2, UserMinus, UserPlus, X } from "lucide-react";

import { useConfirm } from "@/components/ConfirmDialog";
import { DataTable } from "@/components/DataTable";
import { EmptyState } from "@/components/EmptyState";
import { Field } from "@/components/Field";
import { PageHeader } from "@/components/PageHeader";
import { durationMinutes } from "@/lib/event-time";
import { type CommunityEvent } from "@/lib/events";
import {
  FEEDBACK_KEY,
  KIND_WORDS,
  MODE_EXPLAINED,
  MODE_WORDS,
  PROGRAMME_KEY,
  STATE_WORDS,
  acceptSpeaking,
  appointSpeaker,
  blankQuestion,
  cleanQuestion,
  closeForm,
  createForm,
  createSession,
  declineSpeaking,
  formResults,
  listForms,
  listMySpeaking,
  listSessions,
  questionsReady,
  removeSession,
  removeSpeaker,
  seatsLine,
  sessionTime,
  updateSession,
  type FeedbackForm,
  type FeedbackMode,
  type FeedbackQuestion,
  type FeedbackQuestionKind,
  type Session,
} from "@/lib/events-programme";
import { useToast } from "@/lib/toast";

// ─── feedback forms ───────────────────────────────────────────────────────

const instant = (iso: string) =>
  new Date(iso).toLocaleString(undefined, { day: "numeric", month: "short", hour: "2-digit", minute: "2-digit" });

const MODES: FeedbackMode[] = ["identified", "hostsOnly", "anonymous"];
const KINDS: FeedbackQuestionKind[] = ["text", "choice", "boolean", "rating"];

export function FeedbackTab({ ev }: { ev: CommunityEvent }) {
  const eventId = ev.eventId;
  const key = [...FEEDBACK_KEY, eventId];
  const forms = useQuery({ queryKey: key, queryFn: () => listForms(eventId), retry: false });
  return (
    <>
      {forms.isSuccess && forms.data.length === 0 && (
        <section className="card">
          <EmptyState compact title="No feedback form yet">Make one below; it opens to those who checked in once the event ends.</EmptyState>
        </section>
      )}
      {(forms.data ?? []).map((f) => (
        <FormCard key={f.formId} form={f} queryKey={key} />
      ))}
      <NewFormCard eventId={eventId} queryKey={key} />
    </>
  );
}

function FormCard({ form, queryKey }: { form: FeedbackForm; queryKey: readonly unknown[] }) {
  const qc = useQueryClient();
  const toast = useToast();
  const confirm = useConfirm();
  const [showResults, setShowResults] = useState(false);
  const close = useMutation({
    mutationFn: () => closeForm(form.formId),
    onSuccess: () => void qc.invalidateQueries({ queryKey }),
    onError: (err) => toast.pushFromError(err, "The form was not closed"),
  });
  const open = form.state !== "closed";
  return (
    <section className="card form-stack" aria-label={form.title ?? "Feedback form"}>
      <h3>{form.title ?? "Feedback"}</h3>
      <p>
        <span className="chip">{MODE_WORDS[form.mode]}</span> <span className="chip">{STATE_WORDS[form.state]}</span>
        {form.occurrence && <span className="muted"> · occurrence {form.occurrence}</span>}
      </p>
      <p className="muted">{MODE_EXPLAINED[form.mode]}</p>
      <p className="muted">
        {form.opensAt ? `Opens ${instant(form.opensAt)} · ` : ""}closes {instant(form.closesAt)}
        {typeof form.respondents === "number" ? ` · ${form.respondents} may answer` : ""}
        {typeof form.answers === "number" ? ` · ${form.answers} answered` : ""}
      </p>
      {form.state === "belowFloor" && form.anonymity && (
        <p className="muted">
          {form.anonymity.checkedIn ?? 0} checked in; an anonymous form needs at least {form.anonymity.floor} before it opens.
        </p>
      )}
      <ol>
        {form.questions.map((q) => (
          <li key={q.questionId}>
            {q.label} <span className="muted">· {KIND_WORDS[q.kind]}{q.kind === "rating" ? ` 1–${q.scale ?? 5}` : ""}{q.required ? " · required" : ""}</span>
          </li>
        ))}
      </ol>
      <div className="form-actions">
        <button type="button" className="secondary" onClick={() => setShowResults((v) => !v)}>
          {showResults ? "Hide results" : "Results"}
        </button>
        {open && (
          <button
            type="button"
            className="secondary"
            disabled={close.isPending}
            onClick={async () => {
              const ok = await confirm({
                title: "Close this form?",
                message: "No more answers are taken. A closed form does not reopen.",
                confirmLabel: "Close",
                destructive: true,
              });
              if (ok) close.mutate();
            }}
          >
            Close the form
          </button>
        )}
      </div>
      {showResults && <Results form={form} />}
    </section>
  );
}

function Results({ form }: { form: FeedbackForm }) {
  const q = useQuery({ queryKey: [...FEEDBACK_KEY, "results", form.formId], queryFn: () => formResults(form.formId), retry: false });
  if (q.isError) return <p className="muted">{q.error instanceof Error ? q.error.message : "The results were not answered."}</p>;
  if (!q.data) return null;
  const r = q.data;
  const label = (id: string) => form.questions.find((x) => x.questionId === id)?.label ?? id;
  if (r.questions.length === 0)
    return (
      <p className="muted">
        {form.mode === "identified" ? "No answers yet." : "Results are given once the form closes."} {r.answers} answered.
      </p>
    );
  return (
    <div className="ev-results" aria-label="Results">
      <p className="muted">
        {r.answers} answered{typeof r.respondents === "number" ? ` of ${r.respondents}` : ""}
        {r.answersDeleted ? " · individual answers have been deleted on the retention schedule; counts remain" : ""}
      </p>
      {r.questions.map((qr) => (
        <div key={qr.questionId}>
          <h4>
            {label(qr.questionId)} <span className="muted">· {qr.answered} answered</span>
          </h4>
          {qr.counts && (
            <ul>
              {Object.entries(qr.counts).map(([k, n]) => (
                <li key={k}>
                  {k}: {String(n)}
                </li>
              ))}
            </ul>
          )}
          {qr.texts && qr.texts.length > 0 && (
            <ul>
              {qr.texts.map((t, i) => (
                <li key={i}>
                  “{t.text}”
                  {t.respondent && <span className="muted mono"> — {t.respondent.entryId ?? t.respondent.did}</span>}
                </li>
              ))}
            </ul>
          )}
        </div>
      ))}
    </div>
  );
}

function NewFormCard({ eventId, queryKey }: { eventId: string; queryKey: readonly unknown[] }) {
  const qc = useQueryClient();
  const toast = useToast();
  const [title, setTitle] = useState("");
  const [mode, setMode] = useState<FeedbackMode | "">("");
  const [questions, setQuestions] = useState<FeedbackQuestion[]>([{ questionId: "q1", label: "", kind: "rating", scale: 5 }]);
  const create = useMutation({
    mutationFn: () =>
      createForm({
        eventId,
        questions: questions.map(cleanQuestion),
        ...(title.trim() ? { title: title.trim() } : {}),
        ...(mode ? { mode } : {}),
      }),
    onSuccess: () => {
      setTitle("");
      setMode("");
      setQuestions([{ questionId: "q1", label: "", kind: "rating", scale: 5 }]);
      void qc.invalidateQueries({ queryKey });
    },
    onError: (err) => toast.pushFromError(err, "The form was not made"),
  });
  const set = (i: number, patch: Partial<FeedbackQuestion>) => setQuestions(questions.map((x, j) => (j === i ? { ...x, ...patch } : x)));
  return (
    <section className="card form-stack">
      <h3>New feedback form</h3>
      <p className="muted">It goes to those who checked in, opens when the event ends and closes within 30 days. Its mode is fixed once made.</p>
      <Field label="Title">
        <input value={title} maxLength={200} onChange={(e) => setTitle(e.target.value)} placeholder="How was it?" />
      </Field>
      <Field label="Mode" hint={mode ? MODE_EXPLAINED[mode] : "Left unset, the community chooses: anonymous where it can, else hosts only."}>
        <select value={mode} onChange={(e) => setMode(e.target.value as FeedbackMode | "")}>
          <option value="">The community's default</option>
          {MODES.map((m) => (
            <option key={m} value={m}>
              {MODE_WORDS[m]}
            </option>
          ))}
        </select>
      </Field>
      <div className="ev-questions">
        <span className="field-label">Questions</span>
        {questions.map((q, i) => (
          <div key={q.questionId} className="ev-question">
            <input aria-label={`Feedback question ${i + 1}`} value={q.label} maxLength={200} onChange={(e) => set(i, { label: e.target.value })} />
            <select
              aria-label={`Feedback answer kind ${i + 1}`}
              value={q.kind}
              onChange={(e) => {
                const kind = e.target.value as FeedbackQuestionKind;
                set(i, { kind, choices: kind === "choice" ? (q.choices ?? ["Yes", "No"]) : undefined, scale: kind === "rating" ? (q.scale ?? 5) : undefined });
              }}
            >
              {KINDS.map((k) => (
                <option key={k} value={k}>
                  {KIND_WORDS[k]}
                </option>
              ))}
            </select>
            {q.kind === "choice" && (
              <input
                aria-label={`Feedback choices ${i + 1}`}
                value={(q.choices ?? []).join(", ")}
                onChange={(e) => set(i, { choices: e.target.value.split(",").map((s) => s.trim()) })}
              />
            )}
            {q.kind === "rating" && (
              <select aria-label={`Rating scale ${i + 1}`} value={q.scale ?? 5} onChange={(e) => set(i, { scale: Number(e.target.value) })}>
                {[3, 5, 7, 10].map((n) => (
                  <option key={n} value={n}>
                    1–{n}
                  </option>
                ))}
              </select>
            )}
            <label className="checkbox">
              <input type="checkbox" checked={!!q.required} onChange={(e) => set(i, { required: e.target.checked })} />
              <span className="checkbox-text">Required</span>
            </label>
            <button type="button" className="ghost" aria-label={`Remove feedback question ${i + 1}`} onClick={() => setQuestions(questions.filter((_, j) => j !== i))}>
              <Trash2 size={14} aria-hidden="true" />
            </button>
          </div>
        ))}
        {questions.length < 20 && (
          <button type="button" className="secondary" onClick={() => setQuestions([...questions, blankQuestion(questions)])}>
            <Plus size={14} aria-hidden="true" /> Add a question
          </button>
        )}
      </div>
      <div className="form-actions">
        <button type="button" className="primary" disabled={!questionsReady(questions) || create.isPending} onClick={() => create.mutate()}>
          Make the form
        </button>
      </div>
    </section>
  );
}

// ─── the programme ────────────────────────────────────────────────────────

interface SessionForm {
  title: string;
  track: string;
  room: string;
  startsAfterMinutes: number;
  durationMinutes: number;
  capacity: string;
  resourceBookingId: string;
  description: string;
}

const blankSession = (): SessionForm => ({
  title: "",
  track: "",
  room: "",
  startsAfterMinutes: 0,
  durationMinutes: 30,
  capacity: "",
  resourceBookingId: "",
  description: "",
});

const formOf = (s: Session): SessionForm => ({
  title: s.title,
  track: s.track ?? "",
  room: s.placeSummary ?? "",
  startsAfterMinutes: s.startsAfterMinutes,
  durationMinutes: s.durationMinutes,
  capacity: s.seats ? String(s.seats.capacity) : "",
  resourceBookingId: s.resourceBookingId ?? "",
  description: s.description ?? "",
});

export function ProgrammeTab({ ev }: { ev: CommunityEvent }) {
  const eventId = ev.eventId;
  const key = [...PROGRAMME_KEY, eventId];
  const qc = useQueryClient();
  const toast = useToast();
  const confirm = useConfirm();
  const sessions = useQuery({ queryKey: key, queryFn: () => listSessions(eventId), retry: false });
  const [editing, setEditing] = useState<string | null>(null);
  const refresh = () => void qc.invalidateQueries({ queryKey: key });
  const remove = useMutation({
    mutationFn: (sessionId: string) => removeSession(sessionId),
    onSuccess: refresh,
    onError: (err) => toast.pushFromError(err, "The session was not removed"),
  });
  const span = durationMinutes(ev.when.duration);
  return (
    <>
      <section className="card table-card">
        <DataTable
          caption="Sessions"
          columns={[
            { key: "when", label: "When" },
            { key: "title", label: "Session" },
            { key: "speakers", label: "Speakers" },
            { key: "seats", label: "Seats" },
            { key: "act", label: "" },
          ]}
        >
          {sessions.isSuccess && sessions.data.length === 0 && (
            <tr>
              <td colSpan={5}>
                <EmptyState compact title="No sessions">An event with no sessions is a single block of time.</EmptyState>
              </td>
            </tr>
          )}
          {(sessions.data ?? []).map((s) => (
            <tr key={s.sessionId} className={s.status === "cancelled" ? "muted" : undefined}>
              <td>{sessionTime(s)}</td>
              <td>
                {s.title}
                {s.track && <span className="muted"> · {s.track}</span>}
                {s.placeSummary && <span className="muted"> · {s.placeSummary}</span>}
                {s.status === "cancelled" && <span className="chip chip-warn">Cancelled</span>}
              </td>
              <td>
                <Speakers session={s} onChanged={refresh} />
              </td>
              <td>
                {seatsLine(s) ?? <span className="muted">—</span>}
                {s.seats?.holders && s.seats.holders.length > 0 && <div className="muted mono">{s.seats.holders.join(", ")}</div>}
              </td>
              <td>
                {s.status !== "cancelled" && (
                  <>
                    <button type="button" className="ghost" onClick={() => setEditing(editing === s.sessionId ? null : s.sessionId)}>
                      Edit
                    </button>
                    <button
                      type="button"
                      className="ghost"
                      aria-label={`Remove ${s.title}`}
                      onClick={async () => {
                        const ok = await confirm({
                          title: "Remove this session?",
                          message:
                            ev.status === "published"
                              ? "On a published event it is kept as cancelled, and its seats and speaker requests end."
                              : "It is deleted from the draft.",
                          confirmLabel: "Remove",
                          destructive: true,
                        });
                        if (ok) remove.mutate(s.sessionId);
                      }}
                    >
                      <Trash2 size={14} aria-hidden="true" />
                    </button>
                  </>
                )}
              </td>
            </tr>
          ))}
        </DataTable>
      </section>
      {editing && sessions.data?.find((s) => s.sessionId === editing) && (
        <SessionEditor
          eventId={eventId}
          span={span}
          session={sessions.data.find((s) => s.sessionId === editing)!}
          onDone={() => {
            setEditing(null);
            refresh();
          }}
        />
      )}
      <SessionEditor eventId={eventId} span={span} onDone={refresh} />
    </>
  );
}

function SessionEditor({
  eventId,
  span,
  session,
  onDone,
}: {
  eventId: string;
  span: number;
  session?: Session;
  onDone: () => void;
}) {
  const toast = useToast();
  const [f, setF] = useState<SessionForm>(session ? formOf(session) : blankSession());
  const set = (patch: Partial<SessionForm>) => setF({ ...f, ...patch });
  const fits = f.startsAfterMinutes >= 0 && f.durationMinutes > 0 && (!span || f.startsAfterMinutes + f.durationMinutes <= span);
  const save = useMutation({
    mutationFn: async () => {
      const capacity = f.capacity.trim() ? Number(f.capacity) : undefined;
      if (session) {
        const clear: NonNullable<Parameters<typeof updateSession>[0]["clear"]> = [];
        if (!f.track.trim() && session.track) clear.push("track");
        if (!f.room.trim() && session.placeSummary) clear.push("placeSummary");
        if (!f.description.trim() && session.description) clear.push("description");
        if (capacity === undefined && session.seats) clear.push("capacity");
        if (!f.resourceBookingId.trim() && session.resourceBookingId) clear.push("resourceBookingId");
        return updateSession({
          sessionId: session.sessionId,
          title: f.title.trim(),
          startsAfterMinutes: f.startsAfterMinutes,
          durationMinutes: f.durationMinutes,
          ...(f.track.trim() ? { track: f.track.trim() } : {}),
          ...(f.room.trim() ? { placeSummary: f.room.trim() } : {}),
          ...(f.description.trim() ? { description: f.description.trim() } : {}),
          ...(capacity !== undefined ? { capacity } : {}),
          ...(f.resourceBookingId.trim() ? { resourceBookingId: f.resourceBookingId.trim() } : {}),
          ...(clear.length ? { clear } : {}),
        });
      }
      return createSession({
        eventId,
        title: f.title.trim(),
        startsAfterMinutes: f.startsAfterMinutes,
        durationMinutes: f.durationMinutes,
        ...(f.track.trim() ? { track: f.track.trim() } : {}),
        ...(f.room.trim() ? { placeSummary: f.room.trim() } : {}),
        ...(f.description.trim() ? { description: f.description.trim() } : {}),
        ...(capacity !== undefined ? { capacity } : {}),
        ...(f.resourceBookingId.trim() ? { resourceBookingId: f.resourceBookingId.trim() } : {}),
      });
    },
    onSuccess: () => {
      if (!session) setF(blankSession());
      onDone();
    },
    onError: (err) => toast.pushFromError(err, session ? "The session was not changed" : "The session was not added"),
  });
  return (
    <section className="card form-stack" aria-label={session ? `Edit ${session.title}` : "New session"}>
      <h3>{session ? `Edit “${session.title}”` : "Add a session"}</h3>
      <div className="form-grid">
        <Field label="Title">
          <input value={f.title} maxLength={200} onChange={(e) => set({ title: e.target.value })} />
        </Field>
        <Field label="Track">
          <input value={f.track} maxLength={100} onChange={(e) => set({ track: e.target.value })} placeholder="Main stage" />
        </Field>
        <Field label="Starts, minutes after the event starts">
          <input type="number" min={0} value={f.startsAfterMinutes} onChange={(e) => set({ startsAfterMinutes: Number(e.target.value) })} />
        </Field>
        <Field label="Lasts, minutes">
          <input type="number" min={1} value={f.durationMinutes} onChange={(e) => set({ durationMinutes: Number(e.target.value) })} />
        </Field>
        <Field label="Room or place">
          <input value={f.room} maxLength={200} onChange={(e) => set({ room: e.target.value })} />
        </Field>
        <Field label="Seats" hint="Leave empty for no limit. Registrants going reserve a seat themselves.">
          <input type="number" min={1} value={f.capacity} onChange={(e) => set({ capacity: e.target.value })} />
        </Field>
        <Field label="Resource booking" hint="A booking already held for this event, e.g. a room.">
          <input className="mono" value={f.resourceBookingId} onChange={(e) => set({ resourceBookingId: e.target.value })} placeholder="rbk_…" />
        </Field>
        <Field label="Description" className="span-2">
          <textarea rows={3} value={f.description} maxLength={4000} onChange={(e) => set({ description: e.target.value })} />
        </Field>
      </div>
      {!fits && <p className="muted">A session must run within the event ({span} minutes).</p>}
      <div className="form-actions">
        {session && (
          <button type="button" className="secondary" onClick={onDone}>
            Cancel
          </button>
        )}
        <button type="button" className="primary" disabled={!f.title.trim() || !fits || save.isPending} onClick={() => save.mutate()}>
          {session ? "Save the session" : "Add the session"}
        </button>
      </div>
    </section>
  );
}

function Speakers({ session, onChanged }: { session: Session; onChanged: () => void }) {
  const toast = useToast();
  const [identifier, setIdentifier] = useState("");
  const [adding, setAdding] = useState(false);
  const appoint = useMutation({
    mutationFn: () => appointSpeaker(session.sessionId, identifier.trim()),
    onSuccess: () => {
      setIdentifier("");
      setAdding(false);
      onChanged();
    },
    onError: (err) => toast.pushFromError(err, "The speaker was not asked"),
  });
  const remove = useMutation({
    mutationFn: (speakerId: string) => removeSpeaker(speakerId),
    onSuccess: onChanged,
    onError: (err) => toast.pushFromError(err, "The request was not ended"),
  });
  return (
    <div>
      <ul className="ev-speakers">
        {(session.speakers ?? []).map((sp) => (
          <li key={sp.speakerId}>
            {sp.displayName ?? <span className="mono">{sp.identifier}</span>}{" "}
            <span className="muted">· {sp.state === "accepted" ? "accepted" : "asked"}</span>
            <button type="button" className="ghost" aria-label={`End the request to ${sp.displayName ?? sp.identifier}`} onClick={() => remove.mutate(sp.speakerId)}>
              <UserMinus size={13} aria-hidden="true" />
            </button>
          </li>
        ))}
      </ul>
      {session.status !== "cancelled" &&
        (adding ? (
          <span className="ev-speaker-add">
            <input
              className="mono"
              aria-label={`Speaker's identifier for ${session.title}`}
              value={identifier}
              onChange={(e) => setIdentifier(e.target.value)}
              placeholder="did:…"
            />
            <button type="button" className="secondary" disabled={!identifier.trim() || appoint.isPending} onClick={() => appoint.mutate()}>
              Ask
            </button>
          </span>
        ) : (
          <button type="button" className="ghost" onClick={() => setAdding(true)}>
            <UserPlus size={13} aria-hidden="true" /> Ask a speaker
          </button>
        ))}
    </div>
  );
}

// ─── requests to speak ────────────────────────────────────────────────────

/** Requests to speak made to the identifier this console signs as. A speaker accepts or declines
 *  by their own signed act (VTI-EVT-305); a member's portal cannot, so the portal sends them here. */
export function SpeakingPage() {
  const qc = useQueryClient();
  const toast = useToast();
  const key = [...PROGRAMME_KEY, "speaking"];
  const list = useQuery({ queryKey: key, queryFn: listMySpeaking, retry: false });
  const [names, setNames] = useState<Record<string, string>>({});
  const refresh = () => void qc.invalidateQueries({ queryKey: key });
  const accept = useMutation({
    mutationFn: ({ speakerId, displayName }: { speakerId: string; displayName: string }) => acceptSpeaking(speakerId, displayName),
    onSuccess: refresh,
    onError: (err) => toast.pushFromError(err, "Not accepted"),
  });
  const decline = useMutation({
    mutationFn: (speakerId: string) => declineSpeaking(speakerId),
    onSuccess: refresh,
    onError: (err) => toast.pushFromError(err, "Not declined"),
  });
  const items = list.data ?? [];
  return (
    <>
      <PageHeader
        title="Requests to speak"
        lead="Sessions whose hosts asked you to speak. You're named on the programme only once you accept, under the name you give; declining after accepting steps you down."
        actions={
          <Link className="secondary" to="..">
            Events
          </Link>
        }
      />
      <section className="card table-card">
        <DataTable caption="Requests" columns={[{ key: "session", label: "Session" }, { key: "state", label: "State" }, { key: "act", label: "" }]}>
          {list.isSuccess && items.length === 0 && (
            <tr>
              <td colSpan={3}>
                <EmptyState compact title="No requests to speak" />
              </td>
            </tr>
          )}
          {items.map((sp) => (
            <tr key={sp.speakerId}>
              <td>
                <Mic size={13} aria-hidden="true" />{" "}
                {sp.eventId ? <Link to={`/events/${encodeURIComponent(sp.eventId)}`}>session {sp.sessionId}</Link> : <span className="mono">{sp.sessionId}</span>}
              </td>
              <td>{sp.state === "accepted" ? `Accepted as ${sp.displayName ?? "—"}` : "Asked"}</td>
              <td>
                {sp.state === "invited" && (
                  <span className="ev-speaker-add">
                    <input
                      aria-label="Name on the programme"
                      value={names[sp.speakerId] ?? ""}
                      maxLength={120}
                      placeholder="Your name on the programme"
                      onChange={(e) => setNames({ ...names, [sp.speakerId]: e.target.value })}
                    />
                    <button
                      type="button"
                      className="primary"
                      disabled={!names[sp.speakerId]?.trim() || accept.isPending}
                      onClick={() => accept.mutate({ speakerId: sp.speakerId, displayName: names[sp.speakerId]!.trim() })}
                    >
                      <Check size={13} aria-hidden="true" /> Accept
                    </button>
                  </span>
                )}
                <button type="button" className="ghost" disabled={decline.isPending} onClick={() => decline.mutate(sp.speakerId)}>
                  <X size={13} aria-hidden="true" /> {sp.state === "accepted" ? "Step down" : "Decline"}
                </button>
              </td>
            </tr>
          ))}
        </DataTable>
      </section>
    </>
  );
}
