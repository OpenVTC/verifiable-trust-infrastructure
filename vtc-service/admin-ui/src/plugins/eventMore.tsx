// The console's meeting, attachment, public-page, scheduling-poll and booking-page screens
// (`vtc/events/meeting/…`, `vtc/events/attachments/…`, `vtc/events/publication/set`,
// `vtc/events/polls/…`, `vtc/booking/…`; docs/03-vtc/events.md, docs/03-vtc/booking.md).
//
//   /events/:id (Meeting tab)     agenda, chair and secretary, quorum, motions, minutes, action items
//   /events/:id (Attachments tab) rooms, opt-in rooms, boards, elections and materials
//   /events/polls                 scheduling polls: make one, read its answers, close it
//   /events/booking               the operator's own booking pages and the bookings on them, the
//                                 team pages they host and their invitations to host one
//
// Every act is signed by this browser's console key (VTI-EVT-095, VTI-BKG-001). Nothing here
// shows what the community withholds: who entered an opt-in room is never answered, a poll's
// voters only where the poll says so, and a booking's answers only to its host.

import { useMemo, useState } from "react";
import { Link, useNavigate, useParams } from "react-router-dom";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Check, Copy, Globe, Plus, Trash2, UserMinus, UserPlus } from "lucide-react";

import { useConfirm } from "@/components/ConfirmDialog";
import { DataTable } from "@/components/DataTable";
import { EmptyState } from "@/components/EmptyState";
import { EntryName, byFace, faceLabel, faceMatches, useEntryFaces } from "@/components/EntryName";
import { Field } from "@/components/Field";
import { PageHeader } from "@/components/PageHeader";
import { TEXT_RELEASE_THRESHOLD_ADVISED } from "@/lib/election-manifest";
import { fetchTrustedBallotBoxes } from "@/lib/elections-api";
import { formatWhen } from "@/lib/event-time";
import { durationOf, listCalendars, timeZones, type CommunityEvent } from "@/lib/events";
import {
  ACTION_STATUS_LABEL,
  ATTACHMENT_KIND_LABEL,
  BOOKING_KEY,
  MEETING_KEY,
  MODE_DETAIL,
  MODE_LABEL,
  TIER_DETAIL,
  TIER_LABEL,
  WEEKDAYS,
  acceptHosting,
  addAction,
  addAttachment,
  appointRole,
  approveMinutes,
  cancelBooking,
  closePoll,
  createPage,
  createPoll,
  deletePage,
  leaveHosting,
  listMeetingActions,
  listAttachments,
  listHostBookings,
  listMyPages,
  motionTemplate,
  myEntryId,
  openMotion,
  recordMinutes,
  rememberPoll,
  rememberedPolls,
  removeAttachment,
  removeRole,
  setEventPublic,
  setQuorum,
  showMeeting,
  showPage,
  showPoll,
  standingOn,
  updateAction,
  updateAgenda,
  updatePage,
  type ActionStatus,
  type AgendaDraft,
  type AttachmentKind,
  type BookingPage,
  type BookingPageDraft,
  type MeetingRole,
  type MeetingType,
  type PageStanding,
  type TeamMode,
  type Tier,
  type WeeklyWindow,
} from "@/lib/events-more";
import { useToast } from "@/lib/toast";

// ─── a member picker ──────────────────────────────────────────────────────

function MemberPicker({ label, onPick, exclude = [] }: { label: string; onPick: (entryId: string) => void; exclude?: string[] }) {
  const faces = useEntryFaces();
  const [filter, setFilter] = useState("");
  const candidates = [...faces.entries()]
    .filter(([id]) => !exclude.includes(id))
    .filter(([, f]) => filter && faceMatches(f, filter))
    .sort(byFace)
    .slice(0, 8);
  return (
    <>
      <Field label={label}>
        <input type="search" placeholder="Find a member by name or DID…" value={filter} onChange={(e) => setFilter(e.target.value)} />
      </Field>
      {candidates.length > 0 && (
        <ul className="ev-hosts">
          {candidates.map(([id, f]) => (
            <li key={id}>
              {f.name ?? id}
              <button
                type="button"
                className="secondary"
                onClick={() => {
                  onPick(id);
                  setFilter("");
                }}
              >
                <UserPlus size={14} aria-hidden="true" /> Choose
              </button>
            </li>
          ))}
        </ul>
      )}
    </>
  );
}

// ─── the meeting ──────────────────────────────────────────────────────────

const ROLE_LABEL: Record<MeetingRole, string> = { chair: "Chair", secretary: "Secretary" };

export function MeetingTab({ ev }: { ev: CommunityEvent }) {
  const eventId = ev.eventId;
  const qc = useQueryClient();
  const toast = useToast();
  const faces = useEntryFaces();
  const meeting = useQuery({ queryKey: [...MEETING_KEY, eventId], queryFn: () => showMeeting(eventId), retry: false });
  const refresh = () => void qc.invalidateQueries({ queryKey: [...MEETING_KEY, eventId] });
  const appoint = useMutation({
    mutationFn: ({ role, entryId }: { role: MeetingRole; entryId: string }) => appointRole(eventId, role, entryId),
    onSuccess: refresh,
    onError: (err) => toast.pushFromError(err, "The appointment was not made"),
  });
  const unappoint = useMutation({
    mutationFn: (role: MeetingRole) => removeRole(eventId, role),
    onSuccess: refresh,
    onError: (err) => toast.pushFromError(err, "The appointment was not ended"),
  });
  if (meeting.isPending) return <p className="muted">Loading…</p>;
  if (!meeting.data) {
    return (
      <section className="card">
        <EmptyState title="The meeting could not be read." />
      </section>
    );
  }
  const m = meeting.data;
  return (
    <>
      <section className="card form-stack">
        <h3>Chair and secretary</h3>
        <p className="muted">
          Appointed by a host. The chair opens motions and approves the minutes; the secretary records them. Their roles come from
          the appointment alone.
        </p>
        <ul className="ev-hosts">
          {(["chair", "secretary"] as const).map((role) => {
            const holder = m[role];
            return (
              <li key={role}>
                <strong>{ROLE_LABEL[role]}:</strong> {holder ? <EntryName entryId={holder} faces={faces} /> : <span className="muted">Nobody</span>}
                {holder && (
                  <button type="button" className="ghost" aria-label={`End the ${role}'s appointment`} onClick={() => unappoint.mutate(role)}>
                    <UserMinus size={14} aria-hidden="true" />
                  </button>
                )}
              </li>
            );
          })}
        </ul>
        <RolePicker onPick={(role, entryId) => appoint.mutate({ role, entryId })} />
      </section>
      <AgendaCard eventId={eventId} agenda={m.agenda} onSaved={refresh} />
      <QuorumCard eventId={eventId} meeting={m} started={new Date(ev.when.start) <= new Date()} onSaved={refresh} />
      <MotionsCard eventId={eventId} motions={m.motions} agenda={m.agenda} onOpened={refresh} />
      <MinutesCard eventId={eventId} minutes={m.minutes} onSaved={refresh} />
      <ActionsCard eventId={eventId} />
    </>
  );
}

function RolePicker({ onPick }: { onPick: (role: MeetingRole, entryId: string) => void }) {
  const [role, setRole] = useState<MeetingRole>("chair");
  return (
    <div className="form-stack">
      <Field label="Appoint as">
        <select value={role} onChange={(e) => setRole(e.target.value as MeetingRole)}>
          <option value="chair">Chair</option>
          <option value="secretary">Secretary</option>
        </select>
      </Field>
      <MemberPicker label="Member" onPick={(id) => onPick(role, id)} />
    </div>
  );
}

function AgendaCard({ eventId, agenda, onSaved }: { eventId: string; agenda: AgendaDraft[]; onSaved: () => void }) {
  const toast = useToast();
  const [draft, setDraft] = useState<AgendaDraft[] | null>(null);
  const items = draft ?? agenda;
  const save = useMutation({
    mutationFn: () => updateAgenda(eventId, items.filter((i) => i.title.trim())),
    onSuccess: () => {
      setDraft(null);
      onSaved();
      toast.push("success", "The agenda is saved.");
    },
    onError: (err) => toast.pushFromError(err, "The agenda was not saved"),
  });
  const set = (i: number, patch: Partial<AgendaDraft>) => setDraft(items.map((it, j) => (j === i ? { ...it, ...patch } : it)));
  return (
    <section className="card form-stack">
      <h3>Agenda</h3>
      {items.length === 0 && <p className="muted">No items yet.</p>}
      <ol className="ev-agenda">
        {items.map((it, i) => (
          <li key={it.itemId ?? `new-${i}`}>
            <input aria-label={`Agenda item ${i + 1}`} value={it.title} maxLength={200} onChange={(e) => set(i, { title: e.target.value })} />
            <input
              aria-label={`Minutes for item ${i + 1}`}
              type="number"
              min={1}
              max={1440}
              placeholder="min"
              value={it.timeboxMinutes ?? ""}
              onChange={(e) => set(i, { timeboxMinutes: e.target.value ? Number(e.target.value) : undefined })}
            />
            <label className="inline">
              <input type="checkbox" checked={!!it.done} onChange={(e) => set(i, { done: e.target.checked })} /> Done
            </label>
            <button type="button" className="ghost" aria-label={`Remove item ${i + 1}`} onClick={() => setDraft(items.filter((_, j) => j !== i))}>
              <Trash2 size={14} aria-hidden="true" />
            </button>
          </li>
        ))}
      </ol>
      <div className="form-actions">
        <button type="button" className="secondary" onClick={() => setDraft([...items, { title: "" }])}>
          <Plus size={14} aria-hidden="true" /> Add an item
        </button>
        <button type="button" className="primary" disabled={!draft || save.isPending} onClick={() => save.mutate()}>
          Save agenda
        </button>
      </div>
    </section>
  );
}

function QuorumCard({
  eventId,
  meeting,
  started,
  onSaved,
}: {
  eventId: string;
  meeting: Awaited<ReturnType<typeof showMeeting>>;
  started: boolean;
  onSaved: () => void;
}) {
  const toast = useToast();
  const rule = meeting.quorumRule;
  const [of, setOf] = useState<"roster" | "role">(rule?.of ?? "roster");
  const [mode, setMode] = useState<"count" | "fraction">(rule?.fractionPercent ? "fraction" : "count");
  const [n, setN] = useState(String(rule?.count ?? rule?.fractionPercent ?? ""));
  const [role, setRole] = useState(rule?.role ?? "");
  const save = useMutation({
    mutationFn: (clear: boolean) =>
      setQuorum(
        eventId,
        clear
          ? null
          : {
              of,
              ...(of === "role" ? { role } : {}),
              ...(mode === "count" ? { count: Number(n) } : { fractionPercent: Number(n) }),
            },
      ),
    onSuccess: () => {
      onSaved();
      toast.push("success", "The quorum is set.");
    },
    onError: (err) => toast.pushFromError(err, "The quorum was not set"),
  });
  const q = meeting.quorum;
  return (
    <section className="card form-stack">
      <h3>Quorum</h3>
      {q ? (
        <p>
          {q.present} present of {q.required} required{typeof q.eligible === "number" ? ` (${q.eligible} eligible)` : ""} —{" "}
          {q.met ? <span className="chip chip-ok">Met</span> : <span className="chip chip-warn">Not met</span>}
        </p>
      ) : (
        <p className="muted">No quorum is set. Counted from check-ins whenever it is read.</p>
      )}
      {started ? (
        <p className="muted">The quorum is fixed once the meeting starts.</p>
      ) : (
        <>
          <div className="ev-filters">
            <Field label="Counted among">
              <select value={of} onChange={(e) => setOf(e.target.value as "roster" | "role")}>
                <option value="roster">Registrants going</option>
                <option value="role">Holders of a role</option>
              </select>
            </Field>
            {of === "role" && (
              <Field label="Role">
                <input value={role} onChange={(e) => setRole(e.target.value)} placeholder="board" />
              </Field>
            )}
            <Field label="Required">
              <select value={mode} onChange={(e) => setMode(e.target.value as "count" | "fraction")}>
                <option value="count">A number present</option>
                <option value="fraction">A percentage present</option>
              </select>
            </Field>
            <Field label={mode === "count" ? "Number" : "Percent"}>
              <input type="number" min={1} max={mode === "count" ? 100000 : 100} value={n} onChange={(e) => setN(e.target.value)} />
            </Field>
          </div>
          <div className="form-actions">
            {rule && (
              <button type="button" className="ghost" onClick={() => save.mutate(true)}>
                Clear
              </button>
            )}
            <button type="button" className="primary" disabled={!n || (of === "role" && !role) || save.isPending} onClick={() => save.mutate(false)}>
              Set quorum
            </button>
          </div>
        </>
      )}
    </section>
  );
}

function MotionsCard({
  eventId,
  motions,
  agenda,
  onOpened,
}: {
  eventId: string;
  motions: Awaited<ReturnType<typeof showMeeting>>["motions"];
  agenda: Awaited<ReturnType<typeof showMeeting>>["agenda"];
  onOpened: () => void;
}) {
  const toast = useToast();
  const boxes = useQuery({ queryKey: ["elections", "ballot-boxes"], queryFn: fetchTrustedBallotBoxes, retry: false });
  const [title, setTitle] = useState("");
  const [question, setQuestion] = useState("");
  const [box, setBox] = useState("");
  const [item, setItem] = useState("");
  const ballotBox = box || boxes.data?.[0]?.did || "";
  const open = useMutation({
    mutationFn: () =>
      openMotion({
        eventId,
        title: title.trim(),
        ...(item ? { agendaItemId: item } : {}),
        template: motionTemplate(ballotBox, question.trim() || title.trim(), TEXT_RELEASE_THRESHOLD_ADVISED),
      }),
    onSuccess: () => {
      setTitle("");
      setQuestion("");
      onOpened();
      toast.push("success", "The motion is open. Members present may vote until the meeting ends.");
    },
    onError: (err) => toast.pushFromError(err, "The motion was not opened"),
  });
  return (
    <section className="card form-stack">
      <h3>Motions</h3>
      <p className="muted">
        A motion opens an election whose voters are the members present when it opens. Only while the meeting runs and its quorum
        is met, by its chair or a host who also holds vtc.elections.manage.
      </p>
      {motions.length > 0 && (
        <ul className="ev-hosts">
          {motions.map((mo) => (
            <li key={mo.motionId}>
              <Link to={`/elections/${encodeURIComponent(mo.electionId)}`}>{mo.title}</Link>
              <span className="muted">
                {" "}
                · opened {new Date(mo.openedAt).toLocaleString()}
                {typeof mo.presentAtOpening === "number" ? ` · ${mo.presentAtOpening} present` : ""}
              </span>
            </li>
          ))}
        </ul>
      )}
      <Field label="Motion">
        <input value={title} maxLength={200} onChange={(e) => setTitle(e.target.value)} placeholder="Adopt the budget" />
      </Field>
      <Field label="Question" hint="Asked as yes, no or abstain. Defaults to the motion.">
        <input value={question} maxLength={1000} onChange={(e) => setQuestion(e.target.value)} />
      </Field>
      {agenda.length > 0 && (
        <Field label="Agenda item">
          <select value={item} onChange={(e) => setItem(e.target.value)}>
            <option value="">None</option>
            {agenda.map((a) => (
              <option key={a.itemId} value={a.itemId}>
                {a.title}
              </option>
            ))}
          </select>
        </Field>
      )}
      <Field label="Ballot box">
        {boxes.data && boxes.data.length > 0 ? (
          <select value={ballotBox} onChange={(e) => setBox(e.target.value)}>
            {boxes.data.map((b) => (
              <option key={b.did} value={b.did}>
                {b.operator} — {b.did}
              </option>
            ))}
          </select>
        ) : (
          <input className="mono" value={box} onChange={(e) => setBox(e.target.value)} placeholder="did:…" />
        )}
      </Field>
      <div className="form-actions">
        <button type="button" className="primary" disabled={!title.trim() || !ballotBox || open.isPending} onClick={() => open.mutate()}>
          Open motion
        </button>
      </div>
    </section>
  );
}

function MinutesCard({
  eventId,
  minutes,
  onSaved,
}: {
  eventId: string;
  minutes: Awaited<ReturnType<typeof showMeeting>>["minutes"];
  onSaved: () => void;
}) {
  const toast = useToast();
  const confirm = useConfirm();
  const [text, setText] = useState<string | null>(null);
  const approved = minutes?.state === "approved";
  const record = useMutation({
    mutationFn: () => recordMinutes(eventId, (text ?? "").trim()),
    onSuccess: () => {
      setText(null);
      onSaved();
      toast.push("success", "The minutes are recorded.");
    },
    onError: (err) => toast.pushFromError(err, "The minutes were not recorded"),
  });
  const approve = useMutation({
    mutationFn: () => approveMinutes(eventId),
    onSuccess: () => {
      onSaved();
      toast.push("success", "The minutes are approved. They can't be changed now.");
    },
    onError: (err) => toast.pushFromError(err, "The minutes were not approved"),
  });
  return (
    <section className="card form-stack">
      <h3>Minutes</h3>
      {minutes ? (
        <p className="muted">
          {approved ? `Approved ${new Date(minutes.approvedAt ?? minutes.recordedAt).toLocaleString()}` : `Draft, recorded ${new Date(minutes.recordedAt).toLocaleString()}`}
          {minutes.roomRecordId ? ` · in the meeting's room (${minutes.roomRecordId})` : ""}
        </p>
      ) : (
        <p className="muted">Recorded by the secretary or the chair; approved by the chair.</p>
      )}
      {approved ? (
        minutes?.text && <pre className="ev-minutes">{minutes.text}</pre>
      ) : (
        <>
          <Field label="Text">
            <textarea rows={8} value={text ?? minutes?.text ?? ""} maxLength={100000} onChange={(e) => setText(e.target.value)} />
          </Field>
          <div className="form-actions">
            <button type="button" className="secondary" disabled={text === null || !text.trim() || record.isPending} onClick={() => record.mutate()}>
              Record minutes
            </button>
            {minutes && (
              <button
                type="button"
                className="primary"
                disabled={approve.isPending}
                onClick={async () => {
                  const ok = await confirm({ title: "Approve the minutes?", message: "Approved minutes can't be changed.", confirmLabel: "Approve" });
                  if (ok) approve.mutate();
                }}
              >
                <Check size={14} aria-hidden="true" /> Approve
              </button>
            )}
          </div>
        </>
      )}
    </section>
  );
}

function ActionsCard({ eventId }: { eventId: string }) {
  const qc = useQueryClient();
  const toast = useToast();
  const faces = useEntryFaces();
  const key = [...MEETING_KEY, eventId, "actions"];
  const actions = useQuery({ queryKey: key, queryFn: () => listMeetingActions(eventId), retry: false });
  const [title, setTitle] = useState("");
  const [assignee, setAssignee] = useState("");
  const [due, setDue] = useState("");
  const refresh = () => void qc.invalidateQueries({ queryKey: key });
  const add = useMutation({
    mutationFn: () =>
      addAction({ eventId, title: title.trim(), assignee, ...(due ? { dueAt: new Date(due).toISOString().replace(/\.\d{3}Z$/, "Z") } : {}) }),
    onSuccess: () => {
      setTitle("");
      setAssignee("");
      setDue("");
      refresh();
    },
    onError: (err) => toast.pushFromError(err, "The action item was not added"),
  });
  const change = useMutation({
    mutationFn: ({ actionId, status }: { actionId: string; status: ActionStatus }) => updateAction({ actionId, status }),
    onSuccess: refresh,
    onError: (err) => toast.pushFromError(err, "The action item was not changed"),
  });
  const items = actions.data ?? [];
  return (
    <section className="card table-card">
      <h3>Action items</h3>
      <DataTable
        caption="Action items"
        columns={[
          { key: "title", label: "Item" },
          { key: "who", label: "Assignee" },
          { key: "due", label: "Due" },
          { key: "status", label: "Status" },
        ]}
      >
        {actions.isSuccess && items.length === 0 && (
          <tr>
            <td colSpan={4}>
              <EmptyState compact title="No action items" />
            </td>
          </tr>
        )}
        {items.map((a) => (
          <tr key={a.actionId}>
            <td>{a.title}</td>
            <td>
              <EntryName entryId={a.assignee} faces={faces} />
            </td>
            <td>{a.dueAt ? new Date(a.dueAt).toLocaleDateString() : "—"}</td>
            <td>
              <select
                aria-label={`Status of ${a.title}`}
                value={a.status}
                onChange={(e) => change.mutate({ actionId: a.actionId, status: e.target.value as ActionStatus })}
              >
                {(Object.keys(ACTION_STATUS_LABEL) as ActionStatus[]).map((s) => (
                  <option key={s} value={s}>
                    {ACTION_STATUS_LABEL[s]}
                  </option>
                ))}
              </select>
            </td>
          </tr>
        ))}
      </DataTable>
      <div className="form-stack">
        <Field label="New item">
          <input value={title} maxLength={200} onChange={(e) => setTitle(e.target.value)} />
        </Field>
        {assignee ? (
          <p>
            Assigned to <EntryName entryId={assignee} faces={faces} />{" "}
            <button type="button" className="ghost" onClick={() => setAssignee("")}>
              Change
            </button>
          </p>
        ) : (
          <MemberPicker label="Assignee" onPick={setAssignee} />
        )}
        <Field label="Due">
          <input type="date" value={due} onChange={(e) => setDue(e.target.value)} />
        </Field>
        <div className="form-actions">
          <button type="button" className="primary" disabled={!title.trim() || !assignee || add.isPending} onClick={() => add.mutate()}>
            <Plus size={14} aria-hidden="true" /> Add item
          </button>
        </div>
      </div>
    </section>
  );
}

// ─── attachments ──────────────────────────────────────────────────────────

export function AttachmentsTab({ ev }: { ev: CommunityEvent }) {
  const eventId = ev.eventId;
  const qc = useQueryClient();
  const toast = useToast();
  const confirm = useConfirm();
  const key = ["events", "attachments", eventId];
  const items = useQuery({ queryKey: key, queryFn: () => listAttachments(eventId), retry: false });
  const kinds: AttachmentKind[] = ev.roster === "visible" ? ["room", "board", "election", "material"] : ["optInRoom", "board", "election", "material"];
  const [kind, setKind] = useState<AttachmentKind>(kinds[0]!);
  const [ref, setRef] = useState("");
  const [admits, setAdmits] = useState<"going" | "goingAndMaybe">("going");
  const [disclosure, setDisclosure] = useState("");
  const [name, setName] = useState("");
  const [url, setUrl] = useState("");
  const refresh = () => void qc.invalidateQueries({ queryKey: key });
  const add = useMutation({
    mutationFn: () =>
      addAttachment({
        eventId,
        kind,
        ...(kind === "room" ? { roomId: ref.trim(), admits } : {}),
        ...(kind === "optInRoom" ? { roomId: ref.trim(), disclosure: disclosure.trim() } : {}),
        ...(kind === "board" ? { boardId: ref.trim() } : {}),
        ...(kind === "election" ? { electionId: ref.trim() } : {}),
        ...(kind === "material" ? { material: { name: name.trim(), ...(url.trim() ? { url: url.trim() } : {}) } } : {}),
      }),
    onSuccess: () => {
      setRef("");
      setName("");
      setUrl("");
      setDisclosure("");
      refresh();
    },
    onError: (err) => toast.pushFromError(err, "Nothing was attached"),
  });
  const remove = useMutation({
    mutationFn: (attachmentId: string) => removeAttachment(attachmentId),
    onSuccess: refresh,
    onError: (err) => toast.pushFromError(err, "The attachment was not removed"),
  });
  const list = items.data ?? [];
  const ready =
    kind === "material" ? !!name.trim() : kind === "optInRoom" ? !!ref.trim() && !!disclosure.trim() : !!ref.trim();
  return (
    <>
      <section className="card table-card">
        <DataTable caption="Attachments" columns={[{ key: "kind", label: "Kind" }, { key: "what", label: "What" }, { key: "act", label: "" }]}>
          {items.isSuccess && list.length === 0 && (
            <tr>
              <td colSpan={3}>
                <EmptyState compact title="Nothing is attached" />
              </td>
            </tr>
          )}
          {list.map((a) => (
            <tr key={a.attachmentId}>
              <td>{ATTACHMENT_KIND_LABEL[a.kind]}</td>
              <td>
                {a.kind === "material" ? (
                  a.material?.url ? (
                    <a href={a.material.url} target="_blank" rel="noreferrer noopener">
                      {a.material.name}
                    </a>
                  ) : (
                    a.material?.name
                  )
                ) : a.kind === "election" && a.electionId ? (
                  <Link to={`/elections/${encodeURIComponent(a.electionId)}`}>{a.electionId}</Link>
                ) : (
                  <span className="mono">{a.roomId ?? a.boardId}</span>
                )}
                {a.kind === "room" && <span className="muted"> · admits {a.admits === "goingAndMaybe" ? "going and maybe" : "going"}</span>}
                {a.kind === "optInRoom" && <span className="muted"> · registrants enter it themselves; who entered is never shown</span>}
              </td>
              <td>
                <button
                  type="button"
                  className="ghost"
                  aria-label={`Remove ${ATTACHMENT_KIND_LABEL[a.kind]}`}
                  onClick={async () => {
                    const ok = await confirm({
                      title: "Remove this attachment?",
                      message: a.kind === "room" || a.kind === "optInRoom" ? "Admissions it gave are removed where nothing else covers them." : "It is no longer listed with the event.",
                      confirmLabel: "Remove",
                      destructive: true,
                    });
                    if (ok) remove.mutate(a.attachmentId);
                  }}
                >
                  <Trash2 size={14} aria-hidden="true" />
                </button>
              </td>
            </tr>
          ))}
        </DataTable>
      </section>
      <section className="card form-stack">
        <h3>Attach</h3>
        <p className="muted">
          {ev.roster === "visible"
            ? "A room admits the event's registrants; a hidden roster takes an opt-in room instead."
            : "A hidden roster takes an opt-in room: registrants going enter it themselves, after reading what entering discloses."}
        </p>
        <Field label="Kind">
          <select value={kind} onChange={(e) => setKind(e.target.value as AttachmentKind)}>
            {kinds.map((k) => (
              <option key={k} value={k}>
                {ATTACHMENT_KIND_LABEL[k]}
              </option>
            ))}
          </select>
        </Field>
        {kind === "material" ? (
          <>
            <Field label="Name">
              <input value={name} maxLength={200} onChange={(e) => setName(e.target.value)} />
            </Field>
            <Field label="Link" hint="Shown to hosts and registrants going only.">
              <input type="url" value={url} onChange={(e) => setUrl(e.target.value)} placeholder="https://…" />
            </Field>
          </>
        ) : (
          <Field label={kind === "board" ? "Board" : kind === "election" ? "Election" : "Room DID"}>
            <input className="mono" value={ref} onChange={(e) => setRef(e.target.value)} placeholder={kind === "board" ? "brd_…" : kind === "election" ? "election id" : "did:…"} />
          </Field>
        )}
        {kind === "room" && (
          <Field label="Admits">
            <select value={admits} onChange={(e) => setAdmits(e.target.value as "going" | "goingAndMaybe")}>
              <option value="going">Registrants going</option>
              <option value="goingAndMaybe">Going and maybe</option>
            </select>
          </Field>
        )}
        {kind === "optInRoom" && (
          <Field label="What entering discloses" hint="Shown before a registrant enters; they enter against exactly this text.">
            <textarea rows={3} value={disclosure} maxLength={2000} onChange={(e) => setDisclosure(e.target.value)} />
          </Field>
        )}
        <div className="form-actions">
          <button type="button" className="primary" disabled={!ready || add.isPending} onClick={() => add.mutate()}>
            <Plus size={14} aria-hidden="true" /> Attach
          </button>
        </div>
      </section>
    </>
  );
}

// ─── the public page ─────────────────────────────────────────────────────

export function PublicPageCard({ ev }: { ev: CommunityEvent }) {
  const toast = useToast();
  const eligible =
    (ev.status === "published" || ev.status === "cancelled") && ev.listed !== false && ev.audience.scope === "members" && !ev.audience.rule;
  const set = useMutation({
    mutationFn: (isPublic: boolean) => setEventPublic(ev.eventId, isPublic),
    onSuccess: (r) => toast.push("success", r.public ? "It is on the community's public pages." : "It is off the public pages."),
    onError: (err) => toast.pushFromError(err, "The public page was not changed"),
  });
  if (ev.audience.scope === "parties") return null;
  return (
    <section className="card form-stack">
      <h3>
        <Globe size={14} aria-hidden="true" /> Public page
      </h3>
      <p className="muted">
        The community's public calendar (iCalendar and schema.org) shows a listed event open to every member: its title, time and
        description — never where it happens, who hosts it, who registered or how many.
      </p>
      {!eligible && <p className="muted">This event can't be public: it must be published, listed and open to every member with no rule.</p>}
      <div className="form-actions">
        <button type="button" className="secondary" disabled={!eligible || set.isPending} onClick={() => set.mutate(true)}>
          Show it publicly
        </button>
        <button type="button" className="ghost" disabled={set.isPending} onClick={() => set.mutate(false)}>
          Take it off
        </button>
      </div>
    </section>
  );
}

// ─── scheduling polls ────────────────────────────────────────────────────

interface SlotDraft {
  start: string;
  minutes: string;
}

export function PollsPage() {
  const navigate = useNavigate();
  const toast = useToast();
  const calendars = useQuery({ queryKey: ["events", "calendars"], queryFn: () => listCalendars(false), retry: false });
  const zones = useMemo(() => timeZones(), []);
  const [calendarId, setCalendarId] = useState("");
  const [title, setTitle] = useState("");
  const [description, setDescription] = useState("");
  const [kind, setKind] = useState<"event" | "meeting">("meeting");
  const [voters, setVoters] = useState<"visible" | "hostsOnly" | "hidden">("hostsOnly");
  const [zone, setZone] = useState(zones[0]!);
  const [slots, setSlots] = useState<SlotDraft[]>([{ start: "", minutes: "60" }]);
  const [lookup, setLookup] = useState("");
  const cal = calendarId || calendars.data?.[0]?.calendarId || "";
  const create = useMutation({
    mutationFn: () =>
      createPoll({
        calendarId: cal,
        title: title.trim(),
        ...(description.trim() ? { description: description.trim() } : {}),
        kind,
        voters,
        slots: slots
          .filter((s) => s.start)
          .map((s, i) => ({ slotId: `s${i + 1}`, when: { start: `${s.start}:00`, timeZone: zone, duration: durationOf(Number(s.minutes) || 60) } })),
      }),
    onSuccess: (poll) => {
      rememberPoll(poll.pollId);
      navigate(encodeURIComponent(poll.pollId));
    },
    onError: (err) => toast.pushFromError(err, "The poll was not made"),
  });
  const remembered = rememberedPolls();
  return (
    <>
      <PageHeader title="Scheduling polls" trail={[{ label: "Events", to: ".." }, { label: "Polls" }]} lead="Ask the audience which times work, then make the event from the winner." />
      <section className="card form-stack">
        <h3>Open a poll</h3>
        <Field label="Find a poll">
          <div className="ev-filters">
            <input className="mono" value={lookup} onChange={(e) => setLookup(e.target.value)} placeholder="pol_…" />
            <button type="button" className="secondary" disabled={!/^pol_[A-Za-z0-9_-]{16,64}$/.test(lookup.trim())} onClick={() => navigate(encodeURIComponent(lookup.trim()))}>
              Open
            </button>
          </div>
        </Field>
        {remembered.length > 0 && (
          <ul className="ev-hosts">
            {remembered.map((id) => (
              <li key={id}>
                <Link to={encodeURIComponent(id)} className="mono">
                  {id}
                </Link>
              </li>
            ))}
          </ul>
        )}
      </section>
      <section className="card form-stack">
        <h3>New poll</h3>
        <Field label="Calendar">
          <select value={cal} onChange={(e) => setCalendarId(e.target.value)}>
            {(calendars.data ?? []).map((c) => (
              <option key={c.calendarId} value={c.calendarId}>
                {c.name}
              </option>
            ))}
          </select>
        </Field>
        <Field label="Title">
          <input value={title} maxLength={200} onChange={(e) => setTitle(e.target.value)} />
        </Field>
        <Field label="Description">
          <textarea rows={3} value={description} maxLength={5000} onChange={(e) => setDescription(e.target.value)} />
        </Field>
        <div className="ev-filters">
          <Field label="Becomes">
            <select value={kind} onChange={(e) => setKind(e.target.value as "event" | "meeting")}>
              <option value="meeting">A meeting</option>
              <option value="event">An event</option>
            </select>
          </Field>
          <Field label="Who sees answers" hint="Fixed when the poll is made.">
            <select value={voters} onChange={(e) => setVoters(e.target.value as typeof voters)}>
              <option value="hostsOnly">You and the calendar's runners</option>
              <option value="visible">Everyone who may answer</option>
              <option value="hidden">Nobody: counts only</option>
            </select>
          </Field>
          <Field label="Time zone">
            <select value={zone} onChange={(e) => setZone(e.target.value)}>
              {zones.map((z) => (
                <option key={z} value={z}>
                  {z}
                </option>
              ))}
            </select>
          </Field>
        </div>
        <h4>Times</h4>
        {slots.map((s, i) => (
          <div key={i} className="ev-filters">
            <Field label={`Option ${i + 1}`}>
              <input type="datetime-local" value={s.start} onChange={(e) => setSlots(slots.map((x, j) => (j === i ? { ...x, start: e.target.value } : x)))} />
            </Field>
            <Field label="Minutes">
              <input type="number" min={5} max={1440} value={s.minutes} onChange={(e) => setSlots(slots.map((x, j) => (j === i ? { ...x, minutes: e.target.value } : x)))} />
            </Field>
            <button type="button" className="ghost" aria-label={`Remove option ${i + 1}`} disabled={slots.length === 1} onClick={() => setSlots(slots.filter((_, j) => j !== i))}>
              <Trash2 size={14} aria-hidden="true" />
            </button>
          </div>
        ))}
        <div className="form-actions">
          <button type="button" className="secondary" disabled={slots.length >= 20} onClick={() => setSlots([...slots, { start: "", minutes: slots.at(-1)?.minutes ?? "60" }])}>
            <Plus size={14} aria-hidden="true" /> Add a time
          </button>
          <button type="button" className="primary" disabled={!cal || !title.trim() || !slots.some((s) => s.start) || create.isPending} onClick={() => create.mutate()}>
            Make poll
          </button>
        </div>
      </section>
    </>
  );
}

const CHOICE_LABEL = { yes: "Yes", ifNeedBe: "If need be", no: "No" } as const;

export function PollPage() {
  const { pollId: raw = "" } = useParams();
  const pollId = decodeURIComponent(raw);
  const qc = useQueryClient();
  const toast = useToast();
  const confirm = useConfirm();
  const faces = useEntryFaces();
  const key = ["events", "polls", pollId];
  const shown = useQuery({ queryKey: key, queryFn: () => showPoll(pollId), retry: false });
  const [chosen, setChosen] = useState("");
  const [makeEvent, setMakeEvent] = useState(true);
  const close = useMutation({
    mutationFn: () => closePoll(pollId, chosen || undefined, makeEvent),
    onSuccess: () => {
      void qc.invalidateQueries({ queryKey: key });
      toast.push("success", chosen && makeEvent ? "Closed. The event is a draft in its calendar." : "Closed.");
    },
    onError: (err) => toast.pushFromError(err, "The poll was not closed"),
  });
  const portalLink = `${window.location.origin}/members/#/events/polls/${encodeURIComponent(pollId)}`;
  if (shown.isPending) return <p className="muted">Loading…</p>;
  if (!shown.data) {
    return (
      <>
        <PageHeader title="Poll" trail={[{ label: "Events", to: "../.." }, { label: "Polls", to: ".." }, { label: "Poll" }]} />
        <EmptyState title="There is no poll you may see with this identifier." />
      </>
    );
  }
  const { poll, tallies } = shown.data;
  const tally = new Map(tallies.map((t) => [t.slotId, t]));
  return (
    <>
      <PageHeader
        title={poll.title}
        trail={[{ label: "Events", to: "../.." }, { label: "Polls", to: ".." }, { label: poll.title }]}
        actions={poll.state === "open" ? <span className="chip chip-ok">Open</span> : <span className="chip">Closed</span>}
      />
      <section className="card form-stack">
        {poll.description && <p>{poll.description}</p>}
        <p className="muted">
          Answers are seen by {poll.voters === "visible" ? "everyone who may answer" : poll.voters === "hostsOnly" ? "the poll's runners" : "nobody — counts only"}.{" "}
          Members answer in the portal:{" "}
          <button type="button" className="ghost" onClick={() => void navigator.clipboard?.writeText(portalLink)}>
            <Copy size={14} aria-hidden="true" /> Copy link
          </button>
        </p>
        {poll.eventId && (
          <p>
            Made into <Link to={`../../${encodeURIComponent(poll.eventId)}`}>its event</Link>.
          </p>
        )}
      </section>
      <section className="card table-card">
        <DataTable
          caption="Times"
          columns={[
            { key: "when", label: "Time" },
            { key: "yes", label: "Yes" },
            { key: "maybe", label: "If need be" },
            { key: "no", label: "No" },
            { key: "who", label: "Who" },
          ]}
        >
          {poll.slots.map((s) => {
            const t = tally.get(s.slotId);
            return (
              <tr key={s.slotId}>
                <td>
                  {poll.state === "open" ? (
                    <label className="inline">
                      <input type="radio" name="chosen" checked={chosen === s.slotId} onChange={() => setChosen(s.slotId)} /> {formatWhen(s.when)}
                    </label>
                  ) : (
                    <>
                      {formatWhen(s.when)} {poll.chosenSlotId === s.slotId && <span className="chip chip-ok">Chosen</span>}
                    </>
                  )}
                </td>
                <td>{t?.yes ?? 0}</td>
                <td>{t?.ifNeedBe ?? 0}</td>
                <td>{t?.no ?? 0}</td>
                <td className="muted">
                  {t?.voters
                    ? Object.entries(t.voters)
                        .map(([who, c]) => `${faceLabel(faces.get(who)) || who}: ${CHOICE_LABEL[c as keyof typeof CHOICE_LABEL] ?? c}`)
                        .join("; ")
                    : "—"}
                </td>
              </tr>
            );
          })}
        </DataTable>
      </section>
      {poll.state === "open" && (
        <section className="card form-stack">
          <h3>Close the poll</h3>
          <label className="inline">
            <input type="checkbox" checked={makeEvent} disabled={!chosen} onChange={(e) => setMakeEvent(e.target.checked)} /> Make a draft {poll.kind ?? "event"} at the chosen
            time
          </label>
          <div className="form-actions">
            <button
              type="button"
              className="primary"
              disabled={close.isPending}
              onClick={async () => {
                const ok = await confirm({ title: "Close the poll?", message: "Members can't answer once it closes.", confirmLabel: "Close" });
                if (ok) close.mutate();
              }}
            >
              Close poll
            </button>
          </div>
        </section>
      )}
    </>
  );
}

// ─── booking pages ───────────────────────────────────────────────────────

function blankType(): MeetingType {
  return {
    meetingTypeId: "call",
    title: "A call",
    lengthMinutes: 30,
    minimumNoticeMinutes: 1440,
    tiers: [{ tier: "members" }],
  };
}

function blankPage(zone: string): BookingPageDraft {
  return {
    title: "",
    availability: {
      timeZone: zone,
      weekly: [
        { day: "tuesday", startTime: "13:00", endTime: "17:00" },
        { day: "thursday", startTime: "13:00", endTime: "17:00" },
      ],
    },
    meetingTypes: [blankType()],
  };
}

function draftOfPage(p: BookingPage): BookingPageDraft {
  return {
    title: p.title,
    ...(p.description ? { description: p.description } : {}),
    availability: p.availability,
    meetingTypes: p.meetingTypes,
  };
}

/** The signer's own directory entry, for telling the pages they keep from those they host. */
function useMyEntry() {
  return useQuery({ queryKey: [...BOOKING_KEY, "me"], queryFn: myEntryId, retry: false, staleTime: 300_000 });
}

const STANDING_LABEL: Record<PageStanding, string> = {
  owner: "Yours",
  host: "You host it",
  invited: "Invited to host",
};

/** A team page's mode and how many hosts have accepted, or "Just you". */
function teamSummary(p: BookingPage): string {
  if (!p.team) return "Just you";
  const accepted = p.team.hosts.filter((h) => h.state === "accepted").length;
  return `${MODE_LABEL[p.team.mode]}, ${accepted + 1} host${accepted === 0 ? "" : "s"}`;
}

export function BookingPagesPage() {
  const pages = useQuery({ queryKey: [...BOOKING_KEY, "mine"], queryFn: listMyPages, retry: false });
  const me = useMyEntry();
  const items = pages.data ?? [];
  // Where the community answers no card, every page reads as the operator's own, as before team
  // pages: the community still refuses whatever the signer may not do.
  const standing = (p: BookingPage): PageStanding => standingOn(p, me.data) ?? "owner";
  const invitations = items.filter((p) => standing(p) === "invited");
  const listed = items.filter((p) => standing(p) !== "invited");
  return (
    <>
      <PageHeader
        title="My booking pages"
        trail={[{ label: "Events", to: ".." }, { label: "Booking pages" }]}
        lead="Let people book time with you: members straight in, partners once they prove it, guests through your link."
        actions={
          <Link to="new" className="button primary">
            <Plus size={14} aria-hidden="true" /> New page
          </Link>
        }
      />
      {invitations.length > 0 && <HostingInvitations pages={invitations} />}
      <section className="card table-card">
        <DataTable
          caption="Booking pages"
          columns={[
            { key: "title", label: "Page" },
            { key: "standing", label: "Yours" },
            { key: "team", label: "Hosts" },
            { key: "types", label: "Meetings" },
            { key: "busy", label: "Busy time" },
          ]}
        >
          {pages.isSuccess && listed.length === 0 && (
            <tr>
              <td colSpan={5}>
                <EmptyState compact title="You keep or host no booking pages" />
              </td>
            </tr>
          )}
          {listed.map((p) => (
            <tr key={p.pageId}>
              <td>
                <Link to={encodeURIComponent(p.pageId)}>{p.title}</Link>
              </td>
              <td>{STANDING_LABEL[standing(p)]}</td>
              <td>{teamSummary(p)}</td>
              <td>{p.meetingTypes.map((t) => `${t.title} (${t.lengthMinutes} min)`).join(", ")}</td>
              <td className="muted">{p.busySuppliedAt ? `Supplied ${new Date(p.busySuppliedAt).toLocaleString()}` : "Not supplied"}</td>
            </tr>
          ))}
        </DataTable>
      </section>
    </>
  );
}

/** Team pages the operator is invited to host (VTI-BKG-061): accepted only by their own signed
 *  request, which this console's key is; declining is leaving (VTI-BKG-066). */
function HostingInvitations({ pages }: { pages: BookingPage[] }) {
  const qc = useQueryClient();
  const toast = useToast();
  const faces = useEntryFaces();
  const accept = useMutation({
    mutationFn: acceptHosting,
    onSuccess: () => {
      void qc.invalidateQueries({ queryKey: BOOKING_KEY });
      toast.push("success", "You host this page now. Bookings can be made with you from here on.");
    },
    onError: (err) => toast.pushFromError(err, "The invitation was not accepted"),
  });
  const decline = useMutation({
    mutationFn: leaveHosting,
    onSuccess: () => {
      void qc.invalidateQueries({ queryKey: BOOKING_KEY });
      toast.push("success", "Declined.");
    },
    onError: (err) => toast.pushFromError(err, "The invitation was not declined"),
  });
  return (
    <section className="card" aria-labelledby="hosting-invitations">
      <h3 id="hosting-invitations">Invitations to host</h3>
      <p className="muted">
        Until you accept, nobody is offered a slot with you, nobody books you, and the page does not ask your agent for your busy
        time.
      </p>
      <ul className="ev-hosts">
        {pages.map((p) => (
          <li key={p.pageId}>
            <span>
              <Link to={encodeURIComponent(p.pageId)}>{p.title}</Link> — <EntryName entryId={p.host} faces={faces} />
              {p.team ? `, ${MODE_LABEL[p.team.mode].toLowerCase()}` : ""}
            </span>
            <span className="form-actions">
              <button type="button" className="primary" disabled={accept.isPending} onClick={() => accept.mutate(p.pageId)}>
                <Check size={14} aria-hidden="true" /> Accept
              </button>
              <button type="button" className="secondary" disabled={decline.isPending} onClick={() => decline.mutate(p.pageId)}>
                Decline
              </button>
            </span>
          </li>
        ))}
      </ul>
    </section>
  );
}

/** A team page's hosts as its hosts see them: each host, accepted or invited (VTI-BKG-060). */
function TeamHosts({
  page,
  me,
  pendingRemove = [],
  onRemove,
}: {
  page: BookingPage;
  me: string | null | undefined;
  pendingRemove?: string[];
  onRemove?: (entryId: string) => void;
}) {
  const faces = useEntryFaces();
  if (!page.team) return null;
  return (
    <DataTable
      caption="Hosts"
      columns={[
        { key: "host", label: "Host" },
        { key: "state", label: "State" },
        { key: "busy", label: "Busy time" },
        { key: "act", label: "" },
      ]}
    >
      <tr>
        <td>
          <EntryName entryId={page.host} faces={faces} /> {page.host === me && <span className="muted">(you)</span>}
        </td>
        <td>Owner</td>
        <td className="muted">{page.busySuppliedAt ? `Supplied ${new Date(page.busySuppliedAt).toLocaleString()}` : "Not supplied"}</td>
        <td />
      </tr>
      {page.team.hosts.map((h) => (
        <tr key={h.entryId}>
          <td>
            <EntryName entryId={h.entryId} faces={faces} /> {h.entryId === me && <span className="muted">(you)</span>}
          </td>
          <td>{h.state === "accepted" ? `Accepted${h.acceptedAt ? ` ${new Date(h.acceptedAt).toLocaleDateString()}` : ""}` : "Invited"}</td>
          <td className="muted">{h.busySuppliedAt ? `Supplied ${new Date(h.busySuppliedAt).toLocaleString()}` : "Not supplied"}</td>
          <td>
            {onRemove &&
              (pendingRemove.includes(h.entryId) ? (
                <span className="muted">Removed when you save</span>
              ) : (
                <button
                  type="button"
                  className="ghost"
                  aria-label={`Remove host ${faceLabel(faces.get(h.entryId))}`}
                  onClick={() => onRemove(h.entryId)}
                >
                  <UserMinus size={14} aria-hidden="true" />
                </button>
              ))}
          </td>
        </tr>
      ))}
    </DataTable>
  );
}

/** A team page the operator hosts or is invited to host but does not own: read only, with
 *  accepting and leaving (VTI-BKG-061, 066). Only the owner changes the page (VTI-BKG-062). */
function HostedPage({ page, standing, me }: { page: BookingPage; standing: "host" | "invited"; me: string | null | undefined }) {
  const qc = useQueryClient();
  const toast = useToast();
  const confirm = useConfirm();
  const navigate = useNavigate();
  const faces = useEntryFaces();
  const accept = useMutation({
    mutationFn: () => acceptHosting(page.pageId),
    onSuccess: () => {
      void qc.invalidateQueries({ queryKey: BOOKING_KEY });
      toast.push("success", "You host this page now.");
    },
    onError: (err) => toast.pushFromError(err, "The invitation was not accepted"),
  });
  const leave = useMutation({
    mutationFn: () => leaveHosting(page.pageId),
    onSuccess: (r) => {
      void qc.invalidateQueries({ queryKey: BOOKING_KEY });
      const moved = [
        r.bookingsReassigned ? `${r.bookingsReassigned} booking(s) moved to another host` : "",
        r.bookingsCancelled ? `${r.bookingsCancelled} cancelled` : "",
      ].filter(Boolean);
      toast.push("success", moved.length ? `You no longer host this page: ${moved.join(", ")}.` : "You no longer host this page.");
      navigate("..");
    },
    onError: (err) => toast.pushFromError(err, "You still host this page"),
  });
  return (
    <>
      <PageHeader
        title={page.title}
        trail={[{ label: "Events", to: "../.." }, { label: "Booking pages", to: ".." }, { label: page.title }]}
        lead={
          standing === "invited"
            ? "You are invited to host this page. Until you accept, nobody is offered a slot with you."
            : "You host this page with its owner. Only the owner changes it."
        }
        actions={
          standing === "invited" ? (
            <>
              <button type="button" className="primary" disabled={accept.isPending} onClick={() => accept.mutate()}>
                <Check size={14} aria-hidden="true" /> Accept
              </button>
              <button type="button" className="secondary" disabled={leave.isPending} onClick={() => leave.mutate()}>
                Decline
              </button>
            </>
          ) : (
            <button
              type="button"
              className="secondary"
              disabled={leave.isPending}
              onClick={async () => {
                const ok = await confirm({
                  title: "Stop hosting this page?",
                  message:
                    page.team?.mode === "collective"
                      ? "You are taken off its bookings that have not started."
                      : "Its bookings with you that have not started move to another host who is free, or are cancelled.",
                  confirmLabel: "Stop hosting",
                  destructive: true,
                });
                if (ok) leave.mutate();
              }}
            >
              <UserMinus size={14} aria-hidden="true" /> Stop hosting
            </button>
          )
        }
      />
      <section className="card ev-summary">
        <span>
          Owner: <EntryName entryId={page.host} faces={faces} />
        </span>
        {page.team && (
          <span>
            {MODE_LABEL[page.team.mode]}: {MODE_DETAIL[page.team.mode]}
          </span>
        )}
        <span>{page.meetingTypes.map((t) => `${t.title} (${t.lengthMinutes} min)`).join(", ")}</span>
      </section>
      <section className="card table-card">
        <TeamHosts page={page} me={me} />
      </section>
      {standing === "host" && <HostBookings pageId={page.pageId} />}
    </>
  );
}

export function BookingPageEditor() {
  const { pageId: raw = "new" } = useParams();
  const pageId = raw === "new" ? null : decodeURIComponent(raw);
  const navigate = useNavigate();
  const qc = useQueryClient();
  const toast = useToast();
  const confirm = useConfirm();
  const zones = useMemo(() => timeZones(), []);
  const shown = useQuery({ queryKey: [...BOOKING_KEY, "page", pageId], queryFn: () => showPage(pageId!), enabled: !!pageId, retry: false });
  const me = useMyEntry();
  const [draft, setDraft] = useState<BookingPageDraft | null>(null);
  // A team page (VTI-BKG-060): its mode, chosen once at creation, and the members invited to host
  // with the owner; on a saved page, the invitations and removals waiting for "Save page".
  const [teamOn, setTeamOn] = useState(false);
  const [mode, setMode] = useState<TeamMode>("roundRobin");
  const [invite, setInvite] = useState<string[]>([]);
  const [removeHosts, setRemoveHosts] = useState<string[]>([]);
  const page = shown.data;
  const d = draft ?? (page ? draftOfPage(page) : blankPage(zones[0]!));
  const set = (patch: Partial<BookingPageDraft>) => setDraft({ ...d, ...patch });
  const teamChanged = invite.length > 0 || removeHosts.length > 0;
  const save = useMutation({
    mutationFn: () =>
      pageId
        ? updatePage({
            pageId,
            ...(draft ? d : {}),
            ...(invite.length ? { invite } : {}),
            ...(removeHosts.length ? { removeHosts } : {}),
          })
        : createPage({ ...d, ...(teamOn ? { team: { mode, invite } } : {}) }),
    onSuccess: (p) => {
      setDraft(null);
      setInvite([]);
      setRemoveHosts([]);
      void qc.invalidateQueries({ queryKey: BOOKING_KEY });
      toast.push("success", "The page is saved.");
      if (!pageId) navigate(`../${encodeURIComponent(p.pageId)}`);
    },
    onError: (err) => toast.pushFromError(err, "The page was not saved"),
  });
  const remove = useMutation({
    mutationFn: () => deletePage(pageId!),
    onSuccess: (r) => {
      void qc.invalidateQueries({ queryKey: BOOKING_KEY });
      toast.push("success", r.bookingsCancelled ? `Deleted. ${r.bookingsCancelled} booking(s) cancelled.` : "Deleted.");
      navigate("..");
    },
    onError: (err) => toast.pushFromError(err, "The page was not deleted"),
  });
  if (pageId && shown.isPending) return <p className="muted">Loading…</p>;
  if (pageId && !page) {
    return (
      <>
        <PageHeader title="Booking page" trail={[{ label: "Events", to: "../.." }, { label: "Booking pages", to: ".." }, { label: "Page" }]} />
        <EmptyState title="There is no booking page of yours with this identifier." />
      </>
    );
  }
  const standing = page ? standingOn(page, me.data) : null;
  if (page && (standing === "host" || standing === "invited")) return <HostedPage page={page} standing={standing} me={me.data} />;
  const setWindow = (i: number, patch: Partial<WeeklyWindow>) =>
    set({ availability: { ...d.availability, weekly: d.availability.weekly.map((w, j) => (j === i ? { ...w, ...patch } : w)) } });
  const setType = (i: number, patch: Partial<MeetingType>) => set({ meetingTypes: d.meetingTypes.map((t, j) => (j === i ? { ...t, ...patch } : t)) });
  const ready = d.title.trim() && d.availability.weekly.length > 0 && d.meetingTypes.length > 0 && d.meetingTypes.every((t) => t.title.trim() && t.tiers.length > 0);
  return (
    <>
      <PageHeader
        title={page?.title ?? "New booking page"}
        trail={[{ label: "Events", to: pageId ? "../.." : "../.." }, { label: "Booking pages", to: ".." }, { label: page?.title ?? "New" }]}
        actions={
          pageId && (
            <button
              type="button"
              className="secondary"
              onClick={async () => {
                const ok = await confirm({ title: "Delete this page?", message: "Every booking on it that has not started is cancelled.", confirmLabel: "Delete", destructive: true });
                if (ok) remove.mutate();
              }}
            >
              <Trash2 size={14} aria-hidden="true" /> Delete page
            </button>
          )
        }
      />
      {page && (
        <section className="card ev-summary">
          {page.link ? (
            <span>
              Guest link: <span className="mono">{page.link}</span>{" "}
              <button type="button" className="ghost" aria-label="Copy the guest link" onClick={() => void navigator.clipboard?.writeText(page.link!)}>
                <Copy size={14} aria-hidden="true" />
              </button>
            </span>
          ) : (
            <span className="muted">No guest link: no meeting is offered to guests.</span>
          )}
          <span>{page.busySuppliedAt ? `Busy time supplied by your agent ${new Date(page.busySuppliedAt).toLocaleString()}` : "Your agent has supplied no busy time"}</span>
        </section>
      )}
      <section className="card form-stack">
        <Field label="Title">
          <input value={d.title} maxLength={200} onChange={(e) => set({ title: e.target.value })} placeholder="Book a call with me" />
        </Field>
        <Field label="Description">
          <textarea rows={3} value={d.description ?? ""} maxLength={5000} onChange={(e) => set({ description: e.target.value || undefined })} />
        </Field>
        <Field label="Time zone">
          <select value={d.availability.timeZone} onChange={(e) => set({ availability: { ...d.availability, timeZone: e.target.value } })}>
            {zones.map((z) => (
              <option key={z} value={z}>
                {z}
              </option>
            ))}
          </select>
        </Field>
        <h4>Weekly availability</h4>
        {d.availability.weekly.map((w, i) => (
          <div key={i} className="ev-filters">
            <Field label={`Window ${i + 1}`}>
              <select value={w.day} onChange={(e) => setWindow(i, { day: e.target.value as WeeklyWindow["day"] })}>
                {WEEKDAYS.map((day) => (
                  <option key={day} value={day}>
                    {day[0]!.toUpperCase() + day.slice(1)}
                  </option>
                ))}
              </select>
            </Field>
            <Field label="From">
              <input type="time" value={w.startTime} onChange={(e) => setWindow(i, { startTime: e.target.value })} />
            </Field>
            <Field label="To">
              <input type="time" value={w.endTime} onChange={(e) => setWindow(i, { endTime: e.target.value })} />
            </Field>
            <button
              type="button"
              className="ghost"
              aria-label={`Remove window ${i + 1}`}
              onClick={() => set({ availability: { ...d.availability, weekly: d.availability.weekly.filter((_, j) => j !== i) } })}
            >
              <Trash2 size={14} aria-hidden="true" />
            </button>
          </div>
        ))}
        <div className="form-actions">
          <button
            type="button"
            className="secondary"
            onClick={() => set({ availability: { ...d.availability, weekly: [...d.availability.weekly, { day: "monday", startTime: "09:00", endTime: "12:00" }] } })}
          >
            <Plus size={14} aria-hidden="true" /> Add a window
          </button>
        </div>
      </section>
      <TeamSection
        page={page}
        me={me.data}
        teamOn={teamOn}
        setTeamOn={setTeamOn}
        mode={mode}
        setMode={setMode}
        invite={invite}
        setInvite={setInvite}
        removeHosts={removeHosts}
        setRemoveHosts={setRemoveHosts}
      />
      {d.meetingTypes.map((t, i) => (
        <MeetingTypeCard
          key={i}
          index={i}
          type={t}
          onChange={(patch) => setType(i, patch)}
          onRemove={d.meetingTypes.length > 1 ? () => set({ meetingTypes: d.meetingTypes.filter((_, j) => j !== i) }) : undefined}
        />
      ))}
      <section className="card form-actions">
        <button
          type="button"
          className="secondary"
          onClick={() => set({ meetingTypes: [...d.meetingTypes, { ...blankType(), meetingTypeId: `meeting-${d.meetingTypes.length + 1}` }] })}
        >
          <Plus size={14} aria-hidden="true" /> Add a meeting type
        </button>
        <button type="button" className="primary" disabled={!ready || (!draft && !teamChanged && !!pageId) || (!pageId && teamOn && invite.length === 0) || save.isPending} onClick={() => save.mutate()}>
          {pageId ? "Save page" : "Create page"}
        </button>
      </section>
      {pageId && <HostBookings pageId={pageId} />}
    </>
  );
}

/** At most this many hosts besides the owner (VTI-BKG-060). */
const MAX_TEAM_HOSTS = 7;

/** The team half of the page editor (VTI-BKG-060 – 062). A new page chooses whether it is a team
 *  page and its mode, fixed from then on, and invites hosts; a saved team page's owner invites more
 *  and removes hosts. A page made for one host stays one: a mode cannot be added later. */
function TeamSection({
  page,
  me,
  teamOn,
  setTeamOn,
  mode,
  setMode,
  invite,
  setInvite,
  removeHosts,
  setRemoveHosts,
}: {
  page: BookingPage | undefined;
  me: string | null | undefined;
  teamOn: boolean;
  setTeamOn: (on: boolean) => void;
  mode: TeamMode;
  setMode: (m: TeamMode) => void;
  invite: string[];
  setInvite: (ids: string[]) => void;
  removeHosts: string[];
  setRemoveHosts: (ids: string[]) => void;
}) {
  const faces = useEntryFaces();
  if (page && !page.team) return null;
  const current = page?.team?.hosts.map((h) => h.entryId) ?? [];
  const staying = current.filter((id) => !removeHosts.includes(id)).length;
  const room = MAX_TEAM_HOSTS - staying - invite.length;
  const exclude = [...current, ...invite, ...(page ? [page.host] : []), ...(me ? [me] : [])];
  const invitees = (
    <>
      {invite.length > 0 && (
        <ul className="ev-hosts" aria-label="To invite">
          {invite.map((id) => (
            <li key={id}>
              <EntryName entryId={id} faces={faces} /> <span className="muted">invited when you save</span>
              <button type="button" className="ghost" aria-label={`Do not invite ${faceLabel(faces.get(id))}`} onClick={() => setInvite(invite.filter((x) => x !== id))}>
                <Trash2 size={14} aria-hidden="true" />
              </button>
            </li>
          ))}
        </ul>
      )}
      {room > 0 ? (
        <MemberPicker label="Invite a host" exclude={exclude} onPick={(id) => setInvite([...invite, id])} />
      ) : (
        <p className="muted">A team page has at most {MAX_TEAM_HOSTS} hosts besides you.</p>
      )}
      <p className="muted">Each member you invite is told, and hosts only once they accept. Until then nobody books them.</p>
    </>
  );
  if (page?.team) {
    return (
      <section className="card form-stack" aria-labelledby="team-heading">
        <h4 id="team-heading">Hosts</h4>
        <p>
          <strong>{MODE_LABEL[page.team.mode]}.</strong> {MODE_DETAIL[page.team.mode]}
        </p>
        <TeamHosts page={page} me={me} pendingRemove={removeHosts} onRemove={(id) => setRemoveHosts([...removeHosts, id])} />
        {invitees}
      </section>
    );
  }
  return (
    <section className="card form-stack" aria-labelledby="team-heading">
      <h4 id="team-heading">Hosts</h4>
      <label>
        <input type="checkbox" checked={teamOn} onChange={(e) => setTeamOn(e.target.checked)} /> Host this page with other members
      </label>
      {teamOn && (
        <>
          <fieldset>
            <legend>How bookings are shared — fixed once the page is created</legend>
            {(["roundRobin", "collective"] as const).map((m) => (
              <label key={m}>
                <input type="radio" name="team-mode" checked={mode === m} onChange={() => setMode(m)} /> {MODE_LABEL[m]}
                <span className="muted"> — {MODE_DETAIL[m]}</span>
              </label>
            ))}
          </fieldset>
          {invitees}
        </>
      )}
    </section>
  );
}

function MeetingTypeCard({
  index,
  type,
  onChange,
  onRemove,
}: {
  index: number;
  type: MeetingType;
  onChange: (patch: Partial<MeetingType>) => void;
  onRemove?: () => void;
}) {
  const offered = new Map(type.tiers.map((r) => [r.tier, r]));
  const toggle = (tier: Tier, on: boolean) =>
    onChange({ tiers: on ? [...type.tiers, { tier, ...(tier === "guests" ? { approvalRequired: true } : {}) }] : type.tiers.filter((r) => r.tier !== tier) });
  const setTier = (tier: Tier, patch: Partial<MeetingType["tiers"][number]>) => onChange({ tiers: type.tiers.map((r) => (r.tier === tier ? { ...r, ...patch } : r)) });
  return (
    <section className="card form-stack">
      <h3>
        Meeting type {index + 1}
        {onRemove && (
          <button type="button" className="ghost" aria-label={`Remove meeting type ${index + 1}`} onClick={onRemove}>
            <Trash2 size={14} aria-hidden="true" />
          </button>
        )}
      </h3>
      <div className="ev-filters">
        <Field label="Title">
          <input value={type.title} maxLength={200} onChange={(e) => onChange({ title: e.target.value })} />
        </Field>
        <Field label="Identifier" hint="Lower case, fixed once booked.">
          <input className="mono" value={type.meetingTypeId} pattern="[a-z][a-z0-9-]{0,31}" onChange={(e) => onChange({ meetingTypeId: e.target.value })} />
        </Field>
        <Field label="Length (minutes)">
          <input type="number" min={5} max={1440} value={type.lengthMinutes} onChange={(e) => onChange({ lengthMinutes: Number(e.target.value) || 30 })} />
        </Field>
        <Field label="Notice (minutes)">
          <input
            type="number"
            min={0}
            value={type.minimumNoticeMinutes ?? 0}
            onChange={(e) => onChange({ minimumNoticeMinutes: Number(e.target.value) || 0 })}
          />
        </Field>
        <Field label="A day's cap">
          <input type="number" min={1} value={type.dailyCap ?? ""} onChange={(e) => onChange({ dailyCap: e.target.value ? Number(e.target.value) : undefined })} />
        </Field>
      </div>
      <h4>Who may book it</h4>
      {(["members", "known", "guests"] as const).map((tier) => {
        const rule = offered.get(tier);
        return (
          <div key={tier} className="form-stack">
            <label className="inline">
              <input type="checkbox" checked={!!rule} onChange={(e) => toggle(tier, e.target.checked)} /> <strong>{TIER_LABEL[tier]}</strong>{" "}
              <span className="muted">{TIER_DETAIL[tier]}</span>
            </label>
            {rule && (
              <div className="ev-filters">
                <label className="inline">
                  <input type="checkbox" checked={!!rule.approvalRequired} onChange={(e) => setTier(tier, { approvalRequired: e.target.checked })} /> You approve each booking
                </label>
                {tier === "known" && (
                  <>
                    <label className="inline">
                      <input type="checkbox" checked={!!rule.relationships} onChange={(e) => setTier(tier, { relationships: e.target.checked })} /> Parties with a
                      relationship in force
                    </label>
                    <Field label="Partner communities" hint="DIDs, one per line.">
                      <textarea
                        rows={2}
                        className="mono"
                        value={(rule.partners ?? []).join("\n")}
                        onChange={(e) =>
                          setTier(tier, {
                            partners: e.target.value
                              .split("\n")
                              .map((s) => s.trim())
                              .filter(Boolean),
                          })
                        }
                      />
                    </Field>
                  </>
                )}
                <Field label="Limit per booker">
                  <input
                    type="number"
                    min={1}
                    value={rule.bookerLimit?.count ?? ""}
                    onChange={(e) => setTier(tier, { bookerLimit: e.target.value ? { count: Number(e.target.value), periodDays: rule.bookerLimit?.periodDays ?? 30 } : undefined })}
                  />
                </Field>
                {rule.bookerLimit && (
                  <Field label="Per days">
                    <input
                      type="number"
                      min={1}
                      value={rule.bookerLimit.periodDays}
                      onChange={(e) => setTier(tier, { bookerLimit: { count: rule.bookerLimit!.count, periodDays: Number(e.target.value) || 30 } })}
                    />
                  </Field>
                )}
              </div>
            )}
          </div>
        );
      })}
    </section>
  );
}

function HostBookings({ pageId }: { pageId: string }) {
  const qc = useQueryClient();
  const toast = useToast();
  const confirm = useConfirm();
  const faces = useEntryFaces();
  const key = [...BOOKING_KEY, "bookings", pageId];
  const bookings = useQuery({ queryKey: key, queryFn: () => listHostBookings(pageId), retry: false });
  const cancel = useMutation({
    mutationFn: (bookingId: string) => cancelBooking(bookingId),
    onSuccess: () => void qc.invalidateQueries({ queryKey: key }),
    onError: (err) => toast.pushFromError(err, "The booking was not cancelled"),
  });
  const items = bookings.data ?? [];
  return (
    <section className="card table-card">
      <h3>Bookings</h3>
      <p className="muted">A booking waiting for you is approved or declined from its event's Registrations tab.</p>
      <DataTable
        caption="Bookings"
        columns={[
          { key: "when", label: "When" },
          { key: "who", label: "Booker" },
          { key: "tier", label: "Tier" },
          { key: "status", label: "Status" },
          { key: "act", label: "" },
        ]}
      >
        {bookings.isSuccess && items.length === 0 && (
          <tr>
            <td colSpan={5}>
              <EmptyState compact title="No bookings yet" />
            </td>
          </tr>
        )}
        {items.map((b) => (
          <tr key={b.bookingId}>
            <td>
              <Link to={`../../${encodeURIComponent(b.eventId)}`}>{new Date(b.start).toLocaleString()}</Link>
            </td>
            <td>{b.bookerEntryId ? <EntryName entryId={b.bookerEntryId} faces={faces} /> : <span className="mono" title={b.bookerDid}>{b.bookerDid ?? "—"}</span>}</td>
            <td>{TIER_LABEL[b.tier]}</td>
            <td>{b.status}</td>
            <td>
              {["going", "pending"].includes(b.status) && (
                <button
                  type="button"
                  className="ghost"
                  onClick={async () => {
                    const ok = await confirm({ title: "Cancel this booking?", message: "The booker sees it cancelled.", confirmLabel: "Cancel booking", destructive: true });
                    if (ok) cancel.mutate(b.bookingId);
                  }}
                >
                  Cancel
                </button>
              )}
            </td>
          </tr>
        ))}
      </DataTable>
    </section>
  );
}
