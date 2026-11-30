// The portal's meeting, attachment, scheduling-poll and booking screens.
//
//   #/events/<id>          + the meeting (agenda, chair and secretary, quorum, motions, minutes)
//                            and what the hosts attached, with an opt-in room's enter and leave
//   #/events (Actions tab)   the member's own action items, across meetings
//   #/events/polls/<id>      a scheduling poll: the member's answers, replacing their last
//   #/book                   booking pages the member may book, their own bookings, and their
//                            invitations to host a team page (answered from the console)
//   #/book/<pageId>          one page: its meeting types, its team as a booker sees it, open
//                            slots, booking
//
// Signed by this browser's portal key for the member — only the member's own acts and reads
// (see `events-more-api.ts`). Nothing is shown the community did not answer: who entered an
// opt-in room is answered to nobody, a poll's voters only where the poll says so, and a slot
// that is not offered is simply absent (VTI-BKG-041).

import { useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { CalendarClock, Clock, DoorOpen, FileText, Gavel, ListChecks, Paperclip, Vote } from "lucide-react";

import { useConfirm } from "@/components/ConfirmDialog";
import { formatWhen, viewerZone } from "@/lib/event-time";

import { DirectoryError, showCard, showEntry } from "./directory-api";
import { eventHref, eventsHref, type CommunityEvent, type MyRegistration } from "./events-api";
import {
  CHOICE_WORDS,
  TEAM_MODE_WORDS,
  TIER_WORDS,
  answerPoll,
  book,
  bookHref,
  bookingPageHref,
  cancelBooking,
  consoleBookingPageHref,
  enterRoom,
  leaveRoom,
  listAttachments,
  listHostingInvitations,
  listMyActions,
  listMyBookings,
  listPages,
  listSlots,
  reschedule,
  setActionStatus,
  showMeeting,
  showPage,
  showPoll,
  type ActionStatus,
  type Attachment,
  type Booking,
  type BookingPage,
  type PollChoice,
  type Slot,
} from "./events-more-api";
import { Crumbs, nameOf } from "./member-card";
import { useAnswer, useHeld } from "./HeldNotices";
import { standing } from "./wallet-notifications";

const KEY = ["events", "more"] as const;

function refusal(error: unknown): string {
  if (error instanceof DirectoryError) return error.message;
  return error instanceof Error ? error.message : "The community did not answer.";
}

const timeOf = (iso: string) =>
  new Date(iso).toLocaleString(undefined, { weekday: "short", day: "numeric", month: "short", hour: "2-digit", minute: "2-digit" });

// ─── the meeting ──────────────────────────────────────────────────────────

/** A meeting as the member may see it (VTI-EVT-255 – 265): read only — the chair, the secretary
 *  and the hosts run it from the console. */
export function MeetingPanel({ eventId }: { eventId: string }) {
  const q = useQuery({ queryKey: [...KEY, "meeting", eventId], queryFn: () => showMeeting(eventId), retry: false });
  if (!q.isSuccess) return null;
  const m = q.data;
  return (
    <section className="card ev-meeting" aria-label="The meeting">
      <h2>
        <Gavel size={15} aria-hidden="true" /> The meeting
      </h2>
      <p className="muted">
        {m.chair ? (
          <>
            Chair: <a href={`#/directory/${encodeURIComponent(m.chair)}`}>{m.chair}</a>
          </>
        ) : (
          "No chair yet"
        )}
        {" · "}
        {m.secretary ? (
          <>
            Secretary: <a href={`#/directory/${encodeURIComponent(m.secretary)}`}>{m.secretary}</a>
          </>
        ) : (
          "No secretary yet"
        )}
      </p>
      {m.quorum && (
        <p>
          Quorum: {m.quorum.present} present of {m.quorum.required} required — {m.quorum.met ? "met" : "not met"}
        </p>
      )}
      {m.agenda.length > 0 && (
        <>
          <h3>Agenda</h3>
          <ol>
            {m.agenda.map((a) => (
              <li key={a.itemId} className={a.done ? "muted" : undefined}>
                {a.title}
                {a.timeboxMinutes ? <span className="muted"> · {a.timeboxMinutes} min</span> : null}
                {a.done ? <span className="muted"> · done</span> : null}
              </li>
            ))}
          </ol>
        </>
      )}
      {m.motions.length > 0 && (
        <>
          <h3>Motions</h3>
          <ul>
            {m.motions.map((mo) => (
              <li key={mo.motionId}>
                <a href={`#/elections/${encodeURIComponent(mo.electionId)}`}>
                  <Vote size={13} aria-hidden="true" /> {mo.title}
                </a>
              </li>
            ))}
          </ul>
        </>
      )}
      {m.minutes && (
        <>
          <h3>
            <FileText size={13} aria-hidden="true" /> Minutes {m.minutes.state === "approved" ? "(approved)" : "(draft)"}
          </h3>
          {m.minutes.text ? <pre className="ev-minutes">{m.minutes.text}</pre> : <p className="muted">Kept in the meeting's room.</p>}
        </>
      )}
    </section>
  );
}

// ─── attachments ──────────────────────────────────────────────────────────

const KIND_WORDS: Record<Attachment["kind"], string> = {
  room: "Room",
  optInRoom: "Room you may enter",
  board: "Board",
  election: "Election",
  material: "Material",
};

/** What the hosts attached (VTI-EVT-240 – 246). An opt-in room on a hidden roster is entered by
 *  the registrant's own request, after reading what entering discloses; whether anyone entered is
 *  answered to nobody, so both buttons are offered and the community says which changed. */
export function AttachmentsPanel({ ev, mine }: { ev: CommunityEvent; mine?: MyRegistration }) {
  const q = useQuery({ queryKey: [...KEY, "attachments", ev.eventId], queryFn: () => listAttachments(ev.eventId), retry: false });
  if (!q.isSuccess || q.data.length === 0) return null;
  // Entering is signed as the identifier the member registered by: the portal can sign only as
  // their membership, so a persona's registration enters from the member's wallet.
  const canEnter = mine?.status === "going" && !mine.registrantDid;
  return (
    <section className="card ev-attachments" aria-label="Attached">
      <h2>
        <Paperclip size={15} aria-hidden="true" /> Attached
      </h2>
      <ul>
        {q.data.map((a) => (
          <li key={a.attachmentId}>
            <span className="muted">{KIND_WORDS[a.kind]}:</span>{" "}
            {a.kind === "material" ? (
              a.material?.url ? (
                <a href={a.material.url} target="_blank" rel="noreferrer noopener">
                  {a.material.name}
                </a>
              ) : (
                a.material?.name
              )
            ) : a.kind === "board" && a.boardId ? (
              <a href={`#/boards/${encodeURIComponent(a.boardId)}`}>the board</a>
            ) : a.kind === "election" && a.electionId ? (
              <a href={`#/elections/${encodeURIComponent(a.electionId)}`}>the election</a>
            ) : (
              <a href="#/rooms">your rooms</a>
            )}
            {a.kind === "optInRoom" && <OptInRoom ev={ev} a={a} canEnter={canEnter} />}
          </li>
        ))}
      </ul>
    </section>
  );
}

function OptInRoom({ ev, a, canEnter }: { ev: CommunityEvent; a: Attachment; canEnter: boolean }) {
  const [said, setSaid] = useState<string | null>(null);
  const enter = useMutation({
    mutationFn: () => enterRoom(ev.eventId, a.attachmentId, a.disclosure ?? ""),
    onSuccess: (r) => setSaid(r.changed ? "You entered. Its admission reaches your wallet." : "You had already entered."),
    onError: (e) => setSaid(refusal(e)),
  });
  const leave = useMutation({
    mutationFn: () => leaveRoom(ev.eventId, a.attachmentId),
    onSuccess: (r) => setSaid(r.changed ? "You left. Entering again is a new request." : "You had not entered."),
    onError: (e) => setSaid(refusal(e)),
  });
  return (
    <div className="ev-optin">
      {a.disclosure && (
        <blockquote>
          <strong>Entering discloses:</strong> {a.disclosure}
        </blockquote>
      )}
      {canEnter ? (
        <div className="ev-rsvp-actions">
          <button type="button" className="btn btn-primary btn-sm" disabled={enter.isPending} onClick={() => enter.mutate()}>
            <DoorOpen size={14} aria-hidden="true" /> Enter
          </button>
          <button type="button" className="btn btn-ghost btn-sm" disabled={leave.isPending} onClick={() => leave.mutate()}>
            Leave
          </button>
        </div>
      ) : (
        <p className="muted">Registrants going enter it themselves. Nobody, not even the hosts, is told who entered.</p>
      )}
      {said && (
        <p className="muted" role="status">
          {said}
        </p>
      )}
    </div>
  );
}

// ─── action items ─────────────────────────────────────────────────────────

const ACTION_WORDS: Record<ActionStatus, string> = { open: "Open", done: "Done", dropped: "Dropped" };

/** The member's own action items, from every meeting (VTI-EVT-267). The assignee changes the
 *  status only (VTI-EVT-266). */
export function MyActions() {
  const qc = useQueryClient();
  const q = useQuery({ queryKey: [...KEY, "actions"], queryFn: listMyActions, retry: false });
  const change = useMutation({
    mutationFn: ({ id, status }: { id: string; status: ActionStatus }) => setActionStatus(id, status),
    onSuccess: () => void qc.invalidateQueries({ queryKey: [...KEY, "actions"] }),
  });
  return (
    <section className="bw-section" aria-label="Your action items">
      {q.isPending && <p className="muted">Loading…</p>}
      {q.isError && <p className="muted">{refusal(q.error)}</p>}
      {q.isSuccess && q.data.length === 0 && <p className="muted">Nothing is assigned to you.</p>}
      <ul className="ev-actions">
        {(q.data ?? []).map((a) => (
          <li key={a.actionId}>
            <ListChecks size={14} aria-hidden="true" /> <a href={eventHref(a.eventId)}>{a.title}</a>
            {a.dueAt && <span className="muted"> · due {new Date(a.dueAt).toLocaleDateString()}</span>}{" "}
            <select
              aria-label={`Status of ${a.title}`}
              value={a.status}
              disabled={change.isPending}
              onChange={(e) => change.mutate({ id: a.actionId, status: e.target.value as ActionStatus })}
            >
              {(Object.keys(ACTION_WORDS) as ActionStatus[]).map((s) => (
                <option key={s} value={s}>
                  {ACTION_WORDS[s]}
                </option>
              ))}
            </select>
          </li>
        ))}
      </ul>
      {change.isError && <p className="error">{refusal(change.error)}</p>}
    </section>
  );
}

// ─── a scheduling poll ───────────────────────────────────────────────────

const CHOICES: PollChoice[] = ["yes", "ifNeedBe", "no"];

/** `#/events/polls/<pollId>`: which times work (VTI-EVT-271). A new answer replaces the last. */
export function PollPage({ pollId }: { pollId: string }) {
  const qc = useQueryClient();
  const q = useQuery({ queryKey: [...KEY, "poll", pollId], queryFn: () => showPoll(pollId), retry: false });
  const [draft, setDraft] = useState<Record<string, PollChoice> | null>(null);
  const save = useMutation({
    mutationFn: (answers: Record<string, PollChoice>) => answerPoll(pollId, answers),
    onSuccess: () => {
      setDraft(null);
      void qc.invalidateQueries({ queryKey: [...KEY, "poll", pollId] });
    },
  });
  if (q.isPending) {
    return (
      <main className="home" id="main">
        <p className="muted">Loading…</p>
      </main>
    );
  }
  if (!q.data) {
    return (
      <main className="home" id="main">
        <Crumbs trail={[{ label: "Events", href: eventsHref }, { label: "Poll" }]} />
        <p className="muted">There is no poll you may see here.</p>
      </main>
    );
  }
  const { poll, tallies, myAnswers } = q.data;
  const answers = draft ?? (myAnswers as Record<string, PollChoice> | undefined) ?? {};
  const tally = new Map(tallies.map((t) => [t.slotId, t]));
  const open = poll.state === "open";
  return (
    <main className="home" id="main">
      <Crumbs trail={[{ label: "Events", href: eventsHref }, { label: poll.title }]} />
      <section className="welcome">
        <p className="eyebrow">Scheduling poll</p>
        <h1>{poll.title}</h1>
        {poll.description && <p className="lead">{poll.description}</p>}
        <p className="muted">
          Times in your zone ({viewerZone()}).{" "}
          {poll.voters === "visible"
            ? "Everyone who may answer sees who answered what."
            : poll.voters === "hostsOnly"
              ? "Only the poll's runners see who answered what."
              : "Nobody sees who answered what — only the counts."}
        </p>
      </section>
      {!open && (
        <div className="ev-banner" role="status">
          <strong>This poll is closed.</strong>{" "}
          {poll.eventId ? (
            <a href={eventHref(poll.eventId)}>See the {poll.kind ?? "event"}</a>
          ) : poll.chosenSlotId ? (
            "A time was chosen."
          ) : null}
        </div>
      )}
      <section className="bw-section" aria-label="Times">
        <ul className="ev-poll">
          {poll.slots.map((s) => {
            const t = tally.get(s.slotId);
            return (
              <li key={s.slotId} className={poll.chosenSlotId === s.slotId ? "chosen" : undefined}>
                <span>
                  <Clock size={13} aria-hidden="true" /> {formatWhen(s.when)}
                </span>
                <span className="muted ev-tally">
                  {t ? `${t.yes} yes · ${t.ifNeedBe} if need be · ${t.no} no` : "No answers yet"}
                </span>
                {open && (
                  <span className="ev-rsvp-actions" role="radiogroup" aria-label={`Your answer for ${formatWhen(s.when)}`}>
                    {CHOICES.map((c) => (
                      <label key={c} className="checkbox">
                        <input
                          type="radio"
                          name={`slot-${s.slotId}`}
                          checked={answers[s.slotId] === c}
                          onChange={() => setDraft({ ...answers, [s.slotId]: c })}
                        />
                        <span className="checkbox-text">{CHOICE_WORDS[c]}</span>
                      </label>
                    ))}
                  </span>
                )}
              </li>
            );
          })}
        </ul>
        {open && (
          <button type="button" className="btn btn-primary btn-sm" disabled={!draft || save.isPending} onClick={() => draft && save.mutate(draft)}>
            Save my answers
          </button>
        )}
        {save.isError && <p className="error">{refusal(save.error)}</p>}
        {save.isSuccess && (
          <p className="muted" role="status">
            Saved. A later answer replaces this one.
          </p>
        )}
      </section>
    </main>
  );
}

// ─── booking ─────────────────────────────────────────────────────────────

/** `#/book`: the booking pages the member may book, and their own bookings. */
export function BookPage() {
  const pages = useQuery({ queryKey: [...KEY, "pages"], queryFn: listPages, retry: false });
  const mine = useQuery({ queryKey: [...KEY, "bookings"], queryFn: listMyBookings, retry: false });
  return (
    <main className="home" id="main">
      <Crumbs trail={[{ label: "Events", href: eventsHref }, { label: "Book a meeting" }]} />
      <section className="welcome">
        <p className="eyebrow">Booking pages</p>
        <h1>Book a meeting</h1>
        <p className="lead">
          Members who offer time to book. Your own pages are kept from the console; your agent shares your busy time with them
          only if you chose to.
        </p>
      </section>
      <HostingInvitations />
      <section className="bw-section" aria-label="Your bookings">
        <h2>Your bookings</h2>
        {mine.isPending && <p className="muted">Loading…</p>}
        {mine.isError && <p className="muted">{refusal(mine.error)}</p>}
        {mine.isSuccess && mine.data.length === 0 && <p className="muted">You have booked nothing.</p>}
        <ul className="ev-bookings">
          {(mine.data ?? []).map((b) => (
            <MyBooking key={b.bookingId} b={b} />
          ))}
        </ul>
      </section>
      <section className="bw-section" aria-label="Pages">
        <h2>Pages</h2>
        {pages.isPending && <p className="muted">Loading…</p>}
        {pages.isError && <p className="muted">{refusal(pages.error)}</p>}
        {pages.isSuccess && pages.data.length === 0 && <p className="muted">Nobody offers a page you may book.</p>}
        <div className="ev-list">
          {(pages.data ?? []).map((p) => (
            <a key={p.pageId} className="ev-card" href={bookingPageHref(p.pageId)}>
              <div className="ev-card-body">
                <h3>{p.title}</h3>
                <p className="ev-meta">
                  <span>
                    <CalendarClock size={13} aria-hidden="true" /> {p.meetingTypes.map((t) => `${t.title} · ${t.lengthMinutes} min`).join(", ")}
                  </span>
                </p>
                {p.description && <p className="muted">{p.description}</p>}
              </div>
            </a>
          ))}
        </div>
      </section>
    </main>
  );
}

/** The member's own directory entry: who they are on a team page. */
function useMyEntryId() {
  const q = useQuery({ queryKey: ["directory", "card"], queryFn: showCard, retry: false });
  return q.data?.card.entryId ?? null;
}

/** Invitations to host a team page (VTI-BKG-068, 069): an invitation shows only that it is one,
 *  in this community, and the page's identifier, until the member opens the page. Read from the
 *  community (`pages/list` `mine`) and from the `bookingHost` notifications the member's agent
 *  holds. It is answered only with the member's own key — never this portal's (VTI-BKG-061): in
 *  the wallet's own window where the wallet offers it, else in the console. */
function HostingInvitations() {
  const me = useMyEntryId();
  const q = useQuery({
    queryKey: [...KEY, "hosting-invitations", me],
    queryFn: () => listHostingInvitations(me!),
    enabled: !!me,
    retry: false,
  });
  const qc = useQueryClient();
  const held = useHeld();
  const { answer, problem, ready } = useAnswer(() => void qc.invalidateQueries({ queryKey: KEY }));
  const notified = standing(held.q.data ?? [], ["bookingHost"]);
  const byPage = new Map(notified.map((n) => [n.subjectId, n]));
  const pageIds = [...new Set([...(q.data ?? []), ...notified.map((n) => n.subjectId)])];
  if (pageIds.length === 0) return null;
  return (
    <section className="bw-section" aria-label="Invitations to host">
      <h2>Invited to host a booking page</h2>
      <p className="muted">
        A member invited you to host a booking page with them. Nobody is offered time with you, and nobody books you, unless you
        accept. Your answer is signed as you — by your wallet, or in the console.
      </p>
      {problem && (
        <p className="alert alert-error" role="alert">
          {problem}
        </p>
      )}
      <ul className="ev-bookings">
        {pageIds.map((pageId) => {
          const n = byPage.get(pageId);
          return (
            <li key={pageId}>
              <code>{pageId}</code>{" "}
              <span className="ev-rsvp-actions">
                <a className="btn btn-ghost btn-sm" href={bookingPageHref(pageId)}>
                  Open the page
                </a>
                {n?.answerable && ready ? (
                  <>
                    <button
                      type="button"
                      className="btn btn-primary btn-sm"
                      disabled={answer.isPending}
                      onClick={() => answer.mutate({ n, accept: true })}
                    >
                      Accept
                    </button>
                    <button
                      type="button"
                      className="btn btn-ghost btn-sm"
                      disabled={answer.isPending}
                      onClick={() => answer.mutate({ n, accept: false })}
                    >
                      Decline
                    </button>
                  </>
                ) : (
                  <a className="btn btn-primary btn-sm" href={consoleBookingPageHref(pageId)}>
                    Answer in the console
                  </a>
                )}
              </span>
            </li>
          );
        })}
      </ul>
    </section>
  );
}

/** A team page's host, by directory entry, as the member may see them. */
function HostName({ entryId }: { entryId: string }) {
  const q = useQuery({ queryKey: ["directory", "entry", entryId], queryFn: () => showEntry(entryId), retry: false });
  const name = q.data ? nameOf((q.data.entry.fields ?? {}) as Record<string, unknown>) : null;
  return <>{name ?? "A member"}</>;
}

/** A team page as a booker sees it (VTI-BKG-060, 063, 064): its mode, and on a collective page
 *  the hosts who accepted. Never an invitee, and never which host a round-robin page books —
 *  shown exactly as the community answers it. */
function TeamLine({ team }: { team: NonNullable<BookingPage["team"]> }) {
  const accepted = team.hosts.filter((h) => h.state === "accepted");
  return (
    <p className="muted">
      Hosted by a team. You meet: {TEAM_MODE_WORDS[team.mode].toLowerCase()}
      {team.mode === "collective" && accepted.length > 0 && (
        <>
          {" "}
          — the page's owner with{" "}
          {accepted.map((h, i) => (
            <span key={h.entryId}>
              {i > 0 ? ", " : ""}
              <HostName entryId={h.entryId} />
            </span>
          ))}
        </>
      )}
      .
    </p>
  );
}

function MyBooking({ b }: { b: Booking }) {
  const qc = useQueryClient();
  const confirm = useConfirm();
  const [moving, setMoving] = useState(false);
  const refresh = () => void qc.invalidateQueries({ queryKey: [...KEY, "bookings"] });
  const cancel = useMutation({ mutationFn: () => cancelBooking(b.bookingId), onSuccess: refresh });
  const move = useMutation({
    mutationFn: (start: string) => reschedule(b.bookingId, start),
    onSuccess: () => {
      setMoving(false);
      refresh();
    },
  });
  const live = b.status === "going" || b.status === "pending";
  return (
    <li>
      <a href={eventHref(b.eventId)}>{timeOf(b.start)}</a>{" "}
      <span className="muted">
        · {b.status === "pending" ? "waiting for the host" : b.status} · {TIER_WORDS[b.tier]}
      </span>
      {live && (
        <span className="ev-rsvp-actions">
          <button type="button" className="btn btn-ghost btn-sm" onClick={() => setMoving(!moving)}>
            Reschedule
          </button>
          <button
            type="button"
            className="btn btn-ghost btn-sm"
            disabled={cancel.isPending}
            onClick={async () => {
              const ok = await confirm({ title: "Cancel this booking?", message: "The host sees it cancelled.", confirmLabel: "Cancel booking", destructive: true });
              if (ok) cancel.mutate();
            }}
          >
            Cancel
          </button>
        </span>
      )}
      {moving && <Slots pageId={b.pageId} meetingTypeId={b.meetingTypeId} onPick={(s) => move.mutate(s.start)} busy={move.isPending} label="Move to" />}
      {(cancel.isError || move.isError) && <p className="error">{refusal(cancel.error ?? move.error)}</p>}
    </li>
  );
}

function Slots({
  pageId,
  meetingTypeId,
  onPick,
  busy,
  label,
}: {
  pageId: string;
  meetingTypeId: string;
  onPick: (s: Slot) => void;
  busy: boolean;
  label: string;
}) {
  const q = useQuery({ queryKey: [...KEY, "slots", pageId, meetingTypeId], queryFn: () => listSlots(pageId, meetingTypeId), retry: false });
  if (q.isPending) return <p className="muted">Finding times…</p>;
  if (q.isError) return <p className="muted">{refusal(q.error)}</p>;
  if (q.data.slots.length === 0) return <p className="muted">No times are open in the next two weeks.</p>;
  return (
    <div className="ev-slots" role="group" aria-label={label}>
      {q.data.slots.map((s) => (
        <button key={s.start} type="button" className="btn btn-ghost btn-sm" disabled={busy} onClick={() => onPick(s)}>
          {timeOf(s.start)}
        </button>
      ))}
    </div>
  );
}

/** `#/book/<pageId>`: one page, its meeting types, and booking a slot (VTI-BKG-030 – 040). */
export function BookingPageView({ pageId }: { pageId: string }) {
  const qc = useQueryClient();
  const me = useMyEntryId();
  const q = useQuery({ queryKey: [...KEY, "page", pageId], queryFn: () => showPage(pageId), retry: false });
  const [typeId, setTypeId] = useState<string | null>(null);
  const [slot, setSlot] = useState<Slot | null>(null);
  const [answers, setAnswers] = useState<Record<string, string | boolean>>({});
  const booking = useMutation({
    mutationFn: (meetingTypeId: string) =>
      book({
        pageId,
        meetingTypeId,
        start: slot!.start,
        ...(Object.keys(answers).length ? { answers } : {}),
      }),
    onSuccess: () => void qc.invalidateQueries({ queryKey: [...KEY] }),
  });
  if (q.isPending) {
    return (
      <main className="home" id="main">
        <p className="muted">Loading…</p>
      </main>
    );
  }
  if (!q.data) {
    return (
      <main className="home" id="main">
        <Crumbs trail={[{ label: "Book a meeting", href: bookHref }, { label: "Page" }]} />
        <p className="muted">There is no booking page you may see here.</p>
      </main>
    );
  }
  const { page, tier } = q.data;
  const type = page.meetingTypes.find((t) => t.meetingTypeId === (typeId ?? page.meetingTypes[0]?.meetingTypeId));
  const chosenType = typeId ?? type?.meetingTypeId ?? null;
  const done = booking.data;
  return (
    <main className="home" id="main">
      <Crumbs trail={[{ label: "Book a meeting", href: bookHref }, { label: page.title }]} />
      <section className="welcome">
        <p className="eyebrow">Booking page{tier ? ` · ${TIER_WORDS[tier].toLowerCase()}` : ""}</p>
        <h1>{page.title}</h1>
        {page.description && <p className="lead">{page.description}</p>}
        {page.team && <TeamLine team={page.team} />}
        <p className="muted">Times in your zone ({viewerZone()}).</p>
      </section>
      {me && page.team?.hosts.some((h) => h.entryId === me && h.state === "invited") && (
        <section className="bw-section" role="note" aria-label="Your invitation">
          <h2>You are invited to host this page</h2>
          <p className="muted">You accept or decline in the console, which signs as you. Until then nobody books you.</p>
          <a className="btn btn-primary btn-sm" href={consoleBookingPageHref(pageId)}>
            Answer in the console
          </a>
        </section>
      )}
      {done ? (
        <section className="bw-section" role="status">
          <h2>{done.booking.status === "pending" ? "Requested" : "Booked"}</h2>
          <p>
            {timeOf(done.booking.start)} — {done.booking.status === "pending" ? "the host decides it; you'll see it in Mine." : "it's in your events, and your agent will remind you."}
          </p>
          <a className="btn btn-primary btn-sm" href={eventHref(done.event.eventId)}>
            See it
          </a>
        </section>
      ) : (
        <section className="bw-section" aria-label="Book">
          {page.meetingTypes.length > 1 && (
            <div className="ev-chips" role="group" aria-label="Meeting types">
              {page.meetingTypes.map((t) => (
                <button
                  key={t.meetingTypeId}
                  type="button"
                  className={chosenType === t.meetingTypeId ? "on" : ""}
                  onClick={() => {
                    setTypeId(t.meetingTypeId);
                    setSlot(null);
                  }}
                >
                  {t.title} · {t.lengthMinutes} min
                </button>
              ))}
            </div>
          )}
          {type && (
            <>
              <h2>
                {type.title} · {type.lengthMinutes} min
              </h2>
              {type.description && <p className="muted">{type.description}</p>}
              {slot ? (
                <p>
                  <strong>{timeOf(slot.start)}</strong>{" "}
                  <button type="button" className="btn btn-ghost btn-sm" onClick={() => setSlot(null)}>
                    Pick another time
                  </button>
                </p>
              ) : (
                <Slots pageId={pageId} meetingTypeId={type.meetingTypeId} onPick={setSlot} busy={false} label="Open times" />
              )}
              {slot && (type.questions ?? []).length > 0 && (
                <div className="ev-rsvp">
                  {(type.questions ?? []).map((qn) => (
                    <label key={qn.questionId} className="ev-field">
                      <span>
                        {qn.label}
                        {qn.required ? " *" : ""}
                      </span>
                      {qn.kind === "boolean" ? (
                        <input type="checkbox" checked={answers[qn.questionId] === true} onChange={(e) => setAnswers({ ...answers, [qn.questionId]: e.target.checked })} />
                      ) : qn.kind === "choice" ? (
                        <select value={String(answers[qn.questionId] ?? "")} onChange={(e) => setAnswers({ ...answers, [qn.questionId]: e.target.value })}>
                          <option value="">—</option>
                          {(qn.choices ?? []).map((c) => (
                            <option key={c} value={c}>
                              {c}
                            </option>
                          ))}
                        </select>
                      ) : (
                        <input value={String(answers[qn.questionId] ?? "")} onChange={(e) => setAnswers({ ...answers, [qn.questionId]: e.target.value })} />
                      )}
                    </label>
                  ))}
                  <p className="muted">Only the host reads your answers.</p>
                </div>
              )}
              {slot && (
                <button type="button" className="btn btn-primary btn-sm" disabled={booking.isPending} onClick={() => booking.mutate(type.meetingTypeId)}>
                  Book {timeOf(slot.start)}
                </button>
              )}
              {booking.isError && <p className="error">{refusal(booking.error)}</p>}
            </>
          )}
        </section>
      )}
    </main>
  );
}
