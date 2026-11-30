// Community events in the member portal (`vtc/events/*`):
//
//   #/events          What's on: upcoming events you may come to, filtered by calendar; the
//                     events you registered for; a month at a glance.
//   #/events/join/<code>  An invitation link: redeemed, then the event it invites to.
//   #/events/<id>     One event: its details and accessibility, its roster setting, registering,
//                     changing and withdrawing, where it happens once you are going, who else is
//                     going on a visible roster, adding it to your calendar, reporting it; your
//                     ticket, and checking in.
//   #/events/<id>/checkin/<challenge>  The door's code, scanned: the event, ready to check in.
//
// Signed by this browser's portal key for the member, as the directory is. Only the member's own
// acts go this way; hosts run events from the console. Nothing is shown that the community did
// not answer: where an event happens comes from `access/show`, which answers a registrant who is
// going (VTI-EVT-060), and the roster only on an event whose roster is visible (VTI-EVT-053).

import { useMemo, useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import {
  Accessibility as AccessibilityIcon,
  Boxes,
  CalendarPlus,
  Check,
  Clock,
  Eye,
  EyeOff,
  DoorOpen,
  Flag,
  MapPin,
  Repeat,
  Ticket as TicketIcon,
  UserRoundX,
  VenetianMask,
  Users,
  X,
} from "lucide-react";

import { useConfirm } from "@/components/ConfirmDialog";
import { dateTile, formatWhen, icsFor, startOf, viewerZone, zoneNote } from "@/lib/event-time";

import {
  ANSWER_WORDS,
  REPORT_REASONS,
  STATUS_WORDS,
  listAnnouncements,
  listInvitations,
  listOptOuts,
  redeemLink,
  respond,
  setOptOut,
  eventHref,
  eventsHref,
  listCalendars,
  listEvents,
  listMine,
  listRoster,
  register,
  reportEvent,
  showAccess,
  showOccurrences,
  showAttendance,
  showEvent,
  showTicket,
  checkIn,
  withdraw,
  type AccessDetails,
  type InvitationAnswer,
  type InvitationItem,
  type OptOut,
  type CommunityEvent,
  type ListedEvent,
  type MyRegistration,
  type RegisterChoice,
  type ReportReason,
} from "./events-api";
import { DirectoryError } from "./directory-api";
import { AttachmentsPanel, MeetingPanel, MyActions } from "./EventsMore";
import { FeedbackPanel, ProgrammePanel } from "./EventsProgramme";
import { HeldNotices } from "./HeldNotices";
import type { ProgrammeKind } from "./wallet-notifications";
import { bookHref } from "./events-more-api";
import { resourcesHref } from "./resources-api";
import { Crumbs } from "./member-card";
import "./events.css";

/** The held notifications the events page shows: invitations the community's own list does not
 *  already carry, polls, feedback forms and requests to speak. */
const HELD_ON_EVENTS: readonly ProgrammeKind[] = ["event", "schedulingPoll", "eventFeedback", "eventSpeaker"];

type Tab = "upcoming" | "mine" | "invited" | "month" | "attendance" | "actions";

const EVENTS_KEY = ["events"] as const;

function countWords(ev: CommunityEvent): string | null {
  const c = ev.goingCount;
  if (!c) return null;
  if (typeof c.exact === "number") return `${c.exact} going`;
  if (typeof c.fewerThan === "number") return `Fewer than ${c.fewerThan} going`;
  return null;
}

function refusal(error: unknown): string {
  if (error instanceof DirectoryError) return error.message;
  return error instanceof Error ? error.message : "Something went wrong.";
}

/** The roster setting, said plainly (VTI-EVT-050). */
export function RosterNote({ roster, host = false }: { roster: CommunityEvent["roster"]; host?: boolean }) {
  if (roster === "anonymous") {
    return (
      <div className="ev-roster-note">
        <UserRoundX size={15} aria-hidden="true" />
        <div>
          <strong>Anonymous registration</strong>
          <span>
            A registration names nobody — not even to the hosts, who see a count only.{" "}
            {host ? "" : "Set when this event was published; it can't be changed."}
          </span>
        </div>
      </div>
    );
  }
  return roster === "visible" ? (
    <div className="ev-roster-note">
      <Eye size={15} aria-hidden="true" />
      <div>
        <strong>Visible roster</strong>
        <span>
          People who are going or said maybe see each other.{" "}
          {host ? "" : "Set when this event was published; it can't be changed."}
        </span>
      </div>
    </div>
  ) : (
    <div className="ev-roster-note">
      <EyeOff size={15} aria-hidden="true" />
      <div>
        <strong>Hidden roster</strong>
        <span>
          Other attendees can't see who is coming. Hosts can.{" "}
          {host ? "" : "Set when this event was published; it can't be changed."}
        </span>
      </div>
    </div>
  );
}

function DateTile({ ev }: { ev: { when: CommunityEvent["when"] } }) {
  const t = dateTile(ev.when);
  return (
    <div className="ev-date" aria-hidden="true">
      <span className="ev-date-m">{t.month}</span>
      <span className="ev-date-d">{t.day}</span>
      <span className="ev-date-w">{t.weekday}</span>
    </div>
  );
}

function StatusPill({ status }: { status: MyRegistration["status"] }) {
  const tone = status === "going" ? "pill-ok" : status === "pending" || status === "waitlisted" || status === "maybe" ? "pill-warn" : "";
  return <span className={`pill ${tone}`}>{STATUS_WORDS[status]}</span>;
}

function EventCard({ item }: { item: ListedEvent }) {
  const ev = item.event;
  const note = zoneNote(ev.when);
  const count = countWords(ev);
  return (
    <a className="ev-card" href={eventHref(ev.eventId)}>
      <DateTile ev={ev} />
      <div className="ev-card-body">
        <h3>
          {ev.title}
          {ev.kind === "meeting" && <span className="pill">Meeting</span>}
          {ev.status === "cancelled" && <span className="pill pill-warn">Cancelled</span>}
        </h3>
        <p className="ev-meta">
          <span>
            <Clock size={13} aria-hidden="true" /> {formatWhen(ev.when)}
            {note && <span className="muted"> ({note})</span>}
          </span>
          {ev.placeSummary && (
            <span>
              <MapPin size={13} aria-hidden="true" /> {ev.placeSummary}
            </span>
          )}
        </p>
      </div>
      <div className="ev-card-side">
        {item.myStatus && <StatusPill status={item.myStatus} />}
        <span className="ev-roster-chip">
          {ev.roster === "visible" ? <Eye size={12} aria-hidden="true" /> : <EyeOff size={12} aria-hidden="true" />}
          {ev.roster === "visible" ? "Visible roster" : ev.roster === "anonymous" ? "Anonymous" : "Hidden roster"}
          {count ? ` · ${count}` : ""}
          {ev.full ? " · Full" : ""}
        </span>
      </div>
    </a>
  );
}

// ─── the events page ──────────────────────────────────────────────────────

export function EventsPage() {
  const [tab, setTab] = useState<Tab>("upcoming");
  const [calendarId, setCalendarId] = useState<string | null>(null);
  const from = useMemo(() => new Date(Date.now() - 6 * 3600_000).toISOString().replace(/\.\d{3}Z$/, "Z"), []);
  const calendars = useQuery({ queryKey: [...EVENTS_KEY, "calendars"], queryFn: listCalendars, retry: false });
  const upcoming = useQuery({
    queryKey: [...EVENTS_KEY, "upcoming", calendarId],
    queryFn: () => listEvents({ from, ...(calendarId ? { calendarId } : {}) }),
    retry: false,
  });
  const mine = useQuery({ queryKey: [...EVENTS_KEY, "mine"], queryFn: listMine, retry: false });
  const invited = useQuery({ queryKey: [...EVENTS_KEY, "invitations"], queryFn: listInvitations, retry: false });
  const waiting = (invited.data ?? []).filter((i) => i.invitation.answer === "none" && !i.invitation.revoked).length;
  const items = upcoming.data ?? [];
  return (
    <main className="home" id="main">
      <Crumbs trail={[{ label: "Events" }]} />
      <section className="welcome">
        <p className="eyebrow">Events</p>
        <h1>What's on</h1>
        <p className="lead">
          Events you may come to in this community. Times are shown in your zone ({viewerZone()}); your own agent reminds
          you, never the community.
        </p>
        <p>
          <a className="btn btn-ghost btn-sm" href={bookHref}>
            <CalendarPlus size={14} aria-hidden="true" /> Book a meeting with a member
          </a>{" "}
          <a className="btn btn-ghost btn-sm" href={resourcesHref}>
            <Boxes size={14} aria-hidden="true" /> Book a room or equipment
          </a>
        </p>
      </section>
      <div className="ev-tabs" role="tablist" aria-label="Events">
        {(
          [
            ["upcoming", "Upcoming"],
            ["mine", "Mine"],
            ["invited", "Invitations"],
            ["month", "Month"],
            ["attendance", "Attendance"],
            ["actions", "Action items"],
          ] as const
        ).map(([id, label]) => (
          <button key={id} type="button" role="tab" aria-selected={tab === id} onClick={() => setTab(id)}>
            {label}
            {id === "mine" && mine.data && mine.data.filter((m) => m.registration.status === "pending").length > 0 && (
              <span className="ev-tab-count">{mine.data.filter((m) => m.registration.status === "pending").length}</span>
            )}
            {id === "invited" && waiting > 0 && <span className="ev-tab-count">{waiting}</span>}
          </button>
        ))}
      </div>
      {tab !== "mine" && (calendars.data?.length ?? 0) > 1 && (
        <div className="ev-chips" role="group" aria-label="Calendars">
          <button type="button" className={calendarId === null ? "on" : ""} onClick={() => setCalendarId(null)}>
            All
          </button>
          {calendars.data!.map((c) => (
            <button
              key={c.calendarId}
              type="button"
              className={calendarId === c.calendarId ? "on" : ""}
              onClick={() => setCalendarId(c.calendarId)}
            >
              {c.color && <span className="ev-swatch" style={{ background: c.color }} aria-hidden="true" />}
              {c.name}
            </button>
          ))}
        </div>
      )}
      {tab === "upcoming" && (
        <section className="bw-section" aria-label="Upcoming events">
          {upcoming.isPending && <p className="muted">Loading…</p>}
          {upcoming.isError && <p className="muted">{refusal(upcoming.error)}</p>}
          {upcoming.isSuccess && items.length === 0 && <p className="muted">Nothing on yet.</p>}
          <div className="ev-list">
            {items.map((i) => (
              <EventCard key={i.event.eventId} item={i} />
            ))}
          </div>
        </section>
      )}
      {tab === "mine" && (
        <section className="bw-section" aria-label="Your registrations">
          {mine.isPending && <p className="muted">Loading…</p>}
          {mine.isError && <p className="muted">{refusal(mine.error)}</p>}
          {mine.isSuccess && mine.data.length === 0 && <p className="muted">You haven't registered for anything.</p>}
          <div className="ev-list">
            {(mine.data ?? [])
              .slice()
              .sort((a, b) => startOf(a.event.when).getTime() - startOf(b.event.when).getTime())
              .map((m) => (
                <a key={m.registration.registrationId} className="ev-card" href={eventHref(m.event.eventId)}>
                  <DateTile ev={m.event} />
                  <div className="ev-card-body">
                    <h3>
                      {m.event.title}
                      {m.event.status === "cancelled" && <span className="pill pill-warn">Cancelled</span>}
                    </h3>
                    <p className="ev-meta">
                      <span>
                        <Clock size={13} aria-hidden="true" /> {formatWhen(m.event.when)}
                      </span>
                    </p>
                  </div>
                  <div className="ev-card-side">
                    <StatusPill status={m.registration.status} />
                  </div>
                </a>
              ))}
          </div>
        </section>
      )}
      {tab === "invited" && (
        <>
          <HeldNotices
            kinds={HELD_ON_EVENTS}
            exclude={new Set((invited.data ?? []).map((i) => i.invitation.eventId))}
            title="Your agent was told"
          />
          <Invitations items={invited.data ?? []} pending={invited.isPending} error={invited.error} />
        </>
      )}
      {tab === "month" && <Month items={items} />}
      {tab === "attendance" && <Attendance calendars={calendars.data ?? []} />}
      {tab === "actions" && <MyActions />}
    </main>
  );
}

/** The member's invitations, answered in place (VTI-EVT-104), and their opt-outs (VTI-EVT-110). */
function Invitations({
  items,
  pending,
  error,
}: {
  items: InvitationItem[];
  pending: boolean;
  error: unknown;
}) {
  const qc = useQueryClient();
  const [problem, setProblem] = useState<string | null>(null);
  const optOuts = useQuery({ queryKey: [...EVENTS_KEY, "optouts"], queryFn: listOptOuts, retry: false });
  const answer = useMutation({
    mutationFn: ({ eventId, a }: { eventId: string; a: InvitationAnswer }) => respond({ eventId, answer: a }),
    onSuccess: () => {
      setProblem(null);
      void qc.invalidateQueries({ queryKey: EVENTS_KEY });
    },
    onError: (e) => setProblem(refusal(e)),
  });
  const undo = useMutation({
    mutationFn: (o: OptOut) =>
      setOptOut(o.scope, (o.scope === "event" ? o.eventId : o.calendarId) ?? "", false),
    onSuccess: () => void qc.invalidateQueries({ queryKey: [...EVENTS_KEY, "optouts"] }),
  });
  return (
    <section className="bw-section" aria-label="Your invitations">
      <p className="muted">
        An invitation never registers you. Going or maybe registers you; declining tells the hosts you won't come.
      </p>
      {pending && <p className="muted">Loading…</p>}
      {Boolean(error) && <p className="muted">{refusal(error)}</p>}
      {!pending && !error && items.length === 0 && <p className="muted">No invitations.</p>}
      {problem && (
        <p className="muted" role="alert">
          {problem}
        </p>
      )}
      <div className="ev-list">
        {items.map(({ invitation: i, event }) => (
          <div key={i.invitationId} className="ev-card">
            {event && <DateTile ev={event} />}
            <div className="ev-card-body">
              <h3>
                <a href={eventHref(i.eventId)}>{event?.title ?? i.eventId}</a>
                {i.replyExpected && i.answer === "none" && <span className="pill pill-warn">Reply expected</span>}
              </h3>
              {event && (
                <p className="ev-meta">
                  <span>
                    <Clock size={13} aria-hidden="true" /> {formatWhen(event.when)}
                  </span>
                </p>
              )}
            </div>
            <div className="ev-card-side">
              {i.revoked ? (
                <span className="pill">Withdrawn</span>
              ) : (
                <div className="ev-answers" role="group" aria-label={`Answer ${event?.title ?? "the invitation"}`}>
                  {(["going", "maybe", "decline"] as const).map((a) => (
                    <button
                      key={a}
                      type="button"
                      className={(a === "decline" ? "declined" : a) === i.answer ? "on" : "secondary"}
                      onClick={() => answer.mutate({ eventId: i.eventId, a })}
                    >
                      {a === "decline" ? "Decline" : ANSWER_WORDS[a]}
                    </button>
                  ))}
                </div>
              )}
            </div>
          </div>
        ))}
      </div>
      {(optOuts.data ?? []).length > 0 && (
        <>
          <h2>You opted out of</h2>
          <ul className="ev-optouts">
            {optOuts.data!.map((o) => (
              <li key={`${o.scope}:${o.eventId ?? o.calendarId}`}>
                {o.scope === "event" ? "One event" : "A calendar"}{" "}
                <span className="muted">({o.eventId ?? o.calendarId})</span>{" "}
                <button type="button" className="ghost" onClick={() => undo.mutate(o)}>
                  Hear about it again
                </button>
              </li>
            ))}
          </ul>
        </>
      )}
    </section>
  );
}

/** `#/events/join/<code>`: redeem an invitation link, then go to the event (VTI-EVT-107). */
export function JoinEventPage({ code }: { code: string }) {
  const redeem = useQuery({ queryKey: [...EVENTS_KEY, "join", code], queryFn: () => redeemLink(code), retry: false });
  return (
    <main className="home" id="main">
      <Crumbs trail={[{ label: "Events", href: eventsHref }, { label: "Invitation" }]} />
      <section className="welcome">
        <p className="eyebrow">Invitation</p>
        {redeem.isPending && <p className="muted">Checking the link…</p>}
        {redeem.isError && (
          <>
            <h1>This link can't be used</h1>
            <p className="lead">It may have expired, been used up or withdrawn, or you already used it.</p>
          </>
        )}
        {redeem.isSuccess && (
          <>
            <h1>You're invited to {redeem.data.event.title}</h1>
            <p className="lead">{formatWhen(redeem.data.event.when)}</p>
            <a className="button" href={eventHref(redeem.data.event.eventId)}>
              See the event
            </a>
          </>
        )}
      </section>
    </main>
  );
}

/** An event's announcements, to its registrants (VTI-EVT-120). */
function Announcements({ eventId }: { eventId: string }) {
  const q = useQuery({ queryKey: [...EVENTS_KEY, "announcements", eventId], queryFn: () => listAnnouncements(eventId), retry: false });
  if (!q.isSuccess || q.data.length === 0) return null;
  return (
    <section className="card ev-announcements" aria-label="Announcements">
      <h2>From the hosts</h2>
      <ul>
        {q.data.map((a) => (
          <li key={a.announcementId}>
            <span className="muted">{new Date(a.createdAt).toLocaleString()}</span> {a.text}
          </li>
        ))}
      </ul>
    </section>
  );
}

/** Stop invitations to this event, or start them again (VTI-EVT-110). */
function OptOutButton({ eventId }: { eventId: string }) {
  const qc = useQueryClient();
  const optOuts = useQuery({ queryKey: [...EVENTS_KEY, "optouts"], queryFn: listOptOuts, retry: false });
  const out = (optOuts.data ?? []).some((o) => o.scope === "event" && o.eventId === eventId);
  const toggle = useMutation({
    mutationFn: () => setOptOut("event", eventId, !out),
    onSuccess: () => void qc.invalidateQueries({ queryKey: [...EVENTS_KEY, "optouts"] }),
  });
  return (
    <button type="button" className="ghost" onClick={() => toggle.mutate()}>
      {out ? "Hear about this event again" : "Don't invite me to this"}
    </button>
  );
}

/** A month at a glance: each day with its events, in the viewer's zone. */
function Month({ items }: { items: ListedEvent[] }) {
  const [offset, setOffset] = useState(0);
  const now = new Date();
  const first = new Date(now.getFullYear(), now.getMonth() + offset, 1);
  const days = new Date(first.getFullYear(), first.getMonth() + 1, 0).getDate();
  const lead = (first.getDay() + 6) % 7;
  const byDay = new Map<number, ListedEvent[]>();
  for (const i of items) {
    const s = startOf(i.event.when);
    if (s.getFullYear() === first.getFullYear() && s.getMonth() === first.getMonth()) {
      byDay.set(s.getDate(), [...(byDay.get(s.getDate()) ?? []), i]);
    }
  }
  const title = new Intl.DateTimeFormat(undefined, { month: "long", year: "numeric" }).format(first);
  return (
    <section className="bw-section" aria-label={title}>
      <div className="ev-month-head">
        <button type="button" className="btn btn-ghost btn-sm" onClick={() => setOffset(offset - 1)}>
          Previous
        </button>
        <h2>{title}</h2>
        <button type="button" className="btn btn-ghost btn-sm" onClick={() => setOffset(offset + 1)}>
          Next
        </button>
      </div>
      <div className="ev-month" role="grid">
        {["Mon", "Tue", "Wed", "Thu", "Fri", "Sat", "Sun"].map((d) => (
          <div key={d} className="ev-month-dow" role="columnheader">
            {d}
          </div>
        ))}
        {Array.from({ length: lead }, (_, i) => (
          <div key={`pad-${i}`} className="ev-month-day ev-month-pad" />
        ))}
        {Array.from({ length: days }, (_, i) => i + 1).map((d) => (
          <div key={d} className="ev-month-day" role="gridcell">
            <span className="ev-month-n">{d}</span>
            {(byDay.get(d) ?? []).map((i) => (
              <a key={i.event.eventId} className="ev-month-ev" href={eventHref(i.event.eventId)}>
                {i.event.title}
              </a>
            ))}
          </div>
        ))}
      </div>
    </section>
  );
}

// ─── one event ────────────────────────────────────────────────────────────

/** Save the event as an `.ics` file, built here from what the community answered. */
function downloadIcs(ev: CommunityEvent, location: string | undefined) {
  const body = icsFor(
    {
      eventId: ev.eventId,
      title: ev.title,
      description: ev.description,
      when: ev.when,
      location,
      status: ev.status,
      sequence: ev.sequence,
      reminders: ev.suggestedReminderMinutes,
    },
    window.location.host || "community",
  );
  const url = URL.createObjectURL(new Blob([body], { type: "text/calendar" }));
  const a = document.createElement("a");
  a.href = url;
  a.download = `${ev.title.replace(/[^\w-]+/g, "-").slice(0, 60) || "event"}.ics`;
  a.click();
  URL.revokeObjectURL(url);
}

export function EventPage({ eventId, challenge }: { eventId: string; challenge?: string }) {
  const qc = useQueryClient();
  const shown = useQuery({ queryKey: [...EVENTS_KEY, "show", eventId], queryFn: () => showEvent(eventId), retry: false });
  const ev = shown.data?.event;
  // A series registered by occurrence (VTI-EVT-194): the member picks the occurrence, and
  // registration, withdrawal and access details are that occurrence's own.
  const byOccurrence = !!ev?.recurrence && ev.registrationScope === "occurrence";
  const occurrences = useQuery({
    queryKey: [...EVENTS_KEY, "occurrences", eventId],
    queryFn: () => showOccurrences(eventId),
    enabled: !!ev?.recurrence,
    retry: false,
  });
  const upcoming = (occurrences.data ?? []).filter((o) => o.status !== "cancelled");
  const [picked, setPicked] = useState<string | undefined>(undefined);
  const occurrence = byOccurrence ? (picked ?? upcoming[0]?.occurrence) : undefined;
  const shownMine = shown.data?.myRegistration;
  const mine = byOccurrence && shownMine?.occurrence !== occurrence ? undefined : shownMine;
  const going = mine?.status === "going";
  const access = useQuery({
    queryKey: [...EVENTS_KEY, "access", eventId, occurrence ?? ""],
    queryFn: () => showAccess(eventId, occurrence),
    enabled: !!ev && going && ev.status !== "cancelled",
    retry: false,
  });
  const rosterOn = !!ev && ev.roster === "visible" && (mine?.status === "going" || mine?.status === "maybe");
  const roster = useQuery({
    queryKey: [...EVENTS_KEY, "roster", eventId],
    queryFn: () => listRoster(eventId),
    enabled: rosterOn,
    retry: false,
  });
  const refresh = () => void qc.invalidateQueries({ queryKey: EVENTS_KEY });

  if (shown.isPending) {
    return (
      <main className="home" id="main">
        <p className="muted">Loading…</p>
      </main>
    );
  }
  if (!ev) {
    return (
      <main className="home" id="main">
        <Crumbs trail={[{ label: "Events", href: eventsHref }, { label: "Event" }]} />
        <p className="muted">There is no event you may see here.</p>
      </main>
    );
  }
  const note = zoneNote(ev.when);
  const a11y = ev.accessibility;
  const a11yItems = a11y
    ? (
        [
          ["stepFree", "Step-free access"],
          ["captions", "Captions"],
          ["hearingLoop", "Hearing loop"],
          ["quietSpace", "Quiet space"],
          ["remoteOption", "Join remotely"],
        ] as const
      ).filter(([k]) => a11y[k])
    : [];
  const placeForIcs = access.data?.places?.[0]?.name ?? ev.placeSummary;
  return (
    <main className="home" id="main">
      <Crumbs trail={[{ label: "Events", href: eventsHref }, { label: ev.title }]} />
      <div className="ev-page">
        <div className="ev-main">
          <section className="ev-hero">
            <p className="eyebrow">{ev.kind === "meeting" ? "Meeting" : "Event"}</p>
            <h1>{ev.title}</h1>
          </section>
          {ev.status === "cancelled" && (
            <div className="ev-banner" role="status">
              <strong>This event was cancelled.</strong> {ev.cancelReason}
            </div>
          )}
          <dl className="ev-facts">
            <div>
              <dt>
                <Clock size={14} aria-hidden="true" /> When
              </dt>
              <dd>
                {formatWhen(ev.when)}
                {note && <span className="muted"> · {note}</span>}
              </dd>
            </div>
            {ev.placeSummary && (
              <div>
                <dt>
                  <MapPin size={14} aria-hidden="true" /> Where
                </dt>
                <dd>{ev.placeSummary}</dd>
              </div>
            )}
            {ev.registration.capacity && (
              <div>
                <dt>
                  <Users size={14} aria-hidden="true" /> Places
                </dt>
                <dd>
                  {ev.registration.capacity}
                  {ev.full ? " · full" : ""}
                  {ev.registration.waitlist ? " · waitlist" : ""}
                </dd>
              </div>
            )}
          </dl>
          {ev.recurrence && (occurrences.data ?? []).length > 0 && (
            <section className="ev-occurrences" aria-label="Occurrences">
              <h2>
                <Repeat size={14} aria-hidden="true" /> {byOccurrence ? "Choose an occurrence" : "Upcoming"}
              </h2>
              <ul>
                {(occurrences.data ?? []).slice(0, 12).map((o) => (
                  <li key={o.occurrence}>
                    {byOccurrence && o.status !== "cancelled" ? (
                      <label className="checkbox">
                        <input
                          type="radio"
                          name="occurrence"
                          checked={occurrence === o.occurrence}
                          onChange={() => setPicked(o.occurrence)}
                        />
                        <span className="checkbox-text">{formatWhen(o.when)}</span>
                      </label>
                    ) : (
                      <span className={o.status === "cancelled" ? "muted" : undefined}>
                        {formatWhen(o.when)}
                        {o.status === "cancelled" ? " · cancelled" : ""}
                      </span>
                    )}
                    {o.title && <span className="muted"> · {o.title}</span>}
                  </li>
                ))}
              </ul>
              {!byOccurrence && <p className="muted">Registering covers every occurrence still to come.</p>}
            </section>
          )}
          {going && <AccessPanel access={access.data} error={access.error} pending={access.isPending} />}
          {ev.description && <p className="ev-desc">{ev.description}</p>}
          {a11yItems.length > 0 || a11y?.notes ? (
            <section className="ev-a11y" aria-label="Accessibility">
              <h2>
                <AccessibilityIcon size={15} aria-hidden="true" /> Accessibility
              </h2>
              <ul>
                {a11yItems.map(([k, label]) => (
                  <li key={k}>
                    <Check size={13} aria-hidden="true" /> {label}
                  </li>
                ))}
              </ul>
              {a11y?.notes && <p className="muted">{a11y.notes}</p>}
            </section>
          ) : null}
          {rosterOn && (
            <section className="ev-roster" aria-label="Who's going">
              <h2>Who's going</h2>
              {roster.isError && <p className="muted">{refusal(roster.error)}</p>}
              <ul>
                {(roster.data ?? []).map((r) => (
                  <li key={r.entryId ?? r.registrantDid}>
                    {r.entryId ? (
                      <a href={`#/directory/${encodeURIComponent(r.entryId)}`}>{r.entryId}</a>
                    ) : (
                      // VTI-EVT-230: a persona, by its persona identifier — never the member.
                      <span title={r.registrantDid}>
                        <span className="muted">persona</span> <code>{r.registrantDid}</code>
                      </span>
                    )}{" "}
                    <span className="muted">
                      {r.status === "maybe" ? "maybe" : "going"}
                      {r.guests ? ` · +${r.guests}` : ""}
                    </span>
                  </li>
                ))}
              </ul>
            </section>
          )}
          {ev.kind === "meeting" && <MeetingPanel eventId={ev.eventId} />}
          <ProgrammePanel ev={ev} mine={mine} />
          <AttachmentsPanel ev={ev} mine={mine} />
          <FeedbackPanel ev={ev} />
          <Announcements eventId={ev.eventId} />
          <ReportForm eventId={ev.eventId} />
        </div>
        <aside className="ev-aside">
          {ev.roster === "anonymous" ? (
            <AnonymousPanel ev={ev} />
          ) : (
            <Rsvp key={occurrence ?? "event"} ev={ev} mine={mine} occurrence={occurrence} onChange={refresh} />
          )}
          {ev.roster !== "anonymous" && ev.anonymity && !mine && <PersonaNote ev={ev} />}
          {going && ev.status === "published" && <CheckInPanel eventId={ev.eventId} challenge={challenge} />}
          {going && ev.status === "published" && ev.tickets && <TicketPanel eventId={ev.eventId} />}
          <RosterNote roster={ev.roster} />
          <button type="button" className="btn btn-ghost btn-sm" onClick={() => downloadIcs(ev, placeForIcs)}>
            <CalendarPlus size={14} aria-hidden="true" /> Add to calendar
          </button>
          <OptOutButton eventId={ev.eventId} />
        </aside>
      </div>
    </main>
  );
}

/** Where it happens, once the member is going (VTI-EVT-060). */
function AccessPanel({ access, error, pending }: { access?: AccessDetails; error: unknown; pending: boolean }) {
  if (pending) return null;
  if (error instanceof DirectoryError && error.code === "notYet") {
    const at = typeof error.details.revealAt === "string" ? new Date(error.details.revealAt) : null;
    return (
      <div className="ev-reveal ev-reveal-later" role="status">
        <strong>Where it happens is shared closer to the time.</strong>
        {at && <span> From {at.toLocaleString()}.</span>}
      </div>
    );
  }
  if (error || !access) return null;
  return (
    <div className="ev-reveal" role="region" aria-label="Where it happens">
      {(access.places ?? []).map((p, i) => (
        <div key={`p-${i}`}>
          <strong>{p.name}</strong>
          {p.address && <span>{p.address}</span>}
          {p.description && <span className="muted">{p.description}</span>}
        </div>
      ))}
      {(access.virtualPlaces ?? []).map((v, i) => (
        <div key={`v-${i}`}>
          <strong>{v.name ?? "Join online"}</strong>
          <a href={v.uri} rel="noreferrer noopener" target="_blank">
            {v.uri}
          </a>
          {v.description && <span className="muted">{v.description}</span>}
        </div>
      ))}
      {access.notes && <span className="muted">{access.notes}</span>}
      <span className="muted">Shared with you because you're going.</span>
    </div>
  );
}

const LIVE = new Set(["going", "maybe", "pending", "waitlisted"]);

/** When a member's class credential lapses (VTI-EVT-218), said plainly. */
function periodEnd(ev: CommunityEvent): string {
  const at = ev.anonymity?.periodEndsAt;
  return at ? new Date(at).toLocaleDateString(undefined, { day: "numeric", month: "long" }) : "";
}

/**
 * An `anonymous` event (VTI-EVT-210 – 218). The portal never registers for it: the attestation
 * is made by the member's agent and the document sent from the wallet over a connection that
 * does not name the member (VTI-EVT-214) — this page signs with a key the community knows.
 */
function AnonymousPanel({ ev }: { ev: CommunityEvent }) {
  const a = ev.anonymity;
  return (
    <section className="ev-rsvp" aria-label="Anonymous registration">
      <h2>Register anonymously</h2>
      <p className="muted">
        Register from your wallet. It proves you are in this event's audience without saying who you are, and the
        community keeps your registration under a number only your wallet can make again.
      </p>
      {a && (
        <p className="muted">
          You are one of {a.holderCount} members who could register. A member who leaves can still register until{" "}
          {periodEnd(ev)}, when this period's credentials run out.
        </p>
      )}
    </section>
  );
}

/**
 * An event a member may register for under another of their identifiers (VTI-EVT-230): the
 * wallet does it, as a persona, with an attestation that keeps one member to one place.
 */
function PersonaNote({ ev }: { ev: CommunityEvent }) {
  return (
    <p className="muted ev-persona-note">
      <VenetianMask size={14} aria-hidden="true" /> Rather not be recognised? Your wallet can register you under another of
      your identifiers. The hosts and the roster see that identifier, never you; it doesn't count toward your attendance.
      {ev.anonymity ? ` Your membership credential lasts until ${periodEnd(ev)}.` : ""}
    </p>
  );
}

function Rsvp({
  ev,
  mine,
  occurrence,
  onChange,
}: {
  ev: CommunityEvent;
  mine?: MyRegistration;
  occurrence?: string;
  onChange: () => void;
}) {
  const confirm = useConfirm();
  const settings = ev.registration;
  const live = !!mine && LIVE.has(mine.status);
  const hostDecided = mine?.status === "declined" || mine?.status === "removed";
  const [editing, setEditing] = useState(false);
  const [choice, setChoice] = useState<RegisterChoice>(mine?.status === "maybe" ? "maybe" : "going");
  const [guests, setGuests] = useState(mine?.guests ?? 0);
  const [answers, setAnswers] = useState<Record<string, string | boolean>>(
    (mine?.answers as Record<string, string | boolean> | undefined) ?? {},
  );
  const [coc, setCoc] = useState(!!mine?.codeOfConductAcknowledged);
  const [error, setError] = useState<string | null>(null);
  const save = useMutation({
    mutationFn: () =>
      register({
        eventId: ev.eventId,
        ...(occurrence ? { occurrence } : {}),
        status: choice,
        ...(guests ? { guests } : {}),
        ...(Object.keys(answers).length ? { answers } : {}),
        ...(settings.codeOfConduct && coc ? { codeOfConductAcknowledged: settings.codeOfConduct.sha256 } : {}),
      }),
    onSuccess: () => {
      setEditing(false);
      setError(null);
      onChange();
    },
    onError: (e) => setError(refusal(e)),
  });
  const leave = useMutation({
    mutationFn: () => withdraw(ev.eventId, occurrence),
    onSuccess: onChange,
    onError: (e) => setError(refusal(e)),
  });

  if (ev.status === "cancelled") {
    return (
      <div className="ev-rsvp">
        <h2>Cancelled</h2>
        {live && <p className="muted">Your registration stands in your history.</p>}
      </div>
    );
  }
  if (settings.mode === "closed" && !live) {
    return (
      <div className="ev-rsvp">
        <h2>For information</h2>
        <p className="muted">This event takes no registrations.</p>
      </div>
    );
  }
  if (live && !editing) {
    return (
      <div className="ev-rsvp">
        <h2 className="ev-rsvp-state">
          {mine!.status === "going" && <Check size={18} aria-hidden="true" />}
          {STATUS_WORDS[mine!.status]}
        </h2>
        {mine!.status === "waitlisted" && mine!.waitlistPosition && (
          <p className="muted">Number {mine!.waitlistPosition} on the waitlist. You move up when a place frees.</p>
        )}
        {mine!.guests > 0 && <p className="muted">Bringing {mine!.guests} {mine!.guests === 1 ? "guest" : "guests"}.</p>}
        {ev.sequence > mine!.eventSequence && (
          <p className="ev-changed" role="status">
            This event changed since you registered.
          </p>
        )}
        {error && <p className="error" role="alert">{error}</p>}
        <div className="ev-rsvp-actions">
          <button type="button" className="btn btn-ghost btn-sm" onClick={() => setEditing(true)}>
            Change registration
          </button>
          <button
            type="button"
            className="btn btn-danger btn-sm"
            disabled={leave.isPending}
            onClick={async () => {
              const ok = await confirm({
                title: `Withdraw from ${ev.title}?`,
                message: "Your place goes to the next person waiting. You can register again while registration is open.",
                confirmLabel: "Withdraw",
                destructive: true,
              });
              if (ok) leave.mutate();
            }}
          >
            <X size={14} aria-hidden="true" /> Withdraw
          </button>
        </div>
      </div>
    );
  }
  if (hostDecided) {
    return (
      <div className="ev-rsvp">
        <h2>{STATUS_WORDS[mine!.status]}</h2>
        {mine!.note && <p className="muted">{mine!.note}</p>}
      </div>
    );
  }
  const questions = settings.questions ?? [];
  const ready = (!settings.codeOfConduct || coc) && questions.every((q) => !q.required || answers[q.questionId] !== undefined);
  return (
    <form
      className="ev-rsvp"
      onSubmit={(e) => {
        e.preventDefault();
        if (ready) save.mutate();
      }}
    >
      <h2>{live ? "Change your registration" : "Register"}</h2>
      {settings.mode === "approval" && <p className="muted">The hosts confirm each registration.</p>}
      <div className="ev-choice" role="radiogroup" aria-label="Your answer">
        <label>
          <input type="radio" name="ev-choice" checked={choice === "going"} onChange={() => setChoice("going")} /> Going
        </label>
        {settings.mode !== "approval" && (
          <label>
            <input type="radio" name="ev-choice" checked={choice === "maybe"} onChange={() => setChoice("maybe")} /> Maybe
          </label>
        )}
      </div>
      {(settings.plusOnes ?? 0) > 0 && (
        <label className="ev-field">
          Guests
          <input
            type="number"
            min={0}
            max={settings.plusOnes}
            value={guests}
            onChange={(e) => setGuests(Math.max(0, Math.min(settings.plusOnes ?? 0, Number(e.target.value) || 0)))}
          />
        </label>
      )}
      {questions.map((q) => (
        <label key={q.questionId} className="ev-field">
          {q.label}
          {q.required ? " *" : ""}
          {q.kind === "boolean" ? (
            <input
              type="checkbox"
              checked={answers[q.questionId] === true}
              onChange={(e) => setAnswers({ ...answers, [q.questionId]: e.target.checked })}
            />
          ) : q.kind === "choice" ? (
            <select
              value={(answers[q.questionId] as string) ?? ""}
              onChange={(e) => setAnswers({ ...answers, [q.questionId]: e.target.value })}
            >
              <option value="">Choose…</option>
              {(q.choices ?? []).map((c) => (
                <option key={c} value={c}>
                  {c}
                </option>
              ))}
            </select>
          ) : (
            <input
              type="text"
              maxLength={500}
              value={(answers[q.questionId] as string) ?? ""}
              onChange={(e) => setAnswers({ ...answers, [q.questionId]: e.target.value })}
            />
          )}
        </label>
      ))}
      {questions.length > 0 && <p className="muted">Only the hosts read your answers.</p>}
      {settings.codeOfConduct && (
        <label className="ev-coc">
          <input type="checkbox" checked={coc} onChange={(e) => setCoc(e.target.checked)} /> I've read and agree to the{" "}
          <a href={settings.codeOfConduct.url} target="_blank" rel="noreferrer noopener">
            code of conduct
          </a>
        </label>
      )}
      {error && (
        <p className="error" role="alert">
          {error}
        </p>
      )}
      <div className="ev-rsvp-actions">
        <button type="submit" className="btn btn-primary btn-sm" disabled={!ready || save.isPending}>
          {live ? "Save" : "Register"}
        </button>
        {live && (
          <button type="button" className="btn btn-ghost btn-sm" onClick={() => setEditing(false)}>
            Keep as it is
          </button>
        )}
      </div>
    </form>
  );
}

function ReportForm({ eventId }: { eventId: string }) {
  const [reason, setReason] = useState<ReportReason>("inappropriate");
  const [note, setNote] = useState("");
  const [done, setDone] = useState<string | null>(null);
  const send = useMutation({
    mutationFn: () => reportEvent({ eventId, reason, ...(note.trim() ? { note: note.trim() } : {}) }),
    onSuccess: () => setDone("Reported. The community's administrators will look at it; they don't see who reported it."),
    onError: (e) => setDone(refusal(e)),
  });
  return (
    <details className="ev-report">
      <summary>
        <Flag size={13} aria-hidden="true" /> Report this event
      </summary>
      {done ? (
        <p role="status">{done}</p>
      ) : (
        <form
          onSubmit={(e) => {
            e.preventDefault();
            send.mutate();
          }}
        >
          <label className="ev-field">
            Why
            <select value={reason} onChange={(e) => setReason(e.target.value as ReportReason)}>
              {REPORT_REASONS.map((r) => (
                <option key={r.id} value={r.id}>
                  {r.label}
                </option>
              ))}
            </select>
          </label>
          <label className="ev-field">
            What should the administrators know?
            <textarea maxLength={1000} value={note} onChange={(e) => setNote(e.target.value)} />
          </label>
          <button type="submit" className="btn btn-ghost btn-sm" disabled={send.isPending}>
            Send report
          </button>
        </form>
      )}
    </details>
  );
}

// ─── the door, tickets and attendance (VTI-EVT-160 – 185) ─────────────────

/** Checking in: with the door's code when it was scanned, or without one where the event's
 *  calendar allows it while the event runs. The community decides; this says what it answered. */
export function CheckInPanel({ eventId, challenge }: { eventId: string; challenge?: string }) {
  const [done, setDone] = useState<string | null>(null);
  const go = useMutation({
    mutationFn: () => checkIn(eventId, challenge),
    onSuccess: (r) =>
      setDone(
        r.checkIn.counts
          ? "You're checked in. It counts toward your attendance."
          : "You're checked in.",
      ),
  });
  return (
    <section className="ev-checkin" aria-label="Check in">
      <h2>
        <DoorOpen size={15} aria-hidden="true" /> Check in
      </h2>
      {done ? (
        <p role="status">{done}</p>
      ) : (
        <>
          <p className="muted">
            {challenge
              ? "You scanned the door's code. Check in with it now — it is accepted for a few minutes."
              : "At the door, scan its code with this phone. Where the hosts allow it, you can check in here while the event runs."}
          </p>
          <button type="button" className="btn btn-primary btn-sm" disabled={go.isPending} onClick={() => go.mutate()}>
            {go.isPending ? "Checking in…" : "Check in"}
          </button>
          {go.isError && <p className="muted" role="alert">{refusal(go.error)}</p>}
        </>
      )}
    </section>
  );
}

/** The member's ticket: a credential the community issued them, read on demand and saved as a
 *  file for their wallet. Nothing of it is shown that the community did not answer. */
export function TicketPanel({ eventId }: { eventId: string }) {
  const [open, setOpen] = useState(false);
  const ticket = useQuery({
    queryKey: [...EVENTS_KEY, "ticket", eventId],
    queryFn: () => showTicket(eventId),
    enabled: open,
    retry: false,
  });
  const save = () => {
    if (!ticket.data) return;
    const blob = new Blob([JSON.stringify(ticket.data.credential, null, 2)], { type: "application/json" });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = `ticket-${eventId}.json`;
    a.click();
    URL.revokeObjectURL(url);
  };
  const vc = ticket.data?.credential as { issuer?: unknown } | undefined;
  const issuer = typeof vc?.issuer === "string" ? vc.issuer : (vc?.issuer as { id?: string } | undefined)?.id;
  return (
    <section className="ev-ticket" aria-label="Your ticket">
      <h2>
        <TicketIcon size={15} aria-hidden="true" /> Your ticket
      </h2>
      {!open && (
        <button type="button" className="btn btn-ghost btn-sm" onClick={() => setOpen(true)}>
          Show my ticket
        </button>
      )}
      {open && ticket.isPending && <p className="muted">Loading…</p>}
      {open && ticket.isError && <p className="muted">{refusal(ticket.error)}</p>}
      {ticket.data && (
        <>
          <p className="muted">
            Valid until {new Date(ticket.data.validUntil).toLocaleString()}. It is revoked if you withdraw.
            {issuer && (
              <>
                {" "}
                Issued by <code className="ev-did">{issuer}</code>.
              </>
            )}
          </p>
          <button type="button" className="btn btn-ghost btn-sm" onClick={save}>
            Save for my wallet
          </button>
        </>
      )}
    </section>
  );
}

/** How many counted events the member checked in to, by calendar and month (VTI-EVT-185). Only
 *  the member sees this; badge rules read the same tallies. */
export function Attendance({ calendars }: { calendars: { calendarId: string; name: string }[] }) {
  const att = useQuery({ queryKey: [...EVENTS_KEY, "attendance"], queryFn: showAttendance, retry: false });
  const name = (id: string) => calendars.find((c) => c.calendarId === id)?.name ?? id;
  return (
    <section className="bw-section" aria-label="Your attendance">
      {att.isPending && <p className="muted">Loading…</p>}
      {att.isError && <p className="muted">{refusal(att.error)}</p>}
      {att.data && (
        <>
          <p className="lead">
            {att.data.total === 0
              ? "No counted check-ins yet."
              : `${att.data.total} event${att.data.total === 1 ? "" : "s"} attended.`}
          </p>
          {att.data.tallies.length > 0 && (
            <table className="ev-tally">
              <caption className="sr-only">Attendance by calendar and month</caption>
              <thead>
                <tr>
                  <th scope="col">Month</th>
                  <th scope="col">Calendar</th>
                  <th scope="col">Events</th>
                </tr>
              </thead>
              <tbody>
                {att.data.tallies
                  .slice()
                  .reverse()
                  .map((t) => (
                    <tr key={`${t.month}:${t.calendarId}`}>
                      <td>{t.month}</td>
                      <td>{name(t.calendarId)}</td>
                      <td>{t.count}</td>
                    </tr>
                  ))}
              </tbody>
            </table>
          )}
        </>
      )}
    </section>
  );
}
