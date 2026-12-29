// The member portal's bookable resources (`vtc/resources/…`; docs/03-vtc/resources.md).
//
//   #/resources               the resources the member may book on their own, and their bookings
//   #/resources/<resourceId>  one resource: its free times, and booking one
//
// The member sees only what their tier allows (VTI-RES-051): free times, never who holds the
// others or why a time is not free (VTI-RES-052). A standalone booking becomes an unlisted event
// in the member's own calendar, so their agent reminds them (VTI-RES-023).

import { useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Boxes } from "lucide-react";

import { useConfirm } from "@/components/ConfirmDialog";
import { viewerZone } from "@/lib/event-time";

import { DirectoryError } from "./directory-api";
import { eventHref } from "./events-api";
import { Crumbs } from "./member-card";
import {
  BOOKING_WORDS,
  bookResource,
  cancelResourceBooking,
  listBookableResources,
  listMyResourceBookings,
  listResourceSlots,
  resourceHref,
  resourcesHref,
  showResource,
  type ResourceSlot,
} from "./resources-api";

const KEY = ["resources"] as const;

function refusal(error: unknown): string {
  if (error instanceof DirectoryError) return error.message;
  return error instanceof Error ? error.message : "The community did not answer.";
}

const timeOf = (iso: string) =>
  new Date(iso).toLocaleString(undefined, { weekday: "short", day: "numeric", month: "short", hour: "2-digit", minute: "2-digit" });

/** `#/resources`: what the member may book, and their own bookings. */
export function ResourcesHome() {
  const qc = useQueryClient();
  const confirm = useConfirm();
  const resources = useQuery({ queryKey: [...KEY, "list"], queryFn: listBookableResources, retry: false });
  const mine = useQuery({ queryKey: [...KEY, "mine"], queryFn: listMyResourceBookings, retry: false });
  const cancel = useMutation({
    mutationFn: cancelResourceBooking,
    onSuccess: () => void qc.invalidateQueries({ queryKey: KEY }),
  });
  const names = new Map((resources.data ?? []).map((r) => [r.resourceId, r.name]));
  const held = (mine.data ?? []).filter((b) => ["pending", "confirmed"].includes(b.status));
  return (
    <main className="home" id="main">
      <Crumbs trail={[{ label: "Resources" }]} />
      <section className="welcome">
        <p className="eyebrow">Resources</p>
        <h1>Book a room or equipment</h1>
        <p className="lead">The community's rooms, equipment and vehicles you may book. Times are shown in your zone ({viewerZone()}).</p>
      </section>
      <section className="bw-section" aria-label="Resources you may book">
        {resources.isPending && <p className="muted">Loading…</p>}
        {resources.isError && <p className="muted">{refusal(resources.error)}</p>}
        {resources.isSuccess && resources.data.length === 0 && <p className="muted">There is nothing you may book here.</p>}
        <ul className="ev-list">
          {(resources.data ?? []).map((r) => (
            <li key={r.resourceId}>
              <a href={resourceHref(r.resourceId)}>
                <Boxes size={14} aria-hidden="true" /> {r.name}
              </a>
              {r.placeSummary && <span className="muted"> · {r.placeSummary}</span>}
              {r.capacity && <span className="muted"> · holds {r.capacity}</span>}
            </li>
          ))}
        </ul>
      </section>
      <section className="bw-section" aria-label="Your bookings">
        <h2>Your bookings</h2>
        {mine.isSuccess && held.length === 0 && <p className="muted">You have no resource booked.</p>}
        <ul className="ev-list">
          {held.map((b) => (
            <li key={b.bookingId}>
              <span>
                {names.get(b.resourceId) ?? "A resource"} — {timeOf(b.start)} · {BOOKING_WORDS[b.status]}
              </span>{" "}
              <button
                type="button"
                className="btn btn-ghost btn-sm"
                disabled={cancel.isPending}
                onClick={async () => {
                  const ok = await confirm({ title: "Cancel this booking?", message: "The time is free for others again.", confirmLabel: "Cancel booking", destructive: true });
                  if (ok) cancel.mutate(b.bookingId);
                }}
              >
                Cancel
              </button>
            </li>
          ))}
        </ul>
        {cancel.isError && <p className="error">{refusal(cancel.error)}</p>}
      </section>
    </main>
  );
}

/** `#/resources/<resourceId>`: one resource's free times, and booking one (VTI-RES-020 – 023). */
export function ResourceView({ resourceId }: { resourceId: string }) {
  const qc = useQueryClient();
  const q = useQuery({ queryKey: [...KEY, "one", resourceId], queryFn: () => showResource(resourceId), retry: false });
  const [length, setLength] = useState<number | null>(null);
  const [slot, setSlot] = useState<ResourceSlot | null>(null);
  const [title, setTitle] = useState("");
  const r = q.data;
  const len = length ?? Math.max(r?.minimumLengthMinutes ?? 60, 60);
  const slots = useQuery({
    queryKey: [...KEY, "slots", resourceId, len],
    queryFn: () => listResourceSlots(resourceId, len),
    enabled: !!r,
    retry: false,
  });
  const booking = useMutation({
    mutationFn: () => bookResource(resourceId, slot!.start, slot!.end, title.trim() || undefined),
    onSuccess: () => void qc.invalidateQueries({ queryKey: KEY }),
  });
  if (q.isPending) {
    return (
      <main className="home" id="main">
        <p className="muted">Loading…</p>
      </main>
    );
  }
  if (!r) {
    return (
      <main className="home" id="main">
        <Crumbs trail={[{ label: "Resources", href: resourcesHref }, { label: "Resource" }]} />
        <p className="muted">There is no resource you may book here.</p>
      </main>
    );
  }
  const done = booking.data;
  const lengths = [30, 60, 120, 240].filter((m) => m >= (r.minimumLengthMinutes ?? 0) && m <= (r.maximumLengthMinutes ?? 1440));
  return (
    <main className="home" id="main">
      <Crumbs trail={[{ label: "Resources", href: resourcesHref }, { label: r.name }]} />
      <section className="welcome">
        <p className="eyebrow">Resource</p>
        <h1>{r.name}</h1>
        {r.description && <p className="lead">{r.description}</p>}
        {r.placeSummary && <p className="muted">{r.placeSummary}</p>}
        <p className="muted">Times in your zone ({viewerZone()}).</p>
      </section>
      {done ? (
        <section className="bw-section" role="status">
          <h2>{done.booking.status === "pending" ? "Requested" : "Booked"}</h2>
          <p>
            {timeOf(done.booking.start)} —{" "}
            {done.booking.status === "pending" ? "a manager decides it; you'll see it under Your bookings." : "it's in your events, and your agent will remind you."}
          </p>
          {done.event && (
            <a className="btn btn-primary btn-sm" href={eventHref(done.event.eventId)}>
              See it
            </a>
          )}
        </section>
      ) : (
        <section className="bw-section" aria-label="Book">
          {lengths.length > 1 && (
            <div className="ev-chips" role="group" aria-label="How long">
              {lengths.map((m) => (
                <button
                  key={m}
                  type="button"
                  className={len === m ? "on" : ""}
                  onClick={() => {
                    setLength(m);
                    setSlot(null);
                  }}
                >
                  {m < 60 ? `${m} min` : `${m / 60} h`}
                </button>
              ))}
            </div>
          )}
          {slot ? (
            <p>
              <strong>
                {timeOf(slot.start)} – {new Date(slot.end).toLocaleTimeString(undefined, { hour: "2-digit", minute: "2-digit" })}
              </strong>{" "}
              <button type="button" className="btn btn-ghost btn-sm" onClick={() => setSlot(null)}>
                Pick another time
              </button>
            </p>
          ) : slots.isPending ? (
            <p className="muted">Finding times…</p>
          ) : slots.isError ? (
            <p className="muted">{refusal(slots.error)}</p>
          ) : (slots.data?.slots ?? []).length === 0 ? (
            <p className="muted">No times are free in the next two weeks.</p>
          ) : (
            <div className="ev-slots" role="group" aria-label="Free times">
              {(slots.data?.slots ?? []).map((s) => (
                <button key={s.start} type="button" className="btn btn-ghost btn-sm" onClick={() => setSlot(s)}>
                  {timeOf(s.start)}
                </button>
              ))}
            </div>
          )}
          {slot && (
            <>
              <label className="ev-field">
                <span>What it's for (shown in your calendar)</span>
                <input value={title} maxLength={200} onChange={(e) => setTitle(e.target.value)} />
              </label>
              <button type="button" className="btn btn-primary btn-sm" disabled={booking.isPending} onClick={() => booking.mutate()}>
                Book {timeOf(slot.start)}
              </button>
            </>
          )}
          {booking.isError && <p className="error">{refusal(booking.error)}</p>}
        </section>
      )}
    </main>
  );
}
