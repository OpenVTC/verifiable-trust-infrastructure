// The console's bookable-resource screens (`vtc/resources/…`; docs/03-vtc/resources.md).
//
//   /events/resources              the community's resources, for their managers
//   /events/resources/new          make a resource
//   /events/resources/:resourceId  change it, its guest link, its bookings and their decisions
//   /events/:id (Details tab)      a host books a resource for the event (EventResourcesCard)
//
// Every act is signed by this browser's console key: a manager's act and a booking for an event
// take the signer's own key, never a member portal's (VTI-RES-063). Nothing here shows what the
// community withholds: a resource's guest link is answered to its managers only (VTI-RES-013), and
// a booking's event is shown by its identifier alone (VTI-RES-051).

import { useMemo, useState } from "react";
import { Link, useNavigate, useParams } from "react-router-dom";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Check, Copy, Plus, RefreshCw, Trash2, X } from "lucide-react";

import { useConfirm } from "@/components/ConfirmDialog";
import { DataTable } from "@/components/DataTable";
import { EmptyState } from "@/components/EmptyState";
import { EntryName, useEntryFaces } from "@/components/EntryName";
import { Field } from "@/components/Field";
import { PageHeader } from "@/components/PageHeader";
import { timeZones, type CommunityEvent } from "@/lib/events";
import {
  KIND_LABEL,
  RESOURCES_KEY,
  STATUS_LABEL,
  TIER_DETAIL,
  TIER_LABEL,
  USE_LABEL,
  bookResourceForEvent,
  cancelResourceBooking,
  createResource,
  decideResourceBooking,
  listResourceBookings,
  listResources,
  retireResource,
  rotateResourceLink,
  showResource,
  updateResource,
  type Resource,
  type ResourceBooking,
  type ResourceDraft,
  type ResourceKind,
  type ResourceTier,
  type ResourceTierRule,
  type ResourceUse,
  type ResourceWindow,
} from "@/lib/resources";
import { useToast } from "@/lib/toast";

const WEEKDAYS: ResourceWindow["day"][] = ["monday", "tuesday", "wednesday", "thursday", "friday", "saturday", "sunday"];

function blankResource(zone: string): ResourceDraft {
  return {
    name: "",
    kind: "room",
    use: "both",
    availability: {
      timeZone: zone,
      weekly: WEEKDAYS.slice(0, 5).map((day) => ({ day, startTime: "08:00", endTime: "20:00" })),
    },
    tiers: [{ tier: "members" }],
  };
}

function draftOf(r: Resource): ResourceDraft {
  return {
    name: r.name,
    kind: r.kind,
    ...(r.description ? { description: r.description } : {}),
    use: r.use,
    ...(r.capacity ? { capacity: r.capacity } : {}),
    ...(r.placeSummary ? { placeSummary: r.placeSummary } : {}),
    availability: r.availability,
    ...(r.bufferBeforeMinutes !== undefined ? { bufferBeforeMinutes: r.bufferBeforeMinutes } : {}),
    ...(r.bufferAfterMinutes !== undefined ? { bufferAfterMinutes: r.bufferAfterMinutes } : {}),
    ...(r.minimumLengthMinutes !== undefined ? { minimumLengthMinutes: r.minimumLengthMinutes } : {}),
    ...(r.maximumLengthMinutes !== undefined ? { maximumLengthMinutes: r.maximumLengthMinutes } : {}),
    ...(r.slotStepMinutes !== undefined ? { slotStepMinutes: r.slotStepMinutes } : {}),
    ...(r.minimumNoticeMinutes !== undefined ? { minimumNoticeMinutes: r.minimumNoticeMinutes } : {}),
    ...(r.horizonDays !== undefined ? { horizonDays: r.horizonDays } : {}),
    tiers: r.tiers,
  };
}

// ─── the list ────────────────────────────────────────────────────────────

export function ResourcesPage() {
  const [retired, setRetired] = useState(false);
  const resources = useQuery({ queryKey: [...RESOURCES_KEY, "list", retired], queryFn: () => listResources(retired), retry: false });
  const items = resources.data ?? [];
  return (
    <>
      <PageHeader
        title="Resources"
        trail={[{ label: "Events", to: ".." }, { label: "Resources" }]}
        lead="Rooms, equipment and vehicles the community lends: booked for events by their hosts, or on their own by members, partners and guests."
        actions={
          <Link to="new" className="button primary">
            <Plus size={14} aria-hidden="true" /> New resource
          </Link>
        }
      />
      <section className="card">
        <label className="inline">
          <input type="checkbox" checked={retired} onChange={(e) => setRetired(e.target.checked)} /> Show retired resources
        </label>
      </section>
      <section className="card table-card">
        <DataTable
          caption="Resources"
          columns={[
            { key: "name", label: "Resource" },
            { key: "kind", label: "Kind" },
            { key: "use", label: "Booked for" },
            { key: "capacity", label: "Capacity" },
            { key: "status", label: "Status" },
          ]}
        >
          {resources.isSuccess && items.length === 0 && (
            <tr>
              <td colSpan={5}>
                <EmptyState compact title="No resources you manage or may book" />
              </td>
            </tr>
          )}
          {items.map((r) => (
            <tr key={r.resourceId}>
              <td>
                <Link to={encodeURIComponent(r.resourceId)}>{r.name}</Link>
              </td>
              <td>{KIND_LABEL[r.kind]}</td>
              <td>{USE_LABEL[r.use]}</td>
              <td>{r.capacity ?? "—"}</td>
              <td>{r.status === "retired" ? "Retired" : "In use"}</td>
            </tr>
          ))}
        </DataTable>
      </section>
    </>
  );
}

// ─── one resource ────────────────────────────────────────────────────────

export function ResourceEditor() {
  const { resourceId: raw = "new" } = useParams();
  const resourceId = raw === "new" ? null : decodeURIComponent(raw);
  const navigate = useNavigate();
  const qc = useQueryClient();
  const toast = useToast();
  const confirm = useConfirm();
  const zones = useMemo(() => timeZones(), []);
  const shown = useQuery({
    queryKey: [...RESOURCES_KEY, "one", resourceId],
    queryFn: () => showResource(resourceId!),
    enabled: !!resourceId,
    retry: false,
  });
  const [draft, setDraft] = useState<ResourceDraft | null>(null);
  const r = shown.data;
  const d = draft ?? (r ? draftOf(r) : blankResource(zones[0]!));
  const set = (patch: Partial<ResourceDraft>) => setDraft({ ...d, ...patch });
  const done = (msg: string) => {
    setDraft(null);
    void qc.invalidateQueries({ queryKey: RESOURCES_KEY });
    toast.push("success", msg);
  };
  const save = useMutation({
    mutationFn: () => {
      if (!resourceId) return createResource(d);
      // `kind` is fixed at creation (VTI-RES-001); everything else present replaces what is held.
      const { kind: _kind, ...changes } = d;
      return updateResource({ resourceId, ...changes });
    },
    onSuccess: (saved) => {
      done("The resource is saved.");
      if (!resourceId) navigate(`../${encodeURIComponent(saved.resourceId)}`);
    },
    onError: (err) => toast.pushFromError(err, "The resource was not saved"),
  });
  const rotate = useMutation({
    mutationFn: () => rotateResourceLink(resourceId!),
    onSuccess: () => done("A new guest link is issued. The old one no longer works."),
    onError: (err) => toast.pushFromError(err, "The guest link was not rotated"),
  });
  const retire = useMutation({
    mutationFn: () => retireResource(resourceId!),
    onSuccess: (res) => done(res.released ? `Retired. ${res.released} booking(s) released.` : "Retired."),
    onError: (err) => toast.pushFromError(err, "The resource was not retired"),
  });
  if (resourceId && shown.isPending) return <p className="muted">Loading…</p>;
  if (resourceId && !r) {
    return (
      <>
        <PageHeader title="Resource" trail={[{ label: "Events", to: "../.." }, { label: "Resources", to: ".." }, { label: "Resource" }]} />
        <EmptyState title="There is no resource you manage with this identifier." />
      </>
    );
  }
  const retiredNow = r?.status === "retired";
  const setWindow = (i: number, patch: Partial<ResourceWindow>) =>
    set({ availability: { ...d.availability, weekly: d.availability.weekly.map((w, j) => (j === i ? { ...w, ...patch } : w)) } });
  const num = (v: string) => (v === "" ? undefined : Math.max(0, Number(v)));
  const ready = d.name.trim() && d.availability.weekly.length > 0 && (d.tiers?.length ?? 0) > 0 && !retiredNow;
  return (
    <>
      <PageHeader
        title={r?.name ?? "New resource"}
        trail={[{ label: "Events", to: "../.." }, { label: "Resources", to: ".." }, { label: r?.name ?? "New" }]}
        lead={retiredNow ? "Retired: it takes no booking and no change." : undefined}
        actions={
          resourceId &&
          !retiredNow && (
            <button
              type="button"
              className="secondary"
              onClick={async () => {
                const ok = await confirm({
                  title: `Retire ${r?.name}?`,
                  message: "Every booking of it that has not started is released, and its guest link stops working.",
                  confirmLabel: "Retire",
                  destructive: true,
                });
                if (ok) retire.mutate();
              }}
            >
              <Trash2 size={14} aria-hidden="true" /> Retire
            </button>
          )
        }
      />
      {r && !retiredNow && <GuestLinkCard resource={r} rotating={rotate.isPending} onRotate={() => rotate.mutate()} />}
      <section className="card form-stack">
        <div className="ev-filters">
          <Field label="Name">
            <input value={d.name} maxLength={200} onChange={(e) => set({ name: e.target.value })} placeholder="Workshop" />
          </Field>
          <Field label="Kind" hint={resourceId ? "Fixed once made." : undefined}>
            <select value={d.kind} disabled={!!resourceId} onChange={(e) => set({ kind: e.target.value as ResourceKind })}>
              {(Object.keys(KIND_LABEL) as ResourceKind[]).map((k) => (
                <option key={k} value={k}>
                  {KIND_LABEL[k]}
                </option>
              ))}
            </select>
          </Field>
          <Field label="Booked for">
            <select value={d.use ?? "both"} onChange={(e) => set({ use: e.target.value as ResourceUse })}>
              {(Object.keys(USE_LABEL) as ResourceUse[]).map((u) => (
                <option key={u} value={u}>
                  {USE_LABEL[u]}
                </option>
              ))}
            </select>
          </Field>
          {d.kind === "room" && (
            <Field label="Capacity" hint="An event booked into it is published only with no more places.">
              <input type="number" min={1} value={d.capacity ?? ""} onChange={(e) => set({ capacity: num(e.target.value) || undefined })} />
            </Field>
          )}
        </div>
        <Field label="Description">
          <textarea rows={2} value={d.description ?? ""} maxLength={5000} onChange={(e) => set({ description: e.target.value || undefined })} />
        </Field>
        <Field label="Where it is" hint="Shown to those who may book it.">
          <input value={d.placeSummary ?? ""} maxLength={200} onChange={(e) => set({ placeSummary: e.target.value || undefined })} />
        </Field>
      </section>
      <section className="card form-stack">
        <h3>When it can be booked</h3>
        <Field label="Time zone">
          <select value={d.availability.timeZone} onChange={(e) => set({ availability: { ...d.availability, timeZone: e.target.value } })}>
            {zones.map((z) => (
              <option key={z} value={z}>
                {z}
              </option>
            ))}
          </select>
        </Field>
        {d.availability.weekly.map((w, i) => (
          <div key={i} className="ev-filters">
            <Field label={`Window ${i + 1}`}>
              <select value={w.day} onChange={(e) => setWindow(i, { day: e.target.value as ResourceWindow["day"] })}>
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
            onClick={() => set({ availability: { ...d.availability, weekly: [...d.availability.weekly, { day: "saturday", startTime: "10:00", endTime: "16:00" }] } })}
          >
            <Plus size={14} aria-hidden="true" /> Add a window
          </button>
        </div>
        <div className="ev-filters">
          <Field label="Free before (min)">
            <input type="number" min={0} max={240} value={d.bufferBeforeMinutes ?? ""} onChange={(e) => set({ bufferBeforeMinutes: num(e.target.value) })} />
          </Field>
          <Field label="Free after (min)">
            <input type="number" min={0} max={240} value={d.bufferAfterMinutes ?? ""} onChange={(e) => set({ bufferAfterMinutes: num(e.target.value) })} />
          </Field>
          <Field label="Shortest (min)">
            <input type="number" min={5} value={d.minimumLengthMinutes ?? ""} onChange={(e) => set({ minimumLengthMinutes: num(e.target.value) })} />
          </Field>
          <Field label="Longest (min)">
            <input type="number" min={5} value={d.maximumLengthMinutes ?? ""} onChange={(e) => set({ maximumLengthMinutes: num(e.target.value) })} />
          </Field>
          <Field label="Step (min)">
            <input type="number" min={5} value={d.slotStepMinutes ?? ""} onChange={(e) => set({ slotStepMinutes: num(e.target.value) })} />
          </Field>
          <Field label="Notice (min)">
            <input type="number" min={0} value={d.minimumNoticeMinutes ?? ""} onChange={(e) => set({ minimumNoticeMinutes: num(e.target.value) })} />
          </Field>
          <Field label="Up to (days ahead)">
            <input type="number" min={1} max={366} value={d.horizonDays ?? ""} onChange={(e) => set({ horizonDays: num(e.target.value) || undefined })} />
          </Field>
        </div>
      </section>
      <TiersCard tiers={d.tiers ?? []} onChange={(tiers) => set({ tiers })} />
      <section className="card form-actions">
        <button type="button" className="primary" disabled={!ready || (!draft && !!resourceId) || save.isPending} onClick={() => save.mutate()}>
          {resourceId ? "Save resource" : "Create resource"}
        </button>
      </section>
      {resourceId && <ResourceBookings resourceId={resourceId} />}
    </>
  );
}

/** The guest link, for the resource's managers only (VTI-RES-013, 014). */
function GuestLinkCard({ resource, rotating, onRotate }: { resource: Resource; rotating: boolean; onRotate: () => void }) {
  const confirm = useConfirm();
  if (!resource.link) {
    return (
      <section className="card ev-summary">
        <span className="muted">No guest link: this resource is not offered to guests.</span>
      </section>
    );
  }
  return (
    <section className="card ev-summary" aria-label="Guest link">
      <span>
        Guest link: <span className="mono">{resource.link}</span>{" "}
        <button type="button" className="ghost" aria-label="Copy the guest link" onClick={() => void navigator.clipboard?.writeText(resource.link!)}>
          <Copy size={14} aria-hidden="true" />
        </button>
      </span>
      <button
        type="button"
        className="secondary"
        disabled={rotating}
        onClick={async () => {
          const ok = await confirm({
            title: "Issue a new guest link?",
            message: "The current link stops working at once. Bookings already made with it stand.",
            confirmLabel: "Issue a new link",
            destructive: true,
          });
          if (ok) onRotate();
        }}
      >
        <RefreshCw size={14} aria-hidden="true" /> New link
      </button>
    </section>
  );
}

/** Who may book it, tier by tier (VTI-RES-011): the booking pages' tier rules. */
function TiersCard({ tiers, onChange }: { tiers: ResourceTierRule[]; onChange: (tiers: ResourceTierRule[]) => void }) {
  const offered = new Map(tiers.map((t) => [t.tier, t]));
  const toggle = (tier: ResourceTier, on: boolean) =>
    onChange(on ? [...tiers, { tier, ...(tier === "guests" ? { approvalRequired: true } : {}) }] : tiers.filter((t) => t.tier !== tier));
  const setTier = (tier: ResourceTier, patch: Partial<ResourceTierRule>) => onChange(tiers.map((t) => (t.tier === tier ? { ...t, ...patch } : t)));
  return (
    <section className="card form-stack">
      <h3>Who may book it</h3>
      <p className="muted">Offering guests gives the resource a guest link, shown to its managers only.</p>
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
                  <input type="checkbox" checked={!!rule.approvalRequired} onChange={(e) => setTier(tier, { approvalRequired: e.target.checked })} /> A manager
                  approves each booking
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
              </div>
            )}
          </div>
        );
      })}
    </section>
  );
}

function bookerOf(b: ResourceBooking, faces: ReturnType<typeof useEntryFaces>) {
  if (b.bookerEntryId) return <EntryName entryId={b.bookerEntryId} faces={faces} />;
  return (
    <span className="mono" title={b.bookerDid}>
      {b.bookerDid ?? "—"}
    </span>
  );
}

/** A resource's bookings for its managers, with the decisions waiting for them (VTI-RES-022, 024). */
function ResourceBookings({ resourceId }: { resourceId: string }) {
  const qc = useQueryClient();
  const toast = useToast();
  const confirm = useConfirm();
  const faces = useEntryFaces();
  const key = [...RESOURCES_KEY, "bookings", resourceId];
  const bookings = useQuery({ queryKey: key, queryFn: () => listResourceBookings({ resourceId }), retry: false });
  const refresh = () => void qc.invalidateQueries({ queryKey: key });
  const decide = useMutation({
    mutationFn: ({ bookingId, decision }: { bookingId: string; decision: "approve" | "decline" }) => decideResourceBooking(bookingId, decision),
    onSuccess: refresh,
    onError: (err) => toast.pushFromError(err, "The booking was not decided"),
  });
  const cancel = useMutation({
    mutationFn: (bookingId: string) => cancelResourceBooking(bookingId),
    onSuccess: refresh,
    onError: (err) => toast.pushFromError(err, "The booking was not cancelled"),
  });
  const items = bookings.data ?? [];
  return (
    <section className="card table-card">
      <h3>Bookings</h3>
      <DataTable
        caption="Bookings"
        columns={[
          { key: "when", label: "When" },
          { key: "for", label: "For" },
          { key: "who", label: "Booker" },
          { key: "tier", label: "Tier" },
          { key: "status", label: "Status" },
          { key: "act", label: "" },
        ]}
      >
        {bookings.isSuccess && items.length === 0 && (
          <tr>
            <td colSpan={6}>
              <EmptyState compact title="No bookings" />
            </td>
          </tr>
        )}
        {items.map((b) => (
          <tr key={b.bookingId}>
            <td>
              {new Date(b.start).toLocaleString()} – {new Date(b.end).toLocaleTimeString()}
            </td>
            <td>{b.standalone ? "Standalone" : b.eventId ? <Link to={`../../${encodeURIComponent(b.eventId)}`}>An event</Link> : "An event"}</td>
            <td>{bookerOf(b, faces)}</td>
            <td>{TIER_LABEL[b.tier]}</td>
            <td>{STATUS_LABEL[b.status]}</td>
            <td className="form-actions">
              {b.status === "pending" && (
                <>
                  <button
                    type="button"
                    className="ghost"
                    aria-label="Approve"
                    disabled={decide.isPending}
                    onClick={() => decide.mutate({ bookingId: b.bookingId, decision: "approve" })}
                  >
                    <Check size={14} aria-hidden="true" /> Approve
                  </button>
                  <button
                    type="button"
                    className="ghost"
                    aria-label="Decline"
                    disabled={decide.isPending}
                    onClick={() => decide.mutate({ bookingId: b.bookingId, decision: "decline" })}
                  >
                    <X size={14} aria-hidden="true" /> Decline
                  </button>
                </>
              )}
              {["pending", "confirmed"].includes(b.status) && (
                <button
                  type="button"
                  className="ghost"
                  onClick={async () => {
                    const ok = await confirm({ title: "Cancel this booking?", message: "Its booker sees it cancelled.", confirmLabel: "Cancel booking", destructive: true });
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

// ─── booking for an event ────────────────────────────────────────────────

/** A host books a resource for their event: the booking takes the event's span and moves with it;
 *  the community refuses a resource taken then, or a room too small for the event (VTI-RES-020,
 *  030, 040). */
export function EventResourcesCard({ ev }: { ev: CommunityEvent }) {
  const qc = useQueryClient();
  const toast = useToast();
  const confirm = useConfirm();
  const key = [...RESOURCES_KEY, "event", ev.eventId];
  const resources = useQuery({ queryKey: [...RESOURCES_KEY, "list", false], queryFn: () => listResources(false), retry: false });
  const bookings = useQuery({ queryKey: key, queryFn: () => listResourceBookings({ eventId: ev.eventId }), retry: false });
  const [pick, setPick] = useState("");
  const bookable = (resources.data ?? []).filter((r) => r.status !== "retired" && r.use !== "standalone");
  const names = new Map((resources.data ?? []).map((r) => [r.resourceId, r.name]));
  const refresh = () => {
    void qc.invalidateQueries({ queryKey: key });
    setPick("");
  };
  const book = useMutation({
    mutationFn: () => bookResourceForEvent(pick, ev.eventId),
    onSuccess: (b) => {
      refresh();
      toast.push("success", b.status === "pending" ? "Booked, waiting for the resource's manager." : "Booked for this event.");
    },
    onError: (err) => toast.pushFromError(err, "The resource was not booked"),
  });
  const cancel = useMutation({
    mutationFn: (bookingId: string) => cancelResourceBooking(bookingId),
    onSuccess: refresh,
    onError: (err) => toast.pushFromError(err, "The booking was not cancelled"),
  });
  if (resources.isSuccess && bookable.length === 0 && (bookings.data ?? []).length === 0) return null;
  const held = (bookings.data ?? []).filter((b) => ["pending", "confirmed"].includes(b.status));
  return (
    <section className="card form-stack" aria-labelledby="event-resources">
      <h3 id="event-resources">Resources</h3>
      <p className="muted">A resource booked for this event moves with it, and is released if the event is cancelled.</p>
      {held.length > 0 && (
        <ul className="ev-hosts">
          {held.map((b) => (
            <li key={b.bookingId}>
              <span>
                {names.get(b.resourceId) ?? b.resourceId} — {STATUS_LABEL[b.status]}
              </span>
              <button
                type="button"
                className="ghost"
                aria-label={`Release ${names.get(b.resourceId) ?? b.resourceId}`}
                onClick={async () => {
                  const ok = await confirm({ title: "Release this resource?", message: "It is free for others from then on.", confirmLabel: "Release", destructive: true });
                  if (ok) cancel.mutate(b.bookingId);
                }}
              >
                <Trash2 size={14} aria-hidden="true" />
              </button>
            </li>
          ))}
        </ul>
      )}
      {bookable.length > 0 && (
        <div className="ev-filters">
          <Field label="Book a resource">
            <select value={pick} onChange={(e) => setPick(e.target.value)}>
              <option value="">Choose…</option>
              {bookable.map((r) => (
                <option key={r.resourceId} value={r.resourceId}>
                  {r.name}
                  {r.capacity ? ` (holds ${r.capacity})` : ""}
                </option>
              ))}
            </select>
          </Field>
          <button type="button" className="secondary" disabled={!pick || book.isPending} onClick={() => book.mutate()}>
            <Plus size={14} aria-hidden="true" /> Book for this event
          </button>
        </div>
      )}
    </section>
  );
}
