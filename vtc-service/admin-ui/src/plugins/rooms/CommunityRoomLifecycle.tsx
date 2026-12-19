// A community room's owner lifecycle on its page (`CommunityRoomDetail.tsx`):
// archive, unarchive, remove, cancel a removal — `vtc/rooms/community/
// {archive,unarchive}/0.1`, `…/remove/0.2` and `…/removal/cancel/0.2`
// (`lib/community-rooms-api.ts`, docs/03-vtc/community-rooms.md) — and the
// community's room-removal settings (`…/removal/settings/{show,update}/0.1`).
//
// A removal is held to the community's stated minimum delay before a purge
// (VTI-APV-025). Asking for less is an expedited removal: scheduled at the
// minimum and parked for another holder of `vtc.rooms.manage` (shown as a
// parked action), or — in single-administrator mode — brought forward at once on
// the passkey. The form says which before anything is signed.
//
// **What each does is said before it is signed** (the archive and remove producer
// items): the access chosen, the open offers withdrawn, what a sealed tier keeps,
// that nothing already read is recalled, and — for a removal — when the content
// is deleted. An immediate removal cannot be undone, so it asks for the room's
// label typed exactly, then the passkey. Outcomes are reported from the answer's
// structured members only.
//
// Cancelling a scheduled removal takes no passkey on the VTC: stopping a mistaken
// removal is never harder than making it.

import { useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Archive, ArchiveRestore, FastForward, Settings2, Trash2, Undo2 } from "lucide-react";

import { useConfirm } from "@/components/ConfirmDialog";
import { Field } from "@/components/Field";
import { ErrorOrParked } from "@/components/ParkedNotice";
import { NamedDid } from "@/components/NamedDid";
import { TypedConfirmDialog } from "@/components/TypedConfirmDialog";
import {
  ARCHIVE_ACCESS,
  archiveCommunityRoom,
  archivePreview,
  cancelCommunityRoomRemoval,
  daysUntil,
  fetchRemovalSettings,
  isExpedited,
  lifecycleOutcome,
  removalFacts,
  retirementFacts,
  updateRemovalSettings,
  removalRoomPreview,
  removeCommunityRoom,
  roomStateOf,
  unarchiveCommunityRoom,
  type LifecycleExt,
} from "@/lib/community-rooms-api";
import { formatIso } from "@/lib/format";
import { useNameBook } from "@/lib/names";
import { gestureFromConfirm, parkedOf } from "@/lib/signed-act";
import type {
  CommunityRoom,
  CommunityRoomArchiveAccess,
  CommunityRoomRemovalSettings,
} from "@/lib/wire-types";

import { RefusalCard } from "./CommunityRefusal";
import { ROOM_STATE_MEANS, RoomStateChip } from "./shared";

/** The query key every community-room read sits under. Duplicated from
 *  `CommunityRooms.tsx` to keep this module free of an import cycle. */
const COMMUNITY_ROOMS_KEY = ["rooms", "community"] as const;

type Mode = null | "archive" | "unarchive" | "remove" | "cancel" | "settings";

/** The community's room-removal settings, read once for every room's page. */
const REMOVAL_SETTINGS_KEY = [...COMMUNITY_ROOMS_KEY, "removal-settings"] as const;

function useRemovalSettings() {
  return useQuery({ queryKey: REMOVAL_SETTINGS_KEY, queryFn: fetchRemovalSettings });
}

/** The room's state in its owner's lifecycle, and what can be done from it. */
export function RoomLifecycle({
  room,
  lifecycle,
  openOffers,
}: {
  room: CommunityRoom;
  lifecycle: LifecycleExt | null;
  /** Open offers an archival would withdraw. */
  openOffers: number;
}) {
  const nameBook = useNameBook();
  const [mode, setMode] = useState<Mode>(null);
  const [outcome, setOutcome] = useState<string | null>(null);
  const status = room.status;
  const state = roomStateOf(room);
  const purgeIn = daysUntil(status?.purgeAt);
  const settings = useRemovalSettings();

  return (
    <section className="card" aria-labelledby="community-room-lifecycle">
      <div className="rooms-toolbar">
        <h2 id="community-room-lifecycle">Lifecycle</h2>
        {mode === null && (
          <span className="form-actions">
            {state === "active" && (
              <button type="button" className="secondary" onClick={() => setMode("archive")}>
                <Archive size={14} aria-hidden="true" /> Archive…
              </button>
            )}
            {state === "archived" && (
              <>
                <button type="button" className="secondary" onClick={() => setMode("unarchive")}>
                  <ArchiveRestore size={14} aria-hidden="true" /> Unarchive
                </button>
                <button type="button" className="secondary" onClick={() => setMode("archive")}>
                  <Archive size={14} aria-hidden="true" /> Change access…
                </button>
                <button type="button" className="destructive" onClick={() => setMode("remove")}>
                  <Trash2 size={14} aria-hidden="true" /> Remove…
                </button>
              </>
            )}
            {state === "removalScheduled" && (
              <>
                <button type="button" className="secondary" onClick={() => setMode("cancel")}>
                  <Undo2 size={14} aria-hidden="true" /> Cancel removal
                </button>
                <button type="button" className="destructive" onClick={() => setMode("remove")}>
                  <FastForward size={14} aria-hidden="true" /> Reschedule or remove sooner…
                </button>
              </>
            )}
            <button type="button" className="secondary" onClick={() => setMode("settings")}>
              <Settings2 size={14} aria-hidden="true" /> Removal settings…
            </button>
          </span>
        )}
      </div>
      <dl className="rooms-facts">
        <dt>State</dt>
        <dd>
          <RoomStateChip status={status} />
          <div className="muted rooms-sub">{ROOM_STATE_MEANS[state]}</div>
        </dd>
        {status?.changedAt && status.changedBy && (
          <>
            <dt>Since</dt>
            <dd>
              {formatIso(status.changedAt)}, by <NamedDid did={status.changedBy} book={nameBook} />
              <div className="muted rooms-sub">Why is in the audit trail.</div>
            </dd>
          </>
        )}
        {status?.purgeAt && (state === "removalScheduled" || state === "purging" || state === "removed") && (
          <>
            <dt>{state === "removalScheduled" ? "Content deleted" : "Purge was due"}</dt>
            <dd>
              {formatIso(status.purgeAt)}
              {state === "removalScheduled" && purgeIn !== null && purgeIn >= 0 && (
                <div className="rooms-sub">
                  <span className="chip warning">
                    in {purgeIn} day{purgeIn === 1 ? "" : "s"}
                  </span>
                </div>
              )}
            </dd>
          </>
        )}
        {status?.removal && (
          <>
            <dt>Removal</dt>
            <dd>
              {removalFacts(status.removal)}
              {status.removal.requestedBy && (
                <div className="muted rooms-sub">
                  Asked by <NamedDid did={status.removal.requestedBy} book={nameBook} />
                </div>
              )}
            </dd>
          </>
        )}
        {status?.retirement && (
          <>
            <dt>Retirement</dt>
            <dd>
              {retirementFacts(status.retirement)}
              {status.retirement.lastError && (
                <div className="muted rooms-sub">Last attempt: {status.retirement.lastError}</div>
              )}
            </dd>
          </>
        )}
        {state === "purging" && status?.purge && (
          <>
            <dt>Purge</dt>
            <dd>
              {status.purge.attempts === 0
                ? "Starting."
                : `${status.purge.attempts} pass${status.purge.attempts === 1 ? "" : "es"} so far`}
              {status.purge.nextAttemptAt && ` — next ${formatIso(status.purge.nextAttemptAt)}`}
              {status.purge.lastError && <div className="muted rooms-sub">Last pass: {status.purge.lastError}</div>}
            </dd>
          </>
        )}
        {state === "removed" && status?.removedAt && (
          <>
            <dt>Removed</dt>
            <dd>
              {formatIso(status.removedAt)}
              <div className="muted rooms-sub">
                Its content is gone; this record, and its members&rsquo; records, are kept as its history.
              </div>
            </dd>
          </>
        )}
        {lifecycle?.didRetirement && (
          <>
            <dt>Room DID</dt>
            <dd>{lifecycle.didRetirement}</dd>
          </>
        )}
        {status?.pendingChange && (
          <>
            <dt>Pending change</dt>
            <dd>
              <span className="chip warning">
                to {status.pendingChange.state}
                {status.pendingChange.access ? ` · ${status.pendingChange.access}` : ""}
              </span>{" "}
              since {formatIso(status.pendingChange.beganAt)}
              <div className="muted rooms-sub">
                The room&rsquo;s credentials may already be withdrawn; the community finishes this by
                itself{lifecycle?.pendingChange ? ` (${lifecycle.pendingChange.attempts} attempt(s) so far)` : ""}.
              </div>
              {(status.pendingChange.lastError ?? lifecycle?.pendingChange?.lastError) && (
                <div className="muted rooms-sub">
                  Last attempt: {status.pendingChange.lastError ?? lifecycle?.pendingChange?.lastError}
                </div>
              )}
            </dd>
          </>
        )}
        {(room.suspended ?? 0) > 0 && (
          <>
            <dt>Suspended</dt>
            <dd>
              {room.suspended} member{room.suspended === 1 ? "" : "s"}
              <div className="muted rooms-sub">
                Their credentials were withdrawn when the room was closed. They are restored if it reopens,
                never once it is removed.
              </div>
            </dd>
          </>
        )}
        {status?.restoring && (
          <>
            <dt>Restoring</dt>
            <dd>
              {status.restoring} member{status.restoring === 1 ? "" : "s"} — fresh credentials, kept for each to
              collect as a renewal.
              {lifecycle?.restore?.lastError && (
                <div className="muted rooms-sub">
                  Failing ({lifecycle.restore.attempts}×): {lifecycle.restore.lastError}
                </div>
              )}
            </dd>
          </>
        )}
      </dl>
      {outcome && (
        <p className="success" role="status">
          {outcome}
        </p>
      )}
      {mode === "archive" && (
        <ArchiveForm
          room={room}
          openOffers={openOffers}
          onDone={(o) => {
            setMode(null);
            if (o) setOutcome(o);
          }}
        />
      )}
      {mode === "unarchive" && (
        <ReasonForm
          title="Unarchive this room?"
          what={
            room.status?.access === "noAccess"
              ? "The room accepts writes again. Its suspended members are restored with fresh credentials, each kept for them to collect as a renewal; an admission that expired while it was closed is not. Offers withdrawn when it was archived are not restored — make them again."
              : "The room accepts writes again and can admit members. Offers withdrawn when it was archived are not restored — make them again."
          }
          button="Unarchive"
          run={(reason, gesture) => unarchiveCommunityRoom({ roomId: room.room.roomId, reason }, gesture)}
          onDone={(o) => {
            setMode(null);
            if (o) setOutcome(o);
          }}
        />
      )}
      {mode === "cancel" && (
        <ReasonForm
          title="Cancel this removal?"
          what="The purge is called off. The room stays archived with no access; its members stay suspended until it is unarchived."
          button="Cancel removal"
          run={(reason, gesture) => cancelCommunityRoomRemoval({ roomId: room.room.roomId, reason }, gesture)}
          onDone={(o) => {
            setMode(null);
            if (o) setOutcome(o);
          }}
        />
      )}
      {mode === "settings" && (
        <RemovalSettingsForm
          onDone={(o) => {
            setMode(null);
            if (o) setOutcome(o);
          }}
        />
      )}
      {mode === "remove" && (
        <RemoveForm
          room={room}
          settings={settings.data?.settings}
          singleAdministratorMode={settings.data?.singleAdministratorMode === true}
          onDone={(o) => {
            setMode(null);
            if (o) setOutcome(o);
          }}
        />
      )}
    </section>
  );
}

function useChanged() {
  const queryClient = useQueryClient();
  return () => void queryClient.invalidateQueries({ queryKey: COMMUNITY_ROOMS_KEY });
}

function ArchiveForm({
  room,
  openOffers,
  onDone,
}: {
  room: CommunityRoom;
  openOffers: number;
  onDone: (outcome: string | null) => void;
}) {
  const confirm = useConfirm();
  const changed = useChanged();
  const current = room.status?.state === "archived" ? room.status.access : undefined;
  const [access, setAccess] = useState<CommunityRoomArchiveAccess>(
    current === "readOnly" ? "noAccess" : current === "noAccess" ? "readOnly" : "readOnly",
  );
  const [reason, setReason] = useState("");
  const ready = reason.trim() !== "" && access !== current;
  const run = useMutation({
    mutationFn: () =>
      archiveCommunityRoom({ roomId: room.room.roomId, access, reason: reason.trim() }, gestureFromConfirm(confirm)),
    onSuccess: (r) => {
      changed();
      onDone(lifecycleOutcome(r));
    },
  });
  return (
    <section className="card" aria-labelledby="archive-community-room">
      <h3 id="archive-community-room">{current ? "Change the archive's access" : "Archive this room"}</h3>
      <form
        className="form-stack"
        onSubmit={(e) => {
          e.preventDefault();
          if (ready) run.mutate();
        }}
      >
        <fieldset className="choice-group">
          <legend className="field-label">Members may still</legend>
          {ARCHIVE_ACCESS.map((a) => (
            <label key={a.id} className="checkbox">
              <input
                type="radio"
                name="archive-access"
                value={a.id}
                checked={access === a.id}
                disabled={a.id === current}
                onChange={() => setAccess(a.id)}
              />
              <span className="checkbox-text">
                <b>{a.label}</b>
                {a.id === current ? " (now)" : ""}
                <span className="choice-hint">{a.hint}</span>
              </span>
            </label>
          ))}
        </fieldset>
        <p className="list-note" role="note">
          {archivePreview(room.room.visibility, access, current ? 0 : openOffers)}
        </p>
        <Field label="Reason" hint="Recorded in the audit trail.">
          <input required maxLength={500} value={reason} onChange={(e) => setReason(e.target.value)} />
        </Field>
        <div className="form-actions">
          <button type="submit" className="primary" disabled={!ready || run.isPending}>
            {run.isPending ? "Archiving…" : current ? "Change access" : "Archive"}
          </button>
          <button type="button" className="secondary" onClick={() => onDone(null)}>
            Cancel
          </button>
        </div>
      </form>
      <RefusalCard title="Not archived" error={run.error} />
    </section>
  );
}

function ReasonForm({
  title,
  what,
  button,
  run,
  onDone,
}: {
  title: string;
  what: string;
  button: string;
  run: (
    reason: string,
    gesture: ReturnType<typeof gestureFromConfirm>,
  ) => Promise<Parameters<typeof lifecycleOutcome>[0]>;
  onDone: (outcome: string | null) => void;
}) {
  const confirm = useConfirm();
  const changed = useChanged();
  const [reason, setReason] = useState("");
  const m = useMutation({
    mutationFn: () => run(reason.trim(), gestureFromConfirm(confirm)),
    onSuccess: (r) => {
      changed();
      onDone(lifecycleOutcome(r));
    },
  });
  return (
    <section className="card">
      <h3>{title}</h3>
      <p className="list-note" role="note">
        {what}
      </p>
      <form
        className="form-stack"
        onSubmit={(e) => {
          e.preventDefault();
          if (reason.trim() !== "") m.mutate();
        }}
      >
        <Field label="Reason" hint="Recorded in the audit trail.">
          <input required maxLength={500} value={reason} onChange={(e) => setReason(e.target.value)} />
        </Field>
        <div className="form-actions">
          <button type="submit" className="primary" disabled={reason.trim() === "" || m.isPending}>
            {m.isPending ? "Working…" : button}
          </button>
          <button type="button" className="secondary" onClick={() => onDone(null)}>
            Back
          </button>
        </div>
      </form>
      <RefusalCard title="Not done" error={m.error} />
    </section>
  );
}

function RemoveForm({
  room,
  settings,
  singleAdministratorMode,
  onDone,
}: {
  room: CommunityRoom;
  settings: CommunityRoomRemovalSettings | undefined;
  singleAdministratorMode: boolean;
  onDone: (outcome: string | null) => void;
}) {
  const confirm = useConfirm();
  const changed = useChanged();
  const queryClient = useQueryClient();
  const scheduled = room.status?.state === "removalScheduled";
  const [now, setNow] = useState(false);
  const [days, setDays] = useState("");
  const [reason, setReason] = useState("");
  const [asking, setAsking] = useState(false);
  const n = days.trim() === "" ? null : Number(days);
  const daysValid = n === null || (Number.isInteger(n) && n >= 0 && n <= 365);
  const graceDays = now ? 0 : n;
  const expedited = isExpedited(graceDays, settings, room.status?.removal ?? null);
  const ready = reason.trim() !== "" && daysValid && (!scheduled || graceDays !== null);
  const run = useMutation({
    mutationFn: () =>
      removeCommunityRoom(
        {
          roomId: room.room.roomId,
          reason: reason.trim(),
          ...(graceDays !== null ? { graceDays } : {}),
        },
        gestureFromConfirm(confirm),
      ),
    onSuccess: (r) => {
      changed();
      onDone(lifecycleOutcome(r));
    },
    onError: (err) => {
      if (parkedOf(err)) {
        changed();
        void queryClient.invalidateQueries({ queryKey: ["actions"] });
      }
    },
  });
  const minimum = settings?.minimumGraceDays;
  const expediteNote = expedited
    ? singleAdministratorMode
      ? "This is sooner than the community's minimum. In single-administrator mode your passkey brings it forward at once, and the act is audited as critical."
      : "This is sooner than the community's minimum: an expedited removal. The room is scheduled at the minimum now, and brought forward only when another administrator holding vtc.rooms.manage agrees on the Actions list. With nobody else to agree it is refused."
    : null;
  return (
    <section className="card" aria-labelledby="remove-community-room">
      <h3 id="remove-community-room">{scheduled ? "Reschedule this room's removal" : "Remove this room"}</h3>
      {minimum !== undefined && (
        <p className="list-note" role="note">
          The community&rsquo;s minimum delay before a purge is {minimum} day{minimum === 1 ? "" : "s"}
          {room.status?.removal ? `, counted from this removal's first request (not before ${formatIso(room.status.removal.minimumPurgeAt)})` : ""}
          ; its default is {settings?.defaultGraceDays} days.
        </p>
      )}
      {parkedOf(run.error) ? (
        <>
          <ErrorOrParked title="Not removed" error={run.error} />
          <button type="button" className="secondary" onClick={() => onDone(null)}>
            Close
          </button>
        </>
      ) : (
        <form
          className="form-stack"
          onSubmit={(e) => {
            e.preventDefault();
            if (ready) setAsking(true);
          }}
        >
          <Field
            label={scheduled ? "Purge in (days from now)" : "Grace period (days)"}
            hint={
              scheduled
                ? "Later moves the purge; sooner than the minimum is an expedited removal."
                : "Empty: the community default. During it the removal can be cancelled."
            }
            error={daysValid ? undefined : "A whole number of days, 0 to 365."}
          >
            <input
              inputMode="numeric"
              placeholder={scheduled ? "days" : "community default"}
              disabled={now}
              value={days}
              onChange={(e) => setDays(e.target.value)}
            />
          </Field>
          <label className="checkbox">
            <input type="checkbox" checked={now} onChange={(e) => setNow(e.target.checked)} />
            <span className="checkbox-text">
              Remove now — delete the content at once. <b>This cannot be undone.</b>
            </span>
          </label>
          <p className="list-note" role="note">
            {removalRoomPreview(graceDays === 0, graceDays)}
          </p>
          {expediteNote && (
            <p className="list-note warning" role="note">
              {expediteNote}
            </p>
          )}
          <Field label="Reason" hint="Recorded in the audit trail, and shown to the other administrators.">
            <input required maxLength={500} value={reason} onChange={(e) => setReason(e.target.value)} />
          </Field>
          <div className="form-actions">
            <button type="submit" className="destructive" disabled={!ready || run.isPending}>
              {run.isPending ? "Removing…" : expedited ? "Ask to remove sooner…" : graceDays === 0 ? "Remove now…" : "Remove…"}
            </button>
            <button type="button" className="secondary" onClick={() => onDone(null)}>
              Back
            </button>
          </div>
        </form>
      )}
      {asking && (
        <TypedConfirmDialog
          title={graceDays === 0 ? "Delete this room's content now?" : "Schedule this room's removal?"}
          message={[removalRoomPreview(graceDays === 0, graceDays), expediteNote].filter(Boolean).join(" ")}
          prompt={`Type the room's label — ${room.label} — to confirm`}
          matches={(typed) => typed === room.label}
          confirmLabel={graceDays === 0 ? "Remove now" : "Remove"}
          busy={run.isPending}
          onCancel={() => setAsking(false)}
          onConfirm={() => {
            setAsking(false);
            run.mutate();
          }}
        />
      )}
      {!parkedOf(run.error) && <RefusalCard title="Not removed" error={run.error} />}
    </section>
  );
}

/** The community's room-removal settings: the minimum delay before a purge and the
 *  default grace period (`removal/settings/{show,update}/0.1`, VTI-APV-025). A raise takes
 *  effect at once; a lowered minimum takes another administrator's agreement, or waits out
 *  the minimum it replaces when nobody else could agree. Never moves a removal already
 *  scheduled. */
function RemovalSettingsForm({ onDone }: { onDone: (outcome: string | null) => void }) {
  const confirm = useConfirm();
  const queryClient = useQueryClient();
  const nameBook = useNameBook();
  const q = useRemovalSettings();
  const current = q.data?.settings;
  const [minimum, setMinimum] = useState<string | null>(null);
  const [fallback, setFallback] = useState<string | null>(null);
  const [reason, setReason] = useState("");
  const min = Number(minimum ?? current?.minimumGraceDays ?? "");
  const def = Number(fallback ?? current?.defaultGraceDays ?? "");
  const valid =
    Number.isInteger(min) && min >= 0 && min <= 365 && Number.isInteger(def) && def >= min && def <= 365;
  const lowering = current !== undefined && min < current.minimumGraceDays;
  const m = useMutation({
    mutationFn: () =>
      updateRemovalSettings(
        { minimumGraceDays: min, defaultGraceDays: def, reason: reason.trim() },
        gestureFromConfirm(confirm),
      ),
    onSuccess: (r) => {
      void queryClient.invalidateQueries({ queryKey: REMOVAL_SETTINGS_KEY });
      onDone(
        r.settings.pendingMinimum
          ? `Saved. The minimum of ${r.settings.pendingMinimum.minimumGraceDays} day(s) takes effect ${formatIso(r.settings.pendingMinimum.effectiveAt)}.`
          : `Saved: a minimum of ${r.settings.minimumGraceDays} and a default of ${r.settings.defaultGraceDays} day(s).`,
      );
    },
    onError: (err) => {
      if (parkedOf(err)) void queryClient.invalidateQueries({ queryKey: ["actions"] });
    },
  });
  return (
    <section className="card" aria-labelledby="community-room-removal-settings">
      <h3 id="community-room-removal-settings">Room-removal settings</h3>
      {q.error ? <RefusalCard title="Settings not read" error={q.error} /> : null}
      {current && (
        <p className="list-note" role="note">
          Now: a minimum of {current.minimumGraceDays} day(s) before a purge, a default of {current.defaultGraceDays}.
          {current.pendingMinimum &&
            ` A minimum of ${current.pendingMinimum.minimumGraceDays} day(s) takes effect ${formatIso(current.pendingMinimum.effectiveAt)}.`}
          {current.updatedBy && (
            <>
              {" "}
              Last changed by <NamedDid did={current.updatedBy} book={nameBook} />
              {current.updatedAt ? ` on ${formatIso(current.updatedAt)}` : ""}.
            </>
          )}
        </p>
      )}
      {parkedOf(m.error) ? (
        <>
          <ErrorOrParked title="Not saved" error={m.error} />
          <button type="button" className="secondary" onClick={() => onDone(null)}>
            Close
          </button>
        </>
      ) : (
        <form
          className="form-stack"
          onSubmit={(e) => {
            e.preventDefault();
            if (valid && reason.trim() !== "") m.mutate();
          }}
        >
          <Field
            label="Minimum delay before a purge (days)"
            hint="0 allows removing a room at once — for content that must go now."
          >
            <input
              inputMode="numeric"
              value={minimum ?? String(current?.minimumGraceDays ?? "")}
              onChange={(e) => setMinimum(e.target.value)}
            />
          </Field>
          <Field label="Default grace period (days)" error={valid ? undefined : "Whole days, 0 to 365; the default at least the minimum."}>
            <input
              inputMode="numeric"
              value={fallback ?? String(current?.defaultGraceDays ?? "")}
              onChange={(e) => setFallback(e.target.value)}
            />
          </Field>
          {lowering && (
            <p className="list-note warning" role="note">
              {q.data?.singleAdministratorMode
                ? "Lowering the minimum in single-administrator mode takes effect at once on your passkey, audited as critical."
                : "Lowering the minimum takes another administrator's agreement on the Actions list; with nobody else to agree, it takes effect once the current minimum has run."}
            </p>
          )}
          <Field label="Reason" hint="Recorded in the audit trail.">
            <input required maxLength={500} value={reason} onChange={(e) => setReason(e.target.value)} />
          </Field>
          <div className="form-actions">
            <button type="submit" className="primary" disabled={!valid || reason.trim() === "" || m.isPending}>
              {m.isPending ? "Saving…" : "Save"}
            </button>
            <button type="button" className="secondary" onClick={() => onDone(null)}>
              Back
            </button>
          </div>
        </form>
      )}
      {!parkedOf(m.error) && <RefusalCard title="Not saved" error={m.error} />}
    </section>
  );
}
