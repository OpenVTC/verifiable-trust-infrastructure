// One room the community owns, `/rooms/community/<roomId>` — the owner's view
// (`vtc/rooms/community/get/0.6`), its details, signal delay and record members (`…/update/0.5`), its state in its
// owner's lifecycle (archive, unarchive, remove — `CommunityRoomLifecycle.tsx`)
// and its members (`…/members/{list,add,remove}`).
//
// **What a room's state allows.** Only an active room admits members; a room
// being purged or removed is a read-only tombstone — no details are edited and no
// member is removed (there is nothing left to withdraw them from).
//
// **Its details** — label, description, tags — are how administrators tell the
// community's rooms apart, and the label and description are what a member
// offered a place sees. Edit details changes them with no gesture (they reach
// no key holder), audited with the earlier values and a reason; the page says
// who last changed them and when. The same form turns the room's **signal delay**
// on or off — whether this community, as host, waits a few random seconds before
// telling members' devices the room changed — saying what `none` gives up.
//
// **Admission is an offer.** Adding a member has the community's VTA issue the
// room's invitation, membership and authority credentials to them, and the VTC
// keeps those as an offer the member collects with their own VTA
// (`pnm rooms offers accept`); nothing is delivered, because a member's VTA has
// no inbound address. So the list says who was **offered** and who has
// **admitted** themselves by accepting, and an offer can be withdrawn.
//
// **Removal says what it does before it is signed** (members/remove producer
// item 1): the confirmation names the tier's consequences and the member's
// `validUntil`, before the document is signed and before the gesture bound to
// it. Its answer is reported from the structured members (`validUntil`,
// `epoch`), never as recalling what the member already read (item 2).
//
// Each change takes the requester's passkey (or step-up approver) bound to that
// one document, and is audited with its reason; none is parked.

import { useState } from "react";
import { Link, useParams } from "react-router-dom";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Pencil, UserMinus, UserPlus, Users } from "lucide-react";

import { useConfirm } from "@/components/ConfirmDialog";
import { CopyButton } from "@/components/CopyButton";
import { DataTable } from "@/components/DataTable";
import { EmptyState } from "@/components/EmptyState";
import { Field } from "@/components/Field";
import { NamedDid } from "@/components/NamedDid";
import { PageHeader } from "@/components/PageHeader";
import { Tabs } from "@/components/Tabs";
import { TypedConfirmDialog } from "@/components/TypedConfirmDialog";
import {
  MAX_DESCRIPTION,
  MEMBER_ACTIONS,
  addCommunityRoomMember,
  detailsUpdate,
  recordMembersOfGet,
  namesOn,
  repliesOn,
  signalDelayOfGet,
  parseTags,
  updateCommunityRoom,
  fetchCommunityRoom,
  roomProfileNotice,
  roomProfileStateOf,
  roomLifecycleOf,
  roomRenewalOf,
  roomStateOf,
  type RoomProfileState,
  fetchCommunityRoomMembers,
  type DepartureRemoval,
  removalOutcome,
  removalPreview,
  removeCommunityRoomMember,
  validUntilIn,
} from "@/lib/community-rooms-api";
import { formatDateTime, formatIso } from "@/lib/format";
import { useNameBook } from "@/lib/names";
import { gestureFromConfirm } from "@/lib/signed-act";
import { useToast } from "@/lib/toast";
import { useLivePollMs } from "@/lib/use-live-events";
import { useCan } from "@/lib/viewer";
import type {
  CommunityRoom,
  CommunityRoomMember,
  CommunityRoomMemberAction,
  CommunityRoomMemberState,
  SignalDelay,
} from "@/lib/wire-types";

import { RefusalCard } from "./CommunityRefusal";
import { AuthorityExpiry, COMMUNITY_ROOMS_KEY, RenewalFailing, TagChips } from "./CommunityRooms";
import { RoomLifecycle } from "./CommunityRoomLifecycle";
import {
  COMMUNITY_PATH,
  LifecyclePill,
  SIGNAL_DELAY_NONE_TRADE_OFF,
  SIGNAL_DELAY_RANDOMISED_MEANS,
  NamesChoice,
  RepliesChoice,
  SignalDelayChoice,
  TIER_BLURB,
  roomPath,
  type Tier,
} from "./shared";

/** The Audit trail (`plugins/audit.tsx`). It has no per-room filter: a
 *  community room's audit row names the room in its event data, not its
 *  `target`, which is all the trail's search reads. */
const AUDIT_PATH = "/audit";

type StateFilter = "all" | CommunityRoomMemberState;

const STATE_FILTERS: { id: StateFilter; label: string }[] = [
  { id: "all", label: "All" },
  { id: "offered", label: "Offered" },
  { id: "admitted", label: "Admitted" },
  { id: "suspended", label: "Suspended" },
  { id: "removed", label: "Removed" },
];

/** How long an admission lasts unless the administrator says otherwise. */
const DEFAULT_VALID_DAYS = 90;

export function CommunityRoomDetail() {
  // Already decoded by the router; decoding again could change the identifier.
  const { roomId = "" } = useParams();
  const pollMs = useLivePollMs("communityRooms");
  const q = useQuery({
    queryKey: [...COMMUNITY_ROOMS_KEY, "get", roomId],
    queryFn: () => fetchCommunityRoom(roomId),
    enabled: roomId !== "",
    // Slow while the stream carries `communityRooms`, whose hint re-reads it.
    refetchInterval: pollMs,
  });
  const trail = [{ label: "Community rooms", to: COMMUNITY_PATH }, { label: q.data?.room.label ?? "Room" }];

  if (q.isPending) {
    return (
      <section className="page">
        <PageHeader title="Community room" trail={trail} />
        <section className="card">
          <p>Reading the room…</p>
        </section>
      </section>
    );
  }
  if (q.isError) {
    return (
      <section className="page">
        <PageHeader title="Community room" trail={trail} />
        <RefusalCard title="The room could not be read" error={q.error} />
        <p>
          <Link to={COMMUNITY_PATH}>Back to community rooms</Link>
        </p>
      </section>
    );
  }
  const room = q.data.room;
  return (
    <section className="page">
      <PageHeader
        title={room.label}
        trail={trail}
        lead={
          room.description ??
          "A room this community owns. Its VTA holds the room's keys; the community admits and removes its members."
        }
      />
      <RoomFacts
        room={room}
        signalDelay={signalDelayOfGet(q.data)}
        recordMembers={recordMembersOfGet(q.data)}
        renewal={roomRenewalOf(q.data.ext)}
        profile={roomProfileStateOf(q.data.ext)}
      />
      <RoomLifecycle room={room} lifecycle={roomLifecycleOf(q.data.ext)} openOffers={room.offered} />
      <Members room={room} />
    </section>
  );
}

function RoomFacts({
  room,
  signalDelay,
  recordMembers,
  renewal,
  profile,
}: {
  room: CommunityRoom;
  signalDelay: SignalDelay;
  recordMembers: string[];
  renewal: ReturnType<typeof roomRenewalOf>;
  profile: RoomProfileState | null;
}) {
  const nameBook = useNameBook();
  const hostAdmin = useCan("vtc.rooms.admin", "*");
  const auditor = useCan("vtc.audit.read", "*");
  const [editing, setEditing] = useState(false);
  const r = room.room;
  // A room being purged or removed is a tombstone: nothing of it changes.
  const tombstone = roomStateOf(room) === "purging" || roomStateOf(room) === "removed";
  return (
    <section className="card">
      <div className="rooms-toolbar">
        <h2>Room</h2>
        {!editing && !tombstone && (
          <button type="button" className="secondary" onClick={() => setEditing(true)}>
            <Pencil size={14} aria-hidden="true" /> Edit details
          </button>
        )}
      </div>
      {editing && (
        <EditDetails
          room={room}
          signalDelay={signalDelay}
          recordMembers={recordMembers}
          onDone={() => setEditing(false)}
        />
      )}
      <dl className="rooms-facts">
        <dt>Description</dt>
        <dd>
          {room.description ? (
            <span className="rooms-description">{room.description}</span>
          ) : (
            <span className="muted">None — members offered a place see only its label.</span>
          )}
        </dd>
        <dt>Tags</dt>
        <dd>
          {room.tags?.length ? <TagChips tags={room.tags} /> : <span className="muted">None</span>}
          <div className="muted rooms-sub">For administrators only; never shown to members.</div>
        </dd>
        {room.detailsUpdatedAt && room.detailsUpdatedBy && (
          <>
            <dt>Details last changed</dt>
            <dd>
              <NamedDid did={room.detailsUpdatedBy} book={nameBook} /> on {formatIso(room.detailsUpdatedAt)}
              <div className="muted rooms-sub">Earlier values, and why they changed, are in the audit log.</div>
            </dd>
          </>
        )}
        <dt>Identifier</dt>
        <dd>
          <code className="rooms-id">{r.roomId}</code> <CopyButton value={r.roomId} label="Copy the room's DID" />
        </dd>
        <dt>Tier</dt>
        <dd>
          {r.visibility}
          <div className="muted rooms-sub">{TIER_BLURB[r.visibility as Tier]}</div>
        </dd>
        <dt>Lifecycle</dt>
        <dd>
          <LifecyclePill value={r.lifecycle} /> epoch {r.epoch}
        </dd>
        <dt>Watch signals</dt>
        <dd>
          {signalDelay === "none" ? "Sent at once" : "Sent after a short random wait"}
          <div className="muted rooms-sub">
            {signalDelay === "none"
              ? `Turned off, as for a room members talk in. ${SIGNAL_DELAY_NONE_TRADE_OFF}`
              : SIGNAL_DELAY_RANDOMISED_MEANS}{" "}
            Change it with Edit details.
          </div>
        </dd>
        <dt>Replies and reactions</dt>
        <dd>
          {repliesOn(recordMembers) ? "On" : "Off"}
          <div className="muted rooms-sub">
            {repliesOn(recordMembers)
              ? "Members can reply to and react to messages."
              : "Members' messages carry no replies or reactions."}{" "}
            As the room&rsquo;s profile listed them when this community last wrote it. Change it with
            Edit details.
          </div>
        </dd>
        <dt>Members&rsquo; names</dt>
        <dd>
          {namesOn(recordMembers) ? "On" : "Off"}
          <div className="muted rooms-sub">
            {namesOn(recordMembers)
              ? "Members' display names show in this room."
              : "Members show by the end of their DID."}{" "}
            Change it with Edit details.
          </div>
        </dd>
        <dt>Members</dt>
        <dd>
          {room.admitted} admitted, {room.offered} offered
          {room.suspended ? `, ${room.suspended} suspended` : ""}
        </dd>
        {profile && (
          <>
            <dt>Name in the room</dt>
            <dd>
              <RoomProfileFact profile={profile} />
            </dd>
          </>
        )}
        <dt>Community&rsquo;s authority until</dt>
        <dd>
          <AuthorityExpiry until={room.ownerAuthorityValidUntil} />
          <RenewalFailing renewal={renewal} />
          <div className="muted rooms-sub">
            After this the community can no longer admit or remove anyone here. The VTC renews it at
            the community&rsquo;s VTA
            {renewal?.renewWithinDays ? ` from ${renewal.renewWithinDays} days before it lapses` : " before it lapses"}
            {renewal?.lastRenewedAt ? `; last renewed ${formatIso(renewal.lastRenewedAt)}` : ""}.
          </div>
        </dd>
        {room.storageConfig && (
          <>
            <dt>Storage</dt>
            <dd>
              <code>{room.storageConfig}</code>
            </dd>
          </>
        )}
        <dt>Created</dt>
        <dd>
          {formatDateTime(r.createdAt)}
          {room.createdBy && (
            <>
              {" "}
              by <NamedDid did={room.createdBy} book={nameBook} />
            </>
          )}
        </dd>
      </dl>
      {auditor && (
        <p className="muted rooms-sub">
          What was done to it, and by whom: the <Link to={AUDIT_PATH}>Audit trail</Link>. It
          cannot be filtered to one room yet — filter it by <code>CommunityRoomChanged</code>.
        </p>
      )}
      {hostAdmin && (
        <p className="muted rooms-sub">
          Its usage, limits and storage, as this community hosts it:{" "}
          <Link to={roomPath(r.roomId)}>the room on the Rooms tab</Link>.
        </p>
      )}
    </section>
  );
}

/** Change the room's label, description, tags, signal delay and whether its members may
 *  reply and react and show their names. Only what differs is sent; each replaces what the room has. */
function EditDetails({
  room,
  signalDelay: currentDelay,
  recordMembers: currentMembers,
  onDone,
}: {
  room: CommunityRoom;
  signalDelay: SignalDelay;
  recordMembers: string[];
  onDone: () => void;
}) {
  const confirm = useConfirm();
  const toast = useToast();
  const queryClient = useQueryClient();
  const [label, setLabel] = useState(room.label);
  const [description, setDescription] = useState(room.description ?? "");
  const [tagText, setTagText] = useState((room.tags ?? []).join(", "));
  const [signalDelay, setSignalDelay] = useState<SignalDelay>(currentDelay);
  const [replies, setReplies] = useState(repliesOn(currentMembers));
  const [names, setNames] = useState(namesOn(currentMembers));
  const [reason, setReason] = useState("");

  const parsed = parseTags(tagText);
  const tagError = "error" in parsed ? parsed.error : undefined;
  const payload =
    "tags" in parsed && label.trim() !== ""
      ? detailsUpdate(
          room,
          { label, description, tags: parsed.tags, signalDelay, repliesAndReactions: replies, memberNames: names, reason },
          currentDelay,
          currentMembers,
        )
      : null;
  const ready = payload !== null && reason.trim() !== "";

  const save = useMutation({
    mutationFn: () => updateCommunityRoom(payload!, gestureFromConfirm(confirm)),
    onSuccess: (r) => {
      toast.push(
        "success",
        r.changed ? `Saved the details of “${r.room.label}”.` : "Nothing to change: the room already had those details.",
      );
      const notice = roomProfileNotice(r.roomProfile);
      if (notice) toast.push("info", notice);
      void queryClient.invalidateQueries({ queryKey: COMMUNITY_ROOMS_KEY });
      onDone();
    },
  });

  return (
    <section className="card" aria-labelledby="edit-community-room-details">
      <h3 id="edit-community-room-details">Edit details</h3>
      <p className="muted">
        What administrators keep track of this room by. The label and description are also what a
        member offered a place sees. Nothing reaches the room&rsquo;s keys or anyone&rsquo;s access,
        so this takes no passkey; it is audited with the earlier values and your reason.
      </p>
      <form
        className="form-stack"
        onSubmit={(e) => {
          e.preventDefault();
          if (ready) save.mutate();
        }}
      >
        <Field label="Label" hint="Not personal data.">
          <input required maxLength={128} value={label} onChange={(e) => setLabel(e.target.value)} />
        </Field>
        <Field
          label="Description"
          hint={`What the room is for, in plain text (up to ${MAX_DESCRIPTION} characters). Empty removes it.`}
        >
          <textarea
            rows={3}
            maxLength={MAX_DESCRIPTION}
            value={description}
            onChange={(e) => setDescription(e.target.value)}
          />
        </Field>
        <Field
          label="Tags"
          hint="Up to 8, separated by commas: lower-case letters, digits and hyphens. For administrators only."
          error={tagError}
        >
          <input placeholder="board, finance" value={tagText} onChange={(e) => setTagText(e.target.value)} />
        </Field>
        <SignalDelayChoice name="edit-community-room-signal-delay" value={signalDelay} onChange={setSignalDelay} />
        <RepliesChoice checked={replies} onChange={setReplies} />
        <NamesChoice checked={names} onChange={setNames} />
        <Field label="Reason" hint="Recorded in the audit trail.">
          <input required maxLength={500} value={reason} onChange={(e) => setReason(e.target.value)} />
        </Field>
        <div className="form-actions">
          <button type="submit" className="primary" disabled={!ready || save.isPending}>
            {save.isPending ? "Saving…" : "Save details"}
          </button>
          <button type="button" className="secondary" onClick={onDone}>
            Cancel
          </button>
        </div>
        {payload === null && !tagError && label.trim() !== "" && (
          <p className="muted rooms-sub">Nothing has changed yet.</p>
        )}
      </form>
      <RefusalCard title="Not saved" error={save.error} />
    </section>
  );
}

function Members({ room }: { room: CommunityRoom }) {
  const roomId = room.room.roomId;
  const [filter, setFilter] = useState<StateFilter>("all");
  const [adding, setAdding] = useState(false);
  const [removed, setRemoved] = useState<{ outcome: string | null; error: unknown }>({
    outcome: null,
    error: null,
  });
  const pollMs = useLivePollMs("communityRooms");
  const q = useQuery({
    queryKey: [...COMMUNITY_ROOMS_KEY, "members", roomId, filter],
    queryFn: () => fetchCommunityRoomMembers(roomId, filter === "all" ? undefined : filter),
    refetchInterval: pollMs,
  });
  const items = q.data?.items ?? [];
  const departures = q.data?.departures ?? [];
  const state = roomStateOf(room);
  // Only an active room admits anyone (`members/add/0.2` `wrongState`).
  const admits = state === "active";
  const tombstone = state === "purging" || state === "removed";

  return (
    <section className="card" aria-labelledby="community-room-members">
      <div className="rooms-toolbar">
        <h2 id="community-room-members">Members</h2>
        {!adding && admits && (
          <button className="primary" type="button" onClick={() => setAdding(true)}>
            <UserPlus size={14} aria-hidden="true" /> Add a member
          </button>
        )}
      </div>
      <p className="muted">
        Adding a member makes them an <b>offer</b>: the room&rsquo;s credentials, kept here for them
        to collect with their own VTA (<code>pnm rooms offers accept</code>). They are{" "}
        <b>admitted</b> once they accept.
      </p>
      {!admits && (
        <p className="muted rooms-sub">
          {tombstone
            ? "This room was removed: these records are its history."
            : "This room admits no one until it is active again."}
        </p>
      )}
      {adding && admits && <AddMember room={room} onDone={() => setAdding(false)} />}
      <Tabs variant="segmented" label="Show" items={STATE_FILTERS} value={filter} onChange={setFilter} />
      {q.isPending && <p>Reading the members…</p>}
      {q.isError && <RefusalCard title="The members could not be read" error={q.error} />}
      {q.data && items.length === 0 && (
        <EmptyState icon={Users} title={filter === "all" ? "Nobody yet" : `Nobody ${filter}`} compact />
      )}
      {removed.outcome && (
        <p className="success" role="status">
          {removed.outcome}
        </p>
      )}
      <RefusalCard title="Not removed" error={removed.error} />
      {departures.length > 0 && <DepartureNotice departures={departures} />}
      {items.length > 0 && (
        <MembersTable
          room={room}
          members={items}
          removable={!tombstone}
          leaving={new Set(departures.map((d) => d.member))}
          onRemoved={(outcome, error) => setRemoved({ outcome, error })}
        />
      )}
      {q.data?.truncated && <p className="muted rooms-sub">More members exist than this page reads.</p>}
    </section>
  );
}

function stateChip(state: CommunityRoomMemberState) {
  const tone = state === "admitted" ? "success" : state === "offered" || state === "suspended" ? "warning" : "";
  return <span className={`chip ${tone}`}>{state}</span>;
}

const CAUSES: Record<string, string> = {
  left: "left the community",
  removed: "was removed from the community",
  aclRemoved: "no longer has an entry at the community",
  expired: "has an entry that expired",
  suspended: "has a suspended entry",
};

/** Members who left the community, whom its worker is removing from this room. A
 *  removal the VTA has not yet answered is retried; the last error says why. */
function DepartureNotice({ departures }: { departures: DepartureRemoval[] }) {
  const nameBook = useNameBook();
  return (
    <div className="list-note" role="status" aria-label="Leaving">
      <p>
        Being removed because they left the community — no action needed; a removal the
        community&rsquo;s VTA has not answered is retried.
      </p>
      <ul>
        {departures.map((d) => (
          <li key={d.member}>
            <NamedDid did={d.member} book={nameBook} /> {CAUSES[d.cause] ?? d.cause} (
            {formatIso(d.departedAt)}).
            {d.status === "retrying" && (
              <span className="muted">
                {" "}
                {d.attempts} attempt{d.attempts === 1 ? "" : "s"} so far; next {formatIso(d.nextAttemptAt)}
                {d.lastError ? ` — ${d.lastError}` : ""}
              </span>
            )}
          </li>
        ))}
      </ul>
    </div>
  );
}

function MembersTable({
  room,
  members,
  removable,
  leaving,
  onRemoved,
}: {
  room: CommunityRoom;
  members: CommunityRoomMember[];
  /** Whether a member can still be removed: not once the room is purged. */
  removable: boolean;
  leaving: Set<string>;
  onRemoved: (outcome: string | null, err: unknown) => void;
}) {
  const nameBook = useNameBook();
  return (
    <DataTable
      columns={[
        { key: "member", label: "Member" },
        { key: "state", label: "State" },
        { key: "actions", label: "Actions" },
        { key: "valid", label: "Valid until" },
        { key: "when", label: "When" },
        { key: "remove", label: "" },
      ]}
    >
      {members.map((m) => (
        <tr key={m.member}>
          <td>
            <NamedDid did={m.member} book={nameBook} />
          </td>
          <td>
            {stateChip(m.state)}
            {leaving.has(m.member) && m.state !== "removed" && (
              <span className="chip warning" title="Left the community: being removed">
                leaving
              </span>
            )}
          </td>
          <td>{m.actions.join(", ")}</td>
          <td>{formatIso(m.validUntil)}</td>
          <td className="muted">
            offered {formatIso(m.offeredAt)}
            {m.admittedAt && <div className="rooms-sub">admitted {formatIso(m.admittedAt)}</div>}
            {m.suspendedAt && <div className="rooms-sub">suspended {formatIso(m.suspendedAt)}</div>}
            {m.removedAt && <div className="rooms-sub">removed {formatIso(m.removedAt)}</div>}
          </td>
          <td>
            {removable && m.state !== "removed" && <RemoveMember room={room} member={m} onResult={onRemoved} />}
          </td>
        </tr>
      ))}
    </DataTable>
  );
}

function useMembersChanged() {
  const queryClient = useQueryClient();
  return () => void queryClient.invalidateQueries({ queryKey: COMMUNITY_ROOMS_KEY });
}

function AddMember({ room, onDone }: { room: CommunityRoom; onDone: () => void }) {
  const confirm = useConfirm();
  const toast = useToast();
  const changed = useMembersChanged();
  const [member, setMember] = useState("");
  const [actions, setActions] = useState<CommunityRoomMemberAction[]>(["read", "write"]);
  const [days, setDays] = useState(String(DEFAULT_VALID_DAYS));
  const [reason, setReason] = useState("");

  const n = Number(days);
  const daysValid = Number.isInteger(n) && n >= 1 && n <= 3650;
  const did = member.trim();
  const ready = did.startsWith("did:") && actions.length > 0 && daysValid && reason.trim() !== "";

  const add = useMutation({
    mutationFn: () =>
      addCommunityRoomMember(
        {
          roomId: room.room.roomId,
          member: did,
          actions,
          validUntil: validUntilIn(n),
          reason: reason.trim(),
        },
        gestureFromConfirm(confirm),
      ),
    onSuccess: (r) => {
      toast.push(
        "success",
        `Offered ${r.member.member} a place in “${room.label}”. They are admitted once they accept it.`,
      );
      changed();
      onDone();
    },
  });

  const toggle = (a: CommunityRoomMemberAction) =>
    setActions((cur) => (cur.includes(a) ? cur.filter((x) => x !== a) : [...cur, a]));

  return (
    <section className="card" aria-labelledby="add-community-room-member">
      <h3 id="add-community-room-member">Add a member</h3>
      <form
        className="form-stack"
        onSubmit={(e) => {
          e.preventDefault();
          if (ready) add.mutate();
        }}
      >
        <Field label="Member" hint="An active member of this community, by the DID they are a member under.">
          <input
            required
            placeholder="did:webvh:…"
            value={member}
            onChange={(e) => setMember(e.target.value)}
          />
        </Field>
        <fieldset className="choice-group inline">
          <legend className="field-label">Actions</legend>
          {MEMBER_ACTIONS.map((a) => (
            <label key={a.id} className="checkbox" title={a.hint}>
              <input type="checkbox" checked={actions.includes(a.id)} onChange={() => toggle(a.id)} />
              <span className="checkbox-text">{a.id}</span>
            </label>
          ))}
        </fieldset>
        <Field
          label="Valid for (days)"
          hint={
            daysValid
              ? `Until ${formatIso(validUntilIn(n))}.${room.room.visibility === "open" ? " On an open room removal withdraws nothing cryptographically, so keep this short." : ""}`
              : undefined
          }
          error={daysValid ? undefined : "A whole number of days, 1 to 3650."}
        >
          <input inputMode="numeric" value={days} onChange={(e) => setDays(e.target.value)} />
        </Field>
        <Field label="Reason" hint="Recorded in the audit trail.">
          <input required maxLength={500} value={reason} onChange={(e) => setReason(e.target.value)} />
        </Field>
        <div className="form-actions">
          <button type="submit" className="primary" disabled={!ready || add.isPending}>
            {add.isPending ? "Offering…" : "Offer a place"}
          </button>
          <button type="button" className="secondary" onClick={onDone}>
            Cancel
          </button>
        </div>
      </form>
      <RefusalCard title="Not added" error={add.error} />
    </section>
  );
}

function RemoveMember({
  room,
  member,
  onResult,
}: {
  room: CommunityRoom;
  member: CommunityRoomMember;
  /** What became of it — shown above the table, where it stays to be read. */
  onResult: (outcome: string | null, err: unknown) => void;
}) {
  const confirm = useConfirm();
  const changed = useMembersChanged();
  const [asking, setAsking] = useState(false);
  const withdrawing = member.state === "offered";
  const remove = useMutation({
    mutationFn: (reason: string) =>
      removeCommunityRoomMember(
        { roomId: room.room.roomId, member: member.member, reason },
        gestureFromConfirm(confirm),
      ),
    onMutate: () => onResult(null, null),
    onSuccess: (r) => {
      onResult(removalOutcome(r), null);
      changed();
    },
    onError: (err) => onResult(null, err),
  });
  return (
    <>
      <button
        type="button"
        className="secondary"
        disabled={remove.isPending}
        onClick={() => setAsking(true)}
      >
        <UserMinus size={14} aria-hidden="true" /> {withdrawing ? "Withdraw" : "Remove"}
      </button>
      {asking && (
        // What removal does on this tier, and until when the member's
        // authority is honoured, shown before anything is signed.
        <TypedConfirmDialog
          title={withdrawing ? "Withdraw this offer?" : "Remove this member?"}
          message={removalPreview(room.room.visibility, member)}
          prompt="Reason (recorded in the audit trail)"
          matches={(typed) => typed.trim() !== "" && typed.trim().length <= 500}
          confirmLabel={withdrawing ? "Withdraw" : "Remove"}
          busy={remove.isPending}
          onCancel={() => setAsking(false)}
          onConfirm={(typed) => {
            setAsking(false);
            remove.mutate(typed.trim());
          }}
        />
      )}
    </>
  );
}

/** Whether the room's own profile — its label and description, sealed inside the room
 *  so its members can read what it is — has been written there by the community's VTA. */
function RoomProfileFact({ profile }: { profile: RoomProfileState }) {
  if (profile.state === "written") {
    return (
      <span className="muted">
        Written into the room{profile.writtenAt ? ` ${formatIso(profile.writtenAt)}` : ""}: members see this
        label and description as the room&rsquo;s name.
      </span>
    );
  }
  if (profile.state === "pending") {
    return (
      <span>
        Not written into the room yet — the VTC keeps trying
        {profile.nextAttemptAt ? ` (next ${formatIso(profile.nextAttemptAt)})` : ""}.
        {profile.lastError && <div className="muted rooms-sub">Last attempt: {profile.lastError}</div>}
      </span>
    );
  }
  return (
    <span className="muted">
      Never written: this room was made before rooms carried their own name. The next edit of its details writes it.
    </span>
  );
}
