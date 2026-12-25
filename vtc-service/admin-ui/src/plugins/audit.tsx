// Audit trail viewer.
//
// Sends signed `audit/list/0.2` documents. Super-admin only — the VTC
// refuses anyone else with `permissionDenied`, rendered as a toast.
//
// Pagination is forward-only ("Show older" button). The page shows
// timestamp + event-kind + actor/target DIDs + a collapsible JSON
// detail panel per row. Auto-refreshes when the operator clicks
// Refresh — we deliberately don't poll, because the audit log can
// grow large and a poll would refetch the whole page each tick.

import { useEffect, useMemo, useState } from "react";
import { useQuery } from "@tanstack/react-query";
import { ClipboardList, RefreshCw } from "lucide-react";

import { postSignedRead } from "@/lib/api";
import { formatIso } from "@/lib/format";
import { useNameBook } from "@/lib/names";
import { DataTable } from "@/components/DataTable";
import { EmptyState } from "@/components/EmptyState";
import { Field } from "@/components/Field";
import { NamedDid } from "@/components/NamedDid";
import { PageHeader } from "@/components/PageHeader";
import { Switch } from "@/components/Switch";
import { useToast } from "@/lib/toast";

// Human-readable label per event kind. Falls through to the
// camelCase tag for variants we haven't catalogued yet (new event
// types just show as raw kind until this map is updated, which is a
// quieter failure mode than throwing).
const EVENT_DESCRIPTIONS: Record<string, string> = {
  AdminUiServed: "Admin UI bundle pinned at daemon boot",
  CommunityInstalled: "Community installation completed",
  EmergencyBootstrapInvoked: "Emergency bootstrap triggered",
  AdminPasskeyRegistered: "Admin registered a passkey",
  AdminPasskeyRevoked: "Admin revoked a passkey",
  AdminConsoleKeyEnrolled: "Admin enrolled a console signing key",
  AdminConsoleKeyRevoked: "Admin revoked a console signing key",
  ConfigChanged: "Daemon configuration changed",
  ConfigReloaded: "Daemon configuration reloaded",
  RestartRequested: "Daemon restart requested",
  CommunityProfileUpdated: "Community profile updated",
  AuditKeyRotated: "Audit key rotated",
  MemberUpdated: "Member record updated",
  MemberCredentialsRead: "Admin read a member's credential bodies",
  RoleChanged: "Member role changed",
  AdminPromoted: "Member promoted to admin",
  AuthSteppedUp: "Session stepped up with a passkey",
  OperationStepUpRecorded: "Passkey gesture recorded for one operation",
  TaskConsentRecorded: "Admin consent step recorded",
  AclBreakGlassWritten: "ACL changed offline (break-glass)",
  StepUpPasskeyChanged: "Member step-up passkey changed",
  JoinRequestSubmitted: "Applicant submitted a join request",
  JoinRequestApproved: "Join request approved",
  JoinRequestRejected: "Join request rejected",
  MemberAdded: "New member joined",
  MemberRemoved: "Member removed from community",
  PolicyUploaded: "Policy revision uploaded",
  PolicyActivated: "Policy activated for a purpose",
  VmcIssued: "Membership credential (VMC) issued",
  VecIssued: "Role or statement credential issued",
  MembershipRenewed: "Membership renewed",
  StatusListFlipped: "Status-list bit flipped",
  DidRotated: "Member rotated their DID",
  RegistryStatusChanged: "Trust-registry reachability changed",
  RegistrySyncSucceeded: "Trust-registry sync succeeded",
  RegistrySyncFailed: "Trust-registry sync failed",
  RegistryRecordPolicyOverride: "Registry record disposition overridden",
  CrossCommunitySessionMinted: "Cross-community session issued",
  VrcPublished: "Relationship credential (VRC) published",
  VrcRevoked: "Relationship credential revoked",
  VrcSuspended: "Relationship credential suspended",
  VrcRestored: "Relationship credential restored",
  VrcSuperseded: "Relationship credential superseded",
  PersonhoodAsserted: "Personhood asserted",
  PersonhoodRevoked: "Personhood revoked",
  CustomEndorsementIssued: "Custom endorsement issued",
  CustomEndorsementRevoked: "Custom endorsement revoked",
  EndorsementTypeRegistered: "Accepted predicate registered",
  EndorsementTypeDeleted: "Accepted predicate deleted",
  WebsiteFileWritten: "Public website file written",
  WebsiteFileDeleted: "Public website file deleted",
  WebsiteBundleDeployed: "Public website bundle deployed",
  WebsiteGenerationRolledBack: "Public website rolled back",
  AuthorityReducedUnopposed: "Unrestricted admin's authority reduced unopposed (VTI-APV-019)",
  AclMigrated: "ACL rows migrated to role-based administration at boot",
  AdminActionBurst: "Admin raised a burst of actions for approval",
  AdminActionEffect: "An approved action's operation took effect",
  SingleAdminMode:
    "Single-administrator mode: in effect, changed, a consent waived, or a git self-grant waived (VTI-APV-022)",
  AdminRoleDefined: "Custom administrative role defined",
  AdminRoleDeleted: "Custom administrative role deleted",
  AclKeyRotated: "ACL entry rolled to a new key",
  AclDependant: "Departed writer's dependant transferred, suspended, re-established or withdrawn",
  CapabilityModuleChanged:
    "Capability module enabled, disabled, or projected to the trust registry",
  NotificationRelayDecided:
    "Administrator decided to relay a received notification to members (the members reached are never recorded)",
  NetworkMembershipChanged:
    "Verifiable Trust Network joined, repudiated or left, a group registered for a network role, or a network broadcast relayed to a group",
};

// Events that fire on a schedule or at daemon-internal lifecycle
// transitions, not in response to an operator/member action. The
// audit log keeps them for security pinning + completeness, but the
// default UI filters them so "who did what" reads cleanly.
const SYSTEM_EVENT_KINDS = new Set([
  "AdminUiServed",
  "RegistryStatusChanged",
  "RegistrySyncSucceeded",
  "RegistrySyncFailed",
]);

const TRUST_TASK = "https://trusttasks.org/spec/audit/list/0.2";

import type { AuditEntry, AuditListResponse } from "@/lib/wire-types";

/**
 * Did RTBF redact this envelope's target?
 *
 * `ext` is typed open by the schema — vendor-namespaced extension members are
 * the point of it — so the marker inside cannot be read off the generated type
 * and is narrowed here instead. Deliberately a function rather than a widened
 * `AuditEntry`: keeping the assumption at the one place that depends on it
 * leaves the rest of the console reading the daemon's shape unmodified.
 */
function rtbfRedacted(env: AuditEntry): boolean {
  const vtc = (env.ext as Record<string, unknown> | undefined)?.["vtc"];
  return Boolean(
    vtc && typeof vtc === "object" && "targetDidHash" in vtc,
  );
}
async function fetchAuditPage(
  cursor: string | null,
  pageSize: number,
): Promise<AuditListResponse> {
  return postSignedRead<AuditListResponse>(TRUST_TASK, {
    limit: pageSize,
    ...(cursor ? { cursor } : {}),
  });
}

export function Audit() {
  const [cursor, setCursor] = useState<string | null>(null);
  const [items, setItems] = useState<AuditEntry[]>([]);
  const [nextCursor, setNextCursor] = useState<string | null>(null);
  const [showSystem, setShowSystem] = useState(false);
  const [filterText, setFilterText] = useState("");
  const toast = useToast();

  const query = useQuery({
    queryKey: ["audit", cursor],
    queryFn: () => fetchAuditPage(cursor, 50),
    staleTime: 0,
  });

  // Accumulate pages: first page replaces, subsequent appends. We
  // could let TanStack manage this with `useInfiniteQuery` instead,
  // but the read-once pattern keeps it simpler.
  useEffect(() => {
    if (!query.data) return;
    if (cursor === null) {
      setItems(query.data.entries);
    } else {
      setItems((prev) => [...prev, ...query.data!.entries]);
    }
    setNextCursor(query.data.nextCursor ?? null);
  }, [query.data, cursor]);

  useEffect(() => {
    if (query.error) toast.pushFromError(query.error, "Failed to load audit");
  }, [query.error, toast]);

  // Visible items = the accumulated set minus system events (when
  // hidden) minus rows that don't match the free-text filter.
  // Filter matches against event kind, description, and either DID
  // — case-insensitive substring so an operator pasting half a DID
  // still finds the row.
  const visibleItems = useMemo(() => {
    const needle = filterText.trim().toLowerCase();
    return items.filter((env) => {
      const kind = env.action;
      if (!showSystem && SYSTEM_EVENT_KINDS.has(kind)) return false;
      if (!needle) return true;
      const haystack = [
        kind,
        EVENT_DESCRIPTIONS[kind] ?? "",
        env.actor ?? "",
        env.target ?? "",
      ]
        .join(" ")
        .toLowerCase();
      return haystack.includes(needle);
    });
  }, [items, showSystem, filterText]);

  const hiddenCount = items.length - visibleItems.length;

  return (
    <section className="page">
      <PageHeader
        lead={
          <>
            Tamper-evident operations log. Newest first. Super-admin only —
            envelopes carry plaintext actor / target DIDs until an RTBF
            redaction nulls them.
          </>
        }
      />

      <section className="card">
        <div className="toolbar">
          <Field label="Filter" inline>
            <input
              type="search"
              placeholder="kind, description, actor or target DID"
              value={filterText}
              onChange={(e) => setFilterText(e.target.value)}
            />
          </Field>
          <Switch
            className="audit-system-toggle"
            label="Show system events"
            checked={showSystem}
            onChange={(e) => setShowSystem(e.target.checked)}
          />
          <span className="muted">
            {visibleItems.length} of {items.length}
            {hiddenCount > 0 ? ` (${hiddenCount} filtered)` : ""}
            {nextCursor ? ", more available" : ""}
          </span>
          <div className="spacer" />
          <button
            type="button"
            className="secondary"
            disabled={query.isFetching && cursor === null}
            aria-busy={query.isFetching && cursor === null}
            onClick={async () => {
              // Refresh resets the accumulator + re-fetches the first
              // page. We can't lean on the `useEffect` below to wire
              // the response into state: React Query's default
              // `structuralSharing` keeps `query.data` byte-stable
              // when the response is identical, so the effect's
              // dependency array never sees a new reference and the
              // post-clear `setItems([])` would stick. Pull the
              // result out of `refetch()`'s promise and assign
              // explicitly instead.
              setCursor(null);
              setItems([]);
              setNextCursor(null);
              const result = await query.refetch();
              if (result.data) {
                setItems(result.data.entries);
                setNextCursor(result.data.nextCursor ?? null);
              }
            }}
          >
            <RefreshCw size={14} aria-hidden="true" />
            {query.isFetching && cursor === null ? "Refreshing…" : "Refresh"}
          </button>
        </div>
      </section>

      <section className="card">
        {/* Cursor-paged, newest first: no column sorts, since sorting the
            pages read so far would misrepresent the whole trail. */}
        <DataTable columns={AUDIT_COLUMNS}>
          {visibleItems.length === 0 && !query.isPending && (
            <tr>
              <td colSpan={5}>
                <EmptyState
                  icon={ClipboardList}
                  title={
                    items.length === 0
                      ? "No audit entries yet"
                      : "No entries match this filter"
                  }
                >
                  {items.length === 0
                    ? "Audit envelopes appear here once the community starts emitting events."
                    : "Clear the search box or enable system events to widen the view."}
                </EmptyState>
              </td>
            </tr>
          )}
          {query.isPending && cursor === null && (
            <tr>
              <td colSpan={5}>Loading…</td>
            </tr>
          )}
          {visibleItems.map((env) => (
            <AuditRow key={env.eventId} env={env} />
          ))}
        </DataTable>
        {nextCursor && (
          <div className="pagination">
            <button
              type="button"
              className="secondary"
              disabled={query.isFetching}
              aria-busy={query.isFetching && cursor !== null}
              onClick={() => setCursor(nextCursor)}
            >
              {query.isFetching && cursor !== null ? "Loading…" : "Show older"}
            </button>
          </div>
        )}
      </section>
    </section>
  );
}

const AUDIT_COLUMNS = [
  { key: "time", label: "Time" },
  { key: "event", label: "Event" },
  { key: "actor", label: "Actor" },
  { key: "target", label: "Target" },
  { key: "details", label: "" },
] as const;

function AuditRow({ env }: { env: AuditEntry }) {
  const nameBook = useNameBook();
  const [open, setOpen] = useState(false);
  const kind = env.action;
  const description = EVENT_DESCRIPTIONS[kind];
  return (
    <>
      <tr>
        <td title={env.recordedAt}>{formatIso(env.recordedAt)}</td>
        <td>
          <div className="audit-event">
            <span>{description ?? kind}</span>
            {description && <code className="muted audit-event-kind">{kind}</code>}
          </div>
        </td>
        <td>
          {env.actor ? (
            <NamedDid book={nameBook} did={env.actor} />
          ) : (
            <span className="muted" title="Redacted by RTBF">
              redacted
            </span>
          )}
        </td>
        <td>
          {env.target ? (
            <NamedDid book={nameBook} did={env.target} />
          ) : rtbfRedacted(env) ? (
            <span className="muted" title="Redacted by RTBF">
              redacted
            </span>
          ) : (
            <span className="muted">—</span>
          )}
        </td>
        <td>
          <button
            type="button"
            className="link"
            aria-expanded={open}
            onClick={() => setOpen((v) => !v)}
          >
            {open ? "Hide" : "Details"}
          </button>
        </td>
      </tr>
      {open && (
        <tr>
          <td colSpan={5}>
            <pre className="audit-detail">{formatEvent(env)}</pre>
          </td>
        </tr>
      )}
    </>
  );
}

// `eventKind` used to dig the serde tag out of the nested `event`
// object. Canonical `audit/list` hands back `action` as a plain string
// and the payload separately as `detail`, so the helper is gone.

function formatEvent(env: AuditEntry): string {
  try {
    return JSON.stringify(env, null, 2);
  } catch {
    return String(env);
  }
}

