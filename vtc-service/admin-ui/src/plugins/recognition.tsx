// Recognition plugin — the operator's view of the trust (recognition) graph.
//
// TRQP recognition is a per-DID query against the upstream trust registry (not
// a listable set), so this surfaces the configured-registry status plus a
// lookup tool: enter an issuer / community DID and see whether this community
// recognises it. That recognition verdict is what decides whether a third-party
// invitation issuer is trusted (M2).

import { useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { AlertTriangle, Check, X } from "lucide-react";

import {
  checkRecognition,
  discardSyncJob,
  fetchDiagnostics,
  retrySyncJob,
  type DriftEntry,
  type FailedSyncJob,
  type RecognitionCheck,
  type RetryTarget,
  type SyncJobsRetryResponse,
} from "@/lib/api";
import { useToast } from "@/lib/toast";
import { CopyButton } from "@/components/CopyButton";
import { DataTable } from "@/components/DataTable";
import { EmptyState } from "@/components/EmptyState";
import { Field } from "@/components/Field";
import { PageHeader } from "@/components/PageHeader";
import { Tabs } from "@/components/Tabs";
import { InfoTip } from "@/components/InfoTip";
import { fetchAllRegistryRecords } from "@/plugins/recognition/records";
import { pendingFoot, skipMessage } from "@/plugins/recognition/pending";
import { TrustRecords } from "@/plugins/recognition/TrustRecords";
import { useConfirm } from "@/components/ConfirmDialog";
import { formatIso, shortenDid } from "@/lib/format";

/** Protocol names as the specs write them, not as the wire encodes them. */
function protocolName(protocol: string): string {
  switch (protocol) {
    case "tsp":
      return "TSP";
    case "didcomm":
      return "DIDComm";
    case "rest":
      return "REST";
    default:
      return protocol;
  }
}

const FAILED_JOB_COLUMNS = [
  { key: "member", label: "Member" },
  { key: "operation", label: "Operation" },
  { key: "attempts", label: "Attempts" },
  { key: "gaveUp", label: "Gave up" },
  { key: "said", label: "Registry said" },
  { key: "actions", label: "Actions" },
] as const;

const DRIFT_COLUMNS = [
  { key: "member", label: "Member" },
  { key: "disagreement", label: "Disagreement" },
  { key: "ours", label: "Ours" },
  { key: "registry", label: "Registry" },
] as const;

/** The two answers the records card can enumerate. */
const RECORD_VIEWS = [
  { id: "registry", label: "Registry" },
  { id: "local", label: "Ours" },
] as const;

export function Recognition() {
  const toast = useToast();
  const [did, setDid] = useState("");
  // Which view the records table is showing. Defaults to the registry, the
  // same default the specification gives a caller who did not think about it:
  // the authoritative answer, not this community's belief about it.
  const [source, setSource] = useState<"registry" | "local">("registry");

  // Polled, not fetched once: the queue below is the live picture of a
  // background reconciler, and a snapshot frozen at page-load would show a
  // drained queue as permanently stuck (or a stuck one as briefly busy).
  const diagnostics = useQuery({
    queryKey: ["diagnostics"],
    queryFn: fetchDiagnostics,
    refetchInterval: 15_000,
  });

  const lookup = useMutation<RecognitionCheck, Error, string>({
    mutationFn: (d: string) => checkRecognition(d),
    onError: (e) => toast.pushFromError(e),
  });

  // Deliberately not polled, unlike diagnostics. Every `registry` read is a
  // live round trip to a third party — the specification forbids serving that
  // view from a cache — so a 15-second timer would put steady load on the
  // registry for a page someone left open. Refetch is an explicit act.
  //
  // A community with no trust registry configured (diagnostics carries no
  // `registryTransport`) has no registry view to ask for: the page says so
  // instead of sending a read the community can only refuse.
  const noRegistry = diagnostics.data !== undefined && !diagnostics.data.registryTransport;
  const records = useQuery({
    queryKey: ["registry-records", source],
    queryFn: () => fetchAllRegistryRecords(source),
    enabled: source === "local" || (diagnostics.data !== undefined && !noRegistry),
    refetchOnWindowFocus: false,
    retry: false,
  });
  const awaitingRecords = records.isPending && records.fetchStatus !== "idle";

  const queryClient = useQueryClient();
  // Both mutations refetch diagnostics rather than editing the cache: the
  // queue is the daemon's, the reconciler may have moved it between the
  // click and the answer, and a locally-patched row would show an operator
  // an outcome nothing confirmed.
  const invalidate = () => {
    void queryClient.invalidateQueries({ queryKey: ["diagnostics"] });
  };

  const retry = useMutation<SyncJobsRetryResponse, Error, RetryTarget>({
    mutationFn: retrySyncJob,
    onSuccess: (r) => {
      // The response reports both halves, and the skipped half is the
      // interesting one: a job the reconciler had already picked up, or one
      // swept between the page load and the click. Saying only "requeued 0"
      // would leave an operator staring at an unchanged table.
      const n = r.requeued.length;
      if (n > 0) {
        toast.push(
          "success",
          `Requeued ${n} job${n === 1 ? "" : "s"}. The reconciler dispatches on its next tick.`,
        );
      }
      for (const s of r.skipped) {
        toast.push("info", skipMessage(s.jobId, s.reason));
      }
      invalidate();
    },
    onError: (e) => toast.pushFromError(e),
  });

  const discard = useMutation<unknown, Error, { jobId: string; did: string }>({
    mutationFn: ({ jobId }) => discardSyncJob(jobId),
    onSuccess: (_r, v) => {
      toast.push(
        "success",
        `Discarded. The registry's record for ${shortenDid(v.did)} is unchanged.`,
      );
      invalidate();
    },
    onError: (e) => toast.pushFromError(e),
  });

  const result = lookup.data;
  const oldestPending = diagnostics.data?.oldestPendingAgeSeconds;
  const failedJobs = diagnostics.data?.ext["org.openvtc"].failedJobs ?? [];
  // `unsupportedType` in any failed job means the deployed registry does not
  // route a Trust Task this VTC sends — a version skew, not a bad request.
  // Called out on its own because the remedy is "upgrade the registry", which
  // is not something an operator would infer from a queue of failures.
  const incompatible = failedJobs.some(isUnsupportedType);
  // `undefined` is "no check has completed yet", which is not the same as
  // "no drift" and must not render as a clean result.
  const drift = diagnostics.data?.ext["org.openvtc"].registryDrift;

  return (
    <div className="page">
      <PageHeader
        title="Recognition"
        lead="The trust (recognition) graph decides which foreign issuers and communities this community trusts — including which third parties may issue invitations that auto-admit. Recognition is queried per-DID against the trust registry."
      />

      <section className="card">
        <h3>Trust registry</h3>
        {diagnostics.isPending && <p className="muted">Loading…</p>}
        {diagnostics.data && (
          <dl>
            <dt>Status</dt>
            <dd>
              <code>{diagnostics.data.registryStatus}</code>
            </dd>
            {diagnostics.data.registryTransport?.did && (
              <>
                <dt>Registry DID</dt>
                <dd>
                  <code>{diagnostics.data.registryTransport.did}</code>
                  <CopyButton
                    value={diagnostics.data.registryTransport.did}
                    label="Copy trust registry DID"
                    successMessage="Trust registry DID copied"
                  />
                </dd>
              </>
            )}
            {diagnostics.data.registryTransport?.url && (
              <>
                <dt>Registry URL</dt>
                <dd>
                  <code>{diagnostics.data.registryTransport.url}</code>
                </dd>
              </>
            )}
            {diagnostics.data.registryTransport && (
              <>
                {/* Advertised is the registry's own claim, read from its DID
                    document; active is what the last call chose. Shown apart
                    because "advertises TSP, talking DIDComm" and "advertises
                    TSP, nothing in common" are different problems. */}
                <dt>Advertises</dt>
                <dd>
                  <code>
                    {diagnostics.data.registryTransport.advertised.length
                      ? diagnostics.data.registryTransport.advertised
                          .map(protocolName)
                          .join(", ")
                      : "(not resolved)"}
                  </code>
                </dd>
                <dt>Connecting over</dt>
                <dd>
                  <code>
                    {diagnostics.data.registryTransport.active
                      ? protocolName(diagnostics.data.registryTransport.active)
                      : "(none selected)"}
                  </code>
                </dd>
              </>
            )}
            {diagnostics.data.registryTransport?.error && (
              <>
                <dt>Last transport error</dt>
                <dd>{diagnostics.data.registryTransport.error}</dd>
              </>
            )}
          </dl>
        )}
      </section>

      <section className="card">
        <h3>Membership sync</h3>
        <p className="muted">
          Member changes reach the registry through a durable queue with
          exponential backoff. These counts are the only place a stalled
          reconciler is visible — <code>registryStatus</code> reports whether
          the registry answers, not whether our writes are landing.
        </p>
        {diagnostics.isPending && <p className="muted">Loading…</p>}
        {diagnostics.data && (
          <>
            <div className="stat-tiles">
              <QueueTile
                label="Pending"
                value={diagnostics.data.queueDepth}
                // `oldestPending` counts only jobs due now (`null` when none
                // is). A job waiting out a retry backoff is not due, so a
                // queue whose jobs all failed once used to read "4 — nothing
                // waiting"; `backingOff` says how many are waiting and when
                // the first moves.
                foot={pendingFoot(
                  oldestPending,
                  diagnostics.data.ext["org.openvtc"].backingOff,
                )}
                // A queue an hour behind is the spec's degraded SLI. Rising
                // depth on its own is normal (a burst of joins drains); depth
                // that stays *old* is the shape of a stuck reconciler.
                tone={
                  oldestPending != null && oldestPending >= 3600
                    ? "warn"
                    : "neutral"
                }
              />
              <QueueTile
                label="Failed"
                value={diagnostics.data.failedCount}
                // Terminal rows: the syncer has given up on them, so unlike
                // pending they will never clear on their own. The count used
                // to be the whole surface, which named a condition without
                // giving anyone a way to see or act on it — the table below
                // is the triage it was asking for.
                foot={
                  diagnostics.data.failedCount > 0
                    ? "given up — see below"
                    : "none"
                }
                tone={diagnostics.data.failedCount > 0 ? "warn" : "ok"}
              />
              <QueueTile
                label="RTBF batched"
                value={diagnostics.data.rtbfBatchedCount}
                foot="held for the daily flush"
              />
              <QueueTile
                label="Syncer"
                value={
                  !diagnostics.data.syncerEnabled
                    ? "off"
                    : diagnostics.data.syncerRunning
                      ? "running"
                      : "stopped"
                }
                // Enabled but not running means the task is spawned and dead —
                // mid-restart after a panic, or wedged. Rising restarts is the
                // "keeps crashing" signal.
                foot={
                  !diagnostics.data.syncerEnabled
                    ? "no registry configured"
                    : diagnostics.data.syncerRestarts > 0
                      ? `${diagnostics.data.syncerRestarts} restart${
                          diagnostics.data.syncerRestarts === 1 ? "" : "s"
                        }`
                      : "no restarts"
                }
                tone={
                  !diagnostics.data.syncerEnabled
                    ? "neutral"
                    : diagnostics.data.syncerRunning &&
                        diagnostics.data.syncerRestarts === 0
                      ? "ok"
                      : "warn"
                }
              />
            </div>
            {/* Jobs waiting out a backoff move on their own, but the wait
                reaches an hour; once the cause is fixed (or a registry was
                just configured) there is no reason to make members wait.
                RTBF-held jobs are never moved — `retry/0.2` reports them
                as `held`. */}
            {diagnostics.data.syncerEnabled &&
              diagnostics.data.ext["org.openvtc"].backingOff.count > 0 && (
                <button
                  type="button"
                  className="secondary"
                  disabled={retry.isPending || discard.isPending}
                  onClick={() => retry.mutate({ allWaiting: true })}
                >
                  {retry.isPending ? "Requeueing…" : "Run waiting jobs now"}
                </button>
              )}
            <dl>
              <dt>Last success</dt>
              <dd>
                {diagnostics.data.lastSuccessAt
                  ? formatIso(diagnostics.data.lastSuccessAt)
                  : "(never)"}
              </dd>
              <dt>Last failure</dt>
              <dd>
                {diagnostics.data.lastFailureAt
                  ? formatIso(diagnostics.data.lastFailureAt)
                  : "(none)"}
              </dd>
              {diagnostics.data.lastError && (
                <>
                  <dt>Last error</dt>
                  <dd>{diagnostics.data.lastError}</dd>
                </>
              )}
            </dl>

            {incompatible && (
              <p className="finding warn" role="status">
                <strong>
                  <AlertTriangle
                    size={15}
                    strokeWidth={1.75}
                    aria-hidden
                    className="recognition-inline-icon"
                  />{" "}
                  The trust registry does not route a Trust Task this VTC sends.
                </strong>
                <span className="muted">
                  At least one job below was refused with{" "}
                  <code>unsupportedType</code>. That is a version skew — the
                  deployed registry does not serve that task at all — not a
                  rejection of anything we sent, so nothing about this
                  community&rsquo;s configuration will fix it. Upgrade the trust
                  registry, then use <strong>Retry all failed</strong> below.
                </span>
              </p>
            )}

            {failedJobs.length > 0 && (
              <>
                <h4>Failed jobs</h4>
                <p className="muted">
                  These are terminal. The syncer skips them on every tick and
                  boot recovery does not rescue them, so each member below is
                  absent or stale in the registry until an operator acts — or
                  until the retention sweeper purges the row, which clears the
                  failure without fixing it. Fix the cause, then{" "}
                  <strong>Retry</strong> the job. <strong>Discard</strong> one
                  whose effect is no longer wanted, or already true — a delete
                  of a record the registry never held, for instance.
                </p>
                <div className="table-scroll">
                  <DataTable columns={FAILED_JOB_COLUMNS}>
                    {failedJobs.map((job) => (
                      <FailedJobRow
                        key={job.jobId}
                        job={job}
                        busy={retry.isPending || discard.isPending}
                        onRetry={() => retry.mutate({ jobId: job.jobId })}
                        onDiscard={() =>
                          discard.mutate({
                            jobId: job.jobId,
                            did: job.memberDid,
                          })
                        }
                      />
                    ))}
                  </DataTable>
                </div>
                {failedJobs.length > 1 && (
                  <button
                    type="button"
                    className="secondary"
                    disabled={retry.isPending || discard.isPending}
                    onClick={() => retry.mutate({ allFailed: true })}
                  >
                    {retry.isPending ? "Requeueing…" : "Retry all failed"}
                  </button>
                )}
                {failedJobs.length < diagnostics.data.failedCount && (
                  <p className="muted">
                    Showing {failedJobs.length} of{" "}
                    {diagnostics.data.failedCount}. Run{" "}
                    <code>vtc sync-jobs list</code> for the rest.
                  </p>
                )}
              </>
            )}
          </>
        )}
      </section>

      <section className="card">
        <h3>Registry records</h3>
        <p className="muted">
          What this community believes it published, against what the registry
          actually holds. The two are compared on their own timer, not on page
          load — <code>registryStatus</code> says the registry answers, and the
          sync counters say our writes were <em>accepted</em>; only this says
          they are still <em>there</em>.
        </p>
        {diagnostics.isPending && <p className="muted">Loading…</p>}
        {diagnostics.data && !drift && (
          <p className="finding info">
            <strong>Not checked yet.</strong>
            <span className="muted">
              The first comparison runs shortly after boot, then every 15
              minutes by default. This is <em>unknown</em>, not{" "}
              <em>no drift</em>. Set <code>[registry]</code>{" "}
              <code>drift_check_interval_seconds = 0</code> to disable it
              entirely.
            </span>
          </p>
        )}
        {drift && (
          <>
            <dl>
              <dt>Last checked</dt>
              <dd>{formatIso(drift.checkedAt)}</dd>
              <dt>Ours / registry</dt>
              <dd>
                <code>{drift.localCount}</code> /{" "}
                <code>{drift.registryCount}</code>
              </dd>
            </dl>
            {drift.error && (
              <p className="finding warn">
                <strong>The last comparison did not complete.</strong>
                <span className="muted">
                  {drift.error} — any findings below are from the last check
                  that did complete, and are deliberately kept rather than
                  cleared: a registry that was briefly unreachable is not
                  evidence that drift went away.
                </span>
              </p>
            )}
            {drift.total === 0 && !drift.error && (
              <p className="finding ok">
                <strong>The two views agree.</strong>
                <span className="muted">
                  Every record this community published is present at the
                  registry with the status we expect.
                </span>
              </p>
            )}
            {drift.entries.length > 0 && (
              <>
                <div className="table-scroll">
                  <DataTable columns={DRIFT_COLUMNS}>
                    {drift.entries.map((e) => (
                      <DriftRow
                        key={`${e.disagreement}:${e.memberDid}`}
                        entry={e}
                      />
                    ))}
                  </DataTable>
                </div>
                {drift.entries.length < drift.total && (
                  <p className="muted">
                    Showing {drift.entries.length} of {drift.total}.
                  </p>
                )}
              </>
            )}
          </>
        )}
      </section>

      <section className="card">
        <h3>Trust Registry records</h3>
        <p className="muted prose-measure">
          Everything the Trust Registry holds under this community's authority:
          memberships (this community recognises the member) and git rights (it
          authorises a DID to own, maintain or commit to a repository).{" "}
          <strong>Registry</strong> asks the trust registry what it holds;{" "}
          <strong>ours</strong> asks this community what it believes it published.
          They are different questions — the drift summary above is what happens
          when the answers disagree.
        </p>

        <Tabs
          variant="segmented"
          label="Which view to enumerate"
          items={RECORD_VIEWS}
          value={source}
          onChange={setSource}
          end={
            <>
              <InfoTip label="About the views">
                Registry is the authoritative answer, read live from the trust registry
                every time. Ours is this community's own record of what it published —
                useful when the registry is unreachable, never a substitute for it.
              </InfoTip>
              <button
                type="button"
                className="secondary sm"
                disabled={records.isFetching || (source === "registry" && noRegistry)}
                onClick={() => void records.refetch()}
              >
                {records.isFetching ? "Reading…" : "Refresh"}
              </button>
            </>
          }
        />

        {awaitingRecords && <p className="muted">Reading…</p>}

        {source === "registry" && noRegistry && (
          <EmptyState title="No trust registry is configured.">
            This community has no trust registry to ask. Ours lists what it
            recorded publishing.
          </EmptyState>
        )}

        {records.isError && (
          <p className="finding warn" role="status">
            <strong>
              Could not read the {source === "registry" ? "registry" : "local"}{" "}
              view.
            </strong>
            <span className="muted">
              {(records.error as { message?: string })?.message ??
                String(records.error)}
              {source === "registry" && (
                <>
                  {" "}
                  A registry view is never served from our own copy — a stale
                  local answer presented as the registry&rsquo;s is the fault
                  this page exists to detect — so an unreachable registry is an
                  error here rather than a quietly substituted list.
                </>
              )}
            </span>
          </p>
        )}

        {records.data && records.data.items.length === 0 && (
          <EmptyState title="No records.">
            {records.data.source === "registry"
              ? "The registry holds nothing under this community's authority."
              : "This community has not recorded publishing anything."}
          </EmptyState>
        )}

        {records.data && records.data.items.length > 0 && (
          <>
            <TrustRecords items={records.data.items} source={records.data.source} />
            <p className="muted">
              {records.data.truncated &&
                "Only the first 5000 records were read; search and filters cover those."}
            </p>
          </>
        )}
      </section>

      <section className="card">
        <h3>Check recognition</h3>
        <form
          onSubmit={(e) => {
            e.preventDefault();
            if (did.trim()) lookup.mutate(did.trim());
          }}
        >
          <Field label="Issuer / community DID">
            <input
              type="text"
              value={did}
              onChange={(e) => setDid(e.target.value)}
              placeholder="did:webvh:… or did:key:…"
              autoComplete="off"
              spellCheck={false}
            />
          </Field>
          <button
            type="submit"
            className="primary"
            disabled={!did.trim() || lookup.isPending}
          >
            {lookup.isPending ? "Checking…" : "Check"}
          </button>
        </form>

        {result && (
          <p className="recognition-result">
            {result.recognised ? (
              <span>
                <Check
                  size={16}
                  strokeWidth={1.75}
                  className="status-icon ok"
                  aria-label="Recognised"
                />{" "}
                <strong>Recognised</strong> — <code>{result.did}</code> is
                trusted by this community.
              </span>
            ) : (
              <span>
                <X size={16} strokeWidth={1.75} aria-label="Not recognised" />{" "}
                <strong>Not recognised</strong> — <code>{result.did}</code> is
                not in the recognition graph
                {result.registryConfigured
                  ? ""
                  : " (no trust registry configured)"}
                .
              </span>
            )}
            {result.error && (
              <span className="muted"> (registry error: {result.error})</span>
            )}
          </p>
        )}
      </section>
    </div>
  );
}

/**
 * One member whose two views disagree.
 *
 * The direction is the whole content of the row, so it is named in prose
 * rather than shown as a status word: "missing at registry" and "unknown
 * locally" are opposite problems with opposite fixes, and an operator
 * scanning a column of near-identical DIDs should not have to decode which
 * is which.
 */
function DriftRow({ entry }: { entry: DriftEntry }) {
  const fault = entry.disagreement !== "unknownLocally";
  const says: Record<DriftEntry["disagreement"], string> = {
    missingAtRegistry: "we published it; the registry does not have it",
    unknownLocally: "the registry has it; we have no record of publishing it",
    statusMismatch: "both have it and disagree on whether the member is active",
  };
  return (
    <tr>
      <td>
        <code>{entry.memberDid}</code>
        <CopyButton
          value={entry.memberDid}
          label="Copy member DID"
          successMessage="Member DID copied"
        />
      </td>
      <td>
        {/* A chip carries the tone, the sentence carries the meaning. The
            bare `warn` class this used was never styled — `.warn` exists
            only scoped to `.finding` and `.stat-tile-foot` — so the
            direction that decides which way to act rendered as plain text
            indistinguishable from the benign case. */}
        <span className={fault ? "chip danger" : "chip"}>
          {fault ? "fault" : "informational"}
        </span>
        <span className="muted">{says[entry.disagreement]}</span>
      </td>
      <td>{entry.localStatus ?? "—"}</td>
      <td>{entry.registryStatus ?? "—"}</td>
    </tr>
  );
}

/** Whether a failed job was refused because the registry doesn't route it. */
function isUnsupportedType(job: FailedSyncJob): boolean {
  return (job.lastError ?? "").includes("unsupportedType");
}

/** The wire-form `SyncJobKind`, as an operator would say it. */
function kindName(kind: string): string {
  switch (kind) {
    case "publishMember":
      return "Publish member";
    case "updateMember":
      return "Update member";
    case "deleteMember":
      return "Delete member";
    case "markDeparted":
      return "Mark departed";
    default:
      return kind;
  }
}

/**
 * One terminally-failed sync job.
 *
 * The member DID is shown in full rather than shortened: it is the thing the
 * operator has to act on, and the failure's audit envelope carries only
 * `targetDidHash` (§11.1), so this row is the only place the plaintext DID is
 * legible. `attempts === 1` is worth distinguishing — it means the registry
 * refused outright rather than going quiet for eighteen hours of backoff, and
 * those two have completely different causes.
 */
function FailedJobRow({
  job,
  busy,
  onRetry,
  onDiscard,
}: {
  job: FailedSyncJob;
  busy: boolean;
  onRetry: () => void;
  onDiscard: () => void;
}) {
  const confirm = useConfirm();
  const gaveUp = job.lastAttemptedAt ?? job.createdAt;
  return (
    <tr>
      <td>
        <code>{job.memberDid}</code>
        <CopyButton
          value={job.memberDid}
          label="Copy member DID"
          successMessage="Member DID copied"
        />
      </td>
      <td>{kindName(job.kind)}</td>
      <td>
        {job.attempts}
        {job.attempts === 1 && (
          <span className="muted"> (refused outright)</span>
        )}
      </td>
      <td>
        {formatIso(gaveUp)}
        <br />
        <span className="muted">purged {formatIso(job.purgeDueAt)}</span>
      </td>
      <td>
        {/* The chip, not a colour on the error text. Colouring a 200-character
            registry message says "something here is bad" without saying what;
            naming the class says the deployed registry is out of step, which
            is the one reading that changes what an operator does next. The
            bare `warn` class this used was never styled at all. */}
        {isUnsupportedType(job) && (
          <span className="chip warning">version skew</span>
        )}
        {job.lastError ?? "(no error recorded)"}
      </td>
      <td>
        {/* Retry first and discard second, in that order and with only
            discard confirmed: retrying an already-correct member is a
            wasted round trip, while discarding drops the community's last
            record that the member was never published. */}
        <button
          type="button"
          className="secondary sm"
          disabled={busy}
          onClick={onRetry}
        >
          Retry
        </button>{" "}
        <button
          type="button"
          className="destructive sm"
          disabled={busy}
          onClick={async () => {
            // The shared dialog, not `window.confirm` (#2608).
            const ok = await confirm({
              title: `Discard the queued ${kindName(job.kind).toLowerCase()} for ${shortenDid(job.memberDid)}?`,
              message:
                "This deletes the community's record that the change never " +
                "reached the registry. The registry itself is not touched, so " +
                "for a failed publish the member stays unpublished — " +
                "permanently, and with nothing left to show it.",
              confirmLabel: "Discard",
              destructive: true,
            });
            if (ok) onDiscard();
          }}
        >
          Discard
        </button>
      </td>
    </tr>
  );
}

/**
 * One queue counter. Deliberately the same visual language as the dashboard's
 * `StatTile` — an operator reading "3 failed" here and a warn-toned tile there
 * should not have to work out whether the two mean the same thing.
 */
function QueueTile({
  label,
  value,
  foot,
  tone = "neutral",
}: {
  label: string;
  value: React.ReactNode;
  foot?: string;
  tone?: "ok" | "warn" | "neutral";
}) {
  return (
    <div className="stat-tile">
      <span className="stat-tile-label">{label}</span>
      <span className="stat-tile-value">{value}</span>
      {foot && (
        <span
          className={`stat-tile-foot${tone === "ok" ? " ok" : tone === "warn" ? " warn" : ""}`}
        >
          {foot}
        </span>
      )}
    </div>
  );
}
