// Console signing keys — enable signing for this browser, see the other
// browsers you have enabled it for, and disown one.
//
// Beside "My passkeys" on purpose, because it is the same kind of thing: a
// console key is a credential of your admin DID, enrolled by you behind a
// passkey gesture, listed, and individually revocable. It confers no role of
// its own — authority stays your ACL row, read afresh on every document — so
// enabling a second browser is not a second administrator.
//
// What it is *not* is a second factor. The passkey is possession of an
// authenticator plus user verification; this is possession of a browser
// profile. Every admin-conferring operation still runs the step-up.
//
// An administrator only reaches this page with an enrolled key — the shell
// sends one without to `pages/SetupSigning.tsx` first — so the enrol form here
// is for renewing, and for the moment after revoking this browser's own key.

import { useCallback, useEffect, useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { PenLine, RefreshCw, ShieldOff } from "lucide-react";

import { useConfirm } from "@/components/ConfirmDialog";
import { formatIso as formatDate } from "@/lib/format";
import {
  ed25519Available,
  keyStorageDurability,
  loadConsoleKey,
  type StorageDurability,
} from "@/lib/console-key";
import {
  enrolThisBrowser,
  explainEnrolError,
  listConsoleKeys,
  preferredEvidence,
  revokeConsoleKey,
  type ConsoleKey,
} from "@/lib/console-keys-api";
import { gestureFromConfirm } from "@/lib/signed-act";
import { useViewerAmr } from "@/lib/viewer";
import { SIGNING_STATUS_KEY, suggestedLabel } from "@/pages/SetupSigning";
import { Field } from "@/components/Field";
import { DataTable } from "@/components/DataTable";
import { EmptyState } from "@/components/EmptyState";
import { PageHeader } from "@/components/PageHeader";
import { AuthorizeAnotherKey } from "./AuthorizeKey";

/** What this browser holds, and whether it could hold one at all. */
interface LocalState {
  supported: boolean;
  consoleDid: string | null;
  durability: StorageDurability;
  /** The key store could not be read — not the same as holding no key. */
  readError: string | null;
}

function useLocalKey(): [LocalState | null, () => void] {
  const [state, setState] = useState<LocalState | null>(null);
  const [epoch, setEpoch] = useState(0);
  useEffect(() => {
    let live = true;
    void (async () => {
      const supported = await ed25519Available();
      let consoleDid: string | null = null;
      let readError: string | null = null;
      try {
        consoleDid = supported ? ((await loadConsoleKey())?.consoleDid ?? null) : null;
      } catch (e) {
        readError = (e as Error).message;
      }
      const durability = await keyStorageDurability();
      if (live) setState({ supported, consoleDid, durability, readError });
    })();
    return () => {
      live = false;
    };
  }, [epoch]);
  // Enrolling generates the key and revoking this browser's forgets it, so
  // both change what the screen should say about *this* browser. Without the
  // re-read an operator enrols successfully and the page goes on offering to
  // enrol until they reload.
  return [state, useCallback(() => setEpoch((e) => e + 1), [])];
}

export function ConsoleKeys() {
  const queryClient = useQueryClient();
  const confirm = useConfirm();
  const amr = useViewerAmr();
  const [local, rereadLocalKey] = useLocalKey();
  const [label, setLabel] = useState("");

  const query = useQuery({
    queryKey: ["console-keys"],
    queryFn: listConsoleKeys,
  });

  // Enrolling and revoking both change whether this browser can sign, which
  // the shell's gate reads — so both re-ask it.
  const settled = () => {
    void queryClient.invalidateQueries({ queryKey: ["console-keys"] });
    void queryClient.invalidateQueries({ queryKey: [SIGNING_STATUS_KEY] });
    rereadLocalKey();
  };

  const enrol = useMutation({
    // A wallet-signed-in operator renews with the wallet, as they set up.
    // `revokePrevious` only for a renewal: the key being replaced is the one
    // the listing shows active. A key it does not show active has no
    // delegation to withdraw.
    mutationFn: ({ label: l, revokePrevious }: { label: string; revokePrevious?: string }) =>
      enrolThisBrowser(l, gestureFromConfirm(confirm), {
        evidence: preferredEvidence(amr),
        revokePrevious,
      }),
    onSuccess: () => {
      setLabel("");
      settled();
    },
  });

  const revoke = useMutation({
    mutationFn: revokeConsoleKey,
    onSuccess: settled,
  });

  const keys = query.data ?? [];
  // The server computes `active`; this console does not re-derive it. The two
  // disagreeing is how a page shows a key as working after it stopped.
  const thisBrowser: ConsoleKey | undefined = local?.consoleDid
    ? keys.find((k) => k.consoleDid === local.consoleDid)
    : undefined;
  const enrolled = thisBrowser?.active === true;

  const enrolError = enrol.error as Error | null;

  return (
    <section className="page">
      <PageHeader
        title="Console signing keys"
        lead={
          <>
          A signing key lets this browser author Trust Task documents in your
          name — signed by a key that never leaves it, and authorised by your own
          access-control entry, read at the moment each document runs. It grants
          no role of its own, and you can disown any browser here at any time.
          </>
        }
      />

      {local && !local.supported && (
        <section className="card">
          <h3>This browser cannot sign</h3>
          <p>
            Signing needs WebCrypto Ed25519 — Chrome 137 or later, Firefox 130
            or later, or Safari 17 or later. Every administrator action in this
            console is signed, so use one of those to administer the community.
          </p>
        </section>
      )}

      {local?.readError && (
        <section className="card error">
          <h3>This browser's key store could not be read</h3>
          <p>{local.readError}</p>
        </section>
      )}

      {local?.supported && !local.readError && !enrolled && (
        <section className="card">
          <h3>Enable signing for this browser</h3>
          <p className="lead">
            {local.consoleDid && thisBrowser && !thisBrowser.active
              ? "This browser's key was revoked or has expired. Enabling signing generates a fresh one. "
              : local.consoleDid
                ? "This browser's key is not accepted here. Enabling signing generates a fresh one. "
                : ""}
            Your browser will prompt for your passkey. That gesture is what
            stops a stolen session leaving a signing key behind.
          </p>
          <form
            onSubmit={(e) => {
              e.preventDefault();
              enrol.mutate({ label: label.trim() || suggestedLabel() });
            }}
            className="form-stack"
          >
            <Field label="Label (optional)">
              <input
                type="text"
                placeholder={suggestedLabel()}
                value={label}
                onChange={(e) => setLabel(e.target.value)}
              />
            </Field>

            {enrolError && (
              <section className="card error">
                <h3>Could not enable signing</h3>
                <p>{explainEnrolError(enrolError)}</p>
              </section>
            )}

            <div className="form-actions">
              <button
                type="submit"
                className="primary"
                disabled={enrol.isPending}
              >
                <PenLine size={14} aria-hidden="true" />{" "}
                {enrol.isPending ? "Verifying…" : "Enable signing here"}
              </button>
            </div>
          </form>
        </section>
      )}

      {enrolled && thisBrowser && (
        <section className="card">
          <h3>This browser signs</h3>
          <p>
            Documents this console sends are signed by{" "}
            <code>{thisBrowser.consoleDid}</code>, accepted until{" "}
            {formatDate(thisBrowser.expiresAt)}. The key stays in this browser
            profile for this address ({window.location.origin}), and survives
            signing out, restarting the browser or the VTC. Clearing site data,
            or revoking it below, ends it. Another machine, another browser or
            a private window each need their own.
          </p>
          {local?.durability === "best-effort" && (
            <p className="muted">
              This browser has not agreed to keep this site's storage
              permanently, so it may delete the key if it runs short of space.
              If that happens the console asks you to set signing up again.
            </p>
          )}
          {local?.durability === "memory" && (
            <p className="muted">
              This browser offers no lasting storage here, so the key ends when
              this tab closes.
            </p>
          )}
          <div className="form-actions">
            <button
              type="button"
              className="secondary"
              disabled={enrol.isPending}
              onClick={() =>
                enrol.mutate({
                  label: thisBrowser.label ?? suggestedLabel(),
                  revokePrevious: thisBrowser.consoleDid,
                })
              }
            >
              <RefreshCw size={14} aria-hidden="true" />{" "}
              {enrol.isPending ? "Waiting for your passkey…" : "Renew this browser's key"}
            </button>
          </div>
          {enrolError && (
            <section className="card error">
              <h3>Could not renew</h3>
              <p>{explainEnrolError(enrolError)}</p>
            </section>
          )}
        </section>
      )}

      {query.error && (
        <section className="card error">
          <h3>Failed to load console keys</h3>
          <p>{(query.error as Error).message}</p>
        </section>
      )}

      {revoke.error && (
        <section className="card error">
          <h3>Revoke failed</h3>
          <p>{(revoke.error as Error).message}</p>
        </section>
      )}

      <section className="card">
        <DataTable
          columns={[
            { key: "label", label: "Label" },
            { key: "key", label: "Key" },
            { key: "status", label: "Status" },
            { key: "enrolled", label: "Enrolled" },
            { key: "last-used", label: "Last used" },
            { key: "actions", label: "" },
          ]}
        >
          {query.isPending && (
            <tr>
              <td colSpan={6}>Loading…</td>
            </tr>
          )}
          {!query.isPending && keys.length === 0 && (
            <tr>
              <td colSpan={6}>
                <EmptyState icon={PenLine} title="No signing keys enrolled">
                  Every administrator action in this console is signed.
                  Enable signing above to use it from this browser.
                </EmptyState>
              </td>
            </tr>
          )}
          {keys.map((k) => (
            <tr key={k.consoleDid}>
              <td>
                {k.label ?? <span className="muted">—</span>}
                {k.consoleDid === local?.consoleDid && (
                  <>
                    {" "}
                    <span className="muted">(this browser)</span>
                  </>
                )}
              </td>
              <td>
                <code className="truncate" title={k.consoleDid}>
                  {k.consoleDid}
                </code>
              </td>
              <td>
                {k.active ? (
                  "Active"
                ) : k.revokedAt ? (
                  <span className="muted">
                    Revoked {formatDate(k.revokedAt)}
                  </span>
                ) : (
                  <span className="muted">Expired</span>
                )}
              </td>
              <td>{formatDate(k.createdAt)}</td>
              <td>
                {k.lastUsedAt ? (
                  formatDate(k.lastUsedAt)
                ) : (
                  <span className="muted">never</span>
                )}
              </td>
              <td>
                {k.active && (
                  <button
                    type="button"
                    className="secondary destructive"
                    disabled={revoke.isPending}
                    onClick={async () => {
                      const ok = await confirm({
                        title: k.label
                          ? `Revoke “${k.label}”?`
                          : "Revoke this signing key?",
                        message:
                          k.consoleDid === local?.consoleDid
                            ? "This browser stops signing immediately and forgets its key. You stay signed in, and the console asks you to set signing up again before you can carry on. A revoked key cannot come back; setting up generates a new one."
                            : "That browser stops signing on its very next document. A revoked key cannot be re-enrolled; that browser generates a new one if you enable it again.",
                        confirmLabel: "Revoke",
                        destructive: true,
                      });
                      if (ok) revoke.mutate(k.consoleDid);
                    }}
                  >
                    <ShieldOff size={14} aria-hidden="true" /> Revoke
                  </button>
                )}
              </td>
            </tr>
          ))}
        </DataTable>
      </section>

      <AuthorizeAnotherKey />
    </section>
  );
}
