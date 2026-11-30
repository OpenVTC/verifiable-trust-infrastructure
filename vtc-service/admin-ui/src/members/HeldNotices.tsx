// The member's held notifications on a portal page (VTI-NTF-064 – 077): each shown as what it
// says — a kind and an identifier — and opened from the community at the member's choice.
// Nothing here renders anything a notification does not carry (VTI-NTF-003), and an invitation
// to host or to speak is answered only through the wallet, which signs as the member
// (VTI-BKG-061, VTI-EVT-305). Without a wallet that passes these on, nothing is shown and every
// page is as it was.

import { useState } from "react";
import { useMutation, useQuery, useQueryClient, type UseQueryResult } from "@tanstack/react-query";
import { Bell, Check, X } from "lucide-react";

import { messageOf } from "@/lib/messages";

import { vtcDid, type MemberMe } from "./api";
import { consoleBookingPageHref } from "./events-more-api";
import { consoleSpeakingHref } from "./events-programme-api";
import {
  declinedInWallet,
  hrefFor,
  KIND_WORDS,
  staleInWallet,
  standing,
  walletNotifications,
  type PageHeldNotification,
  type ProgrammeKind,
  type WalletNotifications,
} from "./wallet-notifications";

const STALE = 30_000;

/** The query key every page shares, so one read serves the home page and the pages alike. */
export const heldKey = (hostDid: string | undefined, member: string | undefined) =>
  ["member-notifications", hostDid ?? null, member ?? null] as const;

/** The wallet, the community's DID and the member, and the held notifications they read. */
export function useHeld(): {
  wallet: WalletNotifications | null;
  hostDid?: string;
  member?: string;
  q: UseQueryResult<PageHeldNotification[]>;
} {
  const qc = useQueryClient();
  const me = qc.getQueryData<MemberMe>(["member-me"]);
  const wallet = walletNotifications();
  const host = useQuery({
    queryKey: ["community-did"],
    queryFn: async () => me?.community.did ?? (await vtcDid()),
    staleTime: Infinity,
    enabled: !!wallet,
  });
  const hostDid = host.data;
  const member = me?.did;
  const q = useQuery({
    queryKey: heldKey(hostDid, member),
    queryFn: () => wallet!.list({ hostDid: hostDid!, ...(member ? { member } : {}) }),
    enabled: !!wallet && !!hostDid,
    retry: false,
    staleTime: STALE,
  });
  return { wallet, hostDid, member, q };
}

/** Answering an invitation to host or to speak through the wallet. The member decides in the
 *  wallet's own window; a choice made there is not an error, and a notification gone since the
 *  page read it just re-reads the list. */
export function useAnswer(onAnswered?: (n: PageHeldNotification) => void) {
  const qc = useQueryClient();
  const { wallet, hostDid, member } = useHeld();
  const [problem, setProblem] = useState<string | null>(null);
  const m = useMutation({
    mutationFn: ({ n, accept }: { n: PageHeldNotification; accept: boolean }) =>
      wallet!.answer({ hostDid: hostDid!, recordId: n.recordId, accept, ...(member ? { member } : {}) }),
    onSuccess: (_r, { n }) => {
      setProblem(null);
      void qc.invalidateQueries({ queryKey: ["member-notifications"] });
      onAnswered?.(n);
    },
    onError: (e) => {
      if (declinedInWallet(e)) return setProblem(null);
      if (staleInWallet(e)) {
        setProblem(null);
        return void qc.invalidateQueries({ queryKey: ["member-notifications"] });
      }
      setProblem(messageOf(e));
    },
  });
  return { answer: m, problem, ready: !!wallet && !!hostDid };
}

/** Where to answer an invitation without the wallet: the console, which signs as the member. */
function consoleHref(n: PageHeldNotification): string {
  return n.kind === "bookingHost" ? consoleBookingPageHref(n.subjectId) : consoleSpeakingHref;
}

/** The held notifications of `kinds` the member can still act on, less those `exclude` names by
 *  identifier (a thing the page already shows from the community). Nothing when none, or when
 *  no wallet passes them on. */
export function HeldNotices({
  kinds,
  exclude,
  title = "From your agent",
}: {
  kinds: readonly ProgrammeKind[];
  exclude?: ReadonlySet<string>;
  title?: string;
}) {
  const { q } = useHeld();
  const { answer, problem, ready } = useAnswer();
  const items = standing(q.data ?? [], kinds).filter((n) => !exclude?.has(n.subjectId));
  if (items.length === 0) return null;
  return (
    <section className="bw-section held-notices" aria-label={title}>
      <h2>
        <Bell size={15} aria-hidden="true" /> {title}
      </h2>
      <p className="muted">
        Your agent was told about these. Only what each is and its identifier are shown here until you open it.
      </p>
      {problem && (
        <p className="alert alert-error" role="alert">
          {problem}
        </p>
      )}
      <ul className="ev-bookings">
        {items.map((n) => {
          const href = hrefFor(n);
          return (
            <li key={n.recordId}>
              <span>{KIND_WORDS[n.kind]}</span> <code>{n.subjectId}</code>{" "}
              <span className="ev-rsvp-actions">
                {href && (
                  <a className="btn btn-ghost btn-sm" href={href}>
                    Open
                  </a>
                )}
                {n.answerable && ready ? (
                  <>
                    <button
                      type="button"
                      className="btn btn-primary btn-sm"
                      disabled={answer.isPending}
                      onClick={() => answer.mutate({ n, accept: true })}
                    >
                      <Check size={13} aria-hidden="true" /> Accept
                    </button>
                    <button
                      type="button"
                      className="btn btn-ghost btn-sm"
                      disabled={answer.isPending}
                      onClick={() => answer.mutate({ n, accept: false })}
                    >
                      <X size={13} aria-hidden="true" /> Decline
                    </button>
                  </>
                ) : (
                  (n.kind === "bookingHost" || n.kind === "eventSpeaker") && (
                    <a className="btn btn-ghost btn-sm" href={consoleHref(n)}>
                      Answer in the console
                    </a>
                  )
                )}
              </span>
            </li>
          );
        })}
      </ul>
    </section>
  );
}
