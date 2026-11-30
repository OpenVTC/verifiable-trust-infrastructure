// The member's held notifications of the events programme, through their wallet extension.
//
// A notification carries no content (VTI-NTF-003): the community that holds the thing, the
// thing's identifier, the task that opens it, the audience, a period and whether it stands. The
// member's agent holds them; the wallet (`window.vtaWallet.notifications`, OpenVTC/vta-browser-
// plugin) passes this portal only the ones whose thing this community holds, addressed to the
// identity signed in here, and only the reference — never who sent it. The wallet accepts a call
// only from the portal this community's DID document names (`SignInPortal`).
//
// So the page shows a notification only as what it says — a kind and an identifier — and opens
// the thing from the community, at the member's choice, with the portal's ordinary reads. An
// invitation to host a team booking page or to speak is answered only with the member's own key
// (VTI-BKG-061, VTI-EVT-305): the page asks the wallet, which decides in its own window, signs and
// sends; the page learns only the outcome.
//
// These types restate the extension's page-facing views (`packages/extension/src/
// bridge-protocol.ts`): the portal imports nothing from the extension, and a wallet without these
// methods leaves every page as it was.

import { isThemePreview } from "@/lib/theme-preview";
import { messageOf } from "@/lib/messages";

import { eventHref } from "./events-api";
import { bookingPageHref, pollHref } from "./events-more-api";

/** The kinds this portal shows (VTI-NTF-064 – 077). */
export const PROGRAMME_KINDS = ["event", "bookingHost", "schedulingPoll", "eventFeedback", "eventSpeaker"] as const;
export type ProgrammeKind = (typeof PROGRAMME_KINDS)[number];

/** One held notification as the wallet passes it on: the reference only. */
export interface PageHeldNotification {
  /** The agent's record of it: what `answer` names. */
  recordId: string;
  kind: ProgrammeKind;
  /** The thing's identifier at this community. */
  subjectId: string;
  /** The Trust Task the notification says opens it. */
  openWith: string;
  audience: string;
  status: "available" | "withdrawn";
  validFrom?: string;
  validUntil?: string;
  receivedAt: string;
  dismissed: boolean;
  /** Whether `answer` accepts this one: a standing `bookingHost` or `eventSpeaker`. */
  answerable: boolean;
}

/** What `answer` did. Only the outcome; the community's reply stays with the wallet. */
export interface PageInvitationAnswer {
  kind: "bookingHost" | "eventSpeaker";
  subjectId: string;
  answer: "accepted" | "declined";
}

/** The wallet's methods as this page calls them. `list` is normalised (`heldListOf`). */
export interface WalletNotifications {
  list(p: { hostDid: string; member?: string; kinds?: ProgrammeKind[] }): Promise<PageHeldNotification[]>;
  /** The member decides in the wallet's own window; resolves with the outcome. */
  answer(p: { hostDid: string; recordId: string; accept: boolean; member?: string }): Promise<PageInvitationAnswer>;
}

type RawWallet = {
  list(p: { hostDid: string; member?: string; kinds?: string[] }): Promise<unknown>;
  answer(p: { hostDid: string; recordId: string; accept: boolean; member?: string }): Promise<PageInvitationAnswer>;
};

const isRecord = (v: unknown): v is Record<string, unknown> => !!v && typeof v === "object" && !Array.isArray(v);
const isKind = (v: unknown): v is ProgrammeKind => typeof v === "string" && (PROGRAMME_KINDS as readonly string[]).includes(v);

/** A notification as the page keeps it: only the reference fields, and only a kind it shows. */
function heldOf(v: unknown): PageHeldNotification | null {
  if (!isRecord(v)) return null;
  const { recordId, kind, subjectId, openWith, audience, status, receivedAt } = v;
  if (typeof recordId !== "string" || !isKind(kind) || typeof subjectId !== "string" || subjectId.length === 0) return null;
  if (typeof openWith !== "string" || typeof audience !== "string" || typeof receivedAt !== "string") return null;
  if (status !== "available" && status !== "withdrawn") return null;
  return {
    recordId,
    kind,
    subjectId,
    openWith,
    audience,
    status,
    receivedAt,
    dismissed: v.dismissed === true,
    answerable: v.answerable === true,
    ...(typeof v.validFrom === "string" ? { validFrom: v.validFrom } : {}),
    ...(typeof v.validUntil === "string" ? { validUntil: v.validUntil } : {}),
  };
}

/** `list`'s answer, whichever wallet gave it: `{ notifications }` or a bare list. Anything not a
 *  reference of a kind this page shows is dropped, never an error. */
export function heldListOf(raw: unknown): PageHeldNotification[] {
  const items = Array.isArray(raw) ? raw : isRecord(raw) && Array.isArray(raw.notifications) ? raw.notifications : [];
  return items.map(heldOf).filter((n): n is PageHeldNotification => n !== null);
}

/** The wallet's notification methods, or `null` when no wallet (or an older one) is on this page. */
export function walletNotifications(): WalletNotifications | null {
  // A theme preview never reaches the member's agent.
  if (isThemePreview()) return null;
  const w = (window as { vtaWallet?: { notifications?: Partial<RawWallet> } }).vtaWallet;
  const n = w?.notifications;
  if (!n || typeof n.list !== "function" || typeof n.answer !== "function") return null;
  const raw = n as RawWallet;
  return {
    list: async (p) => heldListOf(await raw.list(p)),
    answer: (p) => raw.answer(p),
  };
}

/** The notifications the member can still act on, one per thing: standing (not withdrawn, not
 *  dismissed, its period not over) and the latest received of each kind and identifier. */
export function standing(
  list: readonly PageHeldNotification[],
  kinds: readonly ProgrammeKind[] = PROGRAMME_KINDS,
  now = Date.now(),
): PageHeldNotification[] {
  const one = new Map<string, PageHeldNotification>();
  for (const n of list) {
    if (!kinds.includes(n.kind) || n.status !== "available" || n.dismissed) continue;
    if (n.validUntil !== undefined && Date.parse(n.validUntil) <= now) continue;
    const key = `${n.kind}:${n.subjectId}`;
    const had = one.get(key);
    if (!had || Date.parse(n.receivedAt) > Date.parse(had.receivedAt)) one.set(key, n);
  }
  return [...one.values()].sort((a, b) => Date.parse(b.receivedAt) - Date.parse(a.receivedAt));
}

/** Where the portal opens a notified thing: the community's own page for it, read from the
 *  community when the member goes there. A request to speak has no portal page: it is answered
 *  in the wallet (or the console), so it opens nothing here. */
export function hrefFor(n: Pick<PageHeldNotification, "kind" | "subjectId">): string | null {
  switch (n.kind) {
    case "event":
      return eventHref(n.subjectId);
    case "bookingHost":
      return bookingPageHref(n.subjectId);
    case "schedulingPoll":
      return pollHref(n.subjectId);
    case "eventFeedback":
      return feedbackHref(n.subjectId);
    case "eventSpeaker":
      return null;
  }
}

export const feedbackHref = (formId: string) => `#/events/feedback/${encodeURIComponent(formId)}`;

/** What each kind is, in the member's words. Nothing of the thing itself: the notification
 *  carries none. */
export const KIND_WORDS: Record<ProgrammeKind, string> = {
  event: "You were invited to an event",
  bookingHost: "You were invited to host a booking page",
  schedulingPoll: "A poll asks which times work for you",
  eventFeedback: "A feedback form is waiting for you",
  eventSpeaker: "You were asked to speak at an event",
};

/** The wallet's own code for what the member chose in its window, rather than a refusal. */
export function walletErrorCode(e: unknown): string | undefined {
  const code = isRecord(e) ? e.code : undefined;
  return typeof code === "string" && code.length > 0 ? code : undefined;
}

/** A wallet answer the member chose in the wallet's own window (closed it, or declined to send) —
 *  not an error to show. By its `code` when the wallet gives one, else by its words. */
export function declinedInWallet(e: unknown): boolean {
  const code = walletErrorCode(e);
  if (code !== undefined) return code === "declined";
  return /\bdeclined\b|did not allow|closed the window/i.test(messageOf(e));
}

/** A notification the agent no longer holds, or one withdrawn since the page read it: the list is
 *  stale, so read it again rather than show an error. */
export function staleInWallet(e: unknown): boolean {
  const code = walletErrorCode(e);
  if (code !== undefined) return code === "notFound" || code === "withdrawn";
  return /\bnotFound\b|no such notification|was withdrawn/i.test(messageOf(e));
}
