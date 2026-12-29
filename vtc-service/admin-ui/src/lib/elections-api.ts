// Community elections — the community as registrar of its polls, surveys and
// elections (`vtc/elections/*`, docs/03-vtc/elections.md).
//
// The community decides who may vote and issues each of them a ticket, blind;
// the ballot box the manifest names (a voting service, never this VTC) admits
// the casts and keeps the board. This page is the administrator's: create an
// election from its manifest, read where each stands, close, cancel, and
// certify a tallied result — which the VTC does by re-verifying the ballot
// box's whole board from its own voting key.
//
// A **binding** election (`manifest.binding`) takes another holder of
// `vtc.elections.manage`: after the requester's passkey gesture it is parked
// as an administrator action, and the signed door throws a `ParkedAction`
// (`lib/parked-action.ts`) — a success, that completes itself on approval.

import { postSignedRead, vtcDid } from "./api";
import { manifestDigest } from "./election-manifest";
import { disagreement, keysRepeat, plain, withholdsText } from "./election-shown";
import { postSignedWithStepUp, type ConfirmGesture } from "./signed-act";

export const ELECTIONS_CREATE_TASK = "https://trusttasks.org/spec/vtc/elections/create/0.5";
export const ELECTIONS_LIST_TASK = "https://trusttasks.org/spec/vtc/elections/list/0.6";
export const ELECTIONS_SHOW_TASK = "https://trusttasks.org/spec/vtc/elections/show/0.7";
export const ELECTIONS_CLOSE_TASK = "https://trusttasks.org/spec/vtc/elections/close/0.1";
export const ELECTIONS_CANCEL_TASK = "https://trusttasks.org/spec/vtc/elections/cancel/0.1";
export const ELECTIONS_CERTIFY_TASK = "https://trusttasks.org/spec/vtc/elections/certify/0.1";
export const ELECTIONS_BALLOT_BOXES_LIST_TASK =
  "https://trusttasks.org/spec/vtc/elections/ballot-boxes/list/0.1";

/** The capability every task here takes. */
export const ELECTIONS_MANAGE = "vtc.elections.manage";

/** The query key every election read sits under. */
export const ELECTIONS_KEY = ["elections"] as const;

/** Where an election stands, as the community holds it (`RegistrarState`). */
export type ElectionState =
  | "registered"
  | "registration"
  | "voting"
  | "closed"
  | "tallied"
  | "cancelled"
  | "pendingRegistration"
  | "registrationRefused";

/** What a state means to an administrator. */
export const STATE_LABEL: Record<ElectionState, string> = {
  registered: "Registered — tickets not open yet",
  registration: "Taking tickets",
  voting: "Voting",
  closed: "Closed",
  tallied: "Tallied",
  cancelled: "Cancelled",
  pendingRegistration: "Waiting on the ballot box",
  registrationRefused: "Refused by the ballot box",
};

export interface ElectionListItem {
  electionId: string;
  title?: string;
  state: ElectionState;
  votingOpensAt: string;
  votingClosesAt: string;
  binding: boolean;
  ticketHeld: boolean;
  /** To an elections manager only: why the ballot box needs an administrator, while it does
   *  (list/0.6 item 7, VTI-VOT-051). */
  ballotBoxAttention?: BallotBoxAttentionReason;
}

/** Why the community holds that an election's ballot box needs an administrator
 *  (`BallotBoxAttentionReason`, show/0.7 and list/0.6). */
export type BallotBoxAttentionReason =
  | "registrationUnanswered"
  | "registrationRefused"
  | "unreachable"
  | "electionUnknown";

/** One line for each reason, as the list and the election's page show it. */
export const BALLOT_BOX_ATTENTION_TEXT: Record<BallotBoxAttentionReason, string> = {
  registrationUnanswered: "The ballot box has not answered the registration for a day",
  registrationRefused: "The ballot box refused the registration",
  unreachable: "The ballot box has not answered for a day",
  electionUnknown: "The ballot box no longer holds this election",
};

/** `BallotBox` (show/0.7): what the community has heard from the election's ballot box, by its
 *  own clock. To an elections manager only (items 9 – 10, VTI-VOT-051). */
export interface BallotBox {
  lastAnsweredAt?: string;
  failingSince?: string;
  failures?: number;
  lastError?: string;
  electionUnknownSince?: string;
  probedAt?: string;
  attention?: {
    reason: BallotBoxAttentionReason;
    since?: string;
    code?: string;
    message?: string;
  };
}

export interface BoardHead {
  electionId: string;
  treeSize: number;
  rootHash: string;
  issuedAt: string;
}

export interface QuestionResult {
  question: string;
  abstained: number;
  choice?: Record<string, number>;
  ranking?: Record<string, number[]>;
  score?: Record<string, unknown>;
  text?: unknown[];
  /** Text answers held back: fewer ballots than `textReleaseThreshold` (VTI-VOT-065). */
  withheld?: boolean;
}

export interface ElectionResult {
  electionId: string;
  manifestDigest: string;
  ballotsCounted: number;
  questions: QuestionResult[];
  head: BoardHead;
}

/** What the community says of how the election is run. Shown only where the manifest does not
 *  state it: nothing a ticket or a ballot is bound to covers it (`election-shown.ts`). */
export interface Disclosure {
  ballotBox: string;
  ballotBoxOperator: string;
  sameOperator: boolean;
  boardVisibility: "public" | "private";
  auditors: string[];
  revote: "replace" | "refuse";
  coercionResistance: false;
  /** Under a `credential` roll: whose membership credential admits a party to a ticket
   *  (`RollCredentialDisclosure`, VTI-VOT-090). Absent under every other rule. */
  rollCredential?: RollCredentialDisclosure;
}

/** `RollCredentialDisclosure` (voting/_shared/0.4). */
export interface RollCredentialDisclosure {
  memberOf: string;
  memberOfKind: "thisCommunity" | "communityGroup" | "memberParty";
  memberOfName?: string;
  presenterDisclosed?: true;
}

/** `vtc/elections/show/0.7`'s answer. The manifest is carried as received. */
export interface Election {
  manifest: Record<string, unknown> & {
    electionId: string;
    title?: string;
    votingOpensAt: string;
    votingClosesAt: string;
    registrationOpensAt: string;
    binding: boolean;
    allowEarlyClose: boolean;
    questions: { key: string; type: string; text?: string; options?: { key: string; label?: string }[] }[];
    textReleaseThreshold?: number;
    roll?: { rule: string; listed?: string[]; memberOf?: string };
    community: string;
    ballotBox: string;
    board: { visibility: "public" | "private"; auditors: string[] };
    revote: "replace" | "refuse";
  };
  manifestDigest: string;
  state: ElectionState;
  parameters: { suite: string; votingKey: string };
  disclosure: Disclosure;
  checkpoints: { head: BoardHead; document: unknown }[];
  ticketsIssued?: number;
  /** To an elections manager only (items 9 – 10). */
  ballotBox?: BallotBox;
  certified?: { result: ElectionResult; certifiedAt: string; auditAttestations: unknown[] };
}

export interface Created {
  electionId: string;
  manifestDigest: string;
  state: "registered" | "pendingRegistration";
  actionId?: string;
}

const TASK_DISCOVERY = "https://trusttasks.org/spec/trust-task-discovery/0.3";

/** Whether this VTC serves elections at all. They are built only with its `voting` feature,
 *  and the console cannot tell that from anything but discovery, which lists exactly the
 *  tasks this build dispatches. */
export async function fetchElectionsServed(): Promise<boolean> {
  const res = await postSignedRead<{ supportedTypes?: unknown[] }>(TASK_DISCOVERY, {
    patterns: ["vtc/elections/*"],
  });
  return (res.supportedTypes ?? []).includes(ELECTIONS_LIST_TASK);
}

/** The page size asked, within the specification's maximum. */
const PAGE = 100;
/** Pages read before stopping. */
const MAX_PAGES = 20;

/** Every election this administrator may see (all of them, holding the capability). */
export async function fetchElections(): Promise<ElectionListItem[]> {
  const out: ElectionListItem[] = [];
  let cursor: string | undefined;
  for (let i = 0; i < MAX_PAGES; i++) {
    const page = await postSignedRead<{ elections: ElectionListItem[]; nextCursor?: string }>(
      ELECTIONS_LIST_TASK,
      { limit: PAGE, ...(cursor ? { cursor } : {}) },
    );
    out.push(...plain(page.elections));
    if (!page.nextCursor) break;
    cursor = page.nextCursor;
  }
  return out;
}

/** One voting service the community trusts (VTI-VOT-082), with what its members are told about
 *  it when an election names it (VTI-VOT-090). */
export interface TrustedBallotBox {
  did: string;
  operator: string;
  sameOperator: boolean;
}

/** `vtc/elections/ballot-boxes/list/0.1`: exactly the list `create` checks `ballotBox` against.
 *  `null` from a VTC that predates the task, so the form falls back to a typed DID. */
export async function fetchTrustedBallotBoxes(): Promise<TrustedBallotBox[] | null> {
  const res = await postSignedRead<{ supportedTypes?: unknown[] }>(TASK_DISCOVERY, {
    patterns: ["vtc/elections/*"],
  });
  if (!(res.supportedTypes ?? []).includes(ELECTIONS_BALLOT_BOXES_LIST_TASK)) return null;
  const page = await postSignedRead<{ ballotBoxes: TrustedBallotBox[] }>(
    ELECTIONS_BALLOT_BOXES_LIST_TASK,
    {},
  );
  return page.ballotBoxes;
}

/** One election. An answer about another one, or whose manifest and disclosure do not agree, is
 *  refused rather than shown (VTI-VOT-011, VTI-VOT-090). */
export async function fetchElection(electionId: string): Promise<Election> {
  const e = await postSignedRead<Election>(ELECTIONS_SHOW_TASK, { electionId });
  const wrong = await malformed(e, electionId, await vtcDid());
  if (wrong) throw new Error(`The answer about ${electionId} does not hold together: ${wrong}.`);
  return plain(e);
}

/** Why `e` is not to be shown as `electionId`, or `null`. */
async function malformed(e: Election, electionId: string, community: string): Promise<string | null> {
  if (e.manifest.electionId !== electionId || e.manifest.community !== community) {
    return "it is about another election than the one asked for";
  }
  if (withholdsText(e.manifest)) return "it shows a digest where it should show what the election asks";
  if (keysRepeat(e.manifest.questions)) return "one key names two of its questions or options";
  if (e.manifestDigest !== (await manifestDigest(e.manifest))) {
    return "its manifest digest is not that of the manifest shown";
  }
  const differs = disagreement(e.manifest, e.disclosure as unknown as Record<string, unknown> | undefined);
  return differs && `it and the election\u2019s manifest do not agree on ${differs}`;
}

/** `vtc/elections/create/0.5`. Throws a `ParkedAction` for a binding election. */
export function createElection(
  manifest: Record<string, unknown>,
  confirmGesture: ConfirmGesture,
): Promise<Created> {
  return postSignedWithStepUp<Created>(ELECTIONS_CREATE_TASK, { manifest }, confirmGesture);
}

export function closeElection(
  electionId: string,
  reason: string,
  confirmGesture: ConfirmGesture,
): Promise<{ electionId: string; state: string }> {
  const r = reason.trim();
  return postSignedWithStepUp(
    ELECTIONS_CLOSE_TASK,
    r ? { electionId, reason: r } : { electionId },
    confirmGesture,
  );
}

export function cancelElection(
  electionId: string,
  reason: string,
  confirmGesture: ConfirmGesture,
): Promise<{ electionId: string; state: string }> {
  return postSignedWithStepUp(
    ELECTIONS_CANCEL_TASK,
    { electionId, reason: reason.trim() },
    confirmGesture,
  );
}

/** `vtc/elections/certify/0.1`, with auditors' attestations kept exactly as given. */
export function certifyElection(
  electionId: string,
  auditAttestations: unknown[],
  confirmGesture: ConfirmGesture,
): Promise<{ electionId: string; result: ElectionResult; head: BoardHead; certifiedAt: string }> {
  return postSignedWithStepUp(
    ELECTIONS_CERTIFY_TASK,
    { electionId, auditAttestations },
    confirmGesture,
  );
}

/** The declared refusals an administrator can act on, with what to do. */
export function refusalHint(code: string | undefined): string | null {
  switch (code) {
    case "vtc/elections/create:ballotBoxNotTrusted":
      return "The ballot box is not one of this community's trusted voting services. The host operator adds it under [voting] trusted_ballot_boxes in the VTC's configuration and restarts it.";
    case "vtc/elections/create:electionExists":
      return "This community already holds an election under that electionId. Choose another.";
    case "vtc/elections/create:unsupportedSecrecy":
      return "This community does not serve that secrecy level. Choose another under Counting.";
    case "vtc/elections/certify:notTallied":
      return "The ballot box has not published a final result yet.";
    default:
      return null;
  }
}
