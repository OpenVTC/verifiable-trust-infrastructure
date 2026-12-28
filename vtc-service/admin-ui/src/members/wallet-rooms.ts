// The member's rooms, through their wallet extension.
//
// The portal holds no room credential, no group key and no file key, and its
// server never sees a room's content: every room act goes through the member's
// wallet (`window.vtaWallet.rooms`, the extension's P7b channel), which acts in
// the room as the member's own identity through their VTA. The wallet accepts a
// call only from the portal this community's DID document names
// (`SignInPortal`), and only for rooms the member shared with it in the
// wallet's own window; every write is confirmed there too. Design:
// `docs/05-design-notes/data-rooms-files.md` §8.5.
//
// These types restate the extension's page-facing views
// (`packages/extension/src/bridge-protocol.ts` in OpenVTC/vta-browser-plugin):
// the portal imports nothing from the extension, and a member without it sees
// how to get it instead.

import { isThemePreview } from "@/lib/theme-preview";
import { formatDate } from "@/lib/format";

/** A room the member shared with this portal. */
export interface PageRoom {
  roomId: string;
  /** The member (persona DID) the wallet acts as in this room for this portal.
   *  Absent from a wallet older than per-member shares. */
  member?: string;
  epoch?: number;
  earliestReadableEpoch?: number;
  /** False when the member's VTA no longer holds keys for it. True with no
   *  `epoch` for an open room the member is in: it has no keys, and the wallet
   *  reads it with the room's credentials. */
  held: boolean;
  sharedAt: string;
  expiresAt: string;
  /** The room's name, for a room this community owns: the label its
   *  administrators gave it, which the wallet learns from the community's offer
   *  to the member. Absent for a room a member owns, when the wallet has not
   *  learned it, and from a wallet older than room names. */
  label?: string;
  /** The room's tier, as the same offer gave it. */
  visibility?: string;
  /** The room's own state, as the community (its owner) set it. The extension
   *  supplies these from `vtc/rooms/memberships/list/0.2`; a wallet reading 0.1
   *  leaves them absent, and the room reads as it always has. */
  roomState?: RoomOwnerState;
  roomAccess?: "readOnly" | "noAccess";
  purgeAt?: string;
}

/**
 * What to call a room: its name when the wallet knows one, else `null` and the
 * page shows the room's DID. The one place the portal decides a room's title —
 * a name from a sealed in-room profile, when rooms have one, comes in here.
 */
export function roomName(room: Pick<PageRoom, "label"> | undefined): string | null {
  const label = room?.label?.trim();
  return label ? label : null;
}

export interface ScopeLimits {
  maxFiles?: number;
  maxFileBytes?: number;
  maxBytes?: number;
}

export interface Usage {
  files: number;
  bytes: number;
  reservedBytes?: number;
  reservedFiles?: number;
}

export interface RoomInfo {
  roomId: string;
  visibility: "open" | "attributed" | "private" | string;
  epoch: number;
  /** The member the wallet acts as in this room. */
  member: string;
  limits: { filesEnabled?: boolean; room?: ScopeLimits; member?: ScopeLimits };
  usage: { room: Usage; member?: { usage: Usage; limits: ScopeLimits } };
}

export interface RecordSummary {
  key: string;
  version: number;
  updatedAt: string;
  status?: string;
  epoch?: number;
  author?: string;
  title?: string;
  description?: string;
}

/**
 * One record of a room as the reading rules show it (`rooms.conversation`):
 * the wallet lists, reads and verifies every record and applies
 * `SealedRecordBody`'s reading rules — notes and messages by `kind`, replies,
 * reactions, withdrawals, `writtenAt` ordering, edits — before the page sees
 * it. Only a `note` and a `message` carry content. Every text member is
 * another member's words: rendered as text, never as markup.
 */
export interface ConversationRecord {
  key: string;
  version: number;
  status?: string;
  shown: "note" | "message" | "withdrawn" | "retracted" | "placeholder" | "refused" | "unreadable";
  author?: string;
  title?: string;
  description?: string;
  body?: string;
  tags?: string[];
  file?: { name: string; mediaType?: string; size: number };
  /** `at`: the author's claim of when, where plausible. `implausible`: no time
   *  is shown. `arrivedLate`: claimed more than 24 hours before the room got it. */
  written: { at?: string; implausible?: true; arrivedLate?: { claimed: string; received: string } };
  /** The instant it is ordered by. */
  orderAt: string;
  orderedBy: "writtenAt" | "createdAt" | "updatedAt" | "readAt";
  edited?: { at?: string };
  replyTo?: { key: string; version?: number; available: boolean; changed?: "edited" };
  reactions: { value: string; count: number; authors: string[] }[];
  /** Rewritten by someone other than its earlier author: never shown as theirs. */
  rewrite?: { by: string; original: string };
  /** Why it is refused, unreadable or a placeholder. */
  reason?: string;
}

/** `rooms.conversation`: the room's records oldest first, and each author's own name in it. */
export interface Conversation {
  records: ConversationRecord[];
  /** By author DID: the name they gave themselves in this room (`memberProfile`) — their claim. */
  names: Record<string, string>;
  complete: boolean;
  verification: Record<string, unknown> | undefined;
}

export interface Listing {
  records: RecordSummary[];
  complete: boolean;
  verification: Record<string, unknown> | undefined;
}

export interface RoomRecord {
  key: string;
  version: number;
  status: string;
  updatedAt: string;
  author?: string;
  title?: string;
  description?: string;
  body?: string;
  tags?: string[];
  file?: { name: string; mediaType?: string; size: number };
  sealed: boolean;
  verification: Record<string, unknown> | undefined;
}

/**
 * Where one room stands, as every surface the member uses shows it — this
 * portal, their wallet's console, `pnm`, OpenVTC: the community's record
 * (`vtc/rooms/memberships/list`) beside the member's agent's keys
 * (`rooms/keys/list`).
 *
 * - `offered`: an offer to accept;
 * - `joined`: in the room (an open room, or a sealed one their agent holds);
 * - `unfinished`: accepted somewhere — here or elsewhere — and not joined yet:
 *   accepting again finishes it;
 * - `needsReadmission`: accepted too long ago to finish: an administrator
 *   removes and re-admits them;
 * - `suspended`: admitted, but the community closed the room to every member —
 *   restored if it reopens (from `vtc/rooms/memberships/list/0.2`);
 * - `removed`.
 */
export type RoomStanding =
  | "offered"
  | "joined"
  | "unfinished"
  | "needsReadmission"
  | "suspended"
  | "removed";

/** A room's state in its owner's lifecycle (`vtc/rooms/memberships/list/0.2`
 *  `roomState`). `purging` reaches a member as `removalScheduled`. */
export type RoomOwnerState = "active" | "archived" | "removalScheduled" | "purging" | "removed";

/**
 * What a room's own state means to the member, in words — `null` for an active
 * room, or when the wallet did not say (it reads memberships/list 0.1).
 */
export function roomStateWords(
  v: { roomState?: RoomOwnerState; roomAccess?: "readOnly" | "noAccess"; purgeAt?: string; state?: string },
): { label: string; hint: string } | null {
  const date = (iso?: string) => (iso ? formatDate(iso) : "");
  switch (v.roomState) {
    case "archived":
      return v.roomAccess === "noAccess" || v.state === "suspended"
        ? {
            label: "closed for now",
            hint: "The community archived this room and closed it to its members. You are restored if it reopens.",
          }
        : {
            label: "read-only",
            hint: "The community archived this room: you can still read it, but nothing new can be added.",
          };
    case "removalScheduled":
    case "purging":
      return {
        label: `removal scheduled${v.purgeAt ? ` ${date(v.purgeAt)}` : ""}`,
        hint: "The community is removing this room. Its content is deleted on that date unless the removal is cancelled.",
      };
    case "removed":
      return { label: "removed", hint: "The community removed this room and deleted its content." };
    default:
      return v.state === "suspended"
        ? { label: "closed for now", hint: "Your access is suspended. You are restored if the room reopens." }
        : null;
  }
}

/**
 * One room this community has offered the member, as the wallet shows it
 * (`PageOfferView`): never the offer's credentials. A wallet without offers
 * support has no `offers` method.
 */
export interface PageOffer {
  roomId: string;
  /** The identity the offer is addressed to, which accepting joins as. */
  member: string;
  /** The room's label, as the community's administrators wrote it. */
  label: string;
  /**
   * What the room is for, as the community's administrators wrote it
   * (`vtc/rooms/offers/list/0.2`). Plain text, shown as text and never as
   * markup. Absent when the room has none, or the wallet read the offer from a
   * community or through an agent that does not carry it yet.
   */
  description?: string;
  visibility: "open" | "attributed" | "private" | string;
  actions: string[];
  validUntil: string;
  offeredAt: string;
  admittedAt?: string;
  removedAt?: string;
  /** While a sealed room's acceptance can still be finished, from any surface. */
  repeatAcceptUntil?: string;
  state: RoomStanding;
  /** The room's own state, from `vtc/rooms/memberships/list/0.2` — supplied by
   *  the extension once it reads that version; absent before. */
  roomState?: RoomOwnerState;
  roomAccess?: "readOnly" | "noAccess";
  purgeAt?: string;
  suspendedAt?: string;
}

/** What the wallet reports after an accept. */
export interface OfferAccepted {
  roomId: string;
  member: string;
  visibility: string;
  /** The member's agent holds the room's group now (a sealed room). */
  joined: boolean;
  epoch?: number;
  resumed: boolean;
}

export interface TransferProgress {
  stage: string;
  done?: number;
  total?: number;
}

export interface WalletRooms {
  list(p: { hostDid: string }): Promise<{ rooms: PageRoom[] }>;
  /** `member`: who is signed in here. The wallet offers only identities it
   *  holds for this community, and uses this to pick among them. */
  choose(p: { hostDid: string; suggest?: string; member?: string }): Promise<{
    rooms: PageRoom[];
    refused: { roomId: string; reason: string }[];
  }>;
  forget(p: { hostDid: string; roomId: string }): Promise<{ forgotten: boolean }>;
  /** This community's offers to the identities the member uses here. Never
   *  prompts. `needsOrigin`: the member has not yet let the wallet reach the
   *  community. Absent from a wallet older than offers support. */
  offers?(p: { hostDid: string }): Promise<{ offers: PageOffer[]; needsOrigin?: string }>;
  /** Ask to accept one: the member decides in the wallet's own window. */
  acceptOffer?(p: { hostDid: string; roomId: string; member?: string }): Promise<OfferAccepted>;
  info(p: { hostDid: string; roomId: string }): Promise<RoomInfo>;
  browse(p: { hostDid: string; roomId: string; prefix?: string; sinceVersion?: number }): Promise<Listing>;
  read(p: { hostDid: string; roomId: string; key: string }): Promise<RoomRecord>;
  /** The room as the reading rules show it. Never prompts. Absent from a wallet older than conversations. */
  conversation?(p: { hostDid: string; roomId: string }): Promise<Conversation>;
  putNote(p: {
    hostDid: string;
    roomId: string;
    title: string;
    body?: string;
    description?: string;
    tags?: string[];
  }): Promise<{ key: string; version: number }>;
  /** A chat message: text and no title, which every reader — the wallet's console,
   *  Keyring, this page — shows as a message, not a note. Confirmed in the wallet's
   *  window. Absent from a wallet older than messages, which then takes only notes. */
  putMessage?(p: {
    hostDid: string;
    roomId: string;
    body: string;
    /** The record it answers. Taken only by a wallet that also has `react` (older ones ignore it,
     *  so the page offers replies only there); refused with `recordMembersNotListed`, writing
     *  nothing, where the room takes no replies. */
    replyTo?: { key: string; version?: number };
  }): Promise<{ key: string; version: number }>;
  /** React to a record with `value` (an emoji or a short word: no line break, at most 64
   *  characters), confirmed in the wallet's window. Refused with `recordMembersNotListed` where
   *  the room takes no reactions. Absent from a wallet older than reactions. */
  react?(p: { hostDid: string; roomId: string; key: string; version?: number; value: string }): Promise<{
    key: string;
    version: number;
  }>;
  /** Take back the member's own reaction `value` on a record, confirmed in the wallet's window.
   *  `withdrawn`: how many were taken back (0 when they had none there). */
  unreact?(p: { hostDid: string; roomId: string; key: string; value: string }): Promise<{ withdrawn: number }>;
  /** Be told when the room changes — that it moved and to which version, never what changed.
   *  Absent from a wallet older than watches; the page then reads the room when asked. */
  watch?(p: { hostDid: string; roomId: string; sinceVersion?: number }, onEvent: (e: RoomWatchEvent) => void): RoomWatchHandle;
  getFile(p: {
    hostDid: string;
    roomId: string;
    key: string;
    onProgress?: (p: TransferProgress) => void;
  }): Promise<{
    file: { name: string; mediaType?: string; size: number };
    author: string;
    /** Whether `author` signed the digest these bytes matched. False in an open room, where the
     *  digest is the record's word; a wallet that does not say is taken as false. */
    signed?: boolean;
    version: number;
    title?: string;
    blob: Blob;
  }>;
  putFile(p: {
    hostDid: string;
    roomId: string;
    file: Blob;
    name: string;
    title?: string;
    description?: string;
    tags?: string[];
    onProgress?: (p: TransferProgress) => void;
  }): Promise<{ key: string; version: number; size: number }>;
}

/** Where a room watch stands (`rooms.watch`). While `refused` or `unavailable`, read on a timer. */
export type RoomWatchState = "arming" | "armed" | "fired" | "refused" | "unavailable" | "lapsed";

/** What a room watch hears. `changed`: read the room again, then `read(version)`. `closed`: the
 *  watch ended (`stop`, the wallet restarted, a failure) — watch again to resume. */
export type RoomWatchEvent =
  | { type: "changed"; latestVersion: number }
  | { type: "state"; state: RoomWatchState }
  | { type: "failed"; error: unknown }
  | { type: "closed" };

/** The page's hold on one room's watch. */
export interface RoomWatchHandle {
  /** The room was read to `version` (the highest record version read): a watch that fired or lapsed is armed again. */
  read(version?: number): void;
  stop(): void;
}

/** The `code` a wallet puts on a page-facing error, when it gives one. */
export function walletCode(e: unknown): string | undefined {
  const code = e && typeof e === "object" ? (e as { code?: unknown }).code : undefined;
  return typeof code === "string" && code.length > 0 ? code : undefined;
}

/** The room's profile does not list what a reply or a reaction needs: nothing was written. */
export function notListed(e: unknown): boolean {
  return walletCode(e) === "recordMembersNotListed";
}

/** The member said no in the wallet's window: not an error to show. */
export function declinedInWallet(e: unknown): boolean {
  return walletCode(e) === "declined";
}

/** The wallet's room methods, or `null` when no wallet (or an older one) is on this page. */
export function walletRooms(): WalletRooms | null {
  // A theme preview never reaches the member's agent: the wallet acts as the
  // member through their VTA, and nothing done in a preview may happen.
  if (isThemePreview()) return null;
  const w = (window as { vtaWallet?: { rooms?: WalletRooms } }).vtaWallet;
  return w?.rooms && typeof w.rooms.list === "function" ? w.rooms : null;
}

/**
 * A wallet's reason for not sharing a room, with the fix in plain words where
 * the reason is one a member can act on. The wallet's own words stay beside it.
 */
export function shareRefusalHint(reason: string): string | null {
  if (/principalAmbiguous|more than one member|as more than one/.test(reason)) {
    return (
      "Your agent holds this room as more than one identity — for example as the community itself and as you — " +
      "and your wallet did not say which to use. Update your VTA Wallet extension, then choose Share rooms… again " +
      "and tick the room as the identity you signed in here with."
    );
  }
  if (/notAMember|no credential|no group state/.test(reason)) {
    return (
      "Your agent holds no membership in this room for the identity you signed in with. Accept the room's offer " +
      "as that identity first, or sign in here as the identity that holds it."
    );
  }
  return null;
}

/**
 * Why a record did not open, for a member: a short label for the list and what it means.
 *
 * Read from the wallet's words, which carry the member's agent's own (`rooms/keys/read`
 * `cannotOpen`, `rooms/keys/open` `unknownEpoch`) — the page is handed a message, not the
 * reason code. An up-to-date agent has already fetched what it could from the host before
 * saying any of these, so each names who can still act. `null`: not an epoch case.
 */
export function openFailure(e: unknown): { label: string; hint: string } | null {
  const text = e instanceof Error ? e.message : String(e);
  if (/was removed from the room's group|removedAtEpoch|"removed"/.test(text)) {
    return {
      label: "Added after you left",
      hint: "This was added after you were removed from the room, so it will never open for you.",
    };
  }
  if (/a commit has not been delivered|notDelivered/.test(text)) {
    return {
      label: "Waiting for a room update",
      hint:
        "This was added after the room's members changed, and your agent does not have that change yet. " +
        "Your agent fetches it from the community by itself when it can; if this stays, the community does " +
        "not have it either — ask the room's owner to send the room's latest update again.",
    };
  }
  if (/cannot reach|chain reaches back only to|beyondChain/.test(text)) {
    return {
      label: "Added before you joined",
      hint:
        "This was added before you joined, and the community keeps no history for this room that reaches " +
        "back that far, so it cannot be opened for you.",
    };
  }
  if (/hostUnreachable|could not be reached|does not resolve/.test(text)) {
    return {
      label: "Community unreachable",
      hint: "Your agent could not reach this community to fetch it. Try again in a moment.",
    };
  }
  return null;
}

/** The rooms a member can still act on: offers, and acceptances begun anywhere and not finished. */
export function actionableOffers(offers: readonly PageOffer[]): PageOffer[] {
  return offers.filter((o) => o.state === "offered" || o.state === "unfinished");
}

/** The rest of the record: joined, needing re-admission, removed. */
export function settledOffers(offers: readonly PageOffer[]): PageOffer[] {
  return offers.filter((o) => o.state !== "offered" && o.state !== "unfinished");
}

/** Whether a wallet answer says the member chose not to accept here (the offer stays open). */
export function offerDeclined(e: unknown): boolean {
  const text = e instanceof Error ? e.message : String(e);
  return /declined|did not allow/.test(text);
}

/** Whether a listing's verification says the host contradicted itself. */
export function adverseVerification(v: Record<string, unknown> | undefined): string | null {
  if (!v) return null;
  if (v.count === "short") {
    return "The host committed to more records than it listed: some are being withheld from you.";
  }
  if (v.priorRoots === "conflict") {
    return "The host has shown this room two different ways at the same version.";
  }
  if (v.anchor === "behind" || v.anchor === "conflict") {
    return "The host is serving this room in a state its own witnessed record contradicts.";
  }
  if (v.trace === "failed") {
    return "The host's proof that this record is in the room does not hold.";
  }
  return null;
}

/** Bytes for a person: 0 B, 12.3 KB, 4.0 MB. */
export function formatBytes(n: number): string {
  if (!Number.isFinite(n)) return "—";
  if (n < 1000) return `${n} B`;
  if (n < 1_000_000) return `${(n / 1000).toFixed(1)} KB`;
  if (n < 1_000_000_000) return `${(n / 1_000_000).toFixed(1)} MB`;
  return `${(n / 1_000_000_000).toFixed(2)} GB`;
}

/** Why `size` bytes will not fit, naming the limit and who can raise it — or `null`. */
export function fileWontFit(info: RoomInfo, size: number): string | null {
  if (info.visibility === "open") {
    return "This room is open: its records are readable by its host, so files go in attributed rooms.";
  }
  if (info.limits.filesEnabled === false) return "This community does not accept files in this room.";
  const perFile = Math.min(
    info.limits.room?.maxFileBytes ?? Infinity,
    info.usage.member?.limits.maxFileBytes ?? info.limits.member?.maxFileBytes ?? Infinity,
  );
  if (size > perFile) {
    return `The file is ${formatBytes(size)}; this room takes files up to ${formatBytes(perFile)}. The community sets that limit.`;
  }
  const mine = info.usage.member;
  if (mine?.limits.maxFiles !== undefined && mine.usage.files + (mine.usage.reservedFiles ?? 0) >= mine.limits.maxFiles) {
    return `You have added ${mine.usage.files} of the ${mine.limits.maxFiles} files you may keep in this room. The room's owner can raise your allowance.`;
  }
  const roomFiles = info.limits.room?.maxFiles;
  if (roomFiles !== undefined && info.usage.room.files + (info.usage.room.reservedFiles ?? 0) >= roomFiles) {
    return `The room holds its limit of ${roomFiles} files. The community can raise the room's limit.`;
  }
  const myMax = mine?.limits.maxBytes;
  if (mine && myMax !== undefined && mine.usage.bytes + (mine.usage.reservedBytes ?? 0) + size > myMax) {
    return `You have ${formatBytes(Math.max(0, myMax - mine.usage.bytes))} left of your ${formatBytes(myMax)} in this room. The room's owner can raise your allowance.`;
  }
  const roomMax = info.limits.room?.maxBytes;
  const room = info.usage.room;
  if (roomMax !== undefined && room.bytes + (room.reservedBytes ?? 0) + size > roomMax) {
    return `The room has ${formatBytes(Math.max(0, roomMax - room.bytes))} left of ${formatBytes(roomMax)}. The community can raise the room's limit.`;
  }
  return null;
}
