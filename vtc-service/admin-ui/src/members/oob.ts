// Wallet sign-in started by a trigger link — the starter (browser) side of
// `auth/oob/*` (design-docs/vtc-qr-login-design.md §13, contract C1, C2, C9).
//
// The browser holds a non-extractable WebCrypto Ed25519 key `K_b`, signs
// `auth/oob/request`, shows the trigger link as a QR code that is also a link,
// and long-polls `auth/oob/redeem/0.7` signed with `K_b`. Only `K_b`'s holder can
// redeem the member's grant, so nothing here is a bearer secret: the request
// id is public, and the session arrives as HttpOnly cookies.
//
// TODO: switch to `@openvtc/rp-sdk/browser` (`createSignIn`) once it is
// published (contract C9). Until then this is the portal's own starter, kept
// to the same wire.

import {
  adoptMemberSessionKey,
  buildTrustTaskDocument,
  signTrustTaskDocument,
  type ConsoleSigningKey,
} from "@/lib/console-key";
import { ed25519Multikey } from "@/lib/jcs";
import { guardPreviewRequest } from "@/lib/theme-preview";

// TODO: replace with generated trust-tasks types
export const OOB_TYPES = {
  request: "https://trusttasks.org/spec/auth/oob/request/0.2",
  redeem: "https://trusttasks.org/spec/auth/oob/redeem/0.7",
  cancel: "https://trusttasks.org/spec/auth/oob/cancel/0.1",
} as const;

/** Which session a sign-in asks for. `member` is the portal's; `admin` is
 *  the operator console's, for an identity the community's ACL holds as an
 *  administrator. */
export type SessionAudience = "member" | "admin";

/** The `ext` namespace that carries the audience on `auth/oob/request`, and
 *  in the VTC's signed step 1 and step 2 (so the member's grant covers it).
 *  `auth/oob/request`'s `purpose` is a closed enum, so it is not a purpose. */
export const SESSION_EXT = "org.openvtc.session";

/** The framework's "not yet": `redeem/0.7` answers a poll before approval
 *  with one, asking for another poll (SPEC §8.6). */
export const NEXT_STEP_TYPE = "https://trusttasks.org/spec/trust-task-next-step/0.1";

/** The decline reason `redeem/0.7` reports for an identity that approved a
 *  console sign-in but is not an administrator (`reason`, service item 3b).
 *  The VTC tells it only after the person approved, never at `prove`
 *  (VTI-OPS-035). */
export const NOT_ADMINISTRATOR = "notAdministrator";

/** Whether the community's published DID document lists what a wallet needs
 *  to sign in (`TrustTaskHTTPS`, `SignInPortal`). The VTC checks its own
 *  document; `unknown` (or an older VTC that sends nothing) is not a finding. */
export interface DidDocumentCheck {
  status: "ok" | "missing" | "unknown";
  /** The service types missing, when `status` is `missing`. */
  missing?: string[];
}

/** What `GET /v1/member/sign-in/config` answers. */
export interface SignInConfig {
  vtcDid: string;
  linkHost: string;
  flow: string;
  didDocument?: DidDocumentCheck;
}

/** The services a wallet needs that the community's DID document lacks, or
 *  `null` when wallet sign-in can be offered (including when it is unknown). */
export function missingDidServices(cfg: SignInConfig): string[] | null {
  const check = cfg.didDocument;
  if (check?.status !== "missing") return null;
  const missing = (check.missing ?? []).filter((s) => typeof s === "string");
  return missing.length > 0 ? missing : ["the services wallets need"];
}

/** A successful `redeem` (contract C9). No tokens. */
export interface RedeemResult {
  subject: string;
  displayName?: string | null;
  /** The session's end (`sessionEndsAt`), as epoch seconds. */
  notAfter: number;
  amr: string[];
  /** The session the VTC issued, from the response's `ext`; `member` when
   *  it says nothing. */
  audience: SessionAudience;
}

/** Where a request stands before approval: `redeem/0.7`'s `PendingHint`. */
export type PendingState = "pending" | "claimed" | "identified";

/** One `redeem/0.7` poll's answer. Refusals — `requestExpired`,
 *  `requestNotFound`, `rateLimited`, … — are thrown as [`OobError`]. */
export type RedeemOutcome =
  /** Approved and redeemed: the session, for "Continue as …?". */
  | { kind: "signedIn"; result: RedeemResult }
  /** Not yet: poll again. `matchNumber` once a wallet has claimed it. */
  | { kind: "pending"; state: PendingState; matchNumber?: string }
  /** Declined. `notAdministrator` only when the VTC says so (after the
   *  person approved); otherwise the page learns only that it was declined. */
  | { kind: "declined"; reason?: typeof NOT_ADMINISTRATOR }
  /** Cancelled, by either party. */
  | { kind: "cancelled" };

/** The audience an `ext` names, or `member` when it names none. */
export function audienceOf(ext: unknown): SessionAudience {
  const ns = (ext as Record<string, unknown> | null | undefined)?.[SESSION_EXT] as
    | { audience?: unknown }
    | undefined;
  return ns?.audience === "admin" ? "admin" : "member";
}

/** A refusal from the sign-in service: the local part of its code. */
export class OobError extends Error {
  constructor(
    readonly code: string,
    message: string,
    readonly details: Record<string, unknown> = {},
  ) {
    super(message);
    this.name = "OobError";
  }
}

/** What a sign-in refused by a rate limit says, once retrying has not helped:
 *  never the bare status. */
export const RATE_LIMITED_MESSAGE =
  "Too many sign-in attempts from this network. Try again in a moment.";

/** How long to wait before retrying after a `rateLimited` refusal: the
 *  service's `Retry-After` when it gave one, else a second, never more than
 *  ten. */
export function retryAfterMs(e: OobError): number {
  const secs = e.details.retryAfter;
  const s = typeof secs === "number" && Number.isFinite(secs) && secs > 0 ? secs : 1;
  return Math.min(s, 10) * 1000;
}

/** A `429` from one of the service's limiters (`routing::rate_limit`): its
 *  body is not a trust-task reply, so the wait comes from `Retry-After`, or
 *  the body's `retryAfterSecs`. */
function rateLimited(res: Response, body: unknown): OobError {
  const header = Number(res.headers.get("retry-after"));
  const fromBody = (body as { retryAfterSecs?: unknown } | null)?.retryAfterSecs;
  const retryAfter =
    Number.isFinite(header) && header > 0
      ? header
      : typeof fromBody === "number"
        ? fromBody
        : undefined;
  return new OobError(
    "rateLimited",
    RATE_LIMITED_MESSAGE,
    retryAfter !== undefined ? { retryAfter } : {},
  );
}

/** The session key `K_b`: non-extractable, held in memory for this page
 *  only, and dropped at sign-out. */
let sessionKey: ConsoleSigningKey | null = null;

/** Generate a fresh `K_b`. The `false` is load-bearing: the private half can
 *  sign but never be read by script (see `@/lib/console-key`). */
export async function generateSessionKey(): Promise<ConsoleSigningKey> {
  const keypair = (await crypto.subtle.generateKey({ name: "Ed25519" }, false, [
    "sign",
    "verify",
  ])) as CryptoKeyPair;
  if (keypair.privateKey.extractable) {
    throw new Error("refusing an extractable sign-in key");
  }
  const raw = new Uint8Array(await crypto.subtle.exportKey("raw", keypair.publicKey));
  const multikey = ed25519Multikey(raw);
  const did = `did:key:${multikey}`;
  sessionKey = { consoleDid: did, verificationMethod: `${did}#${multikey}`, keypair };
  return sessionKey;
}

/** `K_b` as it stands. The operator console keeps it once `redeem` has
 *  bound it to the console session, to sign `auth/whoami/0.1` with. */
export function heldSessionKey(): ConsoleSigningKey | null {
  return sessionKey;
}

/** Keep `K_b` for the member portal once a sign-in has bound it to a member
 *  session, so the directory pages can sign with it after a reload. A 0.1
 *  sign-in delegated nothing, and the VTC then refuses what it signs. */
export async function keepSessionKeyForPortal(): Promise<void> {
  if (sessionKey) await adoptMemberSessionKey(sessionKey);
}

/** Forget `K_b` — at sign-out, or when a sign-in ends without a session. */
export function forgetSessionKey(): void {
  sessionKey = null;
}

export async function fetchSignInConfig(): Promise<SignInConfig> {
  const res = await fetch("/v1/member/sign-in/config", { credentials: "same-origin" });
  const body = (await res.json().catch(() => ({}))) as Partial<SignInConfig> & {
    message?: string;
  };
  if (res.status === 429) throw rateLimited(res, body);
  if (!res.ok || !body.vtcDid || !body.linkHost || !body.flow) {
    throw new Error(body.message || "Wallet sign-in isn't available on this community yet.");
  }
  return body as SignInConfig;
}

/** Percent-encode `&`, `=`, `#` and `%`, and nothing else (contract C1). */
export function encodeFrom(did: string): string {
  return did.replace(/[&=#%]/g, (c) => "%" + c.charCodeAt(0).toString(16).toUpperCase());
}

/** The trigger link (contract C1). ASCII only, and at QR level M at most 251
 *  bytes (VTI-LNK-080, 081). */
export function triggerLink(
  cfg: SignInConfig,
  requestId: string,
  claimDeadline: number,
): string {
  const link =
    `https://${cfg.linkHost}/t#_from=${encodeFrom(cfg.vtcDid)}` +
    `&_id=${requestId}&_exp=${claimDeadline}&_type=${cfg.flow}`;
  // eslint-disable-next-line no-control-regex
  if (!/^[\x00-\x7f]*$/.test(link) || link.length > 251) {
    throw new Error("This community's sign-in link is too long to show as a code.");
  }
  // VTI-LNK-084: a universal link on the page's own domain opens the browser.
  const here = window.location.hostname;
  if (here === cfg.linkHost || here.endsWith(`.${cfg.linkHost}`)) {
    throw new Error("The sign-in link host is this site's own domain; ask the operator to change it.");
  }
  return link;
}

/** An instant on the wire — an RFC 3339 `…At` member (`claimClosesAt`,
 *  `sessionEndsAt`) — as epoch seconds. Contract C9 spelt these as integer
 *  epoch seconds; `auth/oob/request/0.2` and `redeem/0.2` spell them RFC 3339,
 *  so an integer is no longer one. */
export function epochOf(v: unknown): number | null {
  if (typeof v !== "string" || !/^\d{4}-\d{2}-\d{2}T/.test(v)) return null;
  const ms = Date.parse(v);
  return Number.isNaN(ms) || ms < 0 ? null : Math.floor(ms / 1000);
}

interface WireReply {
  ok: boolean;
  type: string;
  payload: Record<string, unknown>;
}

/** Sign `payload` as `K_b` and post it to the trust-task door, returning the
 *  answer's type and payload. A refusal becomes an [`OobError`] carrying the
 *  local part of its code (the VTC emits `auth/oob/<task>:<local>`). */
async function sendTyped(
  type: string,
  payload: unknown,
  cfg: SignInConfig,
  signal?: AbortSignal,
): Promise<{ type: string; payload: Record<string, unknown> }> {
  if (!sessionKey) throw new Error("No sign-in key; start again.");
  // Signing in is a write; a theme preview never does it.
  guardPreviewRequest("POST", "/v1/trust-tasks");
  const doc = await signTrustTaskDocument(
    buildTrustTaskDocument({
      typeUri: type,
      payload,
      issuer: sessionKey.consoleDid,
      recipient: cfg.vtcDid,
    }),
    sessionKey,
    { proofPurpose: "authentication" },
  );
  const res = await fetch("/v1/trust-tasks", {
    method: "POST",
    headers: { "content-type": "application/json" },
    credentials: "same-origin",
    body: JSON.stringify(doc),
    signal,
  });
  const body = (await res.json().catch(() => null)) as {
    type?: string;
    payload?: Record<string, unknown>;
  } | null;
  if (res.status === 429) throw rateLimited(res, body);
  const reply: WireReply = {
    ok: res.ok && !(body?.type ?? "").includes("/trust-task-error/"),
    type: typeof body?.type === "string" ? body.type : "",
    payload: body?.payload ?? {},
  };
  if (reply.ok) return { type: reply.type, payload: reply.payload };
  const raw = typeof reply.payload.code === "string" ? reply.payload.code : `http${res.status}`;
  const local = raw.includes(":") ? raw.slice(raw.lastIndexOf(":") + 1) : raw;
  throw new OobError(
    local,
    typeof reply.payload.message === "string"
      ? reply.payload.message
      : `The community refused the sign-in (HTTP ${res.status}).`,
    (reply.payload.details as Record<string, unknown>) ?? {},
  );
}

/** [`sendTyped`], for a task whose answer has one shape: its payload. */
async function send(
  type: string,
  payload: unknown,
  cfg: SignInConfig,
  signal?: AbortSignal,
): Promise<Record<string, unknown>> {
  return (await sendTyped(type, payload, cfg, signal)).payload;
}

/** The community answered in a shape this page does not read. */
function unexpectedShape(): OobError {
  return new OobError(
    "unexpectedShape",
    "The community answered the sign-in in a shape this page can't read.",
  );
}

/** A next step's `hint`, checked against `redeem/0.7`'s `PendingHint` before
 *  the number is shown (starter item 1): a known `state`, and a two-digit
 *  `matchNumber` (a `login`'s) or none; nothing else. */
function pendingHint(hint: unknown): { state: PendingState; matchNumber?: string } | null {
  if (typeof hint !== "object" || hint === null || Array.isArray(hint)) return null;
  const h = hint as Record<string, unknown>;
  if (Object.keys(h).some((k) => k !== "state" && k !== "matchNumber")) return null;
  if (h.state !== "pending" && h.state !== "claimed" && h.state !== "identified") return null;
  if (h.matchNumber === undefined) return { state: h.state };
  if (typeof h.matchNumber !== "string" || !/^[0-9]{2}$/.test(h.matchNumber)) return null;
  return { state: h.state, matchNumber: h.matchNumber };
}

/** `auth/oob/request`: open a request. Returns its id and claim deadline.
 *  A member request is sent exactly as before; an operator-console one adds
 *  `ext["org.openvtc.session"]`, and is refused here unless the VTC echoed
 *  it — a VTC that predates the extension carries `ext` through unread and
 *  would open a member sign-in instead. */
export async function openRequest(
  cfg: SignInConfig,
  audience: SessionAudience = "member",
): Promise<{ requestId: string; claimDeadline: number }> {
  const payload =
    audience === "member"
      ? { purpose: "login", mode: "scan" }
      : { purpose: "login", mode: "scan", ext: { [SESSION_EXT]: { audience } } };
  const p = await send(OOB_TYPES.request, payload, cfg);
  if (audienceOf(p.ext) !== audience) {
    throw new Error(
      "This community's service doesn't offer wallet sign-in to the operator console yet. " +
        "Use your passkey, or an older wallet below.",
    );
  }
  const requestId = typeof p.requestId === "string" ? p.requestId : "";
  const claimDeadline = epochOf(p.claimClosesAt);
  if (!/^[A-Za-z0-9_-]{22}$/.test(requestId) || claimDeadline === null) {
    throw new Error("The community answered the sign-in request in a shape this page can't read.");
  }
  return { requestId, claimDeadline };
}

/** One `redeem/0.7` long poll ([`RedeemOutcome`]). "Not yet" is a next step
 *  naming this task with a `PendingHint`; a declined or cancelled request is
 *  a response carrying its `state`; refusals (`requestExpired`, …) throw. */
export async function redeemOnce(
  cfg: SignInConfig,
  requestId: string,
  signal?: AbortSignal,
): Promise<RedeemOutcome> {
  const { type, payload: p } = await sendTyped(OOB_TYPES.redeem, { requestId }, cfg, signal);
  if (type === NEXT_STEP_TYPE) {
    // Act only on a next step that asks for this task again (starter item 1).
    const expects = Array.isArray(p.expects) ? (p.expects as Array<Record<string, unknown>>) : [];
    if (
      p.continuation !== "resubmit" ||
      expects.length === 0 ||
      expects.some((e) => e?.typeUri !== OOB_TYPES.redeem)
    ) {
      throw unexpectedShape();
    }
    const hint = pendingHint(expects[0]!.hint);
    if (!hint) throw unexpectedShape();
    return { kind: "pending", ...hint };
  }
  if (type !== `${OOB_TYPES.redeem}#response`) throw unexpectedShape();
  if (p.state !== undefined) {
    // `reason` is read only beside `declined` (starter item 3a).
    if (p.state === "declined") {
      return p.reason === NOT_ADMINISTRATOR
        ? { kind: "declined", reason: NOT_ADMINISTRATOR }
        : { kind: "declined" };
    }
    if (p.state === "cancelled") return { kind: "cancelled" };
    throw unexpectedShape();
  }
  if (typeof p.subject !== "string" || !p.subject) throw unexpectedShape();
  return {
    kind: "signedIn",
    result: {
      subject: p.subject,
      displayName: typeof p.displayName === "string" ? p.displayName : null,
      notAfter: epochOf(p.sessionEndsAt) ?? 0,
      amr: Array.isArray(p.amr) ? (p.amr as string[]) : [],
      audience: audienceOf(p.ext),
    },
  };
}

/** `auth/oob/cancel`, by the starter. Best effort: the request ends on its
 *  own clock either way. */
export async function cancelRequest(cfg: SignInConfig, requestId: string): Promise<void> {
  try {
    await send(OOB_TYPES.cancel, { requestId }, cfg);
  } catch {
    /* already ended */
  }
}
