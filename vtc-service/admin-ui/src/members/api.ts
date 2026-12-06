// The member portal's HTTP client.
//
// Deliberately not `@/lib/api`: that is the console's client, and it mirrors
// the console's `csrf` cookie and speaks the console's routes. The portal talks
// only to `/v1/member/*` and mirrors `vtc_member_csrf` — the two applications
// share an origin, and keeping their clients apart is what keeps one from
// ever sending the other's credentials (`crate::member_portal`).

import type { PasskeyAttestation } from "@/lib/passkey-attestation";
import { guardPreviewRequest, isThemePreview } from "@/lib/theme-preview";
import { previewMemberResponse } from "./preview";

// `__Host-`-prefixed so a sibling subdomain cannot plant it; the name before
// the prefix is still read for one release, for a portal signed in before it.
const CSRF_COOKIES = ["__Host-vtc_member_csrf", "vtc_member_csrf"];

export class MemberApiError extends Error {
  constructor(
    message: string,
    readonly status: number,
  ) {
    super(message);
    this.name = "MemberApiError";
  }
}

export function memberCsrfToken(): string | null {
  if (typeof document === "undefined") return null;
  for (const name of CSRF_COOKIES) {
    const m = document.cookie.match(
      new RegExp(`(?:^|;\\s*)${name}=([^;]+)`),
    );
    if (m && m[1]) return decodeURIComponent(m[1]);
  }
  return null;
}

export async function errorMessage(res: Response): Promise<string> {
  try {
    const body = (await res.json()) as { message?: string; error?: string };
    return body.message ?? body.error ?? `${res.status} ${res.statusText}`;
  } catch {
    return `${res.status} ${res.statusText}`;
  }
}

async function send(path: string, init: RequestInit): Promise<Response> {
  const method = (init.method ?? "GET").toUpperCase();
  if (isThemePreview()) {
    // Writes are refused before anything is sent; reads of the portal's own
    // routes answer from the sample member (`./preview`).
    guardPreviewRequest(method, path);
    const sample = await previewMemberResponse(path);
    if (sample) return sample;
  }
  const headers = new Headers(init.headers);
  if (init.body !== undefined) headers.set("Content-Type", "application/json");
  if (method !== "GET") {
    const csrf = memberCsrfToken();
    if (csrf) headers.set("X-CSRF-Token", csrf);
  }
  return fetch(path, { ...init, headers, credentials: "same-origin" });
}

// One renewal in flight at a time; concurrent 401s wait on the same one.
let renewing: Promise<boolean> | null = null;

/** Renew the cookie session from the refresh cookie. `false` when there is
 *  none, or it was refused — the caller is signed out. */
export function renewSession(): Promise<boolean> {
  // A preview has no session to renew.
  if (isThemePreview()) return Promise.resolve(false);
  renewing ??= send("/v1/member/auth/refresh", { method: "POST" })
    .then((r) => r.ok)
    .catch(() => false)
    .finally(() => {
      renewing = null;
    });
  return renewing;
}

/**
 * Dispatched on `window` when a member route answers 401 after the one
 * renewal, or 403: the session may have ended (expired, revoked, the member
 * suspended or removed). The portal re-reads `/v1/member/me` and, if the
 * session is gone, shows sign-in with a note — rather than every page failing
 * one by one under a top bar that still shows the member signed in (#2612).
 * Not sent for `/v1/member/me` itself, which is that re-read.
 */
export const MEMBER_SESSION_EVENT = "vtc-member-session-check";

/** Call a member route. A 401 renews the session once and retries. */
export async function memberFetch<T>(
  path: string,
  init: RequestInit = {},
): Promise<T> {
  let res = await send(path, init);
  if (res.status === 401 && (await renewSession())) {
    res = await send(path, init);
  }
  if ((res.status === 401 || res.status === 403) && path !== "/v1/member/me") {
    window.dispatchEvent(new Event(MEMBER_SESSION_EVENT));
  }
  if (!res.ok) throw new MemberApiError(await errorMessage(res), res.status);
  if (res.status === 204) return undefined as T;
  return (await res.json()) as T;
}

export function postMember<T>(path: string, body?: unknown): Promise<T> {
  return memberFetch<T>(path, {
    method: "POST",
    body: body === undefined ? undefined : JSON.stringify(body),
  });
}

/** `GET /v1/member/me`. */
export interface MemberMe {
  did: string;
  sessionId: string;
  accessExpiresAt: number;
  amr: string[];
  joinedAt: string;
  role: string;
  personhood: boolean;
  canManagePasskeys: boolean;
  community: {
    name?: string | null;
    logoUrl?: string | null;
    /** The logo the community stored, drawn in preference to `logoUrl`. */
    logo?: { url: string } | null;
    did?: string | null;
  };
}

export interface MemberPasskey {
  credentialId: string;
  label?: string | null;
  registeredAt: string;
  /** What its registration recorded about its attestation (the generated
   *  `PasskeyAttestation`); absent for a passkey registered before. */
  attestation?: PasskeyAttestation;
  /** Whether it meets the community's member passkey requirement; absent when
   *  none is configured, or from a daemon that does not report it. */
  meetsRequirement?: boolean;
}

/** This VTC's own DID, which the wallet's SIOP `id_token` is addressed to. */
export async function vtcDid(): Promise<string> {
  const res = await fetch("/health", { credentials: "same-origin" });
  if (!res.ok) throw new MemberApiError(await errorMessage(res), res.status);
  const health = (await res.json()) as { vtc_did?: string | null };
  if (!health.vtc_did) {
    throw new MemberApiError(
      "This community has not finished setting up, so sign-in isn't available yet.",
      503,
    );
  }
  return health.vtc_did;
}
