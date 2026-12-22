// The sign-in page's script: the browser (starter) side of `auth/oob/*`
// (docs/05-design-notes/oidc-provider.md §3.2 rules 3 to 6).
//
// The page makes a one-time Ed25519 key `K_b` that WebCrypto holds and never
// lets the script read, signs `auth/oob/request` with it, shows the trigger
// link as a QR image (served by `GET /signin/qr/<request id>`) that is also a
// link, long-polls `auth/oob/redeem` signed with `K_b`, and then goes to
// `/authorize/resume`, whose server-rendered confirmation shows who signed in
// and offers "Not me". Nothing here is a bearer secret: the request id is
// public, the session arrives as a `__Host-` HttpOnly cookie, and the
// authorization cookie travels with the same-origin `fetch`.
//
// Ported from `vtc-service/admin-ui/src/members/oob.ts` and the signing and
// canonicalisation helpers it uses (`lib/console-key.ts`, `lib/jcs.ts`).
// Hand-written, no dependencies, no build step: the page's policy is
// `script-src 'self'`. `signin.test.js` holds it to the Rust canonicaliser's
// vectors (`jcs.vectors.json`).

export const OOB_TYPES = {
  request: "https://trusttasks.org/spec/auth/oob/request/0.2",
  redeem: "https://trusttasks.org/spec/auth/oob/redeem/0.2",
};

/** Where the page goes once a sign-in has ended, whatever the outcome:
 *  resume decides from the stored approval alone. */
export const RESUME_PATH = "/authorize/resume";

/** The provider's own trust-task door (same origin). */
export const DOOR_PATH = "/v1/trust-tasks";

/** The sign-in flow named in the trigger link (contract C1). */
export const SIGN_IN_FLOW = "/vti/flow/sign-in/0.1";

/** The largest trigger link a QR code at level M carries (VTI-LNK-081). */
export const MAX_LINK_BYTES = 251;

// `created` is backdated so a clock a little ahead of the service's is not
// refused (as `console-key.ts`).
const CREATED_BACKDATE_MS = 60_000;

// ── JCS (RFC 8785) ─────────────────────────────────────────────────────────

/** Canonicalise a JSON value per RFC 8785, the input `eddsa-jcs-2022` hashes.
 *  Throws on what JCS cannot model (non-finite numbers, `undefined`,
 *  functions, circular references). */
export function jcsCanonicalize(value) {
  const seen = new WeakSet();
  const encString = (s) => {
    let out = '"';
    for (let i = 0; i < s.length; i++) {
      const ch = s.charCodeAt(i);
      if (ch === 0x22) out += '\\"';
      else if (ch === 0x5c) out += "\\\\";
      else if (ch === 0x08) out += "\\b";
      else if (ch === 0x0c) out += "\\f";
      else if (ch === 0x0a) out += "\\n";
      else if (ch === 0x0d) out += "\\r";
      else if (ch === 0x09) out += "\\t";
      else if (ch < 0x20) out += "\\u" + ch.toString(16).padStart(4, "0");
      else out += s[i];
    }
    return out + '"';
  };
  const enc = (v) => {
    if (v === null) return "null";
    if (v === true) return "true";
    if (v === false) return "false";
    if (typeof v === "number") {
      if (!Number.isFinite(v)) throw new Error("JCS rejects non-finite numbers");
      if (Object.is(v, -0)) return "0";
      return String(v);
    }
    if (typeof v === "string") return encString(v);
    if (Array.isArray(v)) {
      if (seen.has(v)) throw new Error("circular reference in JCS input");
      seen.add(v);
      const out = "[" + v.map(enc).join(",") + "]";
      seen.delete(v);
      return out;
    }
    if (typeof v === "object") {
      if (seen.has(v)) throw new Error("circular reference in JCS input");
      seen.add(v);
      // No comparator: UTF-16 code unit order, which is what JCS asks for.
      const parts = Object.keys(v)
        .sort()
        .map((k) => encString(k) + ":" + enc(v[k]));
      seen.delete(v);
      return "{" + parts.join(",") + "}";
    }
    throw new Error(`JCS cannot encode value of type ${typeof v}`);
  };
  return enc(value);
}

// ── base58btc and the did:key multikey ─────────────────────────────────────

const B58 = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";

/** Encode bytes as base58btc (leading zero bytes become `1`s). */
export function base58btcEncode(bytes) {
  let zeros = 0;
  while (zeros < bytes.length && bytes[zeros] === 0) zeros++;
  const digits = [];
  for (let i = 0; i < bytes.length; i++) {
    let carry = bytes[i];
    for (let j = 0; j < digits.length; j++) {
      carry += digits[j] << 8;
      digits[j] = carry % 58;
      carry = (carry / 58) | 0;
    }
    while (carry > 0) {
      digits.push(carry % 58);
      carry = (carry / 58) | 0;
    }
  }
  let out = B58[0].repeat(zeros);
  for (let i = digits.length - 1; i >= 0; i--) out += B58[digits[i]];
  return out;
}

/** A raw 32-byte Ed25519 public key as the `z6Mk...` multikey. */
export function ed25519Multikey(raw) {
  if (raw.length !== 32) {
    throw new Error(`Ed25519 multikey expects a 32-byte public key, got ${raw.length}`);
  }
  const prefixed = new Uint8Array(34);
  prefixed[0] = 0xed;
  prefixed[1] = 0x01;
  prefixed.set(raw, 2);
  return "z" + base58btcEncode(prefixed);
}

async function sha256(text) {
  return new Uint8Array(await crypto.subtle.digest("SHA-256", new TextEncoder().encode(text)));
}

/** An RFC 3339 UTC time at whole-second precision (`2026-09-23T10:15:00Z`):
 *  the service re-serialises `issuedAt` without a fraction, so a fraction
 *  would change the canonical bytes and the proof would verify nowhere. */
export function isoSeconds(at) {
  return `${at.toISOString().slice(0, 19)}Z`;
}

// ── K_b and the signed documents ───────────────────────────────────────────

/** Make `K_b`: WebCrypto Ed25519, non-extractable. Returns the key pair, the
 *  `did:key` and its verification method. */
export async function generateSessionKey() {
  const keypair = await crypto.subtle.generateKey({ name: "Ed25519" }, false, ["sign", "verify"]);
  if (keypair.privateKey.extractable) {
    throw new Error("refusing an extractable sign-in key");
  }
  const raw = new Uint8Array(await crypto.subtle.exportKey("raw", keypair.publicKey));
  const multikey = ed25519Multikey(raw);
  const did = `did:key:${multikey}`;
  return { did, verificationMethod: `${did}#${multikey}`, keypair };
}

/** The unsigned document (as `vta_sdk::trust_task_sign::build_unsigned`). */
export function buildDocument({ typeUri, payload, issuer, recipient, now = new Date() }) {
  return {
    id: `urn:uuid:${crypto.randomUUID()}`,
    type: typeUri,
    issuer,
    recipient,
    issuedAt: isoSeconds(now),
    payload,
  };
}

/** The bytes an `eddsa-jcs-2022` proof signs: `SHA-256(JCS(proof config)) ||
 *  SHA-256(JCS(document without proof))`, the config first. */
export async function proofInput(proofConfig, doc) {
  const unsigned = { ...doc };
  delete unsigned.proof;
  const config = await sha256(jcsCanonicalize(proofConfig));
  const body = await sha256(jcsCanonicalize(unsigned));
  const out = new Uint8Array(config.length + body.length);
  out.set(config, 0);
  out.set(body, config.length);
  return out;
}

/** Attach an `eddsa-jcs-2022` proof with purpose `authentication`. */
export async function signDocument(doc, key, now = new Date()) {
  const proofConfig = {
    type: "DataIntegrityProof",
    cryptosuite: "eddsa-jcs-2022",
    verificationMethod: key.verificationMethod,
    created: isoSeconds(new Date(now.getTime() - CREATED_BACKDATE_MS)),
    proofPurpose: "authentication",
  };
  const input = await proofInput(proofConfig, doc);
  const signature = new Uint8Array(
    await crypto.subtle.sign({ name: "Ed25519" }, key.keypair.privateKey, input),
  );
  if (signature.length !== 64) throw new Error("unexpected Ed25519 signature length");
  return { ...doc, proof: { ...proofConfig, proofValue: "z" + base58btcEncode(signature) } };
}

// ── The trigger link ───────────────────────────────────────────────────────

/** Percent-encode `&`, `=`, `#` and `%`, and nothing else (contract C1). */
export function encodeFrom(did) {
  return did.replace(/[&=#%]/g, (c) => "%" + c.charCodeAt(0).toString(16).toUpperCase());
}

/** The trigger link (contract C1), the same text the provider's QR carries
 *  (`vti_oob_server::trigger_link`). ASCII only, at most 251 bytes. */
export function triggerLink(linkHost, serviceDid, requestId, claimDeadline) {
  const link =
    `https://${linkHost}/t#_from=${encodeFrom(serviceDid)}` +
    `&_id=${requestId}&_exp=${claimDeadline}&_type=${SIGN_IN_FLOW}`;
  // eslint-disable-next-line no-control-regex
  if (!/^[\x00-\x7f]*$/.test(link) || link.length > MAX_LINK_BYTES) {
    throw new Error("This service's sign-in link is too long to show as a code.");
  }
  return link;
}

/** An RFC 3339 `...At` member as epoch seconds, or `null`. */
export function epochOf(v) {
  if (typeof v !== "string" || !/^\d{4}-\d{2}-\d{2}T/.test(v)) return null;
  const ms = Date.parse(v);
  return Number.isNaN(ms) || ms < 0 ? null : Math.floor(ms / 1000);
}

// ── The wire ───────────────────────────────────────────────────────────────

/** A refusal from the service: the local part of its code. */
export class OobError extends Error {
  constructor(code, message, details = {}) {
    super(message);
    this.name = "OobError";
    this.code = code;
    this.details = details;
  }
}

/** The wait after a rate-limited answer: the service's `Retry-After` when it
 *  gave one, else a second, never more than ten. */
export function retryAfterMs(e) {
  const secs = e.details?.retryAfter;
  const s = typeof secs === "number" && Number.isFinite(secs) && secs > 0 ? secs : 1;
  return Math.min(s, 10) * 1000;
}

/** Sign `payload` as `K_b`, post it to the door and return the reply payload.
 *  A refusal becomes an [`OobError`]; a failure to get any answer rejects with
 *  the `fetch` error itself (a lost response, which the caller tells apart). */
export async function send(ctx, type, payload, signal) {
  const doc = await signDocument(
    buildDocument({ typeUri: type, payload, issuer: ctx.key.did, recipient: ctx.serviceDid }),
    ctx.key,
  );
  const res = await ctx.fetch(DOOR_PATH, {
    method: "POST",
    headers: { "content-type": "application/json" },
    credentials: "same-origin",
    body: JSON.stringify(doc),
    signal,
  });
  const body = await res.json().catch(() => null);
  if (res.status === 429) {
    const header = Number(res.headers?.get?.("retry-after"));
    throw new OobError(
      "rateLimited",
      "Too many sign-in attempts from this network. Try again in a moment.",
      Number.isFinite(header) && header > 0 ? { retryAfter: header } : {},
    );
  }
  const isError = typeof body?.type === "string" && body.type.includes("/trust-task-error/");
  if (res.ok && !isError) return body?.payload ?? {};
  const payloadBody = body?.payload ?? {};
  const raw = typeof payloadBody.code === "string" ? payloadBody.code : `http${res.status}`;
  const local = raw.includes(":") ? raw.slice(raw.lastIndexOf(":") + 1) : raw;
  throw new OobError(
    local,
    typeof payloadBody.message === "string"
      ? payloadBody.message
      : `The service refused the sign-in (HTTP ${res.status}).`,
    payloadBody.details ?? {},
  );
}

/** `auth/oob/request`: no `ext` (the audience is the provider's own, and the
 *  authorization cookie rides the same-origin fetch). */
export async function openRequest(ctx) {
  const p = await send(ctx, OOB_TYPES.request, { purpose: "login", mode: "scan" });
  const requestId = typeof p.requestId === "string" ? p.requestId : "";
  const claimDeadline = epochOf(p.claimClosesAt);
  if (!/^[A-Za-z0-9_-]{22}$/.test(requestId) || claimDeadline === null) {
    throw new Error("The service answered the sign-in request in a shape this page can't read.");
  }
  return { requestId, claimDeadline };
}

const sleep = (ms) => new Promise((resolve) => setTimeout(resolve, ms));

/**
 * Run one sign-in from the page's side.
 *
 * `ctx` is `{ serviceDid, linkHost, fetch, ui, navigate, sleep?, makeKey? }`;
 * `ui` has `status(text)`, `showRequest({ requestId, link, qrPath })`,
 * `showNumber(number)` and `expired()`. Resolves with `"resume"` once the page
 * has gone to [`RESUME_PATH`], `"expired"` when the code ran out unscanned (the
 * page offers a new one), or `"failed"` when the request could not be started.
 *
 * After the `redeem` long poll ends in anything but "still pending" (success,
 * a refusal of any kind, a lost response) the page goes to `/authorize/resume`,
 * which decides from the stored approval alone (note §3.2 rule 6).
 */
export async function runSignIn(ctx) {
  const wait = ctx.sleep ?? sleep;
  const { ui } = ctx;
  ui.status("Starting.");
  let started;
  try {
    ctx.key = await (ctx.makeKey ?? generateSessionKey)();
    started = await openRequest(ctx);
    const link = triggerLink(ctx.linkHost, ctx.serviceDid, started.requestId, started.claimDeadline);
    ui.showRequest({
      requestId: started.requestId,
      link,
      qrPath: `/signin/qr/${started.requestId}`,
    });
    ui.status("Waiting for you to approve on your phone.");
  } catch (e) {
    ui.status(e instanceof Error ? e.message : "Sign-in could not start.");
    return "failed";
  }
  let claimed = false;
  for (;;) {
    try {
      await send(ctx, OOB_TYPES.redeem, { requestId: started.requestId });
      break;
    } catch (e) {
      if (e instanceof OobError && e.code === "pending") {
        if (e.details.state === "claimed") claimed = true;
        if (typeof e.details.matchNumber === "string") {
          claimed = true;
          ui.showNumber(e.details.matchNumber);
        }
        continue;
      }
      if (e instanceof OobError && e.code === "rateLimited") {
        await wait(retryAfterMs(e));
        continue;
      }
      // A code nobody scanned ran out: nothing was decided, so there is
      // nothing for resume to report. Offer a new one.
      if (e instanceof OobError && e.code === "requestExpired" && !claimed) {
        ui.expired();
        return "expired";
      }
      // Approved, declined, expired after a scan, already used or unknown, or
      // the response was lost: resume decides.
      break;
    }
  }
  ctx.navigate(RESUME_PATH);
  return "resume";
}

// ── The page ───────────────────────────────────────────────────────────────

/** The page's own words and controls. `env.reload` starts a new sign-in. */
export function pageUi(root, env = {}) {
  const q = (selector) => root.querySelector(selector);
  q("[data-oob-renew]").addEventListener("click", () => env.reload?.());
  return {
    status: (text) => {
      q("[data-oob-status]").textContent = text;
    },
    showRequest: ({ requestId, link, qrPath }) => {
      q("[data-oob-request-id]").textContent = requestId;
      q("[data-oob-qr]").setAttribute("src", qrPath);
      // The QR image is one link to the trigger link, the visible button is
      // the other: the same target.
      q("[data-oob-link]").setAttribute("href", link);
      q("[data-oob-open]").setAttribute("href", link);
      q("[data-oob-open]").hidden = false;
      q("[data-oob-prompt]").hidden = false;
    },
    showNumber: (number) => {
      q("[data-oob-match-number]").textContent = number;
    },
    expired: () => {
      q("[data-oob-prompt]").hidden = true;
      q("[data-oob-status]").textContent =
        "This code has expired because it was not scanned in time. Nothing was signed in.";
      q("[data-oob-renew]").hidden = false;
    },
  };
}

/** Start the sign-in on the page's `#signin` element. */
export function start(doc = globalThis.document) {
  const root = doc?.getElementById?.("signin");
  if (!root) return Promise.resolve("failed");
  return runSignIn({
    serviceDid: root.dataset.serviceDid,
    linkHost: root.dataset.linkHost,
    fetch: (...args) => globalThis.fetch(...args),
    ui: pageUi(root, { reload: () => globalThis.location.reload() }),
    navigate: (path) => globalThis.location.assign(path),
  });
}

if (typeof document !== "undefined" && document.getElementById("signin")) {
  start();
}
