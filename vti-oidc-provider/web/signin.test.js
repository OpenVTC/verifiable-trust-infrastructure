// Tests for the sign-in page's script. Run with `node --test vti-oidc-provider/web/`
// (Node's built-in runner; no npm install, no packages).

import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { test } from "node:test";

import {
  OobError,
  RESUME_PATH,
  base58btcEncode,
  buildDocument,
  ed25519Multikey,
  encodeFrom,
  generateSessionKey,
  isoSeconds,
  jcsCanonicalize,
  openRequest,
  proofInput,
  retryAfterMs,
  runSignIn,
  signDocument,
  triggerLink,
} from "./signin.js";

const vectors = JSON.parse(readFileSync(new URL("./jcs.vectors.json", import.meta.url), "utf8"));

const SERVICE_DID = "did:webvh:QmSCID:signin.example.org";
const ID = "AAAAAAAAAAAAAAAAAAAAAA";

// ── JCS ──

for (const v of vectors) {
  test(`jcs: ${v.name}`, () => {
    assert.equal(jcsCanonicalize(v.input), v.canonical);
  });
}

test("jcs: an absent member is not a null one", () => {
  assert.notEqual(jcsCanonicalize({ a: 1 }), jcsCanonicalize({ a: 1, proof: null }));
});

test("jcs: refuses what JCS cannot model", () => {
  assert.equal(jcsCanonicalize(-0), "0");
  assert.throws(() => jcsCanonicalize(Number.NaN), /non-finite/);
  assert.throws(() => jcsCanonicalize(undefined), /cannot encode/);
  const circular = {};
  circular.self = circular;
  assert.throws(() => jcsCanonicalize(circular), /circular/);
});

// ── keys and encodings ──

test("base58btc: leading zero bytes become 1s", () => {
  assert.equal(base58btcEncode(new Uint8Array([0, 0, 1])), "112");
  assert.equal(base58btcEncode(new Uint8Array([])), "");
});

test("the multikey of an Ed25519 key starts z6Mk", () => {
  assert.match(ed25519Multikey(new Uint8Array(32).fill(7)), /^z6Mk/);
  assert.throws(() => ed25519Multikey(new Uint8Array(31)), /32-byte/);
});

test("K_b is non-extractable and its did:key names its verification method", async () => {
  const key = await generateSessionKey();
  assert.equal(key.keypair.privateKey.extractable, false);
  assert.match(key.did, /^did:key:z6Mk/);
  assert.equal(key.verificationMethod, `${key.did}#${key.did.slice("did:key:".length)}`);
  await assert.rejects(crypto.subtle.exportKey("pkcs8", key.keypair.privateKey));
});

test("issuedAt has no fractional seconds", () => {
  assert.equal(isoSeconds(new Date("2026-12-19T10:15:00.000Z")), "2026-12-19T10:15:00Z");
  assert.equal(isoSeconds(new Date("2026-12-19T10:15:00.789Z")), "2026-12-19T10:15:00Z");
});

// ── the request document ──

test("the request document has the shape the door expects", async () => {
  const key = await generateSessionKey();
  const now = new Date("2026-12-19T10:15:00.500Z");
  const doc = await signDocument(
    buildDocument({
      typeUri: "https://trusttasks.org/spec/auth/oob/request/0.2",
      payload: { purpose: "login", mode: "scan" },
      issuer: key.did,
      recipient: SERVICE_DID,
      now,
    }),
    key,
    now,
  );
  assert.deepEqual(Object.keys(doc).sort(), [
    "id",
    "issuedAt",
    "issuer",
    "payload",
    "proof",
    "recipient",
    "type",
  ]);
  assert.match(doc.id, /^urn:uuid:[0-9a-f-]{36}$/);
  assert.equal(doc.issuer, key.did);
  assert.equal(doc.recipient, SERVICE_DID);
  assert.equal(doc.issuedAt, "2026-12-19T10:15:00Z");
  assert.deepEqual(doc.payload, { purpose: "login", mode: "scan" });
  assert.equal("ext" in doc.payload, false);
  const { proof } = doc;
  assert.equal(proof.type, "DataIntegrityProof");
  assert.equal(proof.cryptosuite, "eddsa-jcs-2022");
  assert.equal(proof.proofPurpose, "authentication");
  assert.equal(proof.verificationMethod, key.verificationMethod);
  assert.equal(proof.created, "2026-12-19T10:14:00Z");
  assert.match(proof.proofValue, /^z[1-9A-HJ-NP-Za-km-z]+$/);
});

test("the proof verifies over the config hash then the document hash", async () => {
  const key = await generateSessionKey();
  const doc = await signDocument(
    buildDocument({
      typeUri: "https://trusttasks.org/spec/auth/oob/redeem/0.2",
      payload: { requestId: ID },
      issuer: key.did,
      recipient: SERVICE_DID,
    }),
    key,
  );
  const { proofValue, ...config } = doc.proof;
  const input = await proofInput(config, doc);
  const alphabet = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";
  let n = 0n;
  for (const ch of proofValue.slice(1)) n = n * 58n + BigInt(alphabet.indexOf(ch));
  const signature = new Uint8Array(64);
  for (let i = 63; i >= 0; i--, n >>= 8n) signature[i] = Number(n & 0xffn);
  assert.equal(
    await crypto.subtle.verify({ name: "Ed25519" }, key.keypair.publicKey, signature, input),
    true,
  );
  // A document that already carried a proof hashes the same.
  assert.deepEqual(await proofInput(config, { ...doc }), input);
});

// ── the trigger link ──

test("the trigger link is the text the provider's QR carries", () => {
  const link = triggerLink("link.trustoverip.org", SERVICE_DID, ID, 1_760_000_000);
  assert.equal(
    link,
    `https://link.trustoverip.org/t#_from=${SERVICE_DID}&_id=${ID}&_exp=1760000000&_type=/vti/flow/sign-in/0.1`,
  );
  assert.equal(encodeFrom("a&b=c#d%e"), "a%26b%3Dc%23d%25e");
});

test("a trigger link too long for a QR code is refused", () => {
  assert.throws(() => triggerLink("link.example.org", `did:web:${"x".repeat(250)}`, ID, 1), /too long/);
});

test("the wait after a rate limit is the service's, capped at ten seconds", () => {
  assert.equal(retryAfterMs(new OobError("rateLimited", "m", { retryAfter: 3 })), 3000);
  assert.equal(retryAfterMs(new OobError("rateLimited", "m", { retryAfter: 99 })), 10_000);
  assert.equal(retryAfterMs(new OobError("rateLimited", "m")), 1000);
});

// ── the flow, against a fake door ──

function reply(status, body, headers = {}) {
  return {
    status,
    ok: status >= 200 && status < 300,
    headers: { get: (name) => headers[name.toLowerCase()] ?? null },
    json: async () => body,
  };
}

function refusal(code, details) {
  return reply(400, {
    type: "https://trusttasks.org/spec/trust-task-error/0.1",
    payload: { code: `auth/oob/redeem:${code}`, message: code, details },
  });
}

const requested = reply(200, {
  type: "https://trusttasks.org/spec/auth/oob/request/0.2#response",
  payload: { requestId: ID, claimClosesAt: "2026-12-19T10:20:00Z" },
});

/** A page whose door answers `redeems` in turn after the `request`. */
function harness(redeems) {
  const calls = [];
  const shown = { request: null, numbers: [], status: [] };
  const navigated = [];
  const answers = [requested, ...redeems];
  const ctx = {
    serviceDid: SERVICE_DID,
    linkHost: "link.trustoverip.org",
    fetch: async (url, init) => {
      calls.push({ url, init, doc: JSON.parse(init.body) });
      const next = answers.shift();
      if (next instanceof Error) throw next;
      return next;
    },
    ui: {
      status: (t) => shown.status.push(t),
      showRequest: (r) => {
        shown.request = r;
      },
      showNumber: (n) => shown.numbers.push(n),
      expired: () => shown.status.push("EXPIRED"),
    },
    navigate: (p) => navigated.push(p),
    sleep: async () => {},
  };
  return { ctx, calls, shown, navigated };
}

test("a sign-in posts request then redeem to the door and goes to resume", async () => {
  const h = harness([
    refusal("pending", { state: "pending" }),
    refusal("pending", { state: "claimed", matchNumber: "42" }),
    reply(200, { payload: { subject: "did:key:z6MkA", sessionEndsAt: "2026-12-19T11:00:00Z" } }),
  ]);
  assert.equal(await runSignIn(h.ctx), "resume");
  assert.deepEqual(h.navigated, [RESUME_PATH]);
  assert.deepEqual(h.shown.numbers, ["42"]);
  assert.equal(h.shown.request.requestId, ID);
  assert.equal(h.shown.request.qrPath, `/signin/qr/${ID}`);
  assert.match(h.shown.request.link, /^https:\/\/link\.trustoverip\.org\/t#_from=/);
  assert.deepEqual(
    h.calls.map((c) => c.doc.type.split("/").slice(-2, -1)[0]),
    ["request", "redeem", "redeem", "redeem"],
  );
  for (const c of h.calls) {
    assert.equal(c.url, "/v1/trust-tasks");
    assert.equal(c.init.credentials, "same-origin");
    assert.equal(c.doc.recipient, SERVICE_DID);
    assert.equal(c.doc.proof.proofPurpose, "authentication");
  }
  assert.equal("ext" in h.calls[0].doc.payload, false);
  assert.deepEqual(h.calls[1].doc.payload, { requestId: ID });
});

test("a lost redeem response goes to resume", async () => {
  const h = harness([new TypeError("network error")]);
  assert.equal(await runSignIn(h.ctx), "resume");
  assert.deepEqual(h.navigated, [RESUME_PATH]);
});

test("a redeem answered as already used or unknown goes to resume", async () => {
  for (const code of ["alreadyDecided", "requestNotFound", "declined"]) {
    const h = harness([refusal(code, {})]);
    assert.equal(await runSignIn(h.ctx), "resume", code);
    assert.deepEqual(h.navigated, [RESUME_PATH], code);
  }
});

test("a rate-limited poll waits and polls again", async () => {
  const waits = [];
  const h = harness([
    reply(429, {}, { "retry-after": "2" }),
    reply(200, { payload: { subject: "did:key:z6MkA" } }),
  ]);
  h.ctx.sleep = async (ms) => waits.push(ms);
  assert.equal(await runSignIn(h.ctx), "resume");
  assert.deepEqual(waits, [2000]);
});

test("a request the service refuses stays on the page and never polls", async () => {
  const h = harness([]);
  h.ctx.fetch = async () =>
    reply(403, {
      type: "https://trusttasks.org/spec/trust-task-error/0.1",
      payload: { code: "permissionDenied", message: "not started from a live authorization request" },
    });
  assert.equal(await runSignIn(h.ctx), "failed");
  assert.deepEqual(h.navigated, []);
  assert.match(h.shown.status.at(-1), /not started from a live authorization request/);
});

test("a request answer in a shape the page cannot read is not shown", async () => {
  const h = harness([]);
  h.ctx.fetch = async () => reply(200, { payload: { requestId: "short", claimClosesAt: "x" } });
  assert.equal(await runSignIn(h.ctx), "failed");
  assert.equal(h.shown.request, null);
  await assert.rejects(openRequest({ ...h.ctx, key: await generateSessionKey() }), /shape/);
});

// ── polish: the page's words and actions ──

import * as page from "./signin.js";

function fakeRoot() {
  const nodes = {};
  const node = (name) => {
    nodes[name] ??= {
      hidden: true,
      textContent: "",
      attrs: {},
      listeners: {},
      setAttribute(k, v) {
        this.attrs[k] = v;
      },
      addEventListener(ev, fn) {
        this.listeners[ev] = fn;
      },
    };
    return nodes[name];
  };
  return { nodes, querySelector: (sel) => node(sel) };
}

test("the QR and the visible open link carry the same trigger link", () => {
  const root = fakeRoot();
  const ui = page.pageUi(root, { reload: () => {} });
  ui.showRequest({ requestId: ID, link: "https://link.example/t#x", qrPath: `/signin/qr/${ID}` });
  assert.equal(root.nodes["[data-oob-link]"].attrs.href, "https://link.example/t#x");
  assert.equal(root.nodes["[data-oob-open]"].attrs.href, "https://link.example/t#x");
  assert.equal(root.nodes["[data-oob-open]"].hidden, false);
});

test("no page string says a bare 'wallet'", async () => {
  const h = harness([refusal("pending", { state: "pending" }), reply(200, { payload: {} })]);
  await runSignIn(h.ctx);
  for (const s of h.shown.status) assert.doesNotMatch(s, /wallet/i, s);
});

test("a code that expires unscanned shows the notice and a way to get a new one", async () => {
  const h = harness([refusal("requestExpired", {})]);
  h.ctx.ui.expired = () => h.shown.status.push("EXPIRED");
  assert.equal(await runSignIn(h.ctx), "expired");
  assert.deepEqual(h.navigated, []);
  assert.equal(h.shown.status.at(-1), "EXPIRED");
});

test("a request that expired after the number was shown still goes to resume", async () => {
  const h = harness([
    refusal("pending", { state: "claimed", matchNumber: "42" }),
    refusal("requestExpired", {}),
  ]);
  h.ctx.ui.expired = () => assert.fail("not an unscanned code");
  assert.equal(await runSignIn(h.ctx), "resume");
  assert.deepEqual(h.navigated, [RESUME_PATH]);
});

test("the expired notice shows the renew button, which reloads the page", () => {
  const root = fakeRoot();
  let reloaded = 0;
  const ui = page.pageUi(root, { reload: () => reloaded++ });
  ui.expired();
  assert.equal(root.nodes["[data-oob-renew]"].hidden, false);
  assert.match(root.nodes["[data-oob-status]"].textContent, /expired/i);
  root.nodes["[data-oob-renew]"].listeners.click();
  assert.equal(reloaded, 1);
});
