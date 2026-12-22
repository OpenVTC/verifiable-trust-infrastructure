// Added by the test review (docs/05-design-notes/oidc-provider-test-review.md):
// the page's key-safety refusal and its real wiring (`start`, `pageUi`), which
// the other tests bypass by handing `runSignIn` a fake `ui`.
// Run with `node --test vti-oidc-provider/web/`.

import assert from "node:assert/strict";
import { test } from "node:test";

import { RESUME_PATH, generateSessionKey, start } from "./signin.js";

test("a key the browser would let a script export is refused", async () => {
  const real = crypto.subtle.generateKey.bind(crypto.subtle);
  crypto.subtle.generateKey = async (...args) => {
    const pair = await real(...args);
    return { publicKey: pair.publicKey, privateKey: { extractable: true } };
  };
  try {
    await assert.rejects(generateSessionKey(), /extractable/);
  } finally {
    delete crypto.subtle.generateKey;
  }
  // And the genuine call is unaffected afterwards.
  const k = await generateSessionKey();
  assert.equal(k.keypair.privateKey.extractable, false);
});

/** An element tree just deep enough for `pageUi`. */
function fakeRoot() {
  const nodes = {};
  const node = (name) =>
    (nodes[name] ??= {
      textContent: "",
      hidden: true,
      attrs: {},
      setAttribute(k, v) {
        this.attrs[k] = v;
      },
      addEventListener() {},
    });
  return {
    nodes,
    dataset: { serviceDid: "did:webvh:QmSCID:signin.example.org", linkHost: "link.trustoverip.org" },
    querySelector: (sel) => node(sel),
  };
}

test("start does nothing on a page without the sign-in element", async () => {
  assert.equal(await start({ getElementById: () => null }), "failed");
  assert.equal(await start({}), "failed");
  assert.equal(await start(undefined), "failed");
});

test("start wires the page: request, link, QR path, then the browser goes to resume", async () => {
  const root = fakeRoot();
  const id = "AAAAAAAAAAAAAAAAAAAAAA";
  const answers = [
    {
      status: 200,
      ok: true,
      headers: { get: () => null },
      json: async () => ({
        type: "https://trusttasks.org/spec/auth/oob/request/0.2#response",
        payload: { requestId: id, claimClosesAt: "2026-12-19T10:20:00Z" },
      }),
    },
    { status: 500, ok: false, headers: { get: () => null }, json: async () => ({}) },
  ];
  const savedFetch = globalThis.fetch;
  const savedLocation = globalThis.location;
  const where = [];
  globalThis.fetch = async () => answers.shift();
  globalThis.location = { assign: (p) => where.push(p) };
  try {
    assert.equal(await start({ getElementById: (n) => (n === "signin" ? root : null) }), "resume");
  } finally {
    globalThis.fetch = savedFetch;
    globalThis.location = savedLocation;
  }
  assert.deepEqual(where, [RESUME_PATH]);
  assert.equal(root.nodes["[data-oob-request-id]"].textContent, id);
  assert.equal(root.nodes["[data-oob-qr]"].attrs.src, `/signin/qr/${id}`);
  assert.match(root.nodes["[data-oob-link]"].attrs.href, /^https:\/\/link\.trustoverip\.org\//);
  assert.equal(root.nodes["[data-oob-prompt]"].hidden, false);
  // The visible "Open on this device" link has the QR's target.
  assert.equal(root.nodes["[data-oob-open]"].attrs.href, root.nodes["[data-oob-link]"].attrs.href);
});
