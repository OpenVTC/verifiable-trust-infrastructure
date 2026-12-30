// Runs the page's own script against a stand-in browser and VTA, and reads what
// it sends. Run with `node --test "vta-service/src/routes/auth_portal/*.test.mjs"`.

import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import { test } from "node:test";
import { createContext, runInContext } from "node:vm";

const PAGE = readFileSync(new URL("./index.html", import.meta.url), "utf8");
const SCRIPT = PAGE.match(/<script>([\s\S]*)<\/script>/)[1];

const DID = "did:webvh:QmSCID:holder.example";
const PARENT = "https://app.example";
const CHALLENGE = "00ff".repeat(16);
const RAW_ID = new Uint8Array([1, 2, 3, 250]);
const b64u = (bytes) => Buffer.from(bytes).toString("base64url");

/** Open the page to sign in; the result its parent gets, and what was asked. */
async function signIn() {
  const seen = { posts: [] };
  const replies = {
    "/auth/passkey-login/start": {
      sessionId: "s1",
      challenge: CHALLENGE,
      allowCredentials: [b64u(RAW_ID)],
    },
    "/auth/passkey-login/finish": {
      session: { id: "s1", subject: DID, amr: ["passkey"], acr: "aal2" },
      tokens: { accessToken: "jwt", refreshToken: "r", tokenType: "Bearer", expiresIn: 300 },
    },
  };
  const result = await new Promise((resolve) => {
    const context = {
      URLSearchParams, TextEncoder, Uint8Array, crypto, btoa, atob,
      location: {
        search: `?${new URLSearchParams({ mode: "login", origin: PARENT, nonce: "n", did: DID })}`,
      },
      document: { getElementById: () => ({}) },
      setTimeout: () => {},
      fetch: async (path, opts) => {
        seen.posts.push({ path, body: JSON.parse(opts.body) });
        return { ok: true, text: async () => JSON.stringify(replies[path]) };
      },
      navigator: {
        credentials: {
          get: async ({ publicKey }) => {
            seen.asked = publicKey;
            const bytes = new Uint8Array([9]);
            return {
              rawId: RAW_ID.buffer,
              response: { authenticatorData: bytes, clientDataJSON: bytes, signature: bytes },
            };
          },
        },
      },
      opener: { postMessage: (message, target) => resolve({ message, target }) },
    };
    context.window = context;
    runInContext(SCRIPT, createContext(context));
  });
  return { ...seen, ...result };
}

test("sign-in sends what the VTA verifies and hands the token to the parent", async () => {
  const { posts, asked, message, target } = await signIn();
  assert.equal(message.error, undefined);

  // The authenticator is asked for the challenge as sent, with user verification.
  assert.equal(new TextDecoder().decode(asked.challenge), CHALLENGE);
  assert.equal(asked.userVerification, "required");
  assert.deepEqual([...asked.allowCredentials[0].id], [...RAW_ID]);

  // The method is the one an enrolment names after the credential.
  const { body } = posts.find((p) => p.path.endsWith("/finish"));
  const hash = createHash("sha256").update(RAW_ID).digest("base64url");
  assert.equal(body.verificationMethod, `${DID}#passkey-${hash}`);
  assert.equal(body.credentialId, b64u(RAW_ID));
  assert.equal(body.sessionId, "s1");

  assert.equal(target, PARENT);
  assert.equal(message.type, "vta-portal-result");
  assert.equal(message.ok, true);
  assert.equal(message.jwt, "jwt");
  assert.equal(message.sessionId, "s1");
  const left = message.accessExpiresAt - Date.now() / 1000;
  assert.ok(left > 290 && left <= 300, `${left}`);
});
