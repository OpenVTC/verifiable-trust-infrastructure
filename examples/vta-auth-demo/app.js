// VTA auth demo — vanilla JS, no build step.
//
// Five flows exercised here:
//
//   2. Bootstrap auth — paste a JWT from `pnm auth show-token` to
//      skip passkey login. Unlocks the enrol + session + trust-task
//      panels.
//   3. Enrol a passkey VM, and
//   4. Passkey login — both in the VTA's own page, `GET /auth/portal`,
//      opened as a popup. A passkey belongs to the VTA's origin, so only a
//      page the VTA serves can use one.
//   5. Session inspection + revoke — the auth/sessions/list/0.1 and
//      auth/revoke-session/0.2 Trust Tasks (the REST session routes are gone).
//   6. Trust-task dispatch — POST /api/trust-tasks with a typed
//      envelope.
//
// The legacy challenge/authenticate flow is DIDComm-message-based and
// not browser-friendly; use `pnm auth` for that path. See README.

// ─── State ────────────────────────────────────────────────────────────

const state = {
  vtaUrl: null,
  accessToken: null,
  refreshToken: null,
  accessExpiresAt: null,
  currentSessionId: null,
  role: null,
};

// Known trust-task URIs. Curated subset of vta-sdk::trust_tasks::ALL_URIS
// — the ones a freshly-authenticated operator can actually exercise
// without other setup. The dropdown drives the type field; the
// payload textarea is operator-editable.
const KNOWN_URIS = [
  {
    label: "discovery/capabilities — list VTA features",
    type: "https://trusttasks.org/spec/vta/discovery/capabilities/1.0",
    payload: {},
  },
  {
    label: "config/get — read VTA configuration",
    type: "https://trusttasks.org/spec/vta/config/get/1.0",
    payload: {},
  },
  {
    label: "acl/list — list ACL entries",
    type: "https://trusttasks.org/spec/vta/acl/list/1.0",
    payload: {},
  },
  {
    label: "contexts/list — list contexts",
    type: "https://trusttasks.org/spec/vta/contexts/list/1.0",
    payload: {},
  },
  {
    label: "keys/list — list keys",
    type: "https://trusttasks.org/spec/vta/keys/list/1.0",
    payload: {},
  },
  {
    label: "seeds/list — list seed records",
    type: "https://trusttasks.org/spec/vta/seeds/list/1.0",
    payload: {},
  },
  {
    label: "audit/list-logs — list audit log entries",
    type: "https://trusttasks.org/spec/vta/audit/list-logs/1.0",
    payload: {},
  },
];

// ─── DOM ──────────────────────────────────────────────────────────────

const $ = (id) => document.getElementById(id);

const els = {
  vtaUrl: $("vtaUrl"),
  checkHealth: $("checkHealth"),
  healthStatus: $("healthStatus"),

  bootstrapJwt: $("bootstrapJwt"),
  bootstrapApply: $("bootstrapApply"),
  bootstrapStatus: $("bootstrapStatus"),

  enrolDid: $("enrolDid"),
  enrolLabel: $("enrolLabel"),
  enrolStart: $("enrolStart"),
  enrolOutput: $("enrolOutput"),

  loginDid: $("loginDid"),
  loginStart: $("loginStart"),
  loginOutput: $("loginOutput"),

  sessionSection: $("sessionSection"),
  tokenDisplay: $("tokenDisplay"),
  sessionIdDisplay: $("sessionIdDisplay"),
  roleDisplay: $("roleDisplay"),
  expiresIn: $("expiresIn"),
  listSessions: $("listSessions"),
  revokeCurrent: $("revokeCurrent"),
  signOut: $("signOut"),
  sessionsOutput: $("sessionsOutput"),

  trustTasksSection: $("trustTasksSection"),
  taskUri: $("taskUri"),
  taskPayload: $("taskPayload"),
  sendTask: $("sendTask"),
  taskOutput: $("taskOutput"),

  dcRecipientDid: $("dcRecipientDid"),
  dcBody: $("dcBody"),
  dcResolve: $("dcResolve"),
  dcPack: $("dcPack"),
  dcOutput: $("dcOutput"),

  daVtaDid: $("daVtaDid"),
  daGenerate: $("daGenerate"),
  daAuthenticate: $("daAuthenticate"),
  daRefresh: $("daRefresh"),
  daOutput: $("daOutput"),

  dmVtaDid: $("dmVtaDid"),
  dmMediatorDid: $("dmMediatorDid"),
  dmConnect: $("dmConnect"),
  dmOutput: $("dmOutput"),
};

// ─── Utilities ────────────────────────────────────────────────────────

function baseUrl() {
  return els.vtaUrl.value.trim().replace(/\/+$/, "");
}

function setOutput(el, text, kind = "ok") {
  el.textContent = text;
  el.className = `output ${kind}`;
}

function clearOutput(el) {
  el.textContent = "";
  el.className = "output";
}

function decodeJwtPayload(jwt) {
  const parts = jwt.split(".");
  if (parts.length !== 3) return null;
  try {
    const padded = parts[1] + "=".repeat((4 - (parts[1].length % 4)) % 4);
    const std = padded.replace(/-/g, "+").replace(/_/g, "/");
    return JSON.parse(atob(std));
  } catch {
    return null;
  }
}

function asJson(obj) {
  return JSON.stringify(obj, null, 2);
}

// Wrap fetch with a uniform error path: non-2xx becomes a thrown
// Error with the response body included so the operator can see what
// the VTA said. Saves rewriting error handling in every flow.
async function vtaFetch(path, opts = {}) {
  const url = `${baseUrl()}${path}`;
  const res = await fetch(url, opts);
  const text = await res.text();
  let body;
  try {
    body = text ? JSON.parse(text) : null;
  } catch {
    body = text;
  }
  if (!res.ok) {
    const detail = typeof body === "string" ? body : asJson(body);
    throw new Error(`HTTP ${res.status} ${res.statusText}\n${detail}`);
  }
  return body;
}

// ─── The VTA's passkey page ───────────────────────────────────────────

// Run a passkey ceremony in the VTA's own page and resolve with its result.
// `token` goes to the page only when it asks, and only to the VTA's origin.
// Call it straight from a click, or the browser blocks the popup.
function openPortal(mode, { did, label, token }) {
  return new Promise((resolve, reject) => {
    const vta = new URL(baseUrl()).origin;
    const nonce = crypto.randomUUID();
    const query = new URLSearchParams({ mode, did, nonce, origin: location.origin });
    if (label) query.set("label", label);
    const popup = window.open(`${baseUrl()}/auth/portal?${query}`, "", "width=480,height=640");
    if (!popup) {
      reject(new Error("The browser blocked the popup. Allow popups for this page."));
      return;
    }

    const stop = () => {
      window.removeEventListener("message", onMessage);
      clearInterval(closed);
    };
    const onMessage = (event) => {
      if (event.source !== popup || event.origin !== vta || event.data?.nonce !== nonce) return;
      if (event.data.type === "vta-portal-ready") {
        popup.postMessage({ type: "vta-portal-config", nonce, token }, vta);
      } else if (event.data.type === "vta-portal-result") {
        stop();
        if (event.data.ok) resolve(event.data);
        else reject(new Error(event.data.error));
      }
    };
    window.addEventListener("message", onMessage);
    // The page shows a refusal of its own (such as an origin that is not
    // allowed) without a result, so notice when it is closed.
    const closed = setInterval(() => {
      if (!popup.closed) return;
      stop();
      reject(new Error("The VTA's page was closed before it finished."));
    }, 500);
  });
}

// ─── Health ───────────────────────────────────────────────────────────

els.checkHealth.addEventListener("click", async () => {
  els.healthStatus.textContent = "checking…";
  els.healthStatus.className = "status muted";
  try {
    const body = await vtaFetch("/health");
    els.healthStatus.textContent = `OK · ${body?.status ?? "responding"}`;
    els.healthStatus.className = "status ok";
  } catch (e) {
    // Either the VTA is down, the URL is wrong, or CORS is blocking us.
    // The browser console will have the CORS message in the latter case.
    els.healthStatus.textContent = `error · ${e.message.split("\n")[0]}`;
    els.healthStatus.className = "status err";
  }
});

// ─── Bootstrap (paste JWT) ────────────────────────────────────────────

els.bootstrapApply.addEventListener("click", () => {
  const raw = els.bootstrapJwt.value.trim();
  if (!raw) {
    els.bootstrapStatus.textContent = "paste a JWT first";
    els.bootstrapStatus.className = "status err";
    return;
  }
  const claims = decodeJwtPayload(raw);
  if (!claims) {
    els.bootstrapStatus.textContent = "doesn't look like a JWT (need three dot-separated segments)";
    els.bootstrapStatus.className = "status err";
    return;
  }
  storeAuth({
    sessionId: claims.session_id || null,
    data: {
      accessToken: raw,
      accessExpiresAt: claims.exp || 0,
      refreshToken: null,
      refreshExpiresAt: null,
    },
  });
  els.bootstrapStatus.textContent = `JWT accepted · role=${claims.role ?? "unknown"} · exp=${claims.exp ? new Date(claims.exp * 1000).toISOString() : "n/a"}`;
  els.bootstrapStatus.className = "status ok";
});

// ─── Passkey enrolment ───────────────────────────────────────────────

els.enrolStart.addEventListener("click", async () => {
  clearOutput(els.enrolOutput);
  if (!state.accessToken) {
    setOutput(els.enrolOutput, "No access token. Paste one in Step 2 first.", "err");
    return;
  }
  const did = els.enrolDid.value.trim();
  if (!did) {
    setOutput(els.enrolOutput, "Target DID is required.", "err");
    return;
  }
  const label = els.enrolLabel.value.trim() || null;

  try {
    const result = await openPortal("enrol", { did, label, token: state.accessToken });
    setOutput(
      els.enrolOutput,
      `Passkey enrolled.\n\nVM id: ${result.verificationMethod.id}\nMultikey: ${result.verificationMethod.publicKeyMultibase}\nWebVH version: ${result.webvhVersion}`,
      "ok",
    );
    // Helpful default: pre-fill the login DID so the operator can
    // immediately test passkey login with the just-enrolled VM.
    if (!els.loginDid.value.trim()) {
      els.loginDid.value = did;
    }
  } catch (e) {
    setOutput(els.enrolOutput, e.message, "err");
  }
});

// ─── Passkey login ────────────────────────────────────────────────────

els.loginStart.addEventListener("click", async () => {
  const did = els.loginDid.value.trim();
  if (!did) {
    setOutput(els.loginOutput, "DID is required", "err");
    return;
  }
  clearOutput(els.loginOutput);
  try {
    const result = await openPortal("login", { did });
    // The page hands over the access token only, not the refresh token.
    storeAuth({
      sessionId: result.sessionId,
      data: { accessToken: result.jwt, accessExpiresAt: result.accessExpiresAt },
    });
    setOutput(els.loginOutput, `Signed in.\n\nSession id: ${result.sessionId}`, "ok");
  } catch (e) {
    setOutput(els.loginOutput, e.message, "err");
  }
});

// ─── Auth state UI ────────────────────────────────────────────────────

function storeAuth(authResponse) {
  state.accessToken = authResponse.data.accessToken;
  state.refreshToken = authResponse.data.refreshToken || null;
  state.accessExpiresAt = authResponse.data.accessExpiresAt;
  state.currentSessionId = authResponse.sessionId || null;

  const claims = decodeJwtPayload(state.accessToken);
  state.role = claims?.role || null;

  els.tokenDisplay.textContent = state.accessToken;
  els.sessionIdDisplay.textContent = state.currentSessionId || "(unknown)";
  els.roleDisplay.textContent = state.role || "(unknown)";

  els.sessionSection.classList.remove("hidden");
  els.trustTasksSection.classList.remove("hidden");

  renderExpiresIn();
}

let expiresTimer = null;
function renderExpiresIn() {
  if (expiresTimer) clearInterval(expiresTimer);
  const tick = () => {
    if (!state.accessExpiresAt) return;
    const nowSec = Math.floor(Date.now() / 1000);
    const remaining = state.accessExpiresAt - nowSec;
    if (remaining <= 0) {
      els.expiresIn.textContent = "EXPIRED";
      els.expiresIn.style.color = "var(--err)";
      clearInterval(expiresTimer);
      return;
    }
    const mins = Math.floor(remaining / 60);
    const secs = remaining % 60;
    els.expiresIn.textContent = `${mins}m ${secs}s`;
    els.expiresIn.style.color = remaining < 60 ? "var(--warn)" : "var(--ok)";
  };
  tick();
  expiresTimer = setInterval(tick, 1000);
}

function clearAuth() {
  state.accessToken = null;
  state.refreshToken = null;
  state.accessExpiresAt = null;
  state.currentSessionId = null;
  state.role = null;
  if (expiresTimer) clearInterval(expiresTimer);
  els.sessionSection.classList.add("hidden");
  els.trustTasksSection.classList.add("hidden");
  els.bootstrapJwt.value = "";
  els.bootstrapStatus.textContent = "";
  els.bootstrapStatus.className = "status muted";
  clearOutput(els.loginOutput);
  clearOutput(els.sessionsOutput);
  clearOutput(els.taskOutput);
  clearOutput(els.enrolOutput);
}

els.signOut.addEventListener("click", clearAuth);

// ─── Session list + revoke ────────────────────────────────────────────
//
// Trust Tasks, through the same POST path as Step 6. Both declare their
// request proof REQUIRED, and this demo holds only a bearer token — no key to
// sign with — so a VTA enforcing the specification answers `proofRequired`.
// The request/response pair is shown either way; sign with `pnm` for the real
// thing.

const TASK_SESSIONS_LIST = "https://trusttasks.org/spec/auth/sessions/list/0.1";
const TASK_REVOKE_SESSION = "https://trusttasks.org/spec/auth/revoke-session/0.2";

els.listSessions.addEventListener("click", async () => {
  clearOutput(els.sessionsOutput);
  try {
    const { envelope, resp } = await postTrustTask(TASK_SESSIONS_LIST, {});
    setOutput(
      els.sessionsOutput,
      `Request:\n${asJson(envelope)}\n\nResponse:\n${asJson(resp)}`,
      "ok",
    );
  } catch (e) {
    setOutput(els.sessionsOutput, e.message, "err");
  }
});

els.revokeCurrent.addEventListener("click", async () => {
  if (!state.currentSessionId) {
    setOutput(els.sessionsOutput, "No current session id (re-login).", "err");
    return;
  }
  if (!confirm(`Revoke session ${state.currentSessionId}?`)) return;
  clearOutput(els.sessionsOutput);
  try {
    const { envelope, resp } = await postTrustTask(TASK_REVOKE_SESSION, {
      sessionId: state.currentSessionId,
      reason: "logout",
    });
    setOutput(
      els.sessionsOutput,
      `Request:\n${asJson(envelope)}\n\nResponse:\n${asJson(resp)}\n\n` +
        "revokedCount 1: the token will no longer authenticate.",
      "ok",
    );
    // Don't fully clearAuth() so the operator can see the 401 by
    // re-trying — that's an educational side-effect of the demo.
  } catch (e) {
    setOutput(els.sessionsOutput, e.message, "err");
  }
});

// ─── Trust-task dispatch ──────────────────────────────────────────────

// POST a Trust Task document to the VTA's HTTPS binding on the bearer
// session. `issuedAt` is required: the VTA bounds its replay record by it.
async function postTrustTask(type, payload) {
  const envelope = {
    id: `urn:uuid:${crypto.randomUUID()}`,
    type,
    issuedAt: new Date().toISOString().replace(/\.\d{3}Z$/, "Z"),
    payload,
  };
  const resp = await vtaFetch("/trust-tasks", {
    method: "POST",
    headers: {
      "content-type": "application/json",
      authorization: `Bearer ${state.accessToken}`,
    },
    body: JSON.stringify(envelope),
  });
  return { envelope, resp };
}

function populateUriDropdown() {
  els.taskUri.innerHTML = "";
  KNOWN_URIS.forEach((u, i) => {
    const opt = document.createElement("option");
    opt.value = i;
    opt.textContent = u.label;
    els.taskUri.appendChild(opt);
  });
  // Initialise payload to the first entry's body.
  els.taskPayload.value = asJson(KNOWN_URIS[0].payload);
}

els.taskUri.addEventListener("change", () => {
  const idx = parseInt(els.taskUri.value, 10);
  els.taskPayload.value = asJson(KNOWN_URIS[idx].payload);
});

els.sendTask.addEventListener("click", async () => {
  clearOutput(els.taskOutput);
  const idx = parseInt(els.taskUri.value, 10);
  const type = KNOWN_URIS[idx].type;
  let payload;
  try {
    payload = JSON.parse(els.taskPayload.value);
  } catch (e) {
    setOutput(els.taskOutput, `Payload is not valid JSON: ${e.message}`, "err");
    return;
  }
  try {
    const { envelope, resp } = await postTrustTask(type, payload);
    setOutput(
      els.taskOutput,
      `Request:\n${asJson(envelope)}\n\nResponse:\n${asJson(resp)}`,
      "ok",
    );
  } catch (e) {
    setOutput(els.taskOutput, e.message, "err");
  }
});

// ─── Section 7: DIDComm primitives (vti-didcomm-js) ──────────────────
//
// Smoke-test for the browser-side DIDComm stack:
//   - Resolve the recipient DID (did:key offline, did:webvh over HTTPS).
//   - If a keyAgreement key exists, generate an ephemeral sender DID
//     and pack an authcrypt JWE addressed to it.
//
// The JWE is shown verbatim — there is no VTA round-trip from this
// section. The point is "the lib works in the browser".
//
// The vti-didcomm-js bundle is built via `npm run build:demo` in
// `vti-didcomm-js/`. We load it lazily on first click so the demo's
// other sections don't pay the 100 KB cost on initial page load.

let didcommLib = null;
async function loadDidcommLib() {
  if (didcommLib) return didcommLib;
  try {
    didcommLib = await import("./vendor/vti-didcomm-js.js");
  } catch (e) {
    throw new Error(
      `Failed to load ./vendor/vti-didcomm-js.js — run "npm run build:demo" in vti-didcomm-js/ to (re)generate it. (${e.message})`,
    );
  }
  return didcommLib;
}

/**
 * Find the first keyAgreement verification method on a DID document
 * and return its raw 32-byte X25519 public key + the multibase-encoded
 * `kid` for use as the recipient's `kid` in pack().
 */
function findKeyAgreement(didDocument, lib) {
  const ka = didDocument.keyAgreement;
  if (!ka || ka.length === 0) {
    throw new Error("DID document has no keyAgreement entries");
  }
  // `keyAgreement[i]` is either a fully-embedded verificationMethod
  // object or a reference (string id) into `verificationMethod[]`.
  let vm = ka[0];
  if (typeof vm === "string") {
    const found = (didDocument.verificationMethod ?? []).find((v) => v.id === vm);
    if (!found) throw new Error(`keyAgreement reference ${vm} not resolvable in verificationMethod[]`);
    vm = found;
  }
  if (!vm.publicKeyMultibase) {
    throw new Error("first keyAgreement entry has no publicKeyMultibase (only Multikey is supported in this demo)");
  }
  const { codec, key } = lib.multibase.decodeMultikey(vm.publicKeyMultibase);
  if (codec[0] !== 0xec || codec[1] !== 0x01) {
    throw new Error(`keyAgreement key is not X25519 (multicodec ${codec[0].toString(16)}${codec[1].toString(16)})`);
  }
  return { kid: vm.id, x25519Pub: key };
}

els.dcResolve.addEventListener("click", async () => {
  clearOutput(els.dcOutput);
  const did = els.dcRecipientDid.value.trim();
  if (!did) {
    setOutput(els.dcOutput, "Enter a recipient DID first.", "err");
    return;
  }
  try {
    const lib = await loadDidcommLib();
    const { didDocument, didDocumentMetadata } = await lib.resolve(did);
    setOutput(
      els.dcOutput,
      `Resolved ${did}\n\nDID Document:\n${asJson(didDocument)}\n\nMetadata:\n${asJson(didDocumentMetadata)}`,
      "ok",
    );
  } catch (e) {
    setOutput(els.dcOutput, e.message, "err");
  }
});

els.dcPack.addEventListener("click", async () => {
  clearOutput(els.dcOutput);
  const did = els.dcRecipientDid.value.trim();
  if (!did) {
    setOutput(els.dcOutput, "Enter a recipient DID first.", "err");
    return;
  }

  let body;
  try {
    body = JSON.parse(els.dcBody.value || "{}");
  } catch (e) {
    setOutput(els.dcOutput, `Message body is not valid JSON: ${e.message}`, "err");
    return;
  }

  try {
    const lib = await loadDidcommLib();

    // Step 1: resolve the recipient and locate its keyAgreement key.
    const { didDocument } = await lib.resolve(did);
    const recipient = findKeyAgreement(didDocument, lib);
    const recipientPublicJwk = lib.jwk.publicJwk("X25519", recipient.x25519Pub);

    // Step 2: generate an ephemeral X25519-only sender did:key.
    // authcrypt's sender binding is via ECDH-1PU's static-static
    // shared secret, so all we need is an X25519 keypair — no
    // Ed25519 signing key is needed for this showcase.
    const senderKeypair = lib.x25519.generateKeyPair();
    const senderPublicMultikey = lib.multibase.encodeMultikey(
      lib.multibase.MULTICODEC.X25519_PUB,
      senderKeypair.publicKey,
    );
    const senderDid = `did:key:${senderPublicMultikey}`;
    const senderKid = `${senderDid}#${senderPublicMultikey}`;
    const senderPrivateJwk = lib.jwk.privateJwk("X25519", senderKeypair.privateKey, senderKeypair.publicKey);

    // Step 3: pack.
    const message = {
      id: `urn:uuid:${crypto.randomUUID()}`,
      type: "https://example.com/demo/1.0",
      from: senderDid,
      to: [did],
      created_time: Math.floor(Date.now() / 1000),
      body,
    };
    const jwe = await lib.pack({
      message,
      sender: { kid: senderKid, privateJwk: senderPrivateJwk },
      recipient: { kid: recipient.kid, publicJwk: recipientPublicJwk },
    });

    setOutput(
      els.dcOutput,
      [
        `Ephemeral sender: ${senderDid}`,
        ``,
        `Plaintext message:`,
        asJson(message),
        ``,
        `Authcrypt JWE (${jwe.length} bytes):`,
        prettyJson(jwe),
        ``,
        `Recipient keyAgreement kid: ${recipient.kid}`,
        `Note: not delivered. This is a library smoke-test, not a transport.`,
      ].join("\n"),
      "ok",
    );
  } catch (e) {
    setOutput(els.dcOutput, e.message, "err");
  }
});

function prettyJson(s) {
  try {
    return JSON.stringify(JSON.parse(s), null, 2);
  } catch {
    return s;
  }
}

// ─── Section 8: DIDComm-packed /auth/ (vti-didcomm-js) ───────────────
//
// Drives the legacy challenge-response auth flow end-to-end from the
// browser, the same one PNM uses via the Rust auth_light client. On
// success we hand the JWT to `storeAuth(...)` so Sections 5/6 light up
// just like passkey login.

const ephemeralClient = {
  did: null,
  kid: null,
  privateKey: null,
  publicKey: null,
};

els.daGenerate.addEventListener("click", async () => {
  clearOutput(els.daOutput);
  try {
    const lib = await loadDidcommLib();
    const c = lib.vtaRestAuth.generateEphemeralClient();
    ephemeralClient.did = c.did;
    ephemeralClient.kid = c.kid;
    ephemeralClient.privateKey = c.privateKey;
    ephemeralClient.publicKey = c.publicKey;
    els.daAuthenticate.disabled = false;
    els.dmConnect.disabled = false;
    setOutput(
      els.daOutput,
      [
        `Generated ephemeral client DID:`,
        ``,
        `  ${c.did}`,
        ``,
        `Add it to the VTA's ACL before clicking Authenticate, e.g.:`,
        ``,
        `  pnm acl create --did ${c.did} --role admin --contexts <ctx>`,
        ``,
        `(The /auth/challenge handler ACL-gates the request — an unregistered`,
        `did:key will 403 at step 1.)`,
      ].join("\n"),
      "ok",
    );
  } catch (e) {
    setOutput(els.daOutput, e.message, "err");
  }
});

els.daAuthenticate.addEventListener("click", async () => {
  if (!ephemeralClient.privateKey) {
    setOutput(els.daOutput, "Generate an ephemeral client first.", "err");
    return;
  }
  const vtaDid = els.daVtaDid.value.trim();
  if (!vtaDid) {
    setOutput(els.daOutput, "Enter the VTA's DID first.", "err");
    return;
  }
  clearOutput(els.daOutput);

  try {
    const lib = await loadDidcommLib();
    const result = await lib.vtaRestAuth.authenticate({
      baseUrl: baseUrl(),
      vtaDid,
      clientDid: ephemeralClient.did,
      clientX25519Private: ephemeralClient.privateKey,
      clientX25519Public: ephemeralClient.publicKey,
      clientKid: ephemeralClient.kid,
    });

    // Reuse the existing session-store helper so Sections 5/6 light up
    // identically to passkey login.
    storeAuth({
      sessionId: result.sessionId,
      data: {
        accessToken: result.accessToken,
        accessExpiresAt: result.accessExpiresAt,
        refreshToken: result.refreshToken,
        refreshExpiresAt: result.refreshExpiresAt,
      },
    });

    // Enable refresh only if the VTA actually issued a refresh token.
    els.daRefresh.disabled = !result.refreshToken;

    setOutput(
      els.daOutput,
      [
        `Authenticated as: ${ephemeralClient.did}`,
        `Session id: ${result.sessionId ?? "(unknown)"}`,
        `Access token (truncated): ${result.accessToken.slice(0, 32)}…`,
        `Expires at: ${new Date(result.accessExpiresAt * 1000).toISOString()}`,
        result.refreshToken
          ? `Refresh token present (expires ${new Date((result.refreshExpiresAt ?? 0) * 1000).toISOString()}) — "Refresh access token" enabled.`
          : `No refresh token`,
      ].join("\n"),
      "ok",
    );
  } catch (e) {
    setOutput(els.daOutput, e.message, "err");
  }
});

els.daRefresh.addEventListener("click", async () => {
  if (!ephemeralClient.privateKey) {
    setOutput(els.daOutput, "Authenticate via Section 8 first.", "err");
    return;
  }
  if (!state.refreshToken) {
    setOutput(els.daOutput, "No refresh token in state — authenticate first.", "err");
    return;
  }
  const vtaDid = els.daVtaDid.value.trim();
  if (!vtaDid) {
    setOutput(els.daOutput, "Enter the VTA's DID first.", "err");
    return;
  }
  clearOutput(els.daOutput);

  try {
    const lib = await loadDidcommLib();
    const result = await lib.vtaRestAuth.refresh({
      baseUrl: baseUrl(),
      vtaDid,
      clientDid: ephemeralClient.did,
      clientX25519Private: ephemeralClient.privateKey,
      clientX25519Public: ephemeralClient.publicKey,
      clientKid: ephemeralClient.kid,
      // RFC 6749 §10.4 rotation: this token is single-use. storeAuth
      // below overwrites state.refreshToken with the rotated one.
      refreshToken: state.refreshToken,
    });

    storeAuth({
      sessionId: result.sessionId,
      data: {
        accessToken: result.accessToken,
        accessExpiresAt: result.accessExpiresAt,
        refreshToken: result.refreshToken,
        refreshExpiresAt: result.refreshExpiresAt,
      },
    });
    els.daRefresh.disabled = !result.refreshToken;

    setOutput(
      els.daOutput,
      [
        `Refreshed access token.`,
        `New access token (truncated): ${result.accessToken.slice(0, 32)}…`,
        `Expires at: ${new Date(result.accessExpiresAt * 1000).toISOString()}`,
        result.refreshToken
          ? `Refresh token rotated (the previous one is now single-use spent).`
          : `No new refresh token returned.`,
      ].join("\n"),
      "ok",
    );
  } catch (e) {
    setOutput(els.daOutput, e.message, "err");
  }
});

// ─── Section 9: DIDComm via mediator (vti-didcomm-js) ────────────────
//
// Routes a trust-ping browser → mediator → VTA → mediator → browser
// over a live WebSocket (message-pickup 3.0 live delivery), proving
// the mediator transport end-to-end. Reuses the Step 8 ephemeral
// client. The mediator DID is auto-derived from the VTA's
// #vta-didcomm service when the field is left blank.

const TRUST_PING_TYPE = "https://didcomm.org/trust-ping/2.0/ping";

/** Find the mediator DID in the VTA's DIDCommMessaging service. */
function deriveMediatorDid(vtaDidDocument) {
  const services = Array.isArray(vtaDidDocument.service) ? vtaDidDocument.service : [];
  const dc = services.find((s) => {
    const t = s?.type;
    return t === "DIDCommMessaging" || (Array.isArray(t) && t.includes("DIDCommMessaging"));
  });
  if (!dc) return null;
  const eps = Array.isArray(dc.serviceEndpoint) ? dc.serviceEndpoint : [dc.serviceEndpoint];
  for (const ep of eps) {
    const uri = typeof ep === "string" ? ep : ep?.uri;
    // The DIDComm service endpoint URI is the mediator's DID.
    if (typeof uri === "string" && uri.startsWith("did:")) return uri;
  }
  return null;
}

els.dmConnect.addEventListener("click", async () => {
  if (!ephemeralClient.privateKey) {
    setOutput(els.dmOutput, "Generate an ephemeral client DID in Step 8 first.", "err");
    return;
  }
  const vtaDid = els.dmVtaDid.value.trim();
  if (!vtaDid) {
    setOutput(els.dmOutput, "Enter the VTA's DID first.", "err");
    return;
  }
  clearOutput(els.dmOutput);

  let client = null;
  try {
    const lib = await loadDidcommLib();

    // Resolve the VTA to derive the mediator DID if not supplied.
    let mediatorDid = els.dmMediatorDid.value.trim();
    if (!mediatorDid) {
      const { didDocument } = await lib.resolve(vtaDid);
      mediatorDid = deriveMediatorDid(didDocument);
      if (!mediatorDid) {
        setOutput(
          els.dmOutput,
          "Could not auto-derive a mediator DID from the VTA's #vta-didcomm service — enter one manually.",
          "err",
        );
        return;
      }
    }

    setOutput(
      els.dmOutput,
      `Connecting via mediator…\n  VTA:      ${vtaDid}\n  Mediator: ${mediatorDid}\n  Client:   ${ephemeralClient.did}`,
      "ok",
    );

    client = await lib.connectVtaViaMediator({
      vtaDid,
      mediatorDid,
      clientDid: ephemeralClient.did,
      clientX25519Private: ephemeralClient.privateKey,
      clientX25519Public: ephemeralClient.publicKey,
      clientKid: ephemeralClient.kid,
    });

    const t0 = performance.now();
    const response = await client.sendAndWait(
      TRUST_PING_TYPE,
      { response_requested: true },
      30000,
    );
    const ms = Math.round(performance.now() - t0);

    setOutput(
      els.dmOutput,
      [
        `Round-trip OK via mediator (${ms} ms).`,
        ``,
        `Sent:     trust-ping  →  ${vtaDid}`,
        `Received: ${response.type}`,
        `thid:     ${response.thid ?? "(none)"}`,
        ``,
        `Full browser → mediator → VTA → mediator → browser DIDComm`,
        `round-trip proven. No VTA REST endpoint was used.`,
      ].join("\n"),
      "ok",
    );
  } catch (e) {
    setOutput(els.dmOutput, e.message, "err");
  } finally {
    if (client) client.close();
  }
});

// ─── Init ─────────────────────────────────────────────────────────────

populateUriDropdown();
