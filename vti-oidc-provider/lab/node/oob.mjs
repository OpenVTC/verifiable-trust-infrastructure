// The lab's stand-in for a phone wallet and a browser, for did:key personas.
//
// BROWSER: the real sign-in page script (../../web/signin.js, imported as is) runs
// here under Node (WebCrypto Ed25519, a cookie jar and the door's HTTP): the code
// that makes K_b, signs `auth/oob/request` and `redeem`, and long-polls is the
// production page's own. Only the DOM is replaced.
//
// WALLET: a did:key persona that plays `claim`, `identify`, `prove`, `grant`,
// `respond` over HTTP against the running provider. This is NOT the Keyring phone
// app: it signs what the specification says a wallet signs, and nothing else about
// a real wallet (storage, UI, transport, the vault) is exercised.

import crypto from "node:crypto";
import {
  OOB_TYPES,
  DOOR_PATH,
  RESUME_PATH,
  buildDocument,
  jcsCanonicalize,
  proofInput,
  isoSeconds,
  ed25519Multikey,
  base58btcEncode,
  runSignIn,
} from "../../web/signin.js";
import { request, form, freshIp } from "./http.mjs";

const PKCS8_PREFIX = Buffer.from("302e020100300506032b657004220420", "hex");
export const AUTHZ_COOKIE = "__Host-oidc_authz";
export const SESSION_COOKIE = "__Host-oidc_session";
const typeUrl = (task) => {
  const v = { request: "0.2", claim: "0.2", redeem: "0.2", prove: "0.3", respond: "0.3", grant: "0.3" }[task] ?? "0.1";
  return `https://trusttasks.org/spec/auth/oob/${task}/${v}`;
};

/** A did:key identity from a one-byte seed (deterministic, lab only). */
export function persona(label, seedByte) {
  const seed = Buffer.alloc(32, seedByte);
  const priv = crypto.createPrivateKey({ key: Buffer.concat([PKCS8_PREFIX, seed]), format: "der", type: "pkcs8" });
  const raw = Buffer.from(crypto.createPublicKey(priv).export({ format: "jwk" }).x, "base64url");
  const mk = ed25519Multikey(raw);
  return { label, did: `did:key:${mk}`, verificationMethod: `did:key:${mk}#${mk}`, priv };
}

async function sign(doc, who, purpose = "authentication") {
  const proofConfig = {
    type: "DataIntegrityProof",
    cryptosuite: "eddsa-jcs-2022",
    verificationMethod: who.verificationMethod,
    created: isoSeconds(new Date(Date.now() - 60_000)),
    proofPurpose: purpose,
  };
  const sig = crypto.sign(null, Buffer.from(await proofInput(proofConfig, doc)), who.priv);
  return { ...doc, proof: { ...proofConfig, proofValue: "z" + base58btcEncode(sig) } };
}

export const contextDigest = (signedStep2) => {
  const d = crypto.createHash("sha256").update(jcsCanonicalize(signedStep2)).digest();
  return "z" + base58btcEncode(Buffer.concat([Buffer.from([0x12, 0x20]), d]));
};

export const rfc3339 = (epoch) => `${new Date(epoch * 1000).toISOString().slice(0, 19)}Z`;

/** What the wallet side does for one request, step by step. Resolves with the
 *  stage it reached and the last reply, so a case can assert where it stopped. */
export async function walletRun(env, w) {
  // w: { requestId, number: Promise<string>, sessionKey: () => string, approver (persona),
  //      device (persona), notAfter (epoch), before?: { claim, prove, respond } async hooks }
  const phoneIp = freshIp();
  const post = async (task, payload, signer, extra = {}, purpose) => {
    const doc = await sign(
      { ...buildDocument({ typeUri: typeUrl(task), payload, issuer: signer.did, recipient: env.serviceDid }), ...extra },
      signer,
      purpose,
    );
    const r = await request(env.target, "POST", DOOR_PATH, {
      ip: phoneIp,
      headers: { "content-type": "application/json", "user-agent": "lab-wallet/1" },
      body: JSON.stringify(doc),
    });
    let body = null;
    try {
      body = r.json();
    } catch {}
    return { status: r.status, body, code: body?.payload?.code };
  };
  const out = { steps: [] };
  const note = (stage, r) => out.steps.push({ stage, status: r.status, code: r.code });
  const stop = (stage, r) => ((out.stage = stage), (out.reply = r), out);

  await w.before?.claim?.();
  const claim = await post("claim", { requestId: w.requestId }, w.device, { parentThreadId: w.requestId });
  note("claim", claim);
  if (claim.status !== 200) return stop("claim", claim);

  const number = await w.number;
  const identify = await sign(
    buildDocument({
      typeUri: typeUrl("identify"),
      payload: { requestId: w.requestId, approverKey: w.device.did, enteredNumber: number },
      issuer: w.approver.did,
      recipient: env.serviceDid,
    }),
    w.approver,
  );
  await w.before?.prove?.();
  const prove = await post("prove", { identify }, w.device);
  note("prove", prove);
  if (prove.status !== 200) return stop("prove", prove);

  const grant = await sign(
    buildDocument({
      typeUri: typeUrl("grant"),
      payload: {
        requestId: w.requestId,
        decision: "approve",
        sessionKey: w.sessionKey(),
        approverKey: w.device.did,
        origin: env.issuer,
        contextDigest: contextDigest(prove.body),
        sessionEndsAt: rfc3339(w.notAfter),
      },
      issuer: w.approver.did,
      recipient: env.serviceDid,
    }),
    w.approver,
    "assertionMethod",
  );
  await w.before?.respond?.();
  const respond = await post("respond", { grant }, w.device);
  note("respond", respond);
  if (respond.status !== 200) return stop("respond", respond);
  return stop("approved", respond);
}

const attr = (html, name) => new RegExp(`${name}="([^"]*)"`).exec(html)?.[1];

/** The browser half through the page's own script, then `/authorize/resume`.
 *  `wallet(info)` is called once the page shows its request, and returns the
 *  wallet's run (or null for nobody scanning). `abandonOn(walletResult)` true
 *  ends the page's long poll (the person closing the tab). */
export async function browserSignIn(env, jar, query, wallet, { abandonOn = (r) => r && r.stage !== "approved" } = {}) {
  const page = await request(env.target, "GET", `/authorize?${query}`, { jar, headers: { "user-agent": "lab-browser/1" } });
  const res = { authorize: page };
  if (page.status !== 200 || !page.text.includes("data-service-did")) return { ...res, stage: "authorize" };
  let abandoned = false;
  let nav = null;
  let resolveReq, resolveNum;
  const reqP = new Promise((r) => (resolveReq = r));
  const numP = new Promise((r) => (resolveNum = r));
  const ctx = {
    serviceDid: attr(page.text, "data-service-did"),
    linkHost: attr(page.text, "data-link-host"),
    ui: {
      status: (t) => (res.status = t),
      showRequest: (r) => resolveReq(r),
      showNumber: (n) => resolveNum(n),
    },
    navigate: (p) => (nav = p),
    sleep: (ms) => new Promise((r) => setTimeout(r, Math.min(ms, 1000))),
    fetch: async (path, init) => {
      if (abandoned) throw new Error("tab closed");
      const r = await request(env.target, init?.method ?? "GET", path, {
        headers: { "user-agent": "lab-browser/1", ...(init?.headers ?? {}) },
        body: init?.body,
        jar,
        origin: true,
      });
      return { ok: r.ok, status: r.status, headers: { get: (n) => r.headers[n.toLowerCase()] }, json: async () => r.json() };
    },
  };
  const signin = runSignIn(ctx).then((v) => {
    resolveReq(null);
    return v;
  });
  const walletP = reqP.then(async (r) => {
    if (!r || !wallet) return null;
    res.request = r;
    const result = await wallet({ requestId: r.requestId, number: numP, sessionKey: () => ctx.key.did, link: r.link, qrPath: r.qrPath });
    if (abandonOn(result)) abandoned = true;
    return result;
  });
  const [signinResult, walletResult] = await Promise.all([signin, walletP]);
  res.signin = signinResult;
  res.wallet = walletResult;
  if (nav !== RESUME_PATH) return { ...res, stage: "page" };
  res.resume = await request(env.target, "GET", RESUME_PATH, { jar, headers: { "user-agent": "lab-browser/1" } });
  return { ...res, stage: "resume" };
}

/** Press "Continue" on the confirmation page; returns the redirect response. */
export function resumePost(env, jar, action = "continue") {
  return request(env.target, "POST", RESUME_PATH, {
    jar,
    origin: true,
    headers: { "content-type": "application/x-www-form-urlencoded", "user-agent": "lab-browser/1" },
    body: form({ authz_id: jar.get(AUTHZ_COOKIE) ?? "", action }),
  });
}
