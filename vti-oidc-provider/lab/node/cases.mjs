// Task 1e cases against a RUNNING `vti-oidc-provider serve` (real HTTP, real
// config and allow file), driven by the page script and a did:key fake wallet.
// Usage: node cases.mjs <lab-env.json> [--skip-slow] [--only C03,C04]
// Writes <lab dir>/results.json and prints a table. Exit 1 if a case FAILS.

import fs from "node:fs";
import crypto from "node:crypto";
import path from "node:path";
import { Jar, request } from "./http.mjs";
import { OidcClient } from "./oidc-client.mjs";
import { persona, walletRun, browserSignIn, resumePost, AUTHZ_COOKIE, SESSION_COOKIE } from "./oob.mjs";

const cfg = JSON.parse(fs.readFileSync(process.argv[2], "utf8"));
const skipSlow = process.argv.includes("--skip-slow");
const only = (process.argv.find((a) => a.startsWith("--only="))?.slice(7) ?? "").split(",").filter(Boolean);

const env = {
  target: { port: cfg.port, host: cfg.issuerHost, issuer: `https://${cfg.issuerHost}` },
  issuer: `https://${cfg.issuerHost}`,
  serviceDid: cfg.serviceDid,
};
const ALICE = persona("alice (listed)", 21);
const MALLORY = persona("mallory (not listed)", 22);
const BOB = persona("bob (listed, keeps the allow-file cache fresh)", 23);
const CAROL = persona("carol (added while serve runs)", 24);
const DEVICE = persona("phone key", 40);
const now = () => Math.floor(Date.now() / 1000);
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

const mk = (id) =>
  new OidcClient(env.target, {
    clientId: id,
    clientSecret: cfg.clients[id].secret,
    redirectUri: cfg.clients[id].redirectUri,
    scope: "openid",
  });
const app1 = mk("app-1");
const app2 = mk("app-2");

// ── the allow file ────────────────────────────────────────────────────────
// `serve` re-reads the file when its mtime changes, but only inside `Admission::decide` (finding F3: the
// first gate, `known`, does not look at the file). `poke` makes a `decide` call by using bob's access token
// at /userinfo, so an ADDED DID is seen without restarting the provider. Removals do not need it.
let bobTokens = null;
async function poke() {
  if (!bobTokens) return "no bob tokens";
  let r = await app1.userinfo(bobTokens.access_token);
  if (r.status === 401 && bobTokens.refresh_token) {
    const rf = await app1.refresh(bobTokens.refresh_token);
    if (rf.ok) bobTokens = { ...bobTokens, ...rf.json() };
    r = await app1.userinfo(bobTokens.access_token);
  }
  return `userinfo ${r.status}`;
}
async function setAllow(...dids) {
  fs.writeFileSync(cfg.allowFile, dids.map((d) => `[[allow]]\ndid = "${d}"\n`).join("\n"), { mode: 0o600 });
  const t = new Date(Date.now() + 3000 * ++setAllow.n); // a changed mtime, whatever the clock resolution
  fs.utimesSync(cfg.allowFile, t, t);
  await poke();
}
setAllow.n = 0;
const FULL = [ALICE.did, BOB.did];

// ── everything the app (or a network observer between app and provider) sees ──
const clientVisible = [];
const see = (label, text) => clientVisible.push({ label, text: String(text ?? "") });
const mkB64 = (did) => did.slice("did:key:".length);

async function login(client, who, { before, extra, stopAtResume = false, notAfter = now() + 3600, jar = new Jar() } = {}) {
  const a = client.authorizeRequest(extra);
  const bs = await browserSignIn(env, jar, a.query, (w) =>
    walletRun(env, { ...w, approver: who, device: DEVICE, notAfter, before }),
  );
  const out = { a, jar, bs };
  if (bs.authorize.location) see("authorize redirect", bs.authorize.location.href);
  if (bs.stage !== "resume") return out;
  if (bs.resume.location) {
    see("resume redirect", bs.resume.location.href);
    out.redirect = bs.resume.location;
    return out;
  }
  if (stopAtResume) return out;
  const cont = await resumePost(env, jar, "continue");
  out.cont = cont;
  out.redirect = cont.location;
  if (cont.location) see("continue redirect", cont.location.href);
  out.code = cont.location?.searchParams.get("code") ?? null;
  return out;
}

const results = [];
async function run(id, title, fn) {
  if (only.length && !only.includes(id)) return;
  const t0 = Date.now();
  let r;
  try {
    r = await fn();
  } catch (e) {
    r = { pass: false, observed: `exception: ${e.stack ?? e}` };
  }
  results.push({ id, title, ...r, seconds: Math.round((Date.now() - t0) / 100) / 10 });
  console.log(`${r.pass === null ? "SKIP" : r.pass ? "PASS" : "FAIL"} ${id} ${title}\n     ${r.observed}`);
}

const stages = (bs) => bs.wallet?.steps?.map((s) => `${s.stage}:${s.status}${s.code ? "/" + s.code : ""}`).join(" ") ?? "no wallet";
const clientFilesDigest = () => {
  const dir = path.dirname(new URL(import.meta.url).pathname);
  const h = crypto.createHash("sha256");
  for (const f of ["oidc-client.mjs", "http.mjs"].sort()) h.update(fs.readFileSync(path.join(dir, f)));
  h.update(JSON.stringify(cfg.clients));
  return h.digest("hex");
};
const clientDigest0 = clientFilesDigest();

await app1.discover();
await app2.discover();
// the allow file was written by lab.sh before `serve` started: alice and bob. Bob signs in once so that
// `poke` has a token to make `decide` calls with.
{
  const L = await login(app1, BOB);
  if (!L.code) throw new Error(`bob could not sign in: ${stages(L.bs)} stage ${L.bs.stage}`);
  bobTokens = (await app1.exchange(L.code, L.a.verifier)).json();
  clientVisible.length = 0;
}

// ── C01 discovery ──────────────────────────────────────────────────────────
await run("C01", "discovery and JWKS are served; RS256 is not offered", async () => {
  const d = app1.disc;
  const algs = d.id_token_signing_alg_values_supported;
  const kids = app1.jwks.keys.map((k) => `${k.kty}/${k.crv}`);
  return {
    pass: d.issuer === env.issuer && d.subject_types_supported?.[0] === "pairwise" && !algs.includes("RS256") && kids.includes("EC/P-256") && kids.includes("OKP/Ed25519"),
    observed: `issuer ${d.issuer}; id_token algs ${JSON.stringify(algs)}; JWKS keys ${JSON.stringify(kids)}`,
  };
});

// ── C02 the listed persona signs in ──────────────────────────────────────────
let sub1;
await run("C02", "listed persona signs in: pairwise sub, no email_verified, no DID in anything the app receives", async () => {
  const L = await login(app1, ALICE);
  if (!L.code) return { pass: false, observed: `no code; wallet ${stages(L.bs)}; stage ${L.bs.stage}; redirect ${L.redirect}` };
  if (L.redirect.searchParams.get("state") !== L.a.state) return { pass: false, observed: "state mismatch" };
  const tr = await app1.exchange(L.code, L.a.verifier);
  see("token response", tr.text);
  if (!tr.ok) return { pass: false, observed: `token HTTP ${tr.status} ${tr.text}` };
  const tok = tr.json();
  const { header, claims } = app1.verifyIdToken(tok.id_token, { nonce: L.a.nonce });
  see("id_token claims", JSON.stringify(claims));
  const ui = await app1.userinfo(tok.access_token);
  see("userinfo", ui.text);
  sub1 = claims.sub;
  const leaks = clientVisible.filter((c) => c.text.includes(ALICE.did) || c.text.includes(mkB64(ALICE.did)) || c.text.includes(mkB64(DEVICE.did)));
  const ok =
    !("email_verified" in claims) && !("email" in claims) && sub1 !== ALICE.did && /^[A-Za-z0-9_-]{20,}$/.test(sub1) && ui.ok && ui.json().sub === sub1 && leaks.length === 0;
  return {
    pass: ok,
    observed: `alg ${header.alg} kid ${header.kid}; claims ${Object.keys(claims).join(",")}; sub ${sub1}; userinfo ${ui.status} ${ui.text}; ${clientVisible.length} app-visible surfaces scanned for the persona's DID and key: ${leaks.length} leaks; wallet ${stages(L.bs)}`,
  };
});

await run("C02b", "same persona, same app: same sub; another app (another sector): a different sub", async () => {
  const L = await login(app1, ALICE);
  const t = (await app1.exchange(L.code, L.a.verifier)).json();
  const s1 = app1.verifyIdToken(t.id_token).claims.sub;
  const L2 = await login(app2, ALICE);
  const t2 = (await app2.exchange(L2.code, L2.a.verifier)).json();
  const s2 = app2.verifyIdToken(t2.id_token).claims.sub;
  see("app-2 id_token", t2.id_token);
  return { pass: s1 === sub1 && s2 !== s1, observed: `app-1 sub twice ${s1 === sub1 ? "equal" : "DIFFERENT"}; app-2 sub ${s2 === s1 ? "EQUAL" : "differs"}` };
});

await run("C02c", "no persona or phone-key DID appears in the provider's own log (serve.log) after the sign-ins so far", async () => {
  if (!cfg.logFile) return { pass: null, observed: "no logFile in lab-env.json" };
  const log = fs.readFileSync(cfg.logFile, "utf8");
  const hits = [ALICE, BOB, DEVICE].filter((w) => log.includes(mkB64(w.did)));
  return { pass: hits.length === 0, observed: `${log.split("\n").length} log lines scanned for ${3} did:key identifiers: ${hits.length} found` };
});

// ── C03 a DID not on the list ─────────────────────────────────────────────────
await run("C03", "a DID not on the list is refused at prove; no code, no token", async () => {
  const L = await login(app1, MALLORY);
  const prove = L.bs.wallet?.steps?.find((s) => s.stage === "prove");
  const noCode = !L.code;
  const err = L.redirect?.searchParams.get("error");
  return {
    pass: !!prove && prove.status !== 200 && noCode,
    observed: `wallet ${stages(L.bs)}; stage ${L.bs.stage}; resume ${L.bs.resume?.status ?? "-"} -> ${L.redirect?.searchParams.get("error") ?? L.bs.resume?.text.slice(0, 80) ?? "-"}; code ${L.code ?? "none"}`,
  };
});

await run("C03b", "a DID ADDED to the allow file while serve runs can sign in (README: re-read on a changed mtime)", async () => {
  fs.writeFileSync(cfg.allowFile, [ALICE.did, BOB.did, CAROL.did].map((d) => `[[allow]]\ndid = "${d}"\n`).join("\n"), { mode: 0o600 });
  const t = new Date(Date.now() + 3000 * ++setAllow.n);
  fs.utimesSync(cfg.allowFile, t, t);
  const cold = await login(app1, CAROL); // no poke: nothing has called `decide` since the edit
  const coldStep = cold.bs.wallet?.steps?.map((s) => `${s.stage}:${s.status}${s.code ? "/" + s.code : ""}`).join(" ");
  const p = await poke();
  const warm = await login(app1, CAROL);
  await setAllow(...FULL);
  return {
    pass: !!cold.code,
    observed: `without a decide call since the edit: wallet ${coldStep}, code ${cold.code ?? "none"}; after one (${p}): code ${warm.code ? "issued" : "none"} (finding F3: prove's first gate reads the cache, which only decide refreshes)`,
  };
});

// ── C04 removed mid-sign-in ───────────────────────────────────────────────────
for (const [id, step, expect] of [
  ["C04a", "prove", "prove"],
  ["C04b", "respond", "respond"],
]) {
  await run(id, `DID removed from the allow file before ${step}: refused at ${expect}`, async () => {
    await setAllow(...FULL);
    const L = await login(app1, ALICE, { before: { [step]: async () => { await setAllow(BOB.did); } } });
    await setAllow(...FULL);
    const hit = L.bs.wallet?.steps?.find((s) => s.stage === expect);
    return {
      pass: !!hit && hit.status !== 200 && !L.code,
      observed: `wallet ${stages(L.bs)}; stage ${L.bs.stage}; code ${L.code ?? "none"}`,
    };
  });
}
await run("C04c", "DID removed after the wallet approved, before the browser redeems: no session, no code", async () => {
  await setAllow(...FULL);
  // remove right after respond succeeds (the page's redeem is still polling)
  const jar = new Jar();
  const a = app1.authorizeRequest();
  const bs = await browserSignIn(env, jar, a.query, async (w) => {
    const r = await walletRun(env, { ...w, approver: ALICE, device: DEVICE, notAfter: now() + 3600 });
    await setAllow(BOB.did);
    return r;
  }, { abandonOn: () => false });
  await setAllow(...FULL);
  let code = null, note = "";
  if (bs.resume?.status === 200) {
    await setAllow(BOB.did);
    const cont = await resumePost(env, jar, "continue");
    await setAllow(...FULL);
    code = cont.location?.searchParams.get("code") ?? null;
    note = `; continue -> ${cont.status} ${cont.location?.searchParams.get("error") ?? ""}`;
  }
  return {
    pass: !code,
    observed: `wallet ${stages(bs)}; stage ${bs.stage}; resume HTTP ${bs.resume?.status}${bs.resume?.location ? " -> " + bs.resume.location.searchParams.get("error") : ""}${note}; code ${code ?? "none"}`,
  };
});
await run("C04d", "DID removed on the confirmation page, before Continue: no code", async () => {
  await setAllow(...FULL);
  const L = await login(app1, ALICE, { stopAtResume: true });
  if (L.bs.resume?.status !== 200) return { pass: false, observed: `no confirmation page (${L.bs.resume?.status})` };
  await setAllow(BOB.did);
  const cont = await resumePost(env, L.jar, "continue");
  await setAllow(...FULL);
  return { pass: !cont.location?.searchParams.get("code"), observed: `continue -> HTTP ${cont.status} ${cont.location?.searchParams.get("error") ?? cont.text.slice(0, 80)}` };
});

// ── C05 removed after the code, and after sign-in ────────────────────────────
await run("C05", "DID removed after the code was issued: the exchange is refused", async () => {
  await setAllow(...FULL);
  const L = await login(app1, ALICE);
  await setAllow(BOB.did);
  const tr = await app1.exchange(L.code, L.a.verifier);
  await setAllow(...FULL);
  return { pass: !tr.ok && !tr.text.includes("id_token"), observed: `token HTTP ${tr.status} ${tr.text.slice(0, 120)}` };
});
await run("C06", "DID removed after sign-in: refresh and userinfo are refused", async () => {
  await setAllow(...FULL);
  const L = await login(app1, ALICE);
  const tok = (await app1.exchange(L.code, L.a.verifier)).json();
  if (!tok.refresh_token) return { pass: false, observed: "app-1 got no refresh token (configure refresh_tokens = true)" };
  const before = await app1.userinfo(tok.access_token);
  await setAllow(BOB.did);
  const ui = await app1.userinfo(tok.access_token);
  const rf = await app1.refresh(tok.refresh_token);
  await setAllow(...FULL);
  return {
    pass: before.ok && !ui.ok && !rf.ok && !rf.text.includes("id_token"),
    observed: `userinfo before ${before.status}, after removal ${ui.status} ${ui.text.slice(0, 80)}; refresh after removal ${rf.status} ${rf.text.slice(0, 80)}`,
  };
});

// ── C07 / C08 code replay, code after 60 s ───────────────────────────────────
await run("C07", "a code replayed from the log is refused (and the family is revoked)", async () => {
  await setAllow(...FULL);
  const L = await login(app1, ALICE);
  const first = await app1.exchange(L.code, L.a.verifier);
  const tok = first.json();
  const second = await app1.exchange(L.code, L.a.verifier);
  const ui = await app1.userinfo(tok.access_token);
  const rf = tok.refresh_token ? await app1.refresh(tok.refresh_token) : null;
  return {
    pass: first.ok && !second.ok && second.status === 400,
    observed: `first ${first.status}; replay ${second.status} ${second.text.slice(0, 80)}; after the replay: the first access token on userinfo ${ui.status}, its refresh token ${rf ? rf.status : "n/a"}`,
  };
});
await run("C08", "a code used after 60 s is refused", async () => {
  if (skipSlow) return { pass: null, observed: "skipped (--skip-slow)" };
  await setAllow(...FULL);
  const L = await login(app1, ALICE);
  await sleep(62_000);
  const tr = await app1.exchange(L.code, L.a.verifier);
  return { pass: !tr.ok && tr.status === 400, observed: `62 s later: token HTTP ${tr.status} ${tr.text.slice(0, 80)}` };
});

// ── C09 the QR route ──────────────────────────────────────────────────────────
await run("C09", "the QR route serves an SVG for the live request (NOT scanned: no phone in this lab)", async () => {
  const jar = new Jar();
  let qr;
  const bs = await browserSignIn(env, jar, app1.authorizeRequest().query, async (w) => {
    qr = await request(env.target, "GET", w.qrPath, { jar });
    return { stage: "not-scanned" };
  });
  const link = bs.request?.link ?? "";
  return {
    pass: qr?.status === 200 && /svg/.test(qr.headers["content-type"] ?? "") && qr.text.includes("<svg") && link.startsWith("https://") && link.includes(env.serviceDid.replace(/[&=#%]/g, "")),
    observed: `GET ${bs.request?.qrPath} -> ${qr?.status} ${qr?.headers["content-type"]} ${qr?.text.length} bytes; trigger link ${link}`,
  };
});

// ── C10 the client's files ────────────────────────────────────────────────────
await run("C10", "the test client's files and configuration are unchanged by all of the above", async () => {
  const d1 = clientFilesDigest();
  return { pass: d1 === clientDigest0, observed: `sha256 before ${clientDigest0.slice(0, 16)}… after ${d1.slice(0, 16)}…` };
});

// ── a few negative checks on the OIDC layer ───────────────────────────────────
await run("C11", "authorize refuses: unknown client, unregistered redirect_uri, no PKCE", async () => {
  const bad = async (over) => {
    const a = app1.authorizeRequest(over);
    const r = await request(env.target, "GET", `/authorize?${a.query}`, {});
    return `${r.status}${r.location ? "->" + (r.location.searchParams.get("error") ?? r.location.host) : ""}`;
  };
  const q = app1.authorizeRequest();
  const noPkce = new URLSearchParams(q.query);
  noPkce.delete("code_challenge");
  const r3 = await request(env.target, "GET", `/authorize?${noPkce}`, {});
  const unknown = await bad({ client_id: "nope" });
  const redir = await bad({ redirect_uri: "https://evil.example/cb" });
  const html = (s) => !s.startsWith("200");
  return { pass: html(unknown) && html(redir) && r3.status !== 200, observed: `unknown client ${unknown}; wrong redirect_uri ${redir}; no code_challenge ${r3.status}${r3.location ? "->" + r3.location.searchParams.get("error") : ""}` };
});

fs.writeFileSync(path.join(path.dirname(process.argv[2]), only.length ? "results-partial.json" : "results.json"), JSON.stringify(results, null, 2));
const bad = results.filter((r) => r.pass === false).length;
console.log(`\n${results.length} cases, ${results.filter((r) => r.pass).length} passed, ${bad} failed, ${results.filter((r) => r.pass === null).length} skipped`);
process.exit(bad ? 1 : 0);
