// The browser half of `tests/browser.rs`: a real Chrome signs in to a provider
// that the Rust test serves over plain HTTP on the loopback.
//
//   node drive.mjs '{"backendPort":…,"issuer":…,"appOrigin":…,"authorizeUrl":…}'
//
// This script terminates TLS for the provider's name and the app's name (a
// certificate made for the run, excused by its key alone, so no trust store is
// read or written), drives Chrome over the DevTools protocol, and changes no
// header in either direction: what it reports is what Chrome sent.
//
// It prints one JSON object per line (`request`, `number`, `result`) and exits
// when its stdin closes. No packages: Node 22 has the WebSocket it needs.
// CHROME names the browser (default `google-chrome`).

import { execFileSync, spawn } from "node:child_process";
import { X509Certificate, createHash } from "node:crypto";
import { mkdtempSync, readFileSync, rmSync } from "node:fs";
import http from "node:http";
import https from "node:https";
import { tmpdir } from "node:os";
import path from "node:path";
import { setTimeout as sleep } from "node:timers/promises";

const WAIT_MS = 30_000;
const { backendPort, issuer, appOrigin, authorizeUrl } = JSON.parse(process.argv[2]);
const providerHost = new URL(issuer).hostname;
const appHost = new URL(appOrigin).hostname;
const dir = mkdtempSync(path.join(tmpdir(), "oidc-browser-"));
const emit = (step, fields) => process.stdout.write(`${JSON.stringify({ step, ...fields })}\n`);

let chrome;
function cleanUp() {
  // Chrome is its own process group, so its helpers go with it.
  if (chrome?.pid) {
    try {
      process.kill(-chrome.pid, "SIGKILL");
    } catch {}
  }
  rmSync(dir, { recursive: true, force: true, maxRetries: 10, retryDelay: 100 });
}
process.on("exit", cleanUp);
process.stdin.on("end", () => process.exit()).resume();
for (const signal of ["SIGINT", "SIGTERM"]) process.on(signal, () => process.exit(1));
setTimeout(() => {
  console.error("drive.mjs: gave up after two minutes");
  process.exit(1);
}, 120_000).unref();

// ── TLS front ───────────────────────────────────────────────────────────────

const [keyFile, certFile] = [path.join(dir, "key.pem"), path.join(dir, "cert.pem")];
execFileSync(
  "openssl",
  ["req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1", "-nodes", "-days", "1",
    "-subj", `/CN=${providerHost}`, "-addext", `subjectAltName=DNS:${providerHost},DNS:${appHost}`,
    "-keyout", keyFile, "-out", certFile],
  { stdio: ["ignore", "ignore", "pipe"] },
);
const cert = readFileSync(certFile);
const spki = createHash("sha256")
  .update(new X509Certificate(cert).publicKey.export({ type: "spki", format: "der" }))
  .digest("base64");

/** Every request the front answered, as Chrome sent it. */
const seen = [];
/** The DID the sign-in page signed its `auth/oob/request` with. */
let sessionKey;

function app(req, res) {
  const home = `<!doctype html><title>App</title><a id="signin" href="${authorizeUrl.replaceAll("&", "&amp;")}">Sign in</a>`;
  res.writeHead(200, { "content-type": "text/html; charset=utf-8" });
  res.end(req.url === "/" ? home : "<!doctype html><title>App</title><p>Back at the app.</p>");
}

function provider(req, res) {
  const chunks = [];
  req.on("data", (chunk) => chunks.push(chunk));
  req.on("end", () => {
    const body = Buffer.concat(chunks);
    if (req.method === "POST" && req.url === "/v1/trust-tasks") {
      const doc = JSON.parse(body);
      if (doc.type.includes("/auth/oob/request/")) sessionKey = doc.issuer;
    }
    const upstream = http.request(
      { host: "127.0.0.1", port: backendPort, method: req.method, path: req.url, headers: req.headers },
      (answer) => {
        record(req, answer.statusCode, answer.headers);
        res.writeHead(answer.statusCode, answer.headers);
        answer.pipe(res);
      },
    );
    upstream.on("error", (error) => res.writeHead(502).end(String(error)));
    upstream.end(body);
  });
}

function record(req, status, responseHeaders = {}) {
  seen.push({ host: req.headers.host, method: req.method, url: req.url, headers: req.headers, status, responseHeaders });
}

const front = https.createServer({ key: readFileSync(keyFile), cert }, (req, res) => {
  if (req.headers.host === providerHost) return provider(req, res);
  record(req, 200);
  app(req, res);
});
await new Promise((resolve) => front.listen(0, "127.0.0.1", resolve));
const frontAddress = `127.0.0.1:${front.address().port}`;

// ── Chrome over the DevTools protocol ───────────────────────────────────────

chrome = spawn(
  process.env.CHROME || "google-chrome",
  [
    "--headless=new",
    `--user-data-dir=${path.join(dir, "profile")}`,
    "--remote-debugging-port=0",
    "--no-first-run",
    "--no-default-browser-check",
    "--no-proxy-server",
    "--password-store=basic",
    "--use-mock-keychain",
    `--ignore-certificate-errors-spki-list=${spki}`,
    // Both names go to the front; nothing else resolves.
    `--host-resolver-rules=MAP ${providerHost} ${frontAddress}, MAP ${appHost} ${frontAddress}, MAP * ~NOTFOUND`,
    "about:blank",
  ],
  { env: { ...process.env, HOME: dir }, stdio: ["ignore", "ignore", "pipe"], detached: true },
);
const endpoint = await new Promise((resolve, reject) => {
  let stderr = "";
  const timer = setTimeout(() => reject(new Error(`Chrome gave no DevTools endpoint:\n${stderr}`)), WAIT_MS);
  chrome.on("error", reject);
  chrome.on("exit", (code) => reject(new Error(`Chrome exited (${code}):\n${stderr}`)));
  chrome.stderr.on("data", (chunk) => {
    stderr = (stderr + chunk).slice(-4000);
    const found = /DevTools listening on (ws:\S+)/.exec(stderr);
    if (found) {
      clearTimeout(timer);
      resolve(found[1]);
    }
  });
});

const socket = new WebSocket(endpoint);
await new Promise((resolve, reject) => {
  socket.onopen = resolve;
  socket.onerror = () => reject(new Error("DevTools connection failed"));
});
const pending = new Map();
let nextId = 0;
socket.onmessage = ({ data }) => {
  const message = JSON.parse(data);
  const call = pending.get(message.id);
  if (!call) return;
  pending.delete(message.id);
  if (message.error) call.reject(new Error(`${call.method}: ${message.error.message}`));
  else call.resolve(message.result);
};
function cdp(method, params = {}, sessionId) {
  const id = ++nextId;
  return new Promise((resolve, reject) => {
    pending.set(id, { method, resolve, reject });
    socket.send(JSON.stringify({ id, method, params, sessionId }));
  });
}

const { product } = await cdp("Browser.getVersion");
const { targetId } = await cdp("Target.createTarget", { url: "about:blank" });
const { sessionId } = await cdp("Target.attachToTarget", { targetId, flatten: true });
const page = (method, params) => cdp(method, params, sessionId);

async function until(what, check) {
  const deadline = Date.now() + WAIT_MS;
  for (;;) {
    // A navigation under the evaluation throws: try again on the new page.
    const value = await check().catch(() => undefined);
    if (value) return value;
    if (Date.now() > deadline) {
      const at = await evaluate("location.href + ' ' + document.body?.innerText").catch(String);
      throw new Error(`timed out waiting for ${what}; the page is ${at}`);
    }
    await sleep(100);
  }
}

async function evaluate(expression) {
  const { result, exceptionDetails } = await page("Runtime.evaluate", { expression, returnByValue: true });
  if (exceptionDetails) throw new Error(exceptionDetails.text);
  return result.value;
}

/** A mouse click where the element is, as a person makes it. */
async function click(selector) {
  const at = await until(selector, () =>
    evaluate(`(() => {
      const element = document.querySelector(${JSON.stringify(selector)});
      if (!element || document.readyState !== "complete") return null;
      element.scrollIntoView();
      const box = element.getBoundingClientRect();
      return { x: box.x + box.width / 2, y: box.y + box.height / 2 };
    })()`),
  );
  for (const type of ["mousePressed", "mouseReleased"]) {
    await page("Input.dispatchMouseEvent", { type, ...at, button: "left", clickCount: 1 });
  }
}

// ── The sign-in ─────────────────────────────────────────────────────────────

const text = (selector) => evaluate(`document.querySelector(${JSON.stringify(selector)})?.textContent.trim()`);

await page("Page.navigate", { url: `${appOrigin}/` });
await click("#signin");
const requestId = await until("the request id", () => text("[data-oob-request-id]"));
emit("request", { requestId, sessionKey: await until("the session key", async () => sessionKey) });
const number = await until("the match number", async () => {
  const shown = await text("[data-oob-match-number]");
  return /^\d+$/.test(shown) && shown;
});
emit("number", { number });

// The wallet (the Rust test) approves; the page takes itself to the confirmation.
await click('button[name="action"][value="continue"]');
const resume = await until("the answer to Continue", async () =>
  seen.find((s) => s.host === providerHost && s.method === "POST" && s.url === "/authorize/resume"),
);
// A redirect goes on to the app; anything else stays on the provider.
const callback =
  resume.status >= 300 && resume.status < 400
    ? await until("the app's callback", async () => seen.find((s) => s.host === appHost && s.url.startsWith("/oidc/callback?")))
    : null;
const confirmation = seen.findLast((s) => s.method === "GET" && s.url === "/authorize/resume");

emit("result", {
  browser: product,
  confirmationReferrerPolicy: confirmation?.responseHeaders["referrer-policy"] ?? null,
  resume: {
    status: resume.status,
    origin: resume.headers.origin ?? null,
    referer: resume.headers.referer ?? null,
    secFetchSite: resume.headers["sec-fetch-site"] ?? null,
  },
  callback: callback && { url: `${appOrigin}${callback.url}`, referer: callback.headers.referer ?? null },
});
