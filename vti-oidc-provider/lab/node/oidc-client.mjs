// A small generic OpenID Connect relying party (code flow, PKCE S256,
// `client_secret_basic`), standing in for `mod_auth_openidc` (plan task 1e's
// lab client; see RUNBOOK.md for why). It knows nothing about this provider:
// it reads discovery, builds the authorization URL, exchanges the code,
// verifies the ID token against the JWKS and calls `/userinfo`. Zero
// dependencies (node:crypto only).

import crypto from "node:crypto";
import { request, form } from "./http.mjs";

const b64u = (buf) => Buffer.from(buf).toString("base64url");

export class OidcClient {
  /** cfg: { clientId, clientSecret, redirectUri, scope, alg }, target: see http.mjs */
  constructor(target, cfg) {
    this.target = target;
    this.cfg = { scope: "openid", alg: "ES256", ...cfg };
  }

  async discover() {
    const r = await request(this.target, "GET", "/.well-known/openid-configuration");
    if (!r.ok) throw new Error(`discovery: HTTP ${r.status}`);
    this.disc = r.json();
    const j = await request(this.target, "GET", new URL(this.disc.jwks_uri).pathname);
    this.jwks = j.json();
    return this.disc;
  }

  pkce() {
    const verifier = b64u(crypto.randomBytes(48));
    return { verifier, challenge: b64u(crypto.createHash("sha256").update(verifier).digest()) };
  }

  /** The path+query to send the browser to. */
  authorizeRequest(extra = {}) {
    const pk = this.pkce();
    const state = b64u(crypto.randomBytes(12));
    const nonce = b64u(crypto.randomBytes(12));
    const q = form({
      client_id: this.cfg.clientId,
      redirect_uri: this.cfg.redirectUri,
      response_type: "code",
      scope: this.cfg.scope,
      state,
      nonce,
      code_challenge: pk.challenge,
      code_challenge_method: "S256",
      ...extra,
    });
    return { query: q, state, nonce, verifier: pk.verifier };
  }

  basic() {
    const enc = (s) => encodeURIComponent(s).replace(/%20/g, "+");
    return "Basic " + Buffer.from(`${enc(this.cfg.clientId)}:${enc(this.cfg.clientSecret)}`).toString("base64");
  }

  tokenCall(fields, auth = true) {
    return request(this.target, "POST", "/token", {
      headers: {
        "content-type": "application/x-www-form-urlencoded",
        ...(auth ? { authorization: this.basic() } : {}),
        "cache-control": "no-cache",
      },
      body: form(fields),
    });
  }

  exchange(code, verifier) {
    return this.tokenCall({
      grant_type: "authorization_code",
      code,
      redirect_uri: this.cfg.redirectUri,
      code_verifier: verifier,
    });
  }

  refresh(refreshToken) {
    return this.tokenCall({ grant_type: "refresh_token", refresh_token: refreshToken });
  }

  userinfo(accessToken) {
    return request(this.target, "GET", "/userinfo", { headers: { authorization: `Bearer ${accessToken}` } });
  }

  /** Verify an ID token the way a relying party must; returns the claims or throws. */
  verifyIdToken(jwt, { nonce } = {}) {
    const [h, p, s] = jwt.split(".");
    const header = JSON.parse(Buffer.from(h, "base64url"));
    const claims = JSON.parse(Buffer.from(p, "base64url"));
    if (header.alg !== this.cfg.alg) throw new Error(`alg ${header.alg}, expected ${this.cfg.alg}`);
    const jwk = this.jwks.keys.find((k) => k.kid === header.kid);
    if (!jwk) throw new Error(`no JWKS key for kid ${header.kid}`);
    const key = crypto.createPublicKey({ key: jwk, format: "jwk" });
    const data = Buffer.from(`${h}.${p}`);
    const sig = Buffer.from(s, "base64url");
    const ok =
      header.alg === "ES256"
        ? crypto.verify("sha256", data, { key, dsaEncoding: "ieee-p1363" }, sig)
        : crypto.verify(null, data, key, sig);
    if (!ok) throw new Error("ID token signature does not verify");
    if (claims.iss !== this.disc.issuer) throw new Error(`iss ${claims.iss}`);
    const aud = [].concat(claims.aud);
    if (!aud.includes(this.cfg.clientId)) throw new Error(`aud ${claims.aud}`);
    if (claims.exp * 1000 < Date.now()) throw new Error("ID token expired");
    if (nonce !== undefined && claims.nonce !== nonce) throw new Error("nonce mismatch");
    return { header, claims };
  }
}
