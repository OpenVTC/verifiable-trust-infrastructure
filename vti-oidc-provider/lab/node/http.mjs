// A small HTTP client for the lab: plain HTTP to the provider's loopback
// listener while presenting the issuer's DNS name as `Host` (and, from a
// browser, as `Origin`), because the issuer is `https://<dns name>` and there
// is no TLS terminator in the lab. Zero dependencies (node:http only).

import http from "node:http";

let nextIp = 1;
/** A distinct client address per browser, as a reverse proxy would pass it in X-Forwarded-For
 *  (the provider rate-limits per address, and every lab client is on 127.0.0.1). */
export const freshIp = () => `10.${200 + Math.floor(nextIp / 250)}.${nextIp++ % 250}.7`;

export class Jar {
  constructor() {
    this.cookies = new Map();
    this.ip = freshIp();
  }
  absorb(setCookies) {
    for (const c of setCookies ?? []) {
      const [nv, ...attrs] = c.split(";");
      const i = nv.indexOf("=");
      const name = nv.slice(0, i).trim();
      const value = nv.slice(i + 1).trim();
      if (attrs.some((a) => /^\s*max-age=0\s*$/i.test(a)) || value === "") this.cookies.delete(name);
      else this.cookies.set(name, value);
    }
  }
  header() {
    return [...this.cookies].map(([n, v]) => `${n}=${v}`).join("; ");
  }
  get(name) {
    return this.cookies.get(name);
  }
}

/** `target` is { port, host, issuer } (listener, Host header, https origin). */
export function request(target, method, path, { headers = {}, body, jar, origin, ip } = {}) {
  return new Promise((resolve, reject) => {
    const h = { host: target.host, "x-forwarded-for": ip ?? jar?.ip ?? freshIp(), ...headers };
    if (origin) h.origin = target.issuer;
    if (jar && jar.cookies.size) h.cookie = jar.header();
    if (body !== undefined) h["content-length"] = Buffer.byteLength(body);
    const req = http.request(
      { host: "127.0.0.1", port: target.port, method, path, headers: h },
      (res) => {
        const chunks = [];
        res.on("data", (c) => chunks.push(c));
        res.on("end", () => {
          const buf = Buffer.concat(chunks);
          const setCookies = res.headers["set-cookie"] ?? [];
          jar?.absorb(setCookies);
          const text = buf.toString("utf8");
          resolve({
            status: res.statusCode,
            ok: res.statusCode >= 200 && res.statusCode < 300,
            headers: res.headers,
            setCookies,
            text,
            json() {
              return JSON.parse(text);
            },
            location: res.headers.location ? new URL(res.headers.location, target.issuer) : null,
          });
        });
      },
    );
    req.setTimeout(120_000, () => req.destroy(new Error("lab http timeout")));
    req.on("error", reject);
    if (body !== undefined) req.write(body);
    req.end();
  });
}

export const form = (obj) => new URLSearchParams(obj).toString();
