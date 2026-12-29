// The manifest digest an election is answered with, worked out here for test answers built
// synchronously (`lib/election-manifest.ts` hashes asynchronously).

import { createHash } from "node:crypto";

import { base58btcEncode, jcsCanonicalize } from "@/lib/jcs";

export function digestOf(manifest: unknown): string {
  const hash = createHash("sha256").update(jcsCanonicalize(manifest)).digest();
  return `z${base58btcEncode(new Uint8Array([0x12, 0x20, ...hash]))}`;
}
