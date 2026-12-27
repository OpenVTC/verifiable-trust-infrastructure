// Tests for the linking page's script. Run with `node --test "vti-oidc-provider/web/*.test.js"`.

import assert from "node:assert/strict";
import { test } from "node:test";

import { copyText, wire } from "./link.js";

test("copyText writes the text and reports success", async () => {
  const seen = [];
  assert.equal(await copyText("abc", { writeText: async (t) => seen.push(t) }), true);
  assert.deepEqual(seen, ["abc"]);
});

test("copyText reports failure when the clipboard is missing or refuses", async () => {
  assert.equal(await copyText("abc", undefined), false);
  assert.equal(
    await copyText("abc", {
      writeText: async () => {
        throw new Error("denied");
      },
    }),
    false,
  );
});

function fakeRoot() {
  const button = {
    hidden: true,
    dataset: { linkCopy: "SUB" },
    textContent: "Copy",
    handlers: [],
    addEventListener(_e, h) {
      this.handlers.push(h);
    },
  };
  return { button, querySelectorAll: () => [button] };
}

test("wire shows the button and copies the sub it carries", async () => {
  const root = fakeRoot();
  const seen = [];
  assert.equal(wire(root, { writeText: async (t) => seen.push(t) }), 1);
  assert.equal(root.button.hidden, false);
  await root.button.handlers[0]();
  assert.deepEqual(seen, ["SUB"]);
  assert.equal(root.button.textContent, "Copied");
});

test("wire leaves the button hidden when there is no clipboard", () => {
  const root = fakeRoot();
  assert.equal(wire(root, undefined), 0);
  assert.equal(root.button.hidden, true);
});
