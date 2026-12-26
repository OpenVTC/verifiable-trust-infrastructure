// The linking page's script: a copy button. No dependencies, no build step.
// Without it the `sub` is on the page to select; the button stays hidden.

/** Copy `text` with `clipboard`; true when it worked. */
export async function copyText(text, clipboard) {
  if (!clipboard || typeof clipboard.writeText !== "function") return false;
  try {
    await clipboard.writeText(text);
    return true;
  } catch {
    return false;
  }
}

/** Show and wire every copy button under `root`. */
export function wire(root, clipboard) {
  if (!clipboard || typeof clipboard.writeText !== "function") return 0;
  let n = 0;
  for (const button of root.querySelectorAll("[data-link-copy]")) {
    button.hidden = false;
    button.addEventListener("click", async () => {
      const ok = await copyText(button.dataset.linkCopy, clipboard);
      button.textContent = ok ? "Copied" : "Select and copy the code";
    });
    n += 1;
  }
  return n;
}

if (typeof document !== "undefined" && document.querySelector("[data-link-copy]")) {
  wire(document, globalThis.navigator?.clipboard);
}
