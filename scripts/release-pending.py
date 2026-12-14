#!/usr/bin/env python3
"""Print `pending=true` if any publishable workspace crate's version is not on
crates.io yet, else `pending=false` — for `publish.yml`'s gate job.

    python3 scripts/release-pending.py >> "$GITHUB_OUTPUT"

The release job runs in the `release` GitHub Environment, which needs a
reviewer's approval (VTI-B001). Without this check every push to main would
ask for one, though almost every push publishes nothing: release-plz only
publishes a version crates.io does not have, which in practice means the
merged Release PR.

Fails safe: if the index cannot be read, or anything else goes wrong, it
prints `pending=true`, so the gated job asks for approval rather than a
release being skipped silently.
"""

import json
import subprocess
import sys
import urllib.error
import urllib.request

INDEX = "https://index.crates.io"


def index_path(name: str) -> str:
    """The sparse-index path of `name` (cargo's registry layout)."""
    n = name.lower()
    if len(n) <= 2:
        return f"{len(n)}/{n}"
    if len(n) == 3:
        return f"3/{n[0]}/{n}"
    return f"{n[0:2]}/{n[2:4]}/{n}"


def published_versions(name: str) -> set:
    """Every version of `name` the index lists; empty if it has none yet."""
    req = urllib.request.Request(
        f"{INDEX}/{index_path(name)}",
        headers={"User-Agent": "vti-release-pending (CI)"},
    )
    try:
        with urllib.request.urlopen(req, timeout=20) as resp:
            body = resp.read().decode()
    except urllib.error.HTTPError as e:
        if e.code == 404:
            return set()
        raise
    return {json.loads(line)["vers"] for line in body.splitlines() if line.strip()}


def main() -> int:
    meta = json.loads(
        subprocess.run(
            ["cargo", "metadata", "--no-deps", "--format-version", "1"],
            capture_output=True,
            text=True,
            check=True,
        ).stdout
    )
    pending = []
    for pkg in meta["packages"]:
        # `publish = false` reads as `[]`; publishable crates have `null`.
        if pkg.get("publish") is not None:
            continue
        versions = published_versions(pkg["name"])
        # A crate never published does not by itself make a release pending: a
        # new member sits unpublished on main from its merge until the release,
        # and counting it would ask for approval on every push meanwhile. A
        # Release PR always raises some published crate too, which is what
        # this sees (as `check-release-bump-sizes.py` reasons). A release of a
        # new crate alone is published by dispatching with `package`.
        if versions and pkg["version"] not in versions:
            pending.append(f"{pkg['name']}@{pkg['version']}")
    for p in pending:
        print(f"not yet on crates.io: {p}", file=sys.stderr)
    print(f"pending={'true' if pending else 'false'}")
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except Exception as e:  # fail safe: ask for approval rather than skip
        print(f"::warning::release-pending check failed ({e}); assuming a release is pending", file=sys.stderr)
        print("pending=true")
        sys.exit(0)
