#!/usr/bin/env python3
"""Verify-build the crates a release will publish, in a job that cannot publish.

    python3 scripts/release-verify.py verify [CRATE]     `cargo package` them (or CRATE alone)
    python3 scripts/release-verify.py covered CRATES...  fail unless every crate a release
                                                         would publish is among CRATES
    python3 scripts/release-verify.py pending            the crates a release would publish
                                                         now (`crates=` output), building nothing
    python3 scripts/release-verify.py --self-test        the size check against fixtures

Why (SEC-4254, the openvtc #651 / dtg-credentials #54 shape). `cargo publish`
without `--no-verify` compiles the packaged crate's whole dependency tree, and
every build script and proc macro in it runs as a child of the publishing step.
In a job with `id-token: write` each of them can read
ACTIONS_ID_TOKEN_REQUEST_URL/_TOKEN and mint its own crates.io token, and the
step's CARGO_REGISTRY_TOKEN is in their environment. The `release` environment's
approval does not help: the build runs after it.

So publish.yml verifies in `release-plz-verify` (contents: read, no environment,
no id-token) with `verify`, and the publishing job runs release-plz with
`publish_no_verify = true` (release-plz.toml) and RUSTC=/bin/false, so nothing
compiles there and a step that tried to would fail closed. `covered` runs in the
publishing job, before the token exchange, and refuses to go on if the set of
crates about to publish is not one this script verified.

"The crates a release publishes" is what release-plz publishes: every
publishable workspace member (`publish` unset in its manifest) whose version is
not on crates.io yet, read from the sparse index. Unlike release-pending.py this
includes a crate with no version on crates.io at all, because release-plz
attempts those too.

`verify` packages every one of them in a single `cargo package` call: cargo
orders them and resolves an unpublished workspace dependency from the packages
it just built, so a dependent is verified against the version about to ship, as
the old `cargo publish` per crate did against the one it had just uploaded.
It then refuses a package near the size crates.io accepts, which nothing else
would report before the upload, when other crates of the release may be out.
Index errors fail the run (unlike release-pending.py, which fails toward asking
for approval): a verify set read from a broken index is not a verify set.
"""

import json
import os
import re
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.request

from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
INDEX = "https://index.crates.io"
CRATE_NAME = "^[A-Za-z0-9][A-Za-z0-9_-]{0,63}$"

# The largest package crates.io accepts by default, in bytes: `max_upload_size`
# in its src/config/publish_limits.rs. A release stops short of it, while there
# is still room to publish a fix.
CRATES_IO_LIMIT = 10 * 1024 * 1024
SIZE_LIMIT = CRATES_IO_LIMIT * 95 // 100

# What a cargo child must never see. The OIDC request pair mints a crates.io
# token; a registry token publishes with one.
OIDC_VARS = ("ACTIONS_ID_TOKEN_REQUEST_URL", "ACTIONS_ID_TOKEN_REQUEST_TOKEN")


def child_env():
    return {
        k: v
        for k, v in os.environ.items()
        if k not in OIDC_VARS
        and k != "CARGO_REGISTRY_TOKEN"
        and not (k.startswith("CARGO_REGISTRIES_") and k.endswith("_TOKEN"))
    }


def index_path(name):
    n = name.lower()
    if len(n) <= 2:
        return f"{len(n)}/{n}"
    if len(n) == 3:
        return f"3/{n[0]}/{n}"
    return f"{n[0:2]}/{n[2:4]}/{n}"


def published_versions(name):
    """Every version of `name` the index lists; empty if it has none."""
    req = urllib.request.Request(
        f"{INDEX}/{index_path(name)}",
        headers={"User-Agent": "vti-release-verify (CI)", "Cache-Control": "no-cache"},
    )
    err = None
    for attempt in range(4):
        try:
            with urllib.request.urlopen(req, timeout=20) as resp:
                body = resp.read().decode()
            return {json.loads(line)["vers"] for line in body.splitlines() if line.strip()}
        except urllib.error.HTTPError as e:
            if e.code == 404:
                return set()
            err = e
        except (urllib.error.URLError, TimeoutError) as e:
            err = e
        time.sleep(5 * (attempt + 1))
    sys.exit(f"could not read the crates.io index for {name}: {err}")


def publishable():
    """[(name, version)] of every publishable workspace member, sorted by name."""
    meta = json.loads(
        subprocess.run(
            ["cargo", "metadata", "--no-deps", "--format-version", "1"],
            cwd=ROOT, capture_output=True, text=True, check=True, env=child_env(),
        ).stdout
    )
    # `publish = false` reads as `[]`; publishable crates have `null`.
    return sorted((p["name"], p["version"]) for p in meta["packages"] if p.get("publish") is None)


def pending():
    return [(n, v) for n, v in publishable() if v not in published_versions(n)]


def too_large(package_dir, crates):
    """One line per package of `crates` ([(name, version)]) in `package_dir`
    that is over SIZE_LIMIT."""
    found = []
    for name, version in crates:
        size = (package_dir / f"{name}-{version}.crate").stat().st_size
        print(f"{name} {version}: {size:,} bytes")
        if size > SIZE_LIMIT:
            found.append(
                f"{name} {version} is {size:,} bytes packaged; crates.io accepts {CRATES_IO_LIMIT:,} "
                f"and a release at most {SIZE_LIMIT:,}. `cargo package --list -p {name}` shows "
                "what it carries: narrow `include` in its Cargo.toml"
            )
    return found


def output(**kv):
    lines = "".join(f"{k}={v}\n" for k, v in kv.items())
    path = os.environ.get("GITHUB_OUTPUT")
    if path:
        with open(path, "a") as f:
            f.write(lines)
    print(lines, end="")


def target_dir():
    meta = subprocess.run(
        ["cargo", "metadata", "--no-deps", "--format-version", "1"],
        cwd=ROOT, capture_output=True, text=True, check=True, env=child_env(),
    ).stdout
    return Path(json.loads(meta)["target_directory"])


def cmd_verify(args):
    present = [k for k in OIDC_VARS if k in os.environ]
    if present or os.environ.get("CARGO_REGISTRY_TOKEN"):
        # The whole point of this script. Refuse rather than build there.
        sys.exit(
            f"refusing to verify-build with {', '.join(present) or 'CARGO_REGISTRY_TOKEN'} set: "
            "run this in a job without `id-token: write` or a registry token (publish.yml "
            "`release-plz-verify`)"
        )
    if args:
        if len(args) != 1 or not re.fullmatch(CRATE_NAME, args[0]):
            sys.exit("verify takes at most one crate name")
        names = dict(publishable())
        if args[0] not in names:
            sys.exit(f"{args[0]} is not a publishable workspace member")
        crates = [args[0]]
    else:
        crates = [n for n, _ in pending()]
    if not crates:
        print("nothing to verify: every publishable crate's version is on crates.io")
        output(crates="")
        return 0
    print(f"verify: {' '.join(crates)}", flush=True)
    cmd = ["cargo", "package"]
    # vtc-service only (`publish_allow_dirty`, release-plz.toml): its web
    # bundles are gitignored, and the job checks before this that they are the
    # only difference from the commit. `--allow-dirty` applies to the whole
    # call, so it is passed only when vtc-service is in it.
    if "vtc-service" in crates:
        cmd.append("--allow-dirty")
    for c in crates:
        cmd += ["-p", c]
    print(f"$ {' '.join(cmd)}", flush=True)
    rc = subprocess.run(cmd, cwd=ROOT, env=child_env()).returncode
    if rc:
        sys.exit(f"cargo package failed (exit {rc}); nothing was published")
    versions = dict(publishable())
    large = too_large(target_dir() / "package", [(c, versions[c]) for c in crates])
    if large:
        for line in large:
            print(f"::error::{line}")
        sys.exit("a package is too close to the size crates.io accepts; nothing was published")
    output(crates=" ".join(crates))
    return 0


def cmd_covered(args):
    verified = set(" ".join(args).split())
    todo = [n for n, _ in pending()]
    missing = [n for n in todo if n not in verified]
    if missing:
        for n in missing:
            print(f"::error::{n} would publish but was not verified by release-plz-verify")
        return 1
    print(f"every crate about to publish was verified: {' '.join(todo) or '(none)'}")
    return 0


def cmd_pending(args):
    """What `verify` with no argument would build now, without building it.

    publish.yml's `release-plz-verified` reports this as the verified set when
    the Release PR's own verify covered the tree (scripts/release-verified-on-pr.py):
    that verify built every crate pending then, and crates.io only gains
    versions, so this is a subset of it.
    """
    if args:
        sys.exit("pending takes no arguments")
    output(crates=" ".join(n for n, _ in pending()))
    return 0


def self_test(args):
    with tempfile.TemporaryDirectory() as tmp:
        tmp = Path(tmp)
        for name, size in [("small", 1), ("at", SIZE_LIMIT), ("over", SIZE_LIMIT + 1)]:
            with open(tmp / f"{name}-1.0.0.crate", "wb") as f:
                f.truncate(size)
        found = too_large(tmp, [(n, "1.0.0") for n in ("small", "at", "over")])
    assert len(found) == 1 and found[0].startswith("over 1.0.0 "), found
    assert SIZE_LIMIT < CRATES_IO_LIMIT
    print("release-verify self-test passed")
    return 0


def main():
    cmds = {"verify": cmd_verify, "covered": cmd_covered, "pending": cmd_pending,
            "--self-test": self_test}
    if len(sys.argv) < 2 or sys.argv[1] not in cmds:
        sys.exit(__doc__)
    return cmds[sys.argv[1]](sys.argv[2:])


if __name__ == "__main__":
    sys.exit(main())
