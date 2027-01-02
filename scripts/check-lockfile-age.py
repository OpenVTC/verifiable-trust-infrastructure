#!/usr/bin/env python3
"""Refuse a Dependabot pull request that locks a version younger than 7 days.

    BASE=<sha> HEAD=<sha> python3 scripts/check-lockfile-age.py
    python3 scripts/check-lockfile-age.py --self-test

`cooldown` in .github/dependabot.yml applies to the version Dependabot names in
the pull request. The lock file can still get a newer one: Dependabot runs
`cargo update -p X`, which takes the newest that fits (dependabot-core#16428).
So this reads the lock files themselves: every version HEAD has and the merge
base has not, in every changed `Cargo.lock` and `package-lock.json`, against the
date the registry gives for it.

Two things let a young version through:
  * It is a security update: a RustSec or GitHub advisory in OSV covers a
    version the merge base locks and names this very version as the fix. What
    the pull request says about itself is not read. A version newer than the
    fix is not let through: the fix would do.
  * A maintainer puts the label `young-versions-ok` on the pull request. It
    counts for the commit it was put on, not for a later push: only the run
    started by adding the label (EVENT_ACTION, EVENT_LABEL, SENDER_TYPE) sees it.

Whatever cannot be checked fails: an unreachable registry, a lock file that does
not parse, a package from anywhere but crates.io or registry.npmjs.org.

HEAD is only read with `git diff` and `git show`, never checked out or run.
"""

import json
import os
import re
import subprocess
import sys
import time
import tomllib
import urllib.error
import urllib.request
from datetime import datetime, timedelta, timezone
from urllib.parse import quote

MIN_AGE = timedelta(days=7)
LABEL = "young-versions-ok"
USER_AGENT = "vti-lockfile-age (CI; github.com/OpenVTC/verifiable-trust-infrastructure)"

SHA = re.compile(r"[0-9a-f]{40}")
VERSION = r"[0-9]+\.[0-9]+\.[0-9]+(?:-[0-9A-Za-z.-]+)?(?:\+[0-9A-Za-z.-]+)?"
CRATE = re.compile(r"[A-Za-z0-9][A-Za-z0-9_-]{0,63}")
CRATE_VERSION = re.compile(VERSION)
CRATES_IO = {
    "registry+https://github.com/rust-lang/crates.io-index",
    "sparse+https://index.crates.io/",
}
NPM_PART = r"[A-Za-z0-9~][A-Za-z0-9._~-]{0,213}"
NPM_TARBALL = re.compile(
    rf"https://registry\.npmjs\.org/((?:@{NPM_PART}/)?({NPM_PART}))/-/([^/]+)\.tgz"
)


class Unchecked(Exception):
    """Something could not be checked, so the pull request does not pass."""


def git(*args):
    out = subprocess.run(["git", *args], capture_output=True)
    if out.returncode:
        raise Unchecked(f"git {args[0]} failed: {out.stderr.decode(errors='replace').strip()[:300]}")
    return out.stdout.decode()


def cargo_versions(text):
    """The (ecosystem, name, version) of every package not from this workspace."""
    found = set()
    for package in tomllib.loads(text).get("package", []):
        source = package.get("source")
        if source is None:
            continue
        name, version = package.get("name", ""), package.get("version", "")
        if not CRATE.fullmatch(name) or not CRATE_VERSION.fullmatch(version):
            raise Unchecked(f"not a crate name and version: {name[:80]!r} {version[:80]!r}")
        if source not in CRATES_IO:
            raise Unchecked(f"{name} {version} is not from crates.io: {source[:120]!r}")
        found.add(("crates.io", name, version))
    return found


def npm_versions(text):
    """The same for a package-lock.json. Name and version come from the tarball's
    address, which is what `npm ci` downloads: the key can be an alias."""
    lock = json.loads(text)
    if lock.get("lockfileVersion") not in (2, 3):
        raise Unchecked("package-lock.json is not lockfileVersion 2 or 3")
    found = set()
    for path, package in lock["packages"].items():
        # The project itself, links into the repository, and what a package
        # carries inside its own tarball.
        if "node_modules/" not in path or package.get("link") or package.get("inBundle"):
            continue
        match = NPM_TARBALL.fullmatch(package.get("resolved", ""))
        version = match and match[3].removeprefix(match[2] + "-")
        if not match or version != package.get("version") or not CRATE_VERSION.fullmatch(version):
            raise Unchecked(f"not a package from registry.npmjs.org: {path[:120]!r}")
        found.add(("npm", match[1], version))
    return found


READERS = {"Cargo.lock": cargo_versions, "package-lock.json": npm_versions}


def new_versions(base, head):
    """({new version: [lock files]}, every version `base` has) over the changed lock files."""
    new, old = {}, set()
    for path in git("diff", "--name-only", "--no-renames", "-z", base, head).split("\0"):
        read = READERS.get(path.rsplit("/", 1)[-1])
        if not read:
            continue
        sides = []
        for rev in (base, head):
            if not git("ls-tree", "-z", rev, "--", path):
                sides.append(set())  # added or deleted here
                continue
            try:
                sides.append(read(git("show", f"{rev}:{path}")))
            except (ValueError, KeyError, TypeError, AttributeError) as e:
                raise Unchecked(f"{path!r} does not parse: {type(e).__name__}") from e
        old |= sides[0]
        for package in sides[1] - sides[0]:
            new.setdefault(package, []).append(path)
    return new, old


last_request = {}


def fetch(url, body=None):
    """The JSON at `url`; at most one request a second to each host."""
    host = url.split("/")[2]
    for attempt in range(4):
        wait = last_request.get(host, -10.0) + 1.1 - time.monotonic()
        if wait > 0:
            time.sleep(wait)
        last_request[host] = time.monotonic()
        request = urllib.request.Request(
            url, data=body, headers={"User-Agent": USER_AGENT, "Content-Type": "application/json"}
        )
        try:
            with urllib.request.urlopen(request, timeout=30) as response:
                return json.load(response)
        except urllib.error.HTTPError as e:
            problem = f"HTTP {e.code}"
            if e.code != 429 and e.code < 500:
                break
        except (OSError, ValueError) as e:
            problem = str(e)[:200]
        time.sleep(5 * attempt)
    raise Unchecked(
        f"{host} gave no answer for {url}: {problem}. This says nothing about the versions; "
        "run the job again when the service is back."
    )


def published(package, get=fetch):
    ecosystem, name, version = package
    try:
        if ecosystem == "npm":
            stamp = get(f"https://registry.npmjs.org/{quote(name, safe='@')}")["time"][version]
        else:
            answer = get(f"https://crates.io/api/v1/crates/{quote(name)}/{quote(version)}")["version"]
            if (answer["crate"], answer["num"]) != (name, version):
                raise Unchecked(f"crates.io answered for another version than {name} {version}")
            stamp = answer["created_at"]
        date = datetime.fromisoformat(stamp)
    except (KeyError, TypeError, ValueError) as e:
        raise Unchecked(f"{ecosystem} gives no publication date for {name} {version}") from e
    if date.tzinfo is None:
        raise Unchecked(f"{ecosystem} gives a date without a time zone for {name} {version}")
    return date.astimezone(timezone.utc)


def fixes(package, old, get=fetch):
    """The advisory that covers a version in `old` and names `package` as its fix."""
    ecosystem, name, version = package
    for _, _, before in sorted(p for p in old if p[:2] == package[:2]):
        query = {"package": {"ecosystem": ecosystem, "name": name}, "version": before}
        for advisory in get("https://api.osv.dev/v1/query", json.dumps(query).encode()).get("vulns", []):
            if not re.fullmatch(r"(RUSTSEC|GHSA)-[0-9a-z-]+", advisory["id"]) or advisory.get("withdrawn"):
                continue
            for affected in advisory.get("affected", []):
                if affected.get("package", {}).get("name") != name:
                    continue
                for span in affected.get("ranges", []):
                    if span.get("type") == "SEMVER" and {"fixed": version} in span["events"]:
                        return advisory["id"]
    return None


def check(new, old, now, get=fetch):
    """What to print about each young version, and which of them are refused."""
    lines, refused = [], []
    for package, paths in sorted(new.items()):
        date = published(package, get)
        if now - date >= MIN_AGE:
            continue
        _, name, version = package
        text = (
            f"{name} {version}: published {date:%Y-%m-%d %H:%M} UTC, "
            f"may go in from {date + MIN_AGE:%Y-%m-%d %H:%M} UTC ({', '.join(sorted(paths))})"
        )
        advisory = fixes(package, old, get)
        if advisory:
            text += f"; let through, it is the fix for {advisory}"
        else:
            refused.append(package)
        lines.append(text)
    return lines, refused


def label_counts(env):
    return (env.get("EVENT_ACTION"), env.get("EVENT_LABEL"), env.get("SENDER_TYPE")) == (
        "labeled",
        LABEL,
        "User",
    )


def main():
    base, head = os.environ["BASE"], os.environ["HEAD"]
    if not SHA.fullmatch(base) or not SHA.fullmatch(head):
        raise Unchecked("BASE and HEAD must be full commit hashes")
    # What the pull request changes, not what main got since.
    base = git("merge-base", base, head).strip()
    new, old = new_versions(base, head)
    print(f"{len(new)} new version(s) in the lock files", flush=True)
    lines, refused = check(new, old, datetime.now(timezone.utc))
    for line in lines:
        print(line)
    if not refused:
        print("no version is younger than 7 days, security updates aside")
        return 0
    if label_counts(os.environ):
        print(f"::notice::{len(refused)} young version(s) accepted with the label {LABEL} for {head}")
        return 0
    names = ", ".join(f"{name} {version}" for _, name, version in refused)
    print(f"::error title=Versions younger than 7 days::{names}")
    print(
        "Wait and run this job again, or lock an older version on a branch of our own\n"
        "(`cargo update -p <crate> --precise <version>`). To accept them as they are, a\n"
        f"maintainer adds the label {LABEL}; after another push it has to be\n"
        "taken off and added again."
    )
    return 1


def self_test():
    def refuses(function, *args):
        try:
            function(*args)
        except Unchecked:
            return True
        return False

    def crate(name, version, source='source = "registry+https://github.com/rust-lang/crates.io-index"'):
        return f'[[package]]\nname = "{name}"\nversion = "{version}"\n{source}\n'

    # Cargo.lock: our own crates have no source and are left out.
    lock = crate("uuid", "1.30.1") + crate("wasi", "0.11.0+wasi-snapshot-preview1") + crate("vta-sdk", "0.1.0", "")
    assert cargo_versions(lock) == {
        ("crates.io", "uuid", "1.30.1"),
        ("crates.io", "wasi", "0.11.0+wasi-snapshot-preview1"),
    }
    # Nothing that could change an address gets near one.
    for name, version in [("../x", "1.0.0"), ("a/b", "1.0.0"), ("a?b", "1.0.0"), ("a", "1.0.0/.."), ("a", "1"), ("", "1.0.0")]:
        assert refuses(cargo_versions, crate(name, version)), (name, version)
    assert refuses(cargo_versions, crate("a", "1.0.0", 'source = "git+https://example.com/a#abc"'))

    # package-lock.json
    def npm(path, **package):
        return json.dumps({"lockfileVersion": 3, "packages": {"": {"version": "0.1.0"}, path: package}})

    at = "https://registry.npmjs.org/"
    assert npm_versions(npm("node_modules/a", version="1.2.3", resolved=f"{at}a/-/a-1.2.3.tgz")) == {("npm", "a", "1.2.3")}
    assert npm_versions(npm("node_modules/x/node_modules/@s/b", version="1.0.0-rc.1", resolved=f"{at}@s/b/-/b-1.0.0-rc.1.tgz")) == {
        ("npm", "@s/b", "1.0.0-rc.1")
    }
    # An alias is looked up under the name it downloads.
    assert npm_versions(npm("node_modules/a", name="b", version="1.0.0", resolved=f"{at}b/-/b-1.0.0.tgz")) == {("npm", "b", "1.0.0")}
    assert npm_versions(npm("node_modules/a", link=True, resolved="packages/a")) == set()
    for package in [
        {"version": "1.0.0"},
        {"version": "1.0.0", "resolved": "https://example.com/a/-/a-1.0.0.tgz"},
        {"version": "1.0.0", "resolved": f"{at}a/-/a-2.0.0.tgz"},
        {"version": "1.0.0", "resolved": f"{at}a/../b/-/b-1.0.0.tgz"},
    ]:
        assert refuses(npm_versions, npm("node_modules/a", **package)), package

    # Ages, with a registry of our own.
    now = datetime(2027, 1, 1, tzinfo=timezone.utc)
    dates = {
        "young/1.0.1": "2026-12-31T02:15:16.681984Z",
        "old/1.0.1": "2026-12-01T00:00:00Z",
        "just/1.0.1": "2026-12-25T00:00:00Z",
        "almost/1.0.1": "2026-12-25T00:00:01Z",
        "fix/1.0.1": "2026-12-31T00:00:00Z",
        "past-fix/1.0.2": "2026-12-31T00:00:00Z",
    }
    advisory = {"id": "RUSTSEC-2026-0001", "affected": []}
    for name in ("fix", "past-fix"):
        advisory["affected"].append(
            {"package": {"name": name}, "ranges": [{"type": "SEMVER", "events": [{"introduced": "0"}, {"fixed": "1.0.1"}]}]}
        )

    def get(url, body=None):
        if body:
            assert url == "https://api.osv.dev/v1/query"
            query = json.loads(body)
            return {"vulns": [advisory]} if query["version"] == "1.0.0" and "fix" in query["package"]["name"] else {}
        if url.startswith("https://registry.npmjs.org/"):
            assert url == "https://registry.npmjs.org/@s%2Fb", url
            return {"time": {"1.0.0": "2026-12-30T00:00:00.000Z"}}
        name, version = url.removeprefix("https://crates.io/api/v1/crates/").split("/")
        return {"version": {"crate": name, "num": version, "created_at": dates[f"{name}/{version}"]}}

    new = {("crates.io", *key.split("/")): ["Cargo.lock"] for key in dates}
    new[("npm", "@s/b", "1.0.0")] = ["package-lock.json"]
    old = {("crates.io", name, "1.0.0") for name in ("young", "fix", "past-fix")}
    lines, refused = check(new, old, now, get)
    assert [name for _, name, _ in refused] == ["almost", "past-fix", "young", "@s/b"], refused
    assert "young 1.0.1: published 2026-12-31 02:15 UTC, may go in from 2027-01-07 02:15 UTC (Cargo.lock)" in lines
    assert any(line.startswith("fix 1.0.1") and line.endswith("the fix for RUSTSEC-2026-0001") for line in lines)
    # An advisory about a version we did not have, a withdrawn one, and one from
    # a source nobody reviews let nothing through.
    fix = ("crates.io", "fix", "1.0.1")
    assert fixes(fix, old, get) == "RUSTSEC-2026-0001"
    assert fixes(fix, {("crates.io", "fix", "0.9.0"), ("npm", "fix", "1.0.0")}, get) is None
    for change in ({"withdrawn": "2026-12-31T00:00:00Z"}, {"id": "MAL-2026-1"}):
        assert fixes(fix, old, lambda *_, change=change: {"vulns": [advisory | change]}) is None
    # No date, or an answer about something else, is not a pass.
    assert refuses(published, fix, lambda url: {"version": {}})
    assert refuses(published, fix, lambda url: {"version": {"crate": "fix", "num": "9.9.9", "created_at": "2020-01-01T00:00:00Z"}})

    label = {"EVENT_ACTION": "labeled", "EVENT_LABEL": LABEL, "SENDER_TYPE": "User"}
    assert label_counts(label)
    for change in ({"EVENT_ACTION": "synchronize"}, {"EVENT_LABEL": "rust"}, {"SENDER_TYPE": "Bot"}):
        assert not label_counts(label | change)
    print("check-lockfile-age self-test passed")
    return 0


if __name__ == "__main__":
    if sys.argv[1:] == ["--self-test"]:
        sys.exit(self_test())
    try:
        sys.exit(main())
    except Unchecked as e:
        print(f"::error title=The versions could not be checked::{e}")
        sys.exit(1)
