#!/usr/bin/env python3
"""Was the commit being published already verify-built on its Release PR?

    python3 scripts/release-verified-on-pr.py

Run by publish.yml's `release-plz-verified` job on a push to main. Writes
`skip=true` (and `crates=`, the crates still pending) to $GITHUB_OUTPUT only
when the push is a Release PR's merge whose exact tree ci.yml's
`release verify (no credentials)` job already packaged and verify-built; then
the 75-108 minute cold `Release-plz verify` is not run again. Writes
`skip=false` on everything else, and on any error: this script never fails the
job, and an answer it is not sure of is always "verify again".

Every condition, all required (fail closed):

1. The pushed commit ($GITHUB_SHA) is the merge commit of exactly one merged
   pull request (`GET /repos/{repo}/commits/{sha}/pulls`, `merge_commit_sha`
   equal to it) into `main`, whose head branch is `release-plz-*` in this
   repository (not a fork).
2. The tree of the pushed commit equals the tree of that PR's head commit. A
   squash, merge or rebase of an up-to-date Release PR leaves the tree as it
   was; if main moved under it, the trees differ and the verify runs.
3. The newest check run named $CHECK_NAME on the head commit
   (`GET /repos/{repo}/commits/{head}/check-runs`) was created by the GitHub
   Actions app (`app.slug == github-actions`), is completed and succeeded, and
   completed less than MAX_AGE ago (the verify resolves third-party crates
   from crates.io, which moves).
4. That check run is an Actions job (`GET /repos/{repo}/actions/jobs/{id}`) of
   the same name, head commit and branch, whose workflow run
   (`GET /repos/{repo}/actions/runs/{run_id}`) is $WORKFLOW_PATH, triggered by
   `pull_request`, for the same head commit and branch, in this repository.
5. `scripts/release-verify.py pending` answers (the crates.io index readable).

Who opened the PR is not a condition: the skip rests on the tree having been
verified by this repository's own workflow, and the job in ci.yml checks that
the commit it verified (a pull_request run checks out the PR's merge with its
base) has exactly the head's tree, so the job definition it ran is the one in
the tree published here too.

Env: GH_TOKEN (read-only Actions token), GITHUB_REPOSITORY, GITHUB_SHA,
GITHUB_API_URL, CHECK_NAME, WORKFLOW_PATH, GITHUB_OUTPUT.
"""

import json
import os
import subprocess
import sys
import urllib.error
import urllib.parse
import urllib.request

from datetime import datetime, timedelta, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
MAX_AGE = timedelta(hours=24)


class Doubt(Exception):
    """A reason to run the verify after all."""


def output(**kv):
    lines = "".join(f"{k}={v}\n" for k, v in kv.items())
    path = os.environ.get("GITHUB_OUTPUT")
    if path:
        with open(path, "a") as f:
            f.write(lines)
    print(lines, end="")


def env(name):
    v = os.environ.get(name, "")
    if not v:
        raise Doubt(f"{name} is not set")
    return v


def api(path):
    base = os.environ.get("GITHUB_API_URL", "https://api.github.com")
    req = urllib.request.Request(
        f"{base}{path}",
        headers={
            "Accept": "application/vnd.github+json",
            "Authorization": f"Bearer {env('GH_TOKEN')}",
            "X-GitHub-Api-Version": "2022-11-28",
            "User-Agent": "vti-release-verified-on-pr (CI)",
        },
    )
    try:
        with urllib.request.urlopen(req, timeout=30) as resp:
            return json.loads(resp.read().decode())
    except (urllib.error.URLError, TimeoutError, ValueError) as e:
        raise Doubt(f"GET {path}: {e}") from e


def parse_time(s):
    if not s:
        raise Doubt("a check run with no completion time")
    return datetime.fromisoformat(s.replace("Z", "+00:00"))


def local_tree(sha):
    r = subprocess.run(
        ["git", "rev-parse", f"{sha}^{{tree}}"],
        cwd=ROOT, capture_output=True, text=True,
    )
    if r.returncode != 0:
        raise Doubt(f"git rev-parse {sha}^{{tree}}: {r.stderr.strip()}")
    return r.stdout.strip()


def decide():
    repo = env("GITHUB_REPOSITORY")
    sha = env("GITHUB_SHA")
    check_name = env("CHECK_NAME")
    workflow_path = env("WORKFLOW_PATH")

    # 1. The Release PR this push merged.
    prs = [
        p for p in api(f"/repos/{repo}/commits/{sha}/pulls")
        if p.get("merged_at") and p.get("merge_commit_sha") == sha
    ]
    if len(prs) != 1:
        raise Doubt(f"{len(prs)} merged pull requests have {sha} as their merge commit")
    pr = prs[0]
    num = pr.get("number")
    head = pr.get("head") or {}
    head_sha, head_ref = head.get("sha", ""), head.get("ref", "")
    if (pr.get("base") or {}).get("ref") != "main":
        raise Doubt(f"#{num} was not merged into main")
    if not head_ref.startswith("release-plz-"):
        raise Doubt(f"#{num} is not a Release PR (head branch {head_ref!r})")
    if ((head.get("repo") or {}).get("full_name")) != repo:
        raise Doubt(f"#{num}'s head is not in {repo}")
    if len(head_sha) != 40:
        raise Doubt(f"#{num} has no head commit")
    print(f"#{num} ({head_ref}) at {head_sha} merged as {sha}")

    # 2. The same tree.
    pushed_tree = local_tree(sha)
    head_tree = (api(f"/repos/{repo}/git/commits/{head_sha}").get("tree") or {}).get("sha")
    if pushed_tree != head_tree:
        raise Doubt(f"tree {pushed_tree} is not the Release PR head's tree {head_tree} (main moved under it)")
    print(f"same tree: {pushed_tree}")

    # 3. The newest such check run on the head, by GitHub Actions, green, recent.
    q = urllib.parse.urlencode({"check_name": check_name, "filter": "all", "per_page": 100})
    runs = [
        c for c in api(f"/repos/{repo}/commits/{head_sha}/check-runs?{q}").get("check_runs", [])
        if c.get("name") == check_name and c.get("head_sha") == head_sha
    ]
    if not runs:
        raise Doubt(f"no {check_name!r} check run on {head_sha}")
    newest = max(runs, key=lambda c: (c.get("started_at") or "", c.get("id") or 0))
    if (newest.get("app") or {}).get("slug") != "github-actions":
        raise Doubt(f"the newest {check_name!r} check run was not made by GitHub Actions")
    if newest.get("status") != "completed" or newest.get("conclusion") != "success":
        raise Doubt(f"the newest {check_name!r} check run is {newest.get('status')}/{newest.get('conclusion')}")
    age = datetime.now(timezone.utc) - parse_time(newest.get("completed_at"))
    if age > MAX_AGE:
        raise Doubt(f"the {check_name!r} check run completed {age} ago (limit {MAX_AGE})")

    # 4. An Actions job of the expected workflow, on a pull_request run of this head.
    job = api(f"/repos/{repo}/actions/jobs/{newest['id']}")
    if job.get("name") != check_name or job.get("head_sha") != head_sha \
            or job.get("conclusion") != "success" or job.get("head_branch") != head_ref:
        raise Doubt(f"check run {newest['id']} is not a successful {check_name!r} job on {head_ref}@{head_sha}")
    run = api(f"/repos/{repo}/actions/runs/{job.get('run_id')}")
    want = {
        "path": workflow_path,
        "event": "pull_request",
        "head_sha": head_sha,
        "head_branch": head_ref,
    }
    for k, v in want.items():
        if run.get(k) != v:
            raise Doubt(f"run {job.get('run_id')}: {k} is {run.get(k)!r}, not {v!r}")
    for k in ("repository", "head_repository"):
        if (run.get(k) or {}).get("full_name") != repo:
            raise Doubt(f"run {job.get('run_id')}: {k} is not {repo}")
    print(f"verified by {newest.get('details_url') or newest['id']}, {age} ago")

    # 5. What is still pending; a subset of what that verify built.
    r = subprocess.run(
        [sys.executable, str(ROOT / "scripts/release-verify.py"), "pending"],
        cwd=ROOT, capture_output=True, text=True, env={k: v for k, v in os.environ.items() if k != "GITHUB_OUTPUT"},
    )
    lines = [l for l in r.stdout.splitlines() if l.startswith("crates=")]
    if r.returncode != 0 or len(lines) != 1:
        raise Doubt(f"release-verify.py pending failed: {r.stderr.strip() or r.stdout.strip()}")
    return lines[0][len("crates="):]


def main():
    try:
        crates = decide()
    except Doubt as e:
        print(f"::notice::verifying again: {e}")
        output(skip="false", crates="")
        return 0
    except Exception as e:  # noqa: BLE001 — any surprise means verify again
        print(f"::warning::verifying again after an unexpected error: {type(e).__name__}: {e}")
        output(skip="false", crates="")
        return 0
    print(f"::notice::this tree was verified on its Release PR; skipping the verify build ({crates or 'no crates'})")
    output(skip="true", crates=crates)
    return 0


if __name__ == "__main__":
    sys.exit(main())
