#!/usr/bin/env python3
"""Prepare the next release of a named release branch: rc, GA or patch.

release-plz cannot do this part. Its Release PR compares each crate with the
NEWEST version on crates.io, which for a release branch is main's newer line —
so it would derive a version from code the branch does not contain. (Its
publish step is fine: that checks the exact `name@version`, so the same
`publish.yml` job publishes from `release/**` as from main.)

A release branch only ever publishes patch versions, so the rule is simple
enough to own:

  * a published crate whose directory — or the root Cargo.toml it inherits
    from — changed since its last tag (`<crate>-v<version>`) gets the next
    patch version;
  * that patch must not break the API — `cargo semver-checks --release-type
    patch` against the published version, refused on any major-level failure (a
    breaking change belongs on main, not in a point release). Minor-level
    failures — an addition or a new `#[deprecated]` that a point release
    carrying a feature brings — are allowed and listed in the PR body
    (RELEASES.md: a point release may carry features, never a breaking change);
  * its CHANGELOG gains an entry from the commits that touched it (git-cliff,
    same `cliff.toml` as main);
  * `RELEASE` moves on, in the project's tag convention (the tags Aspen to
    Eucalyptus were cut with): VTI-Fig-RC-0 -> VTI-Fig-RC-1 (rc),
    VTI-Fig-RC-N -> VTI-Fig (ga), VTI-Fig -> VTI-Fig-R1 -> VTI-Fig-R2 (patch).

Unpublished crates (vta-enclave, vti-witness …) keep their versions: what
identifies them in a named release is the release tag.

Run on a checkout of `release/<name>`; `.github/workflows/release-branch.yml`
runs it and opens the PR. Merging that PR publishes the bumped crates and tags
the release (`publish.yml`). Needs cargo-semver-checks and git-cliff.

    python3 scripts/prepare-release-branch.py --kind patch [--pr-body out.md]
"""

import argparse
import json
import pathlib
import re
import subprocess
import sys
import tomllib

ROOT = pathlib.Path(__file__).resolve().parent.parent
REPO_URL = "https://github.com/OpenVTC/verifiable-trust-infrastructure"
# VTI-<Name>, VTI-<Name>-RC-<n>, VTI-<Name>-R<n>: the convention of every
# release tag before this tooling existed (VTI-Dogwood-RC-1, VTI-Dogwood-R1).
RELEASE_RE = re.compile(r"^VTI-([A-Z][a-z]+)(?:-RC-(\d+)|-R(\d+))?$")
# cargo-semver-checks' summary of a failed check, e.g. "semver requires new
# minor version: 0 major and 1 minor checks failed".
SEMVER_SUMMARY_RE = re.compile(r"(\d+) major and (\d+) minor checks? failed")


def run(*cmd, check=True):
    return subprocess.run(cmd, capture_output=True, text=True, cwd=ROOT, check=check)


def next_release(current, kind):
    m = RELEASE_RE.match(current)
    if not m:
        sys.exit(f"RELEASE holds {current!r}, which is not VTI-<Name>[-RC-<n>|-R<n>]")
    name, rc, n = m.group(1), m.group(2), m.group(3)
    if kind == "rc":
        if rc is None:
            sys.exit(f"{current} is already generally available; the next one is a patch")
        return f"VTI-{name}-RC-{int(rc) + 1}"
    if kind == "ga":
        if rc is None:
            sys.exit(f"{current} is already generally available")
        return f"VTI-{name}"
    if rc is not None:
        sys.exit(f"{current} is a release candidate; ship it with --kind ga first")
    return f"VTI-{name}-R{int(n or 0) + 1}"


def next_patch(v):
    major, minor, patch = (int(x) for x in v.split("-")[0].split("."))
    return f"{major}.{minor}.{patch + 1}"


def semver_verdict(output):
    """(breaking, minor_lints) for a failed `cargo semver-checks` run.

    Breaking unless the summary says no major-level check failed: a run that
    failed without a summary (a build error) is refused, never waved through.
    """
    m = SEMVER_SUMMARY_RE.search(output)
    if not m or int(m.group(1)):
        return True, []
    return False, sorted(set(re.findall(r"--- failure (\w+):", output)))


def changed_since_tag(name, version, crate_dir):
    tag = f"{name}-v{version}"
    if run("git", "rev-parse", "-q", "--verify", f"refs/tags/{tag}", check=False).returncode:
        sys.exit(
            f"{name} {version} has no tag {tag}. Every published version is tagged by the "
            f"release job; fetch tags (`git fetch --tags`) or check the release that published it."
        )
    # The root manifest too: `[workspace.dependencies]` is inherited into every
    # crate's published manifest, so a backported floor (a CVE fix) changes them all.
    diff = run("git", "diff", "--quiet", tag, "HEAD", "--", crate_dir, "Cargo.toml", check=False)
    return tag if diff.returncode else None


def set_version(manifest, old, new):
    text = manifest.read_text()
    text2, n = re.subn(rf'^version = "{re.escape(old)}"', f'version = "{new}"', text, count=1, flags=re.M)
    if n != 1:
        sys.exit(f"could not find version = \"{old}\" in {manifest}")
    manifest.write_text(text2)


def render_changelog(name, crate_dir, tag, old, new):
    """The new CHANGELOG.md text, or None if the crate has none.

    cliff.toml's body names `release_link`, which release-plz supplies when it
    renders and plain git-cliff does not, and derives the heading from the tag —
    `<crate>-v<version>` here, not release-plz's bare version. So render the same
    template with both filled in.
    """
    log = ROOT / crate_dir / "CHANGELOG.md"
    if not log.exists():
        return None
    link = f"{REPO_URL}/compare/{name}-v{old}...{name}-v{new}"
    body = tomllib.loads((ROOT / "cliff.toml").read_text())["changelog"]["body"]
    entry = run(
        "git", "cliff",
        "--config", "cliff.toml",
        "--body", body.replace("{{ release_link }}", link).replace(
            '{{ version | trim_start_matches(pat="v") }}', new
        ),
        "--include-path", f"{crate_dir}/**",
        "--tag", f"{name}-v{new}",
        "--strip", "header",
        f"{tag}..HEAD",
    ).stdout.strip()
    text = log.read_text()
    at = text.find("\n## ")
    at = len(text) if at < 0 else at + 1
    return log, text[:at] + entry + "\n\n\n" + text[at:]


def pr_body(target, bumps, minor):
    """The Release PR's description."""
    branch = "release/" + RELEASE_RE.match(target).group(1).lower()
    lines = [f"Prepares **{target}** on `{branch}`.", ""]
    if bumps:
        lines += ["Crates this publishes (no breaking change, checked):", ""]
        lines += [f"- `{n}` {o} → {nv}" for n, o, nv, *_ in bumps]
    else:
        lines += ["No published crate changed; this release ships deployables only."]
    if minor:
        lines += [
            "",
            "Minor-level semver changes these patches carry (additions or deprecations,",
            "allowed in a point release — RELEASES.md):",
            "",
        ]
        lines += [f"- `{n}`: {', '.join(f'`{l}`' for l in lints)}" for n, lints in minor]
    lines += [
        "",
        "Merging publishes the crates above and tags the release (`publish.yml`).",
        "Generated by `scripts/prepare-release-branch.py` — see RELEASES.md.",
    ]
    return "\n".join(lines) + "\n"


def self_test():
    unchanged = "No published crate changed"
    bumps = [("vta-sdk", "0.1.0", "0.1.1", None)]
    for changed, minor in [([], []), (bumps, []), (bumps, [("vta-sdk", ["enum_variant_added"])])]:
        body = pr_body("VTI-Fig-R1", changed, minor)
        assert (unchanged in body) == (not changed), body
        assert ("- `vta-sdk` 0.1.0 → 0.1.1" in body) == bool(changed), body
        assert ("`enum_variant_added`" in body) == bool(minor), body
    print("prepare-release-branch self-test passed")
    return 0


def main():
    if sys.argv[1:] == ["--self-test"]:
        return self_test()
    ap = argparse.ArgumentParser()
    ap.add_argument("--kind", choices=["rc", "ga", "patch"], required=True)
    ap.add_argument("--pr-body", help="write a PR description here")
    args = ap.parse_args()

    marker = ROOT / "RELEASE"
    if not marker.exists():
        sys.exit("no RELEASE file: this is not a release branch (scripts/cut-release.py makes one)")
    current = marker.read_text().strip()
    target = next_release(current, args.kind)

    meta = json.loads(run("cargo", "metadata", "--no-deps", "--format-version", "1").stdout)
    bumps = []
    for pkg in sorted(meta["packages"], key=lambda p: p["name"]):
        if pkg.get("publish") is not None:
            continue  # publish = false
        name, old = pkg["name"], pkg["version"]
        manifest = pathlib.Path(pkg["manifest_path"])
        crate_dir = manifest.parent.relative_to(ROOT).as_posix()
        tag = changed_since_tag(name, old, crate_dir)
        if tag:
            # A binary-only crate (cnm-cli, pnm-cli) has no API for semver-checks
            # to compare, and it refuses to run on one ("no library targets").
            has_api = any(
                kind in ("lib", "rlib", "proc-macro")
                for t in pkg["targets"]
                for kind in t["kind"]
            )
            bumps.append((name, old, next_patch(old), manifest, crate_dir, tag, has_api))

    # Check every candidate before touching anything, so a refusal leaves the
    # tree as it was.
    refused, minor = [], []
    for name, old, new, *_, has_api in bumps:
        if not has_api:
            print(f"{name}: {old} -> {new} (patch; binary only, no API to semver-check)")
            continue
        print(f"semver-checks {name}: {old} -> {new} (patch)")
        check = run(
            "cargo", "semver-checks", "-p", name,
            "--baseline-version", old, "--release-type", "patch",
            check=False,
        )
        if check.returncode:
            output = check.stdout + check.stderr
            breaking, lints = semver_verdict(output)
            if breaking:
                refused.append(f"{name}: {check.stdout[-2000:]}{check.stderr[-2000:]}")
            else:
                print(f"  {name}: minor-level only ({', '.join(lints)}): allowed")
                minor.append((name, lints))
    if refused:
        print("A point release cannot carry a breaking change. Revert the backport, or", file=sys.stderr)
        print("rework it so the API stays compatible:\n", file=sys.stderr)
        for r in refused:
            print(r, file=sys.stderr)
        return 1

    # Render every changelog first: a failure here must not leave some
    # manifests bumped and others not.
    logs = [render_changelog(n, d, tag, o, nv) for n, o, nv, _, d, tag, _ in bumps]
    for (name, old, new, manifest, *_), log in zip(bumps, logs):
        set_version(manifest, old, new)
        if log:
            log[0].write_text(log[1])
        print(f"  {name}: {old} -> {new}")
    if bumps:
        run("cargo", "update", "--workspace")
    marker.write_text(target + "\n")
    print(f"RELEASE: {current} -> {target}")

    if args.pr_body:
        pathlib.Path(args.pr_body).write_text(pr_body(target, bumps, minor))
    return 0


if __name__ == "__main__":
    sys.exit(main())
