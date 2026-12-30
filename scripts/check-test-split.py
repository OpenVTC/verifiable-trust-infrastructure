#!/usr/bin/env python3
"""Check that ci.yml's split test jobs still run every workspace test once.

`Test (workspace)` is two jobs that build the SAME package selection and differ
only in which kind of target they test:

- `test-unit`: `--lib`, every library's unit tests;
- `test-integration`: `--bins --test '*'`, every binary's and integration
  test's, plus the doctests.

Splitting by target kind, not by crate, is deliberate. Cargo unifies features
over the packages a command selects, so testing a subset of the crates tests
some of them with fewer features, and tests behind those features stop
existing without a word (`-p vta-sdk` runs fewer than half of its tests). With
one selection, both jobs build the units the single job built, and a new crate
is in both with no edit.

What that leaves to check, and this script does, reading the commands out of
ci.yml rather than a second list of them:

1. Both jobs, their doctests and `Test (VTC)` agree on the packages: what the
   first two exclude is exactly what the last one names.
2. No example or bench is marked `test = true`. `cargo test` would run its
   tests; neither half selects it.
3. A crate only `test-unit` excludes has no unit tests to miss. Those are the
   generated `vti-specs-*` crates: compiling them a second time as test
   binaries added about 7 minutes, for no test at all. Their `src/` and, with
   `--build-dir`, the code their build scripts generated are searched for test
   attributes.

    check-test-split.py [--build-dir target/debug/build]
    check-test-split.py --self-test
"""

from __future__ import annotations

import json
import re
import subprocess
import sys
from pathlib import Path

WORKFLOW = Path(".github/workflows/ci.yml")

# `#[test]`, `#[tokio::test(..)]`, `#[rstest]`, `#[cfg(test)]`, `proptest! {`.
# Deliberately loose: a false alarm costs a look, a miss costs a test.
TEST_CODE = re.compile(
    r"#\s*!?\s*\[\s*(?:[\w:\s]*::\s*)?(?:test|rstest|test_case|quickcheck|wasm_bindgen_test)\b"
    r"|\bcfg(?:_attr)?\s*\([^\]]*\btest\b"
    r"|\b(?:proptest|quickcheck)!"
)


def job_commands(workflow: str, job: str) -> list[str]:
    """The `cargo` commands of one job, comments dropped and `\\` joined."""
    block = re.search(rf"^  {re.escape(job)}:\n((?:(?:    .*|\s*)\n)*)", workflow, re.M)
    if not block:
        return []
    lines = [l for l in block.group(1).splitlines() if not l.lstrip().startswith("#")]
    text = re.sub(r"\\\n\s*", " ", "\n".join(lines))
    return [
        m.group(0)
        for m in re.finditer(r"\bcargo (?:nextest run|test)\b.*", text)
        if "--no-run" not in m.group(0) and "--run-ignored" not in m.group(0)
    ]


def names(command: str, flag: str) -> set[str]:
    return set(re.findall(rf"(?:^|\s){flag}[ =]([\w-]+)", command))


def check_commands(workflow: str) -> tuple[list[str], set[str], set[str]]:
    """Problems, the packages `Test (VTC)` owns, and the untested crates."""
    problems: list[str] = []

    def one(job: str, *wanted: str) -> str:
        hits = [c for c in job_commands(workflow, job) if all(w in c for w in wanted)]
        if len(hits) != 1:
            problems.append(f"{job}: expected one `cargo {' '.join(wanted)}`, found {len(hits)}")
            return ""
        return hits[0]

    unit = one("test-unit", "nextest run", "--workspace", " --lib")
    integration = one("test-integration", "nextest run", "--workspace", " --bins", " --test '*'")
    doc = one("test-integration", "test ", "--workspace", " --doc")
    vtc = one("test-vtc", "nextest run", " -p ")
    vtc_doc = one("test-vtc", "test ", " -p ", " --doc")
    if problems:
        return problems, set(), set()

    # A filter, a feature flag or `-p` on one half changes what it tests.
    for job, command, kinds in (
        ("test-unit", unit, " --lib"),
        ("test-integration", integration, " --bins --test '*'"),
        ("test-integration (doctests)", doc, " --doc"),
    ):
        rest = re.sub(r" --exclude[ =][\w-]+", "", command).replace(kinds, "", 1)
        rest = re.sub(r"^cargo (nextest run --profile ci|test) --workspace", "", rest)
        if rest.strip() != "--no-fail-fast":
            problems.append(f"{job}: unexpected arguments in `{command}`")

    owned = names(vtc, "-p")
    if names(vtc_doc, "-p") != owned:
        problems.append("test-vtc: the doctests name other packages than the tests")
    for label, command in (("tests", integration), ("doctests", doc)):
        if names(command, "--exclude") != owned:
            problems.append(
                f"test-integration: the {label} exclude {sorted(names(command, '--exclude'))},"
                f" but Test (VTC) runs {sorted(owned)}"
            )
    skipped = names(unit, "--exclude")
    if not owned <= skipped:
        problems.append(f"test-unit: does not exclude {sorted(owned - skipped)}")
    return problems, owned, skipped - owned


def check_packages(packages: list[dict], owned: set[str], untested: set[str]) -> list[str]:
    problems = []
    known = {p["name"] for p in packages}
    for name in sorted((owned | untested) - known):
        problems.append(f"{name}: named in ci.yml, not a workspace member")
    for p in packages:
        if p["name"] in owned:
            continue
        for t in p["targets"]:
            if t["test"] and {"example", "bench"} & set(t["kind"]):
                problems.append(
                    f"{p['name']}: {t['kind'][0]} `{t['name']}` has `test = true`, and no CI job"
                    " runs its tests"
                )
    return problems


def check_untested(name: str, files: list[tuple[str, str]]) -> list[str]:
    return [
        f"{name}: {path} looks like it has tests, and test-unit excludes this crate"
        for path, text in files
        if TEST_CODE.search(text)
    ]


def generated_files(build_dir: Path, name: str) -> list[Path]:
    """Rust files a crate's build script wrote, in either layout cargo uses."""
    found = [*build_dir.glob(f"{name}-*/out/**/*.rs"), *build_dir.glob(f"{name}/*/out/**/*.rs")]
    # `vti-specs-*` as a prefix must not let one crate stand in for another.
    return [f for f in found if re.fullmatch(rf"{re.escape(name)}(-[0-9a-f]+)?",
                                             f.relative_to(build_dir).parts[0])]


def main(argv: list[str]) -> int:
    if argv[1:] == ["--self-test"]:
        return self_test()
    build_dir = None
    if len(argv) == 3 and argv[1] == "--build-dir":
        build_dir = Path(argv[2])
    elif len(argv) != 1:
        print(__doc__, file=sys.stderr)
        return 2

    problems, owned, untested = check_commands(WORKFLOW.read_text())
    if not problems:
        metadata = json.loads(
            subprocess.run(
                ["cargo", "metadata", "--no-deps", "--format-version", "1"],
                check=True, capture_output=True, text=True,
            ).stdout
        )
        packages = metadata["packages"]
        problems += check_packages(packages, owned, untested)
        for p in packages:
            if p["name"] not in untested:
                continue
            files = sorted((Path(p["manifest_path"]).parent / "src").rglob("*.rs"))
            if build_dir is not None:
                generated = generated_files(build_dir, p["name"])
                if not generated:
                    problems.append(f"{p['name']}: no generated code under {build_dir}")
                files += generated
            problems += check_untested(p["name"], [(str(f), f.read_text()) for f in files])

    for problem in problems:
        print(f"::error::{problem}")
    if problems:
        return 1
    print(f"test split: Test (VTC) runs {sorted(owned)}; the rest is in both halves,")
    print(f"except these, which have no unit tests: {sorted(untested)}")
    return 0


FIXTURE = """\
jobs:
  test-unit:
    steps:
      # cargo nextest run --workspace --lib in a comment is not a command
      - run: >
          true
      - run: |
          cargo nextest run --profile ci --workspace --exclude vtc-a --exclude vtc-b \\
            --exclude specs-x --lib --no-fail-fast

  test-integration:
    steps:
      - run: cargo nextest run --profile ci --workspace --exclude vtc-a --exclude vtc-b --bins --test '*' --no-fail-fast
      - run: cargo test --workspace --exclude vtc-a --exclude vtc-b --doc --no-fail-fast
      - run: cargo nextest run --profile ci --workspace --exclude vtc-a --run-ignored only

  test-vtc:
    steps:
      - run: cargo nextest run --profile ci -p vtc-a -p vtc-b --no-fail-fast
      - run: cargo test -p vtc-a -p vtc-b --doc --no-fail-fast
      - run: cargo test -p vtc-a -p vtc-b --no-run
"""


def self_test() -> int:
    def problems_after(old: str, new: str) -> bool:
        assert old in FIXTURE, old
        return bool(check_commands(FIXTURE.replace(old, new, 1))[0])

    def package(name: str, kind: str, test: bool) -> dict:
        return {"name": name, "targets": [{"name": "t", "kind": [kind], "test": test}]}

    checks = [
        ("the split as written passes", check_commands(FIXTURE) == ([], {"vtc-a", "vtc-b"}, {"specs-x"})),
        ("a crate only one half excludes is caught", problems_after("--exclude vtc-b --bins", "--exclude vtc-b --exclude c --bins")),
        ("a VTC package no longer excluded is caught", problems_after("--exclude vtc-a --exclude vtc-b --bins", "--exclude vtc-a --bins")),
        ("a VTC package no longer tested is caught", problems_after("-p vtc-a -p vtc-b --no-fail-fast", "-p vtc-a --no-fail-fast")),
        ("doctests with another selection are caught", problems_after("--exclude vtc-b --doc", "--doc")),
        ("a filter on one half is caught", problems_after("--lib --no-fail-fast", "--lib --no-fail-fast -E 'test(x)'")),
        ("a feature flag on one half is caught", problems_after("--test '*'", "--test '*' --features f")),
        ("a narrower test glob is caught", problems_after("--test '*'", "--test it")),
        ("a missing half is caught", problems_after("  test-unit:", "  test-other:")),
        ("a tested example is caught", bool(check_packages([package("c", "example", True)], set(), set()))),
        ("an untested example is fine", not check_packages([package("c", "example", False)], set(), set())),
        ("an excluded crate that does not exist is caught", bool(check_packages([], set(), {"gone"}))),
    ]
    for text in ("#[test]", "#[tokio::test(flavor = \"x\")]", "#[cfg(test)]\nmod t {}", "#![cfg(test)]",
                 "#[rstest]", "#[cfg(all(test, unix))]", "proptest! {"):
        checks.append((f"`{text}` counts as a test", bool(check_untested("c", [("f", text)]))))
    for text in ("/// the latest test vector", "#[serde(rename = \"test\")]", "pub fn test() {}", "#[derive(Debug)]"):
        checks.append((f"`{text}` is not a test", not check_untested("c", [("f", text)])))

    failed = [name for name, ok in checks if not ok]
    for name in failed:
        print(f"FAIL: {name}", file=sys.stderr)
    if failed:
        return 1
    print("check-test-split.py: all self-tests pass")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
