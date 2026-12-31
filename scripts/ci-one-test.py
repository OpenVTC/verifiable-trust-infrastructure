#!/usr/bin/env python3
"""Run the tests of one crate that match a name, for test-one.yml.

    CRATE=vta-service FILTER=routes::bootstrap FEATURES=tee,rest,didcomm \\
        DEFAULT_FEATURES=false python3 scripts/ci-one-test.py
    python3 scripts/ci-one-test.py --self-test

The four values are what somebody typed when starting the workflow. They come
through the environment, each is checked here in full, and nextest gets them as
separate arguments: no shell reads them.
"""

import json
import os
import re
import subprocess
import sys

CRATE = re.compile(r"[a-z0-9][a-z0-9_-]{0,63}")
# A part of a test's path. No spaces and no leading dash, so never an option.
FILTER = re.compile(r"[A-Za-z0-9_][A-Za-z0-9_:]{0,199}")
FEATURES = re.compile(r"[a-z0-9][a-z0-9_-]{0,63}(,[a-z0-9][a-z0-9_-]{0,63}){0,31}")


def command(env, members):
    """The nextest command for `env`; ValueError where a value is not allowed.
    `members` maps each workspace crate to its features."""

    def checked(name, pattern, wanted):
        value = env.get(name, "")
        if not pattern.fullmatch(value):
            raise ValueError(f"{name} is not {wanted}: {value[:80]!r}")
        return value

    crate = checked("CRATE", CRATE, "the name of a crate")
    if crate not in members:
        raise ValueError(f"CRATE is not a crate of this workspace: {crate!r}")
    test = checked("FILTER", FILTER, "a part of a test's path (letters, digits, `_`, `:`)")
    default = checked("DEFAULT_FEATURES", re.compile("true|false"), "true or false")
    # Zero tests is an error: a mistyped name must not read as a pass.
    cmd = ["cargo", "nextest", "run", "--profile", "ci", "--locked", "--no-tests", "fail"]
    cmd += ["-p", crate]
    if default == "false":
        cmd.append("--no-default-features")
    if env.get("FEATURES"):
        features = checked("FEATURES", FEATURES, "a list of features, separated by commas")
        unknown = [f for f in features.split(",") if f not in members[crate]]
        if unknown:
            raise ValueError(f"{crate} has no feature {', '.join(unknown)}")
        cmd += ["--features", features]
    return cmd + [test]


def workspace():
    out = subprocess.run(
        ["cargo", "metadata", "--no-deps", "--locked", "--format-version", "1"],
        stdout=subprocess.PIPE, text=True, check=True,
    ).stdout
    return {p["name"]: set(p["features"]) for p in json.loads(out)["packages"]}


def self_test():
    members = {"vta-service": {"rest", "tee"}, "vti-common": set()}
    good = {"CRATE": "vta-service", "FILTER": "routes::bootstrap", "FEATURES": "",
            "DEFAULT_FEATURES": "true"}
    assert command(good, members)[-3:] == ["-p", "vta-service", "routes::bootstrap"]
    narrow = command({**good, "FEATURES": "tee,rest", "DEFAULT_FEATURES": "false"}, members)
    assert narrow[-4:] == ["--no-default-features", "--features", "tee,rest", "routes::bootstrap"]
    for change in (
        {"CRATE": ""}, {"CRATE": "serde"}, {"CRATE": "-Zhelp"}, {"CRATE": "vti-common\n"},
        {"FILTER": ""}, {"FILTER": "--ignored"}, {"FILTER": "a b"}, {"FILTER": "a;b"},
        {"FILTER": "$(id)"}, {"FILTER": "a\nb"}, {"FILTER": "a" * 201},
        {"FEATURES": "rest tee"}, {"FEATURES": "nope"}, {"FEATURES": "rest,"},
        {"FEATURES": "rest\n"}, {"DEFAULT_FEATURES": ""}, {"DEFAULT_FEATURES": "yes"},
    ):
        try:
            command({**good, **change}, members)
        except ValueError:
            continue
        raise AssertionError(f"accepted {change}")
    print("ci-one-test self-test passed")


def main():
    if sys.argv[1:] == ["--self-test"]:
        return self_test()
    if sys.argv[1:]:
        sys.exit(__doc__)
    try:
        cmd = command(os.environ, workspace())
    except ValueError as e:
        # `!r` above keeps a line break in a value from starting a line here.
        sys.exit(f"::error::{e}")
    print(" ".join(cmd), flush=True)
    sys.exit(subprocess.run(cmd).returncode)


if __name__ == "__main__":
    main()
