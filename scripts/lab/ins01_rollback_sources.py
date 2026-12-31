#!/usr/bin/env python3
"""Derive the two INS-01 test sources from the reviewed ci.4 Git object.

This never checks out a file, signs a release or changes the running helper.
The generated commits are lab inputs. Never merge them or publish their builds.
"""

import argparse
import hashlib
import json
import os
from pathlib import Path
import subprocess
import tempfile


BASE = "40f7d005940b4f5af11bda1d2874cc4837237303"
FLEET = "internal/hostruntime/fleet.go"
LANE = "internal/hostruntime/qualification_lane.go"
PROFILE = "internal/hostruntime/workspace_profile.go"
SERVER = "internal/localhelper/server.go"
DECLARATION = "scripts/ci/testdata/compat-r{}.json"
PINS = {
    FLEET: "343b6c38b1bc56607aa920ff406c9b4a4a45b8e4",
    LANE: "ff49a7b6c9839df1984b2f043837de0af4ab36eb",
    PROFILE: "49b4411f98c03f0d4b17aedbbb1470b148c706c1",
    SERVER: "935d764a05be9ed649f7991f4e79cfe909d70dd4",
    DECLARATION.format(4): "eb230091c538dbfbbf4961c1987cd55127b1522a",
}
# Each test release has its own source, binary and signed compatibility record.
EXPECTED = {
    5: ("b4fbb7dfc42a57e62e19ddda2b079f541268eda6", "77584f4906fc1dbfe9c9e1eeee1e6cd01f98adf7"),
    6: ("6cc0120fa7c09b41092300d9858bb5690bf02aec", "a7a317deaa4f16678542f3f1f9b9594decbfbb0c"),
}


def replace_once(data, old, new):
    if data.count(old) != 1:
        raise ValueError("unexpected source for the installed helper")
    return data.replace(old, new)


def prepared_sources(files):
    """Retain all existing path, permission, binding, lock and sync checks."""
    changes = {}
    for path, directory, failure in (
        (FLEET, "dir", "nil"),
        (LANE, "lane.Workspace", "lane"),
    ):
        mkdir = (
            f"\tif e := os.Mkdir({directory}, 0700); e != nil && !os.IsExist(e) {{\n"
            f"\t\treturn {failure}, e\n\t}}\n"
        )
        changes[path] = replace_once(files[path], mkdir, "")
    # An explicit profile must have its existing binding. A legacy profile
    # without a binding remains valid. Never claim an empty directory.
    changes[PROFILE] = replace_once(
        files[PROFILE],
        "\treturn writeExclusiveAt(lock, \"runtime-base-profile.json\", workspaceProfileBinding{1, profileHash(p)})",
        "\treturn ErrRecoveryRequired",
    )
    return changes


def failed_generation(server):
    # The helper remains available for independent PID and cgroup inspection.
    # Fail the real probe, never the verifier or the service supervisor.
    return replace_once(
        server,
        "return hostruntime.ObserveGenerationWithPolicy(resourceContext(ctx, c), qualificationProfile, policy)",
        "return hostruntime.GenerationObservation{}, hostruntime.ErrRecoveryRequired",
    )


def declaration(previous, step):
    if step not in EXPECTED:
        raise ValueError("unknown fixture")
    doc = json.loads(previous)
    if (doc["release"] != "v0.0.0-ci.4" or doc["helper_start_writes_state"] is not True
            or doc["node_rollback_floor"] != "v0.0.0-ci.3"):
        raise ValueError("unexpected release baseline")
    doc.update(release=f"v0.0.0-ci.{step}", node_rollback_floor=f"v0.0.0-ci.{step - 1}",
               helper_start_writes_state=False)
    return json.dumps(doc, separators=(",", ":")) + "\n"


def generate(create):
    with tempfile.TemporaryDirectory(prefix="ins01-index-") as directory:
        env = dict(os.environ, GIT_INDEX_FILE=str(Path(directory) / "index"),
                   GIT_NO_REPLACE_OBJECTS="1", GIT_NO_LAZY_FETCH="1")

        def git(*args, data=b""):
            return subprocess.run(["git", *args], env=env, input=data, check=True,
                                  stdout=subprocess.PIPE).stdout.decode("utf-8")

        files = {}
        for name, blob in PINS.items():
            if git("rev-parse", f"{BASE}:{name}").strip() != blob:
                raise ValueError("changed ci.4 input")
            files[name] = git("cat-file", "blob", blob)
        previous = files[DECLARATION.format(4)]
        changes = {5: prepared_sources(files), 6: {SERVER: failed_generation(files[SERVER])}}
        refs = []
        output = []
        parent = BASE
        git("read-tree", BASE)
        for step in (5, 6):
            name = DECLARATION.format(step)
            compat = declaration(previous, step)
            changes[step][name] = compat
            for path, content in changes[step].items():
                blob = git("hash-object", "-w", "--stdin", data=content.encode()).strip()
                git("update-index", "--add", "--cacheinfo", f"100644,{blob},{path}")
            tree = git("write-tree").strip()
            who = f"Shapebox test fixture <fixture@example.invalid> {1798653748 + step} +0000"
            message = ("Require initialized helper state" if step == 5 else
                       "Refuse generation while the helper remains live")
            commit = (f"tree {tree}\nparent {parent}\nauthor {who}\ncommitter {who}\n\n"
                      f"INS-01 isolated fixture ci.{step} - {message}\n")
            head = git("hash-object", "-t", "commit", "-w", "--stdin", data=commit.encode()).strip()
            if (tree, head) != EXPECTED[step]:
                raise ValueError("unexpected test source identity")
            branch = f"codex/ins01-fixture-ci-{step}"
            refs.append(f"create refs/heads/{branch} {head}\n")
            output.append(dict(branch=branch, source=head, tree=tree, declaration=name,
                               sha256=hashlib.sha256(compat.encode()).hexdigest()))
            parent = head
        if create:
            git("update-ref", "--stdin", data="".join(refs).encode())
        return output


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--create", action="store_true",
                        help="also create both fixture refs in one transaction, refusing existing refs")
    print(json.dumps(generate(parser.parse_args().create), indent=2))
