"""Checks for the isolated installed-upgrade sources. No signing material."""

import json
import unittest
from unittest.mock import patch

import ins01_rollback_sources as fixture


class TestRollbackSources(unittest.TestCase):
    def setUp(self):
        self.base = dict(
            version=2, release="v0.0.0-ci.4", cp_min_schema_version=118,
            node_rollback_floor="v0.0.0-ci.3", security_epoch=0,
            helper_start_writes_state=True, preflight_digest_version=2,
            snapshot_format="ci-fixture", transition_from=[],
        )
        self.inputs = {
            fixture.FLEET: ("\tif e := os.Mkdir(dir, 0700); e != nil && !os.IsExist(e) {\n"
                            "\t\treturn nil, e\n\t}\n\tif e := trusted(dir, true); e != nil {\n"),
            fixture.LANE: ("\tif e := os.Mkdir(lane.Workspace, 0700); e != nil && !os.IsExist(e) {\n"
                           "\t\treturn lane, e\n\t}\n\tif e := trusted(lane.Workspace, true); e != nil {\n"),
            fixture.PROFILE: ('\treturn writeExclusiveAt(lock, "runtime-base-profile.json", '
                              'workspaceProfileBinding{1, profileHash(p)})\n'),
        }

    def test_exact_floors_and_canonical_bytes(self):
        for step in (5, 6):
            expected = dict(self.base, release=f"v0.0.0-ci.{step}",
                            node_rollback_floor=f"v0.0.0-ci.{step - 1}",
                            helper_start_writes_state=False)
            raw = fixture.declaration(json.dumps(self.base), step)
            self.assertEqual(raw, json.dumps(expected, separators=(",", ":")) + "\n")
            self.assertIs(json.loads(raw)["helper_start_writes_state"], False)

    def test_wrong_predecessor_and_unknown_target(self):
        for key, value in (("release", "v0.0.0-ci.3"),
                           ("helper_start_writes_state", False),
                           ("node_rollback_floor", "v0.0.0-ci.5")):
            with self.assertRaises(ValueError):
                fixture.declaration(json.dumps(dict(self.base, **{key: value})), 5)
        with self.assertRaises(ValueError):
            fixture.declaration(json.dumps(self.base), 7)

    def test_cleanup_of_startup_writes_preserves_validation(self):
        changed = fixture.prepared_sources(self.inputs)
        self.assertEqual(set(changed), set(self.inputs))
        for name in (fixture.FLEET, fixture.LANE):
            self.assertIn("trusted(", changed[name])
            self.assertNotIn("os.Mkdir", changed[name])
        self.assertEqual(changed[fixture.PROFILE], "\treturn ErrRecoveryRequired\n")

    def test_ambiguous_edits_refused(self):
        for name in self.inputs:
            for count in (0, 2):
                inputs = dict(self.inputs)
                inputs[name] *= count
                with self.assertRaises(ValueError):
                    fixture.prepared_sources(inputs)

    def test_refusal_only_in_second_target(self):
        call = ("return hostruntime.ObserveGenerationWithPolicy("
                "resourceContext(ctx, c), qualificationProfile, policy)")
        self.assertEqual(fixture.failed_generation(call),
                         "return hostruntime.GenerationObservation{}, hostruntime.ErrRecoveryRequired")
        for changed in ("", call + call):
            with self.assertRaises(ValueError):
                fixture.failed_generation(changed)
        self.assertNotIn(fixture.SERVER, fixture.prepared_sources(self.inputs))

    def test_wrong_git_input_cannot_publish_refs(self):
        with patch.object(fixture.subprocess, "run") as git:
            git.return_value.stdout = b"wrong\n"
            with self.assertRaisesRegex(ValueError, "changed ci.4"):
                fixture.generate(True)
        self.assertEqual(git.call_count, 1)
        self.assertEqual(git.call_args.args[0][:2], ["git", "rev-parse"])


if __name__ == "__main__":
    unittest.main()
