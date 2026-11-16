import argparse
import copy
import json
import os
from pathlib import Path
import struct
import subprocess
import tempfile
import unittest
from unittest.mock import patch

import compose_acceptance as c


class AcceptanceTests(unittest.TestCase):
    def args(self, state):
        return argparse.Namespace(state_dir=str(state), docker_context="isolated-test", port=18443,
                                  image="reviewed", postgres_image="postgres@sha256:" + "a" * 64,
                                  revision="b" * 40, destroy_on_success=False)

    def test_native_label_is_not_executable_architecture(self):
        data = bytearray(20)
        data[:6] = b"\x7fELF\x02\x01"
        struct.pack_into("<H", data, 18, 62)
        self.assertEqual(c.elf_arch(data), "amd64")
        self.assertNotEqual(c.elf_arch(data), c.native_arch("aarch64"))
        for value in (b"", b"#!shell", bytes(data[:18]), b"\x7fELF\x01\x01" + bytes(14)):
            with self.assertRaises(c.Refused):
                c.elf_arch(value)

    def test_refuses_foreign_or_ambiguous_cleanup_resources(self):
        project, file = "ac-accept-test", Path("/trusted/compose.yaml")
        labels = {"com.docker.compose.project": project, "com.docker.compose.service": "postgres",
                  "com.docker.compose.project.config_files": str(file), "com.docker.compose.oneoff": "False"}
        inv = {"containers": [{"Config": {"Labels": labels}}], "volumes": [], "networks": []}
        c.assert_owned(inv, project, file)
        for key, value in (("project", "other"), ("service", "initialize"), ("oneoff", "True"), ("project.config_files", "/other.yaml")):
            bad = copy.deepcopy(inv)
            bad["containers"][0]["Config"]["Labels"]["com.docker.compose." + key] = value
            with self.assertRaises(c.Refused):
                c.assert_owned(bad, project, file)
        bad = copy.deepcopy(inv)
        bad["containers"] *= 2
        with self.assertRaises(c.Refused):
            c.assert_owned(bad, project, file)
        for kind, key in (("volumes", "volume"), ("networks", "network")):
            bad = {"containers": [], "volumes": [], "networks": []}
            bad[kind] = [{"Name": "foreign", "Labels": {"com.docker.compose.project": project,
                          "com.docker.compose." + key: "config" if kind == "volumes" else "backend"}}]
            with self.assertRaises(c.Refused):
                c.assert_owned(bad, project, file)

    def test_existing_state_and_public_parent_refuse_before_docker(self):
        with tempfile.TemporaryDirectory() as tmp:
            parent = Path(tmp)
            with patch.object(c.Acceptance, "docker", side_effect=AssertionError("Docker must not run")):
                with self.assertRaises(c.Refused):
                    c.Acceptance(self.args(parent)).run()
                parent.chmod(0o755)
                try:
                    with self.assertRaises(c.Refused):
                        c.Acceptance(self.args(parent / "new")).run()
                finally:
                    parent.chmod(0o700)

    def test_inventory_includes_stopped_and_created_containers(self):
        with tempfile.TemporaryDirectory() as tmp:
            run = c.Acceptance(self.args(Path(tmp) / "new"))
            with patch.object(run, "docker", return_value=subprocess.CompletedProcess([], 0, b"", b"")) as call:
                run.inventory()
                self.assertIn(("container", "ls", "-a", "-q", "--filter", "label=com.docker.compose.project=" + run.project),
                              [x.args for x in call.call_args_list])

    def test_curl_secrets_are_private_files_and_ambient_config_disabled(self):
        with tempfile.TemporaryDirectory() as tmp:
            run = c.Acceptance(self.args(Path(tmp)))
            password = "never-in-command-arguments"
            def command(argv, **kwargs):
                self.assertEqual(argv[:4], ["curl", "--disable", "--noproxy", "*"])
                self.assertNotIn(password, " ".join(argv))
                Path(argv[argv.index("--output") + 1]).write_text('{"user":{"id":"test"}}')
                return subprocess.CompletedProcess(argv, 0, b"200", b"")
            with patch.object(run, "command", side_effect=command):
                self.assertEqual(run.api("/v1/login", {"password": password})[0], 200)
            request = Path(tmp) / "request-001.json"
            self.assertEqual(request.stat().st_mode & 0o777, 0o600)
            self.assertEqual(json.loads(request.read_text())["password"], password)

    def test_mutated_compose_file_never_reaches_docker(self):
        with tempfile.TemporaryDirectory() as tmp:
            run = c.Acceptance(self.args(Path(tmp) / "new"))
            run.file = Path(tmp) / "different.yaml"
            run.file.write_text("services: {}")
            with patch.object(run, "docker", side_effect=AssertionError("Docker must not run")):
                with self.assertRaises(c.Refused):
                    run.compose("down", "--volumes")


if __name__ == "__main__":
    unittest.main()
