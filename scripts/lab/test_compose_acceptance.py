import argparse
import copy
import io
import json
import os
from pathlib import Path
import ssl
import struct
import subprocess
import tempfile
import unittest
from unittest.mock import patch

import compose_acceptance as c


class AcceptanceTests(unittest.TestCase):
    def setUp(self):
        support = patch.object(c.ssl, "HAS_TLSv1_3", True)
        support.start()
        self.addCleanup(support.stop)

    def test_missing_python_tls13_refuses_before_creating_state_or_contacting_docker(self):
        with tempfile.TemporaryDirectory() as tmp, patch.object(c.ssl, "HAS_TLSv1_3", False):
            state = Path(tmp).resolve() / "new"
            run = c.Acceptance(self.args(state))
            with patch.object(run, "docker", side_effect=AssertionError("unexpected Docker call")):
                for method in (run.preflight, run.run):
                    with self.assertRaisesRegex(c.Refused, "TLS 1.3"):
                        method()
                    self.assertFalse(state.exists())
                    self.assertFalse(run.report["accepted"])
                    self.assertNotIn("preflight_passed", run.report)

    def args(self, state):
        return argparse.Namespace(state_dir=str(state), docker_context="isolated-test", port=18443,
                                  image="reviewed", postgres_image="postgres@sha256:" + "a" * 64,
                                  revision="b" * 40, destroy_on_success=False)

    def test_preflight_has_no_state_or_resource_creation_and_cannot_accept(self):
        args = self.args("unused")
        args.state_dir = None
        with patch.dict(os.environ, DOCKER_DEFAULT_PLATFORM="linux/amd64"):
            run = c.Acceptance(args)
        self.assertNotIn("DOCKER_DEFAULT_PLATFORM", run.env)
        replies = [
            b"unix:///local.sock", b"aarch64",
            json.dumps([{"Os": "linux", "Architecture": "arm64", "Id": "pg-id",
                         "Config": {"Env": ["PG_MAJOR=16"]}}]).encode(),
            json.dumps([{"Os": "linux", "Architecture": "arm64", "Id": "cp-id",
                         "Config": {"Labels": {"org.opencontainers.image.revision": args.revision}}}]).encode(),
            b"",
        ]
        with patch.object(run, "docker", side_effect=[subprocess.CompletedProcess([], 0, v) for v in replies]) as calls:
            run.preflight()
        self.assertEqual([x.args for x in calls.call_args_list], [
            ("context", "inspect", args.docker_context, "--format", "{{.Endpoints.docker.Host}}"),
            ("info", "--format", "{{.Architecture}}"),
            ("image", "inspect", args.postgres_image),
            ("image", "inspect", args.image),
            ("compose", "--project-name", run.project, "--file", str(run.file), "--profile", "tools", "config", "--quiet"),
        ])
        self.assertIsNone(run.state)
        self.assertEqual(run.env["DOCKER_DEFAULT_PLATFORM"], "linux/arm64")
        self.assertEqual(run.env["SHAPEBOX_PLATFORM"], "linux/arm64")
        self.assertEqual(run.env["SHAPEBOX_CONTROL_PLANE_IMAGE"], "cp-id")
        self.assertEqual(run.env["SHAPEBOX_POSTGRES_IMAGE"], "pg-id")
        self.assertTrue(run.report["preflight_passed"])
        self.assertFalse(run.report["accepted"])
        self.assertNotIn("executables", run.report)

    def test_preflight_refuses_nonlocal_context_before_daemon_queries(self):
        run = c.Acceptance(self.args("unused"))
        with patch.object(run, "docker", return_value=subprocess.CompletedProcess([], 0, b"ssh://remote")) as calls:
            with self.assertRaisesRegex(c.Refused, "local Docker Unix socket"):
                run.preflight()
            self.assertEqual(calls.call_count, 1)
        self.assertNotIn("preflight_passed", run.report)

    def test_preflight_missing_image_and_wrong_architecture_stop_before_compose(self):
        for result, reason in [
            (subprocess.CompletedProcess([], 1, b"", b"private stderr"), "cannot inspect local PostgreSQL image"),
            (subprocess.CompletedProcess([], 0, b'[{"Os":"linux","Architecture":"amd64"}]'), "image platform"),
        ]:
            with self.subTest(reason=reason):
                run = c.Acceptance(self.args("unused"))
                with patch.object(run, "docker", side_effect=[
                    subprocess.CompletedProcess([], 0, b"unix:///local.sock"),
                    subprocess.CompletedProcess([], 0, b"aarch64"),
                    result,
                ]):
                    with self.assertRaisesRegex(c.Refused, reason) as caught:
                        run.preflight()
                    self.assertNotIn("private stderr", str(caught.exception))
                    self.assertNotIn("preflight_passed", run.report)

    def test_preflight_rejects_lifecycle_options_and_requires_explicit_mode(self):
        argv = ["compose_acceptance.py", "--docker-context", "local", "--image", "reviewed",
                "--postgres-image", "postgres@sha256:" + "a" * 64, "--revision", "b" * 40, "--port", "18443"]
        for extra in ([], ["--preflight-only", "--state-dir", "unused"],
                      ["--preflight-only", "--destroy-on-success"]):
            with self.subTest(extra=extra), patch("sys.argv", argv + extra), patch("sys.stderr", new=io.StringIO()), \
                    patch.object(c, "Acceptance", side_effect=AssertionError("must refuse before setup")):
                with self.assertRaises(SystemExit) as caught:
                    c.main()
                self.assertEqual(caught.exception.code, 2)

    def test_preflight_uses_the_same_image_requirements_as_acceptance(self):
        for major, revision, reason in [("17", "b" * 40, "PostgreSQL16"), ("16", "c" * 40, "revision label")]:
            with self.subTest(reason=reason):
                run = c.Acceptance(self.args("unused"))
                pg = {"Config": {"Env": ["PG_MAJOR=" + major]}}
                app = {"Config": {"Labels": {"org.opencontainers.image.revision": revision}}}
                with patch.object(run, "docker", side_effect=[
                    subprocess.CompletedProcess([], 0, b"unix:///local.sock"),
                    subprocess.CompletedProcess([], 0, b"aarch64"),
                ]), patch.object(run, "inspect_image", side_effect=[pg, app]):
                    with self.assertRaisesRegex(c.Refused, reason):
                        run.preflight()
                    self.assertNotIn("preflight_passed", run.report)

    def test_ready_waits_for_writable_database(self):
        run = c.Acceptance(self.args("unused"))
        answers = [(0, None), (503, {"error": "database_unavailable"}), (200, {"status": "ready"})]
        with patch.object(run, "api", side_effect=answers) as api, patch.object(c.time, "sleep") as sleep:
            run.ready()
        self.assertEqual([call.args for call in api.call_args_list], [("/readyz",)] * 3)
        self.assertEqual(sleep.call_count, 2)

    def test_ready_refuses_session_liveness_and_malformed_replies(self):
        for answer in [(401, {"error": "unauthorized"}), (200, {"status": "serving"}),
                       (200, None), (200, {"status": "ready", "extra": "private"}),
                       (503, {"error": "private"}), (503, {"status": "ready"})]:
            run = c.Acceptance(self.args("unused"))
            with self.subTest(answer=answer), patch.object(run, "api", return_value=answer) as api:
                with self.assertRaisesRegex(c.Refused, "unexpected HTTPS readiness") as caught:
                    run.ready()
                api.assert_called_once_with("/readyz", timeout=25)
                self.assertNotIn("private", str(caught.exception))

    def test_ready_rechecks_deadline_after_probe_and_bounds_final_attempt(self):
        for last in [(503, {"error": "database_unavailable"}), (200, {"status": "ready"})]:
            run = c.Acceptance(self.args("unused"))
            with self.subTest(last=last), patch.object(run, "api", return_value=last) as api, \
                    patch.object(c.time, "monotonic", side_effect=[0, 89.5, 90]):
                with self.assertRaisesRegex(c.Refused, "deadline expired"):
                    run.ready()
                api.assert_called_once_with("/readyz", timeout=0.5)

    def test_ready_stops_at_deadline_during_database_outage(self):
        with tempfile.TemporaryDirectory() as tmp:
            run = c.Acceptance(self.args(Path(tmp)))

            def command(argv, **kwargs):
                self.assertEqual(argv[-1], "https://localhost:18443/readyz")
                self.assertEqual(kwargs["timeout"], 0.75)
                Path(argv[argv.index("--output") + 1]).write_text('{"error":"database_unavailable"}')
                return subprocess.CompletedProcess(argv, 0, b"503", b"")

            with patch.object(run, "command", side_effect=command) as curl, \
                    patch.object(c.time, "monotonic", side_effect=[0, 89.25, 89.5, 90]), \
                    patch.object(c.time, "sleep") as sleep:
                with self.assertRaisesRegex(c.Refused, "deadline expired"):
                    run.ready()
                curl.assert_called_once()
                sleep.assert_called_once_with(0.5)

    def test_native_label_is_not_executable_architecture(self):
        data = bytearray(20)
        data[:6] = b"\x7fELF\x02\x01"
        struct.pack_into("<H", data, 18, 62)
        self.assertEqual(c.elf_arch(data), "amd64")
        self.assertNotEqual(c.elf_arch(data), c.native_arch("aarch64"))
        for value in (b"", b"#!shell", bytes(data[:18]), b"\x7fELF\x01\x01" + bytes(14)):
            with self.assertRaises(c.Refused):
                c.elf_arch(value)

    def test_all_three_executables_must_match_the_inspected_native_image(self):
        names = ("control-plane", "shapebox", "dev-compose-init")
        for arch, native, other in (("arm64", 183, 62), ("amd64", 62, 183)):
            for fault in (None, *names, "wrong-image"):
                with self.subTest(arch=arch, fault=fault), tempfile.TemporaryDirectory() as tmp:
                    run = c.Acceptance(self.args(tmp))

                    def docker(action, *args):
                        if action == "create":
                            self.assertEqual(args[-1], "reviewed-image")
                            return subprocess.CompletedProcess([], 0, b"inspection")
                        if action == "cp":
                            path = Path(args[1])
                            self.assertEqual(args[0], "inspection:/usr/local/bin/" + path.stem)
                            data = bytearray(64)
                            data[:6] = b"\x7fELF\x02\x01"
                            struct.pack_into("<H", data, 18, other if path.stem == fault else native)
                            path.write_bytes(data)
                        elif action == "inspect":
                            labels = {"agents-cloud.acceptance": run.project}
                            image = "different" if fault == "wrong-image" else "reviewed-image"
                            item = {"Config": {"Labels": labels}, "Image": image}
                            return subprocess.CompletedProcess([], 0, json.dumps([item]).encode())
                        else:
                            self.assertEqual((action, *args), ("rm", "inspection"))

                    with patch.object(run, "docker", side_effect=docker) as calls:
                        if fault:
                            reason = "different image" if fault == "wrong-image" else "not native"
                            with self.assertRaisesRegex(c.Refused, reason):
                                run.verify_executables("reviewed-image", arch)
                        else:
                            proof = run.verify_executables("reviewed-image", arch)
                            self.assertEqual(set(proof), set(names))
                            self.assertEqual({row["architecture"] for row in proof.values()}, {arch})
                        self.assertEqual(calls.call_args.args, ("rm", "inspection"))

    def test_service_inventory_requires_inspected_image_ids_for_both_roles(self):
        run = c.Acceptance(self.args("unused"))
        run.report.update(control_plane_image="cp-id", postgres_image="pg-id")
        inventory = {"containers": [], "volumes": [], "networks": []}
        for role, image in (("control-plane", "cp-id"), ("postgres", "pg-id")):
            labels = {"com.docker.compose.project": run.project, "com.docker.compose.service": role,
                      "com.docker.compose.project.config_files": str(run.file),
                      "com.docker.compose.oneoff": "false"}
            inventory["containers"].append({"Id": role, "Image": image, "Config": {"Labels": labels}})
        self.assertEqual(run.service_ids(inventory), {"control-plane", "postgres"})
        for index in range(2):
            bad = copy.deepcopy(inventory)
            bad["containers"][index]["Image"] = bad["containers"][1-index]["Image"]
            with self.assertRaisesRegex(c.Refused, "service image"):
                run.service_ids(bad)
            del bad["containers"][index]["Image"]
            with self.assertRaisesRegex(c.Refused, "service image"):
                run.service_ids(bad)
            del bad["containers"][index]
            with self.assertRaisesRegex(c.Refused, "both service containers"):
                run.service_ids(bad)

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

    def test_browser_setup_requires_completed_logout_and_keeps_inputs_private(self):
        proof = dict(version="151.0.7922.34", stage="logout", passed=True)
        for status, reply in [(0, proof), (1, proof), (0, dict(proof, passed=1)),
                              (0, dict(proof, version="private-value")), (0, dict(proof, stage="setup")),
                              (0, None)]:
            with self.subTest(status=status, reply=reply), tempfile.TemporaryDirectory() as tmp:
                run = c.Acceptance(self.args(tmp))
                (run.state / "tls.crt").write_text("test-cert")
                credentials = dict(email="user@example.test", password="old-private-value")
                response = subprocess.CompletedProcess([], status, stdout=json.dumps(reply).encode())
                with patch.object(run, "verify_served_leaf") as verify, \
                        patch.object(run, "command", return_value=response) as command, \
                        patch.object(c.secrets, "token_urlsafe", return_value="new-private-value"):
                    if status == 0 and reply is proof:
                        run.browser_setup(credentials, "token-private-value")
                        self.assertTrue(run.report["browser_verified"])
                        self.assertEqual(credentials["password"], "new-private-value")
                    else:
                        with self.assertRaises(c.Refused):
                            run.browser_setup(credentials, "token-private-value")
                        self.assertFalse(run.report["browser_verified"])
                        self.assertEqual(credentials["password"], "old-private-value")
                    verify.assert_called_once_with()
                    self.assertNotIn("private-value", str(command.call_args.args))
                    self.assertNotIn("private-value", json.dumps(run.report))
                    payload = json.loads(command.call_args.kwargs["input"])
                    self.assertEqual(payload["token"], "token-private-value")
                    self.assertEqual(payload["project"], run.project)

    def test_dashboard_restart_requires_in_place_reload_and_unchanged_database(self):
        for fault in ("none", "same-start", "database", "replaced", "volume", "session", "wrong-leaf"):
            with self.subTest(fault=fault):
                run = c.Acceptance(self.args("unused"))
                run.user, run.projects = "user", {"projects": ["one"]}
                before = {"containers": [], "volumes": [], "networks": []}
                for role in ("control-plane", "postgres"):
                    labels = {"com.docker.compose.project": run.project, "com.docker.compose.service": role,
                              "com.docker.compose.project.config_files": str(run.file),
                              "com.docker.compose.oneoff": "false"}
                    before["containers"].append({"Id": role, "Config": {"Labels": labels},
                                                 "State": {"Running": True, "StartedAt": "old"}})
                after = copy.deepcopy(before)
                dashboard, database = after["containers"]
                if fault != "same-start":
                    dashboard["State"]["StartedAt"] = "new"
                if fault == "database":
                    database["State"]["StartedAt"] = "new"
                if fault == "replaced":
                    dashboard["Id"] = "replacement"
                if fault == "volume":
                    after["volumes"].append({"Name": run.project + "_config", "Labels": {
                        "com.docker.compose.project": run.project, "com.docker.compose.volume": "config"}})
                session = (401, {}) if fault == "session" else (200, {"user": {"id": run.user}})
                with patch.object(run, "stage"), patch.object(run, "compose") as command, \
                        patch.object(run, "ready"), patch.object(run, "verify_served_leaf") as leaf, \
                        patch.object(run, "api", side_effect=[session, (200, run.projects)]), \
                        patch.object(run, "inventory", return_value=after):
                    if fault == "wrong-leaf":
                        leaf.side_effect = c.Refused("different certificate")
                    if fault == "none":
                        run.restart_dashboard(before)
                        self.assertTrue(run.report["dashboard_only_renewal_passed"])
                    else:
                        with self.assertRaises(c.Refused):
                            run.restart_dashboard(before)
                        self.assertNotIn("dashboard_only_renewal_passed", run.report)
                    command.assert_called_once_with("restart", "--no-deps", "control-plane")

    def test_renewal_switches_trust_only_after_a_changed_export(self):
        for changed in (False, True):
            with self.subTest(changed=changed), tempfile.TemporaryDirectory() as tmp:
                run = c.Acceptance(self.args(Path(tmp)))
                old = ssl.DER_cert_to_PEM_cert(b"original")
                new = ssl.DER_cert_to_PEM_cert(b"renewed") if changed else old
                current = run.state / "tls.crt"
                current.write_text(old)
                commands = []

                def compose(*args):
                    commands.append(args)
                    if args[0] == "cp":
                        Path(args[-1]).write_text(new)

                with patch.object(run, "compose", side_effect=compose), patch.object(
                        run, "verify_served_leaf", side_effect=lambda: self.assertEqual(current.read_text(), old)) as verify:
                    if changed:
                        run.renew_tls()
                        self.assertEqual((run.state / "previous.crt").read_text(), old)
                        self.assertEqual(verify.call_count, 2)
                    else:
                        with self.assertRaisesRegex(c.Refused, "retained the previous"):
                            run.renew_tls()
                        self.assertFalse((run.state / "previous.crt").exists())
                    self.assertEqual(current.read_text(), new)
                    self.assertEqual(commands, [
                        ("--profile", "tools", "run", "--pull", "never", "--rm", "--no-deps", "renew-tls"),
                        ("cp", "control-plane:/run/shapebox/tls.crt", str(run.state / "renewed.crt"))])
                    self.assertNotIn("tls_renewal_reload_passed", run.report)

    def test_dashboard_must_serve_exact_exported_leaf(self):
        with tempfile.TemporaryDirectory() as tmp:
            run = c.Acceptance(self.args(Path(tmp)))
            current = run.state / "tls.crt"
            current.write_text(ssl.DER_cert_to_PEM_cert(b"renewed"))
            with patch.object(c.ssl, "create_default_context") as context, patch.object(c.socket, "create_connection") as dial:
                wrap = context.return_value.wrap_socket
                peer = wrap.return_value.__enter__.return_value.getpeercert
                peer.return_value = b"stale"
                with self.assertRaisesRegex(c.Refused, "different TLS certificate"):
                    run.verify_served_leaf()
                peer.return_value = b"renewed"
                run.verify_served_leaf()
                context.assert_called_with(cafile=str(current))
                dial.assert_called_with(("127.0.0.1", run.args.port), timeout=10)
                wrap.assert_called_with(dial.return_value.__enter__.return_value, server_hostname="localhost")
                peer.assert_called_with(binary_form=True)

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
