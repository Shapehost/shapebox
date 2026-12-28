"""Offline checks for opt-in dashboard fixture accounting."""
import importlib.util
import json
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import Mock, patch

SPEC = importlib.util.spec_from_file_location("dashboard_browser", Path(__file__).with_name("dashboard_browser.py"))
runner = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(runner)


class DashboardFixtures(unittest.TestCase):
    def test_isolated_database(self):
        for url in ["postgres://127.0.0.1/shapebox_test", "postgresql://test@[::1]:5432/shapebox_test?sslmode=disable"]:
            self.assertTrue(runner.database_allowed(url))
        for url in ["", "postgres://127.0.0.1/production", "postgres://db.example.test/shapebox_test",
                    "postgres://127.0.0.1/shapebox_test?host=other", "postgres://[::1]:invalid/shapebox_test",
                    "postgres://127.0.0.1/shapebox_test?search_path=other"]:
            self.assertFalse(runner.database_allowed(url))

    def test_driver_failure_requests_cleanup_before_escalating(self):
        for fault in ("exit", "timeout", "missing", "hung"):
            case = runner.CASES[-1] if fault == "exit" else runner.CASES[0]
            with self.subTest(fault=fault), tempfile.TemporaryDirectory() as tmp:
                directory = Path(tmp)
                proc = Mock()
                proc.poll.return_value = None
                if fault == "hung":
                    proc.wait.side_effect = [subprocess.TimeoutExpired("fixture", 30), -9]
                def launch(*args, **kwargs):
                    self.assertEqual(kwargs["env"]["SHAPEBOX_BROWSER_RUNNER"], "1")
                    (directory / case[0] / "handoff.json").touch()
                    return proc
                with patch.object(runner.subprocess, "Popen", launch), patch.object(runner.subprocess, "run") as run:
                    if fault == "timeout":
                        run.side_effect = subprocess.TimeoutExpired("node", 150)
                    elif fault == "missing":
                        run.side_effect = FileNotFoundError()
                    else:
                        run.return_value.returncode = 1
                    with self.assertRaises((RuntimeError, subprocess.TimeoutExpired, FileNotFoundError)):
                        runner.exercise(directory, case, None, "unused")
                    if fault == "exit":
                        self.assertEqual(Path(run.call_args.args[0][1]),
                                         runner.ROOT / "scripts/ci/snapshot_recovery_browser.mjs")
                proc.terminate.assert_called_once_with()
                self.assertEqual(proc.wait.call_args_list[0].kwargs, {"timeout": 30})
                if fault == "hung":
                    proc.kill.assert_called_once_with()
                    self.assertEqual(proc.wait.call_count, 2)
                else:
                    proc.kill.assert_not_called()
                    self.assertEqual(proc.wait.call_count, 1)

    def test_hosted_suite_uses_both_existing_binaries(self):
        with tempfile.TemporaryDirectory() as tmp:
            builds = Path(tmp)
            for name in ("shapebox", "httpapi.test"):
                binary = builds / name
                binary.touch(mode=0o700)
            database = "postgres://127.0.0.1/shapebox_test"
            with patch.object(runner.sys, "argv", ["dashboard_browser", "--binaries", tmp]), \
                    patch.dict(runner.os.environ, SHAPEBOX_TEST_DATABASE_URL=database), \
                    patch.object(runner, "exercise") as exercise, patch.object(runner.subprocess, "run") as build:
                runner.main()
            build.assert_not_called()
            self.assertEqual([call.args[1] for call in exercise.call_args_list], list(runner.CASES))
            for call in exercise.call_args_list:
                self.assertEqual(call.args[3:], (database, builds))
                self.assertNotEqual(call.args[0], builds)

    def test_exact_fixture_and_cleanup(self):
        with tempfile.TemporaryDirectory() as tmp:
            work = Path(tmp)
            result = work / "fixture-result.json"
            proof = dict(completed=True, credential_cleanup_completed=True, schema_cleanup_completed=True)
            cases = {
                "Idle": dict(sessions_revoked=True, policy_verified=True, refused_terminals_absent=True, leases_released=2),
                "OIDC": dict(session_audit_verified=True),
                "AccountRecovery": dict(memberships_preserved=True, other_user_preserved=True,
                                        audit_self_service=1, audit_local_administrator=1),
                "SnapshotRecovery": dict(seeded_control_plane_only=True, runtime_exercised=False, off_host_durable=False),
            }
            self.assertEqual(set(cases), {case[0] for case in runner.CASES})
            for short, fields in cases.items():
                name = f"Test{short}BrowserFixture"
                passed = f"--- PASS: {name} (1s)"
                raw = json.dumps({**proof, **fields})
                result.write_text(raw)
                self.assertTrue(runner.verified(work, name, passed))
                result.write_text('{"completed":false,' + raw[1:])
                self.assertFalse(runner.verified(work, name, passed))
                for field, value in fields.items():
                    result.write_text(json.dumps({**proof, **fields, field: not value if type(value) is bool else True}))
                    self.assertFalse(runner.verified(work, name, passed))
            proof.update(cases["Idle"])
            passed = "--- PASS: TestIdleBrowserFixture (1s)"
            for field in ("completed", "credential_cleanup_completed", "schema_cleanup_completed"):
                result.write_text(json.dumps(dict(proof, **{field: 1})))
                self.assertFalse(runner.verified(work, "TestIdleBrowserFixture", passed))
            result.write_text(json.dumps(proof))
            self.assertTrue(runner.verified(work, "TestIdleBrowserFixture", passed))
            self.assertFalse(runner.verified(work, "TestOIDCBrowserFixture", passed))
            self.assertFalse(runner.verified(work, "TestIdleBrowserFixture", "--- SKIP: TestIdleBrowserFixture"))
            for bad in ["log: " + passed, passed + "\n" + passed, passed + "\n--- FAIL: TestIdleBrowserFixture",
                        passed + " incomplete", passed + "\n--- PASS: Other (1s)"]:
                self.assertFalse(runner.verified(work, "TestIdleBrowserFixture", bad))
            (work / "handoff.json").touch()
            self.assertFalse(runner.verified(work, "TestIdleBrowserFixture", passed))


if __name__ == "__main__":
    unittest.main()
