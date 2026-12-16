"""Exercise the actual EXIT trap with a simulated Docker engine."""
import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest

BASH = shutil.which("bash")
RUNNER = Path(__file__).with_name("control_plane_dr_drill.sh")
FAKE = r'''
id=12345678
s3=acdr-$id-s3
container=$(printf '%064d' 1)
network=$(printf '%064d' 2)
docker() {
    # Never permit fallback to a name, even on a failed create.
    echo "$*" >>"$work/commands"
    case "$*" in
        "context show") echo fixture ;;
        "info --format {{.ID}}")
            if [[ $mode == switched && -f $work/seen ]]; then echo different; else echo original; fi
            touch "$work/seen" ;;
        "inspect --type container --format "*" $container") if [[ $mode == inspect_error ]]; then return 1; fi; echo volume ;;
        "volume ls -q") if [[ $mode == retained ]]; then echo volume; fi ;;
        "ps -aq --no-trunc --filter label=$owner")
            if [[ $mode == unavailable ]]; then return 1; fi
            if [[ $mode != collision && ! -f $work/removed ]]; then echo "$container"; fi ;;
        "network ls -q --no-trunc --filter label=$owner")
            if [[ $mode == unavailable ]]; then return 1; fi
            if [[ $mode != collision && ! -f $work/gone ]]; then echo "$network"; fi ;;
        "rm -f -v $container")
            if [[ $mode != residual ]]; then touch "$work/removed"; fi ;;
        "network rm $network")
            if [[ $mode != residual ]]; then touch "$work/gone"; fi ;;
        *) echo "unexpected docker command" >&2; return 2 ;;
    esac
}
'''


@unittest.skipUnless(BASH, "bash required")
class DrillCleanup(unittest.TestCase):
    def exercise(self, mode, rc=0):
        script = RUNNER.read_text()
        block = script[script.index("rand() {"):script.index("src_pw=$(rand)")]
        with tempfile.TemporaryDirectory() as work:
            result = subprocess.run(
                [BASH, "-euo", "pipefail", "-c", FAKE + block + 'exit "$rc"'],
                env=dict(PATH=os.defpath, work=work, mode=mode, rc=str(rc)),
                capture_output=True, text=True, timeout=10)
            commands = (Path(work) / "commands").read_text()
            self.assertNotIn("acdr-", commands)
            self.assertNotIn("unexpected docker command", result.stderr)
            report = json.loads((Path(work) / "cleanup.json").read_text())
            self.assertEqual(report["exit_status"], result.returncode)
            return result.returncode, report, commands

    def test_creation_collision_preserves_failure_and_unowned_resources(self):
        rc, report, commands = self.exercise("collision", 7)
        self.assertEqual(rc, 7)
        self.assertNotIn("rm ", commands)
        self.assertTrue(report["network_removed"])

    def test_created_but_response_lost(self):
        rc, report, commands = self.exercise("owned", 8)
        self.assertEqual(rc, 8)
        self.assertIn("rm -f -v " + "1".zfill(64), commands)
        self.assertIn("network rm " + "2".zfill(64), commands)
        self.assertEqual(report["remaining_owned_containers"], 0)

    def test_residual_fails_successful_drill(self):
        rc, report, _ = self.exercise("residual")
        self.assertNotEqual(rc, 0)
        self.assertEqual(report["remaining_owned_containers"], 1)
        self.assertFalse(report["network_removed"])

    def test_failed_inventory_keeps_volume_result_unknown(self):
        rc, report, _ = self.exercise("inspect_error")
        self.assertNotEqual(rc, 0)
        self.assertIsNone(report["volumes_removed"])

    def test_retained_volume_fails_cleanup(self):
        rc, report, _ = self.exercise("retained")
        self.assertNotEqual(rc, 0)
        self.assertFalse(report["volumes_removed"])

    def test_changed_daemon_cannot_prove_cleanup(self):
        rc, report, commands = self.exercise("switched")
        self.assertNotEqual(rc, 0)
        self.assertIsNone(report["network_removed"])
        self.assertNotIn("rm ", commands)

    def test_daemon_error_is_unknown(self):
        rc, report, commands = self.exercise("unavailable")
        self.assertNotEqual(rc, 0)
        self.assertIsNone(report["remaining_owned_containers"])
        self.assertIsNone(report["network_removed"])
        self.assertNotIn("rm ", commands)


if __name__ == "__main__":
    unittest.main()
