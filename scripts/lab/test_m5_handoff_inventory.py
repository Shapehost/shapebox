"""Rehearse the proposed inventory change against the historical M5 tool."""

import hashlib
import runpy
import subprocess
import tempfile
import unittest
from pathlib import Path

LAB = Path(__file__).resolve().parent
TOOL = LAB / "checkpoint_transition_handoff.py"
CHECK = runpy.run_path(str(LAB / "check_handoff_inventory.py"))["check"]


class HandoffInventoryTests(unittest.TestCase):
    def test_worker_handles_before_kill_intent(self):
        original = TOOL.read_bytes()
        self.assertEqual(hashlib.sha256(original).hexdigest(),
                         "407fc408beb5d655189a838c15af6aeaac7dfe65ca8b656f5ca92828f72b85ff")
        # Confirm that the fixture reaches the vulnerable decision on the
        # historical input and already refuses VM and vCPU descriptors.
        drivers = ["kvm-vfio", "kvm-arm-vgic-v2", "kvm-arm-vgic-v3", "kvm-arm-vgic-its", "kvm-device"]
        self.assertEqual(CHECK(TOOL), drivers + ["[" + driver + "]" for driver in drivers])
        with tempfile.TemporaryDirectory() as work:
            candidate = Path(work) / "scripts" / "lab" / TOOL.name
            candidate.parent.mkdir(parents=True)
            candidate.write_bytes(original)
            subprocess.run(["git", "apply", "--no-index", str(LAB / "m5_handoff_inventory.patch")],
                           cwd=work, check=True)
            self.assertEqual(hashlib.sha256(candidate.read_bytes()).hexdigest(),
                             "b8dfcfdc3b6e63bc556cfe9a0f31bd37ea06b6367fc9cd8c4572b71e29bdce7a")
            self.assertEqual(CHECK(candidate), [])


if __name__ == "__main__":
    unittest.main()
