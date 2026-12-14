"""Reconcile OPS-08 retained limits and disk readings. No guest or host probe."""
import hashlib
import json
from pathlib import Path
from types import SimpleNamespace
import unittest
from unittest.mock import patch

import desktop_fixture as desktop


ROOT = Path(__file__).resolve().parents[2]
EVIDENCE = ROOT / "docs/reports/evidence/m3-desktop-integration"
MIB = 1 << 20


def attempt(n):
    return json.loads((EVIDENCE / f"runtime-attempt{n}-result.json").read_bytes())


class DesktopSizingEvidence(unittest.TestCase):
    def test_profile_and_qualification_limits(self):
        template = json.loads((ROOT / "examples/linux-onboarding/desktop-template.json").read_bytes())
        shape = template["runtime_profile"]
        self.assertEqual(shape, desktop.SHAPE)
        self.assertEqual(template["runtime_profile_sha256"], desktop.SHAPE_SHA)
        for key in ("vcpus", "memory_mib", "overhead_mib", "disk_mib", "snapshot_mib"):
            self.assertEqual(template[key], shape[key])
        memory = shape["memory_mib"] + shape["overhead_mib"]
        disk = shape["disk_mib"] + shape["snapshot_mib"]
        budget = dict(vcpus=shape["vcpus"], memory_mib=memory, disk_mib=disk)
        examples = ROOT / "examples/linux-onboarding"
        node = json.loads((examples / "node-capacity.json").read_bytes())
        project = json.loads((examples / "project-quota.json").read_bytes())
        self.assertEqual(project["machines"], 1)
        self.assertEqual(project["pool"], template["pool"])
        contract = desktop.runtime_contract("/unused")
        for allocation in (node, project, contract["capacity"], contract["qualification_reserve"]):
            self.assertEqual({key: allocation[key] for key in budget}, budget)
        limits = {"cpu.max": f"{shape['vcpus'] * 100000} 100000",
                  "memory.max": str(memory * MIB), "pids.max": str(shape["pids_max"])}
        for n in (5, 6, 7, 9, 10, 11, 12):
            with self.subTest(attempt=n):
                result = attempt(n)
                candidate = result["linux_product_candidate"]
                provenance = candidate["provenance"]
                receipt = candidate["qualification"]["receipt"]
                host = receipt["host_generation"]
                self.assertEqual(provenance["shape"], shape)
                self.assertEqual(provenance["shape_sha256"], desktop.SHAPE_SHA)
                self.assertEqual(host["runtime_profile"], shape)
                self.assertEqual(host["runtime_profile_sha256"], desktop.SHAPE_SHA)
                self.assertEqual(receipt["evidence"]["cgroup_limits"], limits)
                self.assertEqual(host["artifacts"]["rootfs"], provenance["root_sha256"])
                self.assertEqual(host["artifacts"]["data_disk"], provenance["data_sha256"])
                manifest = "image-build-manifest.json" if n < 7 else "image-r5-build-manifest.json"
                raw = (EVIDENCE / manifest).read_bytes()
                self.assertEqual(hashlib.sha256(raw).hexdigest(), provenance["manifest_sha256"])
                image = json.loads(raw)
                self.assertEqual(image["root_bytes"] + image["data_bytes"], 5120 * MIB)
                if candidate["completed"]:
                    policy = result["runtime_install_policy"]
                    self.assertEqual(policy["runtime_capacity_mib"], memory)
                    self.assertEqual(policy["qualification_reserve_mib"], memory)

    def test_disk_surplus_is_separate_from_workflow_outcome(self):
        surplus, completed, passed = {}, [], []
        for n in range(1, 13):
            result = attempt(n)
            candidate = result.get("linux_product_candidate", {})
            if result["passed"]:
                self.assertIs(result["cleanup_verified"], True)
                self.assertIs(candidate["reservations_released"], True)
                passed.append(n)
            if candidate.get("completed"):
                completed.append(n)
            disk = candidate.get("provenance", {}).get("disk_preflight")
            if disk is None:
                continue
            # Reconstruct a synthetic statvfs reading from recorded bytes.
            # The original block count and fragment size were not retained.
            fs = SimpleNamespace(f_bavail=disk["available_bytes"], f_frsize=1)
            with patch.object(desktop.os, "statvfs", return_value=fs):
                self.assertEqual(desktop.disk_preflight(), disk)
            self.assertEqual(disk["required_bytes"], (12288 + 12288 + 768) * MIB)
            surplus[n] = disk["available_bytes"] - disk["required_bytes"]
        self.assertEqual(list(surplus), [5, 6, 7, 9, 10, 11, 12])
        self.assertEqual(completed, [10, 11, 12])
        self.assertEqual(passed, [12])
        self.assertEqual(min(surplus.values()), surplus[12])
        self.assertEqual(surplus[12], 469340160)

    def test_browser_receipts_match_the_passing_candidate(self):
        candidate = attempt(12)["linux_product_candidate"]
        self.assertEqual((candidate["first_generation"], candidate["second_generation"]), (1, 2))
        receipts = []
        for phase in ("initial", "cold_restart"):
            receipt = json.loads((EVIDENCE / f"runtime-attempt12-{phase}-receipt.json").read_bytes())
            self.assertEqual(receipt["phase"], phase)
            self.assertEqual(receipt["machine_id"], candidate["machine_id"])
            self.assertEqual(receipt["checks"], dict.fromkeys(desktop.browser_checks(phase), True))
            self.assertEqual(candidate["browser"][phase],
                             {key: receipt[key] for key in ("receipt_id", "checks")})
            receipts.append(receipt)
        self.assertEqual(receipts[0]["project_id"], receipts[1]["project_id"])
        self.assertNotEqual(receipts[0]["receipt_id"], receipts[1]["receipt_id"])


if __name__ == "__main__":
    unittest.main()
