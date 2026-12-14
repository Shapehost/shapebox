"""Check desktop SPDX evidence consistency without reading the guest disks."""
import json
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest

HERE = Path(__file__).resolve().parent
EVIDENCE = HERE.parents[1] / "docs/reports/evidence"
BUILDS = EVIDENCE / "desktop-rebuild-2026-12-13"
REBUILD = EVIDENCE / "desktop-rebuild-2026-12-14"
RECORDS = EVIDENCE / "m3-desktop-integration"


class DesktopInventory(unittest.TestCase):
    def cli(self, builds=BUILDS, records=RECORDS):
        return subprocess.run([sys.executable, "-I", "-B", HERE / "desktop_guest_inventory.py",
                               builds, records], capture_output=True, timeout=10)

    def rejected(self, *args, **kwargs):
        result = self.cli(*args, **kwargs)
        self.assertNotEqual(result.returncode, 0)
        self.assertFalse(result.stdout)
        self.assertIn(b"inconsistent or unreadable desktop evidence", result.stderr)
        self.assertNotIn(b"private-input", result.stderr)

    def test_retained_desktop_sbom(self):
        result = self.cli()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout, (EVIDENCE / "rel12-desktop-2026-12-14.spdx.json").read_bytes())
        doc = json.loads(result.stdout)
        self.assertEqual(doc["spdxVersion"], "SPDX-2.3")
        root, = doc["documentDescribes"]
        packages = {p["SPDXID"]: p for p in doc["packages"]}
        self.assertEqual(len(packages), len(doc["packages"]))
        self.assertEqual(packages[root]["checksums"][0]["checksumValue"],
                         "bcc0556417215f1d307e5faa48262baae8df3a552eaa85322f0c172b35c6db31")
        self.assertEqual(packages["SPDXRef-Firefox"]["versionInfo"], "160.0")
        self.assertCountEqual([r["relatedSpdxElement"] for r in doc["relationships"]
                               if r["spdxElementId"] == root and r["relationshipType"] == "CONTAINS"],
                              set(packages) - {root})
        dpkg = [p for key, p in packages.items() if key.startswith("SPDXRef-deb-")]
        self.assertEqual(len(dpkg), 332)
        self.assertEqual(sum("explicit builder pin" in p["sourceInfo"] for p in dpkg), 32)
        self.assertTrue(all("checksums" not in p for p in dpkg))
        self.assertNotIn(b"/var/lib", result.stdout)
        self.assertNotIn(b"candidate-", result.stdout)
        self.assertNotIn(b"/Users/", result.stdout)

    def test_rebuild_keeps_packages_and_changes_image_and_agent(self):
        result = self.cli(REBUILD)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout, (EVIDENCE / "rel12-desktop-5c2bfd537-2026-12-14.spdx.json").read_bytes())
        doc = json.loads(result.stdout)
        previous = json.loads((EVIDENCE / "rel12-desktop-2026-12-14.spdx.json").read_bytes())
        self.assertNotEqual(doc.pop("documentNamespace"), previous.pop("documentNamespace"))
        for ref, expected in {
            "SPDXRef-Desktop": "c6ee7eb44eb204363e1452aea79c3be10a79171bf88f9d6cc7690c46c87dd286",
            "SPDXRef-guest-agent": "7d3f8e199ec88a0e4747c773a1ff62269bfc0c35c0fd8ee10ecf21c3ed3580e2",
        }.items():
            current, old = (next(p for p in record["packages"] if p["SPDXID"] == ref)
                            for record in (doc, previous))
            self.assertEqual(current.pop("checksums"), [{"algorithm": "SHA256", "checksumValue": expected}])
            self.assertNotEqual(old.pop("checksums")[0]["checksumValue"], expected)
        self.assertEqual(doc, previous)
        with tempfile.TemporaryDirectory() as temporary:
            builds = shutil.copytree(REBUILD, Path(temporary) / "private-input")
            shutil.copyfile(BUILDS / "check-b.txt", builds / "check-b.txt")
            self.rejected(builds)

    def test_both_verification_records_required(self):
        with tempfile.TemporaryDirectory() as temporary:
            builds = shutil.copytree(BUILDS, Path(temporary) / "private-input")
            a, b = builds / "check-a.txt", builds / "check-b.txt"
            original = b.read_bytes()
            for changed in (a.read_bytes(), original.replace(b"CANDIDATE_OK", b"failed"),
                            original.replace(b"linux-desktop", b"base"),
                            original.replace(b"bcc05564", b"abc05564")):
                b.write_bytes(changed)
                self.rejected(builds)

    def test_unmatched_and_unreadable_inputs(self):
        with tempfile.TemporaryDirectory() as temporary:
            records = Path(temporary) / "private-input"
            records.mkdir()
            for name in ("image-packages.tsv", "image-requested-package-pins.txt", "image-firefox-version.txt"):
                shutil.copyfile(RECORDS / name, records / name)
            for path in records.iterdir():
                original = path.read_bytes()
                path.write_bytes(original + b"private-input")
                self.rejected(records=records)
                path.write_bytes(original)
            path = records / "image-packages.tsv"
            path.unlink()
            path.symlink_to(RECORDS / path.name)
            self.rejected(records=records)

    def test_comparison_must_agree_with_every_record(self):
        with tempfile.TemporaryDirectory() as temporary:
            builds = shutil.copytree(BUILDS, Path(temporary) / "private-input")
            path = builds / "desktop-comparison.json"
            original = path.read_bytes()
            for field in ("root.ext4", "data.ext4", "packages.tsv", "requested-package-pins.txt",
                          "guest-agent", "firefox.tar.xz", "build-manifest.json", "SHA256SUMS"):
                doc = json.loads(original)
                next(iter(doc["candidates"].values()))[field] = "0" * 64
                path.write_text(json.dumps(doc))
                self.rejected(builds)
            path.write_bytes(original.replace(b'"qualified": false', b'"qualified": true'))
            self.rejected(builds)


if __name__ == "__main__":
    unittest.main()
