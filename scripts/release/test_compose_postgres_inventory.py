"""Offline regression tests for the PostgreSQL 16 inventory."""
import hashlib
import json
from pathlib import Path
import sys
import unittest

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import compose_postgres_inventory as inv

DIR = HERE.parents[1] / "docs/reports/evidence"
RECEIPT = (DIR / "s10-compose-arm64-2026-12-14.json").read_bytes()
BASE = DIR / "rel12-compose-postgres-2026-12-14"
CAPTURE = BASE.with_suffix(".txt").read_bytes()


class InventoryTests(unittest.TestCase):
    def test_exact_document(self):
        doc = inv.inventory(RECEIPT, CAPTURE)
        self.assertEqual(json.dumps(doc, sort_keys=True, indent=2) + "\n",
                         BASE.with_suffix(".spdx.json").read_text())
        self.assertEqual(len(doc["packages"]), 146)
        self.assertEqual(doc["packages"][0]["versionInfo"], json.loads(RECEIPT)["postgres_image"])
        ids = {x["SPDXID"] for x in doc["packages"] + doc["files"]}
        self.assertEqual(len(ids), 147)
        self.assertEqual(ids - set(doc["documentDescribes"]),
                         {r["relatedSpdxElement"] for r in doc["relationships"]})

    def test_native_amd64_replay(self):
        receipt = (DIR / "s10-amd64-compose-2026-12-14.json").read_bytes()
        base = DIR / "rel12-compose-postgres-amd64-2026-12-16"
        capture = base.with_suffix(".txt").read_bytes()
        doc = inv.inventory(receipt, capture)
        raw = (json.dumps(doc, sort_keys=True, indent=2) + "\n").encode()
        self.assertEqual(raw, base.with_suffix(".spdx.json").read_bytes())
        self.assertEqual(hashlib.sha256(raw).hexdigest(),
                         "39e15db8eb7b1f22ef2d5c7c80cca64f46d23b4755e0ef24247356b3f8165d6f")
        self.assertEqual(len(doc["packages"]), 146)
        self.assertEqual(doc["files"][0]["checksums"][0]["checksumValue"],
                         "c4b73b872b60d9b3aaf0316e6a59c7ef46f9132953de8eb90cd3cc1d4c4acb43")
        for record, data in ((receipt, CAPTURE), (RECEIPT, capture),
                             (receipt, capture.replace(b"\tamd64\t", b"\tarm64\t", 1))):
            with self.assertRaises(ValueError):
                inv.inventory(record, data)

    def test_bad_receipts(self):
        for key, value in (("architecture", "amd64"), ("accepted", 1), ("stage", "partial"),
                           ("postgres_image", "sha256:" + "0" * 64)):
            report = dict(json.loads(RECEIPT), **{key: value})
            with self.subTest(key=key), self.assertRaises(ValueError):
                inv.inventory(json.dumps(report), CAPTURE)
        with self.assertRaises(ValueError):
            inv.inventory(b'{"accepted":true,' + RECEIPT[1:], CAPTURE)

    def test_bad_captures(self):
        for old, new in ((b"postgresql-16\tarm64", b"postgresql-16\tall"),
                         (b"Debian 16.16-1", b"Debian 16.16-2"),
                         (b"bin/postgres", b"bin/other"), (b"ii ", b"rc "),
                         (b"adduser", b"apt"), (b"packages=145", b"packages=146")):
            with self.subTest(old=old), self.assertRaises(ValueError):
                inv.inventory(RECEIPT, CAPTURE.replace(old, new, 1))
        with self.assertRaises(ValueError):
            inv.inventory(RECEIPT, CAPTURE.rstrip().rsplit(b"\n", 1)[0])


if __name__ == "__main__":
    unittest.main()
