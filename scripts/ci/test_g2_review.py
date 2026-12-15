"""Offline checks for the G2 review inventory."""

import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import g2_review as review  # noqa: E402


class ReviewTest(unittest.TestCase):
    def test_round_up_independently_and_keep_all_decisions(self):
        rows = {f"TST-{i:03d}": ("A8", "low", "fixed") for i in range(1, 7)}
        rows.update({
            "INS-04": ("A1", "medium", "fixed"),
            "SEC-02": ("A1", "blocker", "fixed"),
            "SEC-90": ("A1", "high", "fixed"),
        })
        for i, status in enumerate(review.register.STATUSES[:-1]):
            rows[f"OPS-{i:02d}"] = ("A3", "low", status)
        work = review.select(rows)
        self.assertEqual(work, review.select(dict(reversed(list(rows.items())))))
        self.assertEqual(sum(name.startswith("TST") for name in work), 2)
        self.assertEqual(work["INS-04"], "sampled fix")
        self.assertEqual(work["SEC-02"], "mandatory fix")
        self.assertEqual(work["SEC-90"], "mandatory fix")
        self.assertEqual(list(work.values()).count("disposition"), 4)

    def test_register_and_exception_coverage(self):
        path = Path(__file__).resolve().parents[2] / review.register.REGISTER
        text = path.read_text(encoding="utf-8")
        rows = review.assignments(text)
        self.assertEqual({area for area, _, _ in rows.values()}, {f"A{i}" for i in range(1, 9)})
        self.assertEqual(rows["SEC-82"][0], "A1")
        self.assertEqual(rows["CKP-02"][0], "A8")
        self.assertEqual(rows["SNP-23"][0], "A5")
        line = next(line for line in text.splitlines() if '<a name="sec-82">' in line)
        with self.assertRaises(ValueError):
            review.assignments(text.replace(line + "\n", ""))
        with self.assertRaises(ValueError):
            review.assignments(text.replace(line, line + "\n" + line))
        with self.assertRaises(ValueError):
            review.assignments(text.replace(line, line.replace("sec-82", "sec-820")))


if __name__ == "__main__":
    unittest.main()
