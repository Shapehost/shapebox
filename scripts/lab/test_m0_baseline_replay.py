"""Reproduce the two M0-11 tables from the successful installed disk run."""
import csv
from decimal import Decimal
import hashlib
from pathlib import Path
import unittest


REPORTS = Path(__file__).resolve().parents[2] / 'docs/reports'
CSV = REPORTS / 'evidence/release-n-lw8-disk-2026-12-13/full2-rows.csv'
SHA256 = 'a7c7ff9b1bc646d5f5864b87e1c870f4f3a2870b9c6d8e352efe4ce2bac57b21'
REPORT = REPORTS / 'm0-baseline-2026-12-14.md'
HEADER = '| Measurement | n | Minimum | p50 | p95 | p99 | Maximum |'


def summary(name, values):
    ordered = sorted(values)
    n = len(ordered)
    # One-based nearest ranks, including the lower median for even n.
    ranks = [1] + [(p * n + 99) // 100 for p in (50, 95, 99)] + [n]
    spec = '.6f' if name.endswith(', s') else ',f'
    return [name, str(n)] + [format(ordered[i - 1], spec) for i in ranks]


def measurements(rows):
    if [row['cycle'] for row in rows] != [str(i) for i in range(1, 101)]:
        raise ValueError('incomplete or unordered cycles')
    if any(row['failed_events'] != '0' for row in rows):
        raise ValueError('failed event')
    if rows[0]['collection'] or any(not row['collection'] for row in rows[1:]):
        raise ValueError('expected collections on cycles 2 through 100')

    def column(name, start=0):
        return [Decimal(row[name]) for row in rows[start:]]

    def difference(left, right, start=0):
        # Pair readings within a cycle before ranking the differences.
        return [a - b for a, b in zip(column(left, start), column(right, start))]

    headroom = difference('grant_budget_ms', 'total_ms')
    if headroom != column('grant_headroom_ms'):
        raise ValueError('grant headroom mismatch')
    return [
        {
            'Cycle start to suspended, s': column('suspend'),
            'Suspended to running, s': column('resume'),
            'Cycle start through verification, s': column('ready_and_verified'),
            'Previous checkpoint collection, s': column('collection', 1),
            'Snapshot create, ms': column('snapshot_create_ms'),
            'Resumed cgroup memory.current, bytes': column('memory_current'),
            'Resumed cgroup memory.peak, bytes': column('memory_peak'),
            'Filesystem free bytes after minus before collection':
                difference('free_bytes_after_collection', 'free_bytes_before_collection', 1),
            'Helper total, ms': column('total_ms'),
        },
        {
            'Checkpoint state file, bytes': column('checkpoint_state_bytes'),
            'Grant budget at start of timed suspend, ms': column('grant_budget_ms'),
            'Remaining grant after helper work, ms': headroom,
        },
    ]


class InstalledBaseline(unittest.TestCase):
    def setUp(self):
        raw = CSV.read_bytes()
        self.assertEqual(hashlib.sha256(raw).hexdigest(), SHA256)
        self.rows = list(csv.DictReader(raw.decode('ascii').splitlines()))
        self.report = REPORT.read_text(encoding='utf-8')

    def check_tables(self, report):
        self.assertIn(SHA256, report)
        lines = report.splitlines()
        starts = [i for i, line in enumerate(lines) if line == HEADER]
        self.assertEqual(len(starts), 2)
        for start, expected in zip(starts, measurements(self.rows)):
            actual = []
            for line in lines[start + 2:]:
                if not line.startswith('|'):
                    break
                actual.append([cell.strip() for cell in line.strip('|').split('|')])
            self.assertEqual(actual, [summary(name, values) for name, values in expected.items()])

    def test_published_tables(self):
        self.check_tables(self.report)

    def test_invalid_cycles(self):
        for index, field, value in [(0, 'cycle', '2'), (99, 'failed_events', '1'),
                                    (0, 'collection', '0'), (23, 'collection', ''),
                                    (96, 'grant_headroom_ms', '0')]:
            with self.subTest(index=index, field=field), self.assertRaises(ValueError):
                rows = self.rows.copy()
                rows[index] = dict(rows[index], **{field: value})
                measurements(rows)

    def test_incorrect_publication(self):
        for old, new in [('collection, s | 99', 'collection, s | 100'),
                         ('14,619 | 15,496', '15,496 | 14,619')]:
            changed = self.report.replace(old, new, 1)
            self.assertNotEqual(changed, self.report)
            with self.subTest(old=old), self.assertRaises(AssertionError):
                self.check_tables(changed)


if __name__ == '__main__':
    unittest.main()
