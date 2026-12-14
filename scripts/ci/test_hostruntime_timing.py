"""Offline selector checks on observed and synthetic matrix names."""

from io import StringIO
from pathlib import Path
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parent))
import hostruntime_timing as timing

SAMPLE = Path(__file__).resolve().parents[2] / 'docs/reports/evidence/s39-linux-timing-2026-12-14.csv'
FAULTS = SAMPLE.with_name('s39-linux-faults-2026-12-14.txt')
HEADER = 'matrix,sequence,seconds\n'


class Scheduling(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.groups = timing.groups()

    def assert_retained_sequences(self, stream):
        rows = timing.loads(stream, self.groups)
        lines = FAULTS.read_text().splitlines()
        for family, column, count in [('io-', 'injections', 31), ('death-', 'deaths', 26)]:
            start, = [i + 1 for i, line in enumerate(lines) if line.startswith('Sequence ' + column + ' ')]
            self.assertTrue(lines[start + count].startswith('Total '))
            expected = [line.split()[0] for line in lines[start:start + count]]
            actual = [seq for group, items in rows.items() if group.startswith(family) for seq in items]
            self.assertCountEqual(actual, expected, family)

    def test_retained_sequences_selected_exactly_once(self):
        with SAMPLE.open() as stream:
            self.assert_retained_sequences(stream)

    def test_missing_and_replaced_sequences(self):
        sample = SAMPLE.read_text()
        missing = ''.join(line for line in sample.splitlines(keepends=True)
                          if not line.startswith('death,publication-abort,'))
        replaced = sample.replace('io,transition-launch,', 'io,publication-abort,')
        for name, data in [('missing', missing), ('replaced', replaced)]:
            with self.subTest(name=name), self.assertRaises(AssertionError):
                self.assert_retained_sequences(StringIO(data))

    def test_unknown_sequences_and_overruns(self):
        source = StringIO(HEADER + 'io,future,3600.01\ndeath,future,0.12\n')
        rows = timing.loads(source, self.groups)
        summary = list(timing.report(rows))
        self.assertIn('io-rest timed=1/1 seconds=3600.01 headroom=-0.01', summary)
        self.assertIn('death-c timed=1/1 seconds=0.12 headroom=3599.88', summary)

    def test_missing_times_are_not_zero(self):
        rows = timing.loads(StringIO(HEADER + 'io,future,1.00\nio,other,\n'), self.groups)
        summary = list(timing.report(rows))
        self.assertIn('io-rest timed=1/2 incomplete', summary)
        self.assertIn('death-c timed=0/0 incomplete', summary)

    def test_invalid_times_duplicates_and_ambiguous_routes(self):
        for body in ('io,future,NaN', 'io,future,-1', 'io,future,1\nio,future,2'):
            with self.subTest(body=body), self.assertRaises(ValueError):
                timing.loads(StringIO(HEADER + body), self.groups)
        for groups in ({}, {'a': ('.*',), 'b': ('.*',)}):
            with self.assertRaises(ValueError):
                timing.loads(StringIO(HEADER + 'io,future,1'), groups)


if __name__ == '__main__':
    unittest.main()
