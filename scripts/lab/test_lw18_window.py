"""Offline checks for a single LW18 case and its cleanup reservation."""
import json
from pathlib import Path
import subprocess
import sys
import unittest


SCRIPT = Path(__file__).with_name('lw18_window.py')
START = 1_800_000_000
HOUR = 3600
DEFAULTS = dict(first_request=START, observed_now=START + HOUR,
                rental_end=START + 48 * HOUR, cost_end=START + 72 * HOUR,
                case_seconds=2 * HOUR, cleanup_seconds=HOUR)


def arguments(**changes):
    values = dict(DEFAULTS, **changes)
    return [arg for key, value in values.items() if value is not None
            for arg in ('--' + key.replace('_', '-'), str(value))]


class Window(unittest.TestCase):
    def invoke(self, args):
        return subprocess.run([sys.executable, '-IB', str(SCRIPT), *args],
                              capture_output=True, text=True, timeout=10)

    def check(self, cutoff, margin, **changes):
        result = self.invoke(arguments(**changes))
        self.assertEqual(result.returncode, 0 if margin >= 0 else 1, result.stderr)
        self.assertEqual(result.stderr, '')
        report = json.loads(result.stdout)
        self.assertIs(type(report['cutoff']), int)
        self.assertIs(type(report['margin_seconds']), int)
        self.assertEqual(report['cutoff'], START + cutoff)
        self.assertEqual(report['margin_seconds'], margin)
        self.assertIs(report['fits'], margin >= 0)
        self.assertIs(report['admission'], False)

    def refuse(self, args):
        result = self.invoke(args)
        self.assertEqual(result.returncode, 2, result.stderr)
        self.assertEqual(result.stdout, '')

    def test_owner_limit_starts_at_first_request(self):
        self.check(24 * HOUR, 20 * HOUR)
        self.check(24 * HOUR, 0, observed_now=START + 21 * HOUR)
        self.check(24 * HOUR, -1, observed_now=START + 21 * HOUR + 1)
        self.check(24 * HOUR, -3 * HOUR, observed_now=START + 24 * HOUR)

    def test_earlier_deadline_includes_elapsed_and_cleanup(self):
        for early, later in [('cost_end', 'rental_end'), ('rental_end', 'cost_end')]:
            with self.subTest(early=early):
                limits = {early: START + 4 * HOUR, later: START + 5 * HOUR}
                self.check(4 * HOUR, 0, **limits)
                self.check(4 * HOUR, -1, cleanup_seconds=HOUR + 1, **limits)
                self.check(4 * HOUR, -1, case_seconds=2 * HOUR + 1, **limits)
                self.check(HOUR - 1, -3 * HOUR - 1, **{early: START + HOUR - 1})

    def test_continuous_soak_cannot_fit(self):
        self.check(24 * HOUR, -49 * HOUR, observed_now=START, case_seconds=72 * HOUR,
                   rental_end=START + 96 * HOUR, cost_end=START + 96 * HOUR)

    def test_clock_reversal_and_zero_durations(self):
        self.refuse(arguments(observed_now=START - 1))
        self.refuse(arguments(case_seconds=0))
        self.refuse(arguments(cleanup_seconds=0))

    def test_required_fields_and_strict_decimal(self):
        for key in DEFAULTS:
            with self.subTest(key=key):
                self.refuse(arguments(**{key: None}))
                self.refuse(arguments(**{key: '+12'}))
        for value in ('-1', '1.0', '1e2', '1_000', ' 12', '12 ', '１２', ''):
            with self.subTest(value=value):
                self.refuse(arguments(case_seconds=value))

    def test_ambiguous_or_unknown_arguments(self):
        self.refuse(arguments() + ['--rental-end', str(START + HOUR)])
        self.refuse(arguments(cost_end=None) + ['--cost', str(START + HOUR)])
        self.refuse(arguments() + ['--unknown'])


if __name__ == '__main__':
    unittest.main()
