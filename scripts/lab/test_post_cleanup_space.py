"""Synthetic traces only. No filesystem or guest observations."""
from datetime import datetime, timedelta, timezone
import hashlib
import json
from pathlib import Path
import subprocess
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parent))
import post_cleanup_space as space  # noqa: E402


def trace(edit=None):
    start = datetime(2026, 12, 13, 23, 59, 59, tzinfo=timezone.utc)
    lines = ['utc,elapsed_ms,available_bytes,free_bytes,free_inodes']
    for i in range(31):
        elapsed = 3 + i * 2001
        row = [(start + timedelta(milliseconds=elapsed)).isoformat(), elapsed, 4096, 8192, 200]
        if edit:
            edit(i, row)
        lines.append(','.join(map(str, row)))
    return ('\n'.join(lines) + '\n').encode()


def replace(index, field, value):
    return trace(lambda i, row: row.__setitem__(field, value) if i == index else None)


class PostCleanupSpaceTests(unittest.TestCase):
    def test_constant_across_midnight(self):
        report = space.summarize(trace())
        self.assertEqual(report['observed_ms'], 60030)
        for counter in report['counters'].values():
            self.assertTrue(counter['unchanged_across_samples'])
            self.assertEqual(counter['final_equal_samples'], 31)
            self.assertEqual(counter['final_equal_span_ms'], 60030)
            self.assertEqual(counter['changes'], [])

    def test_no_mount_or_cleanup_claim_even_with_matching_digest(self):
        # Another mount can produce identical bytes and the same digest.
        data = trace()
        report = space.summarize(data, hashlib.sha256(data).hexdigest())
        self.assertTrue(report['pin_verified'])
        self.assertFalse(report['mount_verified'])
        self.assertFalse(report['cleanup_verified'])
        self.assertEqual(report['scope'], 'sampled_counters_only')

    def test_delayed_increase_and_constant_suffix(self):
        data = trace(lambda i, row: row.__setitem__(3, 12288) if i >= 10 else None)
        metrics = space.summarize(data)['counters']
        self.assertTrue(metrics['available_bytes']['unchanged_across_samples'])
        free = metrics['free_bytes']
        self.assertEqual(free['changes'], [dict(after_ms=18012, by_ms=20013, delta=4096)])
        self.assertEqual(free['final_equal_samples'], 21)
        self.assertEqual(free['final_equal_span_ms'], 40020)

    def test_return_to_initial_value_and_last_sample_change(self):
        metrics = space.summarize(replace(29, 4, 201))['counters']
        inodes = metrics['free_inodes']
        self.assertEqual(inodes['first'], inodes['final'])
        self.assertFalse(inodes['unchanged_across_samples'])
        self.assertEqual([x['delta'] for x in inodes['changes']], [1, -1])
        self.assertEqual(inodes['final_equal_samples'], 1)
        self.assertEqual(inodes['final_equal_span_ms'], 0)

    def test_unsteady(self):
        values = space.summarize(trace(lambda i, row: row.__setitem__(2, i % 2 * 4096)))
        self.assertEqual(len(values['counters']['available_bytes']['changes']), 30)
        self.assertTrue(values['counters']['free_bytes']['unchanged_across_samples'])

    def test_mutation_requires_external_pin(self):
        changed = replace(12, 3, 12288)
        self.assertFalse(space.summarize(changed)['pin_verified'])
        with self.assertRaises(ValueError):
            space.summarize(changed, hashlib.sha256(trace()).hexdigest())

    def test_truncation_extra_and_unknown_columns(self):
        data = trace()
        for bad in (b'', data[:-1], data.rsplit(b'\n', 2)[0] + b'\n', data + b'\n',
                    data + data, data.replace(b'utc,', b'mount,utc,'), replace(5, 2, '0,1'),
                    data.replace(b'utc', b'\xff'), b'a' * 4096 + b'\n'):
            with self.subTest(length=len(bad)), self.assertRaises(ValueError):
                space.summarize(bad)

    def test_cadence_and_clock_disagreement(self):
        for bad in (replace(0, 1, 1000), replace(2, 1, 2004), replace(3, 1, 6003),
                    replace(30, 1, 62000), replace(1, 0, '2026-12-14T00:00:02.500000+00:00'),
                    replace(1, 0, '2026-12-13T23:59:58+00:00'), replace(1, 0, '2026-12-14T00:00:01'),
                    replace(1, 0, '2026-12-14T01:00:01+01:00')):
            with self.subTest(sample=bad.splitlines()[2]), self.assertRaises(ValueError):
                space.summarize(bad)

    def test_invalid_or_inconsistent_numbers(self):
        for column in range(1, 5):
            for bad in ('', '-1', '+3', '1e3', ' NaN', 2**63, '04096'):
                with self.subTest(column=column, bad=bad), self.assertRaises(ValueError):
                    space.summarize(replace(12, column, bad))
        with self.assertRaises(ValueError):
            space.summarize(replace(1, 2, 8193))

    def test_cli_redacts_rejected_input(self):
        cmd = [sys.executable, '-IB', space.__file__]
        result = subprocess.run(cmd, input=replace(1, 0, 'never-echo'), capture_output=True)
        self.assertEqual(result.returncode, 2)
        self.assertEqual(result.stdout, b'')
        self.assertNotIn(b'never-echo', result.stderr)
        pin = hashlib.sha256(trace()).hexdigest()
        result = subprocess.run(cmd + ['--sha256', pin], input=trace(), capture_output=True, check=True)
        self.assertTrue(json.loads(result.stdout)['pin_verified'])


if __name__ == '__main__':
    unittest.main()
