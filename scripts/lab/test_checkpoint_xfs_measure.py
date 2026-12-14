"""Offline replay of the retained M0-05 XFS pair and reclamation measurement."""
import hashlib
from pathlib import Path
import re
import unittest


LOG = (Path(__file__).resolve().parents[2] / 'docs/reports/evidence'
       / 'release-n-lw8-disk-2026-12-13/xfs-measure.txt')
STEP = 4 << 20


def expected_disk(disk, generation):
    # Reconstruct each round independently. An unwritten extent still holds
    # the original A (root) or B (data) seed from measureXFSRestore.
    digest = hashlib.sha256()
    for extent in range(1, 9):
        value = (16 * extent if extent <= generation else ord('A')) + disk
        digest.update(bytes([value]) * STEP)
    return digest.hexdigest()


class XFSMeasurement(unittest.TestCase):
    def test_retained_measurement(self):
        raw = LOG.read_bytes()
        self.assertEqual(hashlib.sha256(raw).hexdigest(),
                         'fdad1e9664e29e23eebbb3c44ded96854559c5f41ff9c5a0553501c6805525bb')
        lines = raw.decode('ascii').splitlines()
        self.assertIn('/dev/vda3 xfs', lines)
        self.assertTrue(any('reflink=1 ' in line for line in lines))
        self.assertIn("+ echo '0c5bd01b68158300b69dc39efa611c155ba4ad3295e25a28600999a69d9a7ea9  /root/check'", lines)
        self.assertIn('/root/check: OK', lines)
        name = 'TestLocalCheckpointRestorePrivatePayload/xfs_measure'
        start = lines.index('=== RUN   ' + name)
        end = next(i for i, line in enumerate(lines) if line.startswith('    --- PASS: ' + name + ' ('))
        self.assertIn('empty_payload_removed', lines[end:])
        self.assertIn('fixture_rc=0', lines[end:])
        rows = iter(lines[start + 1:end])

        def read(kind, fields):
            line = next(rows)
            m = re.fullmatch(r'    checkpoint_xfs_measure_linux_test\.go:\d+: XFS_' + kind + r' (.*)', line)
            self.assertIsNotNone(m, line)
            pairs = [part.split('=', 1) for part in m[1].split()]
            self.assertEqual([k for k, _ in pairs], fields.split())
            return [int(v) if re.fullmatch(r'-?\d+', v) else v for _, v in pairs]

        times, space = [], []

        def sample(phase):
            label, instant, available, free, inodes, used = read(
                'SAMPLE', 'phase elapsed_us available_bytes free_bytes free_inodes delta_used_bytes')
            self.assertEqual(label, phase)
            self.assertGreater(instant, times[-1] if times else 0)
            self.assertGreaterEqual(free, available)
            self.assertGreaterEqual(available, (256 if times else 512) << 20)
            self.assertGreaterEqual(inodes, 128)
            times.append(instant)
            space.append(available)
            self.assertEqual(used, space[0] - available)
            return available

        baseline = sample('baseline')
        before, cloned, copied = (sample(stage) for stage in ('before_clone', 'after_clone', 'after_full_copy'))
        clone_us, clone_delta, copy_us, copy_delta = read(
            'COPY', 'guarded_restore_us clone_delta_bytes dense_control_us dense_delta_bytes')
        self.assertEqual((clone_delta, copy_delta), (before - cloned, cloned - copied))
        self.assertTrue(0 < clone_us <= times[2] - times[1])
        self.assertTrue(0 < copy_us <= times[3] - times[2])
        for generation in range(1, 9):
            sample(f'write_{generation}_disk_0')
            sample(f'write_{generation}_disk_1')
            self.assertEqual(read('PAIR', 'generation bytes_written_per_disk root_sha256 data_sha256'),
                             [generation, generation * STEP, expected_disk(0, generation), expected_disk(1, generation)])

        self.assertLess(sample('before_cleanup'), baseline)
        pre = times[-1]
        post = []
        for i in range(22):
            post.append(sample(f'post_cleanup_{i}'))
        first, confirmed = read('RECLAIM', 'first_return_us confirmed_us')
        deleted, sampled, count = read('SETTLEMENT', 'cleanup_end_us sampled_us samples')
        pairs, cleanup, low, peak, remaining, status, elapsed = read(
            'RESULT', 'pairs cleanup_us min_available_bytes peak_sampled_growth_bytes final_delta_bytes reclaim elapsed_ms')
        self.assertTrue(next(rows).startswith('--- PASS: TestLocalCheckpointRestorePrivatePayload ('))
        self.assertIsNone(next(rows, None))
        self.assertEqual((pairs, low, peak, remaining), (8, min(space), baseline - min(space), baseline - space[-1]))
        self.assertEqual((sampled, count, status), (confirmed, len(post), 'observed'))
        self.assertTrue(pre <= deleted - cleanup < deleted <= times[-count])
        # Each sample is logged before the fixture reads the clock again
        # for the recovery decision. Check both clocks independently.
        post_times = times[-count:]
        recovered = next(i for i, free in enumerate(post) if free >= baseline)
        self.assertTrue(all(free >= baseline for free in post[recovered:]))
        self.assertGreaterEqual(post_times[-1] - post_times[recovered], 2_000_000)
        self.assertLessEqual(max(b - a for a, b in zip(post_times, post_times[1:])), 500_000)
        self.assertTrue(post_times[recovered] <= deleted + first < post_times[recovered + 1])
        self.assertTrue(post_times[-1] <= deleted + confirmed < (elapsed + 1) * 1000)
        self.assertTrue(first + 2_000_000 <= confirmed <= 15_000_000)


if __name__ == '__main__':
    unittest.main()
