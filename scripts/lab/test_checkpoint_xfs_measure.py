"""Offline replay of the retained M0-05 XFS pair and reclamation measurement."""
import csv
from datetime import datetime
import hashlib
import json
from pathlib import Path
import re
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parent))
from checkpoint_xfs_writes import STEP, expected_disk, replay


LOG = (Path(__file__).resolve().parents[2] / 'docs/reports/evidence'
       / 'release-n-lw8-disk-2026-12-13/xfs-measure.txt')


class WriteReplay(unittest.TestCase):
    def test_retained_timing_unavailable(self):
        raw = LOG.read_bytes()
        rows = replay(raw)
        self.assertEqual(len(rows), 16)
        self.assertTrue(all(row['synced_write_us'] is None for row in rows))
        with self.assertRaises(ValueError):
            replay(raw + b'\n')  # Only the exact retained file can omit all write records.

    def test_synthetic_write_records(self):
        # Insert synthetic timings in memory only. Derive mount changes from
        # cumulative counters independently of the replay's available bytes.
        lines = []
        previous = None
        for line in LOG.read_text().splitlines():
            lines.append(line)
            if 'XFS_SAMPLE' not in line:
                continue
            used = int(line.split('delta_used_bytes=')[1])
            match = re.search(r'phase=write_(\d+)_disk_(\d+)', line)
            if match:
                gen, disk = map(int, match.groups())
                lines.append(f'    checkpoint_xfs_measure_linux_test.go:204: XFS_WRITE generation={gen} '
                             f'disk={disk} offset_bytes={(gen-1)*STEP} length_bytes={STEP} '
                             f'synced_write_us=1234 mount_delta_bytes={used-previous}')
            previous = used
        trace = '\n'.join(lines)
        rows = replay(trace.encode())
        self.assertEqual([row['synced_write_us'] for row in rows], [1234] * 16)
        self.assertEqual(sum(row['mount_delta_bytes'] for row in rows), 67_854_336)
        writes = [line for line in lines if 'XFS_WRITE' in line]
        copy = next(line for line in lines if 'XFS_COPY' in line)
        baseline = next(line for line in lines if 'XFS_SAMPLE phase=baseline ' in line)
        before_cleanup = next(line for line in lines if 'XFS_SAMPLE phase=before_cleanup ' in line)
        passed = next(line for line in lines if line.startswith('    --- PASS: ') and '/xfs_measure (' in line)
        for old, new in [
            (writes[0] + '\n', ''), (writes[0], writes[1]), (writes[0], writes[0] + '\n' + writes[0]),
            ('offset_bytes=0', 'offset_bytes=1'), ('length_bytes=4194304', 'length_bytes=0'),
            ('synced_write_us=1234', 'synced_write_us=0'), ('synced_write_us=1234', 'synced_write_us=52061'),
            ('mount_delta_bytes=4243456', 'mount_delta_bytes=-4243456'),
            ('elapsed_us=349438', 'elapsed_us=297377'), ('delta_used_bytes=138727424', 'delta_used_bytes=0'),
            ('phase=write_1_disk_0', 'phase=write_1_disk_1'), ('XFS_PAIR generation=1', 'XFS_PAIR generation=2'),
            ('root_sha256=', 'root_sha256=0'), ('data_sha256=', 'data_sha256=0'),
            ('fixture_rc=0', writes[-1]),
            ('fixture_rc=0', copy.replace('guarded_restore_us=102083', 'guarded_restore_us=1')),
            (before_cleanup, before_cleanup + '\n' + baseline),
            (before_cleanup, before_cleanup + '\n' + before_cleanup),
            ('free_bytes=8361250816', f'free_bytes={1 << 63}'),
            ('free_inodes=4645759', f'free_inodes={1 << 64}'),
            (passed, passed.split('(')[0] + '('), (passed, passed + ' trailing'),
        ]:
            with self.subTest(old=old, new=new), self.assertRaises(ValueError):
                replay(trace.replace(old, new, 1).encode())


class XFSMeasurement(unittest.TestCase):
    def retained_rows(self, name, pin):
        raw = (LOG.parent / name).read_bytes()
        self.assertEqual(hashlib.sha256(raw).hexdigest(), pin)
        return list(csv.DictReader(raw.decode('ascii').splitlines()))

    def test_full_copy_control(self):
        raw = (LOG.parents[1] / 'm0-storage/storage-5071ad22c15f.json').read_bytes()
        self.assertEqual(hashlib.sha256(raw).hexdigest(),
                         '1a38713872eb4b0944b6a8c69c093f40681bf2f0de8b05857e72a0ebd2326f78')
        record = json.loads(raw)
        self.assertTrue(record['passed'] and record['cleanup_verified'])
        for key in ('seed', 'clone_before', 'clone_after', 'full_copy'):
            self.assertEqual(record[key]['bytes'], 32 << 20)
        self.assertEqual(record['full_copy']['allocated_bytes'], 32 << 20)
        self.assertEqual(record['full_copy']['sha256'], record['seed']['sha256'])
        self.assertEqual(record['clone_before']['sha256'], record['seed']['sha256'])
        self.assertNotEqual(record['clone_after']['sha256'], record['seed']['sha256'])
        self.assertEqual(record['payload_sha256'], record['extracted_payload_sha256'])
        self.assertEqual(record['clone_after']['allocated_bytes'] - record['clone_before']['allocated_bytes'],
                         4_558_848)
        self.assertEqual(record['headroom_after_write_bytes'], record['headroom_after_cleanup_bytes'])

    def test_installed_collection_headroom(self):
        rows = self.retained_rows('full2-rows.csv',
                                  'a7c7ff9b1bc646d5f5864b87e1c870f4f3a2870b9c6d8e352efe4ce2bac57b21')
        self.assertEqual([int(row['cycle']) for row in rows], list(range(1, 101)))
        before = [int(row['free_bytes_before_collection']) for row in rows]
        after = [int(row['free_bytes_after_collection']) for row in rows]
        low = min(before + after)
        self.assertEqual((low, before.index(low) + 1), (69_281_046_528, 99))
        # Historical entry threshold, not a continuous runtime requirement.
        self.assertEqual(low - (64 << 30), 561_569_792)
        self.assertEqual(rows[0]['collection'], '')
        self.assertEqual(before[0], after[0])
        times = [float(row['collection']) for row in rows[1:]]
        self.assertEqual((min(times), max(times)), (7.173177, 11.325994))
        # Only cycle two collects the first checkpoint. Keep it separate.
        gains = [end - start for start, end in zip(before[1:], after[1:])]
        self.assertEqual(gains[0], 3_309_051_904)
        self.assertEqual((min(gains[1:]), max(gains[1:])), (6_490_046_464, 6_558_580_736))
        self.assertEqual((min(after[1:]), max(after[1:])), (75_806_158_848, 75_869_380_608))
        self.assertEqual(after[1] - after[-1], 23_822_336)
        # Reconcile inter-cycle consumption with collection gains, without
        # attributing mount-wide changes to an individual checkpoint.
        consumption = [end - start for end, start in zip(after[:-1], before[1:])]
        self.assertEqual((min(consumption), max(consumption)), (6_490_050_560, 6_563_917_824))

        post = self.retained_rows('post-free.csv',
                                  '0ad5e3d0d0c5a1f6e0974cf706c63b4564a9bb2259698b9845ceb317cc0c46f8')
        self.assertEqual(len(post), 31)
        elapsed = [int(row['elapsed_ms']) for row in post]
        self.assertEqual((elapsed[0], elapsed[-1]), (0, 60_008))
        self.assertTrue(all(0 < b - a <= 2_001 for a, b in zip(elapsed, elapsed[1:])))
        origin = datetime.fromisoformat(post[0]['utc'])
        for row, millis in zip(post, elapsed):
            observed = datetime.fromisoformat(row['utc'])
            self.assertLess(abs((observed - origin).total_seconds() * 1000 - millis), 1)
            self.assertEqual((int(row['available_bytes']), int(row['free_bytes']), int(row['free_inodes'])),
                             (85_782_085_632, 85_782_085_632, 50_180_043))
        self.assertEqual(int(post[0]['available_bytes']) - after[-1], 9_938_210_816)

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
        previous = copied
        deltas, cumulative = [], []
        for generation in range(1, 9):
            root = sample(f'write_{generation}_disk_0')
            data = sample(f'write_{generation}_disk_1')
            deltas.extend((previous - root, root - data))
            cumulative.append(copied - data)
            previous = data
            self.assertEqual(read('PAIR', 'generation bytes_written_per_disk root_sha256 data_sha256'),
                             [generation, generation * STEP, expected_disk(0, generation), expected_disk(1, generation)])

        # Mount-wide differences can be smaller than the synced writes.
        # The intervals also include verification and other filesystem work.
        self.assertEqual((min(deltas), max(deltas)), (4_169_728, 4_395_008))
        self.assertEqual((sum(deltas[::2]), sum(deltas[1::2])), (34_000_896, 33_853_440))
        self.assertEqual(cumulative, [8_437_760, 17_059_840, 25_452_544, 33_841_152,
                                      42_270_720, 50_663_424, 59_273_216, 67_854_336])
        self.assertEqual(sum(deltas) - len(deltas) * STEP, 745_472)
        self.assertEqual(baseline - before + clone_delta + copy_delta + sum(deltas),
                         baseline - min(space))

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
