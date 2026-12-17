"""Use the unmodified LW2 driver with the existing fake executables."""
import hashlib
import json
from pathlib import Path
import subprocess
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parent))
import m3_u1_review as review
import test_lw2_stream_faults as fixtures


class ReviewTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        driver = fixtures.DriverTest()
        driver.setUp()
        cls.addClassCleanup(driver.doCleanups)
        driver.assertEqual(driver.run_case('U1'), 0)
        tree = driver.t
        cls.raw = (tree.root / 'evidence' / f'U1-{fixtures.RUN}.json').read_bytes()
        cls.args = [fixtures.RUN, fixtures.PROJECT, fixtures.MACHINE, fixtures.BOOT,
                    tree.client_sha, tree.vmctl_sha]

    def test_driver_bytes_never_certify_crash(self):
        pin = hashlib.sha256(self.raw).hexdigest()
        result = subprocess.run([sys.executable, '-I', '-B', review.__file__, pin, *self.args],
                                input=self.raw, capture_output=True, check=True, timeout=10)
        self.assertEqual(json.loads(result.stdout), dict(scope='u1_timeout_receipt_only', receipt_sha256=pin,
                         installed_crash_verified=False, pending_at_exit_verified=False, brw25_complete=False))
        for index in range(7):
            args = [pin, *self.args]
            args[index] = 'a' * len(args[index])
            with self.subTest(index=index), self.assertRaises(ValueError):
                review.review(self.raw, *args)

    def test_short_fraction_is_not_driver_encoding(self):
        for key in ('started_at', 'finished_at'):
            receipt = json.loads(self.raw)
            receipt.update(started_at='2026-12-16T00:00:00.100000Z', finished_at='2026-12-16T00:00:01.100000Z')
            receipt[key] = receipt[key].replace('.100000Z', '.1Z')
            raw = (json.dumps(receipt, sort_keys=True, indent=1) + '\n').encode()
            with self.subTest(key=key), self.assertRaises(ValueError):
                review.review(raw, hashlib.sha256(raw).hexdigest(), *self.args)

    def test_passing_driver_verdict_cannot_hide_conflicts(self):
        for fault in ('reordered', 'duplicate', 'count', 'sequence', 'terminal', 'next', 'epoch',
                      'final_session', 'false_close', 'boot', 'job', 'claimed_crash', 'duplicate_key'):
            receipt = json.loads(self.raw)
            rows = receipt['stages']
            if fault == 'reordered':
                rows.reverse()
            elif fault == 'duplicate':
                rows.append(dict(rows[1], status='running'))
            elif fault == 'count':
                rows[1]['frames_accepted'] = True
            elif fault == 'sequence':
                rows[1]['sequence'] += 1
            elif fault == 'terminal':
                rows[1]['terminal_id'] = '8' * 32
            elif fault == 'next':
                rows[2]['next_sequence'] -= 1
            elif fault == 'epoch':
                rows[3]['same_epoch'] = 1
            elif fault == 'final_session':
                rows[4]['same_session'] = False
            elif fault == 'false_close':
                rows[3]['close']['http_status'] = 409
            elif fault == 'boot':
                receipt['guest_boot_after'] = fixtures.OTHER_BOOT
            elif fault == 'job':
                receipt['exec'][1]['guest_exit'] = False
            elif fault == 'claimed_crash':
                receipt['installed_crash_verified'] = True
            self.assertEqual(fixtures.lw2.u1_verdict(0, rows), [])
            raw = (json.dumps(receipt, sort_keys=True, indent=1) + '\n').encode()
            if fault == 'duplicate_key':
                raw = raw.replace(b'"case":', b'"case": "L3", "case":')
            with self.subTest(fault=fault), self.assertRaises((ValueError, KeyError)):
                review.review(raw, hashlib.sha256(raw).hexdigest(), *self.args)


if __name__ == '__main__':
    unittest.main()
