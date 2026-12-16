"""Only a private stdin reader and synthetic observations. No services."""
import select
import signal
import subprocess
import sys
import time
import unittest
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parent))
import m3_pending_write as witness

BOOT = '01234567-89ab-cdef-0123-456789abcdef'
REQUEST = 'a' * 64


class PendingTests(unittest.TestCase):
    def setUp(self):
        # Use a private, disposable interpreter with no service or network.
        code = 'import sys; print("ready", flush=True); sys.stdin.buffer.read(1)'
        child = subprocess.Popen([sys.executable, '-I', '-B', '-c', code],
                                 stdin=subprocess.PIPE, stdout=subprocess.PIPE)
        self.child = child
        self.addCleanup(self.cleanup_child)
        self.assertTrue(select.select([child.stdout], [], [], 5)[0])
        self.assertEqual(child.stdout.readline(), b'ready\n')
        self.rows = []

    def cleanup_child(self):
        self.child.stdin.close()
        self.child.wait(timeout=5)
        self.child.stdout.close()

    def probe(self, challenge, deadline):
        self.assertLess(time.monotonic_ns(), deadline)
        row = dict(challenge=challenge, guest_boot_id=BOOT, request_sha256=REQUEST,
                   state='pty_write_pending', write_id='b' * 32)
        self.rows.append(row)
        return row

    def begin(self, probe=None):
        return witness.before_exit(self.child, probe or self.probe, guest_boot_id=BOOT,
                                   request_sha256=REQUEST, deadline_ns=time.monotonic_ns()+2_000_000_000)

    def stop_reader(self):
        self.child.kill()
        self.assertEqual(self.child.wait(timeout=5), -signal.SIGKILL)

    def test_exact_owned_child_exit_and_no_crash_credit(self):
        finish = self.begin()
        self.stop_reader()
        report = finish()
        self.assertNotEqual(self.rows[0]['challenge'], self.rows[1]['challenge'])
        self.assertEqual(report['old_pid'], self.child.pid)
        self.assertEqual(report['old_exit_code'], -signal.SIGKILL)
        times = [report[k] for k in ('started_ns', 'live_ns', 'exited_ns', 'finished_ns')]
        self.assertEqual(times, sorted(times))
        for key in ('pending_at_exit_verified', 'installed_crash_verified', 'brw25_complete'):
            self.assertIs(report[key], False)
        with self.assertRaises(ValueError):
            finish()
        self.assertEqual(len(self.rows), 2)

    def test_exit_during_first_sample(self):
        def probe(*args):
            row = self.probe(*args)
            self.stop_reader()
            return row
        with self.assertRaises(ValueError):
            self.begin(probe)
        with self.assertRaises(ValueError):
            self.begin()
        self.assertEqual(len(self.rows), 1)

    def test_premature_observation_spends_attempt(self):
        finish = self.begin()
        with self.assertRaises(ValueError):
            finish()
        self.stop_reader()
        with self.assertRaises(ValueError):
            finish()
        self.assertEqual(len(self.rows), 1)

    def test_normal_exit(self):
        finish = self.begin()
        self.child.stdin.close()
        self.assertEqual(self.child.wait(timeout=5), 0)
        with self.assertRaises(ValueError):
            finish()
        self.assertEqual(len(self.rows), 1)

    def test_no_unanswered_frame_or_unrelated_probe(self):
        for key, value in (('state', 'mutation_sent_unacknowledged'), ('write_id', ''),
                           ('request_sha256', 'c'*64), ('guest_boot_id', 'other'), ('unexpected', 1)):
            with self.subTest(key=key), self.assertRaises(ValueError):
                self.begin(lambda *args: dict(self.probe(*args), **{key: value}))
        self.assertIsNone(self.child.poll())

    def test_stale_reply(self):
        finish = self.begin(lambda *args: self.rows[0] if self.rows else self.probe(*args))
        self.stop_reader()
        with self.assertRaises(ValueError):
            finish()

    def test_distinct_write_of_identical_request(self):
        def probe(*args):
            row = self.probe(*args)
            if len(self.rows) == 2:
                self.rows[0]['write_id'] = row['write_id'] = 'c' * 32
            return row
        finish = self.begin(probe)
        self.stop_reader()
        with self.assertRaises(ValueError):
            finish()

    def test_late_reply_at_caller_or_local_deadline(self):
        for caller in (10**8, 2*10**9):
            with self.subTest(caller=caller), patch.object(witness.time, 'monotonic_ns', return_value=0) as clock:
                def probe(challenge, deadline):
                    self.assertEqual(deadline, min(caller, 10**9))
                    result = self.probe(challenge, deadline)
                    clock.return_value = deadline
                    return result

                with self.assertRaises(ValueError):
                    witness.before_exit(self.child, probe, guest_boot_id=BOOT,
                                        request_sha256=REQUEST, deadline_ns=caller)
        self.assertIsNone(self.child.poll())

    def test_second_sample_too_late(self):
        def probe(*args):
            row = self.probe(*args)
            if len(self.rows) == 2:
                clock.return_value = args[1]
            return row
        with patch.object(witness.time, 'monotonic_ns', return_value=0) as clock:
            finish = self.begin(probe)
            self.stop_reader()
            with self.assertRaises(ValueError):
                finish()
        self.assertEqual(len(self.rows), 2)

    def test_expired_after_exit_never_probes_again(self):
        finish = self.begin()
        self.stop_reader()
        with patch.object(witness.time, 'monotonic_ns', return_value=10**30), self.assertRaises(ValueError):
            finish()
        self.assertEqual(len(self.rows), 1)


if __name__ == '__main__':
    unittest.main()
