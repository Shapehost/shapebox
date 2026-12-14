"""LAB-07 coordinator integration with fake parent tools and disposable journals."""
import hashlib
import json
import os
from pathlib import Path
import stat
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

from m5_parent_capacity import coordinator, recheck
from m5_parent_capacity.coordinator import Unit, run_queue
from test_parent_capacity_recheck import GIB, ParentFixture, SAMPLE, window


def records(path):
    with path.open() as stream:
        return [json.loads(line) for line in stream]


def permit(_unit):
    return True


class ObserverIntegration(ParentFixture):
    def test_parent_decline_stops_next_unit(self):
        journal = self.parent.tmp / 'journal'

        def first(sample):
            self.assertEqual(sample.projected, 100 * GIB)
            self.parent.avail = self.parent.total_growth() + 30 * GIB - 1
            self.parent.write()
            return True

        with self.assertRaisesRegex(recheck.StopWork, 'raw_capacity'):
            run_queue(window(), [Unit('first', 10, first), Unit('second', 10, self.fail)],
                      authorize=permit, journal=journal, cleanup_seconds=60)
        rows = records(journal)
        self.assertEqual([r['event'] for r in rows], ['plan', 'intent', 'completed', 'cleanup_handoff'])
        self.assertEqual(rows[-1]['completed'], ['first'])
        self.assertIsNone(rows[-1]['uncertain'])


class QueueIntegration(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.journal = Path(tmp.name) / 'journal'
        self.job = window()
        self.units = [Unit(name, 10, lambda _: True) for name in ('one', 'two', 'three')]
        observer = patch.object(recheck, 'read_sample', return_value=SAMPLE)
        self.read = observer.start()
        self.addCleanup(observer.stop)

    def execute(self, authorize=permit, reserve=60):
        return run_queue(self.job, self.units, authorize=authorize,
                         cleanup_seconds=reserve, journal=self.journal)

    def test_success_and_one_shot(self):
        self.assertEqual(self.execute(), SAMPLE)
        self.assertEqual(self.read.call_count, 4)
        self.assertTrue(self.job.stopped)
        rows = records(self.journal)
        self.assertEqual([r['event'] for r in rows], ['plan'] + 3 * ['intent', 'completed'] +
                         ['settled', 'cleanup_handoff'])
        self.assertEqual(rows[-1]['completed'], ['one', 'two', 'three'])
        self.assertIsNone(rows[-1]['uncertain'])
        self.assertEqual(stat.S_IMODE(self.journal.stat().st_mode), 0o600)
        self.job = window()
        with self.assertRaises(FileExistsError):
            self.execute()
        self.assertEqual(self.read.call_count, 4)

    def test_interrupt_handoff(self):
        def interrupt(_):
            self.assertEqual(records(self.journal)[-1]['unit'], 'two')
            raise KeyboardInterrupt('synthetic')

        self.units[1] = Unit('two', 10, interrupt)
        self.units[2] = Unit('three', 10, self.fail)
        with self.assertRaises(KeyboardInterrupt):
            self.execute()
        rows = records(self.journal)
        self.assertEqual(rows[-1]['event'], 'cleanup_handoff')
        self.assertEqual(rows[-1]['completed'], ['one'])
        self.assertEqual(rows[-1]['uncertain'], 'two')
        self.assertTrue(self.job.stopped)
        self.assertEqual(self.read.call_count, 2)

    def test_abrupt_exit_leaves_intent_and_refuses_replay(self):
        result = subprocess.run([sys.executable, '-I', '-B', '-c', """
import os, sys
sys.path.insert(0, sys.argv[1])
from m5_parent_capacity import recheck
from m5_parent_capacity.coordinator import run_queue, Unit
from test_parent_capacity_recheck import SAMPLE, window
recheck.read_sample = lambda _: SAMPLE
run_queue(window(), [Unit('first', 10, lambda _: True), Unit('second', 10, lambda _: os._exit(37))],
          authorize=lambda _: True, cleanup_seconds=60, journal=sys.argv[2])
""", str(Path(__file__).resolve().parent), str(self.journal)], timeout=15)
        self.assertEqual(result.returncode, 37)
        rows = records(self.journal)
        self.assertEqual([r['event'] for r in rows], ['plan', 'intent', 'completed', 'intent'])
        self.assertEqual(rows[-1]['unit'], 'second')
        with self.assertRaises(FileExistsError):
            self.execute()
        self.read.assert_not_called()

    def test_permission_required_before_read_and_before_dispatch(self):
        self.units[0] = Unit('one', 10, self.fail)
        for replies in ([1], [True, False]):
            with self.subTest(replies=replies):
                self.job = window()
                self.journal = self.journal.with_name(str(len(replies)))
                decisions = iter(replies)
                with self.assertRaisesRegex(recheck.StopWork, 'unit_permission'):
                    self.execute(lambda _: next(decisions))
                self.assertEqual(self.read.call_count, len(replies) - 1)
                self.assertEqual([r['event'] for r in records(self.journal)], ['plan', 'cleanup_handoff'])

    def test_revocation_during_intent_sync_prevents_dispatch(self):
        record = coordinator._record
        allowed = True

        def log(stream, event, **fields):
            nonlocal allowed
            record(stream, event, **fields)
            if event == 'intent':
                allowed = False

        self.units[0] = Unit('one', 10, self.fail)
        with patch.object(coordinator, '_record', side_effect=log):
            with self.assertRaisesRegex(recheck.StopWork, 'unit_permission'):
                self.execute(lambda _: allowed)
        rows = records(self.journal)
        self.assertEqual([r['event'] for r in rows], ['plan', 'intent', 'cleanup_handoff'])
        self.assertEqual(rows[-1]['uncertain'], 'one')

    def test_revocation_during_final_observation_withholds_settlement(self):
        with self.assertRaisesRegex(recheck.StopWork, 'settlement_permission'):
            self.execute(lambda _: self.read.call_count < 4)
        self.assertNotIn('settled', [r['event'] for r in records(self.journal)])
        self.assertEqual(records(self.journal)[-1]['completed'], ['one', 'two', 'three'])

    def test_final_sync_must_preserve_permission_reserve_and_freshness(self):
        record = coordinator._record
        for reason in ('settlement_permission', 'cleanup_reserve', 'stale_check'):
            with self.subTest(reason=reason):
                self.job = window()
                self.journal = self.journal.with_name(reason)
                now = recheck.elapsed()
                allowed = True

                def log(stream, event, **fields):
                    nonlocal now, allowed
                    record(stream, event, **fields)
                    if event != 'cleanup_handoff':
                        return
                    if reason == 'cleanup_reserve':
                        now = self.job.deadline - 59
                    elif reason == 'stale_check':
                        now += self.job.gap + 1
                    else:
                        allowed = False

                with patch.object(coordinator, '_record', side_effect=log), \
                        patch.object(recheck, 'elapsed', side_effect=lambda: now):
                    with self.assertRaisesRegex(recheck.StopWork, reason):
                        self.execute(lambda _: allowed)
                self.assertTrue(self.job.stopped)
                self.assertEqual(records(self.journal)[-1]['event'], 'cleanup_handoff')

    def test_settlement_permission_required(self):
        with self.assertRaisesRegex(recheck.StopWork, 'settlement_permission'):
            self.execute(lambda unit: unit is not None)
        self.assertEqual(self.read.call_count, 3)
        rows = records(self.journal)
        self.assertNotIn('settled', [r['event'] for r in rows])
        self.assertEqual(rows[-1]['completed'], ['one', 'two', 'three'])

    def test_cleanup_reserve_blocks_first_unit(self):
        with self.assertRaisesRegex(recheck.StopWork, 'cleanup_reserve'):
            self.execute(reserve=550)
        self.read.assert_not_called()

    def test_receipt_write_failure_leaves_unit_uncertain(self):
        record = coordinator._record

        def faulty(stream, event, **fields):
            if event == 'completed':
                raise OSError('synthetic receipt failure')
            record(stream, event, **fields)

        with patch.object(coordinator, '_record', side_effect=faulty):
            with self.assertRaises(OSError):
                self.execute()
        rows = records(self.journal)
        self.assertEqual(rows[-1]['completed'], [])
        self.assertEqual(rows[-1]['uncertain'], 'one')
        self.assertEqual(self.read.call_count, 1)

    def test_suspend_during_intent_sync_makes_preflight_stale(self):
        now = 100
        ran = []
        record = coordinator._record

        def suspend(stream, event, **fields):
            nonlocal now
            record(stream, event, **fields)
            if event == 'intent':
                now += 61

        with patch.object(recheck.time, 'monotonic', return_value=100), \
                patch.object(recheck.time, 'time', side_effect=lambda: now + 1000), \
                patch.object(recheck.time, 'CLOCK_BOOTTIME', 7, create=True), \
                patch.object(recheck.time, 'clock_gettime', side_effect=lambda clock: now), \
                patch.object(coordinator, '_record', side_effect=suspend):
            self.job = window()
            self.units = [Unit('one', 10, lambda _: ran.append(True) or True)]
            with self.assertRaisesRegex(recheck.StopWork, 'preflight_age'):
                self.execute()
        self.assertEqual(ran, [])
        self.assertEqual(records(self.journal)[-1]['uncertain'], 'one')

    def test_interrupted_journal_creation_consumes_window(self):
        with patch.object(coordinator.os, 'fsync', side_effect=KeyboardInterrupt):
            with self.assertRaises(KeyboardInterrupt):
                self.execute()
        self.assertEqual(self.journal.read_bytes(), b'')
        self.journal = self.journal.with_name('retry')
        with self.assertRaisesRegex(recheck.StopWork, 'fresh_window'):
            self.execute()
        self.assertFalse(self.journal.exists())
        self.read.assert_not_called()

    def test_changed_journal_never_credits_or_dispatches_following_units(self):
        record = coordinator._record
        for when in ('intent', 'completed', 'cleanup_handoff'):
            with self.subTest(when=when):
                self.job = window()
                self.journal = self.journal.with_name(when)
                old = self.journal.with_suffix('.original')
                historical = b'{"event":"intent","unit":"other"}\n'
                dispatched = []
                self.units = [Unit(name, 10, lambda _, n=name: dispatched.append(n) or True)
                              for name in ('one', 'two')]

                def rotate(stream, event, **fields):
                    record(stream, event, **fields)
                    if event == when and not old.exists():
                        self.journal.rename(old)
                        self.journal.write_bytes(historical)
                        self.journal.chmod(0o600)

                with patch.object(coordinator, '_record', side_effect=rotate):
                    with self.assertRaisesRegex(recheck.StopWork, 'journal_changed'):
                        self.execute()
                self.assertTrue(self.job.stopped)
                self.assertEqual(self.journal.read_bytes(), historical)
                self.assertEqual(records(old)[-1]['event'], when)
                self.assertEqual(dispatched, {'intent': [], 'completed': ['one'],
                                              'cleanup_handoff': ['one', 'two']}[when])

    def test_same_size_rewrite_stops_queue(self):
        record = coordinator._record
        for when, expected in [('intent', []), ('completed', ['one']),
                               ('cleanup_handoff', ['one', 'two'])]:
            with self.subTest(when=when):
                self.job = window()
                self.journal = self.journal.with_name(when)
                dispatched = []
                self.units = [Unit(name, 10, lambda _, n=name: dispatched.append(n) or True)
                              for name in ('one', 'two')]

                def rewrite(stream, event, **fields):
                    record(stream, event, **fields)
                    if event == when:
                        with self.journal.open('r+b') as out:
                            # Change the plan, leaving the latest record intact.
                            out.seek(out.read().index(b'"one"'))
                            out.write(b'"six"')

                with patch.object(coordinator, '_record', side_effect=rewrite):
                    with self.assertRaisesRegex(recheck.StopWork, 'journal_changed'):
                        self.execute()
                self.assertTrue(self.job.stopped)
                self.assertEqual(records(self.journal)[-1]['event'], when)
                self.assertEqual(dispatched, expected)

    def test_rewrite_during_final_authorization_refuses_result(self):
        def authorize(unit):
            if unit is None and records(self.journal)[-1]['event'] == 'cleanup_handoff':
                with self.journal.open('r+b') as out:
                    out.seek(out.read().rindex(b'"one"'))
                    out.write(b'"six"')
            return True

        with self.assertRaisesRegex(recheck.StopWork, 'journal_changed'):
            self.execute(authorize)
        self.assertTrue(self.job.stopped)
        self.assertEqual(records(self.journal)[-1]['completed'][0], 'six')

    def test_transient_read_failure_forbids_handoff(self):
        pread = os.pread
        failed = False

        def read(fd, size, offset):
            nonlocal failed
            if self.job.stopped and not failed:
                failed = True
                raise OSError('synthetic read failure')
            return pread(fd, size, offset)

        with patch.object(os, 'pread', side_effect=read):
            with self.assertRaisesRegex(recheck.StopWork, 'journal_changed'):
                self.execute()
        self.assertTrue(failed)
        self.assertTrue(self.job.stopped)
        self.assertEqual(records(self.journal)[-1]['event'], 'settled')

    def test_journal_scan_bounds_and_short_reads(self):
        data = b'a' * 70000
        digest = hashlib.sha256(data)
        pread = os.pread

        def short_read(fd, size, offset):
            self.assertLessEqual(size, min(65536, len(data) - offset))
            return pread(fd, min(9071, size), offset)

        with self.journal.open('w+b') as out:
            out.write(data)
            out.flush()
            with patch.object(os, 'pread', side_effect=short_read):
                self.assertTrue(coordinator._matches_content(out.fileno(), len(data), digest))
                self.assertEqual(out.tell(), len(data))
                out.truncate(len(data) - 1)
                self.assertFalse(coordinator._matches_content(out.fileno(), len(data), digest))

    def test_incomplete_or_shared_intent_stops_before_dispatch(self):
        for fault in ('truncate', 'link', 'mode'):
            with self.subTest(fault=fault):
                self.job = window()
                self.journal = self.journal.with_name(fault)
                self.units = [Unit('one', 10, self.fail)]
                calls = 0

                def change_after_intent(_):
                    nonlocal calls
                    calls += 1
                    if calls == 3:
                        if fault == 'truncate':
                            with self.journal.open('r+b') as out:
                                out.truncate(1)
                        elif fault == 'link':
                            os.link(self.journal, self.journal.with_suffix('.copy'))
                        else:
                            self.journal.chmod(0o644)
                    return True

                with self.assertRaisesRegex(recheck.StopWork, 'journal_changed'):
                    self.execute(change_after_intent)
                if fault == 'truncate':
                    self.assertEqual(self.journal.read_bytes(), b'{')
                else:
                    self.assertEqual(records(self.journal)[-1]['event'], 'intent')

    def test_interruption_after_journal_move_preserves_synced_intent(self):
        original = self.journal.with_suffix('.original')

        def interrupt(_):
            self.journal.rename(original)
            raise KeyboardInterrupt

        self.units = [Unit('one', 10, interrupt)]
        with self.assertRaises(KeyboardInterrupt):
            self.execute()
        self.assertTrue(self.job.stopped)
        self.assertFalse(self.journal.exists())
        self.assertEqual([row['event'] for row in records(original)], ['plan', 'intent'])

    def test_slow_permission_recheck_cannot_use_old_preflight(self):
        self.units[0] = Unit('one', 10, self.fail)
        with patch.object(recheck, 'elapsed', side_effect=[0, 0, 1, 52, 52]):
            with self.assertRaisesRegex(recheck.StopWork, 'preflight_age'):
                self.execute()

    def test_overrun_stops_dispatch(self):
        with patch.object(recheck, 'elapsed', side_effect=[0, 0, 1, 1, 1, 12]):
            with self.assertRaisesRegex(recheck.StopWork, 'unit_overrun'):
                self.execute()
        self.assertEqual(records(self.journal)[-1]['uncertain'], 'one')
        self.assertEqual(self.read.call_count, 1)

    def test_unconfirmed_callback_stops(self):
        self.units[0] = Unit('one', 10, lambda _: None)
        with self.assertRaisesRegex(recheck.StopWork, 'unconfirmed_unit'):
            self.execute()
        self.assertEqual(records(self.journal)[-1]['uncertain'], 'one')

    def test_duplicate_unit_or_unbounded_unit(self):
        for unit in (self.units[0], Unit('extra', 60, self.fail)):
            self.units[-1] = unit
            with self.assertRaisesRegex(recheck.StopWork, 'unit_plan'):
                self.execute()
        self.assertFalse(self.journal.exists())
        self.read.assert_not_called()

    def test_require_private_evidence_directory(self):
        os.chmod(self.journal.parent, 0o755)
        with self.assertRaisesRegex(recheck.StopWork, 'journal_directory'):
            self.execute()
        self.read.assert_not_called()


if __name__ == '__main__':
    unittest.main()
