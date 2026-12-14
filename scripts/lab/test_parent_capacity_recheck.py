"""LAB-07 synthetic parent readings. Never connect to a guest or lab host."""
from pathlib import Path
import subprocess
import time
import unittest
from unittest.mock import patch

from m5_parent_capacity import recheck as guard
from test_m5_parent_capacity import GIB, LAB01, LAB02, Parent, disk_xml, domain_xml

CI = '44444444-4444-4444-4444-444444444444'
SAMPLE = guard.Sample(('baseline',), 100 * GIB, 30 * GIB, 32 * GIB)


def window():
    return guard.CapacityWindow(CI, 32 * GIB, time.time() + 600, 60)


class QueueTests(unittest.TestCase):
    def test_declines_stop_new_work_even_after_recovery(self):
        for field in ('available', 'projected', 'memory', 'inventory'):
            value = ('changed',) if field == 'inventory' else getattr(SAMPLE, field) - 1
            decline = SAMPLE._replace(**{field: value})
            with self.subTest(field=field), patch.object(guard, 'read_sample',
                                                        side_effect=[SAMPLE, decline, SAMPLE]) as check:
                ran = []
                job = window()
                for step in range(3):
                    try:
                        job.check()
                        ran.append(step)
                    except guard.StopWork:
                        pass
                self.assertEqual(ran, [0])
                self.assertEqual(check.call_count, 2)

    def test_gate_runs_before_each_unit_and_settlement(self):
        low = SAMPLE._replace(projected=30 * GIB - 1)
        for readings, count in (([SAMPLE, low], 1), ([SAMPLE, SAMPLE, low], 2)):
            with patch.object(guard, 'read_sample', side_effect=readings):
                ran = []
                with self.assertRaisesRegex(guard.StopWork, 'projected_free'):
                    window().run_units([ran.append, ran.append])
                self.assertEqual(len(ran), count)

    def test_failed_unit_stops_queue(self):
        def fail(_sample):
            raise OSError('synthetic failure')
        with patch.object(guard, 'read_sample', return_value=SAMPLE):
            job = window()
            with self.assertRaises(OSError):
                job.run_units([fail, self.fail])
            with self.assertRaisesRegex(guard.StopWork, 'window_stopped'):
                job.check()

    def test_observation_failure_stays_stopped(self):
        for failure in (OSError(), subprocess.TimeoutExpired('fixture', 180), ValueError()):
            with patch.object(guard, 'read_sample', side_effect=[SAMPLE, failure, SAMPLE]):
                job = window()
                job.check()
                with self.assertRaisesRegex(guard.StopWork, 'observer_unavailable'):
                    job.check()
                with self.assertRaisesRegex(guard.StopWork, 'window_stopped'):
                    job.check()

    def test_expiry_and_stale_observation(self):
        for times, reason in (([0, 0, 61], 'stale_check'), ([0, 0, 1, 61], 'missed_check'),
                              ([0, 0, 1, 60, 61], 'stale_check'), ([0, 1, 601], 'window_expired'),
                              ([0, 1, 2, 0], 'missed_check')):
            with self.subTest(reason=reason), patch.object(guard, 'read_sample', return_value=SAMPLE), \
                    patch.object(guard, 'elapsed', side_effect=times):
                job = window()
                if len(times) > 3:
                    job.check()
                with self.assertRaisesRegex(guard.StopWork, reason):
                    job.check()

    def test_utc_expiry_cannot_be_extended_by_clock_change(self):
        with patch.object(guard, 'read_sample', return_value=SAMPLE), \
                patch.object(guard.time, 'time', side_effect=[1000, 1000, 1050]):
            job = guard.CapacityWindow(CI, 32 * GIB, 1050, 60)
            with self.assertRaisesRegex(guard.StopWork, 'window_expired'):
                job.check()

    def test_invalid_budget(self):
        now = time.time()
        for floor, expiry, gap in ((True, now + 60, 5), (0, now + 60, 5),
                                   (1, now, 5), (1, now + 49 * 3600, 5), (1, float('nan'), 5),
                                   (1, now + 60, 0), (1, now + 60, 301)):
            with self.assertRaises(guard.StopWork):
                guard.CapacityWindow(CI, floor, expiry, gap)


class ParentFixture(unittest.TestCase):
    def setUp(self):
        self.parent = Parent(self)
        self.parent.state[LAB01[1]] = 'shut off (shutdown)'
        self.ci = self.parent.tmp / 'ci.raw'
        self.ci.write_bytes(b'c' * 65536)
        self.guests = {LAB01[1]: ('shut off', '-', 'disable'), LAB02[1]: ('running', '5', 'disable'),
                       CI: ('running', '6', 'enable')}
        self.parent.write()
        for target in (patch.object(guard.observe, 'virsh', side_effect=self.virsh),
                       patch.object(guard.observe, 'ENV', self.parent.env()),
                       patch.object(Path, 'read_text', return_value='MemAvailable: 33554432 kB\n')):
            target.start()
            self.addCleanup(target.stop)

    def virsh(self, *args):
        if args == ('list', '--all', '--uuid'):
            return '\n'.join(self.guests)
        if args == ('dumpxml', CI):
            return domain_xml('ci', CI, [disk_xml('vda', self.ci)])
        if args == ('domblkerror', CI):
            return 'No errors found'
        self.assertEqual(args[0], 'dominfo')
        state, domain, start = self.guests[args[1]]
        return 'UUID: %s\nState: %s\nId: %s\nAutostart: %s\n' % (args[1], state, domain, start)


class ParentTests(ParentFixture):
    def test_original_observer_and_changed_guest(self):
        # Exercise the unchanged observer with its real sparse-file fixture
        # and fake read-only virsh, qemu-img and df tools.
        job = window()
        sample = job.check()
        self.assertEqual(sample.available, self.parent.avail_bytes())
        self.assertEqual(sample.projected, 100 * GIB)
        self.guests[CI] = ('running', '7', 'enable')
        with self.assertRaisesRegex(guard.StopWork, 'inventory_changed'):
            job.check()

    def test_negative_raw_verdict_never_overridden(self):
        self.parent.avail = self.parent.total_growth() + 30 * GIB - 1
        self.parent.write()
        with self.assertRaisesRegex(guard.StopWork, 'raw_capacity'):
            window().check()

    def test_guest_disk_error_stops_work(self):
        self.parent.blkerror[LAB01[1]] = 'vdb: no space'
        self.parent.write()
        with self.assertRaisesRegex(guard.StopWork, 'raw_capacity'):
            window().check()

    def test_replaced_disk_at_same_path(self):
        job = window()
        job.check()
        disk = self.parent.images['lab02_vda']
        replacement = self.parent.tmp / 'replacement'
        replacement.write_bytes(b'x' * (2 << 20))
        replacement.replace(disk)
        with self.assertRaisesRegex(guard.StopWork, 'inventory_changed'):
            job.check()

    def test_guest_change_during_sampling(self):
        original = guard.inventory(CI)
        different = ((), original[1])
        with patch.object(guard, 'inventory', side_effect=[original, different]):
            with self.assertRaisesRegex(guard.StopWork, 'guest_changed_during_check'):
                window().check()

    def test_guest_state_or_inventory_change(self):
        for guest, change in ((CI, ('paused', '6', 'enable')), (LAB01[1], ('running', '7', 'disable')),
                              (LAB01[1], ('shut off', '-', 'enable')), (LAB02[1], ('shut off', '-', 'disable')),
                              ('extra', ('running', '8', 'disable')), (CI, None)):
            with patch.dict(self.guests):
                if change is None:
                    del self.guests[guest]
                else:
                    self.guests[guest] = change
                with self.assertRaises(guard.StopWork):
                    guard.inventory(CI)

    def test_ci_disk_must_stay_allocated(self):
        with self.ci.open('r+b') as f:
            f.truncate(128 << 20)
        with self.assertRaisesRegex(guard.StopWork, 'ci_allocation'):
            guard.inventory(CI)


if __name__ == '__main__':
    unittest.main()
