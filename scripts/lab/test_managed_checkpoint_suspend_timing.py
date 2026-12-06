"""The helper suspend-timing reader of the managed checkpoint fixture (C5, CKP-105).

Owned local stubs only: journalctl is replaced by a patched subprocess.run."""
import json
import subprocess
import unittest
from types import SimpleNamespace
from unittest import mock
import managed_checkpoint_fixture as fixture

CID = 'a' * 32
OP = 'b' * 32
SHA = 'c' * 64


def event(**overrides):
    e = dict(version=1, event='checkpoint_suspend_timing', checkpoint_id=CID, operation_id=OP, command_sha256=SHA,
             outcome='completed', stage='receipt', grant_budget_ms=29980, total_ms=4200,
             stages_ms=dict(dispatch=1, lock_wait=0, admission=20, capture_prepare=30, pause=5, snapshot_create=3100,
                            capture_copy=900, publish=100, source_exit=40, receipt=4))
    e.update(overrides)
    for key in [k for k, v in overrides.items() if v is None]:
        del e[key]
    return '2026/11/30 12:00:00 ' + json.dumps(e, separators=(',', ':'))


class SuspendTimingEventTests(unittest.TestCase):
    def test_valid_event_with_and_without_log_prefix(self):
        line = event()
        self.assertEqual(fixture.suspend_timing_event(line, CID)['stages_ms']['snapshot_create'], 3100)
        self.assertIsNotNone(fixture.suspend_timing_event(line.split(' ', 2)[2], CID))
        self.assertIsNotNone(fixture.suspend_timing_event(event(grant_budget_ms=None), CID))

    def test_rejects_every_malformed_or_foreign_event(self):
        bad = {
            'other checkpoint': event(checkpoint_id='d' * 32),
            'other event': event().replace('checkpoint_suspend_timing', 'checkpoint_suspend_failure'),
            'version 2': event().replace('"version":1', '"version":2'),
            'unknown field': event(extra=1),
            'bad operation': event(operation_id='B' * 32),
            'short sha': event(command_sha256='c' * 63),
            'unknown outcome': event(outcome='aborted'),
            'unknown stage': event(stage='upload'),
            'stage not in stages': event(stage='receipt', stages_ms=dict(pause=1)),
            'unknown stage key': event(stages_ms=dict(receipt=1, upload=2)),
            'empty stages': event(stages_ms={}),
            'negative stage': event(stages_ms=dict(receipt=-1)),
            'float stage': event(stages_ms=dict(receipt=1.5)),
            'bool stage': event(stages_ms=dict(receipt=True)),
            'stage over an hour': event(stages_ms=dict(receipt=3600001), total_ms=3600000),
            'negative total': event(total_ms=-1),
            'string budget': event(grant_budget_ms='29980'),
            'stages exceed total': event(total_ms=100),
            'missing total': event(total_ms=None),
            'trailing text': event() + ' trailing',
            'not json': '2026/11/30 12:00:00 {"version":1,"event":"checkpoint_suspend_timing",',
            'other prefix': 'INFO ' + event().split(' ', 2)[2],
        }
        for name, line in bad.items():
            with self.subTest(name=name):
                self.assertIsNone(fixture.suspend_timing_event(line, CID))


class HelperSuspendTimingTests(unittest.TestCase):
    def read(self, lines=None, returncode=0, side_effect=None, raw=None):
        calls = []

        def run(args, **kwargs):
            calls.append((args, kwargs))
            if side_effect is not None:
                raise side_effect
            out = raw if raw is not None else ('\n'.join(lines) + '\n').encode()
            return SimpleNamespace(returncode=returncode, stdout=out, stderr=b'')
        with mock.patch.object(fixture.subprocess, 'run', side_effect=run):
            result = fixture.helper_suspend_timing(CID, 1700000000.9)
        return result, calls

    def test_reads_only_the_helper_unit_since_the_cycle(self):
        result, calls = self.read([event()])
        self.assertEqual(calls[0][0], ['journalctl', '-u', 'agents-cloud-helper.service', '-o', 'cat', '--no-pager', '-q', '--since', '@1700000000'])
        self.assertEqual(calls[0][1], dict(capture_output=True, timeout=30))
        self.assertEqual(result, dict(available=True, operation_id=OP, command_sha256=SHA, total_ms=4200, stages_ms=json.loads(event().split(' ', 2)[2])['stages_ms'],
                                      snapshot_create_ms=3100, failed_events=0, grant_budget_ms=29980, grant_headroom_ms=25780))

    def test_failed_attempts_counted_and_completed_one_used(self):
        result, _ = self.read([event(outcome='failed', stage='admission', stages_ms=dict(admission=1), total_ms=1), 'unrelated line', event(outcome='replayed', stage='admission', stages_ms=dict(admission=1), total_ms=1), event()])
        self.assertTrue(result['available'])
        self.assertEqual((result['failed_events'], result['snapshot_create_ms']), (1, 3100))

    def test_without_budget_no_headroom(self):
        result, _ = self.read([event(grant_budget_ms=None)])
        self.assertNotIn('grant_budget_ms', result)
        self.assertNotIn('grant_headroom_ms', result)

    def test_unavailable_never_raises(self):
        cases = {
            'no event': (dict(lines=['nothing']), dict(available=False, reason='no_event', failed_events=0, journal_truncated=False)),
            'only failed': (dict(lines=[event(outcome='failed', stage='snapshot_create', stages_ms=dict(snapshot_create=29990), total_ms=29999)]),
                            dict(available=False, reason='no_event', failed_events=1, journal_truncated=False)),
            'two completed': (dict(lines=[event(), event()]), dict(available=False, reason='ambiguous', failed_events=0, journal_truncated=False)),
            'journalctl fails': (dict(lines=[event()], returncode=1), dict(available=False, reason='journal_unreadable')),
            'journalctl missing': (dict(side_effect=FileNotFoundError()), dict(available=False, reason='journal_unreadable')),
            'journalctl timeout': (dict(side_effect=subprocess.TimeoutExpired('journalctl', 30)), dict(available=False, reason='journal_unreadable')),
        }
        for name, (kwargs, want) in cases.items():
            with self.subTest(name=name):
                self.assertEqual(self.read(**kwargs)[0], want)

    def test_journal_read_is_bounded_to_its_tail(self):
        line = event().encode() + b'\n'
        # The event sits only in the head, which the 4 MiB bound drops.
        result, _ = self.read(raw=line + b'x' * fixture.MAX_JOURNAL_BYTES + b'\n')
        self.assertEqual(result, dict(available=False, reason='no_event', failed_events=0, journal_truncated=True))
        result, _ = self.read(raw=b'x' * fixture.MAX_JOURNAL_BYTES + b'\n' + line)
        self.assertTrue(result['available'])


class SummaryTests(unittest.TestCase):
    def test_summary_over_timed_cycles(self):
        cycles = [dict(suspend_timing=dict(available=True, snapshot_create_ms=v, total_ms=v + 1000, grant_headroom_ms=29000 - v)) for v in (3000, 1000, 2000)]
        cycles.append(dict(suspend_timing=dict(available=False, reason='no_event')))
        cycles.append(dict())
        self.assertEqual(fixture.summarize_suspend_timing(cycles), dict(cycles=5, timed_cycles=3, snapshot_create_ms=dict(min=1000, median=2000, max=3000), max_total_ms=4000, min_grant_headroom_ms=26000))

    def test_summary_without_timing(self):
        self.assertEqual(fixture.summarize_suspend_timing([dict(suspend_timing=dict(available=False))]), dict(cycles=1, timed_cycles=0))
        timed = [dict(suspend_timing=dict(available=True, snapshot_create_ms=None, total_ms=5))]
        self.assertEqual(fixture.summarize_suspend_timing(timed), dict(cycles=1, timed_cycles=1, max_total_ms=5))


if __name__ == '__main__':
    unittest.main()
