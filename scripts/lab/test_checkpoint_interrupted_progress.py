"""Archived and synthetic observations only. No live fixture or /proc access."""
from contextlib import redirect_stdout
import io
import json
from pathlib import Path
import sys
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parent))
import checkpoint_disk_progress as observer
import checkpoint_interrupted_progress as interrupted

EVIDENCE = Path(__file__).resolve().parents[2] / 'docs/reports/evidence'
MONITOR = EVIDENCE / 'm5-checkpoint-io-reliability'
CURRENT = dict(run='service-split-abcdef012345', boot='a'*64, status='progress',
               requested=100, verified_cycles=29, writer_cycles=29, stage='resume_30',
               observed_monotonic_ns=1)


def lines(*rows):
    return io.BytesIO('\n'.join(map(json.dumps, rows)).encode())


class InterruptedProgress(unittest.TestCase):
    def test_lab05_peer_stop_is_not_terminal_cleanup(self):
        path = EVIDENCE / 'm5-managed-checkpoint/vertical/vertical-attempt4-interruption.json'
        old = json.loads(path.read_bytes())
        self.assertIn('stopped|running|1', old['last_observed_machine_states'])
        self.assertTrue(old['qga_timeout'])
        self.assertFalse(old['terminal_report_retrieved'])
        self.assertFalse(old['normal_cleanup_verified'])
        # Current-format synthetic counterpart. The old receipt had no cycle count.
        a = dict(CURRENT, verified_cycles=100, writer_cycles=100, stage='stop_and_checkpoint_delete')
        b = dict(a, observed_monotonic_ns=5001)
        for stage in ('stop_and_checkpoint_delete', 'complete'):
            samples = lines(a, dict(b, stage=stage))
            with self.assertRaises(observer.Gap):
                observer.history(samples)
            samples.seek(0)
            result = interrupted.summarize(samples)
            self.assertEqual(result['status'], 'samples_only')
            self.assertEqual(result['trailing_matching_span_ns'], 5000 if stage == a['stage'] else 0)

    def test_lab06_progress_layers_and_waiting_threads(self):
        raw = (MONITOR / 'continuous-observations-excerpt.jsonl').read_bytes()
        last = json.loads(raw.splitlines()[-1])
        result = interrupted.summarize(io.BytesIO(raw), legacy=True)
        self.assertEqual(result['clock'], 'wall')
        self.assertEqual(result['trailing_matching_samples'], 2)
        self.assertEqual(result['trailing_matching_span_ns'], 365434087000)
        self.assertEqual(result['last_sample_cycles'], 29)
        self.assertEqual(result['last_stage'], 'resume_30')
        kernel = json.loads((MONITOR / 'continuous-kernel-stall-observation.json').read_bytes())
        self.assertEqual(last['run'], kernel['run_id'])
        self.assertEqual(result['last_sample_cycles'], kernel['verified_cycles'])
        self.assertEqual(kernel['progress_stage'], 'suspend_30')
        self.assertFalse(kernel['terminal_result_exists'])
        self.assertTrue(any(t['state'].startswith('Z ') for t in kernel['cli_tasks']))
        self.assertTrue(any(t['state'].startswith('D ') and t['wchan'] == 'kvm_async_pf_task_wait_schedule'
                            for t in kernel['cli_tasks']))
        maintenance = json.loads((MONITOR / 'continuous-pre-maintenance.json').read_bytes())
        self.assertEqual((maintenance['run'], maintenance['boot_id']), (kernel['run_id'], kernel['guest_boot_id']))
        waiting = {p['comm'] for p in maintenance['processes']
                   if any(t['wait'] == 'kvm_async_pf_task_wait_schedule' for t in p['tasks'])}
        self.assertEqual(waiting, {'vmctl', 'node-agent'})

    def test_writer_advance_resets_span_even_if_resume_label_unchanged(self):
        changed = dict(CURRENT, writer_cycles=30, observed_monotonic_ns=11)
        last = dict(changed, observed_monotonic_ns=14, log='private')
        result = interrupted.summarize(lines(CURRENT, changed, last))
        self.assertEqual(result['largest_sample_gap_ns'], 10)
        self.assertEqual(result['trailing_matching_span_ns'], 3)
        self.assertEqual(result['trailing_matching_samples'], 2)
        self.assertNotIn('private', json.dumps(result))
        self.assertNotIn(CURRENT['run'], json.dumps(result))
        self.assertNotIn(CURRENT['boot'], json.dumps(result))

    def test_cli_suppresses_invalid_input(self):
        output = io.StringIO()
        with patch.object(sys, 'stdin') as stdin, redirect_stdout(output):
            stdin.buffer = lines(dict(CURRENT, stage='private'))
            self.assertEqual(interrupted.main([]), 2)
        self.assertEqual(json.loads(output.getvalue()), {'status': 'invalid_or_missing_samples'})

    def test_rejects_mixed_or_out_of_order_samples(self):
        second = dict(CURRENT, observed_monotonic_ns=2)
        for patch in (dict(boot='b'*64), dict(run='service-split-000000000000'), dict(requested=99),
                      dict(observed_monotonic_ns=1), dict(observed_monotonic_ns=False),
                      dict(writer_cycles=28, verified_cycles=28, stage='resume_29'),
                      dict(stage='complete'), dict(status='cycle_evidence_complete')):
            with self.subTest(patch=patch), self.assertRaises(ValueError):
                interrupted.summarize(lines(CURRENT, second | patch))
        for bad in (b'', b' ' * (2**20+1), b'{"a":1,"a":2}'):
            with self.assertRaises(ValueError):
                interrupted.summarize(io.BytesIO(bad))


if __name__ == '__main__':
    unittest.main()
