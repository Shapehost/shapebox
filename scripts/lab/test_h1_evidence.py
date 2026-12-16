"""Synthetic examples and refusal tests for the offline H1 review format."""
import contextlib
import io
import json
from pathlib import Path
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parent))
import h1_evidence as h1  # noqa: E402


def example(cold=False):
    target = dict(run='example', install='release-n-install-a', node='test-node',
                  helper='helper-1', vmm='vmm-1', project_id='a'*32, machine_id='b'*32,
                  operation_id='c'*32, command_sha256='d'*64, generation=1)
    events = []

    def add(kind, **values):
        events.append(dict(event=kind, target=target.copy(), **values))

    terminal = dict(surface='terminal', session_id='1'*32)
    desktop = dict(surface='desktop', session_id='2'*32)
    add('observation', reported_state='running', observed_state='running', applied=True)
    add('stream_open', **terminal, upgraded=True)
    add('stream_open', **desktop, upgraded=True)
    add('helper_lost')
    add('stream_close', **desktop, code=4503, reason='node_unavailable', automatic_retry=False)
    add('persistent_vmm_exit', **{'class': 'signaled'})
    add('stream_close', **terminal, code=4503, reason='node_unavailable', automatic_retry=False)
    add('runtime-recover', recovery_id='e'*32)
    add('recovery_receipt', recovery_id='e'*32, cause='helper_owner_lost', state='stopped',
        cleanup_verified=True, disks_preserved=True)
    add('observation', reported_state='stopped', observed_state='stopped', applied=True)
    if cold:
        add('machine.start', start_id='f'*32, stop_id='8'*32, desired_state='stopped',
            stop_completed=True, compute_released=True, reservation_held=True)
        add('cold_started', start_id='f'*32, generation=2)
        for stream in (desktop, terminal):
            add('reopen_close', **stream, upgraded=True, code=4412,
                reason='generation_mismatch', automatic_retry=False)
    return dict(scope='synthetic_h1', target=target, events=events)


class H1Evidence(unittest.TestCase):
    def invoke(self, doc, accepted=False, args=()):
        raw = doc if isinstance(doc, bytes) else json.dumps(doc).encode()
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            status = h1.main(args, io.BytesIO(raw))
        if not accepted:
            self.assertEqual(status, 1)
            self.assertEqual(out.getvalue(), '')
            self.assertEqual(err.getvalue(), 'Refused synthetic H1 evidence.\n')
            return
        self.assertEqual(status, 0)
        self.assertEqual(err.getvalue(), '')
        report = json.loads(out.getvalue())
        self.assertEqual(report, dict(scope='synthetic_h1', consistent=True, closed_streams=2,
                                      cold_started=report['cold_started'],
                                      reopened_streams=report['reopened_streams'],
                                      h1_qualified=False, execution_authorized=False))
        return report

    def test_examples(self):
        for cold in (False, True):
            report = self.invoke(example(cold), True)
            self.assertIs(report['cold_started'], cold)
            self.assertEqual(report['reopened_streams'], 2 if cold else 0)

    def test_missing_and_duplicate(self):
        for i in range(len(example()['events'])):
            with self.subTest(index=i):
                doc = example()
                del doc['events'][i]
                self.invoke(doc)
        for i in range(len(example(True)['events'])):
            with self.subTest(index=i):
                doc = example(True)
                doc['events'].insert(i, doc['events'][i])
                self.invoke(doc)

    def test_wrong_target(self):
        for key in example()['target']:
            with self.subTest(key=key):
                doc = example()
                target = doc['events'][5]['target']
                target[key] = 2 if key == 'generation' else '3'*len(target[key])
                self.invoke(doc)

    def test_close_contract(self):
        for index in (4, 6, 12, 13):
            for change in (dict(code=4003, reason='relay_ended'), dict(code=4504, reason='node_timeout'),
                           dict(code=1006, reason=''), dict(code=4429, reason='capacity'),
                           dict(reason='wrong'), dict(automatic_retry=True), dict(automatic_retry=0),
                           dict(session_id='9'*32), dict(code=4503.0)):
                with self.subTest(index=index, change=change):
                    doc = example(True)
                    doc['events'][index].update(change)
                    self.invoke(doc)

    def test_no_inferred_failure_or_journal(self):
        for i in (0, 5, 8, 9):
            for substitute in ('recovery_required', 409):
                doc = example()
                doc['events'][i] = dict(event='runtime_failure', error=substitute, target=doc['target'])
                self.invoke(doc)

    def test_observation_and_recovery(self):
        for index, change in (
                (0, dict(applied=1)), (1, dict(upgraded=False)), (2, dict(surface='terminal')),
                (4, dict(code=4412, reason='generation_mismatch')), (5, {'class': 'helper_owner_lost'}),
                (8, dict(recovery_id='1'*32)), (8, dict(cause='create_interrupted')),
                (8, dict(cleanup_verified=False)), (8, dict(disks_preserved=False)),
                (9, dict(reported_state='running')), (9, dict(applied=False)),
                (10, dict(start_id='c'*32)), (11, dict(start_id='1'*32)), (11, dict(generation=1)),
                (12, dict(upgraded=False)), (13, dict(code=4503, reason='node_unavailable'))):
            with self.subTest(index=index, change=change):
                doc = example(True)
                doc['events'][index].update(change)
                self.invoke(doc)

    def test_cold_restart_requires_completed_stop(self):
        for key, bad in (('desired_state', 'running'), ('stop_id', 'f'*32),
                         ('stop_completed', False), ('compute_released', False),
                         ('reservation_held', False)):
            with self.subTest(key=key):
                doc = example(True)
                start = doc['events'][10]
                start[key] = bad
                self.invoke(doc)
                del start[key]
                self.invoke(doc)

    def test_order_and_unrequested_boot(self):
        for i, j in ((1, 3), (3, 4), (5, 7), (7, 8), (8, 9), (9, 10), (10, 11), (11, 12)):
            doc = example(True)
            events = doc['events']
            events[i], events[j] = events[j], events[i]
            self.invoke(doc)
        for i in (10, 11):
            doc = example(True)
            del doc['events'][i]
            self.invoke(doc)

    def test_strict_input_and_no_echo(self):
        raw = json.dumps(example()).encode()
        for bad in (b'', b'[]', b'\xff', raw + raw, raw + b' '*h1.LIMIT,
                    raw.replace(b'"scope":', b'"scope":"private", "scope":'),
                    raw.replace(b'"applied":', b'"applied":false, "applied":'),
                    raw.replace(b'synthetic_h1', b'installed'),
                    raw.replace(b'"generation": 1', b'"generation": true'),
                    raw.replace(b'"events":', b'"private": 1, "events":')):
            self.invoke(bad)
        self.invoke(raw, args=['--execute'])


if __name__ == '__main__':
    unittest.main()
