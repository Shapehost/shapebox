"""Synthetic observations for the offline R8 stop reviewer."""
import contextlib
import io
import itertools
import json
from pathlib import Path
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parent))
import r8_stop_review as check  # noqa: E402


PENDING = dict(elapsed_ms=300000, action='machine.stop', status='pending', revision=0,
               desired='stopped', observed='running', helper_failures=23,
               vmm=False, namespace=False, veth=False, cgroup=False,
               stop_intent=False, stopped_receipt=False, node_status=False, node_completion=False)
LOCAL = dict(PENDING, elapsed_ms=301000, stop_intent=True, stopped_receipt=True)
REPORTED = dict(LOCAL, elapsed_ms=302000, node_status=True, observed='stopped')
COMMITTED = dict(REPORTED, elapsed_ms=303000, status='succeeded', revision=2)
COMPLETE = dict(COMMITTED, elapsed_ms=304000, node_completion=True)


def samples(*rows):
    return b''.join(json.dumps(row).encode() + b'\n' for row in rows)


class Review(unittest.TestCase):
    def invoke(self, raw, expected, args=()):
        with contextlib.redirect_stderr(io.StringIO()) as err, contextlib.redirect_stdout(io.StringIO()) as out:
            self.assertEqual(check.main(args, io.BytesIO(raw)), expected)
        if expected == 1:
            self.assertEqual(out.getvalue(), '')
            self.assertEqual(err.getvalue(), 'Incomplete R8 stop evidence. Preserve the private records.\n')
        else:
            self.assertEqual(err.getvalue(), '')
            result = json.loads(out.getvalue())
            self.assertIs(result['delete_authorized'], False)
            self.assertEqual(result['cause'], 'undetermined')
            return result

    def test_exit_and_absence_do_not_prove_stop(self):
        for intent in (False, True):
            report = self.invoke(samples(dict(PENDING, stop_intent=intent)), 2)
            self.assertEqual(report['phase'], 'pending_without_terminal')
            self.assertIs(report['resources_absent'], True)
            self.assertEqual(report['helper_failures'], 23)
        running = self.invoke(samples(dict(PENDING, vmm=True, veth=True, namespace=True,
                                           cgroup=True, helper_failures=0)), 2)
        self.assertIs(running['resources_absent'], False)

    def test_resource_removal_order(self):
        names = ('vmm', 'veth', 'namespace', 'cgroup')
        valid = {(False,) * n + (True,) * (4 - n) for n in range(5)}
        for state in itertools.product((False, True), repeat=4):
            with self.subTest(state=state):
                row = dict(PENDING, **dict(zip(names, state)))
                self.invoke(samples(row), 2 if state in valid else 1)
                self.invoke(samples(row, COMPLETE), 0 if state in valid else 1)

    def test_receipt_report_and_completion_are_distinct(self):
        self.assertEqual(self.invoke(samples(LOCAL), 2)['phase'], 'pending_with_terminal')
        self.assertEqual(self.invoke(samples(REPORTED), 2)['phase'], 'pending_with_terminal')
        self.assertEqual(self.invoke(samples(COMMITTED), 2)['phase'], 'succeeded_without_node_completion')
        result = self.invoke(samples(PENDING, LOCAL, REPORTED, COMMITTED, COMPLETE), 0)
        self.assertEqual(result['phase'], 'succeeded_with_node_completion')
        self.assertEqual(result['samples'], 5)

    def test_contradictory_evidence(self):
        for i in range(len(check.RESOURCES)):
            remaining = dict.fromkeys(check.RESOURCES[i:], True)
            self.invoke(samples(dict(COMPLETE, **remaining)), 1)
            self.invoke(samples(dict(PENDING, stop_intent=True, **remaining)), 1)
        for field in ('stop_intent', 'stopped_receipt', 'node_status'):
            self.invoke(samples(dict(COMPLETE, **{field: False})), 1)
        for changes in (dict(status='succeeded', revision=2), dict(node_status=True),
                        dict(observed='stopped'), dict(revision=1), dict(action='machine.delete'),
                        dict(desired='deleted'), dict(status='running', revision=1)):
            self.invoke(samples(dict(PENDING, **changes)), 1)
        self.invoke(samples(dict(REPORTED, node_completion=True)), 1)
        self.invoke(samples(dict(COMPLETE, observed='running')), 1)

    def test_repeated_or_regressing_observations(self):
        for first, later in ((LOCAL, PENDING),
                             (PENDING, dict(PENDING, cgroup=True)),
                             (PENDING, dict(PENDING, helper_failures=22)),
                             (REPORTED, dict(REPORTED, observed='running')),
                             (COMMITTED, REPORTED), (COMPLETE, COMMITTED)):
            self.invoke(samples(first, dict(later, elapsed_ms=305000)), 1)
        self.invoke(samples(LOCAL, PENDING), 1)
        self.invoke(samples(PENDING, PENDING), 1)

    def test_helper_calls_end_at_persisted_status(self):
        for first in (REPORTED, COMMITTED, COMPLETE):
            self.invoke(samples(first, dict(COMPLETE, elapsed_ms=305000, helper_failures=24)), 1)
            self.invoke(samples(first, dict(COMPLETE, elapsed_ms=305000)), 0)
        self.invoke(samples(PENDING, dict(COMPLETE, helper_failures=24)), 0)

    def test_field_types_and_bounds(self):
        for key in PENDING:
            self.invoke(samples({k: v for k, v in PENDING.items() if k != key}), 1)
        for key in check.RESOURCES + check.RECORDS:
            self.invoke(samples(dict(PENDING, **{key: 0})), 1)
        for changes in (dict(elapsed_ms=299999), dict(elapsed_ms=2**63), dict(revision=False),
                        dict(helper_failures=-1), dict(helper_failures=True), dict(helper_failures=2**31),
                        dict(elapsed_ms=300000.0), dict(helper_failures=float('nan'))):
            self.invoke(samples(dict(PENDING, **changes)), 1)

    def test_ambiguous_truncated_or_sensitive_input(self):
        valid = samples(COMPLETE)
        for raw in (b'', b'[]\n', valid[:-1], valid + b'\n', valid + b'{}\n', valid + b'\xff\n',
                    valid.replace(b'{', b'{"revision":2,'), valid.replace(b'{', b'{"Revision":2,'),
                    valid.replace(b'{', b'{"operation_id":"private",'), b'['*500 + b']'*500 + b'\n'):
            self.invoke(raw, 1)
        self.invoke(valid, 1, ['private'])

    def test_size_and_sample_limits(self):
        padded = samples(PENDING).rjust(check.MAX_LINE)
        self.invoke(padded, 2)
        self.invoke(b' ' + padded, 1)
        full = samples(*(dict(PENDING, elapsed_ms=300000 + n) for n in range(check.MAX_SAMPLES)))
        self.invoke(full, 2)
        self.invoke(full + samples(COMPLETE), 1)


if __name__ == '__main__':
    unittest.main()
