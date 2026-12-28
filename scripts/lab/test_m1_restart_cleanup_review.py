"""Simulate R2 API observations through the real workstation writer."""
import contextlib
import io
import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parent))
import m1_restart_cleanup_review as review
from m1_followon import m1f_live as live


def utc(sec):
    return '2026-01-02T03:04:%02dZ' % sec


class Cleanup(unittest.TestCase):
    def generate(self, helper=False, changed=False, plan_second=32):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.directory = Path(tmp.name) / 'm1f'
        conf = dict(LOG_DIR=tmp.name, USER_STATE=tmp.name, RUN='m1f-20260102-aa', NODE='1'*32, PROJECT='2'*32,
                    TEMPLATE='3'*32, SHAPEBOX_CLI_SHA='a'*64)
        session = live.Session(conf)
        self.args = ['--directory', str(self.directory), '--run', conf['RUN'], '--node', conf['NODE'],
                     '--project', conf['PROJECT'], '--template', conf['TEMPLATE'], '--machine', '4'*32,
                     '--operation', '5'*32, '--cp-restart', utc(10), '--node-restart', utc(20),
                     '--delete-operation', '8'*32, '--cli-sha256', conf['SHAPEBOX_CLI_SHA']]
        machine = dict(id='4'*32, project_id=conf['PROJECT'], template_id=conf['TEMPLATE'], node_id=conf['NODE'],
                       current_operation_id='5'*32, generation=1, assignment_epoch=1, assignment_id='6'*32,
                       node_generation_sha256='7'*64, runtime_started_at=utc(2), desired_state='running',
                       observed_state='running', runtime_current=True, observed_at=utc(4), observed_revision=2)
        node = dict(state='Ready', sequence=5, last_heartbeat=utc(4), linux_smoke_current=True,
                    artifact_policy_approved=True, readiness_scope='linux_microvm', certificate_expires_at=utc(59))
        plan = dict(machines=[], runtime_drained=True, retained_disks=0, reported_generation_sha256='7'*64,
                    inventory_state='Ready', heartbeat_current=True, last_heartbeat=utc(4))
        responses = dict(templates=dict(can_manage=True, templates=[dict(id=conf['TEMPLATE'])]),
                         create=dict(machine=machine), delete=dict(deletion=dict(operation_id='8'*32)))
        session.vm = lambda role, action, *args: responses[action]
        session.node = lambda: node
        session.machines = lambda: []
        session.plan = lambda: plan
        session.operation = lambda op: 'succeeded' if op in ('5'*32, '8'*32) else 'failed'
        with contextlib.redirect_stdout(io.StringIO()), patch.object(live, 'utc_now', return_value=utc(26)) as now:
            self.assertEqual(live.step_precheck(session), 0)
            self.assertEqual(live.step_create(session), 0)
            session.machines = lambda: [machine]
            self.assertEqual(live.step_running(session, 0), 0)
            for i, side in enumerate(('cp', 'node'), 1):
                machine.update(observed_at=utc(10*i+1), observed_revision=2+i*3)
                node.update(sequence=5+i*4, last_heartbeat=utc(10*i+2))
                self.assertEqual(live.step_rediscovered(session, side, utc(10*i), 0), 0)
            self.assertEqual(live.step_delete(session), 0)
            machine.update(desired_state='deleted', observed_state='deleted', observed_at=utc(25), observed_revision=9)
            self.assertEqual(live.step_settled(session, 0), 0)
            if helper:
                self.args.extend(['--helper-restart', utc(30)])
                now.return_value = utc(33)
                node.update(sequence=14, last_heartbeat=utc(32))
                plan.update(inventory_state='Ready', heartbeat_current=True, last_heartbeat=utc(plan_second))
                if changed:
                    plan.update(reported_generation_sha256='d'*64)
                self.assertEqual(live.step_rediscovered_helper(session, utc(30), 0), 0)
            self.assertEqual(live.step_result(session), 0)

    def verify(self, passed=False, extra=()):
        out = io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(io.StringIO()):
            code = review.main(self.args + list(extra))
        self.assertEqual(code, 0 if passed else 2)
        if passed:
            self.assertEqual(json.loads(out.getvalue()), dict(consistent=True, scope='R2-workstation-cleanup-only'))
        else:
            self.assertEqual(out.getvalue(), '')

    def reject_change(self, step, field, value):
        path = self.directory / (step + '.json')
        raw = path.read_bytes()
        row = obj = json.loads(raw)
        parts = field.split('.')
        for part in parts[:-1]:
            obj = obj[part]
        if value is None:
            del obj[parts[-1]]
        else:
            obj[parts[-1]] = value
        path.write_text(json.dumps(row))
        try:
            self.verify()
        finally:
            path.write_bytes(raw)

    def test_records(self):
        self.generate()
        self.verify(True)
        self.verify(extra=['--delete-operation', '8'*32])
        self.verify(extra=['--helper-restart', utc(30)])
        for step, field, value in (
                ('precheck', 'shapebox_sha256', 'd'*64), ('precheck', 'plan.runtime_drained', False),
                ('precheck', 'plan.inventory_state', 'Validating'), ('precheck', 'plan.heartbeat_current', 1),
                ('precheck', 'plan.last_heartbeat', None),
                ('precheck', 'project_machines', False), ('rediscovered-cp', 'after.machine.generation', 2),
                ('delete', 'machine_id', '6'*32), ('delete', 'request', 'different'),
                ('delete', 'operation_id', '5'*32), ('delete', 'outcome', 'fail'),
                ('settled', 'recorded_at', utc(25)), ('settled', 'last.operation', 'failed'),
                ('settled', 'last.live_machines', False), ('settled', 'last.live_machines', 1),
                ('settled', 'last.machine.assignment_id', '9'*32), ('settled', 'last.machine.generation', True),
                ('settled', 'last.machine.current_operation_id', '8'*32), ('settled', 'last.machine.observed_revision', 8),
                ('settled', 'last.machine.runtime_current', False), ('settled', 'last.machine.observed_state', 'running'),
                ('settled', 'last.machine.observed_at', utc(19)), ('settled', 'last.plan.runtime_drained', 1),
                ('settled', 'last.plan.retained_disks', False), ('settled', 'last.plan.retained_disks', 1),
                ('r2-result', 'failed_or_missing', ['delete']), ('r2-result', 'required', list(review.STEPS[:-1]))):
            with self.subTest(step=step, field=field):
                self.reject_change(step, field, value)

    def test_optional_helper(self):
        for changed in (False, True):
            self.generate(helper=True, changed=changed)
            self.verify(True)
            for sequence in (None, True, 0, 12, 13):
                with self.subTest(sequence=sequence, changed=changed):
                    self.reject_change('rediscovered-helper', 'after.node.sequence', sequence)
            for field, values in (('artifact_policy_approved', (None, False, 1)),
                                  ('readiness_scope', (None, '', 'other'))):
                for value in values:
                    with self.subTest(field=field, value=value, changed=changed):
                        self.reject_change('rediscovered-helper', 'after.node.' + field, value)
            self.reject_change('rediscovered-node', 'after.node.last_heartbeat', utc(30))
            self.reject_change('rediscovered-helper', 'generation_changed', not changed)
            self.reject_change('rediscovered-helper', 'after.node.last_heartbeat', utc(30))
            self.reject_change('rediscovered-helper', 'after.plan.retained_disks', 1)
            self.reject_change('r2-result', 'required', list(review.STEPS))
            self.args = self.args[:-2]
            self.verify()

    def test_helper_plan_follows_node(self):
        for changed in (False, True):
            with self.subTest(changed=changed):
                self.generate(helper=True, changed=changed, plan_second=33)
                self.verify(True)
            for field, values in (('inventory_state', (None, 'Validating', 'Revoked')),
                                  ('heartbeat_current', (None, False, 1)),
                                  ('last_heartbeat', (None, 'invalid', utc(31)))):
                for value in values:
                    with self.subTest(field=field, value=value, changed=changed):
                        self.reject_change('rediscovered-helper', 'after.plan.' + field, value)

    def test_required_evidence(self):
        self.generate()
        for name in ('delete.json', 'settled.json', 'r2.result', 'r2-result.json'):
            path = self.directory / name
            other = path.rename(self.directory / 'other')
            self.verify()
            path.symlink_to(other)
            self.verify()
            path.unlink()
            other.rename(path)
        path = self.directory / 'r2.result'
        path.write_bytes(b'fail\n')
        self.verify()
        path.write_bytes(b'pass\n')
        path.chmod(0o644)
        self.verify()


if __name__ == '__main__':
    unittest.main()
