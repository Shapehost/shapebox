"""Generate real workstation records with simulated API observations and no host operations."""
import contextlib
import io
import json
from pathlib import Path
import sys
import tempfile
import unittest

LAB = Path(__file__).resolve().parent
sys.path.insert(0, str(LAB))
from m1_followon import m1f_live as live
import m1_restart_inventory_review as review


def utc(sec):
    return '2026-01-02T03:04:%02dZ' % sec


class Inventory(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.directory = Path(tmp.name) / 'm1f'
        self.directory.mkdir(mode=0o700)
        conf = dict(LOG_DIR=tmp.name, RUN='m1f-20260102-aa', NODE='1'*32, PROJECT='2'*32, TEMPLATE='3'*32)
        session = live.Session(conf)
        self.args = ['--directory', str(self.directory), '--run', conf['RUN'], '--node', conf['NODE'],
                     '--project', conf['PROJECT'], '--template', conf['TEMPLATE'], '--machine', '4'*32,
                     '--operation', '5'*32, '--cp-restart', utc(10), '--node-restart', utc(20)]
        machine = dict(id='4'*32, project_id=conf['PROJECT'], template_id=conf['TEMPLATE'], node_id=conf['NODE'],
                       current_operation_id='5'*32, generation=1, assignment_epoch=1, assignment_id='6'*32,
                       node_generation_sha256='7'*64, runtime_started_at=utc(2), desired_state='running',
                       observed_state='running', runtime_current=True, observed_at=utc(4), observed_revision=2)
        node = dict(state='Ready', sequence=5, last_heartbeat=utc(4), linux_smoke_current=True,
                    artifact_policy_approved=True, readiness_scope='linux_microvm', certificate_expires_at=utc(59))
        session.machines = lambda: [machine]
        session.node = lambda: node
        session.operation = lambda _: 'succeeded'
        with contextlib.redirect_stdout(io.StringIO()):
            session.write('precheck', dict(outcome='pass'))
            session.write('create', dict(outcome='pass', request=conf['RUN']+'-create',
                                         machine_id=machine['id'], operation_id=machine['current_operation_id']))
            self.assertEqual(live.step_running(session, 0), 0)
            for i, side in enumerate(('cp', 'node'), 1):
                machine.update(observed_at=utc(10*i+1), observed_revision=2+i*3)
                node.update(sequence=5+i*4, last_heartbeat=utc(10*i+2))
                self.assertEqual(live.step_rediscovered(session, side, utc(10*i), 0), 0)

    def verify(self, passed=False, extra=()):
        out = io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(io.StringIO()):
            code = review.main(self.args + list(extra))
        self.assertEqual(code, 0 if passed else 2)
        if passed:
            self.assertEqual(json.loads(out.getvalue()), dict(consistent=True, scope='R2-workstation-inventory-only'))
        else:
            self.assertEqual(out.getvalue(), '')

    def test_published_writer_skipped_sequences(self):
        self.verify(True)
        self.verify(extra=['--node', '1'*32])
        for option in ('node', 'template', 'project', 'operation', 'machine', 'run', 'cp-restart', 'node-restart'):
            with self.subTest(option=option):
                index = self.args.index('--' + option) + 1
                saved = self.args[index]
                self.args[index] = 'a'*32 if len(saved) == 32 else utc(15)
                self.verify()
                self.args[index] = saved

    def test_mismatch(self):
        for step, field, value in (
                ('create', 'operation_id', '8'*32), ('running', 'machine.current_operation_id', '8'*32),
                ('running', 'machine.assignment_epoch', True), ('rediscovered-node', 'run', 'm1f-20260102-b'),
                ('rediscovered-node', 'before.generation', True), ('rediscovered-node', 'after.live_machines', True),
                ('rediscovered-node', 'after.machine.current_operation_id', '9'*32),
                ('rediscovered-node', 'after.machine.observed_revision', 5),
                ('rediscovered-node', 'after.machine.runtime_started_at', utc(3)),
                ('rediscovered-node', 'after.machine.assignment_id', '9'*32),
                ('rediscovered-node', 'after.machine.observed_at', utc(11)),
                ('rediscovered-node', 'after.node.last_heartbeat', utc(12)),
                ('rediscovered-node', 'after.node.sequence', 9), ('rediscovered-cp', 'after.node.sequence', True),
                ('rediscovered-cp', 'after.node.last_heartbeat', utc(20)),
                ('rediscovered-cp', 'after.machine.observed_at', utc(20)),
                ('rediscovered-cp', 'after.machine.observed_at', '2026-01-02T03:04:10.999999999Z'),
                ('rediscovered-cp', 'after.node.last_heartbeat', '2026-02-31T03:04:12Z'),
                ('rediscovered-cp', 'after.node.certificate_expires_at', utc(12)),
                ('rediscovered-cp', 'after.node.artifact_policy_approved', 1),
                ('rediscovered-cp', 'after.node.linux_smoke_current', False),
                ('rediscovered-cp', 'after.node.readiness_scope', ''),
                ('rediscovered-cp', 'after.mismatch', ['state']), ('rediscovered-node', 'outcome', 'fail')):
            with self.subTest(step=step, field=field):
                path = self.directory / (step+'.json')
                saved = path.read_bytes()
                row = obj = json.loads(saved)
                parts = field.split('.')
                for k in parts[:-1]:
                    obj = obj[k]
                obj[parts[-1]] = value
                path.write_text(json.dumps(row))
                self.verify()
                path.write_bytes(saved)

    def test_later_incarnation_consistent_across_records(self):
        # Agreement across all three inventory snapshots is insufficient.
        # R2 follows one create without a machine restart or reassignment.
        for field in ('generation', 'assignment_epoch'):
            with self.subTest(field=field):
                for step in ('running', 'rediscovered-cp', 'rediscovered-node'):
                    path = self.directory / (step+'.json')
                    row = json.loads(path.read_bytes())
                    snapshots = [row['machine']] if step == 'running' else [row['before'], row['after']['machine']]
                    for machine in snapshots:
                        machine['generation'] = machine['assignment_epoch'] = 1
                        machine[field] = 2
                    path.write_text(json.dumps(row))
                self.verify()

    def test_untrusted_files(self):
        path = self.directory / 'running.json'
        saved = path.read_bytes()
        path.write_bytes(b'{"step":"running",'+saved[1:])
        self.verify()
        path.write_bytes(saved+b' '*65536)
        self.verify()
        path.write_bytes(saved)
        path.chmod(0o644)
        self.verify()
        path.chmod(0o600)
        target = path.rename(self.directory / 'other')
        self.verify()
        path.symlink_to(target)
        self.verify()


if __name__ == '__main__':
    unittest.main()
