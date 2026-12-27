"""Tests for scripts/lab/m3_05_snapshot_readback.py (M3-05 offline snapshot and fork readback).

Run from the repository root (python3 3.9+):
  python3 -B -m unittest discover -s scripts/lab -p test_m3_05_snapshot_readback.py

A fake `vmctl` (a pinned script) keeps an installation in a JSON file: machines,
the guest files each one holds (by SHA-256), stop, snapshot and restore. Its
flaws model what the driver must catch: a snapshot that loses the unsynced file
or the synced one, a fork that boots with the source's boot ID, a source that
keeps running, a refused snapshot (no clean shutdown proof), a manifest that is
not offline, and failing guest commands.
"""
import hashlib
import json
import os
import shutil
import stat
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

LAB = Path(__file__).resolve().parent
DRIVER = LAB / 'm3_05_snapshot_readback.py'
sys.path.insert(0, str(LAB))
import m3_05_snapshot_readback as m305  # noqa: E402

RUN = 'lw2-20261201-s1'
BOOT = 'd7a1d856-0f6c-4926-9782-064907e41b68'
PROJECT, MACHINE = '1' * 32, '2' * 32

FAKE_VMCTL = r'''#!/usr/bin/env python3
import base64, hashlib, json, os, re, sys
state_path = os.environ['FAKE_STATE']
st = json.load(open(state_path))
flaws = set(st.get('flaws', []))
a = sys.argv[1:]
assert a[0] == 'user'
action = a[1]
flags = {}
i = 2
while i < len(a):
    if a[i].startswith('--') and '=' in a[i]:
        k, v = a[i][2:].split('=', 1); flags[k] = v; i += 1
    elif a[i] in ('--command-stdin',):
        flags[a[i][2:]] = True; i += 1
    else:
        flags[a[i][2:]] = a[i + 1]; i += 2
st.setdefault('calls', []).append(action)
for k in ('origin', 'ca-file', 'state-dir', 'timeout', 'project'):
    assert k in flags, k
assert flags['project'] == st['project']
out = None
def boot(n):
    return '%08x-0000-4000-8000-%012x' % (n, n)
def save():
    json.dump(st, open(state_path, 'w'))
M = st['machines']
def machine(mid, v):
    source = mid == '2' * 32
    op = ('6' if source else 'c') * 32
    current = '7' * 32 if source else op
    stopping = v['state'] in ('stopping', 'stopped')
    return {'id': mid, 'project_id': st['project'], 'node_id': v['node'], 'template_id': 'd' * 32,
            'operation_id': op, 'current_operation_id': current,
            'lifecycle_operation_id': 'a' * 32 if stopping else current,
            'assignment_id': ('8' if source else 'b') * 32, 'assignment_epoch': 2 if source else 1,
            'generation': v['gen'], 'node_generation_sha256': 'e' * 64,
            'desired_state': 'stopped' if stopping else 'running', 'observed_state': v['state'],
            'runtime_current': v['state'] == 'running' and 'stale_runtime' not in flaws}

def drift(row, phase):
    for field in row:
        if phase + '_' + field in flaws:
            row[field] = row[field] + 1 if type(row[field]) is int else '9' * len(row[field])

if action == 'machines':
    out = {'machines': []}
    for k, v in M.items():
        row = machine(k, v)
        if k == '2' * 32:
            if len(M) > 1:
                drift(row, 'after')
            elif v['state'] == 'stopped':
                drift(row, 'stopped')
            if 'no_source_assignment' in flaws:
                row.pop('assignment_id')
        elif v['state'] == 'running':
            drift(row, 'read' if st['calls'].count('exec') == 2 else 'running')
            if 'duplicate_fork' in flaws:
                out['machines'].append(dict(row))
        out['machines'].append(row)
    for k, v in M.items():   # one poll advances a transition
        if v['state'] == 'stopping':
            v['state'] = 'running' if 'stop_ignored' in flaws else 'stopped'
            if 'stop_generation' in flaws:
                v['gen'] += 1
        elif v['state'] == 'pending':
            v['state'] = 'running'
elif action == 'exec':
    q = json.loads(sys.stdin.read())
    assert q['argv'][:2] == ['/bin/sh', '-c'] and q['timeout_ms'] <= 30000 and q['env'][0].startswith('PATH=')
    script, dirs = q['argv'][2], q['argv'][4:]
    m = M[flags['machine']]
    assert m['state'] == 'running'
    env = dict(e.split('=', 1) for e in q['env'])
    lines = []
    if 'durable.bin' in script and 'urandom' in script:
        for d in dirs:
            assert not any(p.startswith(d + '/') for p in m['files'])
            m['files'][d + '/marker'] = hashlib.sha256((env['M305_MARKER'] + '\n').encode()).hexdigest()
            m['markers'][d] = env['M305_MARKER']
            for f in ('durable.bin', 'visible.bin'):
                m['files'][d + '/' + f] = hashlib.sha256(os.urandom(32)).hexdigest()
                m['synced'][d + '/' + f] = f == 'durable.bin'
        for d in dirs:
            for f in ('marker', 'durable.bin', 'visible.bin'):
                lines.append('%s  %s/%s' % (m['files'][d + '/' + f], d, f))
    else:
        for d in dirs:
            for f in ('marker', 'durable.bin', 'visible.bin'):
                lines.append('%s  %s/%s' % (m['files'][d + '/' + f], d, f))
        for d in dirs:
            lines.append(m['markers'][d])
    source = flags['machine'] == '2' * 32
    devices = 'devices 65024 65040' if source else 'devices 64768 64784'
    if ('source_same' if source else 'fork_same') in flaws:
        devices = 'devices 65024 65024'
    lines.insert(6, devices)
    lines.append('not-a-boot-id' if 'bad_boot' in flaws else boot(m['boot']))
    if 'readback_short' in flaws and not ('durable.bin' in script and 'urandom' in script):
        del lines[-2]  # one marker line missing
    out = {'status': 'completed', 'result': {'exit_code': 0, 'timed_out': False, 'truncated': False,
                                             'stdout': base64.b64encode(('\n'.join(lines) + '\n').encode()).decode()}}
    # A failed outcome still carries ordinary output, so only the outcome fields can refuse it.
    bad = {'exec_fails': {'exit_code': 1}, 'exec_timed_out': {'timed_out': True}, 'exec_truncated': {'truncated': True},
           'exec_unknown': {'status': 'unknown'}}
    for k, v in bad.items():
        if k in flaws:
            out['status'] = v.get('status', 'completed')
            out['result'].update({x: y for x, y in v.items() if x != 'status'})
elif action == 'stop':
    m = M[flags['machine']]
    m['state'] = 'stopping'
    m['stop_forced'] = 'forced_stop' in flaws
    out = {'stop': {'machine_id': flags['machine'], 'operation_id': 'a' * 32,
                    'node_id': '9' * 32 if 'stop_node' in flaws else m['node'],
                    'create_operation_id': '7' * 32, 'command_sha256': 'f' * 64}}
    drift(out['stop'], 'admission_stop')
elif action == 'snapshot-create':
    m = M[flags['machine']]
    if m['state'] != 'stopped' or m['stop_forced']:
        sys.stderr.write('API request rejected: conflict\n'); save(); sys.exit(1)
    files = dict(m['files'])
    if 'lose_unsynced' in flaws:
        files = {k: (v if m['synced'].get(k, True) else '0' * 64) for k, v in files.items()}
    if 'lose_synced' in flaws:
        files = {k: ('f' * 64 if k.endswith('durable.bin') else v) for k, v in files.items()}
    cmd = {'version': 1, 'action': 'create', 'operation_id': 'e' * 32, 'snapshot_id': '3' * 32,
           'source_machine_id': flags['machine'], 'source_generation': m['gen'], 'source_node_id': m['node'],
           'source_assignment_id': '8' * 32, 'source_assignment_epoch': 2, 'source_start_operation_id': '7' * 32,
           'source_start_command_sha256': 'f' * 64, 'source_node_generation_sha256': 'e' * 64,
           'stop_operation_id': 'a' * 32, 'project_id': st['project']}
    cmd.update(disk_owner_operation_id='6' * 32, shutdown_evidence_sha256='1' * 64,
               qualified_profile_sha256='2' * 64, kernel_sha256='3' * 64, initrd_sha256='4' * 64,
               rootfs_sha256='5' * 64, data_disk_sha256='6' * 64)
    if 'missing_initrd' in flaws:
        cmd.pop('initrd_sha256')
    drift(cmd, 'capture')
    snap = {'id': '3' * 32, 'source_machine_id': flags['machine'], 'project_id': st['project'],
            'node_id': m['node'], 'template_id': 'd' * 32, 'create_operation_id': 'e' * 32,
            'command': cmd, 'state': 'capturing'}
    st['snapshots'][snap['id']] = {'snapshot': snap, 'source': flags['machine'], 'files': files, 'markers': dict(m['markers'])}
    out = {'snapshot': dict(snap)}
    if 'snapshot_other_source' in flaws:
        out['snapshot']['source_machine_id'] = '9' * 32
elif action == 'snapshot':
    s = st['snapshots'][flags['snapshot']]
    out = dict(s['snapshot'])
    s['snapshot']['state'] = 'ready'
    if out['state'] == 'ready':
        cmd = dict(out['command'])
        drift(cmd, 'command')
        drift(out, 'ready')
        if 'float_generation' in flaws:
            cmd['source_generation'] = float(cmd['source_generation'])
        out['manifest'] = {'version': 2 if 'version_drift' in flaws else 1, 'consistency': 'online' if 'online' in flaws else 'offline', 'durability': 'local_ready',
                           'command': cmd, 'root': {'sha256': 'b' * 64, 'bytes': 1},
                           'data': {'sha256': 'c' * 64, 'bytes': 2}}
        out['manifest_sha256'] = None if 'missing_digest' in flaws else 'd' * 64
        if 'bool_bytes' in flaws:
            out['manifest']['root']['bytes'] = True
        if 'huge_bytes' in flaws:
            out['manifest']['data']['bytes'] = (1 << 40) + 1
elif action == 'snapshot-restore':
    s = st['snapshots'][flags['snapshot']]
    fid = '4' * 32
    M[fid] = {'state': 'pending', 'gen': 1, 'node': '9' * 32 if 'fork_moved' in flaws else '5' * 32,
              'files': dict(s['files']), 'markers': dict(s['markers']), 'synced': {},
              'boot': M[s['source']]['boot'] if 'same_boot' in flaws else 99, 'stop_forced': False}
    if 'source_restarted' in flaws:
        M[s['source']]['state'] = 'running'
    if 'source_changed' in flaws:
        M[s['source']]['gen'] += 1
    row = machine(fid, M[fid])
    row.pop('lifecycle_operation_id')
    row['node_id'] = '9' * 32 if 'fork_node' in flaws else '5' * 32
    if 'fork_is_source' in flaws:
        row['id'] = s['source']
    drift(row, 'fork')
    if 'bool_epoch' in flaws:
        row['assignment_epoch'] = True
    if 'reused_assignment' in flaws:
        row['assignment_id'] = '8' * 32
    if 'reused_operation' in flaws:
        row['operation_id'] = row['current_operation_id'] = '7' * 32
    out = {'machine': row, 'replayed': False}
else:
    sys.stderr.write('unexpected action\n'); sys.exit(9)
save()
print(json.dumps(out))
'''


class Fixture:
    def __init__(self, test, flaws=()):
        self.dir = Path(tempfile.mkdtemp(prefix='m305-')).resolve()
        test.addCleanup(shutil.rmtree, str(self.dir), True)
        os.chmod(str(self.dir), 0o700)
        self.vmctl = self.dir / 'vmctl'
        self.vmctl.write_text(FAKE_VMCTL)
        os.chmod(str(self.vmctl), 0o755)
        self.ca = self.dir / 'ca.pem'
        self.ca.write_text('-----BEGIN CERTIFICATE-----\n')
        os.chmod(str(self.ca), 0o600)
        self.state_dir = self.dir / 'state'
        self.state_dir.mkdir(mode=0o700)
        (self.state_dir / 'session.json').write_text('{}')
        os.chmod(str(self.state_dir / 'session.json'), 0o600)
        self.work = self.dir / 'work'
        self.work.mkdir(mode=0o700)
        self.state = self.dir / 'install.json'
        self.state.write_text(json.dumps({'project': PROJECT, 'flaws': list(flaws), 'snapshots': {}, 'machines': {
            MACHINE: {'state': 'running', 'gen': 2, 'node': '5' * 32, 'files': {}, 'markers': {}, 'synced': {}, 'boot': 7, 'stop_forced': False}}}))
        os.environ['FAKE_STATE'] = str(self.state)
        test.addCleanup(os.environ.pop, 'FAKE_STATE', None)

    def args(self, **over):
        a = {'origin': 'https://127.0.0.1:18443', 'ca-file': str(self.ca), 'state-dir': str(self.state_dir), 'vmctl': str(self.vmctl),
             'vmctl-sha256': hashlib.sha256(self.vmctl.read_bytes()).hexdigest(), 'project': PROJECT, 'machine': MACHINE,
             'run': RUN, 'boot-id': BOOT, 'lab-confirm': 'm305:%s:%s' % (MACHINE, RUN), 'work': str(self.work),
             'deadline-seconds': '300'}
        a.update(over)
        return ['--%s=%s' % (k, v) for k, v in a.items() if v is not None]

    def install(self):
        return json.loads(self.state.read_text())

    def receipt(self):
        return json.loads((self.work / 'receipt.json').read_text())


def run(fx, **over):
    m305.POLL_S = 0
    return m305.main(fx.args(**over))


class Driver(unittest.TestCase):
    def test_equal_readback(self):
        fx = Fixture(self)
        self.assertEqual(run(fx), 0)
        r = fx.receipt()
        self.assertEqual((r['verdict'], r['stage']), ('readback_equal', 'complete'))
        self.assertEqual(len(r['comparison']), 8)
        self.assertTrue(all(c['equal'] for c in r['comparison']))
        self.assertEqual(r['manifest']['consistency'], 'offline')
        self.assertEqual(r['source_after']['observed_state'], 'stopped')
        self.assertTrue(r['source_after']['same_identity'])
        self.assertEqual(r['manifest_source'], {
            'project_id': PROJECT, 'source_machine_id': MACHINE, 'source_generation': r['source_generation'],
            'source_node_id': r['source_node'], 'snapshot_id': r['snapshot'], 'stop_operation_id': r['stop_operation']})
        self.assertEqual((r['snapshot'], r['fork_machine']), ('3' * 32, '4' * 32))
        self.assertEqual(r['source_identity']['operation_id'], '6' * 32)
        self.assertEqual(r['source_identity']['current_operation_id'], '7' * 32)
        self.assertEqual(r['source_identity']['assignment_epoch'], 2)
        self.assertEqual(r['fork_identity']['assignment_id'], 'b' * 32)
        self.assertEqual(r['capture_identity']['source_assignment_id'], r['source_identity']['assignment_id'])
        self.assertEqual(r['capture_identity']['source_start_command_sha256'], 'f' * 64)
        self.assertEqual((r['manifest']['root_bytes'], r['manifest']['data_bytes']), (1, 2))
        self.assertEqual(r['fork_identity']['generation'], 1)
        self.assertEqual(r['fork_identity']['node_generation_sha256'], 'e' * 64)
        self.assertTrue(r['fork_boot_differs'])
        self.assertEqual(r['source_devices'], {'root': 65024, 'data': 65040})
        self.assertEqual(r['fork_devices'], {'root': 64768, 'data': 64784})
        calls = fx.install()['calls']
        self.assertEqual([c for c in calls if c not in ('machines', 'snapshot')], ['exec', 'stop', 'snapshot-create', 'snapshot-restore', 'exec'])
        self.assertEqual(stat.S_IMODE((fx.work / 'receipt.json').stat().st_mode), 0o600)
        text = (fx.work / 'receipt.json').read_text()
        self.assertNotIn('session', text)
        # The paths are the guest's root and data disks.
        self.assertEqual(r['guest_dirs'], ['/data/m305-' + RUN, '/var/lib/agents-cloud-m305/' + RUN])

    def test_reject_one_disk_even_when_all_hashes_match(self):
        for flaw, stage in (('source_same', 'write'), ('fork_same', 'readback')):
            with self.subTest(flaw=flaw):
                fx = Fixture(self, [flaw])
                self.assertEqual(run(fx), 4)
                self.assertEqual(fx.receipt()['stage'], stage)
                self.assertEqual(fx.receipt()['failed'], 'missing or invalid guest disk identities')
                if stage == 'write':
                    self.assertNotIn('stop', fx.install()['calls'])

    def test_lost_content_is_reported(self):
        for flaw, path in (('lose_unsynced', 'visible.bin'), ('lose_synced', 'durable.bin')):
            with self.subTest(flaw=flaw):
                fx = Fixture(self, [flaw])
                self.assertEqual(run(fx), 3)
                r = fx.receipt()
                self.assertEqual(r['verdict'], 'readback_DIFFERS')
                bad = sorted(c['path'] for c in r['comparison'] if not c['equal'])
                self.assertEqual(bad, sorted('%s/%s' % (d, path) for d in r['guest_dirs']))

    def test_fork_identity_and_source_state_are_checked(self):
        for flaw in ('same_boot', 'source_restarted', 'source_changed', 'after_assignment_id'):
            with self.subTest(flaw=flaw):
                fx = Fixture(self, [flaw])
                self.assertEqual(run(fx), 3)
                self.assertEqual(fx.receipt()['verdict'], 'readback_DIFFERS')

    def test_incomplete_source_identity_is_refused_before_write(self):
        fx = Fixture(self, ['no_source_assignment'])
        self.assertEqual(run(fx), 2)
        self.assertEqual(fx.install()['calls'], ['machines'])

    def test_source_incarnation_and_stop_must_match_before_snapshot(self):
        for flaw in ('admission_stop_create_operation_id', 'stopped_lifecycle_operation_id',
                     'stopped_assignment_id', 'stopped_current_operation_id', 'stopped_node_generation_sha256'):
            with self.subTest(flaw=flaw):
                fx = Fixture(self, [flaw])
                self.assertEqual(run(fx), 4)
                self.assertEqual(fx.receipt()['stage'], 'stop')
                self.assertNotIn('snapshot-create', fx.install()['calls'])

    def test_stop_and_snapshot_must_match_the_observed_source_before_restore(self):
        for flaw in ('stop_node', 'stop_generation', 'ready_id', 'missing_digest', 'float_generation',
                     'command_source_machine_id', 'command_source_generation', 'command_source_node_id',
                     'command_snapshot_id', 'command_stop_operation_id', 'command_project_id',
                     'capture_source_assignment_id', 'capture_source_assignment_epoch', 'capture_source_start_operation_id',
                     'capture_source_start_command_sha256', 'capture_source_node_generation_sha256',
                     'ready_create_operation_id', 'ready_template_id', 'bool_bytes', 'huge_bytes',
                     'capture_version', 'version_drift', 'missing_initrd', 'command_shutdown_evidence_sha256',
                     'command_disk_owner_operation_id', 'command_rootfs_sha256', 'command_initrd_sha256'):
            with self.subTest(flaw=flaw):
                fx = Fixture(self, [flaw])
                self.assertEqual(run(fx), 4)
                self.assertEqual(fx.receipt()['stage'], 'stop' if flaw.startswith('stop_') else 'snapshot')
                self.assertNotIn('snapshot-restore', fx.install()['calls'])
                if flaw.startswith('capture_'):
                    self.assertNotIn('snapshot', fx.install()['calls'])

    def test_fork_must_stay_on_the_source_node_before_readback(self):
        for flaw in ('fork_node', 'fork_moved', 'fork_template_id', 'fork_node_generation_sha256',
                     'fork_generation', 'fork_assignment_epoch', 'fork_current_operation_id', 'bool_epoch',
                     'reused_operation', 'reused_assignment', 'running_assignment_id', 'running_generation',
                     'running_current_operation_id', 'running_node_generation_sha256', 'duplicate_fork'):
            with self.subTest(flaw=flaw):
                fx = Fixture(self, [flaw])
                self.assertEqual(run(fx), 4)
                self.assertEqual(fx.receipt()['stage'], 'fork')
                calls = fx.install()['calls']
                self.assertEqual(calls.count('exec'), 1)
                if flaw.startswith('running_') or flaw in ('fork_moved', 'duplicate_fork'):
                    self.assertEqual(calls[-1], 'machines')
                else:
                    self.assertEqual(calls[-1], 'snapshot-restore')

    def test_readback_rechecks_the_running_fork(self):
        fx = Fixture(self, ['read_assignment_id'])
        self.assertEqual(run(fx), 4)
        self.assertEqual(fx.install()['calls'].count('exec'), 2)
        self.assertEqual(fx.receipt()['stage'], 'readback')
        self.assertNotIn('comparison', fx.receipt())

    def test_failed_steps(self):
        for flaw, stage in (('forced_stop', 'snapshot'), ('online', 'snapshot'), ('snapshot_other_source', 'snapshot'),
                            ('exec_fails', 'write'), ('exec_timed_out', 'write'), ('exec_truncated', 'write'), ('exec_unknown', 'write')):
            with self.subTest(flaw=flaw):
                fx = Fixture(self, [flaw])
                self.assertEqual(run(fx), 4)
                r = fx.receipt()
                self.assertEqual((r['verdict'], r['stage']), ('step_FAILED', stage))
                self.assertNotIn('fork_machine', r)

    def test_stop_that_never_completes_hits_the_deadline(self):
        fx = Fixture(self, ['stop_ignored'])
        m305.POLL_S = 0
        d = m305.Driver(m305.parse(fx.args()))
        d.end = m305.time.monotonic() + 3
        with self.assertRaises(m305.Failed):
            d.run()
        self.assertEqual(d.receipt['stage'], 'stop')

    def test_refusals(self):
        fx = Fixture(self)
        bad = [{'lab-confirm': 'm305:%s:%s' % (PROJECT, RUN)}, {'lab-confirm': '--lab-confirm=m305:%s:%s' % (MACHINE, RUN)}, {'lab-confirm': None}, {'run': 'lw3-20261201-s1'},
               {'boot-id': BOOT.upper()}, {'machine': 'x' * 32}, {'origin': 'https://lab02.example:18443'},
               {'vmctl-sha256': '0' * 64}, {'deadline-seconds': '100'}]
        for over in bad:
            with self.subTest(over=over):
                if 'lab-confirm' in over and over['lab-confirm'] is None:
                    with self.assertRaises(SystemExit):
                        run(fx, **over)
                else:
                    self.assertEqual(run(fx, **over), 2)
        os.chmod(str(fx.ca), 0o644)
        self.assertEqual(run(fx), 2)
        os.chmod(str(fx.ca), 0o600)
        (fx.work / 'old').write_text('x')
        self.assertEqual(run(fx), 2)
        (fx.work / 'old').unlink()
        os.chmod(str(fx.state_dir), 0o755)
        self.assertEqual(run(fx), 2)
        os.chmod(str(fx.state_dir), 0o700)
        self.assertEqual(fx.install().get('calls'), None)

    def test_unsafe_paths_and_binaries_are_refused(self):
        fx = Fixture(self)
        link = fx.dir / 'link-state'
        os.symlink(str(fx.state_dir), str(link))
        os.symlink(str(fx.vmctl), str(fx.dir / 'link-vmctl'))
        for over in ({'state-dir': str(link)}, {'ca-file': 'ca.pem'}, {'vmctl': str(fx.dir / 'link-vmctl')}, {'vmctl': 'vmctl'},
                     {'work': str(fx.dir / 'missing')}, {'ca-file': str(fx.state_dir)}):
            with self.subTest(over=over):
                self.assertEqual(run(fx, **over), 2)
        for mode in (0o775, 0o644):
            os.chmod(str(fx.vmctl), mode)
            self.assertEqual(run(fx), 2, oct(mode))
        os.chmod(str(fx.vmctl), 0o755)
        (fx.state_dir / 'session.json').unlink()
        os.mkdir(str(fx.state_dir / 'session.json'), 0o600)
        self.assertEqual(run(fx), 2)
        self.assertIsNone(fx.install().get('calls'))

    def test_a_stopped_source_is_refused_before_any_write(self):
        fx = Fixture(self)
        s = fx.install()
        s['machines'][MACHINE]['state'] = 'stopped'
        fx.state.write_text(json.dumps(s))
        self.assertEqual(run(fx), 2)
        self.assertEqual(fx.install()['calls'], ['machines'])
        self.assertEqual(fx.receipt()['verdict'], 'refused')

    def test_outcome_fields_alone_refuse_a_guest_command(self):
        for flaw in ('exec_fails', 'exec_timed_out', 'exec_truncated', 'exec_unknown'):
            with self.subTest(flaw=flaw):
                fx = Fixture(self, [flaw])
                self.assertEqual(run(fx), 4)
                r = fx.receipt()
                self.assertEqual((r['verdict'], r['stage'], r['failed']), ('step_FAILED', 'write', 'guest command write incomplete'))
                self.assertNotIn('stop', fx.install()['calls'])

    def test_a_running_source_without_a_current_runtime_is_refused(self):
        fx = Fixture(self, ['stale_runtime'])
        self.assertEqual(run(fx), 2)
        self.assertEqual(fx.install()['calls'], ['machines'])
        self.assertEqual(fx.receipt()['refused'], 'the source machine is not running')

    def test_a_fork_that_names_the_source_is_never_read_back(self):
        fx = Fixture(self, ['fork_is_source'])
        self.assertEqual(run(fx), 4)
        r = fx.receipt()
        self.assertEqual((r['verdict'], r['stage'], r['failed']), ('step_FAILED', 'fork', 'fork admission malformed'))
        self.assertNotIn('fork_machine', r)
        self.assertEqual(fx.install()['calls'].count('exec'), 1)

    def test_malformed_boot_or_readback_lines_fail(self):
        for flaw, stage, why in (('bad_boot', 'write', 'source boot ID missing'),
                                 ('readback_short', 'readback', 'fork readback output malformed')):
            with self.subTest(flaw=flaw):
                fx = Fixture(self, [flaw])
                self.assertEqual(run(fx), 4)
                r = fx.receipt()
                self.assertEqual((r['verdict'], r['stage'], r['failed']), ('step_FAILED', stage, why))

    def test_paths_through_a_symlinked_directory_and_linked_files_are_refused(self):
        fx = Fixture(self)
        hop = fx.dir / 'hop'
        os.symlink(str(fx.dir), str(hop))
        # Each path alone goes through the symlinked directory; every other argument is valid.
        for over, why in (({'state-dir': str(hop / 'state')}, 'path must be absolute without symlink components'),
                          ({'ca-file': str(hop / 'ca.pem')}, 'path must be absolute without symlink components'),
                          ({'work': str(hop / 'work')}, 'path must be absolute without symlink components'),
                          ({'vmctl': str(hop / 'vmctl')}, 'invalid vmctl binding')):
            with self.subTest(over=over):
                self.assertEqual(run(fx, **over), 2)
                with self.assertRaises(m305.Refused) as e:
                    m305.parse(fx.args(**over))
                self.assertEqual(str(e.exception), why)
        os.link(str(fx.ca), str(fx.dir / 'ca-link.pem'))
        with self.assertRaises(m305.Refused) as e:
            m305.parse(fx.args())
        self.assertEqual(str(e.exception), 'protected path type differs')
        os.unlink(str(fx.dir / 'ca-link.pem'))
        self.assertIsNone(fx.install().get('calls'))
        self.assertFalse((fx.work / 'receipt.json').exists())

    def test_project_and_deadline_bounds(self):
        fx = Fixture(self)
        for over in ({'project': 'x' * 32}, {'project': PROJECT[:-1]}, {'deadline-seconds': '3601'}, {'deadline-seconds': '299'}):
            with self.subTest(over=over):
                self.assertEqual(run(fx, **over), 2)
        self.assertIsNone(fx.install().get('calls'))
        self.assertEqual(m305.parse(fx.args(**{'deadline-seconds': '3600'})).deadline_seconds, 3600)

    def test_the_guest_scripts_write_and_read_back(self):
        # Run the two guest scripts with /bin/sh on local directories (the guest runs them the same way).
        if subprocess.run(['sh', '-c', 'command -v sha256sum'], capture_output=True).returncode != 0:
            self.skipTest('no sha256sum')
        base = Path(tempfile.mkdtemp(prefix='m305g-')).resolve()
        self.addCleanup(shutil.rmtree, str(base), True)
        dirs = [str(base / 'data' / 'm305-x'), str(base / 'root' / 'x')]
        env = {'PATH': '/usr/sbin:/usr/bin:/sbin:/bin', 'M305_MARKER': 'm305-marker-1'}
        boot = base / 'boot_id'
        boot.write_text(BOOT + '\n')
        # Model the two virtio devices without mounting anything on the test host.
        devices = r'''stat() {
  case "$1 $2 $3" in
    "-c %r /dev/vda"|"-c %d /") echo 65024 ;;
    "-c %r /dev/vdb") echo 65040 ;;
    "-c %d /data") echo "${MOUNT:-65040}" ;;
    "-c %d "*/data/*/visible.bin) echo "${VISIBLE:-65040}" ;;
    "-c %d "*/data/*) echo 65040 ;;
    "-c %d "*/root/*) echo 65024 ;;
    *) return 1 ;;
  esac
}
'''
        write_script, read_script = (devices + s.replace('/proc/sys/kernel/random/boot_id', str(boot)) for s in (m305.WRITE, m305.READ))
        self.assertNotEqual(write_script, m305.WRITE)
        bad = subprocess.run(['/bin/sh', '-c', write_script, 'm305'] + dirs, capture_output=True,
                             env=dict(env, MOUNT='65024'))
        self.assertNotEqual(bad.returncode, 0)
        self.assertFalse(any(Path(d).exists() for d in dirs))
        w = subprocess.run(['/bin/sh', '-c', write_script, 'm305'] + dirs, capture_output=True, text=True, env=env)
        self.assertEqual(w.returncode, 0, w.stderr)
        expected, source, rest = m305.parse_hashes(w.stdout, dirs)
        self.assertEqual(source, {'root': 65024, 'data': 65040})
        self.assertEqual(rest, [BOOT])
        for d in dirs:
            self.assertEqual(os.path.getsize(d + '/durable.bin'), m305.DURABLE_BYTES)
            self.assertEqual(os.path.getsize(d + '/visible.bin'), m305.VISIBLE_BYTES)
            self.assertEqual(Path(d + '/marker').read_text(), 'm305-marker-1\n')
            self.assertEqual(stat.S_IMODE(os.stat(d).st_mode), 0o700)
            for f in m305.FILES:
                self.assertEqual(expected[d + '/' + f], hashlib.sha256(Path(d + '/' + f).read_bytes()).hexdigest())
        r = subprocess.run(['/bin/sh', '-c', read_script, 'm305'] + dirs, capture_output=True, text=True, env=env)
        self.assertEqual(r.returncode, 0, r.stderr)
        got, fork, rest = m305.parse_hashes(r.stdout, dirs)
        self.assertEqual(source, fork)
        bad = subprocess.run(['/bin/sh', '-c', read_script, 'm305'] + dirs, capture_output=True,
                             env=dict(env, VISIBLE='65024'))
        self.assertNotEqual(bad.returncode, 0)
        self.assertEqual((got, rest), (expected, ['m305-marker-1'] * 2 + [BOOT]))
        # A second write into the same directories refuses (never overwrites).
        again = subprocess.run(['/bin/sh', '-c', write_script, 'm305'] + dirs, capture_output=True, text=True, env=env)
        self.assertNotEqual(again.returncode, 0)
        self.assertEqual(Path(dirs[0] + '/marker').read_text(), 'm305-marker-1\n')

    def test_hash_lines_must_name_each_path_in_order(self):
        dirs = ['/data/x', '/var/lib/y']
        good = ''.join('%s  %s/%s\n' % ('a' * 64, d, f) for d in dirs for f in m305.FILES) + 'devices 1 2\ntail\n'
        got, _, rest = m305.parse_hashes(good, dirs)
        self.assertEqual((len(got), rest), (6, ['tail']))
        for bad in (good.replace('devices 1 2\n', ''), good.replace('devices 1 2', 'devices 0 2'),
                    good.replace('/data/x/marker', '/data/z/marker'), good.replace('a' * 64, 'A' * 64, 1),
                    good.replace('  ', ' ', 1), ''.join(good.splitlines(True)[:5])):
            with self.assertRaises(m305.Failed):
                m305.parse_hashes(bad, dirs)


if __name__ == '__main__':
    unittest.main()
