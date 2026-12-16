#!/usr/bin/env python3
"""Tests for the M1 follow-on tools in scripts/lab/m1_followon/ (R2, R3, R4).

Run from the repository root (Python 3.9+, standard library only, bash):
  python3 -B -m unittest discover -s scripts/lab -p test_m1_followon.py

The payloads need root on lab02. These tests check that a missing or malformed
prepended value, a wrong host, boot or confirmation is refused before anything
runs, and then run each payload past the host check on a relocated temporary
root ("fake tree") with fakes for id, systemctl, journalctl, curl, lsblk and
shapebox, a fake /proc and a fake helper cgroup: the JSON each prints, its
verdicts, its one-time receipts and what it never prints. The Mac tool
m1f_live.py runs against a fake shapebox. The pin rows are checked by
test_m1_followon_pins.py, a separate file, so that filling them changes no
pinned file.
"""
import hashlib
import json
import os
import re
import shlex
import shutil
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path

LAB = Path(__file__).resolve().parent
DIR = LAB / 'm1_followon'
BASH = shutil.which('bash') or '/bin/bash'
PY = sys.executable
LAB02_UUID = 'cb9d447f-5fc1-4e42-9358-4db0d7925d83'
BOOT = 'd7a1d856-0f6c-4926-9782-064907e41b68'
NODE = '0eabb6ed' + '1' * 24
OTHER = 'f' * 32
RUN = 'm1f-20261202-a1'
PATH_RE = re.compile(r'(?<![\w.$/-])/(?:etc|opt|var|sys|proc|run|root)(?=/)')
SECRET = 'SECRET-CERT-HASH-DO-NOT-PRINT'
FAST = (("WAIT_S = {'cp': 60, 'node': 120, 'helper': 180}[side]", "WAIT_S = {'cp': 8, 'node': 8, 'helper': 8}[side]"),
        ('SETTLE_S = 30\n', 'SETTLE_S = 4\n'), ('START_WAIT_S = 30\n', 'START_WAIT_S = 8\n'),
        ('int(sys.argv[4]), sys.argv[5]', 'int(sys.argv[4]) // 6, sys.argv[5]'))


def text(name):
    return (DIR / name).read_text()


def python_body(name):
    t = text(name)
    return t[t.index("<<'PY'"):].split('\n', 1)[1].rsplit('\nPY\n', 1)[0]


def write(path, content, mode=0o644):
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    if isinstance(content, bytes):
        path.write_bytes(content)
    else:
        path.write_text(content)
    os.chmod(str(path), mode)


def jtime(t):
    return time.strftime('%Y-%m-%dT%H:%M:%S', time.gmtime(t)) + '.%06d+00:00' % int((t % 1) * 1e6)


FAKE_SYSTEMCTL = r'''#!PYTHON
import fcntl, json, os, sys, time
fake = os.environ['FAKE']
with open(os.path.join(fake, 'calls.log'), 'a') as f:
    f.write('systemctl ' + ' '.join(sys.argv[1:]) + '\n')
lock = open(os.path.join(fake, 'state.lock'), 'a')
fcntl.flock(lock, fcntl.LOCK_EX)
path = os.path.join(fake, 'units.json')
units = json.load(open(path))
beh = json.load(open(os.path.join(fake, 'behaviour.json')))
a = sys.argv[1:]


def journal(unit_ident, message, at=None):
    with open(os.path.join(fake, 'journal.txt'), 'a') as f:
        f.write('%f %s %s\n' % (at if at is not None else time.time(), unit_ident, message))


def save():
    tmp = path + '.tmp'
    json.dump(units, open(tmp, 'w'))
    os.rename(tmp, path)


def bump(u):
    st = units[u]
    st['MainPID'] = str(int(st.get('MainPID', '0') or 0) + 1000 if st.get('MainPID', '0') != '0' else int(st.get('ExecMainPID', '100')) + 1000)
    st['ExecMainPID'] = st['MainPID']
    st['InvocationID'] = os.urandom(16).hex()
    st['ActiveState'], st['SubState'] = 'active', 'running'
    return st['MainPID']


if a[0] == 'show':
    props = a[a.index('-p') + 1].split(',')
    u = a[-1]
    st = units.get(u, {'LoadState': 'not-found', 'ActiveState': 'inactive', 'SubState': 'dead'})
    if beh.get('show_rc') and u == beh.get('show_rc_unit'):
        sys.exit(beh['show_rc'])
    for p in props:
        print('%s=%s' % (p, st.get(p, '0' if p.endswith(('PID', 'Monotonic', 'Status', 'Code', 'NRestarts')) else '')))
    # Advance only after reporting the current sample. A slow interpreter
    # startup must not skip the running or exited state of the fake unit.
    if u == 'shapebox-node.service' and beh.get('watch_steps'):
        step = beh['watch_steps'].pop(0)
        if 'replace' in step:
            units[u] = step['replace']
        else:
            st.update(step['update'])
        for ident, message in step.get('lines', ()):
            journal(ident, message)
        save()
        with open(os.path.join(fake, 'behaviour.json'), 'w') as f:
            json.dump(beh, f)
    sys.exit(0)
if a[0] == 'restart':
    u = a[1]
    if beh.get('restart_rc'):
        sys.exit(beh['restart_rc'])
    pid = bump(u)
    if u == 'shapebox-helper.service':
        node_pid = units['shapebox-node.service']['MainPID'] if beh.get('helper_only') else bump('shapebox-node.service')
        if beh.get('heartbeat', True):
            journal('node-agent[%s]' % node_pid, 'Heartbeat accepted', time.time() + 1.5)
    elif u == 'shapebox-node.service':
        if beh.get('heartbeat', True):
            journal('node-agent[%s]' % (pid if not beh.get('heartbeat_other_pid') else '1'), 'Heartbeat accepted', time.time() + 1.5)
        if beh.get('nrestarts'):
            units[u]['NRestarts'] = '1'
    else:
        if beh.get('heartbeat', True):
            journal('node-agent[%s]' % units['shapebox-node.service']['MainPID'], 'Heartbeat accepted', time.time() + 1.5)
    if beh.get('smoke_vmm'):
        r = os.environ['FAKE_ROOT']
        os.makedirs(os.path.join(r, 'proc/5555'), exist_ok=True)
        open(os.path.join(r, 'proc/5555/comm'), 'w').write('firecracker\n')
        open(os.path.join(r, 'proc/5555/stat'), 'w').write('5555 (firecracker) S 1 1 1 0 -1 0 0 0 0 0 0 0 0 0 20 0 1 0 999 0 0\n')
        open(os.path.join(r, 'proc/5555/cgroup'), 'w').write('0::/system.slice/shapebox-helper.service/smoke\n')
    if beh.get('bump_other'):
        bump(beh['bump_other'])
    if beh.get('agent_failed'):
        journal('node-agent[%s]' % units['shapebox-node.service']['MainPID'], 'node agent failed: boom', time.time() + 1.2)
    if beh.get('kill_vmm'):
        import shutil
        shutil.rmtree(os.path.join(os.environ['FAKE_ROOT'], 'proc', '4242'), True)
    if beh.get('change_identity'):
        p = os.path.join(os.environ['FAKE_ROOT'], 'var/lib/agents-cloud/service-agent/identity.json')
        open(p, 'w').write(json.dumps({'node_id': 'f' * 32}))
    save()
    sys.exit(0)
if a[0] == 'start':
    u = a[1]
    st = units[u]
    now = time.time()
    pid = str(int(st.get('ExecMainPID', '100') or 100) + 1000)
    if beh.get('marker_mode'):
        os.chmod(os.path.join(os.environ['FAKE_ROOT'], beh['marker_mode']), 0o644)
    if beh.get('marker_rewrite'):
        m = os.path.join(os.environ['FAKE_ROOT'], beh['marker_rewrite'])
        body = open(m).read()
        os.unlink(m)
        fd = os.open(m, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        os.write(fd, body.encode())
        os.close(fd)
    mode = beh.get('start', 'exit77')
    st.update(ExecMainPID=pid, MainPID='0', InvocationID=os.urandom(16).hex(), ExecMainStartTimestampMonotonic=str(int(now * 1e6)))
    if mode == 'exit77':
        st.update(ActiveState='inactive', SubState='dead', Result='success', ExecMainCode='1', ExecMainStatus='77', NRestarts='0',
                  ExecMainExitTimestampMonotonic=str(int((now + beh.get('run_s', 0.4)) * 1e6)))
        journal('node-agent[%s]' % pid, 'node revoked by control plane; stopping', now + 0.2)
        journal('systemd[1]', 'shapebox-node.service: Main process exited, code=exited, status=77/n/a', now + 0.3)
        journal('systemd[1]', 'shapebox-node.service: Deactivated successfully.', now + 0.35)
    elif mode == 'noisy':
        st.update(ActiveState='inactive', SubState='dead', Result='success', ExecMainCode='1', ExecMainStatus='77', NRestarts='0',
                  ExecMainExitTimestampMonotonic=str(int((now + 0.4) * 1e6)))
        journal('node-agent[%s]' % pid, 'Heartbeat accepted', now + 0.1)
        journal('node-agent[%s]' % pid, 'node revoked by control plane; stopping', now + 0.2)
        journal('systemd[1]', 'shapebox-node.service: Main process exited, code=exited, status=77/n/a', now + 0.3)
        journal('systemd[1]', 'shapebox-node.service: Main process exited, code=exited, status=77/n/a', now + 0.31)
    elif mode == 'loop':
        st.update(ActiveState='activating', SubState='auto-restart', Result='exit-code', ExecMainCode='1', ExecMainStatus='1',
                  NRestarts='1', ExecMainExitTimestampMonotonic=str(int((now + 0.3) * 1e6)))
        journal('node-agent[%s]' % pid, 'node agent failed: control-plane request failed', now + 0.2)
        journal('systemd[1]', 'shapebox-node.service: Main process exited, code=exited, status=1/FAILURE', now + 0.3)
        journal('systemd[1]', 'shapebox-node.service: Scheduled restart job, restart counter is at 1.', now + 0.4)
    elif mode == 'heartbeat':
        st.update(ActiveState='active', SubState='running', MainPID=pid, ExecMainExitTimestampMonotonic='0')
        journal('node-agent[%s]' % pid, 'Heartbeat accepted', now + 0.2)
    save()
    sys.exit(beh.get('start_rc', 0))
sys.stderr.write('fake systemctl: unexpected %r\n' % a)
sys.exit(9)
'''

FAKE_JOURNALCTL = r'''#!PYTHON
import os, sys, time
fake = os.environ['FAKE']
with open(os.path.join(fake, 'calls.log'), 'a') as f:
    f.write('journalctl ' + ' '.join(sys.argv[1:]) + '\n')
if os.path.exists(os.path.join(fake, 'journal.fail')):
    sys.exit(1)
a = sys.argv[1:]
since = float(a[a.index('--since') + 1].lstrip('@'))
p = os.path.join(fake, 'journal.txt')
lines = open(p).read().splitlines() if os.path.exists(p) else []
for line in lines:
    at, ident, msg = line.split(' ', 2)
    at = float(at)
    if at >= since:
        print('%s%s.%06d+00:00 agents-cloud-m0-02 %s: %s' % (time.strftime('%Y-%m-%dT%H:%M:%S', time.gmtime(at)), '', int((at % 1) * 1e6), ident, msg))
'''

FAKE_CURL = r'''#!/bin/sh
echo "curl $*" >> "$FAKE/calls.log"
cat "$FAKE/health" 2>/dev/null || printf 200
'''

FAKE_LSBLK = r'''#!/bin/sh
echo "lsblk $*" >> "$FAKE/calls.log"
cat "$FAKE/lsblk.json"
'''

FAKE_SHAPEBOX_CLI = r'''#!PYTHON
import hashlib, json, os, sys
fake = os.environ['FAKE']
root = os.environ['FAKE_ROOT']
beh = json.load(open(os.path.join(fake, 'behaviour.json')))
with open(os.path.join(fake, 'calls.log'), 'a') as f:
    f.write('shapebox ' + ' '.join(sys.argv[1:]) + '\n')
a = sys.argv[1:]
if a[:2] == ['node', 'service-apply']:
    plan = json.load(open(a[a.index('--plan') + 1]))
    done = json.load(open(os.path.join(root, 'var/lib/agents-cloud/service-install/complete.json')))
    if beh.get('apply_damage'):
        open(os.path.join(root, 'var/lib/agents-cloud/service-install/complete.json'), 'a').write(' ')
    if beh.get('apply_accepts') or plan['plan_sha256'] == done['plan_sha256']:
        if beh.get('control_fails') and plan['plan_sha256'] == done['plan_sha256']:
            sys.stderr.write('host observation changed\n'); sys.exit(1)
        print(json.dumps({'status': 'SplitServicesRunning', 'plan_sha256': plan['plan_sha256'], 'journal_path': '/x',
                          'node': {}, 'helper': {}, 'replayed': not beh.get('control_not_replayed')}, indent=2).replace(
                          plan['plan_sha256'], '0' * 64 if beh.get('control_other_digest') else plan['plan_sha256']))
        sys.exit(0)
    sys.stderr.write(beh.get('apply_error', 'split service installation requires explicit recovery') + '\n')
    sys.exit(1)
if a[:3] == ['node', 'install', '--preflight']:
    cfg = json.load(open(a[a.index('--config') + 1]))
    if beh.get('preflight_mounts'):
        open(os.path.join(root, 'proc/self/mountinfo'), 'a').write('99 1 7:9 / %s rw - xfs /dev/loop9 rw\n' % cfg['data_dir'])
    if beh.get('preflight_moves_mount'):
        with open(os.path.join(root, 'proc/self/mountinfo'), 'r+b') as f:
            table = f.read()
            f.seek(0)
            f.write(table.replace(b' /other ', b' ' + os.fsencode(cfg['data_dir']) + b' '))
            f.truncate()
    if beh.get('preflight_rewrite'):
        with open(os.path.join(root, 'proc/self/mountinfo'), 'r+b') as f:
            table = f.read()
            f.seek(0)
            f.write(table.replace(b'22 1 252:1 / / rw', beh['preflight_rewrite'].encode()))
            f.truncate()
    if beh.get('preflight_replace'):
        path = a[a.index('--config') + 1]
        target = cfg['data_dir']
        parent = os.path.dirname(path)
        key = beh['preflight_replace']
        old = {'parent': parent, 'target': target, 'config': path}[key]
        os.rename(old, old + '.old')
        if key == 'parent':
            os.mkdir(parent, 0o700)
        if key != 'config':
            os.mkdir(target, 0o700)
        if key != 'target':
            open(path, 'w').write('replacement')
    if beh.get('preflight_truncates_mountinfo'):
        open(os.path.join(root, 'proc/self/mountinfo'), 'w').close()
    if beh.get('preflight_writes'):
        open(os.path.join(cfg['data_dir'], 'x'), 'w').write('x')
    findings = [{'code': 'storage.filesystem', 'status': 'Blocked', 'detail': 'Existing writable XFS filesystem required; no format or mount attempted'}]
    if beh.get('preflight_other'):
        findings = [{'code': 'clock', 'status': 'Blocked', 'detail': 'x'}]
    print(json.dumps({'status': 'Blocked', 'filesystem': 'tmpfs', 'data_dir': cfg['data_dir'], 'findings': findings}, indent=2))
    if beh.get('preflight_passes'):
        sys.exit(0)
    sys.stderr.write('preflight has unmet prerequisites; inspect findings\n')
    sys.exit(1)
sys.exit(9)
'''


class Fixture:
    """A relocated root (etc, opt, sys, proc, var, run) and fake binaries."""

    def __init__(self, test, units=None):
        self.dir = Path(tempfile.mkdtemp(prefix='m1fp-'))
        self.node_uid = os.getuid()
        test.addCleanup(shutil.rmtree, str(self.dir), True)
        self.root, self.fake, self.bin = self.dir / 'root', self.dir / 'fake', self.dir / 'bin'
        for d in (self.root / 'run', self.fake, self.bin):
            d.mkdir(parents=True)
        write(self.root / 'etc/hostname', 'agents-cloud-m0-02\n')
        write(self.root / 'sys/class/dmi/id/product_uuid', LAB02_UUID.upper() + '\n')
        write(self.root / 'proc/sys/kernel/random/boot_id', BOOT + '\n')
        write(self.root / 'proc/self/mountinfo', '22 1 252:1 / / rw - ext4 /dev/vda1 rw\n'
                                                  '30 22 252:16 / /var/lib/agents-cloud rw - xfs /dev/vdb rw\n')
        self.data = self.root / 'var/lib/agents-cloud'
        plan = {'version': 1, 'created_at': '2026-12-01T10:00:00.123456789Z',
                'config': {'installer': {'data_dir': str(self.data), 'artifacts': []}}, 'plan_sha256': 'a' * 64}
        write(self.root / 'root/service-plan.json', json.dumps(plan, indent=2) + '\n', 0o600)
        write(self.root / 'etc/shapebox-input/preflight.json', json.dumps({'data_dir': str(self.data),
                                                                                 'min_memory_bytes': 1, 'min_disk_bytes': 1,
                                                                                 'artifacts': []}), 0o600)
        write(self.data / 'service-agent/identity.json', json.dumps({'node_id': NODE, 'private_key': SECRET}), 0o600)
        cg = self.root / 'sys/fs/cgroup/system.slice/shapebox-helper.service'
        (cg / 'persistent').mkdir(parents=True)
        (cg / 'smoke').mkdir(parents=True)
        write(cg / 'smoke/cgroup.procs', '')
        write(self.bin / 'id', '#!/bin/sh\necho "${FAKE_UID:-0}"\n', 0o755)
        for name, body in (('systemctl', FAKE_SYSTEMCTL), ('journalctl', FAKE_JOURNALCTL)):
            write(self.bin / name, body.replace('#!PYTHON', '#!' + PY), 0o755)
        write(self.root / 'etc/shapebox-input/server-ca.pem', 'fixture CA')
        write(self.bin / 'curl', FAKE_CURL, 0o755)
        write(self.bin / 'lsblk', FAKE_LSBLK, 0o755)
        disks = [dict(name=name, kname=name, type='disk', size=4096, fstype=None, uuid=None,
                      label=None, mountpoints=[None]) for name in ('vda', 'vdb')]
        write(self.fake / 'lsblk.json', json.dumps({'blockdevices': disks}) + '\n')
        write(self.root / 'opt/shapebox/bin/shapebox', FAKE_SHAPEBOX_CLI.replace('#!PYTHON', '#!' + PY), 0o755)
        base = {'LoadState': 'loaded', 'ActiveState': 'active', 'SubState': 'running', 'Result': 'success', 'NRestarts': '0'}
        self.units = units or {
            'shapebox-control-plane.service': dict(base, MainPID='100', ExecMainPID='100', InvocationID='c' * 32),
            'shapebox-node.service': dict(base, MainPID='200', ExecMainPID='200', InvocationID='d' * 32),
            'shapebox-helper.service': dict(base, MainPID='300', ExecMainPID='300', InvocationID='e' * 32),
            'shapebox-network.service': dict(base, SubState='exited', MainPID='0', InvocationID='f' * 32)}
        self.save_units()
        self.behave({})
        write(self.fake / 'journal.txt', '')
        self.env = {'PATH': '%s:/usr/bin:/bin:/usr/sbin:/sbin' % self.bin, 'HOME': str(self.dir), 'LC_ALL': 'C',
                    'FAKE': str(self.fake), 'FAKE_ROOT': str(self.root)}

    def save_units(self, units=None):
        if units is not None:
            self.units = units
        tmp = self.fake / 'units.json.tmp'
        tmp.write_text(json.dumps(self.units))
        os.rename(str(tmp), str(self.fake / 'units.json'))

    def load_units(self):
        return json.loads((self.fake / 'units.json').read_text())

    def behave(self, b):
        write(self.fake / 'behaviour.json', json.dumps(b))

    def vmm(self, pid=4242, leaf='9' * 32, cls='persistent'):
        write(self.root / ('proc/%d/comm' % pid), 'firecracker\n')
        write(self.root / ('proc/%d/stat' % pid), '%d (firecracker) S 1 1 1 0 -1 0 0 0 0 0 0 0 0 0 20 0 1 0 777 0 0\n' % pid)
        write(self.root / ('proc/%d/cgroup' % pid), '0::/system.slice/shapebox-helper.service/%s\n' % (cls + '/' + leaf if cls == 'persistent' else cls))
        if cls != 'persistent':
            return
        (self.root / 'sys/fs/cgroup/system.slice/shapebox-helper.service/persistent' / leaf).mkdir(parents=True, exist_ok=True)

    def compose(self, name, values):
        t = PATH_RE.sub(lambda m: str(self.root) + m.group(0), text(name))
        t = t.replace("PROC = '/proc'", 'PROC = %r' % str(self.root / 'proc'))
        # The marker owner: 61002 on lab02, the test user here (a test cannot chown).
        t = t.replace('NODE_UID = 61002', 'NODE_UID = %d' % self.node_uid)
        # Shorter observation windows (PayloadText checks the real ones).
        for real, short in FAST:
            if real in t:
                t = t.replace(real, short)
        return ''.join('%s=%s\n' % (k, shlex.quote(v)) for k, v in values.items()) + t

    def run(self, name, values, extra_env=None, timeout=120):
        env = dict(self.env, **(extra_env or {}))
        return subprocess.run([BASH, '-c', self.compose(name, values)], capture_output=True, text=True, timeout=timeout, env=env)

    def calls(self):
        p = self.fake / 'calls.log'
        return p.read_text().splitlines() if p.exists() else []

    def state(self, *parts):
        return self.root.joinpath('run/agents-cloud-lab/m1f', *parts)


def plain(name, values):
    """The payload unrelocated, as root is not: only the prepended-value checks can pass."""
    header = ''.join('%s=%s\n' % (k, shlex.quote(v)) for k, v in values.items())
    e = {'PATH': '/usr/bin:/bin:/usr/sbin:/sbin', 'HOME': tempfile.gettempdir(), 'LC_ALL': 'C'}
    return subprocess.run([BASH, '-c', header + text(name)], capture_output=True, text=True, timeout=30, env=e)


def doc(result):
    lines = [x for x in result.stdout.splitlines() if x.startswith('{')]
    if len(lines) != 1:
        raise AssertionError('expected one JSON line, got stdout=%r stderr=%r' % (result.stdout[-2000:], result.stderr[-2000:]))
    return json.loads(lines[0])


# ---------------------------------------------------------------- text ---------
class PayloadText(unittest.TestCase):
    NAMES = ('m1f-restart.sh', 'm1f-revoked.sh', 'm1f-installer-negative.sh')

    def test_each_checks_host_and_boot_before_python(self):
        for name in self.NAMES:
            t = text(name)
            py = t.index("python3 -I - ")
            for needle in ('refuse() {', "[ \"$(id -u)\" = 0 ]", 'agents-cloud-m0-02', LAB02_UUID, '/proc/sys/kernel/random/boot_id'):
                self.assertIn(needle, t[:py], (name, needle))
            self.assertEqual(t.count('set -u\n'), 1, name)

    def test_real_observation_windows(self):
        self.assertEqual(python_body('m1f-restart.sh').count(FAST[0][0]), 1)
        for name in ('m1f-revoked.sh',):
            for real, _ in FAST[1:]:
                self.assertEqual(python_body(name).count(real), 1, real)
        self.assertIn('MAX_RUN_MS = 10000\n', python_body('m1f-revoked.sh'))
        self.assertIn("EXIT_STATUS = '77'\n", python_body('m1f-revoked.sh'))
        self.assertIn('NODE_UID = 61002\n', python_body('m1f-revoked.sh'))

    def test_only_the_named_mutations(self):
        r = text('m1f-restart.sh')
        self.assertEqual(re.findall(r"\['systemctl', '([a-z-]+)'", python_body('m1f-restart.sh')), ['show', 'restart'])
        self.assertNotIn('daemon-reload', r)
        v = python_body('m1f-revoked.sh')
        self.assertEqual(re.findall(r"\['systemctl', '([a-z-]+)'", v), ['show', 'start'])
        self.assertNotIn('node-revoke', v)
        n = python_body('m1f-installer-negative.sh')
        self.assertEqual(re.findall(r"\['systemctl', '([a-z-]+)'", n), ['show'])
        self.assertEqual(sorted(set(re.findall(r"shapebox\(\['node', '([a-z-]+)'", n))), ['install', 'service-apply'])
        for word in ('mkfs', 'mount ', 'wipefs', 'parted', 'sgdisk', 'umount'):
            self.assertNotIn(word, n)

    def test_marker_read_keeps_only_owner_mode_and_node_id(self):
        v = python_body('m1f-revoked.sh')
        body = v[v.index('def marker(d):'):v.index('def marker_ok')]
        self.assertIn("got.get('node_id')", body)
        self.assertEqual(re.findall(r"got\.get\('([a-z_]+)'", body), ['node_id'])
        self.assertNotIn('certificate_sha256', body)


class Refusals(unittest.TestCase):
    def test_restart_values(self):
        good = {'BOOT_ID': BOOT, 'RUN': RUN, 'SIDE': 'cp', 'NODE': NODE, 'LAB_CONFIRM': '--lab-confirm=restart:cp:%s:%s' % (NODE, RUN)}
        for key, bad in (('BOOT_ID', BOOT.upper()), ('RUN', 'm1f-2026120-a'), ('RUN', 'lw7-20261202-a'), ('SIDE', 'network'),
                         ('NODE', NODE[:-1]), ('LAB_CONFIRM', '--lab-confirm=restart:node:%s:%s' % (NODE, RUN)),
                         ('LAB_CONFIRM', '--lab-confirm=restart:cp:%s:%s' % (OTHER, RUN))):
            v = dict(good, **{key: bad})
            r = plain('m1f-restart.sh', v)
            self.assertEqual(r.returncode, 2, (key, bad, r.stdout))
            self.assertTrue(r.stdout.startswith('refused: %s' % key), (key, r.stdout))
        v = dict(good)
        del v['LAB_CONFIRM']
        self.assertEqual(plain('m1f-restart.sh', v).returncode, 2)
        r = plain('m1f-restart.sh', good)
        self.assertEqual((r.returncode, r.stdout.strip()) if os.getuid() != 0 else (2, 'refused: run as root'),
                         (2, 'refused: run as root'))

    def test_revoked_values(self):
        watch = {'BOOT_ID': BOOT, 'RUN': RUN, 'NODE': NODE, 'MODE': 'watch', 'WAIT_S': '300'}
        start = {'BOOT_ID': BOOT, 'RUN': RUN, 'NODE': NODE, 'MODE': 'start', 'LAB_CONFIRM': '--lab-confirm=start-revoked:%s:%s' % (NODE, RUN)}
        for v in (dict(watch, WAIT_S='59'), dict(watch, WAIT_S='901'), dict(watch, WAIT_S='3x'), dict(watch, MODE='stop'),
                  dict(watch, LAB_CONFIRM=start['LAB_CONFIRM']), dict(start, LAB_CONFIRM='--lab-confirm=start-revoked:%s:%s' % (OTHER, RUN)),
                  dict(start, WAIT_S='300'), {k: x for k, x in start.items() if k != 'LAB_CONFIRM'}, dict(watch, NODE='x' * 32)):
            r = plain('m1f-revoked.sh', v)
            self.assertEqual(r.returncode, 2, (v, r.stdout))
            self.assertNotIn('run as root', r.stdout, v)
        for v in (watch, dict(watch, WAIT_S='60'), dict(watch, WAIT_S='900'), start):
            r = plain('m1f-revoked.sh', v)
            if os.getuid() != 0:
                self.assertEqual(r.stdout.strip(), 'refused: run as root', v)

    def test_negative_values(self):
        good = {'BOOT_ID': BOOT, 'RUN': RUN, 'CASE': 'apply-digest', 'SHAPEBOX_CLI_SHA': 'a' * 64, 'PLAN_SHA': 'b' * 64,
                'LAB_CONFIRM': '--lab-confirm=apply-digest:%s' % RUN}
        for key, bad in (('CASE', 'apply'), ('SHAPEBOX_CLI_SHA', 'A' * 64), ('PLAN_SHA', 'b' * 63),
                         ('LAB_CONFIRM', '--lab-confirm=preflight-unmounted:%s' % RUN), ('RUN', RUN + '!')):
            r = plain('m1f-installer-negative.sh', dict(good, **{key: bad}))
            self.assertEqual(r.returncode, 2, (key, r.stdout))
            self.assertNotIn('run as root', r.stdout)

    def test_wrong_confirmation_on_lab02_changes_nothing(self):
        f = Fixture(self)
        f.vmm()
        for name, v in (('m1f-restart.sh', {'BOOT_ID': BOOT, 'RUN': RUN, 'SIDE': 'cp', 'NODE': NODE,
                                            'LAB_CONFIRM': '--lab-confirm=restart:node:%s:%s' % (NODE, RUN)}),
                        ('m1f-revoked.sh', {'BOOT_ID': BOOT, 'RUN': RUN, 'NODE': NODE, 'MODE': 'start',
                                            'LAB_CONFIRM': '--lab-confirm=start-revoked:%s:%s' % (NODE, RUN + 'x')}),
                        ('m1f-installer-negative.sh', {'BOOT_ID': BOOT, 'RUN': RUN, 'CASE': 'apply-digest', 'SHAPEBOX_CLI_SHA': 'a' * 64,
                                                       'PLAN_SHA': 'b' * 64, 'LAB_CONFIRM': '--lab-confirm=apply-digest:x'})):
            r = f.run(name, v)
            self.assertEqual(r.returncode, 2, name)
            self.assertTrue(r.stdout.startswith('refused: LAB_CONFIRM must be exactly'), (name, r.stdout))
        self.assertEqual(f.calls(), [])
        self.assertFalse(f.state().exists())

    def test_wrong_host_uuid_boot_and_user(self):
        f = Fixture(self)
        v = {'BOOT_ID': BOOT, 'RUN': RUN, 'SIDE': 'cp', 'NODE': NODE, 'LAB_CONFIRM': '--lab-confirm=restart:cp:%s:%s' % (NODE, RUN)}
        r = f.run('m1f-restart.sh', v, {'FAKE_UID': '1000'})
        self.assertEqual(r.stdout.strip(), 'refused: run as root')
        write(f.root / 'proc/sys/kernel/random/boot_id', '0' * 8 + BOOT[8:] + '\n')
        self.assertIn('BOOT_ID', f.run('m1f-restart.sh', v).stdout)
        write(f.root / 'sys/class/dmi/id/product_uuid', 'x\n')
        self.assertIn('SMBIOS', f.run('m1f-restart.sh', v).stdout)
        write(f.root / 'etc/hostname', 'agents-cloud-m0-01\n')
        self.assertIn('hostname', f.run('m1f-restart.sh', v).stdout)
        self.assertEqual([c for c in f.calls() if not c.startswith('journalctl')], [])


# ---------------------------------------------------------------- R2 -----------
class Restart(unittest.TestCase):
    def values(self, side, node=NODE, run=RUN):
        return {'BOOT_ID': BOOT, 'RUN': run, 'SIDE': side, 'NODE': node, 'LAB_CONFIRM': '--lab-confirm=restart:%s:%s:%s' % (side, node, run)}

    def live(self):
        f = Fixture(self)
        f.vmm()
        return f

    def test_cp_then_node_pass_once_each(self):
        f = self.live()
        before = f.load_units()
        r = f.run('m1f-restart.sh', self.values('cp'))
        d = doc(r)
        self.assertEqual((r.returncode, d['verdict']), (0, 'pass'), d)
        self.assertTrue(all(d['checks'].values()))
        self.assertRegex(d['restart_at'], r'^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ$')
        self.assertEqual(d['vmm_before'], d['vmm_after'])
        after = f.load_units()
        self.assertNotEqual(after['shapebox-control-plane.service']['MainPID'], before['shapebox-control-plane.service']['MainPID'])
        self.assertEqual(after['shapebox-node.service'], before['shapebox-node.service'])
        self.assertEqual([c for c in f.calls() if c.startswith('systemctl restart')], ['systemctl restart shapebox-control-plane.service'])
        self.assertTrue(f.state(RUN, 'restart-cp.json').exists())
        self.assertEqual(json.loads(f.state(RUN, 'restart-cp.result.json').read_text())['verdict'], 'pass')
        self.assertEqual(oct(f.state(RUN).stat().st_mode & 0o777), '0o700')
        r = f.run('m1f-restart.sh', self.values('cp'))
        self.assertEqual(r.returncode, 2)
        self.assertIn('already recorded', doc(r)['refused'])
        r = f.run('m1f-restart.sh', self.values('node'))
        d = doc(r)
        self.assertEqual((r.returncode, d['verdict']), (0, 'pass'), d)
        self.assertEqual([c for c in f.calls() if c.startswith('systemctl restart')][-1], 'systemctl restart shapebox-node.service')
        self.assertEqual(f.load_units()['shapebox-helper.service'], before['shapebox-helper.service'])
        self.assertNotIn(SECRET, r.stdout)

    def test_a_smoke_vmm_is_not_a_machine(self):
        f = Fixture(self)
        f.vmm(pid=77, cls='smoke')
        r = f.run('m1f-restart.sh', self.values('cp'))
        self.assertIn('no live machine', doc(r)['refused'])
        (f.root / 'sys/fs/cgroup/system.slice/shapebox-helper.service/persistent' / ('9' * 32)).mkdir()
        r = f.run('m1f-restart.sh', self.values('cp'))
        self.assertIn('no live machine', doc(r)['refused'])
        self.assertFalse(any(c.startswith('systemctl restart') for c in f.calls()))
        f = self.live()
        f.behave({'smoke_vmm': True})
        d = doc(f.run('m1f-restart.sh', self.values('cp')))
        self.assertEqual(d['verdict'], 'pass', d)
        self.assertEqual(len(d['vmm_after']), 2)
        f = Fixture(self)
        f.behave({'smoke_vmm': True})
        d = doc(f.run('m1f-restart.sh', self.values('helper')))
        self.assertEqual(d['verdict'], 'pass', d)

    def test_helper_needs_the_agent_restarted_too(self):
        f = Fixture(self)
        f.behave({'helper_only': True})
        d = doc(f.run('m1f-restart.sh', self.values('helper')))
        self.assertEqual(d['verdict'], 'fail', d)
        self.assertFalse(d['checks']['restarted_running_new_pid'])
        self.assertFalse(d['checks']['observed'])
        self.assertEqual(d['restarted_main_pid_new'], {'shapebox-helper.service': True, 'shapebox-node.service': False})

    def test_helper_fails_with_a_machine_after(self):
        f = Fixture(self)
        orig = (f.bin / 'systemctl').read_text()
        write(f.bin / 'systemctl', orig.replace("    if beh.get('smoke_vmm'):", "    if a[1] == 'shapebox-helper.service':\n"
              "        os.makedirs(os.path.join(os.environ['FAKE_ROOT'], 'sys/fs/cgroup/system.slice/shapebox-helper.service/persistent/' + '1' * 32))\n"
              "    if beh.get('smoke_vmm'):"), 0o755)
        d = doc(f.run('m1f-restart.sh', self.values('helper')))
        self.assertEqual(d['verdict'], 'fail')
        self.assertFalse(d['checks']['no_machine_after'])

    def test_a_lost_machine_vmm_fails_while_another_remains(self):
        f = self.live()
        f.vmm(pid=4343, leaf='8' * 32)
        f.behave({'kill_vmm': True})  # 4242 ends; 4343 still runs
        r = f.run('m1f-restart.sh', self.values('cp'), timeout=180)
        d = doc(r)
        self.assertEqual((r.returncode, d['verdict']), (1, 'fail'), d)
        self.assertFalse(d['checks']['vmm_kept'], d['checks'])

    def test_node_needs_a_cp_record_that_passed(self):
        for verdict in ('observer-error', 'refused', 'fail'):
            f = self.live()
            f.state(RUN).mkdir(parents=True, mode=0o700)
            write(f.state(RUN, 'restart-cp.result.json'), json.dumps({'verdict': verdict, 'node': NODE}), 0o600)
            r = f.run('m1f-restart.sh', self.values('node'))
            self.assertEqual(r.returncode, 2, verdict)
            self.assertIn('cp comes first', doc(r)['refused'])
            self.assertFalse(any(c.startswith('systemctl restart') for c in f.calls()), verdict)

    def test_node_needs_a_passing_cp_record(self):
        f = self.live()
        r = f.run('m1f-restart.sh', self.values('node'))
        self.assertEqual(r.returncode, 2)
        self.assertIn('cp comes first', doc(r)['refused'])
        self.assertFalse(any(c.startswith('systemctl restart') for c in f.calls()))
        f.behave({'heartbeat': False})
        self.assertEqual(f.run('m1f-restart.sh', self.values('cp')).returncode, 1)
        f.behave({})
        r = f.run('m1f-restart.sh', self.values('node'))
        self.assertIn('cp comes first', doc(r)['refused'])

    def test_cp_and_node_refuse_without_a_live_machine(self):
        f = Fixture(self)
        for side in ('cp',):
            r = f.run('m1f-restart.sh', self.values(side))
            self.assertEqual(r.returncode, 2)
            self.assertIn('no live machine', doc(r)['refused'])
        f.vmm()
        shutil.rmtree(str(f.root / 'sys/fs/cgroup/system.slice/shapebox-helper.service/persistent' / ('9' * 32)))
        self.assertIn('no live machine', doc(f.run('m1f-restart.sh', self.values('cp')))['refused'])
        self.assertFalse(any(c.startswith('systemctl restart') for c in f.calls()))

    def test_helper_refused_with_any_vmm_leaf_or_smoke(self):
        cg = 'sys/fs/cgroup/system.slice/shapebox-helper.service'
        for setup in ('vmm', 'leaf', 'smoke', 'smoke-leaf', 'smoke-leaf-proc'):
            f = Fixture(self)
            if setup == 'vmm':
                write(f.root / 'proc/77/comm', 'jailer\n')
                write(f.root / 'proc/77/stat', '77 (jailer) S 1 1 1 0 -1 0 0 0 0 0 0 0 0 0 20 0 1 0 5 0 0\n')
            elif setup == 'leaf':
                (f.root / cg / 'persistent' / ('1' * 32)).mkdir()
            elif setup == 'smoke':
                write(f.root / cg / 'smoke/cgroup.procs', '555\n')
            elif setup == 'smoke-leaf':
                (f.root / cg / 'smoke' / ('2' * 32)).mkdir()  # a leaf left without a process
            else:
                write(f.root / cg / 'smoke' / ('2' * 32) / 'cgroup.procs', '556\n')
            r = f.run('m1f-restart.sh', self.values('helper'))
            self.assertEqual(r.returncode, 2, setup)
            self.assertIn('D6', doc(r)['refused'])
            self.assertFalse(any(c.startswith('systemctl restart') for c in f.calls()), setup)

    def test_helper_pass_restarts_helper_and_agent(self):
        f = Fixture(self)
        before = f.load_units()
        r = f.run('m1f-restart.sh', self.values('helper'))
        d = doc(r)
        self.assertEqual((r.returncode, d['verdict']), (0, 'pass'), d)
        after = f.load_units()
        for u in ('shapebox-helper.service', 'shapebox-node.service'):
            self.assertNotEqual(after[u]['MainPID'], before[u]['MainPID'])
        self.assertEqual(after['shapebox-control-plane.service'], before['shapebox-control-plane.service'])
        self.assertTrue(d['checks']['no_machine_after'])

    def test_failures(self):
        cases = (({'heartbeat': False}, 'cp', 'observed'), ({'agent_failed': True}, 'cp', 'no_failure_lines'),
                 ({'kill_vmm': True}, 'cp', 'vmm_kept'), ({'change_identity': True}, 'cp', 'identity_unchanged'),
                 ({'restart_rc': 1}, 'cp', 'restart_rc_0'), ({'bump_other': 'shapebox-node.service'}, 'cp', 'others_kept'))
        for beh, side, check in cases:
            f = self.live()
            f.behave(beh)
            if beh.get('heartbeat') is False:
                # shorten the wait: the payload waits up to 60 s for cp
                pass
            r = f.run('m1f-restart.sh', self.values(side), timeout=180)
            d = doc(r)
            self.assertEqual((r.returncode, d['verdict']), (1, 'fail'), (beh, d))
            self.assertFalse(d['checks'][check], (beh, d['checks']))

    def test_node_failures(self):
        for beh, check in (({'heartbeat_other_pid': True}, 'node_heartbeat_after_of_current_pid'), ({'nrestarts': True}, 'nrestarts_0')):
            f = self.live()
            self.assertEqual(f.run('m1f-restart.sh', self.values('cp')).returncode, 0)
            f.behave(beh)
            r = f.run('m1f-restart.sh', self.values('node'), timeout=200)
            d = doc(r)
            self.assertEqual(d['verdict'], 'fail', (beh, d))
            self.assertFalse(d['checks'][check], (beh, d['checks']))

    def test_missing_server_ca_stops_before_restart(self):
        f = self.live()
        (f.root / 'etc/shapebox-input/server-ca.pem').unlink()
        r = f.run('m1f-restart.sh', self.values('cp'))
        self.assertEqual(r.returncode, 2)
        self.assertIn('missing server CA', doc(r)['refused'])
        self.assertFalse(any(c.startswith('systemctl restart') for c in f.calls()))
        self.assertFalse(f.state(RUN, 'restart-cp.json').exists())

    def test_failed_curl_with_200_does_not_pass(self):
        f = self.live()
        write(f.bin / 'curl', FAKE_CURL + 'exit 18\n', 0o755)
        r = f.run('m1f-restart.sh', self.values('cp'))
        self.assertEqual(r.returncode, 1)
        self.assertFalse(doc(r)['checks']['health_200'])

    def test_unhealthy_cp_fails(self):
        f = self.live()
        write(f.fake / 'health', '503')
        r = f.run('m1f-restart.sh', self.values('cp'), timeout=180)
        d = doc(r)
        self.assertEqual(d['verdict'], 'fail')
        self.assertFalse(d['checks']['health_200'])
        self.assertFalse(d['checks']['observed'])

    def test_refusals_on_host_state(self):
        f = self.live()
        r = f.run('m1f-restart.sh', self.values('cp', node=OTHER))
        self.assertIn('identity does not name NODE', doc(r)['refused'])
        units = f.load_units()
        units['shapebox-node.service']['ActiveState'] = 'failed'
        f.save_units(units)
        r = f.run('m1f-restart.sh', self.values('cp'))
        self.assertIn('shapebox-node.service is not loaded', doc(r)['refused'])
        (f.root / 'root/service-plan.json').unlink()
        self.assertIn('service plan', doc(f.run('m1f-restart.sh', self.values('cp')))['refused'])
        write(f.root / 'root/service-plan.json', json.dumps({'config': {'installer': {'data_dir': '/var/lib/../etc'}}}), 0o600)
        self.assertIn('clean absolute', doc(f.run('m1f-restart.sh', self.values('cp')))['refused'])
        self.assertFalse(any(c.startswith('systemctl restart') for c in f.calls()))

    def test_receipt_directory_must_be_private(self):
        f = self.live()
        f.state(RUN).mkdir(parents=True)
        os.chmod(str(f.state(RUN)), 0o755)
        r = f.run('m1f-restart.sh', self.values('cp'))
        self.assertIn('not a private directory', doc(r)['refused'])
        self.assertFalse(any(c.startswith('systemctl restart') for c in f.calls()))


# ---------------------------------------------------------------- R4 -----------
REVOKED_NODE = {'LoadState': 'loaded', 'ActiveState': 'active', 'SubState': 'running', 'Result': 'success', 'MainPID': '200',
                'ExecMainPID': '200', 'ExecMainCode': '0', 'ExecMainStatus': '0', 'NRestarts': '0', 'InvocationID': 'd' * 32,
                'ExecMainStartTimestampMonotonic': '1000', 'ExecMainExitTimestampMonotonic': '0'}


class Revoked(unittest.TestCase):
    def fixture(self, marker=True, uid=None, mode=0o600, node=NODE):
        f = Fixture(self)
        units = f.load_units()
        units['shapebox-node.service'] = dict(REVOKED_NODE)
        f.save_units(units)
        if marker:
            write(f.data / 'service-agent/revoked.json', json.dumps({'version': 1, 'node_id': node, 'certificate_sha256': SECRET,
                                                                     'path': '/v1/x', 'observed_at': '2026-12-02T10:00:00Z'}), mode)
        self.uid = os.getuid()
        return f

    def watch(self, f, wait='60'):
        return f.run('m1f-revoked.sh', {'BOOT_ID': BOOT, 'RUN': RUN, 'NODE': NODE, 'MODE': 'watch', 'WAIT_S': wait}, timeout=200)

    def start(self, f, node=NODE):
        return f.run('m1f-revoked.sh', {'BOOT_ID': BOOT, 'RUN': RUN, 'NODE': node, 'MODE': 'start',
                                        'LAB_CONFIRM': '--lab-confirm=start-revoked:%s:%s' % (node, RUN)}, timeout=200)

    def stop_after_first_sample(self, f, final, lines=(), *, collect=False, restart=False):
        steps = [{'update': final, 'lines': lines}]
        if collect:
            steps.append({'replace': {'LoadState': 'not-found', 'ActiveState': 'inactive', 'SubState': 'dead'}})
        if restart:
            # Leave one clean observation in settle before the later restart.
            steps.append({'update': {}})
            steps.append({'update': {'ActiveState': 'active', 'SubState': 'running', 'MainPID': '900', 'ExecMainPID': '900'}})
        f.behave({'watch_steps': steps})

    CLEAN = {'ActiveState': 'inactive', 'SubState': 'dead', 'Result': 'success', 'MainPID': '0', 'ExecMainCode': '1',
             'ExecMainStatus': '77', 'ExecMainExitTimestampMonotonic': '5000'}
    LINES = (('node-agent[200]', 'node revoked by control plane; stopping'),
             ('systemd[1]', 'shapebox-node.service: Main process exited, code=exited, status=77/n/a'),
             ('systemd[1]', 'shapebox-node.service: Deactivated successfully.'))

    def test_watch_catches_the_exit_before_collection(self):
        f = self.fixture()
        self.stop_after_first_sample(f, self.CLEAN, self.LINES, collect=True)
        r = self.watch(f)
        d = doc(r)
        self.assertEqual(d['initial'], 'running')
        self.assertEqual(d['after_sample']['LoadState'], 'not-found')
        self.assertEqual({k: d['exit_sample'][k] for k in ('ExecMainCode', 'ExecMainStatus', 'Result', 'NRestarts', 'ActiveState')},
                         {'ExecMainCode': '1', 'ExecMainStatus': '77', 'Result': 'success', 'NRestarts': '0', 'ActiveState': 'inactive'})
        checks = d['checks']
        self.assertTrue(checks['exit_sample'] and checks['no_restart'] and checks['revocation_line'] and checks['no_failure_lines'], checks)
        self.assertEqual(d['marker']['node_id'], NODE)
        self.assertEqual(d['marker']['mode'], '0600')
        self.assertNotIn(SECRET, r.stdout)
        self.assertNotIn('certificate', r.stdout)
        self.assertTrue(checks['marker'])
        self.assertEqual((r.returncode, d['verdict']), (0, 'pass'))
        self.assertFalse(any(c.startswith(('systemctl start', 'systemctl restart', 'systemctl stop')) for c in f.calls()))

    def test_watch_marker_check(self):
        for mode, node, ok in ((0o600, NODE, True), (0o644, NODE, False), (0o600, OTHER, False)):
            f = self.fixture(mode=mode, node=node)
            self.stop_after_first_sample(f, self.CLEAN, self.LINES)
            d = doc(self.watch(f))
            m = d['marker']
            self.assertEqual(m.get('names_node'), node == NODE)
            self.assertEqual(m['mode'] == '0600', mode == 0o600)
            self.assertEqual(d['checks']['marker'], ok)
            self.assertEqual(d['verdict'], 'pass' if ok else 'fail')
        f = self.fixture()
        f.node_uid = os.getuid() + 1
        self.stop_after_first_sample(f, self.CLEAN, self.LINES)
        d = doc(self.watch(f))
        self.assertFalse(d['checks']['marker'])
        f = self.fixture(marker=False)
        self.stop_after_first_sample(f, self.CLEAN, self.LINES)
        d = doc(self.watch(f))
        self.assertEqual(d['marker'], {'exists': False})
        self.assertFalse(d['checks']['marker'])
        self.assertEqual(d['verdict'], 'fail')

    LOOP = {'ActiveState': 'activating', 'SubState': 'auto-restart', 'Result': 'exit-code', 'MainPID': '0', 'ExecMainCode': '1',
            'ExecMainStatus': '1', 'ExecMainExitTimestampMonotonic': '5000', 'NRestarts': '1'}

    def test_watch_already_in_restart_loop_fails(self):
        f = self.fixture()
        units = f.load_units()
        units['shapebox-node.service'].update(self.LOOP)
        f.save_units(units)
        r = self.watch(f)
        d = doc(r)
        self.assertEqual((r.returncode, d['verdict']), (1, 'fail'))
        self.assertEqual((d['initial'], d['show']), ('already_stopped', 'retained'))
        self.assertEqual(d['exit_sample']['ExecMainPID'], '200')
        self.assertFalse(d['checks']['exit_sample'])
        self.assertTrue(d['settle']['restarted'])

    def test_watch_restart_loop_fails(self):
        f = self.fixture()
        lines = (('node-agent[200]', 'node agent failed: control-plane request failed'),
                 ('systemd[1]', 'shapebox-node.service: Scheduled restart job, restart counter is at 1.'))
        self.stop_after_first_sample(f, self.LOOP, lines)
        d = doc(self.watch(f))
        self.assertEqual(d['initial_sample']['MainPID'], '200')
        self.assertEqual(d['verdict'], 'fail', d)
        self.assertFalse(d['checks']['exit_sample'])
        self.assertFalse(d['checks']['no_failure_lines'])
        self.assertTrue(d['settle']['restarted'])

    def test_watch_exit_sample_fields(self):
        for bad in ({'ExecMainStatus': '1', 'Result': 'exit-code'}, {'Result': 'exit-code'}, {'NRestarts': '1'},
                    {'ExecMainCode': '2', 'ExecMainStatus': '9'}, {'ActiveState': 'failed', 'SubState': 'failed'},
                    {'ExecMainStatus': '0'}, {'ExecMainCode': '2'}):
            f = self.fixture()
            self.stop_after_first_sample(f, dict(self.CLEAN, **bad), self.LINES)
            d = doc(self.watch(f))
            self.assertFalse(d['checks']['exit_sample'], bad)
            self.assertEqual(d['verdict'], 'fail', bad)

    def test_watch_restart_counter_or_start_limit_line_fails(self):
        for line in ('shapebox-node.service: Scheduled restart job, restart counter is at 1.',
                     'shapebox-node.service: Start request repeated too quickly.'):
            f = self.fixture()
            self.stop_after_first_sample(f, self.CLEAN, self.LINES + (('systemd[1]', line),))
            d = doc(self.watch(f))
            self.assertTrue(d['checks']['exit_sample'])
            self.assertFalse(d['checks']['no_failure_lines'], line)

    def test_watch_needs_the_revocation_line(self):
        f = self.fixture()
        self.stop_after_first_sample(f, self.CLEAN, self.LINES[1:])
        d = doc(self.watch(f))
        self.assertFalse(d['checks']['revocation_line'])
        self.assertTrue(d['checks']['exit_sample'])
        self.assertEqual(d['verdict'], 'fail')

    def test_watch_restart_after_exit_fails(self):
        f = self.fixture()
        self.stop_after_first_sample(f, self.CLEAN, self.LINES, restart=True)
        d = doc(self.watch(f))
        self.assertEqual([x['MainPID'] for x in d['settle']['changes']], ['0', '900'])
        self.assertTrue(d['settle']['restarted'])
        self.assertFalse(d['checks']['no_restart'])

    def test_watch_settle_requires_observations(self):
        f = self.fixture()
        f.behave({'watch_steps': [{'update': self.CLEAN, 'lines': self.LINES},
                                  {'replace': {}}]})
        d = doc(self.watch(f))
        self.assertTrue(d['checks']['exit_sample'])
        self.assertEqual(d['verdict'], 'fail')
        self.assertFalse(d['checks']['no_restart'])

    def test_settle_checks_final_sample_beyond_display_limit(self):
        # Use the payload functions with a synthetic clock. Twenty permitted
        # changes fill the report before the final systemctl observation.
        class Clock:
            now = 0

            def monotonic(self):
                return self.now

            def sleep(self, seconds):
                self.now += seconds

        states = [dict(REVOKED_NODE, **self.CLEAN, rc=0, ExecMainPID='200' if i % 2 else '0')
                  for i in range(20)]
        states.append(dict(REVOKED_NODE, rc=0, MainPID='900', ExecMainPID='900'))
        env = {'time': Clock(), 'POLL_S': 0.25, 'show': iter(states).__next__}
        body = python_body('m1f-revoked.sh')
        exec(body[body.index('def alive('):body.index('def sample_ok(')], env)
        result, after = env['settle']('200', 5)
        self.assertEqual(len(result['changes']), 20)
        self.assertEqual(after['MainPID'], '900')
        self.assertTrue(result['complete'])
        self.assertTrue(result['restarted'])

    def test_watch_not_observed(self):
        f = self.fixture()
        r = self.watch(f, wait='60')
        d = doc(r)
        self.assertEqual((r.returncode, d['verdict']), (1, 'not-observed'))
        self.assertIsNone(d['exit_sample'])

    def test_watch_already_stopped(self):
        f = self.fixture()
        u = f.load_units()
        u['shapebox-node.service'].update(self.CLEAN)
        f.save_units(u)
        d = doc(self.watch(f))
        self.assertEqual((d['initial'], d['show']), ('already_stopped', 'retained'))
        self.assertTrue(d['checks']['exit_sample'])
        u['shapebox-node.service'] = {'LoadState': 'not-found', 'ActiveState': 'inactive', 'SubState': 'dead'}
        f.save_units(u)
        f2 = self.fixture()
        f2.save_units(u)
        d = doc(self.watch(f2))
        self.assertEqual(d['show'], 'collected')
        self.assertFalse(d['checks']['exit_sample'])

    def test_watch_unreadable_journal(self):
        f = self.fixture()
        write(f.fake / 'journal.fail', '')
        self.stop_after_first_sample(f, self.CLEAN)
        d = doc(self.watch(f))
        self.assertEqual(d['journal'], 'rc_1')
        self.assertFalse(d['checks']['revocation_line'])

    def stopped(self, f):
        u = f.load_units()
        u['shapebox-node.service'].update(self.CLEAN)
        f.save_units(u)

    def test_start_once_exit_77(self):
        f = self.fixture()
        self.stopped(f)
        r = self.start(f)
        d = doc(r)
        checks = d['checks']
        for k in ('start_rc_0', 'exit_sample', 'immediate', 'no_restart', 'one_revocation_line', 'one_exit_77', 'no_other_lines'):
            self.assertTrue(checks[k], (k, d))
        self.assertTrue(checks['marker'])
        self.assertEqual((r.returncode, d['verdict']), (0, 'pass'))
        self.assertEqual([c for c in f.calls() if c.startswith('systemctl start')], ['systemctl start shapebox-node.service'])
        self.assertTrue(f.state(RUN, 'start-revoked.json').exists())
        self.assertNotIn(SECRET, r.stdout)
        r = self.start(f)
        self.assertEqual(r.returncode, 2)
        self.assertIn('already recorded', doc(r)['refused'])
        self.assertEqual(len([c for c in f.calls() if c.startswith('systemctl start')]), 1)

    def test_start_failures(self):
        for beh, check in (({'start': 'loop'}, 'exit_sample'), ({'start': 'exit77', 'run_s': 12}, 'immediate'),
                           ({'start_rc': 1}, 'start_rc_0')):
            f = self.fixture()
            self.stopped(f)
            f.behave(beh)
            d = doc(self.start(f))
            self.assertEqual(d['verdict'], 'fail', beh)
            self.assertFalse(d['checks'][check], (beh, d['checks']))
        f = self.fixture()
        self.stopped(f)
        f.behave({'start': 'exit77', 'marker_mode': str((f.data / 'service-agent/revoked.json').relative_to(f.root))})
        d = doc(self.start(f))
        self.assertEqual(d['marker_before']['mode'], '0600')
        self.assertEqual(d['marker']['mode'], '0644')
        self.assertFalse(d['checks']['marker'])
        f = self.fixture()
        self.stopped(f)
        keep = f.root / 'keep-inode'
        os.link(str(f.data / 'service-agent/revoked.json'), str(keep))  # the old inode stays in use
        f.behave({'start': 'exit77', 'marker_rewrite': str((f.data / 'service-agent/revoked.json').relative_to(f.root))})
        d = doc(self.start(f))
        self.assertNotEqual(d['marker_before']['ino'], d['marker']['ino'])
        self.assertEqual(d['marker']['mode'], '0600')
        self.assertFalse(d['checks']['marker'])
        self.assertEqual(d['verdict'], 'fail')
        f = self.fixture()
        self.stopped(f)
        f.behave({'start': 'noisy'})
        d = doc(self.start(f))
        self.assertEqual(d['verdict'], 'fail')
        self.assertTrue(d['checks']['exit_sample'])
        self.assertFalse(d['checks']['one_exit_77'])
        self.assertFalse(d['checks']['no_other_lines'])
        f = self.fixture()
        self.stopped(f)
        f.behave({'start': 'heartbeat'})
        r = self.start(f)
        d = doc(r)
        self.assertEqual((r.returncode, d['verdict']), (1, 'not-observed'))

    def test_start_refusals(self):
        f = self.fixture()
        r = self.start(f)
        self.assertIn('not inactive or failed', doc(r)['refused'])
        f = self.fixture(marker=False)
        self.stopped(f)
        self.assertIn('no revocation marker', doc(self.start(f))['refused'])
        f = self.fixture(node=OTHER)
        self.stopped(f)
        self.assertIn('no revocation marker', doc(self.start(f))['refused'])
        f = self.fixture()
        self.stopped(f)
        u = f.load_units()
        u['shapebox-helper.service']['ActiveState'] = 'inactive'
        f.save_units(u)
        self.assertIn('helper unit is not active', doc(self.start(f))['refused'])
        self.assertFalse(any(c.startswith('systemctl start') for c in f.calls()))


# ---------------------------------------------------------------- R3 -----------
def load_digest_helpers():
    body = python_body('m1f-installer-negative.sh')
    section = body[body.index('# --- plan digest (begin)'):body.index('# --- plan digest (end)')]
    ns = {}
    exec(compile('import datetime, hashlib, json, re\n' + section, 'digest', 'exec'), ns)
    return ns


class Digest(unittest.TestCase):
    def test_go_compact_escapes(self):
        ns = load_digest_helpers()
        v = ns['go_load'](('{"b": "<a&b>", "a": [1, 2.50, true, null], "c": ' + json.dumps('\u2028\b\f\x01é"\\') + '}').encode())
        self.assertEqual(ns['go_compact'](v), '{"b":"\\u003ca\\u0026b\\u003e","a":[1,2.50,true,null],"c":"\\u2028\\b\\f\\u0001é\\"\\\\"}')
        with self.assertRaises(ValueError):
            ns['go_load'](b'{"a":NaN}')

    def test_digest_ignores_its_own_field_and_layout(self):
        ns = load_digest_helpers()
        plan = ns['go_load'](b'{"version": 1, "created_at": "2026-12-01T10:00:00Z", "plan_sha256": ""}')
        expected = hashlib.sha256(b'{"version":1,"created_at":"2026-12-01T10:00:00Z","plan_sha256":""}').hexdigest()
        self.assertEqual(ns['plan_digest'](plan), expected)
        self.assertEqual(ns['plan_digest'](dict(plan, plan_sha256='x' * 64)), expected)
        self.assertEqual(ns['plan_digest'](ns['go_load'](b'{\n    "version":   1,\n "created_at": "2026-12-01T10:00:00Z",\n "plan_sha256": "y"}')), expected)

    def test_one_second_later(self):
        f = load_digest_helpers()['one_second_later']
        self.assertEqual(f('2026-12-31T23:59:59.5Z'), '2027-01-01T00:00:00.5Z')
        self.assertEqual(f('2026-12-01T10:00:00Z'), '2026-12-01T10:00:01Z')
        self.assertEqual(f('2026-12-01T10:00:00.123456789+02:00'), '2026-12-01T10:00:01.123456789+02:00')
        with self.assertRaises(ValueError):
            f('2026-12-01 10:00:00Z')


class InstallerNegative(unittest.TestCase):
    def fixture(self, digest_ok=True):
        f = Fixture(self)
        ns = load_digest_helpers()
        p = f.root / 'root/service-plan.json'
        plan = ns['go_load'](p.read_bytes())
        plan['plan_sha256'] = ns['plan_digest'](plan) if digest_ok else 'c' * 64
        write(p, ns['go_compact'](plan) + '\n', 0o600)
        write(f.data / 'service-install/intent.json', json.dumps({'version': 1, 'plan_sha256': plan['plan_sha256']}), 0o600)
        write(f.data / 'service-install/complete.json', json.dumps({'version': 1, 'plan_sha256': plan['plan_sha256']}), 0o600)
        write(f.root / 'etc/shapebox-services/helper.json', '{"x": 1}', 0o600)
        write(f.root / 'etc/systemd/system/shapebox-node.service', '[Unit]\n')
        self.plan = plan
        return f

    def values(self, f, case='apply-digest', **over):
        v = {'BOOT_ID': BOOT, 'RUN': RUN, 'CASE': case,
             'SHAPEBOX_CLI_SHA': hashlib.sha256((f.root / 'opt/shapebox/bin/shapebox').read_bytes()).hexdigest(),
             'PLAN_SHA': hashlib.sha256((f.root / 'root/service-plan.json').read_bytes()).hexdigest(),
             'LAB_CONFIRM': '--lab-confirm=%s:%s' % (case, RUN)}
        v.update(over)
        return v

    def test_apply_digest_pass(self):
        f = self.fixture()
        r = f.run('m1f-installer-negative.sh', self.values(f))
        d = doc(r)
        self.assertEqual((r.returncode, d['verdict']), (0, 'pass'), d)
        self.assertTrue(all(d['checks'].values()))
        self.assertNotEqual(d['plan']['changed_digest'], d['plan']['recorded_digest'])
        self.assertEqual(d['plan']['changed_created_at'], '2026-12-01T10:00:01.123456789Z')
        applies = [c for c in f.calls() if c.startswith('shapebox node service-apply')]
        self.assertEqual(len(applies), 2)
        self.assertTrue(applies[0].endswith('/service-plan-changed.json'))
        self.assertTrue(applies[1].endswith('/root/service-plan.json'))
        self.assertFalse(f.state(RUN, 'service-plan-changed.json').exists())
        self.assertGreater(d['compare']['files_compared'], 5)
        r = f.run('m1f-installer-negative.sh', self.values(f))
        self.assertIn('already recorded', doc(r)['refused'])

    def test_incomplete_snapshot_stops_before_request(self):
        for case in ('apply-digest', 'preflight-unmounted'):
            for fault in ('overflow', 'unreadable', 'walk', 'unit-exit', 'unit-missing', 'unit-duplicate', 'unit-invalid'):
                with self.subTest(case=case, fault=fault):
                    f = self.fixture()
                    if fault == 'overflow':
                        for n in range(400):
                            (f.data / 'service-install' / str(n)).mkdir()
                    elif fault in ('unreadable', 'walk'):
                        # Inject a read failure even under root. Only the fake tree is affected.
                        compose = f.compose
                        if fault == 'unreadable':
                            hook = 'def sha(path, limit=1 << 30):'
                            injected = "    if path.endswith('/helper.json'): raise PermissionError()"
                        else:
                            hook = 'def snapshot(d):'
                            injected = ("    real_scan = os.scandir\n"
                                        "    def fail_scan(path):\n"
                                        "        if str(path).endswith('/service-install'): raise PermissionError()\n"
                                        "        return real_scan(path)\n"
                                        "    os.scandir = fail_scan")
                        f.compose = lambda name, values: compose(name, values).replace(hook, hook + '\n' + injected)
                    elif fault == 'unit-exit':
                        f.behave({'show_rc': 1, 'show_rc_unit': 'shapebox-node.service'})
                    else:
                        path = f.bin / 'systemctl'
                        hook = '    for p in props:'
                        injected = {'unit-missing': "    props.remove('MainPID')",
                                    'unit-duplicate': "    props.append('MainPID')",
                                    'unit-invalid': "    st['InvocationID'] = 'invalid'"}[fault]
                        write(path, path.read_text().replace(hook, injected + '\n' + hook), 0o755)
                    r = f.run('m1f-installer-negative.sh', self.values(f, case))
                    self.assertEqual((r.returncode, doc(r)['verdict']), (4, 'observer-error'))
                    self.assertFalse(any(c.startswith('shapebox') for c in f.calls()))

    def test_optional_forwarding_unit_absence(self):
        for managed in (False, True):
            with self.subTest(managed=managed):
                f = self.fixture()
                del f.units['shapebox-network.service']
                f.save_units()
                if managed:
                    plan = f.root / 'root/service-plan.json'
                    data = json.loads(plan.read_text())
                    data['config']['managed_ipv4_forwarding'] = True
                    plan.write_text(json.dumps(data))
                r = f.run('m1f-installer-negative.sh', self.values(f, 'preflight-unmounted'))
                self.assertEqual((r.returncode, doc(r)['verdict']), (4, 'observer-error') if managed else (0, 'pass'))
                self.assertEqual(any(c.startswith('shapebox') for c in f.calls()), not managed)

    def test_failed_final_unit_observation_retains_objects(self):
        for case in ('apply-digest', 'preflight-unmounted'):
            with self.subTest(case=case):
                f = self.fixture()
                path = f.bin / 'systemctl'
                hook = "if a[0] == 'show':"
                write(path, path.read_text().replace(hook, hook + "\n"
                      "    if 'shapebox node ' in open(os.path.join(fake, 'calls.log')).read(): sys.exit(1)"), 0o755)
                r = f.run('m1f-installer-negative.sh', self.values(f, case))
                self.assertEqual((r.returncode, doc(r)['verdict']), (4, 'observer-error'))
                self.assertTrue(any(c.startswith('shapebox') for c in f.calls()))
                if case == 'apply-digest':
                    self.assertTrue(f.state(RUN, 'service-plan-changed.json').exists())
                else:
                    self.assertTrue(f.state(RUN, 'unmounted-data').is_dir())
                    self.assertTrue(f.state(RUN, 'preflight-unmounted-config.json').exists())

    def test_incomplete_block_observation_stops_before_preflight(self):
        for raw in ('', '{}', '{"blockdevices": []}', '{"blockdevices": [null]}'):
            with self.subTest(raw=raw):
                f = self.fixture()
                write(f.fake / 'lsblk.json', raw)
                r = f.run('m1f-installer-negative.sh', self.values(f, 'preflight-unmounted'))
                self.assertEqual((r.returncode, doc(r)['verdict']), (4, 'observer-error'))
                self.assertFalse(any(c.startswith('shapebox') for c in f.calls()))

    def test_block_observation_field_types(self):
        for key, value in (('size', None), ('size', -1), ('size', True), ('size', '2.5'),
                           ('mountpoints', 'invalid'), ('mountpoints', [False]),
                           ('fstype', 1), ('uuid', {}), ('label', [])):
            with self.subTest(key=key, value=value):
                f = self.fixture()
                path = f.fake / 'lsblk.json'
                disks = json.loads(path.read_text())
                parent = disks['blockdevices'][0]
                parent['children'] = [dict(parent, **{key: value})]
                write(path, json.dumps(disks))
                r = f.run('m1f-installer-negative.sh', self.values(f, 'preflight-unmounted'))
                self.assertEqual((r.returncode, doc(r)['verdict']), (4, 'observer-error'))
                self.assertFalse(any(c.startswith('shapebox') for c in f.calls()))
        f = self.fixture()
        path = f.fake / 'lsblk.json'
        disks = json.loads(path.read_text())
        disks['blockdevices'][0].update(size='4096', fstype='xfs', label='data', mountpoints=['/data', None])
        write(path, json.dumps(disks))
        r = f.run('m1f-installer-negative.sh', self.values(f, 'preflight-unmounted'))
        self.assertEqual((r.returncode, doc(r)['verdict']), (0, 'pass'))

    def test_existing_drop_in_content_change(self):
        f = self.fixture()
        drop_in = f.root / 'etc/systemd/system/shapebox-node.service.d/override.conf'
        write(drop_in, '[Service]\nRestartSec=1\n')
        cli = f.root / 'opt/shapebox/bin/shapebox'
        hook = "    if beh.get('apply_damage'):"
        write(cli, cli.read_text().replace(hook, "    open(%r, 'w').write('[Service]\\nRestartSec=2\\n')\n" % str(drop_in) + hook), 0o755)
        r = f.run('m1f-installer-negative.sh', self.values(f))
        self.assertEqual((r.returncode, doc(r)['verdict']), (1, 'fail'))
        self.assertEqual(doc(r)['compare']['files_changed'], [str(drop_in)])

    def test_apply_digest_failures(self):
        for beh, verdict, check in (({'apply_accepts': True}, 'fail', 'refused_recovery_required'),
                                    ({'apply_damage': True}, 'fail', 'unchanged'),
                                    ({'apply_error': 'host observation changed'}, 'inconclusive', 'refused_recovery_required'),
                                    ({'control_fails': True}, 'inconclusive', 'control_replayed'),
                                    ({'control_not_replayed': True}, 'inconclusive', 'control_replayed'),
                                    ({'control_other_digest': True}, 'inconclusive', 'control_replayed')):
            f = self.fixture()
            f.behave(beh)
            r = f.run('m1f-installer-negative.sh', self.values(f))
            d = doc(r)
            self.assertEqual((r.returncode, d['verdict']), (1, verdict), (beh, d))
            self.assertFalse(d['checks'][check], (beh, d['checks']))

    def test_unit_change_is_detected(self):
        f = self.fixture()
        f.behave({'apply_accepts': False})
        orig = (f.bin / 'systemctl').read_text()
        # A unit that changes between the two snapshots (counts the show calls).
        write(f.bin / 'systemctl', orig.replace("if a[0] == 'show':", "if a[0] == 'show':\n"
              "    n = len([l for l in open(os.path.join(fake, 'calls.log')) if 'show' in l])\n"
              "    if n > 4: units['shapebox-node.service']['MainPID'] = '999'"), 0o755)
        d = doc(f.run('m1f-installer-negative.sh', self.values(f)))
        self.assertEqual(d['compare']['units_changed'], ['shapebox-node.service'])
        self.assertEqual(d['verdict'], 'fail')

    def test_apply_digest_refusals(self):
        f = self.fixture(digest_ok=False)
        r = f.run('m1f-installer-negative.sh', self.values(f))
        self.assertIn('cannot reproduce', doc(r)['refused'])
        f = self.fixture()
        write(f.data / 'service-install/complete.json', json.dumps({'version': 1, 'plan_sha256': 'd' * 64}), 0o600)
        self.assertIn('does not record this plan digest', doc(f.run('m1f-installer-negative.sh', self.values(f)))['refused'])
        f = self.fixture()
        self.assertIn('differs from SHAPEBOX_CLI_SHA', doc(f.run('m1f-installer-negative.sh', self.values(f, SHAPEBOX_CLI_SHA='0' * 64)))['refused'])
        self.assertIn('differs from SHAPEBOX_CLI_SHA', doc(f.run('m1f-installer-negative.sh', self.values(f, PLAN_SHA='0' * 64)))['refused'])
        f.vmm()
        self.assertIn('after R2', doc(f.run('m1f-installer-negative.sh', self.values(f)))['refused'])
        f = self.fixture()
        (f.root / 'sys/fs/cgroup/system.slice/shapebox-helper.service/persistent' / ('1' * 32)).mkdir()
        self.assertIn('after R2', doc(f.run('m1f-installer-negative.sh', self.values(f)))['refused'])
        f = self.fixture()
        write(f.root / 'sys/fs/cgroup/system.slice/shapebox-helper.service/smoke/cgroup.procs', '12\n')
        self.assertIn('after R2', doc(f.run('m1f-installer-negative.sh', self.values(f)))['refused'])
        self.assertFalse(any(c.startswith('shapebox') for c in f.calls()))
        f = self.fixture()
        (f.root / 'sys/fs/cgroup/system.slice/shapebox-helper.service/smoke' / ('2' * 32)).mkdir()
        self.assertIn('after R2', doc(f.run('m1f-installer-negative.sh', self.values(f)))['refused'])
        self.assertFalse(any(c.startswith('shapebox') for c in f.calls()))
        f = self.fixture()
        write(f.root / 'sys/fs/cgroup/system.slice/shapebox-helper.service/smoke' / ('2' * 32) / 'cgroup.procs', '13\n')
        self.assertIn('after R2', doc(f.run('m1f-installer-negative.sh', self.values(f)))['refused'])
        self.assertFalse(any(c.startswith('shapebox') for c in f.calls()))

    def test_preflight_unmounted_pass(self):
        f = self.fixture()
        r = f.run('m1f-installer-negative.sh', self.values(f, case='preflight-unmounted'))
        d = doc(r)
        self.assertEqual((r.returncode, d['verdict']), (0, 'pass'), d)
        self.assertTrue(d['data_dir_tried'].endswith('/run/agents-cloud-lab/m1f/%s/unmounted-data' % RUN))
        self.assertIn({'code': 'storage.filesystem', 'status': 'Blocked'}, d['preflight']['findings'])
        self.assertFalse(f.state(RUN, 'unmounted-data').exists())
        self.assertFalse(f.state(RUN, 'preflight-unmounted-config.json').exists())
        self.assertTrue(f.state(RUN, 'preflight-unmounted.json').exists())
        self.assertEqual([c.split()[:3] for c in f.calls() if c.startswith('shapebox')], [['shapebox', 'node', 'install']])

    def test_preflight_mountinfo_path_bytes(self):
        for space in ('\u00a0'.encode(), '\u2028'.encode(), b'\r'):
            for moved in (False, True):
                with self.subTest(space=space, moved=moved):
                    f = self.fixture()
                    with (f.root / 'proc/self/mountinfo').open('ab') as table:
                        table.write(b'99 1 7:9 /folder' + space + b'/sub /other rw - xfs /dev/loop9 rw\n')
                    f.behave({'preflight_moves_mount': moved})
                    r = f.run('m1f-installer-negative.sh', self.values(f, case='preflight-unmounted'))
                    d = doc(r)
                    self.assertEqual((r.returncode, d['verdict']), (1, 'fail') if moved else (0, 'pass'))
                    self.assertEqual(d['mounts_unchanged'], not moved)
                    self.assertEqual(d['mounted_at_target'], moved)
                    self.assertEqual(d['checks']['not_mounted'], not moved)
                    self.assertEqual(d['target_removed'], not moved)
                    self.assertEqual(f.state(RUN, 'unmounted-data').exists(), moved)

    def test_preflight_bad_mountinfo_stops_before_install(self):
        for row in (b'', b'bad row\n', b'99 1 7:9 / /other rw - xfs /dev/loop9 rw',
                    b'99 1 7:9 / relative rw - xfs /dev/loop9 rw\n',
                    b'99 1 7:9 / /shift /other rw - xfs /dev/loop9 rw\n',
                    b'99 1 7:9 / /bad\x00path rw - xfs /dev/loop9 rw\n'):
            with self.subTest(row=row):
                f = self.fixture()
                (f.root / 'proc/self/mountinfo').write_bytes(row)
                r = f.run('m1f-installer-negative.sh', self.values(f, case='preflight-unmounted'))
                self.assertEqual((r.returncode, doc(r)['verdict']), (4, 'observer-error'))
                self.assertFalse(any(c.startswith('shapebox') for c in f.calls()))
                self.assertFalse(f.state(RUN, 'unmounted-data').exists())

    def test_preflight_bad_final_mountinfo_retains_target(self):
        f = self.fixture()
        f.behave({'preflight_truncates_mountinfo': True})
        r = f.run('m1f-installer-negative.sh', self.values(f, case='preflight-unmounted'))
        self.assertEqual((r.returncode, doc(r)['verdict']), (4, 'observer-error'))
        d = doc(r)
        self.assertIsNone(d['mounted_at_target'])
        self.assertIsNone(d['target_empty'])
        self.assertFalse(d['config_removed'])
        self.assertFalse(d['target_removed'])
        self.assertFalse(d['cleaned'])
        self.assertTrue(f.state(RUN, 'unmounted-data').is_dir())
        self.assertTrue(f.state(RUN, 'preflight-unmounted-config.json').exists())

    def test_preflight_retains_objects_on_table_or_identity_change(self):
        for beh in ([{'preflight_rewrite': row} for row in
                     ('22 1 252:1 /bind / rw', '23 1 252:1 / / rw', '22 1 252:1 / / ro')] +
                    [{'preflight_replace': key} for key in ('parent', 'target', 'config')]):
            with self.subTest(beh=beh):
                f = self.fixture()
                f.behave(beh)
                r = f.run('m1f-installer-negative.sh', self.values(f, case='preflight-unmounted'))
                d = doc(r)
                self.assertEqual((r.returncode, d['verdict']), (1, 'fail'), d)
                self.assertEqual(d['mounts_unchanged'], 'preflight_rewrite' not in beh)
                self.assertFalse(d['config_removed'])
                self.assertFalse(d['target_removed'])
                self.assertFalse(d['cleaned'])
                self.assertTrue(f.state(RUN, 'unmounted-data').is_dir())
                self.assertTrue(f.state(RUN, 'preflight-unmounted-config.json').exists())

    def test_preflight_failures(self):
        for beh, verdict, check in (({'preflight_mounts': True}, 'fail', 'mounts_unchanged'),
                                    ({'preflight_writes': True}, 'fail', 'target_empty'),
                                    ({'preflight_other': True}, 'inconclusive', 'storage_filesystem_blocked'),
                                    ({'preflight_passes': True}, 'fail', 'refused')):
            f = self.fixture()
            f.behave(beh)
            d = doc(f.run('m1f-installer-negative.sh', self.values(f, case='preflight-unmounted')))
            self.assertEqual(d['verdict'], verdict, (beh, d))
            self.assertFalse(d['checks'][check], (beh, d['checks']))


# ---------------------------------------------------------------- Mac tool -----
FAKE_USER_SHAPEBOX_CLI = r'''#!PYTHON
import json, os, sys, time
st_path = os.environ['FAKE_VM_STATE']
s = json.load(open(st_path))
a = sys.argv[1:]
with open(st_path + '.calls', 'a') as f:
    f.write(' '.join(a) + '\n')
assert a[0] == 'user'
action = a[1]
flags = dict(zip(a[2::2], a[3::2]))
now = time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime())
fail = s.get('fail', {})
if action in fail:
    sys.stderr.write('fake failure\n'); sys.exit(1)
def save():
    json.dump(s, open(st_path, 'w'))
if action == 'nodes':
    n = dict(s['node'])
    if n.get('last_heartbeat') == 'now':
        n['last_heartbeat'] = now
    print(json.dumps({'nodes': [n, {'id': 'e' * 32, 'state': 'Ready'}]}))
elif action == 'node-maintenance-plan':
    p = dict(s['plan'], node_id=flags['--node'])
    if p.get('last_heartbeat') == 'now':
        p['last_heartbeat'] = now
    print(json.dumps(p))
elif action == 'templates':
    print(json.dumps({'can_manage': True, 'templates': [{'id': s['template']}]}))
elif action == 'machines':
    rows = []
    for m in s['machines']:
        m = dict(m)
        if m.get('observed_at') == 'now':
            m['observed_at'] = now
        rows.append(m)
    print(json.dumps({'machines': rows}))
elif action == 'operation':
    print(json.dumps({'ID': flags['--operation'], 'Status': s['operations'].get(flags['--operation'], 'running')}))
elif action == 'create':
    open(os.path.join(flags['--state-dir'], 'request-%s.json' % flags['--request']), 'w').write('{}')
    m = {'id': '7' * 32, 'project_id': flags['--project'], 'template_id': flags['--template'], 'current_operation_id': '8' * 32}
    s['created'] = m
    save()
    print(json.dumps({'machine': m}))
elif action == 'delete':
    print(json.dumps({'deletion': {'operation_id': '6' * 32}}))
elif action == 'node-revoke':
    s['revoked'] = s.get('revoked', 0) + 1
    save()
    print(json.dumps(s.get('revoke_answer', {'node_id': flags['--node'], 'revoked': True, 'reason': flags.get('--reason')})))
else:
    sys.exit(9)
'''


class MacTool(unittest.TestCase):
    TOOL = DIR / 'm1f_live.py'

    def setUp(self):
        self.dir = Path(tempfile.mkdtemp(prefix='m1fl-'))
        self.addCleanup(shutil.rmtree, str(self.dir), True)
        for d in ('admin', 'user', 'log'):
            (self.dir / d).mkdir(mode=0o700)
            os.chmod(str(self.dir / d), 0o700)
        self.shapebox = self.dir / 'shapebox'
        write(self.shapebox, FAKE_USER_SHAPEBOX_CLI.replace('#!PYTHON', '#!' + PY), 0o755)
        write(self.dir / 'ca.pem', 'x')
        self.project, self.template = '3' * 32, '4' * 32
        self.state = self.dir / 'vm.json'
        self.vm({'node': {'id': NODE, 'state': 'Ready', 'last_heartbeat': 'now', 'linux_smoke_current': True},
                 'plan': {'machines': [], 'runtime_drained': True, 'retained_disks': 0, 'reported_generation_sha256': 'g' * 64},
                 'machines': [], 'operations': {}, 'template': self.template})
        self.config(self.conf())

    def conf(self, **over):
        c = {'SHAPEBOX_CLI': str(self.shapebox), 'SHAPEBOX_CLI_SHA': hashlib.sha256(self.shapebox.read_bytes()).hexdigest(),
             'ORIGIN': 'https://127.0.0.1:18443', 'CA_FILE': str(self.dir / 'ca.pem'), 'ADMIN_STATE': str(self.dir / 'admin'),
             'USER_STATE': str(self.dir / 'user'), 'PROJECT': self.project, 'TEMPLATE': self.template, 'NODE': NODE,
             'RUN': RUN, 'LOG_DIR': str(self.dir / 'log')}
        c.update(over)
        return c

    def config(self, c, mode=0o600, extra=''):
        self.cfg = self.dir / 'm1f.conf'
        write(self.cfg, ''.join('%s=%s\n' % kv for kv in c.items()) + extra, mode)

    def vm(self, s=None, **update):
        if s is None:
            s = json.loads(self.state.read_text())
        s.update(update)
        self.state.write_text(json.dumps(s))
        return s

    def tool(self, *args, isolated=True):
        argv = [PY] + (['-I'] if isolated else []) + [str(self.TOOL), str(self.cfg)] + list(args)
        env = dict(os.environ, FAKE_VM_STATE=str(self.state))
        return subprocess.run(argv, capture_output=True, text=True, timeout=120, env=env)

    def record(self, step):
        return json.loads((self.dir / 'log/m1f' / (step + '.json')).read_text())

    def machine(self, **over):
        m = {'id': '7' * 32, 'project_id': self.project, 'template_id': self.template, 'node_id': NODE, 'generation': 1,
             'assignment_epoch': 1, 'assignment_id': '5' * 32, 'node_generation_sha256': 'g' * 64,
             'runtime_started_at': '2026-11-01T10:00:00Z', 'desired_state': 'running', 'observed_state': 'running',
             'runtime_current': True, 'observed_at': 'now', 'observed_revision': 3, 'current_operation_id': '8' * 32}
        m.update(over)
        return m

    def to_running(self):
        self.assertEqual(self.tool('precheck').returncode, 0)
        self.assertEqual(self.tool('create').returncode, 0)
        self.vm(machines=[self.machine(observed_at=time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime(time.time() - 60)))],
                operations={'8' * 32: 'succeeded'})
        r = self.tool('running', '--wait', '5')
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.vm(machines=[self.machine()])

    def restart_at(self, offset=0):
        return time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime(time.time() - 3 + offset))

    def test_full_r2_sequence(self):
        self.to_running()
        r = self.tool('rediscovered', 'cp', '--restarted-at', self.restart_at(), '--wait', '5')
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        time.sleep(1.1)
        r = self.tool('rediscovered', 'node', '--restarted-at', self.restart_at(1), '--wait', '5')
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertEqual(self.tool('delete').returncode, 0)
        self.vm(machines=[self.machine(desired_state='deleted', observed_state='deleted', runtime_current=False)],
                operations={'8' * 32: 'succeeded', '6' * 32: 'succeeded'})
        self.assertEqual(self.tool('settled', '--wait', '5').returncode, 0)
        time.sleep(1.1)
        r = self.tool('rediscovered', 'helper', '--restarted-at', self.restart_at(3), '--wait', '5')
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertEqual(self.tool('result').returncode, 0)
        self.assertEqual((self.dir / 'log/m1f/r2.result').read_text(), 'pass\n')
        self.assertIn('rediscovered-helper', self.record('r2-result')['required'])
        st = self.tool('status').stdout
        self.assertIn('settled              pass', st)
        for line in (self.state.with_name('vm.json.calls')).read_text().splitlines():
            self.assertIn('--origin https://127.0.0.1:18443', line)
            self.assertNotIn('node-revoke', line)

    def test_rediscovery_mismatch_and_stale_evidence(self):
        self.to_running()
        self.vm(machines=[self.machine(assignment_epoch=2)])
        r = self.tool('rediscovered', 'cp', '--restarted-at', self.restart_at(), '--wait', '1')
        self.assertEqual(r.returncode, 1)
        self.assertIn('assignment_epoch', self.record('rediscovered-cp')['after']['mismatch'])
        r = self.tool('rediscovered', 'node', '--restarted-at', self.restart_at(), '--wait', '1')
        self.assertEqual(r.returncode, 2)
        self.assertIn('rediscovered-cp has not passed', r.stderr)

    def test_stale_heartbeat_fails(self):
        self.to_running()
        s = self.vm()
        s['node']['last_heartbeat'] = '2026-11-01T10:00:06Z'
        self.vm(s)
        r = self.tool('rediscovered', 'cp', '--restarted-at', self.restart_at(), '--wait', '1')
        self.assertEqual(r.returncode, 1)
        self.assertIn('no node heartbeat after the restart', self.record('rediscovered-cp')['after']['mismatch'])

    def test_restarted_at_validation(self):
        self.to_running()
        for bad in ('2026-12-02T10:00:00.5Z', '2026-12-02 10:00:00Z', '2026-12-02T10:00:04Z',
                    time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime(time.time() + 3600))):
            r = self.tool('rediscovered', 'cp', '--restarted-at', bad, '--wait', '1')
            self.assertEqual(r.returncode, 2, bad)
        self.assertFalse((self.dir / 'log/m1f/rediscovered-cp.json').exists())

    def test_steps_run_once_and_in_order(self):
        r = self.tool('create')
        self.assertEqual(r.returncode, 2)
        self.to_running()
        self.assertEqual(self.tool('create').returncode, 2)
        self.assertEqual(self.tool('running').returncode, 2)
        self.assertEqual(self.tool('precheck').returncode, 2)
        self.assertEqual(self.tool('settled').returncode, 2)
        r = self.tool('rediscovered', 'helper', '--restarted-at', self.restart_at())
        self.assertEqual(r.returncode, 2)
        self.assertEqual(self.tool('delete').returncode, 0)
        r = self.tool('rediscovered', 'cp', '--restarted-at', self.restart_at())
        self.assertIn('already being deleted', r.stderr)
        self.assertEqual(self.tool('delete').returncode, 2)
        self.assertEqual(self.tool('result').returncode, 1)
        self.assertEqual((self.dir / 'log/m1f/r2.result').read_text(), 'fail\n')
        self.assertEqual(self.tool('result').returncode, 2)

    def test_precheck_refusals(self):
        self.vm(machines=[self.machine()])
        self.assertIn('not deleted', self.tool('precheck').stderr)
        self.vm(machines=[])
        s = self.vm()
        s['node']['state'] = 'Validating'
        self.vm(s)
        self.assertIn('NODE is not ready', self.tool('precheck').stderr)
        s['node']['state'] = 'Ready'
        s['plan']['retained_disks'] = 1
        self.vm(s)
        self.assertIn('maintenance plan', self.tool('precheck').stderr)
        s['plan']['retained_disks'] = 0
        self.vm(s)
        write(self.dir / 'user' / ('request-%s-create.json' % RUN), '{}')
        self.assertIn('request records', self.tool('precheck').stderr)
        os.unlink(str(self.dir / 'user' / ('request-%s-create.json' % RUN)))
        self.vm(fail={'templates': True})
        self.assertIn('precheck read failed', self.tool('precheck').stderr)
        self.vm(fail={})
        self.assertFalse((self.dir / 'log/m1f').exists())
        self.assertEqual(self.tool('precheck').returncode, 0)

    def test_config_validation(self):
        good = self.conf()
        self.assertEqual(self.tool('precheck').returncode, 0)
        for over, word in (({'ORIGIN': 'https://lab02:18443'}, 'ORIGIN'), ({'ORIGIN': 'http://127.0.0.1:18443'}, 'ORIGIN'),
                           ({'NODE': NODE[:-1]}, 'NODE'), ({'RUN': 'm1-20261202-a'}, 'RUN'), ({'SHAPEBOX_CLI_SHA': '0' * 64}, 'SHAPEBOX_CLI_SHA'),
                           ({'LOG_DIR': 'log'}, 'LOG_DIR'), ({'USER_STATE': str(self.dir / 'admin')}, 'USER_STATE'),
                           ({'CA_FILE': str(self.dir / '../x/ca.pem')}, 'CA_FILE')):
            self.config(dict(good, **over))
            r = self.tool('status')
            self.assertEqual(r.returncode, 2, over)
            self.assertIn(word, r.stderr, over)
        self.config(good)
        self.assertEqual(self.tool('status').returncode, 0)
        self.config(good, extra='EXTRA=1\n')
        self.assertIn('unknown config key', self.tool('status').stderr)
        self.config(good, extra='NODE=%s\n' % NODE)
        self.assertIn('duplicate', self.tool('status').stderr)
        c = dict(good)
        del c['TEMPLATE']
        self.config(c)
        self.assertIn('missing config keys: TEMPLATE', self.tool('status').stderr)
        self.config(good, mode=0o644)
        self.assertIn('not a private regular file', self.tool('status').stderr)
        self.config(good)
        os.chmod(str(self.dir / 'log'), 0o755)
        self.assertIn('LOG_DIR is not a private directory', self.tool('status').stderr)
        os.chmod(str(self.dir / 'log'), 0o700)
        r = self.tool('status', isolated=False)
        self.assertIn('isolated', r.stderr)

    def test_revoke_guards_and_once(self):
        r = self.tool('revoke', '--node', NODE, '--confirm', NODE)
        self.assertIn('--acknowledge-irreversible', r.stderr)
        r = self.tool('revoke', '--node', NODE, '--confirm', OTHER, '--acknowledge-irreversible')
        self.assertEqual(r.returncode, 2)
        self.vm(machines=[self.machine()])
        r = self.tool('revoke', '--node', NODE, '--confirm', NODE, '--acknowledge-irreversible')
        self.assertIn('live machine', r.stderr)
        self.vm(machines=[])
        s = self.vm()
        s['plan']['machines'] = [{'machine_id': '7' * 32}]
        self.vm(s)
        self.assertIn('maintenance plan', self.tool('revoke', '--node', NODE, '--confirm', NODE, '--acknowledge-irreversible').stderr)
        s['plan']['machines'] = []
        self.vm(s)
        self.assertNotIn('revoked', self.vm())
        r = self.tool('revoke', '--node', NODE, '--confirm', NODE, '--acknowledge-irreversible')
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(self.vm()['revoked'], 1)
        r = self.tool('revoke', '--node', NODE, '--confirm', NODE, '--acknowledge-irreversible')
        self.assertIn('already recorded', r.stderr)
        self.assertEqual(self.vm()['revoked'], 1)
        calls = [c for c in self.state.with_name('vm.json.calls').read_text().splitlines() if 'node-revoke' in c]
        self.assertEqual(len(calls), 1)
        self.assertIn('--reason decommission', calls[0])
        self.assertIn('--state-dir %s' % (self.dir / 'admin'), calls[0])

    def test_revoke_refused_with_an_unsettled_r2_machine(self):
        self.to_running()
        r = self.tool('revoke', '--node', NODE, '--confirm', NODE, '--acknowledge-irreversible')
        self.assertIn('not settled', r.stderr)

    def test_revoke_uncertain_is_recorded_not_retried(self):
        self.vm(fail={'node-revoke': True})
        r = self.tool('revoke', '--node', NODE, '--confirm', NODE, '--acknowledge-irreversible')
        self.assertEqual(r.returncode, 1)
        self.assertEqual(self.record('revoke')['outcome'], 'uncertain')
        self.vm(fail={})
        self.assertEqual(self.tool('revoke', '--node', NODE, '--confirm', NODE, '--acknowledge-irreversible').returncode, 2)

    def test_revoke_sent_without_answer_is_never_resent(self):
        r = self.tool('revoke', '--node', NODE, '--confirm', NODE, '--acknowledge-irreversible')
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertTrue((self.dir / 'log/m1f/revoke.sent').exists())
        self.setUp()
        (self.dir / 'log/m1f').mkdir(mode=0o700)
        write(self.dir / 'log/m1f/revoke.sent', '2026-12-02T14:02:12Z\n')  # a run that died mid-call
        r = self.tool('revoke', '--node', NODE, '--confirm', NODE, '--acknowledge-irreversible')
        self.assertEqual(r.returncode, 1, r.stderr)
        self.assertEqual(self.record('revoke')['outcome'], 'uncertain')
        self.assertNotIn('revoked', self.vm())
        self.assertEqual(self.tool('revoke', '--node', NODE, '--confirm', NODE, '--acknowledge-irreversible').returncode, 2)
        self.assertNotIn('revoked', self.vm())

    def test_revoke_needs_the_revoked_answer(self):
        self.vm(revoke_answer={'node_id': NODE, 'revoked': False})
        r = self.tool('revoke', '--node', NODE, '--confirm', NODE, '--acknowledge-irreversible')
        self.assertEqual(r.returncode, 1)
        self.assertEqual(self.record('revoke')['outcome'], 'uncertain')
        self.setUp()
        self.vm(revoke_answer={'node_id': OTHER, 'revoked': True})
        self.tool('revoke', '--node', NODE, '--confirm', NODE, '--acknowledge-irreversible')
        self.assertEqual(self.record('revoke')['outcome'], 'uncertain')

    def test_helper_rediscovery_needs_ready_and_smoke(self):
        for node, word in (({'state': 'Validating'}, 'node not ready'), ({'linux_smoke_current': False}, 'linux smoke not current')):
            self.setUp()
            self.to_running()
            self.assertEqual(self.tool('delete').returncode, 0)
            self.vm(machines=[self.machine(desired_state='deleted', observed_state='deleted', runtime_current=False)],
                    operations={'8' * 32: 'succeeded', '6' * 32: 'succeeded'})
            self.assertEqual(self.tool('settled', '--wait', '5').returncode, 0)
            s = self.vm()
            s['node'].update(node)
            self.vm(s)
            time.sleep(2.1)
            r = self.tool('rediscovered', 'helper', '--restarted-at', self.restart_at(2), '--wait', '1')
            self.assertEqual(r.returncode, 1, node)
            self.assertEqual(self.record('rediscovered-helper')['after']['mismatch'], [word])

    def test_revoked_verify(self):
        self.assertEqual(self.tool('revoked', '--wait', '1').returncode, 2)
        self.assertEqual(self.tool('revoke', '--node', NODE, '--confirm', NODE, '--acknowledge-irreversible').returncode, 0)
        s = self.vm()
        s['node'].update(state='Revoked', last_heartbeat='2026-12-02T10:00:00Z')
        self.vm(s)
        r = self.tool('revoked', '--wait', '1')
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertTrue(all(self.record('revoked')['checks'].values()))

    def test_revoked_verify_failures(self):
        for node, check in (({'state': 'Ready', 'last_heartbeat': '2026-12-02T10:00:00Z'}, 'state_revoked'),
                            ({'state': 'Revoked', 'last_heartbeat': 'now'}, 'heartbeat_frozen'),
                            ({'state': 'Revoked', 'last_heartbeat': None}, 'heartbeat_valid')):
            self.setUp()
            self.assertEqual(self.tool('revoke', '--node', NODE, '--confirm', NODE, '--acknowledge-irreversible').returncode, 0)
            s = self.vm()
            s['node'].update(node)
            self.vm(s)
            r = self.tool('revoked', '--wait', '2')
            self.assertEqual(r.returncode, 1, node)
            self.assertFalse(self.record('revoked')['checks'][check], node)

    def test_create_refuses_a_second_machine(self):
        self.assertEqual(self.tool('precheck').returncode, 0)
        self.vm(machines=[self.machine(id='2' * 32)])
        r = self.tool('create')
        self.assertEqual(r.returncode, 2)
        self.assertIn('refusing a second machine', r.stderr)
        self.assertNotIn('created', self.vm())

    def test_create_failure_records_nothing(self):
        self.assertEqual(self.tool('precheck').returncode, 0)
        self.vm(fail={'create': True})
        r = self.tool('create')
        self.assertEqual(r.returncode, 1)
        self.assertFalse((self.dir / 'log/m1f/create.json').exists())

    def test_running_failures(self):
        self.assertEqual(self.tool('precheck').returncode, 0)
        self.assertEqual(self.tool('create').returncode, 0)
        self.vm(operations={'8' * 32: 'failed'})
        r = self.tool('running', '--wait', '2')
        self.assertEqual(r.returncode, 1)
        self.assertIn('create operation failed', self.record('running')['reason'])

    def test_running_needs_runtime_evidence(self):
        self.assertEqual(self.tool('precheck').returncode, 0)
        self.assertEqual(self.tool('create').returncode, 0)
        self.vm(machines=[self.machine(runtime_current=False)], operations={'8' * 32: 'succeeded'})
        self.assertEqual(self.tool('running', '--wait', '1').returncode, 1)

    def test_settled_needs_an_empty_plan(self):
        self.to_running()
        self.assertEqual(self.tool('delete').returncode, 0)
        s = self.vm(machines=[self.machine(desired_state='deleted', observed_state='deleted')],
                    operations={'8' * 32: 'succeeded', '6' * 32: 'succeeded'})
        s['plan']['runtime_drained'] = False
        self.vm(s)
        self.assertEqual(self.tool('settled', '--wait', '1').returncode, 1)
        self.assertEqual(self.tool('result').returncode, 1)


if __name__ == '__main__':
    unittest.main()
