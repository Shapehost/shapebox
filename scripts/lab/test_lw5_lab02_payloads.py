"""Tests for the LW5 tools in scripts/lab/lw5_lab02/ (checkpoint fault gates).

Run from the repository root (bash 3.2+, Python 3.9+; macOS or Linux):
  python3 -B -m unittest discover -s scripts/lab -p 'test_lw5_lab02_payloads.py'

The host payloads need root on lab02 and the Mac tools need an installed
control plane. These tests run them on a fake tree instead: the host payloads
past the host check on a relocated temporary root (etc, sys, proc, var, run)
with fake systemctl, gdb, losetup, dmsetup, mkfs.ext4, mount, umount and
findmnt, a real child process standing in for the helper (a "kernel" thread
mirrors its state into the fake /proc and plays systemd's restart), and a fake
helper socket; the Mac tools with a fake vmctl and a fake warm-file-client.
The device-mapper target's real-kernel test is test_lw5_dm_fsync_kernel.py.
The pin rows are checked by test_lw5_lab02_pins.py.
"""
import base64
import hashlib
import json
import os
import re
import shlex
import shutil
import signal
import socket
import stat
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path

LAB = Path(__file__).resolve().parent
DIR = LAB / 'lw5_lab02'
BASH = shutil.which('bash') or '/bin/bash'
PY = sys.executable
LAB02_UUID = 'cb9d447f-5fc1-4e42-9358-4db0d7925d83'
BOOT = 'd7a1d856-0f6c-4926-9782-064907e41b68'
GUEST_BOOT = '9f7aec96-4eaa-4d1d-857f-69db19ffa78c'
PATH_RE = re.compile(r'(?<![\w.$/-])/(?:etc|opt|var|sys|proc|run)(?=/)')
RUN = 'lw5-20261201-t1'
OPA, OPB, OPC = 'a' * 32, 'b' * 32, 'c' * 32
PROJECT, MACHINE = '1' * 32, '2' * 32
HELPER_UNIT = 'agents-cloud-helper.service'
sys.path.insert(0, str(LAB))
import checkpoint_io_reliability_fixture as iofix  # noqa: E402


def text(name):
    return (DIR / name).read_text()


def write(path, content, mode=0o644):
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    if isinstance(content, bytes):
        path.write_bytes(content)
    else:
        path.write_text(content)
    os.chmod(str(path), mode)


def shebang(body):
    return '#!%s\n' % PY + body


FAKE_SYSTEMCTL = shebang(r'''import json, os, sys
fake = os.environ['FAKE']
with open(os.path.join(fake, 'calls.log'), 'a') as f:
    f.write('systemctl ' + ' '.join(sys.argv[1:]) + '\n')
a = sys.argv[1:]
if len(a) != 4 or a[0] != 'show' or a[1] != '-p':
    sys.exit(9)
p = os.path.join(fake, 'unit_' + a[3] + '.json')
state = json.load(open(p)) if os.path.exists(p) else {}
for k in a[2].split(','):
    if k in state:
        print('%s=%s' % (k, state[k]))
''')


class Fixture:
    """A relocated root (etc, sys, proc, var, run) and fake binaries; short paths for Unix sockets."""

    def __init__(self, test):
        self.dir = Path(tempfile.mkdtemp(prefix='lw5-', dir='/tmp'))
        test.addCleanup(shutil.rmtree, str(self.dir), True)
        self.root, self.fake, self.bin = self.dir / 'root', self.dir / 'fake', self.dir / 'bin'
        for d in (self.root, self.fake, self.bin):
            d.mkdir(parents=True)
        write(self.root / 'etc/hostname', 'agents-cloud-m0-02\n')
        write(self.root / 'sys/class/dmi/id/product_uuid', LAB02_UUID.upper() + '\n')
        write(self.root / 'proc/sys/kernel/random/boot_id', BOOT + '\n')
        write(self.bin / 'id', '#!/bin/sh\necho "${FAKE_UID:-0}"\n', 0o755)
        write(self.bin / 'systemctl', FAKE_SYSTEMCTL, 0o755)
        self.env = {'PATH': '%s:/usr/bin:/bin:/usr/sbin:/sbin' % self.bin, 'HOME': str(self.dir), 'LC_ALL': 'C',
                    'FAKE': str(self.fake), 'FAKE_ROOT': str(self.root)}
        self.replace = []

    def unit(self, state, name=HELPER_UNIT):
        tmp = self.fake / ('.unit_%s.tmp' % name)
        tmp.write_text(json.dumps(state))
        os.replace(str(tmp), str(self.fake / ('unit_%s.json' % name)))

    def compose(self, name, values):
        t = PATH_RE.sub(lambda m: str(self.root) + m.group(0), text(name))
        for a, b in self.replace:
            if a not in t:
                raise AssertionError('test replacement not found: %r' % a)
            t = t.replace(a, b)
        return ''.join('%s=%s\n' % (k, shlex.quote(v)) for k, v in values.items()) + t

    def run(self, name, values, timeout=120, extra_env=None):
        env = dict(self.env, **(extra_env or {}))
        return subprocess.run([BASH, '-c', self.compose(name, values)], capture_output=True, text=True, timeout=timeout, env=env)

    def start(self, name, values, extra_env=None):
        env = dict(self.env, **(extra_env or {}))
        return subprocess.Popen([BASH, '-c', self.compose(name, values)], stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                text=True, env=env, start_new_session=True)

    def calls(self):
        p = self.fake / 'calls.log'
        return p.read_text().splitlines() if p.exists() else []


def plain(name, values):
    header = ''.join('%s=%s\n' % (k, shlex.quote(v)) for k, v in values.items())
    e = {'PATH': '/usr/bin:/bin:/usr/sbin:/sbin', 'HOME': tempfile.gettempdir(), 'LC_ALL': 'C'}
    return subprocess.run([BASH, '-c', header + text(name)], capture_output=True, text=True, timeout=30, env=e)


def one_json(test, r, code):
    test.assertEqual(r.returncode, code, r.stdout + r.stderr)
    if r.stdout.startswith('refused:'):
        return {'shell_refused': r.stdout.strip()}
    lines = r.stdout.strip().splitlines()
    test.assertEqual(len(lines), 1, r.stdout + r.stderr)
    return json.loads(lines[0])


def python_body(name):
    t = text(name)
    return t[t.index("<<'PY'"):].split('\n', 1)[1].rsplit('\nPY\n', 1)[0]


class Texts(unittest.TestCase):
    def test_python_bodies_and_tools_parse(self):
        for name in ('lw5-helper-kill.sh', 'lw5-stale-grant.sh', 'lw5-dm-fsync.sh'):
            compile(python_body(name), name, 'exec')
            r = subprocess.run([BASH, '-n', str(DIR / name)], capture_output=True, text=True)
            self.assertEqual(r.returncode, 0, r.stderr)
        for name in ('lw5_io_writer.py', 'lw5_helper_busy.py'):
            compile(text(name), name, 'exec')

    def test_the_adapter_holds_no_copy_of_the_reviewed_texts(self):
        t = text('lw5_io_writer.py')
        for piece in ("printf '%08d:%08d:%04096d", 'sync -f', 'head -n "$n"', 'systemd-run', 'RuntimeMaxSec'):
            self.assertNotIn(piece, t)
        self.assertIn('fixture.PROBE_SCRIPT', t)


# ============================================================ G1: lw5_io_writer.py
FAKE_VMCTL = shebang(r'''import base64, json, os, sys
fake = os.environ['FAKE']
sys.path.insert(0, os.environ['LAB'])
import checkpoint_io_reliability_fixture as fx
a = sys.argv[1:]
body = sys.stdin.read()
q = json.loads(body)
with open(os.path.join(fake, 'vmctl.log'), 'a') as f:
    f.write(json.dumps({'argv': a, 'input': q}) + '\n')
if os.path.exists(os.path.join(fake, 'vmctl_fail')):
    sys.stderr.write('request failed\n'); sys.exit(1)
# vmctl binds --request to its machine and input and replays the first result (internal/userclient/guest_exec.go)
req, mach = a[a.index('--request') + 1], a[a.index('--machine') + 1]
bind_p = os.path.join(fake, 'bindings.json')
binds = json.load(open(bind_p)) if os.path.exists(bind_p) else {}
if req in binds:
    if binds[req]['machine'] != mach or binds[req]['body'] != body:
        sys.stderr.write('request name is already bound to different exec inputs or identity\n'); sys.exit(1)
    print(binds[req]['printed']); sys.exit(0)
state_p = os.path.join(fake, 'guest.json')
g = json.load(open(state_p)) if os.path.exists(state_p) else {'boot': os.environ['FAKE_GUEST_BOOT'], 'started': False, 'ack': 0}
argv = q['argv']
code, out = 0, ''
if argv == ['/bin/cat', '/proc/sys/kernel/random/boot_id']:
    out = g['boot'] + '\n'
elif argv[:2] == ['/usr/bin/stat', '-c']:
    out = os.environ.get('FAKE_DEVICES', '2049\n2065\n')
elif argv[:2] == ['/bin/sh', '-c'] and 'echo absent' in argv[2]:
    out = 'present\n' if g['started'] else 'absent\n'
elif argv[:2] == ['/bin/sh', '-c'] and 'systemd-run' in argv[2]:
    g['started'] = True; g['start_argv'] = argv; g['ack'] = 10
    code = int(os.environ.get('FAKE_START_EXIT', '0'))
elif argv[:2] == ['/bin/sh', '-c'] and argv[2] == fx.PROBE_SCRIPT:
    if not g['started']:
        code = 1
    else:
        g['ack'] += int(os.environ.get('FAKE_STEP', '3'))
        d = fx.expected_digest(g['ack'])
        bad = os.path.exists(os.path.join(fake, 'corrupt'))
        out = '\n'.join(['714', '9476', g['boot'], str(g['ack']), d, ('0' * 64) if bad else d, '%d' % __import__('time').time()]) + '\n'
elif argv == ['/bin/systemctl', 'stop', 'agents-cloud-checkpoint-io']:
    g['started'] = False
else:
    code = 127
json.dump(g, open(state_p, 'w'))
res = {'version': 1, 'status': 'completed', 'exit_code': code, 'timed_out': False, 'canceled': False, 'truncated': False,
       'stdout': base64.b64encode(out.encode()).decode()}
printed = json.dumps({'id': 'e' * 32, 'status': 'completed', 'result': res}, indent=2)
binds[req] = {'machine': mach, 'body': body, 'printed': printed}
json.dump(binds, open(bind_p, 'w'))
print(printed)
''')


class IOWriter(unittest.TestCase):
    def setUp(self):
        self.d = Path(tempfile.mkdtemp(prefix='lw5io-', dir='/tmp'))
        self.addCleanup(shutil.rmtree, str(self.d), True)
        self.ev = self.d / 'ev'
        self.ev.mkdir(mode=0o700)
        self.fake = self.d / 'fake'
        self.fake.mkdir()
        self.vmctl = self.d / 'vmctl'
        write(self.vmctl, FAKE_VMCTL, 0o755)
        self.state = self.d / 'state'
        self.state.mkdir(mode=0o700)

    def env(self, action, **extra):
        e = {'PATH': '/usr/bin:/bin', 'FAKE': str(self.fake), 'LAB': str(LAB), 'FAKE_GUEST_BOOT': GUEST_BOOT,
             'LW5_RUN': RUN, 'LW5_ACTION': action, 'LW5_PROJECT': PROJECT, 'LW5_MACHINE': MACHINE,
             'LW5_GUEST_BOOT_ID': GUEST_BOOT, 'LW5_EVIDENCE': str(self.ev),
             'LAB_CONFIRM': '--lab-confirm=%s:%s:%s' % (action, MACHINE, RUN)}
        if action != 'continuity':
            e.update(LW5_VMCTL=str(self.vmctl), LW5_VMCTL_SHA256=hashlib.sha256(self.vmctl.read_bytes()).hexdigest(),
                     LW5_ORIGIN='https://127.0.0.1:18443', LW5_STATE_DIR=str(self.state))
        e.update(extra)
        return {k: v for k, v in e.items() if v is not None}

    def go(self, action, code=0, **extra):
        r = subprocess.run([PY, '-I', str(DIR / 'lw5_io_writer.py')], capture_output=True, text=True, timeout=60,
                           env=self.env(action, **extra))
        self.assertEqual(r.returncode, code, r.stdout + r.stderr)
        lines = r.stdout.strip().splitlines()
        self.assertEqual(len(lines), 1, r.stdout + r.stderr)
        return json.loads(lines[0])

    def fresh_requests(self):
        """A new window: the fake vmctl forgets its request-name bindings (as a new state dir would)."""
        p = self.fake / 'bindings.json'
        if p.exists():
            p.unlink()

    def log(self):
        p = self.fake / 'vmctl.log'
        return [json.loads(l) for l in p.read_text().splitlines()] if p.exists() else []

    def rec(self, name):
        return json.loads((self.ev / 'io-writer' / MACHINE / name).read_text())

    def test_refusals_send_nothing(self):
        cases = [
            dict(LW5_ACTION='go'), dict(LW5_RUN='lw7-20261201-t1'), dict(LW5_MACHINE='Z' * 32), dict(LW5_PROJECT='1' * 31),
            dict(LW5_GUEST_BOOT_ID=GUEST_BOOT.upper()), dict(LAB_CONFIRM='--lab-confirm=start:%s:%s' % (OPA, RUN)),
            dict(LW5_EXTRA='1'), dict(LW5_LABEL='x'), dict(LW5_EVIDENCE='relative'), dict(LW5_VMCTL_SHA256='0' * 64),
            dict(LW5_ORIGIN='http://127.0.0.1:1'), dict(LW5_CA_FILE=str(self.d / 'missing.pem')), dict(LW5_STATE_DIR='state'),
        ]
        for c in cases:
            d = self.go('start', 2, **c)
            self.assertEqual(d['verdict'], 'refused', c)
        os.chmod(str(self.ev), 0o755)
        self.assertIn('0700', self.go('start', 2)['refused'])
        os.chmod(str(self.ev), 0o700)
        self.assertEqual(self.log(), [])
        self.assertFalse((self.ev / 'io-writer').exists())
        self.assertIn('LW5_LABEL', self.go('probe', 2)['refused'])
        self.assertIn('differ', self.go('continuity', 2, LW5_BEFORE='a', LW5_AFTER='a')['refused'])
        self.assertIn('misplaced', self.go('continuity', 2, LW5_BEFORE='a', LW5_AFTER='b', LW5_VMCTL='/x')['refused'])

    def test_start_sends_the_fixture_command_and_verifies_two_probes(self):
        d = self.go('start')
        self.assertEqual(d['verdict'], 'started')
        calls = self.log()
        self.assertEqual([c['input']['argv'][:2] for c in calls][:3],
                         [['/bin/cat', '/proc/sys/kernel/random/boot_id'], ['/usr/bin/stat', '-c'], ['/bin/sh', '-c']])
        starts = [c for c in calls if 'systemd-run' in ' '.join(c['input']['argv'])]
        self.assertEqual(len(starts), 1)
        self.assertIn(iofix.WRITER_SCRIPT, starts[0]['input']['argv'][2])
        import importlib.util
        spec = importlib.util.spec_from_file_location('w', str(DIR / 'lw5_io_writer.py'))
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        self.assertEqual(starts[0]['input']['argv'], mod.reviewed_start_argv())
        for c in calls:
            a = c['argv']
            self.assertEqual(a[:3], ['user', 'exec', '--command-stdin'])
            self.assertEqual(a[a.index('--project') + 1], PROJECT)
            self.assertEqual(a[a.index('--machine') + 1], MACHINE)
            self.assertEqual(c['input']['cwd'], '/')
        self.assertEqual(len({c['argv'][c['argv'].index('--request') + 1] for c in calls}), len(calls))
        self.assertEqual([c['input']['argv'][2] for c in calls[-2:]], [iofix.PROBE_SCRIPT] * 2)
        rec = self.rec('start.json')
        self.assertEqual(rec['verdict'], 'started')
        self.assertTrue((self.ev / 'io-writer' / MACHINE / 'start.intent.json').exists())
        self.assertGreater(rec['observations'][1]['ack'], rec['observations'][0]['ack'])
        # never twice
        n = len(self.log())
        self.assertIn('already recorded', self.go('start', 2)['refused'])
        self.assertEqual(len(self.log()), n)

    def test_start_refuses_a_wrong_boot_shared_filesystem_or_running_writer(self):
        d = self.go('start', 2, FAKE_GUEST_BOOT='0' * 8 + GUEST_BOOT[8:])
        self.assertIn('not LW5_GUEST_BOOT_ID', d['refused'])
        (self.fake / 'guest.json').unlink()
        self.fresh_requests()
        d = self.go('start', 2, FAKE_DEVICES='2049\n2049\n')
        self.assertIn('distinct', d['refused'])
        (self.fake / 'guest.json').write_text(json.dumps({'boot': GUEST_BOOT, 'started': True, 'ack': 4}))
        self.fresh_requests()
        d = self.go('start', 2)
        self.assertIn('already started', d['refused'])
        self.assertFalse(any('systemd-run' in ' '.join(c['input']['argv']) for c in self.log()))
        self.assertFalse((self.ev / 'io-writer' / MACHINE / 'start.intent.json').exists())

    def test_probe_continuity_and_stop(self):
        self.go('start')
        a = self.go('probe', LW5_LABEL='before-k5')
        b = self.go('probe', LW5_LABEL='after-k5')
        self.assertEqual(a['verdict'], 'verified')
        self.assertEqual(a['observation']['root_sha256'], iofix.expected_digest(a['observation']['ack']))
        self.assertIn('already recorded', self.go('probe', 2, LW5_LABEL='before-k5')['refused'])
        c = self.go('continuity', LW5_BEFORE='before-k5', LW5_AFTER='after-k5')
        self.assertEqual(c['verdict'], 'continuity_verified')
        d = self.go('continuity', 4, LW5_BEFORE='after-k5', LW5_AFTER='before-k5')
        self.assertEqual(d['verdict'], 'STOP')
        self.assertIn('did not advance', d['stop'])
        self.assertIn('recorded first', self.go('continuity', 2, LW5_BEFORE='before-k5', LW5_AFTER='nope')['refused'])
        (self.fake / 'corrupt').write_text('1')
        self.assertEqual(self.go('probe', 4, LW5_LABEL='bad-k5')['verdict'], 'STOP')
        (self.fake / 'corrupt').unlink()
        self.assertIn('verified records', self.go('continuity', 2, LW5_BEFORE='before-k5', LW5_AFTER='bad-k5')['refused'])
        s = self.go('stop')
        self.assertEqual(s['verdict'], 'stopped')
        self.assertEqual(self.log()[-1]['input']['argv'], ['/bin/systemctl', 'stop', 'agents-cloud-checkpoint-io'])
        self.assertIn('already recorded', self.go('stop', 2)['refused'])
        names = [c['argv'][c['argv'].index('--request') + 1] for c in self.log()]
        self.assertEqual(len(names), len(set(names)), names)
        self.assertTrue(all(MACHINE in n and len(n) <= 128 for n in names), names)
        self.assertIn('%s-%s-probe-after-k5-probe-1' % (RUN, MACHINE), names)

    def test_a_digest_mismatch_or_a_changed_boot_is_a_recorded_stop(self):
        self.go('start')
        (self.fake / 'corrupt').write_text('1')
        d = self.go('probe', 4, LW5_LABEL='k5-x')
        self.assertEqual(d['verdict'], 'STOP')
        self.assertIn('probe FAILED', d['stop'])
        self.assertEqual(self.rec('probe-k5-x.json')['verdict'], 'STOP')
        (self.fake / 'corrupt').unlink()
        g = json.loads((self.fake / 'guest.json').read_text())
        g['boot'] = '0' * 8 + GUEST_BOOT[8:]
        (self.fake / 'guest.json').write_text(json.dumps(g))
        d = self.go('probe', 4, LW5_LABEL='k5-y')
        self.assertIn('cold boot', d['stop'])
        self.assertIn('not LW5_GUEST_BOOT_ID', self.go('stop', 2)['refused'])

    def test_a_nonzero_guest_exit_or_a_writer_that_does_not_advance_is_a_stop(self):
        d = self.go('start', 4, FAKE_START_EXIT='3')
        self.assertIn('did not complete with exit 0 (start)', d['stop'])
        shutil.rmtree(str(self.ev / 'io-writer'))
        (self.fake / 'guest.json').unlink()
        self.fresh_requests()
        d = self.go('start', 4, FAKE_STEP='0')
        self.assertIn('not advancing', d['stop'])

    def test_a_failed_call_after_the_intent_is_a_stop(self):
        self.go('start')
        (self.fake / 'vmctl_fail').write_text('1')
        d = self.go('probe', 4, LW5_LABEL='p')
        self.assertIn('vmctl exec failed', d['stop'])


# ============================================================ K1/K5: lw5-helper-kill.sh
FAKE_GDB = shebang(r'''import os, re, signal, sys, time
fake = os.environ['FAKE']
script = open(sys.argv[sys.argv.index('-x') + 1]).read()
with open(os.path.join(fake, 'gdb.log'), 'a') as f:
    f.write(' '.join(sys.argv[1:]) + '\n')
open(os.path.join(fake, 'gdb.script'), 'w').write(script)
mode = os.environ.get('FAKE_GDB', 'normal')
if mode == 'nosymbol':
    print('Function "x" not defined.'); sys.exit(1)
pid = int(re.search(r'^attach (\d+)$', script, re.M).group(1))
marks = re.findall(r"open\('([^']+)', 'x'\)\.write\('(\w+)'\)", script)
files = {k: p for p, k in marks}
state = {'interrupted': False}
def on_int(*_):
    state['interrupted'] = True
signal.signal(signal.SIGINT, signal.SIG_IGN if mode == 'stuck' else on_int)
if mode == 'noready':
    time.sleep(120); sys.exit(0)
open(files['ready'], 'x').write('ready')
while True:
    if state['interrupted']:
        open(files['disarmed'], 'x').write('disarmed'); sys.exit(0)
    if os.path.exists(os.path.join(fake, 'hit-now')):
        open(files['hit'], 'x').write('hit')
        if mode != 'nostop':
            os.kill(pid, signal.SIGSTOP)
        sys.exit(0)
    time.sleep(0.01)
''')

HELPER_EXE = b'\x7fELF fake helper binary\n'
SYMBOL_PREFIX = 'github.com/shapehost/shapebox/internal/'


def proc_stat(pid, state, ticks):
    return '%d (agents-cloud-se) %s %s\n' % (pid, state, ' '.join(['1'] * 18 + [str(ticks)] + ['0'] * 10))


class Kernel(threading.Thread):
    """Mirrors a real child process into the fake /proc; on its death plays systemd's restart."""

    def __init__(self, f, proc, ticks=777, restart=True):
        super().__init__(daemon=True)
        self.f, self.proc, self.ticks, self.restart = f, proc, ticks, restart
        self.stop = threading.Event()
        self.states = []

    def real_state(self):
        real = Path('/proc/%d/stat' % self.proc.pid)
        if sys.platform.startswith('linux'):
            try:
                return real.read_text().rsplit(')', 1)[1].split()[0]
            except (OSError, IndexError):
                return None
        r = subprocess.run(['ps', '-o', 'stat=', '-p', str(self.proc.pid)], capture_output=True, text=True)
        s = r.stdout.strip()
        return s[:1] if s else None

    def run(self):
        p = self.f.root / ('proc/%d' % self.proc.pid)
        while not self.stop.is_set():
            if self.proc.poll() is not None:
                shutil.rmtree(str(p), True)
                if self.restart:
                    self.f.unit(dict(self.f.running, MainPID='4999', ExecMainPID=str(self.proc.pid), ExecMainCode='2',
                                     ExecMainStatus='9', NRestarts='1', InvocationID='f' * 32))
                return
            s = self.real_state()
            if s and s != 'Z':
                st = 'T' if s == 'T' else 'S'
                if not self.states or self.states[-1] != st:
                    self.states.append(st)
                tmp = p / '.stat'
                tmp.write_text(proc_stat(self.proc.pid, st, self.ticks))
                os.replace(str(tmp), str(p / 'stat'))
            time.sleep(0.01)


class KillFixture(Fixture):
    def __init__(self, test, leaves=(OPA,), with_gdb=True, argv=('sleep', '600'), exe=HELPER_EXE):
        super().__init__(test)
        if with_gdb:
            write(self.bin / 'gdb', FAKE_GDB, 0o755)
        self.h = self.root / 'sys/fs/cgroup/system.slice/agents-cloud-helper.service'
        for op in leaves:
            write(self.h / 'persistent' / op / 'cgroup.procs', '5000\n')
        write(self.h / 'smoke' / 'cgroup.procs', '')
        (self.h / 'persistent').mkdir(parents=True, exist_ok=True)
        self.proc = subprocess.Popen(list(argv))
        test.addCleanup(self.cleanup)
        pid = self.proc.pid
        write(self.root / ('proc/%d/stat' % pid), proc_stat(pid, 'S', 777))
        write(self.root / ('proc/%d/status' % pid), 'Name:\tagents-cloud-se\nState:\tS\nTracerPid:\t0\n')
        write(self.root / ('proc/%d/exe' % pid), exe)
        write(self.root / ('proc/%d/comm' % pid), 'agents-cloud-se\n')
        write(self.root / 'proc/6001/comm', 'firecracker\n')
        write(self.root / 'proc/6001/cgroup', '0::/system.slice/agents-cloud-helper.service/persistent/%s\n' % OPA)
        self.running = {'MainPID': str(pid), 'ExecMainPID': str(pid), 'ExecMainCode': '0', 'ExecMainStatus': '0',
                        'ActiveState': 'active', 'SubState': 'running', 'Result': 'success', 'NRestarts': '0',
                        'KillMode': 'control-group', 'DropInPaths': '', 'InvocationID': 'e' * 32}
        self.unit(self.running)
        self.ws = self.root / 'var/lib/agents-cloud/ws'
        write(self.root / 'etc/agents-cloud-services/smoke-profile.json', json.dumps({'workspace': str(self.ws)}))
        (self.ws / 'fleet' / OPB / 'persistent-ownership').mkdir(parents=True)
        self.kernel = Kernel(self, self.proc)
        self.kernel.start()
        self.replace = [('GDB_READY_S, DISARM_S, EXIT_WAIT_S, OBSERVE_S, POLL_S = 30, 20, 10, 60, 0.05',
                         'GDB_READY_S, DISARM_S, EXIT_WAIT_S, OBSERVE_S, POLL_S = 3, 5, 3, 1.5, 0.01'),
                        ('arm_s = int(arm_s)\n', 'arm_s = int(arm_s) / 30.0\n')]

    def cleanup(self):
        self.kernel.stop.set()
        if self.proc.poll() is None:
            os.kill(self.proc.pid, signal.SIGCONT)
            self.proc.kill()
        self.proc.wait()

    def state_dir(self):
        return self.root / 'run/agents-cloud-lab/lw5' / RUN

    def hit_later(self, delay=0.1, before=None):
        def later():
            deadline = time.time() + 20
            while not list(self.root.glob('run/agents-cloud-lab/lw5/%s/*.gdb-ready' % RUN)) and time.time() < deadline:
                time.sleep(0.01)
            time.sleep(delay)
            if before:
                before()
            (self.fake / 'hit-now').write_text('1')
        t = threading.Thread(target=later, daemon=True)
        t.start()
        return t


def kill_values(gate='k5', boundary='claim', mode='kill', vms=OPA, **extra):
    v = {'BOOT_ID': BOOT, 'RUN': RUN, 'GATE': gate, 'BOUNDARY': boundary, 'MODE': mode,
         'HELPER_SHA256': hashlib.sha256(HELPER_EXE).hexdigest(), 'VMS': vms, 'ARM_S': '30', 'CF_H1': 'cf-h1-20261201',
         'LAB_CONFIRM': '--lab-confirm=%s:%s:%s' % (gate, boundary, RUN)}
    v.update(extra)
    return v


class HelperKill(unittest.TestCase):
    def test_text_signals_only_the_helper_and_its_gdb_and_writes_no_unit(self):
        body = python_body('lw5-helper-kill.sh')
        kills = re.findall(r'os\.kill\(([^,]+),', body)
        self.assertEqual(sorted(set(kills)), ['gpid', 'pid'])
        self.assertEqual(body.count('signal.SIGKILL'), 1)
        for bad in ('daemon-reload', 'restart', "'start'", 'set-property', '.service.d', 'killpg'):
            self.assertNotIn(bad, body)
        self.assertIn("'show', '-p'", body)

    def test_shell_refusals_do_nothing(self):
        f = KillFixture(self)
        bad = [dict(BOOT_ID='x'), dict(RUN='lw7-20261201-t1'), dict(GATE='k3'), dict(gate='k1', boundary='claim'),
               dict(BOUNDARY='contained-launch'), dict(MODE='restore'), dict(HELPER_SHA256='0' * 63),
               dict(VMS='a' * 31), dict(VMS=','.join([OPA] * 5)), dict(ARM_S='29'), dict(ARM_S='901'), dict(CF_H1=''),
               dict(CF_H1='a b'), dict(LAB_CONFIRM='--lab-confirm=k5:claim:lw5-20261201-t2')]
        for b in bad:
            gate, boundary = b.pop('gate', 'k5'), b.pop('boundary', 'claim')
            d = one_json(self, f.run('lw5-helper-kill.sh', kill_values(gate, boundary, **b)), 2)
            self.assertIn('shell_refused', d, b)
        for env, why in (({'FAKE_UID': '1000'}, 'root'),):
            r = f.run('lw5-helper-kill.sh', kill_values(), extra_env=env)
            self.assertIn(why, r.stdout)
        write(f.root / 'etc/hostname', 'lab01\n')
        self.assertIn('hostname', f.run('lw5-helper-kill.sh', kill_values()).stdout)
        write(f.root / 'etc/hostname', 'agents-cloud-m0-02\n')
        write(f.root / 'proc/sys/kernel/random/boot_id', GUEST_BOOT + '\n')
        self.assertIn('BOOT_ID', f.run('lw5-helper-kill.sh', kill_values()).stdout)
        g = KillFixture(self, with_gdb=False)
        g.env['PATH'] = '%s:/usr/bin:/bin' % g.bin
        if shutil.which('gdb', path='/usr/bin:/bin') is None:
            self.assertIn('gdb is not installed', g.run('lw5-helper-kill.sh', kill_values()).stdout)
        self.assertFalse((f.root / 'run').exists())
        self.assertFalse((f.fake / 'gdb.log').exists())

    def test_prechecks_refuse_before_arming(self):
        def check(mutate, why, vms=OPA, **extra):
            f = KillFixture(self)
            mutate(f)
            d = one_json(self, f.run('lw5-helper-kill.sh', kill_values(vms=vms, **extra)), 2)
            self.assertIn(why, d['refused'])
            self.assertFalse((f.state_dir() / 'k5-claim.arm.json').exists())
            self.assertFalse((f.fake / 'gdb.log').exists())
            self.assertEqual(f.kernel.real_state(), 'S')
        check(lambda f: f.unit(dict(f.running, DropInPaths='/etc/systemd/system/agents-cloud-helper.service.d/91.conf')), 'drop-in')
        check(lambda f: f.unit(dict(f.running, KillMode='process')), 'KillMode')
        check(lambda f: f.unit(dict(f.running, SubState='auto-restart')), 'not active/running')
        check(lambda f: write(f.root / ('proc/%d/exe' % f.proc.pid), b'other'), 'HELPER_SHA256')
        check(lambda f: write(f.root / ('proc/%d/status' % f.proc.pid), 'TracerPid:\t42\n'), 'already traced')
        check(lambda f: None, 'not VMS', vms=OPB)
        check(lambda f: None, 'not VMS', vms='none')
        check(lambda f: write(f.h / 'smoke' / 'x' / 'cgroup.procs', '77\n'), 'smoke')

    def test_k5_kill_at_the_boundary_then_observe(self):
        f = KillFixture(self)
        f.hit_later()
        d = one_json(self, f.run('lw5-helper-kill.sh', kill_values()), 0)
        self.assertEqual(d['verdict'], 'killed')
        self.assertEqual(d['symbol'], SYMBOL_PREFIX + 'checkpoint.(*Store).ClaimResume')
        self.assertIn('injected_fault', d)
        self.assertIsNotNone(f.proc.poll())
        self.assertEqual(f.proc.returncode, -signal.SIGKILL)
        self.assertIn('T', f.kernel.states)
        self.assertEqual(d['observed'][-1]['unit']['NRestarts'], '1')
        self.assertEqual(d['vmms_at_boundary'][0]['comm'], 'firecracker')
        script = (f.fake / 'gdb.script').read_text()
        lines = script.splitlines()
        self.assertLess(lines.index("break '%s'" % d['symbol']), lines.index('attach %d' % f.proc.pid))
        self.assertIn('set breakpoint pending off', lines)
        self.assertEqual(lines[lines.index('continue') + 2:], ['delete', 'detach', 'quit'])
        res = json.loads((f.state_dir() / 'k5-claim.result.json').read_text())
        self.assertEqual(res['verdict'], 'killed')
        self.assertEqual(stat.S_IMODE((f.state_dir() / 'k5-claim.gdb').stat().st_mode), 0o600)
        # never twice
        d = one_json(self, f.run('lw5-helper-kill.sh', kill_values()), 2)
        self.assertIn('already recorded', d.get('refused', '') + d.get('shell_refused', ''))

    def test_each_boundary_names_one_fixed_symbol(self):
        body = python_body('lw5-helper-kill.sh')
        want = {'contained-launch': 'hostruntime.(*persistentSession).recordLaunchedOwnership',
                'capture': 'hostruntime.(*persistentSession).CaptureCheckpoint',
                'vmm-exit': 'hostruntime.(*persistentSession).CheckpointExit',
                'claim': 'checkpoint.(*Store).ClaimResume',
                'snapshot-load': 'hostruntime.loadCheckpointPausedNetwork',
                'guest-ready': 'hostruntime.checkpointClockReady'}
        for b, sym in want.items():
            self.assertIn("'%s': '%s%s'" % (b, SYMBOL_PREFIX, sym), body)
        root = LAB.parents[1]
        for sym in want.values():
            pkg, fn = sym.split('.', 1)
            fn = fn.split(').')[-1].lstrip('(*')
            src = ''.join(p.read_text() for p in (root / 'internal' / pkg).glob('*.go') if not p.name.endswith('_test.go'))
            self.assertRegex(src, r'\nfunc (\([^)]*\) )?%s\(' % re.escape(fn), sym)

    def test_not_reached_disarms_and_leaves_the_helper_running(self):
        f = KillFixture(self)
        d = one_json(self, f.run('lw5-helper-kill.sh', kill_values()), 3)
        self.assertEqual(d['verdict'], 'not_reached')
        self.assertEqual(d['disarm'], 'detached')
        self.assertIsNone(f.proc.poll())
        self.assertEqual(f.kernel.real_state(), 'S')
        self.assertTrue((f.state_dir() / 'k5-claim.gdb-disarmed').exists())

    def test_a_missing_symbol_refuses_after_arming_without_change(self):
        f = KillFixture(self)
        d = one_json(self, f.run('lw5-helper-kill.sh', kill_values(), extra_env={'FAKE_GDB': 'nosymbol'}), 2)
        self.assertIn('symbol is missing', d['refused'])
        self.assertIsNone(f.proc.poll())
        self.assertEqual(json.loads((f.state_dir() / 'k5-claim.result.json').read_text())['verdict'], 'refused')

    def test_gdb_that_never_arms_or_never_detaches_is_a_stop(self):
        f = KillFixture(self)
        d = one_json(self, f.run('lw5-helper-kill.sh', kill_values(), extra_env={'FAKE_GDB': 'noready'}), 4)
        self.assertEqual(d['verdict'], 'gdb_not_ready_STOP')
        f = KillFixture(self)
        d = one_json(self, f.run('lw5-helper-kill.sh', kill_values(), extra_env={'FAKE_GDB': 'stuck'}, timeout=60), 4)
        self.assertEqual(d['verdict'], 'disarm_FAILED')
        self.assertEqual(d['disarm'], 'gdb_did_not_exit_STOP')
        subprocess.run(['pkill', '-f', str(f.fake)], capture_output=True)

    def test_k1_kills_only_with_one_unlaunched_contained_operation(self):
        f = KillFixture(self, leaves=())
        po = f.ws / 'fleet' / OPB / 'persistent-ownership'

        def prepare():
            for n in (OPC + '.prepared.json', OPC + '.containment.json'):
                write(po / n, '{}')
        f.hit_later(before=prepare)
        d = one_json(self, f.run('lw5-helper-kill.sh', kill_values('k1', 'contained-launch', vms='none')), 0)
        self.assertEqual(d['verdict'], 'killed')
        self.assertEqual(d['operation'], {'owner': OPB, 'operation': OPC})
        self.assertEqual(d['symbol'], SYMBOL_PREFIX + 'hostruntime.(*persistentSession).recordLaunchedOwnership')

    def test_k1_unverified_boundary_continues_the_helper_and_kills_nothing(self):
        for files in ((OPC + '.prepared.json',), (OPC + '.prepared.json', OPC + '.containment.json', OPC + '.launched.json')):
            f = KillFixture(self, leaves=())
            po = f.ws / 'fleet' / OPB / 'persistent-ownership'
            f.hit_later(before=lambda: [write(po / n, '{}') for n in files])
            d = one_json(self, f.run('lw5-helper-kill.sh', kill_values('k1', 'contained-launch', vms='none')), 3)
            self.assertEqual(d['outcome'], 'boundary_unverified_helper_continued')
            self.assertTrue(d['helper_continued'])
            time.sleep(0.1)
            self.assertIsNone(f.proc.poll())
            self.assertEqual(f.kernel.real_state(), 'S')
        # an old prepared record (before the arming) does not count
        f = KillFixture(self, leaves=())
        po = f.ws / 'fleet' / OPB / 'persistent-ownership'
        for n in (OPC + '.prepared.json', OPC + '.containment.json'):
            write(po / n, '{}')
            os.utime(str(po / n), (time.time() - 60, time.time() - 60))
        f.hit_later()
        d = one_json(self, f.run('lw5-helper-kill.sh', kill_values('k1', 'contained-launch', vms='none')), 3)
        self.assertIn('found 0', d['boundary_unverified'])

    def test_two_unlaunched_operations_or_a_helper_that_did_not_stop_are_not_killed(self):
        f = KillFixture(self, leaves=())
        po = f.ws / 'fleet' / OPB / 'persistent-ownership'
        f.hit_later(before=lambda: [write(po / (op + s), '{}') for op in (OPA, OPC) for s in ('.prepared.json', '.containment.json')])
        d = one_json(self, f.run('lw5-helper-kill.sh', kill_values('k1', 'contained-launch', vms='none')), 3)
        self.assertIn('found 2', d['boundary_unverified'])
        self.assertIsNone(f.proc.poll())
        f = KillFixture(self)
        f.hit_later()
        d = one_json(self, f.run('lw5-helper-kill.sh', kill_values(), extra_env={'FAKE_GDB': 'nostop'}), 3)
        self.assertIn('not stopped', d['boundary_unverified'])
        time.sleep(0.1)
        self.assertIsNone(f.proc.poll())

    def test_a_replaced_main_pid_at_the_boundary_is_not_killed(self):
        f = KillFixture(self)
        f.hit_later(before=lambda: f.unit(dict(f.running, MainPID='4242')))
        d = one_json(self, f.run('lw5-helper-kill.sh', kill_values()), 3)
        self.assertIn('MainPID changed', d['boundary_unverified'])
        time.sleep(0.1)
        self.assertIsNone(f.proc.poll())
        self.assertEqual(f.kernel.real_state(), 'S')

    def test_a_signal_while_armed_disarms_and_exits_4(self):
        f = KillFixture(self)
        f.replace[1] = ('arm_s = int(arm_s)\n', 'arm_s = int(arm_s)\n')
        p = f.start('lw5-helper-kill.sh', kill_values())
        deadline = time.time() + 10
        while not (f.state_dir() / 'k5-claim.gdb-ready').exists() and time.time() < deadline:
            time.sleep(0.02)
        os.killpg(p.pid, signal.SIGTERM)
        out, err = p.communicate(timeout=30)
        d = json.loads(out.strip().splitlines()[-1])
        self.assertEqual((d['verdict'], d['exit'], d['signal']), ('interrupted', 4, 'SIGTERM'))
        self.assertEqual(d['disarm'], 'detached')
        self.assertIsNone(f.proc.poll())

    def test_continue_path(self):
        f = KillFixture(self)
        d = one_json(self, f.run('lw5-helper-kill.sh', kill_values(mode='continue')), 2)
        self.assertIn('no arming', d['refused'])
        # an interrupted run: armed, gdb hit, payload gone; the helper stays stopped
        f.state_dir().mkdir(parents=True)
        arm = {'run': RUN, 'gate': 'k5', 'boundary': 'claim', 'helper': {'pid': f.proc.pid, 'start_ticks': 777},
               'gdb_script': str(f.state_dir() / 'k5-claim.gdb')}
        write(f.state_dir() / 'k5-claim.arm.json', json.dumps(arm))
        os.kill(f.proc.pid, signal.SIGSTOP)
        time.sleep(0.2)
        d = one_json(self, f.run('lw5-helper-kill.sh', kill_values(mode='continue')), 0)
        self.assertEqual(d['verdict'], 'continued')
        self.assertEqual(f.kernel.real_state(), 'S')
        d = one_json(self, f.run('lw5-helper-kill.sh', kill_values(mode='continue')), 2)
        self.assertIn('already ran', d['refused'])
        # another process (another start time) under the recorded PID is never continued
        h = KillFixture(self)
        h.state_dir().mkdir(parents=True)
        write(h.state_dir() / 'k5-claim.arm.json', json.dumps(dict(arm, helper={'pid': h.proc.pid, 'start_ticks': 778})))
        os.kill(h.proc.pid, signal.SIGSTOP)
        time.sleep(0.2)
        d = one_json(self, h.run('lw5-helper-kill.sh', kill_values(mode='continue')), 0)
        self.assertEqual(d['verdict'], 'nothing_to_continue')
        self.assertEqual(h.kernel.real_state(), 'T')
        # a finished run has nothing to continue
        g = KillFixture(self)
        g.hit_later()
        one_json(self, g.run('lw5-helper-kill.sh', kill_values()), 0)
        d = one_json(self, g.run('lw5-helper-kill.sh', kill_values(mode='continue')), 2)
        self.assertIn('recorded its result', d['refused'])


# ============================================================ K2: lw5-stale-grant.sh
class FakeHelper(threading.Thread):
    def __init__(self, path, status=409, cause='{"stage":"manager_projection","class":"recovery_required"}', on_request=None):
        super().__init__(daemon=True)
        self.path, self.status, self.cause, self.on_request = path, status, cause, on_request
        self.requests = []
        Path(path).parent.mkdir(parents=True, exist_ok=True)
        self.s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.s.bind(path)
        os.chmod(path, 0o777)
        self.s.listen(4)
        self.s.settimeout(0.2)
        self.stop = threading.Event()

    def close(self):
        self.stop.set()
        self.join(5)
        self.s.close()

    def run(self):
        while not self.stop.is_set():
            try:
                c, _ = self.s.accept()
            except socket.timeout:
                continue
            data = b''
            c.settimeout(5)
            while b'\r\n\r\n' not in data:
                data += c.recv(65536)
            head, _, body = data.partition(b'\r\n\r\n')
            n = int(re.search(rb'Content-Length: (\d+)', head).group(1))
            while len(body) < n:
                body += c.recv(65536)
            self.requests.append((head.decode(), body))
            if self.on_request:
                self.on_request()
            text_ = b'checkpoint unavailable; inspect owned journal\n'
            c.sendall(b'HTTP/1.1 %d X\r\nContent-Type: text/plain\r\nX-Agents-Cloud-Failure-Cause: %s\r\nContent-Length: %d\r\n\r\n'
                      % (self.status, self.cause.encode(), len(text_)) + text_)
            c.close()


def iso(t):
    return time.strftime('%Y-%m-%dT%H:%M:%S', time.gmtime(t)) + '.%06dZ' % int((t % 1) * 1e6)


class GrantFixture(Fixture):
    def __init__(self, test, status=409, on_request=None, issued=-5.0, expires=25.0,
                 cause='{"stage":"manager_projection","class":"recovery_required"}'):
        super().__init__(test)
        self.ws = self.root / 'var/lib/agents-cloud/ws'
        self.fleet = self.ws / 'fleet' / OPB
        write(self.root / 'etc/agents-cloud-services/smoke-profile.json', json.dumps({'workspace': str(self.ws)}))
        uid = os.getuid() or 65533
        gid = os.getgid() or 65533
        write(self.root / 'etc/agents-cloud-services/helper.json', json.dumps({'allowed_uid': uid, 'socket_gid': gid}))
        self.pc = self.fleet / 'persistent-checkpoints'
        write(self.pc / (OPA + '.abort-intent.json'), '{}')
        write(self.pc / (OPC + '.suspended.json'), '{}')
        write(self.fleet / 'persistent-ownership' / (OPC + '.prepared.json'), '{}')
        art = self.fleet / 'checkpoint-artifacts'
        write(art / (OPC + '.ownership.json'), '{"phase":"source_exited"}')
        write(art / OPC / 'manifest.json', '{}')
        write(art / OPC / 'memory.bin', 'm' * 100)
        (self.root / 'sys/fs/cgroup/system.slice/agents-cloud-helper.service/persistent').mkdir(parents=True)
        self.unit({'ActiveState': 'active', 'SubState': 'running'})
        now = time.time()
        self.request(issued=now + issued, expires=now + expires)
        self.helper = FakeHelper(str(self.root / 'run/agents-cloud-helper/helper.sock'), status, cause=cause, on_request=on_request)
        self.helper.start()
        test.addCleanup(self.helper.close)
        if os.getuid() == 0:  # the payload's client runs as the helper's client UID: let it reach the socket
            os.chmod(str(self.dir), 0o755)
        self.replace = [('st.st_uid != 0', 'st.st_uid != %d' % os.getuid())]

    def request(self, issued, expires, op=OPA, scope='linux_checkpoint_resume', version=5, extra=None):
        q = {'command': {'version': version, 'checkpoint_resume': {'identity': {'operation_id': op},
                                                                   'manifest': {'checkpoint_id': OPC}}},
             'grant': {'payload': {'scope': scope, 'operation_id': op, 'issued_at': iso(issued), 'expires_at': iso(expires),
                                   'command_sha256': 'd' * 64}, 'signature': 'sig'}}
        if extra:
            q.update(extra)
        self.body = json.dumps(q).encode()
        p = self.root / 'run/agents-cloud-lab/lw5' / RUN / 'k2-request.json'
        write(p, self.body, 0o600)
        os.utime(str(self.pc / (OPA + '.abort-intent.json')), (time.time(), time.time()))

    def values(self, **extra):
        """The prepended values; REQUEST_SHA256=None means the hash of the current request file."""
        v = {'BOOT_ID': BOOT, 'RUN': RUN, 'OPERATION': OPA, 'OWNER': OPB, 'REQUEST_SHA256': None,
             'LAB_CONFIRM': '--lab-confirm=k2:%s:%s' % (OPA, RUN)}
        v.update(extra)
        if v['REQUEST_SHA256'] is None:
            v['REQUEST_SHA256'] = hashlib.sha256(self.body).hexdigest()
        return v


class StaleGrant(unittest.TestCase):
    def test_text_sends_one_request_to_one_path(self):
        body = python_body('lw5-stale-grant.sh')
        self.assertEqual(body.count('s.sendall('), 1)
        self.assertEqual(body.count('= present('), 1)
        self.assertIn("PATH = '/v1/linux-runtime/checkpoint/resume'", body)
        self.assertNotIn("'grant']", body.split('# ---------- the one presentation')[1])

    def test_refused_before_claim_with_nothing_changed(self):
        f = GrantFixture(self)
        d = one_json(self, f.run('lw5-stale-grant.sh', f.values()), 0)
        self.assertEqual(d['verdict'], 'refused_before_claim')
        self.assertEqual(d['reply']['status'], 409)
        self.assertIn('recovery_required', d['reply']['failure_cause'])
        self.assertEqual(d['changed'], [])
        self.assertEqual(len(f.helper.requests), 1)
        head, body = f.helper.requests[0]
        self.assertTrue(head.startswith('POST /v1/linux-runtime/checkpoint/resume HTTP/1.1\r\n'))
        self.assertEqual(body, f.body)
        self.assertNotIn('sig', json.dumps(d))
        res = json.loads((f.root / 'run/agents-cloud-lab/lw5' / RUN / 'k2.result.json').read_text())
        self.assertEqual(res['verdict'], 'refused_before_claim')
        d = one_json(self, f.run('lw5-stale-grant.sh', f.values()), 2)
        self.assertIn('already recorded', d['refused'])
        self.assertEqual(len(f.helper.requests), 1)

    def test_outcomes(self):
        f = GrantFixture(self, status=200)
        self.assertEqual(one_json(self, f.run('lw5-stale-grant.sh', f.values()), 4)['verdict'], 'resume_accepted_after_fence_STOP')
        f = GrantFixture(self, status=403)
        self.assertEqual(one_json(self, f.run('lw5-stale-grant.sh', f.values()), 3)['verdict'], 'grant_refused_fence_not_tested')
        f = GrantFixture(self, cause='{"stage":"manager_fence","class":"recovery_required"}')
        self.assertEqual(one_json(self, f.run('lw5-stale-grant.sh', f.values()), 0)['verdict'], 'refused_before_claim')
        for other in ('{"stage":"manager_source","class":"busy"}', '{"stage":"manager_profile","class":"recovery_required"}',
                      '{"stage":"manager_projection","class":"busy"}', 'not json', ''):
            f = GrantFixture(self, cause=other)
            self.assertEqual(one_json(self, f.run('lw5-stale-grant.sh', f.values()), 3)['verdict'], 'refused_not_by_the_fence_not_tested', other)
        g = {}
        f = GrantFixture(self, on_request=lambda: write(g['f'].pc / (OPA + '.resume-intent.json'), '{}'))
        g['f'] = f
        d = one_json(self, f.run('lw5-stale-grant.sh', f.values()), 4)
        self.assertEqual(d['verdict'], 'refused_but_state_changed_STOP')
        self.assertEqual(d['changed'], ['persistent_checkpoints'])
        f = GrantFixture(self, on_request=lambda: write(g['h'].fleet / 'checkpoint-artifacts' / OPC / 'memory.bin', 'x'))
        g['h'] = f
        self.assertEqual(one_json(self, f.run('lw5-stale-grant.sh', f.values()), 4)['changed'], ['artifact_listing_sha256'])

    def test_refusals_send_nothing(self):
        def check(why, setup=None, code=2, **vals):
            f = GrantFixture(self)
            if setup:
                setup(f)
            d = one_json(self, f.run('lw5-stale-grant.sh', f.values(**{k: v for k, v in vals.items() if v is not None})), code)
            self.assertIn(why, d.get('refused', '') + d.get('shell_refused', ''))
            self.assertEqual(f.helper.requests, [])
        check('OPERATION must', OPERATION='x')
        check('LAB_CONFIRM', LAB_CONFIRM='--lab-confirm=k2:%s:%s' % (OPB, RUN))
        check('REQUEST_SHA256', REQUEST_SHA256='0' * 64)
        check('version-5', lambda f: f.request(time.time() - 5, time.time() + 25, version=4), REQUEST_SHA256=None)
        check('not a version-5', lambda f: f.request(time.time() - 5, time.time() + 25, op=OPB), REQUEST_SHA256=None)
        check('grant is not', lambda f: f.request(time.time() - 5, time.time() + 25, scope='linux_checkpoint_abort'), REQUEST_SHA256=None)
        check('exactly', lambda f: f.request(time.time() - 5, time.time() + 25, extra={'x': 1}), REQUEST_SHA256=None)
        check('expires in', lambda f: f.request(time.time() - 28, time.time() + 1), REQUEST_SHA256=None)
        check('at or after the fence', lambda f: f.request(time.time() + 2, time.time() + 25), REQUEST_SHA256=None)
        check('no abort fence', lambda f: (f.pc / (OPA + '.abort-intent.json')).unlink())
        check('not a regular file', lambda f: ((f.pc / (OPA + '.abort-intent.json')).unlink(), (f.pc / (OPA + '.abort-intent.json')).mkdir()))
        check('resume intent', lambda f: write(f.pc / (OPA + '.resume-intent.json'), '{}'))
        check('leaf', lambda f: (f.root / 'sys/fs/cgroup/system.slice/agents-cloud-helper.service/persistent' / OPA).mkdir())
        check('ownership record', lambda f: (f.fleet / 'checkpoint-artifacts' / (OPC + '.ownership.json')).unlink())
        check('not active', lambda f: f.unit({'ActiveState': 'failed', 'SubState': 'failed'}))
        check('0600', lambda f: os.chmod(str(f.root / 'run/agents-cloud-lab/lw5' / RUN / 'k2-request.json'), 0o644))
        check('service IDs', lambda f: write(f.root / 'etc/agents-cloud-services/helper.json', json.dumps({'allowed_uid': 0, 'socket_gid': 0})))



# ============================================================ K4: lw5_helper_busy.py
FAKE_CLIENT = shebang(r'''import hashlib, json, os, sys, time
fake = os.environ['FAKE']
a = sys.argv[1:]
with open(os.path.join(fake, 'client.log'), 'a') as f:
    f.write(json.dumps(a) + '\n')
mode = a[a.index('-mode') + 1]
behave = os.environ.get('FAKE_CLIENT', 'normal')
def emit(d):
    sys.stdout.write(json.dumps(d) + '\n'); sys.stdout.flush()
data = {'action': 'put', 'name': 'lw5-busy-' + os.environ['LW5_RUN'], 'size': 1 << 20, 'max_bytes': 0,
        'content_sha256': hashlib.sha256(b'A' * (1 << 20)).hexdigest()}
def release(tid):
    receipt = {'state': 'released', 'transfer_id': tid}
    transfer = {'id': tid, 'input': data, 'phase': 'released', 'receipt': receipt}
    if behave == 'badreceipt':
        receipt['transfer_id'] = 'e' * 32
    if behave == 'descriptor':
        transfer['descriptor'] = {'secret': 'x'}
    emit({'event': 'released', 'transfer': transfer, 'secret': 'x'})
    sys.exit(1 if behave == 'badexit' else 0)
print('private diagnostic', file=sys.stderr)
if mode == 'release':
    tid = a[a.index('-transfer-id') + 1]
    release(tid)
data['name'] = a[a.index('-name') + 1]
if behave == 'wrongname':
    data['name'] += '-other'
t = {'id': 'f' * 32, 'phase': 'pending_discovery', 'input': data}
emit({'event': 'admitted', 'transfer': t})
if behave == 'noopen':
    time.sleep(120); sys.exit(1)
if behave == 'duplicate':
    emit({'event': 'admitted', 'transfer': dict(t, id='e' * 32)})
partial = dict(t, phase='allocated', descriptor={'secret': 'x'})
if behave == 'wrongpartial':
    partial['id'] = 'e' * 32
emit({'event': 'partial_sent', 'transfer': partial, 'bytes': 1 if behave == 'short' else 65536,
      'sha256': '0' * 64 if behave == 'wronghash' else hashlib.sha256(b'A' * 65536).hexdigest()})
if behave == 'close':
    time.sleep(0.3)
    emit({'event': 'stream_closed', 'transfer_id': t['id']}); sys.exit(0)
line = sys.stdin.readline().strip()
with open(os.path.join(fake, 'client.log'), 'a') as f:
    f.write(json.dumps({'stdin': line}) + '\n')
if line == 'cancel' and behave != 'norelease':
    release('e' * 32 if behave == 'otherid' else t['id'])
sys.exit(1)
''')


class HelperBusy(unittest.TestCase):
    def setUp(self):
        self.d = Path(tempfile.mkdtemp(prefix='lw5busy-', dir='/tmp'))
        self.addCleanup(shutil.rmtree, str(self.d), True)
        self.ev = self.d / 'ev'
        self.ev.mkdir(mode=0o700)
        self.fake = self.d / 'fake'
        self.fake.mkdir()
        self.client = self.d / 'warm-file-client'
        write(self.client, FAKE_CLIENT, 0o755)
        write(self.d / 'ca.pem', 'pem')
        (self.d / 'state').mkdir(mode=0o700)

    def env(self, **extra):
        e = {'PATH': '/usr/bin:/bin', 'FAKE': str(self.fake), 'LW5_RUN': RUN, 'LW5_PROJECT': PROJECT, 'LW5_MACHINE': MACHINE,
             'LAB_CONFIRM': '--lab-confirm=k4-busy:%s:%s' % (MACHINE, RUN), 'LW5_EVIDENCE': str(self.ev),
             'LW5_CLIENT': str(self.client), 'LW5_CLIENT_SHA256': hashlib.sha256(self.client.read_bytes()).hexdigest(),
             'LW5_ORIGIN': 'https://127.0.0.1:18443', 'LW5_CA_FILE': str(self.d / 'ca.pem'), 'LW5_STATE_DIR': str(self.d / 'state'),
             'LW5_HOLD_S': '10'}
        e.update(extra)
        return {k: v for k, v in e.items() if v is not None}

    def go(self, code, hold_scale=True, interrupt_at_admission=False, late=False, **extra):
        src = text('lw5_helper_busy.py')
        if late:
            # Leave every line queued for the bounded cleanup path.
            line = "e = c.event(max(0.1, OPEN_WAIT_S - (time.monotonic() - t0)))"
            self.assertEqual(src.count(line), 1)
            src = src.replace(line, "e = None")
        if interrupt_at_admission:
            # Signal this disposable script at the exact admission boundary.
            line = "\n                doc['transfer_id'] = tid"
            self.assertEqual(src.count(line), 1)
            src = src.replace(line, line + "; signal.raise_signal(signal.SIGTERM)")
        if hold_scale:
            src = src.replace("while time.monotonic() - t1 < v['hold_s']:", "while time.monotonic() - t1 < v['hold_s'] / 20.0:")
        script = self.d / 'busy.py'
        script.write_text(src)
        r = subprocess.run([PY, '-I', str(script)], capture_output=True, text=True, timeout=60, env=self.env(**extra))
        self.assertEqual(r.returncode, code, r.stdout + r.stderr)
        lines = r.stdout.strip().splitlines()
        return [json.loads(l) for l in lines]

    def client_log(self):
        p = self.fake / 'client.log'
        return [json.loads(l) for l in p.read_text().splitlines()] if p.exists() else []

    def test_refusals_start_nothing(self):
        for c in (dict(LW5_RUN='x'), dict(LW5_MACHINE='g' * 32), dict(LAB_CONFIRM='--lab-confirm=k4:%s:%s' % (MACHINE, RUN)),
                  dict(LW5_ORIGIN='https://lab02.example:443'), dict(LW5_HOLD_S='9'), dict(LW5_HOLD_S='151'),
                  dict(LW5_CLIENT_SHA256='0' * 64), dict(LW5_CA_FILE='ca.pem'), dict(LW5_OTHER='1'),
                  dict(LW5_STATE_DIR=str(self.d / 'nope'))):
            out = self.go(2, **c)
            self.assertEqual(out[-1]['verdict'], 'refused', c)
        self.assertEqual(self.client_log(), [])
        self.assertFalse((self.ev / 'k4').exists())

    def test_hold_then_release_of_its_own_transfer(self):
        out = self.go(0)
        events = [o.get('event') for o in out[:-1]]
        self.assertEqual(events, ['busy_held', 'busy_released'])
        d = out[-1]
        self.assertEqual(d['verdict'], 'held_and_released')
        want_request = hashlib.sha256(('lw5-k4-busy:%s:%s' % (RUN, MACHINE)).encode()).hexdigest()[:32]
        self.assertEqual((d['request'], d['name'], d['transfer_id']), (want_request, 'lw5-busy-' + RUN, 'f' * 32))
        log = self.client_log()
        a = log[0]
        self.assertEqual(a[a.index('-mode') + 1], 'hold')
        self.assertEqual(a[a.index('-request') + 1], want_request)
        self.assertEqual(a[a.index('-machine') + 1], MACHINE)
        self.assertEqual(log[1], {'stdin': 'cancel'})
        self.assertNotIn('secret', json.dumps(d))
        rec = json.loads((self.ev / 'k4' / MACHINE / 'busy.json').read_text())
        self.assertEqual(rec['verdict'], 'held_and_released')
        self.assertIn('already recorded', self.go(2)[-1]['refused'])

    def test_an_early_close_releases_its_own_transfer_and_stops(self):
        d = self.go(4, FAKE_CLIENT='close', LW5_HOLD_S='60')[-1]
        self.assertEqual(d['verdict'], 'STOP')
        self.assertIn('closed while holding', d['stop'])
        rel = [a for a in self.client_log() if isinstance(a, list) and a[a.index('-mode') + 1] == 'release']
        self.assertEqual(len(rel), 1)
        self.assertEqual(rel[0][rel[0].index('-transfer-id') + 1], 'f' * 32)
        self.assertEqual(d['release_after_stop'], {'exit': 0, 'verified': True})
        self.assertNotIn('secret', json.dumps(d))
        self.assertNotIn('private diagnostic', json.dumps(d))

    def test_partial_frame_must_match_one_admission(self):
        for mode in ('wrongpartial', 'duplicate', 'short', 'wronghash', 'wrongname'):
            with self.subTest(mode=mode):
                out = self.go(4, FAKE_CLIENT=mode)
                self.assertEqual(len(out), 1)
                self.assertEqual(out[0]['verdict'], 'STOP')
                for args in self.client_log():
                    if isinstance(args, list) and '-transfer-id' in args:
                        self.assertNotEqual(mode, 'wrongname')
                        self.assertEqual(args[args.index('-transfer-id') + 1], 'f' * 32)
                shutil.rmtree(str(self.ev / 'k4'))
                (self.fake / 'client.log').unlink()

    def test_receipt_identity_and_client_success_are_required(self):
        for mode in ('badreceipt', 'descriptor', 'badexit'):
            with self.subTest(mode=mode):
                out = self.go(4, FAKE_CLIENT=mode)
                self.assertEqual([o.get('event') for o in out[:-1]], ['busy_held'])
                self.assertFalse(out[-1]['release_after_stop']['verified'])
                self.assertNotIn('secret', json.dumps(out))
                shutil.rmtree(str(self.ev / 'k4'))

    def test_a_failed_release_is_a_stop(self):
        d = self.go(4, FAKE_CLIENT='norelease')[-1]
        self.assertIn('not released', d['stop'])
        shutil.rmtree(str(self.ev / 'k4'))
        d = self.go(4, FAKE_CLIENT='otherid')[-1]
        self.assertIn('not released', d['stop'])

    def test_interruption_before_partial_drains_the_release(self):
        out = self.go(4, interrupt_at_admission=True)
        self.assertEqual(len(out), 1)
        self.assertIn('interrupted SIGTERM', out[0]['stop'])
        self.assertTrue(out[0]['released_on_stop'])
        self.assertNotIn('release_after_stop', out[0])
        self.assertEqual([e['event'] for e in out[0]['events']], ['admitted', 'partial_sent', 'released'])

    def test_timeout_before_admission_never_claims_a_hold(self):
        for mode in ('normal', 'wrongname'):
            with self.subTest(mode=mode):
                out = self.go(4, late=True, FAKE_CLIENT=mode)
                self.assertEqual(len(out), 1)
                self.assertEqual(out[0]['verdict'], 'STOP')
                self.assertEqual('transfer_id' in out[0], mode == 'normal')
                self.assertEqual(out[0].get('released_on_stop', False), mode == 'normal')
                self.assertNotIn('release_after_stop', out[0])
                shutil.rmtree(str(self.ev / 'k4'))

    def interrupt_hold(self, mode):
        src = text('lw5_helper_busy.py')
        script = self.d / 'busy.py'
        script.write_text(src)
        p = subprocess.Popen([PY, '-I', str(script)], stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
                             env=self.env(LW5_HOLD_S='60', FAKE_CLIENT=mode))
        first = p.stdout.readline()
        self.assertEqual(json.loads(first)['event'], 'busy_held')
        p.send_signal(signal.SIGTERM)
        out, _ = p.communicate(timeout=30)
        d = json.loads(out.strip().splitlines()[-1])
        self.assertEqual(p.returncode, 4)
        self.assertIn('interrupted SIGTERM', d['stop'])
        return d

    def test_a_signal_while_holding_cancels_and_stops(self):
        self.assertTrue(self.interrupt_hold('normal')['released_on_stop'])

    def test_signal_with_wrong_release_falls_back_to_original_id(self):
        d = self.interrupt_hold('otherid')
        self.assertNotIn('released_on_stop', d)
        self.assertEqual(d['release_after_stop'], {'exit': 0, 'verified': True})
        rel = [a for a in self.client_log() if isinstance(a, list) and '-transfer-id' in a]
        self.assertEqual([a[a.index('-transfer-id') + 1] for a in rel], ['f' * 32])


# ============================================================ CKP-03: lw5-dm-fsync.sh
FAKE_BLOCK = shebang(r'''import json, os, sys
fake = os.environ['FAKE']
tool = os.path.basename(sys.argv[0])
a = sys.argv[1:]
with open(os.path.join(fake, 'calls.log'), 'a') as f:
    f.write(tool + ' ' + ' '.join(a) + '\n')
sp = os.path.join(fake, 'block.json')
s = json.load(open(sp)) if os.path.exists(sp) else {'loops': {}, 'maps': {}, 'mounts': {}, 'targets': ['linear', 'flakey', 'striped']}
def save():
    json.dump(s, open(sp, 'w'))
def fail(msg, code=1):
    sys.stderr.write(msg + '\n'); save(); sys.exit(code)
if tool == 'losetup':
    if a[:2] == ['--find', '--show']:
        n = '/dev/loop%d' % (7 + len(s['loops']))
        s['loops'][n] = {'file': a[2], 'majmin': '7:%d' % (7 + len(s['loops']))}
        print(n)
    elif a[0] == '--list':
        dev = a[-1]; cols = a[a.index('-O') + 1].split(',')
        if dev not in s['loops']:
            fail('no such device')
        L = s['loops'][dev]
        print(' '.join({'NAME': dev, 'BACK-FILE': L['file'], 'MAJ:MIN': L['majmin']}[c] for c in cols))
    elif a[0] == '--detach':
        s['loops'].pop(a[1], None) or fail('no loop')
    else:
        fail('usage', 9)
elif tool == 'dmsetup':
    if a[0] == 'targets':
        for t in s['targets']:
            print('%-16s v1.0.0' % t)
    elif a[0] == 'info':
        name = a[-1]
        if name not in s['maps']:
            fail('Device does not exist.')
        m = s['maps'][name]
        if '-c' in a:
            print('|'.join([name, m['uuid'], '253', '0']))
        else:
            print('Name: %s' % name)
    elif a[0] == 'create':
        name = a[1]
        if name in s['maps']:
            fail('exists')
        s['maps'][name] = {'uuid': a[a.index('--uuid') + 1], 'table': a[a.index('--table') + 1], 'inactive': None, 'suspended': False}
    elif a[0] == 'table':
        if a[1] not in s['maps']:
            fail('Device does not exist.')
        print(s['maps'][a[1]]['table'])
    elif a[0] == 'suspend':
        s['maps'][a[-1]]['suspended'] = True
    elif a[0] == 'load':
        if os.environ.get('FAKE_LOAD_FAIL'):
            fail('ioctl failed')
        if not os.environ.get('FAKE_LOAD_NOOP'):
            s['maps'][a[1]]['inactive'] = a[a.index('--table') + 1]
    elif a[0] == 'resume':
        m = s['maps'][a[1]]
        if m['inactive']:
            m['table'], m['inactive'] = m['inactive'], None
        m['suspended'] = False
    elif a[0] == 'mknodes':
        if os.environ.get('FAKE_MKNODES_FAIL'):
            fail('mknodes failed')
    elif a[0] == 'remove':
        s['maps'].pop(a[1])
    else:
        fail('usage', 9)
elif tool == 'mkfs.ext4':
    pass
elif tool == 'mount':
    s['mounts'][a[-1]] = a[-2]
elif tool == 'umount':
    if os.environ.get('FAKE_BUSY'):
        fail('target is busy', 32)
    s['mounts'].pop(a[0])
    for n in os.listdir(a[0]):  # the mounted filesystem's files go with it
        os.unlink(os.path.join(a[0], n))
elif tool == 'findmnt':
    mp = a[a.index('--mountpoint') + 1]
    if mp not in s['mounts']:
        save(); sys.exit(1)
    print('%s 253:0' % s['mounts'][mp])
save()
''')


class DmFixture(Fixture):
    def __init__(self, test):
        super().__init__(test)
        for t in ('losetup', 'dmsetup', 'mkfs.ext4', 'mount', 'umount', 'findmnt'):
            write(self.bin / t, FAKE_BLOCK, 0o755)
        self.replace = [('MIB, FREE_MARGIN = 1 << 20, 10 << 30', 'MIB, FREE_MARGIN = 1 << 20, %s' % os.environ.get('LW5_TEST_MARGIN', '1 << 20'))]

    def block(self):
        return json.loads((self.fake / 'block.json').read_text())

    def put(self, s):
        (self.fake / 'block.json').write_text(json.dumps(s))

    def go(self, mode, code=0, **extra):
        v = {'BOOT_ID': BOOT, 'RUN': RUN, 'MODE': mode, 'LAB_CONFIRM': '--lab-confirm=dm-fsync:%s:%s' % (mode, RUN)}
        if mode == 'create':
            v['SIZE_MIB'] = '64'
        v.update(extra)
        v = {k: x for k, x in v.items() if x is not None}
        return one_json(self.test, self.run('lw5-dm-fsync.sh', v, extra_env=self.extra_env), code)

    test = None
    extra_env = None


NAME = 'lw5fsync-' + RUN


def dm(test):
    f = DmFixture(test)
    f.test = test
    f.extra_env = {}
    return f


class DmFsync(unittest.TestCase):
    def test_text_touches_only_its_own_names(self):
        body = python_body('lw5-dm-fsync.sh')
        for argv in re.findall(r"run\(('[^']+'(?:, [^)]*)?)\)", body):
            first = argv.split(',')[0].strip("'")
            self.assertIn(first, ('dmsetup', 'losetup', 'mkfs.ext4', 'mount'), argv)
        self.assertIn("NAME = 'lw5fsync-' + run_id", body)
        self.assertIn("UUID = 'LW5-FSYNC-' + run_id", body)
        self.assertIn("'0 %d flakey %s 0 0 1 1 error_writes'", body)
        self.assertIn("'dmsetup', 'suspend', '--nolockfs', NAME", body)
        self.assertNotIn('dmsetup remove_all', body)
        self.assertNotIn('--detach-all', body)

    def test_full_cycle(self):
        f = dm(self)
        d = f.go('create')
        self.assertEqual(d['verdict'], 'created')
        s = f.block()
        self.assertEqual(s['maps'][NAME]['uuid'], 'LW5-FSYNC-' + RUN)
        self.assertEqual(s['maps'][NAME]['table'], '0 131072 linear 7:7 0')
        backing = f.root / 'var/lib/agents-cloud-lab/lw5' / RUN / 'fsync.img'
        self.assertEqual(backing.stat().st_size, 64 << 20)
        self.assertEqual(stat.S_IMODE(backing.stat().st_mode), 0o600)
        mnt = str(f.root / 'run/agents-cloud-lab/lw5' / RUN / 'fsync-mnt')
        self.assertEqual(s['mounts'], {mnt: '/dev/mapper/' + NAME})
        rec = json.loads((f.root / 'run/agents-cloud-lab/lw5' / RUN / 'dm-fsync.json').read_text())
        self.assertEqual((rec['stage'], rec['loop'], rec['loop_majmin']), ('mounted', '/dev/loop7', '7:7'))
        self.assertIn('already exists', f.go('create', 2)['refused'])
        self.assertEqual(f.go('probe')['probe']['fsync'], 'ok')
        self.assertIn('needs flakey', f.go('disarm', 2)['refused'])
        d = f.go('arm')
        self.assertEqual(d['table_after'], '0 131072 flakey 7:7 0 0 1 1 error_writes')
        self.assertEqual(f.block()['maps'][NAME]['table'], d['table_after'])
        self.assertIn('needs linear', f.go('arm', 2)['refused'])
        self.assertEqual(f.go('status')['target_before'], 'flakey')
        self.assertEqual(f.go('disarm')['table_after'], '0 131072 linear 7:7 0')
        d = f.go('probe')
        self.assertEqual(d['probe']['path'].rsplit('/', 1)[1], 'probe-2')
        d = f.go('remove')
        self.assertEqual(d['verdict'], 'removed')
        s = f.block()
        self.assertEqual((s['maps'], s['loops'], s['mounts']), ({}, {}, {}))
        self.assertFalse(backing.exists())
        self.assertIn('no target', f.go('status', 2)['refused'])

    def test_shell_refusals(self):
        f = dm(self)
        for extra in (dict(MODE='destroy'), dict(SIZE_MIB='63'), dict(SIZE_MIB='4097'), dict(LAB_CONFIRM='--lab-confirm=dm-fsync:arm:' + RUN),
                      dict(RUN='lw5-2026-x')):
            self.assertIn('shell_refused', f.go('create', 2, **extra))
        self.assertIn('shell_refused', f.go('arm', 2, SIZE_MIB='64'))
        self.assertEqual(f.calls(), [])

    def test_create_refusals_make_nothing(self):
        f = dm(self)
        s = {'loops': {}, 'maps': {}, 'mounts': {}, 'targets': ['linear', 'striped']}
        f.put(s)
        self.assertIn('flakey', f.go('create', 2)['refused'])
        s['targets'].append('flakey')
        s['maps'][NAME] = {'uuid': 'other', 'table': '0 1 linear 1:1 0'}
        f.put(s)
        self.assertIn('already exists', f.go('create', 2)['refused'])
        self.assertFalse((f.root / 'var/lib/agents-cloud-lab').exists() and any((f.root / 'var/lib/agents-cloud-lab').rglob('*.img')))
        g = dm(self)
        g.replace = [('MIB, FREE_MARGIN = 1 << 20, 10 << 30', 'MIB, FREE_MARGIN = 1 << 20, 1 << 62')]
        self.assertIn('10 GiB', g.go('create', 2)['refused'])
        self.assertFalse((g.root / 'run/agents-cloud-lab/lw5' / RUN / 'dm-fsync.json').exists())

    def test_every_mode_proves_the_target_is_its_own(self):
        def tamper(fn, why, mode='arm'):
            f = dm(self)
            f.go('create')
            s = f.block()
            fn(f, s)
            f.put(s)
            before = f.block()
            self.assertIn(why, f.go(mode, 2)['refused'])
            self.assertEqual(f.block()['maps'][NAME]['table'] if NAME in f.block()['maps'] else None,
                             before['maps'][NAME]['table'] if NAME in before['maps'] else None)
        tamper(lambda f, s: s['maps'][NAME].update(uuid='LW5-FSYNC-other'), 'UUID')
        tamper(lambda f, s: s['maps'][NAME].update(table='0 131072 linear 8:1 0'), 'recorded loop device')
        tamper(lambda f, s: s['maps'][NAME].update(table='0 1 linear 7:7 0'), 'recorded loop device')
        tamper(lambda f, s: s['maps'][NAME].update(table='0 131072 crypt 7:7 0'), 'pre-check')
        tamper(lambda f, s: s['loops']['/dev/loop7'].update(file='/srv/other.img'), 'not attached')
        tamper(lambda f, s: s['mounts'].clear(), 'is not the mapping')
        tamper(lambda f, s: s['mounts'].update({k: '/dev/sda1' for k in s['mounts']}), 'is not the mapping', 'probe')
        tamper(lambda f, s: s['maps'].pop(NAME), 'UUID', 'status')

    def test_a_failed_switch_is_a_stop_and_remove_refuses_a_busy_mount(self):
        f = dm(self)
        f.go('create')
        f.extra_env = {'FAKE_LOAD_FAIL': '1'}
        d = f.go('arm', 4)
        self.assertEqual(d['verdict'], 'STOP')
        self.assertFalse(f.block()['maps'][NAME]['suspended'])
        f.extra_env = {'FAKE_LOAD_NOOP': '1'}
        d = f.go('arm', 4)
        self.assertIn('not the failing table', d['stop'])
        f.extra_env = {'FAKE_BUSY': '1'}
        self.assertIn('busy', f.go('remove', 2)['refused'])
        self.assertIn(NAME, f.block()['maps'])
        f.extra_env = {}
        self.assertEqual(f.go('remove')['verdict'], 'removed')

    def test_a_partial_create_can_only_be_removed(self):
        f = dm(self)
        write(f.bin / 'mkfs.ext4', '#!/bin/sh\nexit 1\n', 0o755)
        d = f.go('create', 4)
        self.assertEqual(d['verdict'], 'STOP')
        rec = json.loads((f.root / 'run/agents-cloud-lab/lw5' / RUN / 'dm-fsync.json').read_text())
        self.assertEqual(rec['stage'], 'mapping')
        self.assertIn('only MODE=remove', f.go('arm', 2)['refused'])
        self.assertEqual(f.go('remove')['verdict'], 'removed')
        s = f.block()
        self.assertEqual((s['maps'], s['loops']), ({}, {}))

    def test_a_create_that_fails_right_after_the_mapping_is_removed_whole(self):
        f = dm(self)
        f.extra_env = {'FAKE_MKNODES_FAIL': '1'}
        self.assertEqual(f.go('create', 4)['verdict'], 'STOP')
        rec = json.loads((f.root / 'run/agents-cloud-lab/lw5' / RUN / 'dm-fsync.json').read_text())
        self.assertEqual(rec['stage'], 'loop')
        self.assertIn(NAME, f.block()['maps'])
        f.extra_env = {}
        self.assertEqual(f.go('remove')['verdict'], 'removed')
        s = f.block()
        self.assertEqual((s['maps'], s['loops']), ({}, {}))

    def test_a_partial_remove_leaves_a_foreign_mapping_and_loop_alone(self):
        f = dm(self)
        write(f.bin / 'mkfs.ext4', '#!/bin/sh\nexit 1\n', 0o755)
        f.go('create', 4)
        s = f.block()
        s['maps'][NAME]['uuid'] = 'SOMEONE-ELSE'
        s['loops']['/dev/loop7']['file'] = '/srv/other.img'
        f.put(s)
        self.assertEqual(f.go('remove')['verdict'], 'removed')
        s = f.block()
        self.assertEqual(s['maps'][NAME]['uuid'], 'SOMEONE-ELSE')
        self.assertEqual(s['loops']['/dev/loop7']['file'], '/srv/other.img')


if __name__ == '__main__':
    unittest.main()
