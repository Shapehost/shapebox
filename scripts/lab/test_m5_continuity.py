"""Tests for m5_continuity.py (G8). No lab access: the guest is a sandbox.

The sandbox runs the real guest scripts with the local bash (3.2 on macOS,
5.x on Linux) against wrapped coreutils that log every argv and environment,
a fake systemd-run that starts the unit outside the exec's process group (as
PID 1 would), a fake systemctl and a fake /proc. A fake vmctl emulates the
guest agent's exec: new process group, environment exactly as sent, and
SIGKILL of the whole group when the command returns.
"""
import contextlib
import copy
import hashlib
import io
import json
import os
import shutil
import signal
import subprocess
import sys
import tempfile
import time
import unittest
import uuid
from pathlib import Path
from unittest import mock

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import m5_continuity as m5  # noqa: E402

PY = sys.executable

WRAPPER = '''#!/bin/bash
{ printf '%s' "$0"; for a in "$@"; do printf ' %s' "$a"; done; printf '\\n'; } >> @LOG@/argv
/usr/bin/env >> @LOG@/env
exec @REAL@ "$@"
'''

FAKE_SYSTEMD_RUN = r'''
import os, random, subprocess, sys
root = sys.argv[1]; args = sys.argv[2:]
log = os.path.join(root, 'log')
with open(os.path.join(log, 'argv'), 'a') as f: f.write('systemd-run ' + ' '.join(args) + '\n')
with open(os.path.join(log, 'env'), 'a') as f: f.write(''.join('%s=%s\n' % kv for kv in os.environ.items()))
for a in args:
    if a in ('--pipe', '-E', '--setenv', '-P', '--wait') or a.startswith('--setenv') or a.startswith('--property=Environment'):
        sys.exit('fake systemd-run: refused ' + a)
unit = [a.split('=', 1)[1] for a in args if a.startswith('--unit=')]
assert len(unit) == 1
command = [a for a in args if not a.startswith('--')]
pidfile = os.path.join(root, 'units', unit[0] + '.pid')
assert not os.path.exists(pidfile)
# PID 1 starts the unit: own session, clean environment, no inherited fds.
p = subprocess.Popen(command, env={}, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                     start_new_session=True, close_fds=True)
d = os.path.join(root, 'proc', str(p.pid)); os.makedirs(d)
with open(os.path.join(d, 'stat'), 'w') as f:
    f.write('%d (bash) S 1 %d %d 0 -1 4194560 %s %d 0 0\n' % (p.pid, p.pid, p.pid, ' '.join(['0'] * 12), random.randint(1000, 10**9)))
with open(pidfile, 'w') as f: f.write(str(p.pid))
'''

FAKE_SYSTEMCTL = r'''
import os, subprocess, sys
root = sys.argv[1]; args = sys.argv[2:]
log = os.path.join(root, 'log')
with open(os.path.join(log, 'argv'), 'a') as f: f.write('systemctl ' + ' '.join(args) + '\n')
with open(os.path.join(log, 'env'), 'a') as f: f.write(''.join('%s=%s\n' % kv for kv in os.environ.items()))
assert len(args) == 5 and args[0] == 'show' and args[1] == '-p' and args[3] == '--value', args
pidfile = os.path.join(root, 'units', args[4][:-len('.service')] + '.pid')
pid = int(open(pidfile).read()) if os.path.exists(pidfile) else 0

def alive(pid):
    # A killed unit whose orphan no init reaps (a container without one) is a
    # zombie: kill(pid, 0) still succeeds, but systemd would report it dead.
    try: os.kill(pid, 0)
    except OSError: return False
    try:
        with open('/proc/%d/stat' % pid) as f: return f.read().rsplit(') ', 1)[1].split()[0] != 'Z'
    except OSError: pass
    state = subprocess.run(['/bin/ps', '-o', 'stat=', '-p', str(pid)], stdout=subprocess.PIPE).stdout.decode().strip()
    return state != '' and not state.startswith('Z')

alive = bool(pid) and alive(pid)
print({'LoadState': 'loaded' if pid else 'not-found', 'MainPID': str(pid if alive else 0),
       'ActiveState': 'active' if alive else ('failed' if pid else 'inactive')}[args[2]])
'''

FAKE_VMCTL = r'''
import base64, hashlib, json, os, signal, subprocess, sys
root = @ROOT@
argv = sys.argv[1:]
with open(os.path.join(root, 'log', 'vmctl-argv'), 'a') as f: f.write(json.dumps(argv) + '\n')
mode = open(os.path.join(root, 'vmctl-mode')).read().strip() if os.path.exists(os.path.join(root, 'vmctl-mode')) else 'ok'
if mode == 'fail':
    sys.stderr.write('503 node_relay_timeout\n'); sys.exit(1)
assert argv[:2] == ['user', 'exec'], argv
flags = {}
rest = argv[2:]
while rest:
    k = rest.pop(0)
    if k in ('--command-stdin',) or '=' in k:
        flags[k.split('=')[0]] = k.split('=')[1] if '=' in k else True
    else:
        flags[k] = rest.pop(0)
assert flags['--command-stdin'] is True and flags['--wait'] == 'true' and flags['--project'] and flags['--machine'], flags
raw = sys.stdin.buffer.read()
with open(os.path.join(root, 'log', 'vmctl-stdin'), 'ab') as f: f.write(raw + b'\n')
q = json.loads(raw)
assert set(q) == {'argv', 'env', 'cwd', 'timeout_ms', 'max_output_bytes'}
assert q['argv'][0].startswith('/') and len(q['argv']) <= 64 and all(len(a.encode()) <= 4096 for a in q['argv'])
assert len(q['env']) <= 64 and all('=' in e and len(e.encode()) <= 4096 for e in q['env'])
assert 1 <= q['timeout_ms'] <= 30000 and 1 <= q['max_output_bytes'] <= 16384 and len(raw) <= 32768
# Guest agent: new process group, exact env, group SIGKILL after the leader exits.
p = subprocess.Popen(q['argv'], env=dict(e.split('=', 1) for e in q['env']), cwd=q['cwd'], stdin=subprocess.DEVNULL,
                     stdout=subprocess.PIPE, stderr=subprocess.PIPE, preexec_fn=os.setpgrp)
timed_out = False
try:
    out, err = p.communicate(timeout=q['timeout_ms'] / 1000.0)
except subprocess.TimeoutExpired:
    timed_out = True
    os.killpg(p.pid, signal.SIGKILL); out, err = p.communicate()
try: os.killpg(p.pid, signal.SIGKILL)
except ProcessLookupError: pass
with open(os.path.join(root, 'log', 'exec-pgids'), 'a') as f: f.write('%d\n' % p.pid)
with open(os.path.join(root, 'log', 'exec-stdout'), 'ab') as f: f.write(out)
truncated = len(out) + len(err) > q['max_output_bytes']
code = 1 if mode == 'guest-exit' else p.returncode
exec_id = os.urandom(16).hex()
record = {'id': exec_id, 'project_id': flags['--project'], 'machine_id': flags['--machine'],
          'start_operation_id': (open(os.path.join(root, 'operation')).read().strip() if os.path.exists(os.path.join(root, 'operation')) else 'a' * 32),
          'command_sha256': hashlib.sha256(raw).hexdigest(), 'status': 'completed',
          'result': {'version': 1, 'exec_id': exec_id, 'command_sha256': hashlib.sha256(raw).hexdigest(), 'status': 'completed',
                     'exit_code': code, 'timed_out': timed_out, 'canceled': False, 'truncated': truncated,
                     'stdout': base64.b64encode(out).decode(), 'stderr': base64.b64encode(err).decode()}}
print(json.dumps(record, indent=2))
'''


def sha256_tool():
    for candidate in ('/usr/bin/sha256sum', '/bin/sha256sum'):
        if os.path.exists(candidate):
            return candidate
    return '/usr/bin/shasum -a 256'


def real(tool):
    for d in ('/bin', '/usr/bin'):
        if os.path.exists(os.path.join(d, tool)):
            return os.path.join(d, tool)
    raise unittest.SkipTest('missing ' + tool)


class Sandbox:
    def __init__(self):
        self.root = Path(tempfile.mkdtemp(prefix='m5c-')).resolve()
        for d in ('bin', 'log', 'units', 'proc/sys/kernel/random', 'run', 'var', 'mac'):
            (self.root / d).mkdir(parents=True)
        os.chmod(self.root / 'mac', 0o700)
        self.boot = str(uuid.uuid4())
        (self.root / 'proc/sys/kernel/random/boot_id').write_text(self.boot + '\n')
        log = str(self.root / 'log')
        for tool in ('mkdir', 'mkfifo', 'rm', 'mv', 'sleep', 'sync', 'cat'):
            self._write(tool, WRAPPER.replace('@LOG@', log).replace('@REAL@', real(tool)))
        self._write('sha256sum', WRAPPER.replace('@LOG@', log).replace('@REAL@', sha256_tool()))
        self._write('date', WRAPPER.replace('@LOG@', log).replace('@REAL@', PY + ' -I -c "import time; print(\'%.9f\' % time.time())"'))
        for name, source in (('systemd-run', FAKE_SYSTEMD_RUN), ('systemctl', FAKE_SYSTEMCTL)):
            (self.root / (name + '.py')).write_text(source)
            self._write(name, '#!/bin/bash\nexec %s -I %s %s "$@"\n' % (PY, self.root / (name + '.py'), self.root))
        (self.root / 'vmctl.py').write_text(FAKE_VMCTL.replace('@ROOT@', repr(str(self.root))))
        self.vmctl = self.root / 'vmctl'
        self.vmctl.write_text('#!/bin/bash\nexec %s -I %s "$@"\n' % (PY, self.root / 'vmctl.py'))
        self.vmctl.chmod(0o755)
        self.layout = dict(path=str(self.root / 'bin'), run=str(self.root / 'run/m5c'), state=str(self.root / 'var/m5c'),
                           proc=str(self.root / 'proc'), unit='agents-cloud-m5-continuity')
        self.nonce_file = str(self.root / 'mac' / 'nonce')

    def _write(self, name, text):
        p = self.root / 'bin' / name
        p.write_text(text)
        p.chmod(0o755)

    def unit_pid(self):
        p = self.root / 'units' / 'agents-cloud-m5-continuity.pid'
        return int(p.read_text()) if p.exists() else None

    def close(self):
        pid = self.unit_pid()
        if pid:
            with contextlib.suppress(OSError):
                os.kill(pid, signal.SIGKILL)
        shutil.rmtree(self.root, ignore_errors=True)

    def guest_exec(self, argv, env=None, timeout=35):
        """Run one command as the guest agent would (used for direct script tests)."""
        p = subprocess.Popen(argv, env=dict(e.split('=', 1) for e in (env or [])), cwd='/', stdin=subprocess.DEVNULL,
                             stdout=subprocess.PIPE, stderr=subprocess.PIPE, preexec_fn=os.setpgrp)
        out, err = p.communicate(timeout=timeout)
        with contextlib.suppress(ProcessLookupError):
            os.killpg(p.pid, signal.SIGKILL)
        return p.returncode, out.decode(), err.decode()

    def cli(self, *args):
        common = ['--vmctl', str(self.vmctl), '--origin', 'https://127.0.0.1:18443', '--ca-file', '/dev/null',
                  '--state-dir', str(self.root / 'mac'), '--project', 'p' * 32, '--machine', 'm' * 32]
        out, err = io.StringIO(), io.StringIO()
        argv = list(args)
        if argv[0] in ('start', 'probe'):
            argv[1:1] = common
        with mock.patch.dict(m5.GUEST, self.layout), contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = m5.main(argv)
        return code, out.getvalue(), err.getvalue()

    def all_text(self):
        """Every byte the guest side wrote: logs and files (the Mac nonce file excluded)."""
        blobs = []
        for path in self.root.rglob('*'):
            if path.is_file() and not path.is_symlink() and path.parent.name != 'mac' and path.name not in ('vmctl-stdin',):
                blobs.append(path.read_bytes())
        return b'\n'.join(blobs)


def ps_text():
    """Every visible process's argv (and, on Linux, environment)."""
    if os.path.exists('/proc/self/cmdline'):
        blobs = []
        for entry in os.listdir('/proc'):
            if entry.isdigit():
                for name in ('cmdline', 'environ'):
                    with contextlib.suppress(OSError):
                        blobs.append(Path('/proc', entry, name).read_bytes())
        return b'\n'.join(blobs)
    return subprocess.run(['ps', '-axwwE', '-o', 'args='], stdout=subprocess.PIPE, check=True).stdout


def hmac_script(key_hex):
    """The daemon's own key schedule and hmac(), cut from DAEMON, around one key."""
    src = m5.render(m5.DAEMON)
    start, end = src.index('ki=; ko=; i=0'), src.index("nl='")
    return 'set -u\nk=%s\n%s\nhmac "$1"\n' % (key_hex, src[start:end])


class HmacTests(unittest.TestCase):
    def setUp(self):
        self.box = Sandbox()
        self.addCleanup(self.box.close)

    def test_bash_hmac_matches_python_for_edge_and_random_keys(self):
        # Every byte value occurs in some key position (pads include '%' and '\\'), then random keys.
        every_byte = [bytes(range(i * 32, i * 32 + 32)).hex() for i in range(8)]
        keys = ['00' * 32, 'ff' * 32, '36' * 32, '5c' * 32, '365c' * 16] + every_byte + [os.urandom(32).hex() for _ in range(12)]
        messages = ['', 'm5-continuity-marker-v1', 'a\nb\n', 'm5-continuity-probe-v1\n%s\n4242\n17\n9\n%s\n' % (uuid.uuid4(), 'ab' * 32)]
        for i, key in enumerate(keys):
            message = messages[i % len(messages)]
            env = ['PATH=' + self.box.layout['path']]
            code, out, err = self.box.guest_exec(['/bin/bash', '-c', hmac_script(key), 'h', message], env)
            with self.subTest(key=key):
                self.assertEqual((code, err), (0, ''))
                self.assertEqual(out, m5.mac(key, message))
        # No key material reached any command's argv (sha256sum reads stdin only).
        argv_log = (self.box.root / 'log' / 'argv').read_text()
        self.assertTrue(all(k not in argv_log for k in keys))


class ScriptTests(unittest.TestCase):
    def setUp(self):
        self.box = Sandbox()
        self.addCleanup(self.box.close)

    def launch(self, nonce, layout=None, launcher=None):
        argv = m5.start_argv(layout or self.box.layout)
        if launcher is not None:
            argv[2] = launcher
        return self.box.guest_exec(argv, [m5.NONCE_ENV + '=' + nonce])

    def test_scripts_fit_exec_bounds_and_systemd_sees_no_dollar(self):
        argv = m5.start_argv()
        self.assertTrue(all(len(a.encode()) <= 4096 for a in argv) and len(argv) <= 64)
        self.assertLess(len(json.dumps({'argv': argv, 'env': [m5.NONCE_ENV + '=' + 'a' * 64]})), 32768)
        line = [l for l in m5.LAUNCHER.splitlines() if l.startswith('systemd-run')][0]
        self.assertEqual(line.count('$'), 1)  # only "$d/daemon.sh", expanded by the launcher shell, not systemd
        self.assertIn('/bin/bash "$d/daemon.sh"', line)
        self.assertNotIn('$k', line)
        with self.assertRaises(m5.Failure):
            m5.probe_argv('A' * 64)

    def test_unit_leaves_exec_group_and_holds_nonce_only_in_ram(self):
        nonce = os.urandom(32).hex()
        code, out, err = self.launch(nonce)
        self.assertEqual((code, err), (0, ''), err)
        start = m5.parse_start(out)
        pid = self.box.unit_pid()
        self.assertEqual(start['pid'], pid)
        os.kill(pid, 0)  # still alive after the exec's process group was killed
        self.assertEqual(os.getsid(pid), pid)  # its own session, not the exec's group
        # The FIFO is gone; nothing on "disk" (run dir, state dir, logs, fake proc) holds the nonce.
        self.assertFalse(os.path.exists(os.path.join(self.box.layout['run'], 'nonce')))
        blob = self.box.all_text()
        self.assertNotIn(nonce.encode(), blob)
        self.assertNotIn(bytes.fromhex(nonce), blob)
        self.assertNotIn(nonce.encode(), ps_text())
        self.assertNotIn(nonce, out)
        # No child of the launcher (or the unit) inherited it in its environment.
        self.assertNotIn(m5.NONCE_ENV, (self.box.root / 'log' / 'env').read_text())
        # The marker is derived from the nonce and is on the state (disk) path.
        marker = Path(self.box.layout['state']) / 'marker'
        self.assertEqual(hashlib.sha256(marker.read_bytes()).hexdigest(), m5.expected_marker_sha256(nonce))
        self.assertEqual(oct(os.stat(self.box.layout['run']).st_mode & 0o777), '0o700')

    def test_second_start_is_refused(self):
        self.assertEqual(self.launch(os.urandom(32).hex())[0], 0)
        code, _, err = self.launch(os.urandom(32).hex())
        self.assertEqual(code, 65)
        self.assertIn('already exists', err)

    def test_invalid_nonce_refused_before_anything_runs(self):
        for bad in ('', 'g' * 64, 'a' * 63, 'A' * 64):
            code, _, err = self.launch(bad)
            self.assertEqual(code, 64, bad)
        self.assertFalse(os.path.exists(self.box.layout['run']))
        self.assertFalse((self.box.root / 'log' / 'argv').exists())

    def test_leak_detectors_catch_mutated_launchers(self):
        nonce = os.urandom(32).hex()
        # Mutation 1: the launcher forgets to unset the variable -> children inherit it.
        mutated = m5.render(m5.LAUNCHER, self.box.layout).replace('unset M5_CONTINUITY_NONCE\n', '')
        self.assertEqual(self.launch(nonce, launcher=mutated)[0], 0)
        self.assertIn(nonce, (self.box.root / 'log' / 'env').read_text())
        self.box.close()
        # Mutation 2: the nonce handed to the unit through systemd-run --setenv is refused.
        self.box = Sandbox()
        self.addCleanup(self.box.close)
        mutated = m5.render(m5.LAUNCHER, self.box.layout).replace('--quiet', '--quiet --setenv=K="$k"')
        code, _, _ = self.launch(nonce, launcher=mutated)
        self.assertNotEqual(code, 0)
        self.assertIn(nonce, (self.box.root / 'log' / 'argv').read_text())

    def test_probe_answers_without_the_nonce_and_counter_survives_stop(self):
        nonce = os.urandom(32).hex()
        self.assertEqual(self.launch(nonce)[0], 0)
        results = []
        for i in range(2):
            challenge = os.urandom(32).hex()
            code, out, err = self.box.guest_exec(m5.probe_argv(challenge, self.box.layout))
            self.assertEqual((code, err), (0, ''), err)
            o = m5.parse_probe(out, challenge)
            self.assertEqual(o['hmac'], m5.mac(nonce, m5.probe_message(o)))
            self.assertEqual(o['marker_sha256'], m5.expected_marker_sha256(nonce))
            results.append(o)
            if i == 0:  # a "suspend": the process is frozen, not restarted
                os.kill(self.box.unit_pid(), signal.SIGSTOP)
                time.sleep(1.5)
                os.kill(self.box.unit_pid(), signal.SIGCONT)
        a, b = results
        self.assertEqual((a['pid'], a['start_ticks'], a['boot_id']), (b['pid'], b['start_ticks'], b['boot_id']))
        self.assertGreater(b['counter'], a['counter'])
        self.assertEqual((a['previous'], b['previous']), ([], [a['challenge']]))
        self.assertNotIn(nonce.encode(), self.box.all_text())

    def test_history_keeps_the_most_recent_answers_in_order(self):
        nonce = os.urandom(32).hex()
        with mock.patch.object(m5, 'HISTORY', 2):
            self.assertEqual(self.launch(nonce)[0], 0)
            answered = []
            for _ in range(4):
                challenge = os.urandom(32).hex()
                code, out, err = self.box.guest_exec(m5.probe_argv(challenge, self.box.layout))
                self.assertEqual((code, err), (0, ''), err)
                o = m5.parse_probe(out, challenge)
                self.assertEqual(o['previous'], answered[-2:])
                self.assertEqual(o['hmac'], m5.mac(nonce, m5.probe_message(o)))
                answered.append(challenge)

    def test_probe_refuses_a_replaced_process(self):
        self.assertEqual(self.launch(os.urandom(32).hex())[0], 0)
        stat_path = Path(self.box.layout['proc']) / str(self.box.unit_pid()) / 'stat'
        fields = stat_path.read_text().split()
        fields[21] = str(int(fields[21]) + 1)
        stat_path.write_text(' '.join(fields) + '\n')
        code, _, err = self.box.guest_exec(m5.probe_argv(os.urandom(32).hex(), self.box.layout))
        self.assertEqual(code, 65)
        self.assertIn('start ticks', err)

    def test_probe_refuses_a_dead_unit(self):
        self.assertEqual(self.launch(os.urandom(32).hex())[0], 0)
        os.kill(self.box.unit_pid(), signal.SIGKILL)
        time.sleep(0.2)
        code, _, _ = self.box.guest_exec(m5.probe_argv(os.urandom(32).hex(), self.box.layout))
        self.assertEqual(code, 65)


class EndToEndTests(unittest.TestCase):
    """start -> probe -> (suspend) -> probe -> compare through the fake vmctl."""

    def setUp(self):
        self.box = Sandbox()
        self.addCleanup(self.box.close)

    def test_full_cycle_passes_and_nonce_crosses_once_in_env(self):
        code, out, err = self.box.cli('start', '--nonce-file', self.box.nonce_file)
        self.assertEqual(code, 0, err)
        started = json.loads(out)
        self.assertTrue(started['passed'], started)
        nonce = m5.read_nonce_file(self.box.nonce_file)
        self.assertEqual(oct(os.stat(self.box.nonce_file).st_mode & 0o777), '0o600')
        self.assertEqual(started['nonce_commitment'], m5.commitment(nonce))
        self.assertNotIn(nonce, out)
        probes = []
        for i in range(2):
            (self.box.root / 'operation').write_text(('b' if i else 'a') * 32)  # the transition changes the runtime operation
            code, out, err = self.box.cli('probe')
            self.assertEqual(code, 0, err)
            self.assertNotIn(nonce, out)
            path = self.box.root / 'mac' / ('continuity-%d.json' % i)
            path.write_text(out)
            probes.append(str(path))
            if i == 0:
                os.kill(self.box.unit_pid(), signal.SIGSTOP)
                time.sleep(1.2)
                os.kill(self.box.unit_pid(), signal.SIGCONT)
        code, out, err = self.box.cli('compare', '--nonce-file', self.box.nonce_file, *probes)
        self.assertEqual(code, 0, out + err)
        result = json.loads(out)
        self.assertTrue(result['passed'])
        self.assertEqual(result['failed'], [])
        self.assertGreater(result['after']['counter'], result['before']['counter'])
        self.assertEqual(self.box.cli('verify', '--nonce-file', self.box.nonce_file, probes[1])[0], 0)
        # Exactly one request carried the nonce, and only as the env entry.
        requests = [json.loads(l) for l in (self.box.root / 'log' / 'vmctl-stdin').read_text().splitlines() if l]
        self.assertEqual(len(requests), 4)  # start, start verification, two probes
        carrying = [q for q in requests if nonce in json.dumps(q)]
        self.assertEqual(len(carrying), 1)
        self.assertEqual(carrying[0]['env'], [m5.NONCE_ENV + '=' + nonce])
        self.assertFalse(any(nonce in a for a in carrying[0]['argv']))
        self.assertTrue(all(q['env'] == [] for q in requests if q is not carrying[0]))
        self.assertNotIn(nonce, (self.box.root / 'log' / 'vmctl-argv').read_text())
        self.assertNotIn(nonce.encode(), self.box.all_text())

    def test_restarted_unit_with_same_nonce_fails_compare(self):
        self.assertEqual(self.box.cli('start', '--nonce-file', self.box.nonce_file)[0], 0)
        nonce = m5.read_nonce_file(self.box.nonce_file)
        before = self.box.root / 'mac' / 'c0.json'
        before.write_text(self.box.cli('probe')[1])
        # A restart that even knows the nonce gets a new PID/start ticks and a counter from 1.
        os.kill(self.box.unit_pid(), signal.SIGKILL)
        shutil.rmtree(self.box.layout['run'])
        shutil.rmtree(self.box.layout['state'])
        (self.box.root / 'units' / 'agents-cloud-m5-continuity.pid').unlink()
        code, _, err = self.box.guest_exec(m5.start_argv(self.box.layout), [m5.NONCE_ENV + '=' + nonce])
        self.assertEqual(code, 0, err)
        after = self.box.root / 'mac' / 'c1.json'
        after.write_text(self.box.cli('probe')[1])
        code, out, _ = self.box.cli('compare', '--nonce-file', self.box.nonce_file, str(before), str(after))
        self.assertEqual(code, 1)
        failed = set(json.loads(out)['failed'])
        self.assertTrue({'same_pid', 'same_start_ticks', 'counter_increased', 'after_answered_before_challenge'} <= failed, failed)

    def test_start_verification_must_be_the_first_answer(self):
        original = m5.run_probe

        def probed_twice(vm):
            original(vm)  # someone else's challenge reaches the unit first
            return original(vm)

        with mock.patch.object(m5, 'run_probe', probed_twice):
            code, out, err = self.box.cli('start', '--nonce-file', self.box.nonce_file)
        self.assertEqual(code, 1, err)
        self.assertEqual(json.loads(out)['failed'], ['verification_is_first_answer'])

    def test_start_refuses_existing_nonce_file_and_open_directory(self):
        Path(self.box.nonce_file).write_text('x')
        code, _, err = self.box.cli('start', '--nonce-file', self.box.nonce_file)
        self.assertEqual(code, 2)
        os.chmod(self.box.root / 'mac', 0o755)
        code, _, err = self.box.cli('start', '--nonce-file', str(self.box.root / 'mac' / 'other'))
        self.assertEqual(code, 2)
        self.assertIn('private', err)
        self.assertFalse((self.box.root / 'log' / 'vmctl-argv').exists())

    def test_vmctl_failure_and_guest_failure_stop_with_request_name(self):
        (self.box.root / 'vmctl-mode').write_text('fail')
        code, out, err = self.box.cli('probe')
        self.assertEqual((code, out), (2, ''))
        self.assertIn('request m5c-probe-', err)
        self.assertIn('node_relay_timeout', err)
        (self.box.root / 'vmctl-mode').write_text('guest-exit')
        code, out, err = self.box.cli('start', '--nonce-file', self.box.nonce_file)
        self.assertEqual(code, 2)
        self.assertIn('did not complete cleanly', err)
        # The nonce file stays (the guest may hold the nonce); a rerun refuses to reuse it.
        self.assertTrue(os.path.exists(self.box.nonce_file))


def model_probe(nonce, *, boot, pid, ticks, counter, t, challenge=None, before=1000.0, after=1001.0, marker=None, previous=()):
    o = dict(unit='active', boot_id=boot, pid=pid, start_ticks=ticks, counter=counter,
             challenge=challenge or os.urandom(32).hex(), previous=list(previous), unix_time=t,
             marker_sha256=marker or m5.expected_marker_sha256(nonce))
    o['hmac'] = m5.mac(nonce, m5.probe_message(o))
    return dict(version=1, kind='m5-continuity-probe', project='p' * 32, machine='m' * 32, exec_id='e' * 32,
                challenge=o['challenge'], host_before=before, host_after=after, observation=o)


class CompareTests(unittest.TestCase):
    def setUp(self):
        self.nonce = os.urandom(32).hex()
        boot = str(uuid.uuid4())
        self.a = model_probe(self.nonce, boot=boot, pid=4242, ticks=777, counter=10, t='1000.500000000')
        self.b = model_probe(self.nonce, boot=boot, pid=4242, ticks=777, counter=95, t='1500.500000000', before=1500.0, after=1501.0,
                             previous=[os.urandom(32).hex(), self.a['challenge']])

    def failed(self, a, b, nonce=None):
        return [n for n, ok in m5.compare_checks(nonce or self.nonce, a, b, m5.decimal.Decimal(5)) if not ok]

    def resign(self, p, nonce=None, **change):
        p = copy.deepcopy(p)
        p['observation'].update(change)
        p['challenge'] = p['observation']['challenge']
        p['observation']['hmac'] = m5.mac(nonce or self.nonce, m5.probe_message(p['observation']))
        return p

    def test_pass(self):
        self.assertEqual(self.failed(self.a, self.b), [])

    def test_each_continuity_requirement_has_its_own_failure(self):
        cases = [
            ('same_boot_id', dict(boot_id=str(uuid.uuid4()))),
            ('same_pid', dict(pid=4243)),
            ('same_start_ticks', dict(start_ticks=778)),
            ('counter_increased', dict(counter=10)),
            ('counter_increased', dict(counter=9)),
            ('fresh_challenges', dict(challenge=self.a['challenge'])),
            ('after_answered_before_challenge', dict(previous=[])),
            ('after_answered_before_challenge', dict(previous=[os.urandom(32).hex()])),
            ('after_marker_intact', dict(marker_sha256='0' * 64)),
            ('guest_clock_not_regressed', dict(unix_time='999.000000000')),
            ('after_guest_clock_within_allowance', dict(unix_time='1507.000000000')),
            ('after_guest_clock_within_allowance', dict(unix_time='1494.900000000')),
        ]
        for name, change in cases:
            with self.subTest(name=name, change=change):
                self.assertIn(name, self.failed(self.a, self.resign(self.b, **change)))
        # clock allowance boundary is inclusive
        self.assertEqual(self.failed(self.a, self.resign(self.b, unix_time='1506.000000000')), [])
        self.assertEqual(self.failed(self.a, self.resign(self.b, unix_time='1495.000000000')), [])

    def test_hmac_binds_every_reported_field_and_the_nonce(self):
        for key, value in (('counter', 96), ('pid', 4243), ('start_ticks', 1), ('boot_id', str(uuid.uuid4())), ('challenge', 'c' * 64),
                           ('previous', [self.a['challenge']]), ('previous', self.b['observation']['previous'] + ['d' * 64])):
            b = copy.deepcopy(self.b)
            b['observation'][key] = value
            b['challenge'] = b['observation']['challenge']
            with self.subTest(key=key):
                self.assertIn('after_hmac_valid', self.failed(self.a, b))
        other = os.urandom(32).hex()
        self.assertIn('after_hmac_valid', self.failed(self.a, self.resign(self.b, nonce=other)))
        self.assertIn('before_hmac_valid', self.failed(self.a, self.b, nonce=other))

    def test_restore_of_an_older_memory_image_fails_only_on_history(self):
        """The counter cannot see a rollback; the answered-challenge history can.

        A restore of a checkpoint captured before probe `a` brings back the same
        boot ID, PID and start ticks, a counter that keeps counting from the
        older value (here past a's 10 by the time of the next probe), a clock
        the restore resynchronised, and the same marker. Only the history,
        which lacks a's challenge, exposes it.
        """
        older = os.urandom(32).hex()  # answered before the old checkpoint was captured
        rolled_back = self.resign(self.b, counter=12, previous=[older])
        self.assertEqual(self.failed(self.a, rolled_back), ['after_answered_before_challenge'])

    def test_scope_order_and_unit_state(self):
        b = copy.deepcopy(self.b)
        b['machine'] = 'n' * 32
        self.assertIn('same_machine', self.failed(self.a, b))
        b = copy.deepcopy(self.b)
        b['host_before'] = 1000.5
        self.assertIn('after_probe_ran_later', self.failed(self.a, b))
        self.assertIn('after_unit_active', self.failed(self.a, self.resign(self.b, unit='failed')))

    def test_shape_validation(self):
        with self.assertRaises(m5.Failure):
            m5.validate_probe_shape(dict(self.a, version=2))
        for key, value in (('pid', '4242'), ('counter', True), ('unix_time', 1000.5), ('hmac', 'x'), ('previous', 'ab' * 32),
                           ('previous', ['AB' * 32]), ('previous', ['ab' * 32] * (m5.HISTORY + 1)), ('previous', [1])):
            p = copy.deepcopy(self.a)
            p['observation'][key] = value
            with self.subTest(key=key), self.assertRaises(m5.Failure):
                m5.validate_probe_shape(p)

    def test_parity_with_managed_checkpoint_fixture(self):
        """Same continuity semantics as managed_checkpoint_fixture.validate_continuity."""
        try:
            import managed_checkpoint_fixture as fixture
        except ImportError:
            self.skipTest('managed_checkpoint_fixture not importable')

        def legacy(p):
            o = p['observation']
            return dict(pid=o['pid'], start_ticks=o['start_ticks'], boot_id=o['boot_id'], value=o['counter'],
                        unix_time=int(m5.decimal.Decimal(o['unix_time'])))

        for key, change in (('pid', dict(pid=1)), ('start_ticks', dict(start_ticks=2)), ('boot_id', dict(boot_id=str(uuid.uuid4()))),
                            ('value', dict(counter=10)), ('unix_time', dict(unix_time='999.000000000')), ('ok', {})):
            b = self.resign(self.b, **change)
            try:
                fixture.validate_continuity(legacy(self.a), legacy(b))
                legacy_ok = True
            except RuntimeError:
                legacy_ok = False
            with self.subTest(key=key):
                self.assertEqual(legacy_ok, self.failed(self.a, b) == [])


class CliTests(unittest.TestCase):
    def test_isolated_mode_with_planted_modules_in_cwd(self):
        with tempfile.TemporaryDirectory() as d:
            os.chmod(d, 0o700)
            Path(d, 'json.py').write_text('raise SystemExit("planted module imported")\n')
            Path(d, 'hmac.py').write_text('raise SystemExit("planted module imported")\n')
            nonce = os.urandom(32).hex()
            nonce_file = Path(d, 'nonce')
            nonce_file.write_text(nonce + '\n')
            nonce_file.chmod(0o600)
            boot = str(uuid.uuid4())
            a = model_probe(nonce, boot=boot, pid=7, ticks=8, counter=1, t='1000.000000000')
            b = model_probe(nonce, boot=boot, pid=7, ticks=8, counter=2, t='1500.000000000', before=1500.0, after=1501.0,
                            previous=[a['challenge']])
            Path(d, 'a.json').write_text(json.dumps(a))
            Path(d, 'b.json').write_text(json.dumps(b))
            run = subprocess.run([PY, '-I', str(HERE / 'm5_continuity.py'), 'compare', '--nonce-file', str(nonce_file), 'a.json', 'b.json'],
                                 cwd=d, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
            self.assertEqual(run.returncode, 0, run.stderr)
            self.assertTrue(json.loads(run.stdout)['passed'])
            run = subprocess.run([PY, '-I', str(HERE / 'm5_continuity.py'), 'compare', '--nonce-file', str(nonce_file), 'b.json', 'a.json'],
                                 cwd=d, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
            self.assertEqual(run.returncode, 1)
            nonce_file.chmod(0o644)
            run = subprocess.run([PY, '-I', str(HERE / 'm5_continuity.py'), 'verify', '--nonce-file', str(nonce_file), 'a.json'],
                                 cwd=d, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
            self.assertEqual(run.returncode, 2)
            self.assertIn(b'0600', run.stderr)

    def test_production_layout_renders(self):
        argv = m5.start_argv()
        self.assertIn('PATH=/usr/sbin:/usr/bin:/sbin:/bin', argv[2])
        self.assertIn('d=/run/agents-cloud-m5-continuity; m=/var/lib/agents-cloud-m5-continuity', argv[2])
        self.assertIn('< /proc/$$/stat', argv[4])
        with self.assertRaises(m5.Failure):
            m5.render(m5.PROBE, dict(m5.GUEST, run='/run/x; rm -rf /'))


if __name__ == '__main__':
    unittest.main()
