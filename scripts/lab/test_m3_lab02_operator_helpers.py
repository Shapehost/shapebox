"""Synthetic tests for the M3 lab02 operator helpers (scripts/lab/m3_lab02_qga/operator).

Everything runs against fakes in a private temporary directory: a fake vmctl that
records its argv and answers from a JSON scenario file, fake `docker`/`colima` on
PATH and a fake runner checkout. No lab host, Docker daemon or Colima VM is
contacted. Two gate tests wait out one 30 s gate interval each.

Run: python3 -B -m unittest discover -s scripts/lab -p test_m3_lab02_operator_helpers.py
"""
import calendar
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import signal
import subprocess
import sys
import tempfile
import time
import unittest

HERE = Path(__file__).resolve().parent
REPO = HERE.parent.parent
QGA = HERE / 'm3_lab02_qga'
OPS = QGA / 'operator'
RUNBOOK = REPO / 'docs' / 'runbooks' / 'm3-loopback-origin.md'
PIN_SECTION = '### lab02 QGA payload and operator helper pins'
PLACEHOLDER = '<pinned at merge>'
PROJECT = 'a' * 32
MACHINE = 'b' * 32
OTHER_MACHINE = 'c' * 32
NODE = 'd' * 32
TEMPLATE = 'e' * 32
OPERATION = 'f' * 32
DELETE_OPERATION = '9' * 32
REQUEST = 'm3-rerun6-m1'
ENGINE = 'docker_name=colima docker_mem_total=4090880000'  # the fake engine, as gate.passed names it
VM_HEADER = 'docker colima 4090880000\ncolima\nMemTotal:        3995000 kB\n'  # docker info, hostname, meminfo head

sys.path.insert(0, str(OPS))
import operator_config  # noqa: E402  (pure functions only; the helpers run it as a script)
sys.path.remove(str(OPS))

# Payloads cited by earlier reports; this change must leave them byte-identical.
UNCHANGED = {
    'observe-state.sh': 'e53b9aa926738e4a51e1cc8b0b27b59106e4e7f65c5b266355150ab921c2de5c',
    'observe-settled.sh': '9d8c364b44857c679d716ba22eeca1a662b86969740b69f1702aef32de55926f',
    'observe-tunnel-closed.sh': '449c3b7fa847b96525ffff86f9ba26d53df74a61817e1ce06691391a85f775bb',
    'observe-window.sh': '0204a62f256c00944c2d78bba2a23f17346cdbcf13bb8a55075522b3df3c3d1e',
    'm1-restart-cp.sh': '723440945c2006aa77a3649b8dcec1accd014e69c3431b6c6162ad2a398014cf',
    'm1-restart-node.sh': 'd46d41bca01e448e7120f69ce81c34e7bf42a18ad7f316fd0b69454200c69b35',
}

# Fake vmctl: records its argv (last call) and every call (.log), and answers from
# the JSON scenario file FAKE_VMCTL_STATE: {"<action>": <json output>, "fail": [actions],
# "<action>_seq": [outputs, consumed one per call]}. create/delete write vmctl's
# request-<name>.json record in --state-dir BEFORE answering, as the real client
# does, and add the server's answer ("response") only on success.
FAKE_VMCTL = '''#!/usr/bin/python3
import json, os, sys
args = sys.argv[1:]
with open(os.environ['FAKE_VMCTL_ARGS'], 'w') as f:
    f.write('\\n'.join(args) + '\\n')
with open(os.environ['FAKE_VMCTL_ARGS'] + '.log', 'a') as f:
    f.write(' '.join(args) + '\\n')
action = args[1]
flags = dict(zip(args[2::2], args[3::2]))
path = os.environ.get('FAKE_VMCTL_STATE', '')
state = json.load(open(path)) if path and os.path.exists(path) else {}
record = os.path.join(flags['--state-dir'], 'request-' + flags.get('--request', '') + '.json')
if action in ('create', 'delete') and not os.path.exists(record):
    open(record, 'w').write(json.dumps({'version': 1, 'action': action}))
if action in state.get('fail', []):
    sys.stderr.write('fake failure\\n')
    sys.exit(1)
seq = state.get(action + '_seq')
if seq:
    out = seq.pop(0)
    json.dump(state, open(path, 'w'))
elif action in state:
    out = state[action]
elif action == 'nodes':
    out = {'nodes': [{'id': 'NODE_ID', 'certificate_expires_at': '2026-11-18T12:00:31Z', 'state': 'Ready', 'sequence': 7}]}
elif action == 'operation':
    out = {'ID': flags.get('--operation'), 'Status': state.get('operation_status', 'succeeded')}
elif action == 'node-revoke':
    out = {'node_id': flags.get('--node'), 'revoked': True}
else:
    out = {}
if action in ('create', 'delete'):
    open(record, 'w').write(json.dumps({'version': 1, 'action': action, 'response': out}))
print(out if isinstance(out, str) else json.dumps(out))
'''.replace('NODE_ID', NODE)
# `docker info --format F` fills {{.Name}} and {{.MemTotal}} (bytes) into F; the
# defaults match the fake Colima VM (hostname colima, MemTotal 3995000 kB).
# FAKE_ENGINE_SEQ (comma-separated names, one per call, last one repeats) names both
# the engine and the VM hostname, as if the context and the profile switched together.
FAKE_DOCKER = '''#!/bin/sh
if [ -n "$FAKE_PROFILE" ]; then
  [ "$DOCKER_CONTEXT" = "colima-$FAKE_PROFILE" ] && [ -z "$DOCKER_HOST" ] || exit 9
  echo "$1 $DOCKER_CONTEXT" >> "$FAKE_COLIMA_COUNT.docker"
fi
case "$1" in
  ps) [ -n "$FAKE_DOCKER_FAIL" ] && exit 1
      [ -n "$FAKE_DOCKER_PS" ] && printf '%s\\n' $FAKE_DOCKER_PS; exit 0 ;;
  info) [ -n "$FAKE_DOCKER_INFO_FAIL" ] && exit 1
      [ "$2" = --format ] || exit 3
      if [ -n "$FAKE_ENGINE_SEQ" ]; then
        n=$(cat "$FAKE_COLIMA_COUNT.engine" 2>/dev/null || echo 0); echo $((n + 1)) > "$FAKE_COLIMA_COUNT.engine"
        FAKE_DOCKER_NAME=$(echo "$FAKE_ENGINE_SEQ" | awk -F, -v i=$((n + 1)) '{print (i <= NF) ? $i : $NF}')
      fi
      printf '%s\\n' "$3" | sed -e "s/{{.Name}}/${FAKE_DOCKER_NAME:-colima}/" -e "s/{{.MemTotal}}/${FAKE_DOCKER_MEM:-4090880000}/"
      exit 0 ;;
  events) exec sleep 30 ;;
esac
exit 3
'''
# Fake `colima ssh -- cat /proc/sys/kernel/hostname /proc/meminfo /proc/pressure/memory`. FAKE_MEM_SEQ
# (comma-separated kB values, one per call, last one repeats) overrides FAKE_MEM_KB.
FAKE_COLIMA = '''#!/bin/sh
if [ -n "$FAKE_PROFILE" ]; then
  [ "$1 $2 $3 $4" = "ssh -p $FAKE_PROFILE --" ] || exit 9
fi
[ -n "$FAKE_COLIMA_FAIL" ] && exit 255
mem=${FAKE_MEM_KB:-3000000}
if [ -n "$FAKE_MEM_SEQ" ]; then
  n=$(cat "$FAKE_COLIMA_COUNT" 2>/dev/null || echo 0)
  echo $((n + 1)) > "$FAKE_COLIMA_COUNT"
  mem=$(echo "$FAKE_MEM_SEQ" | awk -F, -v i=$((n + 1)) '{print (i <= NF) ? $i : $NF}')
fi
if [ -n "$FAKE_ENGINE_SEQ" ]; then
  n=$(cat "$FAKE_COLIMA_COUNT.vm" 2>/dev/null || echo 0); echo $((n + 1)) > "$FAKE_COLIMA_COUNT.vm"
  FAKE_VM_HOSTNAME=$(echo "$FAKE_ENGINE_SEQ" | awk -F, -v i=$((n + 1)) '{print (i <= NF) ? $i : $NF}')
fi
echo "${FAKE_VM_HOSTNAME:-colima}"
echo "MemTotal:        3995000 kB"
echo "MemAvailable:    $mem kB"
echo "some avg10=0.00 avg60=${FAKE_PSI_SOME60:-0.00} avg300=0.00 total=10"
echo "full avg10=${FAKE_PSI_FULL10:-0.00} avg60=0.00 avg300=0.00 total=0"
'''
FAKE_RUNNER = '''import argparse, json, os, sys, time
p = argparse.ArgumentParser(); p.add_argument('--config'); p.add_argument('--work-dir'); a = p.parse_args()
if os.environ.get('FAKE_PROFILE'):
    assert os.environ.get('DOCKER_CONTEXT') == 'colima-' + os.environ['FAKE_PROFILE']
    assert 'DOCKER_HOST' not in os.environ
os.mkdir(a.work_dir, 0o700)
if os.environ.get('FAKE_RUNNER_SLEEP'):
    time.sleep(float(os.environ['FAKE_RUNNER_SLEEP']))
with open(os.path.join(a.work_dir, 'result.json'), 'w') as f: json.dump({'stage': 'complete'}, f)
with open(os.path.join(os.path.dirname(a.work_dir), 'fake-runner-calls'), 'a') as f: f.write(a.config + '\\n')
print(json.dumps({'completed': True}))
'''


def sha(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def write(path, text, mode):
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text)
    os.chmod(path, mode)
    return path


def private_dir(path):
    path = Path(path)
    path.mkdir(mode=0o700, parents=True)
    os.chmod(path, 0o700)
    return path


class Fixture:
    def __init__(self):
        self.root = Path(os.path.realpath(tempfile.mkdtemp(prefix='m3ops-')))
        os.chmod(self.root, 0o700)
        r = self.root
        self.install = private_dir(r / 'install')
        write(self.install / 'server-ca.pem', 'CA\n', 0o600)
        for role in ('admin', 'operator'):
            private_dir(self.install / ('state-' + role))
        self.vmctl = write(r / 'tools' / 'vmctl', FAKE_VMCTL, 0o700)
        os.chmod(r / 'tools', 0o755)
        self.bin = r / 'bin'
        write(self.bin / 'docker', FAKE_DOCKER, 0o755)
        write(self.bin / 'colima', FAKE_COLIMA, 0o755)
        self.checkout = r / 'checkout'
        self.runner = write(self.checkout / 'scripts/lab/persistent_user_workflow.py', FAKE_RUNNER, 0o644)
        for d in (self.checkout, self.checkout / 'scripts', self.checkout / 'scripts/lab'):
            os.chmod(d, 0o755)
        self.stage = private_dir(r / 'stage')
        executor = write(self.stage / 'executor.py', '# executor\n', 0o700)
        write(self.stage / 'staging-manifest.json', json.dumps({'version': 1, 'files': {'executor.py': sha(executor)}}), 0o600)
        self.logs = private_dir(r / 'rerun-5')
        self.work = self.logs / 'run-1'
        self.workflow = write(r / 'workflow.json', json.dumps({
            'origin': 'https://127.0.0.1:18443', 'vmctl': str(self.vmctl), 'vmctl_sha256': sha(self.vmctl),
            'browser_executor': str(executor), 'browser_executor_sha256': sha(executor)}), 0o600)
        self.args_file = r / 'vmctl-args'
        self.values = {
            'ORIGIN': 'https://127.0.0.1:18443',
            'INSTALL_DIR': str(self.install),
            'VMCTL': str(self.vmctl),
            'VMCTL_SHA256': sha(self.vmctl),
            'RUNNER_CHECKOUT': str(self.checkout),
            'RUNNER_SHA256': sha(self.runner),
            'RUNNER_CONFIG': str(self.workflow),
            'STAGE_DIR': str(self.stage),
            'LOG_DIR': str(self.logs),
            'WORK_DIR': str(self.work),
            'GATE_ALLOW_CONTAINERS': 'baseline-pg,buildx_buildkit.local',
            'GATE_MODE': 'headroom',
            'GATE_MEM_FLOOR_MIB': '2048',
            'GATE_READINGS': '2',
            'GATE_INTERVAL_S': '30',
            'GATE_PSI_SOME_AVG60_MAX': '1.00',
            'START_SLOT_S': '900',
            'EXPECTED_RUN_S': '900',
            'ROTATION_MARGIN_S': '600',
            'M1_ROLE': 'operator',
            'M1_PROJECT': PROJECT,
            'M1_TEMPLATE': TEMPLATE,
            'M1_NODE': NODE,
            'M1_REQUEST': REQUEST,
        }
        self.state_file = r / 'vmctl-state.json'
        self.config = self.write_config()

    def write_config(self, values=None, extra='', mode=0o600):
        values = self.values if values is None else values
        body = '# test config\n' + ''.join('%s=%s\n' % kv for kv in values.items()) + extra
        return write(self.root / 'operator.conf', body, mode)

    def env(self, **more):
        env = dict(os.environ)
        env['PATH'] = '%s:%s' % (self.bin, env.get('PATH', '/usr/bin:/bin'))
        env['FAKE_VMCTL_ARGS'] = str(self.args_file)
        env['FAKE_DOCKER_PS'] = 'baseline-pg buildx_buildkit.local'
        env['FAKE_VMCTL_STATE'] = str(self.state_file)
        env['FAKE_COLIMA_COUNT'] = str(self.root / 'colima-count')
        env.update(more)
        return env

    def state(self, **values):
        self.state_file.write_text(json.dumps(values))

    def calls(self):
        log = Path(str(self.args_file) + '.log')
        return log.read_text().splitlines() if log.exists() else []

    def arm_start(self, since_rotation=120, gate_age=10, expiry_offset=None, state='Ready', config_sha=None):
        """Write a fresh gate pass and rotation-watch files as if a rotation happened `since_rotation` s ago."""
        now = int(time.time())
        expiry = now - since_rotation + 3600 if expiry_offset is None else now + expiry_offset
        stamp = time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime(expiry))
        sha_value = config_sha or sha(self.config)
        write(self.logs / 'gate.passed', 'epoch=%d mode=%s floor_mib=%s readings=%s config_sha256=%s %s\n' % (
            now - gate_age, self.values['GATE_MODE'], self.values['GATE_MEM_FLOOR_MIB'], self.values['GATE_READINGS'],
            sha_value, ENGINE), 0o600)
        write(self.logs / 'rotation.current', 'polled=%d expiry=%s state=%s sequence=9\n' % (now - 5, stamp, state), 0o600)
        write(self.logs / 'rotation.last', 'seen=%d expiry=%s previous=x\n' % (expiry - 3600 + 10, stamp), 0o600)

    def m1(self, *args, **env):
        return subprocess.run(['/usr/bin/python3', '-I', str(OPS / 'm1_live.py'), str(self.config)] + [str(a) for a in args],
                              env=self.env(**env), capture_output=True, text=True, timeout=120)

    def revoke(self, *args, **env):
        return subprocess.run(['/usr/bin/python3', '-I', str(OPS / 'node_revoke.py'), str(self.config)] + [str(a) for a in args],
                              env=self.env(**env), capture_output=True, text=True, timeout=120)

    def sh(self, script, *args, **env):
        child = self.env(**env)
        if script in ('gate-watch.sh', 'rotation-watch.sh'):
            # A real second boundary between the two initial date calls can
            # consume a one-second test window before the first reading.
            # Advance only by the watcher's requested sleeps. Start in the
            # recent past so a passed gate is valid for real-time validation.
            clock = self.root / 'watch-clock'
            clock.mkdir(exist_ok=True)
            write(clock / 'epoch', str(int(time.time()) - 120) + '\n', 0o600)
            write(clock / 'date', """#!/bin/sh
if [ "$1" = +%s ]; then cat "$WATCH_EPOCH"; else exec /bin/date "$@"; fi
""", 0o755)
            write(clock / 'sleep', """#!/bin/sh
read -r now < "$WATCH_EPOCH" || exit 1
echo "$((now + $1))" > "$WATCH_EPOCH"
""", 0o755)
            child.update(PATH=str(clock) + os.pathsep + child['PATH'], WATCH_EPOCH=str(clock / 'epoch'))
        return subprocess.run([str(OPS / script)] + [str(a) for a in args], env=child,
                              capture_output=True, text=True, timeout=60)

    def validate(self, helper, *extra):
        return subprocess.run(['/usr/bin/python3', '-I', str(OPS / 'operator_config.py'), '--helper', helper]
                              + list(extra) + [str(self.config)], capture_output=True, text=True, timeout=30)

    def cleanup(self):
        shutil.rmtree(self.root, ignore_errors=True)


class Base(unittest.TestCase):
    def setUp(self):
        self.f = Fixture()
        self.addCleanup(self.f.cleanup)

    def assertRefused(self, result, text=None):
        self.assertEqual(result.returncode, 2, result.stdout + result.stderr)
        self.assertIn('refused', result.stderr)
        if text:
            self.assertIn(text, result.stderr)


class ConfigValidation(Base):
    def test_valid_config_passes_every_helper(self):
        for helper in ('rotation', 'gate', 'sampler', 'run', 'm1', 'revoke'):
            result = self.f.validate(helper)
            self.assertEqual(result.returncode, 0, helper + result.stderr)
            self.assertIn('WORK_DIR=%s\n' % self.f.work, result.stdout)
        self.assertEqual(self.f.validate('vm', '--role', 'operator').returncode, 0)

    def test_explicit_dedicated_profile_validation(self):
        for value in ('', 'default', '../other', '-p', 'Mixed_Case', 'trial-', 'a' * 57):
            self.f.write_config(dict(self.f.values, COLIMA_PROFILE=value))
            self.assertRefused(self.f.validate('gate'), 'COLIMA_PROFILE')
        self.f.write_config(extra='COLIMA_PROFILE=a\nCOLIMA_PROFILE=b\n')
        self.assertRefused(self.f.validate('gate'), 'duplicate key')

    def test_missing_unknown_and_duplicate_keys_refused(self):
        values = dict(self.f.values)
        del values['STAGE_DIR']
        self.f.write_config(values)
        self.assertRefused(self.f.validate('run'), 'missing keys STAGE_DIR')
        self.f.write_config(extra='EXTRA=1\n')
        self.assertRefused(self.f.validate('run'), 'unknown key')
        self.f.write_config(extra='LOG_DIR=%s\n' % self.f.logs)
        self.assertRefused(self.f.validate('run'), 'duplicate key')

    def test_unsafe_values_refused(self):
        for key, value in [('WORK_DIR', 'relative/run-1'), ('WORK_DIR', str(self.f.logs) + '/../x'),
                           ('LOG_DIR', str(self.f.logs) + '/$(id)'), ('ORIGIN', 'https://lab02.example:18443'),
                           ('RUNNER_SHA256', 'abc'), ('GATE_ALLOW_CONTAINERS', 'a,a'),
                           ('WORK_DIR', str(self.f.stage) + '/run-1')]:
            values = dict(self.f.values, **{key: value})
            self.f.write_config(values)
            self.assertRefused(self.f.validate('run'))
        self.f.write_config(extra='WORK_DIR = x\n')
        self.assertRefused(self.f.validate('run'))

    def test_config_must_be_owner_only(self):
        self.f.write_config(mode=0o644)
        self.assertRefused(self.f.validate('run'), 'too open')

    def test_existing_work_dir_refused_even_if_empty(self):
        private_dir(self.f.work)
        self.assertRefused(self.f.validate('run'), 'already exists')
        self.assertRefused(self.f.validate('gate'), 'already exists')
        (self.f.work / 'result.json').write_text('{}')
        self.assertRefused(self.f.validate('run'), 'already exists')

    def test_spent_log_dir_refused(self):
        (self.f.logs / 'run.rc').write_text('1\n')
        self.assertRefused(self.f.validate('run'), 'spent')

    def test_runner_digest_and_binding_checked(self):
        self.f.write_config(dict(self.f.values, RUNNER_SHA256='0' * 64))
        self.assertRefused(self.f.validate('run'), 'runner digest')
        self.f.write_config()
        data = json.loads(self.f.workflow.read_text())
        data['browser_executor'] = str(self.f.root / 'elsewhere' / 'executor.py')
        self.f.workflow.write_text(json.dumps(data))
        self.assertRefused(self.f.validate('run'), 'browser_executor')

    def test_vmctl_digest_checked(self):
        self.f.write_config(dict(self.f.values, VMCTL_SHA256='0' * 64))
        self.assertRefused(self.f.validate('vm', '--role', 'admin'), 'VMCTL digest')

    def test_executed_files_must_sit_in_directories_only_the_operator_writes(self):
        os.chmod(self.f.vmctl.parent, 0o775)
        self.assertRefused(self.f.validate('vm', '--role', 'admin'), 'VMCTL directory')
        os.chmod(self.f.vmctl.parent, 0o755)
        os.chmod(self.f.runner.parent, 0o777)
        self.assertRefused(self.f.validate('run'), 'RUNNER_CHECKOUT')

    def test_symlinked_config_and_runner_config_refused(self):
        link = self.f.root / 'link.conf'
        os.symlink(self.f.config, link)
        result = subprocess.run(['/usr/bin/python3', '-I', str(OPS / 'operator_config.py'), '--helper', 'run', str(link)],
                                capture_output=True, text=True, timeout=30)
        self.assertRefused(result, 'symlinks refused')
        moved = self.f.root / 'workflow-real.json'
        os.rename(self.f.workflow, moved)
        os.symlink(moved, self.f.workflow)
        self.assertRefused(self.f.validate('run'), 'RUNNER_CONFIG')

    def test_gate_slot_and_m1_settings_validated(self):
        bad = [('GATE_MODE', 'off'), ('GATE_MEM_FLOOR_MIB', '2047'), ('GATE_MEM_FLOOR_MIB', '1200'),
               ('GATE_MEM_FLOOR_MIB', '3585'), ('GATE_MEM_FLOOR_MIB', '02048'), ('GATE_READINGS', '1'),
               ('GATE_INTERVAL_S', '29'), ('GATE_PSI_SOME_AVG60_MAX', '1.0'), ('GATE_PSI_SOME_AVG60_MAX', '10.01'),
               ('GATE_PSI_SOME_AVG60_MAX', '-1.00'), ('START_SLOT_S', '60'), ('EXPECTED_RUN_S', '299'),
               ('ROTATION_MARGIN_S', '299'), ('M1_ROLE', 'admin'), ('M1_ROLE', 'Operator'), ('M1_PROJECT', PROJECT[:31]),
               ('M1_TEMPLATE', TEMPLATE.upper()), ('M1_NODE', ''), ('M1_REQUEST', 'm1.create'), ('M1_REQUEST', '-m1')]
        for key, value in bad:
            self.f.write_config(dict(self.f.values, **{key: value}))
            self.assertRefused(self.f.validate('gate'), key)
        # The slot, the expected run and the margin must fit in one 45-minute rotation interval.
        self.f.write_config(dict(self.f.values, START_SLOT_S='1200', EXPECTED_RUN_S='900', ROTATION_MARGIN_S='601'))
        self.assertRefused(self.f.validate('gate'), 'rotation interval')
        self.f.write_config(dict(self.f.values, START_SLOT_S='1200', EXPECTED_RUN_S='900', ROTATION_MARGIN_S='600'))
        self.assertEqual(self.f.validate('gate').returncode, 0)
        self.f.write_config(dict(self.f.values, GATE_MODE='strict', GATE_PSI_SOME_AVG60_MAX='0.00', GATE_MEM_FLOOR_MIB='3584'))
        self.assertEqual(self.f.validate('gate').returncode, 0)

    def test_reading_evaluator(self):
        good = (VM_HEADER + 'MemAvailable:    2200000 kB\nsome avg10=0.00 avg60=0.40 avg300=0.10 total=5\n'
                'full avg10=0.00 avg60=0.10 avg300=0.00 total=1\n')
        ok, detail = operator_config.evaluate_reading(good, 2048, 100)
        self.assertTrue(ok, detail)
        self.assertIn('mem_avail_kib=2200000', detail)
        self.assertIn('docker=colima docker_mem_total=4090880000 vm=colima vm_mem_total=4090880000', detail)
        cases = [
            (good.replace('2200000', '2097151'), 'below_floor'),          # 1 kB under 2048 MiB
            (good.replace('full avg10=0.00', 'full avg10=0.01'), 'psi_full'),
            (good.replace('avg60=0.40', 'avg60=1.00'), 'psi_some'),         # the bound itself does not pass
            (good.replace('MemAvailable', 'MemFree'), 'unreadable'),
            (good + 'MemAvailable:    2200000 kB\n', 'unreadable'),
            ('\n'.join(good.splitlines()[:4]) + '\n', 'unreadable'),
            ('', 'unreadable'),
            (good.replace(' kB', ' MB'), 'unreadable'),
            # The Docker engine must be the VM that was read: another profile or context never passes.
            (good.split('\n', 1)[1], 'unreadable'),                                     # no docker line
            (good.replace('docker colima ', 'docker colima-other '), 'docker_engine_is_not_this_vm'),
            (good.replace('\ncolima\n', '\ncolima-other\n'), 'docker_engine_is_not_this_vm'),
            (good.replace('4090880000', '4090880512'), 'docker_engine_is_not_this_vm'),
            (good.replace('MemTotal:        3995000 kB\n', ''), 'unreadable'),
        ]
        for text, reason in cases:
            ok, detail = operator_config.evaluate_reading(text, 2048, 100)
            self.assertFalse(ok, text)
            self.assertIn(reason, detail)
        self.assertEqual(operator_config.evaluate_reading(good.replace('2200000', '2097152'), 2048, 100)[0], True)

    def test_reading_cli_and_refusals(self):
        run = lambda text, *extra: subprocess.run(
            ['/usr/bin/python3', '-I', str(OPS / 'operator_config.py'), '--helper'] + list(extra) + [str(self.f.config)],
            input=text, capture_output=True, text=True, timeout=30)
        good = VM_HEADER + 'MemAvailable: 3000000 kB\nsome avg10=0.00 avg60=0.00 avg300=0.00 total=0\nfull avg10=0.00 avg60=0.00 avg300=0.00 total=0\n'
        result = run(good, 'gate', '--reading-stdin')
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertTrue(result.stdout.startswith('ok '))
        result = run(good.replace('3000000', '1000000'), 'gate', '--reading-stdin')
        self.assertEqual(result.returncode, 1)
        self.assertTrue(result.stdout.startswith('fail '))
        self.assertRefused(run(good, 'run', '--reading-stdin'), 'reading-stdin')

    def test_slot_decision(self):
        expiry = 1_000_000_000
        issued = expiry - 3600
        ok = operator_config.slot_decision(issued + 300, issued + 10, expiry, 900, 900, 600)
        self.assertEqual(ok, (issued, expiry - 900, issued + 1200))
        for now, seen, slot, reason in [
                (issued + 59, issued, 900, 'only 59 s'),                 # inside the rotation's first minute
                (issued + 901, issued, 900, 'outside the start slot'),   # late start
                (issued + 300, issued + 121, 900, 'lifetime'),           # watcher saw it too late: lifetime unknown
                (issued + 300, issued - 121, 900, 'lifetime'),
                # A slot the config validation would refuse: the end-margin check still holds.
                (issued + 1300, issued, 1500, 'next predicted rotation')]:
            with self.assertRaises(operator_config.Refused) as caught:
                operator_config.slot_decision(now, seen, expiry, slot, 900, 600)
            self.assertIn(reason, str(caught.exception))

    def test_parse_utc(self):
        self.assertEqual(operator_config.parse_utc('2026-11-18T14:02:12Z'), 1795010532)
        self.assertEqual(operator_config.parse_utc('2026-11-18T14:02:12.123456789Z'), 1795010532)
        self.assertEqual(operator_config.parse_utc('2026-11-18T14:02:12+00:00'), 1795010532)
        for text in ('2026-11-18 14:02:12Z', '2026-11-18T14:02:12+01:00', '2026-13-18T14:02:12Z', '', 'ERR'):
            self.assertIsNone(operator_config.parse_utc(text), text)

    def test_start_requires_fresh_gate_pass_and_slot(self):
        self.assertRefused(self.f.validate('start'), 'gate pass')
        self.f.arm_start()
        result = self.f.validate('start')
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn('START_SINCE_ROTATION_S=', result.stdout)
        self.assertRegex(result.stdout, r'\nSTART_GATE_PASS_AGE_S=1[0-2]\n')
        refusals = [
            (dict(gate_age=301), 'it must be 0..300 s old'),
            (dict(gate_age=-60), 'gate pass is -'),  # -59 or -60, by when the second turns
            (dict(config_sha='0' * 64), 'another config'),
            (dict(since_rotation=30), 'only'),
            (dict(since_rotation=901), 'outside the start slot'),
            (dict(state='Revoked'), 'not ready'),
        ]
        for kwargs, reason in refusals:
            self.f.arm_start(**kwargs)
            self.assertRefused(self.f.validate('start'), reason)
        self.f.arm_start()
        write(self.f.logs / 'gate.passed', 'epoch=%d mode=strict floor_mib=2048 readings=2 config_sha256=%s\n'
              % (time.time(), sha(self.f.config)), 0o600)
        self.assertRefused(self.f.validate('start'), 'configured gate')

    def test_start_requires_the_gate_pass_to_name_its_engine(self):
        self.f.arm_start()
        self.assertIn('\nSTART_DOCKER_ENGINE=colima/4090880000\n', self.f.validate('start').stdout)
        for engine in ('', 'docker_name=colima', 'docker_name=co/lima docker_mem_total=1', 'docker_name=colima docker_mem_total=0'):
            self.f.arm_start()
            text = (self.f.logs / 'gate.passed').read_text().replace(ENGINE, engine).replace('  ', ' ').replace(' \n', '\n')
            write(self.f.logs / 'gate.passed', text, 0o600)
            self.assertRefused(self.f.validate('start'), 'Docker engine')

    def test_python_helpers_refuse_without_isolated_mode(self):
        for script, argv in (('operator_config.py', ['--helper', 'gate', str(self.f.config)]),
                             ('m1_live.py', [str(self.f.config), 'status']),
                             ('node_revoke.py', [str(self.f.config), 'verify'])):
            result = subprocess.run(['/usr/bin/python3', str(OPS / script)] + argv, env=self.f.env(),
                                    capture_output=True, text=True, timeout=30)
            self.assertRefused(result, 'isolated')
        self.assertEqual(self.f.calls(), [])

    def test_start_fails_closed_on_rotation_watch_state(self):
        now = int(time.time())
        self.f.arm_start()
        current = (self.f.logs / 'rotation.current').read_text()
        cases = [
            ('rotation.current', 'polled=%d error=KeyError\n' % now, 'last poll failed'),
            ('rotation.current', current.replace('polled=%d' % (now - 5), 'polled=%d' % (now - 61)), 'must be running'),
            ('rotation.current', current.replace('expiry=', 'expiry=x'), 'invalid certificate expiry'),
            ('rotation.current', current + current, 'exactly one line'),
            ('rotation.last', 'seen=%d expiry=2026-01-01T00:00:00Z previous=x\n' % now, 'not observed being installed'),
        ]
        for name, text, reason in cases:
            self.f.arm_start()
            write(self.f.logs / name, text, 0o600)
            self.assertRefused(self.f.validate('start'), reason)
        self.f.arm_start()
        os.unlink(self.f.logs / 'rotation.last')
        self.assertRefused(self.f.validate('start'), 'none seen')
        self.f.arm_start()
        os.chmod(self.f.logs / 'rotation.current', 0o644)
        self.assertRefused(self.f.validate('start'), 'too open')


class VmAllowlist(Base):
    def vm(self, *args):
        return self.f.sh('vm.sh', self.f.config, *args)

    def called_args(self):
        return self.f.args_file.read_text().split('\n')[:-1] if self.f.args_file.exists() else None

    def test_read_only_actions_pass_through_with_pinned_connection(self):
        cases = [
            ('session',), ('projects',), ('templates', '--project', PROJECT), ('machines', '--project', PROJECT),
            ('operation', '--project', PROJECT, '--operation', MACHINE), ('nodes',), ('nodes', '--limit', '10'),
            ('watch', '--project', PROJECT, '--operation', MACHINE, '--interval', '3s', '--timeout', '5m'),
            ('node-maintenance-plan', '--node', NODE),
        ]
        for case in cases:
            result = self.vm('admin', *case)
            self.assertEqual(result.returncode, 0, str(case) + result.stderr)
            self.assertEqual(self.called_args(), ['user', case[0], '--origin', 'https://127.0.0.1:18443',
                                                  '--ca-file', str(self.f.install / 'server-ca.pem'),
                                                  '--state-dir', str(self.f.install / 'state-admin')] + list(case[1:]))

    def test_other_actions_refused_before_vmctl(self):
        for action in ('start', 'stop', 'suspend', 'resume', 'exec', 'exec-result', 'login', 'logout',
                       'checkpoint-delete', 'snapshot-delete', 'publication-delete', 'node-revoke',
                       'node-maintenance-set', 'user-create', 'member-remove', 'reboot-retire', 'file-upload', ''):
            self.assertRefused(self.vm('operator', action, '--project', PROJECT, '--machine', MACHINE), 'allowlist')
        self.assertIsNone(self.called_args())

    def test_connection_overrides_and_malformed_flags_refused(self):
        for case in [('machines', '--origin', 'https://evil:1'), ('machines', '--state-dir', '/tmp/x'),
                     ('machines', '--ca-file', '/tmp/ca'), ('machines', '--dev-loopback', 'true'),
                     ('machines', '--project=' + PROJECT), ('machines', 'positional'),
                     ('machines', '--project', PROJECT, '--project', PROJECT), ('machines', '--project'),
                     ('machines', '--project', '../x'), ('session', '--project', PROJECT),
                     ('nodes', '--machine', MACHINE)]:
            self.assertRefused(self.vm('admin', *case))
        self.assertIsNone(self.called_args())

    def test_delete_requires_exact_confirm(self):
        base = ('delete', '--project', PROJECT, '--machine', MACHINE, '--request', 'rerun5-settle-delete')
        self.assertRefused(self.vm('operator', *base), '--confirm')
        self.assertRefused(self.vm('operator', *base, '--confirm', OTHER_MACHINE), '--confirm')
        self.assertRefused(self.vm('operator', 'delete', '--project', PROJECT, '--machine', MACHINE, '--confirm', MACHINE), '--request')
        self.assertIsNone(self.called_args())
        result = self.vm('operator', *base, '--confirm', MACHINE)
        self.assertEqual(result.returncode, 0, result.stderr)
        args = self.called_args()
        self.assertEqual(args[:2], ['user', 'delete'])
        self.assertNotIn('--confirm', args)
        self.assertEqual(args[-6:], list(base[1:]))

    def create(self, role='operator', **over):
        args = dict(project=PROJECT, template=TEMPLATE, request=REQUEST + '-create', confirm=REQUEST + '-create')
        args.update(over)
        flags = []
        for key in ('project', 'template', 'request', 'confirm'):
            if args[key] is not None:
                flags += ['--' + key, args[key]]
        return self.vm(role, 'create', *flags)

    def test_create_bound_to_config_and_confirmed(self):
        self.f.state(machines={'machines': []})
        for role, over, reason in [
                ('admin', {}, 'M1_ROLE'),
                ('operator', dict(project=OTHER_MACHINE), 'M1_PROJECT'),
                ('operator', dict(template=OTHER_MACHINE), 'M1_TEMPLATE'),
                ('operator', dict(request=REQUEST + '-other', confirm=REQUEST + '-other'), 'M1_REQUEST-create'),
                ('operator', dict(confirm=None), '--confirm'),
                ('operator', dict(confirm=REQUEST + '-other'), '--confirm'),
                ('operator', dict(template=None), '--template')]:
            self.assertRefused(self.create(role, **over), reason)
        self.assertRefused(self.vm('operator', 'create', '--project', PROJECT, '--template', TEMPLATE, '--machine', MACHINE,
                                   '--request', REQUEST + '-create', '--confirm', REQUEST + '-create'), 'not allowed')
        self.assertEqual(self.f.calls(), [])

    def test_create_refused_unless_every_machine_is_deleted(self):
        deleted = {'id': MACHINE, 'project_id': PROJECT, 'desired_state': 'deleted', 'observed_state': 'deleted'}
        for rows in ([dict(deleted, observed_state='running')], [deleted, dict(deleted, id=OTHER_MACHINE, desired_state='running')],
                     [dict(deleted, desired_state='stopped', observed_state='stopped')]):
            self.f.state(machines={'machines': rows})
            self.assertRefused(self.create(), 'not deleted')
        for state in ({'fail': ['machines']}, {'machines': 'not json'}, {'machines': {'machines': 'x'}}, {'machines': {}}):
            self.f.state(**state)
            self.assertRefused(self.create(), 'create refused' if 'fail' not in state else 'inventory read')
        self.assertFalse(any(' create ' in ' %s ' % c for c in self.f.calls()), self.f.calls())
        self.assertTrue(all(c.startswith('user machines ') for c in self.f.calls()))

    def test_create_when_all_deleted_and_exact_retry_skips_inventory(self):
        deleted = {'id': MACHINE, 'project_id': PROJECT, 'desired_state': 'deleted', 'observed_state': 'deleted'}
        self.f.state(machines={'machines': [deleted]})
        result = self.create()
        self.assertEqual(result.returncode, 0, result.stderr)
        args = self.called_args()
        self.assertEqual(args[:2], ['user', 'create'])
        self.assertNotIn('--confirm', args)
        self.assertEqual(args[-6:], ['--project', PROJECT, '--template', TEMPLATE, '--request', REQUEST + '-create'])
        self.assertEqual([c.split()[1] for c in self.f.calls()], ['machines', 'create'])
        # vmctl now holds request-<name>.json with the server's response: the same request
        # is a pure replay, even though the project now has the live machine it created.
        self.f.state(machines={'machines': [dict(deleted, id=OTHER_MACHINE, desired_state='running', observed_state='running')]})
        result = self.create()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual([c.split()[1] for c in self.f.calls()], ['machines', 'create', 'create'])

    def test_unanswered_request_record_still_checks_the_inventory(self):
        # vmctl persists the record before sending. A create that failed before admission
        # leaves a record without an answer; its retry may create, so it must not skip the
        # check while another machine has become live meanwhile.
        live = {'id': OTHER_MACHINE, 'project_id': PROJECT, 'desired_state': 'running', 'observed_state': 'running'}
        record = self.f.install / 'state-operator' / ('request-%s-create.json' % REQUEST)
        for text in ('{"version": 1, "action": "create"}', '{"version": 1, "response": null}', '{', ''):
            write(record, text, 0o600)
            self.f.state(machines={'machines': [live]})
            self.assertRefused(self.create(), 'not deleted')
        self.assertFalse(any(' create ' in ' %s ' % c for c in self.f.calls()), self.f.calls())
        # With every machine deleted the unanswered request is resent (same name, same key).
        write(record, '{"version": 1, "action": "create"}', 0o600)
        self.f.state(machines={'machines': [dict(live, desired_state='deleted', observed_state='deleted')]})
        self.assertEqual(self.create().returncode, 0)
        # An answered rejection is also a pure replay: vmctl sends nothing.
        write(record, '{"version": 1, "rejection": {"status": 409, "code": "conflict"}}', 0o600)
        self.f.state(machines={'machines': [live]})
        self.assertEqual(self.create().returncode, 0)
        self.assertEqual(self.f.calls()[-1].split()[1], 'create')
        # A symlinked record is never trusted as answered.
        os.unlink(record)
        target = write(self.f.root / 'answered.json', '{"response": {"machine": {}}}', 0o600)
        os.symlink(target, record)
        self.assertRefused(self.create(), 'not deleted')

    def test_operator_commands_take_no_timeout(self):
        # vmctl's onboarding parser has no --timeout; refuse it here instead of failing in vmctl.
        self.assertRefused(self.vm('admin', 'nodes', '--timeout', '5m'), 'not allowed')
        self.assertRefused(self.vm('admin', 'node-maintenance-plan', '--node', NODE, '--timeout', '5m'), 'not allowed')
        self.assertIsNone(self.called_args())
        result = self.vm('operator', 'machines', '--project', PROJECT, '--timeout', '5m')
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(self.called_args()[-4:], ['--project', PROJECT, '--timeout', '5m'])

    def test_role_must_have_state_dir(self):
        self.assertRefused(self.vm('viewer', 'session'), 'role state')
        self.assertRefused(self.vm('../admin', 'session'), 'invalid role')
        self.assertIsNone(self.called_args())

    def test_changed_vmctl_refused(self):
        self.f.vmctl.write_text(FAKE_VMCTL + '# changed\n')
        self.assertRefused(self.vm('admin', 'session'), 'VMCTL digest')


class RunAndWatchers(Base):
    def test_run_once_then_refuse_spent_dirs(self):
        self.f.arm_start()
        result = self.f.sh('run.sh', self.f.config)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual((self.f.logs / 'run.rc').read_text(), '0\n')
        self.assertTrue((self.f.work / 'result.json').exists())
        pins = (self.f.logs / 'run.pins').read_text()
        self.assertIn('runner_sha256=' + self.f.values['RUNNER_SHA256'], pins)
        self.assertIn('work_dir=%s' % self.f.work, pins)
        self.assertIn('START_ROTATION_AT=', pins)
        self.assertIn('START_EXPECTED_END_AT=', pins)
        self.assertIn('gate_passed=epoch=', pins)
        again = self.f.sh('run.sh', self.f.config)
        self.assertRefused(again, 'already exists')
        self.assertEqual((self.f.logs / 'fake-runner-calls').read_text().count('\n'), 1)

    def test_run_refuses_reused_log_dir_with_new_work_dir(self):
        (self.f.logs / 'run.started').write_text('earlier\n')
        self.f.write_config(dict(self.f.values, WORK_DIR=str(self.f.logs / 'run-2')))
        self.assertRefused(self.f.sh('run.sh', self.f.config), 'spent')
        self.assertFalse((self.f.logs / 'run-2').exists())

    def test_runner_ignores_python_environment(self):
        inject = self.f.root / 'inject'
        marker = self.f.root / 'injected'
        write(inject / 'sitecustomize.py', 'open(%r, "w").write("x")\n' % str(marker), 0o644)
        self.f.arm_start()
        result = self.f.sh('run.sh', self.f.config, PYTHONPATH=str(inject), PYTHONINSPECT='1')
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertFalse(marker.exists(), 'PYTHONPATH code ran inside the pinned runner')

    def test_interrupted_run_stops_background_jobs(self):
        self.f.arm_start()
        proc = subprocess.Popen([str(OPS / 'run.sh'), str(self.f.config)], env=self.f.env(FAKE_RUNNER_SLEEP='30'),
                                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, start_new_session=True)
        self.addCleanup(lambda: self._killpg(proc.pid, signal.SIGKILL))
        deadline = time.time() + 20
        while not self.f.work.exists() or not (self.f.logs / 'sampler.log').exists():
            self.assertLess(time.time(), deadline, 'run did not start')
            time.sleep(0.1)
        os.killpg(proc.pid, signal.SIGINT)  # what Ctrl-C delivers to the foreground job
        self.assertEqual(proc.wait(timeout=20), 130)
        self.assertFalse((self.f.logs / 'run.rc').exists())
        deadline = time.time() + 10
        while self._killpg(proc.pid, 0):
            self.assertLess(time.time(), deadline, 'docker events or sampler outlived run.sh')
            time.sleep(0.2)

    @staticmethod
    def _killpg(pgid, sig):
        try:
            os.killpg(pgid, sig)
            return True
        except (ProcessLookupError, PermissionError):
            return False

    def test_run_refuses_outside_slot_or_gate_without_claiming(self):
        for kwargs in (dict(since_rotation=901), dict(since_rotation=20), dict(gate_age=400)):
            self.f.arm_start(**kwargs)
            self.assertRefused(self.f.sh('run.sh', self.f.config))
        self.f.arm_start()
        os.unlink(self.f.logs / 'gate.passed')
        self.assertRefused(self.f.sh('run.sh', self.f.config), 'gate pass')
        for name in ('run.started', 'run.pins', 'run.rc', 'docker-events.txt', 'sampler.log'):
            self.assertFalse((self.f.logs / name).exists(), name)
        self.assertFalse(self.f.work.exists())
        # A refusal spends nothing: the same config starts once it is inside the slot.
        self.f.arm_start()
        result = self.f.sh('run.sh', self.f.config)
        self.assertEqual(result.returncode, 0, result.stderr)

    def test_run_refuses_a_docker_engine_other_than_the_gated_one(self):
        # The gate measured colima; `docker` now reaches another engine (another context or profile).
        for env in (dict(FAKE_DOCKER_NAME='docker-desktop'), dict(FAKE_DOCKER_MEM='8000000000'),
                    dict(FAKE_DOCKER_INFO_FAIL='1')):
            self.f.arm_start()
            result = self.f.sh('run.sh', self.f.config, **env)
            self.assertRefused(result)
            self.assertRegex(result.stderr, 'not the one the gate measured|docker info failed')
            for name in ('run.started', 'run.pins', 'docker-events.txt'):
                self.assertFalse((self.f.logs / name).exists(), name)
            self.assertFalse(self.f.work.exists())

    def test_dedicated_profile_gate_sampler_and_run(self):
        self.f.write_config(dict(self.f.values, COLIMA_PROFILE='trial-1', GATE_MODE='strict',
                                 GATE_ALLOW_CONTAINERS=''))
        env = dict(FAKE_PROFILE='trial-1', DOCKER_CONTEXT='wrong', DOCKER_HOST='unix:///wrong',
                   FAKE_DOCKER_NAME='colima-trial-1', FAKE_VM_HOSTNAME='colima-trial-1', FAKE_DOCKER_PS='')
        result = self.f.sh('gate-watch.sh', self.f.config, '31', **env)
        self.assertEqual(result.returncode, 0, result.stderr)
        passed = (self.f.logs / 'gate.passed').read_text()
        self.assertIn('docker_name=colima-trial-1', passed)
        self.f.arm_start()
        write(self.f.logs / 'gate.passed', passed, 0o600)
        # A missing target must refuse before claiming the runner directory.
        self.assertRefused(self.f.sh('run.sh', self.f.config, FAKE_DOCKER_INFO_FAIL='1', **env), 'docker info')
        self.assertFalse((self.f.logs / 'run.started').exists())
        result = self.f.sh('run.sh', self.f.config, FAKE_RUNNER_SLEEP='1', **env)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn('vm=colima-trial-1', (self.f.logs / 'sampler.log').read_text())
        self.assertIn('events colima-trial-1', (self.f.root / 'colima-count.docker').read_text())

    def test_dedicated_profile_rejects_matching_but_wrong_vm_and_engine(self):
        self.f.values.update(COLIMA_PROFILE='trial-1', GATE_MODE='strict', GATE_ALLOW_CONTAINERS='')
        self.f.write_config()
        result = self.f.sh('gate-watch.sh', self.f.config, '1', FAKE_PROFILE='trial-1', FAKE_DOCKER_PS='')
        self.assertEqual(result.returncode, 1, result.stderr)
        self.assertIn('wrong_colima_profile', self.gate_log())
        self.assertFalse((self.f.logs / 'gate.passed').exists())
        self.f.arm_start()
        self.assertRefused(self.f.validate('start'), 'another profile')

    def test_run_usage(self):
        self.assertRefused(self.f.sh('run.sh'), 'usage')
        self.assertRefused(self.f.sh('run.sh', 'operator.conf'), 'absolute')

    def gate_log(self):
        return (self.f.logs / 'gate.log').read_text()

    def test_gate_passes_on_headroom_with_foreign_containers(self):
        # headroom mode: another project's containers are evidence, not a blocker.
        result = self.f.sh('gate-watch.sh', self.f.config, '100', FAKE_DOCKER_PS='baseline-pg askio-sg-pg r406-go')
        self.assertEqual(result.returncode, 0, result.stderr)
        log = self.gate_log()
        self.assertIn('ok streak=1/2 mem_avail_kib=3000000 full_avg10=0.00 some_avg60=0.00 docker=colima '
                      'docker_mem_total=4090880000 vm=colima vm_mem_total=4090880000 foreign=[askio-sg-pg r406-go ]', log)
        self.assertIn('ok streak=2/2', log)
        self.assertIn('PASSED readings=2', log)
        self.assertNotIn('blocked=', log)
        passed = (self.f.logs / 'gate.passed').read_text()
        self.assertRegex(passed, r'^epoch=\d+ mode=headroom floor_mib=2048 readings=2 config_sha256=%s %s\n$'
                         % (sha(self.f.config), ENGINE))
        self.assertEqual(os.stat(self.f.logs / 'gate.passed').st_mode & 0o777, 0o600)
        self.f.arm_start(gate_age=0)
        write(self.f.logs / 'gate.passed', passed, 0o600)
        self.assertEqual(self.f.validate('start').returncode, 0)

    def test_gate_needs_consecutive_readings(self):
        # ok, then a reading below the floor: the streak resets and the gate does not open.
        # The last value repeats, so no later reading can pass; 50 s leaves room for start-up.
        result = self.f.sh('gate-watch.sh', self.f.config, '50', FAKE_MEM_SEQ='3000000,2000000')
        self.assertEqual(result.returncode, 1, result.stderr)
        log = self.gate_log()
        self.assertIn('ok streak=1/2 mem_avail_kib=3000000', log)
        self.assertIn('fail streak=0/2 mem_avail_kib=2000000', log)
        self.assertIn('reason=below_floor_2048_mib', log)
        self.assertTrue(log.endswith('TIMEOUT\n'))
        self.assertFalse((self.f.logs / 'gate.passed').exists())

    def test_gate_streak_counts_one_engine_only(self):
        # Two passing readings, but of two engines (context and profile switched together):
        # the streak restarts, so the gate does not open on readings of different VMs.
        result = self.f.sh('gate-watch.sh', self.f.config, '50', FAKE_ENGINE_SEQ='colima-other,colima')
        self.assertEqual(result.returncode, 1, result.stderr)
        log = self.gate_log()
        self.assertIn('ok streak=1/2 mem_avail_kib=3000000 full_avg10=0.00 some_avg60=0.00 docker=colima-other', log)
        self.assertIn('ok streak=1/2 mem_avail_kib=3000000 full_avg10=0.00 some_avg60=0.00 docker=colima ', log)
        self.assertNotIn('streak=2/2', log)
        self.assertFalse((self.f.logs / 'gate.passed').exists())

    def test_gate_reading_failures_block(self):
        for env, needle in [(dict(FAKE_MEM_KB='2097151'), 'below_floor'), (dict(FAKE_PSI_FULL10='0.01'), 'psi_full'),
                            (dict(FAKE_PSI_SOME60='1.00'), 'psi_some'), (dict(FAKE_COLIMA_FAIL='1'), 'colima_ssh_failed'),
                            (dict(FAKE_DOCKER_FAIL='1'), 'blocked=docker_ps_failed'),
                            # Another Colima profile or Docker context than the VM that was read.
                            (dict(FAKE_DOCKER_NAME='colima-other'), 'docker_engine_is_not_this_vm'),
                            (dict(FAKE_VM_HOSTNAME='colima-other'), 'docker_engine_is_not_this_vm'),
                            (dict(FAKE_DOCKER_MEM='8000000000'), 'docker_engine_is_not_this_vm'),
                            (dict(FAKE_DOCKER_INFO_FAIL='1'), 'docker_info_failed')]:
            write(self.f.logs / 'gate.passed', 'stale\n', 0o600)
            result = self.f.sh('gate-watch.sh', self.f.config, '1', **env)
            self.assertEqual(result.returncode, 1, result.stderr)
            log = self.gate_log()
            self.assertIn(needle, log.splitlines()[-2])
            self.assertIn('fail streak=0/2', log.splitlines()[-2])
            self.assertFalse((self.f.logs / 'gate.passed').exists(), 'an earlier pass survived a new gate run')
        self.assertRefused(self.f.sh('gate-watch.sh', self.f.config, '0'))

    def test_gate_strict_mode_blocks_foreign_containers(self):
        self.f.write_config(dict(self.f.values, GATE_MODE='strict'))
        result = self.f.sh('gate-watch.sh', self.f.config, '1', FAKE_DOCKER_PS='baseline-pg r406-go')
        self.assertEqual(result.returncode, 1, result.stderr)
        self.assertIn('fail streak=0/2 mem_avail_kib=3000000 full_avg10=0.00 some_avg60=0.00 docker=colima '
                      'docker_mem_total=4090880000 vm=colima vm_mem_total=4090880000 foreign=[r406-go ] '
                      'blocked=strict_foreign_containers', self.gate_log())
        result = self.f.sh('gate-watch.sh', self.f.config, '1')
        self.assertEqual(result.returncode, 1, result.stderr)
        self.assertIn('ok streak=1/2', self.gate_log().splitlines()[-2])

    def test_gate_refuses_existing_work_dir(self):
        private_dir(self.f.work)
        self.assertRefused(self.f.sh('gate-watch.sh', self.f.config, '5'), 'already exists')

    def test_rotation_watch_logs_expiry(self):
        write(self.f.logs / 'rotation.last', 'seen=1 expiry=2026-11-18T12:00:31Z previous=x\n', 0o600)
        result = self.f.sh('rotation-watch.sh', self.f.config, '1')
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn('2026-11-18T12:00:31Z Ready 7', (self.f.logs / 'rotation.log').read_text())
        self.assertIn('nodes', self.f.args_file.read_text().split('\n'))
        current = (self.f.logs / 'rotation.current').read_text()
        self.assertRegex(current, r'^polled=\d+ expiry=2026-11-18T12:00:31Z state=Ready sequence=7\n$')
        self.assertEqual(os.stat(self.f.logs / 'rotation.current').st_mode & 0o777, 0o600)
        # The first reading is not a rotation, and an earlier watcher's rotation is cleared.
        self.assertFalse((self.f.logs / 'rotation.last').exists())

    def test_rotation_watch_records_an_observed_rotation(self):
        node = lambda expiry: {'nodes': [{'id': NODE, 'certificate_expires_at': expiry, 'state': 'Ready', 'sequence': 8}]}
        self.f.state(nodes_seq=[node('2026-11-18T12:00:31Z')] + [node('2026-11-18T12:45:40.5Z')] * 3)
        result = self.f.sh('rotation-watch.sh', self.f.config, '25')
        self.assertEqual(result.returncode, 0, result.stderr)
        last = (self.f.logs / 'rotation.last').read_text()
        self.assertRegex(last, r'^seen=\d+ expiry=2026-11-18T12:45:40.5Z previous=2026-11-18T12:00:31Z\n$')
        self.assertIn('expiry=2026-11-18T12:45:40.5Z', (self.f.logs / 'rotation.current').read_text())

    def test_rotation_watch_records_failed_poll(self):
        self.f.state(fail=['nodes'])
        result = self.f.sh('rotation-watch.sh', self.f.config, '1')
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertRegex((self.f.logs / 'rotation.current').read_text(), r'^polled=\d+ error=JSONDecodeError\n$')
        self.f.state(nodes={'nodes': []})
        self.f.sh('rotation-watch.sh', self.f.config, '1')
        self.assertIn('error=AssertionError', (self.f.logs / 'rotation.current').read_text())


T0 = '2026-11-18T14:00:00Z'


def machine_row(**over):
    row = {'id': MACHINE, 'project_id': PROJECT, 'template_id': TEMPLATE, 'node_id': NODE, 'generation': 1,
           'assignment_epoch': 1, 'assignment_id': OTHER_MACHINE, 'node_generation_sha256': 'a' * 64,
           'runtime_started_at': '2026-11-18T13:59:50.25Z', 'desired_state': 'running', 'observed_state': 'running',
           'runtime_current': True, 'observed_at': T0, 'observed_revision': 3, 'current_operation_id': OPERATION}
    row.update(over)
    return row


DELETED_EARLIER = {'id': OTHER_MACHINE, 'project_id': PROJECT, 'desired_state': 'deleted', 'observed_state': 'deleted'}
SETTLED_PLAN = {'node_id': NODE, 'machines': [], 'runtime_drained': True, 'retained_disks': 0, 'heartbeat_current': True}


def nodes(state='Ready', heartbeat=T0):
    return {'nodes': [{'id': NODE, 'state': state, 'sequence': 9, 'last_heartbeat': heartbeat,
                       'certificate_expires_at': '2026-11-18T14:30:00Z'}]}


class M1Live(Base):
    """Follow-on B: one live machine, restart rediscovery, delete and settlement."""

    def setUp(self):
        super().setUp()
        write(self.f.logs / 'run.rc', '0\n', 0o600)
        private_dir(self.f.work)
        write(self.f.work / 'result.json', json.dumps({'completed': True, 'cleanup_completed': True,
                                                         'runtime_acceptance': True, 'stage': 'complete', 'run_id': 'r'}), 0o600)
        self.base = {'machines': {'machines': [DELETED_EARLIER]}, 'nodes': nodes(), 'node-maintenance-plan': SETTLED_PLAN,
                     'templates': {'can_manage': True, 'templates': [{'id': TEMPLATE}]},
                     'create': {'machine': machine_row(desired_state='running', observed_state='starting', runtime_current=False)},
                     'delete': {'deletion': {'operation_id': DELETE_OPERATION, 'machine_id': MACHINE}}}
        self.f.state(**self.base)
        self.m1 = self.f.logs / 'm1'

    def scenario(self, **over):
        self.f.state(**dict(self.base, **over))

    def record(self, step):
        return json.loads((self.m1 / (step + '.json')).read_text())

    def assertStep(self, result, code, outcome=None):
        self.assertEqual(result.returncode, code, result.stdout + result.stderr)
        if outcome:
            self.assertEqual(json.loads(result.stdout.splitlines()[0])['outcome'], outcome)

    def live(self, **over):
        return {'machines': [DELETED_EARLIER, machine_row(**over)]}

    def to_running(self):
        self.assertStep(self.f.m1('precheck'), 0, 'pass')
        self.assertStep(self.f.m1('create'), 0, 'pass')
        self.scenario(machines=self.live())
        self.assertStep(self.f.m1('running', '--wait', '5'), 0, 'pass')

    def test_precheck_requires_a_passing_run(self):
        for change, reason in [(lambda: (self.f.logs / 'run.rc').write_text('1\n'), 'did not exit 0'),
                               (lambda: os.unlink(self.f.logs / 'run.rc'), 'run.rc missing'),
                               (lambda: (self.f.work / 'result.json').write_text('{"completed": false}'), 'did not pass'),
                               (lambda: (self.f.work / 'result.json').write_text('{'), 'not JSON')]:
            change()
            self.assertRefused(self.f.m1('precheck'), reason)
            self.assertFalse(self.m1.exists())
            self.setUp()

    def test_precheck_requires_empty_project_and_drained_ready_node(self):
        for over, reason in [(dict(machines=self.live()), 'not deleted'),
                             (dict(nodes=nodes(state='Cordoned')), 'not ready'),
                             (dict(nodes={'nodes': []}), 'precheck read failed'),
                             (dict(**{'node-maintenance-plan': dict(SETTLED_PLAN, retained_disks=1)}), 'maintenance plan'),
                             (dict(**{'node-maintenance-plan': dict(SETTLED_PLAN, runtime_drained=False)}), 'maintenance plan'),
                             (dict(templates={'can_manage': True, 'templates': []}), 'M1_TEMPLATE'),
                             (dict(templates={'can_manage': False, 'templates': [{'id': TEMPLATE}]}), 'M1_TEMPLATE'),
                             (dict(fail=['machines']), 'precheck read failed')]:
            self.scenario(**over)
            self.assertRefused(self.f.m1('precheck'), reason)
            self.assertFalse(self.m1.exists())
        self.assertFalse(any(' create ' in ' %s ' % c for c in self.f.calls()))

    def test_full_follow_on_b_passes_and_records_each_outcome(self):
        self.to_running()
        self.assertEqual(self.record('running')['machine']['id'], MACHINE)
        # CP restart at 14:00:10 on lab02's clock; the CP then sees a new observation and heartbeat.
        self.scenario(machines=self.live(observed_at='2026-11-18T14:00:20.5Z', observed_revision=4),
                      nodes=nodes(heartbeat='2026-11-18T14:00:21Z'))
        self.assertStep(self.f.m1('rediscovered', 'cp', '--restarted-at', '2026-11-18T14:00:10Z', '--wait', '5'), 0, 'pass')
        self.scenario(machines=self.live(observed_at='2026-11-18T14:01:00Z'), nodes=nodes(heartbeat='2026-11-18T14:01:01Z'))
        self.assertStep(self.f.m1('rediscovered', 'node', '--restarted-at', '2026-11-18T14:00:40Z', '--wait', '5'), 0, 'pass')
        self.assertStep(self.f.m1('delete'), 0, 'pass')
        self.scenario(machines={'machines': [DELETED_EARLIER, machine_row(desired_state='deleted', observed_state='deleted')]})
        self.assertStep(self.f.m1('settled', '--wait', '5'), 0, 'pass')
        self.assertEqual((self.m1 / 'b.result').read_text(), 'pass\n')
        for step in ('precheck', 'create', 'running', 'rediscovered-cp', 'rediscovered-node', 'delete', 'settled'):
            self.assertEqual(self.record(step)['outcome'], 'pass', step)
            self.assertEqual(os.stat(self.m1 / (step + '.json')).st_mode & 0o777, 0o600)
        mutations = [c for c in self.f.calls() if c.split()[1] in ('create', 'delete')]
        self.assertEqual(len(mutations), 2, mutations)
        self.assertIn('--project %s --template %s --request %s-create' % (PROJECT, TEMPLATE, REQUEST), mutations[0])
        self.assertIn('--state-dir %s/state-operator' % self.f.install, mutations[0])
        self.assertIn('--project %s --machine %s --request %s-delete' % (PROJECT, MACHINE, REQUEST), mutations[1])
        self.assertTrue(all('--confirm' not in c for c in mutations))
        status = self.f.m1('status')
        self.assertEqual(status.returncode, 0)
        self.assertIn('b.result           pass', status.stdout)

    def test_steps_run_in_order_and_once(self):
        self.assertRefused(self.f.m1('create'), 'precheck first')
        self.assertStep(self.f.m1('precheck'), 0, 'pass')
        self.assertRefused(self.f.m1('precheck'), 'already exists')
        self.assertRefused(self.f.m1('running'), 'create has not passed')
        self.assertRefused(self.f.m1('delete'), 'create has not passed')
        # A vmctl failure records nothing; the same step is an exact retry of the same request.
        self.scenario(fail=['create'])
        self.assertEqual(self.f.m1('create').returncode, 1)
        self.assertFalse((self.m1 / 'create.json').exists())
        self.scenario()
        self.assertStep(self.f.m1('create'), 0, 'pass')
        self.assertRefused(self.f.m1('create'), 'already recorded')
        self.assertRefused(self.f.m1('rediscovered', 'cp', '--restarted-at', '2026-11-18T14:00:10Z'), 'running has not passed')
        self.scenario(machines=self.live())
        self.assertStep(self.f.m1('running', '--wait', '5'), 0, 'pass')
        self.assertRefused(self.f.m1('running'), 'already recorded')
        self.assertRefused(self.f.m1('rediscovered', 'node', '--restarted-at', '2026-11-18T14:00:40Z'), 'rediscovered-cp has not passed')
        self.assertRefused(self.f.m1('settled'), 'delete has not passed')

    def test_running_fails_without_current_runtime_on_the_node(self):
        self.assertStep(self.f.m1('precheck'), 0, 'pass')
        self.assertStep(self.f.m1('create'), 0, 'pass')
        self.scenario(machines=self.live(node_id=OTHER_MACHINE))
        self.assertStep(self.f.m1('running', '--wait', '1'), 1, 'fail')
        self.assertIn('not running', self.record('running')['reason'])

    def test_running_fails_on_failed_create_operation(self):
        self.assertStep(self.f.m1('precheck'), 0, 'pass')
        self.assertStep(self.f.m1('create'), 0, 'pass')
        self.scenario(operation_status='failed')
        self.assertStep(self.f.m1('running', '--wait', '5'), 1, 'fail')
        self.assertEqual(self.record('running')['reason'], 'create operation failed')

    def test_rediscovery_fails_on_changed_identity_and_b_fails(self):
        self.to_running()
        # The VMM was restarted (new runtime start): not a rediscovery of the same live machine.
        self.scenario(machines=self.live(observed_at='2026-11-18T14:00:30Z', runtime_started_at='2026-11-18T14:00:25Z'),
                      nodes=nodes(heartbeat='2026-11-18T14:00:31Z'))
        self.assertStep(self.f.m1('rediscovered', 'cp', '--restarted-at', '2026-11-18T14:00:10Z', '--wait', '1'), 1, 'fail')
        self.assertEqual(self.record('rediscovered-cp')['after']['mismatch'], ['runtime_started_at'])
        self.assertRefused(self.f.m1('rediscovered', 'node', '--restarted-at', '2026-11-18T14:00:40Z'), 'stop-on-failure')
        # Cleanup is never skipped.
        self.assertStep(self.f.m1('delete'), 0, 'pass')
        self.scenario(machines={'machines': [machine_row(desired_state='deleted', observed_state='deleted')]})
        self.assertStep(self.f.m1('settled', '--wait', '5'), 0, 'pass')
        self.assertEqual((self.m1 / 'b.result').read_text(), 'fail\n')
        self.assertEqual(self.record('b-result')['failed_or_missing'], ['rediscovered-cp', 'rediscovered-node'])

    def test_rediscovery_needs_observation_and_heartbeat_after_restart(self):
        self.to_running()
        for machines, heartbeat, needle in [
                (self.live(observed_at='2026-11-18T14:00:05Z'), '2026-11-18T14:00:30Z', 'no machine observation after the restart'),
                (self.live(observed_at='2026-11-18T14:00:30Z'), '2026-11-18T14:00:09Z', 'no node heartbeat after the restart'),
                # `date -u` printed 14:00:10 just BEFORE the restart: evidence inside that second may predate it.
                (self.live(observed_at='2026-11-18T14:00:10.5Z'), '2026-11-18T14:00:30Z', 'no machine observation after the restart'),
                (self.live(observed_at='2026-11-18T14:00:30Z'), '2026-11-18T14:00:10.999Z', 'no node heartbeat after the restart'),
                (self.live(observed_at='2026-11-18T14:00:30Z', runtime_current=False), '2026-11-18T14:00:30Z', 'runtime_current'),
                ({'machines': [DELETED_EARLIER]}, '2026-11-18T14:00:30Z', 'machine missing from inventory')]:
            self.scenario(machines=machines, nodes=nodes(heartbeat=heartbeat))
            self.assertStep(self.f.m1('rediscovered', 'cp', '--restarted-at', '2026-11-18T14:00:10Z', '--wait', '1'), 1, 'fail')
            self.assertIn(needle, self.record('rediscovered-cp')['after']['mismatch'])
            os.unlink(self.m1 / 'rediscovered-cp.json')  # test-only reset; the helper never rewrites a record

    def test_evidence_from_the_next_second_counts(self):
        self.to_running()
        self.scenario(machines=self.live(observed_at='2026-11-18T14:00:11Z'), nodes=nodes(heartbeat='2026-11-18T14:00:11Z'))
        self.assertStep(self.f.m1('rediscovered', 'cp', '--restarted-at', '2026-11-18T14:00:10Z', '--wait', '1'), 0, 'pass')

    def test_precheck_refuses_a_used_request_name(self):
        # vmctl would replay an earlier rerun's stored create instead of creating: a false create pass.
        for name in ('request-%s-create.json' % REQUEST, 'request-%s-delete.json' % REQUEST,
                     'request-%s-create.json.pending' % REQUEST):
            path = write(self.f.install / 'state-operator' / name, '{}', 0o600)
            self.assertRefused(self.f.m1('precheck'), 'new M1_REQUEST')
            self.assertFalse(self.m1.exists())
            os.unlink(path)
        write(self.f.install / 'state-operator' / ('request-%s-other.json' % REQUEST), '{}', 0o600)
        self.assertStep(self.f.m1('precheck'), 0, 'pass')

    def test_non_object_json_is_a_read_failure_not_a_crash(self):
        self.scenario(machines=[])
        self.assertRefused(self.f.m1('precheck'), 'not an object')
        self.scenario()
        self.assertStep(self.f.m1('precheck'), 0, 'pass')
        self.assertStep(self.f.m1('create'), 0, 'pass')
        # A poll that reads a non-object is retried and then recorded as a failure.
        self.scenario(machines='"x"')
        self.assertStep(self.f.m1('running', '--wait', '1'), 1, 'fail')
        self.assertIn('not an object', ' '.join(self.record('running')['poll_errors']))

    def test_restarted_at_must_follow_the_snapshot(self):
        self.to_running()
        for value, reason in [('2026-11-18 14:00:10', 'date -u'), ('2026-11-18T14:00:10.5Z', 'date -u'),
                              ('2026-11-18T13:59:59Z', 'not after the running snapshot'), ('2099-01-01T00:00:00Z', 'future')]:
            self.assertRefused(self.f.m1('rediscovered', 'cp', '--restarted-at', value), reason)
        self.assertFalse((self.m1 / 'rediscovered-cp.json').exists())

    def test_settled_requires_drained_node(self):
        self.to_running()
        self.assertStep(self.f.m1('delete'), 0, 'pass')
        self.scenario(machines={'machines': [machine_row(desired_state='deleted', observed_state='deleted')]},
                      **{'node-maintenance-plan': dict(SETTLED_PLAN, runtime_drained=False)})
        self.assertStep(self.f.m1('settled', '--wait', '1'), 1, 'fail')
        self.assertEqual((self.m1 / 'b.result').read_text(), 'fail\n')

    def test_m1_refuses_invalid_config(self):
        self.f.write_config(dict(self.f.values, M1_ROLE='admin'))
        self.assertRefused(self.f.m1('precheck'), 'M1_ROLE')


class NodeRevoke(Base):
    """Step C is defined and tested with fakes only; it must never run before B passes."""

    def setUp(self):
        super().setUp()
        self.m1 = private_dir(self.f.logs / 'm1')
        write(self.m1 / 'b.result', 'pass\n', 0o600)
        write(self.m1 / 'settled.json', json.dumps({'outcome': 'pass'}), 0o600)
        self.f.state(machines={'machines': [DELETED_EARLIER]}, nodes=nodes(), **{'node-maintenance-plan': SETTLED_PLAN})

    def revoke(self, *extra):
        return self.f.revoke('revoke', '--node', NODE, '--confirm', NODE, '--acknowledge-irreversible', *extra)

    def revoked_calls(self):
        return [c for c in self.f.calls() if c.split()[1] == 'node-revoke']

    def test_revoke_requires_b_pass_confirmation_and_acknowledgement(self):
        cases = [
            (lambda: None, ('revoke', '--node', NODE, '--confirm', NODE), 'acknowledge-irreversible'),
            (lambda: None, ('revoke', '--node', NODE, '--confirm', OTHER_MACHINE, '--acknowledge-irreversible'), 'M1_NODE'),
            (lambda: None, ('revoke', '--node', OTHER_MACHINE, '--confirm', OTHER_MACHINE, '--acknowledge-irreversible'), 'M1_NODE'),
            (lambda: (self.m1 / 'b.result').write_text('fail\n'), None, 'follow-on B has not passed'),
            (lambda: os.unlink(self.m1 / 'b.result'), None, 'follow-on B has not passed'),
            (lambda: (self.m1 / 'settled.json').write_text('{"outcome": "fail"}'), None, 'not recorded as settled'),
            (lambda: os.chmod(self.m1 / 'b.result', 0o644), None, 'private regular file'),
        ]
        for change, argv, reason in cases:
            change()
            result = self.f.revoke(*argv) if argv else self.revoke()
            self.assertRefused(result, reason)
            self.setUp()
        self.assertEqual(self.revoked_calls(), [])

    def test_revoke_requires_settled_live_state(self):
        for state, reason in [(dict(machines={'machines': [machine_row()]}), 'not deleted'),
                              (dict(nodes=nodes(state='Revoked')), 'not ready'),
                              (dict(**{'node-maintenance-plan': dict(SETTLED_PLAN, machines=[{'machine_id': MACHINE}])}), 'maintenance plan'),
                              (dict(fail=['node-maintenance-plan']), 'precondition read failed')]:
            self.f.state(**dict({'machines': {'machines': [DELETED_EARLIER]}, 'nodes': nodes(),
                                 'node-maintenance-plan': SETTLED_PLAN}, **state))
            self.assertRefused(self.revoke(), reason)
        self.assertEqual(self.revoked_calls(), [])
        self.assertFalse((self.m1 / 'revoke.started').exists())

    def test_revoke_once_with_pinned_connection_then_verify(self):
        result = self.revoke()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(self.revoked_calls(), ['user node-revoke --origin https://127.0.0.1:18443 --ca-file %s/server-ca.pem '
                                                '--state-dir %s/state-admin --node %s --confirm %s'
                                                % (self.f.install, self.f.install, NODE, NODE)])
        self.assertEqual(json.loads((self.m1 / 'revoke.json').read_text())['outcome'], 'pass')
        self.assertRefused(self.revoke(), 'already attempted')
        self.assertEqual(len(self.revoked_calls()), 1)
        # vm.sh itself never offers revocation.
        self.assertRefused(self.f.sh('vm.sh', self.f.config, 'admin', 'node-revoke', '--node', NODE, '--confirm', NODE), 'allowlist')
        self.f.state(nodes=nodes(state='Revoked'))
        verify = self.f.revoke('verify', '--observe', '1')
        self.assertEqual(verify.returncode, 0, verify.stderr)
        self.assertEqual(json.loads((self.m1 / 'revoke-verify.json').read_text())['outcome'], 'pass')
        self.assertRefused(self.f.revoke('verify', '--observe', '1'), 'already exists')

    def test_revoke_records_unexpected_vmctl_result(self):
        self.f.state(machines={'machines': [DELETED_EARLIER]}, nodes=nodes(), **{'node-maintenance-plan': SETTLED_PLAN,
                                                                                 'node-revoke': {'node_id': NODE}})
        self.assertEqual(self.revoke().returncode, 1)
        self.assertEqual(json.loads((self.m1 / 'revoke.json').read_text())['outcome'], 'fail')
        self.assertRefused(self.f.revoke('verify', '--observe', '1'), 'not recorded as passed')

    def test_verify_fails_when_node_not_revoked_or_heartbeats_continue(self):
        self.assertEqual(self.revoke().returncode, 0)
        self.f.state(nodes_seq=[nodes(state='Revoked'), nodes(state='Revoked', heartbeat='2026-11-18T14:05:00Z')])
        self.assertEqual(self.f.revoke('verify', '--observe', '1').returncode, 1)
        self.assertEqual(json.loads((self.m1 / 'revoke-verify.json').read_text())['reason'],
                         'a heartbeat was accepted after revocation')
        os.unlink(self.m1 / 'revoke-verify.json')  # test-only reset
        self.f.state(nodes=nodes(state='Ready'))
        self.assertEqual(self.f.revoke('verify', '--observe', '1').returncode, 1)
        self.assertEqual(json.loads((self.m1 / 'revoke-verify.json').read_text())['reason'], 'node does not read Revoked')
        # No heartbeat time in either read is not evidence that heartbeats stopped.
        for heartbeat in (None, 'never'):
            os.unlink(self.m1 / 'revoke-verify.json')
            self.f.state(nodes=nodes(state='Revoked', heartbeat=heartbeat))
            self.assertEqual(self.f.revoke('verify', '--observe', '1').returncode, 1)
            self.assertEqual(json.loads((self.m1 / 'revoke-verify.json').read_text())['reason'],
                             'last_heartbeat missing or invalid')


# Fakes for the lab02 commands observe-revoked.sh calls (it runs on Linux there).
# journalctl prints FAKE_JOURNAL when set; systemctl answers the node-unit read
# with FAKE_NODE_UNIT.
FAKE_LAB = {
    # -o short-unix (observe-revoked.sh's exit-line read) prefixes each FAKE_JOURNAL
    # line with FAKE_TS (epoch seconds, default now), unless FAKE_JOURNAL_UNIX gives
    # the whole timestamped text.
    'journalctl': '#!/bin/sh\n[ -n "$FAKE_JOURNAL_FAIL" ] && exit 1\necho "$*" >> "$FAKE_LAB_LOG"\n'
                  'case "$*" in *short-unix*) unix=1 ;; *) unix= ;; esac\n'
                  'if [ -n "$unix" ] && [ -n "${FAKE_JOURNAL_UNIX+x}" ]; then printf "%b" "$FAKE_JOURNAL_UNIX"; exit 0; fi\n'
                  'if [ -n "${FAKE_JOURNAL+x}" ]; then\n'
                  '  if [ -n "$unix" ]; then printf "%b" "$FAKE_JOURNAL" | sed "s/^/${FAKE_TS:-$(date +%s).000000} lab02 node-agent[1]: /"\n'
                  '  else printf "%b" "$FAKE_JOURNAL"; fi\n'
                  '  exit 0\n'
                  'fi\n'
                  'echo "Heartbeat accepted"; echo "Control plane unavailable; retrying"\n',
    'systemctl': '#!/bin/sh\ncase "$*" in\n'
                 '"show agents-cloud-node.service --property=ActiveState,Result,NRestarts") '
                 'printf "%b" "${FAKE_NODE_UNIT-ActiveState=active\\nResult=success\\nNRestarts=0\\n}" ;;\n'
                 '"show agents-cloud-node.service --property=ExecStart --value") '
                 '[ -z "${FAKE_BIN-}" ] || printf "{ path=%s ; argv[]=%s run --ensure-enrolled --config /run/credentials/agents-cloud-node.service/node.json ; '
                 'ignore_errors=no ; start_time=[n/a] ; stop_time=[n/a] ; pid=0 ; code=(null) ; status=0/0 }\\n" "$FAKE_BIN" "$FAKE_BIN" ;;\n'
                 '*) echo Id=x ;;\nesac\n',
    'sha256sum': '#!/bin/sh\necho sum\n',
    'ss': '#!/bin/sh\nexit 0\n',
}

# Fake runuser for observe-revoked.sh: the database list (FAKE_DBS) for the -c call;
# the revocation read saves its stdin SQL and prints FAKE_REVOKED_ROW.
FAKE_RUNUSER_REVOKED = """#!/bin/sh
echo "$*" >> "$FAKE_LAB_LOG"
case "$*" in
  *pg_database*) [ -z "${FAKE_DBLIST_FAIL-}" ] || exit 2; printf '%s' "${FAKE_DBS-ac_m3_fc288b41952c
}" ;;
  *) cat > "$FAKE_LAB_LOG.sql"; [ -z "${FAKE_ROW_FAIL-}" ] || exit 3; printf '%b' "${FAKE_REVOKED_ROW-}" ;;
esac
"""


class ObserveRevoked(unittest.TestCase):
    NODE = 'fb235e48' + '0' * 24
    STATE = 'S=/var/lib/agents-cloud/service-agent\n'
    STOP_LINE = b'node revoked by control plane; stopping'
    # Journal and unit shapes of the two releases (#472 review; rerun-9 report).
    STOPPED = dict(FAKE_JOURNAL='Relay connected\\nnode revoked by control plane; stopping\\n',
                   FAKE_NODE_UNIT='ActiveState=inactive\\nResult=success\\nNRestarts=0\\n')
    # systemd 257 (Docker check): after the start limit the unit is failed with
    # Result=exit-code, and systemd's own line names the start limit.
    LIMIT_LINE = 'agents-cloud-node.service: Start request repeated too quickly.\\n'
    START_LIMIT = dict(FAKE_JOURNAL='reconciliation worker unavailable\\nnode agent failed: control-plane request failed\\n' * 5 + LIMIT_LINE,
                       FAKE_NODE_UNIT='ActiveState=failed\\nResult=exit-code\\nNRestarts=5\\n')

    def setUp(self):
        self.root = Path(tempfile.mkdtemp(prefix='m3obs-'))
        self.addCleanup(shutil.rmtree, self.root, True)
        for name, text in dict(FAKE_LAB, runuser=FAKE_RUNUSER_REVOKED).items():
            write(self.root / name, text, 0o755)
        self.log = self.root / 'calls'
        self.state = self.root / 'service-agent'
        self.state.mkdir()
        write(self.state / 'identity.json', json.dumps({'node_id': self.NODE, 'sequence': 105}), 0o600)
        # Release binaries: Go keeps the stop line as one string constant.
        self.old_binary = self.root / 'releases' / 'old' / 'node-agent'
        self.new_binary = self.root / 'releases' / 'new' / 'node-agent'
        for path, body in ((self.old_binary, b'\x7fELF node agent failed: control-plane request failed\x00'),
                           (self.new_binary, b'\x7fELF node revoked by control plane\x00' + self.STOP_LINE + b'\x00')):
            path.parent.mkdir(parents=True)
            path.write_bytes(body)

    def marker(self, node=None, mode=0o600, raw=None, path='/v1/nodes/heartbeat'):
        text = raw if raw is not None else json.dumps({
            'version': 1, 'node_id': node or self.NODE, 'certificate_sha256': 'c' * 64,
            'path': path, 'observed_at': '2026-11-19T12:47:31Z'})
        write(self.state / 'revoked.json', text, mode)

    @staticmethod
    def revoked_row(seconds_ago):
        t = time.time() - seconds_ago
        return '%s.%06dZ %.6f\n' % (time.strftime('%Y-%m-%dT%H:%M:%S', time.gmtime(t)), int(t % 1 * 1e6), t)

    def send(self, since=None, db=None, **env):
        """Send the payload as the QGA runner does: prepended lines, then the file, as one bash script.

        The state directory is the payload's one S= line, relocated to a temporary root.
        Defaults: a pre-#472 binary, revoked_at 120 s ago, journal lines stamped now."""
        text = (QGA / 'observe-revoked.sh').read_text()
        self.assertEqual(text.count(self.STATE), 1)
        text = text.replace(self.STATE, 'S=%s\n' % self.state)
        payload = ''.join('%s="%s"\n' % (k, v) for k, v in (('SINCE', since), ('DB', db)) if v is not None) + text
        full = dict(os.environ, PATH='%s:/usr/bin:/bin' % self.root, FAKE_LAB_LOG=str(self.log))
        full.update(FAKE_BIN=str(self.old_binary), FAKE_REVOKED_ROW=self.revoked_row(120))
        full.update(env)
        return subprocess.run(['/bin/bash', '-c', payload], env=full, capture_output=True, text=True, timeout=30)

    @staticmethod
    def ago(seconds):
        return time.strftime('%Y-%m-%d %H:%M:%S', time.gmtime(time.time() - seconds))

    def behaviour(self, result):
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        lines = [l for l in result.stdout.splitlines() if l.startswith('node_agent_behaviour=')]
        self.assertEqual(len(lines), 1, result.stdout)
        return lines[0].split('=', 1)[1]

    def test_refuses_without_a_usable_window(self):
        # Without SINCE (or with a window that is empty or in the future) journalctl would
        # count no heartbeats, and "heartbeats_accepted_since=0" would prove nothing.
        for since in (None, '', '2026-11-18T14:00:00Z', self.ago(-600), self.ago(30), self.ago(90000)):
            result = self.send(since)
            self.assertEqual(result.returncode, 2, (since, result.stdout))
            self.assertIn('refused: SINCE', result.stdout)
            self.assertNotIn('heartbeats_accepted_since', result.stdout)
            self.assertNotIn('node_agent_behaviour', result.stdout)
            self.assertFalse(self.log.exists())

    def test_refuses_a_malformed_db_before_any_read(self):
        for db in ('', 'ac_m3_FC288B41952C', 'ac_m3_fc288b41952', 'postgres', "ac_m3_fc288b41952c' -c 'x",
                   'ac_m3_fc288b41952c\nac_m3_1bb86ccdff71'):
            result = self.send(self.ago(100), db=db, **self.START_LIMIT)
            self.assertEqual(result.returncode, 2, (db, result.stdout))
            self.assertIn('refused: DB must be', result.stdout)
            self.assertNotIn('node_agent_behaviour', result.stdout)
            self.assertFalse(self.log.exists(), db)

    def test_counts_heartbeats_in_utc_and_never_reports_zero_on_a_failed_read(self):
        since = self.ago(300)
        result = self.send(since)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn('heartbeats_accepted_since=1\n', result.stdout)
        self.assertIn('node_id %s\n' % self.NODE, result.stdout)
        self.assertIn('--since %s UTC' % since, self.log.read_text())
        result = self.send(since, FAKE_JOURNAL_FAIL='1')
        self.assertIn('heartbeats_accepted_since=unreadable', result.stdout)
        self.assertNotIn('heartbeats_accepted_since=0', result.stdout)
        self.assertIn('since_revoke unreadable\n', result.stdout)
        self.assertEqual(self.behaviour(result), 'unclassified')

    def test_reports_the_472_stop(self):
        # Releases with #472: one stop line, the marker naming this node, unit inactive, no restart.
        self.marker()
        since = self.ago(100)
        result = self.send(since, FAKE_BIN=str(self.new_binary), **self.STOPPED)
        self.assertEqual(self.behaviour(result), 'stopped_on_revocation')
        self.assertIn('heartbeats_accepted_since=0\n', result.stdout)
        self.assertIn('revoked_marker=present mode=0600 names_identity=yes owner=%d:%d node_id=%s '
                      'observed_at=2026-11-19T12:47:31Z path=/v1/nodes/heartbeat\n' % (os.getuid(), os.getgid(), self.NODE),
                      result.stdout)
        self.assertIn('node_unit ActiveState=inactive Result=success NRestarts=0\n', result.stdout)
        self.assertIn('node_agent_binary stop_message=yes path=%s\n' % self.new_binary, result.stdout)
        self.assertIn('since_revoke stop_lines=1 old_exit_lines=0 old_exit_lines_before_cp_revoke=0 start_limit_lines_after_cp_revoke=0 retry_lines=0\n',
                      result.stdout)
        self.assertNotIn('certificate_sha256', result.stdout)
        self.assertNotIn('c' * 64, result.stdout)
        # The exit lines are read from requested_at (SINCE - 35 s): the first refused
        # heartbeat can come before SINCE.
        start = time.strftime('%Y-%m-%d %H:%M:%S', time.gmtime(calendar.timegm(time.strptime(since, '%Y-%m-%d %H:%M:%S')) - 35))
        self.assertIn('revoke_from=%s UTC' % start, result.stdout)
        self.assertIn('-u agents-cloud-node.service --since %s UTC --no-pager -o short-unix' % start, self.log.read_text())
        # The stop line is enough on its own: the control plane read does not gate it.
        for env in (dict(FAKE_REVOKED_ROW=''), dict(FAKE_DBLIST_FAIL='1'), dict(FAKE_BIN='')):
            with self.subTest(env=env):
                self.assertEqual(self.behaviour(self.send(since, **dict(self.STOPPED, **env))), 'stopped_on_revocation')

    def test_reports_the_pre_472_exit_until_the_start_limit(self):
        # The 19 Nov lab02 node (release 85718976, rerun 9): exit 1, restarts, unit failed, no marker.
        row = self.revoked_row(120)
        result = self.send(self.ago(100), FAKE_REVOKED_ROW=row, **self.START_LIMIT)
        self.assertEqual(self.behaviour(result), 'exited_until_start_limit')
        self.assertIn('revoked_marker=absent\n', result.stdout)
        self.assertIn('heartbeats_accepted_since=0\n', result.stdout)
        self.assertIn('since_revoke stop_lines=0 old_exit_lines=5 old_exit_lines_before_cp_revoke=0 start_limit_lines_after_cp_revoke=1 retry_lines=0\n',
                      result.stdout)
        self.assertIn('node_unit ActiveState=failed Result=exit-code NRestarts=5\n', result.stdout)
        self.assertIn('node_agent_binary stop_message=no path=%s\n' % self.old_binary, result.stdout)
        self.assertIn('database=ac_m3_fc288b41952c\n', result.stdout)
        self.assertIn('cp_revoked_at=%s\n' % row.split(' ')[0], result.stdout)

    def test_revocation_read_is_one_read_only_select_for_this_node(self):
        self.send(self.ago(100), **self.START_LIMIT)
        calls = self.log.read_text()
        self.assertIn("-u postgres -- psql -XAtq -d postgres -c SELECT datname FROM pg_database WHERE datname LIKE 'ac\\_m3\\_%'", calls)
        self.assertIn('-u postgres -- psql -XAtq -v ON_ERROR_STOP=1 -v node=%s -d ac_m3_fc288b41952c' % self.NODE, calls)
        sql = Path(str(self.log) + '.sql').read_text().strip().splitlines()
        self.assertEqual(sql[0], 'BEGIN TRANSACTION ISOLATION LEVEL REPEATABLE READ READ ONLY;')
        self.assertEqual(sql[-1], 'COMMIT;')
        body = [l for l in sql[1:-1] if not l.startswith('SET LOCAL ')]
        self.assertEqual(len(body), 1, sql)
        self.assertTrue(body[0].startswith('SELECT ') and body[0].endswith(" FROM nodes WHERE id = :'node';"), body)
        self.assertNotRegex(' '.join(sql).upper(), r'\b(INSERT|UPDATE|DELETE|ALTER|DROP|CREATE|TRUNCATE|GRANT|COPY)\b')

    def test_db_selects_one_of_several_product_databases(self):
        two = 'ac_m3_fc288b41952c\nac_m3_1bb86ccdff71\n'
        result = self.send(self.ago(100), db='ac_m3_1bb86ccdff71', FAKE_DBS=two, **self.START_LIMIT)
        self.assertEqual(self.behaviour(result), 'exited_until_start_limit')
        self.assertIn('database=ac_m3_1bb86ccdff71\n', result.stdout)
        self.assertIn('-d ac_m3_1bb86ccdff71', self.log.read_text())
        # Without DB, two databases leave the revocation time unread: no old-release label.
        result = self.send(self.ago(100), FAKE_DBS=two, **self.START_LIMIT)
        self.assertIn('cp_revoked_at=unreadable not_exactly_one_database\n', result.stdout)
        self.assertEqual(self.behaviour(result), 'unclassified')
        result = self.send(self.ago(100), db='ac_m3_0123456789ab', FAKE_DBS=two, **self.START_LIMIT)
        self.assertIn('cp_revoked_at=unreadable database_not_found\n', result.stdout)
        self.assertEqual(self.behaviour(result), 'unclassified')

    def test_old_exit_lines_count_only_for_an_older_release_revoked_before_them(self):
        # "node agent failed: control-plane request failed" follows any refused
        # control-plane request, so the old-release label needs the control plane's
        # revocation before every such line, and a binary without the #472 stop line.
        now = time.time()
        before = '%.6f lab02 node-agent[1]: node agent failed: control-plane request failed\\n' % (now - 125)
        after = '%.6f lab02 node-agent[1]: node agent failed: control-plane request failed\\n' % (now - 60)
        limit = '%.6f lab02 systemd[1]: %s' % (now - 55, self.LIMIT_LINE)
        limit_before = '%.6f lab02 systemd[1]: %s' % (now - 124, self.LIMIT_LINE)
        cases = [
            ('a release with #472 crash-looping', dict(FAKE_BIN=str(self.new_binary)), 'unreadable'),
            ('binary unreadable', dict(FAKE_BIN=str(self.root / 'missing')), None),
            ('no ExecStart path', dict(FAKE_BIN=''), None),
            ('node not revoked by the control plane', dict(FAKE_REVOKED_ROW='not_revoked\n'), 'not_revoked'),
            ('node row missing', dict(FAKE_REVOKED_ROW=''), 'unreadable no_row'),
            ('unexpected row', dict(FAKE_REVOKED_ROW='2026-11-19 12:47:40+00\n'), 'unreadable unexpected_row'),
            ('database list unreadable', dict(FAKE_DBLIST_FAIL='1'), 'unreadable database_list'),
            ('no product database', dict(FAKE_DBS=''), 'unreadable not_exactly_one_database'),
            ('revocation read failed', dict(FAKE_ROW_FAIL='1'), 'unreadable query'),
            ('an exit line before the revocation', dict(FAKE_JOURNAL_UNIX=before + after * 4 + limit), None),
            ('every exit line before the revocation', dict(FAKE_JOURNAL_UNIX=before * 5 + limit_before), None),
            ('no start-limit line', dict(FAKE_JOURNAL_UNIX=after * 5), None),
            ('start-limit line before the revocation', dict(FAKE_JOURNAL_UNIX=limit_before + after * 5), None),
            ('revoked after the crash loop', dict(FAKE_REVOKED_ROW=self.revoked_row(10), FAKE_TS='%.6f' % (now - 30)), None),
        ]
        for name, env, revoked in cases:
            with self.subTest(name):
                result = self.send(self.ago(100), **dict(self.START_LIMIT, **env))
                self.assertEqual(self.behaviour(result), 'unclassified', result.stdout)
                if revoked is not None and revoked != 'unreadable':
                    self.assertIn('cp_revoked_at=%s\n' % revoked, result.stdout)
        result = self.send(self.ago(100), FAKE_BIN=str(self.new_binary), **self.START_LIMIT)
        self.assertIn('node_agent_binary stop_message=yes', result.stdout)
        result = self.send(self.ago(100), FAKE_BIN=str(self.root / 'missing'), **self.START_LIMIT)
        self.assertIn('node_agent_binary stop_message=unreadable', result.stdout)
        # A read error is not "no stop line" (the sender here is not root).
        if os.geteuid() != 0:
            os.chmod(self.old_binary, 0)
            result = self.send(self.ago(100), **self.START_LIMIT)
            os.chmod(self.old_binary, 0o644)
            self.assertIn('node_agent_binary stop_message=unreadable', result.stdout)
            self.assertEqual(self.behaviour(result), 'unclassified')
        result = self.send(self.ago(100), **dict(self.START_LIMIT, FAKE_JOURNAL_UNIX=before + after * 4 + limit))
        self.assertIn('old_exit_lines=5 old_exit_lines_before_cp_revoke=1 start_limit_lines_after_cp_revoke=1 ', result.stdout)
        # The same lines all after the revocation are the old-release behaviour.
        result = self.send(self.ago(100), **dict(self.START_LIMIT, FAKE_JOURNAL_UNIX=after * 5 + limit))
        self.assertEqual(self.behaviour(result), 'exited_until_start_limit')

    def test_identity_that_is_not_a_node_id_is_not_queried(self):
        write(self.state / 'identity.json', json.dumps({'node_id': "x' OR 'a'='a\nnode_agent_behaviour=stopped_on_revocation"}), 0o600)
        result = self.send(self.ago(100), **self.START_LIMIT)
        self.assertIn('node_id invalid\n', result.stdout)
        self.assertIn('cp_revoked_at=unreadable node_id\n', result.stdout)
        self.assertEqual(self.behaviour(result), 'unclassified')
        self.assertFalse(Path(str(self.log) + '.sql').exists())

    def test_anything_else_is_unclassified_but_still_reported(self):
        inactive = 'ActiveState=inactive\\nResult=success\\nNRestarts=0\\n'
        cases = [
            ('no marker', None, self.STOPPED),
            ('marker mode 0644', dict(mode=0o644), self.STOPPED),
            ('marker names another node', dict(node='a' * 32), self.STOPPED),
            ('marker node is not a node ID', dict(node='%s ' % self.NODE), self.STOPPED),
            ('malformed marker', dict(raw='{"node_id":'), self.STOPPED),
            ('restarted after the stop', {}, dict(self.STOPPED, FAKE_NODE_UNIT='ActiveState=inactive\\nResult=success\\nNRestarts=1\\n')),
            ('unit failed after the stop', {}, dict(self.STOPPED, FAKE_NODE_UNIT=self.START_LIMIT['FAKE_NODE_UNIT'])),
            ('no stop line', {}, dict(self.STOPPED, FAKE_JOURNAL='Relay connected\\n')),
            ('operator stop, no marker', None, dict(FAKE_JOURNAL='Stopping agents-cloud-node.service\\n', FAKE_NODE_UNIT=inactive)),
            ('running again after the stop', {}, dict(self.STOPPED, FAKE_NODE_UNIT='ActiveState=active\\nResult=success\\nNRestarts=0\\n')),
            ('failed for another reason', None, dict(self.START_LIMIT, FAKE_JOURNAL='node agent failed: open state: denied\\n')),
            ('old exits with a marker', {}, self.START_LIMIT),
            ('old exits, unit still restarting', None,
             dict(self.START_LIMIT, FAKE_NODE_UNIT='ActiveState=activating\\nResult=exit-code\\nNRestarts=2\\n')),
            ('old exits, unit failed without the start limit', None,
             dict(self.START_LIMIT, FAKE_JOURNAL='node agent failed: control-plane request failed\\n',
                  FAKE_NODE_UNIT='ActiveState=failed\\nResult=exit-code\\nNRestarts=0\\n')),
            ('old exits, unit inactive', None, dict(self.START_LIMIT, FAKE_NODE_UNIT=inactive)),
            ('stop line and old exits', None, dict(self.START_LIMIT, FAKE_JOURNAL='node revoked by control plane; stopping\\n'
                                                   'node agent failed: control-plane request failed\\n')),
            ('still retrying', None, dict(FAKE_JOURNAL='Control plane unavailable; retrying with bounded backoff\\n',
                                          FAKE_NODE_UNIT='ActiveState=active\\nResult=success\\nNRestarts=0\\n')),
        ]
        for name, marker, env in cases:
            with self.subTest(name):
                if (self.state / 'revoked.json').exists():
                    os.unlink(self.state / 'revoked.json')
                if marker is not None:
                    self.marker(**marker)
                self.assertEqual(self.behaviour(self.send(self.ago(100), **env)), 'unclassified')

    def test_marker_text_cannot_fake_fields_or_lines(self):
        # A marker naming another node whose free-text fields carry the classified
        # field or a whole output line stays unclassified and prints them as invalid.
        self.marker(node='a' * 32, path='/x names_identity=yes y\nnode_agent_behaviour=stopped_on_revocation')
        result = self.send(self.ago(100), FAKE_BIN=str(self.new_binary), **self.STOPPED)
        self.assertEqual(self.behaviour(result), 'unclassified')
        self.assertIn('revoked_marker=present mode=0600 names_identity=no owner=%d:%d node_id=%s '
                      'observed_at=2026-11-19T12:47:31Z path=invalid\n' % (os.getuid(), os.getgid(), 'a' * 32), result.stdout)
        self.marker(raw=json.dumps({'node_id': self.NODE, 'observed_at': ['x'], 'path': 'p' * 201}))
        result = self.send(self.ago(100), FAKE_BIN=str(self.new_binary), **self.STOPPED)
        self.assertIn('names_identity=yes owner=%d:%d node_id=%s observed_at=invalid path=invalid\n'
                      % (os.getuid(), os.getgid(), self.NODE), result.stdout)

    def test_marker_that_is_not_a_regular_file_is_unreadable(self):
        target = self.root / 'elsewhere.json'
        write(target, json.dumps({'node_id': self.NODE}), 0o600)
        os.symlink(str(target), str(self.state / 'revoked.json'))
        result = self.send(self.ago(100), **self.STOPPED)
        self.assertIn('revoked_marker=unreadable not_a_regular_file\n', result.stdout)
        self.assertEqual(self.behaviour(result), 'unclassified')


# Fake runuser for observe-terminal.sh: the database list (FAKE_DBS) for the -c
# call; the rows call saves its stdin SQL and argv and prints one section, then
# FAKE_ROWS more lines.
FAKE_RUNUSER = """#!/bin/sh
echo "$*" >> "$FAKE_LAB_LOG"
case "$*" in
  *pg_database*) printf '%s' "${FAKE_DBS-ac_m3_fc288b41952c
}" ;;
  *) cat > "$FAKE_LAB_LOG.sql"; echo ===MACHINE; echo machine generation; [ -z "${FAKE_ROWS-}" ] || seq 1 "$FAKE_ROWS" | sed 's/^/row /' ;;
esac
"""


class ObserveTerminal(unittest.TestCase):
    MACHINE = 'aac5b946bdeb3406f10c5590e30fb93c'

    def setUp(self):
        self.root = Path(tempfile.mkdtemp(prefix='m3term-'))
        self.addCleanup(shutil.rmtree, self.root, True)
        for name, text in dict(FAKE_LAB, runuser=FAKE_RUNUSER).items():
            write(self.root / name, text, 0o755)
        self.log = self.root / 'calls'

    def send(self, machine, since, until, db=None, **env):
        """Prepended assignments, then the file, as one bash script (as the QGA runner sends it)."""
        lines = ''.join('%s="%s"\n' % (k, v) for k, v in (('MACHINE', machine), ('SINCE', since), ('UNTIL', until), ('DB', db))
                        if v is not None)
        payload = lines + (QGA / 'observe-terminal.sh').read_text()
        full = dict(os.environ, PATH='%s:/usr/bin:/bin' % self.root, FAKE_LAB_LOG=str(self.log), **env)
        return subprocess.run(['/bin/bash', '-c', payload], env=full, capture_output=True, text=True, timeout=30)

    @staticmethod
    def ago(seconds):
        return time.strftime('%Y-%m-%d %H:%M:%S', time.gmtime(time.time() - seconds))

    def test_refuses_bad_machine_or_window_before_any_read(self):
        good = (self.MACHINE, self.ago(600), self.ago(60))
        cases = [(None,) + good[1:], ('',) + good[1:], (self.MACHINE.upper(),) + good[1:],
                 (self.MACHINE[:31],) + good[1:], (self.MACHINE + 'a',) + good[1:],
                 ("aac5b946bdeb3406f10c5590e30fb93'",) + good[1:],
                 (self.MACHINE, None, good[2]), (self.MACHINE, good[1], None),
                 (self.MACHINE, good[2], good[1]), (self.MACHINE, good[1], good[1]),
                 (self.MACHINE, self.ago(9000), self.ago(60)), (self.MACHINE, self.ago(60), self.ago(-120)),
                 (self.MACHINE, '2026-11-19T02:08:30Z', good[2]),
                 # strptime alone accepts unpadded fields and runs of spaces, which
                 # would break the PostgreSQL log filter's fixed-width comparison.
                 (self.MACHINE, '2026-11-19 2:08:30', '2026-11-19 02:18:00'),
                 (self.MACHINE, '2026-11-19  02:08:30', '2026-11-19 02:18:00'),
                 (self.MACHINE, '2026-11-19 02:08:30', '2026-11-19 02:18:00 '),
                 (self.MACHINE, '2026-11-19 02:08:30', '2026-11-19\t02:18:00')]
        for machine, since, until in cases:
            result = self.send(machine, since, until)
            self.assertEqual(result.returncode, 2, (machine, since, until, result.stdout))
            self.assertIn('refused: ', result.stdout)
            self.assertNotIn('===ROWS', result.stdout)
            self.assertFalse(self.log.exists(), (machine, since, until))

    def test_refuses_unless_exactly_one_product_database(self):
        for dbs in ('', 'ac_m3_fc288b41952c\nac_m3_1bb86ccdff71\n', 'ac_m3_one\n', 'ac_m3_FC288B41952C\n', 'ac_m3_fc288b41952c0\n'):
            result = self.send(self.MACHINE, self.ago(600), self.ago(60), FAKE_DBS=dbs)
            self.assertEqual(result.returncode, 2, result.stdout)
            self.assertIn('refused: expected exactly one ac_m3_ database', result.stdout)
            self.assertFalse(Path(str(self.log) + '.sql').exists())

    def test_db_selects_one_of_several_product_databases(self):
        # H2 = keep in the fresh cycle leaves the old database next to the new one.
        two = 'ac_m3_fc288b41952c\nac_m3_1bb86ccdff71\n'
        result = self.send(self.MACHINE, self.ago(600), self.ago(60), db='ac_m3_1bb86ccdff71', FAKE_DBS=two)
        self.assertEqual(result.returncode, 0, result.stdout)
        self.assertIn('database=ac_m3_1bb86ccdff71\n', result.stdout)
        self.assertIn('-d ac_m3_1bb86ccdff71', self.log.read_text())
        self.assertNotIn('-d ac_m3_fc288b41952c', self.log.read_text())

    def test_db_must_be_a_listed_product_database(self):
        two = 'ac_m3_fc288b41952c\nac_m3_1bb86ccdff71\n'
        for db, text in (('ac_m3_0123456789ab', 'refused: database ac_m3_0123456789ab not found'),
                         ('', 'refused: DB must be'), ('ac_m3_FC288B41952C', 'refused: DB must be'),
                         ('ac_m3_fc288b41952', 'refused: DB must be'), ('postgres', 'refused: DB must be'),
                         ("ac_m3_fc288b41952c' -c 'x", 'refused: DB must be'),
                         ('ac_m3_fc288b41952c\nac_m3_1bb86ccdff71', 'refused: DB must be')):
            if self.log.exists():
                self.log.unlink()
            result = self.send(self.MACHINE, self.ago(600), self.ago(60), db=db, FAKE_DBS=two)
            self.assertEqual(result.returncode, 2, (db, result.stdout))
            self.assertIn(text, result.stdout, db)
            self.assertFalse(Path(str(self.log) + '.sql').exists(), db)

    def test_accepts_rerun8_window(self):
        result = self.send(self.MACHINE, '2026-11-19 02:08:30', '2026-11-19 02:18:00')
        self.assertEqual(result.returncode, 0, result.stdout)
        self.assertIn('window_s=570', result.stdout)

    def test_reads_rows_in_one_read_only_transaction_and_the_utc_window(self):
        since, until = self.ago(600), self.ago(60)
        result = self.send(self.MACHINE, since, until)
        self.assertEqual(result.returncode, 0, result.stderr)
        for section in ('===ROWS', '===MACHINE', 'rows_rc=0', '===NODE-JOURNAL', '===CP-HELPER-JOURNAL', '===POSTGRES',
                        '===HELPER-GENERATION-METRICS', '===HOST', '===KERNEL'):
            self.assertIn(section, result.stdout)
        # Without the helper socket (or as a non-root sender) the metrics read fails
        # closed to one line and the payload continues.
        self.assertRegex(result.stdout, r'helper_metrics=unreadable \w+\n')
        calls = self.log.read_text()
        self.assertIn('-v machine=%s -v since=%s -v until=%s -d ac_m3_fc288b41952c' % (self.MACHINE, since, until), calls)
        self.assertIn('--since %s UTC --until %s UTC' % (since, until), calls)
        sql = Path(str(self.log) + '.sql').read_text()
        statements = [l for l in sql.splitlines() if l and not l.startswith('\\')]
        self.assertEqual(statements[0], 'BEGIN TRANSACTION ISOLATION LEVEL REPEATABLE READ READ ONLY;')
        self.assertEqual(statements[-1], 'COMMIT;')
        for line in statements[1:-1]:
            self.assertRegex(line, r'^(SET LOCAL |SELECT )', line)
            self.assertNotRegex(line.upper(), r'\b(INSERT|UPDATE|DELETE|ALTER|DROP|CREATE|TRUNCATE|GRANT|COPY|CALL|DO)\b', line)
        # Machine identity reaches SQL only as a psql variable, never as spliced text.
        self.assertNotIn(self.MACHINE, sql)
        for secret in ('token_hash', 'request_key', 'auth_session_id', 'user_id', 'writer_lease', 'receipt', 'retirement_key'):
            self.assertNotIn(secret, sql)

    def test_node_row_reads_inventory_readiness_and_qualification_times(self):
        # Rerun-8 observation: raw nodes.state reads Validating on a Ready node, so
        # the NODE row reads the product's node_inventory view (O-4).
        result = self.send(self.MACHINE, self.ago(600), self.ago(60))
        self.assertEqual(result.returncode, 0, result.stderr)
        sql = Path(str(self.log) + '.sql').read_text()
        lines = sql.splitlines()
        node = lines[lines.index('\\echo ===NODE') + 1]
        self.assertIn('v.state AS inventory_state', node)
        self.assertIn('n.state AS stored_state', node)
        self.assertIn('FROM node_inventory v JOIN nodes n ON n.id = v.id', node)
        for column in ('v.linux_smoke_current', 'v.artifact_policy_approved', 'n.qualification_valid_until', 'n.revoked_at'):
            self.assertIn(column, node)
        quals = lines[lines.index('\\echo ===QUALIFICATIONS') + 1]
        for column in ('q.issued_at', 'q.accepted_at', 'q.valid_until', 'q.retired_at', 'q.accepted_at - q.issued_at AS accept_after'):
            self.assertIn(column, quals)
        self.assertIn("FROM node_qualifications q JOIN nodes n ON n.id = q.node_id WHERE q.node_id = (SELECT node_id FROM machines WHERE id = :'machine')", quals)
        self.assertIn("(:'since' || '+00')::timestamptz - interval '20 minutes' AND (:'until' || '+00')::timestamptz OR q.id = n.qualification_id", quals)
        self.assertTrue(quals.endswith('ORDER BY q.issued_at LIMIT 60;'), quals)
        self.assertLess(lines.index('\\echo ===QUALIFICATIONS'), lines.index('COMMIT;'))

    def test_metrics_comment_describes_coalesced_validation(self):
        # #471: concurrent helper requests share one validation run; artifact counts are runs.
        text = (QGA / 'observe-terminal.sh').read_text()
        self.assertNotIn('runs one full generation validation', text)
        self.assertIn('artifact counts are validation runs', text)

    def test_database_rows_are_bounded(self):
        result = self.send(self.MACHINE, self.ago(600), self.ago(60), FAKE_ROWS='1000')
        self.assertEqual(result.returncode, 0, result.stderr)
        rows = result.stdout.split('===ROWS\n', 1)[1].split('rows_rc=', 1)[0].splitlines()
        self.assertEqual(len(rows), 401, rows[-3:])
        self.assertEqual(rows[-1], 'rows_truncated=602')
        self.assertIn('rows_rc=0', result.stdout)


# observe-service-cgroups.sh reads /etc, /sys and /proc. The tests rewrite each
# absolute path of those trees in the payload text to a temporary root (as the
# fresh-cycle tests do) that models lab02 on 19 November: the helper main process
# in its delegated supervisor leaf, the node and CP in their unit cgroups, and the
# pre-existing lab object store (PID 1011, UID/GID 61003) in its own unit cgroup.
# That fourth process is what the B.2r observation printed (owned_processes=4
# under the earlier, broader pattern).
FAKE_SYSTEMCTL_SHOW = r"""#!/usr/bin/python3
import json, os, sys
a = sys.argv[1:]
with open(os.environ['FAKE_LAB_LOG'], 'a') as f:
    f.write('systemctl ' + ' '.join(a) + '\n')
assert a[0] == 'show' and a[1] == '-p', a
units = json.loads(os.environ['FAKE_UNITS'])
props, unit = a[2].split(','), a[-1]
u = units.get(unit, {})
for k in props:
    v = str(u.get(k, ''))
    print(v if '--value' in a else '%s=%s' % (k, v))
"""
FAKE_SHA256SUM_FILE = r"""#!/usr/bin/python3
import hashlib, sys
for p in sys.argv[1:]:
    print('%s  %s' % (hashlib.sha256(open(p, 'rb').read()).hexdigest(), p))
"""
PROC_RE = re.compile(r'(?<![\w.$/-])/(?:etc|sys|proc)(?=/)')
HELPER_UNIT = 'agents-cloud-helper.service'
STORE_UNIT = 'agents-cloud-local-object-store.service'
STORE_PID, STORE_ID, STORE_EXE = 1011, 61003, '/usr/local/bin/agents-cloud-local-store-weed'


def object_store_argv():
    """The object store's argv as scripts/lab/prepare_local_object_store.py writes its ExecStart."""
    text = (REPO / 'scripts/lab/prepare_local_object_store.py').read_text()
    bind = re.search(r"^BIND=Path\('([^']+)'\)$", text, re.M).group(1)
    line = re.search(r'^ExecStart=(.+)$', text, re.M).group(1)
    assert line.count('{') == 1 and '{BIND}' in line, line
    return line.replace('{BIND}', bind).split(' ')


def teardown_owned_cgroups():
    """internal/m3teardown ownedCgroups, with its spec.go constants resolved."""
    spec = (REPO / 'internal/m3teardown/spec.go').read_text()
    consts = dict(re.findall(r'^\s+(\w+)\s+=\s+"([^"]*)"$', spec, re.M))
    consts.update(re.findall(r'^\s+(\w+)\s+=\s+(\d+)$', spec, re.M))
    # Since r4 (#501) Use() assigns ownedCgroups in spec.go from the selected
    # layout; this payload observes the M3 installation, so ForwardUID is the
    # M3 layout's.
    m3 = re.search(r'^var m3Layout = &Layout\{\n(.*?)^\}$', spec, re.M | re.S).group(1)
    consts['ForwardUID'] = re.search(r'^\s+ForwardUID:\s+(\d+),$', m3, re.M).group(1)
    assert not re.search(r'^var ownedCgroups = ', (REPO / 'internal/m3teardown/teardown.go').read_text(), re.M)
    bodies = re.findall(r'^\townedCgroups = \[\]string\{(.+)\}$', spec, re.M)
    assert len(bodies) == 1, bodies
    body = bodies[0]
    out = []
    for item in re.split(r',\s*(?![^(]*\))', body):
        item = item.strip()
        m = re.fullmatch(r'"([^"]*)" \+ (\w+)', item)
        if m:
            out.append(m.group(1) + consts[m.group(2)])
            continue
        m = re.fullmatch(r'"([^"]*)"', item)
        if m:
            out.append(m.group(1))
            continue
        m = re.fullmatch(r'fmt\.Sprintf\("([^"]*)", (\w+)\)', item)
        assert m and m.group(1).count('%d') == 1, item
        out.append(m.group(1).replace('%d', consts[m.group(2)]))
    return out


LAB_IDS = {'agents-cloud-control-plane.service': (39958, 987, 987, '/opt/agents-cloud/bin/control-plane'),
           'agents-cloud-node.service': (40053, 61002, 61002, '/opt/agents-cloud-services/releases/x/node-agent'),
           HELPER_UNIT: (40035, 0, 61002, '/opt/agents-cloud-services/releases/x/node-agent')}


class ObserveServiceCgroups(unittest.TestCase):
    PAYLOAD = QGA / 'observe-service-cgroups.sh'

    def setUp(self):
        self.base = Path(os.path.realpath(tempfile.mkdtemp(prefix='m3cg-')))
        self.addCleanup(shutil.rmtree, self.base, True)
        self.root, self.bin, self.log = self.base / 'root', self.base / 'bin', self.base / 'calls'
        write(self.root / 'etc/hostname', 'agents-cloud-m0-02\n', 0o644)
        write(self.root / 'sys/class/dmi/id/product_uuid', 'CB9D447F-5FC1-4E42-9358-4DB0D7925D83\n', 0o644)
        write(self.root / 'proc/sys/kernel/random/boot_id', 'd7a1d856-0f6c-4926-9782-064907e41b68\n', 0o644)
        for name, text in (('systemctl', FAKE_SYSTEMCTL_SHOW), ('sha256sum', FAKE_SHA256SUM_FILE),
                           ('id', '#!/bin/sh\n[ "$1" = -u ] && { echo 0; exit 0; }\nexec /usr/bin/id "$@"\n')):
            write(self.bin / name, text, 0o755)
        self.units = {}
        for unit, (pid, uid, gid, exe) in LAB_IDS.items():
            cg = '/system.slice/' + unit + ('/supervisor' if unit == HELPER_UNIT else '')
            self.unit(unit, pid)
            self.proc(pid, uid, gid, exe, cg)
            self.cgroup(cg, [pid])
        self.cgroup('/system.slice/' + HELPER_UNIT, [], 'cpu memory pids')
        for leaf in ('smoke', 'persistent'):
            self.cgroup('/system.slice/%s/%s' % (HELPER_UNIT, leaf), [], 'cpu memory pids')
        self.unit(STORE_UNIT, STORE_PID)
        self.proc(STORE_PID, STORE_ID, STORE_ID, STORE_EXE, '/system.slice/' + STORE_UNIT, object_store_argv())
        self.cgroup('/system.slice/' + STORE_UNIT, [STORE_PID])
        self.proc(1, 0, 0, '/usr/lib/systemd/systemd', '/init.scope')

    def unit(self, unit, pid, cg=None):
        self.units[unit] = {'Id': unit, 'LoadState': 'loaded', 'ActiveState': 'active', 'SubState': 'running',
                            'MainPID': pid, 'ControlGroup': cg or '/system.slice/' + unit, 'NRestarts': 0,
                            'ExecMainStartTimestamp': 'Wed 2026-11-18 06:35:27 UTC',
                            'Delegate': 'yes' if unit == HELPER_UNIT else 'no'}

    def proc(self, pid, uid, gid, exe, cg, cmdline=None):
        d = self.root / 'proc' / str(pid)
        write(d / 'cgroup', '0::%s\n' % cg, 0o644)
        write(d / 'status', 'Name:\tx\nUmask:\t0077\nPPid:\t1\nUid:\t%d\t%d\t%d\t%d\nGid:\t%d\t%d\t%d\t%d\nVmRSS:\t1 kB\n'
              % ((uid,) * 4 + (gid,) * 4), 0o644)
        write(d / 'cmdline', '\0'.join(cmdline or [exe, '--config', '/etc/x.json']) + '\0', 0o644)
        write(d / 'environ', 'DATABASE_URL=postgres://secret\0', 0o400)
        target = self.root / exe.lstrip('/')
        if not target.exists():
            write(target, 'binary ' + exe, 0o555)
        if not (d / 'exe').exists():
            os.symlink(str(target), str(d / 'exe'))

    def cgroup(self, cg, pids, subtree=''):
        d = self.root / 'sys/fs/cgroup' / cg.lstrip('/')
        write(d / 'cgroup.procs', ''.join('%d\n' % p for p in pids), 0o644)
        write(d / 'cgroup.subtree_control', subtree + '\n', 0o644)

    def send(self, **env):
        text = PROC_RE.sub(lambda m: str(self.root) + m.group(0), self.PAYLOAD.read_text())
        full = {'PATH': '%s:/usr/bin:/bin' % self.bin, 'LC_ALL': 'C', 'FAKE_LAB_LOG': str(self.log),
                'FAKE_UNITS': json.dumps(self.units)}
        full.update(env)
        return subprocess.run(['/bin/bash', '-c', text], env=full, capture_output=True, text=True, timeout=60)

    def section(self, out, unit):
        return out.split('== %s\n' % unit, 1)[1].split('\n== ', 1)[0]

    def test_refuses_another_host_before_any_read(self):
        write(self.root / 'etc/hostname', 'agents-cloud-m0-01\n', 0o644)
        result = self.send()
        self.assertEqual(result.returncode, 2, result.stdout)
        self.assertEqual(result.stdout, 'refused: not lab02 (hostname)\n')
        self.assertFalse(self.log.exists())
        write(self.root / 'etc/hostname', 'agents-cloud-m0-02\n', 0o644)
        write(self.root / 'sys/class/dmi/id/product_uuid', '7D884427-4524-4109-A73B-FC847229A72D\n', 0o644)
        self.assertIn('refused: not lab02 (SMBIOS UUID)', self.send().stdout)
        self.assertFalse(self.log.exists())

    def test_prints_the_lab02_delegated_helper_shape(self):
        result = self.send()
        self.assertEqual(result.returncode, 0, result.stderr)
        out = result.stdout
        self.assertTrue(out.rstrip().endswith('observe_service_cgroups_done'), out)
        helper = self.section(out, HELPER_UNIT)
        self.assertIn('MainPID=40035\n', helper)
        self.assertIn('ControlGroup=/system.slice/agents-cloud-helper.service\n', helper)
        self.assertIn('NRestarts=0\n', helper)
        self.assertIn('main_proc_cgroup=0::/system.slice/agents-cloud-helper.service/supervisor;\n', helper)
        self.assertIn('main_status=Name: x;PPid: 1;Uid: 0 0 0 0;Gid: 61002 61002 61002 61002;\n', helper)
        self.assertIn('main_cmdline=/opt/agents-cloud-services/releases/x/node-agent --config /etc/x.json \n', helper)
        exe = self.root / 'opt/agents-cloud-services/releases/x/node-agent'
        self.assertIn('main_exe=%s\n' % exe, helper)
        self.assertIn('main_exe_sha256=%s\n' % sha(exe), helper)
        # The unit cgroup holds no process; the supervisor leaf holds exactly the main PID.
        self.assertIn('cgroup=/system.slice/agents-cloud-helper.service procs_count=0 subtree_control=[cpu memory pids]\n', helper)
        self.assertIn('cgroup=/system.slice/agents-cloud-helper.service/supervisor procs_count=1 subtree_control=[]\n'
                      '  pid=40035 PPid: 1;Uid: 0 0 0 0;Gid: 61002 61002 61002 61002; exe=%s' % exe, helper)
        for leaf in ('smoke', 'persistent'):
            self.assertIn('cgroup=/system.slice/agents-cloud-helper.service/%s procs_count=0' % leaf, helper)
        for unit in ('agents-cloud-control-plane.service', 'agents-cloud-node.service'):
            pid = LAB_IDS[unit][0]
            sec = self.section(out, unit)
            self.assertIn('main_proc_cgroup=0::/system.slice/%s;' % unit, sec)
            self.assertIn('cgroup=/system.slice/%s procs_count=1' % unit, sec)
            self.assertIn('  pid=%d ' % pid, sec)
        owned, other = self.owned(out)
        self.assertEqual(owned.count('  pid='), 3, owned)
        for pid in (39958, 40035, 40053):
            self.assertIn('  pid=%d ' % pid, owned)
        self.assertTrue(owned.endswith('owned_processes=3\n'), owned)
        self.assertNotIn('pid=1 ', owned)
        self.assertNotIn('pid=%d ' % STORE_PID, owned)
        # The lab02 shape: exactly the object store outside the owned set, in its own unit cgroup.
        store_exe = self.root / STORE_EXE.lstrip('/')
        self.assertEqual(other, '  cgroup_line=0::/system.slice/%s\n'
                                '  pid=1011 PPid: 1;Uid: 61003 61003 61003 61003;Gid: 61003 61003 61003 61003; exe=%s\n'
                                'other_processes=1\n' % (STORE_UNIT, store_exe))
        self.assertIn('absent agents-cloud-helper-smoke\n', out)

    def owned(self, out):
        """The owned-process block (through owned_processes=) and the other-process block (through other_processes=)."""
        rest = out.split('== every process in a cgroup the teardown treats as owned\n', 1)[1]
        owned, rest = rest.split('== every other process in a cgroup naming agents-cloud or user-999.slice (not owned by the teardown)\n', 1)
        return owned, rest.split('== runtime cgroup roots', 1)[0]

    def test_prints_the_object_store_unit_identity(self):
        out = self.send().stdout
        store = self.section(out, STORE_UNIT)
        self.assertIn('MainPID=1011\n', store)
        self.assertIn('ControlGroup=/system.slice/%s\n' % STORE_UNIT, store)
        self.assertIn('main_proc_cgroup=0::/system.slice/%s;\n' % STORE_UNIT, store)
        self.assertIn('main_status=Name: x;PPid: 1;Uid: 61003 61003 61003 61003;Gid: 61003 61003 61003 61003;\n', store)
        self.assertIn('main_cmdline=%s \n' % ' '.join(object_store_argv()), store)
        exe = self.root / STORE_EXE.lstrip('/')
        self.assertIn('main_exe=%s\n' % exe, store)
        self.assertIn('main_exe_sha256=%s\n' % sha(exe), store)
        self.assertIn('cgroup=/system.slice/%s procs_count=1 subtree_control=[]\n  pid=1011 ' % STORE_UNIT, store)
        self.assertEqual(store.count('\ncgroup='), 1, store)
        # The argv fits the 1024-byte bound whole and names no path or account the teardown owns.
        argv = ' '.join(object_store_argv())
        self.assertLess(len(argv), 1024)
        for owned in ('/opt/agents-cloud/', '/etc/agents-cloud/', '/etc/agents-cloud-services', '/etc/agents-cloud-input',
                      '/opt/agents-cloud-input', '/opt/agents-cloud-services', '/var/lib/agents-cloud-m3',
                      '/var/lib/agents-cloud/', '/var/lib/agents-cloud-node', '/opt/agents-cloud-lab/m3-install-', 'ac-m3-forward'):
            self.assertNotIn(owned, argv)

    def test_teardown_fixture_uses_the_prepared_object_store_argv(self):
        go = (REPO / 'internal/m3teardown/object_store_test.go').read_text()
        self.assertIn('const labObjectStoreArgv = "%s"\n' % ' '.join(object_store_argv()), go)

    def test_owned_set_is_exactly_the_teardowns(self):
        owned = re.search(r"^OWNED='([^']*)'$", self.PAYLOAD.read_text(), re.M).group(1).split(' ')
        self.assertEqual(owned, teardown_owned_cgroups())
        self.assertEqual(len(owned), 8)
        self.assertNotIn('/system.slice/' + STORE_UNIT, owned)

    def test_cgroups_are_classified_as_the_teardown_does(self):
        # (cgroup, owned by the tool's cgroupUnder): each root and a path below it is
        # owned; a sibling that only shares a prefix is not, and is reported as other.
        cases = [('/system.slice/agents-cloud-network.service', True),
                 ('/system.slice/agents-cloud-node.service/extra', True),
                 ('/agents-cloud-m0', True), ('/agents-cloud-m0/vm-1/leaf', True),
                 ('/agents-cloud-helper-persistent/x', True),
                 ('/user.slice/user-999.slice/session-3.scope', True),
                 ('/agents-cloud-m0x', False), ('/system.slice/agents-cloud-node.service-x', False),
                 ('/system.slice/agents-cloud-helper.services', False), ('/user.slice/user-999.slice-x', False),
                 ('/system.slice/' + STORE_UNIT + '/extra', False), ('/system.slice/agents-cloud-other.service', False)]
        for i, (cg, _) in enumerate(cases):
            self.proc(60000 + i, 0, 0, '/usr/bin/sleep', cg)
        # Neither owned nor naming agents-cloud/user-999.slice: not listed at all.
        self.proc(60100, 0, 0, '/usr/bin/sleep', '/system.slice/cron.service')
        self.proc(60101, 0, 0, '/usr/bin/sleep', '/user.slice/user-9990.slice')
        owned, other = self.owned(self.send().stdout)
        for i, (cg, is_owned) in enumerate(cases):
            line = '  pid=%d ' % (60000 + i)
            self.assertIn(line, owned if is_owned else other, cg)
            self.assertNotIn(line, other if is_owned else owned, cg)
        self.assertNotIn('pid=60100 ', owned + other)
        self.assertNotIn('pid=60101 ', owned + other)
        self.assertTrue(owned.endswith('owned_processes=%d\n' % (3 + sum(o for _, o in cases))), owned)
        self.assertTrue(other.endswith('other_processes=%d\n' % (1 + sum(not o for _, o in cases))), other)

    def test_cgroup_is_the_unified_line_as_the_teardown_reads_it(self):
        # host_linux.go takes the "0::" line wherever it is in /proc/<pid>/cgroup.
        # A first line from another hierarchy must not move an owned process to
        # other, nor make an unowned one owned.
        node = '/system.slice/agents-cloud-node.service'
        files = {60200: '12:pids:%s\n1:name=systemd:%s\n0::%s\n' % (node, node, node),
                 60201: '1:name=systemd:%s\n0::/system.slice/agents-cloud-other.service\n' % node,
                 60202: '1:name=systemd:/system.slice/agents-cloud-other.service\n'}
        for pid, text in files.items():
            self.proc(pid, 0, 0, '/usr/bin/sleep', '/unused')
            write(self.root / 'proc' / str(pid) / 'cgroup', text, 0o644)
        owned, other = self.owned(self.send().stdout)
        self.assertIn('  cgroup=%s\n  pid=60200 ' % node, owned)
        self.assertTrue(owned.endswith('owned_processes=4\n'), owned)
        self.assertIn('  cgroup_line=0::/system.slice/agents-cloud-other.service\n  pid=60201 ', other)
        self.assertIn('  cgroup_line=1:name=systemd:/system.slice/agents-cloud-other.service\n  pid=60202 ', other)
        self.assertTrue(other.endswith('other_processes=3\n'), other)

    def test_other_process_is_reported_as_classified(self):
        # The other block is the snapshot taken when the process was classified;
        # nothing under /proc is read again after the scan.
        self.proc(60300, 0, 0, '/usr/bin/sleep', '/system.slice/agents-cloud-other.service')
        _, other = self.owned(self.send().stdout)
        self.assertIn('  cgroup_line=0::/system.slice/agents-cloud-other.service\n  pid=60300 PPid: 1;', other)
        text = self.PAYLOAD.read_text()
        loop = text.split("echo '== every other process", 1)[1].split("echo '== runtime cgroup roots", 1)[0]
        self.assertNotIn('/proc/', loop)

    def test_second_object_store_process_is_counted(self):
        # The runbook expects exactly one other process; a second one in the store's cgroup shows as 2.
        self.proc(1012, STORE_ID, STORE_ID, STORE_EXE, '/system.slice/' + STORE_UNIT)
        self.cgroup('/system.slice/' + STORE_UNIT, [STORE_PID, 1012])
        out = self.send().stdout
        owned, other = self.owned(out)
        self.assertTrue(owned.endswith('owned_processes=3\n'), owned)
        self.assertIn('  pid=1012 ', other)
        self.assertTrue(other.endswith('other_processes=2\n'), other)
        self.assertIn('cgroup=/system.slice/%s procs_count=2 ' % STORE_UNIT, self.section(out, STORE_UNIT))

    def test_pre_install_shape(self):
        # Fresh-cycle D.1: no installation unit loaded, only the object store.
        for unit, (pid, _, _, _) in LAB_IDS.items():
            self.units[unit] = {'Id': unit, 'LoadState': 'not-found', 'ActiveState': 'inactive', 'SubState': 'dead',
                                'MainPID': 0, 'ControlGroup': '', 'NRestarts': 0}
            shutil.rmtree(str(self.root / 'proc' / str(pid)))
        shutil.rmtree(str(self.root / 'sys/fs/cgroup/system.slice' / HELPER_UNIT))
        for unit in ('agents-cloud-control-plane.service', 'agents-cloud-node.service'):
            shutil.rmtree(str(self.root / 'sys/fs/cgroup/system.slice' / unit))
        result = self.send()
        self.assertEqual(result.returncode, 0, result.stderr)
        for unit in LAB_IDS:
            sec = self.section(result.stdout, unit)
            self.assertIn('LoadState=not-found\n', sec)
            self.assertTrue(sec.endswith('main_pid_none\ncontrol_group_unexpected=[] (tree not read)'), sec)
        owned, other = self.owned(result.stdout)
        self.assertEqual(owned, 'owned_processes=0\n')
        self.assertIn('  pid=1011 ', other)
        self.assertTrue(other.endswith('other_processes=1\n'), other)
        self.assertIn('MainPID=1011\n', self.section(result.stdout, STORE_UNIT))

    def test_reads_no_environment_configuration_or_secret(self):
        text = self.PAYLOAD.read_text()
        for word in ('/environ', 'helper.json', 'node.json', 'control-plane.json', 'private', 'ticket', 'psql', 'runuser'):
            self.assertNotIn(word, text)
        result = self.send()
        self.assertNotIn('secret', result.stdout)
        # Read-only: systemctl is asked only to show, and nothing is redirected into a file.
        calls = self.log.read_text().splitlines()
        self.assertTrue(calls and all(c.startswith('systemctl show -p ') for c in calls), calls)
        code = '\n'.join(l for l in text.splitlines() if not l.lstrip().startswith('#'))
        self.assertNotRegex(code, r'(?<![<2])>\s*[^&\s]')
        self.assertNotRegex(code, r'\b(rm|mv|kill|chmod|chown|mkdir|tee|touch|truncate|dd)\b')
        self.assertEqual(re.findall(r'systemctl (\S+)', code), ['show'] * 3)

    def test_unexpected_control_group_is_reported_not_walked(self):
        self.unit(HELPER_UNIT, 40035, cg='/system.slice/other.service')
        self.cgroup('/system.slice/other.service', [40035])
        result = self.send()
        helper = self.section(result.stdout, HELPER_UNIT)
        self.assertIn('control_group_unexpected=[/system.slice/other.service] (tree not read)', helper)
        self.assertNotIn('cgroup=/system.slice/other.service', result.stdout)
        self.unit(HELPER_UNIT, 'x;id')
        helper = self.section(self.send().stdout, HELPER_UNIT)
        self.assertIn('main_pid_invalid\nmain_pid_none\n', helper)

    def test_output_is_bounded(self):
        many = list(range(50000, 50070))
        for p in many:
            self.proc(p, 0, 0, '/usr/bin/sleep', '/system.slice/%s/persistent' % HELPER_UNIT)
        self.cgroup('/system.slice/%s/persistent' % HELPER_UNIT, many + [50070])
        for i in range(40):
            self.cgroup('/system.slice/%s/smoke/op%02d' % (HELPER_UNIT, i), [])
        out = self.send().stdout
        helper = self.section(out, HELPER_UNIT)
        self.assertIn('/persistent procs_count=71 ', helper)
        self.assertIn('  procs_truncated\n', helper)
        self.assertEqual(helper.count('\ncgroup='), 32, helper)
        self.assertTrue(helper.endswith('cgroups_truncated'), helper[-200:])
        self.assertIn('owned_processes_truncated\n', out)
        for p in range(51000, 51020):
            self.proc(p, STORE_ID, STORE_ID, STORE_EXE, '/system.slice/agents-cloud-other.service')
        out = self.send().stdout
        owned, other = self.owned(out)
        # Printed lines are bounded; the counts stay complete (70 + the three main processes; 20 + the store).
        self.assertEqual(owned.count('  pid='), 64)
        self.assertTrue(owned.endswith('owned_processes_truncated\nowned_processes=73\n'), owned[-200:])
        self.assertEqual(other.count('  pid='), 16)
        self.assertTrue(other.endswith('other_processes_truncated\nother_processes=21\n'), other[-200:])
        self.assertLess(len(out.splitlines()), 450)


def runbook_pins():
    """`| `file` (note) | `sha256` |` rows of the runbook's QGA payload and helper pin table."""
    text = RUNBOOK.read_text()
    section = text[text.index(PIN_SECTION):]
    section = section[:section.index('\n#', len(PIN_SECTION))]
    rows = {}
    for name, value in re.findall(r'^\| `([^`]+)`[^|]*\| `([^`]+)` \|$', section, re.M):
        assert name not in rows, name
        rows[name] = value
    return rows


def pinned_path(name):
    return REPO / name if name.startswith('scripts/') else QGA / name


class UnchangedPayloads(unittest.TestCase):
    def test_reported_payloads_are_byte_identical(self):
        for name, digest in UNCHANGED.items():
            self.assertEqual(sha(QGA / name), digest, name)

    def test_runbook_pins_match_files(self):
        rows = runbook_pins()
        expected = {p.name for p in QGA.glob('*.sh')} | {'operator/' + p.name for p in OPS.iterdir()
                                                          if p.is_file() and not p.name.startswith('.')}
        self.assertTrue(set(UNCHANGED) <= expected)
        expected.add('scripts/lab/test_m3_lab02_operator_helpers.py')
        self.assertEqual(set(rows), expected, 'every payload and helper needs exactly one runbook pin')
        for name, value in rows.items():
            if name in UNCHANGED:
                self.assertEqual(value, UNCHANGED[name], name)
            if value != PLACEHOLDER or name in UNCHANGED:
                self.assertEqual(value, sha(pinned_path(name)), name)


if __name__ == '__main__':
    unittest.main()
