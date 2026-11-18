"""Synthetic tests for the M3 lab02 operator helpers (scripts/lab/m3_lab02_qga/operator).

Everything runs against fakes in a private temporary directory: a fake vmctl that
records its argv, fake `docker`/`colima` on PATH and a fake runner checkout. No lab
host, Docker daemon or Colima VM is contacted.

Run: python3 -B -m unittest discover -s scripts/lab -p test_m3_lab02_operator_helpers.py
"""
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import signal
import subprocess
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

# Payloads cited by earlier reports; this change must leave them byte-identical.
UNCHANGED = {
    'observe-state.sh': 'e53b9aa926738e4a51e1cc8b0b27b59106e4e7f65c5b266355150ab921c2de5c',
    'observe-settled.sh': '9d8c364b44857c679d716ba22eeca1a662b86969740b69f1702aef32de55926f',
    'observe-tunnel-closed.sh': '449c3b7fa847b96525ffff86f9ba26d53df74a61817e1ce06691391a85f775bb',
    'observe-window.sh': '0204a62f256c00944c2d78bba2a23f17346cdbcf13bb8a55075522b3df3c3d1e',
    'm1-restart-cp.sh': '723440945c2006aa77a3649b8dcec1accd014e69c3431b6c6162ad2a398014cf',
    'm1-restart-node.sh': 'd46d41bca01e448e7120f69ce81c34e7bf42a18ad7f316fd0b69454200c69b35',
}

FAKE_VMCTL = '''#!/bin/sh
printf '%s\\n' "$@" > "$FAKE_VMCTL_ARGS"
if [ "$2" = nodes ]; then
  echo '{"nodes":[{"certificate_expires_at":"2026-11-18T12:00:31Z","state":"ready","sequence":7}]}'
fi
'''
FAKE_DOCKER = '''#!/bin/sh
case "$1" in
  ps) [ -n "$FAKE_DOCKER_FAIL" ] && exit 1
      [ -n "$FAKE_DOCKER_PS" ] && printf '%s\\n' $FAKE_DOCKER_PS; exit 0 ;;
  events) exec sleep 30 ;;
esac
exit 3
'''
FAKE_COLIMA = '''#!/bin/sh
echo "MemAvailable:    3000000 kB"
echo "full avg10=0.00 avg60=0.00 avg300=0.00 total=0"
'''
FAKE_RUNNER = '''import argparse, json, os, sys, time
p = argparse.ArgumentParser(); p.add_argument('--config'); p.add_argument('--work-dir'); a = p.parse_args()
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
        }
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
        env.update(more)
        return env

    def sh(self, script, *args, **env):
        return subprocess.run([str(OPS / script)] + [str(a) for a in args], env=self.env(**env),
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
        for helper in ('rotation', 'gate', 'sampler', 'run'):
            result = self.f.validate(helper)
            self.assertEqual(result.returncode, 0, helper + result.stderr)
            self.assertIn('WORK_DIR=%s\n' % self.f.work, result.stdout)
        self.assertEqual(self.f.validate('vm', '--role', 'operator').returncode, 0)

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
        for action in ('create', 'start', 'stop', 'suspend', 'resume', 'exec', 'exec-result', 'login', 'logout',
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
        result = self.f.sh('run.sh', self.f.config)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual((self.f.logs / 'run.rc').read_text(), '0\n')
        self.assertTrue((self.f.work / 'result.json').exists())
        pins = (self.f.logs / 'run.pins').read_text()
        self.assertIn('runner_sha256=' + self.f.values['RUNNER_SHA256'], pins)
        self.assertIn('work_dir=%s' % self.f.work, pins)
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
        result = self.f.sh('run.sh', self.f.config, PYTHONPATH=str(inject), PYTHONINSPECT='1')
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertFalse(marker.exists(), 'PYTHONPATH code ran inside the pinned runner')

    def test_interrupted_run_stops_background_jobs(self):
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

    def test_run_usage(self):
        self.assertRefused(self.f.sh('run.sh'), 'usage')
        self.assertRefused(self.f.sh('run.sh', 'operator.conf'), 'absolute')

    def test_gate_quiet_and_timeout(self):
        result = self.f.sh('gate-watch.sh', self.f.config, '5')
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertTrue((self.f.logs / 'gate.log').read_text().endswith('QUIET\n'))
        busy = self.f.sh('gate-watch.sh', self.f.config, '1', FAKE_DOCKER_PS='baseline-pg r406-go')
        self.assertEqual(busy.returncode, 1, busy.stderr)
        log = (self.f.logs / 'gate.log').read_text()
        self.assertIn('others=[r406-go ]', log)
        self.assertTrue(log.endswith('TIMEOUT\n'))
        self.assertRefused(self.f.sh('gate-watch.sh', self.f.config, '0'))

    def test_gate_failed_docker_ps_is_not_quiet(self):
        result = self.f.sh('gate-watch.sh', self.f.config, '1', FAKE_DOCKER_FAIL='1')
        self.assertEqual(result.returncode, 1, result.stderr)
        log = (self.f.logs / 'gate.log').read_text()
        self.assertIn('docker-ps-failed', log)
        self.assertNotIn('QUIET', log)

    def test_gate_refuses_existing_work_dir(self):
        private_dir(self.f.work)
        self.assertRefused(self.f.sh('gate-watch.sh', self.f.config, '5'), 'already exists')

    def test_rotation_watch_logs_expiry(self):
        result = self.f.sh('rotation-watch.sh', self.f.config, '1')
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn('2026-11-18T12:00:31Z ready 7', (self.f.logs / 'rotation.log').read_text())
        self.assertIn('nodes', self.f.args_file.read_text().split('\n'))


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
        expected = set(UNCHANGED) | {'operator/' + p.name for p in OPS.iterdir() if p.is_file() and not p.name.startswith('.')}
        expected.add('scripts/lab/test_m3_lab02_operator_helpers.py')
        self.assertEqual(set(rows), expected, 'every payload and helper needs exactly one runbook pin')
        for name, value in rows.items():
            if name in UNCHANGED:
                self.assertEqual(value, UNCHANGED[name], name)
            if value != PLACEHOLDER or name in UNCHANGED:
                self.assertEqual(value, sha(pinned_path(name)), name)


if __name__ == '__main__':
    unittest.main()
