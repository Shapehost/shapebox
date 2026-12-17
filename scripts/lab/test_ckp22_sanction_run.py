"""Relocated G2 payload. Only temporary files and a synthetic CLI."""
import json
import os
from pathlib import Path
import shlex
import subprocess
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parent))
import test_ckp22_sanction as fixture

BOOT = '12345678-1234-1234-1234-123456789abc'
RUN = 'ckp22-20261216-demo'
CLI = 'opt/shapebox/bin/shapebox'
PLAN = 'root/service-plan.json'
NODE_FILE = fixture.NODE_CONFIG[1:]


class Relocated(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.put('etc/hostname', b'agents-cloud-m0-02\n')
        self.put('sys/class/dmi/id/product_uuid', b'cb9d447f-5fc1-4e42-9358-4db0d7925d83\n')
        self.put('proc/sys/kernel/random/boot_id', (BOOT + '\n').encode())
        node = fixture.encode(fixture.config(fixture.DATA))
        self.put(NODE_FILE, node)
        plan = fixture.encode(fixture.plan(fixture.DATA, node))
        self.put(PLAN, plan)
        self.set_stack('test')
        self.baseline = self.root / fixture.DATA[1:] / 'service-agent/host-stack-baseline.json'
        self.baseline.parent.mkdir(parents=True, mode=0o700)
        self.calls = self.root / 'calls'
        self.plan_sha = fixture.digest(plan)
        self.script = fixture.SOURCE.read_text()
        # Substitute only fixed paths and the two account identities for this unprivileged fixture.
        for before, after in [
                ('/usr/bin/python3', shlex.quote(sys.executable)),
                ("ROOT = Path('/')", 'ROOT = Path(' + repr(str(self.root)) + ')'),
                ('AGENT = 61002', 'AGENT = -1'),
                ('os.geteuid() == 0', 'os.geteuid() == os.getuid()'),
                ('st.st_uid == 0', 'st.st_uid == os.getuid()'),
                ('st.st_uid == uid', 'st.st_uid == os.getuid()'),
                ('st.st_uid == st.st_gid == AGENT', 'st.st_uid == os.getuid()'),
                ('st.st_gid == AGENT', 'st.st_gid == os.getgid()')]:
            self.assertIn(before, self.script)
            self.script = self.script.replace(before, after)

    def set_stack(self, kernel, architecture='amd64', kernel_json=None):
        stack = dict(version=1, architecture=architecture, host_id_sha256='1'*64, kernel=kernel,
                     cpu_fingerprint_sha256='2'*64, firecracker_sha256='3'*64, jailer_sha256='4'*64)
        body = json.dumps(stack, separators=(',', ':'), ensure_ascii=False)
        if kernel_json is not None:
            body = body.replace(json.dumps(kernel, ensure_ascii=False), kernel_json)
        self.stack = fixture.digest(b'agents-cloud-host-stack-v1\n' + body.encode())
        self.record = fixture.encode(dict(version=1, source='vmctl-node-host-stack-sanction', stack=stack,
                                          stack_sha256=self.stack, sanctioned_at=fixture.TIME))

    def put(self, path, raw, mode=0o600):
        target = self.root / path
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(raw)
        target.chmod(mode)
        return target

    def invoke(self, mode='arm', outcome='ok', **changes):
        result = fixture.result(mode)
        for key in ('stack_sha256', 'previous_stack_sha256'):
            if result.get(key):
                result[key] = self.stack
        commands = ['#!/bin/sh', 'printf "%s\\n" "$@" >> ' + shlex.quote(str(self.calls))]
        baseline = shlex.quote(str(self.baseline))
        if outcome == 'fail':
            commands += ['echo private-diagnostic >&2', 'exit 1']
        elif outcome == 'bad':
            commands.append('echo private-output')
        else:
            if mode in ('arm', 'rearm') and outcome != 'missing':
                commands += ["printf %s " + shlex.quote(self.record.decode()) + ' > ' + baseline,
                             '/bin/chmod 400 ' + baseline]
            if mode == 'disarm':
                commands.append('/bin/rm ' + baseline)
            commands.append('echo ' + shlex.quote(json.dumps(result)))
        cli = ('\n'.join(commands) + '\n').encode()
        self.put(CLI, cli, 0o700)
        args = dict(RUN=RUN, MODE=mode, NODE=fixture.NODE, DATA=fixture.DATA, BOOT_ID=BOOT,
                    PLAN_SHA=self.plan_sha, SHAPEBOX_CLI_SHA=fixture.digest(cli), STACK_SHA=self.stack,
                    LAB_CONFIRM='--lab-confirm=' + ':'.join((mode, fixture.NODE, RUN)))
        args.update(changes)
        return subprocess.run(['/bin/bash'], input=self.script, text=True, capture_output=True, env=args, timeout=10)

    def test_four_separate_steps(self):
        for mode, expected in [('arm', 'armed'), ('unchanged', 'unchanged'), ('disarm', 'disarmed'), ('rearm', 'armed')]:
            r = self.invoke(mode)
            self.assertEqual(r.returncode, 0, r.stderr)
            doc = json.loads(r.stdout)
            self.assertEqual(doc['plan_file_sha256'], self.plan_sha)
            self.assertEqual(doc['receipt']['status'], expected)
            args = ['node', 'host-stack-sanction', '--plan', str(self.root / PLAN),
                    '--expect-status', expected, '--expect-stack-sha256', self.stack]
            self.assertEqual(self.calls.read_text().splitlines(), args + (['--disarm'] if mode == 'disarm' else []))
            self.calls.unlink()

    def test_go_stack_encoding(self):
        # The file may use ASCII escapes, but the digest uses Go's UTF-8
        # and HTML-safe encoding in the original hoststack.Stack field order.
        kernel = 'Linux café <build&test>\u2028next\u2029line'
        self.set_stack(kernel, kernel_json=r'"Linux café \u003cbuild\u0026test\u003e\u2028next\u2029line"')
        for mode in ('arm', 'unchanged'):
            result = self.invoke(mode)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(json.loads(result.stdout)['receipt']['stack_sha256'], self.stack)

    def test_kernel_limit_counts_utf8_bytes(self):
        self.set_stack('é' * 256)
        result = self.invoke('arm')
        self.assertEqual(result.returncode, 0, result.stderr)

    def test_invalid_or_mismatched_stack_refused_before_dispatch(self):
        for kernel, arch in [('test', 'arm64'), ('é' * 256 + 'a', 'amd64'), ('', 'amd64'),
                             (' leading', 'amd64'), ('trailing\u2003', 'amd64'), ('a\x1fb', 'amd64'),
                             ('a\x7fb', 'amd64'), ('a\x9fb', 'amd64'), ('a&b', 'amd64')]:
            with self.subTest(kernel=kernel, arch=arch):
                # For a&b, deliberately hash the literal ampersand instead of Go's escape.
                self.set_stack(kernel, arch)
                self.put(self.baseline, self.record, 0o400)
                self.assertEqual(self.invoke('unchanged').returncode, 2)
                self.assertFalse(self.calls.exists())
                self.assertFalse((self.root / 'root' / (RUN + '-unchanged.attempt')).exists())
                self.baseline.unlink()

    def test_preconditions_do_not_invoke_cli(self):
        for key in ('RUN', 'MODE', 'NODE', 'DATA', 'BOOT_ID', 'PLAN_SHA', 'SHAPEBOX_CLI_SHA', 'LAB_CONFIRM'):
            with self.subTest(key=key):
                self.assertEqual(self.invoke(**{key: 'invalid'}).returncode, 2)
        for mode in ('unchanged', 'disarm'):
            self.assertEqual(self.invoke(mode).returncode, 2)
        self.baseline.symlink_to('absent')
        self.assertEqual(self.invoke().returncode, 2)
        self.baseline.unlink()
        self.put('etc/hostname', b'other\n')
        self.assertEqual(self.invoke().returncode, 2)
        self.assertFalse(self.calls.exists())

    def test_timeout_remains_consumed(self):
        self.script = self.script.replace('timeout=200', 'timeout=0')
        first = self.invoke()
        self.assertEqual(first.returncode, 1)
        self.assertEqual(first.stderr.strip(), 'inconclusive after attempt, do not retry')
        self.assertEqual(self.invoke().returncode, 2)

    def test_ambiguous_attempt_cannot_repeat(self):
        for mode, outcome in [('arm', 'fail'), ('rearm', 'missing'), ('arm', 'bad')]:
            run = RUN + outcome
            kwargs = dict(RUN=run, LAB_CONFIRM='--lab-confirm=' + ':'.join((mode, fixture.NODE, run)))
            first = self.invoke(mode, outcome, **kwargs)
            self.assertEqual(first.returncode, 1)
            self.assertEqual(first.stdout, '')
            self.assertEqual(first.stderr.strip(), 'inconclusive after attempt, do not retry')
            self.assertEqual(self.invoke(mode, outcome, **kwargs).returncode, 2)
            self.assertEqual(self.calls.read_text().splitlines().count('host-stack-sanction'), 1)
            self.calls.unlink()


if __name__ == '__main__':
    unittest.main()
