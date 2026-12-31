#!/usr/bin/env python3
"""Offline B.3a rehearsal with the simulated release verifier and a shell guard only."""
import contextlib
import io
import json
from pathlib import Path
import runpy
import subprocess
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch
import uuid

sys.path.insert(0, str(Path(__file__).resolve().parent))
import android_disposable_builder as tool  # noqa: E402
import android_persistent_acceptance as candidate  # noqa: E402
import test_release_n_build as fixtures  # noqa: E402


class DisposableBuilder(unittest.TestCase):
    def setUp(self):
        stack = contextlib.ExitStack()
        self.addCleanup(stack.close)
        self.directory = Path(stack.enter_context(tempfile.TemporaryDirectory())) / 'run'
        self.cfg, self.host = stack.enter_context(fixtures.setup())
        self.record = fixtures.tool.build(self.cfg, self.host)
        self.host.argvs.clear()
        self.pin = fixtures.sha(fixtures.tool.record_text(self.record).encode())

    def invoke(self, digest=None, refused=None, extra=()):
        argv = ['prepare'] if digest is None else ['verify', '--plan-sha256', digest]
        argv += ['--tools', str(self.cfg.tools), '--rev', self.cfg.rev, '--day', self.cfg.day,
                 '--record-sha256', self.pin, '--directory', str(self.directory)]
        argv.extend(extra)
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = tool.main(argv, self.host)
        if refused:
            self.assertEqual((code, out.getvalue()), (2, ''))
            self.assertIn(refused, json.loads(err.getvalue())['refused'])
            return
        self.assertEqual(code, 0, err.getvalue())
        return json.loads(out.getvalue())

    def test_linux_verifier_round_trip(self):
        with fixtures.setup() as (base, _):
            self.cfg = fixtures.tool.Config(base.checkout, base.rev, base.day, base.tools,
                                            fixtures.tool.KEY_MODE, linux_go=fixtures.LINUX_GO)
            self.host = fixtures.FakeHost(self.cfg)
            record = fixtures.tool.build(self.cfg, self.host)
            self.pin = fixtures.sha(fixtures.tool.record_text(record).encode())
            self.host.argvs.clear()
            extra = ('--linux-go', fixtures.LINUX_GO)
            receipt = self.invoke(extra=extra)
            self.assertEqual(self.invoke(receipt['plan_sha256'], extra=extra), receipt)
            self.assertEqual(len(self.host.ran(str(self.cfg.verifier))), 4)
            self.assertFalse(receipt['qualified'])
            base, args, raw = self.candidate_files(receipt, record)
            verified = self.invoke(receipt['plan_sha256'], extra=[*extra, *base, *args])
            self.assertEqual(verified, dict(receipt, candidate_manifest_sha256=base[-1],
                                            candidate_receipt_sha256=fixtures.sha(raw.encode())))
            self.assertEqual(len(self.host.ran(str(self.cfg.verifier))), 6)

    def test_disposable_first_boot_plan_binds_original_receipt_and_bootstrap(self):
        import android_disposable_cold as smoke

        receipt = self.invoke()
        manifest, args, raw = self.candidate_files(receipt, self.record)
        # Use the real candidate, source and initramfs checks with a tiny ELF
        # fixture. No virtual machine, image file or local Git checkout is needed.
        bootstrap = b'\x7fELF\x02\x01' + bytes(12) + b'\x3e\x00' + bytes(34) + b'\x38\x00' + bytes(8)
        archive = runpy.run_path(str(smoke.HERE / 'build-guest-initramfs.py'))['archive'](bootstrap)
        folder = self.directory.parent / 'release'
        folder.mkdir()
        (folder / 'guest-bootstrap').write_bytes(bootstrap)
        release = (SimpleNamespace(release=folder), dict(self.record, guest_bootstrap_sha256=smoke.sha(bootstrap)))
        options = dict(rev=self.cfg.rev, day=self.cfg.day, tools=str(self.cfg.tools), record_sha256=self.pin,
                       linux_go=fixtures.LINUX_GO, bundle=str(self.directory), bundle_sha256=receipt['plan_sha256'],
                       manifest=manifest[1], manifest_sha256=manifest[-1], receipt=args[1],
                       receipt_sha256=smoke.sha(raw.encode()), candidate=args[-1],
                       initrd_sha256=smoke.sha(archive), data_uuid=str(uuid.uuid4()), check_inputs=False)

        def git(command, **_):
            self.assertEqual(command[:2], ['git', '--no-replace-objects'])
            if command[2] == 'rev-parse':
                return (self.cfg.rev + '\n').encode()
            if command[2] == 'status':
                return b''
            self.assertEqual(command[2], 'show')
            self.assertTrue(command[3].startswith(self.cfg.rev + ':scripts/lab/'))
            return (smoke.HERE / command[3].split('/')[-1]).read_bytes()

        with patch.object(smoke.subprocess, 'check_output', side_effect=git), \
                patch.object(tool.release, 'checked_release', return_value=release):
            plan = smoke.coordinator(SimpleNamespace(**options))
            self.assertEqual(plan['scope'], smoke.SCOPE)
            checked = smoke.coordinator(SimpleNamespace(**dict(options, check_inputs=True)))
            self.assertEqual(checked['scope'], smoke.INPUT_SCOPE)
            self.assertEqual(checked['pins'], plan['pins'])
            self.assertFalse(checked['qualified'])
            self.assertEqual(plan['builder_uuid'], receipt['smbios_uuid'])
            self.assertNotEqual(plan['smbios_uuid'], receipt['smbios_uuid'])
            self.assertEqual(plan['pins']['manifest'], manifest[-1])
            self.assertEqual(plan['pins']['initrd'], smoke.sha(archive))
            self.assertEqual(plan['pins']['agent'], self.record['manifest_files']['bin/guest-agent'])
            self.assertFalse(plan['qualified'])
            for key in ('receipt_sha256', 'manifest_sha256', 'bundle_sha256', 'initrd_sha256'):
                with self.subTest(key=key), self.assertRaises((ValueError, tool.release.Refused)):
                    smoke.coordinator(SimpleNamespace(**dict(options, **{key: 'f'*64})))
            (folder / 'guest-bootstrap').write_bytes(bootstrap + b'x')
            with self.assertRaisesRegex(ValueError, 'bootstrap differs'):
                smoke.coordinator(SimpleNamespace(**options))

    def test_round_trip_build_only(self):
        receipt = self.invoke()
        self.assertEqual(self.invoke(receipt['plan_sha256']), receipt)
        self.assertEqual(len(self.host.ran('verify')), 4)
        self.assertFalse(receipt['qualified'])
        self.assertEqual(uuid.UUID(receipt['smbios_uuid']).version, 4)
        plan = json.loads((self.directory / 'plan.json').read_bytes())
        self.assertEqual(plan['release']['record_sha256'], self.pin)
        self.assertEqual(plan['inputs'][tool.GUEST], self.record['manifest_files']['bin/guest-agent'])
        self.assertEqual(plan['inputs'][tool.STAGE + tool.SCRIPT], receipt['builder_sha256'])
        self.assertEqual(len(plan['inputs']), 6)
        commands = '\n'.join(plan['build_commands'])
        for path, digest in plan['inputs'].items():
            self.assertIn(digest + '  ' + path, commands)
        self.assertIn('--persistent-android', plan['build_commands'][-1])
        self.assertIn('candidate-verify', plan['candidate_check'])
        subprocess.run(['bash', '-n', str(self.directory / tool.SCRIPT)], check=True)
        subprocess.run(['bash', '-n'], input=commands + '\n' + plan['candidate_check'], text=True, check=True)
        self.invoke(refused='already exists')
        self.directory = self.directory.parent / 'another'
        other = self.invoke()
        for key in ('smbios_uuid', 'builder_sha256', 'plan_sha256'):
            self.assertNotEqual(other[key], receipt[key])

    def candidate_files(self, receipt, record):
        root = self.directory.parent
        name = 'candidate-Abcd1234'
        agent = record['manifest_files']['bin/guest-agent']
        rows = dict.fromkeys(candidate.FILES | candidate.PROFILE_FILES, 'a' * 64)
        rows.update({'guest-agent': agent, 'build-script.sh': receipt['builder_sha256'],
                     'busybox': tool.release.BUSYBOX_SHA, 'android-text-ime.apk': tool.release.TEXT_IME_SHA,
                     'data.ext4': 'b' * 64})
        manifest = ''.join(f'{v}  {k}\n' for k, v in rows.items())
        tool.release.write_new(root / 'SHA256SUMS', manifest)
        digest = fixtures.sha(manifest.encode())
        base = ['--candidate-manifest', str(root / 'SHA256SUMS'), '--candidate-manifest-sha256', digest]
        path = root / 'receipt'
        args = ['--candidate-receipt', str(path), '--candidate-name', name]
        stdout = io.StringIO()
        with contextlib.redirect_stdout(stdout):
            self.assertEqual(tool.release.main(
                ['candidate-verify', '--image-dir', str(Path(tool.release.IMAGE_BASE) / name),
                 '--guest-agent-sha256', agent], validator=lambda *_: (rows, manifest.encode())), 0)
        raw = stdout.getvalue()
        tool.release.write_new(path, raw)
        return base, args, raw

    def test_bind_candidate_receipt(self):
        receipt = self.invoke()
        plan = receipt['plan_sha256']
        base, args, raw = self.candidate_files(receipt, self.record)
        path, name = Path(args[1]), args[-1]
        report = json.loads(raw)
        self.assertEqual(self.invoke(plan, extra=base + args),
                         dict(receipt, candidate_manifest_sha256=base[-1], candidate_receipt_sha256=fixtures.sha(raw.encode())))
        for partial in (args, base + args[:2], base + args[2:]):
            self.invoke(plan, 'receipt comparison requires', partial)
        self.invoke(plan, 'invalid candidate name', base + args[:-1] + ['../' + name])
        self.invoke(plan, 'receipt differs', base + args[:-1] + ['candidate-NewBuild'])
        for key, value in dict(step='B.3b', qualified=True, rows=float(report['rows']),
                               guest_agent_sha256='1' * 64, kernel_sha256='2' * 64, extra=True).items():
            path.write_text(tool.release.dumps({**report, key: value}))
            self.invoke(plan, 'receipt differs', base + args)
        for key in report['pins']:
            path.write_text(tool.release.dumps({**report, 'pins': {**report['pins'], key: '3' * 64}}))
            self.invoke(plan, 'receipt differs', base + args)
        path.write_text(raw.replace('{', '{"qualified": true,', 1))
        self.invoke(plan, 'receipt differs', base + args)
        path.unlink()
        path.symlink_to(base[1])
        self.invoke(plan, 'unexpected bundle file', base + args)

    def test_compare_verified_candidate_manifest(self):
        receipt = self.invoke()
        plan = receipt['plan_sha256']
        path = self.directory.parent / 'SHA256SUMS'
        rows = dict.fromkeys(candidate.FILES | candidate.PROFILE_FILES, 'a' * 64)
        rows.update({'guest-agent': self.record['manifest_files']['bin/guest-agent'],
                     'build-script.sh': receipt['builder_sha256'], 'busybox': tool.release.BUSYBOX_SHA,
                     'android-text-ime.apk': tool.release.TEXT_IME_SHA})

        def manifest(values, suffix=b''):
            raw = ''.join(f'{v}  {k}\n' for k, v in values.items()).encode() + suffix
            path.write_bytes(raw)
            path.chmod(0o600)
            return ['--candidate-manifest', str(path), '--candidate-manifest-sha256', fixtures.sha(raw)]

        args = manifest(rows)
        self.assertEqual(self.invoke(plan, extra=args), dict(receipt, candidate_manifest_sha256=args[-1]))
        for partial in (args[:2], args[2:]):
            self.invoke(plan, 'requires verify', partial)
        self.invoke(None, 'requires verify', args)
        other = fixtures.sha(tool.builder(str(uuid.uuid4())).encode())
        for wrong in (other, tool.release.BUILDER_SHA):
            self.invoke(plan, 'candidate builder differs', manifest({**rows, 'build-script.sh': wrong}))
        self.invoke(plan, 'guest agent differs', manifest({**rows, 'guest-agent': 'b' * 64}))
        self.invoke(plan, 'managed inputs differ', manifest({k: v for k, v in rows.items() if k != 'busybox'}))
        self.invoke(plan, 'invalid candidate manifest', manifest({k: v for k, v in rows.items() if k != 'build-script.sh'}))
        duplicate = f"{receipt['builder_sha256']}  build-script.sh\n".encode()
        self.invoke(plan, 'invalid candidate manifest', manifest(rows, duplicate))
        manifest({**rows, 'root.ext4': 'b' * 64})
        self.invoke(plan, 'candidate-verify pin', args)
        path.unlink()
        path.symlink_to(self.directory / 'plan.json')
        self.invoke(plan, 'unexpected bundle file', args)
        self.assertEqual(self.invoke(plan), receipt)

    def test_only_new_kvm_guest_passes_guard(self):
        identity = str(uuid.uuid4())
        script = tool.builder(identity)
        original = tool.SOURCE.read_text()
        start = 'case "$lab_identity" in'
        self.assertEqual(script.partition(start)[0], original.partition(start)[0])
        self.assertEqual(script.partition('esac')[2], original.partition('esac')[2])
        guard = script[script.index(start):script.index('esac') + 4]
        stub = 'lab_identity=$1; virt=$2; shift 2; systemd-detect-virt() { echo "$virt"; }\n'
        def admits(host, guest, virt='kvm', mode='--persistent-android'):
            return subprocess.run(['bash', '-c', stub + guard, 'test', host + ':' + guest, virt, mode],
                                  capture_output=True).returncode == 0

        self.assertTrue(admits(tool.HOST, identity))
        self.assertTrue(admits(tool.HOST, identity, mode='--worker'))
        self.assertFalse(admits(tool.HOST, identity, mode='/guest-agent'))
        self.assertFalse(admits(tool.HOST, identity, 'none'))
        self.assertFalse(admits(tool.HOST, str(uuid.uuid4())))
        self.assertFalse(admits('other', identity))
        self.assertNotIn(tool.HOST, tool.release.BUILD_HOSTS)
        for host, guest in tool.lab_identity.LABS.items():
            self.assertFalse(admits(host, guest))
            with self.assertRaises(tool.release.Refused):
                tool.builder(guest)

    def test_rejects_changed_plan_script_and_symlink(self):
        digest = self.invoke()['plan_sha256']
        plan = self.directory / 'plan.json'
        script = self.directory / tool.SCRIPT
        raw = plan.read_bytes()
        plan.write_bytes(raw.replace(b'candidate-verify', b'other-command'))
        self.invoke(digest, 'independently retained digest')
        self.invoke(fixtures.sha(plan.read_bytes()), 'reviewed inputs')
        plan.write_bytes(raw)
        script.write_bytes(b'changed')
        self.invoke(digest, 'generated builder differs')
        script.unlink()
        script.symlink_to(tool.SOURCE)
        self.invoke(digest, 'unexpected bundle file')

    def test_rejects_other_build_or_source(self):
        with patch.object(tool, 'SOURCE', Path(__file__)):
            self.invoke(refused='unexpected upstream builder')
        self.assertFalse(self.directory.exists())
        digest = self.invoke()['plan_sha256']
        self.pin = '0' * 64
        self.invoke(digest, 'build record differs')


if __name__ == '__main__':
    unittest.main()
