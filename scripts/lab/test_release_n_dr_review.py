"""Offline DR release identity tests. No host commands, keys or installation."""
import contextlib
import io
import json
import os
from pathlib import Path
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parent))
import release_n_dr_review as tool  # noqa: E402
import test_release_n_build as fixtures  # noqa: E402


class Review(unittest.TestCase):
    def setUp(self):
        stack = contextlib.ExitStack()
        self.addCleanup(stack.close)
        cfg, host = stack.enter_context(fixtures.setup())
        self.cfg, self.host = cfg, host
        self.record = tool.build.build(cfg, host)
        host.argvs.clear()
        self.pin = fixtures.sha(tool.build.record_text(self.record).encode())
        self.directory = cfg.tools.resolve() / 'observation'
        self.directory.mkdir(mode=0o700)
        self.path = self.directory / 'identity.json'
        self.binaries = {'/opt/shapebox/bin/' + name: self.record['manifest_files']['bin/' + name]
                         for name in ('control-plane', 'control-plane-recovery', 'shapebox')}
        self.write(self.binaries)

    def write(self, binaries):
        self.path.write_text(json.dumps({'release_sha256': binaries}))
        self.path.chmod(0o600)

    def check(self, accepted=False, extra=()):
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = tool.main(['--rev', self.cfg.rev, '--day', self.cfg.day, '--tools', str(self.cfg.tools),
                              '--record-sha256', self.pin, '--observation-dir', str(self.directory), *extra], self.host)
        if accepted:
            self.assertEqual((code, err.getvalue()), (0, ''))
            return json.loads(out.getvalue())
        self.assertEqual((code, out.getvalue()), (2, ''))
        self.assertEqual(json.loads(err.getvalue()), {'refused': 'offline DR release identity check failed'})

    def test_linux_record_requires_matching_verifier(self):
        with fixtures.setup() as (base, _):
            self.cfg = tool.build.Config(base.checkout, base.rev, base.day, base.tools,
                                         tool.build.KEY_MODE, linux_go=fixtures.LINUX_GO)
            self.host = fixtures.FakeHost(self.cfg)
            record = tool.build.build(self.cfg, self.host)
            self.pin = fixtures.sha(tool.build.record_text(record).encode())
            self.host.argvs.clear()
            self.check()
            self.assertEqual(self.host.argvs, [])
            result = self.check(True, ('--linux-go', fixtures.LINUX_GO))
            self.assertEqual(result['record_sha256'], self.pin)
            self.assertFalse(result['applicable'])
            self.assertEqual(len(self.host.ran(str(self.cfg.verifier))), 2)

    def test_exact_installer_layout_and_receipt(self):
        self.path.chmod(0o400)
        before = self.path.read_bytes()
        plan = tool.installer.layout(self.record, dict(record_sha256=self.pin, restore=False,
                                     guest_agent_sha256='a'*64, artifacts={}), dict(expected_node_id='c'*32))
        self.assertEqual(plan['control_plane']['binaries'], self.binaries)
        self.assertEqual(self.check(True), dict(scope='offline-format4-dr-identity', applicable=False,
                          rev=self.cfg.rev, version=self.cfg.version, record_sha256=self.pin,
                          manifest_sha256=self.record['hashes']['manifest'], observation_sha256=fixtures.sha(before),
                          release_sha256=self.binaries))
        self.assertEqual(self.path.read_bytes(), before)
        self.assertEqual(len(self.host.argvs), 3)
        self.assertIn(str(tool.build.BOOTSTRAP), self.host.argvs[0])
        for argv in self.host.argvs[1:]:
            self.assertEqual(argv[:3], [str(self.cfg.release / 'tools/shapebox-darwin'), 'release', 'verify'])

    def test_all_hashes_and_exact_paths_required(self):
        for name in self.binaries:
            with self.subTest(name=name):
                rest = self.binaries.copy()
                pin = rest.pop(name)
                for case in (rest, {**rest, name: '0'*64}, {**rest, name: None},
                             {**rest, name.replace('/shapebox/', '/agents-cloud/'): pin}):
                    self.write(case)
                    self.check()
        for case in ({**self.binaries, '/opt/shapebox/bin/vmctl': 'a'*64},
                     {'control-plane': 'a'*64, 'control-plane-recovery': 'b'*64, 'vmctl': 'c'*64}):
            self.write(case)
            self.check()

    def test_duplicate_unrelated_and_malformed_input(self):
        data = self.path.read_text()
        for bad in ('{"release_sha256":{},' + data[1:], '{"private":"omitted",' + data[1:],
                    data.replace('{"release_sha256": {', '{"release_sha256": {"/opt/shapebox/bin/shapebox":"",'),
                    'null', '[', data + ' '*4096):
            self.path.write_text(bad)
            self.check()
        self.assertFalse(self.host.argvs)

    def test_private_copy_only(self):
        self.path.chmod(0o644)
        self.check()
        self.path.chmod(0o600)
        self.directory.chmod(0o755)
        self.check()
        self.directory.chmod(0o700)
        other = self.directory.parent / 'other'
        os.link(self.path, other)
        self.check()
        self.path.unlink()
        self.path.symlink_to(other)
        self.check()
        self.path.unlink()
        other.rename(self.path)
        (self.directory / 'unexpected').touch()
        self.check()
        self.assertFalse(self.host.argvs)

    def test_independent_record_required_before_execution(self):
        self.pin = '0'*64
        self.check()
        self.assertFalse(self.host.argvs)

    def test_wrong_version_must_refuse(self):
        self.host.wrong_version_ok = True
        self.check()
        self.assertEqual(len(self.host.argvs), 3)


if __name__ == '__main__':
    unittest.main()
