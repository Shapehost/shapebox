"""CLI contract for an offline Android release replay with synthetic inputs."""
import contextlib
import io
import json
from pathlib import Path
import subprocess
import sys
import tarfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parent))
import android_release_readback as tool  # noqa: E402


REV = 'a' * 40
APPROVAL, REPLAY, ROOT, AGENT, DATA, CONTROL, ARCHIVE = (c * 64 for c in '1234567')
PRIVATE = Path('/private/synthetic-android')
DISK = PRIVATE / 'root.ext4'


class ReleaseReadbackCLI(unittest.TestCase):
    def setUp(self):
        self.runner = object()
        self.options = {
            'fixture': str(PRIVATE), 'plan-verifier': str(PRIVATE / 'verify'),
            'root': str(DISK), 'rev': REV, 'tools': str(PRIVATE / 'tools'),
            'approval-sha256': APPROVAL, 'replay-sha256': REPLAY,
            'linux-go': str(PRIVATE / 'go'), 'openssl': str(PRIVATE / 'openssl'),
            'android-archive': str(PRIVATE / 'runtime.tar.gz'), 'android-archive-sha256': ARCHIVE,
        }
        self.plan = dict(rev=REV, review_sha256=REPLAY, applicable=False, restore=True,
                         android=dict(cycles=2), service_plan={'fixture': 1}, preflight={'fixture': 2},
                         service_inputs={'fixture': 3}, guest_agent_sha256=AGENT,
                         artifacts=dict(rootfs=dict(sha256=ROOT), data_disk=dict(sha256=DATA)),
                         control_plane=dict(binaries={'/opt/shapebox/bin/control-plane': CONTROL}))
        self.receipt = dict(root_sha256=ROOT, guest_agent_sha256=AGENT, qualified=False)
        self.document = self.stub(tool.v4, 'document', dict(rev=REV))
        self.replay = self.stub(tool.v4, 'review', self.plan)
        self.inspect = self.stub(tool.disk, 'readback', self.receipt)

    def stub(self, module, name, result):
        changed = patch.object(module, name, return_value=result)
        self.addCleanup(changed.stop)
        return changed.start()

    def invoke(self, **changes):
        argv = []
        for name, value in {**self.options, **changes}.items():
            argv.extend(['--' + name, value])
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = tool.main(argv, runner=self.runner)
        self.assertNotIn(str(PRIVATE), out.getvalue() + err.getvalue())
        return code, out.getvalue(), err.getvalue()

    def refused(self, **changes):
        self.assertEqual(self.invoke(**changes), (2, '', 'Android release readback refused\n'))

    def test_exact_receipt_and_pins(self):
        expected = dict(version=1, rev=REV, review_sha256=REPLAY, cycles=2, qualified=False,
                        root_sha256=ROOT, data_disk_sha256=DATA, guest_agent_sha256=AGENT,
                        control_plane_sha256=CONTROL)
        self.assertEqual(self.invoke(), (0, json.dumps(expected, sort_keys=True, separators=(',', ':')) + '\n', ''))
        self.document.assert_called_once_with(PRIVATE / 'approval.json', APPROVAL)
        self.replay.assert_called_once()
        args, runner = self.replay.call_args.args
        self.assertIs(runner, self.runner)
        for option, value in self.options.items():
            self.assertEqual(str(getattr(args, option.replace('-', '_'))), value, option)
        self.inspect.assert_called_once_with(DISK, ROOT, AGENT)

    def test_private_unknown_argument(self):
        self.refused(unknown=str(PRIVATE))
        self.document.assert_not_called()

    def test_invalid_pins_stop_before_approval(self):
        for name, bad in [('rev', REV.upper()), ('approval-sha256', APPROVAL[:-1]),
                          ('replay-sha256', 'z' * 64)]:
            with self.subTest(option=name):
                self.refused(**{name: bad})
        self.document.assert_not_called()
        self.replay.assert_not_called()
        self.inspect.assert_not_called()

    def test_foreign_revision_or_incomplete_replay_never_reads_disk(self):
        self.refused(rev='b' * 40)
        self.replay.assert_not_called()
        for change in (dict(rev='c' * 40), dict(review_sha256=APPROVAL), dict(applicable=0),
                       dict(restore=1), dict(android={}), dict(preflight=None),
                       dict(service_plan={}), dict(service_inputs={})):
            with self.subTest(change=change):
                self.replay.return_value = dict(self.plan, **change)
                self.refused()
        self.inspect.assert_not_called()

    def test_changed_or_extra_disk_evidence_never_escapes(self):
        for change in (dict(root_sha256=DATA), dict(guest_agent_sha256=CONTROL), dict(qualified=True),
                       dict(qualified=0), dict(path=str(DISK))):
            with self.subTest(change=change):
                self.inspect.return_value = dict(self.receipt, **change)
                self.refused()

    def test_private_failures_are_redacted(self):
        for stage, failure in ((self.document, OSError(str(PRIVATE))),
                               (self.replay, tool.Refused(str(PRIVATE))),
                               (self.replay, tarfile.ReadError(str(PRIVATE))),
                               (self.replay, subprocess.TimeoutExpired(str(PRIVATE), 1)),
                               (self.inspect, RuntimeError(str(DISK))),
                               (self.inspect, tool.disk.Refused(str(DISK)))):
            with self.subTest(error=type(failure).__name__):
                stage.side_effect = failure
                self.refused()
                stage.side_effect = None


if __name__ == '__main__':
    unittest.main()
