"""M0-02 offline staging and cleanup. No guest, privileged command or lab host."""
from argparse import Namespace
from contextlib import ExitStack, redirect_stdout
import hashlib
import io
import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parent))
import boot_smoke as smoke  # noqa: E402


def sha(data):
    return hashlib.sha256(data).hexdigest()


class BootReceiptTests(unittest.TestCase):
    def setUp(self):
        stack = ExitStack()
        self.addCleanup(stack.close)
        self.base = Path(stack.enter_context(tempfile.TemporaryDirectory()))
        self.work = self.base / 'runs/m0-test'
        self.report = self.base / 'reports/m0-test'
        self.cg = self.base / 'cgroup/m0-test'
        self.lock = stack.enter_context((self.base / 'lock').open('a'))
        self.out = stack.enter_context(redirect_stdout(io.StringIO()))
        self.agent = self.base / 'private-agent'
        self.agent.write_bytes(b'agent')
        self.options = Namespace(network=False, guest_agent=self.agent)
        pins = {}
        for name in smoke.PINS:
            (self.base / name).write_bytes(name.encode())
            pins[name] = sha(name.encode())
        (self.base / 'busybox').write_bytes(b'busybox')
        (self.base / 'artifacts').mkdir()
        (self.base / 'artifacts/kernel').write_bytes(b'kernel')
        (self.base / 'artifacts.json').write_text(json.dumps({'kernel': {
            'filename': 'kernel', 'sha256': sha(b'kernel'), 'provenance': 'private-origin'}}))
        script = self.base / 'boot_smoke.py'
        script.write_bytes(b'script')
        stack.enter_context(patch.multiple(smoke, BASE=self.base, CGROUP=self.cg.parent, RUNTIME=self.base,
                                          NETNS=self.base / 'netns', PINS=pins, BUSYBOX=self.base / 'busybox', BUSYBOX_SHA=sha(b'busybox'),
                                          __file__=str(script)))
        if sys.version_info < (3, 11):
            stack.enter_context(patch.object(smoke, 'digest', lambda p: sha(Path(p).read_bytes())))
        self.identity = stack.enter_context(patch.object(smoke, 'require_lab'))
        stack.enter_context(patch.object(smoke.os, 'chown'))
        stack.enter_context(patch.object(smoke.uuid, 'uuid4', return_value=Namespace(hex='test')))
        self.commands = []

        def run(*args):
            self.commands.append(args)
            if args[0] == 'mkfs.ext4':
                image = Path(args[-1])
                image.write_bytes(image.name.encode())
            else:
                self.assertEqual(args[:2], ('ip', 'netns'))

        stack.enter_context(patch.object(smoke, 'run', run))
        self.launch = stack.enter_context(patch.object(smoke.subprocess, 'Popen',
                                                      side_effect=OSError('private-launch-error')))

    def receipts(self):
        public = (self.report / 'summary.json').read_text()
        self.assertEqual(public, self.out.getvalue())
        self.assertNotIn('private', public)
        self.assertFalse(json.loads(public)['passed'])
        return json.loads(public), json.loads((self.report / 'result.json').read_text())

    def test_prelaunch_images_retained_in_summary_after_launch_failure(self):
        with self.assertRaisesRegex(OSError, 'private-launch-error'):
            smoke.boot(self.options, self.lock)
        summary, private = self.receipts()
        self.assertIn('private-launch-error', private['error'])
        self.assertTrue(summary['cleanup_verified'])
        self.assertFalse(self.work.exists())
        self.assertEqual(self.commands[-1], ('ip', 'netns', 'del', 'm0-test'))
        self.assertEqual(summary['runtime_sha256'], smoke.PINS)
        self.assertEqual(summary['guest_agent_sha256'], sha(b'agent'))
        self.assertEqual(summary['busybox_sha256'], sha(b'busybox'))
        self.assertEqual(summary['prelaunch_sha256']['vmlinux'], sha(b'kernel'))
        for image in ('root.ext4', 'data.ext4'):
            self.assertEqual(summary['prelaunch_sha256'][image], sha(image.encode()))

    def test_uncertain_cgroup_preserves_files_and_emits_failed_receipt(self):
        def failed_launch(*args, **kwargs):
            self.cg.mkdir(parents=True)
            raise OSError('private-launch-error')

        self.launch.side_effect = failed_launch
        with self.assertRaisesRegex(RuntimeError, 'cleanup incomplete'):
            smoke.boot(self.options, self.lock)
        summary, private = self.receipts()
        self.assertFalse(summary['cleanup_verified'])
        self.assertIn('cgroup inspection failed', private['cleanup_errors'][0])
        self.assertTrue(self.work.exists())
        self.assertEqual(self.commands[-1], ('ip', 'netns', 'add', 'm0-test'))

    def test_existing_namespace_link_blocks_launch_without_removal(self):
        smoke.NETNS.mkdir()
        link = smoke.NETNS / 'm0-test'
        link.symlink_to('absent')
        with self.assertRaisesRegex(RuntimeError, 'cleanup incomplete'):
            smoke.boot(self.options, self.lock)
        summary, _ = self.receipts()
        self.assertFalse(summary['cleanup_verified'])
        self.assertTrue(link.is_symlink())
        self.launch.assert_not_called()
        self.assertEqual(self.commands, [])

    def test_identity_refusal_precedes_staging(self):
        self.identity.side_effect = RuntimeError('wrong lab')
        with self.assertRaisesRegex(RuntimeError, 'wrong lab'):
            smoke.boot(self.options, self.lock)
        self.assertFalse(self.work.exists())
        self.assertFalse(self.report.exists())
        self.launch.assert_not_called()
        self.assertEqual(self.commands, [])

    def test_existing_run_is_never_adopted(self):
        self.work.mkdir(parents=True)
        existing = self.work / 'existing'
        existing.write_bytes(b'keep')
        with self.assertRaisesRegex(RuntimeError, 'cleanup incomplete'):
            smoke.boot(self.options, self.lock)
        summary, _ = self.receipts()
        self.assertFalse(summary['cleanup_verified'])
        self.assertNotIn('prelaunch_sha256', summary)
        self.assertEqual(existing.read_bytes(), b'keep')
        self.launch.assert_not_called()
        self.assertEqual(self.commands, [])


if __name__ == '__main__':
    unittest.main()
