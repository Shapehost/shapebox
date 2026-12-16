"""Offline namespace lifecycle checks. All commands and launches are intercepted."""
import json
from pathlib import Path
from types import SimpleNamespace
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import call, patch

sys.path.insert(0, str(Path(__file__).resolve().parent))
import android_smoke  # noqa: E402
import checkpoint_smoke as checkpoint  # noqa: E402
from android_persistent_acceptance import PersistentRuntime  # noqa: E402


class NamespaceCleanup(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.command = self.enterContext(patch.object(checkpoint, 'run'))
        self.enterContext(patch.object(android_smoke, 'run', self.command))
        self.launch = self.enterContext(patch.object(subprocess, 'Popen', side_effect=OSError('fake jailer refused')))

    def runtime(self, cls=checkpoint.Runtime):
        runtime = cls(cls.__name__, self.root, self.root)
        runtime.namespace = self.root / ('netns-' + runtime.name)
        runtime.cg = self.root / ('cg-' + runtime.name)
        return runtime

    def test_creation_timeout_after_side_effect_is_never_owned(self):
        for cls in (checkpoint.Runtime, android_smoke.AndroidRuntime, PersistentRuntime):
            with self.subTest(runtime=cls.__name__):
                runtime = self.runtime(cls)

                def lost_reply(*args):
                    runtime.namespace.touch()
                    raise subprocess.TimeoutExpired(args, 30)

                self.command.reset_mock()
                self.command.side_effect = lost_reply
                with self.assertRaises(subprocess.TimeoutExpired):
                    runtime.launch()
                for _ in range(2):
                    with self.assertRaisesRegex(RuntimeError, 'namespace creation unconfirmed'):
                        runtime.cleanup()
                self.command.assert_called_once_with('ip', 'netns', 'add', runtime.name)
                self.assertTrue(runtime.namespace.exists())
        self.launch.assert_not_called()

    def test_checkpoint_receipt_refuses_cleanup_after_lost_reply(self):
        agent = self.root / 'agent'
        agent.touch()
        pins = json.loads(Path(checkpoint.__file__).with_name('artifacts.json').read_text())
        self.enterContext(patch.multiple(checkpoint, BASE=self.root, DRIVER=agent, PINS={},
                                        require_lab=lambda: None, build_source=self.prepare_runtime))
        self.enterContext(patch.object(sys, 'argv', ['checkpoint_smoke.py', '--guest-agent', str(agent)]))
        self.enterContext(patch.object(checkpoint.signal, 'signal'))
        self.enterContext(patch.object(checkpoint.shutil, 'disk_usage', return_value=SimpleNamespace(free=8 << 30)))
        self.enterContext(patch.object(checkpoint, 'digest', side_effect=lambda path:
                                       checkpoint.BUSYBOX_SHA if path == '/usr/bin/busybox' else pins['kernel']['sha256']))
        self.enterContext(patch('builtins.print'))
        # Keep the fixture lock under the test's ownership on the error path.
        lock = self.enterContext((self.root / 'boot-smoke.lock').open('a'))
        self.enterContext(patch.object(checkpoint, 'open', return_value=lock, create=True))
        self.command.side_effect = ['xfs', subprocess.TimeoutExpired('ip', 30)]
        with self.assertRaisesRegex(RuntimeError, 'Checkpoint cleanup incomplete'):
            checkpoint.main()
        report, = (self.root / 'reports').glob('*/result.json')
        result = json.loads(report.read_text())
        self.assertFalse(result['passed'])
        self.assertFalse(result['cleanup_verified'])
        self.assertIn('namespace creation unconfirmed', result['cleanup_errors'][0])
        self.assertEqual(self.command.call_count, 2)
        self.launch.assert_not_called()

    def prepare_runtime(self, runtime, kernel, agent):
        runtime.namespace = self.root / 'netns'
        runtime.cg = self.root / 'cg'

    def test_interrupted_add_without_visible_namespace_remains_uncertain(self):
        runtime = self.runtime()
        self.command.side_effect = KeyboardInterrupt
        with self.assertRaises(KeyboardInterrupt):
            runtime.launch()
        with self.assertRaisesRegex(RuntimeError, 'namespace creation unconfirmed'):
            runtime.cleanup()
        self.command.assert_called_once_with('ip', 'netns', 'add', runtime.name)

    def test_existing_namespace_is_not_removed(self):
        runtime = self.runtime()
        runtime.namespace.symlink_to('absent')
        with self.assertRaisesRegex(RuntimeError, 'already exists'):
            runtime.launch()
        with self.assertRaisesRegex(RuntimeError, 'namespace creation unconfirmed'):
            runtime.cleanup()
        self.command.assert_not_called()
        self.assertTrue(runtime.namespace.is_symlink())

    def test_acknowledged_namespace_removed_once_on_jailer_failure(self):
        runtime = self.runtime()
        self.command.side_effect = lambda *args: (runtime.namespace.touch() if args[2] == 'add'
                                                 else runtime.namespace.unlink())
        with self.assertRaisesRegex(OSError, 'fake jailer refused'):
            runtime.launch()
        runtime.cleanup()
        runtime.cleanup()
        self.assertEqual(self.command.call_args_list, [call('ip', 'netns', action, runtime.name)
                                                      for action in ('add', 'del')])
        self.assertFalse(runtime.namespace.exists())

    def test_unconfirmed_delete_cannot_remove_a_replacement(self):
        runtime = self.runtime()
        self.command.side_effect = [None, subprocess.TimeoutExpired('del', 30)]
        with self.assertRaisesRegex(OSError, 'fake jailer refused'):
            runtime.launch()
        with self.assertRaisesRegex(RuntimeError, 'TimeoutExpired'):
            runtime.cleanup()
        runtime.namespace.touch()
        with self.assertRaisesRegex(RuntimeError, 'namespace deletion unconfirmed'):
            runtime.cleanup()
        self.assertEqual(self.command.call_count, 2)

    def test_successful_delete_with_residue_fails_cleanup(self):
        runtime = self.runtime()
        with self.assertRaisesRegex(OSError, 'fake jailer refused'):
            runtime.launch()
        runtime.namespace.touch()
        with self.assertRaisesRegex(RuntimeError, 'Namespace remains'):
            runtime.cleanup()


if __name__ == '__main__':
    unittest.main()
