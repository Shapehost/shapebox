"""Offline restricted-network ownership and cleanup checks. All commands are mocked."""
from pathlib import Path
import subprocess
import sys
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parent))
import network  # noqa: E402


class NetworkCleanupTests(unittest.TestCase):
    def setUp(self):
        self.net = network.RestrictedNetwork('m0-test', None)
        self.net.uplink = 'uplink0'
        preflight = patch.object(network.RestrictedNetwork, '_preflight')
        self.preflight = preflight.start()
        self.addCleanup(preflight.stop)
        commands = patch.object(network, 'command')
        self.command = commands.start()
        self.addCleanup(commands.stop)

    def test_unacknowledged_creation_stays_unowned(self):
        net = self.net
        creates = {
            'namespace': ('ip', 'netns', 'add', net.namespace),
            'table': ('nft', '-f', '-'),
            'link': ('ip', 'link', 'add', net.outer_veth, 'type', 'veth', 'peer', 'name', net.inner_veth),
        }
        for kind, target in creates.items():
            for failure in (subprocess.TimeoutExpired(target, 15), RuntimeError('name already exists')):
                with self.subTest(kind=kind, failure=type(failure).__name__):
                    n = network.RestrictedNetwork('m0-test', None)
                    n.uplink = net.uplink

                    def run(*args, data=None):
                        if args == target:
                            raise failure

                    self.command.reset_mock()
                    self.command.side_effect = run
                    self.preflight.reset_mock()
                    with self.assertRaisesRegex(RuntimeError, kind + ' creation unconfirmed'):
                        n.setup()
                    self.assertTrue(n.creation_uncertain)
                    self.assertFalse(getattr(n, 'created_' + kind))
                    with self.assertRaisesRegex(RuntimeError, kind + ' creation unconfirmed'):
                        n.cleanup()
                    with self.assertRaisesRegex(RuntimeError, 'cannot be set up twice'):
                        n.setup()
                    self.preflight.assert_called_once()
                    # A lost link acknowledgement retains both layers of protection.
                    # Only an acknowledged namespace can be removed after table failure.
                    commands = [c.args for c in self.command.call_args_list]
                    after = commands[commands.index(target) + 1:]
                    self.assertEqual(after, [('ip', 'netns', 'del', net.namespace)] if kind == 'table' else [])
                    self.assertEqual(n.created_table, kind == 'link')
                    self.assertEqual(n.created_namespace, kind == 'link')

    def test_failure_after_acknowledged_link_disconnects_first(self):
        net = self.net

        def run(*args, data=None):
            if args[:3] == ('ip', 'link', 'set'):
                raise RuntimeError('failed to move peer')

        self.command.side_effect = run
        with self.assertRaisesRegex(RuntimeError, 'failed to move peer'):
            net.setup()
        self.assertFalse(net.creation_uncertain)
        self.assertFalse(net.created_link or net.created_namespace or net.created_table)
        self.assertEqual([c.args for c in self.command.call_args_list[-3:]], [
            ('ip', 'link', 'del', net.outer_veth),
            ('ip', 'netns', 'del', net.namespace),
            ('nft', 'delete', 'table', 'inet', net.table),
        ])
        self.command.reset_mock()
        net.cleanup()
        self.command.assert_not_called()


if __name__ == '__main__':
    unittest.main()
