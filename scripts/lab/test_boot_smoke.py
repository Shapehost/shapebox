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
import boot_summary_review as review  # noqa: E402
import network  # noqa: E402


def sha(data):
    return hashlib.sha256(data).hexdigest()


class DiskProbeTests(unittest.TestCase):
    def test_exact_payload_and_clean_diagnostics(self):
        marker = b'agents-cloud-block-ok\n'
        banner = b'debugfs 1.47.0 (5-Feb-2023)\n'
        with patch.object(smoke.subprocess, 'run') as command:
            command.return_value = Namespace(returncode=0, stdout=marker, stderr=banner)
            smoke.verify_disk_probe(Path('data.ext4'))
            self.assertEqual(command.call_args.args[0], ['debugfs', '-R', 'cat /probe', 'data.ext4'])
            for rc, data, diagnostic in (
                    (1, marker, banner), (0, marker.rstrip(), banner), (0, marker * 2, banner),
                    (0, b'', banner + marker), (0, marker, banner + b'read failed\n')):
                with self.subTest(rc=rc, data=data, diagnostic=diagnostic):
                    command.return_value = Namespace(returncode=rc, stdout=data, stderr=diagnostic)
                    with self.assertRaisesRegex(RuntimeError, 'Data disk probe'):
                        smoke.verify_disk_probe(Path('data.ext4'))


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
        (self.base / 'network.py').write_bytes(b'network')
        (self.base / 'lab_identity.py').write_bytes(b'private-identity')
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

    def test_plain_config_matches_offline_review(self):
        self.options.guest_agent = None
        with self.assertRaisesRegex(OSError, 'private-launch-error'):
            smoke.boot(self.options, self.lock)
        summary, _ = self.receipts()
        self.assertEqual(summary['prelaunch_sha256']['config.json'], review.config_pin('plain'))

    def test_prelaunch_images_retained_in_summary_after_launch_failure(self):
        with self.assertRaisesRegex(OSError, 'private-launch-error'):
            smoke.boot(self.options, self.lock)
        summary, private = self.receipts()
        self.assertIn('private-launch-error', private['error'])
        self.assertTrue(summary['cleanup_verified'])
        self.assertFalse(self.work.exists())
        self.assertEqual(self.commands[-1], ('ip', 'netns', 'del', 'm0-test'))
        self.assertEqual(summary['runtime_sha256'], smoke.PINS)
        self.assertEqual(summary['staged_sha256'], {name: sha((self.base / name).read_bytes())
                         for name in ('boot_smoke.py', 'network.py', 'lab_identity.py', 'artifacts.json')})
        self.assertEqual(summary['guest_agent_sha256'], sha(b'agent'))
        self.assertEqual(summary['busybox_sha256'], sha(b'busybox'))
        self.assertEqual(summary['prelaunch_sha256']['config.json'], review.config_pin('vsock'))
        self.assertEqual(summary['prelaunch_sha256']['vmlinux'], sha(b'kernel'))
        for image in ('root.ext4', 'data.ext4'):
            self.assertEqual(summary['prelaunch_sha256'][image], sha(image.encode()))

    def after_namespace(self, change):
        run = smoke.run

        def command(*args):
            run(*args)
            if args[:3] == ('ip', 'netns', 'add'):
                change()

        return patch.object(smoke, 'run', command)

    def refuse_change(self, path):
        with self.after_namespace(lambda: path.write_bytes(b'private-change')), \
                self.assertRaisesRegex(RuntimeError, 'checksum mismatch'):
            smoke.boot(self.options, self.lock)
        self.launch.assert_not_called()
        summary, _ = self.receipts()
        self.assertTrue(summary['cleanup_verified'])
        self.assertFalse(self.work.exists())
        self.assertEqual(self.commands[-1], ('ip', 'netns', 'del', 'm0-test'))

    def test_kernel_changed_while_making_disks(self):
        run = smoke.run

        def command(*args):
            run(*args)
            if args[0] == 'mkfs.ext4' and Path(args[-1]).name == 'data.ext4':
                Path(args[-1]).with_name('vmlinux').write_bytes(b'changed')

        with patch.object(smoke, 'run', command):
            self.refuse_staging_change('vmlinux')

    def test_config_changed_before_first_fingerprint(self):
        digest = smoke.digest

        def replaced(path):
            if Path(path).name == 'root.ext4':
                Path(path).with_name('config.json').write_bytes(b'{}')
            return digest(path)

        with patch.object(smoke, 'digest', replaced):
            self.refuse_staging_change('config.json')

    def refuse_staging_change(self, name):
        with self.assertRaisesRegex(RuntimeError, 'Launch file checksum mismatch: ' + name):
            smoke.boot(self.options, self.lock)
        self.launch.assert_not_called()
        summary, _ = self.receipts()
        self.assertNotIn('prelaunch_sha256', summary)
        self.assertTrue(summary['cleanup_verified'])
        self.assertFalse(self.work.exists())
        self.assertFalse(any(args[0] == 'ip' for args in self.commands))

    def test_runtime_changed_during_setup(self):
        self.refuse_change(self.base / 'jailer-v1.16.0-x86_64')

    def test_staged_helper_changed_during_setup(self):
        self.refuse_change(self.base / 'network.py')

    def test_disk_changed_during_setup(self):
        self.refuse_change(self.work / 'firecracker-v1.16.0-x86_64/m0-test/root/data.ext4')

    def test_cgroup_appearing_during_setup_blocks_launch_and_cleanup(self):
        def create():
            self.cg.mkdir(parents=True)
            (self.cg / 'cgroup.procs').write_bytes(b'')

        with self.after_namespace(create), self.assertRaisesRegex(RuntimeError, 'cleanup incomplete'):
            smoke.boot(self.options, self.lock)
        self.launch.assert_not_called()
        summary, private = self.receipts()
        self.assertFalse(summary['cleanup_verified'])
        self.assertIn('unconfirmed cgroup', private['cleanup_errors'][0])
        self.assertTrue(self.cg.exists())
        self.assertTrue(self.work.exists())
        self.assertEqual(self.commands[-1], ('ip', 'netns', 'add', 'm0-test'))

    def test_networkless_unacknowledged_namespace_is_not_removed(self):
        # The networkless path has no RestrictedNetwork object. Its final
        # namespace inspection must still catch an unacknowledged creation.
        namespace = smoke.NETNS / 'm0-test'
        original = smoke.run

        def run(*args):
            original(*args)
            if args[:3] == ('ip', 'netns', 'add'):
                namespace.parent.mkdir()
                namespace.touch()
                raise smoke.subprocess.TimeoutExpired(args, 30)

        with patch.object(smoke, 'run', run), self.assertRaisesRegex(RuntimeError, 'cleanup incomplete'):
            smoke.boot(self.options, self.lock)
        summary, private = self.receipts()
        self.assertFalse(summary['cleanup_verified'])
        self.assertFalse(private['cleanup_verified'])
        self.assertTrue(namespace.exists())
        self.assertNotIn(('ip', 'netns', 'del', 'm0-test'), self.commands)
        self.launch.assert_not_called()

    def restricted_boot(self, timeout=None):
        # Exercise the actual setup and cleanup with an in-memory host inventory.
        self.options.network = True
        (self.base / 'network.py').write_bytes(b'network')
        net = network.RestrictedNetwork('m0-test', self.lock)
        net.namespace_path = str(smoke.NETNS / net.namespace)
        net.uplink = 'test0'
        created = {('ip', 'netns', 'add'): 'namespace', ('nft', '-f', '-'): 'table',
                   ('ip', 'link', 'add'): 'link'}
        removed = {('ip', 'netns', 'del'): 'namespace', ('nft', 'delete', 'table'): 'table',
                   ('ip', 'link', 'del'): 'link'}
        objects = set()

        def command(*args, data=None):
            prefix = args[:3]
            if prefix in created:
                resource = created[prefix]
                objects.add(resource)
                if resource == timeout:
                    raise smoke.subprocess.TimeoutExpired(args, 30)
            elif prefix in removed:
                objects.remove(removed[prefix])

        with patch.object(smoke, 'RestrictedNetwork', return_value=net), \
                patch.object(net, '_preflight'), patch.object(network, 'command', command):
            if timeout:
                with self.assertRaisesRegex(RuntimeError, 'cleanup incomplete'):
                    smoke.boot(self.options, self.lock)
                self.launch.assert_not_called()
            else:
                with self.assertRaisesRegex(OSError, 'private-launch-error'):
                    smoke.boot(self.options, self.lock)
                self.launch.assert_called_once()
        summary, private = self.receipts()
        self.assertEqual(private['cleanup_verified'], summary['cleanup_verified'])
        self.assertFalse(self.work.exists())
        if timeout:
            retained = {'namespace': {'namespace'}, 'table': {'table'}, 'link': {'namespace', 'table', 'link'}}
            self.assertEqual(objects, retained[timeout])
            self.assertFalse(summary['cleanup_verified'])
            self.assertIn('restricted network', private['cleanup_errors'][0])
        else:
            self.assertEqual(summary['prelaunch_sha256']['config.json'], review.config_pin('network'))
            self.assertEqual(objects, set())
            self.assertTrue(summary['cleanup_verified'])

    def test_unconfirmed_creation_alone_blocks_verified_receipt(self):
        # The receipt must check ownership even if cleanup returns normally.
        self.options.network = True
        net = Namespace(namespace_path=str(smoke.NETNS / 'absent'), guest_ip='10.250.0.2',
                        prefix=30, gateway='10.250.0.1', tap_name='tap0', creation_uncertain=True,
                        created_namespace=False, created_link=False, created_table=False,
                        cleanup=lambda: None)

        def setup():
            raise TimeoutError('private-timeout')

        net.setup = setup
        with patch.object(smoke, 'RestrictedNetwork', return_value=net), \
                self.assertRaisesRegex(RuntimeError, 'cleanup incomplete'):
            smoke.boot(self.options, self.lock)
        summary, private = self.receipts()
        self.assertFalse(summary['cleanup_verified'])
        self.assertFalse(private['cleanup_verified'])
        self.launch.assert_not_called()

    def test_namespace_created_before_timeout(self):
        self.restricted_boot('namespace')

    def test_host_table_created_before_timeout(self):
        self.restricted_boot('table')

    def test_host_link_created_before_timeout(self):
        self.restricted_boot('link')

    def test_acknowledged_restricted_network_cleanup(self):
        self.restricted_boot()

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

    def test_empty_cgroup_that_cannot_be_removed_retains_namespace_and_work(self):
        def exited_launch(*args, **kwargs):
            self.cg.mkdir(parents=True)
            # Fake cgroup files prevent ordinary rmdir, as a busy leaf would.
            (self.cg / 'cgroup.procs').write_bytes(b'')
            return Namespace(poll=lambda: 1)

        self.launch.side_effect = exited_launch
        with self.assertRaisesRegex(RuntimeError, 'cleanup incomplete'):
            smoke.boot(self.options, self.lock)
        summary, private = self.receipts()
        self.assertFalse(summary['cleanup_verified'])
        self.assertIn('cgroup removal', private['cleanup_errors'][0])
        self.assertTrue(self.work.exists())
        self.assertEqual(self.commands[-1], ('ip', 'netns', 'add', 'm0-test'))

    def test_confirmed_cgroup_removal_precedes_namespace_and_file_cleanup(self):
        def exited_launch(*args, **kwargs):
            self.cg.mkdir(parents=True)
            (self.cg / 'cgroup.procs').write_bytes(b'')
            return Namespace(poll=lambda: 1)

        self.launch.side_effect = exited_launch
        rmdir = Path.rmdir

        def remove(path):
            self.assertEqual(path, self.cg)
            self.assertTrue(self.work.exists())
            self.assertEqual(self.commands[-1], ('ip', 'netns', 'add', 'm0-test'))
            (path / 'cgroup.procs').unlink()
            rmdir(path)

        with patch.object(Path, 'rmdir', remove), self.assertRaisesRegex(RuntimeError, 'before readiness'):
            smoke.boot(self.options, self.lock)
        summary, _ = self.receipts()
        self.assertTrue(summary['cleanup_verified'])
        self.assertFalse(self.work.exists())
        self.assertFalse(self.cg.exists())
        self.assertEqual(self.commands[-1], ('ip', 'netns', 'del', 'm0-test'))

    def test_empty_cgroup_without_launch_handle_is_not_adopted(self):
        def failed_launch(*args, **kwargs):
            self.cg.mkdir(parents=True)
            (self.cg / 'cgroup.procs').write_bytes(b'')
            raise OSError('private-launch-error')

        self.launch.side_effect = failed_launch
        with self.assertRaisesRegex(RuntimeError, 'cleanup incomplete'):
            smoke.boot(self.options, self.lock)
        summary, private = self.receipts()
        self.assertFalse(summary['cleanup_verified'])
        self.assertIn('unconfirmed cgroup', private['cleanup_errors'][0])
        self.assertTrue(self.work.exists())
        self.assertTrue(self.cg.exists())
        self.assertEqual(self.commands[-1], ('ip', 'netns', 'add', 'm0-test'))

    def test_reappearing_cgroup_retains_restricted_network(self):
        self.options.network = True
        net = network.RestrictedNetwork('m0-test', self.lock)
        net.namespace_path = str(smoke.NETNS / net.namespace)
        net.uplink = 'test0'

        def exited_launch(*args, **kwargs):
            self.cg.mkdir(parents=True)
            (self.cg / 'cgroup.procs').write_bytes(b'')
            return Namespace(poll=lambda: 1)

        self.launch.side_effect = exited_launch
        rmdir = Path.rmdir

        def replace(path):
            (path / 'cgroup.procs').unlink()
            rmdir(path)
            path.mkdir()

        with patch.object(smoke, 'RestrictedNetwork', return_value=net), \
                patch.object(net, '_preflight'), patch.object(network, 'command'), \
                patch.object(Path, 'rmdir', replace), self.assertRaisesRegex(RuntimeError, 'cleanup incomplete'):
            smoke.boot(self.options, self.lock)
        summary, private = self.receipts()
        self.assertFalse(summary['cleanup_verified'])
        self.assertIn('cgroup still present', private['cleanup_errors'][0])
        self.assertTrue(net.created_namespace and net.created_link and net.created_table)
        self.assertTrue(self.work.exists())
        self.assertTrue(self.cg.exists())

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
