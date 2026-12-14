import json
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock, patch

from service_split_smoke import forwarding_cleanup_with_runtime_proof, require_no_persistent_namespaces


class DiskCleanupTests(unittest.TestCase):
    def test_only_receipt_bound_disk_evidence_can_reach_cleanup(self):
        from test_checkpoint_disk_progress import DiskProgressTests

        for legacy in (True, False):
            with self.subTest(legacy=legacy), tempfile.TemporaryDirectory() as directory:
                root = Path(directory)
                for name in ('smoke', 'persistent'):
                    (root / name).mkdir()
                evidence = DiskProgressTests()
                evidence.base = root
                evidence.fixture(2, legacy=legacy)
                result = dict(evidence.result, delegated_cgroups={})
                fixture = SimpleNamespace(root=root, cgroup_root=root, network_before={'forwarding': '0'})
                options = SimpleNamespace(managed_checkpoint=True, checkpoint_io_reliability=True,
                                          checkpoint_network=False, checkpoint_io_cycles=2)
                sql = Mock(return_value='f')
                context = dict(applied=True, options=options, android_config=None, schema='owned',
                               sql=sql, terminal_cleanup_failures=[])
                command, cleanup = Mock(), Mock()
                with patch('service_split_smoke.require_no_persistent_namespaces'), \
                        patch('managed_smoke.network_state', return_value={'forwarding': '1'}):
                    if legacy:
                        with self.assertRaisesRegex(RuntimeError, 'Receipt-aware disk evidence'):
                            forwarding_cleanup_with_runtime_proof(result, fixture, command, cleanup, context)
                        sql.assert_not_called()
                        cleanup.assert_not_called()
                    else:
                        self.assertTrue(forwarding_cleanup_with_runtime_proof(result, fixture, command, cleanup, context))
                        sql.assert_called_once()
                        cleanup.assert_called_once_with(context)
                command.assert_called_once_with('systemctl', 'stop', 'shapebox-node.service')

    def test_joint_capacity_evidence_required_before_forwarding_cleanup(self):
        from test_checkpoint_network_witness_controller import fixture as witness_fixture

        for cycles in (2, 100):
            raw = witness_fixture(cycles)['report_raw']
            for failure in ('missing', 'changed', 'count', None):
                with self.subTest(cycles=cycles, failure=failure), tempfile.TemporaryDirectory() as directory:
                    root = Path(directory)
                    for name in ('smoke', 'persistent'):
                        (root / name).mkdir()
                    result = json.loads(raw)
                    result.update(passed=True, delegated_cgroups={})
                    product = result['linux_product_candidate']
                    product.update(completed=True, deleted=True, reservations_released=True)
                    network = product['checkpoint_network']
                    if failure == 'missing':
                        del network['joint_capacity']
                    if failure == 'changed':
                        network['disk_workload']['cycles'][-1]['after']['ack'] += 1
                    runtime = SimpleNamespace(root=root, cgroup_root=root, network_before={'forwarding': '0'})
                    requested = 102 - cycles if failure == 'count' else cycles
                    options = SimpleNamespace(managed_checkpoint=True, checkpoint_io_reliability=True,
                                              checkpoint_network=True, checkpoint_io_cycles=None if requested == 100 else 2)
                    sql, command, cleanup = Mock(return_value='f'), Mock(), Mock()
                    context = dict(applied=True, options=options, android_config=None, schema='owned',
                                   sql=sql, terminal_cleanup_failures=[])
                    with patch('service_split_smoke.require_no_persistent_namespaces'), \
                            patch('managed_smoke.network_state', return_value={'forwarding': '1'}):
                        if failure:
                            with self.assertRaises(ValueError):
                                forwarding_cleanup_with_runtime_proof(result, runtime, command, cleanup, context)
                            sql.assert_not_called()
                            cleanup.assert_not_called()
                        else:
                            self.assertTrue(forwarding_cleanup_with_runtime_proof(result, runtime, command, cleanup, context))
                            sql.assert_called_once()
                            cleanup.assert_called_once_with(context)


class NamespaceCleanupTests(unittest.TestCase):
    def test_missing_empty_and_unrelated_namespaces_are_safe(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / 'netns'
            require_no_persistent_namespaces(path)
            path.mkdir()
            require_no_persistent_namespaces(path)
            (path / 'unrelated-app').touch()
            require_no_persistent_namespaces(path)
            self.assertTrue((path / 'unrelated-app').exists())

    def test_owned_namespaces_retain_fixture(self):
        for name in ('ac-persistent-example', 'ac-qualification-example'):
            with self.subTest(name=name), tempfile.TemporaryDirectory() as directory:
                path = Path(directory)
                (path / name).touch()
                with self.assertRaisesRegex(RuntimeError, 'Persistent namespace remains'):
                    require_no_persistent_namespaces(path)
                self.assertTrue((path / name).exists())

    def test_file_and_symlinks_fail_closed(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / 'file').touch()
            (root / 'link').symlink_to(root, target_is_directory=True)
            (root / 'dangling').symlink_to(root / 'absent')
            for name in ('file', 'link', 'dangling'):
                with self.subTest(name=name), self.assertRaises(RuntimeError):
                    require_no_persistent_namespaces(root / name)

    def test_permission_and_disappearance_errors_are_not_absence(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory)
            with patch.object(Path, 'lstat', side_effect=PermissionError('denied')):
                with self.assertRaises(PermissionError):
                    require_no_persistent_namespaces(path)
            with patch('service_split_smoke.os.open', side_effect=FileNotFoundError('raced removal')):
                with self.assertRaises(FileNotFoundError):
                    require_no_persistent_namespaces(path)
            with patch('service_split_smoke.os.scandir', side_effect=PermissionError('denied')):
                with self.assertRaises(PermissionError):
                    require_no_persistent_namespaces(path)


if __name__ == '__main__':
    unittest.main()
