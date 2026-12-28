import unittest
import hashlib
import json
import tempfile
from pathlib import Path
from unittest.mock import Mock, patch
from cold_disposal_fault import mount_rows, PrivatePreparationFault, claim_command_digest, verify_root_boundary, wait_root_allocation
from test_checkpoint_ack_fixture import ArgumentTests


class ColdDisposalFixtureTests(unittest.TestCase):
    def test_bind_root_cannot_shift_mount_target(self):
        for sep in ('\u00a0', '\u2028', '\r'):
            raw = f'91 22 8:16 /root{sep}/sub /data rw shared:9 - xfs /dev/vdb rw\n'
            self.assertEqual(mount_rows(raw), [{'id': 91, 'path': '/data', 'shared': True}])
        for bad in ('', '1 2 8:16 /  /data rw - xfs /dev/vdb rw', '1 2 8:16 / /data rw shared:9 - xfs dev'):
            with self.assertRaises(RuntimeError):
                mount_rows(bad)

    def test_private_namespace_can_still_contain_shared_mount(self):
        raw = '91 22 8:16 / /var/lib/agents-cloud rw shared:9 master:2 - xfs /dev/vdb rw\n92 91 8:16 /fault /var/lib/agents-cloud/data.ext4 rw - xfs /dev/vdb rw\n'
        rows = mount_rows(raw)
        self.assertTrue(rows[0]['shared'])
        self.assertFalse(rows[1]['shared'])
        self.assertEqual(rows[1]['path'], '/var/lib/agents-cloud/data.ext4')
        self.assertEqual(rows[0]['id'], 91)
        with self.assertRaises(RuntimeError):
            mount_rows('91 22 invalid')

    def test_claim_digest_uses_protected_go_bytes_not_python_field_order(self):
        raw = b'{"version":1,"operation":"abc"}'
        admitted = {'operation': 'abc', 'version': 1}
        expected = hashlib.sha256(b'agents-cloud/checkpoint-cold-recovery-command/v1\0' + raw).hexdigest()
        self.assertEqual(claim_command_digest(raw, admitted), expected)
        with self.assertRaises(RuntimeError):
            claim_command_digest(raw, dict(admitted, operation='foreign'))
        with self.assertRaises(RuntimeError):
            claim_command_digest(b' ' * 65537, admitted)

    def test_root_boundary_waits_for_a_complete_record(self):
        journal = Path('/fixture')
        with patch('cold_disposal_fault.read_private', side_effect=[
                FileNotFoundError(), json.JSONDecodeError('partial', '', 0), {'version': 1}]), \
                patch('cold_disposal_fault.time.monotonic', return_value=1), \
                patch('cold_disposal_fault.time.sleep') as sleep:
            self.assertEqual(wait_root_allocation(journal, 2), {'version': 1})
            self.assertEqual(sleep.call_count, 2)
        with self.assertRaises(RuntimeError):
            wait_root_allocation(journal, 0)

    def test_root_boundary_requires_the_same_allocation_and_no_data(self):
        operation = 'a' * 32
        digest = 'b' * 64
        artifact = {'bytes': 4096, 'sha256': 'c' * 64}
        command = {'identity': {'operation_id': operation},
                   'abort': {'command': {'resume': {'manifest': {'artifacts': {'root': artifact}}}}}}
        with tempfile.TemporaryDirectory() as work:
            target = Path(work) / operation
            jail = target / 'persistent-disks' / operation / 'jails/firecracker' / operation / 'root'
            jail.mkdir(parents=True)
            journal = target / 'checkpoint-cold-recovery'
            journal.mkdir()
            root = jail / 'root.ext4'
            root.touch()
            info = root.stat()
            record = {'version': 1, 'name': 'root.ext4', 'command_sha256': digest,
                      'artifact': artifact, 'object': {'device': info.st_dev, 'inode': info.st_ino}}
            with patch('cold_disposal_fault.read_private', return_value=record):
                verify_root_boundary(target, command, digest, record)
                with self.assertRaises(RuntimeError):
                    verify_root_boundary(target, command, 'd' * 64, record)
                for marker in ('data.ext4.create.json', 'data.ext4.created.json', 'prepared.json', 'launch.json'):
                    path = journal / marker
                    path.touch()
                    with self.assertRaises(RuntimeError):
                        verify_root_boundary(target, command, digest, record)
                    path.unlink()
                root.rename(jail / 'retained')
                root.touch()
                with self.assertRaises(RuntimeError):
                    verify_root_boundary(target, command, digest, record)

    def test_bind_leaf_is_pinned_then_made_private(self):
        for failure in (None, 'still_shared', 'replacement', 'duplicate', 'foreign_view'):
            with self.subTest(failure=failure):
                fault = object.__new__(PrivatePreparationFault)
                fault.source = Path('/owned/data.ext4')
                fault.original, fault.fault_pin = ('original',), ('fault',)
                fault.progress, fault.mount_id = {}, None
                initial = {'id': 92, 'path': str(fault.source), 'shared': True}
                final = dict(initial, shared=failure == 'still_shared', id=93 if failure == 'replacement' else 92)
                fault.inventory = Mock(side_effect=[[initial, initial] if failure == 'duplicate' else [initial], [final]])
                fault.helper_source_pin = Mock(return_value=('foreign',) if failure == 'foreign_view' else fault.fault_pin)
                fault.ns_command = Mock()
                with patch('cold_disposal_fault.file_pin', return_value=fault.original):
                    if failure:
                        with self.assertRaises(RuntimeError):
                            fault.pin_private_fault_mount()
                    else:
                        fault.pin_private_fault_mount()
                if failure in ('duplicate', 'foreign_view'):
                    fault.ns_command.assert_not_called()
                else:
                    fault.ns_command.assert_called_once_with('mount', '--make-private', fault.source)
                    self.assertEqual(fault.mount_id, 92)
                    self.assertEqual(fault.progress['fault_mount_id'], 92)

    def test_disposal_mode_requires_full_isolated_cold_chain(self):
        runner = ArgumentTests()
        flags = ['--checkpoint-cold-disposal', '--checkpoint-cold-recovery', '--checkpoint-prelaunch-refusal', '--managed-checkpoint', '--runtime-install-policy', '--linux-product-candidate=/unused', '--snapshot-initrd=/unused/initrd']
        with self.assertRaisesRegex(RuntimeError, 'Wrong host or user'):
            runner.invoke(flags)
        for required in ('--checkpoint-cold-recovery', '--checkpoint-prelaunch-refusal', '--managed-checkpoint', '--runtime-install-policy'):
            with self.subTest(required=required), self.assertRaises(SystemExit):
                runner.invoke([v for v in flags if v != required])
        for extra in ('--checkpoint-dead-resume', '--checkpoint-file-io', '--preview-idle', '--file-stream'):
            with self.subTest(extra=extra), self.assertRaises(SystemExit):
                runner.invoke(flags + [extra])

if __name__ == '__main__':
    unittest.main()
