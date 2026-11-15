from pathlib import Path
import unittest
from unittest.mock import patch, Mock

from cold_launch_fault import process_pair, LaunchedOwnerFault
from test_checkpoint_ack_fixture import ArgumentTests


class ColdLaunchFaultTests(unittest.TestCase):
    def test_process_pair_handles_spaces_and_parentheses_in_comm(self):
        fields = ['S'] + ['0'] * 18 + ['123456'] + ['0'] * 4
        with patch.object(Path, 'read_text', return_value='8123 (jailer (owned)) ' + ' '.join(fields)):
            self.assertEqual(process_pair(8123), {'pid':8123, 'start_ticks':123456})

    def test_dead_dependency_worker_is_replaced_without_signaling_old_pid(self):
        fault = object.__new__(LaunchedOwnerFault)
        old = {'pid':11,'start_ticks':1,'executable':'/owned/node','executable_device':2,'executable_inode':3}
        replacement = dict(old,pid=99,start_ticks=5)
        fault.node = Mock(fd=8,identity=old,stopped=True)
        fault.helper = Mock(pid=21)
        fault.unit_pins, fault.progress = {}, {}
        with patch('cold_launch_fault.wait_pidfd',return_value=True), patch('cold_launch_fault.call',side_effect=['42','', '99']), patch('cold_launch_fault.process_identity',return_value=replacement), patch.object(Path,'read_text',return_value='Uid:\t61002 61002 61002 61002\n'):
            fault.resume_worker()
        fault.node.resume.assert_not_called()
        self.assertFalse(fault.node.stopped)
        self.assertTrue(fault.progress['node_replaced'])
        self.assertEqual(fault.progress['node_after'],replacement)

    def test_launch_recovery_requires_isolated_mode_and_excludes_disposal(self):
        runner = ArgumentTests()
        flags = ['--checkpoint-cold-launch-recovery', '--checkpoint-cold-recovery', '--checkpoint-prelaunch-refusal', '--managed-checkpoint', '--runtime-install-policy', '--linux-product-candidate=/unused', '--snapshot-initrd=/unused/initrd']
        with self.assertRaisesRegex(RuntimeError, 'Wrong host or user'):
            runner.invoke(flags)
        for omitted in ('--checkpoint-cold-recovery', '--checkpoint-prelaunch-refusal', '--managed-checkpoint', '--runtime-install-policy', '--snapshot-initrd=/unused/initrd'):
            with self.subTest(omitted=omitted), self.assertRaises(SystemExit):
                runner.invoke([x for x in flags if x != omitted])
        with self.assertRaises(SystemExit):
            runner.invoke(flags + ['--checkpoint-cold-disposal'])


if __name__ == '__main__':
    unittest.main()
