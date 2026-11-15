from pathlib import Path
import unittest
from unittest.mock import patch, Mock

from cold_launch_fault import process_pair, LaunchedOwnerFault, worker_pid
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
        with patch('cold_launch_fault.wait_pidfd',return_value=True), patch('cold_launch_fault.call',side_effect=['42','']), patch('cold_launch_fault.worker_pid',return_value=99), patch('cold_launch_fault.process_identity',return_value=replacement), patch.object(Path,'read_text',return_value='Uid:\t61002 61002 61002 61002\n'):
            fault.resume_worker()
        fault.node.resume.assert_not_called()
        self.assertFalse(fault.node.stopped)
        self.assertTrue(fault.progress['node_replaced'])
        self.assertEqual(fault.progress['node_after'],replacement)

    def test_worker_wait_accepts_delayed_exec_only_after_exact_identity(self):
        fault = object.__new__(LaunchedOwnerFault)
        expected = {'pid':11,'start_ticks':1,'executable':'/owned/node','executable_device':2,'executable_inode':3}
        current = dict(expected, pid=99, start_ticks=5)
        transient = dict(current, executable='/transient', executable_inode=8)
        fault.node, fault.unit_pins, fault.progress = Mock(identity=expected), {}, {}
        with patch('cold_launch_fault.worker_pid', return_value=99), patch('cold_launch_fault.process_identity', side_effect=[transient,transient,current,current]), patch.object(Path,'read_text',return_value='Uid: 61002 61002 61002 61002\n'), patch('cold_launch_fault.time.sleep'):
            fault.wait_worker()
        self.assertEqual(fault.progress['node_after'], current)
        self.assertEqual([x['matched'] for x in fault.progress['node_restart_observations']], [False,True])

    def test_worker_wait_never_accepts_wrong_uid_and_keeps_bounded_diagnostics(self):
        fault = object.__new__(LaunchedOwnerFault)
        current = {'pid':99,'start_ticks':5,'executable':'/owned/node','executable_device':2,'executable_inode':3}
        fault.node, fault.unit_pins, fault.progress = Mock(identity=current), {}, {}
        with patch('cold_launch_fault.worker_pid', return_value=99), patch('cold_launch_fault.process_identity', return_value=current), patch.object(Path,'read_text',return_value='Uid: 0 0 0 0\n'), patch('cold_launch_fault.time.monotonic',side_effect=range(50)), patch('cold_launch_fault.time.sleep'):
            with self.assertRaisesRegex(RuntimeError, 'within bound'):
                fault.wait_worker(seconds=44)
        self.assertNotIn('node_after', fault.progress)
        self.assertEqual(len(fault.progress['node_restart_observations']), 16)
        self.assertTrue(all(not x['matched'] for x in fault.progress['node_restart_observations']))

    def test_systemctl_read_uses_only_remaining_deadline(self):
        with patch('cold_launch_fault.time.monotonic',return_value=42), patch('cold_launch_fault.subprocess.run',return_value=Mock(stdout='99\n')) as run:
            self.assertEqual(worker_pid(45),99)
        self.assertEqual(run.call_args.kwargs['timeout'],3)

    def test_worker_match_after_deadline_is_not_credited(self):
        fault = object.__new__(LaunchedOwnerFault)
        current = {'pid':99,'start_ticks':5,'executable':'/owned/node','executable_device':2,'executable_inode':3}
        fault.node, fault.unit_pins, fault.progress = Mock(identity=current), {}, {}
        with patch('cold_launch_fault.worker_pid',return_value=99), patch('cold_launch_fault.process_identity',return_value=current), patch.object(Path,'read_text',return_value='Uid: 61002 61002 61002 61002\n'), patch('cold_launch_fault.time.monotonic',side_effect=[0,1,46,47]), patch('cold_launch_fault.time.sleep'):
            with self.assertRaisesRegex(RuntimeError, 'within bound'):
                fault.wait_worker()
        self.assertNotIn('node_after', fault.progress)
        self.assertFalse(fault.progress['node_restart_observations'][0]['within_deadline'])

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
