"""Failure cleanup preserves exact helper and override ownership boundaries."""
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock, patch

import cold_contained_fault as fault_module


class ContainedFaultCleanupTests(unittest.TestCase):
    def fixture(self, root):
        fault = fault_module.ContainedOwnerFault.__new__(fault_module.ContainedOwnerFault)
        fault.debugger = fault.debug_log = fault.runtime_fd = None
        fault.progress, fault.unit_pins = {}, {}
        fault.original_subgroup = ''
        fault.directory = Path(root) / 'override'
        fault.directory.mkdir()
        fault.dropin = fault.directory / 'owned.conf'
        fault.dropin.write_text('[Service]\nKillMode=process\n')
        fault.helper = SimpleNamespace(fd=11, pid=123, stopped=False, verify=Mock(), close=Mock())
        fault.node = SimpleNamespace(fd=12, stopped=False, close=Mock())
        def directory_pin():
            st = fault.directory.stat()
            return st.st_dev, st.st_ino
        fault.pin_directory = directory_pin
        fault.directory_pin = directory_pin()
        fault.dropin_pin = 'exact-file'
        return fault

    def test_debugger_stop_before_freeze_failure_is_resumed(self):
        with tempfile.TemporaryDirectory() as root:
            fault = self.fixture(root)
            resumed = []
            fault.helper.close.side_effect = lambda: resumed.append(fault.helper.stopped)
            with patch.object(fault_module, 'wait_pidfd', return_value=False), patch.object(Path, 'read_text', return_value='123 (helper) T 0'), patch.object(fault_module, 'file_pin', return_value='exact-file'), patch.object(fault_module, 'call', side_effect=lambda *args: 'control-group' if '--property=KillMode' in args else '') as call:
                fault.close()
            self.assertEqual(resumed, [True])
            fault.helper.verify.assert_called_once()
            self.assertFalse(fault.directory.exists())
            self.assertTrue(fault.progress['fault_override_removed'])
            self.assertEqual(call.call_count, 3)
            self.assertTrue(fault.progress['original_subgroup_restored'])

    def test_substituted_directory_retained_even_with_same_file(self):
        with tempfile.TemporaryDirectory() as root:
            fault = self.fixture(root)
            old = Path(root) / 'original'
            fault.directory.rename(old)
            fault.directory.mkdir()
            (old / 'owned.conf').rename(fault.dropin)
            with patch.object(fault_module, 'wait_pidfd', return_value=True), patch.object(fault_module, 'file_pin', return_value='exact-file'), patch.object(fault_module, 'call') as call:
                with self.assertRaisesRegex(RuntimeError, 'directory changed'):
                    fault.close()
            self.assertTrue(fault.dropin.is_file())
            self.assertTrue(old.is_dir())
            call.assert_not_called()
            self.assertNotIn('fault_override_removed', fault.progress)

    def test_still_traced_helper_is_not_signaled_or_override_removed(self):
        with tempfile.TemporaryDirectory() as root:
            fault = self.fixture(root)
            with patch.object(fault_module, 'wait_pidfd', return_value=False), patch.object(Path, 'read_text', return_value='123 (helper) t 0'), patch.object(fault_module, 'call') as call:
                with self.assertRaisesRegex(RuntimeError, 'remains traced'):
                    fault.close()
            fault.helper.close.assert_not_called()
            self.assertTrue(fault.dropin.is_file())
            call.assert_not_called()

    def test_before_worker_requires_original_live_leaf_and_dead_helper(self):
        for kind in ('valid', 'helper-live', 'wrong-supervisor', 'leaf-replaced', 'runtime-dead', 'runtime-reused'):
            with self.subTest(kind=kind), tempfile.TemporaryDirectory() as root:
                fault = self.fixture(root)
                fault.runtime_fd = 13
                fault.cgroup = Path(root) / 'leaf'
                fault.cgroup.mkdir()
                st = fault.cgroup.stat()
                fault.prepared = {'cgroup': {'device': st.st_dev, 'inode': st.st_ino}}
                original = {'pid': 456, 'start_ticks': 789}
                fault.launched = {'process': original}
                if kind == 'leaf-replaced':
                    fault.prepared['cgroup']['inode'] += 1
                def exited(fd, timeout):
                    return kind != 'helper-live' if fd == fault.helper.fd else kind == 'runtime-dead'
                observed = dict(original)
                if kind == 'runtime-reused':
                    observed['start_ticks'] += 1
                subgroup = '0::/system.slice/agents-cloud-helper.service/' + ('other' if kind == 'wrong-supervisor' else 'supervisor')
                with patch.object(fault_module, 'wait_pidfd', side_effect=exited), patch.object(Path, 'read_text', return_value=subgroup), patch.object(fault_module, 'process_pair', return_value=observed):
                    if kind == 'valid':
                        fault.verify_replacement_before_worker(999)
                        self.assertTrue(fault.progress['original_live_leaf_preserved_before_worker'])
                    else:
                        with self.assertRaises(RuntimeError):
                            fault.verify_replacement_before_worker(999)
                        self.assertNotIn('original_live_leaf_preserved_before_worker', fault.progress)

    def test_rejected_replacement_never_resumes_or_starts_worker(self):
        with tempfile.TemporaryDirectory() as root:
            fault = self.fixture(root)
            fault.node.resume = Mock()
            fault.wait_worker = Mock()
            fault.verify_replacement_before_worker = Mock(side_effect=RuntimeError('replacement refused'))
            with patch('cold_launch_fault.call', return_value='999') as call, patch('cold_launch_fault.wait_pidfd', return_value=False):
                with self.assertRaisesRegex(RuntimeError, 'replacement refused'):
                    fault.resume_worker()
            fault.node.resume.assert_not_called()
            fault.wait_worker.assert_not_called()
            self.assertFalse(any('start' in invocation.args for invocation in call.call_args_list))


if __name__ == '__main__':
    unittest.main()
