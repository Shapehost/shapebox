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
            with patch.object(fault_module, 'wait_pidfd', return_value=False), patch.object(Path, 'read_text', return_value='123 (helper) T 0'), patch.object(fault_module, 'file_pin', return_value='exact-file'), patch.object(fault_module, 'call', return_value='control-group') as call:
                fault.close()
            self.assertEqual(resumed, [True])
            fault.helper.verify.assert_called_once()
            self.assertFalse(fault.directory.exists())
            self.assertTrue(fault.progress['fault_override_removed'])
            self.assertEqual(call.call_count, 2)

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


if __name__ == '__main__':
    unittest.main()
