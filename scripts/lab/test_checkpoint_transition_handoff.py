import unittest
import tempfile
from pathlib import Path
from unittest.mock import patch
from checkpoint_transition_handoff import Handoff
from checkpoint_transition_handoff import suppressed


class UnitPolicyTests(unittest.TestCase):
    def test_suppression_changes_exactly_one_restart_directive(self):
        original=b'[Service]\nRestart=on-failure\nExecStart=/owned/binary\n'
        self.assertEqual(suppressed(original),b'[Service]\nRestart=no\nExecStart=/owned/binary\n')
        for raw in (b'Restart=always\n',original+original,b'[Service]\nRestart=no\n'):
            with self.assertRaises(RuntimeError):suppressed(raw)

class WriteModeTests(unittest.TestCase):
    def test_umask_never_narrows_the_staged_mode(self):
        import os
        from checkpoint_transition_handoff import write_new
        with tempfile.TemporaryDirectory() as root:
            old = os.umask(0o077)
            try:
                for name, mode in (('node-agent', 0o555), ('unit', 0o644), ('config', 0o600)):
                    path = Path(root) / name
                    write_new(path, b'x', mode)
                    self.assertEqual(path.stat().st_mode & 0o777, mode, name)
            finally:
                os.umask(old)


class FrozenInventoryTests(unittest.TestCase):
    def fixture(self, root, kind='domain', pids=''):
        base=Path(root)
        (base/'cgroup.type').write_text(kind)
        (base/'cgroup.procs').write_text(pids)
        obj=Handoff.__new__(Handoff)
        obj.r={'freeze':{'identity':{'pid':123}}}
        obj.check_frozen=lambda:base
        obj.events=lambda path:{'frozen':'1'}
        return obj

    def test_walk_error_is_not_absence(self):
        with tempfile.TemporaryDirectory() as root:
            obj=self.fixture(root)
            def failed_walk(*args, **kwargs):
                kwargs['onerror'](PermissionError('synthetic unreadable descendant'))
                return iter(())
            with patch('checkpoint_transition_handoff.os.walk',failed_walk):
                with self.assertRaises(PermissionError):obj.no_kvm()

    def test_main_pid_must_be_in_frozen_inventory(self):
        with tempfile.TemporaryDirectory() as root:
            obj=self.fixture(root,pids='456')
            with self.assertRaisesRegex(RuntimeError,'Main helper is outside'):
                obj.no_kvm()

    def test_threaded_domain_is_refused(self):
        with tempfile.TemporaryDirectory() as root:
            obj=self.fixture(root,kind='domain threaded',pids='123')
            with self.assertRaisesRegex(RuntimeError,'Threaded cgroup'):
                obj.no_kvm()

if __name__=='__main__':unittest.main()
