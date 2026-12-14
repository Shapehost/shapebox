"""Check publication callback bindings without opening a process or changing services."""
from pathlib import Path
import re
import unittest
from unittest.mock import patch

import node_memory_pressure as pressure
import publication_cancel_fixture as cancel
import publication_crash_fixture as crash
import publication_import_abort_fixture as abort
import publication_memory_cancel_fixture as memory_cancel
import publication_memory_fixture as memory


class ServicePaths(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        repo = Path(__file__).resolve().parents[2]
        installer = repo / 'internal/serviceinstall'
        plan = (installer / 'plan.go').read_text()
        names = dict(re.findall(r'^const (\w+) = "([^"]+)"$', plan, re.M))
        cls.unit = names['nodeUnitName']
        cls.helper = names['helperUnitName']
        cls.config = Path(names['configRoot'])
        cls.digest = 'b' * 64
        cls.exe = Path(names['releaseRoot']) / 'releases' / cls.digest / 'node-agent'
        cls.smoke = (repo / 'scripts/lab/service_split_smoke.py').read_text()

    def test_every_callback_binds_installed_release(self):
        for module, runtime, extra in (
                (crash, 'Runtime', dict(observer_binary='/observer')),
                (cancel, 'Runtime', dict(observer_binary='/observer', wait=None)),
                (abort, 'Runtime', dict(wait=None, state=None)),
                (memory, 'PublicationRuntime', dict(observer_binary='/observer', progress={})),
                (memory_cancel, 'Runtime', dict(observer_binary='/observer', wait=None))):
            args = dict(work='/work', workspace='/workspace', gateway_pid=35, request=None, sql=None, **extra)
            with self.subTest(module=module.__name__), patch.object(module, runtime) as constructor:
                module.make_callback(expected_node_sha256=self.digest, **args)
                self.assertEqual(constructor.call_args.args[2], self.exe)
                for bad in (self.digest.upper(), self.digest + '/other', None):
                    with self.assertRaises(RuntimeError):
                        module.make_callback(expected_node_sha256=bad, **args)
                constructor.assert_called_once()

    def test_config_and_state_use_different_roots(self):
        runtime = crash.Runtime('/work', '/workspace', self.exe, 35, '/observer')
        self.assertIn(str(self.config / 'node.json'), self.smoke)
        self.assertIn(str(self.exe.parents[1]), self.smoke)
        self.assertIn(str(crash.STATE), self.smoke)
        with patch.object(Path, 'read_bytes', autospec=True, return_value=b'fixture') as read:
            runtime.configs()
            self.assertEqual([call.args[0] for call in read.call_args_list], [
                Path('/work/server.json'), self.config / 'node.json', Path('/etc/systemd/system') / self.unit,
                Path('/work/publication-backend.json'), crash.STATE / 'publication-backend.json'])
        with patch.object(Path, 'read_text', autospec=True, return_value='{}') as read:
            runtime.journal({'id': 'a' * 32})
            read.assert_called_once_with(crash.STATE / 'publications' / ('a' * 32 + '.json'))

    def test_unit_ownership_and_process_identity(self):
        runtime = crash.Runtime('/work', '/workspace', self.exe, 35, '/observer')
        self.assertIn(self.unit, self.smoke)
        self.assertIn(self.helper, self.smoke)
        self.assertEqual(pressure.UNIT, self.unit)
        self.assertEqual(pressure.LEAF, '/sys/fs/cgroup/system.slice/' + self.unit)
        state = (f'MainPID=42\nFragmentPath=/etc/systemd/system/{self.unit}\nDropInPaths=\n'
                 'ActiveState=active\nSubState=running\nRestart=on-failure\nRestartUSec=10s\nNRestarts=2')
        proc = '42 (fixture) ' + ' '.join(['0'] * 19 + ['100'])
        fields = {'Uid': '61002 61002 61002 61002', 'CapEff': '0'}
        with patch.object(crash.subprocess, 'check_output', return_value=state) as show, \
                patch.object(Path, 'resolve', return_value=self.exe) as resolve, \
                patch.object(Path, 'read_text', return_value=proc), patch.object(runtime, 'proc_status', return_value=fields):
            self.assertEqual(runtime.node(), dict(pid=42, start_time='100', restarts=2))
            self.assertEqual(show.call_args.args[0][:3], ['systemctl', 'show', self.unit])
            for bad in (state.replace(self.unit, 'other.service'), state.replace('DropInPaths=', 'DropInPaths=/extra')):
                show.return_value = bad
                with self.assertRaisesRegex(RuntimeError, 'unit ownership'):
                    runtime.node()
            show.return_value = state
            resolve.return_value = self.exe.parent / 'other'
            with self.assertRaisesRegex(RuntimeError, 'executable ownership'):
                runtime.node()
            show.return_value = '36'
            self.assertEqual(runtime.peers(), (36, '100', 35, '100'))
            self.assertEqual(show.call_args.args[0][:3], ['systemctl', 'show', self.helper])


if __name__ == '__main__':
    unittest.main()
