"""Offline checks for fresh-only lab installs and cleanup ownership."""
import ast
import json
import stat
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock, patch

import service_split_smoke as smoke


class InstallationTests(unittest.TestCase):
    def test_existing_paths_and_dangling_links_in_either_layout_refused(self):
        for product in ('shapebox', 'agents-cloud'):
            for path in (f'/etc/{product}-services', f'/opt/{product}-services',
                         f'/var/lib/{product}-node', f'/run/{product}-helper',
                         f'/etc/systemd/system/{product}-node.service',
                         f'/etc/systemd/system/{product}-helper.service.d',
                         f'/sys/fs/cgroup/system.slice/{product}-helper.service'):
                def lstat(candidate):
                    if str(candidate) == path:
                        return SimpleNamespace(st_mode=stat.S_IFLNK)
                    raise FileNotFoundError
                with self.subTest(path=path), patch.object(Path, 'lstat', lstat), \
                     patch.object(smoke.subprocess, 'run') as command:
                    with self.assertRaisesRegex(RuntimeError, 'Installation path'):
                        smoke.require_empty_installation([])
                    command.assert_not_called()

    def test_existing_units_or_dedicated_identities_are_never_adopted(self):
        def show(args, **kwargs):
            self.assertEqual(args[:2], ['systemctl', 'show'])
            return SimpleNamespace(returncode=0, stdout=b'loaded' if args[2] == loaded else b'not-found')
        with patch.object(Path, 'lstat', side_effect=FileNotFoundError), \
             patch.object(smoke.subprocess, 'run', side_effect=show):
            for product in ('shapebox', 'agents-cloud'):
                for role in ('node', 'helper', 'network'):
                    loaded = f'{product}-{role}.service'
                    with self.subTest(unit=loaded), self.assertRaisesRegex(RuntimeError, 'Existing service'):
                        smoke.require_empty_installation([])
            loaded = None
            def lookup(name):
                if name == present:
                    return object()
                raise KeyError
            with patch('pwd.getpwuid', side_effect=lookup), patch('pwd.getpwnam', side_effect=lookup), \
                 patch('grp.getgrgid', side_effect=KeyError), patch('grp.getgrnam', side_effect=KeyError):
                for present in ('shapebox', 'agents-cloud', 61002):
                    with self.subTest(account=present), self.assertRaisesRegex(RuntimeError, 'account'):
                        smoke.require_empty_installation([])
                present = None
                smoke.require_empty_installation([])

    def test_replaced_roots_units_and_other_install_intents_do_not_authorize_cleanup(self):
        root = smoke.DATA / 'service-install'
        node, helper = Path('/node'), Path('/helper')
        plan = dict(plan_sha256='a'*64, node_unit='node unit', helper_unit='helper unit')
        files = {node: plan['node_unit'], helper: plan['helper_unit'],
                 root/'intent.json': json.dumps(dict(version=1, plan_sha256=plan['plan_sha256'], uid=61002, gid=61002))}
        def lstat(path):
            if path == root:
                return SimpleNamespace(st_mode=stat.S_IFDIR | 0o700, st_uid=0, st_gid=0, st_dev=42, st_ino=inode)
            return SimpleNamespace(st_mode=stat.S_IFREG | 0o600, st_uid=0)
        def identity():
            return smoke.installed_identity(plan, [root], node, helper)
        with patch.object(Path, 'lstat', lstat), patch.object(Path, 'read_text', lambda path: files[path]):
            inode = 1
            original = identity()
            inode = 2
            self.assertNotEqual(original, identity())
            inode = 1
            for path in files:
                with self.subTest(path=path), patch.dict(files, {path: '{}'}), self.assertRaises(RuntimeError):
                    identity()

    def test_database_target_cannot_be_overridden_by_environment_or_query(self):
        for suffix in ('?hostaddr=192.0.2.1', '?service=other', '?sslmode=disable&dbname=live', '', '?sslmode=disable'):
            env = {smoke.TEST_DATABASE_ENV:'postgres://user:password@localhost'+smoke.TEST_DATABASE_PATH+suffix,
                   'PGHOSTADDR':'192.0.2.1', 'PGSERVICE':'other', 'PGOPTIONS':'foreign'}
            with self.subTest(suffix=suffix), patch.dict(smoke.os.environ, env, clear=True):
                if suffix not in ('', '?sslmode=disable'):
                    with self.assertRaises(RuntimeError):
                        smoke.lab_database_environment()
                    continue
                _, pg = smoke.lab_database_environment()
                self.assertEqual(pg['PGHOST'], 'localhost')
                self.assertEqual(pg['PGDATABASE'], smoke.TEST_DATABASE_PATH[1:])
                self.assertEqual(pg['PGPASSWORD'], 'password')
                self.assertFalse(env.keys() & pg.keys())
                self.assertFalse(env.keys() & smoke.os.environ.keys())

    def test_interrupted_or_unresolved_checkpoint_cannot_reach_forwarding_cleanup(self):
        for fault in ('interrupted', 'archive', 'hold', 'namespace', 'runs', 'network', 'clean'):
            with self.subTest(fault=fault), tempfile.TemporaryDirectory() as directory:
                root = Path(directory)
                for name in ('smoke','persistent'):
                    (root/name).mkdir()
                if fault == 'runs':
                    (root/'runtime/runs/live').mkdir(parents=True)
                fixture = SimpleNamespace(root=root, cgroup_root=root, network_before={'links':[], 'forwarding':'0'})
                options = SimpleNamespace(managed_checkpoint=True, checkpoint_io_reliability=False,
                                          checkpoint_network=False)
                result = dict(passed=fault!='interrupted', delegated_cgroups={},
                              linux_product_candidate=dict(completed=True,deleted=True,reservations_released=True))
                def sql(query):
                    self.assertIn('machine_checkpoint_reservations', query)
                    return 't' if fault == 'hold' else 'f'
                context = dict(applied=True,options=options,schema='owned',sql=sql,
                               terminal_cleanup_failures=['archive'] if fault=='archive' else [])
                events = []
                def stop(*args):
                    self.assertEqual(args, ('systemctl','stop','shapebox-node.service'))
                    events.append('stop node')
                def cleanup(ctx):
                    events.append('cleanup')
                network = dict(links=['foreign'] if fault=='network' else [], forwarding='1')
                with patch.object(smoke, 'require_no_persistent_namespaces',
                                  side_effect=RuntimeError('namespace') if fault=='namespace' else None), \
                     patch('managed_smoke.network_state', return_value=network):
                    if fault == 'clean':
                        smoke.forwarding_cleanup_with_runtime_proof(result,fixture,stop,cleanup,context)
                        self.assertEqual(events, ['stop node','cleanup'])
                    else:
                        with self.assertRaises(RuntimeError):
                            smoke.forwarding_cleanup_with_runtime_proof(result,fixture,stop,cleanup,context)
                        self.assertNotIn('cleanup', events)

    def test_interruption_retains_schema_work_units_and_runtime_for_recovery(self):
        # Exercise main's actual finally block without executing its privileged setup.
        tree = ast.parse(Path(smoke.__file__).read_text())
        main = next(n for n in tree.body if isinstance(n, ast.FunctionDef) and n.name == 'main')
        final, = [n.finalbody for n in main.body if isinstance(n, ast.Try) and n.finalbody]
        cleanup = compile(ast.Module(body=final, type_ignores=[]), '<fixture cleanup>', 'exec')
        with tempfile.TemporaryDirectory() as directory:
            report = Path(directory)
            work = report/'work'
            work.mkdir()
            command, sql, stop, fixture = Mock(), Mock(), Mock(), Mock(spec=['cleanup'])
            env = dict(vars(smoke), applied=True, plan={}, installation_paths=[], installation=[],
                       installed_identity=lambda *args: [], unit_path=report/'node', helper_unit=report/'helper',
                       options=SimpleNamespace(managed_checkpoint=True, managed_forwarding_reboot=None),
                       result=dict(passed=False), schema='owned', created=True, report=report, work=work,
                       account_created=False, group_created=False, network_config=None, service_log=None,
                       runtime_fixture=fixture, stop=stop, sql=sql, command=command, deferred_cleanup=False,
                       started=smoke.time.monotonic(), ident='test', print=Mock())
            with patch('failure_cp_summary.capture_failure'), patch('desktop_fixture.cleanup_forwarding') as forwarding, \
                 patch.object(smoke.subprocess, 'run', return_value=SimpleNamespace(stdout=b'')):
                exec(cleanup, env)
            result = json.loads((report/'result.json').read_text())
            self.assertTrue(result['retained_for_recovery'])
            self.assertFalse(result['cleanup_verified'])
            self.assertTrue(work.is_dir())
            self.assertEqual(result['retained_schema'], 'owned')
            command.assert_called_once_with('systemctl','stop','shapebox-node.service')
            stop.assert_called_once_with()
            forwarding.assert_not_called()
            fixture.cleanup.assert_not_called()
            sql.assert_not_called()


if __name__ == '__main__':
    unittest.main()
