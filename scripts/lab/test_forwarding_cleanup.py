import json
import os
import stat
import subprocess
from pathlib import Path
import tempfile
from types import SimpleNamespace
import unittest
from unittest import mock
import managed_forwarding_reboot as fixture

class ForwardingCleanupTests(unittest.TestCase):
    def test_checkpoint_cleanup_uses_shapebox_recovery_and_stops_on_failure(self):
        import desktop_fixture
        self.assertEqual(fixture.UNITS, ['shapebox-node.service', 'shapebox-helper.service', 'shapebox-network.service'])
        self.assertEqual(fixture.CONFIG, Path('/etc/shapebox-services'))
        self.assertEqual(fixture.DATA, Path('/var/lib/agents-cloud'))
        with tempfile.TemporaryDirectory() as directory:
            work = Path(directory)
            (work / 'forwarding-fixture-original.json').write_text('{}')
            (work / 'network.json').write_text('{}')
            context = {'work': work, 'BIN': work / 'bin'}
            with mock.patch.object(fixture, 'CONFIG', work), mock.patch.object(fixture, 'stop_owned_services') as stop, \
                    mock.patch.object(fixture, 'run', side_effect=RuntimeError('recovery failed')) as run:
                with self.assertRaisesRegex(RuntimeError, 'recovery failed'):
                    desktop_fixture.cleanup_forwarding(context)
                stop.assert_called_once_with(context)
                run.assert_called_once_with(work / 'bin/shapebox', 'node', 'network-recover', '--config', work / 'network.json')

    def test_recovery_failure_categories_never_expose_command_or_output(self):
        command = ('/private-value/shapebox', 'node', 'network-recover', '--config', 'private-value')
        for stderr, code, reason in (
                (b'stop managed services before forwarding recovery\n', 1, 'services_active'),
                (b'split service installation requires explicit recovery', 1, 'explicit_recovery_required'),
                (b'fixed installed network config required', 1, 'configuration_refused'),
                (b'root required', 1, 'root_required'),
                (b'context deadline exceeded', 1, 'deadline_exceeded'),
                (b'private-value', -9, 'signal'),
                (b'root required\nprivate-value', 1, 'unclassified'),
                (b'\xff', 1, 'unclassified')):
            result = subprocess.CompletedProcess(command, code, b'private-value', stderr)
            with self.subTest(reason=reason), mock.patch.object(fixture.subprocess, 'run', return_value=result) as invoke:
                with self.assertRaises(fixture.ForwardingRecoveryFailure) as failure:
                    fixture.run(*command)
                self.assertEqual((failure.exception.reason, failure.exception.returncode), (reason, code))
                self.assertNotIn('private-value', str(failure.exception))
                self.assertIs(fixture.run(*command, check=False), result)
                self.assertEqual(invoke.call_count, 2)
        for error, reason in ((subprocess.TimeoutExpired(command, 150), 'timeout'),
                              (OSError('private-value'), 'launch_failed')):
            with mock.patch.object(fixture.subprocess, 'run', side_effect=error):
                with self.assertRaises(fixture.ForwardingRecoveryFailure) as failure:
                    fixture.run(*command)
                self.assertEqual(failure.exception.reason, reason)
                self.assertIsNone(failure.exception.returncode)
                self.assertNotIn('private-value', str(failure.exception))
                self.assertTrue(failure.exception.__suppress_context__)

    def test_failed_owned_service_reset_only_after_confirmed_stop(self):
        for pid in ('0','123'):
            with self.subTest(pid=pid),tempfile.TemporaryDirectory() as directory:
                root=Path(directory);calls=[];plan={'node_unit':'node','helper_unit':'helper'}
                for name,key in zip(fixture.UNITS[:2],plan):
                    path=root/name;path.write_text(plan[key]);path.chmod(0o600)
                def run(*args,**kw):
                    calls.append(args)
                    if args[1]=='show':
                        reset=('systemctl','reset-failed',args[2]) in calls
                        return SimpleNamespace(stdout=('MainPID='+pid+'\nActiveState='+('inactive' if reset else 'failed')+'\n').encode())
                    return SimpleNamespace(stdout=b'')
                # Unit fixtures belong to the current test user; production still requires root.
                original=Path.lstat
                def lstat(path,*args,**kwargs):
                    st=original(path,*args,**kwargs)
                    return SimpleNamespace(st_mode=st.st_mode,st_uid=0) if path.parent==root else st
                with mock.patch.object(fixture,'UNIT_ROOT',root),mock.patch.object(fixture,'run',side_effect=run),mock.patch.object(Path,'lstat',lstat):
                    if pid=='0':fixture.stop_owned_services({'plan':plan})
                    else:
                        with self.assertRaisesRegex(RuntimeError,'still has a process'):fixture.stop_owned_services({'plan':plan})
                resets=[c for c in calls if c[1]=='reset-failed']
                self.assertEqual(resets,[('systemctl','reset-failed',u) for u in fixture.UNITS[:2]] if pid=='0' else [])
                if pid=='0':
                    for unit in fixture.UNITS[:2]:
                        self.assertLess(calls.index(('systemctl','stop',unit)),calls.index(('systemctl','reset-failed',unit)))
    def test_foreign_unit_refused_before_stop(self):
        with tempfile.TemporaryDirectory() as directory:
            root=Path(directory);(root/fixture.UNITS[0]).write_text('foreign')
            with mock.patch.object(fixture,'UNIT_ROOT',root),mock.patch.object(fixture,'run') as run:
                with self.assertRaisesRegex(RuntimeError,'unit changed'):fixture.stop_owned_services({'plan':{'node_unit':'expected','helper_unit':'helper'}})
                run.assert_not_called()

class RebootOwnershipTests(unittest.TestCase):
    def test_account_rechecks_both_numeric_mappings_and_extra_groups(self):
        for fault in ('none', 'uid', 'gid', 'supplementary', 'member', 'shell'):
            user = SimpleNamespace(pw_uid=61002, pw_gid=61002, pw_dir='/nonexistent',
                                   pw_shell='/bin/sh' if fault == 'shell' else '/usr/sbin/nologin')
            group = SimpleNamespace(gr_gid=61002, gr_mem=['other'] if fault == 'member' else [])
            with self.subTest(fault=fault), mock.patch('pwd.getpwnam', return_value=user), \
                 mock.patch('pwd.getpwuid', return_value=None if fault == 'uid' else user), \
                 mock.patch('grp.getgrnam', return_value=group), \
                 mock.patch('grp.getgrgid', return_value=None if fault == 'gid' else group), \
                 mock.patch('os.getgrouplist', return_value=[61002, 0] if fault=='supplementary' else [61002]):
                if fault == 'none':
                    fixture.require_account()
                else:
                    with self.assertRaises(RuntimeError):
                        fixture.require_account()

    def test_replaced_roots_refused_before_any_mutation(self):
        cp = dict(plan={}, id='test', runtime_root='/owned', installed_roots={'/owned':7}, installed_files={},
                  runtime_profile=dict(workspace='/owned/runtime',
                                       cgroup_root='/sys/fs/cgroup/system.slice/shapebox-helper.service'))
        with mock.patch.object(fixture, 'require_loaded_units'), mock.patch.object(fixture, 'require_account'), mock.patch.object(fixture, 'installed_files', return_value={}), \
             mock.patch.object(fixture,'installed_roots',return_value={'/owned':7}) as roots, \
             mock.patch.object(fixture, 'run') as command:
            self.assertEqual(fixture.verify_installation(cp), [Path('/owned')])
            roots.return_value = {'/owned':8}
            with self.assertRaisesRegex(RuntimeError,'ownership'):
                fixture.verify_installation(cp)
            command.assert_not_called()

    def test_override_or_pending_daemon_reload_refused(self):
        plan = dict(node_unit='unit', helper_unit='unit', forwarding=dict(unit='unit'))
        for wrong in ('FragmentPath=/run/other','NeedDaemonReload=yes','DropInPaths=/etc/foreign.conf',None):
            def run(*args):
                fields = dict(FragmentPath=str(fixture.UNIT_ROOT/args[2]), NeedDaemonReload='no', DropInPaths='')
                if wrong and args[2]==fixture.UNITS[1]:
                    key, value = wrong.split('=')
                    fields[key] = value
                return SimpleNamespace(stdout='\n'.join(k+'='+v for k,v in fields.items()).encode())
            with self.subTest(wrong=wrong), mock.patch.object(Path,'read_text',return_value='unit'), \
                 mock.patch.object(fixture, 'run', side_effect=run):
                if wrong:
                    with self.assertRaises(RuntimeError):
                        fixture.require_loaded_units(plan)
                else:
                    fixture.require_loaded_units(plan)

    def test_reboot_database_rejects_external_overrides(self):
        import service_split_smoke as smoke
        with tempfile.TemporaryDirectory() as directory:
            work = Path(directory)
            path = work/'database.url'
            (work/'server.json').write_text(json.dumps({'database_url_file':str(path)}))
            url = 'postgres://localhost'+smoke.TEST_DATABASE_PATH+'?search_path=owned'
            for changed in (url+'&hostaddr=192.0.2.1', url+'&search_path=other', url.replace('owned','other'),
                            url.replace('localhost','localhost:5433')):
                path.write_text(changed)
                with self.assertRaisesRegex(RuntimeError,'Unowned database'):
                    fixture.resume_database(work,'owned')
            path.write_text(url+'&sslmode=disable')
            with mock.patch.dict(os.environ, {'PGHOSTADDR':'192.0.2.1','PGSERVICE':'foreign'}):
                env, pg = fixture.resume_database(work,'owned')
                for target in (env,pg):
                    self.assertNotIn('PGSERVICE',target)
                    self.assertNotIn('PGHOSTADDR',target)
                self.assertEqual(pg['PGHOST'],'localhost')

    def test_protected_files_reject_links_wrong_group_and_mode(self):
        path = Path('/owned')
        for change in ({'st_mode':stat.S_IFLNK|0o600}, {'st_gid':61002}, {'st_nlink':2},
                       {'st_mode':stat.S_IFREG|0o644}, {'st_uid':61002}):
            info = dict(st_uid=0,st_gid=0,st_nlink=1,st_mode=stat.S_IFREG|0o600)
            info.update(change)
            with self.subTest(change=change), mock.patch.object(Path,'lstat',return_value=SimpleNamespace(**info)), \
                 self.assertRaisesRegex(RuntimeError,'Unsafe forwarding'):
                fixture.protected(path,0o600)

    def test_managed_smoke_refuses_unowned_runtime_before_copy_or_cleanup(self):
        from managed_smoke import ManagedSmoke
        smoke = ManagedSmoke('test', None)
        smoke.created_identity = (1, 2)
        smoke.owned = True
        with mock.patch.object(smoke,'root_identity',return_value=(1,3)), \
             mock.patch('shutil.rmtree') as remove, mock.patch('shutil.copytree') as copy:
            with self.assertRaisesRegex(RuntimeError,'root replaced'):
                smoke.cleanup(Path('/report'))
            remove.assert_not_called()
            copy.assert_not_called()


if __name__=='__main__':unittest.main()
