import os
from pathlib import Path
import tempfile
from types import SimpleNamespace
import unittest
from unittest import mock
import managed_forwarding_reboot as fixture

class ForwardingCleanupTests(unittest.TestCase):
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

if __name__=='__main__':unittest.main()
