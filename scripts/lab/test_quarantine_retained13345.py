from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch
import quarantine_retained13345 as q

class Fixture(q.Host):
    def __init__(self,root):super().__init__(root);self.calls=[];self.masked=False;self.failed=False
    def target(self):pass
    def parents(self,p):
        for parent in p.parents:
            if parent==self.root.parent:break
            self.assert_dir(parent)
    def assert_dir(self,p):q.check(p.is_dir() and not p.is_symlink())
    def units(self,masked=False):
        if masked:
            for u in q.UNITS:q.check(self.path('/etc/systemd/system/'+u).is_symlink() and self.path('/etc/systemd/system/'+u).readlink()==Path('/dev/null'))
        return {'stopped':True}
    def absent(self):q.check(not self.failed)
    def sources(self):return {'preserved':'source-and-holds-fixture'}
    def tree(self,path):
        # Fixtures use the actual file/inode/hash checks, replacing only ownership
        # for Mac execution. Production requires root-owned protected trees.
        with patch.object(q.os,'geteuid',return_value=0):
            rows={}
            for p in [path,*sorted(path.rglob('*'))] if path.is_dir() else [path]:
                v=q.identity(p)
                if p.is_file():v['sha256']=q.file_hash(p,128<<20)
                rows['.' if p==path else str(p.relative_to(path))]=v
            return rows
    def snapshot(self):return {'trees':{p:self.tree(self.path(p)) for p in q.PATHS},'sources':self.sources(),'scope':'fixture'}
    def command(self,*args):
        self.calls.append(args);q.check(args==('systemctl','daemon-reload'))
        if self.failed:raise RuntimeError('reload failure')
        return ''

class QuarantineTests(unittest.TestCase):
    def fixture(self,root):
        host=Fixture(root)
        for p in q.PATHS[:2]:
            path=host.path(p);path.mkdir(parents=True,mode=0o700);(path/'private-config').write_bytes(b'private fixture');(path/'private-config').chmod(0o600)
        for p in q.PATHS[2:]:
            path=host.path(p);path.parent.mkdir(parents=True,exist_ok=True);path.write_bytes(b'unit fixture');path.chmod(0o644)
        host.path(q.JOURNAL).parent.mkdir(parents=True,mode=0o700)
        return host
    def test_preserves_all_inodes_contents_and_only_reloads(self):
        with tempfile.TemporaryDirectory() as d:
            host=self.fixture(Path(d));plan=host.snapshot();result=host.apply(plan)
            self.assertTrue(result['completed']);self.assertFalse(result['storage_release_performed']);self.assertEqual(host.calls,[('systemctl','daemon-reload')])
            for p in q.PATHS:self.assertEqual(host.tree(host.archive_path(p)),plan['trees'][p])
            with self.assertRaises((RuntimeError,FileNotFoundError)):host.apply(plan)
            self.assertEqual(len(host.calls),1)
    def test_changed_input_or_existing_archive_refuses_before_mutation(self):
        for fault in ('changed','archive','journal'):
            with self.subTest(fault=fault),tempfile.TemporaryDirectory() as d:
                host=self.fixture(Path(d));plan=host.snapshot()
                if fault=='changed':host.path(q.PATHS[2]).write_bytes(b'changed')
                if fault=='archive':host.archive_path(q.PATHS[0]).parent.mkdir()
                if fault=='journal':host.path(q.JOURNAL).mkdir()
                with self.assertRaises(RuntimeError):host.apply(plan)
                self.assertEqual(host.calls,[])
                for p in q.PATHS:self.assertTrue(host.path(p).exists())
    def test_failure_retains_history_no_automatic_restore(self):
        with tempfile.TemporaryDirectory() as d:
            host=self.fixture(Path(d));plan=host.snapshot();host.failed=True
            with self.assertRaises(RuntimeError):host.apply(plan)
            self.assertTrue(host.path(q.JOURNAL).is_dir())
            for p in q.PATHS:self.assertEqual(host.tree(host.archive_path(p)),plan['trees'][p])
            self.assertEqual(host.calls,[('systemctl','daemon-reload')])
            self.assertFalse(any('quarantined' in p.read_text() for p in host.path(q.JOURNAL).glob('step-*.json')))
    def test_original_boot_and_exact_vm_required(self):
        with tempfile.TemporaryDirectory() as d:
            host=q.Host(Path(d))
            for p,value in [('/sys/class/dmi/id/product_uuid',q.VM),('/proc/sys/kernel/random/boot_id',q.BOOT)]:
                path=host.path(p);path.parent.mkdir(parents=True);path.write_text(value)
            with patch.object(q.os,'geteuid',return_value=0),patch.object(q.sys,'platform','linux'),patch.object(host,'command',return_value='agents-cloud-m0-01\n'):
                host.target();host.path('/proc/sys/kernel/random/boot_id').write_text('changed-boot')
                with self.assertRaises(RuntimeError):host.target()

    def test_live_or_triggered_units_refuse_without_commands(self):
        with tempfile.TemporaryDirectory() as d:
            host=q.Host(Path(d))
            def response(*args):
                name=args[2];recovery=name in q.RECOVERY
                values=dict(Id=name,MainPID='0',ControlGroup='',TriggeredBy='',LoadState='not-found' if recovery else 'loaded',ActiveState='inactive',FragmentPath='' if recovery else '/etc/systemd/system/'+name,DropInPaths='',UnitFileState='' if recovery else 'disabled')
                return '\n'.join(k+'='+v for k,v in values.items())
            with patch.object(host,'command',side_effect=response):host.units()
            for before,after in [('MainPID=0','MainPID=123'),('TriggeredBy=','TriggeredBy=other.socket'),('DropInPaths=','DropInPaths=/foreign'),('UnitFileState=disabled','UnitFileState=enabled')]:
                with self.subTest(fault=before),patch.object(host,'command',side_effect=lambda *args:response(*args).replace(before,after)),self.assertRaises(RuntimeError):host.units()

    def test_versioned_recovery_and_original_process_lineage_refuse(self):
        with tempfile.TemporaryDirectory() as d:
            host=q.Host(Path(d));proc=host.path('/proc');proc.mkdir();p=proc/'999';p.mkdir()
            for exe in ('/opt/agents-cloud-lab/recovery-8136090-bdd88136/bin/node-agent-recovery-9143ec9','/opt/release/firecracker-v1.16.0-x86_64','/opt/other/jailer-v1.16.0-x86_64','/opt/other/control-plane-ack','/opt/other/vmctl-recovery'):
                with self.subTest(exe=exe):
                    (p/'exe').symlink_to(exe)
                    with self.assertRaises(RuntimeError):host.absent()
                    (p/'exe').unlink()
            for pid,ticks in q.ORIGINAL_PROCESSES.items():
                path=proc/str(pid);path.mkdir();fields=['S']+['0']*18+[str(ticks)]
                (path/'stat').write_text(str(pid)+' (renamed process) '+' '.join(fields))
                with self.assertRaises(RuntimeError):host.absent()
                (path/'stat').unlink();path.rmdir()

    def test_exact_retained_specials_never_opened_and_binding_refused(self):
        from types import SimpleNamespace
        import os
        for name,(mode,inode,major,minor) in q.SPECIALS.items():
            st=SimpleNamespace(st_dev=64784,st_ino=inode,st_uid=200000,st_gid=200000,st_mode=mode,st_rdev=os.makedev(major,minor))
            with self.subTest(name=name),patch.object(q.os,'open',side_effect=AssertionError('special file opened')):
                value=q.special_identity(name,st,set());self.assertEqual(value['inode'],inode)
                for key in ('st_ino','st_uid','st_gid','st_mode','st_rdev'):
                    changed=SimpleNamespace(**vars(st));setattr(changed,key,getattr(changed,key)+1)
                    with self.assertRaises(RuntimeError):q.special_identity(name,changed,set())
                if q.stat.S_ISSOCK(mode):
                    with self.assertRaises(RuntimeError):q.special_identity(name,st,{q.SOURCE+'/'+name})
                with self.assertRaises(RuntimeError):q.special_identity('unknown.socket',st,set())

    def test_unix_binding_parser_is_bounded_and_exact(self):
        raw=b'Num RefCount Protocol Flags Type St Inode Path\n000: 1 0 0 1 1 77 /retained/socket\n001: 1 0 0 1 1 88\n'
        self.assertEqual(q.unix_bindings(raw),{'/retained/socket'})
        for bad in (b'not a proc table',b'Num header\nshort',b'x'*(1+(1<<20))):
            with self.assertRaises(RuntimeError):q.unix_bindings(bad)

    def test_actual_mask_fragment_shape_requires_exact_symlink(self):
        with tempfile.TemporaryDirectory() as d:
            host=q.Host(Path(d));unitdir=host.path('/etc/systemd/system');unitdir.mkdir(parents=True)
            for unit in q.UNITS:(unitdir/unit).symlink_to('/dev/null')
            def response(*args):
                name=args[2];recovery=name in q.RECOVERY
                v=dict(Id=name,MainPID='0',ControlGroup='',TriggeredBy='',LoadState='not-found' if recovery else 'masked',ActiveState='inactive',FragmentPath='' if recovery else '/etc/systemd/system/'+name,DropInPaths='',UnitFileState='' if recovery else 'masked')
                return '\n'.join(k+'='+value for k,value in v.items())
            with patch.object(host,'command',side_effect=response):
                host.units(masked=True)
                p=unitdir/q.UNITS[0];p.unlink();p.write_text('not a mask')
                with self.assertRaises(RuntimeError):host.units(masked=True)
                p.unlink();p.symlink_to('/wrong')
                with self.assertRaises(RuntimeError):host.units(masked=True)

    def test_readonly_verify_preserves_interrupted_journal_and_never_applies(self):
        with tempfile.TemporaryDirectory() as d:
            host=self.fixture(Path(d));plan=host.snapshot();host.failed=True
            with self.assertRaises(RuntimeError):host.apply(plan)
            host.failed=False;before=host.tree(host.path(q.JOURNAL));calls=list(host.calls)
            result=host.verify(plan)
            self.assertTrue(result['verified']);self.assertFalse(result['original_apply_completed']);self.assertEqual(host.calls,calls)
            self.assertEqual(host.tree(host.path(q.JOURNAL)),before)
            record=host.path(q.JOURNAL)/'step-06.json';record.write_text('{}')
            with self.assertRaises(RuntimeError):host.verify(plan)
            self.assertEqual(host.calls,calls)

    def test_file_reader_rejects_links_multilinks_and_bounds(self):
        with tempfile.TemporaryDirectory() as d:
            p=Path(d)/'file';p.write_bytes(b'abc');self.assertEqual(q.file_hash(p,3),q.sha(b'abc'))
            with self.assertRaises(RuntimeError):q.file_hash(p,2)
            link=Path(d)/'link';link.symlink_to(p)
            with self.assertRaises(OSError):q.file_hash(link,3)
            import os
            os.link(p,Path(d)/'hard')
            with self.assertRaises(RuntimeError):q.file_hash(p,3)

if __name__=='__main__':unittest.main()
