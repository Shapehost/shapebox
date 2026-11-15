import copy
import hashlib
import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch
import recover_retained_e604 as r

class ArchiveRecoveryTests(unittest.TestCase):
    def fixture(self,root):
        sources=[root/'install',root/'identity'];anchors=[root/'archive']
        for source in sources:source.mkdir();(source/'evidence').write_text(source.name)
        fixed=tuple((str(s),str(anchors[0]/s.name)) for s in sources)
        preserved={str(root/name):{} for name in ('work/apply-plan.json','work/forwarding-fixture-original.json','report/result.json','runtime/profile.json')}
        value=dict(version=1,run_id=r.RUN,boot_id='boot',plan_file_sha256='a'*64,plan_sha256='b'*64,forwarding_baseline={},entries=[dict(source=s,target=t,link=False,inventory=r.inventory(Path(s))) for s,t in fixed],preserved=preserved,account={},scope='test')
        return value,fixed,anchors
    def execute(self,root,value,fixed,anchors,**kwargs):
        def rename(s,t):
            self.assertFalse(t.exists());os.rename(s,t)
        with patch.object(r,'FIXED',fixed),patch.object(r,'ANCHORS',tuple(str(p) for p in anchors)*4),patch.object(r,'WORK',str(root/'work')),patch.object(r,'REPORT',str(root/'report')),patch.object(r,'RUNTIME',str(root/'runtime')),patch.object(r,'allowed_links',return_value=()):
            return r.apply_archives(value,'c'*64,rename=kwargs.pop('rename',rename),owner_uid=os.geteuid(),**kwargs)
    def test_archive_preserves_inode_content_and_unrelated_roots_and_replays(self):
        with tempfile.TemporaryDirectory() as d:
            root=Path(d).resolve();value,fixed,anchors=self.fixture(root)
            for name in ('work','report','runtime','old442','schema-sentinel'):(root/name).write_text('preserve')
            self.execute(root,value,fixed,anchors)
            for entry in value['entries']:
                self.assertFalse(Path(entry['source']).exists());self.assertEqual(r.inventory(Path(entry['target'])),entry['inventory'])
            self.execute(root,value,fixed,anchors)
            for name in ('work','report','runtime','old442','schema-sentinel'):self.assertEqual((root/name).read_text(),'preserve')
    def test_collision_never_overwrites_archive(self):
        with tempfile.TemporaryDirectory() as d:
            root=Path(d).resolve();value,fixed,anchors=self.fixture(root)
            anchors[0].mkdir(mode=0o700);r.write_new(anchors[0]/'owner.json',{'run_id':r.RUN,'manifest_sha256':'c'*64})
            target=Path(fixed[0][1]);target.mkdir();(target/'foreign').write_text('keep')
            with self.assertRaises(RuntimeError):self.execute(root,value,fixed,anchors)
            self.assertEqual((target/'foreign').read_text(),'keep');self.assertTrue(Path(fixed[0][0]).exists())
    def test_replaced_source_same_bytes_is_refused(self):
        with tempfile.TemporaryDirectory() as d:
            root=Path(d).resolve();value,fixed,anchors=self.fixture(root);source=Path(fixed[0][0])/'evidence';source.rename(source.with_name('old'));source.write_text('install')
            with self.assertRaises(RuntimeError):self.execute(root,value,fixed,anchors)
            self.assertTrue(source.exists())
    def test_resume_after_rename_requires_exact_prior_intent_and_inode(self):
        with tempfile.TemporaryDirectory() as d:
            root=Path(d).resolve();value,fixed,anchors=self.fixture(root)
            def interrupted(s,t):os.rename(s,t);raise RuntimeError('interrupted after rename')
            with self.assertRaisesRegex(RuntimeError,'interrupted'):self.execute(root,value,fixed,anchors,rename=interrupted)
            self.execute(root,value,fixed,anchors)
            self.assertTrue((anchors[0]/'move-01-done.json').exists())
    def test_resume_refuses_changed_archived_bytes(self):
        with tempfile.TemporaryDirectory() as d:
            root=Path(d).resolve();value,fixed,anchors=self.fixture(root)
            def interrupted(s,t):os.rename(s,t);raise RuntimeError('interrupted')
            with self.assertRaises(RuntimeError):self.execute(root,value,fixed,anchors,rename=interrupted)
            (Path(fixed[0][1])/'evidence').write_text('changed')
            with self.assertRaises(RuntimeError):self.execute(root,value,fixed,anchors)
    def test_manifest_foreign_path_and_boot_guard_refused_before_mutation(self):
        with tempfile.TemporaryDirectory() as d:
            root=Path(d).resolve();value,fixed,anchors=self.fixture(root);bad=copy.deepcopy(value);bad['entries'][0]['source']=str(root/'old442')
            with self.assertRaises(RuntimeError):self.execute(root,bad,fixed,anchors)
            def guard():raise RuntimeError('boot changed')
            with self.assertRaisesRegex(RuntimeError,'boot changed'):self.execute(root,value,fixed,anchors,guard=guard)
            self.assertFalse(anchors[0].exists())
    def test_symlink_and_hardlink_source_refused(self):
        with tempfile.TemporaryDirectory() as d:
            root=Path(d).resolve();target=root/'target';target.write_text('keep');link=root/'link';link.symlink_to(target)
            with self.assertRaises(RuntimeError):r.inventory(link)
            link.unlink();os.link(target,link)
            with self.assertRaises(RuntimeError):r.inventory(target)
            self.assertEqual(target.read_text(),'keep')
    def test_foreign_or_unmarked_archive_anchor_refused(self):
        with tempfile.TemporaryDirectory() as d:
            root=Path(d).resolve();value,fixed,anchors=self.fixture(root);anchors[0].mkdir(mode=0o700)
            with self.assertRaises((RuntimeError,FileNotFoundError)):self.execute(root,value,fixed,anchors)
            r.write_new(anchors[0]/'owner.json',{'run_id':'foreign','manifest_sha256':'c'*64})
            with self.assertRaises(RuntimeError):self.execute(root,value,fixed,anchors)

if __name__=='__main__':unittest.main()
