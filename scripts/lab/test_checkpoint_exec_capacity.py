import json,os,tempfile,time,unittest
from pathlib import Path
from unittest.mock import patch
from checkpoint_exec_capacity import cli_counts,node_ids,make_capacity_probe

class CapacityTests(unittest.TestCase):
    project='a'*32;machines={'b'*32,'c'*32}
    def private(self,path,value):path.write_text(json.dumps(value));path.chmod(0o600)
    def identity(self,root,issued,*,terminal=True,legacy=False):
        name='request-exec-exec-v2-%010d-%s.json'%(issued,'d'*32)
        self.private(root/name,dict(version=1 if legacy else 2,kind='guest_exec',request_window_unix=issued,terminal=terminal,project=self.project,machine='b'*32,key='exec-v2-%010d-%s'%(issued,'e'*64)))
        return root/name
    def test_cli_predicts_only_exact_terminal_v2_collection(self):
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp);now=1800000000
            self.identity(root,now-1800);self.identity(root,now-1801,terminal=False);self.identity(root,now-1802,legacy=True);self.identity(root,now-10)
            self.private(root/'request-suspend.json',{})
            with patch('checkpoint_exec_capacity.time.time',return_value=now):
                result=cli_counts(root,self.project,self.machines,uid=os.getuid())
            self.assertEqual(result,dict(cli_request_files=5,cli_retained_after_compaction=4))
            self.assertEqual(len(list(root.iterdir())),5) # Observer never deletes.
    def test_cli_foreign_and_symlink_refused(self):
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp);path=self.identity(root,1800000000);value=json.loads(path.read_text());value['machine']='f'*32;self.private(path,value)
            with self.assertRaisesRegex(RuntimeError,'Foreign'):cli_counts(root,self.project,self.machines,uid=os.getuid())
            path.unlink();path.symlink_to('/dev/null')
            with self.assertRaises(OSError):cli_counts(root,self.project,self.machines,uid=os.getuid())
    def test_probe_requires_scoped_baseline_and_observes_actual_tiers(self):
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp);cli=root/'cli';cli.mkdir(mode=0o700);node=root/'node';node.mkdir(mode=0o700);inbox=node/'guest-execs';inbox.mkdir(mode=0o700)
            identifier='e'*32;self.private(inbox/(identifier+'.json'),{})
            data=dict(project_count=1,node_count=1,foreign_count=0,node_ids=[identifier]);progress={}
            def sql(statement):
                self.assertIn("node_id='node-a'",statement);return json.dumps(data)
            probe=make_capacity_probe(sql=sql,project=self.project,node='node-a',machines=self.machines,cli_directory=cli,node_directory=inbox,progress=progress,cli_uid=os.getuid(),node_uid=os.getuid())
            self.assertTrue(probe()['ready']);self.assertEqual(progress['node_inbox_execs'],1)
            data['project_count']=1024;self.assertFalse(probe()['ready'])
            data['foreign_count']=1
            with self.assertRaisesRegex(RuntimeError,'Foreign'):probe()
            data.update(project_count=0,node_count=0,foreign_count=0,node_ids=[])
            with self.assertRaisesRegex(RuntimeError,'baseline'):make_capacity_probe(sql=sql,project=self.project,node='node-a',machines=self.machines,cli_directory=cli,node_directory=inbox,progress={},cli_uid=os.getuid(),node_uid=os.getuid())
    def test_cli_headroom_and_node_pending_write(self):
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp);cli=root/'cli';cli.mkdir(mode=0o700);node=root/'node';node.mkdir(mode=0o700);inbox=node/'guest-execs';inbox.mkdir(mode=0o700)
            for n in range(992):self.private(cli/('request-%d.json'%n),{})
            sql=lambda _:json.dumps(dict(project_count=0,node_count=0,foreign_count=0,node_ids=[]))
            probe=make_capacity_probe(sql=sql,project=self.project,node='node-a',machines=self.machines,cli_directory=cli,node_directory=inbox,progress={},cli_uid=os.getuid(),node_uid=os.getuid())
            self.assertFalse(probe()['ready'])
            pending=inbox/'.pending-123';self.private(pending,{})
            with patch('checkpoint_exec_capacity.time.sleep',side_effect=lambda _:pending.unlink()):self.assertEqual(node_ids(inbox,uid=os.getuid()),set())
if __name__=='__main__':unittest.main()
