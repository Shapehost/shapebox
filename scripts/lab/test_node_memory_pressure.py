import tempfile
from pathlib import Path
import unittest
from unittest.mock import patch
import node_memory_pressure as m

class MemoryPressureTests(unittest.TestCase):
    def test_mount_targets_are_exact_and_unique(self):
        proc = '1 2 0:1 / /proc rw - proc proc rw\n'
        cg = '3 2 0:2 / /sys/fs/cgroup rw - cgroup2 none rw\n'
        m.check_mounts(proc + cg)
        for sep in ('\u00a0', '\u2028', '\r'):
            m.check_mounts(proc.replace('/ /proc', '/a' + sep + '/root /proc') + cg)
            with self.assertRaises(RuntimeError):
                m.check_mounts(proc.replace('/ /proc', '/a' + sep + '/proc /other') + cg)
        for bad in (proc + proc, '', proc.replace('- proc', '- tmpfs'), proc + 'bad'):
            with self.assertRaises(RuntimeError):
                m.check_mounts(cg + bad)

    def test_short_reads_cannot_hide_a_later_mount(self):
        with patch.object(m.os, 'open', return_value=42), patch.object(m.os, 'close'):
            with patch.object(m.os, 'read', side_effect=[b'abc', b'd', b'']):
                self.assertEqual(m.read('mountinfo', 4), 'abcd')
            with patch.object(m.os, 'read', side_effect=[b'abc', b'de']):
                with self.assertRaisesRegex(RuntimeError, 'Oversized'):
                    m.read('mountinfo', 4)

    def test_exact_victim_attribution_required(self):
        scoped={'MESSAGE':'oom-kill:constraint=CONSTRAINT_MEMCG,oom_memcg='+m.CG+',task_memcg='+m.CG+',task=node-agent,pid=123,uid=61002','__CURSOR':'cursor1'}
        killed={'MESSAGE':'Memory cgroup out of memory: Killed process 123 (node-agent) total-vm:1kB','__CURSOR':'cursor2'}
        result=m.attribute([scoped,killed],123)
        self.assertTrue(result['kernel_memcg_pid_attributed'])
        self.assertEqual(result['kernel_records'][0]['cursor'],'cursor1')
        self.assertNotIn('MESSAGE',result['kernel_records'][0])
        for key,value in [('constraint','CONSTRAINT_NONE'),('oom_memcg','/foreign'),('task_memcg','/foreign'),('uid','0'),('pid','124')]:
            import re
            changed=dict(scoped,MESSAGE=re.sub(key+r'=[^,]+',key+'='+value,scoped['MESSAGE']))
            with self.assertRaisesRegex(RuntimeError,'Inconclusive'):m.attribute([changed,killed],123)
        for records in ([scoped],[killed],[]):
            with self.assertRaises(RuntimeError):m.attribute(records,123)
    def test_headroom_is_bounded_and_not_total(self):
        with patch.object(m,'read',return_value='MemTotal: 9000000 kB\nMemAvailable: 1048576 kB\n'):
            self.assertEqual(m.headroom(),1<<30)
        for raw in ['MemTotal: 9000000 kB','MemAvailable: 1048575 kB','MemAvailable: 1048576 MB','MemAvailable: 1048576 kB\nMemAvailable: 1048576 kB']:
            with patch.object(m,'read',return_value=raw),self.assertRaises(RuntimeError):m.headroom()
    def test_foreign_members_rejected_before_pressure_fork(self):
        expected=dict(pid=123,start_ticks='9',state='T',executable='/opt/shapebox-services/releases/'+'a'*64+'/node-agent',cgroup_identity=[1,2],oom_policy='stop',oom_group='0',node_oom_score_adj='0')
        with patch.object(m,'host_guard'),patch.object(m,'headroom',return_value=1<<30),patch.object(m,'protected_directory',return_value=[1,2]),patch.object(m,'properties',return_value={'MainPID':'123','OOMPolicy':'stop'}),patch.object(m,'process',return_value={'pid':123,'start_ticks':'9','state':'T'}),patch.object(m,'read',side_effect=[str(m.LIMIT),'0','123 456']),patch.object(m.os,'fork') as fork:
            with self.assertRaisesRegex(RuntimeError,'Foreign'):m.supervise(expected)
            fork.assert_not_called()
        expected['node_oom_score_adj']='-1000'
        with patch.object(m,'host_guard'),patch.object(m,'headroom',return_value=1<<30),patch.object(m.os,'fork') as fork:
            with self.assertRaisesRegex(RuntimeError,'cannot'):m.supervise(expected)
            fork.assert_not_called()
    def test_direct_unreaped_child_fallback_kills_before_reap(self):
        events=[]
        with patch.object(m.os,'kill',side_effect=lambda p,s:events.append(('kill',p,s))),patch.object(m,'reap_child',side_effect=lambda p:events.append(('reap',p))):m.kill_child(456,None)
        self.assertEqual(events,[('kill',456,m.signal.SIGKILL),('reap',456)])
    def test_original_counter_required_before_victim_and_no_path_fallback(self):
        baseline={'oom_kill':2}
        with patch.object(m,'sample_events',side_effect=[baseline,{'oom_kill':3}]) as sample,patch.object(m.select,'select',side_effect=[([],[],[]),([10],[],[])]) as poll:
            self.assertEqual(m.wait_victim(10,20,[1,2],baseline),{'oom_kill':3})
            self.assertEqual(sample.call_count,2)
        for samples in ([OSError('removed')],[{'oom_kill':4}],[baseline,baseline]):
            with patch.object(m,'sample_events',side_effect=samples),patch.object(m.select,'select',return_value=([10],[],[])),self.assertRaises(RuntimeError):m.wait_victim(10,20,[1,2],baseline)
    def test_deadline_failure_never_claims_victim(self):
        with patch.object(m.time,'monotonic',side_effect=[0,9]),self.assertRaisesRegex(RuntimeError,'survived'):m.wait_victim(10,20,[1,2],{'oom_kill':0})
        self.assertLessEqual(m.CEILING,384<<20);self.assertLessEqual(m.DEADLINE,10)
    def test_failure_receipt_private_exclusive_and_sanitized(self):
        with tempfile.TemporaryDirectory() as d:
            value={'completed':False,'stage':'pressure','error_class':'RuntimeError'}
            m.failure_record(d,value)
            p=Path(d)/'node-oom-failure.json';self.assertEqual(p.stat().st_mode&0o777,0o600)
            self.assertNotIn('MESSAGE',p.read_text())
            with self.assertRaises(FileExistsError):m.failure_record(d,value)

if __name__=='__main__':unittest.main()
