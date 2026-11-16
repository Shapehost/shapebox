import copy
from contextlib import ExitStack
from datetime import datetime,timezone,timedelta
from pathlib import Path
from types import SimpleNamespace
import tempfile
import unittest
from unittest.mock import patch

import collect_network741_terminal as c
import quarantine_retained13345 as q
from network_endpoint_transition import json_bytes,digest
from test_network741_witness_profile import evidence

class FakeHost:
    def __init__(self):self.calls=[]
    def target(self):self.calls.append('target')
    def verify(self,manifest):
        self.calls.append('verify')
        return dict(verified=True,manifest_sha256=c.MANIFEST_SHA,no_mutation_performed=True)
    def units(self,masked=False):
        assert masked;self.calls.append('units');return {n:{'inactive':True} for n in (*q.UNITS,*q.RECOVERY)}
class FakeObserver:
    def __init__(self,baseline):self.q=q;self.host=FakeHost();self.baseline=baseline;self.calls=[]
    def cp(self):self.calls.append('cp');return copy.deepcopy(self.baseline)
    def processes(self,owners):self.calls.append('processes');return {'owned_processes_absent':True}
    def resources(self,owners):self.calls.append('resources');return {'groups':{},'namespaces':{}}
    def ownership(self,owners):self.calls.append('ownership');return {'exact':True}
    def retirement(self):self.calls.append('retirement');return {'retired_receipt_sha256':q.RETIREMENT_RECEIPT}

class CollectorTests(unittest.TestCase):
    def fixture(self):
        report_raw,_,endpoint,_=evidence();report=c.strict(report_raw)
        report['plan_sha256']='c'*64
        owners=[]
        for op,(pid,ticks),uid in zip(q.OPERATIONS[:2],q.ORIGINAL_PROCESSES.items(),(200000,200001)):
            owners.append(dict(operation_id=op,prepared=dict(operation_id=op,boot_id=q.BOOT,runtime_uid=uid,cgroup={'device':28,'inode':pid},helper={'pid':68839,'start_ticks':4118466}),launched=dict(operation_id=op,process={'pid':pid,'start_ticks':ticks})))
        report['linux_product_candidate']['runtime_ownership']=owners
        launcher=dict(guest_error_type='RuntimeError',exited=True,exitcode=1,signal=None,out_truncated=False,err_truncated=False)
        handle=dict(pid=c.profile.QGA,vm='agents-cloud-m0-01',uuid=q.VM,launch_time=1794786449.478267)
        baseline={'checkpoint':{'state':'resume_retryable'},'holds':['unchanged'],'node_generation':'a'*64}
        inputs=list(map(json_bytes,(report,launcher,handle,baseline,{'scope':'fixture'})))
        return inputs,baseline,endpoint
    def pins(self,inputs):
        stack=ExitStack()
        stack.enter_context(patch.object(c.profile,'REPORT_SHA',digest(inputs[0])))
        for name,raw in zip(('LAUNCHER_SHA','HANDLE_SHA','BASELINE_SHA','MANIFEST_SHA'),inputs[1:]):stack.enter_context(patch.object(c,name,digest(raw)))
        return stack
    def test_exact_collection_matches_existing_planner_schema(self):
        inputs,baseline,endpoint=self.fixture();observer=FakeObserver(baseline)
        with self.pins(inputs):
            terminal,details=c.collect(observer,*inputs)
            plan=c.profile.plan(inputs[0],json_bytes(terminal),json_bytes(endpoint))
        self.assertEqual(terminal['recovery_observation_sha256'],digest(json_bytes(details)))
        self.assertFalse(plan['execution_allowed'])
        self.assertEqual([(o['pid'],o['start_ticks']) for o in terminal['owners']],list(q.ORIGINAL_PROCESSES.items()))
        self.assertEqual(observer.calls.count('cp'),2);self.assertEqual(observer.calls.count('processes'),2)
        self.assertEqual(observer.host.calls,['target','verify','units','target','units'])
    def test_freshness_timestamp_is_earliest_observation(self):
        inputs,baseline,_=self.fixture();observer=FakeObserver(baseline)
        began=datetime.now(timezone.utc);completed=began+timedelta(seconds=299)
        with self.pins(inputs),patch.object(c,'datetime') as dates:
            dates.now.side_effect=[began,completed]
            terminal,details=c.collect(observer,*inputs,clock=iter((0,299)).__next__)
        self.assertEqual(terminal['observed_at'],began.isoformat())
        self.assertEqual(details['observed_at'],began.isoformat())
        self.assertEqual(details['completed_at'],completed.isoformat())
        with self.assertRaises(ValueError):c.profile.legacy.fresh(terminal['observed_at'],began+timedelta(seconds=301))

    def test_each_changed_pinned_input_refuses_before_observation(self):
        for index in range(5):
            inputs,baseline,_=self.fixture();observer=FakeObserver(baseline)
            with self.subTest(index=index),self.pins(inputs):
                inputs[index]+=b' '
                with self.assertRaises(ValueError):c.collect(observer,*inputs)
            self.assertEqual(observer.calls,[]);self.assertEqual(observer.host.calls,[])
    def test_wrong_retained_launcher_or_vm_or_owner_refuses(self):
        for fault in ('live','qga','vm','boot','pid','ticks','owner'):
            inputs,baseline,_=self.fixture();values=list(map(c.strict,inputs))
            if fault=='live':values[1]['exited']=False
            elif fault=='qga':values[2]['pid']=123
            elif fault=='vm':values[2]['uuid']='other'
            elif fault=='boot':values[0]['linux_product_candidate']['runtime_ownership'][0]['prepared']['boot_id']='other'
            elif fault=='pid':values[0]['linux_product_candidate']['runtime_ownership'][0]['launched']['process']['pid']=123
            elif fault=='ticks':values[0]['linux_product_candidate']['runtime_ownership'][0]['launched']['process']['start_ticks']=123
            else:values[0]['linux_product_candidate']['runtime_ownership'][0]['operation_id']='f'*32
            inputs=list(map(json_bytes,values));observer=FakeObserver(baseline)
            with self.subTest(fault=fault),self.pins(inputs),self.assertRaises((ValueError,KeyError)):c.collect(observer,*inputs)
            self.assertEqual(observer.calls,[])
    def test_changed_holds_or_second_observation_or_stale_refuses(self):
        for fault in ('holds','resources','late','verify','unit'):
            inputs,baseline,_=self.fixture();observer=FakeObserver(baseline)
            clock=lambda:0
            with ExitStack() as stack:
                stack.enter_context(self.pins(inputs))
                if fault=='holds':stack.enter_context(patch.object(observer,'cp',side_effect=[baseline,{'changed':True}]))
                if fault=='resources':stack.enter_context(patch.object(observer,'resources',side_effect=[{'one':True},{'two':True}]))
                if fault=='late':clock=iter((0,301)).__next__
                if fault=='verify':stack.enter_context(patch.object(observer.host,'verify',return_value={'verified':False}))
                if fault=='unit':stack.enter_context(patch.object(observer.host,'units',side_effect=[{'old':True},{'changed':True}]))
                with self.subTest(fault=fault),self.assertRaises((ValueError,KeyError)):c.collect(observer,*inputs,clock=clock)
    def proc_observer(self,root):
        observer=c.Observer(q);observer.host=q.Host(root)
        (root/'proc').mkdir();return observer
    def proc(self,root,pid,uid=0,exe='/usr/bin/python3',ticks=10):
        p=root/'proc'/str(pid);p.mkdir()
        (p/'status').write_text('Name:\ttest\nUid:\t'+'\t'.join([str(uid)]*4)+'\n')
        (p/'stat').write_text(str(pid)+' (process name) '+' '.join(['S']+['0']*18+[str(ticks)]))
        (p/'exe').symlink_to(exe)
        return p
    def test_actual_proc_fixtures_reject_uid_execution_and_exact_pid(self):
        inputs,_,_=self.fixture();owners=c.strict(inputs[0])['linux_product_candidate']['runtime_ownership']
        for fault in ('none','uid','executable','pid','reused'):
            with self.subTest(fault=fault),tempfile.TemporaryDirectory() as d:
                root=Path(d);observer=self.proc_observer(root)
                if fault=='uid':self.proc(root,999,uid=200000)
                elif fault=='executable':self.proc(root,999,exe='/opt/bin/privileged-helper-123')
                elif fault in ('pid','reused'):self.proc(root,69093,ticks=4123994 if fault=='pid' else 12)
                else:self.proc(root,999)
                if fault in ('none','reused'):self.assertTrue(observer.processes(owners)['owned_processes_absent'])
                else:
                    with self.assertRaises(ValueError):observer.processes(owners)
    def test_actual_resource_fixture_rejects_populated_namespace_or_wrong_inode(self):
        inputs,_,_=self.fixture();owners=c.strict(inputs[0])['linux_product_candidate']['runtime_ownership']
        for fault in ('none','populated','namespace','inode','symlink'):
            with self.subTest(fault=fault),tempfile.TemporaryDirectory() as d:
                root=Path(d);observer=c.Observer(q);observer.host=q.Host(root)
                cg=root/'sys/fs/cgroup';cg.mkdir(parents=True);(cg/'cgroup.controllers').write_text('cpu memory pids\n')
                group=cg/('ac-'+q.OPERATIONS[0]);group.mkdir();st=group.stat()
                current=copy.deepcopy(owners)
                for o in current:o['prepared']['cgroup']['device']=st.st_dev
                current[0]['prepared']['cgroup']={'device':st.st_dev,'inode':st.st_ino}
                (group/'cgroup.events').write_text('populated '+('1' if fault=='populated' else '0')+'\n')
                (group/'cgroup.procs').write_text('')
                if fault=='namespace':
                    path=root/('run/netns/ac-persistent-'+c.profile.RESUME);path.parent.mkdir(parents=True);path.touch()
                if fault=='inode':current[0]['prepared']['cgroup']['inode']+=1
                if fault=='symlink':(cg/'unexpected').symlink_to(group,target_is_directory=True)
                if fault=='none':self.assertEqual(len(observer.resources(current)['groups'][q.OPERATIONS[0]]),1)
                else:
                    with self.assertRaises(ValueError):observer.resources(current)

    def test_cp_is_loopback_exact_query_readonly_and_sanitized(self):
        observer=c.Observer(q)
        url='postgres://fixture:private-fixture@127.0.0.1/fixture?search_path=node_smoke_642d7318df07&sslmode=disable'
        def run(args,**kwargs):
            self.assertEqual(args,['psql','-X','-q','-A','-t','-v','ON_ERROR_STOP=1','-c',c.SQL])
            env=kwargs['env'];self.assertNotIn('PGSERVICE',env);self.assertEqual(env['PGSSLMODE'],'disable')
            self.assertIn('default_transaction_read_only=on',env['PGOPTIONS']);self.assertIn('statement_timeout=10000',env['PGOPTIONS'])
            self.assertEqual(kwargs['timeout'],15)
            return SimpleNamespace(returncode=0,stdout=b'{"verified":"fixture"}',stderr=b'')
        with patch.object(observer.host,'parents'),patch.object(c,'private_input',return_value=url.encode()),patch.dict(c.os.environ,{'PGSERVICE':'untrusted','PGOPTIONS':'-c default_transaction_read_only=off'}),patch.object(c.subprocess,'run',side_effect=run):
            self.assertEqual(observer.cp(),{'verified':'fixture'})
        for bad in (url.replace('127.0.0.1','192.0.2.1'),url+'&sslmode=require',url+'&extra=',url.replace('node_smoke_642d7318df07','public'),url+'#fragment',url.split('?')[0]):
            with patch.object(observer.host,'parents'),patch.object(c,'private_input',return_value=bad.encode()),patch.object(c.subprocess,'run') as invoke,self.assertRaises(ValueError):observer.cp()
            invoke.assert_not_called()

    def test_actual_ownership_metadata_must_equal_retained_report(self):
        inputs,_,_=self.fixture();owners=c.strict(inputs[0])['linux_product_candidate']['runtime_ownership']
        for fault in ('none','changed','symlink','missing'):
            with self.subTest(fault=fault),tempfile.TemporaryDirectory() as d:
                root=Path(d);observer=c.Observer(q);observer.host=q.Host(root)
                paths=[]
                for owner in owners:
                    directory=observer.host.path(q.ROOT+'/fleet/'+owner['operation_id']+'/persistent-ownership');directory.mkdir(parents=True)
                    for kind in ('prepared','launched'):
                        p=directory/(owner['operation_id']+'.'+kind+'.json');p.write_bytes(json_bytes(owner[kind]));p.chmod(0o600);paths.append(p)
                if fault=='changed':paths[0].write_bytes(b'{}')
                if fault=='missing':paths[0].unlink()
                if fault=='symlink':paths[0].unlink();paths[0].symlink_to(paths[1])
                with patch.object(observer.host,'parents'):
                    if fault=='none':self.assertEqual(len(observer.ownership(owners)),2)
                    else:
                        with self.assertRaises((ValueError,OSError)):observer.ownership(owners)

if __name__=='__main__':unittest.main()

