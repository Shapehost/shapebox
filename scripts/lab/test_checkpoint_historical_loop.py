"""Managed historical-collection loop checks using owned local stubs only."""
import json
import os
import hashlib
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch
import managed_checkpoint_fixture as fixture

BOOT='01234567-89ab-cdef-0123-456789abcdef'

class HistoricalLoopTests(unittest.TestCase):
    def run_loop(self,failure=None, *, tick=lambda seconds: None):
        with tempfile.TemporaryDirectory() as tmp:
            base=Path(tmp)
            first=dict(id='a'*32,operation_id='b'*32,generation=1,assignment_id='c'*32)
            progress,requests,queries,rows={ },[],[],{}
            active={'cycle':-1,'counter':100000,'collected':False}
            runtime=dict(pid=123,start_ticks=456,cgroup_device=28,cgroup_inode=789,operation_id='e'*32)
            strategy=SimpleNamespace(cycles=2,collect_historical=True,progress={},progress_path=base/'progress.json')
            jail=base/first['operation_id']/'persistent-disks'/runtime['operation_id']/'jails'/'firecracker'/runtime['operation_id']/'root'
            jail.mkdir(parents=True)
            files={'memory':jail/'checkpoint-memory.bin','state':jail/'checkpoint-state.bin'}
            artifacts={}
            for kind,path in files.items():
                data=kind.encode()[:1]*4096
                path.write_bytes(data)
                path.chmod(0o444)
                artifacts[kind]=dict(bytes=len(data),sha256=hashlib.sha256(data).hexdigest())
            if failure == 'linked_before':
                os.link(files['memory'], base/'alias')
            def suspend(cycle,cli,current):
                tick(11)
                active['cycle']=cycle
                cid=str(cycle+1)*32
                rows[cid]=dict(id=cid,state='suspended',suspend_receipt=dict(manifest=dict(checkpoint_id=cid,source=dict(guest_boot_id=BOOT),artifacts=artifacts),source_exit=dict(runtime=runtime)))
                return rows[cid]
            def resume(cycle,cli,suspended):
                tick(13)
                row=rows[suspended['id']]
                row.update(state='running',resume_command=dict(version=5,action='machine.resume',checkpoint_resume=dict(manifest=dict(row['suspend_receipt']['manifest'],checkpoint_id='f'*32 if failure=='wrong_id' else row['id']))),resume_receipt=dict(runtime=runtime))
                return row
            strategy.suspend,strategy.resume=suspend,resume
            def after_resume(cycle, current):
                tick(8 + cycle)
                if cycle == 1 and failure == 'after_resume':
                    self.interrupted = progress['cycles']
                    self.durable = json.loads(strategy.progress_path.read_text())['managed_checkpoint']
                    raise RuntimeError('interrupted strategy')

            strategy.after_resume = after_resume
            def execute(argv,**kwargs):
                if len(argv)>2 and 'p=$(cat /run/managed-checkpoint-counter.pid)' in argv[2]:
                    tick(3)
                    active['counter']+=1
                    return '42\n55\n%d\n%s\n1000\n'%(active['counter'],BOOT)
                if argv==['/bin/cat','/proc/sys/kernel/random/boot_id']:
                    tick(5)
                    return BOOT+'\n'
                if argv==['/bin/sleep','2']:
                    tick(2)
                if argv[0]=='/bin/cat':
                    tick(6 if kwargs.get('machine_id') else 4)
                return 'root-marker\ndata-marker\n'
            def state(expected,machine_id=None):return dict(first,generation=active['cycle']+2,assignment_id=str(active['cycle']+4)*32)
            def request(route,body=None):
                requests.append((route,body))
                if route.endswith('/collect'):
                    cid=route.split('/')[-2];active['collected']=True
                    if failure == 'linked_during' and not (base/'alias').exists():
                        os.link(files['state'], base/'alias')
                    if failure in ('backing_replaced','memory_replaced'):
                        # Replace on both admission and replay with identical bytes.
                        target=files['state' if failure=='backing_replaced' else 'memory']
                        other=jail/'other'
                        other.write_bytes(target.read_bytes())
                        other.chmod(0o444)
                        other.replace(target)
                    if failure in files:
                        victim=files[failure]
                        victim.chmod(0o644)
                        victim.write_bytes(b'X'*4096)
                        victim.chmod(0o444)
                    rows[cid].update(state='retired',collect_receipt=dict(artifacts_removed=True,backing_removed=failure!='missing_backing'))
                    command={'operation_id':'e'*32}
                    if failure=='replay' and sum(r[0]==route for r in requests)>1:command={'operation_id':'f'*32}
                    return 202,dict(checkpoint=dict(collect_command=command))
                if body is None:return 200,rows[route.split('/')[-1]]
                return 202,{}
            journal_calls=[]
            def cli(args,**kwargs):
                if args[0]=='journalctl':
                    tick(20)
                    journal_calls.append(args)
                    lines=[]
                    for cid in sorted(rows):
                        lines.append('2026/11/30 12:00:00 '+json.dumps(dict(version=1,event='checkpoint_suspend_timing',checkpoint_id=cid,operation_id='9'*32,command_sha256='8'*64,outcome='completed',stage='receipt',grant_budget_ms=29000,total_ms=1500+int(cid[0]),stages_ms=dict(pause=10,snapshot_create=900+int(cid[0]),receipt=5)),separators=(',',':')))
                    return SimpleNamespace(returncode=0,stdout=('\n'.join(lines)+'\n').encode(),stderr=b'')
                self.assertEqual(args[:2], ['/owned/shapebox', 'user'])
                self.assertEqual(args[3:7], ['--project', 'f'*32, '--timeout', '60s'])
                action=args[2]
                if action=='checkpoint':
                    tick(7)
                    result=rows[args[args.index('--checkpoint')+1]]
                elif action=='checkpoint-delete':
                    for path in files.values():path.unlink(missing_ok=True)
                    cid=str(active['cycle']+1)*32;rows[cid].update(state='retired',cleanup_receipt=dict(artifacts_removed=True));result=dict(checkpoint=rows[cid])
                else:raise AssertionError(action)
                return SimpleNamespace(returncode=0,stdout=json.dumps(result).encode(),stderr=b'')
            original_read,original_stat=Path.read_text,Path.stat
            def read(path,*args,**kwargs):
                if str(path)=='/proc/123/stat':return '123 (owned process) '+' '.join(['S']+['0']*18+[str(457 if failure=='pid_reused' else 456)])
                if str(path)=='/proc/123/cgroup':return '0::/owned\n'
                if str(path) in ('/sys/fs/cgroup/owned/memory.current','/sys/fs/cgroup/owned/memory.peak'):return '1024\n'
                return original_read(path,*args,**kwargs)
            def stat_path(path,*args,**kwargs):
                if str(path)=='/sys/fs/cgroup/owned':return SimpleNamespace(st_dev=28,st_ino=790 if failure=='cgroup_replaced' else 789)
                return original_stat(path,*args,**kwargs)
            expected_uid = files['memory'].stat().st_uid + int(failure == 'foreign_owner')
            with patch.object(fixture, 'BACKING_UID', expected_uid), patch.object(fixture.subprocess,'run',side_effect=cli),patch.object(fixture,'exited',return_value=True),patch.object(fixture.time,'time',return_value=1000),patch.object(Path,'read_text',read),patch.object(Path,'stat',stat_path):
                fixture.run(execute=execute,request=request,wait=lambda fn,*args,**kwargs:fn(),state=state,roots=base,endpoint='/machines',project='f'*32,first=first,peer={'id':'d'*32},vmctl='/owned/shapebox',common=[],sql=queries.append,progress=progress,cycle_strategy=strategy)
            self.journal_calls=journal_calls
            return progress,requests,queries,json.loads(strategy.progress_path.read_text())
    def test_collects_previous_only_and_persists_final_completion(self):
        progress,requests,queries,saved=self.run_loop()
        self.assertTrue(progress['completed']);self.assertTrue(saved['managed_checkpoint']['completed'])
        self.assertEqual(len(progress['cycles']),2)
        self.assertEqual(progress['backing_check'], 'sha256-v1')
        for row in saved['managed_checkpoint']['cycles']:
            timing = row['timing_seconds']
            self.assertTrue(all(v >= 0 for v in row['verification_seconds'].values()))
            self.assertAlmostEqual(sum(row['verification_seconds'].values()),
                                   timing['ready_and_verified'] - timing['suspend'] - timing['resume'])
            self.assertIs(row['backing_rehashed'], True)
            self.assertGreaterEqual(row['timing_seconds']['backing_rehash'], 0)
        self.assertEqual([route for route,body in requests if route.endswith('/collect')],['/v1/projects/'+'f'*32+'/checkpoints/'+'1'*32+'/collect']*2)
        self.assertNotIn('previous_collection',progress['cycles'][0])
        self.assertTrue(progress['cycles'][1]['previous_collection']['backing_removed'])
        self.assertEqual(progress['cycles'][1]['runtime_memory']['cgroup_inode'],789)
        self.assertIn('collection',progress['cycles'][1]['timing_seconds'])
        self.assertTrue(any("checkpoint_id='"+'2'*32+"' AND released_at IS NULL" in query for query in queries))
    def test_verification_intervals_track_actual_calls_and_exclude_journal(self):
        elapsed = 0

        def tick(seconds):
            nonlocal elapsed
            elapsed += seconds

        with patch.object(fixture.time, 'monotonic', side_effect=lambda: elapsed):
            progress, _, _, saved = self.run_loop(tick=tick)
        for i, row in enumerate(saved['managed_checkpoint']['cycles']):
            probes = row['verification_seconds']
            self.assertEqual(probes, dict(incarnation=0, guest_sleep=2, counter=3, primary_markers=4,
                                          peer_boot=5, peer_markers=6, receipt=7, bookkeeping=0,
                                          strategy_after_resume=8+i))
            self.assertEqual(probes, progress['cycles'][i]['verification_seconds'])
            timing = row['timing_seconds']
            self.assertEqual(timing['suspend'], 11)
            # The existing suspended-to-running interval includes both peer probes.
            self.assertEqual(timing['resume'], 13 + 5 + 6)
            self.assertEqual(timing['ready_and_verified'], 11 + 24 + sum(probes.values()))

    def test_interrupted_strategy_cannot_publish_partial_verification(self):
        with self.assertRaisesRegex(RuntimeError, 'interrupted strategy'):
            self.run_loop('after_resume')
        self.assertIn('verification_seconds', self.interrupted[0])
        self.assertNotIn('verification_seconds', self.interrupted[1])
        self.assertNotIn('timing_seconds', self.interrupted[1])
        self.assertEqual(self.durable['stage'], 'resume_2')
        self.assertEqual(self.durable['cycles'], self.interrupted[:1])

    def test_records_helper_suspend_timing_per_cycle_and_summary(self):
        progress,requests,queries,saved=self.run_loop()
        # One read-only journal read per cycle, from one second before the cycle began.
        self.assertEqual(self.journal_calls,[['journalctl','-u','shapebox-helper.service','-o','cat','--no-pager','-q','--since','@999']]*2)
        first,second=(c['suspend_timing'] for c in progress['cycles'])
        self.assertEqual((first['available'],first['snapshot_create_ms'],first['total_ms'],first['grant_headroom_ms']),(True,901,1501,27499))
        self.assertEqual(second['snapshot_create_ms'],902)
        self.assertEqual(progress['suspend_timing_summary'],dict(cycles=2,timed_cycles=2,snapshot_create_ms=dict(min=901,median=901,max=902),max_total_ms=1502,min_grant_headroom_ms=27498))
        self.assertEqual(saved['managed_checkpoint']['suspend_timing_summary'],progress['suspend_timing_summary'])
    def test_missing_removal_proof_rejected(self):
        with self.assertRaisesRegex(RuntimeError,'typed removal proof'):self.run_loop('missing_backing')
    def test_changed_replay_rejected(self):
        with self.assertRaisesRegex(RuntimeError,'replay changed command'):self.run_loop('replay')
    def test_pid_reuse_rejected(self):
        with self.assertRaisesRegex(RuntimeError,'runtime identity changed'):self.run_loop('pid_reused')
    def test_cgroup_replacement_rejected(self):
        with self.assertRaisesRegex(RuntimeError,'cgroup changed'):self.run_loop('cgroup_replaced')
    def test_wrong_checkpoint_refused(self):
        with self.assertRaisesRegex(RuntimeError,'Backing checkpoint identity'):
            self.run_loop('wrong_id')

    def test_same_size_corruption_after_collection(self):
        for kind in ('memory','state'):
            with self.subTest(kind=kind), self.assertRaisesRegex(RuntimeError,'backing digest'):
                self.run_loop(kind)

    def test_foreign_backing_owner_refused(self):
        self.assertEqual(fixture.BACKING_UID, 0)
        with self.assertRaisesRegex(RuntimeError, 'Current immutable backing'):
            self.run_loop('foreign_owner')

    def test_backing_alias_refused_before_and_after_collection(self):
        for failure in ('linked_before', 'linked_during'):
            with self.subTest(failure=failure), self.assertRaisesRegex(RuntimeError,'Current immutable backing'):
                self.run_loop(failure)

    def test_current_backing_replacement_rejected(self):
        for failure in ('backing_replaced','memory_replaced'):
            with self.subTest(failure=failure), self.assertRaisesRegex(RuntimeError,'current immutable backing'):
                self.run_loop(failure)

if __name__=='__main__':unittest.main()
