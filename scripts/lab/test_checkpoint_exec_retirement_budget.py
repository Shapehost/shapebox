import hashlib,json,os,tempfile,unittest
from pathlib import Path
from unittest.mock import patch
from checkpoint_exec_retirement_budget import DiskHelperExecBudget,RetiringHelperExecBudget,owner_snapshot

class RetirementBudgetTests(unittest.TestCase):
    def owners(self,root):
        a=dict(id='a'*32,operation_id='b'*32);b=dict(id='c'*32,operation_id='d'*32)
        for m in (a,b):(root/m['operation_id']/'guest-exec').mkdir(parents=True,mode=0o700)
        return a,b
    def intent(self,owner,n):
        p=owner/'guest-exec'/('%032x.intent.json'%n);p.write_text(json.dumps(dict(version=2,exec_id='%032x'%n,command_sha256='e'*64,request_window_unix=1800000000)));p.chmod(0o600)
    def state(self,owner,seq,before,count):
        c=dict(retired_before=before,version=1,retirement_id='%032x'%seq,owner_operation_id=owner.name,node_id='node-a',node_generation_sha256='f'*64,sequence=seq,reject_through_unix=1800000000,entries=[])
        for n in range(count):c['entries'].append(dict(exec_id='%032x'%(before+n+1),command_sha256='e'*64,start_operation_id=owner.name,request_window_unix=1800000000,expires_at='2027-01-15T08:01:00Z',result_sha256='a'*64,status='completed'))
        digest=hashlib.sha256(json.dumps(c,separators=(',',':')).encode()).hexdigest()
        r=dict(retired_count=before+count,version=1,retirement_id=c['retirement_id'],command_sha256=digest,owner_operation_id=owner.name,sequence=seq,reject_through_unix=c['reject_through_unix'],completed_at='2027-01-15T09:00:00Z')
        v=dict(version=1,command=c,receipt=r);d=owner/'exec-retirement';d.mkdir(exist_ok=True,mode=0o700);p=d/'state.json';p.write_text(json.dumps(v));p.chmod(0o600);return v
    def test_disk_retirement_between_calls_and_during_exec(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            a, b = self.owners(root)
            owner = root / a['operation_id']
            for n in (1, 2, 3):
                self.intent(owner, n)
            progress = {}
            budget = DiskHelperExecBudget(root, a, b, 100, progress, deadline=10**12, uid=os.getuid())
            self.assertEqual(progress['scope'], 'disk_reliability_receipt_v2')
            self.assertEqual(progress['cycles'], 100)
            self.assertEqual(progress['owners'][b['id']]['remaining_reserved'], 432)

            (owner / 'guest-exec' / ('%032x.intent.json' % 1)).unlink()
            self.state(owner, 1, 0, 1)
            before = budget.before(a['id'])
            self.assertEqual(before, 3)
            for n in (2, 3):
                (owner / 'guest-exec' / ('%032x.intent.json' % n)).unlink()
            self.state(owner, 2, 1, 2)
            self.intent(owner, 4)
            budget.after(a['id'], before)
            row = progress['owners'][a['id']]
            self.assertEqual((row['initial_live'], row['initial_cumulative']), (3, 3))
            self.assertEqual((row['live_intents'], row['retired_count'], row['cumulative_intents']), (1, 3, 4))
            self.assertEqual((row['issued_requests'], row['remaining_reserved'], row['remaining_helper']), (1, 831, 1023))
            self.assertEqual(budget.before(a['id']), 4)
            with self.assertRaisesRegex(RuntimeError, 'exactly one'):
                budget.after(a['id'], 4)
            (owner / 'guest-exec' / ('%032x.intent.json' % 4)).unlink()
            with self.assertRaisesRegex(RuntimeError, 'unproven deletion'):
                budget.before(a['id'])

    def test_disk_reservation_is_not_replenished_by_retirement(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            a, b = self.owners(root)
            owner = root / b['operation_id']
            progress = {}
            budget = DiskHelperExecBudget(root, a, b, 2, progress, deadline=10**12, uid=os.getuid())
            for n in range(1, 41):
                before = budget.before(b['id'])
                self.intent(owner, n)
                budget.after(b['id'], before)
            for path in (owner / 'guest-exec').iterdir():
                path.unlink()
            self.state(owner, 1, 0, 40)
            with self.assertRaisesRegex(RuntimeError, 'exhausted'):
                budget.before(b['id'])
            self.assertEqual(progress['owners'][b['id']]['remaining_reserved'], 0)
            self.assertEqual(budget.before(a['id']), 0)

    def test_disk_reservation_checks_initial_live_capacity(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            a, b = self.owners(root)
            owner = root / a['operation_id']
            self.state(owner, 1, 0, 1)
            for n in range(2, 194):
                self.intent(owner, n)
            budget = DiskHelperExecBudget(root, a, b, 100, {}, deadline=10**12, uid=os.getuid())
            self.assertEqual(budget.before(a['id']), 193)
            self.intent(owner, 194)
            with self.assertRaisesRegex(RuntimeError, 'Insufficient'):
                DiskHelperExecBudget(root, a, b, 100, {}, deadline=10**12, uid=os.getuid())

    def test_go_canonical_hash_and_consistent_snapshot(self):
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp);a,_=self.owners(root);owner=root/a['operation_id'];v=self.state(owner,1,0,1)
            self.assertEqual(v['receipt']['command_sha256'],'539005499136b776cf6bab966531101b8ba6d42e64e203e35197e4abd2d83618')
            self.assertEqual(owner_snapshot(owner,uid=os.getuid())['retired_count'],1)
            (owner/'exec-retirement'/'state.json').unlink();(owner/'exec-retirement').rmdir();self.intent(owner,1)
            from checkpoint_exec_budget import count_intents
            calls=[]
            def raced(path,**kwargs):
                count=count_intents(path,**kwargs);calls.append(1)
                if len(calls)==1:
                    next((owner/'guest-exec').iterdir()).unlink();self.state(owner,1,0,1)
                return count
            with patch('checkpoint_exec_retirement_budget.count_intents',side_effect=raced):
                sample=owner_snapshot(owner,uid=os.getuid())
            self.assertEqual(sample['cumulative_intents'],1);self.assertEqual(len(calls),2)
    def test_first_directory_waits_for_receipt_even_when_created_during_scan(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            a, _ = self.owners(root)
            owner = root / a['operation_id']
            directory = owner / 'exec-retirement'
            self.intent(owner, 1)
            from checkpoint_exec_budget import count_intents

            def scan(path, **kwargs):
                count = count_intents(path, **kwargs)
                if not directory.exists():
                    directory.mkdir(mode=0o700)
                return count

            def publish(_):
                next((owner / 'guest-exec').iterdir()).unlink()
                self.state(owner, 1, 0, 1)

            with patch('checkpoint_exec_retirement_budget.count_intents', side_effect=scan), \
                    patch('checkpoint_exec_retirement_budget.time.sleep', side_effect=publish) as sleep:
                sample = owner_snapshot(owner, uid=os.getuid())
            self.assertEqual(sleep.call_count, 1)
            self.assertEqual((sample['live_intents'], sample['retired_count']), (0, 1))

    def test_empty_directory_timeout_or_disappearance_is_not_zero_retirement(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            a, _ = self.owners(root)
            owner = root / a['operation_id']
            directory = owner / 'exec-retirement'
            directory.mkdir(mode=0o700)
            with patch('checkpoint_exec_retirement_budget.time.monotonic', side_effect=[0, 0.01]), \
                    patch('checkpoint_exec_retirement_budget.time.sleep') as sleep:
                with self.assertRaisesRegex(RuntimeError, 'stabilize'):
                    owner_snapshot(owner, uid=os.getuid(), deadline=0.01)
                sleep.assert_called_once_with(0.01)
            with patch('checkpoint_exec_retirement_budget.time.sleep', side_effect=lambda _: directory.rmdir()):
                with self.assertRaisesRegex(RuntimeError, 'Missing'):
                    owner_snapshot(owner, uid=os.getuid())

    def test_same_sequence_changed_receipt_with_unchanged_command_is_refused(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            a, b = self.owners(root)
            owner = root / a['operation_id']
            value = self.state(owner, 1, 0, 1)
            budget = DiskHelperExecBudget(root, a, b, 2, {}, deadline=10**12, uid=os.getuid())
            self.assertEqual(budget.before(a['id']), 1)
            value['receipt']['completed_at'] = '2027-01-15T09:00:01Z'
            (owner / 'exec-retirement' / 'state.json').write_text(json.dumps(value))
            with self.assertRaisesRegex(RuntimeError, 'same sequence'):
                budget.before(a['id'])

    def test_strict_reader_error_retried_only_with_changed_retirement(self):
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp);a,_=self.owners(root);owner=root/a['operation_id'];calls=[]
            def raced(path,**kwargs):
                calls.append(1)
                if len(calls)==1:
                    self.state(owner,1,0,1);raise RuntimeError('strict inventory incomplete')
                return 0
            with patch('checkpoint_exec_retirement_budget.count_intents',side_effect=raced):
                self.assertEqual(owner_snapshot(owner,uid=os.getuid())['cumulative_intents'],1)
            self.assertEqual(len(calls),2)
            with patch('checkpoint_exec_retirement_budget.count_intents',side_effect=RuntimeError('strict corruption')):
                with self.assertRaisesRegex(RuntimeError,'strict corruption'):owner_snapshot(owner,uid=os.getuid())
    def test_skipped_batches_preserve_exact_request_accounting(self):
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp);a,b=self.owners(root);owner=root/a['operation_id']
            for n in range(1,129):self.intent(owner,n)
            progress={};budget=RetiringHelperExecBudget(root,a,b,progress,deadline=10**12,uid=os.getuid());before=budget.before(a['id'])
            for f in (owner/'guest-exec').iterdir():f.unlink()
            self.state(owner,2,64,64);self.intent(owner,129);budget.after(a['id'],before)
            sample=progress['owners'][a['id']]
            self.assertEqual((sample['cumulative_intents'],sample['retired_count'],sample['live_intents'],sample['issued_requests']),(129,128,1,1))
            self.assertEqual(budget.before(a['id']),129)
    def test_unproven_deletion_and_counter_regression_refused(self):
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp);a,b=self.owners(root);owner=root/a['operation_id'];self.intent(owner,1)
            budget=RetiringHelperExecBudget(root,a,b,{},deadline=10**12,uid=os.getuid());next((owner/'guest-exec').iterdir()).unlink()
            with self.assertRaisesRegex(RuntimeError,'unproven deletion'):budget.before(a['id'])
            self.state(owner,1,0,1);self.assertEqual(budget.before(a['id']),1)
            (owner/'exec-retirement'/'state.json').unlink();(owner/'exec-retirement').rmdir();self.intent(owner,1)
            with self.assertRaisesRegex(RuntimeError,'regressed'):budget.before(a['id'])
    def test_forged_missing_pending_and_symlink_proofs_refused(self):
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp);a,_=self.owners(root);owner=root/a['operation_id'];v=self.state(owner,1,0,1);p=owner/'exec-retirement'/'state.json'
            v['receipt']['retired_count']=2;p.write_text(json.dumps(v))
            with self.assertRaisesRegex(RuntimeError,'receipt'):owner_snapshot(owner,uid=os.getuid())
            p.unlink()
            with self.assertRaisesRegex(RuntimeError,'stabilize'):owner_snapshot(owner,uid=os.getuid(),deadline=0)
            v=self.state(owner,1,0,1);v.pop('receipt');p.write_text(json.dumps(v))
            with self.assertRaisesRegex(RuntimeError,'stabilize'):owner_snapshot(owner,uid=os.getuid(),deadline=0)
            p.unlink();p.symlink_to('/dev/null')
            with self.assertRaisesRegex(RuntimeError,'inventory'):owner_snapshot(owner,uid=os.getuid())
    def test_capacity_waits_for_receipt_without_changing_total(self):
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp);a,b=self.owners(root);owner=root/a['operation_id']
            for n in range(1,1025):self.intent(owner,n)
            budget=RetiringHelperExecBudget(root,a,b,{},deadline=10**12,uid=os.getuid())
            def retire(_):
                for n in range(1,65):(owner/'guest-exec'/('%032x.intent.json'%n)).unlink()
                self.state(owner,1,0,64)
            with patch('checkpoint_exec_retirement_budget.time.sleep',side_effect=retire) as sleep:
                self.assertEqual(budget.before(a['id']),1024);self.assertEqual(sleep.call_count,1)
            self.intent(owner,1025);budget.after(a['id'],1024)
    def test_deadline_and_unknown_owner_refused(self):
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp);a,b=self.owners(root);owner=root/a['operation_id']
            for n in range(1,1025):self.intent(owner,n)
            budget=RetiringHelperExecBudget(root,a,b,{},deadline=0,uid=os.getuid())
            with self.assertRaisesRegex(RuntimeError,'deadline'):budget.before(a['id'])
            with self.assertRaisesRegex(RuntimeError,'Unbudgeted'):budget.before('e'*32)
if __name__=='__main__':unittest.main()
