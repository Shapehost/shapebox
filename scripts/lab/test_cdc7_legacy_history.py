import copy
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch
import retire_unaccepted_network_witness as r
from network_endpoint_transition import Host,OLD_RUN,TRANSITIONS,json_bytes,digest,read_file

ACTIVE='5ad656aafa6c8b5a0960ae1d41f24a7a'
ROLLED='68a7787ae9a77155f9b1de5a9e41810f'

class HistoryTests(unittest.TestCase):
    def fixture(self,root):
        host=r.UnacceptedHost(root.resolve(),os.geteuid(),os.getegid())
        parent=host.path(TRANSITIONS);parent.mkdir(parents=True,mode=0o700)
        machine=host.path('/etc/machine-id');machine.parent.mkdir(parents=True);machine.write_text('1'*32)
        for run in (ACTIVE,ROLLED):(parent/run).mkdir(mode=0o700)
        state=parent/ACTIVE/'old-state';state.mkdir(mode=0o700)
        lock=state/'owner.lock';lock.touch(mode=0o600);st=lock.stat()
        journal=dict(version=1,payload_bytes=32768,sequence=0,max_sequence=100000,run_id=OLD_RUN,lock_device=st.st_dev,lock_inode=st.st_ino)
        (state/'state.json').write_bytes(json_bytes(journal));(state/'state.json').chmod(0o600)
        observed=Host.state(host,state)
        initial=dict(run_id=ACTIVE,sequence=0,max_sequence=200000,journal_sha256='a'*64,state_device=77,state_inode=88,lock_device=77,lock_inode=89)
        consumed=dict(run_id=ACTIVE,directory_device=77,directory_inode=88,lock_device=77,lock_inode=89)
        pins={}
        for run in (ACTIVE,ROLLED):
            unit=b'[Service]\n';plan=dict(version=1,old_run_id=OLD_RUN,new_run_id=run,old_unit_sha256=digest(unit))
            baseline=dict(version=1,machine_id='1'*32,plan_sha256=digest(json_bytes(plan)),state=observed)
            phase=dict(phase='active' if run==ACTIVE else 'rolled_back',state=initial if run==ACTIVE else observed)
            raw={'phase.json':json_bytes(phase),'plan.json':json_bytes(plan),'baseline.json':json_bytes(baseline),'old.service':unit}
            pins[run]={n:digest(v) for n,v in raw.items()}
            for n,v in raw.items():(parent/run/n).write_bytes(v);(parent/run/n).chmod(0o600)
        for name in ('failed-'+ACTIVE,'failed-'+r.prior.RUN):(parent/name).mkdir(mode=0o700)
        return host,parent,pins,consumed

    def test_exact_history_and_unknown_or_incomplete_refusals(self):
        for fault in (None,'unknown','tamper','symlink','extra_file','lock_replaced','legacy_state','consumed_lineage','foreign_machine','semantic_phase'):
            with self.subTest(fault=fault),tempfile.TemporaryDirectory() as d:
                host,parent,pins,current=self.fixture(Path(d))
                if fault=='unknown':(parent/'unknown').mkdir(mode=0o700)
                if fault=='tamper':(parent/ACTIVE/'phase.json').write_bytes(b'{}')
                if fault=='symlink':
                    p=parent/ROLLED/'old.service';p.unlink();p.symlink_to(parent/ACTIVE/'old.service')
                if fault=='extra_file':(parent/ROLLED/'phase.json.pending').touch()
                if fault=='lock_replaced':
                    p=parent/ACTIVE/'old-state/owner.lock';p.rename(p.with_name('preserved'));p.touch(mode=0o600);p.with_name('preserved').unlink()
                if fault=='legacy_state':(parent/ACTIVE/'old-state/state.json').write_bytes(b'{}')
                if fault=='consumed_lineage':current['lock_inode']+=1
                if fault=='foreign_machine':host.path('/etc/machine-id').write_text('2'*32)
                if fault=='semantic_phase':
                    p=parent/ROLLED/'phase.json';raw=json_bytes(dict(phase='prepared',state={}));p.write_bytes(raw);pins[ROLLED]['phase.json']=digest(raw)
                with patch.object(r,'legacy_pins',return_value=pins),patch.object(r,'protected_package_path'),patch.object(r,'read_file',side_effect=lambda p,n,uid=None:read_file(p,n,os.geteuid())),patch.object(r,'read_credential',return_value=b'd'*64),patch.object(host,'state_for',return_value=current),patch.object(host,'prior_chain'):
                    if fault:
                        with self.assertRaises((RuntimeError,ValueError,KeyError,OSError)):host.no_pending_transition(parent)
                    else:host.no_pending_transition(parent)

if __name__=='__main__':unittest.main()
