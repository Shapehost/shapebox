import copy
import hashlib
import json
import unittest
from pathlib import Path
from unittest.mock import patch

import graceful_shutdown_fixture as fixture


def proof(positive=True):
    started={'operation_id':'a'*32,'command_sha256':'b'*64,'profile_sha256':'c'*64,'started_at':'2026-11-13T12:00:00Z'}
    stop='d'*32;boot='01234567-89ab-cdef-0123-456789abcdef';epoch='e'*32
    request={'version':1,'stop_operation_id':stop,'start_operation_id':started['operation_id'],'start_command_sha256':started['command_sha256'],'guest_boot_id':boot,'agent_epoch':epoch}
    p={'version':1,**{k:v for k,v in request.items() if k!='version'},'request_sha256':hashlib.sha256(json.dumps(request,separators=(',',':')).encode()).hexdigest(),'guest_accepted':True,'guest_drained':True,'guest_synced':True,'process_exited':True,'outcome':'guest_shutdown_observed' if positive else 'forced_termination','forced':not positive,'exit_code':0 if positive else -1}
    prepared={'root_size':2<<30,'data_size':1<<30}
    if positive:
        for key,size in (('root_filesystem','root_size'),('data_filesystem','data_size')):
            p[key]={'version':1,'scope':'ext4_superblock_clean_v1','block_size':4096,'filesystem_bytes':prepared[size],'uuid':'f'*32,'superblock_sha256':'f'*64,'cleanly_unmounted':True,'checksum_verified':True,'orphans_absent':True,'errors_absent':True}
    status={**started,'state':'stopped','guest_boot_id':boot,'evidence':{'cleanup_verified':True},'shutdown':p}
    return status,started,stop,boot,prepared


class GracefulShutdownTests(unittest.TestCase):
    def test_positive_and_forced_negative_are_distinct(self):
        for positive in (False,True):
            status,started,stop,boot,prepared=proof(positive)
            fixture.validate_proof(status,started,stop,boot,positive,prepared)
            with self.assertRaises(RuntimeError):fixture.validate_proof(status,started,stop,boot,not positive,prepared)

    def test_false_clean_and_wrong_binding_rejected(self):
        status,started,stop,boot,prepared=proof()
        mutations=(lambda p:p.update(stop_operation_id='f'*32),lambda p:p.update(request_sha256='0'*64),lambda p:p.update(guest_synced=False),lambda p:p.update(forced=True),lambda p:p['root_filesystem'].update(filesystem_bytes=4096),lambda p:p['data_filesystem'].update(errors_absent=False))
        for mutate in mutations:
            bad=copy.deepcopy(status);mutate(bad['shutdown'])
            with self.assertRaises(RuntimeError):fixture.validate_proof(bad,started,stop,boot,True,prepared)

    def test_forced_path_cannot_carry_filesystem_proofs(self):
        status,started,stop,boot,prepared=proof(False)
        status['shutdown']['root_filesystem']={}
        with self.assertRaises(RuntimeError):fixture.validate_proof(status,started,stop,boot,False,prepared)

    def instance(self,execute,request=lambda *args:(202,{}),wait=lambda fn,message:fn(),state=lambda *args:None):
        progress={}
        value=fixture.GracefulShutdownFixture(execute=execute,request=request,wait=wait,state=state,roots='/owned',state_directory='/state',node_id='node',endpoint='/v1/projects/p/machines',progress=progress)
        return value,progress

    def test_negative_only_changes_verified_mode_and_restores_after_new_boot(self):
        digest='f'*64;commands=[]
        machine={'id':'machine','generation':1};fresh={'id':'machine','generation':2}
        def execute(argv):
            commands.append(argv)
            if argv[:2]==['/bin/cat','/proc/sys/kernel/random/boot_id']:return 'new-boot\n'
            if len(commands)==1:return digest+'  /usr/bin/systemctl\n'
            return ''
        value,progress=self.instance(execute,state=lambda *args:fresh)
        stops=[];value.stop=lambda *args:stops.append(args)
        current,boot=value.negative(machine,'old-boot')
        self.assertEqual((current,boot),(fresh,'new-boot'));self.assertEqual(stops,[(machine,'old-boot',False)])
        self.assertTrue(progress['systemctl_mode_restored']);self.assertTrue(progress['systemctl_content_unchanged'])
        self.assertIn('chmod 000',commands[1][2]);self.assertIn('test ! -x',commands[1][2]);self.assertEqual(commands[1][-1],digest)
        self.assertIn('chmod 0755',commands[-1][2]);self.assertEqual(commands[-1][-1],digest)

    def test_patterns_bounded_no_explicit_sync_and_exact_readback(self):
        commands=[]
        hashes={path:hashlib.sha256(pattern.encode()*fixture.SIZE).hexdigest() for path,pattern in fixture.FILES}
        def execute(argv):
            commands.append(argv)
            if 'head -c 8388608' in argv[2]:return hashes[argv[-2]]+'  '+argv[-2]+'\n'
            return str(fixture.SIZE)+'\n'+hashes[argv[-1]]+'  '+argv[-1]+'\n'
        value,progress=self.instance(execute)
        value.prepare_writes();value.verify_readback()
        self.assertTrue(progress['completed']);self.assertFalse(progress['pages_proven_dirty']);self.assertFalse(progress['application_consistency'])
        self.assertEqual(len(commands),4)
        for command in commands:self.assertNotIn('sync',command[2])

    def test_stop_requires_bound_durable_completion_and_preserves_failure_proof(self):
        status,started,stop,boot,prepared=proof()
        machine={'id':'machine','generation':2,'operation_id':'a'*32,'current_operation_id':'a'*32}
        value,progress=self.instance(lambda argv:'',request=lambda *args:(202,{'stop':{'operation_id':stop}}),state=lambda *args:machine)
        value.records=lambda machine:(Path('/owned'),started,prepared)
        completion={'operation_id':stop,'create_operation_id':started['operation_id'],'machine_id':'machine','node_id':'node','command_sha256':started['command_sha256'],'observed_state':'stopped','compute_released':True,'reservations_held':True}
        journal={'version':1,'operation_id':started['operation_id'],'stop_operation_id':stop,'status':status,'completion':completion}
        with patch.object(fixture,'private_record',side_effect=[journal,status]):value.stop(machine,boot,True)
        self.assertTrue(progress['positive']['stop_completed'])
        bad=copy.deepcopy(journal);bad['completion']['compute_released']=False
        with patch.object(fixture,'private_record',return_value=bad):
            with self.assertRaises(RuntimeError):value.stop(machine,boot,True)


if __name__=='__main__':unittest.main()
