import copy
import unittest
from dead_resume_fixture import validate_boundary, validate_inbox
from test_checkpoint_ack_fixture import ArgumentTests


class DeadResumeFixtureTests(unittest.TestCase):
    def test_only_isolated_managed_mode_is_accepted(self):
        p=ArgumentTests()
        flags=['--checkpoint-dead-resume','--managed-checkpoint','--runtime-install-policy','--linux-product-candidate=/unused','--snapshot-initrd=/unused/initrd']
        with self.assertRaisesRegex(RuntimeError,'Wrong host or user'):p.invoke(flags)
        for extra in ('--checkpoint-file-io','--preview-idle','--idle-wake','--checkpoint-resume-ack','--file-stream','--helper-crash-recovery'):
            with self.subTest(extra=extra),self.assertRaises(SystemExit):p.invoke(flags+[extra])
        with self.assertRaises(SystemExit):p.invoke(['--checkpoint-dead-resume'])

    def test_durable_inbox_binds_assignment_without_compacted_work_record(self):
        command={'version':5,'operation_id':'a'*32,'assignment_id':'b'*32,'node_id':'c'*32}
        receipt={'operation_id':'a'*32,'assignment_id':'b'*32,'node_id':'c'*32,'command_sha256':'d'*64,'scope':'assignment_received','executed':False,'received_at':'2026-11-15T00:00:00Z'}
        validate_inbox(command,receipt,copy.deepcopy(command),'d'*64)
        for change in ({'executed':True},{'scope':'runtime_started'},{'assignment_id':'e'*32},{'command_sha256':'f'*64},{'received_at':''}):
            with self.subTest(change=change),self.assertRaises(RuntimeError):validate_inbox(command,dict(receipt,**change),command,'d'*64)

    def test_fault_requires_current_durable_completed_resume(self):
        current={'current_operation_id':'a'*32,'generation':3}
        command={'version':5,'action':'machine.resume','operation_id':'a'*32,'generation':3,'checkpoint_resume':{'manifest_sha256':'b'*64}}
        receipt={'command':command['checkpoint_resume'],'runtime':{'operation_id':'a'*32,'pid':32,'start_ticks':42}}
        checkpoint={'state':'running','resume_command':command,'resume_receipt':receipt}
        self.assertEqual(validate_boundary(current,checkpoint,copy.deepcopy(receipt)),receipt['runtime'])
        mutations=[('state','resuming'),('version',1),('operation_id','c'*32),('generation',4),('action','machine.create')]
        for field,value in mutations:
            changed=copy.deepcopy(checkpoint)
            if field=='state':changed[field]=value
            else:changed['resume_command'][field]=value
            with self.subTest(field=field),self.assertRaises(RuntimeError):validate_boundary(current,changed,receipt)
        wrong=copy.deepcopy(receipt);wrong['runtime']['start_ticks']+=1
        with self.assertRaises(RuntimeError):validate_boundary(current,checkpoint,wrong)

if __name__=='__main__':unittest.main()
