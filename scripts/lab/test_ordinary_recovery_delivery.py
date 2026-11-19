import base64
import copy
import json
import unittest
from unittest.mock import patch

import checkpoint_transition_delivery as d
import ordinary_recovery_delivery as r
import test_checkpoint_transition_delivery as fixture


class StoppedRecoveryTest(unittest.TestCase):
    def setUp(self):
        fixture.DeliveryTest.setUp(self)
        self.cgroup = self.root / 'cgroup'
        p = patch.object(r, 'NODE_CGROUP', self.cgroup); p.start(); self.addCleanup(p.stop)
        p = patch.object(r, 'EXEC_ROOT', self.root / 'private-exec'); p.start(); self.addCleanup(p.stop)
        r.EXEC_ROOT.mkdir()
        p = patch.object(r, 'execution_parent', return_value={'device':1,'inode':2,'mode':0o40755,'uid':0}); p.start(); self.addCleanup(p.stop)
        p = patch.object(r, 'EXEC_BINARY', self.root / 'private-exec' / 'node-agent'); p.start(); self.addCleanup(p.stop)
        p = patch.object(r, 'execution_bindings', side_effect=lambda: r.private_execution_bindings(self.exe) if self.state['Type']=='oneshot' else {'BindReadOnlyPaths': [], 'TemporaryFileSystem': []}); p.start(); self.addCleanup(p.stop)
        self.activation = 'Job=\nTriggeredBy=\n'
        self.original.update(ActiveState='inactive', SubState='dead', MainPID='0')
        self.state = copy.deepcopy(self.original)
        self.c.update(command='ordinary-resume-recovery-deliver', arguments={'operation': 'b'*32, 'command_sha256': 'c'*64}, source_binary_sha256='a'*64, helper_gid=61002, helper_config={'path':'/protected/helper.json','sha256':'d'*64}, boot_id='same-boot')
        self.helper_id.update(MainPID='81', boot_id='same-boot')
        self.helper_state = dict(ExecStart='{ path=' + self.exe + ' ; argv[]=' + self.exe + ' helper-recovery --config /protected/helper.json ; ignore_errors=no ; }')
        for p in [patch.object(r, 'service_bindings', return_value={'LoadCredential':[['node.json','/protected/node.json']], 'BindPaths':[['/state','/var/lib/agents-cloud-node',False,16384]]}), patch.object(r, 'protected_chain'), patch.object(r, 'pin_file'), patch.object(r, 'current_boot', return_value='same-boot'), patch.object(r, 'effective_identity', return_value=(0,61002))]:
            p.start(); self.addCleanup(p.stop)

    def show(self, unit):
        if unit == d.HELPER: return copy.deepcopy(self.helper_state)
        return copy.deepcopy(self.state)

    def identity(self, unit, executable=None):
        self.assertEqual(unit, d.HELPER)
        self.assertEqual(executable, self.exe) if executable is not None else None
        return dict(self.helper_id)

    def ctl(self, *args):
        if args == ('show',d.NODE,'--property=Job,TriggeredBy'): return self.activation
        self.assertNotEqual(args, ('start',d.NODE), 'Must not start ordinary daemon')
        if args == ('stop',d.NODE):
            self.assertEqual(self.state['ActiveState'],'active')
            self.assertEqual(self.state['SubState'],'exited')
            self.assertEqual(self.state['MainPID'],'0')
            self.assertEqual(json.loads((self.work/'receipt.json').read_text())['stage'],'terminal_stop_intent')
        result=fixture.DeliveryTest.ctl(self, *args)
        if args == ('start','--no-block',d.NODE) and self.exit_status=='0':
            self.state.update(ActiveState='active',SubState='exited')
        return result

    def test_preexisting_execution_target_and_namespace_refused(self):
        r.EXEC_BINARY.touch()
        with self.assertRaisesRegex(RuntimeError, 'Preexisting execution namespace'): r.RecoveryDelivery(self.work).run(self.c)
        r.EXEC_BINARY.unlink()
        r.EXEC_BINARY.symlink_to('/missing-recovery-target')
        with self.assertRaisesRegex(RuntimeError, 'Preexisting execution namespace'): r.RecoveryDelivery(self.work).run(self.c)
        r.EXEC_BINARY.unlink()
        with patch.object(r, 'execution_bindings', return_value=r.private_execution_bindings('/foreign')):
            with self.assertRaisesRegex(RuntimeError, 'Preexisting execution namespace'): r.RecoveryDelivery(self.work).run(self.c)
        self.assertFalse(self.calls)

    def test_changed_execution_bind_refused_before_start(self):
        with patch.object(r, 'execution_bindings', side_effect=[{'BindReadOnlyPaths': [], 'TemporaryFileSystem': []}, r.private_execution_bindings('/foreign')]):
            with self.assertRaisesRegex(RuntimeError, 'Recovery execution namespace differs'): r.RecoveryDelivery(self.work).run(self.c)
        self.assertNotIn(('start','--no-block',d.NODE),self.calls)

    def test_success_leaves_original_daemon_stopped(self):
        f = r.RecoveryDelivery(self.work)
        self.assertTrue(f.run(self.c))
        self.assertTrue(f.receipt['node_left_stopped'])
        self.assertEqual(self.state['ActiveState'], 'inactive')
        self.assertFalse(self.override.exists())
        self.assertEqual(self.unit.read_bytes(), self.raw)
        self.assertEqual(self.state['LoadCredential'], self.original['LoadCredential'])
        self.assertEqual(self.calls.count(('start','--no-block',d.NODE)), 1)

    def test_failed_cli_retains_exit_and_leaves_stopped(self):
        self.exit_status = '17'
        f = r.RecoveryDelivery(self.work)
        self.assertFalse(f.run(self.c))
        self.assertEqual(f.receipt['cli_exit']['ExecMainStatus'], '17')
        self.assertTrue(f.receipt['node_left_stopped'])

    def test_lost_reply_restores_without_redelivery(self):
        self.fail_stage = 'after_cli'
        with self.assertRaises(RuntimeError): r.RecoveryDelivery(self.work).run(self.c)
        self.fail_stage = None
        f = r.RecoveryDelivery(self.work); f.recover()
        self.assertTrue(f.receipt['node_left_stopped'])
        self.assertEqual(self.calls.count(('start','--no-block',d.NODE)), 1)

    def test_ordinary_daemon_or_wrong_helper_refused(self):
        self.state.update(ActiveState='active', MainPID='42')
        with self.assertRaisesRegex(RuntimeError, 'remain stopped'): r.RecoveryDelivery(self.work).run(self.c)
        self.state.update(ActiveState='inactive', MainPID='0')
        self.helper_state['ExecStart'] = self.helper_state['ExecStart'].replace('helper-recovery','helper')
        with self.assertRaisesRegex(RuntimeError, 'historical recovery'): r.RecoveryDelivery(self.work).run(self.c)
        self.assertFalse(self.calls)

    def test_wrong_service_group_refused(self):
        with patch.object(r, 'effective_identity', return_value=(0,0)):
            with self.assertRaisesRegex(RuntimeError, 'identity differs'): r.RecoveryDelivery(self.work).run(self.c)
        self.assertFalse(self.calls)

    def test_recovery_never_stops_uncertain_cli_or_uses_old_exit(self):
        self.fail_stage = 'after_cli'
        with self.assertRaises(RuntimeError): r.RecoveryDelivery(self.work).run(self.c)
        self.state.update(ActiveState='activating',MainPID='50')
        with self.assertRaisesRegex(RuntimeError,'remain stopped'): r.RecoveryDelivery(self.work).recover()
        self.state.update(ActiveState='inactive',MainPID='0',ExecMainStartTimestampMonotonic='100')
        with self.assertRaisesRegex(RuntimeError,'exit unknown'): r.RecoveryDelivery(self.work).recover()
        self.assertTrue(self.override.exists())
        self.assertEqual(self.calls.count(('start','--no-block',d.NODE)),1)

    def test_foreign_override_and_changed_boot_refused(self):
        self.fail_stage='after_cli'
        with self.assertRaises(RuntimeError): r.RecoveryDelivery(self.work).run(self.c)
        with patch.object(r,'current_boot',return_value='new-boot'):
            with self.assertRaisesRegex(RuntimeError,'boot changed'): r.RecoveryDelivery(self.work).recover()
        self.override.write_text('[Service]\nExecStart=/foreign\n')
        with self.assertRaisesRegex(RuntimeError,'ownership differs'): r.RecoveryDelivery(self.work).recover()

    def test_crash_after_override_removal_restores_stopped(self):
        original_sync=d.sync_dir
        def fail_after_remove(path):
            if path == self.override.parent and not self.override.exists(): raise RuntimeError('crash after unlink')
            original_sync(path)
        with patch.object(d,'sync_dir',side_effect=fail_after_remove):
            with self.assertRaisesRegex(RuntimeError,'crash after unlink'): r.RecoveryDelivery(self.work).run(self.c)
        f=r.RecoveryDelivery(self.work); f.recover()
        self.assertTrue(f.receipt['node_left_stopped'])
        self.assertEqual(self.calls.count(('start','--no-block',d.NODE)),1)

    def test_pending_job_activation_or_descendants_refused(self):
        for raw in ('Job=7\nTriggeredBy=\n', 'Job=\nTriggeredBy=other.socket\n'):
            self.activation=raw
            with self.assertRaisesRegex(RuntimeError,'pending job'): r.RecoveryDelivery(self.work).run(self.c)
        self.activation='Job=\nTriggeredBy=\n'
        self.cgroup.mkdir()
        (self.cgroup / 'cgroup.events').write_text('populated 1\nfrozen 0\n')
        with self.assertRaisesRegex(RuntimeError,'descendants remain'): r.RecoveryDelivery(self.work).run(self.c)
        self.assertFalse(self.calls)

    def test_changed_effective_credential_binding_refused(self):
        initial={'LoadCredential':[['node.json','/protected/node.json']], 'BindPaths':[['/state','/var/lib/agents-cloud-node',False,16384]]}
        changed={'LoadCredential':[['node.json','/foreign.json']], 'BindPaths':initial['BindPaths']}
        with patch.object(r,'service_bindings',side_effect=[initial,changed]):
            with self.assertRaisesRegex(RuntimeError,'effective credentials/state changed'): r.RecoveryDelivery(self.work).run(self.c)
        self.assertNotIn(('start','--no-block',d.NODE),self.calls)
        self.assertTrue(self.override.exists())

    def test_cleanup_selectors_are_exact(self):
        for command in ('ordinary-resume-cleanup-deliver','ordinary-resume-cleanup-progress','ordinary-resume-cleanup-repair-deliver'):
            q={'operation':'a'*32,'command_sha256':'b'*64}
            expected=['--operation','a'*32,'--command-sha256','b'*64]
            if command.endswith('repair-deliver'):
                q['repair_operation']='c'*32;expected += ['--repair-operation','c'*32]
            self.assertEqual(r.arguments({'command':command,'arguments':q}),expected)
            for bad in (dict(q,admission='d'*32),dict(q,phase='resume'),{k:v for k,v in q.items() if k!='command_sha256'}):
                with self.assertRaises(RuntimeError):r.arguments({'command':command,'arguments':bad})
        with self.assertRaises(RuntimeError):r.arguments({'command':'ordinary-resume-cleanup-repair-deliver','arguments':{'operation':'a'*32,'command_sha256':'b'*64}})

    def test_retained_peer_selectors_are_exact(self):
        for command in ('retained-stop-reconcile', 'retained-delete-deliver'):
            q={'operation':'a'*32,'command_sha256':'b'*64,'admission':'c'*32}
            self.assertEqual(r.arguments({'command':command,'arguments':q}), ['--operation','a'*32,'--command-sha256','b'*64,'--admission','c'*32])
            for bad in (dict(q,admission='../foreign'),dict(q,phase='resume'),{k:v for k,v in q.items() if k!='admission'}):
                with self.assertRaises(RuntimeError):r.arguments({'command':command,'arguments':bad})

    def test_disposal_delivery_selectors_are_exact(self):
        base={'operation':'a'*32,'command_sha256':'b'*64}
        for command in ('ordinary-resume-disposal-deliver','ordinary-resume-disposal-progress'):
            self.assertEqual(r.arguments({'command':command,'arguments':base}),['--operation','a'*32,'--command-sha256','b'*64])
            with self.assertRaises(RuntimeError):r.arguments({'command':command,'arguments':dict(base,repair_operation='c'*32)})
        c={'command':'ordinary-resume-disposal-repair-deliver','arguments':dict(base,repair_operation='c'*32)}
        self.assertEqual(r.arguments(c)[-2:],['--repair-operation','c'*32])
        for bad in ('', 'x'*32, 'c'*32+' --force', None):
            c['arguments']['repair_operation']=bad
            with self.assertRaises(RuntimeError):r.arguments(c)
        with self.assertRaises(RuntimeError):r.arguments({'command':'ordinary-resume-disposal-repair-deliver','arguments':base})

    def test_disposal_repair_uses_same_unit_and_leaves_stopped(self):
        self.c.update(command='ordinary-resume-disposal-repair-deliver',arguments={'operation':'a'*32,'command_sha256':'b'*64,'repair_operation':'c'*32})
        f=r.RecoveryDelivery(self.work)
        self.assertTrue(f.run(self.c))
        override=base64.b64decode(f.receipt['override']).decode()
        self.assertIn('ordinary-resume-disposal-repair-deliver --config '+d.CONFIG,override)
        self.assertIn('--repair-operation '+'c'*32,override)
        # The node unit's exit-77 lists (#472) are emptied for the oneshot.
        lines=override.split('\n')
        self.assertIn('SuccessExitStatus=',lines);self.assertIn('RestartPreventExitStatus=',lines)
        self.assertLess(lines.index('Type=oneshot'),lines.index('SuccessExitStatus='))
        self.assertTrue(f.receipt['node_left_stopped'])
        self.assertEqual(self.state['LoadCredential'],self.original['LoadCredential'])
        self.assertNotIn(('start',d.NODE),self.calls)

    def test_certificate_selectors_are_exact(self):
        self.assertEqual(r.arguments({'command':'certificate-recovery-prepare','arguments':{}}), [])
        self.assertEqual(r.arguments({'command':'certificate-recovery-redeem','arguments':{'ticket_id':'a'*32}}), ['--ticket-file','/var/lib/agents-cloud-node/recovery-ticket-'+'a'*32+'.json'])
        for command, q in [('certificate-recovery-prepare',{'ticket_id':'a'*32}), ('certificate-recovery-redeem',{}), ('certificate-recovery-redeem',{'ticket_id':'../foreign'}), ('certificate-recovery-redeem',{'ticket_id':'a'*32,'token':'secret'}), ('certificate-recovery-redeem',{'ticket_file':'/arbitrary'})]:
            with self.assertRaises(RuntimeError): r.arguments({'command':command,'arguments':q})

    def test_certificate_prepare_uses_installed_closed_unit(self):
        self.c.update(command='certificate-recovery-prepare',arguments={})
        f=r.RecoveryDelivery(self.work)
        self.assertTrue(f.run(self.c))
        self.assertTrue(f.receipt['node_left_stopped'])
        self.assertEqual(self.state['LoadCredential'],self.original['LoadCredential'])
        self.assertIn('certificate-recovery-prepare --config '+d.CONFIG,base64.b64decode(f.receipt['override']).decode())

    def test_exact_repair_selector_and_extra_flags_refused(self):
        c=dict(command='ordinary-resume-recovery-repair-deliver',arguments={'repair':'a'*32,'command_sha256':'b'*64})
        self.assertEqual(r.arguments(c),['--repair','a'*32,'--command-sha256','b'*64])
        c['arguments']['force']=True
        with self.assertRaises(RuntimeError): r.arguments(c)
        c=dict(command='run',arguments={'operation':'a'*32,'command_sha256':'b'*64})
        with self.assertRaises(RuntimeError): r.arguments(c)


if __name__ == '__main__': unittest.main()
