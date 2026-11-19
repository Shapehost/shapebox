import base64
import copy
import hashlib
import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

import checkpoint_transition_delivery as f


class DeliveryTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name).resolve()
        self.root.chmod(0o700)
        self.work = self.root / 'work'; self.work.mkdir(mode=0o700)
        self.unit = self.root / f.NODE
        self.raw = b'[Service]\nType=simple\nRestart=on-failure\nLoadCredential=node.json:/protected/node.json\nBindPaths=/state:/var/lib/agents-cloud-node\n'
        self.unit.write_bytes(self.raw)
        self.override = self.root / (f.NODE + '.d') / '95-m5-delivery.conf'
        self.exe = '/opt/agents-cloud-services/releases/' + 'a' * 64 + '/node-agent'
        self.c = dict(version=1, node_binary_sha256='a' * 64, node_unit_sha256=f.digest(self.raw), binary=self.exe, command='checkpoint-transition-accept', arguments={'preparation':'b'*32,'evidence_sha256':'c'*64})
        self.original = dict.fromkeys(f.PROPERTIES, '')
        self.original.update(FragmentPath=str(self.unit), Type='simple', Restart='on-failure', MainPID='42', ActiveState='active', SubState='running', LoadCredential='node.json:/protected/node.json', BindPaths='/state:/var/lib/agents-cloud-node', ExecStart='{ path=' + self.exe + ' ; argv[]=' + self.exe + ' run --ensure-enrolled --config ' + f.CONFIG + ' ; ignore_errors=no ; start_time=old ; pid=42 ; }', ExecMainCode='0', ExecMainStatus='0', ExecMainStartTimestampMonotonic='100')
        self.state = copy.deepcopy(self.original)
        self.calls = []
        self.exit_status = '0'
        self.fail_stage = None
        self.helper_id = {'pid':'81', 'start':'200', 'binary':'helper'}
        self.patches = [patch.object(f, 'UNIT', self.unit), patch.object(f, 'OVERRIDE', self.override), patch.object(f, 'unit_bytes', lambda:self.unit.read_bytes()), patch.object(f, 'binary', lambda *a:None), patch.object(f, 'show', self.show), patch.object(f, 'ctl', self.ctl), patch.object(f, 'identity', self.identity)]
        for p in self.patches:
            p.start(); self.addCleanup(p.stop)

    def show(self, unit):
        self.assertEqual(unit, f.NODE)
        return copy.deepcopy(self.state)

    def identity(self, unit, executable=None):
        if unit == f.HELPER: return dict(self.helper_id)
        self.assertEqual(executable, self.exe)
        self.assertEqual(self.state['ActiveState'], 'active')
        return {'node':'original'}

    def ctl(self, *args):
        self.calls.append(args)
        self.assertNotIn(f.HELPER, args, 'Wrapper must never control helper')
        if args == ('stop', f.NODE):
            self.state.update(ActiveState='inactive', SubState='dead', MainPID='0')
        elif args == ('daemon-reload',):
            if self.override.exists():
                self.state.update(Type='oneshot', Restart='no', DropInPaths=str(self.override))
                if self.c['command'] == 'checkpoint-transition-evidence':
                    self.state['LoadCredential'] = self.original['LoadCredential'] + ' transition-input.json:' + str(self.work / 'input.json')
            else:
                self.state.update({k:self.original[k] for k in (*f.BINDINGS, 'DropInPaths', 'Type', 'Restart', 'ExecStart')})
        elif args == ('start', '--no-block', f.NODE):
            receipt = json.loads((self.work / 'receipt.json').read_text())
            self.assertEqual(receipt['stage'], 'cli_start_intent')
            self.assertEqual(self.state['Restart'], 'no')
            self.assertEqual(self.state['Type'], 'oneshot')
            (self.work / 'output.json').write_text('{"accepted":true}\n')
            self.state.update(ActiveState='inactive' if self.exit_status == '0' else 'failed', MainPID='0', ExecMainCode='1', ExecMainStatus=self.exit_status, Result='success' if self.exit_status == '0' else 'exit-code', InvocationID='new-cli', ExecMainStartTimestampMonotonic='200')
            if self.fail_stage == 'after_cli': raise RuntimeError('simulated wrapper crash')
        elif args == ('start', f.NODE):
            receipt = json.loads((self.work / 'receipt.json').read_text())
            self.assertEqual(receipt['stage'], 'daemon_start_intent')
            if self.exit_status != '0': self.assertEqual(receipt['cli_exit']['ExecMainStatus'], self.exit_status)
            self.assertFalse(self.override.exists())
            self.state.update(ActiveState='active', SubState='running', MainPID='43')
        else: self.fail('Unexpected systemctl operation ' + repr(args))
        return ''

    def test_success_preserves_original_and_restores_bindings(self):
        d = f.Delivery(self.work)
        self.assertTrue(d.run(self.c))
        self.assertEqual(self.unit.read_bytes(), self.raw)
        self.assertEqual((self.work / 'original-unit').read_bytes(), self.raw)
        self.assertTrue(d.receipt['daemon_restored'])
        self.assertEqual(d.receipt['cli_exit']['InvocationID'], 'new-cli')
        self.assertEqual(self.state['LoadCredential'], self.original['LoadCredential'])
        self.assertFalse(self.override.parent.exists())
        override = base64.b64decode(d.receipt['override']).decode().split('\n')
        self.assertIn('Restart=no', override)
        # The drop-in empties the node unit's exit-77 lists (#472), so a oneshot
        # command that exits 77 is a failure, not Result=success.
        self.assertIn('SuccessExitStatus=', override)
        self.assertIn('RestartPreventExitStatus=', override)
        self.assertFalse([l for l in override if l.startswith(('SuccessExitStatus=', 'RestartPreventExitStatus=')) and '=' != l[-1]])

    def test_failed_cli_exit_is_recorded_before_daemon_restart(self):
        self.exit_status = '17'
        d = f.Delivery(self.work)
        self.assertFalse(d.run(self.c))
        self.assertEqual(d.receipt['cli_exit']['ExecMainStatus'], '17')
        self.assertTrue(d.receipt['daemon_restored'])

    def test_crash_after_command_exit_explicit_recovery_never_redelivers(self):
        self.fail_stage = 'after_cli'
        with self.assertRaisesRegex(RuntimeError, 'simulated'): f.Delivery(self.work).run(self.c)
        self.assertTrue(self.override.exists())
        self.fail_stage = None
        d = f.Delivery(self.work); d.recover()
        self.assertTrue(d.receipt['daemon_restored'])
        self.assertEqual(sum(x == ('start', '--no-block', f.NODE) for x in self.calls), 1)

    def test_unknown_execution_exit_is_not_inferred_from_previous_daemon(self):
        self.fail_stage = 'after_cli'
        with self.assertRaises(RuntimeError): f.Delivery(self.work).run(self.c)
        self.state['ExecMainStartTimestampMonotonic'] = '100'
        count = len(self.calls)
        with self.assertRaisesRegex(RuntimeError, 'exit unknown'): f.Delivery(self.work).recover()
        self.assertEqual(len(self.calls), count)
        self.assertTrue(self.override.exists())

    def test_running_or_foreign_partial_state_is_retained(self):
        self.fail_stage = 'after_cli'
        with self.assertRaises(RuntimeError): f.Delivery(self.work).run(self.c)
        self.state.update(ActiveState='activating', MainPID='55')
        with self.assertRaisesRegex(RuntimeError, 'will not stop'): f.Delivery(self.work).recover()
        self.state.update(ActiveState='inactive', MainPID='0')
        self.override.write_text('[Service]\nExecStart=/other\n')
        with self.assertRaisesRegex(RuntimeError, 'ownership'): f.Delivery(self.work).recover()
        self.assertNotIn(('start', f.NODE), self.calls)

    def test_foreign_dropin_and_unit_changes_refuse_before_stop(self):
        self.state['DropInPaths'] = '/foreign.conf'
        with self.assertRaises(RuntimeError): f.Delivery(self.work).run(self.c)
        self.assertFalse(self.calls)
        self.state['DropInPaths'] = ''
        self.unit.write_bytes(b'changed')
        with self.assertRaises(RuntimeError): f.Delivery(self.work).run(self.c)
        self.assertFalse(self.calls)

    def test_helper_change_blocks_restoration_without_killing_it(self):
        self.fail_stage = 'after_cli'
        with self.assertRaises(RuntimeError): f.Delivery(self.work).run(self.c)
        self.helper_id['pid'] = 'new'
        with self.assertRaisesRegex(RuntimeError, 'Helper changed'): f.Delivery(self.work).recover()
        self.assertTrue(self.override.exists())

    def test_evidence_credential_is_copied_and_original_bindings_restored(self):
        source = self.root / 'evidence.json'; source.write_text('{}'); source.chmod(0o600)
        self.c.update(command='checkpoint-transition-evidence', arguments={'input_file':str(source)})
        d = f.Delivery(self.work)
        self.assertTrue(d.run(self.c))
        self.assertEqual((self.work / 'input.json').read_bytes(), b'{}')
        raw = base64.b64decode(d.receipt['override']).decode()
        self.assertIn('LoadCredential=transition-input.json:', raw)
        self.assertNotIn('LoadCredential=\n', raw)
        self.assertNotIn('BindPaths=', raw)

    def test_interrupted_install_and_removal_restore_only_owned_state(self):
        for boundary in ('install', 'remove'):
            with self.subTest(boundary=boundary):
                work = self.root / ('work-' + boundary); work.mkdir(mode=0o700)
                self.work = work
                self.state = copy.deepcopy(self.original)
                original_ctl = self.ctl
                failed = [False]
                def fail_reload(*args):
                    if args == ('daemon-reload',) and not failed[0] and self.override.exists() == (boundary == 'install'):
                        failed[0] = True
                        raise RuntimeError('reload interrupted')
                    return original_ctl(*args)
                with patch.object(f, 'ctl', fail_reload), self.assertRaisesRegex(RuntimeError, 'reload interrupted'):
                    f.Delivery(work).run(self.c)
                d = f.Delivery(work); d.recover()
                self.assertTrue(d.receipt['daemon_restored'])
                if boundary == 'install': self.assertIsNone(d.receipt['cli_exit'])
                else: self.assertEqual(d.receipt['cli_exit']['ExecMainStatus'], '0')

    def test_lifecycle_hooks_refuse_before_any_mutation(self):
        raw = self.raw + b'ExecStop=/unexpected\n'
        self.unit.write_bytes(raw); self.c['node_unit_sha256'] = f.digest(raw)
        with self.assertRaisesRegex(RuntimeError, 'lifecycle hooks'): f.Delivery(self.work).run(self.c)
        self.assertFalse(self.calls)

    def test_ordinary_retirement_delivery_has_separate_phase_allowlist(self):
        q = {'phase':'resume-retirement', 'operation':'b'*32, 'command_sha256':'c'*64}
        self.c.update(command='checkpoint-recovery-deliver', arguments=q)
        self.assertTrue(f.Delivery(self.work).run(self.c))
        q['phase'] = 'transition-terminal'
        with self.assertRaises(RuntimeError): f.arguments(self.c)
        self.c['command'] = 'checkpoint-transition-deliver'
        q['phase'] = 'resume-retirement'
        with self.assertRaises(RuntimeError): f.arguments(self.c)

    def test_ordinary_recovery_exact_arguments_and_same_unit(self):
        q = {'operation':'b'*32, 'command_sha256':'c'*64}
        self.c.update(command='ordinary-resume-recovery-deliver', arguments=q)
        d = f.Delivery(self.work)
        self.assertTrue(d.run(self.c))
        raw = base64.b64decode(d.receipt['override']).decode()
        self.assertIn('ordinary-resume-recovery-deliver', raw)
        self.assertIn('--operation', raw)
        self.assertIn('b'*32, raw)
        self.assertIn('--command-sha256', raw)
        self.assertNotIn('--phase', raw)
        self.assertNotIn('LoadCredential=', raw)
        self.assertNotIn('BindPaths=', raw)
        self.assertTrue(d.receipt['daemon_restored'])
        self.assertEqual(self.state['LoadCredential'], self.original['LoadCredential'])
        self.assertEqual(f.arguments(self.c), ['--operation', 'b'*32, '--command-sha256', 'c'*64])
        for extra in ('phase', 'repair', 'ensure_enrolled'):
            with self.assertRaises(RuntimeError):
                f.arguments(dict(command=self.c['command'], arguments=q | {extra:'forbidden'}))

    def test_selector_allowlist_refuses_arbitrary_command_flags_and_injection(self):
        for command, arguments in [('run', {}), ('checkpoint-transition-resume', {'checkpoint':'b'*32,'command_sha256':'c'*64,'force':True}), ('checkpoint-transition-deliver', {'phase':'start','operation':'b'*32,'command_sha256':'c'*64})]:
            with self.subTest(command=command), self.assertRaises(RuntimeError):
                f.arguments(dict(command=command, arguments=arguments))
        with self.assertRaises(RuntimeError): f.quoted('/path/%n')


if __name__ == '__main__':
    unittest.main()
