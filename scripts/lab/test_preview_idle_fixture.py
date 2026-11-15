import unittest
from unittest.mock import Mock, patch
import tempfile
import time
from preview_idle_fixture import PreviewIdleCycle, app_identity, validate_warm_receipt, SUSPENDED, WAKE, validate_ws_observation


class PreviewIdleTests(unittest.TestCase):
    def test_constructor_uses_valid_real_relay_bounds_and_closes_listeners(self):
        with tempfile.TemporaryDirectory() as work, patch('preview_idle_fixture._route',return_value=('127.0.0.1','127.0.0.1')):
            progress={}
            fixture=PreviewIdleCycle(work=work,origin='https://console.control.test:8443',password='unit-test-only',project='a'*32,first={'id':'b'*32,'generation':1},peer={'id':'c'*32},execute=Mock(),request=Mock(),wait=Mock(),state=Mock(),sql=Mock(),endpoint='/v1/projects/'+'a'*32+'/machines',progress=progress,parent_deadline=time.monotonic()+2400,preview_base_origin='https://preview.test:8444')
            try:
                self.assertEqual(len(fixture.relays),2)
                self.assertTrue(all(relay.listener.fileno()>=0 for relay in fixture.relays))
            finally:
                fixture.cleanup()
            self.assertTrue(progress['relays_closed'])
            self.assertTrue(all(relay.listener.fileno()==-1 for relay in fixture.relays))

    def test_inactive_bridge_fails_before_app_or_browser_handoff(self):
        for observations in (['failed\n'],['active\n','inactive\n']):
            fixture=PreviewIdleCycle.__new__(PreviewIdleCycle)
            fixture.first={'id':'a'*32};fixture.peer={'id':'b'*32};fixture.progress={}
            fixture.execute=Mock(side_effect=observations)
            fixture.start_app=Mock();fixture.hold=Mock()
            with self.subTest(observations=observations),self.assertRaisesRegex(RuntimeError,'preview service'):
                fixture.suspend(0,None,{})
            fixture.start_app.assert_not_called();fixture.hold.assert_not_called()
            self.assertNotIn('both_guest_preview_services_active',fixture.progress)
        fixture.execute=Mock(side_effect=['active\n','active\n'])
        fixture.verify_preview_bridges()
        self.assertTrue(fixture.progress['both_guest_preview_services_active'])
        self.assertEqual([call.kwargs['machine_id'] for call in fixture.execute.call_args_list],['a'*32,'b'*32])

    def test_process_proof_requires_pid_ticks_and_canonical_boot(self):
        raw='123\n456\n01234567-89ab-cdef-0123-456789abcdef\n'
        self.assertEqual(app_identity(raw)['start_ticks'],456)
        for bad in ('1\n456\n01234567-89ab-cdef-0123-456789abcdef','123\n0\n01234567-89ab-cdef-0123-456789abcdef','123\n456\nbad'):
            with self.assertRaises((RuntimeError,ValueError)):
                app_identity(bad)

    def test_receipt_preserves_old_route_then_requires_fresh_route(self):
        ws=dict(opened_at='2026-11-15T00:00:00.000Z',last_echo_at='2026-11-15T00:00:05.000Z',closed_at=None,echo_count=2,close_code=None,close_reason_class=None,client_timeout=False,client_max_ms=480000,path='/idle-ws')
        initial={'route_id':'a'*32,'ws_observation':dict(ws)}
        binding=dict(project_id='b'*32,machine_id='c'*32,generation=1,phase='suspended',receipt_id='d'*32)
        receipt=dict(binding,checks={key:True for key in SUSPENDED},route_id='a'*32,preview_host='a'*32+'.preview.test',ws_observation=dict(ws,closed_at='2026-11-15T00:00:06.000Z',close_code=1006,close_reason_class='empty'))
        validate_warm_receipt(receipt,binding,SUSPENDED,initial)
        with self.assertRaises(RuntimeError):
            validate_warm_receipt(dict(receipt,route_id='e'*32),binding,SUSPENDED,initial)
        wake=dict(binding,phase='wake',generation=2)
        current=dict(wake,checks={key:True for key in WAKE},route_id='a'*32,preview_host='a'*32+'.preview.test',ws_observation=dict(ws))
        with self.assertRaises(RuntimeError):validate_warm_receipt(current,wake,WAKE,initial)
        validate_warm_receipt(dict(current,route_id='e'*32),wake,WAKE,initial)
        with self.assertRaises(RuntimeError):validate_warm_receipt(dict(current,token='secret'),wake,WAKE,initial)

    def test_websocket_expiry_or_stale_echo_is_not_suspend_proof(self):
        initial=dict(opened_at='2026-11-15T00:00:00.000Z',last_echo_at='2026-11-15T00:00:05.000Z',closed_at=None,echo_count=2,close_code=None,close_reason_class=None,client_timeout=False,client_max_ms=480000,path='/idle-ws')
        closed=dict(initial,last_echo_at='2026-11-15T00:01:00.000Z',closed_at='2026-11-15T00:01:03.000Z',echo_count=13,close_code=1006,close_reason_class='empty')
        validate_ws_observation(closed,'suspended',initial)
        for override in ({'client_timeout':True},{'last_echo_at':'2026-11-15T00:00:05.000Z'},{'closed_at':'2026-11-15T00:08:00.000Z'},{'echo_count':1},{'opened_at':'2026-11-15T00:00:01.000Z'}):
            with self.subTest(override=override),self.assertRaises(RuntimeError):
                validate_ws_observation(dict(closed,**override),'suspended',initial)

    def test_negative_phase_must_leave_machine_suspended(self):
        f=PreviewIdleCycle.__new__(PreviewIdleCycle)
        f.first={'id':'a'*32,'generation':1};f.hold=Mock();f.state=lambda _:None
        f.policy=Mock()
        with self.assertRaisesRegex(RuntimeError,'Unauthorized preview'):
            f.resume(0,None,{'id':'b'*32})
        f.hold.assert_called_once_with('suspended',f.first)
        f.policy.assert_not_called()

    def test_restarted_app_is_not_warm_continuity(self):
        f=PreviewIdleCycle.__new__(PreviewIdleCycle)
        f.unit=f.marker=f.peer_unit=f.peer_marker='owned'
        f.peer={};f.progress={};f.before={'pid':12,'start_ticks':34};f.peer_before={'pid':56,'start_ticks':78}
        f.observe_app=Mock(side_effect=[{'pid':13,'start_ticks':34},f.peer_before])
        with self.assertRaisesRegex(RuntimeError,'restarted'):
            f.after_resume(0,{})
        self.assertNotIn('warm_application_preserved',f.progress)

    def test_cleanup_attempts_every_relay_and_preserves_failure(self):
        f=PreviewIdleCycle.__new__(PreviewIdleCycle);f.progress={}
        first,second=Mock(),Mock();first.close.side_effect=RuntimeError('owned failure')
        f.relays=[first,second]
        with self.assertRaises(RuntimeError):f.cleanup()
        second.close.assert_called_once()
        self.assertFalse(f.progress['relays_closed'])

    def test_real_parser_isolated_mode(self):
        from test_checkpoint_ack_fixture import ArgumentTests
        helper=ArgumentTests()
        valid=['--preview-idle','--managed-checkpoint','--runtime-install-policy','--linux-product-candidate=/unused/candidate','--snapshot-initrd=/unused/initrd']
        with self.assertRaisesRegex(RuntimeError,'Wrong host or user'):helper.invoke(valid)
        for extra in ('--idle-wake','--checkpoint-resume-ack','--preview-gateway','--file-stream'):
            with self.subTest(extra=extra),self.assertRaises(SystemExit):helper.invoke(valid+[extra])
        with self.assertRaises(SystemExit):helper.invoke(['--preview-idle'])

if __name__=='__main__':unittest.main()
