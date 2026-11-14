import ast
import unittest
from pathlib import Path
from unittest.mock import Mock, patch
from idle_wake_fixture import IdleCycles, MaxRuntimeCycle, timestamp, MIN_FREE_BYTES, preflight_storage
from runtime_install_fixture import runtime_contract


class IdleFixtureTests(unittest.TestCase):
    def test_exact_budget_and_default_unchanged(self):
        peak = 2 * (3 * (1024 + 3072 + 64)) + 2 * (3072 + 3072)
        self.assertEqual(peak, 37248)
        idle = runtime_contract('/owned/trust', managed_checkpoint=True, idle_wake=True)
        self.assertEqual(idle['capacity']['disk_mib'], peak)
        self.assertEqual(MIN_FREE_BYTES >> 20, 2*peak+6144+768)
        self.assertEqual(MIN_FREE_BYTES >> 20, 81408)
        self.assertEqual(runtime_contract('/owned/trust', managed_checkpoint=True)['capacity']['disk_mib'], 45056)
        self.assertEqual(runtime_contract('/owned/trust')['capacity']['disk_mib'], 12288)

    def test_free_floor_refuses_insufficient_before_install(self):
        from types import SimpleNamespace
        for free, accepted in ((MIN_FREE_BYTES-1,False),(MIN_FREE_BYTES,True)):
            with patch('idle_wake_fixture.shutil.disk_usage',return_value=SimpleNamespace(free=free)):
                if accepted: preflight_storage()
                else:
                    with self.assertRaisesRegex(RuntimeError,'81408'): preflight_storage()

    def test_max_pair_follows_completed_cleanup_and_has_one_cycle(self):
        self.assertEqual(MaxRuntimeCycle.cycles,1)
        source=(Path(__file__).parent/'linux_product_fixture.py').read_text()
        start=source.index('run_managed_checkpoint(execute=execute')
        fresh=source.index("fresh=[]",start)
        second=source.index('run_managed_checkpoint(execute=fresh_execute',fresh)
        self.assertLess(start,fresh)
        self.assertLess(fresh,second)

    def test_no_clock_mutations_or_fake_activity(self):
        source = (Path(__file__).parent / 'idle_wake_fixture.py').read_text()
        self.assertNotIn('UPDATE ', source)
        self.assertNotIn('INSERT ', source)
        self.assertNotIn('timedelta', source)
        self.assertIn('idle=60', source)
        self.assertIn('maximum=60', source)

    def test_explicit_only_refusal_required_before_resume(self):
        fixture = IdleCycles(request=Mock(),wait=Mock(),state=Mock(),sql=Mock(),
            endpoint='/v1/projects/'+'a'*32+'/machines',machine='b'*32,
            template_id='c'*32,progress={},terminal_wake=lambda:(202,{'status':'resuming'}))
        fixture.status = lambda: {'suspension_reason':'user'}
        cli = Mock()
        with self.assertRaisesRegex(RuntimeError,'explicit-only'):
            fixture.resume(1,cli,{})
        cli.assert_not_called()

    def test_max_runtime_requires_lease_still_live_and_exact_reason(self):
        fixture = IdleCycles(request=Mock(),wait=lambda probe,*a,**kw: probe(),
            state=lambda expected: {'observed_state':expected},sql=Mock(),
            endpoint='/v1/projects/'+'a'*32+'/machines',machine='b'*32,
            template_id='c'*32,progress={},terminal_wake=Mock())
        fixture.lease=lambda ttl: {'expires_at':'2026-01-01T00:05:00Z'}
        fixture.policy=lambda **kw: {'max_runtime_deadline':'2026-01-01T00:01:00Z'}
        fixture.status=lambda: {'suspension_reason':'max_runtime'}
        fixture.checkpoint=lambda: {'id':'d'*32}
        with patch('idle_wake_fixture.time.time',return_value=1767225661):
            self.assertEqual(fixture.suspend(2,Mock(),{}),{'id':'d'*32})
        with patch('idle_wake_fixture.time.time',return_value=1767225901):
            with self.assertRaisesRegex(RuntimeError,'outlived keepalive'):
                fixture.suspend(2,Mock(),{})
        fixture.status=lambda: {'suspension_reason':'idle'}
        with self.assertRaisesRegex(RuntimeError,'Incorrect automatic'):
            fixture.suspend(2,Mock(),{})

    def test_mode_guard_requires_managed_and_rejects_fault_mix(self):
        tree = ast.parse((Path(__file__).parent/'service_split_smoke.py').read_text())
        guards = [ast.unparse(n.test) for n in ast.walk(tree) if isinstance(n,ast.If)]
        self.assertIn('options.idle_wake and (not options.managed_checkpoint or options.checkpoint_resume_ack)',guards)
        strict = next(g for g in guards if g.startswith('options.managed_checkpoint and'))
        self.assertIn("'idle_wake'",strict)

    def test_three_cycles_and_real_timestamp(self):
        self.assertEqual(IdleCycles.cycles,2)
        self.assertEqual(timestamp('2026-01-01T00:00:00Z'),1767225600)

class IdleArgumentTests(unittest.TestCase):
    def test_real_parser_accepts_only_isolated_mode(self):
        from test_checkpoint_ack_fixture import ArgumentTests
        helper = ArgumentTests()
        valid = ['--idle-wake','--managed-checkpoint','--runtime-install-policy',
                 '--linux-product-candidate=/unused/candidate','--snapshot-initrd=/unused/initrd']
        with self.assertRaisesRegex(RuntimeError,'Wrong host or user'):
            helper.invoke(valid)
        for extra in ('--checkpoint-resume-ack','--terminal-relay','--file-stream'):
            with self.subTest(extra=extra), self.assertRaises(SystemExit):
                helper.invoke(valid+[extra])
        with self.assertRaises(SystemExit):
            helper.invoke(['--idle-wake'])

if __name__ == '__main__':
    unittest.main()
