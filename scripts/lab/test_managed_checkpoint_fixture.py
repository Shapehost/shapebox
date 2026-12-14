import ast
import unittest
from pathlib import Path
from unittest import mock
import managed_checkpoint_fixture as fixture

class ManagedCheckpointFixtureTests(unittest.TestCase):
    def test_replay_needs_both_exact_cli_pairs_in_this_cycle(self):
        command = {'operation_id': 'op'}
        calls = {'suspend': [('s', 'cid')] * 2, 'resume': [('r', command)] * 2}
        self.assertTrue(fixture.exact_key_replay(calls, 'cid', dict(command)))
        for action in calls:
            first = calls[action][0]
            for replies in ([], [first], [first, ('different', first[1])],
                            [first, (first[0], 'different')], [(None, first[1])] * 2):
                with self.subTest(action=action, replies=replies):
                    self.assertFalse(fixture.exact_key_replay(
                        {**calls, action: replies}, 'cid', command))
        self.assertFalse(fixture.exact_key_replay(calls, 'other', command))
        self.assertFalse(fixture.exact_key_replay(calls, 'cid', {'operation_id': 'other'}))

    def test_replay_preserves_command_field_types_but_ignores_object_order(self):
        command = {'version': 5, 'identity': {'generation': 1}}
        reordered = {'identity': {'generation': 1}, 'version': 5}
        for reply, expected in ((reordered, True), (dict(command, version=5.0), False),
                                (dict(command, identity={'generation': True}), False)):
            with self.subTest(reply=reply):
                calls = {'suspend': [('s', 'cid')] * 2,
                         'resume': [('r', command), ('r', reply)]}
                self.assertIs(fixture.exact_key_replay(calls, 'cid', command), expected)

    def test_running_counter_identity_and_memory_value(self):
        before=fixture.counter_observation('101\n400\n5\n01234567-89ab-cdef-0123-456789abcdef\n1000\n')
        after=dict(before,value=8,unix_time=1005)
        fixture.validate_continuity(before,after)
        for key,value in [('pid',102),('start_ticks',401),('boot_id','other'),('value',1),('unix_time',999)]:
            with self.subTest(key=key),self.assertRaises(RuntimeError):
                fixture.validate_continuity(before,dict(after,**{key:value}))
    def test_counter_requires_actual_positive_process_metadata(self):
        for raw in ('', '1\n2\n3\n01234567-89ab-cdef-0123-456789abcdef\n4', '2\n3\n0\n01234567-89ab-cdef-0123-456789abcdef\n4'):
            with self.assertRaises(RuntimeError):fixture.counter_observation(raw)
    def test_exit_checks_start_ticks_not_pid_absence_only(self):
        # Linux /proc stat tail begins field3; starttime field22 is index19.
        tail=['S']+['0']*18+['123']
        with mock.patch.object(Path,'read_text',return_value='99 (owned process) '+' '.join(tail)):
            self.assertFalse(fixture.exited({'pid':99,'start_ticks':123}))
            self.assertTrue(fixture.exited({'pid':99,'start_ticks':124}))
        with mock.patch.object(Path,'read_text',side_effect=PermissionError):
            with self.assertRaises(PermissionError):fixture.exited({'pid':99,'start_ticks':123})
    def test_callback_is_wired_to_opt_in_and_before_network_flow(self):
        source=(Path(__file__).parent/'service_split_smoke.py').read_text()
        tree=ast.parse(source)
        calls=[n for n in ast.walk(tree) if isinstance(n,ast.Call) and isinstance(n.func,ast.Name) and n.func.id=='run_linux_product']
        self.assertTrue(calls)
        self.assertTrue(any(k.arg=='managed_checkpoint' for k in calls[0].keywords))
        source=(Path(__file__).parent/'linux_product_fixture.py').read_text()
        self.assertLess(source.index('run_managed_checkpoint(execute='),source.index("'peer_network_isolation'"))
    def test_counter_script_is_not_expanded_by_systemd(self):
        captured=[]
        class Captured(Exception):pass
        def execute(argv,**kwargs):
            captured.append(argv)
            raise Captured()
        with self.assertRaises(Captured):
            fixture.run(execute=execute,request=None,wait=None,state=None,roots=Path('/owned'),endpoint='',project='a'*32,first={'id':'b'*32,'operation_id':'c'*32},peer={'id':'d'*32},vmctl=None,common=[],sql=None,progress={})
        script=captured[0][2]
        self.assertIn("<<'COUNTER_SCRIPT'",script)
        self.assertIn('n=100000;',script)
        invocation=script.split('COUNTER_SCRIPT\n',1)[1]
        self.assertIn('/bin/sh /run/managed-checkpoint-counter.sh',invocation)
        self.assertNotIn('$$',invocation)
        self.assertNotIn('/bin/sh -c',invocation)
    def test_owned_forwarding_lifecycle_is_guarded_for_checkpoint_mode(self):
        tree=ast.parse((Path(__file__).parent/'service_split_smoke.py').read_text())
        required={'forwarding_preflight','configure_forwarding','record_forwarding','forwarding_cleanup_with_runtime_proof'}
        found=set()
        def walk(node,guards):
            if isinstance(node,ast.If):
                for child in node.body:walk(child,guards+[ast.unparse(node.test)])
                for child in node.orelse:walk(child,guards)
                return
            if isinstance(node,ast.Call) and isinstance(node.func,ast.Name) and node.func.id in required:
                self.assertTrue(any('options.managed_checkpoint' in g for g in guards),node.func.id)
                found.add(node.func.id)
            for child in ast.iter_child_nodes(node):walk(child,guards)
        walk(tree,[])
        self.assertEqual(found,required)
        source=(Path(__file__).parent/'linux_product_fixture.py').read_text()
        self.assertIn("if paired_snapshots or managed_checkpoint:check(generation['artifacts'].get('initrd')",source)
    def test_managed_template_uses_existing_no_nic_api_representation(self):
        tree=ast.parse((Path(__file__).parent/'linux_product_fixture.py').read_text())
        candidates=[k.value for node in ast.walk(tree) if isinstance(node,ast.Call) and isinstance(node.func,ast.Name) and node.func.id=='dict' for k in node.keywords if k.arg=='network_mode']
        selected=[value for value in candidates if any(isinstance(node,ast.Name) and node.id=='managed_checkpoint' for node in ast.walk(value))]
        self.assertEqual(len(selected),1)
        expression=compile(ast.Expression(selected[0]),'<template-network>','eval')
        for managed,config,expected in ((True,None,''),(True,{},'restricted_ipv4_egress'),
                                        (False,None,'restricted_ipv4_egress'),(False,{},'restricted_ipv4_egress')):
            with self.subTest(managed_checkpoint=managed,network_configured=config is not None):
                self.assertEqual(eval(expression,{'managed_checkpoint':managed,'checkpoint_network_config':config}),expected)
    def test_two_cycle_storage_minimum_before_installation(self):
        from types import SimpleNamespace
        for free,accepted in ((fixture.MIN_FREE_BYTES-1,False),(fixture.MIN_FREE_BYTES,True),(fixture.MIN_FREE_BYTES+1,True)):
            with mock.patch.object(fixture.shutil,'disk_usage',return_value=SimpleNamespace(free=free)) as usage:
                if accepted:fixture.preflight_storage()
                else:
                    with self.assertRaisesRegex(RuntimeError,'64 GiB'):fixture.preflight_storage()
                usage.assert_called_once_with('/var/lib/agents-cloud')
        source=(Path(__file__).parent/'service_split_smoke.py').read_text()
        self.assertLess(source.index('        preflight_storage()'),source.index("work.mkdir("))
        self.assertLess(source.index('        preflight_storage()'),source.index("'service-plan'"))
    def test_ids_never_form_arbitrary_sql_or_paths(self):
        self.assertEqual(fixture.owned_id('a'*32),'a'*32)
        for value in ('../x',"a' OR true",None,'A'*32):
            with self.assertRaises(RuntimeError):fixture.owned_id(value)

if __name__=='__main__':unittest.main()
