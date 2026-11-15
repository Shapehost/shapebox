import ast
import inspect
import json
from pathlib import Path
from types import SimpleNamespace
import unittest

import service_split_smoke
from checkpoint_network_fixture import NetworkCheckpointCycles, upload_diagnostic


class Options(SimpleNamespace):
    def __getattr__(self, name):
        return False


class UploadCapabilityTests(unittest.TestCase):
    def test_real_control_plane_launch_and_node_config_enable_stream_together(self):
        tree = ast.parse(inspect.getsource(service_split_smoke))
        launches = [node for node in ast.walk(tree) if isinstance(node, ast.FunctionDef) and node.name == 'launch']
        self.assertEqual(len(launches), 1)
        calls = [node for node in ast.walk(launches[0]) if isinstance(node, ast.Call)
                 and isinstance(node.func, ast.Attribute) and node.func.attr == 'Popen']
        self.assertEqual(len(calls), 1)
        # Evaluate the actual argument expression passed to Popen, without
        # invoking subprocesses or running the harness.
        expression = compile(ast.Expression(calls[0].args[0]), '<launch-argv>', 'eval')
        updates = [node for node in ast.walk(tree) if isinstance(node, ast.Call)
                   and isinstance(node.func, ast.Attribute) and isinstance(node.func.value, ast.Name)
                   and node.func.value.id == 'node_cfg' and node.func.attr == 'update']
        self.assertTrue(any(node.args and isinstance(node.args[0], ast.Call)
                            and isinstance(node.args[0].func, ast.Name)
                            and node.args[0].func.id == 'file_transfer_node_flags' for node in updates))
        for enabled in ('file_stream', 'browser_file_stream', 'checkpoint_file_io', 'checkpoint_network', None):
            options = Options(**({enabled: True} if enabled else {}))
            env = dict(vars(service_split_smoke), options=options, BIN=Path('/bin'), work=Path('/work'), preview_mode=False, android_config=None)
            command = eval(expression, env)
            self.assertEqual(command[:3], ['/bin/control-plane', '--config', '/work/server.json'])
            self.assertEqual('--file-stream-relay' in command, enabled is not None)
            flags = service_split_smoke.file_transfer_node_flags(options)
            self.assertEqual(flags.get('file_stream_relay', False), enabled is not None)
            self.assertEqual(flags.get('file_reconciliation', False), enabled == 'checkpoint_network')

    def test_guest_service_failure_stops_before_upload(self):
        value = object.__new__(NetworkCheckpointCycles)
        value.progress = {}
        def execute(args):
            if args[0] == '/bin/cat':
                return json.dumps(dict(version=1, interface='eth0', capability='network-rebind-v1', dns='1.1.1.1', ipv6_disabled=True, initial_rebind_sequence=0))
            if 'guest-file-stream.service' in args[-1]:
                raise RuntimeError('guest service unavailable')
            return ''
        value.execute = execute
        value.upload = lambda *args: self.fail('upload must not start')
        with self.assertRaisesRegex(RuntimeError, 'guest service unavailable'):
            value.start()
        self.assertNotIn('guest_file_stream_ready', value.progress)

    def test_source_defined_errors_never_infer_category_from_length(self):
        for code in ('not_found', 'forbidden'):
            record = upload_diagnostic('file-upload', 1, b'', ('API request rejected: '+code+'\n').encode())
            self.assertEqual(record['error_category'], 'api_'+code)
            self.assertEqual(record['records'], [])
        self.assertEqual(upload_diagnostic('file-upload', 1, b'', b'x'*32)['error_category'], 'unclassified_cli_failure')


if __name__ == '__main__':
    unittest.main()
