import ast
import base64
import json
import hashlib
import os
import stat
from types import SimpleNamespace
from unittest.mock import patch
from pathlib import Path
import tempfile
import unittest
from checkpoint_network_two_cycle_launcher import GUEST,PARENT,guest_command,observe

class LauncherTests(unittest.TestCase):
    def test_exact_two_cycles_and_explicit_paths(self):
        value=guest_command('/opt/new-bundle','/var/new-candidate','/opt/private/config.json','/opt/initrd','a'*64,'b'*40)
        self.assertEqual(value['execute'],'guest-exec')
        self.assertTrue(value['arguments']['arg'][1].endswith(' 2'))
        self.assertNotIn('agents-cloud-io-reliability-state',value['arguments']['arg'][1])
        ast.parse(GUEST);ast.parse(PARENT)
        with self.assertRaises(ValueError):guest_command('/opt/../old','/var/new','/opt/config','/opt/initrd','a'*64,'b'*40)

    def test_terminal_summary_only_after_actual_exit(self):
        summary=dict(id='service-split-'+'a'*12,passed=True,cleanup_verified=True,checkpoint_network_cycles=2)
        rows=iter([{'exited':False},{'exited':True,'exitcode':0,'out-data':base64.b64encode(json.dumps(summary).encode()).decode()}])
        with tempfile.TemporaryDirectory() as d:
            result=observe(lambda value:next(rows),{'pid':42},Path(d),10,sleep=lambda n:None)
            self.assertEqual(result,summary)
            self.assertTrue((Path(d)/'terminal.json').exists())

    def test_guest_error_metadata_is_bounded_and_never_relays_message(self):
        for payload,expected in (({'guest_error_type':'AssertionError'},'AssertionError'),({'message':'private-value'},None)):
            row={'exited':True,'exitcode':1,'err-data':base64.b64encode(json.dumps(payload).encode()).decode()}
            with tempfile.TemporaryDirectory() as d:
                with self.assertRaises(ValueError):observe(lambda value:row,{'pid':42},Path(d),10)
                saved=json.loads((Path(d)/'terminal.json').read_text())
                self.assertEqual(saved.get('guest_error_type'),expected)
                self.assertNotIn('private-value',json.dumps(saved))

    def test_failure_truncation_and_live_timeout_do_not_report_success(self):
        for result in ({'exited':True,'exitcode':7},{'exited':True,'exitcode':0,'out-truncated':True}):
            with tempfile.TemporaryDirectory() as d,self.assertRaises(ValueError):observe(lambda value:result,{'pid':42},Path(d),10)
        times=iter([0,0,11])
        with tempfile.TemporaryDirectory() as d:
            with self.assertRaises(TimeoutError):observe(lambda value:{'exited':False},{'pid':42},Path(d),10,sleep=lambda n:None,monotonic=lambda:next(times))
            self.assertFalse((Path(d)/'terminal.json').exists())


class SourceInventoryDigestTests(unittest.TestCase):
    def test_extracted_guest_digest_requires_explicit_empty_source_optin(self):
        # Execute the actual embedded guest function, not a reimplementation.
        tree = ast.parse(GUEST)
        function = next(node for node in ast.walk(tree)
                        if isinstance(node, ast.FunctionDef) and node.name == 'digest')
        namespace = dict(os=os, stat=stat, hashlib=hashlib, parents=lambda path: None)
        exec(compile(ast.Module(body=[function], type_ignores=[]), '<guest-digest>', 'exec'), namespace)
        digest = namespace['digest']
        original_fstat = os.fstat
        def owned_stat(fd):
            # Parent ownership is tested in root acceptance. Model root UID on
            # this developer-owned tempfile while retaining real file identity,
            # permissions, size and timestamps for the digest under test.
            observed = original_fstat(fd)
            fields = {name: getattr(observed, name) for name in
                      ('st_mode', 'st_dev', 'st_ino', 'st_size', 'st_mtime_ns', 'st_ctime_ns')}
            return SimpleNamespace(st_uid=0, **fields)
        with tempfile.TemporaryDirectory() as directory:
            empty = Path(directory) / 'empty-source.log'
            nonempty = Path(directory) / 'binary'
            empty.write_bytes(b'')
            nonempty.write_bytes(b'pinned nonempty input')
            with patch.object(os, 'fstat', side_effect=owned_stat):
                with self.assertRaises(AssertionError): digest(empty)
                with self.assertRaises(AssertionError): digest(empty, allow_empty=False)
                self.assertEqual(digest(empty, allow_empty=True), hashlib.sha256(b'').hexdigest())
                for allow in (False, True):
                    self.assertEqual(digest(nonempty, allow_empty=allow), hashlib.sha256(nonempty.read_bytes()).hexdigest())
                    with self.assertRaises(AssertionError): digest(nonempty, bound=1, allow_empty=allow)

    def test_empty_optin_is_limited_to_both_inventory_passes(self):
        calls = [node for node in ast.walk(ast.parse(GUEST))
                 if isinstance(node, ast.Call) and isinstance(node.func, ast.Name)
                 and node.func.id == 'digest']
        opted = [call for call in calls if any(k.arg == 'allow_empty' for k in call.keywords)]
        self.assertEqual(len(opted), 2)
        for call in opted:
            self.assertEqual(ast.dump(call.args[0]), ast.dump(ast.parse('root/name', mode='eval').body))
            self.assertTrue(next(k.value.value for k in call.keywords if k.arg == 'allow_empty'))
        strict = [call for call in calls if call not in opted]
        self.assertEqual(len(strict), 5)  # manifest/config before and after; binaries
