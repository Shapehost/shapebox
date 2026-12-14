import ast
import base64
import json
import hashlib
import os
import stat
import sys
import subprocess
import io
from types import SimpleNamespace
from unittest.mock import patch
from pathlib import Path
import tempfile
import unittest
from checkpoint_network_two_cycle_launcher import GUEST,PARENT,guest_command,observe,network_inputs,require
from release_n_stage import stage, Refused

class LauncherTests(unittest.TestCase):
    def test_exact_two_cycles_and_explicit_paths(self):
        value=guest_command('/opt/new-bundle','/var/new-candidate','/opt/private/config.json','/opt/initrd','a'*64,'b'*40)
        self.assertEqual(value['execute'],'guest-exec')
        self.assertTrue(value['arguments']['arg'][1].endswith(' 2'))
        self.assertIn('exec /usr/bin/python3 -I -B -c ', value['arguments']['arg'][1])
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
        namespace = dict(os=os, stat=stat, hashlib=hashlib, Path=Path, require=require, parents=lambda path: None)
        exec(compile(ast.Module(body=[function], type_ignores=[]), '<guest-digest>', 'exec'), namespace)
        digest = namespace['digest']
        original_fstat = os.fstat
        def owned_stat(fd):
            # Parent ownership is tested in root acceptance. Model root UID on
            # this developer-owned tempfile while retaining real file identity,
            # permissions, size and timestamps for the digest under test.
            observed = original_fstat(fd)
            fields = {name: getattr(observed, name) for name in
                      ('st_mode', 'st_dev', 'st_ino', 'st_nlink', 'st_size', 'st_mtime_ns', 'st_ctime_ns')}
            return SimpleNamespace(st_uid=0, **fields)
        with tempfile.TemporaryDirectory() as directory:
            empty = Path(directory) / 'empty-source.log'
            nonempty = Path(directory) / 'binary'
            empty.write_bytes(b'')
            nonempty.write_bytes(b'pinned nonempty input')
            with patch.object(os, 'fstat', side_effect=owned_stat):
                with self.assertRaises(ValueError): digest(empty)
                with self.assertRaises(ValueError): digest(empty, allow_empty=False)
                self.assertEqual(digest(empty, allow_empty=True), hashlib.sha256(b'').hexdigest())
                for allow in (False, True):
                    self.assertEqual(digest(nonempty, allow_empty=allow), hashlib.sha256(nonempty.read_bytes()).hexdigest())
                    with self.assertRaises(ValueError): digest(nonempty, bound=1, allow_empty=allow)

    def test_required_sources_exist_in_current_checkout(self):
        root = Path(__file__).resolve().parents[2]
        for name in network_inputs():
            if name.startswith('scripts/'):
                self.assertGreater((root / name).stat().st_size, 0)


@unittest.skipUnless(sys.platform == 'linux' and os.geteuid() == 0, 'root-owned Linux bundle required')
class NetworkBundleTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory(dir='/root')
        self.addCleanup(temp.cleanup)
        self.base = Path(temp.name)
        self.marker = self.base / 'imported'
        self.payload = b'fixture' * (1 << 19)
        self.commit = 'b' * 40
        self.run_id = 'service-split-' + 'a' * 12
        self.reports = self.base / 'reports'
        report = self.reports / self.run_id
        report.mkdir(parents=True)
        from test_checkpoint_network_witness_controller import fixture
        result = json.loads(fixture()['report_raw'])
        result['id'] = self.run_id
        (report / 'result.json').write_text(json.dumps(result))
        self.credential = self.base / 'synthetic'
        self.credential.write_bytes(b'0' * 64)
        self.credential.chmod(0o600)
        self.config = self.base / 'config'
        self.initrd = self.base / 'initrd'
        self.initrd.write_bytes(b'fixture')
        self.candidate = self.base / 'candidate'
        self.candidate.mkdir()

    def prepare(self, attempt, *, interrupt=False, drift=False):
        root = self.base / attempt
        root.mkdir(mode=0o700)
        bindir = root / 'bin'
        bindir.mkdir(mode=0o700)
        checkout = Path(__file__).resolve().parents[2]
        for name in network_inputs():
            path = root / name
            if name.startswith('scripts/'):
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_bytes((checkout / name).read_bytes())
            elif name != 'bin/shapebox':
                path.write_bytes(path.name.encode())
                path.chmod(0o755)
        # Importing this synthetic entrypoint is the launch boundary. Keep
        # the real checked-in config and cycle validators in the bundle.
        smoke = root / 'scripts/lab/service_split_smoke.py'
        smoke.write_text(f"""from pathlib import Path
import json
Path({str(self.marker)!r}).touch()
def main():
    if {drift!r}:
        (BIN / 'stale').touch()
    print(json.dumps(dict(id={self.run_id!r}, passed=True, cleanup_verified=True)))
""")
        (root / 'empty-source.log').touch()
        files = {str(p.relative_to(root)): hashlib.sha256(p.read_bytes()).hexdigest()
                 for p in root.rglob('*') if p.is_file()}
        pin = files['bin/shapebox'] = hashlib.sha256(self.payload).hexdigest()
        self.write_manifest(root, files)
        data = io.BytesIO(self.payload[:-1] if interrupt else self.payload)
        if interrupt:
            with self.assertRaises(Refused):
                stage(data, str(bindir), 'shapebox', len(self.payload), pin)
            self.assertFalse((bindir / 'shapebox').exists())
        else:
            stage(data, str(bindir), 'shapebox', len(self.payload), pin)
            (bindir / 'shapebox').chmod(0o755)
        self.config.write_text(json.dumps(dict(
            version=1, endpoint='https://invalid.example', run_id='a' * 32,
            credential_file=str(self.credential), source_commit=self.commit,
            qualification_observer=dict(path=str(bindir / 'qualification-provenance-observer'),
                                        binary_sha256=files['bin/qualification-provenance-observer']),
            closed_gate=dict(symbol_resolver=str(bindir / 'shapebox'), binary_sha256=pin),
            binary_sha256={k[4:]: v for k, v in files.items() if k.startswith('bin/')
                           and k != 'bin/qualification-provenance-observer'})))
        self.config.chmod(0o600)
        return root

    def write_manifest(self, root, files):
        raw = json.dumps(files, sort_keys=True).encode()
        (root / 'source-sha256.json').write_bytes(raw)
        self.pin = hashlib.sha256(raw).hexdigest()

    def launch(self, root, *, success=False, imported=False):
        guest = GUEST.replace('/var/lib/agents-cloud/reports', str(self.reports))
        proc = subprocess.run([sys.executable, '-I', '-B', '-c', guest, str(root), str(self.candidate),
                               str(self.config), str(self.initrd), self.pin, self.commit, '2'],
                              capture_output=True, timeout=15, env={})
        self.assertEqual(self.marker.exists(), imported, proc.stderr)
        if success:
            self.assertEqual(proc.returncode, 0, proc.stderr)
            self.assertEqual(json.loads(proc.stdout)['checkpoint_network_cycles'], 2)
        else:
            self.assertNotEqual(proc.returncode, 0)
            self.assertEqual(proc.stdout, b'')

    def test_current_source_bundle_reaches_real_entrypoint_without_running_it(self):
        # Use the builder's path-to-digest mapping and include the reviewed
        # lab source modules, without relying on the fixture's import path.
        root = self.prepare('current')
        for path in Path(__file__).parent.glob('*.py'):
            (root / 'scripts/lab' / path.name).write_bytes(path.read_bytes())
        self.write_manifest(root, {str(p.relative_to(root)): hashlib.sha256(p.read_bytes()).hexdigest()
                                   for p in root.rglob('*') if p.is_file() and p.name != 'source-sha256.json'})
        before, boundary, _ = GUEST.partition(' with tempfile.TemporaryFile(')
        self.assertTrue(boundary)
        code = before + ' assert callable(lab.main)\nexcept BaseException:\n raise\n'
        subprocess.run([sys.executable, '-I', '-B', '-c', code, str(root), str(self.candidate),
                        str(self.config), str(self.initrd), self.pin, self.commit, '2'],
                       check=True, timeout=15, env={})

    def test_interrupted_delivery_refuses_before_import_then_fresh_retry(self):
        self.launch(self.prepare('partial', interrupt=True))
        self.launch(self.prepare('complete'), success=True, imported=True)

    def test_guest_checks_base64_inventory_before_and_after_import(self):
        for fault in ('valid', 'altered', 'drift', 'mixed', 'bad pin'):
            with self.subTest(fault=fault):
                root = self.prepare(fault, drift=fault == 'drift')
                files = json.loads((root / 'source-sha256.json').read_bytes())
                encoded = {k: base64.b64encode(bytes.fromhex(v)).decode() for k, v in files.items()}
                if fault == 'mixed':
                    encoded['bin/shapebox'] = files['bin/shapebox']
                self.write_manifest(root, {'sha256_base64': encoded})
                if fault == 'altered':
                    (root / 'bin/shapebox').write_bytes(b'changed')
                if fault == 'bad pin':
                    self.pin = 'c' * 64
                self.launch(root, success=fault == 'valid', imported=fault in ('valid', 'drift'))
                self.marker.unlink(missing_ok=True)

    def test_post_launch_inventory_drift_denies_credit(self):
        self.launch(self.prepare('changed', drift=True), imported=True)

    def test_incomplete_or_stale_harness_never_imported(self):
        for fault in ('old harness', 'unpinned harness', 'missing helper', 'binary omitted',
                      'extra module', 'bytecode', 'hardlink', 'symlink', 'duplicate', 'alias',
                      'empty helper', 'wrong pin', 'shadow package'):
            with self.subTest(fault=fault):
                root = self.prepare(fault)
                manifest = root / 'source-sha256.json'
                files = json.loads(manifest.read_bytes())
                lab = root / 'scripts/lab'
                if fault == 'old harness':
                    with (lab / 'service_split_smoke.py').open('a') as old:
                        old.write('# previous edition')
                elif fault == 'unpinned harness':
                    del files['scripts/lab/service_split_smoke.py']
                elif fault == 'missing helper':
                    (lab / 'managed_forwarding_reboot.py').unlink()
                elif fault == 'binary omitted':
                    del files['bin/node-agent']
                elif fault == 'extra module':
                    (lab / 'stale.py').touch()
                elif fault == 'bytecode':
                    (lab / 'stale.pyc').touch()
                    files['scripts/lab/stale.pyc'] = hashlib.sha256(b'').hexdigest()
                elif fault == 'hardlink':
                    os.link(lab / 'managed_forwarding_reboot.py', self.base / 'linked')
                elif fault == 'symlink':
                    (root / 'alias').symlink_to(lab, target_is_directory=True)
                elif fault == 'alias':
                    files['./empty-source.log'] = files.pop('empty-source.log')
                elif fault == 'empty helper':
                    (lab / 'managed_forwarding_reboot.py').write_bytes(b'')
                    files['scripts/lab/managed_forwarding_reboot.py'] = hashlib.sha256(b'').hexdigest()
                elif fault == 'shadow package':
                    (lab / 'service_split_smoke').mkdir()
                    (lab / 'service_split_smoke/__init__.py').touch()
                    files['scripts/lab/service_split_smoke/__init__.py'] = hashlib.sha256(b'').hexdigest()
                self.write_manifest(root, files)
                if fault == 'duplicate':
                    raw = b'{"empty-source.log":"ignored",' + manifest.read_bytes()[1:]
                    manifest.write_bytes(raw)
                    self.pin = hashlib.sha256(raw).hexdigest()
                if fault == 'wrong pin':
                    self.pin = 'c' * 64
                self.launch(root)
