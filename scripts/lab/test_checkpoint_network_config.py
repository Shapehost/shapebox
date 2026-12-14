import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import call, patch
import service_split_smoke

from checkpoint_network_config import NAMES, load, public_provenance


class NetworkConfigurationTests(unittest.TestCase):
    def fixture(self, root):
        root = Path(root)
        key = root / 'key'; key.write_text('ab' * 32); key.chmod(0o600)
        pins = {}
        for name in NAMES:
            binary = root / name; binary.write_bytes(('fixture-' + name).encode()); binary.chmod(0o700)
            pins[name] = hashlib.sha256(binary.read_bytes()).hexdigest()
        config = dict(version=1, endpoint='http://8.8.8.8', run_id='a' * 32, credential_file=str(key),
                      source_commit='b' * 40, binary_sha256=pins)
        path = root / 'config.json'; path.write_text(json.dumps(config)); path.chmod(0o600)
        return path, config

    def test_exact_five_pins_and_private_configuration(self):
        with tempfile.TemporaryDirectory() as d:
            path, config = self.fixture(d)
            self.assertEqual(load(path, d), config)
            self.assertNotIn('credential_file', public_provenance(config))
            binary = Path(d) / 'lab-network-io'; binary.write_bytes(b'changed')
            with self.assertRaisesRegex(RuntimeError, 'pin mismatch'): load(path, d)

    def test_network_pins_cover_the_installed_cli_only(self):
        with tempfile.TemporaryDirectory() as d:
            path, config = self.fixture(d)
            pins = config['binary_sha256']
            self.assertEqual(set(pins), {'control-plane', 'shapebox', 'node-agent', 'guest-agent', 'lab-network-io'})
            (Path(d) / 'vmctl').write_bytes((Path(d) / 'shapebox').read_bytes())
            (Path(d) / 'vmctl').chmod(0o700)
            pins['vmctl'] = pins['shapebox']
            for case in ('both', 'legacy-only'):
                if case == 'legacy-only':
                    del pins['shapebox']
                path.write_text(json.dumps(config))
                with self.subTest(case=case), self.assertRaisesRegex(RuntimeError, 'Exact five-binary'):
                    load(path, d)

    def test_rejects_unpinned_duplicate_public_and_oversized_inputs(self):
        for kind in ('missing-pin', 'duplicate', 'public', 'oversized', 'symlink'):
            with self.subTest(kind=kind), tempfile.TemporaryDirectory() as d:
                path, config = self.fixture(d)
                if kind == 'missing-pin':
                    config['binary_sha256'].pop('guest-agent'); path.write_text(json.dumps(config))
                elif kind == 'duplicate': path.write_text('{"version":1,"version":1}')
                elif kind == 'public': path.chmod(0o644)
                elif kind == 'oversized': path.write_text(' ' * 16385)
                else:
                    target = Path(d) / 'original'; path.rename(target); path.symlink_to(target)
                with self.assertRaises((RuntimeError, OSError)): load(path, d)

    def test_full_network_mode_reaches_guard_without_any_mutation(self):
        argv = ['service_split_smoke.py', '--checkpoint-network', '--checkpoint-network-config', '/private/config.json',
                '--managed-checkpoint', '--checkpoint-io-reliability', '--checkpoint-io-cycles', '2',
                '--runtime-install-policy', '--linux-product-candidate', '/candidate', '--snapshot-initrd', '/initrd']
        with patch.object(sys, 'argv', argv), patch.object(service_split_smoke, 'require_lab', side_effect=RuntimeError('guard-intercepted')):
            with self.assertRaisesRegex(RuntimeError, 'guard-intercepted'): service_split_smoke.main()

    def test_observer_pin_is_validated_without_changing_five_binary_contract(self):
        with tempfile.TemporaryDirectory() as d:
            path,config=self.fixture(d);config['qualification_observer']={'path':str(Path(d)/'qualification-provenance-observer'),'binary_sha256':'a'*64};path.write_text(json.dumps(config))
            with patch('checkpoint_network_config.verify_root_executable') as verify:
                self.assertEqual(load(path,d),config);verify.assert_called_once_with(config['qualification_observer']['path'],'a'*64)
            self.assertEqual(public_provenance(config)['qualification_observer'],config['qualification_observer'])
            config['qualification_observer']['secret']='refused';path.write_text(json.dumps(config))
            with self.assertRaises(RuntimeError):load(path,d)

    def test_network_mode_keeps_resource_fault_mode_exclusive(self):
        argv=['service_split_smoke.py','--checkpoint-network','--checkpoint-network-config','/private/config.json','--managed-checkpoint','--checkpoint-io-reliability','--checkpoint-io-cycles','2','--runtime-install-policy','--linux-product-candidate','/candidate','--snapshot-initrd','/initrd','--resource-envelope']
        with patch.object(sys,'argv',argv),patch.object(service_split_smoke,'require_lab') as guard,patch('sys.stderr'),self.assertRaises(SystemExit) as raised:service_split_smoke.main()
        self.assertEqual(raised.exception.code,2);guard.assert_not_called()

    def test_cli_requires_explicit_network_and_disk_modes(self):
        script = Path(__file__).with_name('service_split_smoke.py')
        for flags in (['--checkpoint-network'], ['--checkpoint-network-config', '/private/config.json'],
                      ['--checkpoint-network', '--checkpoint-network-config', '/private/config.json']):
            p = subprocess.run([sys.executable, str(script), *flags], capture_output=True, text=True)
            self.assertEqual(p.returncode, 2)
            self.assertIn('--checkpoint-network', p.stderr)



class ClosedGateConfigurationTests(unittest.TestCase):
    def test_optional_gate_shape_and_resolver_pin(self):
        with tempfile.TemporaryDirectory() as d:
            path, config = NetworkConfigurationTests().fixture(d)
            config['closed_gate'] = dict(symbol_resolver='/private/resolver', binary_sha256='e'*64)
            path.write_text(json.dumps(config))
            with patch('checkpoint_network_config.verify_root_executable') as verify:
                self.assertEqual(load(path, d), config)
                verify.assert_called_once_with('/private/resolver', 'e'*64, 64 << 20)
            for bad in ({}, {'symbol_resolver':'/private/resolver'}, dict(config['closed_gate'], extra=True), None):
                config['closed_gate'] = bad; path.write_text(json.dumps(config))
                with self.assertRaises(RuntimeError): load(path, d)

    def test_resolver_permissions_hash_bounds_and_symlink(self):
        from types import SimpleNamespace
        from checkpoint_network_config import verify_root_executable
        real_fstat = os.fstat
        def root_stat(fd):
            st = real_fstat(fd)
            return SimpleNamespace(st_uid=0, st_mode=st.st_mode, st_size=st.st_size, st_ino=st.st_ino, st_dev=st.st_dev)
        with tempfile.TemporaryDirectory() as d:
            path = Path(d)/'resolver'; path.write_bytes(b'known resolver'); path.chmod(0o755)
            digest = hashlib.sha256(path.read_bytes()).hexdigest()
            with patch('checkpoint_network_config.os.fstat', side_effect=root_stat):
                verify_root_executable(path, digest)
                with self.assertRaisesRegex(RuntimeError,'pin mismatch'): verify_root_executable(path,'f'*64)
                with self.assertRaises(RuntimeError): verify_root_executable(path,digest,2)
                path.chmod(0o777)
                with self.assertRaises(RuntimeError): verify_root_executable(path,digest)
                path.chmod(0o755)
                def foreign_stat(fd):
                    info=root_stat(fd);info.st_uid=999;return info
                with patch('checkpoint_network_config.os.fstat',side_effect=foreign_stat):
                    with self.assertRaises(RuntimeError): verify_root_executable(path,digest)
                link=Path(d)/'link';link.symlink_to(path)
                with self.assertRaises(OSError): verify_root_executable(link,digest)

    def test_helper_identity_requires_installed_and_proc_pins_and_stable_main_pid(self):
        from checkpoint_network_config import helper_identity
        digest = 'd'*64
        installed = '/opt/shapebox-services/releases/'+digest+'/node-agent'
        def read(path, *args, **kwargs):
            return 'Uid:\t0\t0\t0\t0\n' if str(path).endswith('/status') else '42 (node-agent) S '+'0 '*18+'123\n'
        with patch('checkpoint_network_config.subprocess.check_output',side_effect=['42\n','42\n']) as show, patch.object(Path,'read_text',read), patch('checkpoint_network_config.os.readlink',return_value=installed), patch('checkpoint_network_config.verify_root_executable') as verify:
            result = helper_identity(digest)
            self.assertEqual(show.call_args_list, [
                call(['systemctl', 'show', 'shapebox-helper.service', '--property=MainPID', '--value'],
                     text=True, timeout=5)
            ] * 2)
            self.assertEqual(result['helper_pid'],42)
            self.assertEqual(result['helper_start_ticks'],123)
            self.assertEqual(verify.call_count,2)
            self.assertEqual(verify.call_args_list[0].args,(Path(installed),digest))
            self.assertEqual(verify.call_args_list[1].args,(Path('/proc/42/exe'),digest))
            self.assertEqual(verify.call_args_list[1].kwargs,dict(proc_exe=True))
        legacy = '/opt/agents-cloud-services/releases/' + digest + '/node-agent'
        with patch('checkpoint_network_config.subprocess.check_output', return_value='42\n'), \
                patch.object(Path, 'read_text', read), patch('checkpoint_network_config.os.readlink', return_value=legacy), \
                patch('checkpoint_network_config.verify_root_executable') as verify:
            with self.assertRaisesRegex(RuntimeError, 'release identity differs'):
                helper_identity(digest)
            verify.assert_not_called()
        with patch('checkpoint_network_config.subprocess.check_output',side_effect=['42\n','43\n']), patch.object(Path,'read_text',read), patch('checkpoint_network_config.os.readlink',return_value=installed), patch('checkpoint_network_config.verify_root_executable'):
            with self.assertRaisesRegex(RuntimeError,'changed during'): helper_identity(digest)


    def test_gate_construction_is_optional_and_keeps_external_proof_pending(self):
        from types import SimpleNamespace
        from unittest.mock import Mock
        from checkpoint_network_config import construct_gate_observer
        with patch('checkpoint_network_config.helper_identity') as identity:
            self.assertIsNone(construct_gate_observer({}, work='/private/work',pool_root='/private/pool',progress={}))
            identity.assert_not_called()
        config=dict(binary_sha256={'node-agent':'a'*64},closed_gate=dict(symbol_resolver='/private/resolver',binary_sha256='b'*64))
        owned=dict(helper_pid=42,helper_binary=Path('/installed/node-agent'),helper_sha256='a'*64,helper_start_ticks=123)
        factory=Mock(return_value=object());progress={}
        with patch('checkpoint_network_config.verify_root_executable') as verify, patch('checkpoint_network_config.helper_identity',return_value=owned), patch.dict(sys.modules,{'checkpoint_gate_observer':SimpleNamespace(ClosedGateObserver=factory)}):
            value=construct_gate_observer(config,work='/private/work',pool_root='/private/pool',progress=progress)
            self.assertIs(value,factory.return_value)
            verify.assert_called_once_with('/private/resolver','b'*64,64<<20)
            kwargs=factory.call_args.kwargs
            self.assertEqual(kwargs['helper_pid'],42)
            self.assertEqual(kwargs['helper_sha256'],'a'*64)
            self.assertEqual(kwargs['symbol_resolver_sha256'],'b'*64)
            self.assertEqual(kwargs['pool_root'],'/private/pool')
            self.assertIs(progress['completed'],False)
            self.assertIs(progress['external_witness_verified'],False)
            self.assertIs(progress['external_witness_required'],True)


if __name__ == '__main__': unittest.main()
