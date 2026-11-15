import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch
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
        with patch.object(sys, 'argv', argv), patch.object(service_split_smoke, 'require', side_effect=RuntimeError('guard-intercepted')):
            with self.assertRaisesRegex(RuntimeError, 'guard-intercepted'): service_split_smoke.main()

    def test_cli_requires_explicit_network_and_disk_modes(self):
        script = Path(__file__).with_name('service_split_smoke.py')
        for flags in (['--checkpoint-network'], ['--checkpoint-network-config', '/private/config.json'],
                      ['--checkpoint-network', '--checkpoint-network-config', '/private/config.json']):
            p = subprocess.run([sys.executable, str(script), *flags], capture_output=True, text=True)
            self.assertEqual(p.returncode, 2)
            self.assertIn('--checkpoint-network', p.stderr)


if __name__ == '__main__': unittest.main()
