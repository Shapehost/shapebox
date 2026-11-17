import base64
import hashlib
import hmac
import json
import os
import tempfile
import unittest
from pathlib import Path
from unittest import mock

import m3_lab02_install as tool

KEY = 'ssh-ed25519 ' + base64.b64encode(b'\x00\x00\x00\x0bssh-ed25519\x00\x00\x00\x20' + bytes(range(32))).decode()


class RouteTests(unittest.TestCase):
    def test_authorized_key_is_restricted_to_one_local_forward(self):
        line = tool.authorized_key_line(KEY + ' operator@mac\n')
        self.assertTrue(line.startswith('restrict,port-forwarding,permitopen="127.0.0.1:18443",command="/usr/bin/false" ssh-ed25519 '))
        self.assertNotIn('operator@mac', line)
        self.assertTrue(line.endswith(' m3-forward\n'))

    def test_authorized_key_refuses_other_types_options_and_multiple_keys(self):
        for bad in ('ssh-rsa AAAAB3NzaC1yc2E=', 'from="x" ' + KEY, KEY + '\n' + KEY, 'ssh-ed25519 AAAA', ''):
            with self.assertRaises((tool.Refused, ValueError)):
                tool.authorized_key_line(bad)

    def test_fragment_matches_expected_effective_restrictions(self):
        fragment = tool.sshd_fragment()
        self.assertIn('Match User ac-m3-forward\n', fragment)
        lowered = {line.split()[0].lower(): line.split(None, 1)[1] for line in fragment.splitlines()[2:]}
        self.assertEqual(lowered, tool.EXPECTED_FORWARD)
        self.assertNotIn('GatewayPorts yes', fragment)

    def test_effective_check_refuses_any_missing_restriction(self):
        good = ['%s %s' % item for item in tool.EXPECTED_FORWARD.items()] + ['port 22']
        tool.check_forward_effective(good)
        for key in tool.EXPECTED_FORWARD:
            with self.assertRaises(tool.Refused):
                tool.check_forward_effective([line for line in good if not line.startswith(key + ' ')])
        with self.assertRaises(tool.Refused):
            tool.check_forward_effective([l if not l.startswith('allowtcpforwarding') else 'allowtcpforwarding yes' for l in good])


class ControlPlaneTests(unittest.TestCase):
    def test_scram_verifier_matches_rfc_construction(self):
        salt = b'0123456789abcdef'
        verifier = tool.scram_verifier('pencil', salt=salt)
        method, rest = verifier.split('$', 1)
        iterations_salt, keys = rest.split('$')
        stored, server = keys.split(':')
        self.assertEqual(method, 'SCRAM-SHA-256')
        self.assertEqual(iterations_salt, '4096:' + base64.b64encode(salt).decode())
        salted = hashlib.pbkdf2_hmac('sha256', b'pencil', salt, 4096)
        client = hmac.new(salted, b'Client Key', 'sha256').digest()
        self.assertEqual(base64.b64decode(stored), hashlib.sha256(client).digest())
        self.assertEqual(base64.b64decode(server), hmac.new(salted, b'Server Key', 'sha256').digest())
        self.assertNotIn('pencil', verifier)
        self.assertNotEqual(tool.scram_verifier('pencil'), tool.scram_verifier('pencil'))

    def test_config_is_loopback_tls_with_distinct_private_files(self):
        config = tool.control_plane_config()
        self.assertEqual(config['listen'], '127.0.0.1:18443')
        self.assertEqual(config['external_origin'], 'https://127.0.0.1:18443')
        self.assertIs(config['dev_loopback'], False)
        files = [v for k, v in config.items() if k.endswith('_file')]
        self.assertEqual(len(files), len(set(files)))
        self.assertTrue(all(f.startswith('/etc/agents-cloud/private/') for f in files))
        self.assertEqual(set(config), {'listen', 'external_origin', 'database_url_file', 'tls_cert_file', 'tls_key_file',
                                       'node_ca_cert_file', 'node_ca_key_file', 'execution_signing_key_file', 'dev_loopback'})

    def test_config_fields_exist_in_strict_go_config(self):
        source = (Path(__file__).resolve().parents[2] / 'internal/config/config.go').read_text()
        for field in tool.control_plane_config():
            self.assertIn('json:"%s' % field, source)


class NodeTests(unittest.TestCase):
    NODE = 'a' * 32

    def test_node_config_binds_reservation_and_enables_workflow_transports(self):
        config = tool.node_config(self.NODE)
        self.assertEqual(config['expected_node_id'], self.NODE)
        self.assertEqual(config['server_url'], tool.ORIGIN)
        for flag in ('auto_qualification', 'runtime_reconciliation', 'lifecycle_reconciliation', 'exec_reconciliation',
                     'file_reconciliation', 'terminal_relay', 'desktop_relay', 'file_stream_relay'):
            self.assertIs(config[flag], True, flag)
        self.assertEqual(config['helper_socket'], '/run/agents-cloud-helper/helper.sock')

    def test_node_config_fields_exist_in_go_client(self):
        source = (Path(__file__).resolve().parents[2] / 'internal/nodeclient/client.go').read_text()
        for field in tool.node_config(self.NODE):
            self.assertIn('json:"%s' % field, source)

    def test_services_config_fits_memory_policy_and_matches_desktop_contract(self):
        services = tool.services_config('b' * 64, True)
        runtime = services['runtime']
        self.assertEqual(runtime['capacity'], {'uid_base': 200000, 'gid_base': 200000, 'vcpus': 2, 'memory_mib': 2560, 'disk_mib': 12288})
        self.assertEqual(runtime['qualification_reserve'], {'vcpus': 2, 'memory_mib': 2560, 'disk_mib': 12288})
        host = services['resource_policy']['host']
        self.assertGreaterEqual(host['runtime_budget_bytes'], (runtime['capacity']['memory_mib'] + runtime['qualification_reserve']['memory_mib']) << 20)
        self.assertLessEqual(sum(host.values()), 15 << 30)
        self.assertTrue(services['managed_ipv4_forwarding'])
        self.assertTrue(services['installer']['enable_service'])
        self.assertIs(tool.services_config('b' * 64, False)['installer']['enable_service'], False)

    def test_shape_matches_reviewed_desktop_template(self):
        template = json.loads((Path(__file__).resolve().parents[2] / 'examples/linux-onboarding/desktop-template.json').read_text())
        self.assertEqual(template['runtime_profile'], tool.SHAPE)
        self.assertEqual(template['runtime_profile_sha256'], tool.SHAPE_SHA)

    def test_smoke_profile_pins_candidate_and_firecracker(self):
        profile = tool.smoke_profile('/var/lib/agents-cloud/desktop-images/candidate-x', 'c' * 64, 'd' * 64)
        self.assertEqual(profile['rootfs'], {'path': '/var/lib/agents-cloud/desktop-images/candidate-x/root.ext4', 'sha256': 'c' * 64})
        self.assertEqual(profile['firecracker']['sha256'], '9b15fcdc63f95262c40c9eacfb510fca4353b567dd7624086f759982158efa61')
        self.assertTrue(profile['restricted_network'])
        paths = [v['path'] for v in profile.values() if isinstance(v, dict) and 'path' in v]
        self.assertEqual(len(paths), len(set(paths)))

    def test_node_prepare_refuses_bad_reservation_before_any_change(self):
        args = mock.Mock(reserved_node_id='A' * 32)
        with mock.patch.object(tool, 'check_host'), mock.patch.object(tool, 'run') as run:
            with self.assertRaises(tool.Refused):
                tool.node_prepare(args)
            run.assert_not_called()


class HostTests(unittest.TestCase):
    def test_write_refuses_existing_path(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / 'f'
            tool.write(path, 'x', 0o600, os.getuid(), os.getgid())
            self.assertEqual(path.stat().st_mode & 0o777, 0o600)
            with self.assertRaises(FileExistsError):
                tool.write(path, 'y', 0o600, os.getuid(), os.getgid())
            self.assertEqual(path.read_text(), 'x')

    def test_copy_pinned_refuses_changed_source(self):
        with tempfile.TemporaryDirectory() as directory:
            source = Path(directory) / 's'
            source.write_bytes(b'abc')
            with mock.patch('os.fchown'):
                with self.assertRaises(tool.Refused):
                    tool.copy_pinned(source, Path(directory) / 't', '0' * 64, 0o600)
            self.assertFalse((Path(directory) / 't').exists())

    def test_port_parser(self):
        out = ('LISTEN 0 200 127.0.0.1:5432 0.0.0.0:*\n'
               'LISTEN 0 4096 [::]:22 [::]:*\n'
               'LISTEN 0 4096 127.0.0.53%lo:53 0.0.0.0:*\n')
        with mock.patch.object(tool, 'run', return_value=mock.Mock(stdout=out)):
            self.assertTrue(tool.port_free(18443))
            self.assertFalse(tool.port_free(5432))
            self.assertFalse(tool.port_free(22))

    def test_refusal_exit_code(self):
        with mock.patch.object(tool, 'check_host', side_effect=tool.Refused('unexpected VM UUID')):
            self.assertEqual(tool.main(['preflight']), 2)


if __name__ == '__main__':
    unittest.main()
