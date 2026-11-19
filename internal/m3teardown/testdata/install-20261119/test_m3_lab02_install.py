import base64
import contextlib
import hashlib
import hmac
import io
import json
import os
import pwd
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

    def test_node_config_sets_relay_project_percent_explicitly(self):
        self.assertEqual(tool.RELAY_PROJECT_PERCENT, 50)
        self.assertEqual(tool.node_config(self.NODE)['relay_project_percent'], 50)

    def test_relay_project_percent_must_be_an_explicit_integer_in_the_client_range(self):
        # internal/nodeclient/client.go accepts 1..100; 0 (or absent) would silently select the default.
        for good in (1, 50, 100):
            with mock.patch.object(tool, 'RELAY_PROJECT_PERCENT', good):
                self.assertEqual(tool.node_config(self.NODE)['relay_project_percent'], good)
        for bad in (0, -1, 101, True, 50.0, '50', None):
            with mock.patch.object(tool, 'RELAY_PROJECT_PERCENT', bad):
                with self.assertRaisesRegex(tool.Refused, 'relay_project_percent must be an integer from 1 to 100'):
                    tool.node_config(self.NODE)

    def test_node_config_fields_exist_in_go_client(self):
        source = (Path(__file__).resolve().parents[2] / 'internal/nodeclient/client.go').read_text()
        for field in tool.node_config(self.NODE):
            self.assertIn('json:"%s' % field, source)

    def test_services_config_fits_memory_policy_and_matches_desktop_contract(self):
        services = tool.services_config('b' * 64)
        runtime = services['runtime']
        self.assertEqual(runtime['capacity'], {'uid_base': 200000, 'gid_base': 200000, 'vcpus': 2, 'memory_mib': 2560, 'disk_mib': 12288})
        self.assertEqual(runtime['qualification_reserve'], {'vcpus': 2, 'memory_mib': 2560, 'disk_mib': 12288})
        host = services['resource_policy']['host']
        self.assertGreaterEqual(host['runtime_budget_bytes'], (runtime['capacity']['memory_mib'] + runtime['qualification_reserve']['memory_mib']) << 20)
        self.assertLessEqual(sum(host.values()), 15 << 30)
        self.assertTrue(services['managed_ipv4_forwarding'])
        # Coordinator decision: node units are started by service-apply but not enabled at boot.
        self.assertIs(services['installer']['enable_service'], False)
        self.assertIs(tool.installer_config('b' * 64)['enable_service'], False)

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

    def test_pins_are_the_fresh_cycle_inputs(self):
        self.assertEqual(tool.CANDIDATE.name, 'candidate-tdhzf2wX')
        self.assertTrue(tool.CANDIDATE_PINS['root.ext4'].startswith('8ea4af04ca27'))
        self.assertTrue(tool.CANDIDATE_PINS['data.ext4'].startswith('543a7a2d4a43'))
        self.assertTrue(tool.GUEST_AGENT_SHA.startswith('656c6a33'))
        self.assertEqual(tool.RELEASE_VERSION, 'v0.0.0-lab+m3.85718976')
        self.assertTrue(tool.RELEASE_ARCHIVE_SHA.startswith('dd4c5b2a'))
        self.assertEqual(str(tool.RELEASE_DIR), '/opt/agents-cloud-lab/release-m3-85718976-20261119/extracted')
        self.assertTrue(tool.RELEASE_PINS['bin/control-plane'].startswith('9b0be3d4'))
        self.assertTrue(tool.RELEASE_PINS['bin/vmctl'].startswith('788aacdb'))
        self.assertTrue(tool.RELEASE_PINS['bin/node-agent'].startswith('5081e3da'))
        self.assertTrue(tool.RELEASE_PINS['share/systemd/agents-cloud-control-plane.service'].startswith('6178afe7'))
        self.assertTrue(tool.RELEASE_PINS['share/sysusers.d/agents-cloud-control-plane.conf'].startswith('648519ac'))
        self.assertEqual(set(tool.RELEASE_PINS), {'bin/control-plane', 'bin/vmctl', 'bin/node-agent',
                                                  'share/systemd/agents-cloud-control-plane.service',
                                                  'share/sysusers.d/agents-cloud-control-plane.conf'})
        for sha in list(tool.RELEASE_PINS.values()) + list(tool.CANDIDATE_PINS.values()):
            self.assertRegex(sha, '^[0-9a-f]{64}$')
        unit = (Path(__file__).resolve().parents[2] / 'packaging/systemd/agents-cloud-control-plane.service').read_text()
        self.assertIn('--terminal-relay --desktop-relay --file-stream-relay', unit)


def sha(data):
    return hashlib.sha256(data).hexdigest()


class CandidateTests(unittest.TestCase):
    def setUp(self):
        self.directory = tempfile.TemporaryDirectory()
        self.images = Path(self.directory.name) / 'desktop-images'
        self.images.mkdir()
        self.candidate = self.images / 'candidate-bXdzgpYY'
        self.candidate.mkdir(mode=0o700)
        files = {'root.ext4': b'root', 'data.ext4': b'data', 'guest-agent': b'agent', 'firefox.tar.xz': b'ff'}
        for name, data in files.items():
            (self.candidate / name).write_bytes(data)
        manifest = json.dumps({'qualified': False, 'template': 'linux-desktop', 'root_bytes': 4 << 30, 'data_bytes': 1 << 30}).encode()
        (self.candidate / 'build-manifest.json').write_bytes(manifest)
        sums = ''.join('%s  %s\n' % (sha(data), name) for name, data in files.items()).encode()
        (self.candidate / 'SHA256SUMS').write_bytes(sums)
        self.pins = {'root.ext4': sha(b'root'), 'data.ext4': sha(b'data'), 'build-manifest.json': sha(manifest), 'SHA256SUMS': sha(sums)}
        self.patches = [mock.patch.object(tool, 'DESKTOP_IMAGES', self.images), mock.patch.object(tool, 'CANDIDATE', self.candidate),
                        mock.patch.object(tool, 'CANDIDATE_PINS', self.pins), mock.patch.object(tool, 'GUEST_AGENT_SHA', sha(b'agent')),
                        mock.patch.object(tool, 'ROOT_UID', os.getuid())]
        for patch in self.patches:
            patch.start()

    def tearDown(self):
        for patch in self.patches:
            patch.stop()
        self.directory.cleanup()

    def test_exact_candidate_passes(self):
        self.assertEqual(tool.candidate_pins(), (sha(b'root'), sha(b'data'), self.pins['build-manifest.json']))

    def test_any_changed_checksum_row_refuses(self):
        (self.candidate / 'firefox.tar.xz').write_bytes(b'changed')
        with self.assertRaisesRegex(tool.Refused, 'candidate input changed: firefox.tar.xz'):
            tool.candidate_pins()

    def test_other_image_pin_refuses(self):
        with mock.patch.dict(self.pins, {'root.ext4': '0' * 64}):
            with self.assertRaisesRegex(tool.Refused, 'candidate image pin differs: root.ext4'):
                tool.candidate_pins()

    def test_changed_manifest_refuses(self):
        with mock.patch.dict(self.pins, {'build-manifest.json': '0' * 64}):
            with self.assertRaisesRegex(tool.Refused, 'candidate file differs: build-manifest.json'):
                tool.candidate_pins()

    def test_wrong_protections_refuse(self):
        self.candidate.chmod(0o755)
        with self.assertRaisesRegex(tool.Refused, 'candidate protections differ'):
            tool.candidate_pins()


class FakeHost:
    """Records every command; nothing touches the real host."""

    def __init__(self, responses=None):
        self.calls = []
        self.responses = responses or {}

    def __call__(self, *args, **kwargs):
        command = [str(a) for a in args]
        self.calls.append(command)
        for prefix, out in self.responses.items():
            if command[:len(prefix)] == list(prefix):
                return mock.Mock(stdout=out, returncode=0)
        return mock.Mock(stdout='', returncode=0)

    def ran(self, name):
        return [c for c in self.calls if c[0] == name]


@contextlib.contextmanager
def sandbox(**extra):
    """Temporary roots for every path the tool writes; host checks bypassed."""
    with tempfile.TemporaryDirectory() as directory:
        root = Path(directory)
        paths = dict(STATE=root / 'state', FWD_HOME=root / 'fwd', SSHD_FRAGMENT=root / 'sshd_config.d' / '40-fwd.conf',
                     RUN_SSHD=root / 'run-sshd', ETC=root / 'etc', CP_BIN=root / 'opt' / 'bin', CP_UNIT=root / 'unit.service',
                     CA_DIR=root / 'ca', INPUT=root / 'input', INPUT_BIN=root / 'input-bin', RUNTIME=root / 'runtime',
                     RELEASE_DIR=root / 'release', ROOT_UID=os.getuid())
        (root / 'sshd_config.d').mkdir()
        (root / 'run-sshd').mkdir()
        paths['PRIV'] = paths['ETC'] / 'private'
        paths['CP_CONFIG'] = paths['ETC'] / 'control-plane.json'
        paths['CP_PATHS'] = (paths['ETC'], paths['CP_BIN'].parent, paths['CP_UNIT'], paths['CA_DIR'])
        paths['ROUTE_PATHS'] = (paths['FWD_HOME'], paths['SSHD_FRAGMENT'])
        paths['NODE_PATHS'] = (paths['INPUT'], paths['INPUT_BIN'], paths['RUNTIME'])
        paths.update(extra)
        with contextlib.ExitStack() as stack:
            for name, value in paths.items():
                stack.enter_context(mock.patch.object(tool, name, value))
            stack.enter_context(mock.patch.object(tool, 'check_host'))
            stack.enter_context(mock.patch('os.fchown'))
            stack.enter_context(mock.patch('os.chown'))
            yield root


KEYFILE_TEXT = KEY + ' operator@mac\n'


class RouteRefusalTests(unittest.TestCase):
    def key(self, root):
        path = root / 'key.pub'
        path.write_text(KEYFILE_TEXT)
        return mock.Mock(public_key_file=str(path))

    def test_existing_account_refuses_before_any_change(self):
        with sandbox() as root:
            host = FakeHost()
            with mock.patch.object(tool, 'run', host), mock.patch.object(tool, 'account', return_value=mock.Mock()):
                with self.assertRaisesRegex(tool.Refused, 'already exist'):
                    tool.route_account(self.key(root))
            self.assertEqual(host.calls, [])
            self.assertFalse(tool.SSHD_FRAGMENT.exists())

    def test_existing_fragment_refuses_and_is_not_touched(self):
        with sandbox() as root:
            tool.SSHD_FRAGMENT.write_text('foreign\n')
            host = FakeHost()
            with mock.patch.object(tool, 'run', host), mock.patch.object(tool, 'account', return_value=None):
                with self.assertRaises(tool.Refused):
                    tool.route_account(self.key(root))
            self.assertEqual(host.calls, [])
            self.assertEqual(tool.SSHD_FRAGMENT.read_text(), 'foreign\n')

    def run_route(self, root, after_others, forward_lines):
        user = mock.Mock(pw_uid=990, pw_gid=990, pw_shell='/usr/sbin/nologin')
        accounts = iter([None, user])
        host = FakeHost({('passwd', '--status'): 'ac-m3-forward L 11/17/2026 0 99999 7 -1\n'})
        others = iter([{'root@127.0.0.1': ['permittty yes']}, after_others])
        with mock.patch.object(tool, 'run', host), mock.patch.object(tool, 'account', side_effect=lambda name: next(accounts)), \
                mock.patch.object(tool, 'sshd_others', side_effect=lambda: next(others)), \
                mock.patch.object(tool, 'sshd_effective', return_value=forward_lines):
            return host, tool.route_account(self.key(root))

    def test_other_user_change_removes_fragment_and_refuses(self):
        with sandbox() as root, mock.patch.object(tool, '_journal', {'command': 'route-account'}):
            with self.assertRaisesRegex(tool.Refused, 'other users: root@127.0.0.1'):
                self.run_route(root, {'root@127.0.0.1': ['permittty no']}, [])
            self.assertFalse(tool.SSHD_FRAGMENT.exists())
            lines = [json.loads(l) for l in (tool.STATE / 'journal.jsonl').read_text().splitlines()]
            self.assertEqual([l['kind'] for l in lines if l['target'] == str(tool.SSHD_FRAGMENT)], ['file', 'removed'])
            self.assertIn('account', [l['kind'] for l in lines])

    def test_wrong_forward_restriction_removes_fragment_and_refuses(self):
        with sandbox() as root:
            lines = ['%s %s' % item for item in tool.EXPECTED_FORWARD.items() if item[0] != 'permitopen'] + ['permitopen any']
            with self.assertRaisesRegex(tool.Refused, 'permitopen'):
                self.run_route(root, {'root@127.0.0.1': ['permittty yes']}, lines)
            self.assertFalse(tool.SSHD_FRAGMENT.exists())

    def test_success_keeps_fragment_and_never_reloads_inactive_ssh(self):
        with sandbox() as root:
            good = ['%s %s' % item for item in tool.EXPECTED_FORWARD.items()]
            with mock.patch.object(Path, 'read_text', autospec=True, side_effect=lambda self: KEYFILE_TEXT if self.name == 'key.pub' else 'ssh-ed25519 AAAAHOST root@lab02\n'), \
                    contextlib.redirect_stdout(io.StringIO()):
                host, out = self.run_route(root, {'root@127.0.0.1': ['permittty yes']}, good)
            self.assertTrue(tool.SSHD_FRAGMENT.exists())
            self.assertEqual(tool.SSHD_FRAGMENT.stat().st_mode & 0o777, 0o644)
            self.assertNotIn(['systemctl', 'reload', 'ssh.service'], host.calls)
            self.assertFalse(out['reloaded'])
            self.assertNotIn(KEY.split()[1], json.dumps(out))

    def test_sshd_others_covers_every_other_account_and_address(self):
        entries = [mock.Mock(pw_name=n) for n in ('root', 'cristian', 'postgres', tool.FWD_USER)]
        with mock.patch.object(pwd, 'getpwall', return_value=entries), \
                mock.patch.object(tool, 'sshd_effective', side_effect=lambda user, addr: [user, addr]) as effective:
            out = tool.sshd_others()
        self.assertEqual(sorted(out), sorted('%s@%s' % (u, a) for u in ('root', 'cristian', 'postgres') for a in tool.SSHD_CHECK_ADDRESSES))
        self.assertNotIn(tool.FWD_USER, [c.args[0] for c in effective.call_args_list])


class ControlPlaneRefusalTests(unittest.TestCase):
    def release(self, root, wrong=None):
        pins = {}
        for name in tool.RELEASE_PINS:
            path = root / 'release' / name
            path.parent.mkdir(parents=True, exist_ok=True)
            data = name.encode()
            path.write_bytes(data + (b'x' if name == wrong else b''))
            pins[name] = sha(data)
        return pins

    def test_existing_cp_path_refuses_before_any_change(self):
        with sandbox() as root:
            tool.ETC.mkdir()
            host = FakeHost()
            with mock.patch.object(tool, 'run', host), mock.patch.object(tool, 'account', return_value=None):
                with self.assertRaisesRegex(tool.Refused, 'already exist'):
                    tool.cp_prepare(mock.Mock())
            self.assertEqual(host.calls, [])

    def test_busy_port_refuses_before_any_change(self):
        with sandbox() as root:
            host = FakeHost({('ss',): 'LISTEN 0 4096 127.0.0.1:18443 0.0.0.0:*\n'})
            with mock.patch.object(tool, 'run', host), mock.patch.object(tool, 'account', return_value=None):
                with self.assertRaisesRegex(tool.Refused, 'port'):
                    tool.cp_prepare(mock.Mock())
            self.assertEqual([c[0] for c in host.calls], ['ss'])

    def test_release_pin_mismatch_refuses_before_account_creation(self):
        for wrong in tool.RELEASE_PINS:
            with sandbox() as root:
                pins = self.release(root, wrong=wrong)
                host = FakeHost()
                with mock.patch.object(tool, 'RELEASE_PINS', pins), mock.patch.object(tool, 'run', host), \
                        mock.patch.object(tool, 'account', return_value=None):
                    with self.assertRaisesRegex(tool.Refused, 'release file differs: ' + wrong):
                        tool.cp_prepare(mock.Mock())
                self.assertEqual([c[0] for c in host.calls], ['ss'])
                self.assertFalse(tool.STATE.exists())

    def test_cp_start_refuses_without_prepare_or_with_existing_token(self):
        with sandbox():
            host = FakeHost()
            with mock.patch.object(tool, 'run', host), mock.patch.object(tool, 'account', return_value=mock.Mock()):
                with self.assertRaisesRegex(tool.Refused, 'cp-prepare has not completed'):
                    tool.cp_start(mock.Mock(ttl='15m'))
                tool.CP_UNIT.write_text('unit')
                tool.STATE.mkdir(mode=0o700)
                (tool.STATE / 'cp-prepare.json').write_text('{}')
                tool.PRIV.mkdir(parents=True)
                (tool.PRIV / 'bootstrap.token').write_text('t')
                with self.assertRaisesRegex(tool.Refused, 'bootstrap token already issued'):
                    tool.cp_start(mock.Mock(ttl='15m'))
            self.assertEqual(host.calls, [])


class NodeRefusalTests(unittest.TestCase):
    NODE = 'a' * 32

    def args(self, root, mode=0o600):
        ticket = root / 'upload-ticket'
        ticket.write_bytes(b'secret-ticket')
        ticket.chmod(mode)
        return mock.Mock(reserved_node_id=self.NODE, ticket_file=str(ticket))

    def ready(self):
        tool.STATE.mkdir(mode=0o700)
        (tool.STATE / 'cp-start.json').write_text('{}')

    def test_requires_started_control_plane(self):
        with sandbox() as root:
            host = FakeHost()
            with mock.patch.object(tool, 'run', host):
                with self.assertRaisesRegex(tool.Refused, 'control plane is not started'):
                    tool.node_prepare(self.args(root))
            self.assertEqual(host.calls, [])

    def test_existing_node_path_refuses(self):
        with sandbox() as root:
            self.ready()
            tool.INPUT.mkdir()
            host = FakeHost()
            with mock.patch.object(tool, 'run', host):
                with self.assertRaisesRegex(tool.Refused, 'node installation paths already exist'):
                    tool.node_prepare(self.args(root))
            self.assertEqual(host.calls, [])

    def test_used_service_identity_refuses(self):
        for patch in (mock.patch.object(tool, 'account', return_value=mock.Mock()), mock.patch.object(tool, 'uid_used', return_value=True),
                      mock.patch.object(tool, 'gid_used', return_value=True)):
            with sandbox() as root:
                self.ready()
                host = FakeHost()
                with mock.patch.object(tool, 'run', host), mock.patch.object(tool, 'account', return_value=None), \
                        mock.patch.object(tool, 'uid_used', return_value=False), mock.patch.object(tool, 'gid_used', return_value=False), patch:
                    with self.assertRaisesRegex(tool.Refused, '61002 already in use'):
                        tool.node_prepare(self.args(root))
                self.assertEqual(host.calls, [])

    def node_env(self, host):
        stack = contextlib.ExitStack()
        stack.enter_context(mock.patch.object(tool, 'run', host))
        stack.enter_context(mock.patch.object(tool, 'account', return_value=None))
        stack.enter_context(mock.patch.object(tool, 'uid_used', return_value=False))
        stack.enter_context(mock.patch.object(tool, 'gid_used', return_value=False))
        stack.enter_context(mock.patch.object(tool, 'disk_budget_ok', return_value=True))
        return stack

    def test_existing_forwarding_unit_refuses(self):
        with sandbox() as root:
            self.ready()
            host = FakeHost({('systemctl', 'show'): 'loaded\n'})
            with self.node_env(host):
                with self.assertRaisesRegex(tool.Refused, 'existing forwarding unit'):
                    tool.node_prepare(self.args(root))
            self.assertEqual(host.ran('groupadd') + host.ran('useradd'), [])

    def test_unprotected_ticket_refuses(self):
        with sandbox() as root:
            self.ready()
            host = FakeHost({('systemctl', 'show'): 'not-found\n'})
            with self.node_env(host):
                with self.assertRaisesRegex(tool.Refused, 'ticket file must be a root 0600'):
                    tool.node_prepare(self.args(root, mode=0o644))
            self.assertEqual(host.ran('groupadd') + host.ran('useradd'), [])

    def test_candidate_mismatch_refuses_before_account_creation(self):
        with sandbox() as root:
            self.ready()
            host = FakeHost({('systemctl', 'show'): 'not-found\n'})
            with self.node_env(host), mock.patch.object(tool, 'candidate_pins', side_effect=tool.Refused('candidate image pin differs: root.ext4')):
                with self.assertRaisesRegex(tool.Refused, 'candidate image pin differs'):
                    tool.node_prepare(self.args(root))
            self.assertEqual(host.ran('groupadd') + host.ran('useradd'), [])
            self.assertTrue((root / 'upload-ticket').exists())

    def test_invalid_relay_project_percent_refuses_before_any_change(self):
        with sandbox() as root:
            self.ready()
            host = FakeHost({('systemctl', 'show'): 'not-found\n'})
            with self.node_env(host), mock.patch.object(tool, 'RELAY_PROJECT_PERCENT', 0):
                with self.assertRaisesRegex(tool.Refused, 'relay_project_percent'):
                    tool.node_prepare(self.args(root))
            self.assertEqual(host.calls, [])
            self.assertTrue((root / 'upload-ticket').exists())
            self.assertFalse(tool.INPUT.exists())

    def test_success_writes_relay_project_percent_once_and_receipt_records_it(self):
        with sandbox() as root, mock.patch.object(tool, '_journal', {'command': 'node-prepare'}):
            self.ready()
            release, firecracker = root / 'release', root / 'firecracker'
            (release / 'bin').mkdir(parents=True)
            (release / 'bin/node-agent').write_bytes(b'node-agent')
            firecracker.mkdir()
            fc_pins = {}
            for name in tool.FIRECRACKER_PINS:
                (firecracker / name).write_bytes(name.encode())
                fc_pins[name] = sha(name.encode())
            (root / 'kernel').write_bytes(b'kernel')
            tool.ETC.mkdir()
            (tool.ETC / 'server-ca.pem').write_text('server-ca')
            (tool.ETC / 'node-ca.pem').write_text('node-ca')
            user = mock.Mock(pw_uid=tool.NODE_UID, pw_gid=tool.NODE_UID, pw_dir='/nonexistent', pw_shell='/usr/sbin/nologin')
            host = FakeHost({('systemctl', 'show'): 'not-found\n'})
            with self.node_env(host), mock.patch.object(tool, 'account', side_effect=[None, user]), \
                    mock.patch.object(tool, 'candidate_pins', return_value=('1' * 64, '2' * 64, '3' * 64)), \
                    mock.patch.object(tool, 'check_release'), mock.patch.object(tool, 'RELEASE_PINS', {'bin/node-agent': sha(b'node-agent')}), \
                    mock.patch.object(tool, 'FIRECRACKER_DIR', firecracker), mock.patch.object(tool, 'FIRECRACKER_PINS', fc_pins), \
                    mock.patch.object(tool, 'KERNEL', root / 'kernel'), mock.patch.object(tool, 'KERNEL_SHA', sha(b'kernel')), \
                    mock.patch.object(tool, 'execution_public_key', return_value='public-key'), \
                    mock.patch('grp.getgrall', return_value=[]), contextlib.redirect_stdout(io.StringIO()):
                out = tool.node_prepare(self.args(root))
            raw = (tool.INPUT / 'node.json').read_bytes()
            self.assertEqual(raw.count(b'"relay_project_percent"'), 1)
            self.assertEqual(json.loads(raw), tool.node_config(self.NODE))
            self.assertEqual(json.loads(raw)['relay_project_percent'], 50)
            journal = [json.loads(l) for l in (tool.STATE / 'journal.jsonl').read_text().splitlines()]
            self.assertEqual([l['target'] for l in journal].count(str(tool.INPUT / 'node.json')), 1)
            receipt = json.loads((tool.STATE / 'node-prepare.json').read_text())
            self.assertEqual(receipt['relay_project_percent'], 50)
            self.assertEqual(receipt['inputs']['node.json'], hashlib.sha256(raw).hexdigest())
            self.assertEqual(out['receipt_sha256'], hashlib.sha256((tool.STATE / 'node-prepare.json').read_bytes()).hexdigest())
            self.assertEqual([c[0] for c in host.calls if c[0] in ('groupadd', 'useradd')], ['groupadd', 'useradd'])
            self.assertFalse((root / 'upload-ticket').exists())

    def test_move_ticket_leaves_one_protected_copy(self):
        with sandbox() as root, mock.patch.object(tool, '_journal', {'command': 'node-prepare'}):
            source = root / 'upload-ticket'
            source.write_bytes(b'secret-ticket')
            source.chmod(0o600)
            tool.INPUT.mkdir(mode=0o700)
            tool.move_ticket(source, tool.INPUT / 'ticket')
            self.assertFalse(source.exists())
            self.assertEqual((tool.INPUT / 'ticket').read_bytes(), b'secret-ticket')
            self.assertEqual((tool.INPUT / 'ticket').stat().st_mode & 0o777, 0o600)
            journal = (tool.STATE / 'journal.jsonl').read_text()
            self.assertNotIn('secret-ticket', journal)
            self.assertIn('"removed"', journal)


class JournalTests(unittest.TestCase):
    def test_changes_are_journalled_before_they_happen(self):
        with sandbox() as root, mock.patch.object(tool, '_journal', {'command': 'cp-prepare'}):
            target = root / 'new-dir'
            tool.mkdir(target, 0o700)
            tool.write(target / 'f', 'secret-value', 0o600)
            with self.assertRaises(FileExistsError):
                tool.write(target / 'f', 'other', 0o600)
            self.assertEqual(tool.STATE.stat().st_mode & 0o777, 0o700)
            self.assertEqual((tool.STATE / 'journal.jsonl').stat().st_mode & 0o777, 0o600)
            lines = [json.loads(l) for l in (tool.STATE / 'journal.jsonl').read_text().splitlines()]
            self.assertEqual([(l['kind'], l['target']) for l in lines],
                             [('directory', str(tool.STATE)), ('directory', str(target)), ('file', str(target / 'f')), ('file', str(target / 'f'))])
            self.assertTrue(all(l['command'] == 'cp-prepare' for l in lines))
            self.assertNotIn('secret-value', (tool.STATE / 'journal.jsonl').read_text())

    def test_preflight_and_tests_do_not_journal(self):
        with sandbox() as root:
            tool.write(root / 'f', 'x', 0o600)
            self.assertFalse(tool.STATE.exists())

    def test_receipt_records_journal_path(self):
        with sandbox(), contextlib.redirect_stdout(io.StringIO()) as out:
            value = tool.receipt('x', {'a': 1})
        self.assertTrue(value['journal'].endswith('journal.jsonl'))
        self.assertIn('receipt_sha256', json.loads(out.getvalue()))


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
        with mock.patch.object(tool, 'check_host', side_effect=tool.Refused('unexpected VM UUID')), contextlib.redirect_stderr(io.StringIO()):
            self.assertEqual(tool.main(['preflight']), 2)

    def test_unexpected_error_exit_code_without_traceback(self):
        err = io.StringIO()
        with mock.patch.object(tool, 'check_host', side_effect=OSError('boom')), contextlib.redirect_stderr(err):
            self.assertEqual(tool.main(['cp-prepare']), 3)
        report = json.loads(err.getvalue())
        self.assertEqual(report['failed'], 'OSError')
        self.assertIn('journal', report)
        self.assertIsNone(tool._journal['command'])

    def test_removed_options_are_rejected(self):
        for argv in (['node-prepare', '--reserved-node-id', 'a' * 32, '--ticket-file', '/x', '--enable-service'],
                     ['cp-prepare', '--release-dir', '/x'],
                     ['node-prepare', '--reserved-node-id', 'a' * 32, '--ticket-file', '/x', '--candidate', '/y']):
            with self.assertRaises(SystemExit), contextlib.redirect_stderr(io.StringIO()):
                tool.main(argv)

    def test_run_refusal_hides_sensitive_stderr(self):
        failed = mock.Mock(returncode=1, stderr='LINE 2: PASSWORD verifier\n', stdout='')
        with mock.patch('subprocess.run', return_value=failed):
            with self.assertRaises(tool.Refused) as plain:
                tool.run('openssl', 'x')
            with self.assertRaises(tool.Refused) as hidden:
                tool.run('psql', '-X', sensitive=True)
        self.assertIn('LINE 2', str(plain.exception))
        self.assertEqual(str(hidden.exception), 'psql failed with 1')


if __name__ == '__main__':
    unittest.main()
