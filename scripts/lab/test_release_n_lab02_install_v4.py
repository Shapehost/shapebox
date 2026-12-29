#!/usr/bin/env python3
"""Offline S05 fixtures. Run python3 -I -B scripts/lab/test_release_n_lab02_install_v4.py."""
import base64
import contextlib
import errno
import hashlib
import io
import json
import os
from pathlib import Path
import re
import runpy
import struct
import sys
import tarfile
import unittest
from types import SimpleNamespace
from unittest.mock import patch

LAB = Path(__file__).resolve().parent
sys.path.insert(0, str(LAB))
import release_n_lab02_install_v4 as tool  # noqa: E402
import test_release_n_build as fixtures  # noqa: E402

archive = runpy.run_path(str(LAB / 'build-guest-initramfs.py'))['archive']


def elf():
    binary = bytearray(64)
    binary[:6] = b'\x7fELF\x02\x01'
    struct.pack_into('<H', binary, 18, 62)
    struct.pack_into('<H', binary, 54, 56)
    return bytes(binary)


def write(path, data):
    path.write_bytes(data)
    path.chmod(0o600)
    return hashlib.sha256(data).hexdigest()


def write_android_candidate(directory, approval):
    """Write synthetic B.3a metadata and return the digest for the Android approval."""
    import android_persistent_acceptance as candidate
    rows = dict.fromkeys(candidate.FILES | candidate.PROFILE_FILES, '8' * 64)
    rows.update({'guest-agent': approval['guest_agent_sha256'], 'busybox': candidate.BUSYBOX_SHA,
                 'android-text-ime.apk': candidate.TEXT_IME_SHA, 'root.ext4': approval['artifacts']['rootfs'],
                 'data.ext4': approval['artifacts']['data_disk'],
                 'android-profile.json': write(directory / 'android-profile.json',
                                               candidate.canonical(candidate.PROFILE) + b'\n')})
    return write(directory / 'SHA256SUMS', ''.join(f'{v}  {k}\n' for k, v in sorted(rows.items())).encode())


class RuntimePinTests(unittest.TestCase):
    def test_exact_pins_match_go_runtime(self):
        source = (LAB.parents[1] / 'internal/hostruntime/profile.go').read_text()
        self.assertIn('Firecracker/jailer v1.16.0 pins required', source)
        self.assertEqual(set(tool.RUNTIME_PINS), {'firecracker', 'jailer'})
        for name, pin in tool.RUNTIME_PINS.items():
            self.assertIn(f'const {name}SHA = "{pin}"', source.splitlines())


class ReviewTests(unittest.TestCase):
    def setUp(self):
        # The S02 fake supplies a non-executable synthetic ELF as guest-bootstrap.
        cfg, host = self.enterContext(fixtures.setup(extra={'./guest-bootstrap': elf()}))
        self.cfg, self.host = cfg, host
        self.record = tool.build.build(cfg, host)
        host.argvs.clear()
        self.directory = cfg.tools / 'fixture'
        self.directory.mkdir(mode=0o700)
        target = {
            'machine_id_hash': 'a' * 64, 'boot_id': '11111111-2222-3333-4444-555555555555',
            'filesystem_uuid': 'aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee',
            'mount_id': '74', 'data_device': 2049, 'data_inode': 128,
        }
        pins = {name: write(self.directory / name, name.encode())
                for name in ('firecracker', 'jailer', 'kernel', 'rootfs', 'data_disk')}
        # Substitute only the two expected digests for these tiny fixture files.
        # The production pins are checked against Go separately above.
        self.enterContext(patch.object(tool, 'RUNTIME_PINS',
                                       {name: fixtures.sha(name.encode()) for name in ('firecracker', 'jailer')}))
        pins['initrd'] = write(self.directory / 'initrd', archive(elf()))
        self.approval = {
            'rev': cfg.rev, 'day': cfg.day, 'key_mode': 'disposable-lab',
            'record_sha256': fixtures.sha(tool.build.record_text(self.record).encode()),
            'target': target, 'reserved_node_id': 'c' * 32, 'restore': True, 'artifacts': pins,
            'guest_agent_sha256': self.record['manifest_files']['bin/guest-agent'],
        }
        self.observed = {
            'target': target.copy(), 'architecture': 'amd64', 'status': 'PreflightPassed',
            'reboot_required': False, 'filesystem': 'xfs', 'data_dir': '/var/lib/shapebox',
            'data_uid': 0, 'data_mode': 0o700, 'ticket_uid': 0, 'ticket_mode': 0o600,
            'reserved_node_id': 'c' * 32, 'expected_node_id': 'c' * 32, 'trust_node_id': 'c' * 32,
            'reflink_verified': True,
        }
        self.approve()
        self.observe()

    def approve(self):
        self.pin = write(self.directory / 'approval.json', json.dumps(self.approval).encode())

    def observe(self):
        write(self.directory / 'observed.json', json.dumps(self.observed).encode())

    def review(self, *args, refused=None):
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = tool.main(['--fixture', str(self.directory), '--tools', str(self.cfg.tools),
                              '--approval-sha256', self.pin, *args], runner=self.host)
        if refused:
            self.assertEqual((code, out.getvalue()), (2, ''))
            self.assertIn(refused, json.loads(err.getvalue())['refused'])
            return
        self.assertEqual(code, 0, err.getvalue())
        self.assertEqual(err.getvalue(), '')
        return json.loads(out.getvalue())

    def test_m1_followon_payloads_match_reviewed_layout(self):
        plan = self.review()
        node = plan['node']
        payloads = LAB / 'm1_followon'
        cli, *_, config = node['preflight']
        service_plan = node['service_plan'][-1]
        helper, agent = node['units']
        control = Path(plan['control_plane']['unit']).name
        for action in ('restart', 'installer-negative', 'revoked'):
            body = (payloads / ('m1f-' + action + '.sh')).read_text().split("<<'PY'", 1)[1]
            self.assertIn("PLAN = " + repr(service_plan), body.splitlines())
            self.assertIn(repr(agent), body)
            self.assertIn(repr(helper), body)
            if action != 'revoked':
                self.assertIn(repr(control), body)
                self.assertIn("HELPER_CG = '/sys/fs/cgroup/system.slice/" + helper + "'", body.splitlines())
            if action == 'restart':
                self.assertIn("CA = " + repr(tool.INPUT + '/server-ca.pem'), body.splitlines())
            if action == 'installer-negative':
                self.assertIn("SHAPEBOX_CLI = " + repr(cli), body.splitlines())
                self.assertIn("PREFLIGHT = " + repr(config), body.splitlines())
                self.assertIn(repr(node['managed_forwarding_unit']), body)
                self.assertIn(repr(node['bind_target']), body)

    def test_control_plane_packaging_matches_shipped_bytes_and_replay(self):
        plan = self.review()
        cp = plan['control_plane']
        self.assertEqual(cp['sysusers'], 'share/sysusers.d/shapebox-control-plane.conf')
        expected = {cp['unit'], cp['sysusers'], 'share/systemd/shapebox-control-plane-backup.service',
                    'share/systemd/shapebox-control-plane-backup.timer'}
        pins = cp['packaging_sha256']
        self.assertEqual(set(pins), expected)
        self.assertEqual(pins, tool.build.FORMAT4_UNIT_PINS)
        for path, pin in pins.items():
            with self.subTest(path=path):
                source = LAB.parents[1] / 'packaging' / Path(path).relative_to('share')
                self.assertEqual(fixtures.sha(source.read_bytes()), pin)
                self.assertEqual(self.record['manifest_files'][path], pin)
        # A previous review without the package hashes cannot be reused.
        del cp['packaging_sha256']
        del plan['review_sha256']
        old_pin = fixtures.sha(tool.build.record_text(plan).encode())
        self.review('--replay-sha256', old_pin, refused='changed on replay')

    def test_layout_refuses_incomplete_or_changed_control_plane_packaging(self):
        for name in tool.build.FORMAT4_UNIT_PINS:
            for value in (None, '0' * 64):
                with self.subTest(path=name, value=value):
                    files = self.record['manifest_files'].copy()
                    if value is None:
                        del files[name]
                    else:
                        files[name] = value
                    with self.assertRaisesRegex(tool.Refused, 'control-plane packaging'):
                        tool.layout(dict(self.record, manifest_files=files), self.approval, self.observed)
        files = self.record['manifest_files'] | {'share/systemd/unreviewed.service': 'f' * 64}
        with self.assertRaisesRegex(tool.Refused, 'control-plane packaging'):
            tool.layout(dict(self.record, manifest_files=files), self.approval, self.observed)

    def test_pre_r8_unit_name_refused_with_current_content(self):
        files = self.record['manifest_files'].copy()
        files['share/systemd/agents-cloud-control-plane.service'] = files.pop(
            'share/systemd/shapebox-control-plane.service')
        with self.assertRaisesRegex(tool.Refused, 'control-plane packaging'):
            tool.layout(dict(self.record, manifest_files=files), self.approval, self.observed)

    def test_only_offline_verifiers_run_and_review_is_repeatable(self):
        before = tool.build.tree_hashes(self.cfg.tools)
        plan = self.review()
        self.assertFalse(plan['applicable'])
        cp, node = plan['control_plane'], plan['node']
        self.assertEqual(cp['account'], 'shapebox-cp')
        self.assertEqual(cp['unit'], 'share/systemd/shapebox-control-plane.service')
        self.assertIn('/opt/shapebox/bin/control-plane-recovery', cp['binaries'])
        cli = '/opt/shapebox/bin/shapebox'
        self.assertEqual(cp['binaries'][cli], self.record['hashes']['companion'])
        self.assertEqual(node['preflight'], [cli, 'node', 'install', '--preflight', '--config',
                                             '/etc/shapebox-input/preflight.json'])
        self.assertEqual(node['service_plan'], [cli, 'node', 'service-plan', '--config',
                                               '/etc/shapebox-input/services.json', '--output',
                                               '/root/service-plan.json'])
        self.assertEqual(node['installed_agent'], '/opt/shapebox-services/releases/' +
                         self.record['manifest_files']['bin/node-agent'] + '/node-agent')
        self.assertEqual(node['ticket_file'], '/etc/shapebox-input/ticket')
        self.assertEqual(node['account'], 'shapebox')
        self.assertEqual(node['artifact']['sha256'], self.record['manifest_files']['bin/node-agent'])
        self.assertEqual(plan['artifacts']['initrd']['sha256'], fixtures.sha(archive(elf())))
        self.assertEqual(len(self.host.argvs), 3)
        self.assertIn(str(tool.build.BOOTSTRAP), self.host.argvs[0])
        for argv in self.host.argvs[1:]:
            self.assertEqual(argv[1:3], ['release', 'verify'])
        self.assertEqual(self.review('--replay-sha256', plan['review_sha256']), plan)
        self.assertEqual(before, tool.build.tree_hashes(self.cfg.tools))

    def snapshot(self):
        return {
            **self.approval['target'], 'data_dir': self.observed['data_dir'],
            'architecture': 'amd64', 'os_id': 'ubuntu', 'os_version': '24.04',
            'kernel': '6.8.0-155-generic', 'status': 'PreflightPassed',
            'reboot_required': False, 'filesystem': 'xfs', 'cpu_virtualization': True,
            'kvm_accessible': True, 'systemd': True, 'clock_synchronized': True,
            'memory_available_bytes': 3 << 30, 'memory_total_bytes': 4 << 30,
            'disk_available_bytes': 10 << 30, 'cgroup_controllers': ['cpu', 'memory', 'pids'],
            'observed_at': '2026-12-13T16:50:00.123456789Z',
            'artifacts': [{'kind': 'node-agent', 'path': '/opt/shapebox-input/node-agent',
                           'sha256': self.record['manifest_files']['bin/node-agent'], 'size_bytes': len(b'bin/node-agent')}],
            'findings': [
                {'code': 'storage.reflink_unverified', 'status': 'Observed',
                 'detail': 'Read-only inspection does not prove reflink or full-copy behavior'},
                {'code': 'qualification.pending', 'status': 'Observed',
                 'detail': 'No VM boot, isolation, network, installation or Ready-state qualification performed'},
            ],
        }

    def pin_snapshot(self, snapshot):
        pin = write(self.directory / 'preflight-snapshot.json', json.dumps(snapshot).encode())
        self.approval['preflight'] = {
            'snapshot_sha256': pin, 'min_memory_bytes': 1 << 30, 'min_disk_bytes': 4 << 30,
        }
        self.approve()

    def service_inputs(self):
        self.pin_snapshot(self.snapshot())
        key = bytes(range(32))
        self.approval['service_inputs'] = dict(execution_public_key_sha256=fixtures.sha(key), enable_service=True)
        preflight = dict(enable_service=True, data_dir=self.observed['data_dir'],
                         node_config_file='/etc/shapebox-input/node.json',
                         artifacts=[dict(kind='node-agent', path='/opt/shapebox-input/node-agent',
                                         sha256=self.record['manifest_files']['bin/node-agent'])],
                         min_memory_bytes=1 << 30, min_disk_bytes=4 << 30)
        node = dict(server_url='https://127.0.0.1:18443', server_ca_file='/etc/shapebox-input/server-ca.pem',
                    node_ca_file='/etc/shapebox-input/node-ca.pem', ticket_file='/etc/shapebox-input/ticket',
                    state_directory=self.observed['data_dir'] + '/service-agent', expected_node_id='c' * 32,
                    helper_socket='/run/shapebox-helper/helper.sock', auto_qualification=True,
                    runtime_reconciliation=True, lifecycle_reconciliation=True, exec_reconciliation=True,
                    file_reconciliation=True, terminal_relay=True, desktop_relay=True, file_stream_relay=True,
                    relay_project_percent=50)
        trust = dict(node_id='c' * 32, public_key=base64.urlsafe_b64encode(key).decode().rstrip('='))
        docs = {'node.json': node, 'runtime-trust.json': trust, 'preflight.json': preflight}
        for name, value in docs.items():
            self.pin_service_input(name, json.dumps(value).encode())
        return docs

    def pin_service_input(self, name, data):
        pin = write(self.directory / name, data)
        self.approval['service_inputs'][tool.SERVICE_INPUTS[name]] = pin
        self.approve()

    def services(self):
        docs = self.service_inputs()
        self.pin_snapshot(self.snapshot() | {'memory_total_bytes': 8 << 30, 'disk_available_bytes': 64 << 30})
        examples = LAB.parents[1] / 'examples/linux-onboarding'
        desktop = json.loads((examples / 'desktop-template.json').read_text())['runtime_profile']
        reserve = dict(vcpus=desktop['vcpus'], memory_mib=desktop['memory_mib'] + desktop['overhead_mib'],
                       disk_mib=desktop['disk_mib'] + desktop['snapshot_mib'])
        self.assertEqual(dict(reserve, maintenance=False), json.loads((examples / 'node-capacity.json').read_text()))
        runtime = dict(trust_file='/etc/shapebox-input/runtime-trust.json',
                       capacity=dict(reserve, uid_base=200000, gid_base=200000), qualification_reserve=reserve)
        node = dict(memory_max_bytes=256 << 20, swap_max_bytes=0, transfer_slots=1)
        host = dict(system_reserve_bytes=2 << 30, helper_reserve_bytes=512 << 20,
                    node_reserve_bytes=512 << 20, runtime_budget_bytes=5 << 30)
        return dict(installer=docs['preflight.json'], helper_preflight_file='/etc/shapebox-input/preflight.json',
                    smoke_profile_file='/etc/shapebox-input/smoke-profile.json', runtime=runtime,
                    resource_policy=dict(version=1, node=node, host=host))

    def pin_services(self, data):
        self.approval['service_inputs']['services_sha256'] = write(self.directory / 'services.json', data)
        self.approve()

    def smoke_profile(self):
        self.pin_services(json.dumps(self.services()).encode())
        template = json.loads((LAB.parents[1] / 'examples/linux-onboarding/desktop-template.json').read_text())
        data = self.observed['data_dir']
        return dict(version=1, uid=61001, gid=61001, workspace=data + '/workspace', restricted_network=True,
                    cgroup_root='/sys/fs/cgroup/system.slice/shapebox-helper.service',
                    runtime_profile=template['runtime_profile'], runtime_profile_sha256=template['runtime_profile_sha256'],
                    **{name: dict(path=data + '/inputs/' + name, sha256=sha)
                       for name, sha in self.approval['artifacts'].items()})

    def pin_smoke(self, data):
        self.approval['service_inputs']['smoke_profile_sha256'] = write(self.directory / 'smoke-profile.json', data)
        self.approve()

    def test_smoke_profile_binds_replay_artifacts_and_restore(self):
        self.approval['data_dir'] = self.observed['data_dir'] = tool.LAB_DATA
        self.observe()
        profile = self.smoke_profile()
        self.pin_smoke(json.dumps(profile).encode())
        plan = self.review()
        self.assertFalse(plan['applicable'])
        self.assertNotIn('linux_profile', plan)
        self.assertEqual(self.review('--replay-sha256', plan['review_sha256']), plan)
        self.pin_smoke(json.dumps(profile, indent=2).encode())
        self.review('--replay-sha256', plan['review_sha256'], refused='changed on replay')
        self.approval['restore'] = False
        del self.approval['artifacts']['initrd']
        (self.directory / 'initrd').unlink()
        self.approve()
        self.review(refused='smoke profile differs')
        del profile['initrd']
        profile['qualification_allow_probe_retry'] = True
        self.pin_smoke(json.dumps(profile).encode())
        self.review()
        self.approval['artifacts']['kernel'] = write(self.directory / 'kernel', b'other kernel')
        self.approve()
        self.review(refused='smoke profile differs')

    def test_smoke_profile_refuses_reapproved_substitutions(self):
        p = self.smoke_profile()
        for damage in [dict(uid=61002), dict(gid=200000), dict(version=True), dict(workspace='/tmp/ws'),
                       dict(restricted_network=False), dict(cgroup_root=''), dict(preview_ports=[443]),
                       dict(runtime_profile=dict(p['runtime_profile'], memory_mib=2048.0)),
                       dict(runtime_profile_sha256='0' * 64), dict(qualification_allow_probe_retry=1),
                       dict(rootfs=p['data_disk']), dict(initrd=None),
                       dict(jailer=dict(p['jailer'], path='/tmp/jailer'))]:
            with self.subTest(damage=damage):
                self.pin_smoke(json.dumps(p | damage).encode())
                self.review(refused='smoke')

    def test_smoke_profile_requires_both_pins(self):
        path = self.directory / 'smoke-profile.json'
        path.symlink_to('absent')
        self.review(refused='unapproved smoke-profile.json')
        path.unlink()
        data = json.dumps(self.smoke_profile()).encode()
        write(path, data)
        self.review(refused='unapproved smoke-profile.json')
        self.pin_smoke(b'{"uid":61001,' + data[1:])
        self.review(refused='duplicate JSON key')
        self.pin_smoke(data)
        write(path, b'{}')
        self.review(refused='independent pin')
        path.unlink()
        self.review(refused='smoke-profile.json')
        del self.approval['service_inputs']['services_sha256']
        self.approve()
        self.review(refused='requires services pin')

    def test_smoke_profile_artifact_limits(self):
        p = self.smoke_profile()
        plan = self.review()
        sizes = dict.fromkeys(plan['artifacts'], 512 << 20)
        sizes.update(rootfs=4 << 30, data_disk=2 << 30)
        tool.check_smoke_profile(p, plan, sizes)
        for role in sizes:
            with self.subTest(role=role), self.assertRaisesRegex(tool.Refused, 'size outside bounds'):
                tool.check_smoke_profile(p, plan, sizes | {role: sizes[role] + 1})

    def logical_disk_sizes(self, sizes):
        # The synthetic disks contain only the role names. Keep the actual file
        # reads and hash checks, substituting only their logical sizes.
        original = tool.private

        def sized(path, **kwargs):
            st = original(path, **kwargs)
            if path.parent == self.directory and path.name in sizes:
                return SimpleNamespace(st_size=sizes[path.name])
            return st

        self.enterContext(patch.object(tool, 'private', sized))

    def minimal_services(self):
        # Use the independent Go sizing fixture and TestBoundedPeak digest.
        fixture = json.loads((LAB / 'minimal-capacity/testdata/synthetic.json').read_text())
        sizes = dict(rootfs=fixture['root_bytes'], data_disk=fixture['data_bytes'])
        self.logical_disk_sizes(sizes)
        profile = self.smoke_profile()
        cfg = json.loads((self.directory / 'services.json').read_text())
        reserve = fixture['envelope']['qualification_reserve']
        cfg['runtime']['qualification_reserve'] = reserve
        cfg['runtime']['capacity'].update(reserve)
        cfg['resource_policy']['host']['runtime_budget_bytes'] = 2 << 30
        profile.update(runtime_profile=fixture['shape'],
                       runtime_profile_sha256='0881026eb8e87a5595f6368f9b9a7d19bbda69e117e38999cdffbd4535ac44c1')
        self.approval['linux_profile'] = 'minimal'
        self.pin_services(json.dumps(cfg).encode())
        self.pin_smoke(json.dumps(profile).encode())
        return cfg, profile, sizes

    def test_minimal_review_and_replay(self):
        _, profile, _ = self.minimal_services()
        plan = self.review()
        self.assertEqual(plan['linux_profile'], 'minimal')
        self.assertFalse(plan['applicable'])
        self.assertEqual(self.review('--replay-sha256', plan['review_sha256']), plan)
        self.approval['restore'] = False
        del self.approval['artifacts']['initrd']
        (self.directory / 'initrd').unlink()
        del profile['initrd']
        self.pin_smoke(json.dumps(profile).encode())
        self.review('--replay-sha256', plan['review_sha256'], refused='changed on replay')
        self.assertFalse(self.review()['restore'])
        write(self.directory / 'kernel', b'other kernel')
        self.review(refused='candidate digest mismatch')

    def test_minimal_requires_explicit_approval_and_pins(self):
        self.minimal_services()
        for value in (None, True, 'desktop', 'other'):
            with self.subTest(value=value):
                self.approval['linux_profile'] = value
                self.approve()
                self.review(refused='invalid or conflicting Linux profile')
        del self.approval['linux_profile']
        self.approve()
        self.review(refused='wrong qualification reserve')
        self.approval['linux_profile'] = 'minimal'
        write(self.directory / 'approval.json', json.dumps(self.approval).encode())
        self.review(refused='approval differs from independent pin')
        pins = self.approval['service_inputs']
        for key in ('services_sha256', 'smoke_profile_sha256'):
            with self.subTest(key=key):
                self.approval['service_inputs'] = {k: v for k, v in pins.items() if k != key}
                self.approve()
                self.review(refused='requires pinned services and smoke profile')
        self.approval['service_inputs'] = pins
        del self.approval['preflight']
        self.approve()
        self.review(refused='complete preflight capture')

    def test_minimal_conflicts_with_pinned_android_review(self):
        self.android_services()
        self.approval['linux_profile'] = 'minimal'
        self.approve()
        self.review(refused='invalid or conflicting Linux profile')

    def test_minimal_refuses_reapproved_profile_and_reserve_changes(self):
        cfg, profile, _ = self.minimal_services()
        for changes in (dict(runtime_profile=tool.DESKTOP_SHAPE), dict(runtime_profile_sha256='0' * 64),
                        dict(restricted_network=False), dict(rootfs=profile['data_disk'])):
            with self.subTest(changes=changes):
                self.pin_smoke(json.dumps(profile | changes).encode())
                self.review(refused='smoke profile differs')
        self.pin_smoke(json.dumps(profile).encode())
        reserve = cfg['runtime']['qualification_reserve']
        for key in reserve:
            with self.subTest(key=key):
                cfg['runtime']['qualification_reserve'] = reserve | {key: reserve[key] + 1}
                self.pin_services(json.dumps(cfg).encode())
                self.review(refused='wrong qualification reserve')
        cfg['runtime']['qualification_reserve'] = reserve
        capacity = cfg['runtime']['capacity']
        for key in reserve:
            with self.subTest(capacity=key):
                cfg['runtime']['capacity'] = capacity | {key: reserve[key] - 1}
                self.pin_services(json.dumps(cfg).encode())
                self.review(refused='invalid fleet capacity')
        cfg['runtime']['capacity'] = capacity
        cfg['resource_policy']['host']['runtime_budget_bytes'] -= 1
        self.pin_services(json.dumps(cfg).encode())
        self.review(refused='invalid host or runtime memory budget')

    def test_minimal_disk_and_qualification_bounds(self):
        _, profile, disks = self.minimal_services()
        plan = self.review()
        disks['rootfs'] -= 1
        disks['data_disk'] += 1
        self.review(refused='minimal disk pair differs')
        sizes = dict(rootfs=2 << 30, data_disk=1 << 30, firecracker=12 << 20,
                     jailer=4 << 20, kernel=24 << 20, initrd=283 << 20)
        tool.check_smoke_profile(profile, plan, sizes)
        for changes in (dict(initrd=sizes['initrd'] + 1), dict(initrd=1, firecracker=(128 << 20) + 1),
                        dict(initrd=1, jailer=(128 << 20) + 1)):
            with self.subTest(changes=changes), self.assertRaisesRegex(tool.Refused, 'qualification artifacts'):
                tool.check_smoke_profile(profile, plan, sizes | changes)

    def android_services(self):
        from android_persistent_acceptance import PROFILE, canonical
        sizes = {'rootfs': 4 << 30, 'data_disk': 8 << 30}
        self.logical_disk_sizes(sizes)
        self.enterContext(patch('android_persistent_acceptance.KERNEL_SHA', self.approval['artifacts']['kernel']))
        profile = self.smoke_profile()
        cfg = json.loads((self.directory / 'services.json').read_text())
        self.pin_snapshot(dict(self.snapshot(), memory_total_bytes=32 << 30,
                               memory_available_bytes=20992 << 20, disk_available_bytes=201088 << 20))
        floors = dict(min_memory_bytes=20992 << 20, min_disk_bytes=201088 << 20)
        self.approval['preflight'].update(floors)
        cfg['installer'].update(floors)
        self.pin_service_input('preflight.json', json.dumps(cfg['installer']).encode())
        cfg['runtime']['capacity'].update(vcpus=4, memory_mib=12288, disk_mib=147840)
        cfg['runtime']['qualification_reserve'].update(vcpus=2, memory_mib=6144, disk_mib=24576)
        cfg['resource_policy']['host']['runtime_budget_bytes'] = 18 << 30
        self.pin_services(json.dumps(cfg).encode())
        guest = fixtures.sha(canonical(PROFILE))
        self.approval['android'] = dict(cycles=2, guest_profile_sha256=guest,
                                        candidate_manifest_sha256=write_android_candidate(self.directory, self.approval))
        profile.update(runtime_profile=tool.android.SHAPE, runtime_profile_sha256=tool.android.SHAPE_SHA,
                       android_boot=dict(version=1, guest_profile_sha256=guest,
                                         kernel_sha256=profile['kernel']['sha256'],
                                         rootfs_sha256=profile['rootfs']['sha256'],
                                         data_disk_sha256=profile['data_disk']['sha256']))
        self.pin_smoke(json.dumps(profile).encode())
        return cfg, profile, sizes

    def package(self, names):
        path = self.directory.parent / 'disks.tar.gz'
        with tarfile.open(path, 'w:gz') as package:
            for name in names:
                package.add(self.directory / name, arcname=name)
        path.chmod(0o600)
        return path, fixtures.sha(path.read_bytes())

    def test_android_archive_stream(self):
        pins = self.approval['artifacts']
        self.enterContext(patch('android_persistent_acceptance.GEOMETRY',
                                {'root.ext4': 6, 'data.ext4': 9}))
        path, pin = self.package(pins)
        sizes = tool.archive_sizes(path, pin, pins)
        self.assertEqual(sizes, {name: (self.directory / name).stat().st_size for name in pins})
        for bad_pin, bad_pins in [('0' * 64, pins), (pin, dict(pins, data_disk='0' * 64))]:
            with self.assertRaises(tool.Refused):
                tool.archive_sizes(path, bad_pin, bad_pins)
        with patch('android_persistent_acceptance.GEOMETRY', {'root.ext4': 5, 'data.ext4': 9}):
            with self.assertRaisesRegex(tool.Refused, 'wrong Android archive size'):
                tool.archive_sizes(path, pin, pins)
        for names in [list(pins)[:-1], ['rootfs', *pins], [*pins, 'kernel'], [*pins, 'approval.json']]:
            path, pin = self.package(names)
            with self.assertRaises(tool.Refused):
                tool.archive_sizes(path, pin, pins)
        path, pin = self.package(pins)
        path.write_bytes(path.read_bytes()[:-7])
        with self.assertRaises(tool.Refused):
            tool.archive_sizes(path, fixtures.sha(path.read_bytes()), pins)

    def test_android_archive_malformed_metadata(self):
        self.android_services()
        path, pin = self.package(self.approval['artifacts'])
        for name in tool.DISK_ROLES:
            (self.directory / name).unlink()
        # Reproduce the header decoder's failure independently of the
        # installed Python patch level. Exercise the full CLI refusal.
        with patch.object(tarfile.TarInfo, 'fromtarfile', side_effect=IndexError('short metadata')) as decode:
            self.review('--android-archive', str(path), '--android-archive-sha256', pin,
                        refused='invalid Android archive')
            decode.assert_called_once()

    def test_android_archive_review(self):
        _, _, disks = self.android_services()
        direct = self.review()
        path, pin = self.package(self.approval['artifacts'])
        args = ('--android-archive', str(path), '--android-archive-sha256', pin)
        self.review(*args[:2], refused='required together')
        self.review(*args[2:], refused='required together')
        self.review(*args, refused='absent loose disks')
        for name in disks:
            (self.directory / name).unlink()
        self.review(*args, refused='wrong Android archive size')
        # Stream the real tiny fixture and substitute logical disk lengths
        # only at the smoke profile boundary, as in the direct-file test.
        original = tool.check_smoke_profile

        def smoke(profile, plan, sizes):
            self.assertEqual({name: sizes[name] for name in disks}, {'rootfs': 6, 'data_disk': 9})
            original(profile, plan, sizes | disks)

        with patch('android_persistent_acceptance.GEOMETRY', {'root.ext4': 6, 'data.ext4': 9}), \
                patch.object(tool, 'check_smoke_profile', smoke):
            plan = self.review(*args)
            self.assertEqual(plan['android_archive_sha256'], pin)
            self.review(*args, '--replay-sha256', direct['review_sha256'], refused='changed on replay')
            self.assertEqual(self.review(*args, '--replay-sha256', plan['review_sha256']), plan)
            write(self.directory / 'kernel', b'changed')
            self.review(*args, refused='candidate digest mismatch')

    def test_android_review_binds_cycles_and_requires_pinned_inputs(self):
        self.android_services()
        plan = self.review()
        self.assertFalse(plan['applicable'])
        self.assertEqual(plan['android'], self.approval['android'])
        replay = ('--replay-sha256', plan['review_sha256'])
        self.assertEqual(self.review(*replay), plan)
        for cycles in (True, 2.0, 3):
            self.approval['android']['cycles'] = cycles
            self.approve()
            self.review(refused='malformed fixture')
        self.approval['android']['cycles'] = 100
        self.approve()
        self.review()
        self.review(*replay, refused='changed on replay')
        android = self.approval.pop('android')
        self.approve()
        self.review(refused='qualification reserve')
        self.approval['android'] = android
        pin = self.approval['service_inputs'].pop('smoke_profile_sha256')
        self.approve()
        self.review(refused='Android review requires')
        self.approval['service_inputs']['smoke_profile_sha256'] = pin
        self.approval['restore'] = False
        del self.approval['artifacts']['initrd']
        (self.directory / 'initrd').unlink()
        self.approve()
        self.review(refused='Android review requires')

    def test_android_candidate_requires_original_manifest_and_replay_pin(self):
        self.android_services()
        plan = self.review()
        request = self.approval['android']
        pin = request.pop('candidate_manifest_sha256')
        self.approve()
        self.review(refused='invalid fields for Android review')
        request['candidate_manifest_sha256'] = pin
        self.approve()
        path = self.directory / 'SHA256SUMS'
        # Identical candidate rows in a different order still change the B.3a evidence.
        reordered = b''.join(reversed(path.read_bytes().splitlines(keepends=True)))
        changed = write(path, reordered)
        self.review(refused='digest mismatch for SHA256SUMS')
        request['candidate_manifest_sha256'] = changed
        self.approve()
        self.assertEqual(self.review()['android']['candidate_manifest_sha256'], changed)
        self.review('--replay-sha256', plan['review_sha256'], refused='changed on replay')

    def test_android_manifest_must_match_agent_and_both_staged_disks(self):
        import android_persistent_acceptance as candidate
        self.android_services()
        path = self.directory / 'SHA256SUMS'
        original = candidate.validate_manifest(path.read_bytes())

        def reapprove(rows):
            raw = ''.join(f'{v}  {k}\n' for k, v in rows.items()).encode()
            self.approval['android']['candidate_manifest_sha256'] = write(path, raw)
            self.approve()

        for name, refusal in [('guest-agent', 'guest agent differs from release'),
                              ('root.ext4', 'differs from staged rootfs'),
                              ('data.ext4', 'differs from staged data_disk'),
                              ('android-text-ime.apk', 'Unpinned managed text IME input')]:
            with self.subTest(name=name):
                reapprove(dict(original, **{name: '0' * 64}))
                self.review(refused=refusal)
        reapprove({k: v for k, v in original.items() if k != 'busybox'})
        self.review(refused='requires pinned BusyBox')
        changed = write(self.directory / 'android-profile.json', b'{"version":true}')
        reapprove(dict(original, **{'android-profile.json': changed}))
        self.review(refused='Unexpected Android profile')

    def test_android_metadata_requires_private_files_and_raw_profile_digest(self):
        self.android_services()
        for name in ('SHA256SUMS', 'android-profile.json'):
            path = self.directory / name
            raw = path.read_bytes()
            path.chmod(0o644)
            self.review(refused='unsafe owner')
            path.unlink()
            self.review(refused=name)
            write(path, b'x' * 4097)
            self.review(refused='oversize Android metadata')
            write(path, raw)
        path = self.directory / 'android-profile.json'
        write(path, path.read_bytes().rstrip(b'\n'))
        self.review(refused='digest mismatch for android-profile.json')

    def test_android_metadata_change_during_replay(self):
        self.android_services()
        replay = self.review()['review_sha256']
        check = tool.check_android_candidate

        def change_after_check(directory, approval):
            check(directory, approval)
            path.chmod(0o644)

        for name in ('SHA256SUMS', 'android-profile.json'):
            path = self.directory / name
            with self.subTest(name=name), patch.object(tool, 'check_android_candidate', change_after_check):
                self.review('--replay-sha256', replay, refused='fixture changed')
            path.chmod(0o600)

    def test_android_review_rejects_reapproved_profile_changes(self):
        from android_persistent_acceptance import PROFILE, canonical
        _, profile, sizes = self.android_services()
        for role in sizes:
            sizes[role] -= 1
            self.review(refused='Android artifact size')
            sizes[role] += 1
        for changes in (dict(runtime_profile=tool.DESKTOP_SHAPE), dict(preview_ports=[80]),
                        dict(persistent_network_mode='restricted_ipv4_egress'),
                        dict(android_boot=dict(profile['android_boot'], data_disk_sha256='0' * 64))):
            self.pin_smoke(json.dumps(profile | changes).encode())
            self.review(refused='smoke profile differs')
        raw = fixtures.sha(canonical(PROFILE) + b'\n')
        self.approval['android']['guest_profile_sha256'] = raw
        profile['android_boot']['guest_profile_sha256'] = raw
        self.pin_smoke(json.dumps(profile).encode())
        self.review(refused='canonical guest profile')

    def test_android_review_rejects_reapproved_resource_changes(self):
        cfg, _, _ = self.android_services()
        for section in ('capacity', 'qualification_reserve'):
            for key in ('disk_mib', 'vcpus', 'memory_mib'):
                cfg['runtime'][section][key] += 1
                self.pin_services(json.dumps(cfg).encode())
                self.review(refused='fleet capacity' if section == 'capacity' else 'qualification reserve')
                cfg['runtime'][section][key] -= 1
        for key in ('min_memory_bytes', 'min_disk_bytes'):
            cfg['installer'][key] -= 1
            self.approval['preflight'][key] -= 1
            self.pin_service_input('preflight.json', json.dumps(cfg['installer']).encode())
            self.pin_services(json.dumps(cfg).encode())
            self.review(refused='preflight floors')
            cfg['installer'][key] += 1
            self.approval['preflight'][key] += 1

    def test_android_service_review_replays_for_registration(self):
        self.android_registration_replay()

    def test_linux_service_review_and_android_registration_require_explicit_verifier(self):
        tools = self.cfg.tools / 'linux'
        tools.mkdir(mode=0o700)
        self.cfg = tool.build.Config(self.cfg.checkout, self.cfg.rev, self.cfg.day, tools,
                                     tool.build.KEY_MODE, linux_go=fixtures.LINUX_GO)
        self.host = fixtures.FakeHost(self.cfg, extra={'./guest-bootstrap': elf()})
        self.record = tool.build.build(self.cfg, self.host)
        self.host.argvs.clear()
        self.approval['record_sha256'] = fixtures.sha(tool.build.record_text(self.record).encode())
        self.approve()
        self.review(refused='shapebox-darwin')
        self.assertEqual(self.host.argvs, [])
        self.android_registration_replay('--linux-go', fixtures.LINUX_GO)
        # Each review runs bootstrap, a positive verification and a wrong-version check.
        self.assertEqual(len(self.host.ran(str(self.cfg.verifier))), 6)
        bootstraps = self.host.ran('--openssl')
        self.assertEqual([cmd[cmd.index('--openssl') + 1] for cmd in bootstraps], ['/usr/bin/openssl'] * 3)

    def android_service_review(self, *profile):
        self.android_services()
        verifier = self.cfg.tools / 'test-verifier'
        pins = dict(file_sha256=write(self.directory / 'service-plan.json', b'plan'),
                    plan_sha256='1'*64, server_ca_sha256='2'*64, node_ca_sha256='3'*64,
                    verifier_sha256=write(verifier, b'fake verifier'))
        verifier.chmod(0o700)
        self.approval['service_plan'] = pins
        self.approve()
        run = self.enterContext(patch.object(tool.subprocess, 'run'))
        run.return_value.returncode = 0
        run.return_value.stdout = (pins['plan_sha256'] + '\n').encode()
        plan = self.review('--plan-verifier', str(verifier), *profile)
        self.assertFalse(plan['applicable'])
        self.assertEqual(plan['record_sha256'], self.approval['record_sha256'])
        return plan, verifier

    def test_android_release_readback_replays_service_review(self):
        import android_release_readback as readback

        plan, verifier = self.android_service_review()
        root = self.directory / 'rootfs'
        args = SimpleNamespace(fixture=self.directory, approval_sha256=self.pin, tools=self.cfg.tools,
                               plan_verifier=verifier, openssl=None, linux_go=None, android_archive=None,
                               android_archive_sha256=None, replay_sha256=plan['review_sha256'],
                               rev='f' * 40, root=root)
        root_sha = plan['artifacts']['rootfs']['sha256']
        agent_sha = plan['guest_agent_sha256']
        receipt = dict(root_sha256=root_sha, guest_agent_sha256=agent_sha, qualified=False)
        with patch.object(readback.disk, 'readback', return_value=receipt) as inspect:
            with self.assertRaises(tool.Refused):
                readback.review(args, self.host)
            inspect.assert_not_called()
            args.rev = self.cfg.rev
            result = readback.review(args, self.host)
            inspect.assert_called_once_with(root, root_sha, agent_sha)
        self.assertIs(result['qualified'], False)
        self.assertEqual(result['review_sha256'], plan['review_sha256'])

    def android_registration_replay(self, *profile):
        import android_persistent_acceptance as candidate
        import release_n_android as registration

        plan, verifier = self.android_service_review(*profile)
        metadata = self.cfg.tools / 'candidate-12345678'
        metadata.mkdir(mode=0o700)
        artifacts = self.approval['artifacts']
        sums = (self.directory / 'SHA256SUMS').read_bytes()
        rows = candidate.validate_manifest(sums)
        rows['SHA256SUMS'] = write(metadata / 'SHA256SUMS', sums)
        write(metadata / 'android-profile.json', (self.directory / 'android-profile.json').read_bytes())
        self.enterContext(patch.multiple(registration, ANDROID_CANDIDATE_NAME=metadata.name,
                                         ANDROID_RECORD_SHA=plan['record_sha256'],
                                         ANDROID_CANDIDATE_PINS={k: rows[k] for k in registration.ANDROID_PIN_NAMES},
                                         ANDROID_INITRD_SHA=artifacts['initrd'], KERNEL_SHA=artifacts['kernel']))
        self.enterContext(patch.object(registration.install, 'FIRECRACKER_PINS',
                                      {k: artifacts[k.split('-')[0]] for k in registration.install.FIRECRACKER_PINS}))
        node = plan['node']['expected_node_id']
        nodes = self.cfg.tools / 'nodes'
        write(nodes, json.dumps({'nodes': [dict(id=node, pool=registration.ANDROID_POOL)]}).encode())
        common = ['--fixture', str(self.directory), '--approval-sha256', self.pin,
                  '--replay-sha256', plan['review_sha256'], '--tools', str(self.cfg.tools),
                  '--plan-verifier', str(verifier), '--candidate-metadata', str(metadata)]

        def invoke(command, *args):
            if profile:
                before = list(self.host.argvs)
                out, err = io.StringIO(), io.StringIO()
                with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
                    code = registration.main([command, *common, *args], runner=self.host)
                self.assertEqual((code, out.getvalue()), (2, ''))
                self.assertIn('refused', json.loads(err.getvalue()))
                self.assertFalse(Path(args[args.index('--out') + 1]).exists())
                self.assertEqual(self.host.argvs, before)
            out = io.StringIO()
            with contextlib.redirect_stdout(out):
                self.assertEqual(registration.main([command, *common, *profile, *args], runner=self.host), 0)
            result = json.loads(out.getvalue())
            self.assertFalse(result['applicable'])
            self.assertEqual(result['review_sha256'], plan['review_sha256'])
            return result

        path = self.cfg.tools / 'specs'
        result = invoke('specs-v4', '--nodes', str(nodes), '--android-node', node,
                        '--android-project', 'project', '--standalone-install', '--out', str(path))
        spec = registration.read_json(path / 'artifact-policy.json')
        receipt = self.cfg.tools / 'receipt'
        write(receipt, json.dumps(dict(spec, id='policy', manifest_sha256=result['manifest_sha256'])).encode())
        template = self.cfg.tools / 'template'
        invoke('template-v4', '--policy-receipt', str(receipt), '--out', str(template))
        self.assertEqual(registration.read_json(template / 'android-template.json'),
                         registration.template_spec('policy'))

    def test_service_plan_requires_independent_evidence(self):
        path = self.directory / 'service-plan.json'
        path.symlink_to('missing')
        self.review(refused='unapproved service plan')
        path.unlink()
        self.approval['service_plan'] = {}
        self.approve()
        self.review(refused='requires reviewed services')
        self.pin_smoke(json.dumps(self.smoke_profile()).encode())
        self.review(refused='service plan pins')
        verifier = self.cfg.tools / 'test-verifier'
        pins = dict(file_sha256=write(path, b'plan'), plan_sha256='1' * 64, server_ca_sha256='2' * 64,
                    node_ca_sha256='3' * 64, verifier_sha256=write(verifier, b'non-executable fixture'))
        self.approval['service_plan'] = pins
        self.approve()
        args = ('--plan-verifier', str(verifier))
        with patch.object(tool.subprocess, 'run') as run:
            self.review(refused='absolute plan verifier')
            self.review('--plan-verifier', str(path), refused='verifier inside fixture')
            self.review(*args, refused='unsafe or changed')
            verifier.chmod(0o700)
            write(path, b'other')
            self.review(*args, refused='file differs')
            write(path, b'plan')
            run.assert_not_called()
            run.return_value.returncode = 2
            run.return_value.stdout = (pins['plan_sha256'] + '\n').encode()
            self.review(*args, refused='canonical Go plan')
            run.return_value.returncode = 0
            plan = self.review(*args)
            self.assertEqual(plan['service_plan'], pins)
            self.assertFalse(plan['applicable'])
            self.assertEqual(self.review(*args, '--replay-sha256', plan['review_sha256']), plan)
            payload = json.loads(run.call_args.kwargs['input'])
            self.assertNotIn('recovery', payload)
            self.assertNotIn('recovery', plan)
            self.assertEqual(base64.b64decode(payload['plan']), b'plan')
            self.assertEqual(payload['config'], json.loads((self.directory / 'services.json').read_bytes()))
            self.assertEqual(payload['snapshot'], json.loads((self.directory / 'preflight-snapshot.json').read_bytes()))
            self.assertEqual(payload['pins']['smoke_profile_sha256'], plan['service_inputs']['smoke_profile_sha256'])
            self.assertNotIn('server-ca.pem', json.dumps(plan))
            self.assertEqual(run.call_args.kwargs['env'], {})

    def test_recovery_requires_independent_directory_identities(self):
        valid = dict(state_inode=129, parent_inode=130)
        self.approval['recovery'] = valid
        self.approve()
        self.review(refused='requires a reviewed service plan')
        self.approval['service_plan'] = {}
        self.approve()
        self.review(refused='requires reviewed services')
        for bad in (None, {}, dict(state_inode=129), dict(valid, other=123)):
            self.approval['recovery'] = bad
            self.approve()
            self.review(refused='fields for recovery')
        for field in valid:
            for n in (False, True, 0, -1, 1.0, '1', 2**64, 128, 130 if field == 'state_inode' else 129):
                with self.subTest(field=field, inode=n):
                    self.approval['recovery'] = valid | {field: n}
                    self.approve()
                    self.review(refused='recovery inodes')

    def test_recovery_binds_workspace_plan_and_replay(self):
        verifier = self.cfg.tools / 'test-verifier'
        pins = dict(file_sha256=write(self.directory / 'service-plan.json', b'plan'), plan_sha256='1' * 64,
                    server_ca_sha256='2' * 64, node_ca_sha256='3' * 64, verifier_sha256=write(verifier, b'fixture'))
        verifier.chmod(0o700)
        args = ('--plan-verifier', str(verifier))
        self.approval['service_plan'] = pins
        for data in ('/var/lib/shapebox', '/var/lib/agents-cloud'):
            self.approval['data_dir'] = self.observed['data_dir'] = data
            self.observe()
            smoke = self.smoke_profile()
            config = json.loads((self.directory / 'services.json').read_bytes())
            parent = data + '/release-n-runtime'
            recovery = dict(state_directory=data + '/recovery-registry', allowed_parents=[parent])
            inodes = dict(state_inode=2**64 - 1, parent_inode=130)
            with self.subTest(data=data), patch.object(tool.subprocess, 'run') as run:
                self.pin_services(json.dumps(dict(config, reboot_recovery=recovery)).encode())
                self.review(*args, refused='fields for services')
                self.approval['recovery'] = inodes
                self.pin_services(json.dumps(config).encode())
                self.review(*args, refused='recovery directories')
                for bad in (None, dict(recovery, state_directory=parent), dict(recovery, allowed_parents=[data]),
                            dict(recovery, allowed_parents=[parent, data]), dict(recovery, extra=False)):
                    self.pin_services(json.dumps(dict(config, reboot_recovery=bad)).encode())
                    self.review(*args, refused='recovery directories')
                self.pin_services(json.dumps(dict(config, reboot_recovery=recovery)).encode())
                self.review(*args, refused='requires reviewed services')
                self.pin_smoke(json.dumps(smoke).encode())
                self.review(*args, refused='smoke profile differs')
                self.pin_smoke(json.dumps(dict(smoke, workspace=parent + '/workspace')).encode())
                run.assert_not_called()
                run.return_value.returncode = 0
                run.return_value.stdout = (pins['plan_sha256'] + '\n').encode()
                plan = self.review(*args)
                self.assertEqual(plan['recovery'], inodes)
                self.assertFalse(plan['applicable'])
                payload = json.loads(run.call_args.kwargs['input'])
                self.assertEqual(payload['recovery'], inodes)
                self.assertEqual(payload['config']['reboot_recovery'], recovery)
                self.approval['recovery'] = dict(inodes, parent_inode=131)
                self.approve()
                self.review(*args, '--replay-sha256', plan['review_sha256'], refused='changed on replay')
            del self.approval['recovery']
            (self.directory / 'smoke-profile.json').unlink()

    def test_services_replay_and_optional_controls(self):
        config = self.services()
        self.pin_services(json.dumps(config).encode())
        plan = self.review()
        self.assertFalse(plan['applicable'])
        self.assertEqual(plan['service_inputs']['services_sha256'], self.approval['service_inputs']['services_sha256'])
        self.assertEqual(self.review('--replay-sha256', plan['review_sha256']), plan)
        self.pin_services(json.dumps(config, indent=2).encode())
        self.review('--replay-sha256', plan['review_sha256'], refused='changed on replay')
        policy = dict(version=2, historical_helper_sha256=plan['node']['artifact']['sha256'],
                      historical_helper_path=plan['node']['installed_agent'], historical_provenance_sha256='',
                      contract='current-qualified-helper-before-start-v1')
        config.update(resource_envelope=True, helper_memory_limit=True, managed_ipv4_forwarding=True,
                      resume_retirement_policy=policy)
        self.pin_services(json.dumps(config).encode())
        self.review()
        self.pin_snapshot(dict(self.snapshot(), memory_total_bytes=8 << 30, kernel='6.11.0'))
        self.review(refused='forwarding kernel')
        config['managed_ipv4_forwarding'] = False
        policy['historical_helper_sha256'] = 'a' * 64
        self.pin_services(json.dumps(config).encode())
        self.review(refused='retirement policy')

    def test_retirement_requires_r8_release_root_even_with_matching_agent(self):
        config = self.services()
        digest = self.record['manifest_files']['bin/node-agent']
        policy = dict(version=2, historical_helper_sha256=digest, historical_provenance_sha256='',
                      contract='current-qualified-helper-before-start-v1')
        config.update(resource_envelope=True, resume_retirement_policy=policy)
        for root, refusal in (('/opt/shapebox-services', None), ('/opt/agents-cloud-services', 'retirement policy')):
            with self.subTest(root=root):
                policy['historical_helper_path'] = f'{root}/releases/{digest}/node-agent'
                self.pin_services(json.dumps(config).encode())
                self.review(refused=refusal)

    def test_services_refuse_reapproved_substitutions(self):
        cfg = self.services()
        rt, pol = cfg['runtime'], cfg['resource_policy']
        for damage, reason in [
                (dict(installer=dict(cfg['installer'], enable_service=1)), 'boot-enabled'),
                (dict(smoke_profile_file='/tmp/profile.json'), 'service input path'),
                (dict(helper_preflight_file='/tmp/config.json'), 'service input path'),
                (dict(publication={}), 'fields'),
                (dict(resource_envelope=1), 'service flag'),
                (dict(helper_memory_limit=True), 'resource envelope'),
                (dict(resume_retirement_policy={}), 'resource envelope'),
                (dict(runtime=dict(rt, trust_file='/tmp/trust')), 'trust path'),
                (dict(runtime=dict(rt, qualification_reserve=None)), 'qualification reserve'),
                (dict(runtime=dict(rt, capacity=dict(rt['capacity'], disk_mib=12287))), 'fleet capacity'),
                (dict(runtime=dict(rt, capacity=dict(rt['capacity'], vcpus=2.0))), 'fleet capacity'),
                (dict(resource_policy=dict(pol, node=dict(pol['node'], transfer_slots=True))), 'budget'),
                (dict(resource_policy=dict(pol, host=dict(pol['host'], runtime_budget_bytes=(5 << 30) - 1))), 'budget'),
                (dict(resource_policy=dict(pol, host=dict(pol['host'], system_reserve_bytes=(2 << 30) + 1))), 'budget')]:
            with self.subTest(damage=damage):
                self.pin_services(json.dumps(cfg | damage).encode())
                self.review(refused=reason)
        self.approval['service_inputs']['enable_service'] = cfg['installer']['enable_service'] = False
        self.pin_service_input('preflight.json', json.dumps(cfg['installer']).encode())
        self.pin_services(json.dumps(cfg).encode())
        self.review(refused='boot-enabled')

    def test_services_evidence_boundaries(self):
        path = self.directory / 'services.json'
        path.symlink_to('absent')
        self.review(refused='unapproved services.json')
        path.unlink()
        data = json.dumps(self.services()).encode()
        write(path, data)
        self.review(refused='unapproved services.json')
        self.pin_services(data)
        write(path, b'{}')
        self.review(refused='independent pin')
        self.pin_services(b'{"runtime":null,' + data[1:])
        self.review(refused='duplicate JSON key')
        self.pin_services(data.replace(b'"swap_max_bytes": 0', b'"swap_max_bytes": -0'))
        self.review(refused='negative zero')
        self.pin_services(b' ' * 16385)
        self.review(refused='oversize service input')
        path.unlink()
        self.review(refused='services.json')

    def test_service_inputs_replay_and_lab_mount(self):
        self.approval['data_dir'] = self.observed['data_dir'] = tool.LAB_DATA
        self.observe()
        docs = self.service_inputs()
        before = tool.build.tree_hashes(self.cfg.tools)
        plan = self.review()
        self.assertEqual(self.review('--replay-sha256', plan['review_sha256']), plan)
        self.assertEqual(before, tool.build.tree_hashes(self.cfg.tools))
        self.assertFalse(plan['applicable'])
        self.assertEqual(plan['service_inputs'], dict(self.approval['service_inputs'], relay_project_percent=50))
        self.assertNotIn(docs['runtime-trust.json']['public_key'], json.dumps(plan))
        self.assertFalse((self.directory / 'ticket').exists())
        self.pin_service_input('node.json', json.dumps(docs['node.json'], indent=2).encode())
        self.review('--replay-sha256', plan['review_sha256'], refused='changed on replay')

    def test_ops10_requires_matching_explicit_approval(self):
        node = self.service_inputs()['node.json']
        default = self.review()
        self.assertNotIn('metrics_listen', default['service_inputs'])
        policy = self.approval['service_inputs']
        listener = '127.0.0.1:9465'
        policy['metrics_listen'] = listener
        self.approve()
        self.review(refused='invalid fields')
        del policy['metrics_listen']
        raw = json.dumps(dict(node, metrics_listen=listener)).encode()
        self.pin_service_input('node.json', raw)
        self.review(refused='invalid fields')
        policy['metrics_listen'] = listener
        self.approve()
        plan = self.review()
        self.assertFalse(plan['applicable'])
        self.assertEqual(plan['service_inputs']['metrics_listen'], listener)
        self.assertEqual(self.review('--replay-sha256', plan['review_sha256']), plan)
        self.review('--replay-sha256', default['review_sha256'], refused='changed on replay')
        write(self.directory / 'node.json', json.dumps(node).encode())
        self.review(refused='independent pin')
        for bad in (None, False, '', 'localhost:9465', '0.0.0.0:9465', '127.0.0.1:18443', '[::1]:9465'):
            with self.subTest(listener=bad):
                policy['metrics_listen'] = listener
                self.pin_service_input('node.json', json.dumps(dict(node, metrics_listen=bad)).encode())
                self.review(refused='node identity')
                policy['metrics_listen'] = bad
                self.approve()
                self.review(refused='invalid OPS-10 listener')
        policy['metrics_listen'] = listener
        extra = dict(node, metrics_listen=listener, metrics_filesystems={'runtime': '/var'})
        self.pin_service_input('node.json', json.dumps(extra).encode())
        self.review(refused='invalid fields')

    def test_service_inputs_refuse_reapproved_substitutions(self):
        docs = self.service_inputs()
        for name, damage, reason in [
            ('preflight.json', dict(enable_service=1), 'preflight configuration'),
            ('preflight.json', dict(min_memory_bytes=1), 'preflight configuration'),
            ('preflight.json', dict(min_disk_bytes=float(4 << 30)), 'preflight configuration'),
            ('preflight.json', dict(data_dir=tool.LAB_DATA), 'preflight configuration'),
            ('preflight.json', dict(node_config_file='/other'), 'preflight configuration'),
            ('preflight.json', dict(artifacts=[]), 'preflight configuration'),
            ('node.json', dict(ticket='forbidden'), 'invalid fields'),
            ('node.json', dict(ticket_file='/other'), 'node identity'),
            ('node.json', dict(server_url='https://example.test'), 'node identity'),
            ('node.json', dict(server_ca_file='/etc/shapebox-input/node-ca.pem'), 'node identity'),
            ('node.json', dict(state_directory=tool.LAB_DATA + '/service-agent'), 'node identity'),
            ('node.json', dict(expected_node_id='e'*32), 'node identity'),
            ('node.json', dict(auto_qualification=1), 'node identity'),
            ('node.json', dict(relay_project_percent=True), 'node identity'),
            ('runtime-trust.json', dict(node_id='e'*32), 'runtime trust'),
            ('runtime-trust.json', dict(retired_public_keys=[]), 'fresh runtime trust'),
            ('runtime-trust.json', dict(public_key='A'*43), 'public key'),
            ('runtime-trust.json', dict(public_key='a'*42+'A'), 'public key'),
            ('runtime-trust.json', dict(public_key=docs['runtime-trust.json']['public_key'][:-1]+'9'), 'public key'),
        ]:
            with self.subTest(name=name, damage=damage):
                self.pin_service_input(name, json.dumps(docs[name] | damage).encode())
                self.review(refused=reason)
                self.pin_service_input(name, json.dumps(docs[name]).encode())

    def test_service_input_evidence_boundaries(self):
        docs = self.service_inputs()
        write(self.directory/'node.json', b'{}')
        self.review(refused='independent pin')
        self.pin_service_input('node.json', b'{"ticket_file":"other",' + json.dumps(docs['node.json']).encode()[1:])
        self.review(refused='duplicate JSON key')
        self.pin_service_input('node.json', json.dumps(docs['node.json']).encode('utf-16'))
        self.review(refused='malformed fixture')
        self.pin_service_input('node.json', b' ' * 16385)
        self.review(refused='oversize service input')
        del self.approval['preflight']
        self.approve()
        self.review(refused='complete preflight')
        del self.approval['service_inputs']
        self.approve()
        self.review(refused='unapproved service inputs')

    def test_snapshot_matches_installer_output(self):
        # Detect schema drift even when the synthetic builder and reviewer agree.
        source = (LAB.parents[1] / 'internal/installer/preflight.go').read_text()
        snapshot = self.snapshot()
        for name, row in [('Snapshot', snapshot), ('ArtifactObservation', snapshot['artifacts'][0]),
                          ('Finding', snapshot['findings'][0])]:
            body = source.split('type ' + name + ' struct {', 1)[1].split('\n}', 1)[0]
            self.assertEqual(set(re.findall(r'json:"([a-z0-9_]+)', body)), set(row))
        for finding in snapshot['findings']:
            self.assertIn('s.add("{code}", "{status}", "{detail}")'.format(**finding), source)

    def test_snapshot_refuses_reapproved_size_and_finding_substitutions(self):
        for size in (1, len(b'bin/node-agent') + 1, (512 << 20) + 1):
            with self.subTest(size=size):
                snapshot = self.snapshot()
                snapshot['artifacts'][0]['size_bytes'] = size
                self.pin_snapshot(snapshot)
                self.review(refused='wrong snapshot agent')
        for index in range(2):
            with self.subTest(index=index):
                snapshot = self.snapshot()
                snapshot['findings'][index]['detail'] = 'Qualification passed'
                self.pin_snapshot(snapshot)
                self.review(refused='contradictory')

    def test_snapshot_agent_size_requires_exact_verified_manifest(self):
        path = self.cfg.release / 'build-a' / (self.cfg.base + '.manifest.json')
        manifest = json.loads(path.read_bytes())
        agent = next(entry for entry in manifest['files'] if entry['path'] == 'bin/node-agent')
        agent['size'] += 1
        write(path, json.dumps(manifest).encode())
        with self.assertRaisesRegex(tool.Refused, 'independent pin'):
            tool.verified_agent_size(self.cfg, self.record)
        for size in (0, True, (512 << 20) + 1):
            agent['size'] = size
            self.record['hashes']['manifest'] = write(path, json.dumps(manifest).encode())
            with self.assertRaisesRegex(tool.Refused, 'artifact bounds'):
                tool.verified_agent_size(self.cfg, self.record)

    def test_agent_limit_without_preflight_snapshot(self):
        # Exercise the installer's size check after release verification
        # without generating a 512 MiB release.
        path = self.cfg.release / 'build-a' / (self.cfg.base + '.manifest.json')
        manifest = json.loads(path.read_bytes())
        agent = next(entry for entry in manifest['files'] if entry['path'] == 'bin/node-agent')
        with patch.object(tool.build, 'check_release', return_value=self.record):
            for size in (512 << 20, (512 << 20) + 1):
                agent['size'] = size
                self.record['hashes']['manifest'] = write(path, json.dumps(manifest).encode())
                if size == 512 << 20:
                    self.review()
                else:
                    self.review(refused='agent exceeds installer artifact bounds')

    def test_legacy_replay_cannot_ignore_unapproved_snapshot(self):
        previous = self.review()['review_sha256']
        path = self.directory / 'preflight-snapshot.json'
        write(path, json.dumps(dict(self.snapshot(), status='Blocked')).encode())
        self.review('--replay-sha256', previous, refused='unapproved preflight snapshot')
        path.unlink()
        path.symlink_to(self.directory / 'missing')
        self.review(refused='unapproved preflight snapshot')

    def test_pinned_preflight_replay(self):
        original = self.review()
        snapshot = self.snapshot()
        self.pin_snapshot(snapshot)
        plan = self.review()
        self.assertFalse(plan['applicable'])
        self.assertNotEqual(original['review_sha256'], plan['review_sha256'])
        self.assertEqual(self.review('--replay-sha256', plan['review_sha256']), plan)
        self.assertEqual(plan['preflight']['observed_at'], snapshot['observed_at'])
        write(self.directory / 'preflight-snapshot.json', b'{}')
        self.review(refused='independent pin')
        self.pin_snapshot(dict(snapshot, disk_available_bytes=9 << 30))
        self.review('--replay-sha256', plan['review_sha256'], refused='changed on replay')

    def test_snapshot_rejects_contradictions_even_when_pinned(self):
        for key, value, reason in [
            ('boot_id', 'b' * 36, 'host'), ('data_device', True, 'host'),
            ('reboot_required', 0, 'host'), ('clock_synchronized', 1, 'platform'),
            ('kvm_accessible', False, 'platform'), ('os_version', '22.04', 'platform'),
            ('memory_available_bytes', 1, 'memory'), ('disk_available_bytes', 1, 'disk'),
            ('memory_total_bytes', 1, 'total memory'), ('observed_at', '', 'time'),
            ('observed_at', '0001-01-01T00:00:00Z', 'time'),
            ('observed_at', '0001-01-01T00:00:00.000000000Z', 'time'),
            ('memory_total_bytes', (4 << 30) + 1, 'memory'),
            ('memory_available_bytes', (3 << 30) + 1, 'memory'),
            ('cgroup_controllers', ['cpu', 'io misc', 'memory', 'pids'], 'controller'),
            ('cgroup_controllers', ['cpu', 'memory'], 'controller'), ('findings', [], 'finding'),
            ('artifacts', [], 'node input'), ('unknown', 0, 'invalid fields'),
        ]:
            with self.subTest(key=key):
                self.pin_snapshot({**self.snapshot(), key: value})
                self.review(refused=reason)
        for key, value in [('kind', 'agent'), ('path', '/tmp/node-agent'),
                           ('size_bytes', True), ('sha256', 'f' * 64)]:
            snapshot = self.snapshot()
            snapshot['artifacts'][0][key] = value
            self.pin_snapshot(snapshot)
            self.review(refused='wrong snapshot agent')
        snapshot = self.snapshot()
        snapshot['findings'][1]['status'] = 'Blocked'
        self.pin_snapshot(snapshot)
        self.review(refused='contradictory')
        self.pin_snapshot(self.snapshot())
        self.approval['preflight']['min_disk_bytes'] = False
        self.approve()
        self.review(refused='insufficient disk')

    def test_existing_lab_mount_requires_pinned_opt_in(self):
        default = self.review()
        self.observed['data_dir'] = tool.LAB_DATA
        self.observe()
        self.review(refused='wrong host')
        self.approval['data_dir'] = tool.LAB_DATA
        self.approve()
        plan = self.review()
        self.assertNotEqual(plan['review_sha256'], default['review_sha256'])
        self.assertEqual(plan['node']['data_dir'], tool.LAB_DATA)
        self.assertEqual(plan['node']['state_directory'], tool.LAB_DATA + '/service-agent')
        self.assertEqual(plan['node']['bind_target'], '/var/lib/shapebox-node')
        self.assertEqual(plan['control_plane'], default['control_plane'])
        for key, row in plan['artifacts'].items():
            self.assertEqual(row['path'], tool.LAB_DATA + '/inputs/' + key)
        for path in ('/', tool.LAB_DATA + '/', tool.LAB_DATA + '/../shapebox', None):
            self.approval['data_dir'] = self.observed['data_dir'] = path
            self.approve()
            self.observe()
            self.review(refused='unsupported data directory')

    def test_untrusted_or_stale_pins_stop_before_verifier(self):
        self.approval['record_sha256'] = 'f' * 64
        write(self.directory / 'approval.json', json.dumps(self.approval).encode())
        self.review(refused='independent pin')
        self.approve()
        self.review(refused='build record differs')
        self.assertEqual(self.host.argvs, [])

    def test_substituted_release_and_candidate_refuse(self):
        write(self.directory / 'rootfs', b'substitute')
        self.review(refused='candidate digest mismatch for rootfs')
        write(self.cfg.release / 'build-a' / self.record['archive_name'], b'substitute')
        self.review(refused='release builds differ')

    def test_reapproved_runtime_executables_refuse(self):
        for name in ('firecracker', 'jailer'):
            with self.subTest(name=name):
                path = self.directory / name
                pins = self.approval['artifacts']
                previous = pins[name]
                pins[name] = write(path, b'unreviewed ' + name.encode())
                self.approve()
                self.review(refused='v1.16.0 runtime pin mismatch for ' + name)
                write(path, name.encode())
                pins[name] = previous

    def test_wrong_device_or_boot_refuses(self):
        target = self.observed['target']
        for field in target:
            with self.subTest(field=field):
                old = target[field]
                target[field] = old + 1 if type(old) is int else '1' + old
                self.observe()
                self.review(refused='wrong host or data device')
                target[field] = old
        del self.approval['target']['data_device']
        self.approve()
        self.review(refused='approved device')

    def test_ambiguous_evidence_refuses(self):
        self.observed['target']['data_device'] = 2049.0
        self.observe()
        self.review(refused='wrong host or data device')
        path = self.directory / 'observed.json'
        write(path, b'{"ticket_mode": 420, ' + path.read_bytes()[1:])
        self.review(refused='duplicate JSON key')

    def test_unsafe_or_incomplete_preflight_refuses(self):
        for name, value, reason in [('status', 'Blocked', 'preflight'), ('status', 'NeedsReboot', 'preflight'),
                                    ('reboot_required', True, 'reboot'), ('reflink_verified', False, 'reflink'),
                                    ('architecture', 'arm64', 'wrong host'), ('data_dir', '/', 'wrong host'),
                                    ('data_mode', 0o750, 'permissions'), ('ticket_mode', 0o640, 'permissions'),
                                    ('ticket_uid', 1000, 'permissions'), ('data_uid', False, 'permissions'),
                                    ('trust_node_id', 'b' * 32, 'ticket reservation')]:
            with self.subTest(name=name, value=value):
                original = self.observed[name]
                self.observed[name] = value
                self.observe()
                self.review(refused=reason)
                self.observed[name] = original

    def test_weak_local_permissions_links_and_secret_fields_refuse(self):
        path = self.directory / 'observed.json'
        path.chmod(0o644)
        self.review(refused='unsafe owner')
        self.observed['ticket'] = 'forbidden-secret'
        self.observe()
        self.review(refused='invalid fields for observation')
        del self.observed['ticket']
        self.observe()
        kernel = self.directory / 'kernel'
        kernel.unlink()
        kernel.symlink_to(self.directory / 'rootfs')
        self.review(refused='unsafe owner')

    def test_restore_requires_exact_release_initrd(self):
        path = self.directory / 'initrd'
        path.unlink()
        self.review(refused='initrd')
        pins = self.approval['artifacts']
        pins['initrd'] = write(path, archive(elf() + b'other release'))
        self.approve()
        self.review(refused='does not match the release bootstrap')
        del pins['initrd']
        path.unlink()
        self.approve()
        self.review(refused='restore initrd')
        self.approval['restore'] = False
        self.approve()
        self.assertNotIn('initrd', self.review()['artifacts'])

    def test_non_restore_replay_refuses_unapproved_initrd(self):
        path = self.directory / 'initrd'
        path.unlink()
        self.approval['restore'] = False
        del self.approval['artifacts']['initrd']
        self.approve()
        plan = self.review()
        replay = ('--replay-sha256', plan['review_sha256'])
        write(path, archive(elf()))
        self.review(*replay, refused='unapproved initrd')
        path.unlink()
        path.symlink_to('missing')
        self.review(*replay, refused='unapproved initrd')
        path.unlink()
        self.assertEqual(self.review(*replay), plan)

    def test_runtime_limit_precedes_hashing_without_smoke_profile(self):
        # A pinned file can still exceed hostruntime.artifactLimit. Mock
        # its digest so neither boundary requires reading a large image.
        original = tool.build.sha_file
        for role in ('kernel', 'firecracker', 'jailer', 'initrd'):
            path = self.directory / role
            data = path.read_bytes()
            reads = []

            def sha_file(source):
                if source == path:
                    reads.append(source)
                    return self.approval['artifacts'][role]
                return original(source)

            with self.subTest(role=role), patch.object(tool.build, 'sha_file', sha_file):
                with path.open('wb') as stream:
                    stream.truncate(512 << 20)
                self.review()
                self.assertEqual(reads, [path])
                try:
                    with path.open('r+b') as stream:
                        stream.truncate((512 << 20) + 1)
                except OSError as exc:
                    if exc.errno != errno.EFBIG:
                        raise
                    # Some build environments cap each file at exactly
                    # 512 MiB. Keep checking the first disallowed size.
                    original_private = tool.private

                    def oversized(source, **kwargs):
                        st = original_private(source, **kwargs)
                        return SimpleNamespace(st_size=(512 << 20) + 1) if source == path else st

                    with patch.object(tool, 'private', oversized):
                        self.review(refused='artifact size outside bounds')
                else:
                    self.review(refused='artifact size outside bounds')
                self.assertEqual(reads, [path])
            write(path, data)

    def test_staged_binary_substitutions_refuse_fresh_and_replay(self):
        previous = self.review()['review_sha256']
        for name in ('node-agent', 'shapebox', 'guest-bootstrap'):
            path = self.directory / name
            with self.subTest(name=name):
                write(path, b'other release')
                self.review(refused='staged binary')
                self.review('--replay-sha256', previous, refused='staged binary')
                self.assertEqual(path.read_bytes(), b'other release')
                path.unlink()
                path.symlink_to('absent')
                self.review(refused='unsafe owner')
                path.unlink()

    def test_staged_binary_lookup_error_is_not_absence(self):
        previous = self.review()['review_sha256']
        lstat = Path.lstat

        def failed_lookup(path):
            if path == self.directory / 'node-agent':
                raise OSError('staged lookup failed')
            return lstat(path)

        with patch.object(Path, 'lstat', failed_lookup):
            self.review('--replay-sha256', previous, refused='staged lookup failed')

    def test_fixture_changes_during_review_refuse_fresh_and_replay(self):
        plan = self.review()
        replay = ('--replay-sha256', plan['review_sha256'])
        layout = tool.layout
        kernel = self.directory / 'kernel'
        data = kernel.read_bytes()

        def change_after_artifact_checks(*args):
            result = layout(*args)
            if change == 'mode':
                kernel.chmod(0o666)
            elif change == 'replace':
                write(other, data)
                other.replace(kernel)
            elif change == 'link':
                other.hardlink_to(kernel)
            elif change == 'rewrite':
                kernel.write_bytes(b'KERNEL')
                previous = kernel.stat().st_mtime_ns - 10_000_000_000
                os.utime(kernel, ns=(previous, previous))
            elif change == 'late copy':
                write(other, b'not the verified agent')
            elif change == 'interrupted':
                write(other, b'partial')
            return result

        for change in ('mode', 'replace', 'link', 'rewrite', 'late copy', 'interrupted'):
            name = {'late copy': 'node-agent', 'interrupted': '.incoming-partial'}.get(change, 'spare')
            other = self.directory / name
            for flags in ((), replay):
                with self.subTest(change=change, replay=bool(flags)), patch.object(tool, 'layout', change_after_artifact_checks):
                    try:
                        reason = 'incomplete staging' if change == 'interrupted' else 'fixture changed'
                        self.review(*flags, refused=reason)
                    finally:
                        other.unlink(missing_ok=True)
                        write(kernel, data)
        self.assertEqual(self.review(*replay), plan)

    def test_interrupted_stage_blocks_review_before_verification(self):
        previous = self.review()['review_sha256']
        self.host.argvs.clear()
        residue = self.directory / ('.incoming-' + 'a' * 32)
        write(residue, b'interrupted')
        self.review(refused='incomplete staging')
        self.review('--replay-sha256', previous, refused='incomplete staging')
        self.assertEqual(residue.read_bytes(), b'interrupted')
        residue.unlink()
        residue.symlink_to('absent')
        self.review(refused='incomplete staging')
        self.assertTrue(residue.is_symlink())
        self.assertEqual(self.host.argvs, [])

    def test_wrong_guest_agent_refuses(self):
        self.approval['guest_agent_sha256'] = 'b' * 64
        self.approve()
        self.review(refused='guest agent differs')

    def test_changed_review_inputs_refuse_replay_even_when_reapproved(self):
        previous = self.review()['review_sha256']
        self.approval['artifacts']['kernel'] = write(self.directory / 'kernel', b'new kernel')
        self.approve()
        self.review('--replay-sha256', previous, refused='changed on replay')
        previous = self.review()['review_sha256']
        for name in ('reserved_node_id', 'expected_node_id', 'trust_node_id'):
            self.observed[name] = 'd' * 32
        self.observe()
        self.review(refused='ticket reservation')
        self.approval['reserved_node_id'] = 'd' * 32
        self.approve()
        self.review('--replay-sha256', previous, refused='changed on replay')


if __name__ == '__main__':
    unittest.main()
