"""Synthetic local readings only. No node, guest or service is required."""
import hashlib
from pathlib import Path
from types import SimpleNamespace
import tempfile
import unittest
from unittest.mock import patch

import android_persistent_acceptance as acceptance
import android_api_fixture as api
import android_managed_fixture as managed
from android_managed_contract import resources


class AndroidCapacityObservation(unittest.TestCase):
    def setUp(self):
        def replace(name, **kwargs):
            mock = patch(name, **kwargs)
            self.addCleanup(mock.stop)
            return mock.start()

        self.memory = replace('pathlib.Path.read_text')
        self.affinity = replace('os.sched_getaffinity', create=True)
        self.disk = replace('shutil.disk_usage')
        self.set_capacity(api.resources())

    def set_capacity(self, contract, extra=0):
        self.memory.return_value = 'MemAvailable: %d kB\n' % (
            contract['required_available_memory_bytes'] // 1024 + extra)
        self.affinity.return_value = set(range(contract['required_vcpus'] + extra))
        self.disk.return_value = SimpleNamespace(free=contract['required_free_bytes'] + extra)

    def test_api_checks_runs_mount_before_allocation(self):
        self.assertEqual(api.preflight()['free_bytes'], api.resources()['required_free_bytes'])
        self.disk.assert_called_once_with(Path('/var/lib/agents-cloud/runs'))

    def test_api_refuses_ambiguous_measurements(self):
        valid = self.memory.return_value
        for reading in (valid + valid, valid.replace('kB', 'B'), valid + 'MemAvailable: unknown\n'):
            with self.subTest(reading=reading), self.assertRaisesRegex(ValueError, 'available_memory_bytes'):
                self.memory.return_value = reading
                api.preflight()

    def test_api_refuses_non_integer_contract(self):
        for field in ('runtime_capacity', 'qualification_reserve', 'project_quota'):
            observed = api.preflight()
            observed[field]['vcpus'] = float(observed[field]['vcpus'])
            with self.subTest(field=field), self.assertRaisesRegex(ValueError, field):
                api.admit(observed)
        observed = api.preflight()
        observed['project_quota']['machines'] = True
        with self.assertRaisesRegex(ValueError, 'project_quota'):
            api.admit(observed)

    def test_workspace_recheck_refuses_any_shortfall_before_binding(self):
        workspace = Path('/fixture/workspace')
        fixture = SimpleNamespace(profile={'workspace': str(workspace)}, guest='/fixture/guest')
        for module, contract in ((api, api.resources()), (managed, resources(2)), (managed, resources(100))):
            for field in ('free_bytes', 'available_memory_bytes', 'vcpus'):
                with self.subTest(mode=module.__name__, cycles=contract.get('cycles'), field=field):
                    self.set_capacity(contract)
                    self.disk.side_effect = None
                    if module is api:
                        api.preflight()
                    else:
                        managed.preflight(Path('/var/lib/agents-cloud/runs'), contract['cycles'])
                    if field == 'free_bytes':
                        minimum = contract['required_free_bytes']
                        self.disk.side_effect = lambda path: SimpleNamespace(free=minimum - int(path == workspace))
                    elif field == 'available_memory_bytes':
                        self.memory.return_value = 'MemAvailable: %d kB' % (contract['required_available_memory_bytes']//1024 - 1)
                    else:
                        self.affinity.return_value.pop()
                    with patch.object(Path, 'read_bytes', return_value=b'guest'), patch.object(module, 'validate_candidate') as validate:
                        with self.assertRaisesRegex(ValueError, field):
                            module.prepare(fixture, dict(candidate='/candidate', cycles=contract.get('cycles')))
                        validate.assert_not_called()
                    self.disk.assert_called_with(workspace)

    def prepare_after_hashing(self, module, contract, root, change):
        workspace = Path(root) / 'workspace'
        workspace.mkdir()
        fixture = SimpleNamespace(root=Path(root), guest='/guest', profile={'workspace': str(workspace)})
        config = dict(candidate='/candidate', kernel='/kernel', cycles=contract.get('cycles'))

        def validate(*args):
            change()
            return dict.fromkeys(('busybox', 'root.ext4', 'data.ext4', 'android-profile.json'), 'a'*64)

        with patch.object(Path, 'read_bytes', return_value=b'fixture'), \
                patch.object(module, 'validate_candidate', side_effect=validate), \
                patch.object(module, 'private_read', return_value=b'kernel'), \
                patch.object(module, 'KERNEL_SHA', hashlib.sha256(b'kernel').hexdigest()), \
                patch.object(module, 'candidate_profile_digest', return_value='a'*64), \
                patch.object(module, 'bind_profile', return_value=fixture.profile) as bind:
            try:
                return module.prepare(fixture, config)
            except ValueError:
                bind.assert_not_called()
                self.assertFalse((fixture.root / 'profile.json').exists())
                raise

    def test_builder_profile_binds_guest_digest_in_both_modes(self):
        builder = Path(__file__).with_name('build-android-rootfs.sh').read_bytes()
        marker = b"""android-profile.json" <<'JSON'\n"""
        _, suffix = builder.split(marker)
        raw = suffix.split(b'\nJSON\n', 1)[0] + b'\n'
        acceptance.validate_profile(raw)
        expected = hashlib.sha256(acceptance.canonical(acceptance.PROFILE)).hexdigest()
        artifact = hashlib.sha256(raw).hexdigest()
        self.assertNotEqual(artifact, expected)
        for module, contract in ((api, api.resources()), (managed, resources(2))):
            with self.subTest(module=module.__name__), tempfile.TemporaryDirectory() as root:
                self.set_capacity(contract)
                workspace = Path(root) / 'work'
                workspace.mkdir()
                fixture = SimpleNamespace(root=Path(root), guest='/guest', profile={'workspace': str(workspace)})
                rows = {'busybox': 'a'*64, 'root.ext4': 'b'*64, 'data.ext4': 'c'*64,
                        'android-profile.json': artifact}
                config = dict(candidate='/candidate', kernel='/kernel', cycles=contract.get('cycles'))
                with patch.object(Path, 'read_bytes', return_value=b'fixture'), \
                        patch.object(module, 'validate_candidate', return_value=rows), \
                        patch.object(module, 'private_read', return_value=b'kernel'), \
                        patch.object(module, 'KERNEL_SHA', hashlib.sha256(b'kernel').hexdigest()), \
                        patch.object(acceptance, 'private_read', return_value=raw), \
                        patch.object(acceptance, 'KERNEL_SHA', module.KERNEL_SHA):
                    module.prepare(fixture, config)
                self.assertEqual(fixture.profile['android_boot']['guest_profile_sha256'], expected)
                self.assertEqual(rows['android-profile.json'], artifact)

    def test_profile_requires_both_exact_bytes_and_valid_guest_configuration(self):
        canonical = acceptance.canonical(acceptance.PROFILE)
        foreign = acceptance.canonical(dict(acceptance.PROFILE, version=True))
        for raw, pinned in ((canonical, canonical+b'\n'), (foreign, foreign)):
            with patch.object(acceptance, 'private_read', return_value=raw):
                with self.assertRaises((ValueError, RuntimeError)):
                    acceptance.candidate_profile_digest(Path('/candidate'), hashlib.sha256(pinned).hexdigest())

    def test_capacity_loss_while_hashing_stops_profile_binding(self):
        for module, contract in ((api, api.resources()), (managed, resources(2)), (managed, resources(100))):
            for field in ('free_bytes', 'available_memory_bytes', 'vcpus'):
                with self.subTest(mode=module.__name__, cycles=contract.get('cycles'), field=field), tempfile.TemporaryDirectory() as root:
                    self.set_capacity(contract)

                    def change():
                        if field == 'free_bytes':
                            self.disk.return_value.free -= 1
                        elif field == 'available_memory_bytes':
                            self.memory.return_value = 'MemAvailable: %d kB' % (contract['required_available_memory_bytes']//1024 - 1)
                        else:
                            self.affinity.return_value.pop()

                    with self.assertRaisesRegex(ValueError, field):
                        self.prepare_after_hashing(module, contract, root, change)

    def test_provenance_records_actual_workspace_reading_and_surplus(self):
        for module, contract in ((api, api.resources()), (managed, resources(2)), (managed, resources(100))):
            for extra in (0, 3):
                with self.subTest(mode=module.__name__, cycles=contract.get('cycles'), extra=extra), tempfile.TemporaryDirectory() as root:
                    self.set_capacity(contract, extra+1)
                    result = self.prepare_after_hashing(module, contract, root, lambda: self.set_capacity(contract, extra))
                    self.disk.assert_called_with(Path(root) / 'workspace')
                    surplus = dict(free_bytes=extra, available_memory_bytes=extra*1024, vcpus=extra)
                    self.assertEqual(result['resource_headroom'], surplus)
                    for key, delta in surplus.items():
                        self.assertEqual(result['resource_observation'][key], contract['required_'+key] + delta)
