import base64
import copy
import json
from pathlib import Path
import tempfile
import unittest

from paired_snapshot_fixture import read_fork_identity, validate_identity
from publication_restore_fixture import assert_pair_absent


def host_key(raw):
    blob = b'\x00\x00\x00\x0bssh-ed25519\x00\x00\x00\x20' + raw
    return 'ssh-ed25519 ' + base64.b64encode(blob).decode()


class ManagedPublicationRestoreEvidenceTests(unittest.TestCase):
    def setUp(self):
        binding = dict(machine_id='a'*32, snapshot_id='b'*32, operation_id='c'*32)
        self.instance = dict(os_machine_id='d'*32, hostname='ac-' + binding['machine_id'], restore=binding)
        self.values = ['d'*32, self.instance['hostname'], host_key(bytes(range(32))), '/etc/machine-id']
        self.local = dict(**binding, source_identity=['e'*32, 'source-host'])
        self.args = dict(**self.local, prior_values=['f'*32, 'ac-' + '1'*32, host_key(bytes(range(1, 33))),
                                                   '/etc/machine-id'])

    def test_fresh_observed_identity(self):
        for args in (self.local, self.args):
            validate_identity(self.instance, copy.deepcopy(self.instance), self.values, list(self.values), **args)

    def test_rejects_reused_identity_and_wrong_binding(self):
        for field in ('machine_id', 'snapshot_id', 'operation_id'):
            for replacement in ('1'*32, None):
                bad = copy.deepcopy(self.instance)
                bad['restore'][field] = replacement
                for args in (self.local, self.args):
                    with self.subTest(field=field), self.assertRaises(RuntimeError):
                        validate_identity(bad, bad, self.values, self.values, **args)
        for field, old in ((0, 'e'*32), (0, 'f'*32), (0, 'D'*32), (0, 'd'*31),
                           (1, 'ac-' + '2'*32), (1, 'ac-' + 'd'*32), (2, host_key(bytes(range(1, 33)))),
                           (3, 'relative'), (3, '/etc/../etc/machine-id')):
            values = list(self.values)
            values[field] = old
            instance = copy.deepcopy(self.instance)
            if field < 2:
                instance[('os_machine_id', 'hostname')[field]] = old
            with self.subTest(field=field, old=old), self.assertRaises(RuntimeError):
                validate_identity(instance, instance, values, values, **self.args)

    def test_observer_must_run_again_on_cold_restart(self):
        def read(args, current, early, observed_link='/etc/machine-id'):
            def execute(script):
                if 'instance.json' in script:
                    return json.dumps(self.instance)
                if 'readlink /var/lib/dbus/machine-id' in script:
                    return '\n'.join([*self.values, current, ''])
                self.assertIn('dbus-link boot-id', script)
                return '\n'.join([*self.values[:3], observed_link, early, ''])
            return read_fork_identity(execute, **args)

        for args in (self.local, self.args):
            first = read(args, 'boot-one', 'boot-one')
            self.assertEqual(first, read(args, 'boot-two', 'boot-two'))
            with self.assertRaises(RuntimeError):
                read(args, 'boot-two', 'boot-one')
            with self.assertRaises(RuntimeError):
                read(args, 'boot-two', 'boot-two', '/stale')

    def test_rejects_malformed_and_relabelled_keys(self):
        old = self.args['prior_values'][2]
        for invalid in ('ssh-ed25519 ', 'ssh-ed25519 ' + '!' * 68, 'ssh-ed25519 ' + 'A' * 68,
                        old + ' new-comment', host_key(bytes(31)), old.replace('ssh-ed25519', 'ssh-rsa')):
            values = [*self.values[:2], invalid, self.values[3]]
            with self.subTest(key=invalid), self.assertRaises(RuntimeError):
                validate_identity(self.instance, self.instance, values, values, **self.args)

    def test_rejects_pre_reset_observation(self):
        observed = copy.deepcopy(self.instance)
        observed['hostname'] = 'old'
        with self.assertRaises(RuntimeError):
            validate_identity(self.instance, observed, self.values, self.values, **self.args)

    def test_pair_absence_does_not_accept_files_or_symlinks(self):
        with tempfile.TemporaryDirectory() as tmp:
            pair = Path(tmp)/'pair'
            assert_pair_absent(pair)
            pair.mkdir()
            assert_pair_absent(pair)
            for name in ('root.ext4', 'data.ext4'):
                (pair/name).write_bytes(b'x')
                with self.assertRaises(RuntimeError):
                    assert_pair_absent(pair)
                (pair/name).unlink()
            (pair/'root.ext4').symlink_to(Path(tmp)/'missing')
            with self.assertRaises(RuntimeError):
                assert_pair_absent(pair)
            (pair/'root.ext4').unlink()
            pair.rmdir()
            pair.symlink_to(Path(tmp)/'missing')
            with self.assertRaises(RuntimeError):
                assert_pair_absent(pair)


if __name__ == '__main__':
    unittest.main()
