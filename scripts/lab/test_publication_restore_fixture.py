import base64
import copy
from pathlib import Path
import tempfile
import unittest

from publication_restore_fixture import assert_pair_absent, validate_identity


def host_key(raw):
    blob = b'\x00\x00\x00\x0bssh-ed25519\x00\x00\x00\x20' + raw
    return 'ssh-ed25519 ' + base64.b64encode(blob).decode()


class ManagedPublicationRestoreEvidenceTests(unittest.TestCase):
    def setUp(self):
        self.instance = {'os_machine_id': 'new-machine', 'hostname': 'new-host',
                         'restore': {'machine_id': 'a'*32, 'snapshot_id': 'b'*32}}
        self.values = ['new-machine', 'new-host', host_key(bytes(range(32)))]
        self.args = {'machine_id': 'a'*32, 'snapshot_id': 'b'*32,
                     'source_identity': ['source-machine', 'source-host'],
                     'prior_values': ['local-machine', 'local-host', host_key(bytes(range(1, 33)))]}

    def test_fresh_observed_identity(self):
        validate_identity(self.instance, copy.deepcopy(self.instance), self.values,
                          list(self.values), **self.args)

    def test_rejects_reused_identity_and_wrong_binding(self):
        for field, old in ((0, 'source-machine'), (0, 'local-machine'),
                           (1, 'source-host'), (1, 'local-host'), (2, host_key(bytes(range(1, 33))))):
            values = list(self.values)
            values[field] = old
            instance = copy.deepcopy(self.instance)
            if field < 2:
                instance[('os_machine_id', 'hostname')[field]] = old
            with self.assertRaises(RuntimeError):
                validate_identity(instance, instance, values, values, **self.args)
        bad = copy.deepcopy(self.instance)
        bad['restore']['snapshot_id'] = 'c'*32
        with self.assertRaises(RuntimeError):
            validate_identity(bad, bad, self.values, self.values, **self.args)

    def test_rejects_malformed_and_relabelled_keys(self):
        old = self.args['prior_values'][2]
        for invalid in ('ssh-ed25519 ', 'ssh-ed25519 ' + '!' * 68, 'ssh-ed25519 ' + 'A' * 68,
                        old + ' new-comment', host_key(bytes(31)), old.replace('ssh-ed25519', 'ssh-rsa')):
            values = [*self.values[:2], invalid]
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
