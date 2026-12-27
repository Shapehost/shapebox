import base64
import copy
import hashlib
import json
from pathlib import Path
import tempfile
import unittest

from paired_snapshot_fixture import read_fork_identity, restore_binding, validate_identity
from publication_restore_fixture import assert_pair_absent, released_origin


class ReleaseTest(unittest.TestCase):
    def test_release_binding(self):
        identity = dict(publication_id='a'*32, operation_id='b'*32)
        ready = dict(id='c'*32, manifest_sha256='d'*64, manifest={'captured': True})
        published = dict(id='a'*32, operation_id='b'*32, project_id='project', source={},
                         backend=dict(id='lab', scope='local', config_sha256='e'*64),
                         source_manifest_sha256='d'*64)
        command = dict(identity, backend_id='lab', backend_scope='local', backend_config_sha256='e'*64,
                       snapshot_id='c'*32, project_id='project', source={}, snapshot_manifest_sha256='d'*64)
        decision = dict(identity, version=1, outcome='verified', manifest_sha256='f'*64, command_sha256='1'*64)
        release = dict(identity, state='released', command_sha256='1'*64, decision=decision, released_at='now')
        record = dict(command=command, release=release, manifest='f'*64, hash='1'*64)
        origin = released_origin(lambda _: json.dumps(record), published, ready)
        self.assertEqual(origin, dict(publication_id='a'*32, publication_manifest_sha256='f'*64,
                                     backend_id='lab', backend_scope='local', backend_config_sha256='e'*64,
                                     snapshot=ready['manifest']))
        for key, value in [('manifest', 'd'*64), ('hash', '2'*64), ('release', dict(release, state='verified')),
                           ('release', dict(release, operation_id='0'*32)), ('command', dict(command, backend_id='other')),
                           ('command', dict(command, publication_format={'version': 2})),
                           ('release', dict(release, decision=dict(decision, version=True)))]:
            with self.subTest(key=key), self.assertRaises(RuntimeError):
                released_origin(lambda _: json.dumps(dict(record, **{key: value})), published, ready)
        with self.assertRaises(RuntimeError):
            released_origin(lambda _: '', published, ready)


def host_key(raw):
    blob = b'\x00\x00\x00\x0bssh-ed25519\x00\x00\x00\x20' + raw
    return 'ssh-ed25519 ' + base64.b64encode(blob).decode()


class ManagedPublicationRestoreEvidenceTests(unittest.TestCase):
    def setUp(self):
        binding = dict(machine_id='a'*32, snapshot_id='b'*32, operation_id='c'*32)
        self.expected = dict(binding, project='p1', manifest_sha256='1'*64)
        self.command = dict(binding, version=3, action='machine.restore', restore_project_id='p1',
                            snapshot_manifest_sha256='1'*64, restore_identity=dict(binding, version=1, nonce='2'*64))
        binding = restore_binding(self.command, publication=False, **self.expected)
        self.instance = dict(os_machine_id='d'*32, hostname='ac-' + binding['machine_id'], restore=copy.deepcopy(binding))
        self.values = ['d'*32, self.instance['hostname'], host_key(bytes(range(32))), '/etc/machine-id']
        self.local = dict(binding=binding, source_identity=['e'*32, 'source-host'])
        self.args = dict(**self.local, prior_values=['f'*32, 'ac-' + '1'*32, host_key(bytes(range(1, 33))),
                                                   '/etc/machine-id'])

    def test_initial_running_restore(self):
        from paired_snapshot_fixture import check_initial_restore
        machine, op = self.command['machine_id'], self.command['operation_id']
        initial = dict(id=machine, observed_state='running', generation=1, operation_id=op, current_operation_id=op)
        check_initial_restore(initial, machine, op)
        for key, value in (('id', '0'*32), ('operation_id', '0'*32), ('current_operation_id', '0'*32),
                           ('generation', True), ('generation', 1.0), ('generation', 2), ('observed_state', 'stopped')):
            with self.subTest(key=key, value=value), self.assertRaises(RuntimeError):
                check_initial_restore(dict(initial, **{key: value}), machine, op)

    def test_cold_restart_matches_admission_and_original_command(self):
        from paired_snapshot_fixture import check_fork_restart
        original = dict(self.command, assignment_id='1'*32, node_id='node-a', node_generation_sha256='2'*64,
                        assignment_epoch=1, generation=1, template={'network_mode': 'none'})
        op, current, pin = original['operation_id'], '3'*32, '4'*64
        first = dict(id=original['machine_id'], project_id='p1', operation_id=op, current_operation_id=op,
                     assignment_id='1'*32, assignment_epoch=1, node_id='node-a', node_generation_sha256='2'*64,
                     generation=1, observed_state='running')
        running = dict(first, current_operation_id=current, generation=2, assignment_id='5'*32,
                       node_generation_sha256='6'*64)
        admitted = dict(machine=dict(running, observed_state='pending'), replayed=False)
        with tempfile.TemporaryDirectory() as tmp:
            directory = Path(tmp)
            inbox = directory/'command-inbox'
            inbox.mkdir()
            path = inbox/(current+'.command.json')

            def save(command):
                path.write_text(json.dumps(command))
                path.chmod(0o600)

            for publication in (False, True):
                initial = dict(original)
                if publication:
                    initial.update(version=4, action='machine.restore.publication',
                                   publication_restore={'publication_id': '7'*32})
                restart = dict(initial, action='machine.start', version=2, operation_id=current, generation=2,
                               assignment_id='5'*32, node_generation_sha256='6'*64,
                               previous_operation_id=op, previous_command_sha256=pin, disk_owner_operation_id=op)
                save(restart)
                args = (directory, initial, pin, first, admitted, running)
                self.assertEqual(check_fork_restart(*args), current)
                for field in restart:
                    with self.subTest(publication=publication, field=field), self.assertRaises(RuntimeError):
                        save(dict(restart, **{field: None}))
                        check_fork_restart(*args)
                for changes in (dict(version=2.0), dict(assignment_epoch=True), dict(extra=True),
                                dict(previous_command_sha256='9'*64), dict(disk_owner_operation_id=current),
                                dict(assignment_id=first['assignment_id']), dict(machine_id='9'*32)):
                    with self.subTest(changes=changes), self.assertRaises(RuntimeError):
                        save(dict(restart, **changes))
                        check_fork_restart(*args)
                save(restart)
                for index, changes in ((3, dict(node_id='other')), (4, dict(replayed=True)),
                                       (4, dict(machine=first)), (5, dict(generation=2.0)),
                                       (5, dict(assignment_epoch=True)), (5, dict(observed_state='pending')),
                                       (5, dict(assignment_id=first['assignment_id'])),
                                       (5, dict(current_operation_id=op)), (5, dict(operation_id=current))):
                    changed = list(args)
                    changed[index] = dict(args[index], **changes)
                    with self.subTest(index=index, changes=changes), self.assertRaises(RuntimeError):
                        check_fork_restart(*changed)

    def test_prepared_import_matches_command(self):
        from paired_snapshot_fixture import fork_record
        from publication_restore_fixture import prepared_import
        with tempfile.TemporaryDirectory() as tmp:
            directory = Path(tmp)
            uid = directory.stat().st_uid
            inbox, path = directory/'command', directory/'journal'
            for template in ({}, dict(network_mode='restricted_ipv4_egress', runtime_profile={'version': 1})):
                cmd = dict(self.command, version=4, action='machine.restore.publication', template=template,
                           publication_restore={'publication_id': 'a'*32})
                raw = json.dumps(cmd, sort_keys=True, separators=(',', ':')).encode()
                inbox.write_bytes(raw)
                inbox.chmod(0o600)
                command, pin = fork_record(inbox, uid)
                self.assertEqual(pin, hashlib.sha256(raw).hexdigest())
                restore = dict(snapshot_id=cmd['snapshot_id'], manifest_sha256='1'*64, project_id='p1',
                               operation_id=cmd['operation_id'], command_sha256=pin, identity=cmd['restore_identity'],
                               network_mode='isolated_no_nic')
                restore.update(template)
                spec = dict(restore=restore, source=cmd['publication_restore'])
                prepared = dict(version=1, state='prepared', command_sha256=pin, spec=spec)
                journal = dict(version=1, spec=spec, prepared=prepared)
                path.write_text(json.dumps(journal))
                path.chmod(0o600)
                first = prepared_import(path, uid, command, pin)
                path.write_text(json.dumps(journal, indent=2))
                self.assertNotEqual(first, prepared_import(path, uid, command, pin))
                other = dict(spec, restore=dict(restore, operation_id='9'*32))
                for bad in (dict(prepared={'state': 'prepared'}), dict(journal, version=True),
                            dict(journal, abort={}), dict(journal, prepared=dict(prepared, version=True)),
                            dict(journal, prepared=dict(prepared, command_sha256='0'*64)),
                            dict(journal, prepared=dict(prepared, spec=other)),
                            dict(journal, spec=other, prepared=dict(prepared, spec=other))):
                    path.write_text(json.dumps(bad))
                    with self.assertRaises(RuntimeError):
                        prepared_import(path, uid, command, pin)
                path.write_text('{"version":1,' + json.dumps(journal)[1:])
                with self.assertRaisesRegex(RuntimeError, 'Duplicate'):
                    prepared_import(path, uid, command, pin)

    def test_private_command_duplicate_fields(self):
        from paired_snapshot_fixture import read_fork_command
        op = self.command['operation_id']
        with tempfile.TemporaryDirectory() as tmp:
            directory = Path(tmp)
            path = directory/'command-inbox'/(op+'.command.json')
            path.parent.mkdir()
            raw = json.dumps(self.command)
            path.write_text(raw)
            path.chmod(0o600)
            self.assertEqual(read_fork_command(directory, op), self.command)
            for key in ('action', 'nonce'):
                path.write_text(raw.replace(f'"{key}":', f'"{key}":"ignored","{key}":'))
                with self.subTest(key=key), self.assertRaisesRegex(RuntimeError, 'Duplicate fork metadata'):
                    read_fork_command(directory, op)

    def test_host_command_binding(self):
        for publication in (False, True):
            command = copy.deepcopy(self.command)
            if publication:
                command.update(version=4, action='machine.restore.publication')
            self.assertEqual(restore_binding(command, publication=publication, **self.expected), self.instance['restore'])
            for field in ('restore_project_id', 'snapshot_manifest_sha256', 'operation_id', 'version', 'action'):
                with self.subTest(field=field, publication=publication), self.assertRaises(RuntimeError):
                    restore_binding(dict(command, **{field: None}), publication=publication, **self.expected)
            for field, value in (('version', True), ('version', 1.0), ('version', 2), ('nonce', 'a'*63),
                                 ('nonce', 'A'*64), ('nonce', None), ('snapshot_id', '0'*32), ('other', 0)):
                bad = copy.deepcopy(command)
                bad['restore_identity'][field] = value
                with self.subTest(field=field, publication=publication), self.assertRaises(RuntimeError):
                    restore_binding(bad, publication=publication, **self.expected)

    def test_matching_guest_markers_cannot_replace_host_binding(self):
        for args in (self.local, self.args):
            for field, value in (('nonce', '3'*64), ('version', True), ('version', 1.0), ('extra', 0)):
                bad = copy.deepcopy(self.instance)
                bad['restore'][field] = value
                with self.subTest(field=field), self.assertRaises(RuntimeError):
                    validate_identity(bad, bad, self.values, self.values, **args)
            for field in ('version', 'nonce'):
                bad = copy.deepcopy(self.instance)
                del bad['restore'][field]
                with self.assertRaises(RuntimeError):
                    validate_identity(bad, bad, self.values, self.values, **args)
            duplicate = json.dumps(self.instance).replace('"nonce":', '"nonce":"old","nonce":')
            with self.assertRaisesRegex(RuntimeError, 'Duplicate fork metadata'):
                read_fork_identity(lambda script: duplicate, **args)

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
