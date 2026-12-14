"""Private temporary directory fixtures with synthetic socket and process metadata."""
from contextlib import ExitStack
import os
from pathlib import Path
import stat
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parent))
import firecracker_socket_observer as observer  # noqa: E402


class SocketMetadataTest(unittest.TestCase):
    def setUp(self):
        stack = ExitStack()
        self.addCleanup(stack.close)
        self.workspace = Path(stack.enter_context(tempfile.TemporaryDirectory())).resolve()
        self.machines, self.proofs, self.jails, self.entries = [], [], [], {}
        for i in (1, 2):
            owner, op, digest = str(i) * 32, str(i+2) * 32, str(i) * 64
            self.machines.append(dict(operation_id=owner, current_operation_id=op))
            root = self.workspace / 'fleet' / owner / 'persistent-disks' / op / 'jails' / 'firecracker' / op / 'root'
            root.mkdir(parents=True)
            self.jails.append(root)
            jail = observer.identity(root.stat())
            uid = 200000 + i
            self.entries[jail['inode']] = dict(st_uid=uid, st_gid=uid, st_mode=stat.S_IFSOCK | 0o700,
                                               st_dev=jail['device'], st_ino=i, st_size=0, st_nlink=1,
                                               st_rdev=0, st_ctime_ns=123)
            self.proofs.append(dict(
                operation_id=op, prepared_sha256=digest, network_claim_verified=True,
                prepared_resources_verified=True, launched_process_verified=True,
                prepared=dict(operation_id=op, boot_id='boot', jail=jail, runtime_uid=uid, runtime_gid=uid),
                launched=dict(operation_id=op, prepared_sha256=digest, process=dict(pid=100+i, start_ticks=i),
                              executable=dict(device=10, inode=i))))
        self.reads = 0

    def metadata(self, name, *, dir_fd, follow_symlinks):
        self.assertEqual(name, 'api.socket')
        self.assertIs(follow_symlinks, False)
        self.reads += 1
        return SimpleNamespace(**self.entries[os.fstat(dir_fd).st_ino])

    def observe(self, lookup=None):
        with patch.object(observer, 'check_launch'), patch.object(os, 'stat', lookup or self.metadata):
            return observer.observe(self.workspace, *self.machines, self.proofs)

    def test_owner_only_with_distinct_runtime_uids(self):
        result = self.observe()
        self.assertEqual(self.reads, 4)
        self.assertIs(result['connection_attempted'], False)
        self.assertEqual([(r['uid'], r['gid'], r['mode']) for r in result['observations']],
                         [(200001, 200001, '0700'), (200002, 200002, '0700')])
        self.assertNotIn(str(self.workspace), repr(result))

    def test_unsafe_metadata(self):
        entry = next(iter(self.entries.values()))
        for key, value in [('st_uid', 0), ('st_gid', 0), ('st_nlink', 2), ('st_size', 1),
                           ('st_dev', entry['st_dev']+1), ('st_rdev', 1), ('st_ino', 0),
                           ('st_mode', stat.S_IFSOCK | 0o770), ('st_mode', stat.S_IFSOCK | 0o702),
                           ('st_mode', stat.S_IFSOCK | 0o4700), ('st_mode', stat.S_IFREG | 0o700),
                           ('st_mode', stat.S_IFLNK | 0o700)]:
            with self.subTest(key=key, value=value), patch.dict(entry, {key: value}):
                with self.assertRaises(observer.Unverified):
                    self.observe()

    def test_peer_must_really_have_a_different_uid(self):
        self.proofs[1]['prepared']['runtime_uid'] = 200001
        list(self.entries.values())[1]['st_uid'] = 200001
        with self.assertRaises(observer.Unverified):
            self.observe()

    def test_mismatched_launch_and_path(self):
        p = self.proofs[0]
        for target, key, value in [
                (p, 'prepared_resources_verified', False), (p, 'launched_process_verified', 1),
                (p, 'network_claim_verified', False), (p['launched'], 'prepared_sha256', 'f'*64),
                (p['launched']['process'], 'pid', 102), (p['prepared'], 'runtime_uid', True),
                (p['prepared'], 'boot_id', 'other'), (p['prepared'], 'operation_id', 'f'*32),
                (p['prepared']['jail'], 'inode', 0), (self.machines[0], 'operation_id', '..')]:
            with self.subTest(key=key), patch.dict(target, {key: value}):
                with self.assertRaises(observer.Unverified):
                    self.observe()

    def test_rejects_directory_alias_to_expected_jail(self):
        root = self.jails[0]
        root.rename(root.with_name('real'))
        root.symlink_to('real')
        with self.assertRaises(observer.Unverified):
            self.observe()

    def test_refuses_socket_replacement(self):
        def changed(*args, **kwargs):
            st = self.metadata(*args, **kwargs)
            if self.reads == 3:
                st.st_ino += 80
            return st
        with self.assertRaises(observer.Unverified):
            self.observe(changed)

    def test_invalid_proc_stat_is_unverified(self):
        for raw in ('101 (firecracker) S', '101 (firecracker) S' + ' 0'*19):
            with self.subTest(raw=raw), patch.object(Path, 'read_text', side_effect=['boot', raw]), \
                    patch.object(os, 'stat', self.metadata):
                with self.assertRaisesRegex(observer.Unverified, '^Firecracker socket metadata unverified$'):
                    observer.observe(self.workspace, *self.machines, self.proofs)
        self.assertEqual(self.reads, 0)

    def test_pid_reuse_or_changed_jail(self):
        proof = self.proofs[0]
        process = proof['launched']['process']
        status = 'Uid:' + ' 200001'*4 + '\nGid:' + ' 200001'*4
        with patch.object(Path, 'read_text', autospec=True,
                          side_effect=lambda path: status if path.name == 'status' else 'boot'), \
                patch.object(observer, 'process_identity') as pid, \
                patch.object(observer, 'object_identity') as identity:
            exe, jail = proof['launched']['executable'], proof['prepared']['jail']
            for ticks, root, fails in [(1, jail, False), (2, jail, True), (1, exe, True)]:
                pid.side_effect = [process, dict(pid=101, start_ticks=ticks)]
                identity.side_effect = [exe, root]
                if fails:
                    with self.assertRaises(observer.Unverified):
                        observer.check_launch(proof)
                else:
                    observer.check_launch(proof)
            for status in ('', 'Uid:' + ' 200001'*4, 'Uid: 0 200001 200001 200001\nGid:' + ' 200001'*4,
                           'Uid:' + ' 200001'*4 + '\nGid: 200001 200001 0 200001'):
                pid.side_effect = [process]
                with self.assertRaises(observer.Unverified):
                    observer.check_launch(proof)


if __name__ == '__main__':
    unittest.main()
