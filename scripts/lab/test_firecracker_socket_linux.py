"""Opt-in Linux permission test on two disposable Unix sockets, without a VMM."""
from contextlib import ExitStack
import os
from pathlib import Path
import select
import subprocess
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parent))
import firecracker_socket_observer as observer  # noqa: E402


# Every child starts in a fresh fixture directory. Restrict its view to that
# directory before dropping all groups and all three UID and GID values.
_CHILD = r"""
import errno, os, select, socket, struct, sys
uid = int(sys.argv[1])
role = sys.argv[2]
os.chroot('.')
os.chdir('/')
os.umask(0o077)
s = socket.socket(socket.AF_UNIX)
s.settimeout(4)
if role == 'listen':
    s.bind('api.socket')
    os.chown('api.socket', uid, uid)
os.setgroups([])
os.setresgid(uid, uid, uid)
os.setresuid(uid, uid, uid)
if os.getresuid() != (uid,)*3 or os.getresgid() != (uid,)*3 or os.getgroups():
    raise RuntimeError('credentials')
if role == 'listen':
    s.listen(4)
    print('ready', flush=True)
    for line in sys.stdin:
        if line == 'empty\n':
            print('queued' if select.select([s], [], [], 0)[0] else 'empty', flush=True)
        elif line == 'accept\n':
            with s.accept()[0] as client:
                pid, user, group = struct.unpack('3i', client.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, 12))
                print(user, group, flush=True)
        else:
            raise RuntimeError('unknown request')
else:
    # Path traversal must succeed even for the peer. The denial must come
    # from connect, not a missing file or an inaccessible parent directory.
    os.stat('api.socket')
    try:
        s.connect('api.socket')
    except OSError as e:
        if e.errno != errno.EACCES:
            raise
        print('EACCES')
    else:
        print('connected')
s.close()
"""


@unittest.skipUnless(os.environ.get('SHAPEBOX_TEST_ISOLATED_SOCKET') == '1',
                     'requires disposable Linux container with private PID and mount namespaces')
class SocketPermissionTest(unittest.TestCase):
    def listener_reply(self, process, expected, command=None):
        if command:
            process.stdin.write(command + '\n')
            process.stdin.flush()
        self.assertTrue(select.select([process.stdout], [], [], 5)[0], 'listener timed out')
        self.assertEqual(process.stdout.readline().strip(), expected)

    @staticmethod
    def child(uid, role):
        return [sys.executable, '-I', '-B', '-c', _CHILD, str(uid), role]

    def test_two_runtime_identities(self):
        self.assertEqual(sys.platform, 'linux')
        self.assertEqual(os.geteuid(), 0)
        machines, proofs, servers = [], [], []
        with ExitStack() as cleanup:
            workspace = Path(cleanup.enter_context(tempfile.TemporaryDirectory(dir='/tmp')))
            for i, uid in enumerate((200001, 200002), 1):
                owner, op, digest = str(i)*32, str(i+2)*32, str(i)*64
                machines.append(dict(operation_id=owner, current_operation_id=op))
                jail = workspace / 'fleet' / owner / 'persistent-disks' / op / 'jails' / 'firecracker' / op / 'root'
                jail.mkdir(parents=True)
                jail.chmod(0o755)
                server = cleanup.enter_context(subprocess.Popen(
                    self.child(uid, 'listen'), cwd=jail, env={}, text=True,
                    stdin=subprocess.PIPE, stdout=subprocess.PIPE))
                # Closing stdin on stack exit tells the listener to stop even
                # on assertion failures, without cross-UID signal privileges.
                self.listener_reply(server, 'ready')
                servers.append((uid, jail, server))
                # Synthetic bindings for the observer only. No cgroup,
                # namespace, launch journal or ownership verification.
                proc = Path('/proc') / str(server.pid)
                proofs.append(dict(
                    operation_id=op, prepared_sha256=digest, network_claim_verified=True,
                    prepared_resources_verified=True, launched_process_verified=True,
                    prepared=dict(operation_id=op, boot_id=Path('/proc/sys/kernel/random/boot_id').read_text().strip(),
                                  jail=observer.identity(jail.stat()), runtime_uid=uid, runtime_gid=uid),
                    launched=dict(operation_id=op, prepared_sha256=digest,
                                  process=observer.process_identity((proc/'stat').read_text()),
                                  executable=observer.identity(Path(sys.executable).stat()))))

            metadata = observer.observe(workspace, *machines, proofs)
            self.assertIs(metadata['connection_attempted'], False)
            for i, (uid, jail, server) in enumerate(servers):
                record = metadata['observations'][i]
                self.assertEqual((record['uid'], record['gid'], record['mode']), (uid, uid, '0700'))
                self.listener_reply(server, 'empty', 'empty')
                for caller, expected in ((uid, 'connected'), (servers[1-i][0], 'EACCES')):
                    result = subprocess.run(self.child(caller, 'connect'), cwd=jail, env={},
                                            stdout=subprocess.PIPE, text=True, timeout=5, check=True)
                    self.assertEqual(result.stdout.strip(), expected)
                    if caller == uid:
                        self.listener_reply(server, f'{uid} {uid}', 'accept')
                    self.listener_reply(server, 'empty', 'empty')
            self.assertEqual(observer.observe(workspace, *machines, proofs), metadata)
            # The other listener has equally restricted permissions but
            # belongs to a different process and UID.
            original = servers[0][1] / 'api.socket'
            substitute = servers[1][1] / 'api.socket'
            saved = original.with_suffix('.saved')
            original.rename(saved)
            substitute.rename(original)
            saved.rename(substitute)
            with self.assertRaises(observer.Unverified):
                observer.observe(workspace, *machines, proofs)
            substitute.rename(saved)
            original.rename(substitute)
            with self.assertRaises(observer.Unverified):
                observer.observe(workspace, *machines, proofs)
            for _, _, server in servers:
                server.stdin.close()
                self.assertEqual(server.wait(timeout=5), 0)
        self.assertFalse(workspace.exists())


if __name__ == '__main__':
    unittest.main()
