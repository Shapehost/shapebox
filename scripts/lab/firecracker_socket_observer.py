"""M0-04 metadata only. Call inside a reviewed fixture with two live ownership proofs."""
from contextlib import ExitStack
import os
from pathlib import Path
import re
import stat

from runtime_ownership_fixture import object_identity, process_identity


class Unverified(RuntimeError):
    """No usable observation. Never include a path or a raw launch record."""


def require(condition):
    if not condition:
        raise Unverified('Firecracker socket metadata unverified')


def identity(st):
    return {'device': st.st_dev, 'inode': st.st_ino}


def check_process(proc, expected):
    raw = (proc / 'stat').read_text()
    try:
        actual = process_identity(raw)
    except RuntimeError:
        # The ownership parser rejects nonpositive PID or start ticks.
        raise Unverified('Firecracker socket metadata unverified') from None
    require(actual == expected)


def check_launch(proof):
    prepared, launched = proof['prepared'], proof['launched']
    process = launched['process']
    require(all(type(process[k]) is int and process[k] > 0 for k in ('pid', 'start_ticks')))
    proc = Path('/proc') / str(process['pid'])
    require(prepared['boot_id'] == Path('/proc/sys/kernel/random/boot_id').read_text().strip())
    check_process(proc, process)
    status = (proc / 'status').read_text().splitlines()
    for prefix, field in [('Uid:', 'runtime_uid'), ('Gid:', 'runtime_gid')]:
        ids = [line.split()[1:] for line in status if line.startswith(prefix)]
        require(ids == [[str(prepared[field])] * 4])
    require(object_identity(proc / 'exe') == launched['executable'])
    require(object_identity(proc / 'root') == prepared['jail'])
    check_process(proc, process)


def sample(workspace, machine, proof):
    owner, operation = machine['operation_id'], machine['current_operation_id']
    require(all(re.fullmatch('[a-f0-9]{32}', value) for value in (owner, operation)))
    prepared, launched = proof['prepared'], proof['launched']
    require(proof['prepared_resources_verified'] is True and proof['launched_process_verified'] is True
            and proof['network_claim_verified'] is True)
    require(operation == proof['operation_id'] == prepared['operation_id'] == launched['operation_id'])
    require(re.fullmatch('[a-f0-9]{64}', proof['prepared_sha256'])
            and launched['prepared_sha256'] == proof['prepared_sha256'])
    uid, gid = prepared['runtime_uid'], prepared['runtime_gid']
    require(all(type(i) is int and 0 < i < 2**32 - 1 for i in (uid, gid)))
    jail = workspace / 'fleet' / owner / 'persistent-disks' / operation / 'jails' / 'firecracker' / operation / 'root'
    check_launch(proof)
    flags = os.O_DIRECTORY | os.O_CLOEXEC | os.O_NOFOLLOW | os.O_RDONLY
    with ExitStack() as stack:
        parent = None
        for part in jail.parts:
            parent = os.open(part, flags, dir_fd=parent)
            stack.callback(os.close, parent)
        root = os.fstat(parent)
        require(identity(root) == prepared['jail'])
        # Only stat the socket entry. Even a replacement device is never opened.
        entry = os.stat('api.socket', dir_fd=parent, follow_symlinks=False)
        require(stat.S_ISSOCK(entry.st_mode) and stat.S_IMODE(entry.st_mode) == 0o700
                and entry.st_uid == uid and entry.st_gid == gid and entry.st_dev == root.st_dev
                and entry.st_nlink == 1 and entry.st_size == entry.st_rdev == 0 and entry.st_ino > 0)
        check_launch(proof)
        return dict(operation_id=operation, prepared_sha256=proof['prepared_sha256'],
                    uid=uid, gid=gid, mode='0700', socket=identity(entry),
                    changed_ns=entry.st_ctime_ns, jail=identity(root))


def observe(workspace, first, peer, proofs):
    """Use only the in-memory results of runtime_ownership_fixture.verify, in order.

    The caller owns the workspace and holds both guests stable. This checks
    metadata, never socket liveness, connection refusal or release eligibility.
    """
    try:
        path = Path(workspace)
        require(path.anchor == '/' and path != Path('/') and '..' not in path.parts)
        require(len(proofs) == 2 and first['operation_id'] != peer['operation_id'])
        require(proofs[0]['launched']['process']['pid'] != proofs[1]['launched']['process']['pid'])
        require(proofs[0]['prepared']['boot_id'] == proofs[1]['prepared']['boot_id'])
        pairs = [(first, proofs[0]), (peer, proofs[1])]
        rows = [sample(path, machine, proof) for machine, proof in pairs]
        require(all(rows[0][key] != rows[1][key] for key in
                    ('operation_id', 'prepared_sha256', 'uid', 'socket', 'jail')))
        require(rows == [sample(path, machine, proof) for machine, proof in pairs])
        return dict(scope='firecracker_api_socket_metadata', observations=rows,
                    connection_attempted=False)
    except (OSError, ValueError, TypeError, IndexError, KeyError):
        raise Unverified('Firecracker socket metadata unverified') from None
