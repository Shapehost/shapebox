"""Abort one exact owned import after observing a reconstructed nonzero chunk."""
import datetime
import hashlib
import re
import json
import os
from pathlib import Path
import signal
import stat

from publication_crash_fixture import Runtime, HEX32, check, node_executable, wait_for


def directory(path):
    path = Path(path)
    check(path.is_absolute(), 'Expected absolute owned directory')
    fd = os.open('/', os.O_RDONLY | os.O_DIRECTORY)
    try:
        for part in path.parts[1:]:
            new = os.open(part, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=fd)
            os.close(fd)
            fd = new
        return fd
    except BaseException:
        os.close(fd)
        raise


def unique_fields(pairs):
    value = dict(pairs)
    check(len(value) == len(pairs), 'Duplicate import record field')
    return value


def record(path):
    parent = directory(Path(path).parent)
    try:
        fd = os.open(Path(path).name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=parent)
        try:
            info = os.fstat(fd)
            check(stat.S_ISREG(info.st_mode) and info.st_uid == 0 and info.st_nlink == 1 and info.st_mode & 0o077 == 0 and 0 < info.st_size <= 65536, 'Unsafe owned import record')
            raw = os.read(fd, 65537)
            def stamp(st):
                return st.st_dev, st.st_ino, st.st_size, st.st_ctime_ns, st.st_mtime_ns
            check(len(raw) == info.st_size and stamp(info) == stamp(os.fstat(fd))
                  == stamp(os.stat(Path(path).name, dir_fd=parent, follow_symlinks=False)),
                  'Owned import record changed')
            return json.loads(raw, object_pairs_hook=unique_fields)
        finally:
            os.close(fd)
    finally:
        os.close(parent)


def chunk(path, seal, uid):
    parent = directory(Path(path).parent)
    try:
        fd = os.open(Path(path).name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=parent)
        try:
            before = os.fstat(fd)
            check(stat.S_ISREG(before.st_mode) and before.st_uid == uid and before.st_nlink == 1 and before.st_mode & 0o077 == 0 and before.st_size == seal['bytes'] and before.st_dev == seal['device'] and before.st_ino == seal['inode'], 'Owned chunk identity differs')
            size = min(8 << 20, before.st_size)
            data = os.pread(fd, size, 0)
            after = os.fstat(fd)
            attrs = ('st_dev','st_ino','st_uid','st_gid','st_mode','st_nlink','st_size')
            check(len(data) == size and all(getattr(before,k) == getattr(after,k) for k in attrs), 'Owned chunk changed identity')
            return {'bytes': size, 'sha256': hashlib.sha256(data).hexdigest(), 'nonzero': any(data)}
        finally:
            os.close(fd)
    finally:
        os.close(parent)


def source_chunk(pair, ready):
    seals = record(Path(pair)/'seals.json')
    expected = ready['manifest']['root']
    check(seals['manifest_sha256'] == ready['manifest_sha256'] and seals['root']['sha256'] == expected['sha256'] and seals['root']['bytes'] == expected['bytes'], 'Source chunk manifest differs')
    observed = chunk(Path(pair)/'root.ext4', seals['root'], 0)
    check(observed['nonzero'], 'Abort fixture requires a nonzero first chunk')
    return observed


def observe(workspace, operation, expected_origin, expected):
    publication = expected_origin["publication_id"]
    owned = Path(workspace)/'fleet'/operation
    try:
        entry = record(Path(workspace)/'fleet'/(operation+'.json'))
        intent = record(owned/'publication-import.json')
        seals = record(owned/'publication-import-disks.json')
    except FileNotFoundError:
        return None
    spec = intent['spec']
    check(entry['owner'] == operation and entry['operation_id'] == operation and spec['restore']['operation_id'] == operation and spec['source'] == expected_origin and entry['command_sha256'] == spec['restore']['command_sha256'] == seals['command_sha256'], 'Import observation binding differs')
    def unprepared():
        markers=[owned/'publication-import-prepared.json',owned/'restore-prepared.json',owned/'persistent'/(operation+'.intent.json')]
        for marker in markers:
            try: marker.lstat()
            except FileNotFoundError: continue
            raise RuntimeError('Prepared/start marker exists at import observation')
    unprepared()
    observed = chunk(owned/'persistent-disks'/operation/'jails/firecracker'/operation/'root/root.ext4',seals['root'],entry['runtime_uid'])
    if observed != expected:
        return None
    unprepared()
    return {'operation_id':operation,'command_sha256':entry['command_sha256'],'publication_id':publication,'chunk':observed,'prepared':False,'runtime_started':False}


def instant(value):
    check(isinstance(value, str) and re.fullmatch(
        r'[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(?:[.][0-9]{1,9})?(?:Z|[+-][0-9]{2}:[0-9]{2})', value),
        'Invalid abort time')
    fraction = re.search(r'[.]([0-9]+)', value)
    try:
        whole = datetime.datetime.strptime(re.sub(r'[.][0-9]+', '', value), '%Y-%m-%dT%H:%M:%S%z')
    except ValueError:
        raise RuntimeError('Invalid abort time') from None
    check(whole.year > 1, 'Invalid abort time')
    return whole, int(fraction[1].ljust(9, '0')) if fraction else 0


def same(left, right):
    return json.dumps(left, sort_keys=True, allow_nan=False) == json.dumps(right, sort_keys=True, allow_nan=False)


def check_release(finished, abort):
    receipt = finished.get('receipt') or {}
    check(finished.get('state') == 'released' and finished.get('superseded_at') is None
          and same(finished.get('abort'), abort) and same(receipt.get('abort'), abort)
          and type(receipt.get('version')) is int and receipt['version'] == 1, 'Abort terminal receipt differs')
    requested = instant(abort.get('requested_at'))
    check(requested <= instant(finished.get('drained_at')) <= instant(finished.get('released_at'))
          and requested <= instant(receipt.get('removed_at')), 'Abort receipt time regressed')


def make_callback(*, work, workspace, gateway_pid, expected_node_sha256, request, wait, state, sql, runtime=None):
    executable = node_executable(expected_node_sha256)
    check(type(gateway_pid) is int and gateway_pid > 0, 'Invalid owned abort process')
    runtime = runtime or Runtime(work,workspace,executable,gateway_pid,'/unused')
    def abort_import(*, admitted, published, expected_origin, expected, progress):
        operation, machine, publication = admitted['operation_id'], admitted['id'], published['id']
        check(all(HEX32.fullmatch(v) for v in (operation,machine,publication)), 'Invalid abort identities')
        progress.update(stage='observing_import_chunk',aborted=False)
        peers,configs=runtime.peers(),runtime.configs()
        observed=wait_for(lambda:observe(workspace,operation,expected_origin,expected),'Imported first chunk not observed',180)
        old=runtime.node();fd=runtime.open_pid(old['pid']);suspended=False
        path='/v1/projects/'+published['project_id']+'/machines/'+machine+'/publication-restore-abort'
        key='abort-live-'+operation
        try:
            check(runtime.node()==old,'Owned node changed before abort')
            runtime.send(fd,signal.SIGSTOP);suspended=True
            wait_for(lambda:runtime.stopped(old['pid']),'Owned node did not suspend',5)
            frozen=observe(workspace,operation,expected_origin,expected)
            check(frozen==observed,'Frozen import boundary differs')
            code,body=request(path,{'key':key});intent=body.get('abort',{});a=intent.get('abort',{})
            check(code==202 and intent.get('state')=='requested' and a.get('spec',{}).get('restore',{}).get('operation_id')==operation and HEX32.fullmatch(a.get('abort_operation_id','')),'Import abort admission rejected')
            restore_command = intent.get('command') or {}
            check(same(a['spec'].get('source'), expected_origin)
                  and restore_command.get('operation_id') == operation
                  and restore_command.get('machine_id') == machine
                  and same(restore_command.get('publication_restore'), expected_origin),
                  'Import abort release binding differs')
            abort_op=a['abort_operation_id']
            check(body.get('replayed') is False and abort_op != operation
                  and a['spec']['restore'].get('command_sha256') == frozen['command_sha256'],
                  'Abort does not match frozen command')
            code,replay=request(path,{'key':key})
            check(code==202 and replay.get('replayed') is True and same(replay.get('abort'), intent),'Abort replay changed identity')
            sql("DO $$ BEGIN IF NOT EXISTS(SELECT 1 FROM publication_restore_references WHERE operation_id='"+operation+"' AND released_at IS NULL) OR NOT EXISTS(SELECT 1 FROM machine_reservations WHERE machine_id='"+machine+"' AND released_at IS NULL) OR NOT EXISTS(SELECT 1 FROM snapshot_publication_reservations WHERE publication_id='"+publication+"' AND remote_released_at IS NULL) THEN RAISE EXCEPTION 'abort released holds before cleanup'; END IF; END $$")
            progress.update(abort_operation_id=abort_op,admission_replay=True,holds_retained_before_drain=True,observation=observed,frozen_observation=frozen,stage='draining')
        finally:
            try:
                if suspended:runtime.send(fd,signal.SIGCONT)
            finally:runtime.close_pid(fd)
        wait(lambda:state('deleted',machine),'Import abort did not complete',seconds=180)
        code,body=request(path,{'key':key});finished=body.get('abort',{})
        check(code == 202 and body.get('replayed') is True, 'Abort terminal replay differs')
        check(same(finished.get('command'), restore_command), 'Abort restore command changed')
        check_release(finished, a)
        check(runtime.node()==old and runtime.peers()==peers and runtime.configs()==configs,'Abort changed owned node/helper/gateway')
        owned=Path(workspace)/'fleet'/operation
        start = owned/'persistent'/(operation+'.intent.json')
        check(not start.exists() and not start.is_symlink(), 'Aborted import started runtime')
        for role in ('root','data'):
            disk=owned/'persistent-disks'/operation/'jails/firecracker'/operation/'root'/(role+'.ext4')
            check(not disk.exists() and not disk.is_symlink(),'Aborted disk remains')
        sql("DO $$ BEGIN IF EXISTS(SELECT 1 FROM publication_restore_references WHERE operation_id='"+operation+"' AND released_at IS NULL) OR EXISTS(SELECT 1 FROM machine_reservations WHERE machine_id='"+machine+"' AND released_at IS NULL) OR NOT EXISTS(SELECT 1 FROM snapshot_publication_reservations WHERE publication_id='"+publication+"' AND remote_released_at IS NULL) THEN RAISE EXCEPTION 'abort terminal accounting differs'; END IF; END $$")
        progress.update(completed=True,stage='complete',aborted=True,machine_deleted=True,never_booted=True,owned_disks_removed=True,import_reference_released=True,remote_charge_retained=True,node_helper_gateway_preserved=True,receipt=finished)
        return progress
    return abort_import
