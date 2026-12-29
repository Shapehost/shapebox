"""Cancel one observed upload and retain remote debt until explicit lab cleanup."""
import hashlib
import json
import os
import signal
import stat

from publication_crash_fixture import Runtime as CrashRuntime, HEX32, check, node_executable, wait_for


class Runtime(CrashRuntime):
    def cleanup_record(self, publication, observed_hash):
        pair = self.workspace/'paired-snapshots'/publication['snapshot_id']
        fd = os.open('/', os.O_RDONLY | os.O_DIRECTORY)
        try:
            for part in pair.parts[1:]:
                new = os.open(part, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=fd)
                os.close(fd)
                fd = new
            info = os.fstat(fd)
            check(info.st_uid == 0 and info.st_mode & 0o077 == 0, 'Snapshot pair not root-private')
            seal_fd = os.open('seals.json', os.O_RDONLY | os.O_NOFOLLOW, dir_fd=fd)
            try:
                info = os.fstat(seal_fd)
                check(stat.S_ISREG(info.st_mode) and info.st_uid == 0 and info.st_mode & 0o077 == 0 and info.st_size <= 65536, 'Unsafe pair seal')
                seal = json.loads(os.read(seal_fd, 65537))
            finally:
                os.close(seal_fd)
            check(seal['manifest_sha256'] == publication['source_manifest_sha256'], 'Source seal binding differs')
            hashes = set()
            for role in ('root', 'data'):
                source = publication['source'][role.title()]
                source_fd = os.open(role+'.ext4', os.O_RDONLY | os.O_NOFOLLOW, dir_fd=fd)
                try:
                    before = os.fstat(source_fd)
                    check(stat.S_ISREG(before.st_mode) and before.st_uid == 0 and before.st_mode & 0o077 == 0 and before.st_nlink == 1 and before.st_size == source['Bytes'], 'Unsafe source pair')
                    check(seal[role] == {'sha256': source['SHA256'], 'bytes': source['Bytes'], 'device': before.st_dev, 'inode': before.st_ino}, 'Source seal differs')
                    full = hashlib.sha256()
                    for offset in range(0, before.st_size, 8 << 20):
                        size = min(8 << 20, before.st_size-offset)
                        chunk = os.pread(source_fd, size, offset)
                        check(len(chunk) == size, 'Short source chunk')
                        full.update(chunk)
                        if any(chunk):
                            hashes.add(hashlib.sha256(chunk).hexdigest())
                    after = os.fstat(source_fd)
                    attrs = ('st_dev', 'st_ino', 'st_size', 'st_mode', 'st_uid', 'st_gid', 'st_nlink', 'st_mtime_ns', 'st_ctime_ns')
                    check(all(getattr(before, a) == getattr(after, a) for a in attrs) and full.hexdigest() == source['SHA256'], 'Canceled source full hash differs')
                finally:
                    os.close(source_fd)
        finally:
            os.close(fd)
        check(0 < len(hashes) <= 384 and observed_hash in hashes, 'Cleanup chunk set differs')
        record = self.work/'publication-cancel-cleanup.json'
        descriptor = os.open(record, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
        with os.fdopen(descriptor, 'w') as stream:
            json.dump({'backend_file': str(self.work/'publication-backend.json'), 'publication': publication,
                       'chunk_sha256': sorted(hashes), 'first_observed_chunk_sha256': observed_hash}, stream)
            stream.flush()
            os.fsync(stream.fileno())
        return {'record': str(record), 'known_chunks': len(hashes), 'full_source_hashes_verified': True}


def check_cancellation(value, original, states, operation=None):
    # The server returns the current publication on replay, including the
    # original upload identity and outstanding remote cleanup obligation.
    check(isinstance(value, dict) and value.get('state') in states
          and value.get('remote_cleanup_required') is True
          and all(value.get(field) == original.get(field)
                  for field in ('id', 'project_id', 'snapshot_id', 'operation_id', 'node_id',
                                'backend', 'source', 'source_manifest_sha256', 'publication_format')),
          'Cancellation publication identity, state or cleanup debt differs')
    current = value.get('cancel_operation_id')
    check(isinstance(current, str) and HEX32.fullmatch(current)
          and current != original['operation_id'] and (operation is None or current == operation),
          'Cancellation operation identity differs')
    return current


def make_callback(*, work, workspace, gateway_pid, observer_binary, request, sql, wait,
                  expected_node_sha256, progress=None, runtime=None):
    executable = node_executable(expected_node_sha256)
    progress = {} if progress is None else progress
    runtime = runtime or Runtime(work, workspace, executable, gateway_pid, observer_binary)

    def cancel(publication):
        check(all(HEX32.fullmatch(publication.get(field, '')) for field in ('id', 'snapshot_id', 'operation_id'))
              and publication.get('state') == 'pending', 'Invalid cancellation source')
        check(not progress.get('attempted'), 'Cancellation already attempted')
        progress.update(attempted=True, completed=False, stage='observing_chunk')
        peers, configs = runtime.peers(), runtime.configs()
        observed = runtime.observe(publication)
        old = runtime.node()
        descriptor = runtime.open_pid(old['pid'])
        suspended = False
        path = '/v1/projects/'+publication['project_id']+'/publications/'+publication['id']
        key = 'cancel-live-'+publication['id']
        try:
            check(runtime.node() == old, 'Owned node changed before cancellation')
            runtime.send(descriptor, signal.SIGSTOP)
            suspended = True
            wait_for(lambda: runtime.stopped(old['pid']), 'Owned node did not suspend', 5)
            frozen = runtime.confirm_observation(publication)
            code, reply = request(path+'/cancel', {'key': key})
            check(code == 202 and isinstance(reply, dict) and reply.get('replayed') is False,
                  'Dispatched cancel intent rejected')
            cancel_op = check_cancellation(reply.get('publication'), publication, ('canceling',))
            code, replay = request(path+'/cancel', {'key': key})
            check(code == 202 and isinstance(replay, dict) and replay.get('replayed') is True,
                  'Cancellation replay rejected')
            check_cancellation(replay.get('publication'), publication, ('canceling',), cancel_op)
            sql("DO $$ BEGIN IF NOT EXISTS(SELECT 1 FROM snapshot_publications p JOIN snapshot_publication_reservations r ON r.publication_id=p.id JOIN snapshot_transfer_references f ON f.publication_id=p.id WHERE p.id='"+publication['id']+"' AND p.cancel_operation_id='"+cancel_op+"' AND p.state='canceling' AND r.remote_released_at IS NULL AND r.staging_released_at IS NULL AND f.released_at IS NULL) THEN RAISE EXCEPTION 'Canceling holds missing'; END IF; END $$;")
            check(request('/v1/projects/'+publication['project_id']+'/snapshots/'+publication['snapshot_id']+'/delete', {'key': 'cancel-fence-'+publication['id']})[0] == 409, 'Cancellation released deletion fence before drainage')
            progress.update(stage='canceling', cancellation_operation_id=cancel_op, deletion_fenced=True, holds_retained_before_drain=True)
        finally:
            try:
                if suspended:
                    runtime.send(descriptor, signal.SIGCONT)
            finally:
                runtime.close_pid(descriptor)
        def released():
            code, value = request(path)
            check(code == 200, 'Cancellation state unavailable')
            check_cancellation(value, publication, ('canceling', 'canceled_dispatched'), cancel_op)
            return value if value.get('state') == 'canceled_dispatched' else None
        result = wait(released, 'Canceled publication did not drain and release', seconds=180)
        check(result.get('remote_cleanup_required') is True and runtime.peers() == peers and runtime.configs() == configs and runtime.node() == old, 'Cancellation changed peer/node identity or lost cleanup debt')
        sql("DO $$ BEGIN IF NOT EXISTS(SELECT 1 FROM snapshot_publications p JOIN snapshot_publication_reservations r ON r.publication_id=p.id JOIN snapshot_transfer_references f ON f.publication_id=p.id JOIN operations o ON o.id=p.operation_id JOIN operations c ON c.id=p.cancel_operation_id WHERE p.id='"+publication['id']+"' AND p.cancel_operation_id='"+cancel_op+"' AND p.state='canceled_dispatched' AND r.remote_released_at IS NULL AND r.staging_released_at IS NOT NULL AND f.released_at IS NOT NULL AND o.status='canceled' AND c.status='succeeded') THEN RAISE EXCEPTION 'Canceled publication accounting differs'; END IF; END $$;")
        code, replay = request(path+'/cancel', {'key': key})
        check(code == 202 and isinstance(replay, dict) and replay.get('replayed') is True,
              'Terminal cancellation replay rejected')
        check_cancellation(replay.get('publication'), publication, ('canceled_dispatched',), cancel_op)
        cleanup = runtime.cleanup_record(result, observed['chunk_sha256'])
        progress.update(completed=True, stage='released_with_remote_debt', publication=result,
                        observation=observed, frozen_observation=frozen, cleanup=cleanup,
                        node_helper_gateway_preserved=True, source_reference_released=True,
                        staging_released=True, remote_charge_retained=True)
        return dict(progress)
    return cancel
