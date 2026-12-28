"""Bounded local paired snapshot acceptance; no remote durability claim."""
import base64
import hashlib
import json
import os
from pathlib import Path
import re
import secrets
import stat


def check(value, message):
    if not value:
        raise RuntimeError(message)


def restored_host_key(line):
    """Match the exact ssh.MarshalAuthorizedKey output from guestbootstrap."""
    algorithm, _, encoded = line.partition(' ')
    check(algorithm == 'ssh-ed25519' and len(encoded) == 68, 'Unexpected restored SSH key format')
    try:
        blob = base64.b64decode(encoded, validate=True)
    except ValueError as exc:
        raise RuntimeError('Invalid restored SSH key encoding') from exc
    check(len(blob) == 51 and blob.startswith(b'\x00\x00\x00\x0bssh-ed25519\x00\x00\x00\x20'),
          'Invalid restored SSH key framing')
    return blob[19:]


def restore_binding(command, *, publication, project, manifest_sha256, machine_id, snapshot_id, operation_id):
    # The independent command supplies the nonce. Never copy it to progress.
    version, action = (4, 'machine.restore.publication') if publication else (3, 'machine.restore')
    expected = dict(machine_id=machine_id, snapshot_id=snapshot_id, operation_id=operation_id)
    check(type(command.get('version')) is int and command['version'] == version
          and command.get('action') == action and command.get('restore_project_id') == project
          and command.get('snapshot_manifest_sha256') == manifest_sha256
          and all(command.get(k) == v for k, v in expected.items()), 'Unexpected fork command')
    binding = command.get('restore_identity')
    check(isinstance(binding, dict) and binding.keys() == {*expected, 'version', 'nonce'}
          and type(binding['version']) is int and binding['version'] == 1
          and isinstance(binding['nonce'], str) and re.fullmatch('[0-9a-f]{64}', binding['nonce'])
          and all(isinstance(v, str) and re.fullmatch('[0-9a-f]{32}', v) and binding[k] == v
                  for k, v in expected.items()), 'Invalid fork command identity')
    return binding


def unique_fields(pairs):
    record = dict(pairs)
    check(len(record) == len(pairs), 'Duplicate fork metadata field')
    return record


def fork_record(path, uid):
    # Parse and hash one bounded read. Do not follow a replacement name
    # or block on a FIFO where the private record should have been.
    def stamp(info):
        return (info.st_dev, info.st_ino, info.st_uid, info.st_mode, info.st_nlink,
                info.st_size, info.st_mtime_ns, info.st_ctime_ns)

    with os.fdopen(os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), 'rb') as stream:
        info = os.fstat(stream.fileno())
        check(stat.S_ISREG(info.st_mode) and stat.S_IMODE(info.st_mode) == 0o600
              and info.st_uid == uid and info.st_nlink == 1 and 0 < info.st_size <= 65536,
              'Unsafe fork record')
        raw = stream.read(65537)
        check(len(raw) == info.st_size and stamp(info) == stamp(os.fstat(stream.fileno()))
              == stamp(path.lstat()), 'Fork record changed')
    return json.loads(raw, object_pairs_hook=unique_fields), hashlib.sha256(raw).hexdigest()


def read_fork_command(directory, operation):
    check(isinstance(operation, str) and re.fullmatch('[0-9a-f]{32}', operation), 'Invalid fork operation')
    return fork_record(directory/'command-inbox'/(operation+'.command.json'), directory.stat().st_uid)[0]


def check_fork_restart(directory, initial, initial_sha, restored, admission, running):
    # The original operation stays on the machine. Only the current
    # incarnation, assignment and qualified node generation may advance.
    machine, operation = initial['machine_id'], initial['operation_id']
    check_initial_restore(restored, machine, operation)
    current = running.get('current_operation_id')
    assignment = running.get('assignment_id')
    generation = running.get('node_generation_sha256')
    check(admission.get('replayed') is False and running.get('observed_state') == 'running'
          and isinstance(current, str) and re.fullmatch('[0-9a-f]{32}', current) and current != operation
          and isinstance(assignment, str) and re.fullmatch('[0-9a-f]{32}', assignment)
          and assignment != initial['assignment_id']
          and isinstance(generation, str) and re.fullmatch('[0-9a-f]{64}', generation),
          'Expected a fresh running restore incarnation')
    expected = dict(initial, version=2, action='machine.start', generation=2, operation_id=current,
                    assignment_id=assignment, node_generation_sha256=generation,
                    previous_operation_id=operation, previous_command_sha256=initial_sha,
                    disk_owner_operation_id=operation)
    for record, command, number in ((restored, initial, 1), (admission.get('machine'), expected, 2),
                                    (running, expected, 2)):
        check(isinstance(record, dict) and record.get('id') == machine
              and record.get('project_id') == initial['restore_project_id']
              and record.get('operation_id') == operation
              and record.get('current_operation_id') == command['operation_id']
              and type(record.get('generation')) is int and record['generation'] == number
              and type(command.get('generation')) is int and command['generation'] == number
              and type(record.get('assignment_epoch')) is int and record['assignment_epoch'] == 1
              and type(command.get('assignment_epoch')) is int and command['assignment_epoch'] == 1
              and all(record.get(k) == command[k] for k in ('node_id', 'node_generation_sha256', 'assignment_id')),
              'Restore incarnation disagrees with command')
    actual = read_fork_command(directory, current)
    check(json.dumps(actual, sort_keys=True, allow_nan=False) == json.dumps(expected, sort_keys=True, allow_nan=False),
          'Cold start differs from the original restore command')
    return current


def check_initial_restore(restored, machine_id, operation):
    check(restored.get('id') == machine_id and restored.get('observed_state') == 'running'
          and type(restored.get('generation')) is int and restored['generation'] == 1
          and restored.get('operation_id') == operation and restored.get('current_operation_id') == operation,
          'Initial restore incarnation differs')


def validate_identity(instance, observed, values, observed_values, *, binding,
                      source_identity, prior_values=None):
    machine_id = binding['machine_id']
    for marker in (instance, observed):
        check(isinstance(marker, dict) and marker.keys() == {'os_machine_id', 'hostname', 'restore'}
              and marker['restore'] == binding and type(marker['restore']['version']) is int,
              'Restore bootstrap binding differs')
    check(instance == observed, 'Tenant observed stale restore metadata')
    check(len(values) == 4 and values == observed_values, 'Tenant observed stale restore identity')
    os_id, hostname, public_key, dbus_link = values
    check(re.fullmatch('[0-9a-f]{32}', os_id) and os_id == instance.get('os_machine_id') and
          hostname == 'ac-' + machine_id and hostname == instance.get('hostname') and
          dbus_link == '/etc/machine-id', 'Restored OS identity differs')
    check(os_id != source_identity[0] and hostname != source_identity[1], 'Restore reused source identity')
    key = restored_host_key(public_key)
    if prior_values is not None:
        check(os_id != prior_values[0] and hostname != prior_values[1] and
              key != restored_host_key(prior_values[2]), 'Publication restore reused local fork identity')


def read_fork_identity(execute, **expected):
    instance = json.loads(execute('cat /etc/agents-cloud/instance.json'), object_pairs_hook=unique_fields)
    observed = json.loads(execute('cat /data/snapshot-observed/instance.json'), object_pairs_hook=unique_fields)
    current = execute('cat /etc/machine-id /etc/hostname /etc/ssh/ssh_host_ed25519_key.pub; '
                      'readlink /var/lib/dbus/machine-id; cat /proc/sys/kernel/random/boot_id')
    early = execute('cd /data/snapshot-observed; cat machine-id hostname ssh.pub dbus-link boot-id')
    # A previous boot's observer files can survive on the data disk.
    lines = current.split('\n')
    seen = early.split('\n')
    check(len(lines) == len(seen) == 6 and lines[-1] == seen[-1] == '' and
          lines[-2] and lines[-2] == seen[-2], 'Missing or stale boot observation')
    values = lines[:-2]
    validate_identity(instance, observed, values, seen[:-2], **expected)
    return instance, values


def challenge_digest(run_id):
    check(isinstance(run_id, str) and re.fullmatch('[0-9a-f]{32}', run_id), 'Invalid fork challenge')
    return hashlib.sha256(run_id.encode('ascii')).hexdigest()


def observe_markers(execute, progress, stage, *, run_id, diverged=False, write=False):
    """Check each guest file against its own fixture bytes and filesystem."""
    challenge = challenge_digest(run_id)
    label = run_id + ('-source-new' if diverged else '-snapshot-old')
    paths = ('/snapshot-root', '/data/snapshot-data')
    script = """test -d /data
test ! -L /data
test ! -L /snapshot-root
test ! -L /data/snapshot-data
"""
    if write:
        if diverged:
            script += 'test -f /snapshot-root\ntest -f /data/snapshot-data\n'
        else:
            script += 'set -C\n'
        script += (f"printf '{label}-root\\n' >/snapshot-root\n"
                   f"printf '{label}-data\\n' >/data/snapshot-data\n"
                   "sync /snapshot-root /data/snapshot-data\n")
    script += """test -f /snapshot-root
test -f /data/snapshot-data
stat -c %d / /data /snapshot-root /data/snapshot-data
sha256sum /snapshot-root /data/snapshot-data
"""
    lines = execute(script).split('\n')
    check(len(lines) == 7 and not lines[-1] and
          all(re.fullmatch('[1-9][0-9]{0,19}', device) for device in lines[:4]),
          'Invalid marker observation at ' + stage)
    check(lines[0] != lines[1] and lines[:2] == lines[2:4], 'Marker mount mismatch at ' + stage)
    observation = dict(stage=stage, synced=write, challenge_sha256=challenge)
    for index, role in enumerate(('root', 'data')):
        path = paths[index]
        digest = hashlib.sha256(f'{label}-{role}\n'.encode()).hexdigest()
        check(lines[4+index] == f'{digest}  {path}', 'Wrong ' + role + ' marker at ' + stage)
        observation[role] = dict(path=path, mount=('/', '/data')[index],
                                 device=int(lines[index]), sha256=digest)
    progress.setdefault('marker_observations', []).append(observation)


class ForkQueue:
    """A synthetic upload queue with a root index and a binary data-disk object."""

    def __init__(self, progress):
        self.run_id = secrets.token_hex(16)
        self.observations = progress['application_queue'] = []

    def observe(self, run, stage, generation, *, write=False):
        check(generation in ('captured', 'source', 'local', 'published'), 'Unknown upload generation')
        # The guest computes the queue index from the actual upload. Derive
        # both expected hashes independently here, outside the restored disks.
        challenge = challenge_digest(self.run_id)
        label = self.run_id + '-' + generation
        payload = hashlib.sha256(label.encode() + b'\x00\xff\n').hexdigest()
        index = hashlib.sha256((payload + '  upload.bin\n').encode()).hexdigest()
        script = 'umask 077; queue=/var/lib/fork-queue; uploads=/data/fork-uploads\n'
        if write and generation == 'captured':
            script += 'mkdir "$queue" "$uploads"\n'
        script += '''test -d "$queue"
test -d "$uploads"
test ! -L "$queue"
test ! -L "$uploads"
root_dev=$(stat -c %d /)
data_dev=$(stat -c %d /data)
test "$root_dev" = "$(stat -c %d "$queue")"
test "$data_dev" = "$(stat -c %d "$uploads")"
cd "$uploads"
'''
        if write and generation == 'captured':
            script += 'set -C\n'
        else:
            script += '''for file in "$queue/pending" upload.bin; do
    test -f "$file"
    test ! -L "$file"
    test "$(stat -c %h "$file")" = 1
done
test "$root_dev" = "$(stat -c %d "$queue/pending")"
test "$data_dev" = "$(stat -c %d upload.bin)"
'''
        if write:
            script += rf'''printf '%s\000\377\n' '{label}' >upload.bin
sha256sum upload.bin >"$queue/pending"
sync upload.bin "$queue/pending" "$uploads" "$queue"
'''
        # Compare both digests outside the guest. Never interpret a restored
        # index as a list of arbitrary paths to open.
        script += '''sha256sum <"$queue/pending"
sha256sum <upload.bin
'''
        output = run(script)
        check(output == f'{index}  -\n{payload}  -\n', 'Fork queue differs at ' + stage)
        self.observations.append(dict(stage=stage, generation=generation, index_sha256=index,
                                      upload_sha256=payload, challenge_sha256=challenge))


def diverge_source(exec_, progress, queue):
    observe_markers(exec_, progress, 'source_restarted', run_id=queue.run_id)
    queue.observe(exec_, 'source_restarted', 'captured')
    observe_markers(exec_, progress, 'source_changed', diverged=True, write=True, run_id=queue.run_id)
    queue.observe(exec_, 'source_changed', 'source', write=True)


def prepare_initrd(fixture, filename, *, expected_sha256=None):
    path = Path(filename)
    check(path.is_absolute(), 'Initrd must be absolute')
    for parent in (path, *path.parents):
        info = parent.lstat()
        check(not stat.S_ISLNK(info.st_mode) and info.st_uid == 0 and info.st_mode & 0o022 == 0, 'Unsafe initrd source path')
    info = path.lstat()
    check(stat.S_ISREG(info.st_mode) and info.st_nlink == 1 and 0 < info.st_size <= 64*1024*1024, 'Invalid initrd source')
    with path.open('rb') as stream:
        sha = hashlib.file_digest(stream, 'sha256').hexdigest()
    if expected_sha256 is not None:
        check(sha == expected_sha256, 'Initrd pin mismatch before profile write')
    fixture.profile['initrd'] = {'path': str(path), 'sha256': sha}
    (fixture.root/'profile.json').write_text(json.dumps(fixture.profile))
    return {'path': str(path), 'sha256': sha, 'bytes': info.st_size}


def host_digest(value):
    # Use the original Go journal field order. The helper writes UTC
    # timestamps and encoding/json escapes HTML and line separators.
    text = json.dumps(value, separators=(',', ':'), ensure_ascii=False, allow_nan=False)
    for char in '<>&\u2028\u2029':
        text = text.replace(char, '\\u%04x' % ord(char))
    return hashlib.sha256(text.encode()).hexdigest()


def check_capture(first, stopped, admission, ready, replay, node, project, journal, seals):
    def exact(a, b):
        return json.dumps(a, sort_keys=True, allow_nan=False) == json.dumps(b, sort_keys=True, allow_nan=False)

    def matches(row, expected):
        return isinstance(row, dict) and all(k in row and exact(row[k], v) for k, v in expected.items())

    original = admission['snapshot']
    sid, operation = original['id'], original['create_operation_id']
    proof = stopped['shutdown']
    check(admission.get('replayed') is False and original.get('state') == 'capturing'
          and ready.get('state') == 'ready' and replay.get('replayed') is True
          and exact(replay.get('snapshot'), ready), 'Capture replay changed snapshot')
    check(first['node_id'] == node and first['project_id'] == project
          and first['current_operation_id'] == proof['start_operation_id']
          and all(type(first[k]) is int and first[k] > 0 for k in ('generation', 'assignment_epoch')),
          'Capture source differs from stopped machine')
    command = ready['command']
    identity = dict(id=sid, create_operation_id=operation, node_id=node, project_id=project,
                    source_machine_id=first['id'], template_id=first['template_id'], command=command)
    check(matches(original, identity) and matches(ready, identity)
          and matches(command, dict(version=1, action='create', operation_id=operation, snapshot_id=sid,
                                    project_id=project, source_machine_id=first['id'], source_node_id=node,
                                    source_generation=first['generation'], source_assignment_id=first['assignment_id'],
                                    source_assignment_epoch=first['assignment_epoch'],
                                    source_node_generation_sha256=first['node_generation_sha256'],
                                    disk_owner_operation_id=first['operation_id'], stop_operation_id=proof['stop_operation_id'],
                                    source_start_operation_id=proof['start_operation_id'],
                                    source_start_command_sha256=proof['start_command_sha256'],
                                    shutdown_evidence_sha256=host_digest(proof))), 'Snapshot authority changed')
    manifest = ready['manifest']
    check(matches(manifest, dict(version=1, command=command)) and matches(journal, dict(command=command, manifest=manifest))
          and host_digest(journal['manifest']) == ready['manifest_sha256'] == seals['manifest_sha256'],
          'Snapshot journal or manifest pin changed')
    for role in ('root', 'data'):
        check(matches(journal[role], manifest[role]) and matches(seals[role], manifest[role]),
              'Source or captured disk seal differs')


def validate_manifest(ready, source, initrd_sha):
    manifest = ready['manifest']
    check(manifest['consistency'] == 'offline' and manifest['durability'] == 'local_ready', 'Wrong snapshot consistency')
    check(manifest['command']['source_machine_id'] == source and manifest['command']['initrd_sha256'] == initrd_sha, 'Snapshot authority mismatch')
    for role, size in (('root', 2147483648), ('data', 1073741824)):
        disk = manifest[role]
        check(disk['bytes'] == size and len(disk['sha256']) == 64 and all(c in '0123456789abcdef' for c in disk['sha256']), 'Snapshot disk pair mismatch')
    return manifest


def run(*, execute, request, wait, state, roots, state_directory, node_id, endpoint,
        project, first, peer_id, verify_peer, sql, command, progress, initrd_sha,
        publication=None, verify_published_after_delete=None, managed_publication_restore=False, abort_import=None):
    from graceful_shutdown_fixture import GracefulShutdownFixture
    from publication_import_abort_fixture import record, source_chunk
    progress.update(completed=False, stage='source_identity_setup', durability='local_ready',
                    application_consistency=False, ssh_source_fixture='sentinel_not_running_ssh_server')
    source = first['id']
    def exec_(script, machine=source):
        return execute(['/bin/sh', '-c', 'set -eu; '+script], machine_id=machine)
    # This copied tenant service is an observer, not the reset authority. The
    # pinned host-selected initramfs executes before it or any tenant init.
    script = """if test ! -e /etc/hostname; then printf 'snapshot-source-fixture\\n' >/etc/hostname; fi
test -f /etc/hostname
test ! -L /etc/hostname
mkdir -p /etc/ssh /etc/systemd/system/guest-agent.service.d
printf 'snapshot-old-key-fixture\\n' >/etc/ssh/ssh_host_ed25519_key
chmod 600 /etc/ssh/ssh_host_ed25519_key
printf 'snapshot-old-public-fixture\\n' >/etc/ssh/ssh_host_ed25519_key.pub
cat >/usr/local/sbin/snapshot-identity-observer <<'EOF'
#!/bin/sh
set -eu
mkdir -p /data/snapshot-observed
cat /etc/machine-id >/data/snapshot-observed/machine-id
cat /etc/hostname >/data/snapshot-observed/hostname
cat /etc/ssh/ssh_host_ed25519_key.pub >/data/snapshot-observed/ssh.pub
if test -f /etc/agents-cloud/instance.json; then
  cat /etc/agents-cloud/instance.json >/data/snapshot-observed/instance.json
  readlink /var/lib/dbus/machine-id >/data/snapshot-observed/dbus-link
  cat /proc/sys/kernel/random/boot_id >/data/snapshot-observed/boot-id
else
  rm -f /data/snapshot-observed/instance.json
fi
EOF
chmod 755 /usr/local/sbin/snapshot-identity-observer
cat >/etc/systemd/system/snapshot-identity-observer.service <<'EOF'
[Unit]
RequiresMountsFor=/data
After=local-fs.target
Before=guest-agent.service
[Service]
Type=oneshot
ExecStart=/usr/local/sbin/snapshot-identity-observer
[Install]
WantedBy=multi-user.target
EOF
cat >/etc/systemd/system/guest-agent.service.d/snapshot-observer.conf <<'EOF'
[Unit]
Requires=snapshot-identity-observer.service
After=snapshot-identity-observer.service
EOF
systemctl daemon-reload
systemctl enable snapshot-identity-observer.service
cat /etc/machine-id
cat /etc/hostname
"""
    source_identity = exec_(script).splitlines()
    check(len(source_identity) == 2, 'Source identity unavailable')
    queue = ForkQueue(progress)
    observe_markers(exec_, progress, 'before_stop', write=True, run_id=queue.run_id)
    queue.observe(exec_, 'before_stop', 'captured', write=True)
    boot = exec_('cat /proc/sys/kernel/random/boot_id').strip()
    graceful = GracefulShutdownFixture(execute=execute, request=request, wait=wait, state=state,
        roots=roots, state_directory=state_directory, node_id=node_id, endpoint=endpoint,
        progress=progress.setdefault('clean_stop', {}))
    stopped = graceful.stop(first, boot, True)
    verify_peer('snapshot_source_clean_stop')
    check(request('/v1/node-capacities/'+node_id, {'vcpus':2,'memory_mib':3072,'disk_mib':21504,'maintenance':False})[0] == 204, 'Expanded snapshot capacity rejected')
    check(request('/v1/project-quotas/'+project, {'pool':'lab','machines':3,'vcpus':2,'memory_mib':3072,'disk_mib':21504})[0] == 204, 'Expanded snapshot quota rejected')
    progress['stage'] = 'capture'
    key = secrets.token_hex(16)
    code, body = request(endpoint+'/'+source+'/snapshots', {'key':key})
    check(code == 202, 'Snapshot admission rejected')
    sid = body['snapshot']['id']
    check(isinstance(sid, str) and re.fullmatch('[0-9a-f]{32}', sid), 'Invalid snapshot identifier')
    progress['snapshot_id'] = sid
    catalog = '/v1/projects/'+project+'/snapshots/'+sid
    def snapshot(expected):
        status, value = request(catalog)
        return value if status == 200 and value.get('state') == expected else None
    ready = wait(lambda:snapshot('ready'), 'Snapshot did not become ready', seconds=240)
    code, replay = request(endpoint+'/'+source+'/snapshots', {'key':key})
    check(code == 202, 'Capture replay rejected')
    manifest = validate_manifest(ready, source, initrd_sha)
    snapshots = Path(roots).parent/'paired-snapshots'
    check_capture(first, stopped, body, ready, replay, node_id, project,
                  record(snapshots/(sid+'.ready.json')), record(snapshots/sid/'seals.json'))
    progress.update(manifest=manifest, manifest_sha256=ready['manifest_sha256'], capture_replay=True, stage='source_divergence')
    expected_import_chunk=None
    if abort_import is not None:
        expected_import_chunk=source_chunk(Path(roots).parent/'paired-snapshots'/sid,ready)
    published = None
    if publication is not None:
        published = publication(ready=ready, request=request, wait=wait, sql=sql,
                                command=command, project=project,
                                progress=progress.setdefault('publication', {}))
    check(request(endpoint+'/'+source+'/start', {'key':secrets.token_hex(16)})[0] == 202, 'Source restart rejected')
    current = wait(lambda:state('running',source), 'Source did not restart')
    check(exec_('cat /etc/machine-id; cat /etc/hostname').splitlines() == source_identity, 'Normal cold boot changed source identity')
    diverge_source(exec_, progress, queue)
    progress['source_diverged']=True
    graceful.stop(current, exec_('cat /proc/sys/kernel/random/boot_id').strip(), True)
    # Hold the worker before restore admission: the durable reference must deny
    # snapshot deletion before any copying can release that reference.
    command('systemctl','stop','shapebox-node.service')
    try:
        restore_key = secrets.token_hex(16)
        code, body = request(catalog+'/restore', {'key':restore_key})
        check(code == 202, 'Snapshot restore admission rejected')
        restored = body['machine']; rid = restored['id']; progress['restored_machine_id'] = rid
        operation = restored['operation_id']
        check(isinstance(operation, str) and re.fullmatch('[0-9a-f]{32}', operation), 'Invalid fork operation')
        check(rid not in (source,peer_id), 'Restore reused existing machine')
        check(request(catalog+'/delete', {'key':secrets.token_hex(16)})[0] == 409, 'Referenced snapshot deletion accepted')
        progress['restore_reference_exclusion'] = True
    finally:
        command('systemctl','start','shapebox-node.service')
    restored = wait(lambda:state('running',rid), 'Restored machine did not run', seconds=240)
    check_initial_restore(restored, rid, operation)
    check(restored['node_id'] == node_id == body['machine']['node_id'], 'Unexpected local restore node')
    directory = Path(state_directory)
    initial, initial_sha = fork_record(directory/'command-inbox'/(operation+'.command.json'), directory.stat().st_uid)
    binding = restore_binding(initial, publication=False, project=project, manifest_sha256=ready['manifest_sha256'],
                              machine_id=rid, snapshot_id=sid, operation_id=operation)
    def fork_exec(script):
        return exec_(script, rid)
    def identity():
        return read_fork_identity(fork_exec, binding=binding, source_identity=source_identity)
    instance, values = identity()
    observe_markers(fork_exec, progress, 'local_restore', run_id=queue.run_id)
    queue.observe(fork_exec, 'local_restore', 'captured')
    queue.observe(fork_exec, 'local_changed', 'local', write=True)
    verify_peer('snapshot_restore')
    progress.update(identity_before_guest_agent=True, fresh_os_and_ssh_identity=True, old_pair_restored=True, stage='restored_cold_restart')
    boot = exec_('cat /proc/sys/kernel/random/boot_id',rid).strip()
    graceful.stop(restored,boot,True)
    # Reopen only the stopped source while the fork is stopped: never exceed
    # the two-running-guest budget, and prove the copies did not rewind it.
    check(request(endpoint+'/'+source+'/start', {'key':secrets.token_hex(16)})[0]==202, 'Source verification start rejected')
    source_current=wait(lambda:state('running',source), 'Source verification start failed')
    observe_markers(exec_, progress, 'source_after_local_write', diverged=True, run_id=queue.run_id)
    check(exec_('cat /etc/machine-id; cat /etc/hostname').splitlines()==source_identity, 'Restore changed source identity')
    queue.observe(exec_, 'source_after_local_write', 'source')
    graceful.stop(source_current,exec_('cat /proc/sys/kernel/random/boot_id').strip(),True)
    progress['source_divergence_preserved_after_restore']=True
    verify_peer('source_verified_after_restore')
    code, admission = request(endpoint+'/'+rid+'/start', {'key': secrets.token_hex(16)})
    check(code == 202, 'Restored cold start rejected')
    running = wait(lambda:state('running',rid), 'Restored cold start failed')
    check_fork_restart(directory, initial, initial_sha, restored, admission, running)
    check(identity()==(instance,values), 'Restored cold start regenerated identities')
    check(exec_('cat /proc/sys/kernel/random/boot_id',rid).strip()!=boot, 'Restored cold start reused guest')
    observe_markers(fork_exec, progress, 'local_restarted', run_id=queue.run_id)
    queue.observe(fork_exec, 'local_restarted', 'local')
    progress.update(cold_restart_identity_stable=True, stage='source_delete')
    check(request(endpoint+'/'+source+'/delete', {'key':secrets.token_hex(16)})[0]==202, 'Stopped source delete rejected')
    wait(lambda:state('deleted',source), 'Source delete failed')
    sql("DO $$ BEGIN IF NOT EXISTS(SELECT 1 FROM snapshot_reservations WHERE snapshot_id='"+sid+"' AND released_at IS NULL AND disk_mib=3072) THEN RAISE EXCEPTION 'snapshot charge missing after source delete'; END IF; END $$")
    check(snapshot('ready') is not None, 'Source deletion removed snapshot')
    progress['snapshot_charge_survived_source_delete']=True
    check(request(catalog+'/delete', {'key':secrets.token_hex(16)})[0]==202, 'Snapshot delete rejected after restore complete')
    wait(lambda:snapshot('deleted'), 'Snapshot deletion failed')
    queue.observe(fork_exec, 'local_after_snapshot_delete', 'local')
    if managed_publication_restore:
        check(published is not None and published.get('state') == 'released', 'Managed restore requires completed publication')
        observe_markers(fork_exec, progress, 'after_snapshot_delete', run_id=queue.run_id)
        check(request(endpoint+'/'+rid+'/delete', {'key':secrets.token_hex(16)})[0]==202, 'Local restored machine delete rejected before managed restore')
        wait(lambda:state('deleted',rid), 'Local restored machine delete failed before managed restore')
        from publication_restore_fixture import run as run_publication_restore
        run_publication_restore(queue=queue,published=published,ready=ready,request=request,wait=wait,state=state,
            execute=execute,endpoint=endpoint,project=project,source_id=source,peer_id=peer_id,
            prior_machine_id=rid,source_identity=source_identity,prior_values=values,
            graceful=graceful,verify_peer=verify_peer,sql=sql,command=command,state_directory=state_directory,
            pair_directory=Path(roots).parent/'paired-snapshots'/sid,
            progress=progress.setdefault('managed_publication_import_abort' if abort_import else 'managed_publication_restore',{}),abort_import=abort_import,expected_import_chunk=expected_import_chunk)
    if verify_published_after_delete is not None:
        check(published is not None, 'Published reconstruction requires publication evidence')
        evidence = verify_published_after_delete(published)
        check(isinstance(evidence, dict) and evidence.get('completed') is True,
              'Published pair reconstruction was not verified')
        if published.get('state') == 'canceled_dispatched':
            check(evidence.get('cleanup_completed') is True and evidence.get('remote_reconstruction_verified') is False,
                  'Canceled fixture cleanup or evidence scope differs')
            progress['publication'].update(cancellation_cleanup=evidence)
        else:
            progress['publication'].update(remote_reconstruction_verified=True, reconstruction=evidence)
    if not managed_publication_restore:
        observe_markers(fork_exec, progress, 'after_snapshot_delete', run_id=queue.run_id)
    for machine in ((peer_id,) if managed_publication_restore else (rid,peer_id)):
        check(request(endpoint+'/'+machine+'/delete', {'key':secrets.token_hex(16)})[0]==202, 'Final machine delete rejected')
        wait(lambda m=machine:state('deleted',m), 'Final machine delete failed')
    sql("DO $$ BEGIN IF EXISTS(SELECT 1 FROM machine_reservations WHERE released_at IS NULL) OR EXISTS(SELECT 1 FROM snapshot_reservations WHERE released_at IS NULL) THEN RAISE EXCEPTION 'snapshot fixture retained charge'; END IF; END $$")
    progress.update(completed=True, stage='complete', all_machines_deleted=True, snapshot_deleted=True,
                    all_reservations_released=published is None,
                    local_machine_snapshot_reservations_released=True,
                    publication_remote_charge_retained=published is not None)
