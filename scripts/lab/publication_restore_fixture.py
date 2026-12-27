"""Opt-in managed restore from retained local-lab publication objects.

Uses product admission/import/start flows after source and local copies are gone.
This remains same-host testing, never independent-storage durability evidence.
"""
import json
from pathlib import Path
import re
import secrets
import stat

from paired_snapshot_fixture import check_initial_restore, fork_record, observe_markers, read_fork_command, read_fork_identity, restore_binding

HEX32 = re.compile(r'^[0-9a-f]{32}$')
HEX64 = re.compile(r'^[0-9a-f]{64}$')


def check(value, message):
    if not value:
        raise RuntimeError(message)


def released_origin(sql, published, ready):
    pid = published['id']
    check(HEX32.fullmatch(pid), 'Invalid release identifier')
    row = sql("""SELECT json_build_object('command', d.command, 'hash', d.command_sha256,
                    'manifest', d.result->>'manifest_sha256', 'release', d.released_completion)
                 FROM snapshot_publication_dispatch d JOIN snapshot_publications p ON p.id=d.publication_id
                 WHERE p.id='""" + pid + """' AND p.state='released' AND d.release_sha256 IS NOT NULL
                   AND d.result->'command'=d.command AND d.release_receipt->'command'=d.command
                   AND d.release_receipt->>'state'='released'
                   AND d.release_receipt->>'command_sha256'=d.command_sha256
                   AND d.completion->>'state'='verified'
                   AND d.completion->'decision'=d.released_completion->'decision'
                   AND d.release_receipt->'decision'=d.released_completion->'decision'""")
    check(row.strip(), 'Missing matching publication release records')
    record = json.loads(row)
    command, release = record['command'], record['release']
    digest, command_hash = record['manifest'], record['hash']
    backend = published['backend']
    identity = dict(publication_id=pid, operation_id=published['operation_id'])
    target = dict(backend_id=backend['id'], backend_scope=backend['scope'],
                  backend_config_sha256=backend['config_sha256'])
    expected = dict(identity, **target, project_id=published['project_id'], snapshot_id=ready['id'],
                    snapshot_manifest_sha256=ready['manifest_sha256'], source=published['source'],
                    publication_format=published.get('publication_format'))
    check(all(command.get(k) == v for k, v in expected.items()) and
          published['source_manifest_sha256'] == ready['manifest_sha256'],
          'Released publication command differs')
    decision = dict(identity, version=1, command_sha256=command_hash, outcome='verified', manifest_sha256=digest)
    check(isinstance(digest, str) and HEX64.fullmatch(digest) and HEX64.fullmatch(command_hash)
          and release.get('state') == 'released' and release.get('released_at')
          and release.get('command_sha256') == command_hash and release.get('decision') == decision
          and type(release['decision']['version']) is int
          and all(release.get(k) == v for k, v in identity.items()), 'Publication release decision differs')
    if published.get('publication_format') is not None:
        target['publication_format'] = published['publication_format']
    return dict(target, publication_id=pid, publication_manifest_sha256=digest, snapshot=ready['manifest'])


def prepared_import(path, uid, command, digest):
    # v4 inbox bytes use the same canonical encoding as Command.SHA256.
    template = command['template']
    restore = dict(snapshot_id=command['snapshot_id'], manifest_sha256=command['snapshot_manifest_sha256'],
                   project_id=command['restore_project_id'], operation_id=command['operation_id'],
                   command_sha256=digest, network_mode=template.get('network_mode') or 'isolated_no_nic',
                   identity=command['restore_identity'])
    if 'runtime_profile' in template:
        restore['runtime_profile'] = template['runtime_profile']
    spec = dict(restore=restore, source=command['publication_restore'])
    expected = dict(version=1, spec=spec, prepared=dict(version=1, state='prepared', spec=spec,
                                                        command_sha256=digest))
    journal, pin = fork_record(path, uid)
    check(json.dumps(journal, sort_keys=True, allow_nan=False) == json.dumps(expected, sort_keys=True, allow_nan=False),
          'Managed restore import journal differs from command')
    return pin


def assert_pair_absent(pair):
    pair = Path(pair)
    try:
        metadata = pair.lstat()
    except FileNotFoundError:
        return
    check(stat.S_ISDIR(metadata.st_mode) and not stat.S_ISLNK(metadata.st_mode), 'Unsafe local snapshot pair path')
    for role in ('root.ext4', 'data.ext4'):
        try:
            (pair/role).lstat()
        except FileNotFoundError:
            continue
        raise RuntimeError('Local snapshot pair still exists')


def run(*, queue, published, ready, request, wait, state, execute, endpoint, project,
        source_id, peer_id, prior_machine_id, source_identity, prior_values,
        graceful, verify_peer, sql, command, state_directory, pair_directory, progress, abort_import=None, expected_import_chunk=None):
    pid = published.get('id', '')
    sid = ready.get('id', '')
    check(HEX32.fullmatch(pid) and HEX32.fullmatch(sid) and
          all(HEX32.fullmatch(value) for value in (source_id, peer_id, prior_machine_id)),
          'Invalid managed publication restore identities')
    check(published.get('state') == 'released' and published.get('snapshot_id') == sid and
          published.get('project_id') == project and published.get('backend', {}).get('scope') == 'local',
          'Managed restore requires retained verified local publication')
    assert_pair_absent(pair_directory)
    progress.update(completed=False, stage='admission', publication_id=pid,
                    source_machine_deleted=True, local_snapshot_deleted=True,
                    prior_local_restore_deleted=True, off_host=False)
    sql("DO $$ BEGIN IF NOT EXISTS(SELECT 1 FROM disk_snapshots WHERE id='"+sid+"' AND state='deleted') OR "
        "EXISTS(SELECT 1 FROM machines WHERE id IN ('"+source_id+"','"+prior_machine_id+"') AND observed_state<>'deleted') "
        "THEN RAISE EXCEPTION 'local restore sources still present'; END IF; END $$")
    expected_origin = released_origin(sql, published, ready)
    path = '/v1/projects/'+project+'/publications/'+pid+'/restore'
    key = secrets.token_hex(16)
    command('systemctl', 'stop', 'shapebox-node.service')
    try:
        code, body = request(path, {'key': key})
        check(code == 202 and isinstance(body.get('machine'), dict), 'Managed publication restore admission rejected')
        admitted = body['machine']
        rid = admitted.get('id', '')
        operation = admitted.get('operation_id', '')
        check(HEX32.fullmatch(rid) and HEX32.fullmatch(operation) and
              rid not in (source_id, peer_id, prior_machine_id), 'Managed restore reused machine identity')
        progress.update(machine_id=rid, operation_id=operation)
        code, replay = request(path, {'key': key})
        check(code == 202 and replay.get('replayed') is True and
              replay.get('machine', {}).get('id') == rid and
              replay['machine'].get('operation_id') == operation, 'Managed restore replay changed identity')
        sql("DO $$ BEGIN IF NOT EXISTS(SELECT 1 FROM publication_restore_references WHERE operation_id='"+operation+
            "' AND publication_id='"+pid+"' AND staging_mib=40 AND released_at IS NULL) THEN RAISE EXCEPTION 'managed restore admission hold missing'; END IF; END $$")
        progress['initial_import_staging_and_reference_held'] = True
    finally:
        command('systemctl', 'start', 'shapebox-node.service')
    if abort_import is not None:
        check(expected_import_chunk is not None, 'Import abort lacks captured chunk evidence')
        abort_import(admitted=admitted,published=published,expected_origin=expected_origin,expected=expected_import_chunk,progress=progress)
        verify_peer('managed_publication_import_aborted')
        assert_pair_absent(pair_directory)
        return progress
    restored = wait(lambda: state('running', rid), 'Managed publication restore did not run', seconds=1800)
    check_initial_restore(restored, rid, operation)
    directory = Path(state_directory)
    uid = directory.stat().st_uid
    initial_command, command_sha = fork_record(directory/'command-inbox'/(operation+'.command.json'), uid)
    binding = restore_binding(initial_command, publication=True, project=project, manifest_sha256=ready['manifest_sha256'],
                              machine_id=rid, snapshot_id=sid, operation_id=operation)
    origin = initial_command.get('publication_restore') or {}
    check(initial_command.get('version') == 4 and initial_command.get('action') == 'machine.restore.publication' and
          json.dumps(origin, sort_keys=True, allow_nan=False) == json.dumps(expected_origin, sort_keys=True, allow_nan=False),
          'Managed restore command lost immutable publication binding')
    journal_path = directory/'publication-restores'/(operation+'.json')
    journal_sha = prepared_import(journal_path, uid, initial_command, command_sha)
    def exec_(script):
        return execute(['/bin/sh', '-c', 'set -eu; '+script], machine_id=rid)
    def identity():
        return read_fork_identity(exec_, binding=binding,
                                  source_identity=source_identity, prior_values=prior_values)
    instance, values = identity()
    observe_markers(exec_, progress, 'publication_restore')
    queue.observe(exec_, 'publication_restore', 'captured')
    queue.observe(exec_, 'publication_changed', 'published', write=True)
    verify_peer('managed_publication_restore')
    sql("DO $$ BEGIN IF NOT EXISTS(SELECT 1 FROM publication_restore_references WHERE operation_id='"+operation+
        "' AND publication_id='"+pid+"' AND released_at IS NOT NULL) OR NOT EXISTS(" 
        "SELECT 1 FROM snapshot_publication_reservations WHERE publication_id='"+pid+
        "' AND remote_released_at IS NULL) THEN RAISE EXCEPTION 'managed restore holds differ'; END IF; END $$")
    progress.update(admission_replay=True, fresh_os_and_ssh_identity=True,
                    identity_before_guest_agent=True, captured_pair_restored=True,
                    publication_manifest_sha256=origin['publication_manifest_sha256'], stage='cold_restart')
    boot = exec_('cat /proc/sys/kernel/random/boot_id').strip()
    graceful.stop(restored, boot, True)
    check(request(endpoint+'/'+rid+'/start', {'key': secrets.token_hex(16)})[0] == 202,
          'Managed restore cold start rejected')
    restarted = wait(lambda: state('running', rid), 'Managed restore cold start did not run', seconds=240)
    current = restarted.get('current_operation_id', '')
    check(HEX32.fullmatch(current) and current != operation and restarted.get('generation') == 2,
          'Managed restore cold start did not create a new incarnation')
    restart_command = read_fork_command(directory, current)
    check(restart_command.get('version') == 2 and restart_command.get('publication_restore') == origin and
          restart_command.get('restore_identity') == initial_command.get('restore_identity'),
          'Cold start lost publication origin or changed bootstrap identity')
    restart_journal = directory/'publication-restores'/(current+'.json')
    check(not restart_journal.exists() and not restart_journal.is_symlink() and
          prepared_import(journal_path, uid, initial_command, command_sha) == journal_sha,
          'Cold start created or rewrote an import journal')
    check(identity() == (instance, values) and exec_('cat /proc/sys/kernel/random/boot_id').strip() != boot,
          'Managed restore cold start changed identity or reused the guest')
    observe_markers(exec_, progress, 'publication_restarted')
    queue.observe(exec_, 'publication_restarted', 'published')
    verify_peer('managed_publication_restore_cold_restart')
    progress.update(cold_restart_identity_stable=True, cold_restart_reimported=False, stage='delete')
    check(request(endpoint+'/'+rid+'/delete', {'key': secrets.token_hex(16)})[0] == 202,
          'Managed restored machine deletion rejected')
    wait(lambda: state('deleted', rid), 'Managed restored machine deletion failed', seconds=240)
    sql("DO $$ BEGIN IF EXISTS(SELECT 1 FROM publication_restore_references WHERE publication_id='"+pid+
        "' AND released_at IS NULL) THEN RAISE EXCEPTION 'managed restore retained import holds'; END IF; END $$")
    verify_peer('managed_publication_restore_deleted')
    assert_pair_absent(pair_directory)
    progress.update(completed=True, stage='complete', machine_deleted=True,
                    import_reference_released=True, remote_charge_retained=True)
    return progress
