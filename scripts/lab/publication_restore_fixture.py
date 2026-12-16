"""Opt-in managed restore from retained local-lab publication objects.

Uses product admission/import/start flows after source and local copies are gone.
This remains same-host testing, never independent-storage durability evidence.
"""
import hashlib
import json
from pathlib import Path
import re
import secrets
import stat

from paired_snapshot_fixture import restored_host_key

HEX32 = re.compile(r'^[0-9a-f]{32}$')
HEX64 = re.compile(r'^[0-9a-f]{64}$')


def check(value, message):
    if not value:
        raise RuntimeError(message)


def validate_identity(instance, observed, values, observed_values, *, machine_id,
                      snapshot_id, source_identity, prior_values):
    check(instance == observed, 'Tenant observed publication restore metadata before reset')
    check(len(values) == 3 and values == observed_values, 'Tenant observed stale publication restore identity')
    check(values[0] == instance.get('os_machine_id') and values[1] == instance.get('hostname'),
          'Publication restore OS identity differs')
    check(values[0] not in (source_identity[0], prior_values[0]) and
          values[1] not in (source_identity[1], prior_values[1]) and
          restored_host_key(values[2]) != restored_host_key(prior_values[2]),
          'Publication restore reused OS or SSH identity')
    restore = instance.get('restore') or {}
    check(restore.get('machine_id') == machine_id and restore.get('snapshot_id') == snapshot_id,
          'Publication restore bootstrap binding differs')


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
    from graceful_shutdown_fixture import private_record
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
        abort_import(admitted=admitted,published=published,expected=expected_import_chunk,progress=progress)
        verify_peer('managed_publication_import_aborted')
        assert_pair_absent(pair_directory)
        return progress
    restored = wait(lambda: state('running', rid), 'Managed publication restore did not run', seconds=1800)
    check(restored.get('operation_id') == operation and restored.get('generation') == 1,
          'Managed restore initial incarnation differs')
    directory = Path(state_directory)
    uid = directory.stat().st_uid
    initial_command = private_record(directory/'command-inbox'/(operation+'.command.json'), uid)
    origin = initial_command.get('publication_restore') or {}
    check(initial_command.get('version') == 4 and initial_command.get('action') == 'machine.restore.publication' and
          origin.get('publication_id') == pid and origin.get('snapshot') == ready['manifest'] and
          HEX64.fullmatch(origin.get('publication_manifest_sha256', '')) and
          origin.get('backend_id') == published['backend']['id'] and
          origin.get('backend_config_sha256') == published['backend']['config_sha256'],
          'Managed restore command lost immutable publication binding')
    journal_path = directory/'publication-restores'/(operation+'.json')
    journal = private_record(journal_path, uid)
    check(journal.get('prepared', {}).get('state') == 'prepared', 'Managed restore lacks durable import receipt')
    journal_sha = hashlib.sha256(journal_path.read_bytes()).hexdigest()
    def exec_(script):
        return execute(['/bin/sh', '-c', 'set -eu; '+script], machine_id=rid)
    def identity():
        instance = json.loads(exec_('cat /etc/agents-cloud/instance.json'))
        observed = json.loads(exec_('cat /data/snapshot-observed/instance.json'))
        values = exec_('cat /etc/machine-id; cat /etc/hostname; cat /etc/ssh/ssh_host_ed25519_key.pub').splitlines()
        observed_values = exec_('cat /data/snapshot-observed/machine-id; cat /data/snapshot-observed/hostname; cat /data/snapshot-observed/ssh.pub').splitlines()
        validate_identity(instance, observed, values, observed_values, machine_id=rid,
                          snapshot_id=sid, source_identity=source_identity, prior_values=prior_values)
        return instance, values
    instance, values = identity()
    check(exec_('cat /snapshot-root /data/snapshot-data') == 'snapshot-old-root\nsnapshot-old-data\n',
          'Managed restore did not preserve captured root/data markers')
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
    restart_command = private_record(directory/'command-inbox'/(current+'.command.json'), uid)
    check(restart_command.get('version') == 2 and restart_command.get('publication_restore') == origin and
          restart_command.get('restore_identity') == initial_command.get('restore_identity'),
          'Cold start lost publication origin or changed bootstrap identity')
    check(not (directory/'publication-restores'/(current+'.json')).exists() and
          hashlib.sha256(journal_path.read_bytes()).hexdigest() == journal_sha,
          'Cold start created or rewrote an import journal')
    check(identity() == (instance, values) and exec_('cat /proc/sys/kernel/random/boot_id').strip() != boot,
          'Managed restore cold start changed identity or reused the guest')
    check(exec_('cat /snapshot-root /data/snapshot-data') == 'snapshot-old-root\nsnapshot-old-data\n',
          'Managed restore cold start lost captured markers')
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
