"""Opt-in managed snapshot publication acceptance inside the isolated lab.

The caller owns lab identity checks, protected backend configuration and any
process-interruption mechanism. This fixture never reads credentials, lists a
bucket, removes remote data or claims independent-host durability.
"""
import re
import secrets


HEX32 = re.compile(r'^[0-9a-f]{32}$')
HEX64 = re.compile(r'^[0-9a-f]{64}$')
NODE_SERVICE = 'shapebox-node.service'


def check(value, message):
    if not value:
        raise RuntimeError(message)


def _publication(value, ready, project):
    check(isinstance(value, dict), 'Publication response unavailable')
    check(HEX32.fullmatch(value.get('id', '')) is not None and
          HEX32.fullmatch(value.get('operation_id', '')) is not None,
          'Publication identity invalid')
    check(value.get('project_id') == project and value.get('snapshot_id') == ready['id'] and
          value.get('node_id') == ready['node_id'] and
          value.get('source_manifest_sha256') == ready['manifest_sha256'],
          'Publication source binding differs')
    # SourceSpec/DiskSpec intentionally use Go's established exported-field JSON.
    # Keep these names exact: changing Go tags would change historical hashes.
    expected_source = {
        'ProjectID': project,
        'SnapshotID': ready['id'],
        'SourceManifestSHA256': ready['manifest_sha256'],
        'Root': {'Bytes': ready['manifest']['root']['bytes'],
                 'SHA256': ready['manifest']['root']['sha256']},
        'Data': {'Bytes': ready['manifest']['data']['bytes'],
                 'SHA256': ready['manifest']['data']['sha256']},
    }
    check(value.get('source') == expected_source, 'Publication pair or source binding differs')
    backend = value.get('backend', {})
    check(isinstance(backend, dict) and backend.get('scope') == 'local' and
          re.fullmatch(r'[A-Za-z0-9_-]{1,128}', backend.get('id', '')) and
          HEX64.fullmatch(backend.get('config_sha256', '')) is not None,
          'Local fixture backend binding differs')
    total = ready['manifest']['root']['bytes'] + ready['manifest']['data']['bytes']
    check(type(value.get('remote_mib')) is int and type(value.get('staging_mib')) is int and
          value['remote_mib'] == (total + 1048575)//1048576 and
          value.get('staging_mib') == 40, 'Publication accounting differs')
    return value


def run(*, ready, request, wait, sql, command, project, progress,
        interrupt_upload=None, cancel_upload=None, timeout_seconds=600):
    """Publish the exact captured pair, holding the node before admission.

    interrupt_upload, when supplied, is called after node start with the admitted
    publication and must return evidence with completed=True after its owned
    interruption/restart. The callback must observe its actual boundary; elapsed
    time alone is not an interruption receipt. Without it this run claims only
    normal managed publication, never worker crash recovery.
    """
    check(not (interrupt_upload and cancel_upload), 'Publication interruption modes conflict')
    check(isinstance(ready, dict) and HEX32.fullmatch(ready.get('id', '')) is not None and
          HEX64.fullmatch(ready.get('manifest_sha256', '')) is not None,
          'Ready snapshot identity invalid')
    check(ready.get('state') == 'ready' and ready.get('project_id') == project,
          'Publication requires the exact ready project snapshot')
    check(isinstance(timeout_seconds, int) and 1 <= timeout_seconds <= 1800,
          'Publication fixture timeout invalid')
    progress.update(completed=False, stage='admission', backend_scope='local',
                    off_host=False, worker_interruption_tested=False)
    catalog = '/v1/projects/'+project+'/snapshots/'+ready['id']
    key = secrets.token_hex(16)
    remote_mib = (ready['manifest']['root']['bytes'] +
                  ready['manifest']['data']['bytes'] + 1048575)//1048576
    check(request('/v1/publication-quotas/'+project,
                  {'remote_mib': max(8192, remote_mib), 'pending_limit': 2})[0] == 204,
          'Publication quota configuration rejected')
    check(command('systemctl', 'is-active', NODE_SERVICE, check=False) == 0,
          'Owned node service must be active before publication fixture')
    command('systemctl', 'stop', NODE_SERVICE)
    try:
        code, body = request(catalog+'/publications', {'key': key})
        check(code == 202 and body.get('replayed') is False, 'Publication admission rejected')
        publication = _publication(body.get('publication'), ready, project)
        check(publication.get('state') == 'pending' and
              publication.get('dispatch_started_at') is None,
              'Stopped worker publication unexpectedly dispatched')
        pid = publication['id']

        def same_publication(value):
            current = _publication(value, ready, project)
            check(all(current.get(field) == publication.get(field)
                      for field in ('id', 'operation_id', 'backend', 'publication_format')),
                  'Publication identity changed during execution')
            return current

        progress.update(publication_id=pid, operation_id=publication['operation_id'],
                        source_manifest_sha256=ready['manifest_sha256'],
                        backend=publication['backend'], remote_mib=remote_mib,
                        staging_mib=40)
        code, replay = request(catalog+'/publications', {'key': key})
        check(code == 202 and replay.get('replayed') is True and
              same_publication(replay.get('publication')).get('state') == 'pending' and
              replay['publication'].get('dispatch_started_at') is None,
              'Publication replay changed identity')
        check(request(catalog+'/delete', {'key': secrets.token_hex(16)})[0] == 409,
              'Publication transfer reference did not fence snapshot deletion')
        sql("DO $$ BEGIN IF NOT EXISTS(SELECT 1 FROM snapshot_publications p "
            "JOIN snapshot_publication_reservations r ON r.publication_id=p.id "
            "JOIN snapshot_transfer_references f ON f.publication_id=p.id "
            "WHERE p.id='"+pid+"' AND p.operation_id='"+publication['operation_id']+"' AND p.state='pending' AND p.dispatch_started_at IS NULL "
            "AND r.remote_mib="+str(remote_mib)+" AND r.staging_mib=40 "
            "AND r.remote_released_at IS NULL AND r.staging_released_at IS NULL "
            "AND f.released_at IS NULL) THEN RAISE EXCEPTION 'publication admission holds missing'; "
            "END IF; END $$")
        progress.update(admission_replayed=True, transfer_reference_exclusion=True,
                        admission_holds_verified=True, stage='upload')
    finally:
        # Restore only the service paused by this fixture even when admission or
        # its assertions fail; outer harness cleanup owns any remaining objects.
        command('systemctl', 'start', NODE_SERVICE)
    if interrupt_upload is not None:
        evidence = interrupt_upload(publication)
        check(isinstance(evidence, dict) and evidence.get('completed') is True,
              'Publication interruption callback did not verify completion')
        progress.update(worker_interruption_tested=True, interruption=evidence)
    if cancel_upload is not None:
        evidence = cancel_upload(publication)
        check(isinstance(evidence, dict) and evidence.get('completed') is True,
              'Publication cancellation did not verify drainage')
        result = same_publication(evidence.get('publication'))
        check(result.get('state') == 'canceled_dispatched' and result.get('remote_cleanup_required') is True,
              'Canceled publication identity or cleanup debt differs')
        progress.update(completed=True, stage='canceled_dispatched', cancellation=evidence,
                        cancellation_tested=True, source_reference_released=True, staging_released=True,
                        remote_charge_retained=True, remote_cleanup_required=True,
                        remote_reconstruction_verified=False)
        return result
    path = '/v1/projects/'+project+'/publications/'+pid
    def released():
        status, value = request(path)
        if status != 200:
            return None
        value = same_publication(value)
        return value if value.get('state') == 'released' else None
    result = wait(released, 'Managed publication did not reach released state',
                  seconds=timeout_seconds)
    check(result.get('dispatch_started_at') is not None, 'Publication lacks dispatch evidence')
    sql("DO $$ BEGIN IF NOT EXISTS(SELECT 1 FROM snapshot_publications p "
        "JOIN snapshot_publication_reservations r ON r.publication_id=p.id "
        "JOIN snapshot_transfer_references f ON f.publication_id=p.id "
        "JOIN operations o ON o.id=p.operation_id "
        "WHERE p.id='"+pid+"' AND p.operation_id='"+publication['operation_id']+"' AND p.state='released' AND p.dispatch_started_at IS NOT NULL "
        "AND r.remote_mib="+str(remote_mib)+" AND r.remote_released_at IS NULL "
        "AND r.staging_released_at IS NOT NULL AND f.released_at IS NOT NULL "
        "AND o.status='succeeded') THEN RAISE EXCEPTION 'publication release accounting differs'; "
        "END IF; END $$")
    code, replay = request(catalog+'/publications', {'key': key})
    check(code == 202 and replay.get('replayed') is True and
          same_publication(replay.get('publication')).get('state') == 'released' and
          replay['publication'].get('dispatch_started_at') == result['dispatch_started_at'],
          'Completed publication replay changed state or identity')
    progress.update(completed=True, stage='released', exact_identity_recovered=True,
                    source_reference_released=True, staging_released=True,
                    remote_charge_retained=True, remote_reconstruction_verified=False)
    return result
