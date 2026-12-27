"""Cross-check Go snapshot digests without a host or control plane."""
import copy
import json
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[3] / 'scripts/lab'))
from paired_snapshot_fixture import check_capture

stopped, journal, seals = json.load(sys.stdin)
cmd = journal['command']
node, project = cmd['source_node_id'], cmd['project_id']
first = dict(id=cmd['source_machine_id'], node_id=node, project_id=project, template_id='template',
             assignment_id=cmd['source_assignment_id'], assignment_epoch=cmd['source_assignment_epoch'],
             generation=cmd['source_generation'], node_generation_sha256=cmd['source_node_generation_sha256'],
             operation_id=cmd['disk_owner_operation_id'], current_operation_id=cmd['source_start_operation_id'])
snapshot = dict(id=cmd['snapshot_id'], create_operation_id=cmd['operation_id'], node_id=node,
                source_machine_id=first['id'], project_id=project, template_id='template',
                state='capturing', command=cmd)
ready = dict(snapshot, state='ready', manifest_sha256=seals['manifest_sha256'], manifest=journal['manifest'])
args = dict(first=first, stopped=stopped, admission=dict(snapshot=copy.deepcopy(snapshot), replayed=False),
            ready=copy.deepcopy(ready), replay=dict(snapshot=copy.deepcopy(ready), replayed=True),
            node=node, project=project, journal=journal, seals=seals)
check_capture(**args)
changes = {
    'first.assignment_id': '3'*32,
    'first.assignment_epoch': True,
    'first.node_generation_sha256': '4'*64,
    'first.operation_id': '5'*32,
    'stopped.shutdown.stop_operation_id': '6'*32,
    'stopped.shutdown.data_filesystem.uuid': '7'*32,
    'admission.snapshot.create_operation_id': '8'*32,
    'replay.snapshot.manifest_sha256': '9'*64,
    'journal.manifest.created_at': '2026-01-01T00:00:00Z',
    'journal.root.bytes': 1,
    'seals.manifest_sha256': '0'*64,
    'seals.data.sha256': '1'*64,
}
for field, value in changes.items():
    altered = copy.deepcopy(args)
    row = altered
    *path, key = field.split('.')
    for part in path:
        row = row[part]
    row[key] = value
    try:
        check_capture(**altered)
    except RuntimeError:
        continue
    raise AssertionError('accepted changed ' + field)
print(f'capture matched, {len(changes)} changes refused')
