"""Failure-only, allowlisted observations of the fixture's own PostgreSQL schema.

No receipt/command JSON, operation payload, connection details or exception text
cross this boundary. Sections use separate read-only transactions: this is a
bounded diagnostic observation, not an atomic cleanup or reservation receipt.
"""
import json
import re
import time

ROW_LIMIT = 32
SECTION_BYTES = 32768
SUMMARY_BYTES = 262144
TIME_BUDGET = 20

# Expressions are source constants, never caller-provided SQL.
SECTIONS = {
    'machines': ('machines', 'generation DESC,id', {
        'id': 'id', 'current_operation_id': 'current_operation_id',
        'current_operation_status': '(SELECT status FROM {schema}.operations o WHERE o.id=machines.current_operation_id)',
        'create_operation_id': 'operation_id', 'node_id': 'node_id',
        'assignment_id': 'assignment_id', 'generation': 'generation',
        'desired_revision': 'desired_revision', 'desired_state': 'desired_state',
        'observed_state': 'observed_state', 'node_generation_sha256': 'node_generation_sha256'}),
    'stops': ('machine_stops', 'requested_at DESC,operation_id', {
        'machine_id': 'machine_id', 'operation_id': 'operation_id',
        'create_operation_id': 'create_operation_id', 'command_sha256': 'command_sha256',
        'completed': 'completed_at IS NOT NULL', 'receipt_sha256': "encode(receipt_sha256,'hex')"}),
    'deletions': ('machine_deletions', 'requested_at DESC,operation_id', {
        'machine_id': 'machine_id', 'operation_id': 'operation_id',
        'create_operation_id': 'create_operation_id', 'command_sha256': 'command_sha256',
        'completed': 'completed_at IS NOT NULL', 'receipt_sha256': "encode(receipt_sha256,'hex')"}),
    'checkpoints': ('machine_checkpoints', 'created_at DESC,id', {
        'id': 'id', 'machine_id': 'machine_id', 'state': 'state',
        'source_operation_id': 'source_operation_id', 'suspend_operation_id': 'suspend_operation_id',
        'resume_operation_id': 'resume_operation_id', 'cleanup_operation_id': 'cleanup_operation_id',
        'abort_operation_id': 'abort_operation_id', 'collect_operation_id': 'collect_operation_id',
        'suspend_received': 'suspend_receipt IS NOT NULL', 'resume_received': 'resume_receipt IS NOT NULL',
        'cleanup_received': 'cleanup_receipt IS NOT NULL', 'abort_received': 'abort_receipt IS NOT NULL',
        'collect_received': 'collect_receipt IS NOT NULL'}),
    'machine_holds': ('machine_reservations', 'machine_id', {
        'machine_id': 'machine_id', 'compute_held': 'compute_released_at IS NULL',
        'disk_held': 'disk_released_at IS NULL AND released_at IS NULL',
        'reservation_held': 'released_at IS NULL', 'vcpus': 'vcpus', 'memory_mib': 'memory_mib', 'disk_mib': 'disk_mib'}),
    'checkpoint_holds': ('machine_checkpoint_reservations', 'checkpoint_id', {
        'checkpoint_id': 'checkpoint_id', 'disk_mib': 'disk_mib', 'disk_held': 'released_at IS NULL'}),
    'cold_source_holds': ('machine_checkpoint_cold_recoveries', 'created_at DESC,operation_id', {
        'operation_id': 'operation_id', 'checkpoint_id': 'checkpoint_id', 'machine_id': 'machine_id',
        'source_disk_mib': 'source_disk_mib', 'source_disk_held': 'source_disk_released_at IS NULL',
        'received': 'receipt IS NOT NULL', 'disposal_operation_id': 'disposal_operation_id',
        'disposal_received': 'disposal_receipt IS NOT NULL'}),
}

for _name in ('stops', 'deletions'):
    _table, _, _fields = SECTIONS[_name]
    _fields['operation_status'] = '(SELECT status FROM {schema}.operations o WHERE o.id=' + _table + '.operation_id)'
for _phase in ('suspend', 'resume', 'cleanup', 'abort', 'collect'):
    SECTIONS['checkpoints'][2][_phase + '_status'] = '(SELECT status FROM {schema}.operations o WHERE o.id=machine_checkpoints.' + _phase + '_operation_id)'


def capture(sql, schema):
    """Never propagate capture errors or include database/exception text."""
    report = {'version': 1, 'complete': False, 'atomic': False, 'sections': {}, 'errors': []}
    if not re.fullmatch(r'node_smoke_[0-9a-f]{12}', schema):
        report['errors'].append({'section': 'schema', 'reason': 'invalid_owned_schema'})
        return report
    deadline = time.monotonic() + TIME_BUDGET
    for name, (table, order, fields) in SECTIONS.items():
        if time.monotonic() >= deadline:
            report['errors'].append({'section': name, 'reason': 'capture_deadline'})
            break
        columns = ','.join(f'{expr.format(schema=schema)} AS {key}' for key, expr in fields.items())
        # Counts describe the full owned table, while details are explicitly capped.
        holds = ','.join(f"'{key}',count(*) FILTER (WHERE {expr})" for key, expr in fields.items() if key.endswith('_held'))
        counts = "json_build_object('total',count(*)" + (',' + holds if holds else '') + ')'
        statement = (
            "BEGIN TRANSACTION READ ONLY; SET LOCAL statement_timeout='1500ms'; "
            "SET LOCAL lock_timeout='250ms'; SET LOCAL idle_in_transaction_session_timeout='2000ms'; "
            f"SELECT json_build_object('counts',(SELECT {counts} FROM {schema}.{table}),"
            f"'rows',COALESCE((SELECT json_agg(r) FROM (SELECT {columns} FROM {schema}.{table} "
            f"ORDER BY {order} LIMIT {ROW_LIMIT}) r),'[]'::json)); COMMIT;")
        try:
            raw = sql(statement)
            if len(raw.encode('utf-8')) > SECTION_BYTES:
                raise ValueError('bounded')
            section = json.loads(raw)
            if set(section) != {'counts', 'rows'} or not isinstance(section['rows'], list) or len(section['rows']) > ROW_LIMIT:
                raise ValueError('shape')
            expected_counts = {'total'} | {key for key in fields if key.endswith('_held')}
            if set(section['counts']) != expected_counts or any(type(v) is not int or v < 0 for v in section['counts'].values()):
                raise ValueError('counts')
            for row in section['rows']:
                if set(row) != set(fields):
                    raise ValueError('columns')
                for value in row.values():
                    if value is not None and type(value) not in (bool, int) and not (isinstance(value, str) and re.fullmatch(r'[A-Za-z0-9_-]{1,128}', value)):
                        raise ValueError('scalar')
            section['truncated'] = section['counts']['total'] > len(section['rows'])
            if len(json.dumps(report).encode()) + len(json.dumps(section).encode()) > SUMMARY_BYTES - 4096:
                raise ValueError('budget')
            report['sections'][name] = section
        except BaseException:
            report['errors'].append({'section': name, 'reason': 'capture_failed'})
    report['complete'] = len(report['sections']) == len(SECTIONS) and not report['errors']
    return report


def capture_failure(result, sql, schema, created):
    """Called before any fixture cleanup; never changes pass/cleanup/error keys."""
    if created and not result.get('passed'):
        try:
            result['final_cp_failure_summary'] = capture(sql, schema)
        except BaseException:
            result['final_cp_failure_summary'] = {'complete': False, 'errors': [{'reason': 'capture_failed'}]}
