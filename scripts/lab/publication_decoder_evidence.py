"""Offline comparison of an observed v2 import against independent review pins.

The caller supplies a Go-validated machines.PublicationCompletion, canonical ManifestV2 bytes, v4
command, terminal publication-restores journal and the target policy as Go json.Marshal bytes.
Samples are normalized observer inputs, not existing daemon telemetry. Capture
receiving at Begin, a full helper acknowledgement for a gzip extent, and prepared
at Seal on one monotonic clock. Never supply grants or service credentials.
This cannot authenticate observations, isolate decoder RSS, or enable admission.
"""
import hashlib
import json
import re


SELECTOR = dict(version=2, format='raw-zero-gzip-v2',
                encoder_profile='gzip-best-speed-go1.27.3-profile1')


def require(ok, label):
    if not ok:
        raise ValueError(label)


def unique(items):
    result = dict(items)
    require(len(items) == len(result), 'duplicate manifest field')
    return result


def canonical(value):
    # machines.Command.canonicalSHA256 marshals a map with Go HTML escaping.
    raw = json.dumps(value, sort_keys=True, ensure_ascii=False, allow_nan=False,
                     separators=(',', ':'))
    for ch in '<>&\u2028\u2029':
        raw = raw.replace(ch, '\\u%04x' % ord(ch))
    return raw.encode()


def number(value, minimum=0):
    require(type(value) is int and value >= minimum, 'invalid counter')
    return value


def compare_decoder(*, pins, release, manifest, command, journal, samples):
    """Return only the observed service peak. Inputs must pass product validation first."""
    try:
        return _compare(pins, release, manifest, command, journal, samples)
    except (KeyError, TypeError, AttributeError, IndexError, RecursionError) as exc:
        raise ValueError('incomplete decoder evidence') from exc


def reviewed_import(pins, release, manifest, command):
    for key in ('command_sha256', 'export_command_sha256', 'node_generation_sha256',
                'node_executable_sha256', 'resource_policy_sha256', 'publication_manifest_sha256'):
        require(re.fullmatch('[a-f0-9]{64}', pins[key]), 'invalid digest pin')
    digest = pins['command_sha256']
    require(command['version'] == 4 and command['action'] == 'machine.restore.publication'
            and hashlib.sha256(canonical(command)).hexdigest() == digest, 'restore command')
    require(command['node_id'] == pins['node_id'] and
            command['node_generation_sha256'] == pins['node_generation_sha256'], 'target')
    source = command['publication_restore']
    pin = pins['publication_manifest_sha256']
    require(canonical(source['publication_format']) == canonical(SELECTOR)
            and source['publication_manifest_sha256'] == pin, 'publication selector or pin')
    export = dict(publication_id=source['publication_id'], operation_id=pins['export_operation_id'],
                  command_sha256=pins['export_command_sha256'])
    require(release['state'] == 'released' and release['completed_at'] and release['released_at']
            and all(release[k] == v for k, v in export.items())
            and canonical(release['decision']) == canonical(dict(
                **export, version=1, outcome='verified', manifest_sha256=pin)), 'release')
    require(isinstance(manifest, bytes) and len(manifest) <= 32 << 20 and
            hashlib.sha256(manifest).hexdigest() == pin, 'manifest bytes')
    m = json.loads(manifest.decode('utf-8'), object_pairs_hook=unique)
    require(m['version'] == 2 and m['format'] == SELECTOR['format'] and
            m['project_id'] == command['restore_project_id'] and
            m['snapshot_id'] == command['snapshot_id'] and
            m['source_manifest_sha256'] == command['snapshot_manifest_sha256'], 'manifest source')
    encodings = set()
    for role in ('root', 'data'):
        disk = m[role]
        require(source['snapshot'][role] == dict(bytes=disk['bytes'], sha256=disk['sha256']),
                'disk pair')
        encodings.update(e['encoding'] for e in disk['extents'])
    require({'raw', 'gzip'} <= encodings <= {'zero', 'raw', 'gzip'}, 'mixed manifest')

    restore = dict(snapshot_id=m['snapshot_id'], manifest_sha256=m['source_manifest_sha256'],
                   project_id=m['project_id'], operation_id=command['operation_id'],
                   command_sha256=digest, identity=command['restore_identity'],
                   network_mode=command['template'].get('network_mode') or 'isolated_no_nic')
    if 'runtime_profile' in command['template']:
        restore['runtime_profile'] = command['template']['runtime_profile']
    spec = dict(restore=restore, source=source)
    prepared = dict(version=1, spec=spec, command_sha256=digest, state='prepared')
    return m, prepared


def check_write(m, digest, ack):
    role, index = ack['role'], number(ack['index'])
    chunk = number(m['chunk_bytes'], 1)
    require(chunk == 8 << 20 and role in ('root', 'data'), 'write target')
    disk = m[role]
    extent = disk['extents'][index]
    offset = index * chunk
    size = min(chunk, disk['bytes'] - offset)
    require(size > 0 and extent['encoding'] == 'gzip' and extent['role'] == role
            and extent['offset'] == offset and extent['length'] == size
            and canonical(ack) == canonical(dict(command_sha256=digest, role=role,
                                                index=index, bytes=size, sha256=extent['sha256'])),
            'gzip write acknowledgement')


def _compare(pins, release, manifest, command, journal, samples):
    m, prepared = reviewed_import(pins, release, manifest, command)
    spec, digest = prepared['spec'], prepared['command_sha256']
    require(canonical(journal) == canonical(dict(version=1, spec=spec, prepared=prepared)),
            'terminal journal')
    begin, write, seal = samples
    require(canonical(begin['status']) == canonical(dict(prepared, state='receiving'))
            and canonical(seal['status']) == canonical(prepared), 'helper receipts')
    ack = write['ack']
    check_write(m, digest, ack)

    policy_raw = pins['policy_json']
    require(isinstance(policy_raw, bytes) and
            hashlib.sha256(policy_raw).hexdigest() == pins['resource_policy_sha256'], 'policy pin')
    policy = json.loads(policy_raw.decode('utf-8'), object_pairs_hook=unique)['node']
    limit = number(policy['memory_max_bytes'], 1)
    require(number(policy['transfer_slots']) == 1 and number(policy['swap_max_bytes']) == 0,
            'node policy')
    require(re.fullmatch('[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}', begin['boot_id']),
            'boot identity')
    previous_time = previous_peak = 0
    for boundary, sample in zip(('begin', 'write', 'seal'), (begin, write, seal)):
        require(sample['boundary'] == boundary and sample['operation_id'] == command['operation_id']
                and sample['command_sha256'] == digest, 'import boundary')
        for field in ('node_id', 'node_generation_sha256', 'node_executable_sha256',
                      'resource_policy_sha256'):
            require(sample[field] == pins[field], 'installed target drift')
        for field in ('pid', 'start_ticks', 'cgroup_device', 'cgroup_inode'):
            require(number(sample[field], 1) == begin[field], 'process drift')
        require(sample['boot_id'] == begin['boot_id'] and
                sample['cgroup'] == '/system.slice/shapebox-node.service', 'service identity')
        now = number(sample['monotonic_ns'], 1)
        peak = number(sample['memory.peak'], 1)
        require(now > previous_time and previous_peak <= peak <= limit and
                number(sample['memory.current'], 1) <= peak and
                number(sample['memory.max']) == limit and number(sample['memory.swap.max']) == 0,
                'service memory interval')
        events = sample['memory.events.local']
        require({'low', 'high', 'max', 'oom', 'oom_kill'} <= events.keys() and
                all(number(v) == begin['memory.events.local'][k] for k, v in events.items())
                and events.keys() == begin['memory.events.local'].keys(), 'memory event drift')
        previous_time, previous_peak = now, peak
    require(previous_peak > begin['memory.peak'], 'peak predates observation')
    return previous_peak
