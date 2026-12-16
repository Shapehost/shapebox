import copy
import hashlib
import json
import unittest

from publication_decoder_evidence import compare_decoder


def encode(value, **options):
    return json.dumps(value, separators=(',', ':'), **options).encode()


def digest(raw):
    return hashlib.sha256(raw).hexdigest()


def fixture():
    # Synthetic projections exercise the comparison, not Go command or codec validation.
    sid, oid, mid, pid = (x * 32 for x in 'abcd')
    root = dict(bytes=1024, sha256='1' * 64)
    data = dict(bytes=1024, sha256='2' * 64)
    manifest = encode(dict(
        version=2, format='raw-zero-gzip-v2', chunk_bytes=8 << 20, project_id='project',
        snapshot_id=sid, source_manifest_sha256='3' * 64,
        root=dict(root, extents=[dict(role='root', offset=0, length=1024, encoding='gzip',
                                      sha256=root['sha256'], stored_sha256='4' * 64, stored_bytes=64)]),
        data=dict(data, extents=[dict(role='data', offset=0, length=1024, encoding='raw',
                                      sha256=data['sha256'], stored_sha256=data['sha256'], stored_bytes=1024)])))
    source = dict(publication_id=pid, publication_manifest_sha256=digest(manifest),
                  publication_format=dict(version=2, format='raw-zero-gzip-v2',
                                          encoder_profile='gzip-best-speed-go1.27.3-profile1'),
                  backend_id='store', backend_scope='local', backend_config_sha256='5' * 64,
                  snapshot=dict(version=1, root=root, data=data))
    identity = dict(version=1, machine_id=mid, operation_id=oid, snapshot_id=sid, nonce='6' * 64)
    command = dict(version=4, action='machine.restore.publication', publication_restore=source,
                   operation_id=oid, machine_id=mid, restore_project_id='project', snapshot_id=sid,
                   snapshot_manifest_sha256='3' * 64, restore_identity=identity, template={},
                   node_id='node-b', node_generation_sha256='7' * 64)
    ch = digest(encode(command, sort_keys=True))
    spec = dict(source=source, restore=dict(snapshot_id=sid, manifest_sha256='3' * 64,
                project_id='project', operation_id=oid, command_sha256=ch, identity=identity,
                network_mode='isolated_no_nic'))
    prepared = dict(version=1, spec=spec, command_sha256=ch, state='prepared')
    journal = dict(version=1, spec=spec, prepared=prepared)
    export = dict(publication_id=pid, operation_id='e' * 32, command_sha256='8' * 64)
    release = dict(export, state='released', completed_at='2026-12-16T10:00:00Z',
                   released_at='2026-12-16T10:00:01Z', decision=dict(export, version=1, outcome='verified',
                                                           manifest_sha256=digest(manifest)))
    policy = encode(dict(version=1, node=dict(memory_max_bytes=256 << 20, swap_max_bytes=0, transfer_slots=1),
                         host=dict(system_reserve_bytes=2 << 30, helper_reserve_bytes=256 << 20,
                                   node_reserve_bytes=256 << 20, runtime_budget_bytes=2 << 30)))
    target = dict(node_id='node-b', node_generation_sha256='7' * 64, node_executable_sha256='9' * 64,
                  resource_policy_sha256=digest(policy))
    pins = dict(target, policy_json=policy, command_sha256=ch, publication_manifest_sha256=digest(manifest),
                export_command_sha256=export['command_sha256'], export_operation_id=export['operation_id'])

    def sample(boundary, tick, **extra):
        return dict(target, boundary=boundary, monotonic_ns=tick, operation_id=oid, command_sha256=ch,
                    pid=42, start_ticks=12, cgroup_device=9, cgroup_inode=246,
                    boot_id='11111111-1111-1111-1111-111111111111',
                    cgroup='/system.slice/shapebox-node.service',
                    **{'memory.current': 32 << 20, 'memory.peak': (32 + tick) << 20,
                       'memory.max': 256 << 20, 'memory.swap.max': 0,
                       'memory.events.local': dict(low=0, high=0, max=0, oom=0, oom_kill=0)}, **extra)

    samples = [sample('begin', 1, status=dict(prepared, state='receiving')),
               sample('write', 2, ack=dict(command_sha256=ch, role='root', index=0,
                                           bytes=1024, sha256=root['sha256'])),
               sample('seal', 3, status=prepared)]
    return dict(pins=pins, release=release, manifest=manifest, command=command,
                journal=copy.deepcopy(journal), samples=copy.deepcopy(samples))


class DecoderEvidenceTests(unittest.TestCase):
    def test_matched_window(self):
        self.assertEqual(compare_decoder(**fixture()), 35 << 20)

    def test_release_and_command_pins(self):
        for path, replacement in (
            ('manifest', b'{}'), ('release.state', 'verified'), ('release.released_at', None),
            ('release.decision.manifest_sha256', 'f' * 64), ('release.decision.outcome', 'canceled'),
            ('pins.export_operation_id', 'a' * 32), ('pins.policy_json', b'{}'),
            ('command.publication_restore.backend_scope', 'independent_unqualified'),
            ('command.publication_restore.publication_format.version', 1),
            ('journal.prepared.spec.restore.network_mode', 'restricted_ipv4_egress'),
            ('journal.spec.source.backend_id', 'other'), ('journal.abort', {}),
            ('journal.prepared.version', True), ('journal.prepared.command_sha256', '0' * 64)):
            case = fixture()
            parent, *keys = path.split('.')
            if not keys:
                case[parent] = replacement
            else:
                obj = case[parent]
                for key in keys[:-1]:
                    obj = obj[key]
                obj[keys[-1]] = replacement
            with self.subTest(path=path), self.assertRaises(ValueError):
                compare_decoder(**case)

    def test_full_helper_acknowledgement(self):
        for key, value in (('role', 'data'), ('index', 1), ('index', False), ('bytes', 512),
                           ('bytes', 1025), ('sha256', '4' * 64), ('command_sha256', 'f' * 64)):
            case = fixture()
            case['samples'][1]['ack'][key] = value
            with self.subTest(key=key, value=value), self.assertRaises(ValueError):
                compare_decoder(**case)

    def test_write_and_service_identity(self):
        for key, value in (
            ('boundary', 'seal'),
            ('pid', 43), ('start_ticks', 13), ('boot_id', 'other'), ('cgroup_inode', 247),
            ('operation_id', 'e' * 32), ('command_sha256', 'f' * 64), ('monotonic_ns', 3),
            ('node_generation_sha256', 'a' * 64), ('resource_policy_sha256', 'a' * 64),
            ('node_executable_sha256', 'b' * 64), ('memory.max', 'max'), ('memory.swap.max', False),
            ('memory.current', 36 << 20), ('memory.peak', 257 << 20), ('memory.events.local', {})):
            case = fixture()
            case['samples'][1][key] = value
            with self.subTest(key=key), self.assertRaises(ValueError):
                compare_decoder(**case)

    def test_incomplete_or_stale_interval(self):
        for reason in ('cached', 'absent', 'oom', 'stale', 'reset', 'unsealed'):
            case = fixture()
            begin, write, seal = case['samples']
            if reason == 'cached':
                begin['status']['state'] = 'prepared'
            elif reason == 'absent':
                case['samples'].pop(1)
            elif reason == 'oom':
                seal['memory.events.local']['oom_kill'] = 1
            elif reason == 'stale':
                begin['memory.peak'] = write['memory.peak'] = seal['memory.peak']
            elif reason == 'reset':
                seal['memory.peak'] = 32 << 20
            else:
                seal['status']['state'] = 'receiving'
            with self.subTest(reason=reason), self.assertRaises(ValueError):
                compare_decoder(**case)


if __name__ == '__main__':
    unittest.main()
