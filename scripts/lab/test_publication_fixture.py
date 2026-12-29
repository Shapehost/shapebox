import copy
import unittest

from publication_fixture import _publication, run


class PublicationWireEvidenceTests(unittest.TestCase):
    def setUp(self):
        self.ready = {
            'id': 'a' * 32, 'node_id': 'node-lab', 'project_id': 'project-lab',
            'manifest_sha256': 'b' * 64,
            'manifest': {'root': {'bytes': 2 << 30, 'sha256': 'c' * 64},
                         'data': {'bytes': 1 << 30, 'sha256': 'd' * 64}},
        }
        # This is the actual Go wire shape: outer publication has JSON tags;
        # embedded snapshotexport.SourceSpec and DiskSpec have no JSON tags.
        self.publication = {
            'id': 'e' * 32, 'operation_id': 'f' * 32,
            'project_id': 'project-lab', 'snapshot_id': 'a' * 32,
            'node_id': 'node-lab', 'source_manifest_sha256': 'b' * 64,
            'source': {'ProjectID': 'project-lab', 'SnapshotID': 'a' * 32,
                       'SourceManifestSHA256': 'b' * 64,
                       'Root': {'Bytes': 2 << 30, 'SHA256': 'c' * 64},
                       'Data': {'Bytes': 1 << 30, 'SHA256': 'd' * 64}},
            'backend': {'id': 'lab', 'scope': 'local', 'config_sha256': '1' * 64},
            'remote_mib': 3072, 'staging_mib': 40,
        }

    def exercise(self, stage=None, change=None):
        calls = []
        services = []
        queries = []
        progress = {}

        def request(path, body=None):
            if path.startswith('/v1/publication-quotas/'):
                return 204, {}
            if path.endswith('/delete'):
                return 409, {}
            step = ('admit', 'pending', 'get', 'released')[len(calls)]
            calls.append(step)
            value = dict(self.publication, state='pending')
            if step in ('get', 'released'):
                value.update(state='released', dispatch_started_at='2026-12-27T00:00:00Z')
            if stage == step:
                value.update(change)
            if step == 'get':
                return 200, value
            return 202, dict(publication=value, replayed=step != 'admit')

        def command(_, action, service, **kwargs):
            services.append(action)
            return 0

        try:
            run(ready=dict(self.ready, state='ready'), request=request, wait=lambda fn, *a, **kw: fn(),
                sql=queries.append, command=command, project='project-lab', progress=progress)
            self.assertEqual(len(queries), 2)
            for query in queries:
                self.assertIn("p.operation_id='" + 'f'*32 + "'", query)
        finally:
            self.assertEqual(services, ['is-active', 'stop', 'start'])
            self.assertEqual(progress.get('exact_identity_recovered', False), stage is None)

    def test_publication_replays(self):
        self.exercise()
        for stage in ('pending', 'get', 'released'):
            for change in (dict(operation_id='9'*32), dict(backend=dict(self.publication['backend'], id='other')),
                           dict(backend=dict(self.publication['backend'], config_sha256='0'*64)),
                           dict(publication_format={'version': 2}), dict(staging_mib=40.0),
                           dict(source={}), dict(id='0'*32)):
                with self.subTest(stage=stage, change=change), self.assertRaises(RuntimeError):
                    self.exercise(stage, change)
        for stage in ('pending', 'released'):
            with self.subTest(stage=stage), self.assertRaises(RuntimeError):
                self.exercise(stage, dict(dispatch_started_at='changed'))

    def test_accepts_established_go_response(self):
        self.assertIs(_publication(self.publication, self.ready, 'project-lab'), self.publication)

    def test_rejects_changed_pair(self):
        for role in ('Root', 'Data'):
            for field, value in (('Bytes', 4096), ('SHA256', '2' * 64)):
                with self.subTest(role=role, field=field):
                    changed = copy.deepcopy(self.publication)
                    changed['source'][role][field] = value
                    with self.assertRaises(RuntimeError):
                        _publication(changed, self.ready, 'project-lab')

    def test_rejects_changed_nested_source_identity(self):
        for field, value in (('ProjectID', 'other'), ('SnapshotID', '2' * 32),
                             ('SourceManifestSHA256', '2' * 64)):
            with self.subTest(field=field):
                changed = copy.deepcopy(self.publication)
                changed['source'][field] = value
                with self.assertRaises(RuntimeError):
                    _publication(changed, self.ready, 'project-lab')

    def test_rejects_invented_lowercase_wire_shape(self):
        changed = copy.deepcopy(self.publication)
        changed['source'] = {'root': self.ready['manifest']['root'],
                             'data': self.ready['manifest']['data']}
        with self.assertRaises(RuntimeError):
            _publication(changed, self.ready, 'project-lab')


if __name__ == '__main__':
    unittest.main()
