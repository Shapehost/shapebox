import copy
import unittest

from publication_fixture import _publication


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
            'backend': {'scope': 'local', 'config_sha256': '1' * 64},
            'remote_mib': 3072, 'staging_mib': 40,
        }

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
