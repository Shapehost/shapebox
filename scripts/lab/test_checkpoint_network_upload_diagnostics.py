import json
from pathlib import Path
import subprocess
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from checkpoint_network_fixture import NetworkCheckpointCycles, upload_diagnostic
from checkpoint_network_gate_artifacts import archive_gate_outcome
from service_split_smoke import file_transfer_node_flags


class NetworkUploadDiagnosticsTests(unittest.TestCase):
    def test_network_mode_enables_both_upload_dependencies_without_other_mode_changes(self):
        self.assertEqual(file_transfer_node_flags(SimpleNamespace(checkpoint_network=True)),
                         dict(file_stream_relay=True, file_reconciliation=True))
        self.assertEqual(file_transfer_node_flags(SimpleNamespace(file_stream=True)), dict(file_stream_relay=True))
        self.assertEqual(file_transfer_node_flags(SimpleNamespace()), {})

    def test_only_bounded_ids_phases_and_exact_source_categories_survive(self):
        private = 'DO-NOT-RETAIN-CREDENTIAL-OR-PAYLOAD'
        raw = json.dumps(dict(id='a'*32, phase='pending_discovery', credential=private,
                              command=dict(payload=private), receipt=dict(state='committed', contents=private))).encode()
        record = upload_diagnostic('file-upload', 1, raw, b'API request rejected: file_stream_unavailable\n')
        self.assertEqual(record['error_category'], 'file_stream_unavailable')
        self.assertEqual(record['records'], [dict(id='a'*32, phase='pending_discovery', receipt_state='committed')])
        self.assertNotIn(private, json.dumps(record))
        unknown = upload_diagnostic('file-upload', 1, raw, private.encode())
        self.assertEqual(unknown['error_category'], 'unclassified_cli_failure')
        self.assertNotIn(private, json.dumps(unknown))
        for value, expected in ((b'x'*262145,'oversized'), (b'{}\n'*5,'too_many_records'), (b'{','invalid_json')):
            bounded = upload_diagnostic('file-upload', 1, value, private.encode())
            self.assertEqual(bounded['response_format'], expected)
            self.assertEqual(bounded['records'], [])

    def fixture(self):
        value = object.__new__(NetworkCheckpointCycles)
        value.vmctl, value.common, value.project, value.machine = '/fixture/vmctl', [], 'a'*32, 'b'*32
        value.progress = {}
        return value

    def test_failure_metadata_is_persisted_before_original_failure_check(self):
        value = self.fixture()
        done = subprocess.CompletedProcess([],1,b'{"id":"'+b'a'*32+b'","phase":"pending_discovery"}\n',
                                           b'API request rejected: file_stream_unavailable\n')
        with patch('checkpoint_network_fixture.subprocess.run',return_value=done):
            with self.assertRaisesRegex(RuntimeError,'Network fixture authenticated upload failed'):
                value.upload('file-upload',Path('/private/binary'),'fixture')
        self.assertEqual(value.progress['uploads'][0]['exit_code'],1)
        self.assertEqual(value.progress['uploads'][0]['records'][0]['phase'],'pending_discovery')
        self.assertEqual(value.progress['uploads'][0]['error_category'],'file_stream_unavailable')

    def test_timeout_and_invalid_success_metadata_are_sanitized(self):
        for failure in (subprocess.TimeoutExpired(['private-argument'],245,output=b'private-output',stderr=b'private-stderr'),
                        subprocess.CompletedProcess([],0,b'private-output',b'private-stderr')):
            value = self.fixture()
            kwargs = dict(side_effect=failure) if isinstance(failure,Exception) else dict(return_value=failure)
            with patch('checkpoint_network_fixture.subprocess.run',**kwargs):
                with self.assertRaises(RuntimeError): value.upload('file-upload',Path('/private/input'),'fixture')
            self.assertNotIn('private-',json.dumps(value.progress))
            self.assertEqual(len(value.progress['uploads']),1)


class GateArchiveLifecycleTests(unittest.TestCase):
    def test_missing_marker_is_not_reached_only_before_attempt_on_failed_run(self):
        with tempfile.TemporaryDirectory() as root:
            work, report = Path(root)/'work', Path(root)/'report'
            work.mkdir(); report.mkdir()
            self.assertEqual(archive_gate_outcome(work,report,gate_attempted=False,passed=False),
                             dict(state='not_reached',reason='gate_resume_not_attempted'))
            for attempted, passed in ((True,False),(False,True),(True,True)):
                with self.assertRaises(FileNotFoundError):
                    archive_gate_outcome(work,report,gate_attempted=attempted,passed=passed)

    def test_existing_unsafe_marker_is_never_downgraded_to_not_reached(self):
        with tempfile.TemporaryDirectory() as root:
            work, report = Path(root)/'work', Path(root)/'report'
            (work/'checkpoint-gate-observer').mkdir(parents=True); report.mkdir()
            marker = work/'checkpoint-gate-observer'/'released.json'
            marker.symlink_to('/missing')
            with self.assertRaises(OSError): archive_gate_outcome(work,report,gate_attempted=False,passed=False)
            marker.unlink(); marker.write_bytes(b'not-json'); marker.chmod(0o600)
            with self.assertRaises(ValueError): archive_gate_outcome(work,report,gate_attempted=False,passed=False)


if __name__ == '__main__': unittest.main()
