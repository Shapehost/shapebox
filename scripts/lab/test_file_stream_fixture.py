import unittest
from file_stream_fixture import records


class TransferEvidenceTests(unittest.TestCase):
    def test_ndjson_keeps_admission_and_terminal_metadata(self):
        values = records(b'{"id":"same","phase":"allocated"}\n\n{"id":"same","phase":"committed","receipt":{"state":"committed"}}\n')
        self.assertEqual(len(values), 2)
        self.assertEqual(values[0]['id'], values[-1]['id'])
        self.assertEqual(values[-1]['receipt']['state'], 'committed')

    def test_nested_payload_is_not_safe_evidence(self):
        for value in [b'{"data":"secret"}', b'{"receipt":{"data":"secret"}}',
                      b'{"events":[{"data":"secret"}]}']:
            with self.subTest(value=value), self.assertRaisesRegex(RuntimeError, 'payload field'):
                records(value)

    def test_unbounded_or_malformed_output_is_not_completion(self):
        with self.assertRaisesRegex(RuntimeError, 'exceeds bound'):
            records(b' ' * 65537)
        with self.assertRaises(ValueError):
            records(b'{"phase":"committed"}\nnot-json')


if __name__ == '__main__':
    unittest.main()
