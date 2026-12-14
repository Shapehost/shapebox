"""Offline writer-prefix tests using only synthetic in-memory data."""
import hashlib
import io
from pathlib import Path
import sys
import unittest
from unittest.mock import Mock

sys.path.insert(0, str(Path(__file__).resolve().parent))
from checkpoint_clone_prefix import verify_prefix
from checkpoint_io_reliability_fixture import MAX_RECORDS, RECORD_BYTES, record, expected_digest


class ClonePrefixTests(unittest.TestCase):
    def test_exact_prefix_and_unacknowledged_tail(self):
        prefix = record(1) + record(2)
        digest = expected_digest(2)
        for tail in (b'', record(3), record(3)[:23], b'unacknowledged'):
            with self.subTest(tail_bytes=len(tail)):
                stream = io.BytesIO(prefix + tail)
                self.assertEqual(verify_prefix(stream, 2, digest),
                                 dict(ack=2, acknowledged_bytes=8230, sha256=digest))
                self.assertEqual(stream.read(), tail)

    def test_bounded_short_reads_without_seeking_or_reading_to_eof(self):
        payload = io.BytesIO(record(1))

        def read(n):
            self.assertEqual(n, RECORD_BYTES - payload.tell())
            self.assertGreater(n, 0)
            return payload.read(min(n, 79))

        reader = Mock(spec=['read'])
        reader.read.side_effect = read
        self.assertEqual(verify_prefix(reader, 1, expected_digest(1))['acknowledged_bytes'], RECORD_BYTES)
        self.assertGreater(reader.read.call_count, 1)

    def test_invalid_claims_are_refused_before_any_read(self):
        stream = Mock(spec=['read'])
        valid = expected_digest(1)
        for ack in (True, False, 0, -1, 1.0, '1', None, MAX_RECORDS, MAX_RECORDS + 1, 1 << 64):
            with self.subTest(ack=ack), self.assertRaises(ValueError):
                verify_prefix(stream, ack, valid)
        for digest in (None, valid.encode(), valid.upper(), valid + '\n', valid[:-1], 'z' * 64):
            with self.subTest(digest=digest), self.assertRaises(ValueError):
                verify_prefix(stream, 1, digest)
        stream.read.assert_not_called()

    def test_record_mismatch_even_when_supplied_digest_matches_damaged_bytes(self):
        first, second = record(1), record(2)
        for prefix in (second + first, first * 2, first + record(3), first + second[:-1] + b'!',
                       first[:8] + b'!' + first[9:] + second):
            with self.assertRaisesRegex(ValueError, 'sequence'):
                verify_prefix(io.BytesIO(prefix), 2, hashlib.sha256(prefix).hexdigest())

    def test_stale_digest_and_truncation(self):
        prefix = record(1) + record(2)
        with self.assertRaisesRegex(ValueError, 'digest'):
            verify_prefix(io.BytesIO(prefix), 2, expected_digest(1))
        for size in (0, 1, RECORD_BYTES, len(prefix) - 1):
            with self.subTest(size=size), self.assertRaises(ValueError):
                verify_prefix(io.BytesIO(prefix[:size]), 2, expected_digest(2))

    def test_invalid_readers_and_read_failure(self):
        for stream in (None, io.StringIO('text'), Mock(read=Mock(return_value=None)),
                       Mock(read=Mock(return_value=b'x' * (RECORD_BYTES + 1)))):
            with self.assertRaises(ValueError):
                verify_prefix(stream, 1, expected_digest(1))
        stream = Mock(spec=['read'])
        stream.read.side_effect = [record(1), OSError('read failed')]
        with self.assertRaises(OSError):
            verify_prefix(stream, 2, expected_digest(2))


if __name__ == '__main__':
    unittest.main()
