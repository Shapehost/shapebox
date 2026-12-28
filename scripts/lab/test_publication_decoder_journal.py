"""Private temporary records only. No installed state."""
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from publication_decoder_journal import journal_reader


class JournalTests(unittest.TestCase):
    def setUp(self):
        self.state = Path(self.enterContext(tempfile.TemporaryDirectory())).resolve()
        self.directory = self.state / 'publication-restores'
        self.directory.mkdir(mode=0o700)
        self.operation = 'a' * 32
        self.record = self.directory / (self.operation + '.json')

    def reader(self):
        return self.enterContext(journal_reader(str(self.state), os.getuid(), self.operation))

    def save(self, data=b'{"version":1}'):
        self.record.write_bytes(data)
        self.record.chmod(0o600)

    def test_created_after_ready(self):
        read = self.reader()
        self.save()
        self.assertEqual(read(), {'version': 1})
        with self.assertRaises(ValueError):
            read()

    def test_missing_and_closed(self):
        read = self.reader()
        with self.assertRaises(FileNotFoundError):
            read()
        self.save()
        with self.assertRaises(ValueError):
            read()
        with journal_reader(str(self.state), os.getuid(), self.operation) as closed:
            pass
        with self.assertRaises(ValueError):
            closed()

    def test_review_inputs(self):
        for path, uid, op in [(str(self.state), os.getuid()+1, self.operation),
                              (str(self.state), os.getuid(), '../record'),
                              (str(self.state) + '/.', os.getuid(), self.operation)]:
            with self.assertRaises(ValueError):
                self.enterContext(journal_reader(path, uid, op))
        self.directory.chmod(0o755)
        with self.assertRaises(ValueError):
            self.reader()

    def test_wrong_record(self):
        for raw in (b'', b'{}' + b' ' * 65535, b'{"a":{"b":1,"b":1}}', b'{}{}'):
            self.save(raw)
            with self.assertRaises(ValueError):
                self.reader()()
        self.save()
        self.record.chmod(0o644)
        with self.assertRaises(ValueError):
            self.reader()()
        self.record.chmod(0o600)
        other = self.directory / 'other'
        os.link(self.record, other)
        with self.assertRaises(ValueError):
            self.reader()()
        self.record.unlink()
        self.record.symlink_to(other)
        with self.assertRaises(OSError):
            self.reader()()

    def test_directory_replaced(self):
        self.save()
        read = self.reader()
        self.directory.rename(self.state / 'prior')
        self.directory.mkdir(mode=0o700)
        self.save()
        with self.assertRaisesRegex(ValueError, 'directory changed'):
            read()

    def test_replaced_during_read(self):
        self.save()
        read = self.reader()

        def replace(*args, **kwargs):
            self.record.rename(self.directory / 'prior')
            self.save()
            return {'version': 1}

        with patch('publication_decoder_journal.json.loads', replace):
            with self.assertRaisesRegex(ValueError, 'record changed'):
                read()


if __name__ == '__main__':
    unittest.main()
