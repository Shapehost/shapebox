"""Private temporary trees only. No root privileges or installation required."""
import errno
import os
from pathlib import Path
import stat
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parent))
import release_n_retained_archive as archive  # noqa: E402
from test_release_n_retained_manifest import fixture, pin  # noqa: E402


class Crash(Exception):
    pass


class ArchiveTests(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.data = self.local(archive.manifest.DATA)
        self.journal = self.data / archive.JOURNAL
        self.journal.mkdir(parents=True, mode=0o700)
        self.data.chmod(0o700)
        self.obj = fixture()
        self.rows = self.obj['installation']
        self.identities = {}
        for path, row in self.rows.items():
            f = self.local(path)
            if path in archive.manifest.UNITS:
                f.parent.mkdir(parents=True, exist_ok=True)
                f.write_bytes(archive.manifest.canonical(path))
            else:
                f.mkdir(parents=True)
                if f.name != 'shapebox-node':
                    (f / 'sentinel').write_text('preserved')
            f.chmod(row['mode'])
            st = f.stat()
            row.update(device=st.st_dev, inode=st.st_ino)
            self.identities[path] = archive.identity(st)
        self.raw = archive.manifest.canonical(self.obj)
        self.pin = pin(self.obj)
        self.rootfd = os.open(self.root, archive.DIR)
        self.journalfd = os.open(self.journal, archive.DIR)
        self.addCleanup(os.close, self.rootfd)
        self.addCleanup(os.close, self.journalfd)
        # Project the two synthetic owners onto the unprivileged test user.
        self.enterContext(patch.object(archive.os, 'geteuid', return_value=0))
        self.enterContext(patch.object(archive, 'owner', side_effect=lambda st, uid=0: st.st_uid == os.getuid()))
        self.old = self.local(next(iter(self.obj['preserve_anchors'])))
        self.old.mkdir()
        (self.old/'sentinel').write_text('old')
        self.workspace = self.data / 'runs' / archive.manifest.RUN / 'runtime'
        self.workspace.mkdir(parents=True)
        self.protected = [p for d in (self.old, self.workspace) for p in (d, *d.iterdir())]
        self.before = [p.stat() for p in self.protected]

    def tearDown(self):
        for before, path in zip(self.before, self.protected):
            self.assertEqual((before.st_ino, before.st_ctime_ns), (path.stat().st_ino, path.stat().st_ctime_ns))

    def local(self, path):
        return self.root / path.lstrip('/')

    def target(self, path):
        return self.local(archive.destination(path)) / archive.ANCHOR / Path(path).name

    def verify(self, parent, name, path, row):
        self.assertIn(path, self.rows)
        self.assertEqual(name, Path(path).name)
        self.assertEqual(row, self.rows[path])
        self.assertEqual(archive.identity(os.stat(name, dir_fd=parent, follow_symlinks=False)), self.identities[path])
        return True

    def move(self, verify=None):
        return archive.archive(self.rootfd, self.journalfd, self.raw, self.pin, verify_source=verify or self.verify)

    def verify_all(self):
        for path, pair in self.identities.items():
            self.assertFalse(self.local(path).exists())
            self.assertEqual(archive.identity(self.target(path).lstat()), pair)
        for root in archive.ROOTS:
            target = self.local(root)/archive.ANCHOR
            self.assertEqual(stat.S_IMODE(target.stat().st_mode), 0o700)
            self.assertTrue((target/'.owner.json').is_file())
        self.assertEqual(len(list(self.journal.iterdir())), 26)

    def test_interrupted_intent_must_sync_again_before_move(self):
        real_sync = os.fsync
        intent = self.journal / '04.intent'

        def fail_intent(fd):
            if intent.exists() and os.path.samestat(intent.stat(), os.fstat(fd)):
                raise Crash
            real_sync(fd)

        # Both the original writer and the reader on replay must fail before
        # any source moves. A readable but unsynced record is insufficient.
        with patch.object(archive.os, 'fsync', fail_intent):
            for _ in range(2):
                with self.assertRaises(Crash):
                    self.move()
                self.assertTrue(all(self.local(p).exists() for p in self.rows))
        self.move()
        self.verify_all()

    def test_private_data_root_drift_before_first_step(self):
        def expose(parent, name, path, row):
            if path == archive.SOURCES[-1]:
                self.data.chmod(0o755)
            return True
        with self.assertRaises(ValueError):
            self.move(expose)
        self.assertEqual(list(self.journal.iterdir()), [])

    def test_foreign_anchor_identity_cannot_be_a_journal(self):
        old = next(iter(self.obj['preserve_anchors'].values()))
        old.update(device=self.journal.stat().st_dev, inode=self.journal.stat().st_ino)
        self.raw = archive.manifest.canonical(self.obj)
        self.pin = pin(self.obj)
        with self.assertRaises(ValueError):
            self.move()
        self.assertEqual(list(self.journal.iterdir()), [])

    def test_interrupted_anchor_after_marker_resumes(self):
        real_record = archive.record

        def interrupt(parent, name, value, *, create):
            real_record(parent, name, value, create=create)
            if create and name == '.owner.json':
                raise Crash

        for root in archive.ROOTS:
            with patch.object(archive, 'record', interrupt), self.assertRaises(Crash):
                self.move()
            self.assertTrue((self.local(root)/archive.ANCHOR/'.owner.json').exists())
        self.move()
        self.verify_all()

    def test_foreign_content_and_unknown_journal_record_refuse(self):
        self.move()
        foreign = self.target(archive.SOURCES[0]).parent / 'unexpected'
        foreign.write_text('must be preserved')
        with self.assertRaises(ValueError):
            self.move()
        self.assertEqual(foreign.read_text(), 'must be preserved')
        (self.journal / 'extra').write_text('must be preserved')
        with self.assertRaises(ValueError):
            self.move()

    def test_move_and_clean_replay(self):
        result = self.move()
        self.assertEqual(result['verified_moves'], 9)
        self.verify_all()
        with patch.object(archive, 'rename_exclusive', side_effect=AssertionError):
            self.assertEqual(self.move(), result)

    def test_resume_after_every_move_before_receipt(self):
        rename = archive.rename_exclusive
        for i, path in enumerate(archive.SOURCES, len(archive.ROOTS)):
            def interrupted(src, name, dst, dest):
                self.assertEqual(name, Path(path).name)
                self.assertTrue((self.journal / f'{i:02d}.intent').is_file())
                rename(src, name, dst, dest)
                raise Crash
            with patch.object(archive, 'rename_exclusive', interrupted), self.assertRaises(Crash):
                self.move()
            self.assertFalse((self.journal / f'{i:02d}.done').exists())
            self.assertEqual(archive.identity(self.target(path).stat()), self.identities[path])
        self.move()
        self.verify_all()

    def test_resume_before_move_and_no_replace_race(self):
        rename = archive.rename_exclusive
        with patch.object(archive, 'rename_exclusive', side_effect=Crash), self.assertRaises(Crash):
            self.move()

        def occupied(src, name, dst, dest):
            fd = os.open(dest, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600, dir_fd=dst)
            os.close(fd)
            rename(src, name, dst, dest)
        with patch.object(archive, 'rename_exclusive', occupied), self.assertRaises(OSError) as exc:
            self.move()
        self.assertEqual(exc.exception.errno, errno.EEXIST)
        self.assertEqual(self.target(archive.SOURCES[0]).stat().st_size, 0)
        self.assertTrue(all(self.local(path).exists() for path in self.rows))
        with self.assertRaises(ValueError):
            self.move()

    def test_existing_unowned_anchor_never_adopted(self):
        (self.data / archive.ANCHOR).mkdir(mode=0o700)
        with self.assertRaises(ValueError):
            self.move()
        self.assertEqual(list(self.journal.iterdir()), [])

    def test_refusal_precedes_any_move(self):
        for verify in (lambda *a: False, lambda *a: 1, lambda *a: a[2] != archive.SOURCES[-1]):
            with self.assertRaises(ValueError):
                self.move(verify)
        self.pin = '1' * 64
        with self.assertRaises(ValueError):
            self.move()
        self.assertEqual(list(self.journal.iterdir()), [])

    def test_replaced_source_and_symlinked_ancestor(self):
        source = self.local(archive.SOURCES[-1])
        source.rename(source.with_suffix('.retained'))
        source.mkdir(mode=0o700)
        with self.assertRaises(ValueError):
            self.move()
        systemd = self.local('/etc/systemd')
        renamed = systemd.with_suffix('.retained')
        systemd.rename(renamed)
        systemd.symlink_to(renamed)
        with self.assertRaises(OSError):
            self.move()
        self.assertEqual(list(self.journal.iterdir()), [])

    def test_writes_bound_to_specific_private_journal(self):
        self.journal.rename(self.data / 'other')
        self.journal.mkdir(mode=0o700)
        with self.assertRaises(ValueError):
            self.move()
        self.assertEqual(list(self.journal.iterdir()), [])

    def test_changed_receipt_or_unexpected_entry_stops_replay(self):
        self.move()
        intent = self.journal / '04.intent'
        intent.write_bytes(b'wrong')
        with self.assertRaises(ValueError):
            self.move()
        self.verify_all()

    def test_archive_content_substitution_rejected(self):
        self.move()
        self.target(archive.SOURCES[0]).write_bytes(b'foreign')
        with self.assertRaises(ValueError):
            self.move()

    def test_no_adoption_after_parent_replacement(self):
        def replace(parent, name, path, row):
            if path == archive.SOURCES[-1]:
                source = self.local('/etc/systemd/system')
                source.rename(source.with_suffix('.retained'))
                source.mkdir()
            return True
        with self.assertRaises(ValueError):
            self.move(replace)
        self.assertEqual(list(self.journal.iterdir()), [])


if __name__ == '__main__':
    unittest.main()
