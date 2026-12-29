"""Check Linux B.1 transfer inventories using inert, synthetic file contents."""
import hashlib
import os
from pathlib import Path
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parent))
import release_n_transfer as transfer  # noqa: E402
from release_n_build import Refused  # noqa: E402


REV = 'a1b2c3d4' + '5' * 32
BASE = 'shapebox-v0.0.0-lab+m5.a1b2c3d4-linux-amd64'
CLI = 'tools/shapebox-linux-amd64'
RECORD = 'release-n-build.json'


def sha(data):
    return hashlib.sha256(data).hexdigest()


class TransferInventory(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.parent = Path(tmp.name).resolve()
        self.root = self.parent / 'release-n-a1b2c3d4-20261226'
        self.root.mkdir(mode=0o700)
        for directory in ('build-a', 'build-b', 'tools'):
            (self.root / directory).mkdir(mode=0o700)
        # Keep this inventory independent of the production path generator.
        names = [RECORD, 'release-signing-test.pub.pem', CLI, 'build-a.result.json',
                 'build-b.result.json', 'upgrade-check-dry.txt', 'guest-bootstrap',
                 'reboot-inventory-inspect', 'build.sh', 'src.pack', 'migrations.json']
        names.extend(f'{directory}/{BASE}{suffix}'
                     for directory in ('build-a', 'build-b')
                     for suffix in ('.tar.gz', '.manifest.json', '.manifest.sig', '.shapebox'))
        self.files = {name: (Path(name).name + '\n').encode() for name in names}
        # Inventory checks the record's bytes. Offline release replay parses them.
        self.pin = sha(self.files[RECORD])
        for name, data in self.files.items():
            path = self.root / name
            path.write_bytes(data)
            path.chmod(0o700 if name == CLI else 0o600)

    def refused(self, root=None, rev=REV, pin=None):
        with self.assertRaises((Refused, OSError)):
            transfer.inventory(self.root if root is None else root, rev, self.pin if pin is None else pin)

    def test_exact_sorted_checksums_without_side_files(self):
        expected = ''.join(f'{sha(data)}  {name}\n' for name, data in sorted(self.files.items())).encode()
        self.assertEqual(len(expected.splitlines()), 19)
        self.assertEqual(transfer.inventory(self.root, REV, self.pin), expected)
        self.assertEqual({str(p.relative_to(self.root)) for p in self.root.rglob('*') if p.is_file()},
                         set(self.files))

    def test_independent_record_pin_and_revision(self):
        self.refused(pin='0' * 64)
        self.refused(rev='0' * 40)
        self.refused(rev=REV[:8])
        (self.root / RECORD).write_bytes(self.files[RECORD].rstrip())
        self.refused()

    def test_each_member_is_required(self):
        for name in self.files:
            with self.subTest(name=name):
                original = self.root / name
                moved = original.rename(self.parent / 'missing')
                try:
                    self.refused()
                finally:
                    moved.rename(original)

    def test_extra_entries_anywhere_are_refused(self):
        for name in ('out.tar', 'tools/shapebox-darwin', 'build-a/.extra', 'build-b/nested'):
            with self.subTest(name=name):
                extra = self.root / name
                if name.endswith('nested'):
                    extra.mkdir(mode=0o700)
                    self.refused()
                    extra.rmdir()
                else:
                    extra.write_bytes(b'extra')
                    extra.chmod(0o600)
                    self.refused()
                    extra.unlink()

    def test_private_directories_and_executable_verifier(self):
        for directory in (self.root, self.root / 'build-a', self.root / 'build-b', self.root / 'tools'):
            with self.subTest(directory=directory.name):
                directory.chmod(0o750)
                self.refused()
                directory.chmod(0o700)
        baseline = transfer.inventory(self.root, REV, self.pin)
        (self.root / CLI).chmod(0o755)
        self.assertEqual(transfer.inventory(self.root, REV, self.pin), baseline)
        for mode in (0o600, 0o775, 0o757, 0o1755, 0o2755, 0o4755):
            with self.subTest(mode=oct(mode)):
                (self.root / CLI).chmod(mode)
                self.refused()

    def test_symlinked_root_subdirectory_and_file(self):
        alias = self.parent / 'alias'
        alias.symlink_to(self.root, target_is_directory=True)
        self.refused(root=alias)
        for name in ('tools', 'build-a', RECORD):
            with self.subTest(name=name):
                original = self.root / name
                moved = original.rename(self.parent / 'moved')
                original.symlink_to(moved, target_is_directory=moved.is_dir())
                self.refused()
                original.unlink()
                moved.rename(original)

    def test_duplicate_outputs_must_be_separate_files(self):
        first = self.root / 'build-a' / (BASE + '.manifest.sig')
        second = self.root / 'build-b' / first.name
        second.unlink()
        os.link(first, second)
        self.refused()

    def test_directory_cannot_replace_regular_file(self):
        path = self.root / 'src.pack'
        path.unlink()
        path.mkdir(mode=0o700)
        self.refused()


if __name__ == '__main__':
    unittest.main()
