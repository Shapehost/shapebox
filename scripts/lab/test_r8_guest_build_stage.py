"""Private temporary fixtures only. Never invoke the guest builder."""
import contextlib
import hashlib
import io
import itertools
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent))
import r8_guest_build_stage as check  # noqa: E402


class BuildStage(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.run = self.root / 'guest-build-Ab12Cd34'
        self.run.mkdir(mode=0o700)

    def invoke(self, status, expected, root=None):
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            self.assertEqual(check.main([str(status)], root or self.root), status)
        self.assertEqual(err.getvalue(), '')
        self.assertEqual(out.getvalue(), json.dumps({'builder_exit': status, 'stage': expected}) + '\n')

    def test_shell_preserves_status_even_without_reporter(self):
        wrapper = Path(check.__file__).with_suffix('.sh')
        copy = self.root / 'exit.sh'
        copy.write_bytes(wrapper.read_bytes())
        for status in (0, 1, 2, 100, 137, 255):
            result = subprocess.run(['/bin/bash', str(copy), str(status)], capture_output=True)
            self.assertEqual((result.returncode, result.stdout, result.stderr), (status, b'', b''))
        for value in ('-1', '256', '00', 'PRIVATE'):
            result = subprocess.run(['/bin/bash', str(copy), value], capture_output=True)
            self.assertEqual((result.returncode, result.stdout, result.stderr), (2, b'', b''))

    def test_shell_reads_fixture_metadata_only(self):
        wrapper = Path(check.__file__).with_suffix('.sh')
        copy = self.root / wrapper.name
        copy.write_bytes(wrapper.read_bytes())
        # Exercise the real reporter with a synthetic root, never /root.
        copy.with_suffix('.py').write_text(
            'import sys\n'
            f'sys.path.insert(0, {str(wrapper.parent)!r})\n'
            'import r8_guest_build_stage as report\n'
            'sys.exit(report.main(sys.argv[1:], "fixture"))\n')
        fixture = self.root / 'fixture'
        fixture.mkdir(mode=0o700)
        self.run.rename(fixture / self.run.name)
        for name, _ in check.MARKERS[:7]:
            (fixture / self.run.name / name).write_bytes(b'PRIVATE')
        result = subprocess.run(['/bin/bash', str(copy), '100'], cwd=self.root, capture_output=True)
        self.assertEqual((result.returncode, result.stderr), (100, b''))
        self.assertEqual(json.loads(result.stdout), {'builder_exit': 100, 'stage': 'apt_update_or_lookup'})

    def test_pinned_input(self):
        script = (Path(__file__).resolve().parents[2] /
                  'docs/reports/evidence/r8-fresh-install-drill-2026-12-10/guest-image-build.sh')
        self.assertEqual(hashlib.sha256(script.read_bytes()).hexdigest(),
                         '7a53ff218bc5fdbe6c2cea0141e8c31edca080d0e4b9b74f283315198e253b83')

    def test_every_creation_boundary_and_no_log_export(self):
        self.invoke(1, 'prepare')
        for name, label in check.MARKERS:
            path = self.run / name
            path.touch()
            self.invoke(100, label)
            path.write_bytes(b'PRIVATE\n{"stage":"spoofed"}\n\xff')
            self.invoke(100, label)
            self.assertTrue(path.read_bytes().startswith(b'PRIVATE'))

    def test_package_boundaries(self):
        for name in ['build.sh', 'guest-agent', 'base.tar.gz', 'SUMS', 'SUMS.gpg',
                     'signature.log', 'apt-update.log']:
            (self.run / name).touch()
        self.invoke(100, 'apt_update_or_lookup')
        (self.run / 'requested-package-pins.txt').touch()
        self.invoke(1, 'pin_write_or_seed')
        (self.run / 'apt-install.log').touch()
        self.invoke(100, 'install_or_guest_setup')

    def test_only_contiguous_markers(self):
        names = ['build.sh', 'guest-agent', 'base.tar.gz', 'SUMS']
        for present in itertools.product([False, True], repeat=len(names)):
            if list(present) == sorted(present, reverse=True):
                continue
            for name, exists in zip(names, present):
                path = self.run / name
                if exists:
                    path.touch()
                else:
                    path.unlink(missing_ok=True)
            self.invoke(100, 'unknown')

    def test_ambiguous_or_missing_run(self):
        self.invoke(100, 'unknown', self.root / 'absent')
        self.run.rmdir()
        self.invoke(100, 'unknown')
        bad = self.root / 'guest-build-too-short'
        bad.mkdir(mode=0o700)
        self.invoke(100, 'unknown')
        bad.rename(self.run)
        (self.root / 'guest-build-00000000').mkdir(mode=0o700)
        self.invoke(100, 'unknown')

    def test_reject_unsafe_metadata(self):
        marker = self.run / 'build.sh'
        marker.symlink_to('missing')
        self.invoke(100, 'unknown')
        marker.unlink()
        os.mkfifo(marker)
        self.invoke(100, 'unknown')
        marker.unlink()
        marker.touch()
        os.link(marker, self.run / 'alias')
        self.invoke(100, 'unknown')
        marker.unlink()
        self.run.chmod(0o755)
        self.invoke(100, 'unknown')
        # A link even to another private directory is ambiguous.
        with tempfile.TemporaryDirectory() as target:
            moved = self.root / 'guest-build-00000000'
            (self.run / 'alias').unlink()
            self.run.rmdir()
            moved.symlink_to(target, target_is_directory=True)
            self.invoke(100, 'unknown')

    def test_status_bounds_and_inspection_error(self):
        with mock.patch.object(check, 'stage', side_effect=PermissionError('PRIVATE')) as probe:
            self.invoke(0, 'returned_zero')
            probe.assert_not_called()
            for code in range(1, 256):
                self.invoke(code, 'unknown')
            for args in [[], ['1', '2'], ['-1'], ['256'], ['01'], ['1\n'], ['１２'], ['9'*5000]]:
                self.assertEqual(check.main(args), 2)
            self.assertEqual(probe.call_count, 255)


if __name__ == '__main__':
    unittest.main()
