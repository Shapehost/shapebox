"""Run the R8 Bash excerpts only with synthetic observations and a private PATH."""
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parent))
import r8_sweep_review as review


DOC = Path(__file__).resolve().parents[2] / 'docs/runbooks/r8-fresh-install-drill.md'
OLD = 'agents-cloud-control-plane-backup-status-v1'
SEALED = 'agents-cloud-control-plane-backup-sealed-v12'
STUBS = r"""
set -eu
D=$PWD
check() { [[ "$FAIL" != "$1" ]] || return 7; }
findmnt() { printf '/ ext4\n/run tmpfs\n/sys/fs/cgroup cgroup2\n/var/lib/shapebox xfs\n'; check findmnt; }
find() { check "find-$1"; }
systemctl() { check "$1"; }
getent() { check "$1"; }
ip() {
  case "$1 $2" in
    'netns list') echo 'synthetic (id: 42)'; check list ;;
    'netns exec') [[ "$3" == synthetic ]] && check exec ;;
    '-d link') check link ;;
    *) return 7 ;;
  esac
}
nft() { check nft; }
ps() { check ps; }
ss() { check ss; }
pgrep() { check pgrep || return 2; return 1; }
journalctl() { printf '%s\n' "$JOURNAL"; check journal; }
"""


class Collection(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name).resolve()
        self.bin = self.root / 'bin'
        self.bin.mkdir()
        for name in ('awk', 'cat', 'grep', 'mktemp', 'mv', 'sed', 'sort', 'uniq', 'wc'):
            (self.bin / name).symlink_to(shutil.which(name))
        blocks = DOC.read_text().split('```')[1::2]
        self.script = STUBS
        for start in ('cat > "$D/frozen.sed"', 'sweep() {'):
            block, = [b for b in blocks if b.partition('\n')[2].startswith(start)]
            self.script += block.partition('\n')[2]

    def collect(self, fail='', journal='', label='baseline', expected=True):
        result = subprocess.run(['/bin/bash', '--noprofile', '--norc', '-c',
                                 self.script + '\nsweep "$LABEL"\n'], cwd=self.root, timeout=10,
                                env={'PATH': str(self.bin), 'FAIL': fail, 'JOURNAL': journal,
                                     'LABEL': label, 'LC_ALL': 'C'}, capture_output=True, text=True)
        self.assertNotIn('private-example', result.stdout + result.stderr)
        self.assertEqual(result.returncode == 0, expected, (fail, result.stderr))
        return result.stdout

    def test_exact_counts_separate_from_private_lines(self):
        out = self.collect(journal=f'private-example {OLD} {SEALED}\n{OLD}\nother')
        counts, = self.root.glob('.journal-matches-baseline.*.counts')
        self.assertIn(counts.read_text(), out)
        self.assertEqual(counts.read_text().split(), ['1', SEALED, '2', OLD])
        self.assertIn('private-example', counts.with_suffix('').read_text())
        self.assertEqual(counts.stat().st_mode & 0o777, 0o600)
        # Verify the original offline reviewer still accepts the two nine-file directories.
        self.collect(label='torn-down')
        evidence = self.root / 'copy'
        evidence.mkdir(mode=0o700)
        for directory in self.root.glob('sweep-*'):
            directory.rename(evidence / directory.name)
        sweeps = review.review('stopped-before-workload', evidence)['sweeps']
        self.assertEqual(sweeps['baseline']['journal_unfiltered_count'], 2)
        self.assertTrue(sweeps['baseline']['journal_classification_needed'])
        self.assertFalse(sweeps['torn-down']['journal_classification_needed'])

    def test_residual_stays_private_and_no_overwrite(self):
        self.collect(journal=f'{OLD} agents-cloud-unknown private-example')
        path = self.root / 'sweep-baseline/journal.txt'
        self.assertIn('private-example', path.read_text())
        self.collect(expected=False)
        self.assertIn('private-example', path.read_text())

    def test_failed_collector_never_publishes_sweep(self):
        for command in ('findmnt', 'find-/', 'list-units', 'list-unit-files', 'passwd',
                        'group', 'link', 'list', 'nft', 'ps', 'ss', 'pgrep', 'journal', 'exec'):
            with self.subTest(command=command):
                self.collect(fail=command, expected=False)
                self.assertFalse((self.root / 'sweep-baseline').exists())

    def test_missing_mount_cannot_be_replaced_by_a_duplicate(self):
        for replacement in ('', '/run tmpfs\\n'):
            with self.subTest(replacement=replacement):
                original = self.script
                self.script = original.replace('/var/lib/shapebox xfs\\n', replacement)
                self.collect(expected=False)
                self.assertFalse((self.root / 'sweep-baseline').exists())
                self.script = original

    def test_failed_summary_never_publishes_sweep(self):
        (self.bin / 'sort').unlink()
        self.collect(journal=f'private-example {OLD}', expected=False)
        self.assertFalse((self.root / 'sweep-baseline').exists())


if __name__ == '__main__':
    unittest.main()
