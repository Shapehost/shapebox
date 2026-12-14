"""Private, synthetic copies of the nine files written by each runbook sweep."""
import contextlib
import io
import json
import os
from pathlib import Path
import tempfile
import unittest

import r8_sweep_review as review


BASELINE = ('/dev /run / /dev/shm /run/lock /sys/fs/cgroup /boot /boot/efi '
            '/var/lib/shapebox /run/user/0').split()
CREDENTIALS = '/run/credentials/shapebox-node.service'


class Review(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name).resolve() / 'private-example'
        self.root.mkdir(mode=0o700)
        self.base = self.make('baseline', BASELINE)
        self.make('torn-down', BASELINE + ['/run/netns'], 1)

    def make(self, label, mounts, count=0):
        d = self.root / ('sweep-' + label)
        d.mkdir(mode=0o700)
        for name in ('names', 'units', 'kernel-objects', 'environment', 'journal',
                     'netns-objects', 'find-errors'):
            (d / (name + '.txt')).touch(mode=0o600)
        (d / 'mounts.txt').write_text(''.join(p+'\n' for p in mounts))
        (d / 'journal-unfiltered-count.txt').write_text(str(count)+'\n')
        for entry in d.iterdir():
            entry.chmod(0o600)
        return d

    def invoke(self, layout='stopped-before-workload', path=None, refuse=True):
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = review.main([layout, str(path or self.root)])
        if refuse:
            self.assertEqual((code, out.getvalue(), err.getvalue()), (1, '', 'R8 sweep review refused\n'))
            return
        self.assertEqual((code, err.getvalue()), (0, ''))
        self.assertNotIn('/', out.getvalue())
        self.assertNotIn('private-example', out.getvalue())
        result = json.loads(out.getvalue())
        self.assertEqual(set(result), {'scope', 'layout', 'sweeps'})
        self.assertEqual(result['scope'], 'offline_sweep_files_only')
        return result['sweeps']

    def test_december_14_layout(self):
        obs = self.invoke(refuse=False)
        self.assertEqual(list(obs), ['baseline', 'torn-down'])
        baseline = obs['baseline']
        self.assertEqual(baseline['mounts'], ['devices', 'run', 'root', 'shared_memory',
                         'locks', 'cgroup', 'boot', 'efi', 'data', 'root_runtime'])
        self.assertEqual(baseline['required_mounts'], 4)
        self.assertEqual(baseline['line_counts'], dict.fromkeys(review.EMPTY, 0))
        self.assertFalse(baseline['journal_classification_needed'])
        self.assertEqual(obs['torn-down']['journal_unfiltered_count'], 1)
        self.assertTrue(obs['torn-down']['journal_classification_needed'])
        self.assertEqual(obs['torn-down']['mounts'], baseline['mounts'] + ['namespaces'])

    def test_standard_requires_both_workload_sweeps(self):
        self.invoke('standard')
        self.make('running', BASELINE + [CREDENTIALS, '/run/netns'], 1)
        self.invoke('standard')
        self.make('rebooted', BASELINE + [CREDENTIALS, '/run/netns'])
        self.invoke()
        self.invoke('failed-install')
        obs = self.invoke('standard', refuse=False)
        self.assertIn('node_credentials', obs['running']['mounts'])
        self.assertEqual(obs['rebooted']['journal_unfiltered_count'], 0)

    def test_failed_install(self):
        self.invoke('failed-install')
        self.make('failed-install', BASELINE)
        self.invoke()
        self.assertEqual(list(self.invoke('failed-install', refuse=False)),
                         ['baseline', 'failed-install', 'torn-down'])
        self.invoke('private-example')

    def test_incomplete_or_extra(self):
        for path in list(self.base.iterdir()):
            raw = path.read_bytes()
            path.unlink()
            self.invoke()
            path.write_bytes(raw)
            path.chmod(0o600)
        for d in (self.base, self.root):
            extra = d / 'private-example'
            extra.touch()
            self.invoke()
            extra.unlink()

    def test_no_findings_disclosed(self):
        for name in review.EMPTY:
            path = self.base / (name + '.txt')
            for raw in (b'private-example\n', b'\x00', b'\n'):
                path.write_bytes(raw)
                self.invoke()
            path.write_bytes(b'')

    def test_canonical_counts(self):
        for text in ('', '1', '00\n', ' 0\n', '-1\n', '+1\n', '0\r\n', '1\n1\n',
                     'private-example\n', '9'*11+'\n'):
            (self.base/'journal-unfiltered-count.txt').write_text(text)
            self.invoke()

    def test_mount_paths(self):
        p = self.base/'mounts.txt'
        raw = p.read_bytes()
        for key in review.REQUIRED:
            p.write_bytes(b''.join(line for line in raw.splitlines(True) if line != key+b'\n'))
            self.invoke()
        for suffix in (CREDENTIALS.encode()+b'\n', b'/\n', b'/dev\n', b'\n', b'/private-example\n', b'/run/user/123\n',
                       b'/dev/../run\n', b'dev\n', b'/run/lock', b'\xff\n', b'x'*4097):
            p.write_bytes(raw+suffix)
            self.invoke()
        p.write_bytes(raw[:-1])
        self.invoke()

    def test_torn_down_requires_node_credentials_unmounted(self):
        path = self.root / 'sweep-torn-down' / 'mounts.txt'
        path.write_text(path.read_text() + CREDENTIALS + '\n')
        self.invoke()

    def test_private_modes(self):
        path = self.base / 'environment.txt'
        for mode in (0o640, 0o644):
            path.chmod(mode)
            self.invoke()

    def test_unsafe_inputs(self):
        self.invoke(path='relative/private-example')
        other = self.root.parent/'other'
        other.symlink_to(self.root.parent)
        self.invoke(path=other/self.root.name)
        other.unlink()
        for path in (self.root, self.base, self.base/'journal.txt'):
            mode = path.stat().st_mode & 0o777
            path.chmod(0o777)
            self.invoke()
            path.chmod(mode)
            path.rename(other)
            path.symlink_to(other)
            self.invoke()
            path.unlink()
            other.rename(path)
        path = self.base/'journal.txt'
        os.link(path, other)
        self.invoke()
        path.unlink()
        os.mkfifo(path)
        self.invoke()


class Transcripts(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name).resolve() / 'private-example'
        self.root.mkdir(mode=0o700)
        self.counts = '2,1,1,1,1,0,0,0,0,1,1,1'
        for step, count in enumerate(map(int, self.counts.split(',')), 1):
            path = self.root / f'step-{step:02d}.jsonl'
            path.touch(mode=0o600)
            rows = [['private-command', 0, ''] for _ in range(count)]
            if step == 1:
                rows[-1] = ['private-command', 23, 'private-output\nline two']
            path.write_text(''.join(json.dumps(r)+'\n' for r in rows or [['private-reason']]))
        self.one = self.root / 'step-01.jsonl'

    def run_review(self, counts=None, expected=1):
        output = io.StringIO()
        with contextlib.redirect_stdout(output), contextlib.redirect_stderr(output):
            code = review.main(['transcripts', counts or self.counts, str(self.root)])
        self.assertEqual(code, expected)
        self.assertNotIn('private-', output.getvalue())
        if expected == 0:
            return json.loads(output.getvalue())
        self.assertEqual(output.getvalue(), 'R8 sweep review refused\n')

    def test_interrupted_drill(self):
        steps = self.run_review(expected=0)['steps']
        self.assertEqual(len(steps), 12)
        self.assertEqual(steps[0], {'commands': 2, 'nonzero': 1, 'skipped': False})
        self.assertEqual([i+1 for i, row in enumerate(steps) if row['skipped']], [6, 7, 8, 9])

    def test_independent_counts(self):
        for counts in (self.counts[2:], self.counts+',1', '1'+self.counts[1:],
                       '02'+self.counts[1:], '0,'*11+'0', self.counts.replace(',0', ',1')):
            self.run_review(counts)
        self.one.unlink()
        self.run_review()

    def test_missing_or_invalid_record(self):
        for raw in (b'["private-command",true,""]\n', b'["x",256,""]\n', b'["x",0]\n',
                    b'["x",0,null]\n', b'[" ",0,""]\n', b'["x",0,""]', b'\xff\n',
                    b'['*2000+b']'*2000+b'\n'):
            self.one.write_bytes(b'["x",0,""]\n'+raw)
            self.run_review()

    def test_skip_requires_reason(self):
        (self.root / 'step-06.jsonl').write_text('[" "]\n')
        self.run_review()

    def test_refuse_loose_or_extra_files(self):
        self.one.chmod(0o644)
        self.run_review()
        self.one.chmod(0o600)
        (self.root / 'private-extra').touch()
        self.run_review()
