"""Offline checks for a newly staged executor. Never run the executor."""
import hashlib
import os
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parent))
import m3_executor_review as review  # noqa: E402
from m3_browser_executor import stage  # noqa: E402


class ExecutorReview(unittest.TestCase):
    def setUp(self):
        work = tempfile.TemporaryDirectory()
        self.addCleanup(work.cleanup)
        self.root = Path(work.name).resolve()
        self.output = self.root / 'staged'
        self.pins = stage.stage(self.output)
        for name in ('config.template.json', 'staging-manifest.json'):
            self.pins[name] = hashlib.sha256((self.output / name).read_bytes()).hexdigest()
        self.assertEqual(len(self.pins), 9)

    def test_only_the_complete_current_tables_count(self):
        merge = '1' * 40
        heading = '### Current executor pins'
        lines = [heading, '`' + merge + '`. Check the source.']
        expected = {}
        for label, names in [('File', review.SOURCES), ('Generated file', review.GENERATED)]:
            lines.extend(['| ' + label + ' | SHA-256 |', '| --- | --- |'])
            for name in names:
                expected[name] = hashlib.sha256(name.encode()).hexdigest()
                lines.append('| `' + name + '` | `' + expected[name] + '` |')
        command = 'merge=' + merge
        lines.append(command)
        current = '\n'.join(lines)
        prior = current.replace(heading, '### Historical executor pins') + '\n'
        self.assertEqual(review.published(prior + current, merge), expected)
        for bad in (current.replace(command, ''), current.replace(command, 'merge=' + '2' * 40),
                    current + '\nmerge=stale', current + '\n' + lines[1],
                    current + '\n`' + '2' * 40 + '`. Earlier version.',
                    current + '\n> **25 December publication hold.**',
                    current + '\n> **25 December publication\n>   hold.**',
                    prior, current + '\n' + current, current.replace(merge, '2' * 40),
                    current + '\n' + lines[-2], current.replace(lines[4], ''),
                    current.replace(lines[-2], '### Another section\n' + lines[-2]),
                    current.replace(expected[review.SOURCES[0]], 'AWAITING')):
            with self.assertRaises(ValueError):
                review.published(bad, merge)

    def test_history_reads_are_local_to_the_reviewed_checkout(self):
        merge = '1' * 40
        pins = {name: review.digest(review.ROOT / name) for name in review.SOURCES}
        calls = []

        def read(cmd, *, cwd, env, **kwargs):
            self.assertEqual(cwd, review.ROOT)
            self.assertEqual(cmd[:2], ['git', '--no-replace-objects'])
            self.assertEqual(env['GIT_NO_LAZY_FETCH'], '1')
            self.assertEqual(env['GIT_ALLOW_PROTOCOL'], '')
            self.assertNotIn('GIT_DIR', env)
            self.assertNotIn('GIT_OBJECT_DIRECTORY', env)
            calls.append(cmd[2])
            if cmd[2:4] == ['cat-file', 'commit']:
                return b'parent ' + b'a' * 40 + b'\nparent ' + b'b' * 40 + b'\n\nbody'
            if cmd[2] == 'cat-file':
                return (review.ROOT / cmd[-1].split(':', 1)[1]).read_bytes()
            self.assertEqual(cmd[2:], ['merge-base', '--is-ancestor', merge, 'HEAD'])
            return b''

        inherited = dict(GIT_NO_LAZY_FETCH='0', GIT_ALLOW_PROTOCOL='https:file',
                         GIT_DIR='other', GIT_OBJECT_DIRECTORY='other/objects')
        with patch.dict(os.environ, inherited), patch.object(review, 'published', return_value=pins), \
                patch.object(review.subprocess, 'check_output', side_effect=read):
            review.check_source(merge)
            self.assertEqual(os.environ['GIT_DIR'], 'other')
        self.assertEqual(calls, ['merge-base'] + ['cat-file'] * (1 + len(review.SOURCES)))

    def test_message_cannot_supply_a_missing_parent(self):
        raw = b'parent ' + b'a' * 40 + b'\n\nparent ' + b'b' * 40 + b'\n'
        with patch.object(review, 'published', return_value={}), \
                patch.object(review.subprocess, 'check_output', side_effect=[b'', raw]):
            with self.assertRaises(ValueError):
                review.check_source('1' * 40)

    def test_initial_stage_remains_unchanged(self):
        review.check_stage(self.output, self.pins)
        self.assertEqual({p.name: hashlib.sha256(p.read_bytes()).hexdigest()
                          for p in self.output.iterdir()}, self.pins)
        self.assertFalse((self.output / 'config.json').exists())

    def test_every_file_is_required_and_compared_by_content(self):
        for name in self.pins:
            with self.subTest(name=name):
                path = self.output / name
                raw = path.read_bytes()
                moved = path.rename(self.root / name)
                with self.assertRaises(ValueError):
                    review.check_stage(self.output, self.pins)
                moved.rename(path)
                path.write_bytes(bytes([raw[0] ^ 1]) + raw[1:])
                with self.assertRaises(ValueError):
                    review.check_stage(self.output, self.pins)
                path.write_bytes(raw)

    def test_unexpected_files_and_live_config(self):
        for name in ('config.json', '.extra'):
            with self.subTest(name=name):
                path = self.output / name
                path.write_bytes(b'{}')
                path.chmod(0o600)
                with self.assertRaises(ValueError):
                    review.check_stage(self.output, self.pins)
                path.unlink()
        (self.output / 'extra').mkdir(mode=0o700)
        with self.assertRaises(ValueError):
            review.check_stage(self.output, self.pins)

    def test_wrong_expected_inventory_or_digest(self):
        missing = dict(self.pins)
        del missing['staging-manifest.json']
        for pins in (missing, dict(self.pins, extra='0' * 64), dict(self.pins, **{'executor.py': '0' * 64})):
            with self.assertRaises(ValueError):
                review.check_stage(self.output, pins)

    def test_directory_must_be_canonical_private_and_owned(self):
        alias = self.root / 'alias'
        alias.symlink_to(self.output, target_is_directory=True)
        for path in (alias, self.output / '..' / self.output.name, Path(os.path.relpath(self.output))):
            with self.subTest(path=path), self.assertRaises(ValueError):
                review.check_stage(path, self.pins)
        self.output.chmod(0o750)
        with self.assertRaises(ValueError):
            review.check_stage(self.output, self.pins)
        self.output.chmod(0o700)
        other = self.output.stat().st_uid + 1
        with patch.object(os, 'getuid', return_value=other), patch.object(os, 'geteuid', return_value=other):
            with self.assertRaises(ValueError):
                review.check_stage(self.output, self.pins)

    def test_exact_modes(self):
        for name in self.pins:
            with self.subTest(name=name):
                path = self.output / name
                expected = 0o700 if name == 'executor.py' else 0o600
                path.chmod(expected ^ 0o100)
                with self.assertRaises(ValueError):
                    review.check_stage(self.output, self.pins)
                path.chmod(expected)

    def test_links_to_exact_bytes_are_refused(self):
        path = self.output / 'guardian.py'
        other = self.root / 'other'
        os.link(path, other)
        with self.assertRaises(ValueError):
            review.check_stage(self.output, self.pins)
        path.unlink()
        path.symlink_to(other)
        with self.assertRaises(ValueError):
            review.check_stage(self.output, self.pins)


if __name__ == '__main__':
    unittest.main()
