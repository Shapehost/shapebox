"""Offline publication table checks for the BRW-27 cold package."""
import hashlib
from pathlib import Path
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parent))
import m3_executor_review as review  # noqa: E402


class ColdReview(unittest.TestCase):
    def setUp(self):
        self.merge = 'a' * 40
        self.heading = '## Reviewed cold package'
        self.reference = 'Use PR #1188 merge `' + self.merge + '`.'
        self.header = '| File | Source SHA-256 | Staged SHA-256 |'
        self.source = {path: hashlib.sha256(path.encode()).hexdigest()
                       for path in review.COLD_SOURCES}
        names = {Path(path).name: pin for path, pin in self.source.items()}
        # Three inputs change during packaging. The other modules are copied.
        self.staged = {
            name: names[name] if name in names and name not in ('entry.mjs', 'executor.py', 'validate.py')
            else hashlib.sha256(name.encode()).hexdigest()
            for name in review.COLD_STAGED
        }

        def cell(pins, name):
            return '`' + pins[name] + '`' if name in pins else '—'

        self.rows = ['| `' + name + '` | ' + cell(names, name) + ' | ' + cell(self.staged, name) + ' |'
                     for name in ('stage_cold_navigation.py', 'entry.mjs', 'executor.py', 'guardian.py',
                                  'validate.py', 'persistent_workflow_browser.mjs', 'snapshot_recovery_browser.mjs',
                                  'm3_fm_cold_navigation.mjs', 'config.template.json', 'staging-manifest.json')]
        self.current = '\n'.join([self.heading, '', self.reference, '', self.header, '| --- | --- | --- |', *self.rows])
        self.prior = self.current.replace(self.heading, '## Historical cold package for PR 1174').replace(
            '#1188', '#1174').replace(self.merge, 'b' * 40).replace(self.staged['entry.mjs'], 'c' * 64)

    def test_only_reviewed_section_supplies_both_pin_sets(self):
        text = self.prior + '\n' + self.current + '\n## Later section\n' + self.rows[-1]
        self.assertEqual(review.cold_published(text, self.merge), (self.source, self.staged))
        for bad in (self.prior, self.current + '\n' + self.current,
                    self.current.replace(self.rows[-1], '## Later section\n' + self.rows[-1])):
            with self.assertRaises(ValueError):
                review.cold_published(bad, self.merge)

    def test_copied_modules_keep_their_source_digest(self):
        for name in ('guardian.py', 'persistent_workflow_browser.mjs',
                     'snapshot_recovery_browser.mjs', 'm3_fm_cold_navigation.mjs'):
            changed = self.current.replace(self.staged[name], '0' * 64, 1)
            with self.subTest(name=name), self.assertRaises(ValueError):
                review.cold_published(changed, self.merge)

    def test_unique_exact_merge(self):
        for reference in (self.reference + '\n> **25 December publication hold.**',
                          self.reference + '\n> **25 December publication\n>   hold.**',
                          self.reference + '\nmerge=' + 'b' * 40,
                          '', self.reference[:-1], self.reference.replace(self.merge, 'b' * 40),
                          self.reference + '\n' + self.reference,
                          self.reference + '\n' + self.reference.replace(self.merge, 'b' * 40)):
            with self.subTest(reference=reference), self.assertRaises(ValueError):
                review.cold_published(self.current.replace(self.reference, reference), self.merge)
        for malformed in ('a' * 39, 'A' * 40, 'g' * 40):
            with self.subTest(merge=malformed), self.assertRaises(ValueError):
                review.cold_published(self.current.replace(self.merge, malformed), malformed)

    def test_each_row_required_exactly_once(self):
        for row in self.rows:
            for replacement in ('', row + '\n' + row):
                with self.subTest(row=row, duplicate=bool(replacement)), self.assertRaises(ValueError):
                    review.cold_published(self.prior + '\n' + self.current.replace(row, replacement), self.merge)

    def test_column_roles_and_format(self):
        stager, entry, manifest = self.rows[0], self.rows[1], self.rows[-1]
        for old, new in (
                (self.header, '| File | Staged SHA-256 | Source SHA-256 |'),
                (stager, '| `stage_cold_navigation.py` | — | ' + stager.split(' | ')[1] + ' |'),
                (manifest, '| `staging-manifest.json` | `' + self.staged['staging-manifest.json'] + '` | — |'),
                (entry, entry.replace(entry.split(' | ')[1], '—')),
                (entry, entry.replace(self.staged['entry.mjs'], 'A' * 64)),
                (entry, entry.replace(self.staged['entry.mjs'], 'a' * 63)),
                (entry, entry.replace('entry.mjs', 'entryXmjs')),
                (entry, entry + ' extra |')):
            with self.subTest(row=new), self.assertRaises(ValueError):
                review.cold_published(self.current.replace(old, new), self.merge)


if __name__ == '__main__':
    unittest.main()
