"""Review staged BRW-27 bytes offline without starting either executor."""
import hashlib
import json
import os
from pathlib import Path
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parent))
import m3_executor_review as review  # noqa: E402
from m3_browser_executor import stage, stage_cold_navigation as cold  # noqa: E402


def digests(directory):
    return {p.name: hashlib.sha256(p.read_bytes()).hexdigest() for p in directory.iterdir()}


class ColdPackageReview(unittest.TestCase):
    def setUp(self):
        work = tempfile.TemporaryDirectory()
        self.addCleanup(work.cleanup)
        self.root = Path(work.name).resolve()
        self.output = self.root / 'cold'
        manifest_pin = cold.stage(self.output)
        manifest = json.loads((self.output / 'staging-manifest.json').read_bytes())
        self.assertEqual(manifest['case'], 'BRW-27')
        self.assertIs(manifest['live_config_created'], False)
        self.pins = dict(manifest['files'])
        self.pins['config.template.json'] = manifest['template_sha256']
        self.pins['staging-manifest.json'] = manifest_pin
        self.assertEqual(set(self.pins), set(cold.SOURCES) | {'config.template.json', 'staging-manifest.json'})
        self.assertEqual(digests(self.output), self.pins)

    def test_review_leaves_cold_package_unchanged(self):
        review.check_stage(self.output, self.pins, cold=True)
        self.assertEqual(digests(self.output), self.pins)
        self.assertFalse((self.output / 'config.json').exists())

    def test_ordinary_and_cold_inventories_are_distinct(self):
        ordinary = self.root / 'ordinary'
        stage.stage(ordinary)
        pins = digests(ordinary)
        review.check_stage(ordinary, pins)
        with self.assertRaises(ValueError):
            review.check_stage(ordinary, pins, cold=True)
        with self.assertRaises(ValueError):
            review.check_stage(self.output, self.pins)
        for name in ('entry.mjs', 'executor.py', 'validate.py'):
            with self.subTest(name=name):
                path = self.output / name
                original = path.read_bytes()
                replacement = (ordinary / name).read_bytes()
                self.assertNotEqual(original, replacement)
                path.write_bytes(replacement)
                with self.assertRaises(ValueError):
                    review.check_stage(self.output, self.pins, cold=True)
                path.write_bytes(original)
        review.check_stage(self.output, self.pins, cold=True)

    def test_changed_generated_files_or_cold_adapter(self):
        for name in ('config.template.json', 'staging-manifest.json', cold.COLD):
            with self.subTest(name=name):
                path = self.output / name
                original = path.read_bytes()
                path.write_bytes(original + b' ')
                with self.assertRaises(ValueError):
                    review.check_stage(self.output, self.pins, cold=True)
                path.write_bytes(original)
                with self.assertRaises(ValueError):
                    review.check_stage(self.output, {**self.pins, name: '0' * 64}, cold=True)

    def test_missing_cold_adapter_even_if_omitted_from_pins(self):
        (self.output / cold.COLD).unlink()
        with self.assertRaises(ValueError):
            review.check_stage(self.output, self.pins, cold=True)
        del self.pins[cold.COLD]
        with self.assertRaises(ValueError):
            review.check_stage(self.output, self.pins, cold=True)

    def test_extra_live_configuration_even_if_pinned(self):
        path = self.output / 'config.json'
        path.write_bytes(b'{}')
        path.chmod(0o600)
        with self.assertRaises(ValueError):
            review.check_stage(self.output, self.pins, cold=True)
        with self.assertRaises(ValueError):
            review.check_stage(self.output, digests(self.output), cold=True)

    def test_private_modes(self):
        for name in self.pins:
            with self.subTest(name=name):
                path = self.output / name
                expected = 0o700 if name == 'executor.py' else 0o600
                path.chmod(expected ^ 0o100)
                with self.assertRaises(ValueError):
                    review.check_stage(self.output, self.pins, cold=True)
                path.chmod(expected)
        self.output.chmod(0o750)
        with self.assertRaises(ValueError):
            review.check_stage(self.output, self.pins, cold=True)

    def test_linked_adapter_with_identical_bytes(self):
        path = self.output / cold.COLD
        other = self.root / 'other'
        os.link(path, other)
        with self.assertRaises(ValueError):
            review.check_stage(self.output, self.pins, cold=True)
        path.unlink()
        path.symlink_to(other)
        with self.assertRaises(ValueError):
            review.check_stage(self.output, self.pins, cold=True)


if __name__ == '__main__':
    unittest.main()
