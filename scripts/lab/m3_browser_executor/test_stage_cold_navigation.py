import hashlib
import importlib.util
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

spec = importlib.util.spec_from_file_location('cold_stage', Path(__file__).with_name('stage_cold_navigation.py'))
cold = importlib.util.module_from_spec(spec)
spec.loader.exec_module(cold)


def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


class ColdStageTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name).resolve()
        self.output = self.root / 'brw27'

    def test_repeatable_private_offline_package(self):
        out = self.output
        pin = cold.stage(out)
        self.assertEqual(cold.stage(self.root / 'second'), pin)
        self.assertEqual(sha(out / 'staging-manifest.json'), pin)
        manifest = json.loads((out / 'staging-manifest.json').read_bytes())
        self.assertEqual(manifest['sources'], cold.SOURCES)
        self.assertEqual(manifest['case'], 'BRW-27')
        self.assertFalse(manifest['live_config_created'])
        self.assertEqual(manifest['template_sha256'], sha(out / 'config.template.json'))
        self.assertEqual({p.name for p in out.iterdir()}, set(cold.SOURCES) | {'config.template.json', 'staging-manifest.json'})
        for name, digest in manifest['files'].items():
            self.assertEqual(digest, sha(out / name))
            self.assertEqual((out / name).stat().st_mode & 0o777, 0o700 if name == 'executor.py' else 0o600)
        cfg = json.loads((out / 'config.template.json').read_bytes())
        self.assertEqual(set(cfg['pins']), {'guardian.py', 'entry.mjs', *cold.MODULES})
        for name, digest in cfg['pins'].items():
            self.assertEqual(digest, sha(out / name))
        for name in ('guardian.py', *cold.MODULES):
            self.assertEqual(sha(out / name), cold.SOURCES[name])
        with self.assertRaises(ValueError):
            cold.stage(out)

    def test_only_readonly_mount_and_pin_lists_extended(self):
        cold.stage(self.output)
        for name in ('executor.py', 'validate.py'):
            raw = (self.output / name).read_text()
            compile(raw, name, 'exec')
            self.assertEqual(raw.replace(',' + repr(cold.COLD), ''), (cold.HERE / name).read_text())
        executor = (self.output / 'executor.py').read_text().splitlines()
        lines = [line for line in executor if cold.COLD in line]
        self.assertEqual(len(lines), 2)
        self.assertIn("require(set(cfg['pins'])==", lines[0])
        self.assertIn(',readonly', lines[1])
        entry = (self.output / 'entry.mjs').read_text()
        self.assertIn("pathToFileURL('/executor/m3_fm_cold_navigation.mjs')", entry)
        self.assertIn('new ColdNavigationAdapter()', entry)
        self.assertNotIn('new BrowserAdapter()', entry)
        self.assertIn('await serve(process.stdin,process.stdout,adapter)', entry)

    def test_each_source_must_match_before_any_output(self):
        for name in list(cold.SOURCES):
            with self.subTest(name=name), patch.dict(cold.SOURCES, {name: '0' * 64}):
                with self.assertRaisesRegex(ValueError, 'source changed'):
                    cold.stage(self.output)
                self.assertFalse(self.output.exists())

    def test_unprotected_and_aliased_destinations_refused(self):
        self.root.chmod(0o755)
        with self.assertRaises(ValueError):
            cold.stage(self.output)
        self.root.chmod(0o700)
        alias = self.root / 'alias'
        alias.symlink_to(self.root, target_is_directory=True)
        with self.assertRaises(ValueError):
            cold.stage(alias / 'brw27')
        self.assertFalse(self.output.exists())


if __name__ == '__main__':
    unittest.main()
