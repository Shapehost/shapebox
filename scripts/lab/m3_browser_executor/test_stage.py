import importlib.util
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

spec = importlib.util.spec_from_file_location('executor_stage', Path(__file__).with_name('stage.py'))
stage = importlib.util.module_from_spec(spec)
spec.loader.exec_module(stage)

class StageTests(unittest.TestCase):
    def test_actual_source_pins_and_no_live_config(self):
        with tempfile.TemporaryDirectory() as directory:
            output = Path(directory).resolve() / 'new'
            pins = stage.stage(output)
            self.assertEqual(len(pins), 7)
            self.assertFalse((output / 'config.json').exists())
            self.assertTrue((output / 'config.template.json').is_file())
            manifest = json.loads((output / 'staging-manifest.json').read_text())
            self.assertEqual(set(manifest), {'version', 'files', 'live_config_created'})
            self.assertEqual(manifest['files'], pins)
            for name, pin in stage.ADAPTER_PINS.items():
                self.assertEqual(manifest['files'][name], pin)
            with self.assertRaises(ValueError):
                stage.stage(output)
    def test_foreign_adapter_refuses_before_output(self):
        with tempfile.TemporaryDirectory() as directory:
            output = Path(directory).resolve() / 'new'
            for name in tuple(stage.ADAPTER_PINS):
                with self.subTest(adapter=name), patch.dict(stage.ADAPTER_PINS, {name: '0' * 64}):
                    with self.assertRaisesRegex(ValueError, 'reviewed adapter source changed'):
                        stage.stage(output)
                    self.assertFalse(output.exists())
    def test_unprotected_parent_and_symlink_refuse(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory).resolve()
            root.chmod(0o755)
            with self.assertRaises(ValueError):
                stage.stage(root / 'new')
            root.chmod(0o700)
            (root / 'alias').symlink_to(root, target_is_directory=True)
            with self.assertRaises(ValueError):
                stage.stage(root / 'alias' / 'new')

if __name__ == '__main__':
    unittest.main()
