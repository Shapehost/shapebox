"""Compare both CKP-22 candidates in memory without running an observer."""

import hashlib
from pathlib import Path
import sys
import unittest

LAB = Path(__file__).resolve().parent
sys.path.insert(0, str(LAB))
import ckp22_format4 as observer  # noqa: E402

BOOK = LAB.parents[1] / 'docs/runbooks/ckp22-format4-observer-pins.md'
LAYOUTS = (('default', 'DATA'), ('lab-xfs', 'LAB_DATA'))


class ObserverPins(unittest.TestCase):
    def test_exact_offline_inventory(self):
        source = LAB / 'ckp22_lab02' / 'ckp22-observe.sh'
        self.assertEqual(source, observer.SOURCE)
        self.assertTrue(source.is_file() and not source.is_symlink())
        raw = source.read_bytes()
        rows = ['| Layout | State path | Generated SHA-256 |', '| --- | --- | --- |']
        for label, name in LAYOUTS:
            root = getattr(observer.install, name)
            generated = observer.derive(raw, root)
            self.assertNotEqual(raw, generated)
            self.assertEqual(generated.count(f'  {root}/service-agent) ;;'.encode()), 1)
            digest = hashlib.sha256(generated).hexdigest()
            rows.append(f'| {label} | `{name}/service-agent` | `{digest}` |')
        book = BOOK.read_text(encoding='utf-8')
        self.assertIn('**HOLD — offline comparison only.**', book)
        self.assertEqual([line for line in book.splitlines() if line.lstrip().startswith('|')], rows)

    def test_changed_source_refused_for_each_layout(self):
        raw = observer.SOURCE.read_bytes()
        for label, name in LAYOUTS:
            with self.subTest(layout=label), self.assertRaisesRegex(ValueError, 'unreviewed observer'):
                observer.derive(raw + b'\n', getattr(observer.install, name))


if __name__ == '__main__':
    unittest.main()
