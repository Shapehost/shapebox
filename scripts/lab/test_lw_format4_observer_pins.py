"""Check the four offline comparison pins without writing or running payloads."""

import hashlib
from pathlib import Path
import sys
import unittest

LAB = Path(__file__).resolve().parent
sys.path.insert(0, str(LAB))
import lw7_cp_format4 as sql  # noqa: E402
import lw_observers_format4 as host  # noqa: E402

BOOK = LAB.parents[1] / 'docs/runbooks/lw-format4-observer-pins.md'
NAMES = ('lw4-ops10-observe.sh', 'lw6-net-observe.sh', 'lw7-observe.sh', 'lw7-cp-vmm-exit.sh')
LABELS = ('L04 OPS-10', 'L06 network', 'L07 memory', 'L07 control plane')


class ObserverPins(unittest.TestCase):
    def test_exact_offline_inventory(self):
        self.assertEqual(tuple(host.SOURCES), NAMES[:3])
        self.assertEqual(sql.SOURCE, LAB / 'lw_lab02' / NAMES[3])
        rows = ['| Observer | Input basename | Generated SHA-256 |', '| --- | --- | --- |']
        for label, name in zip(LABELS, NAMES):
            source = LAB / 'lw_lab02' / name
            self.assertTrue(source.is_file() and not source.is_symlink())
            raw = source.read_bytes()
            generated = sql.derive(raw) if name == NAMES[3] else host.derive(name, raw)
            self.assertNotEqual(generated, raw)
            digest = hashlib.sha256(generated).hexdigest()
            rows.append(f'| {label} | `{name}` | `{digest}` |')
        book = BOOK.read_text(encoding='utf-8')
        self.assertIn('**HOLD — offline comparison only.**', book)
        self.assertEqual([line for line in book.splitlines() if line.lstrip().startswith('|')], rows)


if __name__ == '__main__':
    unittest.main()
