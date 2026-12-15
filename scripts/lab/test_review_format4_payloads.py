"""Read the pinned shell files as data. Never invoke them."""
from pathlib import Path
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parent))
import review_format4_payloads as review


class PayloadReview(unittest.TestCase):
    def test_published_inventory(self):
        rows = review.review(review.ROOT)
        self.assertEqual(len(rows), 15)
        self.assertEqual(sum(bool(hits) for hits in rows.values()), 11)
        stale = rows['scripts/lab/lw5_lab02/lw5-stale-grant.sh']
        self.assertIn((67, 'X-Shapebox-Failure-Cause'), stale)
        self.assertIn((63, '/run/shapebox-helper/helper.sock'), stale)
        self.assertFalse(rows['scripts/lab/lw_lab02/lw7-cp-vmm-exit.sh'])

    def test_refuse_drift(self):
        folder = 'ckp22_lab02'
        books = review.BOOKS[folder]
        doc = Path('docs/runbooks') / (books[0] + '.md')
        script = Path('scripts/lab') / folder / 'ckp22-observe.sh'
        text = (review.ROOT / doc).read_text()
        data = (review.ROOT / script).read_bytes()
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / doc).parent.mkdir(parents=True)
            (root / script).parent.mkdir(parents=True)
            (root / doc).write_text(text)
            (root / script).write_bytes(data)
            self.assertEqual(len(list(review.inventory(root, folder, books))), 1)
            for changed, payload in ((text + text, data), ('', data), (text, data + b' ')):
                (root / doc).write_text(changed)
                (root / script).write_bytes(payload)
                with self.assertRaises(ValueError):
                    list(review.inventory(root, folder, books))
            (root / script).write_bytes(data)
            (root / script).with_name('extra.sh').write_bytes(data)
            with self.assertRaises(ValueError):
                list(review.inventory(root, folder, books))


if __name__ == '__main__':
    unittest.main()
