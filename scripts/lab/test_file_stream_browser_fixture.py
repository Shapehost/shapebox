import unittest
from file_stream_browser_fixture import validate_receipt, CHECKS, DIGEST

class ReceiptTests(unittest.TestCase):
    def setUp(self):
        self.binding = dict(project_id='p', machine_id='m', generation=1,
                            phase='initial', receipt_id='nonce')
        self.receipt = dict(self.binding, checks={k: True for k in CHECKS})

    def test_complete_exact_receipt(self):
        validate_receipt(self.receipt, self.binding, CHECKS)
        self.assertEqual(DIGEST, '281e519df3077b557c6b03f5da83c4e8d397219259615dd7c3308f89cae8f2a6')

    def test_stale_or_foreign_receipt_rejected(self):
        for key in self.binding:
            receipt = dict(self.receipt, **{key: 'wrong'})
            with self.subTest(key=key), self.assertRaises(RuntimeError):
                validate_receipt(receipt, self.binding, CHECKS)

    def test_missing_false_truthy_or_extra_checks_rejected(self):
        for change in ('missing', False, 1, 'extra'):
            checks = dict(self.receipt['checks'])
            if change == 'missing':
                del checks['mobile']
            elif change == 'extra':
                checks['unobserved'] = True
            else:
                checks['mobile'] = change
            with self.subTest(change=change), self.assertRaises(RuntimeError):
                validate_receipt(dict(self.binding, checks=checks), self.binding, CHECKS)

if __name__ == '__main__':
    unittest.main()
