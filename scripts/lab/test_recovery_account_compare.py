"""Synthetic inventories only. No account data or database access."""
import contextlib
import hashlib
import io
import json
import os
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parent))
import recovery_account_compare as tool


def fixture(kind):
    return dict(schema=tool.SCHEMA, kind=kind, source_id='f'*64,
                accounts=[dict(id='a'*32, disabled=True, platform_admin=False),
                          dict(id='b'*32, disabled=False, platform_admin=True)],
                projects=['c'*32, 'd'*32],
                memberships=[dict(project_id='c'*32, user_id='a'*32, role='viewer'),
                             dict(project_id='c'*32, user_id='b'*32, role='owner')])


class RecoveryAccounts(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.args = []
        for kind in ('retained', 'restored'):
            path = Path(tmp.name) / kind
            raw = json.dumps(fixture(kind)).encode()
            path.write_bytes(raw)
            path.chmod(0o600)
            self.args.extend([str(path), hashlib.sha256(raw).hexdigest()])
        self.target = Path(self.args[2])

    def invoke(self, expected):
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            self.assertEqual(tool.main(self.args), expected)
        for value in self.args + [k*32 for k in 'abcdef'] + ['private_value']:
            self.assertNotIn(value, out.getvalue() + err.getvalue())
        if expected == 2:
            self.assertEqual(out.getvalue(), '')
            self.assertTrue(err.getvalue())
            return
        self.assertEqual(err.getvalue(), '')
        self.assertLess(len(out.getvalue()), 1024)
        result = json.loads(out.getvalue())
        self.assertIs(result['access_authorized'], False)
        self.assertIs(result['deletion_authorized'], False)
        self.assertEqual(result['hold_status'], 'unknown')
        return {k: v for k, v in result['counts'].items() if v}

    def replace(self, doc):
        raw = doc if isinstance(doc, bytes) else json.dumps(doc).encode()
        self.target.write_bytes(raw)
        self.args[3] = hashlib.sha256(raw).hexdigest()

    def test_equal_ignores_row_order(self):
        doc = fixture('restored')
        for field in ('accounts', 'projects', 'memberships'):
            doc[field].reverse()
        self.replace(doc)
        self.assertEqual(self.invoke(0), {})

    def test_old_account_and_project_in_place_of_replacements(self):
        doc = fixture('restored')
        doc['accounts'][0]['id'] = 'e'*32
        doc['memberships'][0]['user_id'] = 'e'*32
        doc['projects'][1] = 'f'*32
        self.replace(doc)
        self.assertEqual(self.invoke(1), {kind + '_only_' + side: 1
                         for kind in ('accounts', 'projects', 'memberships') for side in ('retained', 'restored')})

    def test_changed_access_with_identical_totals(self):
        doc = fixture('restored')
        for account in doc['accounts']:
            account['disabled'] = not account['disabled']
            account['platform_admin'] = not account['platform_admin']
        doc['memberships'][0]['role'] = 'admin'
        doc['memberships'][1]['role'] = 'operator'
        self.replace(doc)
        self.assertEqual(self.invoke(1), dict(disabled_only_retained=1, disabled_only_restored=1,
                         platform_admin_only_retained=1, platform_admin_only_restored=1, changed_project_roles=2))

    def test_resealed_invalid_inputs(self):
        original = fixture('restored')
        for bad in [b'{"kind":"private_value",' + json.dumps(original).encode()[1:], b'\xff', b'[]',
                    dict(original, kind='retained'), dict(original, source_id='0'*64),
                    dict(original, accounts=[], memberships=[]), dict(original, extra='private_value'),
                    dict(original, projects=['d'*32]), dict(original, accounts=original['accounts'][1:])]:
            self.replace(bad)
            self.invoke(2)
        for key in ('accounts', 'projects', 'memberships'):
            self.replace(dict(original, **{key: original[key]*2}))
            self.invoke(2)
        for key, fields in [('accounts', dict(disabled=0)), ('accounts', dict(platform_admin=1)),
                            ('accounts', dict(id='A'*32)), ('accounts', dict(label='private_value')),
                            ('memberships', dict(role='unknown')), ('memberships', dict(user_id='e'*32))]:
            bad = fixture('restored')
            bad[key][0].update(fields)
            self.replace(bad)
            self.invoke(2)

    def test_bounds_and_protected_files(self):
        with patch.object(tool, 'LIMIT', 20):
            self.invoke(2)
        with patch.object(tool, 'MAX_ROWS', 1):
            self.invoke(2)
        self.target.chmod(0o644)
        self.invoke(2)
        self.target.chmod(0o600)
        alias = self.target.with_name('alias')
        os.link(self.target, alias)
        self.invoke(2)
        self.target.unlink()
        self.target.symlink_to(alias)
        self.invoke(2)
        self.target.unlink()
        os.mkfifo(self.target)
        self.invoke(2)

    def test_pins_and_argument_errors(self):
        self.target.write_bytes(self.target.read_bytes() + b' ')
        self.invoke(2)
        self.args = ['private_value']
        self.invoke(2)


if __name__ == '__main__':
    unittest.main()
