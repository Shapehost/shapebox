"""The local drill's restore half takes the target database's encoding and
collation from the backup's inventory.json (scripts/lab/control_plane_dr_drill_inner.sh).

Runs the unchanged script with fake psql and control-plane-recovery binaries:
the fake recovery tool fails, so the script stops right after CREATE DATABASE
and the test reads the SQL the fake psql received.

  python3 -B -m unittest discover -s scripts/lab -p 'test_control_plane_dr_drill_inner.py'
"""
import json
import os
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

INNER = Path(__file__).resolve().parent / 'control_plane_dr_drill_inner.sh'
BASH = shutil.which('bash')


class InnerCollationTest(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix='drinner-'))
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.d, self.bin, self.pg = self.tmp / 'drill', self.tmp / 'bin', self.tmp / 'pg'
        for p in (self.d / 'backups/backup-1', self.bin, self.pg):
            p.mkdir(parents=True)
        (self.d / 'seed.json').write_text(json.dumps({'schema': 'agents_cloud'}, indent=2) + '\n')
        self.log = self.tmp / 'psql.log'
        self.fake(self.pg / 'psql', 'for a in "$@"; do printf "%%s\\n" "$a"; done >> %s\nprintf -- "--\\n" >> %s\n' % (self.log, self.log))
        self.fake(self.bin / 'control-plane-recovery', 'echo "fake recovery stops the drill" >&2\nexit 7\n')
        self.fake(self.bin / 'control-plane', 'exit 9\n')

    @staticmethod
    def fake(path, body):
        path.write_text('#!/bin/sh\n' + body)
        path.chmod(0o755)

    def inventory(self, database, raw=None):
        text = raw if raw is not None else json.dumps(
            {'catalog': {'relations': [{'name': 'database', 'kind': 'r'}]}, 'tables': [], 'sequences': [], 'database': database}, indent=2)
        (self.d / 'backups/backup-1/inventory.json').write_text(text + '\n')

    def run_inner(self):
        env = {'PATH': '/usr/bin:/bin', 'SHAPEBOX_DR_DRILL_DIR': str(self.d), 'SHAPEBOX_DR_BIN': str(self.bin), 'SHAPEBOX_DR_PG_BIN': str(self.pg),
               'SHAPEBOX_TEST_RESTORE_DATABASE_URL': 'postgres://u:p@127.0.0.1:5433/postgres?sslmode=disable'}
        return subprocess.run([BASH, str(INNER)], env=env, capture_output=True, text=True, timeout=60)

    def created(self):
        if not self.log.exists():
            return []
        return [l for l in self.log.read_text().splitlines() if l.startswith('CREATE DATABASE')]

    @unittest.skipUnless(BASH, 'bash required')
    def test_target_database_takes_the_backup_collation(self):
        self.inventory({'encoding': 'UTF8', 'collation': 'en_US.UTF-8', 'ctype': 'C.UTF-8'})
        r = self.run_inner()
        self.assertEqual(r.returncode, 7, r.stderr)
        self.assertEqual(self.created(), ["CREATE DATABASE agents_cloud_restored TEMPLATE template0 ENCODING 'UTF8' "
                                          "LC_COLLATE 'en_US.UTF-8' LC_CTYPE 'C.UTF-8'"])

    @unittest.skipUnless(BASH, 'bash required')
    def test_docker_image_collation_still_works(self):
        self.inventory({'encoding': 'UTF8', 'collation': 'en_US.utf8', 'ctype': 'en_US.utf8'})
        r = self.run_inner()
        self.assertEqual(r.returncode, 7, r.stderr)
        self.assertEqual(self.created(), ["CREATE DATABASE agents_cloud_restored TEMPLATE template0 ENCODING 'UTF8' "
                                          "LC_COLLATE 'en_US.utf8' LC_CTYPE 'en_US.utf8'"])

    @unittest.skipUnless(BASH, 'bash required')
    def test_last_key_without_trailing_comma(self):
        # Field order in the object does not matter; the last key has no comma.
        self.inventory(None, raw='{\n  "tables": [],\n  "database": {\n    "ctype": "C",\n    "collation": "C",\n    "encoding": "SQL_ASCII"\n  }\n}')
        r = self.run_inner()
        self.assertEqual(r.returncode, 7, r.stderr)
        self.assertEqual(self.created(), ["CREATE DATABASE agents_cloud_restored TEMPLATE template0 ENCODING 'SQL_ASCII' "
                                          "LC_COLLATE 'C' LC_CTYPE 'C'"])

    @unittest.skipUnless(BASH, 'bash required')
    def test_refuses_before_any_sql_when_a_field_is_unsafe_or_missing(self):
        for name, database in (('quote', {'encoding': 'UTF8', 'collation': "en_US.utf8' TEMPLATE x --", 'ctype': 'C'}),
                               ('space', {'encoding': 'UTF8', 'collation': 'en US', 'ctype': 'C'}),
                               ('missing', {'encoding': 'UTF8', 'collation': 'C'}),
                               ('empty', {'encoding': '', 'collation': 'C', 'ctype': 'C'})):
            with self.subTest(name):
                if self.log.exists():
                    self.log.unlink()
                self.inventory(database)
                r = self.run_inner()
                self.assertNotEqual(r.returncode, 0)
                self.assertNotEqual(r.returncode, 7, 'the restore must not be reached')
                self.assertEqual(self.created(), [])
                self.assertIn('inventory.json: database', r.stderr)

    @unittest.skipUnless(BASH, 'bash required')
    def test_nested_database_keys_are_ignored(self):
        # Only the top-level "database" object counts, not a deeper key of the same name.
        raw = ('{\n  "catalog": {\n    "database": {\n      "collation": "evil"\n    }\n  },\n'
               '  "database": {\n    "encoding": "UTF8",\n    "collation": "C.UTF-8",\n    "ctype": "C.UTF-8"\n  }\n}')
        self.inventory(None, raw=raw)
        r = self.run_inner()
        self.assertEqual(r.returncode, 7, r.stderr)
        self.assertEqual(self.created(), ["CREATE DATABASE agents_cloud_restored TEMPLATE template0 ENCODING 'UTF8' "
                                          "LC_COLLATE 'C.UTF-8' LC_CTYPE 'C.UTF-8'"])

    def test_no_hard_coded_locale_left(self):
        self.assertNotIn("LC_COLLATE 'en_US.utf8'", INNER.read_text())

    def test_fenced_restore_names_the_source_execution_key(self):
        # OPS-05 K5 Q5a: restore --mode fenced has no default disposition.
        text = INNER.read_text()
        restore = text[text.index('control-plane-recovery restore'):]
        restore = restore[:restore.index('> $d/restore.json')]
        self.assertIn('--mode fenced --source-execution-key retained', restore)


if __name__ == '__main__':
    unittest.main()
