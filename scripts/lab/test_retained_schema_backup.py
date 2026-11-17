import json
import os
from pathlib import Path
import tempfile
import unittest

import retained_schema_backup as backup


class ParsingTests(unittest.TestCase):
    def test_exact_connection_without_credential_output(self):
        good = b'postgresql://fixture:fixture@127.0.0.1:5432/agents_cloud_test?search_path=node_smoke_614ebe8acf34&sslmode=disable'
        self.assertEqual(backup.connection(good)['PGDATABASE'], backup.DATABASE)
        for bad in (good.replace(b'127.0.0.1', b'localhost'), good.replace(b'5432', b'5433'), good.replace(b'614ebe8acf34', b'000000000000'), good+b'&options=-cfoo'):
            with self.assertRaises(RuntimeError):
                backup.connection(bad)

    def test_inventory_requires_complete_bounded_hashes(self):
        raw = b'{"kind":"catalog","value":{}}\ninventory_supported\n{"kind":"table","name":"t","rows":0,"sha256":"'+b'a'*64+b'"}\n'
        self.assertTrue(backup.canonical_inventory(raw))
        for bad in (raw.replace(b'inventory_supported', b'inventory_unsupported'), raw.replace(b'"'+b'a'*64+b'"', b'null')):
            with self.assertRaises(RuntimeError):
                backup.canonical_inventory(bad)


@unittest.skipUnless(os.environ.get('AGENTS_SCHEMA_BACKUP_FIXTURE') == 'isolated-container', 'isolated PostgreSQL fixture only')
class PostgreSQLTests(unittest.TestCase):
    def setUp(self):
        self.assertTrue(Path('/.dockerenv').is_file())
        self.assertEqual(os.geteuid(), 0)
        self.root = Path(tempfile.mkdtemp(prefix='schema-backup-', dir='/run'))
        self.root.chmod(0o700)
        dsn = self.root/'database.url'
        dsn.write_text('postgresql://postgres:fixture-only@127.0.0.1:5432/agents_cloud_test?search_path='+backup.SCHEMA+'&sslmode=disable')
        dsn.chmod(0o600)
        self.config = self.root/'server.json'
        self.config.write_text(json.dumps({'database_url_file': str(dsn)})); self.config.chmod(0o600)
        self.tools = '/usr/lib/postgresql/17/bin'
        self.driver = backup.Backup(self.config, self.root/'setup', self.tools)
        self.driver.sql('CREATE DATABASE agents_cloud_test;', 'postgres')
        self.driver.sql('CREATE SCHEMA '+backup.SCHEMA+'; CREATE TABLE '+backup.SCHEMA+'.items(id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY, body text NOT NULL); INSERT INTO '+backup.SCHEMA+".items(body) VALUES ('one'),('two');")

    def tearDown(self):
        self.driver.sql('DROP DATABASE agents_cloud_test;', 'postgres')
        self.assertEqual(self.driver.sql("SELECT count(*) FROM pg_database WHERE datname LIKE 'ac_restore_%';", 'postgres').strip(), b'0')

    def test_actual_snapshot_restore_and_removal(self):
        # Sequence writes are not MVCC: suppress identity advancement in the
        # synthetic concurrent writer so this checks table snapshot isolation.
        class SnapshotFixture(backup.Backup):
            def run(this, tool, args, data=None, database=None):
                if tool == 'pg_dump':
                    this.sql('INSERT INTO '+backup.SCHEMA+".items(id,body) OVERRIDING SYSTEM VALUE VALUES (100,'after-snapshot');")
                return super().run(tool, args, data, database)
        d = SnapshotFixture(self.config, self.root/'success', self.tools)
        r = d.execute()
        self.assertTrue(r['validated']); self.assertTrue(r['restore_removed'])
        self.assertEqual(self.driver.sql('SELECT count(*) FROM '+backup.SCHEMA+'.items;').strip(), b'3')
        self.assertTrue((self.root/'success/schema.dump').is_file())
        self.assertEqual((self.root/'success/schema.dump').stat().st_mode & 0o777, 0o600)

    def test_actual_restore_failure_retains_dump_and_removes_target(self):
        self.driver.sql("CREATE FUNCTION public.fixture_external() RETURNS text LANGUAGE SQL AS $$SELECT 'external'::text$$; ALTER TABLE "+backup.SCHEMA+".items ALTER COLUMN body SET DEFAULT public.fixture_external();")
        d = backup.Backup(self.config, self.root/'failed', self.tools)
        with self.assertRaises(RuntimeError):
            d.execute()
        r = json.loads((self.root/'failed/receipt.json').read_text())
        self.assertFalse(r['validated']); self.assertTrue(r['restore_removed'])
        self.assertEqual(r['stage'], 'restore')
        self.assertTrue((self.root/'failed/schema.dump').is_file())

    def test_changed_oid_refuses_drop_and_marks_uncertain(self):
        d = backup.Backup(self.config, self.root/'changed', self.tools)
        real = d.sql
        oid_queries = 0
        def query(sql, database=None):
            nonlocal oid_queries
            if sql.startswith('SELECT oid FROM pg_database'):
                oid_queries += 1
                if oid_queries > 1:
                    return b'999999999\n'
            return real(sql, database)
        d.sql = query
        with self.assertRaises(RuntimeError): d.execute()
        r = json.loads((self.root/'changed/receipt.json').read_text())
        self.assertFalse(r['validated']); self.assertTrue(r['restore_cleanup_uncertain'])
        self.assertFalse(r['restore_removed'])
        # Fixture owns the synthetic database; production refuses this uncertainty.
        real('DROP DATABASE "'+d.target+'";', 'postgres')

    def test_real_non_createdb_role_with_explicit_local_peer(self):
        self.check_peer_role('fixture_app')

    def test_backslash_role_with_nonstandard_database_default(self):
        self.driver.sql('ALTER DATABASE postgres SET standard_conforming_strings=off;', 'postgres')
        try:
            self.check_peer_role(r'fixture\app')
        finally:
            self.driver.sql('ALTER DATABASE postgres RESET standard_conforming_strings;', 'postgres')

    def check_peer_role(self, role):
        quoted = '"' + role.replace('"', '""') + '"'
        # The fixture's Unix postgres connection must actually use peer auth.
        hba = Path(os.environ['PGDATA'])/'pg_hba.conf'
        hba.write_text('local all postgres peer\n'+hba.read_text())
        self.driver.sql('SELECT pg_reload_conf();', 'postgres')
        self.driver.sql('CREATE ROLE '+quoted+' LOGIN NOCREATEDB NOSUPERUSER; ALTER DATABASE agents_cloud_test OWNER TO '+quoted+';', 'postgres')
        try:
            self.driver.sql('ALTER SCHEMA '+backup.SCHEMA+' OWNER TO '+quoted+'; ALTER TABLE '+backup.SCHEMA+'.items OWNER TO '+quoted+';')
            dsn = self.root/'database.url'
            dsn.write_text(dsn.read_text().replace('postgres:fixture-only@',backup.urllib.parse.quote(role, safe='')+':fixture-only@'))
            denied = backup.Backup(self.config,self.root/'without-peer',self.tools)
            with self.assertRaises(RuntimeError): denied.execute()
            self.assertEqual(json.loads((self.root/'without-peer/receipt.json').read_text())['stage'],'maintenance_preflight')
            d = backup.Backup(self.config,self.root/'with-peer',self.tools,local_peer_maintenance=True)
            self.assertEqual(d.sql('SELECT rolcreatedb OR rolsuper FROM pg_roles WHERE rolname=current_user;').strip(),b'f')
            r = d.execute()
            self.assertTrue(r['validated']); self.assertTrue(r['restore_removed'])
            self.assertEqual(r['maintenance_mode'],'local-peer-postgres')
            self.assertEqual(r['restore_owner'],role)
            self.assertEqual(d.maintenance('SHOW standard_conforming_strings;').strip(),b'on')
            self.assertEqual(d.sql('SELECT rolcreatedb OR rolsuper FROM pg_roles WHERE rolname=current_user;').strip(),b'f')
            self.assertEqual(d.sql('SELECT count(*) FROM '+backup.SCHEMA+'.items;').strip(),b'2')
        finally:
            self.driver.sql('REASSIGN OWNED BY '+quoted+' TO postgres;')
            self.driver.sql('DROP ROLE '+quoted+';', 'postgres')

    def create_view(self):
        self.driver.sql('CREATE VIEW '+backup.SCHEMA+'.visible WITH (security_barrier=true,security_invoker=true) AS SELECT id,body FROM '+backup.SCHEMA+'.items WHERE id>0 WITH LOCAL CHECK OPTION;')

        self.driver.sql('CREATE VIEW '+backup.SCHEMA+'.runtime_clock AS SELECT clock_timestamp() AS observed_at;')

    def test_actual_view_restore(self):
        self.create_view()
        d = backup.Backup(self.config,self.root/'views',self.tools)
        r = d.execute()
        self.assertTrue(r['validated']); self.assertTrue(r['restore_removed'])
        self.assertEqual(d.sql('SELECT count(*) FROM '+backup.SCHEMA+'.visible;').strip(),b'2')

    def test_changed_view_definition_and_options_refused(self):
        self.create_view()
        original = backup.canonical_inventory(self.driver.sql(backup.inventory_sql()))
        for mode in ('definition','security','check_option'):
            with self.subTest(mode=mode):
                class ChangedView(backup.Backup):
                    def run(this, tool, args, data=None, database=None):
                        result = super().run(tool,args,data,database)
                        if tool == 'pg_restore':
                            if mode == 'definition':
                                sql = 'CREATE OR REPLACE VIEW '+backup.SCHEMA+'.visible WITH (security_barrier=true,security_invoker=true) AS SELECT id,body FROM '+backup.SCHEMA+'.items WHERE id>1 WITH LOCAL CHECK OPTION;'
                            elif mode == 'security':
                                sql = 'ALTER VIEW '+backup.SCHEMA+'.visible SET (security_invoker=false);'
                            else:
                                sql = 'ALTER VIEW '+backup.SCHEMA+'.visible SET (check_option=cascaded);'
                            this.sql(sql,database)
                        return result
                d = ChangedView(self.config,self.root/('view-'+mode),self.tools)
                with self.assertRaisesRegex(RuntimeError,'restored catalog or data differs'):
                    d.execute()
                r=json.loads((d.output/'receipt.json').read_text())
                self.assertFalse(r['validated']); self.assertTrue(r['restore_removed'])
                self.assertEqual(r['stage'],'verify_restore')
                self.assertEqual(backup.canonical_inventory(self.driver.sql(backup.inventory_sql())), original)

    def test_unsafe_parent_refused(self):
        p = self.root/'unsafe'; p.mkdir(); p.chmod(0o777)
        with self.assertRaises(RuntimeError): backup.Backup(self.config,p/'attempt',self.tools)


if __name__ == '__main__':
    unittest.main()
