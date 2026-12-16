"""Exercise the recovery inventory under narrow grants in a disposable cluster."""
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest

LAB = Path(__file__).resolve().parent
sys.path.insert(0, str(LAB))
from test_recovery_account_compare import fixture
import recovery_account_compare as tool


@unittest.skipUnless(os.geteuid() and all(shutil.which(x) for x in ('initdb', 'pg_ctl', 'psql')),
                     'requires local PostgreSQL tools and a non-root user')
class InventoryQuery(unittest.TestCase):
    def test_column_grants_and_filtered_reads(self):
        with tempfile.TemporaryDirectory() as root:
            data = str(Path(root) / 'data')
            env = dict(PATH=os.environ['PATH'], HOME=root, LC_ALL='C', PGHOST=data,
                       PGDATABASE='postgres', PGUSER='owner')

            def run(*cmd, check=True):
                return subprocess.run(cmd, check=check, env=env, capture_output=True, timeout=45)

            run('initdb', '-D', data, '-U', 'owner', '--auth-local=trust', '--auth-host=reject', '--no-sync')
            # PostgreSQL changes to its data directory before it creates
            # sockets. Use a constant option even when TMPDIR has spaces.
            try:
                run('pg_ctl', '-D', data, '-l', root+'/server.log', '-o', "-h '' -k .", '-w', '-t', '20', 'start')
                self.check_inventory(run)
            finally:
                if (Path(data) / 'postmaster.pid').exists():
                    run('pg_ctl', '-D', data, '-m', 'fast', '-w', '-t', '20', 'stop')

    def check_inventory(self, run):
        sql = ('psql', '-X', '-qAt', '-v', 'ON_ERROR_STOP=1')

        def export(kind='restored', check=True):
            return run(*sql, '-U', 'reviewer', '-v', 'kind='+kind, '-v', 'source_id='+'f'*64,
                       '-f', LAB/'recovery_account_inventory.sql', check=check)

        def refused():
            result = export(check=False)
            self.assertEqual(result.returncode, 3)
            self.assertFalse(result.stdout)

        run(*sql, '-f', LAB.parents[1]/'migrations/0003_auth.sql', '-c', """
            CREATE ROLE reviewer LOGIN;
            GRANT SELECT (id, disabled_at, platform_admin) ON auth_users TO reviewer;
            GRANT SELECT (id) ON projects TO reviewer;
            GRANT SELECT (user_id, project_id, role) ON project_memberships TO reviewer;""")
        refused()
        run(*sql, '-c', """
            INSERT INTO auth_users(id,email,password_hash,disabled_at,platform_admin) VALUES
            (repeat('b',32),'b@example.test','unused',null,true),
            (repeat('a',32),'a@example.test','unused',now(),false);""")
        self.assertEqual(json.loads(export().stdout), dict(fixture('restored'), projects=[], memberships=[]))
        run(*sql, '-c', """
            INSERT INTO projects(id,name) VALUES (repeat('d',32),'empty'),(repeat('c',32),'private');
            INSERT INTO project_memberships VALUES
            (repeat('c',32),repeat('b',32),'owner'),(repeat('c',32),repeat('a',32),'viewer');""")
        retained = json.loads(export('retained').stdout)
        self.assertEqual(retained, fixture('retained'))
        run(*sql, '-c', "UPDATE project_memberships SET role='admin' WHERE role='viewer'")
        counts = tool.compare(retained, json.loads(export().stdout))
        self.assertEqual({k: v for k, v in counts.items() if v}, {'changed_project_roles': 1})
        run(*sql, '-c', "ALTER TABLE projects ENABLE ROW LEVEL SECURITY")
        refused()
        run(*sql, '-c', """
            ALTER TABLE projects DISABLE ROW LEVEL SECURITY;
            INSERT INTO projects(id,name) SELECT md5(i::text),'large' FROM generate_series(1,65535) i;""")
        refused()
        run(*sql, '-c', "DELETE FROM projects WHERE name='large'; REVOKE SELECT (role) ON project_memberships FROM reviewer")
        refused()


if __name__ == '__main__':
    unittest.main()
