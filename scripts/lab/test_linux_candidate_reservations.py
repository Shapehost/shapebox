"""LNX-15 reservation assertions against a disposable, socket-only PostgreSQL."""
import ast
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest

from linux_product_fixture import check


def candidate_sql(schema, pg):
    """Use the actual smoke wrapper without invoking the installer or lab runner."""
    source = Path(__file__).with_name('service_split_smoke.py')
    nodes = list(ast.walk(ast.parse(source.read_text())))
    sql = next(n for n in nodes if isinstance(n, ast.FunctionDef) and n.name == 'sql')
    launch, = (n for n in nodes if isinstance(n, ast.Call) and
               isinstance(n.func, ast.Name) and n.func.id == 'run_linux_product')
    wrapper, = (kw.value for kw in launch.keywords if kw.arg == 'sql')
    scope = dict(pg=pg, subprocess=subprocess, schema=schema, require=check)
    exec(compile(ast.Module(body=[sql], type_ignores=[]), str(source), 'exec'), scope)
    return eval(compile(ast.Expression(wrapper), str(source), 'eval'), scope)


def reservation_statements():
    source = Path(__file__).with_name('linux_product_fixture.py')
    for call in ast.walk(ast.parse(source.read_text())):
        if not (isinstance(call, ast.Call) and isinstance(call.func, ast.Name) and call.func.id == 'sql'):
            continue
        if 'FROM machine_reservations' in ast.unparse(call) or 'JOIN machine_reservations' in ast.unparse(call):
            yield eval(compile(ast.Expression(call.args[0]), str(source), 'eval'),
                       dict(stop_id='stop', create_id='create'))


class CandidateSQLTests(unittest.TestCase):
    def test_candidate_uses_only_owned_schema(self):
        # Also runs in source CI without PostgreSQL server tools.
        from unittest.mock import patch
        with patch.object(subprocess, 'run', return_value=subprocess.CompletedProcess([], 0, b'')) as run:
            sql = candidate_sql('node_smoke_0123456789ab', {})
            statements = list(reservation_statements())
            self.assertEqual(len(statements), 5)
            for statement in statements:
                sql(statement)
                args = run.call_args.args[0]
                self.assertIn('ON_ERROR_STOP=1', args)
                self.assertEqual(args[args.index('-c') + 1], 'SET search_path TO node_smoke_0123456789ab; ' + statement)
            run.return_value.returncode = 1
            with self.assertRaisesRegex(RuntimeError, 'Owned test schema operation failed'):
                sql(statements[0])

    @unittest.skipUnless(os.geteuid() and all(shutil.which(x) for x in ('initdb','pg_ctl','psql')),
                         'needs local PostgreSQL server tools as a non-root user')
    def test_reservation_assertions_in_private_cluster(self):
        # No inherited libpq settings, listening TCP socket or existing data directory.
        with tempfile.TemporaryDirectory(dir='/tmp') as root:
            data = str(Path(root) / 'data')
            pg = dict(PATH=os.environ['PATH'], HOME=root, LC_ALL='C', PGHOST=root,
                      PGDATABASE='postgres', PGUSER='candidate')
            def tool(*args):
                subprocess.run(args, env=pg, check=True, capture_output=True, timeout=45)
            tool('initdb', '-D', data, '-U', 'candidate', '--auth-local=trust', '--auth-host=reject', '--no-sync')
            try:
                tool('pg_ctl', '-D', data, '-l', root+'/server.log', '-o', "-h '' -k "+root, '-w', '-t', '20', 'start')
                self.check_reservations(candidate_sql('node_smoke_0123456789ab', pg))
            finally:
                # A failed startup wait can leave a running server behind.
                if (Path(data) / 'postmaster.pid').exists():
                    tool('pg_ctl', '-D', data, '-m', 'fast', '-w', '-t', '20', 'stop')

    def check_reservations(self, sql):
        statements = list(reservation_statements())
        admission, = (s for s in statements if 'negative admission' in s)
        recovery, = (s for s in statements if 'recovery released' in s)
        stop, = (s for s in statements if 'stop authority' in s)
        cleanup = [s for s in statements if 'candidate reservation retained' in s]
        self.assertEqual(len(cleanup), 2)
        def refused(statement):
            with self.assertRaisesRegex(RuntimeError, 'Owned test schema operation failed'):
                sql(statement)

        # A conflicting public table must never influence results, even if the
        # owned table disappears. Keep just the columns read by the fixture.
        sql("""CREATE SCHEMA node_smoke_0123456789ab;
            CREATE TABLE machine_reservations(machine_id text PRIMARY KEY, released_at timestamptz, compute_released_at timestamptz);
            CREATE TABLE public.machine_reservations (LIKE machine_reservations);
            INSERT INTO public.machine_reservations VALUES ('unrelated', NULL, NULL);
            CREATE TABLE machine_stops(machine_id text, operation_id text, create_operation_id text, completed_at timestamptz);
            CREATE TABLE operations(id text, status text);""")
        sql(admission)
        sql("INSERT INTO machine_reservations VALUES ('first', NULL, NULL), ('peer', NULL, NULL)")
        refused(admission)
        sql(recovery)
        for statement in cleanup:
            refused(statement)
        sql("""INSERT INTO machine_stops VALUES ('first','stop','create',now());
               INSERT INTO operations VALUES ('stop','succeeded')""")
        refused(stop)
        sql("UPDATE machine_reservations SET compute_released_at=now() WHERE machine_id='first'")
        sql(stop)
        sql("UPDATE machine_reservations SET released_at=now() WHERE machine_id='first'")
        refused(stop)
        refused(recovery)
        for statement in cleanup:
            refused(statement)
        sql("UPDATE machine_reservations SET compute_released_at=now(), released_at=now() WHERE machine_id='peer'")
        refused(admission)
        for statement in cleanup:
            sql(statement)
        sql("DROP TABLE machine_reservations; DELETE FROM public.machine_reservations")
        refused(admission)


if __name__ == '__main__':
    unittest.main()
