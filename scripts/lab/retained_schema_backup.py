#!/usr/bin/env python3
"""Root-only lab schema backup and independent isolated PostgreSQL restore proof."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import time
import urllib.parse
import uuid

SCHEMA = 'node_smoke_614ebe8acf34'
DATABASE = 'agents_cloud_test'
LIMIT = 16 << 20


def require(value, message):
    if not value:
        raise RuntimeError(message)


def protected_dir(path):
    path = Path(path)
    require(path.is_absolute(), 'absolute protected path required')
    for p in (path, *path.parents):
        s = p.lstat()
        require(stat.S_ISDIR(s.st_mode) and s.st_uid == 0 and not s.st_mode & 0o022,
                'unsafe directory ancestry')


def private_read(path):
    path = Path(path)
    protected_dir(path.parent)
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    try:
        s = os.fstat(fd)
        require(stat.S_ISREG(s.st_mode) and s.st_uid == 0 and s.st_nlink == 1 and
                stat.S_IMODE(s.st_mode) == 0o600 and s.st_size <= LIMIT, 'unsafe private input')
        raw = os.read(fd, LIMIT + 1)
        require(len(raw) == s.st_size, 'input changed')
        return raw
    finally:
        os.close(fd)


def write_private_json(path, value):
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, 'w') as f:
        json.dump(value, f, sort_keys=True)
        f.write('\n'); f.flush(); os.fsync(f.fileno())
    fd = os.open(Path(path).parent, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try: os.fsync(fd)
    finally: os.close(fd)


def connection(raw):
    u = urllib.parse.urlsplit(raw.decode().strip())
    q = urllib.parse.parse_qs(u.query, strict_parsing=True)
    require(u.scheme in ('postgres', 'postgresql') and u.hostname == '127.0.0.1' and
            u.port == 5432 and u.path == '/' + DATABASE and not u.fragment,
            'wrong retained database endpoint')
    require(set(q) <= {'search_path', 'sslmode'} and q.get('search_path') == [SCHEMA]
            and len(q.get('sslmode', ['prefer'])) == 1, 'wrong isolated search path')
    sslmode = q.get('sslmode', ['prefer'])[0]
    require(sslmode in ('disable', 'allow', 'prefer', 'require', 'verify-ca', 'verify-full'), 'invalid TLS mode')
    require(u.username and u.password is not None, 'explicit database credentials required')
    return {'PGHOST': u.hostname, 'PGPORT': '5432', 'PGDATABASE': DATABASE,
            'PGUSER': urllib.parse.unquote(u.username), 'PGPASSWORD': urllib.parse.unquote(u.password),
            'PGSSLMODE': sslmode, 'PGCONNECT_TIMEOUT': '5'}


def inventory_sql(snapshot=None):
    # No payload leaves PostgreSQL. Bound aggregation before computing sorted row hashes.
    prefix = 'BEGIN ISOLATION LEVEL REPEATABLE READ READ ONLY;\n'
    if snapshot:
        require(re.fullmatch(r'[0-9A-Fa-f-]{1,80}', snapshot), 'invalid snapshot')
        prefix += "SET TRANSACTION SNAPSHOT '" + snapshot + "';\n"
    prefix += "SET LOCAL statement_timeout='30s';\nSET LOCAL search_path=pg_catalog;\nSET LOCAL timezone='UTC';\nSET LOCAL datestyle='ISO, YMD';\n"
    return prefix + f"""
SELECT json_build_object('kind','catalog','value',json_build_object(
 'database',(SELECT json_build_object('encoding',encoding,'collation',datcollate,'ctype',datctype,'provider',datlocprovider) FROM pg_database WHERE datname=current_database()),
 'relations',(SELECT json_agg(x ORDER BY x.name) FROM (SELECT c.relname name,c.relkind kind,c.relpersistence persistence FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace WHERE n.nspname='{SCHEMA}' AND c.relkind IN ('r','p','S','v','m','f')) x),
 'columns',(SELECT json_agg(x ORDER BY x.relation,x.position) FROM (SELECT c.relname relation,a.attnum position,a.attname name,format_type(a.atttypid,a.atttypmod) type,a.attnotnull notnull,a.attidentity identity,a.attgenerated generated,pg_get_expr(d.adbin,d.adrelid) default_expression FROM pg_attribute a JOIN pg_class c ON c.oid=a.attrelid JOIN pg_namespace n ON n.oid=c.relnamespace LEFT JOIN pg_attrdef d ON d.adrelid=c.oid AND d.adnum=a.attnum WHERE n.nspname='{SCHEMA}' AND c.relkind IN ('r','p','v') AND a.attnum>0 AND NOT a.attisdropped) x),
 'constraints',(SELECT json_agg(x ORDER BY x.relation,x.name) FROM (SELECT c.relname relation,k.conname name,pg_get_constraintdef(k.oid) definition FROM pg_constraint k JOIN pg_class c ON c.oid=k.conrelid JOIN pg_namespace n ON n.oid=c.relnamespace WHERE n.nspname='{SCHEMA}') x),
 'functions',(SELECT json_agg(x ORDER BY x.identity) FROM (SELECT p.proname || '(' || pg_get_function_identity_arguments(p.oid) || ')' identity,pg_get_functiondef(p.oid) definition FROM pg_proc p JOIN pg_namespace n ON n.oid=p.pronamespace WHERE n.nspname='{SCHEMA}') x),
 'triggers',(SELECT json_agg(x ORDER BY x.relation,x.name) FROM (SELECT c.relname relation,t.tgname name,pg_get_triggerdef(t.oid) definition,t.tgenabled enabled FROM pg_trigger t JOIN pg_class c ON c.oid=t.tgrelid JOIN pg_namespace n ON n.oid=c.relnamespace WHERE n.nspname='{SCHEMA}' AND NOT t.tgisinternal) x),
 'sequences',(SELECT json_agg(x ORDER BY x.name) FROM (SELECT c.relname name,s.seqstart,s.seqincrement,s.seqmax,s.seqmin,s.seqcache,s.seqcycle FROM pg_sequence s JOIN pg_class c ON c.oid=s.seqrelid JOIN pg_namespace n ON n.oid=c.relnamespace WHERE n.nspname='{SCHEMA}') x),
 'views',(SELECT json_agg(x ORDER BY x.name) FROM (SELECT c.relname name,pg_get_viewdef(c.oid,false) definition,ARRAY(SELECT option FROM unnest(c.reloptions) option ORDER BY option) options FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace WHERE n.nspname='{SCHEMA}' AND c.relkind='v') x),
 'indexes',(SELECT json_agg(x ORDER BY x.indexname) FROM (SELECT indexname,indexdef FROM pg_indexes WHERE schemaname='{SCHEMA}') x)
))::jsonb;
SELECT CASE WHEN count(*) BETWEEN 1 AND 512 AND bool_and(c.relkind IN ('r','i','S','v')) THEN 'inventory_supported' ELSE 'inventory_unsupported' END FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace WHERE n.nspname='{SCHEMA}';
SELECT format($q$SELECT json_build_object('kind','table','name',%L,'rows',count(*),'sha256',CASE WHEN coalesce(max(total),0)<=67108864 THEN encode(sha256(convert_to(coalesce(string_agg(j,E'\\n' ORDER BY j COLLATE "C") FILTER (WHERE total<=67108864),''),'UTF8')),'hex') ELSE NULL END) FROM (SELECT j,sum(octet_length(j)) OVER () total FROM (SELECT row_to_json(t)::text j FROM %I.%I t) data) rows$q$,c.relname,n.nspname,c.relname) FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace WHERE n.nspname='{SCHEMA}' AND c.relkind='r' ORDER BY c.relname;
\\gexec
SELECT format('SELECT json_build_object(''kind'',''sequence'',''name'',%L,''last_value'',last_value,''is_called'',is_called) FROM %I.%I',c.relname,n.nspname,c.relname) FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace WHERE n.nspname='{SCHEMA}' AND c.relkind='S' ORDER BY c.relname;
\\gexec
COMMIT;
"""


def canonical_inventory(raw):
    require(len(raw) <= LIMIT, 'inventory exceeds bound')
    lines = raw.decode().splitlines()
    require(lines.count('inventory_supported') == 1, 'unsupported schema inventory')
    values = [json.loads(line) for line in lines if line.startswith('{')]
    require(values and values[0]['kind'] == 'catalog', 'catalog proof missing')
    require(any(v['kind'] == 'table' for v in values), 'table proof missing')
    for v in values:
        if v['kind'] == 'table':
            require(re.fullmatch('[0-9a-f]{64}', v.get('sha256') or ''), 'table exceeds verification bound')
    return json.dumps(values, sort_keys=True, separators=(',', ':')).encode()


class Backup:
    def __init__(self, server, output, tools, local_peer_maintenance=False):
        require(os.geteuid() == 0, 'root required')
        self.output = Path(output)
        protected_dir(self.output.parent)
        require(os.statvfs(self.output.parent).f_bavail * os.statvfs(self.output.parent).f_frsize >= 1 << 30, 'insufficient backup disk headroom')
        os.umask(0o077)
        self.output.mkdir(mode=0o700)  # Never reuse or overwrite an attempt.
        cfg = json.loads(private_read(server))
        self.env = {'PATH': '/usr/bin:/bin', 'LANG': 'C', 'PGOPTIONS': '-c standard_conforming_strings=on', **connection(private_read(cfg['database_url_file']))}
        self.tools = {}
        for name in ('psql', 'pg_dump', 'pg_restore'):
            path = Path(tools) / name
            protected_dir(path.parent)
            s = path.lstat()
            require(stat.S_ISREG(s.st_mode) and s.st_uid == 0 and not s.st_mode & 0o022 and s.st_mode & 0o111, 'unsafe PostgreSQL tool')
            self.tools[name] = str(path)
        self.peer = local_peer_maintenance
        if self.peer:
            path = Path('/usr/sbin/runuser')
            protected_dir(path.parent)
            st = path.lstat()
            require(stat.S_ISREG(st.st_mode) and st.st_uid == 0 and not st.st_mode & 0o022 and st.st_mode & 0o111, 'unsafe peer launcher')
        self.target = 'ac_restore_' + uuid.uuid4().hex
        self.stage = 'initialized'
        self.receipt = {'version': 1, 'schema': SCHEMA, 'database': DATABASE,
                        'restore_database': self.target, 'maintenance_mode': 'local-peer-postgres' if self.peer else 'original-role', 'validated': False, 'restore_removed': False}
        self.deadline = time.monotonic() + 240

    def run(self, tool, args, data=None, database=None):
        timeout = min(60, self.deadline - time.monotonic())
        require(timeout > 0, 'backup deadline exceeded')
        env = dict(self.env)
        if database:
            env['PGDATABASE'] = database
        def limits():
            import resource
            resource.setrlimit(resource.RLIMIT_FSIZE, (512 << 20, 512 << 20))
        p = subprocess.run([self.tools[tool], *args], input=data, stdout=subprocess.PIPE,
                           stderr=subprocess.DEVNULL, env=env, timeout=timeout, check=False, preexec_fn=limits)
        require(p.returncode == 0 and len(p.stdout) <= LIMIT, 'database tool failed')
        return p.stdout

    def sql(self, sql, database=None):
        return self.run('psql', ['-X', '-qAt', '-v', 'ON_ERROR_STOP=1'], sql.encode(), database)

    def maintenance(self, sql):
        if not self.peer:
            return self.sql(sql, 'postgres')
        timeout = min(30, self.deadline - time.monotonic())
        require(timeout > 0, 'maintenance deadline exceeded')
        # No app credential reaches the maintenance process. This explicitly
        # selects local Unix peer postgres, never TCP or password authentication.
        p = subprocess.run(['/usr/sbin/runuser', '--user', 'postgres', '--',
                            self.tools['psql'], '-X', '-qAt', '-v', 'ON_ERROR_STOP=1',
                            '--host=/var/run/postgresql', '--port=5432',
                            '--username=postgres', '--dbname=postgres', '--no-password'],
                           input=sql.encode(), stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                           env={'PATH': '/usr/bin:/bin', 'LANG': 'C', 'PGCONNECT_TIMEOUT': '5', 'PGPASSFILE': '/dev/null', 'PGSERVICEFILE': '/dev/null', 'PGOPTIONS': '-c standard_conforming_strings=on'},
                           timeout=timeout, check=False)
        require(p.returncode == 0 and len(p.stdout) <= LIMIT, 'local peer maintenance failed')
        return p.stdout

    def verify_maintenance(self):
        role = self.sql('SELECT current_user;').decode().strip()
        require(role == self.env['PGUSER'], 'source role changed')
        # Bind both connections to the same running cluster and exact source DB.
        fingerprint = "SELECT json_build_array(oid,current_setting('server_version_num'),current_setting('port'),extract(epoch FROM pg_postmaster_start_time())) FROM pg_database WHERE datname='" + DATABASE + "';"
        require(self.sql(fingerprint).strip() == self.maintenance(fingerprint).strip(), 'maintenance cluster differs')
        if self.peer:
            require(self.maintenance("SELECT current_user='postgres' AND session_user='postgres' AND rolsuper FROM pg_roles WHERE rolname=current_user;").strip() == b't', 'local peer authority mismatch')
        else:
            require(self.sql('SELECT rolcreatedb OR rolsuper FROM pg_roles WHERE rolname=current_user;').strip() == b't', 'original role cannot create validation database; explicit peer maintenance required')
        self.receipt['restore_owner'] = role
        self.owner_sql = '"' + role.replace('"', '""') + '"'
        self.owner_literal = "'" + role.replace("'", "''") + "'"

    def save_receipt(self):
        self.receipt['stage'] = self.stage
        write_private_json(self.output / 'receipt.json', self.receipt)

    def execute(self):
        control = None
        created_oid = None
        try:
            self.stage = 'maintenance_preflight'
            self.verify_maintenance()
            self.stage = 'snapshot'
            control = subprocess.Popen([self.tools['psql'], '-X', '-qAt', '-v', 'ON_ERROR_STOP=1'],
                                       stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, env=self.env)
            control.stdin.write(b"BEGIN ISOLATION LEVEL REPEATABLE READ READ ONLY; SET LOCAL idle_in_transaction_session_timeout='240s'; SELECT pg_export_snapshot();\n")
            control.stdin.flush()
            import select
            require(select.select([control.stdout], [], [], 10)[0], 'snapshot timeout')
            snapshot = control.stdout.readline(128).decode().strip()
            require(re.fullmatch(r'[0-9A-Fa-f-]{1,80}', snapshot), 'snapshot unavailable')
            self.stage = 'original_inventory'
            original = canonical_inventory(self.sql(inventory_sql(snapshot)))
            self.stage = 'dump'
            dump = self.output / 'schema.dump'
            # pg_dump owns a coherent read-only snapshot shared with the inventory.
            self.run('pg_dump', ['--format=custom', '--schema=' + SCHEMA, '--snapshot=' + snapshot, '--file=' + str(dump)])
            os.chmod(dump, 0o600)
            with open(dump, 'rb') as f:
                digest = hashlib.file_digest(f, 'sha256').hexdigest()
                os.fsync(f.fileno())
            self.receipt.update(dump_sha256=digest, dump_bytes=dump.stat().st_size,
                                inventory_sha256=hashlib.sha256(original).hexdigest())
            control.stdin.write(b'ROLLBACK;\n\\q\n'); control.stdin.flush(); require(control.wait(timeout=10) == 0, 'snapshot close failed')
            control.stdin.close(); control.stdout.close()
            control = None
            self.stage = 'create_restore_database'
            # Persist intended namespace before the only create mutation; never retry uncertain create.
            intent = self.output / 'restore-intent.json'
            write_private_json(intent, {'database': self.target, 'owner': self.receipt['restore_owner']})
            self.maintenance('CREATE DATABASE "' + self.target + '" OWNER ' + self.owner_sql + ' TEMPLATE template0;')
            created_oid = self.maintenance("SELECT oid FROM pg_database WHERE datname='" + self.target + "' AND pg_get_userbyid(datdba)=" + self.owner_literal + ";").decode().strip()
            require(re.fullmatch('[0-9]+', created_oid), 'created database OID missing')
            self.receipt['restore_oid'] = created_oid
            write_private_json(self.output / 'restore-created.json', {'database': self.target, 'oid': created_oid, 'owner': self.receipt['restore_owner']})
            self.stage = 'restore'
            self.run('pg_restore', ['--exit-on-error', '--single-transaction', '--no-owner', '--no-privileges', '--dbname=' + self.target, str(dump)], database=self.target)
            self.stage = 'verify_restore'
            restored = canonical_inventory(self.sql(inventory_sql(), self.target))
            require(original == restored, 'restored catalog or data differs')
            self.receipt['restore_verified'] = True
        finally:
            if control:
                control.terminate()
                try: control.wait(timeout=5)
                except subprocess.TimeoutExpired: control.kill(); control.wait(timeout=5)
                control.stdin.close(); control.stdout.close()
            try:
                if created_oid:
                    # Cleanup gets a separate bounded budget even when validation timed out.
                    self.deadline = time.monotonic() + 20
                    current = self.maintenance("SELECT oid FROM pg_database WHERE datname='" + self.target + "' AND pg_get_userbyid(datdba)=" + self.owner_literal + ";").decode().strip()
                    require(current == created_oid, 'restore database identity changed; refusing drop')
                    self.maintenance('DROP DATABASE "' + self.target + '";')
                    require(self.maintenance("SELECT count(*) FROM pg_database WHERE datname='" + self.target + "';").strip() == b'0', 'restore removal unverified')
                    self.receipt['restore_removed'] = True
            except Exception:
                self.receipt['restore_cleanup_uncertain'] = True
            finally:
                self.receipt['validated'] = bool(self.receipt.get('restore_verified') and self.receipt['restore_removed'])
                self.save_receipt()
            if created_oid:
                require(self.receipt['restore_removed'], 'restore cleanup incomplete')
        return self.receipt


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--server-config', required=True)
    p.add_argument('--output', required=True)
    p.add_argument('--postgres-bin', required=True)
    p.add_argument('--local-peer-maintenance', action='store_true', help='explicit local postgres peer only for isolated database lifecycle')
    args = p.parse_args()
    try:
        result = Backup(args.server_config, args.output, args.postgres_bin, args.local_peer_maintenance).execute()
    except Exception:
        raise SystemExit('retained schema backup refused or incomplete; inspect protected receipt')
    print(json.dumps(result, sort_keys=True))


if __name__ == '__main__':
    main()
