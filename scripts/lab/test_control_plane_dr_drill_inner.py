"""The local drill's restore half takes the target database's encoding and
collation from the backup's inventory.json (scripts/lab/control_plane_dr_drill_inner.sh).

Runs the unchanged script with fake psql and control-plane-recovery binaries:
the fake recovery tool or fake control plane stops the drill. Managed-mode
cases supply synthetic role observations and check SQL and startup ordering.

  python3 -B -m unittest discover -s scripts/lab -p 'test_control_plane_dr_drill_inner.py'
"""
import hashlib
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
        for p in (self.d / 'backups/backup-1', self.d / 'target', self.bin, self.pg):
            p.mkdir(parents=True)
        (self.d / 'seed.json').write_text(json.dumps({'backup_manifest_sha256': 'a' * 64, 'schema': 'agents_cloud'}, indent=2) + '\n')
        (self.d / 'target/database-url').write_text('postgres://u:p@db:5432/shapebox_restored?search_path=test')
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

    def run_inner(self, pin="a" * 64, **overrides):
        env = {'PATH': '/usr/bin:/bin', 'SHAPEBOX_DR_DRILL_DIR': str(self.d), 'SHAPEBOX_DR_BIN': str(self.bin), 'SHAPEBOX_DR_PG_BIN': str(self.pg),
               'SHAPEBOX_TEST_RESTORE_DATABASE_URL': 'postgres://u:p@127.0.0.1:5433/postgres?sslmode=disable'}
        (self.d / 'source').mkdir(exist_ok=True)
        env.update(overrides)
        return subprocess.run([BASH, str(INNER), pin], env=env, capture_output=True, text=True, timeout=60)

    def created(self):
        if not self.log.exists():
            return []
        return [l for l in self.log.read_text().splitlines() if l.startswith('CREATE DATABASE')]

    @unittest.skipUnless(BASH, 'bash required')
    def test_refuse_source_or_bucket_environment(self):
        for key in ('SHAPEBOX_TEST_DATABASE_URL', 'SHAPEBOX_TEST_S3_SECRET_KEY', 'SHAPEBOX_TEST_S3_ENDPOINT'):
            for value in ('', 'private-test-only'):
                with self.subTest(key=key, empty=not value):
                    r = self.run_inner(**{key: value})
                    self.assertNotEqual(r.returncode, 0)
                    self.assertEqual(r.stderr.strip(), 'unexpected source or bucket environment')
                    self.assertFalse(self.log.exists())

    @unittest.skipUnless(BASH, 'bash required')
    def test_seed_and_target_must_agree(self):
        self.inventory({'encoding': 'UTF8', 'collation': 'C', 'ctype': 'C'})
        (self.d / 'target/database-url').write_text('postgres://u:p@db:5432/other?search_path=test')
        r = self.run_inner()
        self.assertNotEqual(r.returncode, 0)
        self.assertIn('unexpected drill target database', r.stderr)
        self.assertEqual(self.created(), [])

    @unittest.skipUnless(BASH, 'bash required')
    def test_target_database_takes_the_backup_collation(self):
        self.inventory({'encoding': 'UTF8', 'collation': 'en_US.UTF-8', 'ctype': 'C.UTF-8'})
        r = self.run_inner()
        self.assertEqual(r.returncode, 7, r.stderr)
        self.assertEqual(self.created(), ["CREATE DATABASE shapebox_restored TEMPLATE template0 ENCODING 'UTF8' "
                                          "LC_COLLATE 'en_US.UTF-8' LC_CTYPE 'C.UTF-8'"])

    @unittest.skipUnless(BASH, 'bash required')
    def test_docker_image_collation_still_works(self):
        self.inventory({'encoding': 'UTF8', 'collation': 'en_US.utf8', 'ctype': 'en_US.utf8'})
        r = self.run_inner()
        self.assertEqual(r.returncode, 7, r.stderr)
        self.assertEqual(self.created(), ["CREATE DATABASE shapebox_restored TEMPLATE template0 ENCODING 'UTF8' "
                                          "LC_COLLATE 'en_US.utf8' LC_CTYPE 'en_US.utf8'"])

    @unittest.skipUnless(BASH, 'bash required')
    def test_last_key_without_trailing_comma(self):
        # Field order in the object does not matter; the last key has no comma.
        self.inventory(None, raw='{\n  "tables": [],\n  "database": {\n    "ctype": "C",\n    "collation": "C",\n    "encoding": "SQL_ASCII"\n  }\n}')
        r = self.run_inner()
        self.assertEqual(r.returncode, 7, r.stderr)
        self.assertEqual(self.created(), ["CREATE DATABASE shapebox_restored TEMPLATE template0 ENCODING 'SQL_ASCII' "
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
        self.assertEqual(self.created(), ["CREATE DATABASE shapebox_restored TEMPLATE template0 ENCODING 'UTF8' "
                                          "LC_COLLATE 'C.UTF-8' LC_CTYPE 'C.UTF-8'"])

    def managed(self, identity='t', after='t', target=None, role='managed',
                prefix='postgres://drill:private-test-only@127.0.0.1:5433', installed=b'{}\n',
                scratch=None, warning='', scratch_rc=0, restore_rc=0):
        self.inventory({'encoding': 'UTF8', 'collation': 'C', 'ctype': 'C'})
        destination = prefix + '/shapebox_restored?search_path=agents_cloud&sslmode=disable'
        (self.d / 'target/database-url').write_text(target or destination)
        self.fake(self.pg / 'psql', """
printf '%s\\n' "$@" >> "$LOG"
case "$*" in
  *"FROM pg_roles"*)
    case "$*" in
      *"-d postgres "*) printf '%s\\n' "$BEFORE" ;;
      *"-d shapebox_restored "*) printf '%s\\n' "$AFTER" ;;
      *) exit 30 ;;
    esac ;;
  *"CREATE DATABASE"*) exit 0 ;;
  *) exit 31 ;;
esac
""")
        (self.d / 'target/server.json').write_text('{"recovery_receipt_file":"restore-receipt.json"}')
        (self.d / 'target/restore-receipt.json').write_bytes(installed)
        seed = json.loads((self.d / 'seed.json').read_text())
        seed['inventory'] = dict(tables=12, rows=34, sequences=0)
        (self.d / 'seed.json').write_text(json.dumps(seed, indent=2) + '\n')
        check = dict(scratch_database='ac_backup_verify_' + 'b' * 32, tables=12, rows=34,
                     duration_ms=15, scratch_database_dropped=True)
        if scratch is not None:
            check.update(scratch)
        self.fake(self.bin / 'control-plane-recovery', r"""
printf '%s\n' "$1" >> "$LOG.commands"
[ -z "${PGPASSWORD+x}${SHAPEBOX_TEST_RESTORE_DATABASE_URL+x}" ] || exit 35
[ ! -e "$SHAPEBOX_DR_DRILL_DIR/source" ] || exit 36
case "$1" in
  verify-restore)
    [ "$2" = --backup-manifest-sha256 ] && [ "$3" = "$PIN" ] &&
      [ "$4" = --backup ] && [ "$5" = "$SHAPEBOX_DR_DRILL_DIR/backups/backup-1" ] &&
      [ "$6" = --scratch-database-url ] && [ "$(cat "$7")" = "postgres://drill:private-test-only@127.0.0.1:5433/postgres?sslmode=disable" ] &&
      [ "$8" = --postgres-bin ] && [ "$9" = "$SHAPEBOX_DR_PG_BIN" ] || exit 33
    printf '%s\n' "$SCRATCH"
    exit "$SCRATCH_RC" ;;
  verify-key-bundle) echo "{}" ;;
  restore) echo "{}"; printf '%s' "$WARNING" >&2; exit "$RESTORE_RC" ;;
  *) exit 34 ;;
esac
""")
        self.fake(self.bin / 'control-plane', 'touch "$LOG.started"\nexit 9\n')
        r = self.run_inner(SHAPEBOX_DR_ROLE=role, LOG=str(self.log), BEFORE=identity, AFTER=after,
                           PIN='a' * 64, SCRATCH=json.dumps(check, indent=2), WARNING=warning, SCRATCH_RC=str(scratch_rc),
                           RESTORE_RC=str(restore_rc),
                           SHAPEBOX_TEST_RESTORE_DATABASE_URL=prefix + '/postgres?sslmode=disable')
        self.assertNotIn('private-test-only', r.stdout + r.stderr)
        return r

    @unittest.skipUnless(BASH, 'bash required')
    def test_managed_role_verified_on_both_databases(self):
        r = self.managed()
        self.assertNotEqual(r.returncode, 0)  # fake control plane stops before serving
        self.assertTrue(Path(str(self.log) + '.started').exists(), r.stderr)
        self.assertEqual(Path(str(self.log) + '.commands').read_text().splitlines(),
                         ['verify-restore', 'verify-key-bundle', 'restore'])
        self.assertFalse(list((self.d / 'target').glob('scratch-url.*')))
        pinned = json.loads((self.d / 'target/server-pinned.json').read_text())
        self.assertEqual(pinned['recovery_receipt_sha256'], hashlib.sha256(b'{}\n').hexdigest())
        self.assertEqual(pinned['recovery_receipt_file'], 'restore-receipt.json')
        sql = self.log.read_text()
        self.assertEqual(sql.count('FROM pg_roles'), 2)
        self.assertIn('rolcreatedb AND NOT rolsuper', sql)
        self.assertIn('pg_auth_members', sql)
        self.assertIn('SELECT datdba', sql)
        self.assertEqual(len(self.created()), 1)

    @unittest.skipUnless(BASH, 'bash required')
    def test_managed_scratch_check_precedes_target_creation(self):
        for rc, change in [(1, {}), (0, {'scratch_database_dropped': False}), (0, {'tables': 13}),
                           (0, {'rows': 0}), (0, {'duration_ms': -1}), (0, {'scratch_database': 'postgres'}),
                           (0, {'extra': 1})]:
            with self.subTest(rc=rc, change=change):
                r = self.managed(scratch=change, scratch_rc=rc)
                self.assertNotEqual(r.returncode, 0)
                self.assertFalse(self.created())
                self.assertFalse(Path(str(self.log) + '.started').exists())
                self.assertFalse(list((self.d / 'target').glob('scratch-url.*')))
                self.assertEqual(set(Path(str(self.log) + '.commands').read_text().splitlines()), {'verify-restore'})

    @unittest.skipUnless(BASH, 'bash required')
    def test_restore_failure_with_receipt_requires_reconciliation(self):
        r = self.managed(restore_rc=1, warning='private-test-only')
        self.assertNotEqual(r.returncode, 0)
        self.assertIn('restore failed, keep target offline', r.stderr)
        self.assertEqual(Path(str(self.log) + '.commands').read_text().splitlines().count('restore'), 1)
        self.assertFalse(Path(str(self.log) + '.started').exists())

    @unittest.skipUnless(BASH, 'bash required')
    def test_postcommit_warning_blocks_startup_even_with_matching_receipt(self):
        r = self.managed(warning='warning: receipt cleanup sync failed private-test-only')
        self.assertNotEqual(r.returncode, 0)
        self.assertIn('keep target offline', r.stderr)
        self.assertEqual(Path(str(self.log) + '.commands').read_text().splitlines().count('restore'), 1)
        self.assertFalse(Path(str(self.log) + '.started').exists())
        self.assertFalse((self.d / 'target/server-pinned.json').exists())

    @unittest.skipUnless(BASH, 'bash required')
    def test_different_installed_receipt_stops_before_startup(self):
        r = self.managed(installed=b'{} ')
        self.assertNotEqual(r.returncode, 0)
        self.assertIn('restore receipt differs from CLI output', r.stderr)
        self.assertFalse(Path(str(self.log) + '.started').exists())
        self.assertFalse((self.d / 'target/server-pinned.json').exists())

    @unittest.skipUnless(BASH, 'bash required')
    def test_managed_role_requires_one_positive_result(self):
        for result in ('f', '', 't\nt', 'unknown'):
            with self.subTest(result=result):
                r = self.managed(identity=result)
                self.assertNotEqual(r.returncode, 0)
                self.assertIn('managed drill role not confirmed', r.stderr)
                self.assertEqual(self.created(), [])

    @unittest.skipUnless(BASH, 'bash required')
    def test_managed_role_cannot_change_after_restore(self):
        r = self.managed(after='f')
        self.assertNotEqual(r.returncode, 0)
        self.assertIn('managed drill role not confirmed', r.stderr)
        self.assertEqual(len(self.created()), 1)
        self.assertFalse(Path(str(self.log) + '.started').exists())

    @unittest.skipUnless(BASH, 'bash required')
    def test_managed_role_cannot_certify_another_target(self):
        base = 'postgres://drill:private-test-only@127.0.0.1:5433/shapebox_restored?search_path=agents_cloud&sslmode=disable'
        for target in (base.replace('drill:', 'postgres:'), base.replace('5433', '5434'),
                       base.replace('agents_cloud', 'other'), base + '&user=postgres'):
            r = self.managed(target=target)
            self.assertNotEqual(r.returncode, 0)
            self.assertIn('managed drill target mismatch', r.stderr)
            self.assertFalse(self.log.exists())

    @unittest.skipUnless(BASH, 'bash required')
    def test_managed_refuses_ambiguous_matching_urls_before_database_access(self):
        for endpoint in ('db,other:5433', 'db:0', 'db:65536', 'db:999999999999999999999',
                         'db:05433', 'db@other:5433', 'db?path:5433', 'db#fragment:5433'):
            with self.subTest(endpoint=endpoint):
                r = self.managed(prefix='postgres://drill:private-test-only@' + endpoint)
                self.assertNotEqual(r.returncode, 0)
                self.assertFalse(self.log.exists(), r.stderr)
        r = self.managed(prefix='postgres://drill:private-test-only%20@db:5433')
        self.assertNotEqual(r.returncode, 0)
        self.assertFalse(self.log.exists(), r.stderr)

    @unittest.skipUnless(BASH, 'bash required')
    def test_serving_time_requires_successful_https_probe(self):
        script = INNER.read_text()
        block = script[script.index('env -i SHAPEBOX_DR_PROBE='):script.index('marker=$(q ')]
        passed = '--- PASS: TestRecoveryDrillHTTPS (0.01s)'
        for line, rc, ok in [(passed, 0, True), (passed, 1, False), ('', 0, False),
                             ('--- SKIP: TestRecoveryDrillHTTPS (0.00s)', 0, False)]:
            with self.subTest(line=line, rc=rc):
                self.fake(self.bin / 'machines.test',
                          '[ "$SHAPEBOX_DR_PROBE" = 1 ] && [ -z "$PGPASSWORD" ] || exit 9\n'
                          f"echo '{line}'\nexit {rc}\n")
                result = subprocess.run([BASH, '-eu', '-c', 'ts() { echo measured; }\n' + block + 'echo "$t3"'],
                                        env=dict(PATH='/usr/bin:/bin', d=str(self.d), bin=str(self.bin),
                                                 PGPASSWORD='test-only'), text=True, capture_output=True, timeout=10)
                self.assertEqual(result.returncode == 0, ok)
                self.assertEqual(result.stdout, 'measured\n' if ok else '')

    @unittest.skipUnless(BASH, 'bash required')
    def test_bad_restored_state_never_publishes_success_evidence(self):
        # Exercise only the state queries and evidence gate. No listener or
        # service is needed. The fake exits successfully for an exact match.
        script = INNER.read_text()
        block = script[script.index('marker=$(q '):script.index('kill $cp; wait')]
        fake = """
q() {
    case "$1" in
      *"FROM projects WHERE id='project'"*) echo "$ORIGINAL" ;;
      *"FROM projects WHERE id='dr-after-backup'"*) echo "$MARKER" ;;
      *"FROM nodes WHERE state='Revoked'"*) echo "$REVOKED" ;;
      *"FROM node_certificates WHERE status='retired'"*) echo "$RETIRED" ;;
      *"FROM node_certificates"*) echo "$OTHER" ;;
      *"FROM auth_sessions WHERE id='dr-session'"*) echo "$SEED_SESSION" ;;
      *"FROM auth_sessions WHERE revoked_at IS NOT NULL"*) echo 1 ;;
      *"FROM auth_bootstrap"*) echo "$EXPIRED" ;;
      *"FROM nodes"*) echo 0 ;;
      *"FROM auth_sessions"*) echo 0 ;;
      *"FROM snapshot_publications"*) echo 1 ;;
      *) exit 30 ;;
    esac
}
"""
        good = dict(ORIGINAL='1', MARKER='0', REVOKED='1', RETIRED='1', OTHER='0', SEED_SESSION='1', EXPIRED='1')
        for change in [{}, {'ORIGINAL': '2'}] + [{k: '0' if v == '1' else '1'} for k, v in good.items()]:
            with self.subTest(change=change):
                r = subprocess.run([BASH, '-eu', '-c', fake + block], text=True, capture_output=True,
                                   env=dict(PATH='/usr/bin:/bin', **{**good, **change}), timeout=10)
                if not change:
                    self.assertEqual(r.returncode, 0, r.stderr)
                else:
                    self.assertNotEqual(r.returncode, 0)
                    self.assertIn('unexpected restored state', r.stderr)

    @unittest.skipUnless(BASH, 'bash required')
    def test_outer_requires_nonempty_result_after_success(self):
        script = INNER.with_name('control_plane_dr_drill.sh').read_text()
        block = script.split('status=${PIPESTATUS[0]}\n', 1)[1]
        fake = """
docker() {
    printf '%s' "$BODY"
    return "$RC"
}
"""
        pin = 'a' * 64
        source = {'node_ca_cert_sha256': 'b' * 64, 'node_ca_spki_sha256': 'c' * 64,
                  'execution_signing_public_key': 'A' * 43}
        target = {'node_ca_cert_sha256': 'd' * 64, 'node_ca_spki_sha256': 'e' * 64,
                  'execution_signing_public_key': 'B' * 42 + 'A'}
        seed = {'backup_manifest_sha256': pin, 'source_keys': source,
                'schema': 'dr_test', 'snapshot_at': '2026-01-01T00:00:00Z', 'inventory': dict(tables=1, rows=2)}
        (self.tmp / 'seed.json').write_text(json.dumps(seed))
        bundle = {'backup_manifest_sha256': pin, 'key_bundle': 'verified', 'keys': source}
        fencing = dict(revoked_nodes=1, retired_node_certificates=1, revoked_auth_sessions=1, expired_bootstrap_tokens=1)
        state = dict(post_backup_marker_rows=0, active_node_identities=0, unrevoked_sessions=0, restorable_publications=1)
        receipt = {'schema': seed['schema'], 'source_snapshot_at': seed['snapshot_at'],
                   'fencing': fencing, 'artifacts': dict(references=1, verified=1),
                   'backup_manifest_sha256': pin, 'completed': True, 'mode': 'fenced',
                   'source_execution_key': 'retained', 'source_keys': source, 'keys': target}
        refusals = {name: 'refused: restored installation receipt' for name in
                    ('impersonating_origin', 'tampered_receipt', 'missing_receipt', 'changed_receipt')}
        refusals.update({name: 'refused: restored installation keys' for name in ('source_keys', 'wrong_execution_key')})
        scratch = dict(scratch_database='ac_backup_verify_' + 'a' * 32, tables=1, rows=2,
                       duration_ms=0, scratch_database_dropped=True)
        api = dict(healthz='serving', readyz='ready')
        def document(kb=bundle, restored=receipt, observed=fencing, rows=state, probes=refusals,
                     managed=False, check=scratch, https=api):
            return json.dumps({'seed': seed, 'key_bundle_in_custody': kb, 'restore_receipt': restored,
                               'restored_https': https,
                               'startup_refusals': probes, 'managed_restore_role_verified': managed,
                               'scratch_verification': check if managed else None,
                               'observed_fencing': observed, 'restored_state': rows, 'pre_backup_project_rows': 1})
        valid = document()
        bad = ['{}', document(probes={}), document(managed=True), document(managed=0),
               document(probes=dict(refusals, source_keys=refusals['missing_receipt'])), document(dict(bundle, backup_manifest_sha256='f' * 64)),
               document({'key_bundle': 'verified', 'keys': source}), document(dict(bundle, keys={})),
               document(restored=dict(receipt, source_keys=target)),
               document(restored=dict(receipt, backup_manifest_sha256='f' * 64)),
               valid.replace('"completed": true', '"completed": false, "completed": true')]
        bad.extend(document(https=value) for value in (None, {}, {'healthz': 'serving'},
                                                      dict(api, readyz='database_unavailable'),
                                                      dict(api, healthz=True), dict(api, extra='ready')))
        bad.extend([document(restored=dict(receipt, schema='other')),
                    document(restored=dict(receipt, source_snapshot_at='other')),
                    document(restored=dict(receipt, artifacts=dict(references=1, verified=True))),
                    document(restored=dict(receipt, artifacts=dict(references=0, verified=0))),
                    document(observed=dict(fencing, expired_bootstrap_tokens=2)),
                    document(rows=dict(state, unrevoked_sessions=False)),
                    document(rows=dict(state, active_node_identities=1))])
        for field in fencing:
            for n in (0, 2, True):
                bad.append(document(restored=dict(receipt, fencing={**fencing, field: n})))
        for field in target:
            bad.append(document(restored=dict(receipt, keys={**target, field: source[field]})))
        for rc, body, role, passes in [
                ('1', 'partial', 'default', False), ('0', '', 'default', False),
                ('0', valid, 'default', True), ('0', valid, 'managed', False),
                ('0', document(managed=True), 'managed', True), ('0', valid, 'unknown', False),
        ] + [('0', item, 'default', False) for item in bad] + [
                ('0', document(managed=True, check=check), 'managed', False)
                for check in (None, {}, dict(scratch, tables=True), dict(scratch, rows=1),
                              dict(scratch, scratch_database_dropped=1), dict(scratch, duration_ms=False),
                              dict(scratch, scratch_database='postgres'))]:
            with self.subTest(rc=rc, body=body):
                (self.tmp / 'results.json').unlink(missing_ok=True)
                r = subprocess.run([BASH, '-eu', '-c', fake + block], text=True, capture_output=True,
                                   env=dict(PATH='/usr/bin:/bin', work=str(self.tmp), run='fake',
                                            repo=str(INNER.parents[2]), RC=rc, BODY=body, restore_role=role, status='0'), timeout=10)
                if passes:
                    self.assertEqual(r.returncode, 0, r.stderr)
                    self.assertEqual(r.stdout, body)
                else:
                    self.assertNotEqual(r.returncode, 0)
                    self.assertFalse((self.tmp / 'results.json').exists())
                    self.assertEqual(r.stdout, '')

    @unittest.skipUnless(BASH, 'bash required')
    def test_unknown_role_refused(self):
        r = self.managed(role='typo')
        self.assertNotEqual(r.returncode, 0)
        self.assertIn('unknown drill role', r.stderr)
        self.assertFalse(self.log.exists())

    @unittest.skipUnless(BASH, 'bash required')
    def test_disposable_runner_supplies_only_the_selected_target_login(self):
        # Run just the credential assembly with a shell function standing in
        # for the container command. The rest of the runner never executes.
        script = INNER.with_name('control_plane_dr_drill.sh').read_text()
        block = script[script.index('restore_user=postgres'):script.index('# Probe the private bucket')]
        fake = """
rand() { printf '%048d' 1; }
docker() {
    [[ $1 == exec && $2 == -i && $3 == dest && $4 == psql ]] || return 1
    cat > "$work/role.sql"
    return "$creation"
}
"""
        (self.tmp / 'secrets').mkdir()
        path = self.tmp / 'secrets/test.env'
        for mode, creation in [('test', 0), ('drill', 0), ('drill-managed', 0), ('drill-managed', 1)]:
            if path.exists():
                path.unlink()
            result = subprocess.run([BASH, '-eu', '-c', fake + block], text=True, capture_output=True,
                                    env=dict(PATH='/usr/bin:/bin', work=str(self.tmp), mode=mode, creation=str(creation),
                                             src_host='source', dst_host='dest', dst='dest', src_pw='src', dst_pw='admin', pgbin='pg',
                                             s3_key='key', s3_secret='secret'), timeout=10)
            if creation:
                self.assertNotEqual(result.returncode, 0)
                self.assertFalse(path.exists())
                continue
            self.assertEqual(result.returncode, 0, result.stderr)
            env = dict(row.split('=', 1) for row in path.read_text().splitlines())
            restore = (self.tmp / 'secrets/restore.env').read_text().splitlines()
            self.assertEqual(restore, [name + '=' + env[name] for name in
                                       ('SHAPEBOX_TEST_RESTORE_DATABASE_URL', 'SHAPEBOX_DR_ROLE')])
            sql = self.tmp / 'role.sql'
            if mode == 'drill-managed':
                self.assertIn('CREATE ROLE drill LOGIN NOSUPERUSER NOCREATEROLE CREATEDB', sql.read_text())
                self.assertIn("PASSWORD '%048d'" % 1, sql.read_text())
                self.assertNotIn('admin', path.read_text())
                self.assertEqual(env['SHAPEBOX_DR_ROLE'], 'managed')
                self.assertEqual(env['SHAPEBOX_TEST_RESTORE_DATABASE_URL'],
                                 'postgres://drill:%048d@dest:5432/postgres?sslmode=disable' % 1)
            else:
                self.assertFalse(sql.exists())
                self.assertEqual(env['SHAPEBOX_DR_ROLE'], 'default')
                self.assertEqual(env['SHAPEBOX_TEST_RESTORE_DATABASE_URL'],
                                 'postgres://postgres:admin@dest:5432/postgres?sslmode=disable')

    def test_no_hard_coded_locale_left(self):
        self.assertNotIn("LC_COLLATE 'en_US.utf8'", INNER.read_text())

    @unittest.skipUnless(BASH, 'bash required')
    def test_changed_manifest_pin_stops_before_provisioning(self):
        r = self.run_inner(pin='b' * 64)
        self.assertNotEqual(r.returncode, 0)
        self.assertIn('retained manifest pin mismatch', r.stderr)
        self.assertEqual(self.created(), [])

    @unittest.skipUnless(BASH, 'bash required')
    def test_missing_manifest_pin_stops_before_provisioning(self):
        (self.d / 'seed.json').write_text(json.dumps({'schema': 'agents_cloud'}, indent=2))
        r = self.run_inner()
        self.assertNotEqual(r.returncode, 0)
        self.assertIn('missing or ambiguous seed manifest pin', r.stderr)
        self.assertEqual(self.created(), [])

    @unittest.skipUnless(BASH and shutil.which('timeout'), 'bash and timeout required')
    def test_startup_refusals_require_exact_stage_and_output(self):
        script = INNER.read_text()
        probe = script[script.index('refusal() {'):script.index("sed 's#restore-receipt.json#tampered-receipt.json#'")]
        receipt = "control plane failed: restored installation receipt is missing, incomplete or does not match configuration\n"
        warning = "audit_role_split: off: the control plane's database role owns the audit tables and can disable their triggers; configure database_runtime_role and migration_database_url_file (docs/operator/audit.md#database-role-split)\n"
        keys = "control plane failed: restored installation keys are missing, do not match the restored metadata, or are the source installation's keys\n"
        self.fake(self.bin / 'control-plane', """printf '%s' "$OUT"
printf '%s' "$ERR" >&2
exit "$STATUS"
""")
        for name, message in [('source_keys', warning + keys), ('missing_receipt', receipt)]:
            for err, out, status, ok in [
                    (message, '', 1, True), (message.rstrip(), '', 1, False),
                    (message, 'extra', 1, False), (message, '', 0, False),
                    (message + 'unexpected private text', '', 1, False),
                    (keys, '', 1, False), (receipt + keys, '', 1, False)]:
                with self.subTest(name=name, err=err, out=out, status=status):
                    env = {'PATH': os.environ['PATH'], 'bin': str(self.bin), 'd': str(self.d),
                           'ERR': err, 'OUT': out, 'STATUS': str(status)}
                    r = subprocess.run([BASH, '-ec', probe + 'refusal "$1" unused', 'test', name],
                                       capture_output=True, text=True, timeout=30, env=env)
                    self.assertEqual(r.returncode == 0, ok, r.stderr)
                    self.assertNotIn('unexpected private text', r.stdout + r.stderr)
                    if not ok:
                        self.assertEqual(r.stdout, '')

    def test_fenced_restore_names_the_source_execution_key(self):
        # OPS-05 K5 Q5a: restore --mode fenced has no default disposition.
        text = INNER.read_text()
        for action in ('verify-key-bundle', 'restore'):
            self.assertIn('control-plane-recovery ' + action + ' --backup-manifest-sha256 "$pin"', text)
        restore = text[text.index('control-plane-recovery restore'):]
        restore = restore[:restore.index('> $d/restore.json')]
        self.assertIn('--mode fenced --source-execution-key retained', restore)


if __name__ == '__main__':
    unittest.main()
