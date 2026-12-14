# Upgrade expiry query plan · 13 December 2026

[Migration 0100](../../migrations/0100_node_upgrade_unresolved.sql) added
the measured partial index on unresolved outcomes at `0b4837966` for the
[expiry worker](../../internal/machines/upgrade_expiry.go). The 64-row cap
limits updates, but PostgreSQL scanned all 100,000 outcomes to find eight
due grants in this fixture. A 16 KiB partial index let it read just the
16 unresolved entries and check the corresponding deadlines.

The [migration test](../../migrations/node_service_upgrades_integration_test.go)
verified the index definition on upgrade from 99. The [transaction tests](upgrade-storage-2026-12-13.md#results)
separately exercised lock contention, audit rollback and retries. The
measurements below compare the SQL before and after creating the same
index manually on schema 99.

## Local comparison

At `e9f734e76`, PostgreSQL 16.16 on Darwin arm64 ran the complete worker
SQL with `EXPLAIN (ANALYZE, BUFFERS, TIMING OFF)` and the real
[0099 triggers and constraints](../../migrations/0099_node_service_upgrades.sql).
The fixture used 1,000 node IDs, 100 synthetic installations per node and
one grant per installation. Exactly 99,984 outcomes already had an expiry
observation. Eight deadlines had elapsed without an observation and eight
were still in the future.

Each variant ran once to warm the cache, then three measured times in
separate transactions. Each execution returned eight rows, fired the
outcome transition trigger eight times and rolled back.

| Measurement | Migration 0099 | With partial index |
|---|---|---|
| Candidate outcome scan | Sequential, 99,984 rows filtered out | Index scan on `node_upgrade_unresolved` |
| Candidate outcome scan buffer hits per pass | 2,762 | 2 |
| Full statement buffer hits | 3,061 / 3,061 / 3,061 | 311 / 316 / 316 |
| Execution times in ms | 7.111 / 6.236 / 6.672 | 1.069 / 1.145 / 0.993 |
| Median execution time in ms | 6.672 | 1.069 |

Buffer hits count accesses to PostgreSQL shared buffers. Timings exclude
planning, Go work, audit writes and commit. The comparison used one local
cluster, no competing writers, stub identity tables and opaque fixture
bytes. It establishes a plan change for sparse outstanding work. Other
distributions, concurrent placement, index maintenance cost and installed
capacity still require separate measurement. The test stopped the socket-only
server and verified removal of its private directory.

## Reproduction

Save this block as a script and run it with Bash from the repository root
with PostgreSQL 16 tools on `PATH`. It reads both source files from the measured revision, starts a new
cluster without TCP listeners, and creates the comparison index only inside it.
Compare the candidate scan, total buffers and trigger counts. Planner
estimates and elapsed times may vary. A second disposable run of this
script reproduced both scan types and all eight rollback trials.

```bash
#!/bin/bash
set -euo pipefail
umask 077
unset PGHOST PGHOSTADDR PGPORT PGDATABASE PGUSER PGSERVICE PGOPTIONS
d=$(mktemp -d /tmp/sbexp.XXXXXXXX)
trap 'if [[ -f "$d/data/postmaster.pid" ]]; then pg_ctl -D "$d/data" -m fast -w stop || exit 1; fi; rm -rf "$d"; test ! -e "$d"; echo removed' EXIT
initdb --no-locale -E UTF8 -U postgres --auth-local=trust --auth-host=reject -D "$d/data" > "$d/initlog"
pg_ctl -D "$d/data" -l "$d/log" -o "-h '' -p 5432 -k $d" -w start
git show e9f734e76815aca3bef1a008f4a6fd5761c18666:migrations/0099_node_service_upgrades.sql > "$d/migration.sql"
git show e9f734e76815aca3bef1a008f4a6fd5761c18666:internal/machines/upgrade_expiry.go | sed -n '/WITH candidates AS MATERIALIZED/,/FROM recorded ORDER BY/p' | sed '1s/^.*`//; $s/`.*$/;/' > "$d/worker.sql"
cat > "$d/setup.sql" <<'SQL'
SET search_path=public,pg_temp;
CREATE TABLE nodes (id text PRIMARY KEY);
CREATE TABLE auth_users (id text PRIMARY KEY);
CREATE TABLE node_artifact_policies (id text PRIMARY KEY);
\i migration.sql
INSERT INTO nodes SELECT lpad(i::text,32,'0') FROM generate_series(1,1000) i;
INSERT INTO auth_users VALUES(repeat('a',32));
INSERT INTO node_artifact_policies VALUES(repeat('c',32));
BEGIN;
CREATE TEMP TABLE seed ON COMMIT DROP AS
SELECT i, lpad((((i-1)%1000)+1)::text,32,'0') node_id,sha256(convert_to(i::text,'UTF8')) d,
 now()+CASE WHEN i>99992 THEN interval '20 minutes' ELSE (i-100001)*interval '1 second' END deadline
FROM generate_series(1,100000) i;
INSERT INTO node_upgrade_heads(node_id,install_receipt_sha256,key_id,head_sha256)
SELECT node_id,d,sha256('key'),sha256(convert_to('linux_node_service_upgrade_issuer/v1','UTF8')||decode('00','hex')||convert_to(node_id||encode(d,'hex'),'UTF8'))
FROM seed;
INSERT INTO node_service_upgrades
SELECT h.node_id,d,1,lpad(i::text,32,'0'),repeat('a',32),d,sha256('input'),h.head_sha256,d,d,sha256(d),sha256('generation'),sha256('manifest'),repeat('c',32),deadline-interval '30 minutes',deadline
FROM seed s JOIN node_upgrade_heads h ON s.node_id=h.node_id AND s.d=h.install_receipt_sha256 ORDER BY i;
INSERT INTO node_upgrade_outcomes(node_id,install_receipt_sha256,sequence)
SELECT node_id,d,1 FROM seed;
UPDATE node_upgrade_heads h SET sequence=1,canonical_bytes=32,head_sha256=sha256(d),last_issued_at=deadline-interval '30 minutes'
FROM seed WHERE h.node_id=seed.node_id AND h.install_receipt_sha256=d;
UPDATE node_upgrade_outcomes o SET expired_at=deadline
FROM seed WHERE o.node_id=seed.node_id AND o.install_receipt_sha256=d AND i<=99984;
COMMIT;
VACUUM ANALYZE node_service_upgrades;
VACUUM ANALYZE node_upgrade_outcomes;
VACUUM ANALYZE nodes;
SELECT count(*), count(*) FILTER(WHERE expired_at IS NULL),count(*) FILTER(WHERE expired_at IS NULL AND expires_at <= now()) FROM node_upgrade_outcomes JOIN node_service_upgrades USING(node_id,install_receipt_sha256,sequence);
SQL
cat > "$d/index.sql" <<'SQL'
CREATE INDEX node_upgrade_unresolved ON node_upgrade_outcomes(node_id,install_receipt_sha256,sequence)
WHERE expired_at IS NULL AND voided_at IS NULL AND reported_at IS NULL;
ANALYZE node_upgrade_outcomes;
SELECT pg_relation_size('node_upgrade_unresolved');
SQL
cd "$d"
psql_local(){ psql -X -v ON_ERROR_STOP=1 -p 5432 -h "$d" -U postgres -d postgres "$@"; }
psql_local -f setup.sql
for mode in original partial; do
 if [[ "$mode" == partial ]];then psql_local -f index.sql;fi
 for i in 1 2 3 4; do
 echo "$mode $i"
 psql_local -c "BEGIN; EXPLAIN (ANALYZE,BUFFERS,TIMING OFF) $(cat worker.sql) ROLLBACK;"
 done
done
```
