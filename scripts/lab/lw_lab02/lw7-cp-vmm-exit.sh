# lab02 QGA payload (read-only): the CP side of the LW7 results
# (docs/runbooks/lw7-oom-drill.md B.4, C.3, E.2, F.5): the INS-40 dead-VMM rows
# (#713, migration 0077 machine_vmm_exits) and the machines' state and
# reservations, from the release-N control-plane database. Prepend:
#   MACHINES=<32 hex>[,<32 hex>...]   the fixture machines (VA, VB, VC; 1 to 4)
# Optional:
#   DB=ac_rn_<12 hex>   the product database (the install's database.name).
#        Without DB the host must hold exactly one ac_rn_ database.
#
# One SELECT in a REPEATABLE READ READ ONLY transaction as the postgres OS user
# (peer authentication; no URL or password is used or printed), with SET LOCAL
# timeouts. The machine IDs reach SQL only as a psql variable. It prints ONE
# JSON document: per machine its observed and desired state, operation and
# current operation, its reservation (vCPU, memory and disk MiB, released_at)
# and every machine_vmm_exits row (operation, class, first and last record
# time); "observation" is "complete", or "refused" (exit 3) when the database
# or the query cannot be read. It writes nothing.
set -u
refuse() { echo "refused: $*"; exit 2; }
[[ ${MACHINES-} =~ ^[0-9a-f]{32}(,[0-9a-f]{32}){0,3}$ ]] || refuse 'MACHINES must be prepended as 1 to 4 comma-separated 32-hex machine IDs'
if [ -n "${DB+set}" ]; then
  [[ $DB =~ ^ac_rn_[0-9a-f]{12}$ ]] || refuse 'DB must be prepended as ac_rn_ and 12 lowercase hex'
fi
[ "$(id -u)" = 0 ] || refuse 'run as root'
[ "$(cat /etc/hostname 2>/dev/null)" = agents-cloud-m0-02 ] || refuse 'not lab02 (hostname)'
[ "$(tr '[:upper:]' '[:lower:]' < /sys/class/dmi/id/product_uuid 2>/dev/null)" = cb9d447f-5fc1-4e42-9358-4db0d7925d83 ] || refuse 'not lab02 (SMBIOS UUID)'
dbs=$(runuser -u postgres -- psql -XAtq -d postgres -c "SELECT datname FROM pg_database WHERE datname LIKE 'ac\_rn\_%'" < /dev/null) || refuse 'database list unreadable'
if [ -n "${DB+set}" ]; then
  [ "$(printf '%s\n' "$dbs" | grep -cxF "$DB")" -eq 1 ] || refuse "database $DB not found"
  db=$DB
else
  if [ "$(printf '%s\n' "$dbs" | grep -c .)" -ne 1 ] || ! printf '%s\n' "$dbs" | grep -Eqx 'ac_rn_[0-9a-f]{12}'; then
    refuse 'expected exactly one ac_rn_ database (prepend DB=<database.name> to select one)'
  fi
  db=$dbs
fi
rows=$(runuser -u postgres -- psql -XAtq -v ON_ERROR_STOP=1 -v machines="{$MACHINES}" -d "$db" <<'SQL' 2>&1
BEGIN TRANSACTION ISOLATION LEVEL REPEATABLE READ READ ONLY;
SET LOCAL statement_timeout = '15s';
SET LOCAL lock_timeout = '1s';
SET LOCAL TIME ZONE 'UTC';
SELECT json_build_object(
 'machines', (SELECT coalesce(json_agg(json_build_object(
   'id', m.id, 'observed_state', m.observed_state, 'desired_state', m.desired_state, 'operation_id', m.operation_id,
   'current_operation_id', m.current_operation_id, 'node_id', m.node_id,
   'reservation', (SELECT json_build_object('vcpus', r.vcpus, 'memory_mib', r.memory_mib, 'disk_mib', r.disk_mib, 'released_at', r.released_at)
                   FROM machine_reservations r WHERE r.machine_id = m.id),
   'vmm_exits', (SELECT coalesce(json_agg(json_build_object('operation_id', x.operation_id, 'class', x.class,
                   'first_recorded_at', x.first_recorded_at, 'recorded_at', x.recorded_at) ORDER BY x.first_recorded_at), '[]'::json)
                 FROM machine_vmm_exits x WHERE x.machine_id = m.id)) ORDER BY m.id), '[]'::json)
   FROM machines m WHERE m.id = ANY(:'machines'::text[])),
 'now', clock_timestamp());
COMMIT;
SQL
)
status=$?
python3 -I - "$MACHINES" "$db" "$status" "$rows" <<'PY'
import json, sys, time
machines, db, status, rows = sys.argv[1].split(','), sys.argv[2], int(sys.argv[3]), sys.argv[4]
doc = {'payload': 'lw7-cp-vmm-exit', 'version': 1, 'utc': time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime()), 'database': db,
       'requested': machines}
lines = [l for l in rows.splitlines() if l.startswith('{')]
problems = []
if status != 0 or len(lines) != 1:
    problems.append('query failed (psql exit %d)' % status)
    doc['psql_tail'] = ''.join(c if ' ' <= c <= '~' else '?' for c in rows[-300:])
else:
    try:
        got = json.loads(lines[0])
        doc['now'], doc['machines'] = got.get('now'), got.get('machines') or []
        for m in doc['machines']:
            exits = m.get('vmm_exits') or []
            m['vmm_exits'], m['vmm_exits_count'] = exits[-16:], len(exits)
        missing = sorted(set(machines) - {m.get('id') for m in doc['machines']})
        if missing:
            problems.append('machines not found: %s' % ','.join(missing))
    except ValueError:
        problems.append('query output is not JSON')
doc['problems'] = problems
doc['observation'] = 'refused' if problems else 'complete'
print(json.dumps(doc, sort_keys=True, separators=(',', ':')))
sys.exit(3 if problems else 0)
PY
