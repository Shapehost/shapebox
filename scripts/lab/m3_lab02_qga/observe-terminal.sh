# Read-only: one machine's terminal records and the node's tick timing for a UTC window.
# Usage: prepend `MACHINE=<32 hex>`, `SINCE="YYYY-MM-DD HH:MM:SS"` and
# `UNTIL="YYYY-MM-DD HH:MM:SS"` (UTC) lines before sending. The prepended lines are
# part of the sent payload; the run report records the composed payload's hash.
# The window must be 1..7200 s long and end before lab02's clock. Output is
# bounded: 400 database lines (then rows_truncated=<n>) and a tail per journal.
# Optional `DB=ac_m3_<12 hex>`: the product database to read, from the installation's
# cp-prepare receipt (`database.name`). Without DB the host must hold exactly one
# ac_m3_ database; with DB that database must exist (other ac_m3_ databases, such
# as one kept by a teardown, are then ignored).
#
# Database rows are read in one READ ONLY transaction as the postgres OS user
# (peer authentication; no password or connection URL is used or printed). It
# prints no token or ticket hash, request key, auth session, user, writer lease
# or terminal bytes (none of the last two are stored); identifiers are shortened
# to 8 characters, which is enough to correlate rows within this output.
#
# Reading guide for the M3 rerun-8 terminal failure (see
# docs/reports/m3-rerun8-terminal-cold-restart-diagnosis-2026-11-19.md):
# - terminal phase `uncertain`: the gateway dispatched the failing request to the
#   node relay and got no valid reply (node/helper/host/guest failure or the 8 s
#   bound). Phase `open` with no live attachment: it was refused before dispatch.
# - a gen-2 terminal whose identity does not match its incarnation row was
#   refused by the identity check.
# - `machine_runtime_observations.received_at` and the node's "Heartbeat accepted"
#   lines mark the node agent's 30 s lifecycle ticks, which hold the node client
#   lock that the deployed terminal relay waits for before each request.
# - NODE: `inventory_state` is the readiness the product computes (the
#   `node_inventory` view: Ready, Validating or Revoked) at the time this payload
#   runs, not during the window; `stored_state` is the raw `nodes.state`, which
#   stays `Validating` on a Ready node. QUALIFICATIONS: the node's qualification
#   rows issued from SINCE - 20 min to UNTIL, plus the current one, with their
#   issue, acceptance, validity and retirement times (no request key, receipt or
#   retirement key). A 15-min renewal shows as a new row inside the window.
set -u
date -u +%FT%TZ
case "${MACHINE:-}" in
  *[!0-9a-f]*|'') echo "refused: MACHINE must be prepended as 32 lowercase hex"; exit 2 ;;
esac
[ "${#MACHINE}" -eq 32 ] || { echo "refused: MACHINE must be prepended as 32 lowercase hex"; exit 2; }
if [ -n "${DB+set}" ]; then
  [[ $DB =~ ^ac_m3_[0-9a-f]{12}$ ]] || { echo "refused: DB must be prepended as ac_m3_ and 12 lowercase hex"; exit 2; }
fi
window=$(python3 -c "import calendar,re,sys,time
f='%Y-%m-%d %H:%M:%S'
assert all(re.fullmatch(r'[0-9]{4}-[0-9]{2}-[0-9]{2} [0-9]{2}:[0-9]{2}:[0-9]{2}',a) for a in sys.argv[1:3])
s=calendar.timegm(time.strptime(sys.argv[1],f));u=calendar.timegm(time.strptime(sys.argv[2],f))
assert 0<u-s<=7200 and u<=time.time(),(s,u)
print(u-s)" "${SINCE:-}" "${UNTIL:-}" 2>/dev/null) || { echo "refused: SINCE and UNTIL must be prepended as UTC YYYY-MM-DD HH:MM:SS, 1..7200 s apart, in the past"; exit 2; }
echo "machine=$MACHINE since=$SINCE UTC until=$UNTIL UTC window_s=$window"
db=$(runuser -u postgres -- psql -XAtq -d postgres -c "SELECT datname FROM pg_database WHERE datname LIKE 'ac\_m3\_%'") || { echo "refused: database list unreadable"; exit 2; }
if [ -n "${DB+set}" ]; then
  [ "$(printf '%s\n' "$db" | grep -cxF "$DB")" -eq 1 ] || { echo "refused: database $DB not found"; exit 2; }
  db=$DB
else
  [ "$(printf '%s\n' "$db" | grep -c .)" -eq 1 ] && printf '%s\n' "$db" | grep -Eqx 'ac_m3_[0-9a-f]{12}' || { echo "refused: expected exactly one ac_m3_ database (prepend DB=<cp-prepare database.name> to select one)"; exit 2; }
fi
echo "database=$db"
echo ===ROWS
runuser -u postgres -- psql -XAq -F ' ' -v ON_ERROR_STOP=1 -v machine="$MACHINE" -v since="$SINCE" -v until="$UNTIL" -d "$db" <<'SQL' 2>&1 | cut -c1-400 | awk 'NR<=400{print} END{if(NR>400)print "rows_truncated="NR-400}'
\pset footer off
BEGIN TRANSACTION ISOLATION LEVEL REPEATABLE READ READ ONLY;
SET LOCAL statement_timeout = '15s';
SET LOCAL lock_timeout = '1s';
SET LOCAL TIME ZONE 'UTC';
\echo ===MACHINE
SELECT left(m.id,8) AS machine, m.generation, m.desired_state, m.observed_state, left(m.current_operation_id,8) AS current_op, left(m.node_id,8) AS node, m.created_at, m.observed_at, m.runtime_started_at, m.runtime_stopped_at FROM machines m WHERE m.id = :'machine';
\echo ===INCARNATIONS
SELECT i.generation, left(i.operation_id,8) AS op, left(i.previous_operation_id,8) AS previous_op, left(i.assignment_id,8) AS assignment, i.assignment_epoch, left(i.node_generation_sha256,12) AS node_generation, o.action, o.status, o.created_at FROM machine_incarnations i JOIN operations o ON o.id = i.operation_id WHERE i.machine_id = :'machine' ORDER BY i.generation;
\echo ===OPERATIONS
SELECT left(o.id,8) AS op, o.action, o.status, o.created_at FROM operations o WHERE o.desired_state->>'machine_id' = :'machine' OR o.id IN (SELECT operation_id FROM machine_incarnations WHERE machine_id = :'machine') ORDER BY o.created_at;
\echo ===TERMINALS
SELECT left(t.id,8) AS terminal, t.machine_generation AS gen, left(t.start_operation_id,8) AS start_op, (i.operation_id IS NOT NULL AND i.node_id = t.node_id AND i.assignment_id = t.assignment_id AND i.generation = t.machine_generation AND i.assignment_epoch = t.assignment_epoch AND i.node_generation_sha256 = t.node_generation_sha256) AS identity_matches_incarnation, t.phase, t.revision, left(t.agent_epoch,8) AS agent_epoch, t.idle_input_sequence, t.open_spec->>'rows' AS rows, t.open_spec->>'cols' AS cols, t.created_at, t.expires_at, t.attachment_id IS NOT NULL AS attached, t.attachment_expires_at FROM terminal_sessions t LEFT JOIN machine_incarnations i ON i.operation_id = t.start_operation_id AND i.machine_id = t.machine_id WHERE t.machine_id = :'machine' ORDER BY t.created_at;
\echo ===TICKETS
SELECT left(k.terminal_id,8) AS terminal, k.machine_generation AS gen, k.mode, k.issued_at, k.expires_at, k.consumed_at, left(k.attachment_id,8) AS attachment FROM terminal_tickets k WHERE k.machine_id = :'machine' ORDER BY k.issued_at;
\echo ===OBSERVATIONS
SELECT r.received_at, left(r.operation_id,8) AS op, r.report->'status'->>'state' AS state, r.report->>'observed_at' AS observed_at, r.applied_revision FROM machine_runtime_observations r WHERE r.machine_id = :'machine' AND r.received_at BETWEEN (:'since' || '+00')::timestamptz AND (:'until' || '+00')::timestamptz ORDER BY r.received_at;
\echo ===NODE
SELECT left(v.id,8) AS node, v.state AS inventory_state, n.state AS stored_state, v.readiness_scope, v.linux_smoke_current, v.artifact_policy_approved, n.last_sequence, n.last_heartbeat_at, left(n.reported_generation,12) AS reported_generation, n.cert_not_after, n.revoked_at, n.qualification_epoch, left(n.qualification_id,8) AS qualification, n.qualification_valid_until FROM node_inventory v JOIN nodes n ON n.id = v.id WHERE v.id = (SELECT node_id FROM machines WHERE id = :'machine');
\echo ===QUALIFICATIONS
SELECT left(q.id,8) AS qualification, q.epoch, left(q.generation_sha256,12) AS generation, q.issued_at, q.accepted_at, q.accepted_at - q.issued_at AS accept_after, q.valid_until, q.retired_at, q.id = n.qualification_id AS current FROM node_qualifications q JOIN nodes n ON n.id = q.node_id WHERE q.node_id = (SELECT node_id FROM machines WHERE id = :'machine') AND (q.issued_at BETWEEN (:'since' || '+00')::timestamptz - interval '20 minutes' AND (:'until' || '+00')::timestamptz OR q.id = n.qualification_id) ORDER BY q.issued_at LIMIT 60;
COMMIT;
SQL
echo "rows_rc=${PIPESTATUS[0]}"
echo ===NODE-JOURNAL
journalctl -u agents-cloud-node.service --since "$SINCE UTC" --until "$UNTIL UTC" --no-pager -o short-iso-precise | grep -v -e "Got notification message" | cut -c1-300 | tail -200
echo ===CP-HELPER-JOURNAL
journalctl -u agents-cloud-control-plane.service -u agents-cloud-helper.service --since "$SINCE UTC" --until "$UNTIL UTC" --no-pager -o short-iso-precise | grep -v -e "Got notification message" | cut -c1-300 | tail -120
echo ===POSTGRES
journalctl -u postgresql@16-main.service --since "$SINCE UTC" --until "$UNTIL UTC" --no-pager -o short-iso-precise | cut -c1-300 | tail -40
for f in /var/log/postgresql/postgresql-16-main.log /var/log/postgresql/postgresql-16-main.log.1; do
  [ -r "$f" ] || continue
  echo "log=$f"
  awk -v s="$SINCE" -v u="$UNTIL" 'substr($0,1,19) >= s && substr($0,1,19) <= u' "$f" | grep -E "ERROR|FATAL|PANIC|WARNING|STATEMENT" | cut -c1-300 | tail -60
done
echo ===HELPER-GENERATION-METRICS
# Process-lifetime aggregates (docs/generation-measurement.md): fixed labels and
# counters only, no IDs, paths, digests or errors. Every helper PTY, exec and
# file request (operation `other`) waits for a full generation validation that
# started at or after it arrived; since #471 (merge f5327853) concurrent requests
# share one such run. Operation counts are requests (their seconds include the
# wait for the shared run); artifact counts are validation runs, under the
# operation of each run's first request. Read as the node UID, which the
# helper's peer-credential check allows; a GET performs no validation itself.
python3 -I - <<'PY' 2>&1 | cut -c1-600
import json, os, subprocess
inner = """import http.client, socket
s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM); s.settimeout(10)
s.connect('/run/agents-cloud-helper/helper.sock')
c = http.client.HTTPConnection('helper', timeout=10); c.sock = s
c.request('GET', '/v1/linux-smoke/generation-metrics'); r = c.getresponse()
print(r.status); print(r.read(65536).decode())"""
def demote():
    os.setgroups([61002]); os.setgid(61002); os.setuid(61002)
try:
    p = subprocess.run(['/usr/bin/python3', '-I', '-c', inner], capture_output=True, text=True, timeout=15, preexec_fn=demote, env={'PATH': '/usr/bin:/bin', 'LANG': 'C'})
    status, body = p.stdout.split('\n', 1)
    assert p.returncode == 0 and status == '200'
    doc = json.loads(body)
except Exception as e:
    print('helper_metrics=unreadable', type(e).__name__)
    raise SystemExit(0)
m = doc['measurement']
print('scope', doc['scope'], 'active', m['active'], 'max_active', m['max_active'])
print('outcome_labels', doc['outcome_labels'], 'bucket_upper_ns', doc['duration_bucket_upper_nanoseconds'], '+inf')
for i, op in enumerate(doc['operation_labels']):
    o = m['operations'][i]
    print('operation', op, 'count', o['count'], 'seconds', round(o['nanoseconds'] / 1e9, 3), 'gib', round(o['bytes'] / 2**30, 3), 'outcomes', o['outcomes'], 'buckets', o['duration_buckets'], 'cancel_samples', o['cancellation_samples'])
    for j, role in enumerate(doc['artifact_role_labels']):
        a = m['artifacts'][i][j]
        if a['count']:
            print('  artifact', op, role, 'count', a['count'], 'seconds', round(a['nanoseconds'] / 1e9, 3), 'outcomes', a['outcomes'], 'buckets', a['duration_buckets'])
PY
echo ===HOST
nproc; grep -E "^(MemTotal|MemAvailable|Cached):" /proc/meminfo
for p in cpu io memory; do echo "psi_$p $(tr '\n' ' ' < /proc/pressure/$p 2>/dev/null)"; done
systemctl show agents-cloud-helper.service agents-cloud-node.service --property=Id,MainPID,NRestarts,ExecMainStartTimestamp | paste - - - -
echo ===KERNEL
journalctl -k --since "$SINCE UTC" --until "$UNTIL UTC" --no-pager -o short-iso-precise | grep -i -E "vsock|oom|kill|hung|blocked|firecracker|kvm|segfault" | cut -c1-300 | tail -40
ps -eo pid,user,args | grep -E "firecracker|jailer" | grep -v grep || echo no_vmm
