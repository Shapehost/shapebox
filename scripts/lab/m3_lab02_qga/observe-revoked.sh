# Read-only: host-side evidence after node revocation (persistent M1 step C).
# Usage: prepend `SINCE="YYYY-MM-DD HH:MM:SS"` before sending: the UTC `requested_at`
# of LOG_DIR/m1/revoke.json plus 35 s (one heartbeat interval, so a heartbeat already
# in flight at the revoke is not counted). SINCE is read as UTC. The payload refuses
# (exit 2, no evidence lines) unless SINCE is set and lies 90..86400 s before lab02's
# clock: an empty or future window would count zero heartbeats and prove nothing.
# A failed journal read prints heartbeats_accepted_since=unreadable, never 0.
# Optional `DB=ac_m3_<12 hex>` (the cp-prepare receipt's `database.name`), as for
# observe-terminal.sh: the product database whose `nodes.revoked_at` is read. Without
# DB the host must hold exactly one ac_m3_ database, or that read is reported
# unreadable (nothing is refused). It is one SELECT in a READ ONLY transaction as
# the postgres OS user (peer authentication); it prints the revocation time only.
# The proof of revocation is the same for every release: no "Heartbeat accepted"
# since SINCE, no established node relay connection to :18443, and identity.json
# still names the same node (identity is never recreated).
# How the node agent stops depends on its release; the payload reports which
# behaviour it saw (node_agent_behaviour=) and refuses neither. It reads the
# agent's exit lines from SINCE - 35 s (requested_at), because the first refused
# heartbeat can fall before SINCE.
#   stopped_on_revocation (releases with #472, merge 92e441b4): the journal line
#     "node revoked by control plane; stopping", DATA/service-agent/revoked.json
#     present (0600) naming the identity's node, the node unit inactive with
#     NRestarts=0. ExecMainStatus is not evidence (systemd may report 0 after 77).
#     The agent logs that line only after a verified node_revoked answer naming
#     itself, or at a later start while the marker is present.
#   exited_until_start_limit (releases before #472, e.g. the 19 Nov lab02 node):
#     "node agent failed: control-plane request failed" lines, exit 1, restarts
#     until systemd logs "Start request repeated too quickly" and leaves the node
#     unit failed (systemd 257 then shows Result=exit-code, not start-limit-hit);
#     no marker, no stop line. That exit line follows any refused control-plane
#     request, so it counts only when: the unit's node-agent binary does not
#     contain the #472 stop line (an older release); the control plane's
#     nodes.revoked_at for this node is set; every such exit line in the window
#     comes after revoked_at (none from an earlier, unrelated failure); and the
#     start-limit line comes after revoked_at too.
#   unclassified: anything else (an operator stop, a crash loop for another
#     reason, an unreadable input); the counts and unit state above it say why.
S=/var/lib/agents-cloud/service-agent
date -u +%FT%TZ
if [ -n "${DB+set}" ]; then
  [[ $DB =~ ^ac_m3_[0-9a-f]{12}$ ]] || { echo "refused: DB must be prepended as ac_m3_ and 12 lowercase hex"; exit 2; }
fi
window=$(python3 -c "import calendar,sys,time
t=time.strptime(sys.argv[1],'%Y-%m-%d %H:%M:%S')
w=int(time.time())-calendar.timegm(t)
assert 90<=w<=86400,w
print(w, time.strftime('%Y-%m-%d %H:%M:%S', time.gmtime(calendar.timegm(t)-35)))" "$SINCE" 2>/dev/null) || { echo "refused: SINCE must be prepended as UTC YYYY-MM-DD HH:MM:SS, 90..86400 s before now"; exit 2; }
from=${window#* }
window=${window%% *}
echo "since=$SINCE UTC window_s=$window revoke_from=$from UTC"
# Printed only as 32 lowercase hex (identity.json is written by the node UID).
node=$(python3 -c "import json,re,sys
n=json.load(open(sys.argv[1])).get('node_id')
print(n if isinstance(n,str) and re.fullmatch('[0-9a-f]{32}',n) else 'invalid')" "$S/identity.json" 2>/dev/null) || node=unreadable
echo "node_id $node"
sha256sum $S/identity.json /var/lib/agents-cloud/service-install/complete.json
systemctl show agents-cloud-control-plane.service agents-cloud-helper.service agents-cloud-node.service --property=Id,ActiveState,MainPID,NRestarts | paste - - - -
if node_journal=$(journalctl -u agents-cloud-node.service --since "$SINCE UTC" --no-pager -o cat); then
  echo "heartbeats_accepted_since=$(printf '%s\n' "$node_journal" | grep -c "Heartbeat accepted")"
else
  echo "heartbeats_accepted_since=unreadable"
fi
# The marker holds no secret: version, node_id, the refused certificate's public
# fingerprint, the request path and observed_at. The fixed-format fields that the
# classification reads (mode, names_identity) come first; the free-text fields
# after them are printed only as printable ASCII without spaces (else `invalid`),
# so marker contents can neither fake those fields nor add output lines.
marker=$(python3 -c "import json,os,re,stat,sys
p=sys.argv[1]+'/revoked.json'
try: st=os.lstat(p)
except FileNotFoundError: print('revoked_marker=absent'); sys.exit()
except OSError as e: print('revoked_marker=unreadable', type(e).__name__); sys.exit()
if not stat.S_ISREG(st.st_mode): print('revoked_marker=unreadable not_a_regular_file'); sys.exit()
try:
  m=json.load(open(p)); i=json.load(open(sys.argv[1]+'/identity.json')).get('node_id')
  n=m['node_id']; o=m.get('observed_at'); q=m.get('path')
except Exception as e: print('revoked_marker=unreadable', type(e).__name__); sys.exit()
f=lambda v: v if isinstance(v,str) and re.fullmatch('[\x21-\x7e]{1,200}',v) else 'invalid'
y='yes' if isinstance(n,str) and re.fullmatch('[0-9a-f]{32}',n) and n==i else 'no'
print('revoked_marker=present mode=%04o names_identity=%s owner=%d:%d node_id=%s observed_at=%s path=%s'%(stat.S_IMODE(st.st_mode),y,st.st_uid,st.st_gid,f(n),f(o),f(q)))" "$S" 2>/dev/null) || marker="revoked_marker=unreadable"
echo "$marker"
active= result= nrestarts=
for kv in $(systemctl show agents-cloud-node.service --property=ActiveState,Result,NRestarts); do
  case $kv in ActiveState=*) active=${kv#*=} ;; Result=*) result=${kv#*=} ;; NRestarts=*) nrestarts=${kv#*=} ;; esac
done
echo "node_unit ActiveState=$active Result=$result NRestarts=$nrestarts"
# Whether the unit's node-agent binary is a release with #472: Go keeps the stop
# line as one string constant in the binary.
binary=$(systemctl show agents-cloud-node.service --property=ExecStart --value | sed -n 's/^{ path=\([^ ;]*\) ;.*/\1/p' | head -1)
stop_message=unreadable
if [ -n "$binary" ] && [ -f "$binary" ]; then
  if grep -qaF "node revoked by control plane; stopping" "$binary"; then stop_message=yes
  elif [ $? -eq 1 ]; then stop_message=no; fi
fi
echo "node_agent_binary stop_message=$stop_message path=$(printf '%s' "$binary" | cut -c1-200)"
# The control plane's revocation time for this node (UTC, and epoch seconds to
# compare with the journal).
revoked=unreadable revoked_epoch=
case $node in
  *[!0-9a-f]*|'') revoked="unreadable node_id" ;;
  *)
    if dbs=$(runuser -u postgres -- psql -XAtq -d postgres -c "SELECT datname FROM pg_database WHERE datname LIKE 'ac\_m3\_%'" 2>/dev/null); then
      db=
      if [ -n "${DB+set}" ]; then
        [ "$(printf '%s\n' "$dbs" | grep -cxF "$DB")" -eq 1 ] && db=$DB || revoked="unreadable database_not_found"
      elif [ "$(printf '%s\n' "$dbs" | grep -c .)" -eq 1 ] && printf '%s\n' "$dbs" | grep -Eqx 'ac_m3_[0-9a-f]{12}'; then
        db=$dbs
      else
        revoked="unreadable not_exactly_one_database"
      fi
      if [ -n "$db" ]; then
        echo "database=$db"
        row=$(runuser -u postgres -- psql -XAtq -v ON_ERROR_STOP=1 -v node="$node" -d "$db" 2>/dev/null <<'SQL'
BEGIN TRANSACTION ISOLATION LEVEL REPEATABLE READ READ ONLY;
SET LOCAL statement_timeout = '15s';
SET LOCAL lock_timeout = '1s';
SELECT coalesce(to_char(revoked_at AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS.US"Z"') || ' ' || extract(epoch FROM revoked_at)::text, 'not_revoked') FROM nodes WHERE id = :'node';
COMMIT;
SQL
) || row=query_failed
        if [[ $row =~ ^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}\.[0-9]{6}Z\ [0-9]+(\.[0-9]+)?$ ]]; then
          revoked=${row%% *} revoked_epoch=${row#* }
        elif [ "$row" = not_revoked ]; then revoked=not_revoked
        elif [ "$row" = query_failed ]; then revoked="unreadable query"
        elif [ -z "$row" ]; then revoked="unreadable no_row"
        else revoked="unreadable unexpected_row"; fi
      fi
    else
      revoked="unreadable database_list"
    fi
    ;;
esac
echo "cp_revoked_at=$revoked"
behaviour=unclassified
if exit_journal=$(journalctl -u agents-cloud-node.service --since "$from UTC" --no-pager -o short-unix); then
  stop=$(printf '%s\n' "$exit_journal" | grep -c "node revoked by control plane; stopping")
  failed=$(printf '%s\n' "$exit_journal" | grep -c "node agent failed: control-plane request failed")
  retry=$(printf '%s\n' "$exit_journal" | grep -c "Control plane unavailable; retrying")
  early=unknown limit=unknown
  if [ -n "$revoked_epoch" ]; then
    early=$(printf '%s\n' "$exit_journal" | awk -v r="$revoked_epoch" 'index($0, "node agent failed: control-plane request failed") && $1 + 0 < r + 0 {n++} END {print n + 0}')
    limit=$(printf '%s\n' "$exit_journal" | awk -v r="$revoked_epoch" 'index($0, "agents-cloud-node.service: Start request repeated too quickly") && $1 + 0 >= r + 0 {n++} END {print n + 0}')
  fi
  echo "since_revoke stop_lines=$stop old_exit_lines=$failed old_exit_lines_before_cp_revoke=$early start_limit_lines_after_cp_revoke=$limit retry_lines=$retry"
  case $marker in "revoked_marker=present mode=0600 names_identity=yes "*) marked=yes ;; revoked_marker=absent) marked=no ;; *) marked=other ;; esac
  if [ "$stop" -ge 1 ] && [ "$marked" = yes ] && [ "$active" = inactive ] && [ "$nrestarts" = 0 ]; then
    behaviour=stopped_on_revocation
  elif [ "$stop" = 0 ] && [ "$marked" = no ] && [ "$failed" -ge 1 ] && [ "$active" = failed ] \
      && [ "$stop_message" = no ] && [ "$early" = 0 ] && [ "$limit" != unknown ] && [ "$limit" -ge 1 ]; then
    behaviour=exited_until_start_limit
  fi
else
  echo "since_revoke unreadable"
fi
echo "node_agent_behaviour=$behaviour"
journalctl -u agents-cloud-node.service --since "$from UTC" --no-pager -o short-iso | grep -v -e "Heartbeat accepted" -e "Got notification message" | cut -c1-300 | tail -30
journalctl -u agents-cloud-control-plane.service --since "$SINCE UTC" --no-pager -o short-iso | grep -i -e revok -e "relay" -e certificate | cut -c1-300 | tail -20
ss -tnpH state established "( dport = :18443 )" | sed -E "s/ +/ /g" | cut -c1-200
ps -eo pid,user,args | grep -E "firecracker|jailer" | grep -v grep || echo no_vmm
