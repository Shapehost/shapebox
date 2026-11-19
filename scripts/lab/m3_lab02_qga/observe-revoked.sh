# Read-only: host-side evidence after node revocation (persistent M1 step C).
# Usage: prepend `SINCE="YYYY-MM-DD HH:MM:SS"` before sending: the UTC `requested_at`
# of LOG_DIR/m1/revoke.json plus 35 s (one heartbeat interval, so a heartbeat already
# in flight at the revoke is not counted). SINCE is read as UTC. The payload refuses
# (exit 2, no evidence lines) unless SINCE is set and lies 90..86400 s before lab02's
# clock: an empty or future window would count zero heartbeats and prove nothing.
# A failed journal read prints heartbeats_accepted_since=unreadable, never 0.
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
#   exited_until_start_limit (releases before #472, e.g. the 19 Nov lab02 node):
#     "node agent failed: control-plane request failed" lines, exit 1, restarts
#     until the start limit leaves the node unit failed; no marker, no stop line.
#   unclassified: anything else; the counts and unit state above it say why.
S=/var/lib/agents-cloud/service-agent
date -u +%FT%TZ
window=$(python3 -c "import calendar,sys,time
t=time.strptime(sys.argv[1],'%Y-%m-%d %H:%M:%S')
w=int(time.time())-calendar.timegm(t)
assert 90<=w<=86400,w
print(w, time.strftime('%Y-%m-%d %H:%M:%S', time.gmtime(calendar.timegm(t)-35)))" "$SINCE" 2>/dev/null) || { echo "refused: SINCE must be prepended as UTC YYYY-MM-DD HH:MM:SS, 90..86400 s before now"; exit 2; }
from=${window#* }
window=${window%% *}
echo "since=$SINCE UTC window_s=$window revoke_from=$from UTC"
python3 -c "import json;print('node_id', json.load(open('$S/identity.json')).get('node_id'))"
sha256sum $S/identity.json /var/lib/agents-cloud/service-install/complete.json
systemctl show agents-cloud-control-plane.service agents-cloud-helper.service agents-cloud-node.service --property=Id,ActiveState,MainPID,NRestarts | paste - - - -
if node_journal=$(journalctl -u agents-cloud-node.service --since "$SINCE UTC" --no-pager -o cat); then
  echo "heartbeats_accepted_since=$(printf '%s\n' "$node_journal" | grep -c "Heartbeat accepted")"
else
  echo "heartbeats_accepted_since=unreadable"
fi
# The marker holds no secret: version, node_id, the refused certificate's public
# fingerprint, the request path and observed_at.
marker=$(python3 -c "import json,os,stat,sys
p=sys.argv[1]+'/revoked.json'
try: st=os.lstat(p)
except FileNotFoundError: print('revoked_marker=absent'); sys.exit()
except OSError as e: print('revoked_marker=unreadable', type(e).__name__); sys.exit()
if not stat.S_ISREG(st.st_mode): print('revoked_marker=unreadable not_a_regular_file'); sys.exit()
try:
  m=json.load(open(p)); i=json.load(open(sys.argv[1]+'/identity.json')).get('node_id')
  n=m['node_id']; o=m.get('observed_at'); q=m.get('path')
except Exception as e: print('revoked_marker=unreadable', type(e).__name__); sys.exit()
print('revoked_marker=present mode=%04o owner=%d:%d names_identity=%s node_id=%s observed_at=%s path=%s'%(stat.S_IMODE(st.st_mode),st.st_uid,st.st_gid,'yes' if n==i and n else 'no',n,o,q))" "$S" 2>/dev/null) || marker="revoked_marker=unreadable"
echo "$marker"
active= result= nrestarts=
for kv in $(systemctl show agents-cloud-node.service --property=ActiveState,Result,NRestarts); do
  case $kv in ActiveState=*) active=${kv#*=} ;; Result=*) result=${kv#*=} ;; NRestarts=*) nrestarts=${kv#*=} ;; esac
done
echo "node_unit ActiveState=$active Result=$result NRestarts=$nrestarts"
behaviour=unclassified
if exit_journal=$(journalctl -u agents-cloud-node.service --since "$from UTC" --no-pager -o cat); then
  stop=$(printf '%s\n' "$exit_journal" | grep -c "node revoked by control plane; stopping")
  failed=$(printf '%s\n' "$exit_journal" | grep -c "node agent failed: control-plane request failed")
  retry=$(printf '%s\n' "$exit_journal" | grep -c "Control plane unavailable; retrying")
  echo "since_revoke stop_lines=$stop old_exit_lines=$failed retry_lines=$retry"
  case $marker in "revoked_marker=present mode=0600 "*" names_identity=yes "*) marked=yes ;; revoked_marker=absent) marked=no ;; *) marked=other ;; esac
  if [ "$stop" -ge 1 ] && [ "$marked" = yes ] && [ "$active" = inactive ] && [ "$nrestarts" = 0 ]; then
    behaviour=stopped_on_revocation
  elif [ "$stop" = 0 ] && [ "$marked" = no ] && [ "$failed" -ge 1 ] && [ "$active" = failed ]; then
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
