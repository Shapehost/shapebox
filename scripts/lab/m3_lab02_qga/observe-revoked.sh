# Read-only: host-side evidence after node revocation (persistent M1 step C).
# Usage: prepend `SINCE="YYYY-MM-DD HH:MM:SS"` before sending: the UTC `requested_at`
# of LOG_DIR/m1/revoke.json plus 35 s (one heartbeat interval, so a heartbeat already
# in flight at the revoke is not counted).
# Expected after revocation: node-agent journal shows refused heartbeats/relays
# ("Control plane unavailable; retrying ..." and relay errors) and no further
# "Heartbeat accepted"; no established node relay connection to :18443 stays up;
# identity.json still names the same node (identity is never recreated).
date -u +%FT%TZ
python3 -c "import json;print('node_id', json.load(open('/var/lib/agents-cloud/service-agent/identity.json')).get('node_id'))"
sha256sum /var/lib/agents-cloud/service-agent/identity.json /var/lib/agents-cloud/service-install/complete.json
systemctl show agents-cloud-control-plane.service agents-cloud-helper.service agents-cloud-node.service --property=Id,ActiveState,MainPID,NRestarts | paste - - - -
echo "heartbeats_accepted_since=$(journalctl -u agents-cloud-node.service --since "$SINCE" --no-pager -o cat | grep -c "Heartbeat accepted")"
journalctl -u agents-cloud-node.service --since "$SINCE" --no-pager -o short-iso | grep -v -e "Heartbeat accepted" -e "Got notification message" | cut -c1-300 | tail -30
journalctl -u agents-cloud-control-plane.service --since "$SINCE" --no-pager -o short-iso | grep -i -e revok -e "relay" -e certificate | cut -c1-300 | tail -20
ss -tnpH state established "( dport = :18443 )" | sed -E "s/ +/ /g" | cut -c1-200
ps -eo pid,user,args | grep -E "firecracker|jailer" | grep -v grep || echo no_vmm
