# Read-only: CP/node/helper journal for a UTC window, plus relay-drop and rotation history.
# Usage: prepend `SINCE="YYYY-MM-DD HH:MM:SS"; UNTIL="YYYY-MM-DD HH:MM:SS"` lines before sending.
date -u +%FT%TZ
journalctl -u agents-cloud-node.service -u agents-cloud-control-plane.service -u agents-cloud-helper.service --since "$SINCE" --until "$UNTIL" --no-pager -o short-iso | grep -v -e "Got notification message" -e "Heartbeat accepted" | cut -c1-400 | tail -120
echo ===ROT
journalctl -u agents-cloud-node.service --since "2026-11-18 09:00:00" --no-pager -o short-iso | grep -i -e rotat -e certificate -e "relay unavailable" | cut -c1-300 | tail -40
ps -eo pid,user,etime,args | grep -E "firecracker|jailer" | grep -v grep || echo no_vmm
