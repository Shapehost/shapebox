#!/bin/bash
# Polls the admin node view every 15 s (read-only) and logs each change of certificate_expires_at.
W=~/.local/share/agents-cloud-tools/m3-step3-rerun4-20261118
last=""
end=$(( $(date +%s) + ${1:-7200} ))
while [ $(date +%s) -lt $end ]; do
  line=$($W/vm.sh admin nodes 2>&1 | python3 -c "import json,sys
try:
 n=json.load(sys.stdin)['nodes'][0];print(n['certificate_expires_at'],n['state'],n['sequence'])
except Exception as e: print('ERR',type(e).__name__)")
  exp=${line%% *}
  if [ "$exp" != "$last" ]; then echo "$(date -u +%FT%TZ) $line" >> $W/rotation.log; last=$exp; fi
  sleep 15
done
