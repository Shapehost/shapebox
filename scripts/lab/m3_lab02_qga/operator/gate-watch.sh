#!/bin/bash
# Records VM quiet-gate observations every 180 s; exits 0 when no non-baseline container runs and memory is OK.
W=~/.local/share/agents-cloud-tools/m3-step3-rerun4-20261118
allow='^(ac-auth-throttle-pg2|rgc-pg-59099|agents-cloud-io-pg-8e1db9de|bunny-api-proxy-local|ffmail-localstack-lab-relay|shorty-local-controller-1|buildx_buildkit_clinica-local-release0)$'
end=$(( $(date +%s) + 5400 ))
while [ $(date +%s) -lt $end ]; do
  others=$(docker ps --format '{{.Names}}' | grep -Ev "$allow" | tr '\n' ' ')
  mem=$(colima ssh -- sh -c 'grep MemAvailable /proc/meminfo; grep full /proc/pressure/memory' | tr '\n' ' ')
  echo "$(date -u +%T) others=[$others] $mem" >> $W/gate.log
  avail=$(echo "$mem" | awk '{print $2}')
  if [ -z "$others" ] && [ "${avail:-0}" -ge 1258291 ]; then echo QUIET >> $W/gate.log; exit 0; fi
  sleep 180
done
echo TIMEOUT >> $W/gate.log; exit 1
