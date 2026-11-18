#!/bin/bash
# 30 s sampler during the run: runner stage, VM memory/PSI, other containers, run-dir files.
W=~/.local/share/agents-cloud-tools/m3-step3-rerun4-20261118
allow='^(ac-auth-throttle-pg2|rgc-pg-59099|agents-cloud-io-pg-8e1db9de|bunny-api-proxy-local|ffmail-localstack-lab-relay|shorty-local-controller-1|buildx_buildkit_clinica-local-release0)$'
while [ ! -e $W/run-1.rc ]; do
  st=$(python3 -c "import json;print(json.load(open('$W/run-1/result.json')).get('stage'))" 2>/dev/null)
  mem=$(colima ssh -- sh -c 'grep MemAvailable /proc/meminfo; grep full /proc/pressure/memory | cut -d" " -f2' | tr '\n' ' ')
  others=$(docker ps --format '{{.Names}}' | grep -Ev "$allow" | tr '\n' ' ')
  echo "$(date -u +%T) stage=$st $mem other=[$others] files=$(ls $W/run-1 2>/dev/null | tr '\n' ' ')" >> $W/sampler.log
  sleep 30
done
