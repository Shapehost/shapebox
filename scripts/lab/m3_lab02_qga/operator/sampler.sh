#!/bin/bash
# usage: sampler.sh <config>   (started by run.sh)
# Read-only 30 s sampler during the run: runner stage from WORK_DIR/result.json, VM
# memory/PSI, containers outside GATE_ALLOW_CONTAINERS, and WORK_DIR's file names,
# appended to LOG_DIR/sampler.log. Stops within 1 s of LOG_DIR/run.rc appearing,
# when LOG_DIR disappears, or after 5400 s.
PY=/usr/bin/python3
here=$(cd -P "$(dirname "$0")" && pwd) || exit 2
die() { echo "sampler.sh: refused: $*" >&2; exit 2; }
[ $# -eq 1 ] || die "usage: sampler.sh <config>"
out=$("$PY" -I "$here/operator_config.py" --helper sampler "$1") || exit 2
profile="" LOG_DIR="" WORK_DIR="" allow=""
while IFS='=' read -r key value; do
  case $key in
    COLIMA_PROFILE) profile=$value ;;
    LOG_DIR) LOG_DIR=$value ;;
    WORK_DIR) WORK_DIR=$value ;;
    GATE_ALLOW_CONTAINERS) allow=$value ;;
  esac
done <<EOF
$out
EOF
if [ -n "$profile" ]; then
  unset DOCKER_HOST
  export DOCKER_CONTEXT="colima-$profile"
fi
[ -n "$LOG_DIR" ] && [ -n "$WORK_DIR" ] || die "config values missing"
end=$(( $(date +%s) + 5400 ))
tick=0
while [ ! -e "$LOG_DIR/run.rc" ] && [ -d "$LOG_DIR" ] && [ "$(date +%s)" -lt "$end" ]; do
  if [ $(( tick % 30 )) -eq 0 ]; then
    st=$("$PY" -I -c "import json,sys;print(json.load(open(sys.argv[1])).get('stage'))" "$WORK_DIR/result.json" 2>/dev/null)
    if [ -z "$profile" ]; then
      mem=$(colima ssh -- sh -c 'grep MemAvailable /proc/meminfo; grep full /proc/pressure/memory | cut -d" " -f2' | tr '\n' ' ')
    elif engine=$(docker info --format 'docker {{.Name}} {{.MemTotal}}') &&
         raw=$(colima ssh -p "$profile" -- cat /proc/sys/kernel/hostname /proc/meminfo /proc/pressure/memory); then
      mem=$(printf '%s\n%s\n' "$engine" "$raw" | "$PY" -I "$here/operator_config.py" --helper sampler --reading-stdin "$1")
      [ -n "$mem" ] || mem="fail reason=unreadable"
    else
      mem="fail reason=profile_unavailable"
    fi
    others=$(docker ps --format '{{.Names}}' | awk -v allow="$allow" 'BEGIN{n=split(allow,a,",");for(i=1;i<=n;i++)ok[a[i]]=1} !($0 in ok){printf "%s ", $0}')
    echo "$(date -u +%T) stage=$st $mem other=[$others] files=$(ls "$WORK_DIR" 2>/dev/null | tr '\n' ' ')" >> "$LOG_DIR/sampler.log"
  fi
  tick=$(( tick + 1 ))
  sleep 1
done
exit 0
