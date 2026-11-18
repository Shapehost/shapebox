#!/bin/bash
# usage: gate-watch.sh <config> [max-seconds]   (default 5400, range 1..14400)
# Read-only Colima quiet gate: every 180 s records the running containers outside
# GATE_ALLOW_CONTAINERS and the VM's MemAvailable/PSI in LOG_DIR/gate.log.
# Exits 0 when no other container runs and MemAvailable >= 1.2 GiB, 1 on timeout.
# Refuses (exit 2) unless the config validates and WORK_DIR does not exist yet.
PY=/usr/bin/python3
here=$(cd -P "$(dirname "$0")" && pwd) || exit 2
die() { echo "gate-watch.sh: refused: $*" >&2; exit 2; }
[ $# -ge 1 ] && [ $# -le 2 ] || die "usage: gate-watch.sh <config> [max-seconds]"
max=${2:-5400}
[[ $max =~ ^[0-9]{1,5}$ ]] && [ "$max" -ge 1 ] && [ "$max" -le 14400 ] || die "max-seconds must be 1..14400"
out=$("$PY" -I "$here/operator_config.py" --helper gate "$1") || exit 2
LOG_DIR="" allow=""
while IFS='=' read -r key value; do
  case $key in
    LOG_DIR) LOG_DIR=$value ;;
    GATE_ALLOW_CONTAINERS) allow=$value ;;
  esac
done <<EOF
$out
EOF
[ -n "$LOG_DIR" ] || die "config values missing"
log=$LOG_DIR/gate.log
end=$(( $(date +%s) + max ))
while [ "$(date +%s)" -lt "$end" ]; do
  # A failed docker ps lists nothing; it must not read as quiet.
  if others=$(set -o pipefail; docker ps --format '{{.Names}}' | awk -v allow="$allow" 'BEGIN{n=split(allow,a,",");for(i=1;i<=n;i++)ok[a[i]]=1} !($0 in ok){printf "%s ", $0}'); then
    docker_ok=1
  else
    docker_ok=0 others="docker-ps-failed "
  fi
  mem=$(colima ssh -- sh -c 'grep MemAvailable /proc/meminfo; grep full /proc/pressure/memory' | tr '\n' ' ')
  echo "$(date -u +%T) others=[$others] $mem" >> "$log"
  avail=$(echo "$mem" | awk '{print $2}')
  if [ "$docker_ok" = 1 ] && [ -z "$others" ] && [[ $avail =~ ^[0-9]+$ ]] && [ "$avail" -ge 1258291 ]; then echo QUIET >> "$log"; exit 0; fi
  rem=$(( end - $(date +%s) ))
  [ "$rem" -gt 180 ] && rem=180
  [ "$rem" -gt 0 ] && sleep "$rem"
done
echo TIMEOUT >> "$log"
exit 1
