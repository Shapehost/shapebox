#!/bin/bash
# usage: gate-watch.sh <config> [max-seconds]   (default 5400, range 1..14400)
# Read-only Colima memory-headroom gate. Every GATE_INTERVAL_S it takes one reading
# of the VM's hostname, /proc/meminfo and /proc/pressure/memory (colima ssh), of the
# Docker engine's name and MemTotal (docker info) and of `docker ps`, and logs it to
# LOG_DIR/gate.log. The engine must be the VM that was read (same hostname and
# MemTotal), so another Colima profile or Docker context never passes, and every
# reading of a streak must come from the same engine. A reading passes when MemAvailable >= GATE_MEM_FLOOR_MIB,
# PSI memory `full avg10` is 0.00 and `some avg60` is below GATE_PSI_SOME_AVG60_MAX.
# Containers outside GATE_ALLOW_CONTAINERS are logged as evidence; they block the
# reading only when GATE_MODE=strict. Any read error (colima ssh, docker ps,
# unparseable values) fails the reading. GATE_READINGS consecutive passing readings
# open the gate: exit 0 and LOG_DIR/gate.passed (bound to this config's digest and to
# the engine; run.sh accepts it for 300 s and only with the same engine). Exit 1 on timeout. Refuses (exit 2) unless the config
# validates and WORK_DIR does not exist yet. A gate pass is evidence of headroom at
# the start only: memory another project allocates later is recorded by the adapter
# and the sampler, and a run killed by a global OOM is a failed run.
PY=/usr/bin/python3
here=$(cd -P "$(dirname "$0")" && pwd) || exit 2
die() { echo "gate-watch.sh: refused: $*" >&2; exit 2; }
[ $# -ge 1 ] && [ $# -le 2 ] || die "usage: gate-watch.sh <config> [max-seconds]"
cfg=$1
max=${2:-5400}
[[ $max =~ ^[0-9]{1,5}$ ]] && [ "$max" -ge 1 ] && [ "$max" -le 14400 ] || die "max-seconds must be 1..14400"
out=$("$PY" -I "$here/operator_config.py" --helper gate "$cfg") || exit 2
profile="" LOG_DIR="" allow="" mode="" readings="" interval="" floor=""
while IFS='=' read -r key value; do
  case $key in
    COLIMA_PROFILE) profile=$value ;;
    LOG_DIR) LOG_DIR=$value ;;
    GATE_ALLOW_CONTAINERS) allow=$value ;;
    GATE_MODE) mode=$value ;;
    GATE_READINGS) readings=$value ;;
    GATE_INTERVAL_S) interval=$value ;;
    GATE_MEM_FLOOR_MIB) floor=$value ;;
  esac
done <<EOF
$out
EOF
colima_ssh=(colima ssh)
if [ -n "$profile" ]; then
  unset DOCKER_HOST
  export DOCKER_CONTEXT="colima-$profile"
  colima_ssh+=(-p "$profile")
fi
[ -n "$LOG_DIR" ] && [ -n "$mode" ] && [ -n "$readings" ] && [ -n "$interval" ] && [ -n "$floor" ] || die "config values missing"
umask 077
log=$LOG_DIR/gate.log
# An earlier pass never survives a new gate run.
rm -f "$LOG_DIR/gate.passed" || die "cannot clear an earlier gate.passed"
config_sha=$(shasum -a 256 "$cfg" | cut -d' ' -f1)
[[ $config_sha =~ ^[0-9a-f]{64}$ ]] || die "cannot hash the config"
echo "$(date -u +%FT%TZ) start mode=$mode floor_mib=$floor readings=$readings interval_s=$interval config_sha256=$config_sha" >> "$log"
streak=0 engine="" streak_engine=""
end=$(( $(date +%s) + max ))
while [ "$(date +%s)" -lt "$end" ]; do
  reason=""
  # A failed docker ps lists nothing; it must not read as an empty VM.
  if foreign=$(set -o pipefail; docker ps --format '{{.Names}}' | awk -v allow="$allow" 'BEGIN{n=split(allow,a,",");for(i=1;i<=n;i++)ok[a[i]]=1} !($0 in ok){printf "%s ", $0}'); then
    :
  else
    foreign="" reason="docker_ps_failed"
  fi
  # The engine that runs the executor: its name is the VM hostname, MemTotal in bytes.
  if ! engine=$(docker info --format 'docker {{.Name}} {{.MemTotal}}'); then
    engine="" verdict="fail reason=docker_info_failed" vrc=1
  elif raw=$("${colima_ssh[@]}" -- cat /proc/sys/kernel/hostname /proc/meminfo /proc/pressure/memory); then
    verdict=$(printf '%s\n%s\n' "$engine" "$raw" | "$PY" -I "$here/operator_config.py" --helper gate --reading-stdin "$cfg")
    vrc=$?
    [ "$vrc" -eq 2 ] && exit 2
  else
    verdict="fail reason=colima_ssh_failed" vrc=1
  fi
  [ "$vrc" -eq 0 ] || reason="${reason:+$reason,}reading"
  [ "$mode" = strict ] && [ -n "$foreign" ] && reason="${reason:+$reason,}strict_foreign_containers"
  if [ -z "$reason" ]; then
    # A streak counts readings of one engine only.
    [ "$engine" = "$streak_engine" ] || streak=0
    streak_engine=$engine streak=$(( streak + 1 )) result=ok
  else
    streak=0 streak_engine="" result=fail
  fi
  detail=${verdict#ok }
  detail=${detail#fail }
  echo "$(date -u +%T) $result streak=$streak/$readings $detail foreign=[$foreign]${reason:+ blocked=$reason}" >> "$log"
  if [ "$streak" -ge "$readings" ]; then
    now=$(date +%s)
    tmp=$LOG_DIR/.gate.passed.$$
    set -- $streak_engine  # "docker <Name> <MemTotal>", validated by the reading
    echo "epoch=$now mode=$mode floor_mib=$floor readings=$readings config_sha256=$config_sha docker_name=$2 docker_mem_total=$3" > "$tmp" \
      && mv -f "$tmp" "$LOG_DIR/gate.passed" || { rm -f "$tmp"; die "cannot write gate.passed"; }
    echo "$(date -u +%FT%TZ) PASSED readings=$streak" >> "$log"
    exit 0
  fi
  rem=$(( end - $(date +%s) ))
  [ "$rem" -gt "$interval" ] && rem=$interval
  [ "$rem" -gt 0 ] && sleep "$rem"
done
echo "$(date -u +%FT%TZ) TIMEOUT" >> "$log"
exit 1
