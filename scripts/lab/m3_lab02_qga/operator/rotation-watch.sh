#!/bin/bash
# usage: rotation-watch.sh <config> [seconds]   (default 7200, range 1..14400)
# Read-only: polls the admin node view (`vm.sh <config> admin nodes`) every 15 s and
# logs each change of certificate_expires_at to LOG_DIR/rotation.log.
PY=/usr/bin/python3
here=$(cd -P "$(dirname "$0")" && pwd) || exit 2
die() { echo "rotation-watch.sh: refused: $*" >&2; exit 2; }
[ $# -ge 1 ] && [ $# -le 2 ] || die "usage: rotation-watch.sh <config> [seconds]"
max=${2:-7200}
[[ $max =~ ^[0-9]{1,5}$ ]] && [ "$max" -ge 1 ] && [ "$max" -le 14400 ] || die "seconds must be 1..14400"
out=$("$PY" -I "$here/operator_config.py" --helper rotation "$1") || exit 2
LOG_DIR=""
while IFS='=' read -r key value; do
  case $key in LOG_DIR) LOG_DIR=$value ;; esac
done <<EOF
$out
EOF
[ -n "$LOG_DIR" ] || die "config values missing"
last=""
end=$(( $(date +%s) + max ))
while [ "$(date +%s)" -lt "$end" ]; do
  line=$("$here/vm.sh" "$1" admin nodes 2>&1 | "$PY" -I -c "import json,sys
try:
 n=json.load(sys.stdin)['nodes'][0];print(n['certificate_expires_at'],n['state'],n['sequence'])
except Exception as e: print('ERR',type(e).__name__)")
  exp=${line%% *}
  if [ "$exp" != "$last" ]; then echo "$(date -u +%FT%TZ) $line" >> "$LOG_DIR/rotation.log"; last=$exp; fi
  rem=$(( end - $(date +%s) ))
  [ "$rem" -gt 15 ] && rem=15
  [ "$rem" -gt 0 ] && sleep "$rem"
done
exit 0
