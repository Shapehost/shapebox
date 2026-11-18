#!/bin/bash
# usage: rotation-watch.sh <config> [seconds]   (default 7200, range 1..14400)
# Read-only: polls the admin node view (`vm.sh <config> admin nodes`) every 15 s and
# logs each change of certificate_expires_at to LOG_DIR/rotation.log. For run.sh's
# start-slot check it also keeps two one-line files, each replaced atomically:
#   rotation.current  every poll: `polled=<epoch> expiry=<E> state=<S> sequence=<N>`,
#                     or `polled=<epoch> error=<kind>` when the read failed;
#   rotation.last     the last rotation this watcher saw happen (an expiry that
#                     changed from an earlier good reading): `seen=<epoch> expiry=<E>
#                     previous=<E0>`.
# Both are removed at start, so a restarted watcher must see a new rotation first.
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
umask 077
rm -f "$LOG_DIR/rotation.current" "$LOG_DIR/rotation.last" || die "cannot clear earlier rotation files"
put() { # put <name> <line>: atomic replace
  printf '%s\n' "$2" > "$LOG_DIR/.$1.$$" && mv -f "$LOG_DIR/.$1.$$" "$LOG_DIR/$1"
}
last="" good=""
end=$(( $(date +%s) + max ))
while [ "$(date +%s)" -lt "$end" ]; do
  line=$("$here/vm.sh" "$1" admin nodes 2>&1 | "$PY" -I -c "import json,re,sys
try:
 n=json.load(sys.stdin)['nodes'];assert len(n)==1;n=n[0]
 v=(n['certificate_expires_at'],n['state'],n['sequence'])
 assert all(re.fullmatch(r'[A-Za-z0-9:.+-]{1,64}',str(x)) for x in v)
 print(*v)
except Exception as e: print('ERR',type(e).__name__)")
  now=$(date +%s)
  exp=${line%% *}
  if [ "$exp" != "$last" ]; then echo "$(date -u +%FT%TZ) $line" >> "$LOG_DIR/rotation.log"; last=$exp; fi
  case $exp in
    ERR|'') put rotation.current "polled=$now error=${line#ERR }" ;;
    *)
      read -r expiry state sequence <<EOF
$line
EOF
      if [ -n "$good" ] && [ "$exp" != "$good" ]; then put rotation.last "seen=$now expiry=$exp previous=$good"; fi
      good=$exp
      put rotation.current "polled=$now expiry=$expiry state=$state sequence=$sequence"
      ;;
  esac
  rem=$(( end - $(date +%s) ))
  [ "$rem" -gt 15 ] && rem=15
  [ "$rem" -gt 0 ] && sleep "$rem"
done
exit 0
