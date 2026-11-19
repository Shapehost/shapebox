#!/bin/bash
# Mac side. Owned foreground tunnel to the lab02 CP origin: runs ssh -N -T -L in the
# foreground of this supervisor (no -f, no -g) and records start, PIDs and exit in
# <install-dir>/tunnel-<name>.jsonl. Close it by killing THIS supervisor's PID
# (recorded as supervisor_pid); its EXIT trap stops ssh.
# Usage: tunnel-supervisor.sh <absolute 0700 install dir> <name>
# The install dir must hold private/task-guest-ssh.conf (0600) for host m3-lab02-forward.
set -u
refuse() { echo "refused: $*" >&2; exit 2; }
[ $# -eq 2 ] || refuse 'usage: tunnel-supervisor.sh <install-dir> <name>'
E=$1
n=$2
[[ $E =~ ^/[A-Za-z0-9._/+-]+$ ]] && [[ $E != *..* ]] || refuse 'install dir must be an absolute path of [A-Za-z0-9._/+-]'
[[ $n =~ ^[a-z0-9-]{1,32}$ ]] || refuse 'name must match [a-z0-9-]{1,32}'
P=$E/private
C=$P/task-guest-ssh.conf
for d in "$E" "$P"; do
  [ -d "$d" ] && [ ! -L "$d" ] && [ -O "$d" ] || refuse "$d is not an owned directory"
  [ "$(stat -f %Lp "$d" 2>/dev/null || stat -c %a "$d")" = 700 ] || refuse "$d must be mode 0700"
done
[ -f "$C" ] && [ ! -L "$C" ] && [ -O "$C" ] || refuse "$C is not an owned file"
[ "$(stat -f %Lp "$C" 2>/dev/null || stat -c %a "$C")" = 600 ] || refuse "$C must be mode 0600"
grep -qx 'Host m3-lab02-forward' "$C" || refuse "$C has no 'Host m3-lab02-forward' block"
L=$E/tunnel-$n.jsonl
[ ! -e "$L" ] || refuse "$L exists; use a new name"
cmd=(ssh -F "$C" -N -T -L 127.0.0.1:18443:127.0.0.1:18443 m3-lab02-forward)
ssh_pid=""
trap '[ -n "$ssh_pid" ] && kill "$ssh_pid" 2>/dev/null; echo "{\"event\":\"supervisor-exit\",\"time\":\"$(date -u +%FT%TZ)\"}" >> "$L"' EXIT
"${cmd[@]}" &
ssh_pid=$!
printf '{"event":"start","time":"%s","supervisor_pid":%d,"ssh_pid":%d,"command":"%s"}\n' "$(date -u +%FT%TZ)" $$ $ssh_pid "${cmd[*]}" >> "$L"
wait $ssh_pid
rc=$?
printf '{"event":"ssh-exit","time":"%s","rc":%d}\n' "$(date -u +%FT%TZ)" $rc >> "$L"
ssh_pid=""
