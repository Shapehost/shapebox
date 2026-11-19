# lab02 QGA payload (read-only): the exact identity and cgroup placement of the
# persistent M3 installation's service processes, in the terms the step-4 teardown
# tool compares them (internal/m3teardown: serviceIdentities, liveServices,
# processGuard). Written to confirm the cause of the 19 November plan refusal
# (docs/reports/m3-lab02-fresh-teardown-2026-11-19.md) before re-planning.
# Nothing is prepended.
#
# For the control-plane, node and helper units, and for the unrelated lab object
# store that the teardown records and leaves running, it prints: systemctl show
# (ActiveState, SubState, MainPID, ControlGroup, NRestarts, start time, Delegate);
# for the main process: /proc/<pid>/cgroup, PPid/Uid/Gid, cmdline, exe path and
# exe sha256; then every cgroup in the unit's tree with its cgroup.procs and
# subtree_control, and one identity line (PPid/Uid/Gid/exe) per member. Then every
# process in exactly the cgroups the teardown treats as owned (OWNED below, equal
# to internal/m3teardown ownedCgroups, each with its subtree), counted as
# owned_processes, and separately every other process whose cgroup names
# agents-cloud or user-999.slice, counted as other_processes. Then the three
# runtime cgroup roots. It never reads a process environment, configuration,
# credentials or keys, and writes nothing. Each printed list is bounded (32
# cgroups, 32 PIDs per cgroup, 64 owned and 16 other process lines); the two
# counts are always complete.
set -u
refuse() { echo "refused: $*"; exit 2; }
[ "$(id -u)" = 0 ] || refuse 'run as root'
[ "$(cat /etc/hostname 2>/dev/null)" = agents-cloud-m0-02 ] || refuse 'not lab02 (hostname)'
[ "$(tr A-Z a-z < /sys/class/dmi/id/product_uuid 2>/dev/null)" = cb9d447f-5fc1-4e42-9358-4db0d7925d83 ] || refuse 'not lab02 (SMBIOS UUID)'
date -u +%FT%TZ
echo "boot_id=$(cat /proc/sys/kernel/random/boot_id)"
CG=/sys/fs/cgroup
OWNED='/system.slice/agents-cloud-control-plane.service /system.slice/agents-cloud-helper.service /system.slice/agents-cloud-node.service /system.slice/agents-cloud-network.service /agents-cloud-m0 /agents-cloud-helper-smoke /agents-cloud-helper-persistent /user.slice/user-999.slice'
# ident <pid>: one bounded line, PPid/Uid/Gid from status and the exe link only.
ident() {
  local st
  st=$(grep -E '^(PPid|Uid|Gid):' "/proc/$1/status" 2>/dev/null | tr -s ' \t' ' ' | tr '\n' ';')
  echo "  pid=$1 ${st:-status=unreadable} exe=$(readlink "/proc/$1/exe" 2>/dev/null || echo unreadable)"
}
# owned_cg <cgroup>: the teardown's cgroupUnder against every OWNED root (the
# root itself or a path below it; quoted patterns match literally).
owned_cg() {
  local o
  for o in $OWNED; do
    case "$1" in "$o" | "$o"/*) return 0 ;; esac
  done
  return 1
}
for u in agents-cloud-control-plane.service agents-cloud-node.service agents-cloud-helper.service agents-cloud-local-object-store.service; do
  echo "== $u"
  systemctl show -p Id,LoadState,ActiveState,SubState,MainPID,ControlGroup,NRestarts,ExecMainStartTimestamp,Delegate,DelegateControllers "$u" | grep -v '^$'
  pid=$(systemctl show -p MainPID --value "$u")
  cg=$(systemctl show -p ControlGroup --value "$u")
  case "$pid" in '' | *[!0-9]*) echo "main_pid_invalid"; pid=0 ;; esac
  if [ "$pid" -gt 1 ]; then
    echo "main_proc_cgroup=$(head -n 4 "/proc/$pid/cgroup" 2>/dev/null | tr '\n' ';')"
    echo "main_status=$(grep -E '^(Name|PPid|Uid|Gid):' "/proc/$pid/status" 2>/dev/null | tr -s ' \t' ' ' | tr '\n' ';')"
    echo "main_cmdline=$(head -c 1024 "/proc/$pid/cmdline" 2>/dev/null | tr '\0' ' ')"
    echo "main_exe=$(readlink "/proc/$pid/exe" 2>/dev/null || echo unreadable)"
    echo "main_exe_sha256=$(sha256sum "/proc/$pid/exe" 2>/dev/null | cut -d ' ' -f 1)"
  else
    echo "main_pid_none"
  fi
  if [ "$cg" != "/system.slice/$u" ]; then
    echo "control_group_unexpected=[$cg] (tree not read)"
    continue
  fi
  if [ ! -d "$CG$cg" ]; then
    echo "unit_cgroup_absent"
    continue
  fi
  n=0
  while IFS= read -r d; do
    n=$((n + 1))
    if [ "$n" -gt 32 ]; then echo "cgroups_truncated"; break; fi
    procs=$(head -n 33 "$d/cgroup.procs" 2>/dev/null | tr '\n' ' ')
    count=$(wc -l < "$d/cgroup.procs" 2>/dev/null | tr -d ' ')
    echo "cgroup=${d#"$CG"} procs_count=${count:-unreadable} subtree_control=[$(cat "$d/cgroup.subtree_control" 2>/dev/null)]"
    k=0
    for p in $procs; do
      k=$((k + 1))
      if [ "$k" -gt 32 ]; then echo "  procs_truncated"; break; fi
      ident "$p"
    done
  done < <(find "$CG$cg" -maxdepth 4 -type d 2>/dev/null | LC_ALL=C sort)
done
echo '== every process in a cgroup the teardown treats as owned'
n=0
m=0
other=''
for f in /proc/[0-9]*/cgroup; do
  # The teardown's Process.Cgroup is the "0::" line wherever it is in the file
  # (host_linux.go, the last one); a file without one falls back to its first
  # line, which can only be reported as other.
  line=$(grep '^0::' "$f" 2>/dev/null | tail -n 1)
  [ -n "$line" ] || line=$(head -n 1 "$f" 2>/dev/null) || continue
  p=${f%/cgroup}
  p=${p##*/}
  case "$line" in
  0::/*) cg=${line#0::} ;;
  *) cg='' ;;
  esac
  if [ -n "$cg" ] && owned_cg "$cg"; then
    n=$((n + 1))
    if [ "$n" -le 64 ]; then
      echo "  cgroup=$cg"
      ident "$p"
    elif [ "$n" -eq 65 ]; then
      echo "owned_processes_truncated"
    fi
    continue
  fi
  case "$line" in
  *agents-cloud* | *user-999.slice*)
    m=$((m + 1))
    if [ "$m" -le 16 ]; then
      # Kept as read now: the line that was classified, and the identity with it.
      other="$other  cgroup_line=$line
$(ident "$p")
"
    fi
    ;;
  esac
done
echo "owned_processes=$n"
echo '== every other process in a cgroup naming agents-cloud or user-999.slice (not owned by the teardown)'
printf '%s' "$other"
[ "$m" -gt 16 ] && echo "other_processes_truncated"
echo "other_processes=$m"
echo '== runtime cgroup roots outside the helper unit'
for r in agents-cloud-m0 agents-cloud-helper-smoke agents-cloud-helper-persistent; do
  if [ -e "$CG/$r" ]; then echo "PRESENT $r"; else echo "absent $r"; fi
done
echo observe_service_cgroups_done
