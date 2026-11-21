#!/bin/bash
# Runs a command in a fresh PID namespace (with its own /proc) after pinning a
# live process on every listed PID. It reproduces the fake-PID flake
# deterministically: fixtures that record a small PID for a process that must
# be gone fail with "recovery required" when that PID is live
# (docs/testing/hostruntime-test-environment.md, "Fixture PIDs").
#
# Usage, as root (it needs CAP_SYS_ADMIN for unshare and ns_last_pid):
#   run-with-pinned-pids.sh [PID-LIST] -- COMMAND [ARG...]
# PID-LIST is a space-separated list of N or A-B items. The default pins every
# PID from 2 to 1100 and the large historical fixture PIDs 999981, 999991 and
# 999994. After pinning, the next PID the namespace assigns is PIN_NEXT
# (default 5000), so the command and its threads never take a pinned PID.
set -euo pipefail
if [ "${PIN_INNER:-}" != 1 ]; then
	exec unshare --pid --fork --mount-proc env PIN_INNER=1 "$0" "$@"
fi
spec="2-1100 999981 999991 999994"
if [ "${1:-}" != "--" ]; then
	spec=$1
	shift
fi
[ "${1:-}" = "--" ] && shift
[ $# -gt 0 ] || { echo "usage: $0 [PID-LIST] -- COMMAND [ARG...]" >&2; exit 2; }
n=0
for item in $spec; do
	case $item in
	*-*) a=${item%-*} b=${item#*-} ;;
	*) a=$item b=$item ;;
	esac
	for ((p = a; p <= b; p++)); do
		echo $((p - 1)) >/proc/sys/kernel/ns_last_pid
		sleep infinity &
		if [ "$!" != "$p" ]; then
			echo "pin: wanted PID $p, got $!" >&2
			exit 3
		fi
		n=$((n + 1))
	done
done
next=${PIN_NEXT:-5000}
echo $((next - 1)) >/proc/sys/kernel/ns_last_pid
echo "pin: $n live processes pinned ($spec); next PID $next" >&2
# PID 1 of the namespace is this shell; when it exits the kernel kills every
# pinned process with it.
"$@"
