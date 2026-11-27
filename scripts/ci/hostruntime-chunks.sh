#!/usr/bin/env bash
# Run ./internal/hostruntime in a few -run/-skip groups that each fit a 60m
# lane, instead of one whole-package run. See scripts/ci/README.md.
#
#   scripts/ci/hostruntime-chunks.sh groups             # print the group names
#   scripts/ci/hostruntime-chunks.sh check              # partition check from `go test -list`
#   scripts/ci/hostruntime-chunks.sh run <group> [go test flags...]
#   scripts/ci/hostruntime-chunks.sh args <group>       # print the -run/-skip flags only
#
# Run from the repository root, in the environment that
# docs/testing/hostruntime-test-environment.md describes (TMPDIR, machine-id).
set -euo pipefail

PKG=./internal/hostruntime/
DEATH=TestHostruntimeTransferProcessDeathAtEveryDurableOperation
# DEATH_A selects the process-death kinds of the first death group; every
# other kind, including a new one, runs in death-b.
DEATH_A='^(transition|resume|ordinary)-'
# Top-level families with their own group. Everything else runs in "rest".
TRANSFER='^TestHostruntimeTransfer'
CHECKPOINT='^Test(Checkpoint|Cold)'
REBOOT='^Test(Reboot|Transition)'

CHUNKS=(death-a death-b transfer checkpoint reboot rest)

# flags <group> prints one flag per line.
flags() {
	case "$1" in
	death-a) printf '%s\n' -run "^$DEATH\$/$DEATH_A" ;;
	death-b) printf '%s\n' -run "^$DEATH\$" -skip "^$DEATH\$/$DEATH_A" ;;
	transfer) printf '%s\n' -run "$TRANSFER" -skip "^$DEATH\$" ;;
	checkpoint) printf '%s\n' -run "$CHECKPOINT" ;;
	reboot) printf '%s\n' -run "$REBOOT" ;;
	rest) printf '%s\n' -run . -skip "$TRANSFER|$CHECKPOINT|$REBOOT" ;;
	*) echo "hostruntime-chunks: unknown group '$1' (groups: ${CHUNKS[*]})" >&2; return 2 ;;
	esac
}

# check lists the package and verifies that every top-level test or fuzz
# target is selected by exactly one group, counting the death matrix, which
# death-a and death-b split by subtest, as one group.
check() {
	local list
	list=$(go test -list . "$PKG" | grep -E '^(Test|Fuzz)') || { echo "hostruntime-chunks: go test -list failed" >&2; return 1; }
	local total bad=0 g n
	total=$(grep -c . <<<"$list")
	declare -A hits=()
	for g in "${CHUNKS[@]}"; do
		[ "$g" = death-b ] && continue
		local run skip names
		case "$g" in
		death-a) run="^$DEATH\$" skip='^$' ;;
		transfer) run="$TRANSFER" skip="^$DEATH\$" ;;
		checkpoint) run="$CHECKPOINT" skip='^$' ;;
		reboot) run="$REBOOT" skip='^$' ;;
		rest) run=. skip="$TRANSFER|$CHECKPOINT|$REBOOT" ;;
		esac
		names=$(grep -E -- "$run" <<<"$list" | grep -vE -- "$skip" || true)
		n=$(grep -c . <<<"$names" || true)
		[ "$g" = death-a ] && g="death-a+death-b"
		printf '%-16s %4d tests\n' "$g" "$n"
		while read -r t; do
			[ -n "$t" ] && hits[$t]=$((${hits[$t]:-0} + 1))
		done <<<"$names"
	done
	while read -r t; do
		case "${hits[$t]:-0}" in
		1) ;;
		0) echo "hostruntime-chunks: $t is in no group" >&2; bad=1 ;;
		*) echo "hostruntime-chunks: $t is in ${hits[$t]} groups" >&2; bad=1 ;;
		esac
	done <<<"$list"
	[ "${hits[$DEATH]:-0}" = 1 ] || { echo "hostruntime-chunks: $DEATH is not listed; update DEATH" >&2; bad=1; }
	printf '%-16s %4d tests\n' total "$total"
	[ "$bad" = 0 ] && echo "hostruntime-chunks: partition OK"
	return "$bad"
}

case "${1:-}" in
groups) printf '%s\n' "${CHUNKS[@]}" ;;
check) check ;;
args) flags "${2:?group}" ;;
run)
	g=${2:?group}
	shift 2
	mapfile -t f < <(flags "$g")
	[ "${#f[@]}" -gt 0 ] || exit 2
	echo "hostruntime-chunks: $g: go test ${f[*]} $* $PKG" >&2
	exec go test "${f[@]}" "$@" "$PKG"
	;;
*) sed -n '2,11p' "$0" >&2; exit 2 ;;
esac
