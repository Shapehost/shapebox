#!/usr/bin/env bash
# Run ./internal/hostruntime in -run/-skip groups that each fit a 60m lane,
# instead of one whole-package run. See scripts/ci/README.md.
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

# The two transfer matrices run longer than a lane, so their subtests (one
# per sequence or death kind) are split. Each matrix's last group is the
# complement of its named groups, so a new subtest always runs somewhere.
DEATH=TestHostruntimeTransferProcessDeathAtEveryDurableOperation
DEATH_A='transition-.*|resume-.*|ordinary-.*'
DEATH_B='chain2-cleanup|chain2-cleanup-direct'
IO=TestHostruntimeTransferIOErrorInjectionAtEveryDurableBoundary
IO_A='transition-launch|transition-never|transition-repair|transition-disposal'
IO_B='transition-repair-retained|transition-launch-retained|transition-never-retained|resume-retirement|resume-retirement-retained'
IO_C='resume-disposal|ordinary-recovery|ordinary-disposal|ordinary-cleanup|reboot-retirement'
IO_D='transition-collect|transition-cleanup|transition-ambiguous'
IO_E='reboot-collection-v2|chain2-collect-1'
IO_F='chain2-collect-2|qualification-history-prune'
IO_G='chain2-cleanup'
IO_H='chain2-cleanup-direct'
# Top-level families with their own group. Everything else runs in "rest".
TRANSFER='^TestHostruntimeTransfer'
CHECKPOINT='^Test(Checkpoint|Cold)'
REBOOT='^Test(Reboot|Transition)'
# The qualification history tests take about 75 minutes together; each
# long-run test gets its own group.
QHIST='^TestQualificationHistory'
QRENEW='^TestQualificationHistoryRetentionLongRunRenewals$'
QPOOL='^TestQualificationHistoryRetentionLongRunPool$'

sub() { printf '^%s$/^(%s)$' "$1" "$2"; }

# Each row: group, -run, -skip ("" for none).
table() {
	cat <<-ROWS
	death-a	$(sub "$DEATH" "$DEATH_A")
	death-b	$(sub "$DEATH" "$DEATH_B")
	death-c	^$DEATH\$	$(sub "$DEATH" "$DEATH_A|$DEATH_B")
	io-a	$(sub "$IO" "$IO_A")
	io-b	$(sub "$IO" "$IO_B")
	io-c	$(sub "$IO" "$IO_C")
	io-d	$(sub "$IO" "$IO_D")
	io-e	$(sub "$IO" "$IO_E")
	io-f	$(sub "$IO" "$IO_F")
	io-g	$(sub "$IO" "$IO_G")
	io-h	$(sub "$IO" "$IO_H")
	io-rest	^$IO\$	$(sub "$IO" "$IO_A|$IO_B|$IO_C|$IO_D|$IO_E|$IO_F|$IO_G|$IO_H")
	transfer	$TRANSFER	^($DEATH|$IO)\$
	checkpoint	$CHECKPOINT
	reboot	$REBOOT
	qhist	$QHIST	$QRENEW|$QPOOL
	qhist-renewals	$QRENEW
	qhist-pool	$QPOOL
	rest	.	$TRANSFER|$CHECKPOINT|$REBOOT|$QHIST
	ROWS
}

row() { table | awk -F'\t' -v g="$1" '$1 == g { print; found = 1 } END { exit !found }'; }

# flags <group> prints one flag per line.
flags() {
	local r run skip
	r=$(row "$1") || { echo "hostruntime-chunks: unknown group '$1' (groups: $(table | cut -f1 | tr '\n' ' '))" >&2; return 2; }
	run=$(cut -f2 <<<"$r")
	skip=$(cut -f3 <<<"$r")
	printf '%s\n' -run "$run"
	[ -z "$skip" ] || printf '%s\n' -skip "$skip"
}

# check lists the package and verifies that every top-level test or fuzz
# target is selected by exactly one group. The groups that split one matrix
# by subtest count as one: only the top-level part of a pattern (before the
# first /) selects top-level names, and a -skip with a subtest part skips no
# top-level test.
check() {
	local list bad=0 g run skip names n key
	list=$(go test -list . "$PKG" | grep -E '^(Test|Fuzz)') || { echo "hostruntime-chunks: go test -list failed" >&2; return 1; }
	declare -A hits=() seen=()
	while IFS=$'\t' read -r g run skip; do
		key=$g
		case "$run$skip" in */*) key=${run%%/*} ;; esac
		names=$(grep -E -- "${run%%/*}" <<<"$list" || true)
		case "$skip" in "" | */*) ;; *) names=$(grep -vE -- "$skip" <<<"$names" || true) ;; esac
		n=$(grep -c . <<<"$names" || true)
		printf '%-15s %4d top-level tests\n' "$g" "$n"
		[ -z "${seen[$key]:-}" ] || continue
		seen[$key]=1
		while read -r t; do
			[ -n "$t" ] && hits[$t]=$((${hits[$t]:-0} + 1))
		done <<<"$names"
	done < <(table)
	while read -r t; do
		case "${hits[$t]:-0}" in
		1) ;;
		0) echo "hostruntime-chunks: $t is in no group" >&2; bad=1 ;;
		*) echo "hostruntime-chunks: $t is in ${hits[$t]} groups" >&2; bad=1 ;;
		esac
	done <<<"$list"
	for t in "$DEATH" "$IO"; do
		grep -qx -- "$t" <<<"$list" || { echo "hostruntime-chunks: $t is not listed; update the script" >&2; bad=1; }
	done
	printf '%-15s %4d\n' total "$(grep -c . <<<"$list")"
	[ "$bad" = 0 ] && echo "hostruntime-chunks: partition OK"
	return "$bad"
}

case "${1:-}" in
groups) table | cut -f1 ;;
check) check ;;
args) flags "${2:?group}" ;;
run)
	g=${2:?group}
	shift 2
	f=$(flags "$g") || exit 2
	mapfile -t f <<<"$f"
	echo "hostruntime-chunks: $g: go test ${f[*]} $* $PKG" >&2
	exec go test "${f[@]}" "$@" "$PKG"
	;;
*) sed -n '2,11p' "$0" >&2; exit 2 ;;
esac
