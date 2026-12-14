#!/usr/bin/env bash
# Run ./internal/hostruntime in -run/-skip groups that each fit a 60m lane,
# instead of one whole-package run. See scripts/ci/README.md.
#
#   scripts/ci/hostruntime-chunks.sh groups             # print the group names
#   scripts/ci/hostruntime-chunks.sh check              # partition check from `go test -list`
#   scripts/ci/hostruntime-chunks.sh check-list         # read Linux -test.list output from stdin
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
	local list
	list=$(go test -list . "$PKG" | grep -E '^(Test|Fuzz)') || { echo "hostruntime-chunks: go test -list failed" >&2; return 1; }
	check_list <<<"$list"
}

# Accept a compiled Linux test binary's -test.list output on other hosts too.
check_list() {
	awk -F '\t' -v death="$DEATH" -v io="$IO" '
		NR == FNR {
			name[++groups] = $1
			split($2, pattern, "/")
			run[groups] = pattern[1]
			skip[groups] = index($3, "/") ? "" : $3
			key[groups] = index($2 $3, "/") ? pattern[1] : $1
			next
		}
		/^(Test|Fuzz)/ {
			if (listed[$0]++) {
				print "hostruntime-chunks: duplicate test " $0 > "/dev/stderr"
				bad = 1
			}
			total++
			hits = 0
			for (g = 1; g <= groups; g++) {
				if ($0 !~ run[g] || (skip[g] != "" && $0 ~ skip[g])) continue
				count[g]++
				if (seen[key[g]] != total) hits++
				seen[key[g]] = total
			}
			if (hits != 1) {
				print "hostruntime-chunks: " $0 " is in " hits " groups" > "/dev/stderr"
				bad = 1
			}
		}
		END {
			for (g = 1; g <= groups; g++) printf "%-15s %4d top-level tests\n", name[g], count[g]
			if (!listed[death] || !listed[io]) {
				print "hostruntime-chunks: missing Linux transfer matrix" > "/dev/stderr"
				bad = 1
			}
			printf "%-15s %4d\n", "total", total
			if (!bad) print "hostruntime-chunks: partition OK"
			exit bad
		}
	' <(table) -
}

case "${1:-}" in
groups) table | cut -f1 ;;
check) check ;;
check-list) check_list ;;
args) flags "${2:?group}" ;;
run)
	g=${2:?group}
	shift 2
	f=$(flags "$g") || exit 2
	# A second selector replaces the group selection, and inherited journal
	# filters can leave an entire matrix empty while go test reports PASS.
	case "$g" in
		io-*|death-*|transfer)
			if [[ -n ${SHAPEBOX_HJ_SEQUENCES:-} || ${SHAPEBOX_HJ_STRIDE:-1} != 1 ]]; then
				echo "hostruntime-chunks: unset SHAPEBOX_HJ_SEQUENCES and SHAPEBOX_HJ_STRIDE for full groups" >&2
				exit 2
			fi ;;
	esac
	for arg in "$@"; do
		if [[ "$arg" =~ ^--?(test[.])?(args|run|skip|list|fuzz)(=|$) ]]; then
			echo "hostruntime-chunks: group selection cannot be overridden" >&2
			exit 2
		fi
	done
	flags_array=()
	while IFS= read -r line; do flags_array+=("$line"); done <<<"$f"
	echo "hostruntime-chunks: $g: go test ${flags_array[*]} $* $PKG" >&2
	exec go test "${flags_array[@]}" "$@" "$PKG"
	;;
*) sed -n '2,11p' "$0" >&2; exit 2 ;;
esac
