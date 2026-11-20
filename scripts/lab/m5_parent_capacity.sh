#!/bin/bash
# Mac side of the read-only lab parent capacity observer (M5 W2 and W3 pre-checks,
# docs/runbooks/m5-lab02-installed-transition.md, "Parent capacity pre-check").
#
#   /bin/bash m5_parent_capacity.sh <new-evidence-dir> <observe.py sha256> [threshold-gib]
#
# It is separate from parent-observe.py, which stays the unchanged comparison
# baseline. It sends scripts/lab/m5_parent_capacity/observe.py (beside this file)
# once, over the same strict SSH path previous operators used for the parent
# (root@192.168.50.141, BatchMode=yes, StrictHostKeyChecking=yes; run outside any
# network sandbox), as `python3 -I -B - <threshold_bytes>` with the file on stdin.
# Nothing is copied to the parent and nothing there is changed.
#
# Before sending it refuses (exit 2, nothing sent) unless: the evidence directory
# is absolute, does not exist and its parent does; the payload's SHA-256 equals the
# second argument (its pin row); the threshold is an integer GiB in 1..9999 with no
# leading zero (default 30). The evidence directory (0700) receives the copy of
# the payload that is sent (observe.py, re-hashed after the copy, so the bytes
# sent are the bytes checked), the raw payload output (parent-capacity.txt), SSH's
# stderr (ssh-stderr.txt), the request (request.txt) and this script's own output
# (result.txt), each 0600. SSH's stdout and stderr files are each capped at
# 1 MiB (ulimit -f); a larger output stops SSH and fails the check.
#
# After the call it checks the output on the Mac: at most 65536 bytes and 400
# lines; exactly one threshold_bytes= equal to the request, one margin_bytes= and
# one problems= line; the payload's last line parent_capacity_ok=true|false; and,
# for true, problems=none and margin_bytes >= threshold_bytes recomputed here. It
# prints the payload's lines, then mac_check=pass|fail:<reason>, and as its last
# line its own verdict parent_capacity_ok=true|false. Exit 0 for true, 1 for false.
#
# The call is bounded by PCAP_TIMEOUT_S seconds (default 180, 1..600), after which
# SSH is killed and the verdict is false. bash 3.2 (macOS /bin/bash); no secrets
# are read or printed.
set -u
PARENT=root@192.168.50.141
MAX_BYTES=65536
MAX_LINES=400

refuse() {
	printf 'refused: %s\n' "$1"
	printf 'parent_capacity_ok=false\n'
	exit 2
}

[ $# -ge 2 ] && [ $# -le 3 ] || refuse 'usage: m5_parent_capacity.sh <new-evidence-dir> <observe.py sha256> [threshold-gib]'
E=$1
WANT=$2
if [ $# -eq 3 ]; then TG=$3; else TG=30; fi
TIMEOUT_S=${PCAP_TIMEOUT_S:-180}

case $E in
/*) ;;
*) refuse evidence_dir_not_absolute ;;
esac
case $E in
*[!A-Za-z0-9._/+-]* | */../* | */.. | */./* | */.) refuse evidence_dir_invalid ;;
esac
if [ -e "$E" ] || [ -L "$E" ]; then refuse evidence_dir_exists; fi
[ -d "${E%/*}/" ] || refuse evidence_parent_missing
case $WANT in
'' | *[!0-9a-f]*) refuse payload_sha256_invalid ;;
esac
[ ${#WANT} -eq 64 ] || refuse payload_sha256_invalid
case $TG in
'' | *[!0-9]* | 0*) refuse threshold_gib_invalid ;;
esac
[ ${#TG} -le 4 ] || refuse threshold_gib_invalid
case $TIMEOUT_S in
'' | *[!0-9]* | 0*) refuse timeout_invalid ;;
esac
[ ${#TIMEOUT_S} -le 3 ] && [ "$TIMEOUT_S" -le 600 ] || refuse timeout_invalid
TB=$((TG * 1073741824))

case $0 in
*/*) HERE=${0%/*} ;;
*) HERE=. ;;
esac
PAYLOAD=$HERE/m5_parent_capacity/observe.py
[ -f "$PAYLOAD" ] && [ ! -L "$PAYLOAD" ] || refuse payload_missing
GOT=$(/usr/bin/shasum -a 256 "$PAYLOAD" | /usr/bin/cut -c1-64)
[ "$GOT" = "$WANT" ] || refuse "payload_sha256_mismatch got=$GOT"

umask 077
/bin/mkdir "$E" || refuse evidence_dir_create_failed
SENT=$E/observe.py
/bin/cp "$PAYLOAD" "$SENT" || refuse payload_copy_failed
GOT=$(/usr/bin/shasum -a 256 "$SENT" | /usr/bin/cut -c1-64)
[ "$GOT" = "$WANT" ] || refuse "payload_sha256_mismatch got=$GOT"
REMOTE="python3 -I -B - $TB"
{
	printf 'parent=%s\n' "$PARENT"
	printf 'remote_command=%s\n' "$REMOTE"
	printf 'payload_sha256=%s\n' "$GOT"
	printf 'threshold_gib=%s threshold_bytes=%s timeout_s=%s\n' "$TG" "$TB" "$TIMEOUT_S"
	printf 'started_at=%s\n' "$(/bin/date -u +%Y-%m-%dT%H:%M:%SZ)"
} >"$E/request.txt"

(
	ulimit -f 1024 || exit 125
	exec ssh -T -o BatchMode=yes -o StrictHostKeyChecking=yes -o ConnectTimeout=10 \
		-o ServerAliveInterval=10 -o ServerAliveCountMax=3 \
		-o ForwardAgent=no -o ForwardX11=no -o ClearAllForwardings=yes \
		"$PARENT" "$REMOTE"
) <"$SENT" >"$E/parent-capacity.txt" 2>"$E/ssh-stderr.txt" &
SSH_PID=$!
(
	trap 'kill -TERM "$SLEEP_PID" 2>/dev/null; exit 0' TERM
	/bin/sleep "$TIMEOUT_S" &
	SLEEP_PID=$!
	wait "$SLEEP_PID"
	printf 'timeout\n' >"$E/timeout.txt"
	kill -TERM "$SSH_PID"
) </dev/null >/dev/null 2>&1 &
WATCH_PID=$!
wait "$SSH_PID"
SSH_RC=$?
kill -TERM "$WATCH_PID" 2>/dev/null
wait "$WATCH_PID" 2>/dev/null
/bin/chmod 600 "$E"/*.txt "$SENT"

O=$E/parent-capacity.txt
check=pass
fail() { [ "$check" = pass ] && check="fail:$1"; }
count() { /usr/bin/grep -c "$1" "$O" 2>/dev/null; }
value() { /usr/bin/sed -n "s/^$1=\\([0-9-][0-9]*\\)\\( .*\\)\\{0,1\\}\$/\\1/p" "$O"; }

BYTES=$(/usr/bin/wc -c <"$O" | /usr/bin/tr -d ' ')
LINES=$(/usr/bin/wc -l <"$O" | /usr/bin/tr -d ' ')
[ -f "$E/timeout.txt" ] && fail timeout
[ "$SSH_RC" -eq 0 ] || fail "ssh_exit_$SSH_RC"
if [ "$BYTES" -gt "$MAX_BYTES" ] || [ "$LINES" -gt "$MAX_LINES" ]; then
	fail output_oversize
	SHOW=no
else
	SHOW=yes
fi
LAST=$(/usr/bin/tail -n 1 "$O")
PAYLOAD_OK=
case $LAST in
parent_capacity_ok=true) PAYLOAD_OK=true ;;
parent_capacity_ok=false) PAYLOAD_OK=false ;;
*) fail no_verdict_line ;;
esac
[ "$(count '^parent_capacity_ok=')" = 1 ] || fail verdict_line_count
[ "$(count '^threshold_bytes=')" = 1 ] || fail threshold_line_count
[ "$(count '^margin_bytes=')" = 1 ] || fail margin_line_count
[ "$(count '^problems=')" = 1 ] || fail problems_line_count
GOT_TB=$(value threshold_bytes)
MARGIN=$(value margin_bytes)
[ "$GOT_TB" = "$TB" ] || fail threshold_mismatch
case $MARGIN in
'' | -) MARGIN= ;;
-*[!0-9]* | [0-9]*[!0-9]*) MARGIN= ;;
esac
if [ "$PAYLOAD_OK" = true ]; then
	/usr/bin/grep -qx 'problems=none' "$O" || fail problems_not_none
	if [ -z "$MARGIN" ] || [ ${#MARGIN} -gt 18 ]; then
		fail margin_unreadable
	elif [ "$MARGIN" -lt "$TB" ]; then
		fail margin_below_threshold
	fi
fi
OK=false
[ "$check" = pass ] && [ "$PAYLOAD_OK" = true ] && OK=true

{
	printf 'evidence=%s\n' "$E"
	printf 'payload_sha256=%s\n' "$GOT"
	printf 'ssh_exit=%s output_bytes=%s output_lines=%s\n' "$SSH_RC" "$BYTES" "$LINES"
	if [ "$SHOW" = yes ]; then
		/usr/bin/sed '$d' "$O" | LC_ALL=C /usr/bin/tr -c '\n -~' '?' | /usr/bin/cut -c1-600
		[ -n "$PAYLOAD_OK" ] || /usr/bin/tail -n 1 "$O" | LC_ALL=C /usr/bin/tr -c '\n -~' '?' | /usr/bin/cut -c1-600
		[ -n "$PAYLOAD_OK" ] && printf 'payload_parent_capacity_ok=%s\n' "$PAYLOAD_OK"
	fi
	printf 'mac_check=%s\n' "$check"
	printf 'parent_capacity_ok=%s\n' "$OK"
} | /usr/bin/tee "$E/result.txt"
/bin/chmod 600 "$E/result.txt"
[ "$OK" = true ] && exit 0
exit 1
