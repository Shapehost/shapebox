#!/usr/bin/env bash
# Runs the repository's Python test files (hosted CI job "Python tests (lab
# and release tooling)", docs/ci.md). Standard library only: no pip install,
# no network, no secrets.
#
#   scripts/ci/python-tests.sh            run everything, print a table
#   scripts/ci/python-tests.sh --list     print each file and its class
#   PYTHON=python3.12 JOBS=4 scripts/ci/python-tests.sh
#
# Every tracked test_*.py / *_test.py is in exactly one class:
#
#   run        runs and must pass, with at least one test
#   serial     the same, but run alone after the parallel pass (timing tests)
#   xfail      listed in XFAIL below: runs and must FAIL. If it passes, this
#              script fails, so the entry has to be removed. MACOS_ONLY is the
#              same list for files that pass only on the operator's Mac
#   norun      listed in NORUN below: never started here (it would need a host,
#              a container engine or the network)
#   archive    under internal/*/testdata/: frozen copies of old installers that
#              the Go tests read as data; they are not runnable in place
#
# A listed file that no longer exists also fails the script, so no list can go
# stale. A new test file needs no entry: it is class "run".
#
# Each file runs as `python3 -I -B`: isolated mode (no PYTHON* variables, no
# user site-packages, no current directory on sys.path) and no .pyc files.
# Isolated mode also drops the script's own directory from sys.path, which the
# tests need to import the module beside them, so the launcher below adds
# exactly that one directory and then loads the file with unittest. A file
# that defines no test fails (a silent "Ran 0 tests" is not a pass).
set -euo pipefail

cd "$(git rev-parse --show-toplevel)"

PYTHON=${PYTHON:-python3}
JOBS=${JOBS:-$(getconf _NPROCESSORS_ONLN 2>/dev/null || echo 2)}
FILE_TIMEOUT=${FILE_TIMEOUT:-900} # seconds per file, when timeout(1) exists

# path|reason. The file runs and must fail.
XFAIL='
scripts/lab/test_m3_lab02_install.py|pinned M3 install record: reads packaging/systemd/agents-cloud-control-plane.service, renamed by R8 (#1033)
scripts/lab/test_m5_lab02_install.py|pinned M5 install record: asserts the release root /opt/agents-cloud-services, renamed by R8 (#1033)
scripts/lab/test_checkpoint_ack_fixture.py|expects the old host guard text (Wrong host or user); lab_identity.py raises another since 81a78124f
scripts/lab/test_checkpoint_integrity_fixture.py|expects the old host guard text (Wrong host or user); lab_identity.py raises another since 81a78124f
scripts/lab/test_cold_disposal_fixture.py|expects the old host guard text (Wrong host or user); lab_identity.py raises another since 81a78124f
scripts/lab/test_cold_launch_recovery_fixture.py|expects the old host guard text (Wrong host or user); lab_identity.py raises another since 81a78124f
scripts/lab/test_cold_lifecycle_fixture.py|expects the old host guard text (Wrong host or user); lab_identity.py raises another since 81a78124f
scripts/lab/test_dead_resume_fixture.py|expects the old host guard text (Wrong host or user); lab_identity.py raises another since 81a78124f
scripts/lab/test_desktop_fixture.py|expects the old host guard text (Wrong host or user); lab_identity.py raises another since 81a78124f
scripts/lab/test_idle_wake_fixture.py|expects the old host guard text (Wrong host or user); lab_identity.py raises another since 81a78124f
scripts/lab/test_prelaunch_refusal_fixture.py|expects the old host guard text (Wrong host or user); lab_identity.py raises another since 81a78124f
scripts/lab/test_preview_gateway_mode.py|expects the old host guard text (Wrong host or user); lab_identity.py raises another since 81a78124f
scripts/lab/test_preview_idle_fixture.py|expects the old host guard text (Wrong host or user); lab_identity.py raises another since 81a78124f
scripts/lab/test_publication_memory_cancel_fixture.py|expects the old host guard text (Wrong host or user); lab_identity.py raises another since 81a78124f
scripts/lab/test_publication_memory_fixture.py|expects the old host guard text (Wrong host or user); lab_identity.py raises another since 81a78124f
scripts/lab/test_runtime_install_fixture.py|expects the old host guard text (Wrong host or user); lab_identity.py raises another since 81a78124f
scripts/lab/test_warm_file_cleanup_fixture.py|expects the old host guard text (Wrong host or user); lab_identity.py raises another since 81a78124f
'

# path|reason. Tests of the operator Mac's tooling. On macOS the file runs
# and must pass; anywhere else it runs and must fail, like XFAIL.
MACOS_ONLY='
scripts/lab/test_m3_lab02_fresh.py|tunnel-supervisor.sh reads modes with BSD stat -f, which GNU stat accepts with another meaning
scripts/lab/test_m5_delivery_payloads.py|asserts that /bin/bash is 3.2, the shell of the operator Mac
scripts/lab/test_m5_lab02_disk_survey.py|asserts that /bin/bash is 3.2, the shell of the operator Mac
scripts/lab/test_m5_lab02_node_journal.py|asserts that /bin/bash is 3.2, the shell of the operator Mac
scripts/lab/test_m5_lab02_node_unit_restart.py|asserts that /bin/bash is 3.2, the shell of the operator Mac
scripts/lab/test_m5_lab02_observe.py|asserts that /bin/bash is 3.2, the shell of the operator Mac
scripts/lab/test_m5_lab02_release_verify.py|asserts that /bin/bash is 3.2, the shell of the operator Mac
'
if [ "$(uname -s)" = Darwin ]; then MACOS_XFAIL=""; else MACOS_XFAIL=$MACOS_ONLY; fi

# path|reason. The file is never started.
NORUN='
scripts/lab/test_local_snapshot_apt.py|a root-only fixture script, not a unittest file: needs /root, gpg, dpkg-deb, apt and a network namespace with only lo
'

# path|reason. Runs alone, after the parallel pass.
SERIAL='
scripts/lab/test_lw9_lab02.py|counts polls of a 1 s window: two assertions fail when the runner is loaded
'

# path|reason. Runs with TMPDIR=/tmp instead of the private directory.
SHARED_TMP='
scripts/release/test_verify_bootstrap.py|asserts that an input under the default temporary directory is refused for its unprotected ancestry
'

LAUNCH='
import os, sys, unittest
path = os.path.abspath(sys.argv[1])
directory, name = os.path.split(path)
sys.path.insert(0, directory)
suite = unittest.defaultTestLoader.discover(directory, pattern=name, top_level_dir=directory)
result = unittest.TextTestRunner(verbosity=1).run(suite)
print("SUMMARY ran=%d failed=%d errors=%d skipped=%d" % (
    result.testsRun, len(result.failures), len(result.errors), len(result.skipped)))
if result.testsRun == 0:
    print("no test ran: the file defines no unittest test case")
sys.exit(0 if result.wasSuccessful() and result.testsRun > 0 else 1)
'

list_names() { printf '%s' "$1" | sed -e '/^[[:space:]]*$/d' -e 's/|.*//'; }
reason_of() { printf '%s' "$1" | awk -F'|' -v f="$2" '$1 == f { print $2; exit }'; }
in_list() { list_names "$1" | grep -qxF -- "$2"; }

class_of() {
  case "$1" in internal/*/testdata/*) echo archive; return ;; esac
  if in_list "$XFAIL$MACOS_XFAIL" "$1"; then echo xfail
  elif in_list "$NORUN" "$1"; then echo norun
  elif in_list "$SERIAL" "$1"; then echo serial
  else echo run; fi
}

# --one FILE LOGDIR: run one file, print "rc<TAB>ran<TAB>skipped<TAB>seconds<TAB>file".
if [ "${1:-}" = "--one" ]; then
  file=$2
  if in_list "$SHARED_TMP" "$file"; then export TMPDIR=/tmp; fi
  log="$3/$(printf '%s' "$file" | tr '/' '_').log"
  start=$(date +%s)
  rc=0
  if command -v timeout >/dev/null 2>&1; then
    timeout -k 10 "$FILE_TIMEOUT" "$PYTHON" -I -B -c "$LAUNCH" "$file" >"$log" 2>&1 </dev/null || rc=$?
  else
    "$PYTHON" -I -B -c "$LAUNCH" "$file" >"$log" 2>&1 </dev/null || rc=$?
  fi
  summary=$(grep -E '^SUMMARY ' "$log" | tail -n 1 || true)
  ran=$(printf '%s' "$summary" | sed -n 's/.*ran=\([0-9]*\).*/\1/p')
  skipped=$(printf '%s' "$summary" | sed -n 's/.*skipped=\([0-9]*\).*/\1/p')
  printf '%s\t%s\t%s\t%s\t%s\n' "$rc" "${ran:-0}" "${skipped:-0}" "$(($(date +%s) - start))" "$file"
  exit 0
fi

mapfile_compat() { # bash 3.2 (macOS) has no mapfile
  local line
  FILES=()
  while IFS= read -r line; do FILES+=("$line"); done
}
mapfile_compat < <(git ls-files | grep -E '(^|/)(test_[^/]*|[^/]*_test)\.py$' | LC_ALL=C sort)
if [ "${#FILES[@]}" -eq 0 ]; then echo "no Python test files found" >&2; exit 1; fi

problems=()

# The lists name only tracked test files, each once and in one list.
for entry in $(list_names "$XFAIL$MACOS_ONLY$NORUN$SERIAL$SHARED_TMP"); do
  if ! printf '%s\n' "${FILES[@]}" | grep -qxF -- "$entry"; then
    problems+=("listed file is not a tracked Python test file (remove the entry): $entry")
  fi
done
dup=$(list_names "$XFAIL$MACOS_ONLY$NORUN$SERIAL$SHARED_TMP" | LC_ALL=C sort | uniq -d)
if [ -n "$dup" ]; then problems+=("listed more than once: $(echo $dup)"); fi
for entry in $(list_names "$XFAIL$MACOS_ONLY$NORUN$SERIAL$SHARED_TMP"); do
  for list in "$XFAIL" "$MACOS_ONLY" "$NORUN" "$SERIAL" "$SHARED_TMP"; do
    if in_list "$list" "$entry" && [ -z "$(reason_of "$list" "$entry")" ]; then
      problems+=("entry has no reason: $entry")
    fi
  done
done

if [ "${1:-}" = "--list" ]; then
  for f in "${FILES[@]}"; do printf '%s\t%s\n' "$(class_of "$f")" "$f"; done
  if [ "${#problems[@]}" -gt 0 ]; then printf 'ERROR: %s\n' "${problems[@]}" >&2; exit 1; fi
  exit 0
fi

"$PYTHON" -I -c 'import sys; print("python", sys.version.split()[0], sys.executable)'

logs=$(mktemp -d "${TMPDIR:-/tmp}/python-tests.XXXXXX")
trap 'chmod -R u+rwx "$logs" 2>/dev/null; rm -rf "$logs"' EXIT
# The tests get a private temporary directory. Some tools under test refuse a
# directory that has a group- or world-writable ancestor, which /tmp is: for
# those, start this script with TMPDIR set to a directory that has none (CI
# uses the runner's own temporary directory).
mkdir -m 700 "$logs/tmp"
export PYTHON FILE_TIMEOUT LAUNCH SHARED_TMP TMPDIR="$logs/tmp"

parallel=() serial=()
for f in "${FILES[@]}"; do
  case "$(class_of "$f")" in
    run | xfail) parallel+=("$f") ;;
    serial) serial+=("$f") ;;
  esac
done

: >"$logs/results.tsv"
if [ "${#parallel[@]}" -gt 0 ]; then
  printf '%s\n' "${parallel[@]}" | xargs -P "$JOBS" -I{} bash "$0" --one {} "$logs" >>"$logs/results.tsv"
fi
for f in ${serial[@]+"${serial[@]}"}; do bash "$0" --one "$f" "$logs" >>"$logs/results.tsv"; done

files_passed=0 tests_ran=0 tests_skipped=0 xfailed=0
printf '\n%-8s %5s %4s %5s  %s\n' result tests skip secs file
while IFS=$'\t' read -r rc ran skipped secs file; do
  class=$(class_of "$file")
  show=0
  if [ "$class" = xfail ]; then
    if [ "$rc" -eq 0 ]; then
      result=XPASS show=1
      problems+=("expected to fail but passed (remove it from XFAIL or MACOS_ONLY): $file")
    else
      result=xfail xfailed=$((xfailed + 1))
    fi
  elif [ "$rc" -eq 0 ]; then
    result=ok files_passed=$((files_passed + 1))
    tests_ran=$((tests_ran + ran)) tests_skipped=$((tests_skipped + skipped))
  else
    result=FAIL show=1
    problems+=("failed (exit $rc): $file")
  fi
  printf '%-8s %5s %4s %5s  %s\n' "$result" "$ran" "$skipped" "$secs" "$file"
  if [ "$show" -eq 1 ]; then
    echo "----- output of $file (last 80 lines) -----"
    tail -n 80 "$logs/$(printf '%s' "$file" | tr '/' '_').log"
    echo "-----"
  fi
done < <(LC_ALL=C sort -t$'\t' -k5 "$logs/results.tsv")

started=$(wc -l <"$logs/results.tsv" | tr -d ' ')
expected=$((${#parallel[@]} + ${#serial[@]}))
if [ "$started" -ne "$expected" ]; then
  problems+=("$expected files were scheduled but $started reported a result")
fi

echo
echo "Not counted as passed:"
for f in "${FILES[@]}"; do
  case "$(class_of "$f")" in
    norun) printf '  norun    %s: %s\n' "$f" "$(reason_of "$NORUN" "$f")" ;;
    xfail) printf '  xfail    %s: %s\n' "$f" "$(reason_of "$XFAIL$MACOS_ONLY" "$f")" ;;
    archive) printf '  archive  %s\n' "$f" ;;
  esac
done

echo
echo "Python test files: ${#FILES[@]} tracked; $files_passed passed ($tests_ran tests, $tests_skipped skipped); $xfailed failed as listed."
if [ "${#problems[@]}" -gt 0 ]; then
  printf 'ERROR: %s\n' "${problems[@]}"
  exit 1
fi
echo "OK"
