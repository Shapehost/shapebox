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
#   run        runs; every test must pass, and there must be at least one
#   serial     the same, but run alone after the parallel pass (timing tests)
#   listed     has an entry in KNOWN_FAILURES (or, off macOS, MACOS_ONLY): it
#              runs, and the set of its failing or erroring tests must be
#              EXACTLY the test ids of the entry. Any other failure, a file
#              that does not load, a crash or a timeout fails this script,
#              and so does a listed test that passes (remove its id then)
#              A file with a FLAKY entry runs once more when it fails only in
#              the tests of that entry; the retry is printed
#   norun      listed in NORUN below: never started here (it would need a host,
#              a container engine or the network)
#   archive    under internal/*/testdata/: frozen copies of old installers that
#              the Go tests read as data; they are not runnable in place
#
# A listed file that no longer exists also fails the script, so no list can go
# stale. A new test file needs no entry: it is class "run".
#
# Each file runs as `python3 -I -B`: isolated mode (the interpreter ignores
# PYTHON* variables and user site-packages, and the current directory is not
# on sys.path) and no .pyc files. Isolated mode also drops the script's own
# directory from sys.path, which the tests need to import the module beside
# them, so the launcher below adds exactly that one directory and then loads
# the file with unittest. A file that defines no test fails (a silent "Ran 0
# tests" is not a pass). Tests start other interpreters without -I, so every
# PYTHON* variable except this script's own PYTHON is unset first.
set -euo pipefail
# The tests create files and assert their modes; 13 files fail under 0002.
umask 022
for name in $(compgen -e); do
  case "$name" in PYTHON) ;; PYTHON*) unset "$name" ;; esac
done

cd "$(git rev-parse --show-toplevel)"

PYTHON=${PYTHON:-python3}
JOBS=${JOBS:-$(getconf _NPROCESSORS_ONLN 2>/dev/null || echo 2)}
FILE_TIMEOUT=${FILE_TIMEOUT:-900} # seconds per file, when timeout(1) exists

# path|test ids, comma-separated|reason. The file runs; exactly these tests
# must fail or error, and every other test must pass. A test id is what
# unittest prints: module.Class.method (the module is the one that defines the
# class, so a test class imported from another file keeps that file's name).
KNOWN_FAILURES='
scripts/lab/test_m3_lab02_install.py|test_m3_lab02_install.NodeTests.test_pins_are_the_fresh_cycle_inputs|pinned M3 install record: reads the control-plane unit file under its name from before R8 (#1033)
scripts/lab/test_m5_lab02_install.py|test_m5_lab02_install.ConfigTests.test_services_config_fields_exist_in_strict_go_config|pinned M5 install record: asserts the services release root under its name from before R8 (#1033)
scripts/lab/test_checkpoint_ack_fixture.py|test_checkpoint_ack_fixture.ArgumentTests.test_valid_mode_reaches_host_guard_without_filesystem_actions|asserts the old guard text (Wrong host or user) and does not stub the SMBIOS UUID that lab_identity.require_lab reads first, so it errors on that read or gets the new text; digest-pinned in evidence manifests, so not edited
scripts/lab/test_checkpoint_integrity_fixture.py|test_checkpoint_ack_fixture.ArgumentTests.test_valid_mode_reaches_host_guard_without_filesystem_actions,test_checkpoint_integrity_fixture.IntegrityFaultTests.test_isolated_mode_requires_full_chain|asserts the old guard text (Wrong host or user) and does not stub the SMBIOS UUID that lab_identity.require_lab reads first, so it errors on that read or gets the new text; digest-pinned in evidence manifests, so not edited
scripts/lab/test_cold_disposal_fixture.py|test_checkpoint_ack_fixture.ArgumentTests.test_valid_mode_reaches_host_guard_without_filesystem_actions,test_cold_disposal_fixture.ColdDisposalFixtureTests.test_disposal_mode_requires_full_isolated_cold_chain|asserts the old guard text (Wrong host or user) and does not stub the SMBIOS UUID that lab_identity.require_lab reads first, so it errors on that read or gets the new text; digest-pinned in evidence manifests, so not edited
scripts/lab/test_cold_launch_recovery_fixture.py|test_checkpoint_ack_fixture.ArgumentTests.test_valid_mode_reaches_host_guard_without_filesystem_actions,test_cold_launch_recovery_fixture.ColdLaunchFaultTests.test_launch_recovery_requires_isolated_mode_and_excludes_disposal|asserts the old guard text (Wrong host or user) and does not stub the SMBIOS UUID that lab_identity.require_lab reads first, so it errors on that read or gets the new text; digest-pinned in evidence manifests, so not edited
scripts/lab/test_cold_lifecycle_fixture.py|test_checkpoint_ack_fixture.ArgumentTests.test_valid_mode_reaches_host_guard_without_filesystem_actions,test_cold_lifecycle_fixture.ColdLifecycleTests.test_lifecycle_requires_isolated_chain_and_excludes_fault_modes|asserts the old guard text (Wrong host or user) and does not stub the SMBIOS UUID that lab_identity.require_lab reads first, so it errors on that read or gets the new text; digest-pinned in evidence manifests, so not edited
scripts/lab/test_dead_resume_fixture.py|test_checkpoint_ack_fixture.ArgumentTests.test_valid_mode_reaches_host_guard_without_filesystem_actions,test_dead_resume_fixture.DeadResumeFixtureTests.test_only_isolated_managed_mode_is_accepted|asserts the old guard text (Wrong host or user) and does not stub the SMBIOS UUID that lab_identity.require_lab reads first, so it errors on that read or gets the new text; digest-pinned in evidence manifests, so not edited
scripts/lab/test_desktop_fixture.py|test_desktop_fixture.DesktopFixtureTests.test_desktop_mode_only_reaches_fixed_host_guard|asserts the old guard text (Wrong host or user) and does not stub the SMBIOS UUID that lab_identity.require_lab reads first, so it errors on that read or gets the new text; digest-pinned in evidence manifests, so not edited
scripts/lab/test_idle_wake_fixture.py|test_idle_wake_fixture.IdleArgumentTests.test_real_parser_accepts_only_isolated_mode|asserts the old guard text (Wrong host or user) and does not stub the SMBIOS UUID that lab_identity.require_lab reads first, so it errors on that read or gets the new text; digest-pinned in evidence manifests, so not edited
scripts/lab/test_prelaunch_refusal_fixture.py|test_checkpoint_ack_fixture.ArgumentTests.test_valid_mode_reaches_host_guard_without_filesystem_actions,test_prelaunch_refusal_fixture.PrelaunchFixtureTests.test_cold_status_bound_and_mode_isolation,test_prelaunch_refusal_fixture.PrelaunchFixtureTests.test_mode_requires_isolated_fresh_managed_candidate|asserts the old guard text (Wrong host or user) and does not stub the SMBIOS UUID that lab_identity.require_lab reads first, so it errors on that read or gets the new text; digest-pinned in evidence manifests, so not edited
scripts/lab/test_preview_gateway_mode.py|test_preview_gateway_mode.GatewayModeTests.test_existing_gateway_mode_reaches_host_guard_and_rejects_mixed_modes|asserts the old guard text (Wrong host or user) and does not stub the SMBIOS UUID that lab_identity.require_lab reads first, so it errors on that read or gets the new text; digest-pinned in evidence manifests, so not edited
scripts/lab/test_preview_idle_fixture.py|test_preview_idle_fixture.PreviewIdleTests.test_real_parser_isolated_mode|asserts the old guard text (Wrong host or user) and does not stub the SMBIOS UUID that lab_identity.require_lab reads first, so it errors on that read or gets the new text; digest-pinned in evidence manifests, so not edited
scripts/lab/test_publication_memory_cancel_fixture.py|test_publication_memory_cancel_fixture.MemoryCancelFlags.test_mode_is_fresh_and_separate|asserts the old guard text (Wrong host) and does not stub the SMBIOS UUID that lab_identity.require_lab reads first, so it errors on that read or gets the new text; digest-pinned in evidence manifests, so not edited
scripts/lab/test_publication_memory_fixture.py|test_publication_memory_fixture.PublicationMemoryFlagTests.test_only_fresh_publication_mode_reaches_host_guard|asserts the old guard text (Wrong host) and does not stub the SMBIOS UUID that lab_identity.require_lab reads first, so it errors on that read or gets the new text; digest-pinned in evidence manifests, so not edited
scripts/lab/test_runtime_install_fixture.py|test_runtime_install_fixture.ResourceEnvelopeFlagTests.test_exact_mode_reaches_existing_host_guard|asserts the old guard text (Wrong host or user) and does not stub the SMBIOS UUID that lab_identity.require_lab reads first, so it errors on that read or gets the new text; digest-pinned in evidence manifests, so not edited
scripts/lab/test_warm_file_cleanup_fixture.py|test_checkpoint_ack_fixture.ArgumentTests.test_valid_mode_reaches_host_guard_without_filesystem_actions,test_warm_file_cleanup_fixture.WarmFixtureTests.test_parser_accepts_isolated_mode_but_rejects_mixed_modes|asserts the old guard text (Wrong host or user) and does not stub the SMBIOS UUID that lab_identity.require_lab reads first, so it errors on that read or gets the new text; digest-pinned in evidence manifests, so not edited
'

# The same, for tests of the tooling of the operator Mac. On macOS these files
# are class "run" (every test must pass); anywhere else exactly the listed
# tests must fail.
MACOS_ONLY='
scripts/lab/test_m3_lab02_fresh.py|test_m3_lab02_fresh.TunnelSupervisor.test_killing_the_supervisor_stops_ssh_and_records_it,test_m3_lab02_fresh.TunnelSupervisor.test_records_start_and_exit_and_refuses_a_reused_name,test_m3_lab02_fresh.TunnelSupervisor.test_refuses_unsafe_inputs_without_starting_ssh|tunnel-supervisor.sh reads modes with BSD stat -f, which GNU stat accepts with another meaning
scripts/lab/test_m5_delivery_payloads.py|test_m5_delivery_payloads.PayloadValues.test_payloads_parse_under_bash_3_2|asserts that /bin/bash is 3.2, the shell of the operator Mac
scripts/lab/test_m5_lab02_disk_survey.py|test_m5_lab02_disk_survey.Text.test_parses_under_bash_32|asserts that /bin/bash is 3.2, the shell of the operator Mac
scripts/lab/test_m5_lab02_node_journal.py|test_m5_lab02_node_journal.Text.test_parses_under_bash_32_and_python_39|asserts that /bin/bash is 3.2, the shell of the operator Mac
scripts/lab/test_m5_lab02_node_unit_restart.py|test_m5_lab02_node_unit_restart.Text.test_parses_under_bash_32_and_python_39|asserts that /bin/bash is 3.2, the shell of the operator Mac
scripts/lab/test_m5_lab02_observe.py|test_m5_lab02_observe.Validation.test_payload_set_parses_under_bash_32|asserts that /bin/bash is 3.2, the shell of the operator Mac
scripts/lab/test_m5_lab02_release_verify.py|test_m5_lab02_release_verify.Validation.test_parses_under_bash_3_2|asserts that /bin/bash is 3.2, the shell of the operator Mac
'
if [ "$(uname -s)" = Darwin ]; then LISTED=$KNOWN_FAILURES; else LISTED=$KNOWN_FAILURES$MACOS_ONLY; fi

# path|test ids, comma-separated|reason. Tests known to fail now and then for
# a reason that is not a defect of the tree, in files that cannot be edited.
# When a file fails and its unlisted failures are all among these ids, the
# file runs once more, and that second run decides. Any other unlisted
# failure, a listed test that did not fail, a crash or a timeout is never
# retried. A file may also be in KNOWN_FAILURES or MACOS_ONLY.
FLAKY='
scripts/lab/test_m5_lab02_observe.py|test_m5_lab02_observe.Qualification.test_captures_acceptances_and_newest|the fixture truncates its timestamps to whole seconds, so age_s can print 94 where the test expects 95 to 99 (about 1 run in 8 to 10 on a fast machine); the file is digest-pinned by the M5 installed-transition runbook, so it is not edited
'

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
listed = set(filter(None, sys.argv[2].split(",")))
directory, name = os.path.split(path)
sys.path.insert(0, directory)
suite = unittest.defaultTestLoader.discover(directory, pattern=name, top_level_dir=directory)
result = unittest.TextTestRunner(verbosity=1).run(suite)
# A subtest reports under the id of its test; a file that does not load
# reports as unittest.loader._FailedTest.<module>, which no list names.
failing = {getattr(test, "test_case", test).id() for test, _ in result.failures + result.errors}
failing |= {test.id() for test in result.unexpectedSuccesses}
for test_id in sorted(failing - listed):
    print("UNLISTED FAILURE", test_id)
for test_id in sorted(listed - failing):
    print("LISTED BUT DID NOT FAIL", test_id)
if result.testsRun == 0:
    print("no test ran: the file defines no unittest test case")
ok = result.testsRun > 0 and failing == listed
print("SUMMARY ran=%d listed_failures=%d skipped=%d verdict=%s" % (
    result.testsRun, len(failing & listed), len(result.skipped), "ok" if ok else "bad"))
sys.exit(0 if ok else 1)
'

list_names() { printf '%s' "$1" | sed -e '/^[[:space:]]*$/d' -e 's/|.*//'; }
reason_of() { printf '%s' "$1" | awk -F'|' -v f="$2" '$1 == f && NF > 1 { print $NF; exit }'; }
ids_of() { printf '%s' "$1" | awk -F'|' -v f="$2" '$1 == f { print $2; exit }'; }
in_list() { list_names "$1" | grep -qxF -- "$2"; }

class_of() {
  case "$1" in internal/*/testdata/*) echo archive; return ;; esac
  if in_list "$LISTED" "$1"; then echo listed
  elif in_list "$NORUN" "$1"; then echo norun
  elif in_list "$SERIAL" "$1"; then echo serial
  else echo run; fi
}

# --one FILE LOGDIR: run one file, print
# "rc<TAB>ran<TAB>listed failures<TAB>skipped<TAB>seconds<TAB>file<TAB>retried ids or -".
if [ "${1:-}" = "--one" ]; then
  file=$2
  if in_list "$SHARED_TMP" "$file"; then export TMPDIR=/tmp; fi
  ids=$(ids_of "$LISTED" "$file")
  log="$3/$(printf '%s' "$file" | tr '/' '_').log"
  start=$(date +%s)
  attempt() {
    rc=0
    if command -v timeout >/dev/null 2>&1; then
      timeout -k 10 "$FILE_TIMEOUT" "$PYTHON" -I -B -c "$LAUNCH" "$file" "$ids" >"$log" 2>&1 </dev/null || rc=$?
    else
      "$PYTHON" -I -B -c "$LAUNCH" "$file" "$ids" >"$log" 2>&1 </dev/null || rc=$?
    fi
  }
  attempt
  # One retry, only when the launcher reached its verdict (exit 1, not a
  # crash or a timeout), every listed test failed, and each unlisted failure
  # is a FLAKY id of this file.
  retried=-
  flaky=$(ids_of "$FLAKY" "$file")
  if [ "$rc" -eq 1 ] && [ -n "$flaky" ] && grep -q '^SUMMARY .*verdict=bad$' "$log" &&
    ! grep -qE '^(LISTED BUT DID NOT FAIL |no test ran)' "$log"; then
    unlisted=$(sed -n 's/^UNLISTED FAILURE //p' "$log" | LC_ALL=C sort -u)
    other=$(printf '%s\n' "$unlisted" | grep -vxF -f <(printf '%s\n' "$flaky" | tr ',' '\n') || true)
    if [ -n "$unlisted" ] && [ -z "$other" ]; then
      retried=$(printf '%s' "$unlisted" | tr '\n' ',')
      mv "$log" "$log.first"
      attempt
    fi
  fi
  summary=$(grep -E '^SUMMARY ' "$log" | tail -n 1 || true)
  ran=$(printf '%s' "$summary" | sed -n 's/.*ran=\([0-9]*\).*/\1/p')
  skipped=$(printf '%s' "$summary" | sed -n 's/.*skipped=\([0-9]*\).*/\1/p')
  known=$(printf '%s' "$summary" | sed -n 's/.*listed_failures=\([0-9]*\).*/\1/p')
  # Exit 0 alone is not a pass: the launcher must have reached its verdict.
  case "$summary" in *verdict=ok) ;; *) [ "$rc" -ne 0 ] || rc=70 ;; esac
  printf '%s\t%s\t%s\t%s\t%s\t%s\t%s\n' "$rc" "${ran:-0}" "${known:-0}" "${skipped:-0}" "$(($(date +%s) - start))" "$file" "$retried"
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

# Every list line is path|reason or path|test ids|reason, with no empty field,
# no indentation or padding and no comment; it names a tracked test file; and a
# file is in at most one of the lists other than FLAKY, and once in FLAKY.
check_list() { # NAME FIELDS LIST
  local line path ids
  while IFS= read -r line; do
    [ -n "$line" ] || continue
    path=${line%%|*}
    if [ "$(printf '%s' "$line" | awk -F'|' '{ print NF }')" -ne "$2" ]; then
      problems+=("$1 entry must have $2 fields separated by |: $line")
    elif printf '%s' "$line" | grep -qE '(^|\|)[[:space:]]|[[:space:]](\||$)|\|\||^\||\|$'; then
      problems+=("$1 entry has an empty field or space around a field: $line")
    elif [ "$2" -eq 3 ] && { ids=${line#*|} && ids=${ids%%|*} && printf '%s' "$ids" | grep -qE '[[:space:]]|^,|,$|,,'; }; then
      problems+=("$1 entry has a malformed test id list: $line")
    elif ! printf '%s\n' "${FILES[@]}" | grep -qxF -- "$path"; then
      problems+=("$1 entry does not name a tracked Python test file (remove it): $line")
    fi
  done <<<"$3"
}
check_list KNOWN_FAILURES 3 "$KNOWN_FAILURES"
check_list MACOS_ONLY 3 "$MACOS_ONLY"
check_list FLAKY 3 "$FLAKY"
check_list NORUN 2 "$NORUN"
check_list SERIAL 2 "$SERIAL"
check_list SHARED_TMP 2 "$SHARED_TMP"
dup=$(list_names "$KNOWN_FAILURES$MACOS_ONLY$NORUN$SERIAL$SHARED_TMP" | LC_ALL=C sort | uniq -d)
if [ -n "$dup" ]; then problems+=("listed more than once: $(echo $dup)"); fi
dup=$(list_names "$FLAKY" | LC_ALL=C sort | uniq -d)
if [ -n "$dup" ]; then problems+=("listed more than once in FLAKY: $(echo $dup)"); fi
for entry in $(list_names "$FLAKY"); do
  if in_list "$NORUN" "$entry"; then problems+=("in FLAKY and NORUN: $entry"); fi
  for id in $(ids_of "$FLAKY" "$entry" | tr ',' ' '); do
    if ids_of "$KNOWN_FAILURES$MACOS_ONLY" "$entry" | tr ',' '\n' | grep -qxF -- "$id"; then
      problems+=("test is in FLAKY and in a failure list: $id")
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
export PYTHON FILE_TIMEOUT TMPDIR="$logs/tmp"

parallel=() serial=()
for f in "${FILES[@]}"; do
  case "$(class_of "$f")" in
    run | listed) parallel+=("$f") ;;
    serial) serial+=("$f") ;;
  esac
done

: >"$logs/results.tsv"
if [ "${#parallel[@]}" -gt 0 ]; then
  printf '%s\n' "${parallel[@]}" | xargs -P "$JOBS" -I{} bash "$0" --one {} "$logs" >>"$logs/results.tsv"
fi
for f in ${serial[@]+"${serial[@]}"}; do bash "$0" --one "$f" "$logs" >>"$logs/results.tsv"; done

files_passed=0 tests_ran=0 tests_skipped=0 files_listed=0 tests_listed=0
retries=()
printf '\n%-6s %5s %6s %4s %5s  %s\n' result tests listed skip secs file
while IFS=$'\t' read -r rc ran known skipped secs file retried; do
  if [ "$rc" -eq 0 ]; then
    result=ok files_passed=$((files_passed + 1))
    tests_ran=$((tests_ran + ran)) tests_skipped=$((tests_skipped + skipped))
    if [ "$known" -gt 0 ]; then
      files_listed=$((files_listed + 1)) tests_listed=$((tests_listed + known))
    fi
  else
    result=FAIL
    problems+=("failed (exit $rc): $file")
  fi
  printf '%-6s %5s %6s %4s %5s  %s\n' "$result" "$ran" "$known" "$skipped" "$secs" "$file"
  if [ "$retried" != - ]; then
    if [ "$rc" -eq 0 ]; then outcome="passed on the second run"; else outcome="FAILED again on the second run"; fi
    retries+=("$file: first run failed only in FLAKY test(s) $retried; $outcome")
    echo "       RETRIED once: first run failed only in FLAKY test(s) $retried; $outcome"
  fi
  if [ "$rc" -ne 0 ]; then
    log="$logs/$(printf '%s' "$file" | tr '/' '_').log"
    echo "----- output of $file (last 80 lines) -----"
    tail -n 80 "$log"
    grep -E '^(UNLISTED FAILURE|LISTED BUT DID NOT FAIL) ' "$log" || true
    echo "-----"
  fi
done < <(LC_ALL=C sort -t$'\t' -k6 "$logs/results.tsv")

started=$(wc -l <"$logs/results.tsv" | tr -d ' ')
expected=$((${#parallel[@]} + ${#serial[@]}))
if [ "$started" -ne "$expected" ]; then
  problems+=("$expected files were scheduled but $started reported a result")
fi

echo
echo "Listed failing tests (every other test of these files passed):"
for f in "${FILES[@]}"; do
  if [ "$(class_of "$f")" = listed ]; then
    printf '  %s: %s\n    %s\n' "$f" "$(reason_of "$LISTED" "$f")" "$(ids_of "$LISTED" "$f" | tr ',' '\n' | sed 's/^/    /' | sed '1s/^    //')"
  fi
done
echo
echo "Retried (FLAKY): ${#retries[@]}"
for r in ${retries[@]+"${retries[@]}"}; do printf '  %s\n' "$r"; done
echo
echo "Never started:"
for f in "${FILES[@]}"; do
  case "$(class_of "$f")" in
    norun) printf '  norun    %s: %s\n' "$f" "$(reason_of "$NORUN" "$f")" ;;
    archive) printf '  archive  %s\n' "$f" ;;
  esac
done

echo
echo "Python test files: ${#FILES[@]} tracked; $files_passed passed ($tests_ran tests, of which $tests_skipped skipped and $tests_listed failed as listed, in $files_listed files); ${#retries[@]} retried."
if [ "${#problems[@]}" -gt 0 ]; then
  printf 'ERROR: %s\n' "${problems[@]}"
  exit 1
fi
echo "OK"
