#!/usr/bin/env bash
# Runs the repository's Node test files (hosted CI job "Node tests (dashboard
# and lab tooling)", docs/ci.md). Built-in modules only (node:test,
# node:assert, ...): no npm install, no network, no secrets.
#
#   scripts/ci/node-tests.sh            run everything, print a table
#   scripts/ci/node-tests.sh --list     print each file and its class
#   NODE=/path/to/node JOBS=4 scripts/ci/node-tests.sh
#
# Every tracked *_test.mjs, *.test.mjs and test_*.mjs is in exactly one class:
#
#   run        runs; every test must pass, and there must be at least one
#   listed     has entries in KNOWN_FAILURES: it runs, and the set of its
#              failing tests must be EXACTLY the test names of its entries.
#              Any other failure, a file that does not load, a crash or a
#              timeout fails this script, and so does a listed test that
#              passes (remove its entry then)
#   norun      listed in NORUN below: never started here (it would need a
#              browser, a host or the network)
#   archive    under internal/*/testdata/: frozen copies, never started
#
# A listed file that no longer exists also fails the script, so no list can go
# stale. A new test file needs no entry: it is class "run".
#
# Each file runs through node:test's run() in its own child process, and the
# launcher below (written to the log directory and started as a file) collects the name of every test that failed. A test inside a
# describe() or a t.test() is named by its path, joined with " > ". A file
# that defines no test fails (node:test reports such a file as one passing
# test named after the file; that is not a pass here). The tests start other
# node processes, so every NODE* variable except this script's own NODE is
# unset first (NODE_OPTIONS could load code into each of them).
set -euo pipefail
umask 022
for name in $(compgen -e); do
  case "$name" in NODE) ;; NODE*) unset "$name" ;; esac
done

cd "$(git rev-parse --show-toplevel)"

NODE=${NODE:-node}
JOBS=${JOBS:-$(getconf _NPROCESSORS_ONLN 2>/dev/null || echo 2)}
FILE_TIMEOUT=${FILE_TIMEOUT:-120} # seconds per file

# path|test name|reason, one line per failing test. The file runs; exactly the
# tests of its lines must fail, and every other test must pass. The name is
# what node:test prints after "not ok N - ", with the names of enclosing
# describe() blocks or parent tests in front, joined with " > ".
KNOWN_FAILURES='
scripts/lab/persistent_workflow_browser_signals_test.mjs|desktop transport paths and protocol match the dashboard and gateway|asserts that desktop_ui.js and the pinned M3 adapter (persistent_workflow_browser.mjs, digest-pinned by stage.py) both use the desktop subprotocol name from before R6; the dashboard now sends the new name and the adapter cannot change (#1056)
'

# path|reason. The file is never started.
NORUN='
scripts/lab/persistent_workflow_browser_desktop_test.mjs|launches Chromium through loadBrowser() of the pinned snapshot_recovery_browser.mjs, which knows only the playwright package and one operator-machine path; and on a host with a browser its 13 Chromium tests fail, because the M3 executor fake memory_probe_fake.mjs (recorded by digest) upgrades with the subprotocol names from before R6 (#1056)
scripts/lab/persistent_workflow_browser_integration_test.mjs|launches Chromium through loadBrowser() of the pinned snapshot_recovery_browser.mjs, which knows only the playwright package and one operator-machine path
'

LAUNCH='
import {run} from "node:test";
import {resolve} from "node:path";
const file = resolve(process.argv[2]);
const listed = new Set(process.argv[3].split("\n").filter(Boolean));
const timeout = Number(process.argv[4]) * 1000;
// Subtests report before their parent: an event at nesting n completes every
// pending entry deeper than n, which are its descendants.
const done = [];
let pending = [];
const finish = (status, d) => {
  const kids = pending.filter(e => e.nesting > d.nesting);
  pending = pending.filter(e => e.nesting <= d.nesting);
  for (const k of kids) { k.name = d.name + " > " + k.name; k.nesting = d.nesting; }
  const e = {nesting: d.nesting, name: d.name, status, type: d.details?.type, leaf: kids.length === 0,
    cause: d.details?.error?.failureType, skip: d.skip !== undefined && d.skip !== false, todo: d.todo !== undefined && d.todo !== false};
  pending.push(...kids, e);
  if (d.nesting === 0) { done.push(...pending); pending = []; }
};
const stream = run({files: [file], concurrency: 1, timeout});
stream.on("test:pass", d => finish("pass", d));
stream.on("test:fail", d => finish("fail", d));
stream.on("test:stdout", d => process.stdout.write(d.message));
stream.on("test:stderr", d => process.stderr.write(d.message));
stream.on("test:fail", d => {
  if (d.details?.error) console.log("not ok -", d.name, "\n", String(d.details.error.cause?.stack ?? d.details.error.cause ?? d.details.error));
});
for await (const _ of stream);
// A file that defines no test, or crashes before it defines one, shows up as a
// single test named after the file itself.
const synthetic = done.filter(e => e.nesting === 0 && e.name === file);
const tests = done.filter(e => e.type === "test" && e.leaf && e.name !== file);
// A suite or parent test fails as "subtestsFailed" when a child failed; that
// child is already counted. A todo test may fail without failing the run.
// The file-level entry is printed with the path as given (repo-relative).
const failing = new Set(done.filter(e => e.status === "fail" && e.cause !== "subtestsFailed" && !e.todo)
  .map(e => e.name === file ? process.argv[2] : e.name));
for (const name of [...failing].filter(n => !listed.has(n)).sort()) console.log("UNLISTED FAILURE", name);
for (const name of [...listed].filter(n => !failing.has(n)).sort()) console.log("LISTED BUT DID NOT FAIL", name);
if (tests.length === 0) console.log("no test ran: the file defines no node:test test", synthetic.length ? "(or failed to load)" : "");
const ok = tests.length > 0 && synthetic.length === 0 && failing.size === listed.size && [...listed].every(n => failing.has(n));
const known = [...failing].filter(n => listed.has(n)).length;
const skipped = tests.filter(e => e.skip || e.todo).length;
console.log(`SUMMARY ran=${tests.length} listed_failures=${known} skipped=${skipped} verdict=${ok ? "ok" : "bad"}`);
process.exitCode = ok ? 0 : 1;
'

list_names() { printf '%s' "$1" | sed -e '/^[[:space:]]*$/d' -e 's/|.*//'; }
reason_of() { printf '%s' "$1" | awk -F'|' -v f="$2" '$1 == f && NF > 1 { print $NF; exit }'; }
names_of() { printf '%s' "$1" | awk -F'|' -v f="$2" '$1 == f { print $2 }'; }
in_list() { list_names "$1" | grep -qxF -- "$2"; }

class_of() {
  case "$1" in internal/*/testdata/*) echo archive; return ;; esac
  if in_list "$KNOWN_FAILURES" "$1"; then echo listed
  elif in_list "$NORUN" "$1"; then echo norun
  else echo run; fi
}

# --one FILE LOGDIR: run one file, print
# "rc<TAB>ran<TAB>listed failures<TAB>skipped<TAB>seconds<TAB>file".
if [ "${1:-}" = "--one" ]; then
  file=$2
  names=$(names_of "$KNOWN_FAILURES" "$file")
  log="$3/$(printf '%s' "$file" | tr '/' '_').log"
  start=$(date +%s)
  rc=0
  # node:test cancels the file after FILE_TIMEOUT; timeout(1), when present,
  # stops a launcher that hangs anyway.
  if command -v timeout >/dev/null 2>&1; then
    timeout -k 10 $((FILE_TIMEOUT + 30)) "$NODE" "$3/launch.mjs" "$file" "$names" "$FILE_TIMEOUT" >"$log" 2>&1 </dev/null || rc=$?
  else
    "$NODE" "$3/launch.mjs" "$file" "$names" "$FILE_TIMEOUT" >"$log" 2>&1 </dev/null || rc=$?
  fi
  summary=$(grep -E '^SUMMARY ' "$log" | tail -n 1 || true)
  ran=$(printf '%s' "$summary" | sed -n 's/.*ran=\([0-9]*\).*/\1/p')
  skipped=$(printf '%s' "$summary" | sed -n 's/.*skipped=\([0-9]*\).*/\1/p')
  known=$(printf '%s' "$summary" | sed -n 's/.*listed_failures=\([0-9]*\).*/\1/p')
  # Exit 0 alone is not a pass: the launcher must have reached its verdict.
  case "$summary" in *verdict=ok) ;; *) [ "$rc" -ne 0 ] || rc=70 ;; esac
  printf '%s\t%s\t%s\t%s\t%s\t%s\n' "$rc" "${ran:-0}" "${known:-0}" "${skipped:-0}" "$(($(date +%s) - start))" "$file"
  exit 0
fi

mapfile_compat() { # bash 3.2 (macOS) has no mapfile
  local line
  FILES=()
  while IFS= read -r line; do FILES+=("$line"); done
}
mapfile_compat < <(git ls-files | grep -E '(^|/)(test_[^/]*|[^/]*_test|[^/]*\.test)\.mjs$' | LC_ALL=C sort)
if [ "${#FILES[@]}" -eq 0 ]; then echo "no Node test files found" >&2; exit 1; fi

problems=()

# Every list line is path|test name|reason or path|reason, with no empty field,
# no indentation or padding and no comment, and names a tracked test file. A
# file is in at most one list; a test name is listed at most once.
check_list() { # NAME FIELDS LIST
  local line path
  while IFS= read -r line; do
    [ -n "$line" ] || continue
    path=${line%%|*}
    if [ "$(printf '%s' "$line" | awk -F'|' '{ print NF }')" -ne "$2" ]; then
      problems+=("$1 entry must have $2 fields separated by |: $line")
    elif printf '%s' "$line" | grep -qE '(^|\|)[[:space:]]|[[:space:]](\||$)|\|\||^\||\|$'; then
      problems+=("$1 entry has an empty field or space around a field: $line")
    elif ! printf '%s\n' "${FILES[@]}" | grep -qxF -- "$path"; then
      problems+=("$1 entry does not name a tracked Node test file (remove it): $line")
    fi
  done <<<"$3"
}
check_list KNOWN_FAILURES 3 "$KNOWN_FAILURES"
check_list NORUN 2 "$NORUN"
dup=$(printf '%s' "$KNOWN_FAILURES" | sed '/^[[:space:]]*$/d' | awk -F'|' '{ print $1 "|" $2 }' | LC_ALL=C sort | uniq -d)
if [ -n "$dup" ]; then problems+=("test listed more than once: $dup"); fi
dup=$({ list_names "$KNOWN_FAILURES" | LC_ALL=C sort -u; list_names "$NORUN"; } | LC_ALL=C sort | uniq -d)
if [ -n "$dup" ]; then problems+=("listed more than once: $(echo $dup)"); fi

if [ "${1:-}" = "--list" ]; then
  for f in "${FILES[@]}"; do printf '%s\t%s\n' "$(class_of "$f")" "$f"; done
  if [ "${#problems[@]}" -gt 0 ]; then printf 'ERROR: %s\n' "${problems[@]}" >&2; exit 1; fi
  exit 0
fi

echo "node $("$NODE" --version) $(command -v "$NODE")"

logs=$(mktemp -d "${TMPDIR:-/tmp}/node-tests.XXXXXX")
trap 'chmod -R u+rwx "$logs" 2>/dev/null; rm -rf "$logs"' EXIT
mkdir -m 700 "$logs/tmp"
# A file, not `node -e`: node:test starts each test file with the execArgv of
# the launcher, and `-e` there would run the launcher again instead of the test.
printf '%s' "$LAUNCH" >"$logs/launch.mjs"
export NODE FILE_TIMEOUT TMPDIR="$logs/tmp"

runnable=()
for f in "${FILES[@]}"; do
  case "$(class_of "$f")" in run | listed) runnable+=("$f") ;; esac
done

: >"$logs/results.tsv"
if [ "${#runnable[@]}" -gt 0 ]; then
  printf '%s\n' "${runnable[@]}" | xargs -P "$JOBS" -I{} bash "$0" --one {} "$logs" >>"$logs/results.tsv"
fi

files_passed=0 tests_ran=0 tests_skipped=0 files_listed=0 tests_listed=0
printf '\n%-6s %5s %6s %4s %5s  %s\n' result tests listed skip secs file
while IFS=$'\t' read -r rc ran known skipped secs file; do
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
  if [ "$rc" -ne 0 ]; then
    log="$logs/$(printf '%s' "$file" | tr '/' '_').log"
    echo "----- output of $file (last 80 lines) -----"
    tail -n 80 "$log"
    grep -E '^(UNLISTED FAILURE|LISTED BUT DID NOT FAIL) ' "$log" || true
    echo "-----"
  fi
done < <(LC_ALL=C sort -t$'\t' -k6 "$logs/results.tsv")

started=$(wc -l <"$logs/results.tsv" | tr -d ' ')
if [ "$started" -ne "${#runnable[@]}" ]; then
  problems+=("${#runnable[@]} files were scheduled but $started reported a result")
fi

echo
echo "Listed failing tests (every other test of these files passed):"
for f in "${FILES[@]}"; do
  if [ "$(class_of "$f")" = listed ]; then
    printf '  %s\n' "$f"
    names_of "$KNOWN_FAILURES" "$f" | sed 's/^/    /'
  fi
done
echo
echo "Never started:"
for f in "${FILES[@]}"; do
  case "$(class_of "$f")" in
    norun) printf '  norun    %s: %s\n' "$f" "$(reason_of "$NORUN" "$f")" ;;
    archive) printf '  archive  %s\n' "$f" ;;
  esac
done

echo
echo "Node test files: ${#FILES[@]} tracked; $files_passed passed ($tests_ran tests, of which $tests_skipped skipped and $tests_listed failed as listed, in $files_listed files)."
if [ "${#problems[@]}" -gt 0 ]; then
  printf 'ERROR: %s\n' "${problems[@]}"
  exit 1
fi
echo "OK"
