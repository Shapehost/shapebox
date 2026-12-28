# scripts/ci

## hostruntime-chunks.sh

A whole-package `go test ./internal/hostruntime/` run takes about 7.3 hours on the lab-host runner (8 CPUs), far more than a 60-minute lane. Two matrices dominate it, and each is longer than a lane by itself: `TestHostruntimeTransferProcessDeathAtEveryDurableOperation` (about 62 min) and `TestHostruntimeTransferIOErrorInjectionAtEveryDurableBoundary` (about 4.6 hours; `transition-repair` alone takes 32 min). `hostruntime-chunks.sh` splits the package into a fixed table of `-run`/`-skip` groups and splits those two matrices by subtest. Each group is meant to fit a 60-minute lane. The last column is each group's run time on the lab host (8 CPUs, `-count=1`); `qhist` and `qhist-renewals` ran as one 2740 s group, and their split times come from the per-test durations of that run and of an earlier one.

| Group | Selects | Lab host, 2026-11-28 |
| --- | --- | --- |
| `death-a`, `death-b`, `death-c` | the process-death matrix (22 kinds): the 10 kinds starting with `transition-`, `resume-` or `ordinary-`; `chain2-cleanup` and `chain2-cleanup-direct`; then every other kind (10 today) | 1430 s, 1140 s, 1298 s |
| `io-a` … `io-h` | the named sequences of the I/O-error matrix (`IO_A` … `IO_H` in the script) | 2469, 2626, 2618, 1497, 1488, 1996, 1698, 1944 s |
| `io-rest` | every other I/O-error sequence, including any new one | 236 s |
| `transfer` | the other `TestHostruntimeTransfer*` tests, such as the power-loss matrix | 37 s |
| `checkpoint` | `TestCheckpoint*` and `TestCold*` | 145 s |
| `reboot` | `TestReboot*` and `TestTransition*` | 857 s |
| `qhist` | the other `TestQualificationHistory*` tests, such as the prune I/O-error matrix | about 1410 s |
| `qhist-renewals` | `TestQualificationHistoryRetentionLongRunRenewals` (1250 renewals) | 1064 to 1332 s |
| `qhist-pool` | `TestQualificationHistoryRetentionLongRunPool` (2000 qualification runs) | 1652 s |
| `rest` | every other test and fuzz seed corpus (`-run . -skip` the families above) | 431 s |

Run it from the repository root, in the environment that [docs/testing/hostruntime-test-environment.md](../../docs/testing/hostruntime-test-environment.md) describes:

```sh
scripts/ci/hostruntime-chunks.sh check          # partition check, from go test -list
for g in $(scripts/ci/hostruntime-chunks.sh groups); do
  TMPDIR=/tmp/w scripts/ci/hostruntime-chunks.sh run "$g" -count=1 -timeout 60m
done
```

On the lab-host runner (`labci-run.sh`), run one group per container, after `chmod 755 /tmp && mkdir -m 700 /tmp/w`.

`check` lists the package with `go test -list .` and fails unless every top-level test and fuzz target falls into exactly one group. The groups that split one matrix by subtest count as one group. The last group of each split (`death-c`, `io-rest`) skips the named subtests, so it is their complement, and `rest` is the complement of the named families. So a new test or matrix subtest always runs in some group. Subtest names cannot be listed without running the matrix, so `check` cannot verify that a named sequence still exists; a renamed sequence moves to `io-rest` (a renamed death kind to `death-c`). Rebalance when a group no longer fits its lane: move subtest names between the variables at the top of the script and run `check`.

Each group selects tests with `-run`, so `TestMain` reports a missing environment precondition as a warning and continues, where a whole-package run would exit 2. Read the warnings at the top of each group's output.

For a cross-built Linux binary, capture its complete `-test.list "^(Test|Fuzz)"`
output on Linux and run `scripts/ci/hostruntime-chunks.sh check-list < names.txt`.
Both checks use the same partition logic. Keep the binary revision with the
list. The check cannot detect an omitted ordinary test in an incomplete
input list. A partition check alone provides no execution evidence.

The `run` command rejects extra test selectors. It also refuses
`SHAPEBOX_HJ_SEQUENCES` and strides other than 1 for the transfer groups.
For a sampled diagnostic use the test binary directly and record the
selection. The `args` command prints flags only. A custom runner must
preserve the complete selection and clear sampling variables itself.

## nodeclient

`./internal/nodeclient` needs no split: on a tmpfs `TMPDIR` the whole package runs with `-race` in under 10 minutes. On a disk `TMPDIR` its fsyncs make it take 24 to 34 minutes, so there it needs `-timeout 60m`. On `labci-run.sh` use `TMPDIR=/tmp/w` (tmpfs), not `/root/tmp`. See [docs/testing/nodeclient-test-environment.md](../../docs/testing/nodeclient-test-environment.md) ([TST-137](../../docs/security/findings-register.md#tst-137)).

## python-tests.sh

Runs every tracked Python test file (`test_*.py`, `*_test.py`); it is the hosted job `python-tests` ([docs/ci.md](../../docs/ci.md#python-tests)). The tests need only the standard library, `git` with full history, `bash` and `openssl`.

```sh
scripts/ci/python-tests.sh            # run everything; one line per file, then the totals
scripts/ci/python-tests.sh --list     # each file and its class, nothing runs
PYTHON=python3.12 JOBS=4 scripts/ci/python-tests.sh
```

Each file starts as `python3 -I -B` (isolated mode, no `.pyc` files). Isolated mode drops the test's own directory from `sys.path`, and most tests import the module beside them, so the script adds that one directory and loads the file with `unittest`. That also runs the files that have no `unittest.main()`. A file that runs no test fails. `-I` covers only the interpreter that runs the test file; tests start other interpreters without it, so the script unsets every `PYTHON*` variable except its own `PYTHON`. It also sets `umask 022`, because the tests assert the modes of files they create.

A new test file needs no entry. The lists at the top of the script hold the exceptions:

- `KNOWN_FAILURES`, one `path|test ids|reason` per line (ids comma-separated, as `unittest` prints them: `module.Class.method`). The file runs, and the set of its failing or erroring tests must be exactly the listed ids. Another failing test, a file that does not load, a crash or a timeout fails the script; so does a listed test that passes, and then its id has to go.
- `MACOS_ONLY`, same format: tests of the operator Mac's tooling (bash 3.2, BSD `stat`). On macOS every test of these files must pass; elsewhere exactly the listed tests must fail.
- `FLAKY`, `path|test ids|reason`: tests that fail now and then for a reason that is not a defect of the tree, in files that cannot be edited. When a file fails and every unlisted failure is one of its `FLAKY` ids, the file runs once more and the second run decides; the table prints `RETRIED once` with the ids, and the totals count the retries. Another unlisted failure, a listed test that did not fail, a crash or a timeout is never retried. Today it holds one test, `Qualification.test_captures_acceptances_and_newest` in `scripts/lab/test_m5_lab02_observe.py`: the fixture truncates its timestamps to whole seconds, so `age_s` can print 94 where the test expects 95 to 99 (about 1 run in 8 to 10 on a fast machine), and the file is digest-pinned by the M5 installed-transition runbook. A file may be in `FLAKY` and in `KNOWN_FAILURES` or `MACOS_ONLY`, but a test may not.
- `NORUN`, `path|reason`: never started (needs root, a host or the network).
- `SERIAL`, `path|reason`: runs alone after the parallel pass (timing tests).
- `SHARED_TMP`, `path|reason`: runs with `TMPDIR=/tmp` instead of the private directory below.

The lists are plain lines: no comments, no indentation and no spaces around `|` (put notes in the comment above the list). `--list` and every run check each entry: the right number of fields for its list, no empty field, a tracked test file, and at most one entry per file across the lists other than `FLAKY`. A malformed entry fails the script. Files under `internal/*/testdata/` are frozen copies that the Go tests read as data and are never started.

When a listed file fails, the output has one `UNLISTED FAILURE <id>` or `LISTED BUT DID NOT FAIL <id>` line per difference.

The tests get a private temporary directory under `TMPDIR`. Some tools under test refuse a directory with a group- or world-writable ancestor, which `/tmp` is; start the script with `TMPDIR` set to a directory that has none (CI uses the runner's temporary directory, macOS already has one).

## customer-preview-browser.sh

From the repository root, pass the absolute path of the compiled
`internal/httpapi` integration test binary. Set
`SHAPEBOX_PLAYWRIGHT_MODULE` to the installed Playwright entry point and
`SHAPEBOX_TEST_DATABASE_URL` to a disposable `shapebox_test` database on
a literal loopback address. See the [fixture setup](../../docs/design/customer-preview-domains.md#chromium-form-submission-on-17-december-2026).
The runner requires explicit passes for the customer preview parent,
fresh admission and replay. It then enables SHAPEBOX_OPERATION_BROWSER
and requires both native EventSource and dashboard reconnect tests.

For the [native gateway tests](../../internal/httpapi/gateway_browser_integration_test.go),
build `shapebox` and `httpapi.test` together in a fresh private directory
from the same revision. Supply the two variables above. Run from the
repository root with the absolute path of that directory in `BIN`.

```sh
go build -o "$BIN/shapebox" ./cmd/shapebox
go test -tags integration -c -o "$BIN/httpapi.test" ./internal/httpapi
bash scripts/ci/customer-preview-browser.sh "$BIN/httpapi.test" --gateway
```

This opt-in additionally checks foreign project denials and
[idle gateway revocation](../../internal/httpapi/gateway_browser_membership_integration_test.go).
It requires the CLI's membership removal and restoration receipts and an
unauthorized close for both the terminal and desktop streams.

## dashboard_browser.py

Run the [combined suite](../../docs/reports/s39-dashboard-suite-2026-12-14.md)
only against a disposable loopback `shapebox_test`. The default builds
the CLI and a race-enabled HTTP test binary. Use `--binaries "$BIN"`
to reuse the reviewed pair above.

Require each named test to pass and report schema and credential removal.
Idle policy needs released leases and revoked sessions. OIDC needs the
issuer exchange, ordered session audit and logout. Account recovery must
preserve memberships and the other user. Snapshot recovery uses seeded
rows only. Check the database for residual schemas even after a failed
fixture. Keep handoffs, raw logs and screenshots private.

## node-tests.sh

Runs every tracked Node test file (`*_test.mjs`, `*.test.mjs`, `test_*.mjs`); it is the hosted job `node-tests` ([docs/ci.md](../../docs/ci.md#node-tests)). Install the browser dependencies first.

```sh
npm ci --prefix scripts/lab --ignore-scripts
scripts/lab/node_modules/.bin/playwright install chromium
export SHAPEBOX_PLAYWRIGHT_MODULE="$PWD/scripts/lab/node_modules/playwright/index.mjs"
scripts/ci/node-tests.sh            # run everything; one line per file, then the totals
scripts/ci/node-tests.sh --list     # each file and its class, nothing runs
NODE=/path/to/node JOBS=4 FILE_TIMEOUT=600 scripts/ci/node-tests.sh
```

Each file runs through `node:test`'s `run()` in its own child process; a small launcher collects the name of every failing test (a test inside `describe()` or `t.test()` is named by its path, joined with ` > `). A file that defines no test, does not load, crashes or runs longer than `FILE_TIMEOUT` (600 s) fails. The script unsets every `NODE*` variable except its own `NODE`, sets `umask 022` and gives the tests a private `TMPDIR`.

A new test file needs no entry. The lists at the top of the script hold the exceptions, with the same rules as in `python-tests.sh` (plain lines, no empty field, a tracked test file, at most one list per file):

- `KNOWN_FAILURES`, one `path|test name|reason` per failing test (a file with two failing tests has two lines). The file runs, and the set of its failing tests must be exactly the listed names. Another failing test, a file that does not load, a crash or a timeout fails the script; so does a listed test that passes, and then its line has to go.
- `NORUN`, `path|reason`: never started (needs a browser, a host or the network).

There is no retry list: no Node test has been seen to fail intermittently.
## doc_citations.py

Documents cite code as `` `path/to/file.go:123` `` (also `:12-30`, a comma list, or a bare `` `:45` `` that continues a file cited earlier in the same paragraph or table row). Code moves under them all the time. `doc_citations.py` scans every non-dated document (`README.md`, `SECURITY.md` and `docs/**/*.md`, except `docs/reports/**/*-YYYY-MM-DD.md`, the historical `docs/runbooks/m5-*.md` and anything under `private/`) and checks each citation two ways:

- **history:** starting at the commit that wrote the citation (the first version of the document holding it with the text just before it; `git blame` of the line is only a fallback, since a later edit of the line carries a stale citation along), `git diff -U0` follows the cited lines to the working tree: `same`, `moved` (unchanged, new line numbers), `relocated` (each end line occurs once in the file), `fuzzy` (an end line was edited; the most similar added line stands in) or `changed`;
- **content:** identifiers and quoted phrases written just before the citation must appear on the cited lines (`ok`, `near`, `stale` with candidate lines, `absent`, or `unchecked` when the text names nothing).

Only a whole code span with a source or document extension counts, so `127.0.0.1:18443`, URLs, times and ratios are never citations. A bare file name must end exactly one file path: `reboot_retirement.go` (five files) is an error that `--fix` never touches; write `internal/hostruntime/reboot_retirement.go`. A citation written `` `path:N` at `<commit>` `` (the "at" may wrap onto the next line) records that commit's line on purpose (a frozen release, an older base): it is checked against that commit and never re-mapped. A document holding `<!-- citations pinned at <commit> -->` pins all its citations that way.

```sh
python3 scripts/ci/doc_citations.py                  # report suspect citations; exit 1 if any is broken
python3 scripts/ci/doc_citations.py --fix            # rewrite moved and relocated ones in place
python3 scripts/ci/doc_citations.py --fix --fix-fuzzy  # also fuzzy ones: review that diff line by line
python3 -I -B scripts/ci/test_doc_citations.py       # its tests (Python 3.9+)
```

Run it on a committed tree (uncommitted citing lines have no history), and review `--fix` like any other change. Everything it does not fix is listed for a manual check: re-point those by content. `go test ./internal/docscheck` (`TestDocCitations`, in CI's `lint` job) is the cheap guard: every unpinned citation must name exactly one existing file and a non-blank line range inside it.

## check-relative-links.py

Checks every tracked Markdown file for repository-local link targets. The checker
resolves paths from the document that contains each link, skips external URLs and
absolute site paths, ignores fenced code examples, and fails on missing targets or
paths that escape the repository. Markdown fragments are checked against heading
slugs and explicit HTML `name` and `id` anchors. GitHub source-line fragments
such as `#L46` are retained and checked for their target path only.

```sh
python3 -I -B scripts/ci/check-relative-links.py  # check the current checkout
python3 -I -B scripts/ci/test_relative_links.py   # focused checker tests
```

The `python-tests` job runs the checker on every pull request. The focused tests
are also picked up by `scripts/ci/python-tests.sh`.

## register_counts.py

The counters of [docs/security/findings-register.md](../../docs/security/findings-register.md) are generated from its finding rows: the Severity, Status, Category and found-by-review lines and the group table (with its **Total** row) under "## Summary", each group's "N findings." line under "## Register", and the two counts at the top of "## Findings fixed during review". The line under the Summary table names the revision they were generated at.

**Rule for PR authors:** add or change rows only; never edit a generated count, even if yours is the only open PR. Every PR that edited these shared lines conflicted with every other open register PR on each merge. Between refreshes the counts lag the rows; the stamp says so.

**Coordinator:** refresh the counts in a small PR of its own, from a clean checkout of the base:

```sh
python3 scripts/ci/register_counts.py --check   # exit 1 and a diff if a counter differs from the rows
python3 scripts/ci/register_counts.py --fix     # rewrite the counters in place; stamp = HEAD (8 hex digits)
```

`--fix` rewrites counter lines in place and never adds or removes a line, so no `findings-register.md:N` citation moves. It rewrites the stamp only when a count changes, so a second `--fix` changes nothing. `--file PATH` and `--stamp REV` run it on a copy. Both modes refuse, without writing, a malformed row: under "## Register" every table row other than a table's header and separator must be a finding row (`| <a name="sec-01"></a>**SEC-01** |` and seven cells), so a row that lost its anchor or has a malformed ID is an error, not a row that silently drops out of the counts. They also refuse an unknown severity, status or category, an anchor that is not the lower-case ID, an ID not zero-padded to the width of its group's lowest-numbered ID (`CKP-01` sets 2 digits, `TST-001` sets 3; so `SEC-01`, `TST-003` and `CKP-114` pass, and `SEC-1`, `CKP-003` and `TST-03` fail; the width never changes as a group grows), a duplicate ID, a row under another group's section and a counter whose wording no longer parses. A new category needs an entry in `CATEGORIES` here and in `categories` in `internal/docscheck/register_counters_test.go`. A new group needs its `### XYZ — ...` heading, a `0 findings.` line under it and a Summary table row linking to it (zeros are fine): `--fix` fills in counts but never adds a line.

`go test ./internal/docscheck` (`TestRegisterCounters`) runs the same row checks on every PR, and only logs stale counters. With `SHAPEBOX_REGISTER_COUNTS_STRICT=1` it fails on them too. `TestRegisterCountsScriptAgrees` runs this script on the register and on edited copies and checks that the counters it writes pass the Go strict check, that `--fix` is idempotent and that it refuses each malformed copy without writing. `TestRegisterCountersHandCountedFixture` checks both the Go counter and `--fix` against a small register counted by hand. Without `python3` on `PATH` the script tests skip locally but fail in CI (`GITHUB_ACTIONS` or `CI` set to `true`).
