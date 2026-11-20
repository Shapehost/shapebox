# M5 G12: frozen candidate review of `REV_S`

Gap **G12** of [the M5 installed-transition runbook](m5-lab02-installed-transition.md#gap-list-prerequisite-prs-in-order):
the independent review of the exact commit that release A is built from.
No lab access was used. Review date: 20 November 2026.

| | |
| --- | --- |
| **`REV_S`** | **`188b31a03ad5dff4b2e92017af84e300a2f1895c`** |
| What it is | merge of PR #505 (G4b CP side), tip of `codex/network-retention-integration` when the review started; reviewed detached, not as a moving branch |
| Containment | `git log REV_S..origin/main` and `git log REV_S..origin/codex/networked-checkpoint-admission` are both empty |
| Integration since | #506 and #507 (flake-hunt fixes, test files only) merged after `REV_S`. They are not part of the candidate and change no release input |
| **Verdict** | **APPROVE WITH CONDITIONS** (see [Verdict](#verdict)) |

No safety defect was found: no double launch, lost ownership, reservation or
quota leak, fence bypass, crash-consistency gap or unauthenticated path at
`REV_S`. The findings are two stale tests that fail at `REV_S` (R1, R1b,
both fixed test-only in PR #508), three fail-closed operability gaps (R2, R3,
O3), a runbook inconsistency (R4) and two notes (O1, O2). None changes a
release binary, so none needs a new `REV_S`.

## 1. Composition

Every required merge was checked with
`git merge-base --is-ancestor <merge> 188b31a0` (35 commits, all ancestors,
none missing). PR → merge commit was resolved with
`gh pr view N --json mergeCommit`.

| Group | PR | Merge | Ancestor |
| --- | --- | --- | --- |
| Transition source (B table) | #285 | `209fdf2a` (merged into `codex/checkpoint-transition-vertical`, composed by #286) | yes |
| | #286 | `310fc111` | yes |
| | #288 | `e296ba79` | yes |
| | #290 | `55158d7f` | yes |
| | #291 | `aff7997c` | yes |
| | #381 | `07182a4e` | yes |
| | #464 | `94f5be2c` | yes |
| | #472 | `92e441b4` | yes |
| M3 release list | #407 | `bf5a3752` | yes |
| | #410 | `19d82574` | yes |
| | #434 | `8e1c13cc` | yes |
| | #440 | `74fb93ca` | yes |
| | #442 | `d8d94835` | yes |
| | #444 | `0ef22cd9` | yes |
| | #451 | `f2c45c73` | yes |
| Same node, same relays | #471 | `f5327853` | yes |
| | #473 | `aaacc278` | yes |
| G1 (in the runbook PR) | #480 | `c4215550` | yes |
| G2 | #482 | `a4618671` | yes |
| G3 | #489 | `343c0bc5` | yes |
| G4 (fault pair, G4b host) | #483 | `b3652921` | yes |
| G5 | #487 | `09428a5a` | yes |
| G6 | #484 | `6cfc80a5` | yes |
| G7 | #492 | `57c0f8f1` | yes |
| G8 | #485 | `6d8bfac9` | yes |
| G14 | #497 | `bc421e94` | yes |
| M5-H3 / G16 | #494 | `5be8fa8e` | yes |
| M5-H11 (resolves G17) | #496 | `dc9a8800` | yes |
| G15 | #498 | `ac5c66aa` | yes |
| G19 / pins | #499 / #502 | `5ea8c72c` / `e852a209` | yes / yes |
| G18 (migration 0068) | #500 | `5df52eb9` | yes |
| G10 r4 | #501 | `21ef7ca9` | yes |
| r4 strict close | #504 | `f0407e7c` | yes |
| G4b CP side | #505 | `188b31a0` (= `REV_S`) | yes |

The C.1 merge check list of [B.2](m5-lab02-installed-transition.md#b2-build-deliver-and-verify-both-releases)
(`f5327853 92e441b4 aaacc278 07182a4e 55158d7f e296ba79`, the G1–G8 and G14
merges, `ac5c66aa`) is a subset of this table. Migrations at `REV_S` end at
`0068_checkpoint_transition_cancellation.sql`.

## 2. Test matrix at `REV_S`

Two hosts were used. **C** = the Mac's Colima VM (arm64, 6 CPU / 4 GiB, shared). **L** = the lab host's Docker (x86_64, `labci-run.sh`, `--cpus 16 --memory 24g`, `/tmp` tmpfs, never `--privileged`, lab gate open). The lab host was used only after the coordinator relayed the user's approval of guarded lab-host runs, partway through this review. Privileged, root-requiring hostruntime tests (loop, XFS, reflink) ran only on C. On C, the source was `git archive 188b31a0` streamed by tar into one `golang:1.27.3` container:
- `--privileged`, `--cpus 2`, `--memory 1800m`, running as root;
- `--tmpfs /root:rw,exec,size=900m`, `TMPDIR=/root/tmp`, `GOTMPDIR` unset;
- GOCACHE on the `agents-cloud-gocache` volume, `-mod=readonly`.

PostgreSQL 16 on C shared the Go container's network namespace, so the DSN is the loopback `agents_cloud_test` that the vmctl tests require. Its data and WAL were on a 900 MiB tmpfs, with `max_wal_size=96MB`.

On L, the source was a clean `REV_S` worktree streamed with `COPYFILE_DISABLE=1`. Without that, macOS tar adds AppleDouble `._*.go` files, and the AST-scanning tests fail on them; the runner now sets it itself. Every log was saved whole.

### Go

| Run | Host | Command | Result |
| --- | --- | --- | --- |
| build | C (arm64), L (amd64) | `go build ./...` and `go build -tags integration ./...` | clean on both |
| vet | C, L | `go vet ./...` and `go vet -tags integration ./...` | clean on both |
| gofmt | C | `gofmt -l .` | no file listed |
| unit, all packages except hostruntime | C (root, privileged) | `go test -p 2 -count=1 -v $(go list ./... \| grep -v /internal/hostruntime$)` | **99 packages ok, 0 FAIL** (14 without test files). 1676 top-level and 5126 total `--- PASS`, 18 `--- SKIP`: opt-in or child-process guards such as `M3PURGE_EXPORT`, `M3_TEARDOWN_CONTAINER` and the serviceinstall root opt-in (next row) |
| opt-in root container tests | L (root, not privileged, disposable container) | `M3_TEARDOWN_CONTAINER=1 D03_TEARDOWN_CONTAINER=1 AGENTS_CLOUD_SERVICEINSTALL_ROOT_TEST=disposable-container go test -p 1 ./internal/m3teardown ./internal/serviceinstall ./internal/d03teardown` | **3/3 ok, 0 failures**: 196 top-level, 1053 total `--- PASS`, including the G2 `TestRetirementPolicy*OnHost` root tests and r4's real account removal. 3 skips: `M3PURGE_EXPORT` ×2, the protected hostruntime fixture |
| PostgreSQL integration | C | `go test -tags integration -p 1 -count=1 -timeout 120m -v` over `cmd/control-plane cmd/vmctl internal/auth internal/enrollment internal/httpapi internal/m3teardown internal/machines internal/operations internal/sharedlimit internal/snapshotstore migrations scripts/lab/d03-cp-observe` | **12/12 packages ok, 0 FAIL**: 826 top-level and 2470 total `--- PASS`, 17 skips, all opt-in. The skips need a separate restore server or the DR drill, `M3_TEARDOWN_PG_CONTAINER`, `M3_TEARDOWN_CONTAINER`, `M3PURGE_EXPORT`, private browser directories, or `AGENTS_CLOUD_TEST_S3_ENDPOINT`. `internal/machines` took 595 s. An earlier attempt with a non-loopback DSN failed only the three vmctl tests that require a loopback `agents_cloud_test`; it was rerun as described |
| hostruntime, root | C (privileged) | `go test -p 1 -count=1 -v ./internal/hostruntime`, two passes (below) | all 709 top-level tests ran: **658 pass, 24 fail, 26 skip**, plus the I/O-error matrix (row below). The 24 failures are classified below: 22 environment, 2 R1b |
| I/O-error injection matrix | C | `TestHostruntimeTransferIOErrorInjectionAtEveryDurableBoundary` | 12 sequences, **0 failing injections**. Stride 1 for 8 of them (transition-launch/-never/-repair/-disposal, resume-retirement/-disposal, ordinary-recovery/-disposal). Stride 3 (`AGENTS_HJ_STRIDE=3`) for ordinary-cleanup, reboot-retirement, transition-collect and transition-cleanup |
| hostruntime, non-root | L (amd64, user 1000) | `go test -c`, then `hr.test -test.v` as the user | 471 pass, 34 fail, 204 skip. **32 of the 34 failures pass on C as root**: they are root-only fixtures that do not skip as non-root (`transaction-lock: permission denied`, `root-owned protected namespace required`, `smoke recovery required`). The other 2 are R1b. The amd64-only tests pass here |
| review tests (PR #508) | C and L | `go test -run TestTransitionResume ./internal/nodeclient`; `go test -tags integration -run TestTransitionCancel ./internal/machines`; `go test -run '^TestOwnerLock' ./internal/hostruntime` | all pass on both |

The full stride-1 hostruntime run on C would have exceeded its 150-minute timeout, so it was stopped with SIGQUIT inside the I/O matrix after 91 minutes:
- **Pass 1:** 253 top-level tests completed before the stop, with 225 pass, 20 fail and 8 skip. The process-death matrix took 992 s and passed; the power-loss matrix passed.
- **Pass 2:** ran the other 455 tests with `-skip` set to the completed names and the I/O matrix: 433 pass, 4 fail, 18 skip.
- **I/O matrix:** run on its own for the 4 sequences that had not finished.

**Addendum (independent check before merge, 20 November).** The
`internal/checkpoint` crash matrices were run on L for the first time.
`TestCheckpointPowerLossAtEveryDurableBoundary` and
`TestCheckpointIOErrorInjectionAtEveryDurableBoundary` fail deterministically
there at `REV_S`. The power-loss failure is terminal-collect: 71 states, 2
violations. The I/O failures are ordinary/collect, transition-collect and
terminal-collect. All report "collection did not converge: checkpoint store
requires exact protected artifacts".

Both matrices pass at `REV_S` on C, privileged (every sequence 0 violations)
and unprivileged (95 states, 0 violations). On L, these were ruled out:
- privilege: the same Docker default capability set is on both hosts;
- CPU count: pinning to 1, 2 or 16 CPUs gives the same result;
- filesystem: TMPDIR on tmpfs or on overlayfs gives the same result.

The uninjected durable-operation trace (19 boundaries) is identical on both
hosts. What remains is L's kernel (7.0) against C's (6.8), or amd64 against
arm64. That is **unresolved**: amd64 emulation on C crashes the Go runtime.
`internal/checkpoint` is unchanged by PR #508, so the result does not bear on
that PR. It is an open question for the amd64 release target, recorded here
and not part of this review's findings.

PR #508 also re-pins `scripts/lab/test_m3_lab02_operator_helpers.py` in
`docs/runbooks/m3-loopback-origin.md`, because the R1 fix changed that file.
Without the re-pin, `UnchangedPayloads.test_runbook_pins_match_files` fails.

hostruntime failure classes (C, root):

| Class | Tests | Cause | Evidence |
| --- | --- | --- | --- |
| reflink | 19: `TestColdContained*` (6), `TestCheckpointColdDisposal*` (4), `TestCheckpointColdLaunchRecovery*` (8), `TestCheckpointColdClonesOnlyAuthenticatedDisks` | `operation not supported` (no reflink on the VM's tmpfs) | **environment**: all 19 fail identically at the pre-M5 base `e25af21f` on C. On L they pass or skip |
| amd64 generation | 3: `TestDelegatedCgroupIncarnationChangesGeneration`, `TestObserveHostGenerationStable`, `TestCandidateGenerationCaptureIncludesConfiguredShape` | `only qualified amd64 generation supported` | **environment**: fail at `e25af21f` on C, **pass on L (amd64)** |
| **owner-lock guard** | 2: `TestOwnerLocksApplyRebootRecoveryFence`, `TestOwnerLockGuardRejectsUnfencedPrimitives` | **R1b**: `internal/m3purge/plan_linux.go` `Env.lock` and `Env.checkHost` take flocks that are not classified in `nonOwnerLockSites` | **real (test guard)**: fail on C and L. Pass at `0b1efdbf^1` and fail at `0b1efdbf` (#481) on L. Pass at `e25af21f` on C. Fixed in PR #508 |

### Python and Node

| Suite | Command | Result |
| --- | --- | --- |
| Python lab suites (Mac host), macOS `/usr/bin/python3` 3.9.6 | `python3 -I -B -m unittest discover -s <dir> -p <file>`, one run per file: 127 `scripts/lab/test_*.py`, 2 in `scripts/lab/m3_browser_executor`, 1 in `scripts/release` | 130 files, 1428 test runs (modules that import another module's test classes count those again), 45 skipped. 112 files OK, 18 files with 42 error entries (35 distinct tests), classified below |
| ≥3.11 suites, `python:3.12-slim` on C | the same command for `test_m3_lab02_install.py` and `test_m5_lab02_install.py` | m3: 50/50 OK as non-root. m5: 63 run, OK as root with 4 skipped ("expect a non-root runner"); as non-root those 4 pass, and the 6 `DataFsCreateTests` that need root-owned ancestors fail by design. Every m5 test therefore passes in its own mode |
| Node (Mac host) | `node --test` on the 19 `*_test.mjs`/`*.test.mjs` files in `internal/httpapi` and `scripts/lab`, node v22.22.3 | **251/251 pass** |
| Real-systemd delivery suite (G7) | `scripts/lab/run_m5_delivery_systemd.sh` | **not rerun.** It needs a 2.6 GiB privileged systemd container, more than the shared VM could give. Last run in #501's review at `aa0d00b8` (systemd 257: 9/9, 6/6, 9/9). `git diff aa0d00b8 REV_S` over the payloads, wrappers, fakes, stubs, the suite and `serviceinstall/units.go` is empty, and `TestM5DeliveryUnitGoldensAreInstallerOutput` passes above. On macOS the suite skips (9 skipped) |

Python failure classes (Mac run):

| Class | Tests | Cause | Evidence |
| --- | --- | --- | --- |
| Lab host guard | 16 distinct (23 entries) in 15 files: `test_checkpoint_ack_fixture`, `_integrity_`, `test_cold_disposal_`, `_launch_recovery_`, `_lifecycle_`, `test_dead_resume_`, `test_desktop_`, `test_idle_wake_`, `test_prelaunch_refusal_`, `test_preview_gateway_mode`, `test_preview_idle_`, `test_publication_memory_cancel_`, `test_publication_memory_`, `test_runtime_install_`, `test_warm_file_cleanup_fixture` | the guard reads `/sys/class/dmi/id/product_uuid`: absent on macOS (`FileNotFoundError`), root-only on Linux (`PermissionError` as non-root, a different guard message as root) | **environment**: every one of the 15 files fails identically at the pre-M5 base `e25af21f` (`c4215550^1`), and none of them, nor the fixtures they test, changed since |
| Python ≥3.11 API | 18 (9 + 9) in `test_m3_lab02_install`, `test_m5_lab02_install` | `hashlib.file_digest` | **environment**: pass on 3.12 (row above) |
| **Stale parity test** | 1: `ObserveServiceCgroups.test_owned_set_is_exactly_the_teardowns` | **R1**: #501 moved the literal it parses | **real**: passes at `21ef7ca9^1`, fails at `21ef7ca9`; fixed in PR #508 |

## 3. Review scope and method

The individual PRs were each reviewed before they merged. This review covers
their interaction at `REV_S`:

- **CP:** transition admission, launch preparation and authorization,
  collection, cleanup, recovery transport, G18 cancellation, and usage and
  quota arithmetic (`internal/machines`, migrations 0060–0068);
- **helper:** the transition launch session, the #498 successor projection and
  compute release, shutdown, and v2 retirement policy (`internal/hostruntime`,
  `internal/localhelper`);
- **node-agent:** transition delivery, the #500 discard, and #472 revocation
  (`internal/nodeclient`);
- **installer:** G2 (`internal/serviceinstall`);
- **vmctl:** G6 (`internal/userclient`);
- **teardown:** r4 (`internal/m3teardown`, which is not a release binary).

The questions were the ones G12 names: double launch, lost ownership,
reservation or quota leaks, fence bypass, crash consistency, and
unauthenticated paths. Every finding below is reproduced by a test on the
separate test-only branch (PR #508), except O1, which is by inspection and
says so.

### What was checked and holds

- **Cancel vs grant issuance.** `cancelCheckpointTransition` takes the node
  row first (`checkpoint_transition_cancel.go:201`), the same lock every grant
  path takes. It then proves absence with separate statements: grants of the
  attempt and of its lifecycle operations, receipts, and lifecycle and owner
  observations (`:242-264`). 0068 re-proves the same in an insert trigger and
  refuses later grants, receipts, lifecycle rows, preparations and results
  (`0068:57-104`). The launch endpoints answer the exact canceled hash with
  `transition_canceled` (`checkpoint_transition_delivery.go:93,150`,
  `checkpoint_transition_selection.go:31,64`). A re-admission has a new
  operation and assignment ID, so a new command hash.
- **Cancel restore vs accounting.** Admission records `admitted_from` under
  its locks before writing (`checkpoint_transition_admission.go:166-171`).
  The cancel restores exactly those columns and refuses a changed admission
  (`:271`). `usageWhere` counts compute by `compute_released_at` and copy
  debt by `checkpoint_resume_attempts` minus copy releases (`store.go:83`).
  The cancel's copy release therefore returns project and node usage exactly,
  and the existing test compares them.
- **Node discard.** `discardCanceledTransitionJournal` discards only on a 409
  carrying `transition_canceled`. Both the in-memory record and the record
  re-read from disk must have no Authority, Result or Intent, and the bytes
  must be unchanged. The discard is `os.Remove` followed by a directory
  fsync, so it is replay-safe. Authority is saved before Execute
  (`checkpoint_transition_resume.go:166-174,244-260`, `checkpoint.go:1192-1203`).
  A lost authorize reply after the grant row committed makes the cancel
  refuse with `transition_launch_authorized`.
- **#498 successor projection vs reboot (#381, #464).** The reboot inventory
  refuses any transition record (`reboot_inventory_transition_linux.go:50-66`),
  so it is strictly stricter than `readCheckpointSuccessorProjection`. The
  helper's compute release is recomputed from durable records (exit record
  plus exactly one successor suspend receipt). It cannot double-release, and
  it runs no earlier than the CP's.
- **Canceled incarnation vs reboot.** 0068 makes `(machine_id, generation)`
  unique only for incarnations that are not canceled. No Go code depends on
  the dropped constraint. `reboot_ownership.go:131` lists all incarnations, so
  a machine with a canceled incarnation is refused by reboot retirement
  (`ErrConflict`), which fails closed. That is documented ("single-generation
  reboot refusals are unchanged"), and lab02 must not reboot anyway. The
  cancel checks `rebootUnfenced`, and 0068 adds a fence trigger on the
  cancellations table.
- **#472 revocation during a transition.** The helper unit does not depend on
  the node unit, so a revoked node leaves a launched successor running. Its
  receipt can then never complete, and the cancel refuses once a grant
  exists. The result is stuck (escalation), never a second launch.
- **G6 vs later command kinds.** #500 adds no node command kind. A v7 hash is
  the inner `CheckpointTransition.SHA256()` with the outer fields bound
  (`command.go:84-88`, `checkpoint_transition_command.go:10,24`), and each
  recovery phase is checked against its grant scope.
- **G2 policy.** `resume_retirement_policy` binds only the historical helper
  and its path. It does not take part in compute accounting.
  `localhelper/config.go:65` refuses v2 together with `HistoricalRecovery`.

## 4. Findings

| ID | Severity | Where | Reproduced by |
| --- | --- | --- | --- |
| R1 | test regression (scripts only) | `scripts/lab/test_m3_lab02_operator_helpers.py` | the failing run itself; fixed in PR #508 |
| R1b | test regression (guard table) | `internal/hostruntime/reboot_fence_coverage_test.go` vs `internal/m3purge/plan_linux.go` | the failing run itself (C and L), bisected to #481; fixed in PR #508 |
| R2 | fail-closed operability (node-agent; runbook) | `internal/nodeclient/checkpoint_transition_resume.go:108-110` | `TestTransitionResumeStaleCanceledRecordBlocksOtherCommand` (PR #508) |
| R3 | fail-closed operability (teardown r4; runbook) | `internal/m3teardown/m5_host.go:44` | `TestTransitionCancelLeavesReplayAndIncompleteAttempt` (PR #508) |
| R4 | runbook consistency | runbook I.2–I.5 timing note vs stop row `admitted_not_launched` | text below |
| O1 | liveness note | `internal/hostruntime/checkpoint_transition_launch_linux.go:120-180` | inspection only |
| O2 | cosmetic | `scripts/lab/m5_lab02/observe-holds.sh` | inspection only |
| O3 | fail-closed, low | `internal/machines/checkpoint_transition_admission.go:42-48` | `TestTransitionCancelLeavesReplayAndIncompleteAttempt` (PR #508) |

**R1: stale cgroup parity test.** #501 (r4) moved
`var ownedCgroups = []string{…}` from `internal/m3teardown/teardown.go` into
`Use()` in `spec.go`, which resolves `ForwardUID` from the selected layout.
`ObserveServiceCgroups.test_owned_set_is_exactly_the_teardowns` still looks
for the literal in `teardown.go`, so it fails with `AttributeError` at
`REV_S`. It passes at `21ef7ca9^1` and fails at `21ef7ca9`. The product set
is unchanged: the same eight cgroups, and both layouts use `ForwardUID` 999.
PR #508 fixes the test so it reads `spec.go` and the M3 layout (13/13 pass).
It is a script, not part of any release.

**R1b: owner-lock guard vs the H3′ purge tool.** The guard requires every
flock site in the module either to apply `recoveryAdmissionFence` or to be
classified in `nonOwnerLockSites`. #481 (`0b1efdbf`, `lab-m3-purge`) added
two unclassified sites in `internal/m3purge/plan_linux.go`:
- `Env.lock`: the tool's own run lock under its state directory;
- `Env.checkHost`: a non-blocking `LOCK_SH` probe of the teardown lock,
  released at once.

Neither writes to an owner workspace, and the tool is not a release binary
(it already ran as H3′). Both guard tests pass at `0b1efdbf^1` and fail at
`0b1efdbf`. PR #508 classifies both sites; the guard then passes on L.

**R2: a leftover node delivery record blocks a later transition of the same
checkpoint.** Scenario: I.5 reaches the node CLI, the command is selected
(record saved) and prepared, and then authorize is refused without a grant
row. Examples are an untyped 409, or a lost reply before any row. The
operator then settles through the `admitted_not_launched` row (G18 cancel).
The node record holds no authority, so the cancel is correct. But nothing
discards the record except a node CLI delivery of that exact old hash:
`ReconcileCheckpoints` flushes only records with a result. Until then,
`DeliverTransitionResume` refuses any other command hash for that checkpoint
with "transition selection changed", locally and before the CP is
contacted. The stale record also counts toward the 16-record bound. The
behaviour is documented in `docs/checkpoint-transition-execution.md:298-302`.
The runbook's stop row says "no node journal", which is wrong for this path,
and it has no discard step. r4 archives such a file without comment
(`m5_plan.go:87-90` accepts any `service-agent/` file by owner and mode).
The test pins the full sequence: local refusal with no CP call, the
old-hash delivery discarding the record, and the new hash reaching select.

**R3: r4 after a G18 cancel.** The canceled attempt keeps `completed_at`
NULL forever, because 0068 refuses a result. r4's
`transition_attempts_incomplete` therefore counts it as open, and
`TransitionState` has no field for cancellations. Two cases:

- **Cancel, no re-admission.** r4's plan refuses anyway: the machine is
  suspended (not deleted) and still holds its reservation and checkpoint.
- **Cancel, then a later lineage that finishes K.3.** r4 would pass only if
  its pin set `transition_attempts_incomplete` to 1, which contradicts M.0
  ("every row complete").

This fails closed, and r4 is not a release binary. But M.0 and the stop table
do not say that teardown after a G18 cancel is outside r4. For an I.5
terminal or ambiguous settlement they already say so (#504).

**R4: runbook timing note vs stop row.** The I.2–I.5 timing note
(`m5-lab02-installed-transition.md`, "a new chain then starts again at I.2
after review") and the driver's docstring disagree with the stop row
`admitted_not_launched` ("no second transition in this run") and with the
driver itself. `previous_runs_allow` refuses any new chain once a run has
sent an admission (`m5_transition_chain.py:483-485`), unless a new work root
is used.

**O1 (inspection only, not reproduced).** A launch preparation keeps the
helper's in-memory session until the preparation expires: issue time plus
9 minutes (`checkpoint_transition_delivery.go:117`). The session holds the
source owner's `PersistentManager.mu` and its recovery-observation activity
(`checkpoint_transition_launch_linux.go:94,120,180`). If a cancel follows a
prepared, never-authorized I.5 (`PreparationIssued: true`), the owner answers
busy until that expiry. That affects K-phase or ordinary operations on the
owner, and a later re-preparation. There is no durable state and no launch;
the behaviour dates from #286. The stop row's "no helper record" is true only
of durable state.

**O2.** `observe-holds.sh` shows a canceled attempt as `completed=f` and does
not list `checkpoint_transition_cancellations` or `transition_canceled_at`.

**O3.** After a cancel, a replay of the original admission request (same
`--request` name and preparation) returns the canceled command as an ordinary
replay (`replayed=true`, no error). The node endpoints still answer it with
`transition_canceled`, and G14 refuses any replayed admission
(`admission_check_failed`), so nothing runs. The I.4-uncertain row reads
`vmctl user checkpoint` first. After a cancel that read shows
`resume_retryable`, the same as "no admission".

## Verdict

**APPROVE WITH CONDITIONS.** `REV_S = 188b31a03ad5dff4b2e92017af84e300a2f1895c`
contains every required merge and builds and vets on arm64 and amd64; gofmt
lists no file. Its Go, PostgreSQL, Python and Node suites pass, apart from
environment-only failures. Each of those was classified with base-commit or
second-host evidence, except two stale test guards (R1, R1b), fixed test-only
in PR #508.
No product safety defect was found. The conditions do not change the release
binaries (`control-plane`, `control-plane-recovery`, `guest-agent`,
`node-agent`, `vmctl`), so `REV_S` stays frozen:

1. **Before W1:** merge PR #508 (the test-only R1 and R1b fixes and the
   R2/R3/O3 characterization tests) into integration. It changes no file a release
   build reads. `REV_T` stays a child of `REV_S`, and the operator runs
   `scripts/lab` from `OPS`.
2. **Before W5:** a runbook revision for the stop table and M.0:
   - R2: the `admitted_not_launched` row should say that a node record may
     exist when I.5 reached the node CLI. Before any later transition of the
     same checkpoint on that node, one wrapper delivery of the canceled hash
     must receive `transition_canceled` and discard it.
   - R3: teardown after a G18 cancel is outside r4. It is escalation, or r4
     first gains a cancellation-aware count, for example
     `completed_at IS NULL AND NOT EXISTS (cancellation)`.
   - R4: one rule for a new chain after a cancel.
   - O1: after a prepared cancel, wait for the preparation's `expires_at`
     before any operation on the owner.
3. **Optional product follow-ups.** Each would need a new `REV_S` only if the
   human decides to take it into M5, which this review does not recommend:
   - node `ReconcileCheckpoints` discards records the CP reports as canceled;
   - the admission replay reports a cancellation (O3);
   - r4 counts cancellations (R3);
   - `observe-holds.sh` shows cancellations (O2).

M5-H1 remains open: the human records `REV_S`, this review, and `update` or
`close` for PR #138.

## PR #138 (M5-H1): drafts, not applied

PR #138 is a draft with head `codex/network-retention-integration` and base
`codex/networked-checkpoint-admission`. Its head is the integration branch,
so it moves with every merge into integration, including this review's PR.
The two drafts below are alternatives; the choice is M5-H1.

### Draft A: updated description

> **Superseded scope: this PR is now the integration branch itself.**
>
> Head `codex/network-retention-integration` has absorbed every component PR
> since this description was written (validation at `767a7943`, 42
> `test_checkpoint_network*` tests). That includes the transition, reboot
> retirement, M3 release and M5 gap PRs. Its base
> `codex/networked-checkpoint-admission` (`9e9891a8`) and `main` are both
> fully contained in it, so the diff of this PR is the whole integration
> history. It is not a composition step anyone needs to merge.
>
> The frozen M5 candidate is
> `REV_S = 188b31a03ad5dff4b2e92017af84e300a2f1895c` (merge of #505). Its
> independent review (G12) is `docs/runbooks/m5-rev-s-review.md` (PR
> 510):
> - composition: all 35 required merges are ancestors;
> - build, vet and gofmt are clean;
> - full Go, PostgreSQL-integration, root hostruntime, Python and Node
>   matrices, with every environment-only failure classified;
> - verdict APPROVE WITH CONDITIONS, with no product safety defect.
>
> The receipt-aware harness wiring and aggregate capacity checks that the old
> description called "under development" landed through those component PRs.
> Installed validation is the M5 lab02 proof
> (`docs/runbooks/m5-lab02-installed-transition.md`), not this PR.
>
> This PR stays a draft and is not to be merged into its old base.

### Draft B: closing comment

> Closing as superseded. This PR's head is the integration branch
> `codex/network-retention-integration`, which now contains its base
> (`codex/networked-checkpoint-admission`) and `main` and every component PR
> since `767a7943`, so there is nothing left to compose or merge here. The
> description's validation (`767a7943`, 42 network checkpoint tests) and its
> "under development" notes are obsolete.
>
> The frozen M5 candidate
> `REV_S = 188b31a03ad5dff4b2e92017af84e300a2f1895c` was reviewed
> independently in PR 510 (`docs/runbooks/m5-rev-s-review.md`): all
> required merges present, full test matrix, verdict APPROVE WITH
> CONDITIONS. Superseded by that review and by the M5 lab02 installed proof
> (`docs/runbooks/m5-lab02-installed-transition.md`). The branch itself
> stays; only this draft PR is closed.
