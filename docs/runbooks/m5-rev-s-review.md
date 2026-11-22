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

## Addendum: REV_S2 delta review (2026-11-22)

This is step 3 (G12 delta) of the runbook's
[re-freeze revision](m5-lab02-installed-transition.md#re-freeze-revision-22-november-rev_s2-after-the-f4-product-fix).
It extends the review above and replaces none of it. It covers only
`REV_S..REV_S2`. The release builds and tests used the lab host after the
gate reopened, with no lab02 access. The privileged fixture tests ran in one
Colima container (D7).

| | |
| --- | --- |
| **`REV_S2`** | **`49a1a075f98e798b0024433520bb9ae8edbd7d59`** (merge of PR #555 into `codex/network-retention-integration`), reviewed detached |
| `REV_S` | `188b31a03ad5dff4b2e92017af84e300a2f1895c` |
| Containment | `git merge-base --is-ancestor 188b31a0 49a1a075`: **yes**. `git log 188b31a0..49a1a075`: 145 commits, 50 first-parent merges (#506–#558, listed below) |
| Not in `REV_S2` | #511 (`REV_T` marker; `cmd/node-agent/build_marker.go` is absent), #557 (lane journal and pool retention, open), #560 (tracker sync, docs only, merged after the freeze) |
| **Verdict** | **APPROVE WITH CONDITIONS** (see [Verdict for REV_S2](#verdict-for-rev_s2)) |

No product safety defect was found in the delta. I looked for double launch,
lost ownership, a reservation or quota leak, a fence bypass, a
crash-consistency gap and an unauthenticated path. Every binary-affecting
change either leaves the M5 path byte-for-byte equivalent or narrows it in a
fail-closed way. The one exception is #555, which relaxes exactly the check
that blocked W3c's F.4. It does so only for the session whose exit `Suspend`
proved, and that session is bound to the receipt.

### D1. Carry-over from the REV_S review

- **35 required merges.** `REV_S` is an ancestor of `REV_S2`, so every merge
  in §1 is one too.
- **R1/R1b.** Fixed test-only by #508 (`a315c42f`, in `REV_S2`). R1b has
  **recurred** for a new package: the owner-lock guard fails at `REV_S2` on
  the two flock sites of `internal/m5purge` (#556). See [R5](#d8-new-findings).
- **R2.** Holds unchanged: `internal/nodeclient/checkpoint_transition_resume.go`
  did not change, and `TestTransitionResumeStaleCanceledRecordBlocksOtherCommand`
  is still present.
- **R3.** Holds, and r4 is now stricter. #516 made r4 refuse any G18
  cancellation or canceled incarnation (`transitionCanceled`) and any open row
  whatever the pin says (`transitionSettled`, `internal/m3teardown/m5_host.go`).
  `transition_attempts_incomplete` is unchanged.
- **R4.** The runbook text and stop row were aligned by #516.
  `previous_runs_allow` still refuses a new chain once an admission was sent.
- **O1.** Holds. #555 changes `checkpoint_transition_launch_linux.go` only at
  `:128` (the session check) and after `:295`. The preparation session still
  holds the owner's `PersistentManager.mu` until expiry. The cited lines
  `:94/:120/:180` did not move.
- **O2.** Fixed by #516 (`observe-holds.sh` shows cancellations).
- **O3.** Holds: `internal/machines` has no non-test change in the delta.
- **Conditions 1–2.** Done: #508 before W1, and the runbook revision in #516
  before W5.

### D2. Release-binary closure

The dependency closure of each binary was taken with `go list -deps -f
'{{if not .Standard}}{{.Dir}}{{end}}' ./cmd/<name>` under the release
environment (`GOOS=linux GOARCH=amd64 CGO_ENABLED=0`, `-mod=readonly`), at both
commits. The in-repository package sets are identical at `REV_S` and
`REV_S2`. `go.mod` and `go.sum` are unchanged, and so is the migration set,
which still ends at `0068`.

| Binary | In-repo packages | Non-test files changed in the closure |
| --- | ---: | --- |
| `control-plane` | 52 | 19, all in `internal/hostruntime` |
| `control-plane-recovery` | 45 | the same 19 |
| `node-agent` | 54 | 26: the 19, plus `internal/localhelper` (2), `internal/nodeclient` (2) and `internal/serviceinstall` (3) |
| `vmctl` | 59 | the same 26 |
| `guest-agent` | 20 | **none**. Only three `internal/checkpoint/*_test.go` files changed (#517) |

Only seven merges change a non-test file in any release closure. The other
43 change tests, docs, `scripts/` or the lab-only `internal/m3teardown`,
`internal/m5purge` and `cmd/lab-*` packages, which no release binary imports.

### D3. Commit-by-commit table

"Binary" means a non-test file in some release closure changed.

| PR | Merge | Binary | What changed | Safe for the installed M5 flow |
| --- | --- | --- | --- | --- |
| #506 | `147e6b44` | no | flake fix, test files | n/a |
| #507 | `9e71f0a8` | no | flake fix, test file | n/a |
| #509 | `0369178d` | no | lock-waiter observers scoped, tests | n/a |
| #512 | `870d9ef0` | no | G9 audit doc | n/a |
| #513 | `b7a2a72c` | no | tracker docs | n/a |
| #508 | `a315c42f` | no | R1/R1b fixes, R2/R3/O3 characterization tests, m3 loopback re-pin | n/a |
| #510 | `a5981264` | no | this review | n/a |
| #516 | `6e963051` | no | W5 cancel paths: runbook, G14 driver, `observe-holds.sh`, r4 (`m3teardown`) | n/a (lab tooling; pinned) |
| #514 | `7a065afb` | no | G16 pins | n/a |
| #517 | `79f0a311` | no | checkpoint matrix harness (inode pinning), tests | n/a |
| **#515** | `488e8901` | **yes** | `localhelper/generation_coalesce.go`: a validation that panics or calls `Goexit` now logs one bounded, quoted line after release. The outcome, the waiter release and the start of the pending run are unchanged (`finish` is the old defer body) | **yes**: a log line only, written after callers are released |
| #520 | `5ac97ee4` | no | hostruntime test env, docs | n/a |
| #522 | `7e866001` | no | W1 report | n/a |
| #523 | `170dcd47` | no | G11a `release-verify.sh` and `m5_manifest_compare.py` | n/a (pinned) |
| #525 | `961961ce` | no | G11a pins | n/a |
| #524 | `5f46863d` | no | fixture config copy, tests | n/a |
| #526 | `7dd263e9` | no | W1 report, runbook A.G | n/a |
| #527 | `f908f4c5` | no | G3 pins (`m5_lab02_install.py`) | n/a (pinned) |
| #528 | `17fc11ad` | no | G11b pins | n/a |
| #529 | `897db732` | no | W2 report, runbook | n/a |
| **#518** | `24195697` | **yes** | `persistent_delete_linux.go` and `qualification_provenance_files.go`: raw `Unlinkat`/`Mkdirat`/`Fsync` routed through `durableNamespace`/`durableSyncDir` | **yes**: with `durableHook == nil` (it is assigned only in tests, by `git grep`), each wrapper is the same syscall in the same order |
| **#519** | `f2f17b90` | **yes** | `reboot_collection_linux.go`: same seam routing, plus one extra root-directory fsync on a replay that finds the quarantine already removed, before the receipt | **yes**: one more barrier, fail-closed. The path is reboot collection, and lab02 never reboots in M5 |
| #521 | `569238df` | no | two-chained-transition test | n/a |
| #530 | `d0dd78d6` | no | tracker docs | n/a |
| #531 | `282e0cfa` | no | W3 runbook | n/a |
| #533 | `8945e4ac` | no | `observe-qualification.sh` fleet store, G14 driver, tests | n/a (pinned) |
| #535 | `93e1be13` | no | W3 E.4 pins | n/a |
| #536 | `d4fd504d` | no | W3b report | n/a |
| #534 | `83213b97` | no | fake PIDs in hostruntime tests | n/a |
| #532 | `0b7ab5ab` | no | darwin vet, tests | n/a |
| #537 | `b43d2180` | no | F.3 clear gate: `observe-runtime.sh`, README, r4 G4 record | n/a (pinned) |
| #538 | `a792076a` | no | F.3 pins | n/a |
| #539 | `68e6e1b3` | no | tracker docs | n/a |
| #542 | `e402bc3a` | no | r4 pin draft (`m3teardown`) | n/a |
| #543 | `f917bcd4` | no | H–K preflight fixes, G14 driver | n/a (pinned) |
| #540 | `62dc85f0` | no | W3c report | n/a |
| #545 | `7203e522` | no | H–K pins | n/a |
| **#546** | `7ae019d7` | **yes** | `serviceinstall/forwarding_*`: new `VerifyForwardingWorkspaceDrainedExcept` (r4 abandon mode). `drainedWorkspace` is now `drainedWorkspaceExcept(ctx, ws, nil)`. The rest is r4 (`m3teardown`, `cmd/lab-m5-teardown`) | **yes**: with a nil skip map the walk is the same and the `seen`/`skip` count check is 0 = 0. The only caller of the new export is `internal/m3teardown/m5_host_linux.go:243` (r4), not a release binary |
| #547 | `c56fe775` | no | G10 pins | n/a |
| **#541** | `ff540a11` | **yes** | typed suspended lookup: `hostruntime.LookupSuspended`/`ErrRuntimeSuspended`, `localhelper` `/v1/linux-runtime/lookup` adds a `suspended` field (with `found:false`) only for the exact current suspended capture, node `lifecycle.go`/`runtime_reports.go` treat it as settled, with no action | **yes**, with the journal-line change in condition 3. Only a 409 becomes a 200 with a typed body, and only when `LookupSuspended` proves the current, unclaimed, unstopped capture for this exact operation (and the exact command hash for a retained session). Every other recovery-required answer stays 409. `RuntimeLookup` returns the answer as an error (`SuspendedRuntimeError`), so start (`TestRuntimeStartRefusesSuspendedLookup`) and any caller that reads nil as absent still refuse. The node checks the operation ID and the command hash against the assignment |
| #548 | `8bd015fa` | no | M-A report | n/a |
| #550 | `065ba612` | no | r4 abandon special files | n/a (pinned) |
| #549 | `c40abcbf` | no | live helper PID test | n/a |
| #551 | `b8559daf` | no | G10 pins | n/a |
| #553 | `e0def576` | no | tracker docs | n/a |
| #552 | `07430dab` | no | M-A2 report | n/a |
| **#554** | `f140e13d` | **yes** | qualification capture retention (1b), see [D5](#d5-the-256-capture-ceiling) | **yes**: prune only under the fleet lock with nothing in flight, never on doubt. A failed prune never blocks a renewal. The source-window check (`requireQualificationSourceWindow`) is added after the existing checks at all four source bindings: retirement-current proof, transition evidence, transition provenance and ordinary recovery source. It only refuses (`ErrRecoveryRequired`) |
| #556 | `7dfe1681` | no | M5-H9 purge tool (`internal/m5purge`, `cmd/lab-m5-purge`) | n/a (not in any release closure) |
| #558 | `4c8e5e0b` | no | purge pins | n/a |
| **#555** | `49a1a075` | **yes** | retained exited source session: `retainedExitedSourceLocked` and `releaseRetainedExitedSourceLocked`, used by retirement prepare/execute and by transition launch and never-launched prepare/execute. `CheckpointExit` records the proven identity. The `suspend` seam is for tests | **yes**, see below |

**#555 in detail.** It is the only change that relaxes a refusal.
`retainedExitedSourceLocked` accepts `m.session` only when all of these hold:

- the manifest hashes to the command's `ManifestSHA256`;
- the manager is `suspended` for exactly the manifest's source start
  operation, command hash and guest boot;
- the session implements `checkpointSourceExit` and reports the identity
  that `CheckpointExit` recorded, after `Stop` with `processExited && stopped`;
- the durable suspend receipt (`<suspend op>.suspended.json`) is valid,
  binds the same manifest hash, and its `SourceExit.Runtime` equals that
  identity.

Anything else is still `ErrRecoveryRequired` (see
`TestRetirementPrepareRefusesLiveForeignOrUnprovenSession`,
`TestReleaseRetainedSourceRefusesOtherSessions` and
`TestRetainedSourceRequiresTheReceiptManifest`). Execution drops the session
before its first durable write. That is `Stop()`, which returns at once for a
stopped session, so it signals no process and cannot hit a recycled PID.
After that the manager holds what a restarted helper holds. The other
session-guarded paths still refuse any session: probe and observation
managers, transition terminal/cleanup, cold paths and ordinary recovery. In
M5 they run either on helper B2 after the W4 restart, which holds no
retained session, or after F.4 dropped it. `TestSameProcessSuspendFaultedResumeRetireDispose`
drives W3c's exact order: suspend, claimed and faulted resume, retire,
dispose.

**Per phase of the installed flow.**

- **W2′ install.** The installer's drain verifier is unchanged for every
  release caller (#546, nil skip). There are no CP schema or wire changes.
- **W3′ E.**
  - E.4's suspend is unchanged apart from the recorded exit identity (#555).
  - The node's lookup of the suspended source is now quiet (#541,
    condition 3).
- **W3′ F.**
  - **F.3:** the G4 quota fault and the clear gate touch nothing changed
    here. A prune only unlinks, and a capture write refused under the quota
    fails exactly as at `REV_S`.
  - **F.4:** retirement now passes on the suspending helper (#555). That is
    the fix, covered by `TestSameProcessSuspendFaultedResumeRetireDispose`.
  - **F.5:** disposal runs after F.4 dropped the session.
- **W4 handoff A2 → B2.** B2 (`REV_T2`) carries the same code. The restarted
  helper holds no retained session, and its captures have B2's lane, so they
  never enter the E.4 manifest's window. That window (A2's captures) is
  retained while the manifest exists.
- **W5.**
  - I.2–I.5 bind the E.4 source, which is in the window (D5).
  - K.2's collection removes the manifest, after which A2's captures may be
    pruned. No later step reads them.
- **W6 r4.** Its success-path binding is new (step 9) and built from W2′–W5
  evidence. r4 reads no capture count.

**Interfaces that the runbook, observers, G14 driver and r4 depend on.**

- **No change:**
  - CP error codes: `recovery_required`, `transition_canceled`,
    `node_relay_timeout`/4504, `node_revoked`, the G18 reasons;
  - receipt and command fields, the wire, the journal formats, and the
    on-disk capture/acceptance format;
  - `internal/machines`, `internal/userclient`, migrations, and every
    `scripts/lab/m5_lab02/*` interface.
- **Changes:**
  - (a) the helper lookup answers a suspended source with a typed
    `suspended` object instead of 409. No observer, the G14 driver and r4 do
    not call `/v1/linux-runtime/lookup` (`git grep`), but the node journal
    line changes (condition 3);
  - (b) `captures_total` in `observe-qualification.sh` stays bounded
    instead of growing;
  - (c) an unreadable or unexpected record in `qualification-provenance/`
    now refuses every source binding (condition 4).

### D4. Release binaries (reproduced twice) and guest-agent reuse

These were built on the lab host (gate open, 181 GiB free) with the release
recipe (`internal/releasebuild/build.go:139,231`):

- **Image:** `golang:1.27.3`, `sha256:e519d3b0a5b285e5aa53ab9eef02bc6bbb9cb04608389b743a136a9ce75f0d1e`, `go1.27.3 linux/amd64`.
- **Environment:** `env -i` with `GOENV=off GOWORK=off GOTOOLCHAIN=local GOOS=linux GOARCH=amd64 CGO_ENABLED=0 SOURCE_DATE_EPOCH=0`.
- **Flags:** `go build -mod=readonly -trimpath -buildvcs=false -ldflags=-buildid=`.
- **Source:** `git archive <commit> | ssh root@192.168.50.141 'docker run -i --rm --cpus 8 --memory 8g golang:1.27.3 …'`.
- **Isolation:** a fresh container for each build, with GOCACHE and GOMODCACHE
  inside the container (no volumes, no `--privileged`). All three runs were
  removed (`docker ps -a --filter name=g12d-` is empty).

| Binary | `REV_S2` build 1 | `REV_S2` build 2 | Size | `REV_S` (rebuilt once, 188b31a0) | Changed |
| --- | --- | --- | ---: | --- | --- |
| `control-plane` | `beef175e029ecbe7be97f7c11f31acd123bb4e56e26bb6835e8717ea91790df2` | identical | 29166218 | `bc7b83b4a2fc6769334efb6ece81a563124fbeb7787b18f42c5c325c4304ee77` | **yes** (imports `internal/hostruntime`) |
| `control-plane-recovery` | `d155d526514e64d0e5e0dcda643c177b7107b291f69161ad7c87974d331f2cff` | identical | 19980872 | `fef213c3954bf3959d1e069f2cd4e499317e179dacf629618e68c1f0ba8364fb` | **yes** (same) |
| `guest-agent` | `656c6a33e6c4f8d32b8c7ae075bf440659d4850066487c5fc7839f459fe7f356` | identical | 7685780 | `656c6a33e6c4f8d32b8c7ae075bf440659d4850066487c5fc7839f459fe7f356` | **no** |
| `node-agent` | `c0ec99dca9543d5db1d1d6f96e9e6c713aa417a1f5def5518ea27f59416de38f` | identical | 29123550 | `d9784ab021194f6563b5597d3b3e303368259e714e4482d31ea629a258912a8b` | **yes** (= `HELPER_A2`) |
| `vmctl` | `f911414748768bd09ec32cb5eb40e68f57689e7a216358397081fb77934826b1` | identical | 22224972 | `68c46778c87143c8bafbb88ffc6477931beb5b5f4ea56eba61df21238f8f79d4` | **yes** |

The `REV_S` rebuild reproduces all five hashes and sizes recorded in the
[helper-pair audit §4.1](m5-helper-pair-audit.md#41-per-binary-comparison)
exactly, so the recipe is the one release A was built with.

**Guest-agent reuse: yes.**

- *Early check:* in a `REV_S2` tree,
  `git diff --name-only 188b31a0 49a1a075 -- <guest-agent's 20 package dirs> go.mod go.sum`
  lists only `internal/checkpoint/durable_model_linux_test.go`,
  `durable_model_pin_linux_test.go` and `durable_model_pin_strict_linux_test.go`.
  These are test files, which `go build` does not compile.
- *Bytes:* the rebuilt `guest-agent` is
  `656c6a33e6c4f8d32b8c7ae075bf440659d4850066487c5fc7839f459fe7f356`, which
  equals release A's.

So `candidate-aXSTmFd4` (root `5b763472…`, data `93016547…`) is reused and
B.3 is not planned, subject to the W1′ binding check (condition 1).

### D5. The 256-capture ceiling

**The capture-retention fix (1b, #554, `f140e13d`) is in `REV_S2`, so the
256-capture ceiling no longer applies.** The same holds for `REV_T2`, a child
of `REV_S2`. Before each renewal the helper prunes every capture that is
superseded and unreferenced. It keeps:

- the 8 newest captures;
- the newest accepted capture;
- every capture whose acceptance was valid within the last hour;
- the 2-capture source window of every checkpoint manifest on disk;
- the capture of the run about to start.

In steady state the store holds a small constant number of captures. The cap
at `qualification_provenance_files.go:106` remains as the backstop.

E.4's selection, the newest candidate in `observe-qualification.sh`, is
always the first member of the helper's window. Both use the same criteria
and the same tie-break (completion time, then the larger ID). The window is
retained while the manifest exists, so the E.4 source stays bindable through
F.4 and W5's I.2–I.5.

The **next** ceiling for this freeze is the qualification lane journal: 2048
entries, which is 1024 renewals or about **10.3 days** after W2′'s D.7. #557,
which addresses it, is not in `REV_S2`. W2′ through W5 must therefore finish
within about 10 days rather than about 60 h. Each window's A still records
`captures_total`.

### D6. Reuse list for step 7

I checked all 48 hash rows of [Pins of the committed M5 files](m5-lab02-installed-transition.md#pins-of-the-committed-m5-files)
and the 11 file pins in `m3-loopback-origin.md` and `m3-lab02-fresh-cycle.md`.
**Every pinned file's bytes at `REV_S2` equal its pin.** The files changed
since `REV_S` were already re-pinned by the intermediate pins PRs (#525, #527,
#528, #535, #538, #545, #547 and #551). Step 7 therefore needs **no
byte re-pin** for unchanged content. It does need the value re-pins the
re-freeze section lists, which apply whether or not the file changed.

| Reused item | `git diff --stat 188b31a0 49a1a075` | Step 7 |
| --- | --- | --- |
| G7 `checkpoint_transition_delivery.py` (`DT` `ec0c3532…`), `checkpoint_transition_handoff.py` (`HT` `407fc408…`), `delivery-stage.sh`, `deliver.sh`, `handoff-stage.sh`, `handoff-run.sh` | unchanged | bytes reused. The delivery and handoff **values** that name `HELPER_A`/`HELPER_B` and the F.0 `NODE_SHA`/`NODE_UNIT_SHA` are re-sealed for A2/B2 |
| G4 `fault-quota-set.sh`, `fault-quota-clear.sh` | unchanged | reused |
| G5 `observe-ownership.sh` | unchanged | reused |
| G5 `observe-qualification.sh` (#533), `observe-runtime.sh` (#537), `observe-holds.sh` (#516), `m5_lab02/README.md`, `test_m5_lab02_observe.py` | **changed** | already pinned at the `REV_S2` bytes (`f3be11b7…`, `e9b169c8…`, `e38e15e1…`, `fbe91ddc…`, `38283d64…`); confirm, no new byte pin |
| G8 `m5_continuity.py` | unchanged | reused |
| G19 `m5_parent_capacity.sh`, `observe.py` (`PCAP_SHA`), README, tests | unchanged | reused |
| G14 `m5_transition_chain.py` (#516, #533, #543), `test_m5_transition_chain.py`, fakes `fake_lab.py` and `make_dry_run.py` | **changed** | pinned at the `REV_S2` bytes (`c3832861…` and the others). The driver's **embedded helper and payload values** are re-pinned in step 7 regardless. `fake_qga.py`, `fake_upload.py` and `fake_vmctl` are unchanged |
| G18 cancel paths (in the G14 driver, `observe-holds.sh` and r4, #516) | **changed** | covered by the G14, G5 and G10 rows |
| G11a `release-verify.sh`, `m5_manifest_compare.py` and tests (#523) | **changed** | pinned at the `REV_S2` bytes (`b85adbe6…`, `ae2a82ed…`) |
| G3 `m5_lab02_install.py` and `test_m5_lab02_install.py` (#527); `install-*.sh`, `node-*.sh` | the tool changed; the shells are unchanged | **new `TOOL_SHA`** in step 7 (release A2 pins: `CP` `beef175e…`, `vmctl` `f9114147…`, `HELPER_A2` `c0ec99dc…`, `GUEST_AGENT_SHA` unchanged `656c6a33…`) |
| G16 `minimal-*.sh`, `test_m5_lab02_minimal.py`, `build-linux-rootfs.sh` and siblings | unchanged | reused; the candidate is unchanged (D4) |
| M5-H11 `disk-survey.sh` and tests | unchanged | reused |
| G10 `teardown-stage.sh`, `teardown-run.sh` (#546, #547, #550, #551), `test_m5_lab02_teardown.py`; r4 binary `ac5440b3…` | **changed** | pinned at the `065ba612` bytes. The W2′ r4 pin PR (step 9/13) builds and pins a new binary anyway. `teardown-observe.sh` is unchanged |
| `scripts/lab/test_m3_lab02_operator_helpers.py` (m3 loopback table) | **changed** (#508) | pinned at its current bytes by #508 |

### D7. Tests at `REV_S2` (lab host, amd64)

These ran on the guarded runner (`labci-run.sh`: not privileged, `/tmp`
tmpfs) with a clean `REV_S2` worktree.

| Run | Result |
| --- | --- |
| `go build ./...`, `go build -tags integration ./...` | ok |
| `go vet ./...` | clean |
| `go test -count=1 ./internal/localhelper ./internal/nodeclient ./internal/serviceinstall ./internal/checkpoint ./internal/userclient` | 5/5 ok. `internal/checkpoint` (crash matrices) passes on amd64 (595 s) |
| `go test -v -run '<the #518/#519/#541/#554/#555 tests and TestOwnerLock*>' ./internal/hostruntime` | 35 top-level pass, 12 fail, 1 skip (`TestQualificationPruneCrashChild`, which runs only as a subprocess). Of the 12 failures, 10 are **environment** and 2 are **R5**, below |
| the 10 environment failures, on C (Colima arm64, `--privileged`, root, test binary under a 0755 `/opt/t`, `TMPDIR` on tmpfs) | **all pass.** On L they fail with "smoke recovery required" (`checkpoint_transition_prepare_linux_test.go:62`), and `TestTransitionNeverPrepareRefusesLiveForeignOrUnprovenSession` with "typed disk projection checkpoint store requires exact protected artifacts". These are the root/privileged fixtures of the REV_S matrix (§2: "root-only fixtures that do not skip"). *Reviewer note:* at least the five #554 tests need only the documented preconditions, not `--privileged`: an `/etc/machine-id` and a `TMPDIR` whose ancestors are owner-only (`docs/testing/hostruntime-test-environment.md`). In an unprivileged `golang:1.27.3` container on L with both set, all five pass. The 11 tests were rerun on C: `TestRetirementPrepareRefusesSameProcessSuspendedSourceSession`, `TestRetainedSourceSessionCurrentPolicyRetireDispose`, `TestTransitionPreparationRetainedSourceSession`, `TestTransitionNeverPrepareRefusesLiveForeignOrUnprovenSession`, `TestRetirementPrepareRefusesLiveForeignOrUnprovenSession`, `TestSameProcessSuspendFaultedResumeRetireDispose`, and the five #554 tests `TestQualificationRetentionKeeps{SuspendedCheckpointSourceForTransition,RetirementSource}`, `TestQualificationSourceWindowGatesEveryBinding` and `TestQualificationPrune{FailsClosedOnAnUnreadableManifest,KeepsWindowsInUnloadedOwnerStores}` |
| `TestOwnerLocksApplyRebootRecoveryFence`, `TestOwnerLockGuardRejectsUnfencedPrimitives` | **fail on L** (R5): `internal/m5purge/plan_linux.go:243 Env.lock` and `:48 Env.checkHost` are not classified in `nonOwnerLockSites` |

`TestSameProcessSuspendFaultedResumeRetireDispose` (W3c's F.3→F.4→F.5 order
on one helper) passes on both hosts. Not rerun here: the PostgreSQL
integration suites (no CP-side change in the delta), the full hostruntime
matrices (run in #554's and #555's reviews on the merged tree), and the
Python/Node lab suites. Every pinned lab file is byte-equal to its pin (D6).

### D8. New findings

| ID | Severity | Where | Evidence |
| --- | --- | --- | --- |
| R5 | test regression (guard table), not a release input | `internal/hostruntime/reboot_fence_coverage_test.go` vs `internal/m5purge/plan_linux.go` (#556, `7dfe1681`, which added the package) | the failing run above (L) |
| N1 | note: interface change (#541) | node journal | D3, condition 3 |
| N2 | note: fail-closed widening (#554) | every source binding scans the whole capture directory | D3, condition 4 |

**R5.** This is R1b again, for the M5-H9 purge tool. #556 copied
`internal/m3purge`'s two locks into `internal/m5purge`:
- `Env.lock`: an exclusive, non-blocking run lock in the tool's own state
  directory;
- `Env.checkHost`: a non-blocking `LOCK_SH` probe of the teardown lock,
  released at once.

Neither touches an owner workspace, and `internal/m5purge` is in no release
closure (D2). The fix is test-only: add both sites to `nonOwnerLockSites`
next to the `m3purge` entries (`reboot_fence_coverage_test.go:40-41`). It
changes no release binary, so `REV_S2` stays frozen.

### Verdict for REV_S2

**APPROVE WITH CONDITIONS.**

`REV_S2 = 49a1a075f98e798b0024433520bb9ae8edbd7d59`:

- contains `REV_S` and so all of its required merges;
- includes the F.4 fix (#555) and the capture-retention fix (#554);
- changes no CP database or wire contract;
- reproduces its five release binaries bit-for-bit twice.

No product safety defect was found. Only `guest-agent` is unchanged, so the
minimal candidate is reused. `control-plane`, `control-plane-recovery`,
`node-agent` and `vmctl` change, and their pins follow in step 7.

Conditions:

1. **W1′ binding (B.2/C.2).** Release A2's signed manifest rows must equal
   D4's `REV_S2` hashes:
   - `bin/control-plane` `beef175e…0df2`
   - `bin/control-plane-recovery` `d155d526…2cff`
   - `bin/guest-agent` `656c6a33…f356`
   - `bin/node-agent` `c0ec99dc…e38f`
   - `bin/vmctl` `f9114147…26b1`

   C.2's extracted `bin/guest-agent` must also be `656c6a33…`. If any row
   differs, stop. If the guest-agent differs, B.3 runs and G16/G3 follow it.
   Release B2 (`REV_T2`) must differ from A2 only in `bin/node-agent`, the
   marker-only diff of step 4.
2. **Step 7.** Apply D6: value re-pins for A2/B2 and `TOOL_SHA`; confirm
   every changed row at the `REV_S2` bytes; no byte re-pin for unchanged
   files.
3. **W3′–W5 journal rule (#541).** On A2/B2 the node journal line
   `Runtime reconciliation incomplete … assignment <OWNER>: helper probe rejected`
   is **not** expected for a suspended source. After E.4, A.4 must not show
   it while the checkpoint is merely suspended; seeing it there is a
   deviation: stop and report. It stays expected once the capture is
   claimed or the transition history is unsettled (for example
   `resume_retiring` between F.1 and F.4). This is the rule the runbook
   already states for "a release that includes it", in the A.4 note of
   [W3 resume from E.4](m5-lab02-installed-transition.md#w3-resume-from-e4-same-checkpoint-bd04633b). The
   re-freeze run should apply it to every W3′–W5 A.4, instead of the REV_S
   wording "expected and not a stop".
4. **Capture-store hygiene before F.4 and before I.2 (#554).** Every source
   binding now scans the whole `qualification-provenance/` directory. One
   unreadable record or unexpected name there refuses F.4's retirement
   proof, I.2's transition evidence and the I.5 launch provenance (and
   ordinary resume recovery) with `ErrRecoveryRequired`. F.5's disposal binds
   no source capture. This fails closed, and nothing in M5 writes there
   except the helper. The `observe-qualification.sh` run just before F.4 and
   the one at I.2 should therefore show `unexpected_names=0` and
   `unreadable=0`. The helper's scan is stricter than those two counters
   (`readQualificationProvenanceMode`, `readQualificationAcceptanceMode`), so
   the same runs must also show no `captures_omitted_oldest` line, every
   `capture` line with `uid=0 mode=600 nlink=1`, `receipt_operation_matches=yes`
   and `canonical=yes`, and every `accepted` line with `uid=0 mode=600 nlink=1`,
   `challenge_matches=yes` and `generation_matches_capture=yes
   receipt_matches_capture=yes provenance_matches_capture=yes`. Anything else
   is a stop.
5. **Time bound.** Replace the re-freeze section's "about 60 h after W2′'s
   D.7" with the lane-journal bound: about 10.3 days (1024 renewals) for
   `REV_S2`/`REV_T2` (D5).
6. **R5, before W1′.** A test-only PR adds the two `internal/m5purge` sites
   to `nonOwnerLockSites`, as #508 did for R1b, so that the owner-lock guard
   is green again on integration.

None of these conditions changes a release binary, so `REV_S2` stays frozen.
