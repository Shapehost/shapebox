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

## Addendum: REV_S3 delta review (2026-11-23)

This is step 3 (G12 delta) of the runbook's
[REV_S3 re-freeze revision](m5-lab02-installed-transition.md#re-freeze-revision-23-november-rev_s3-after-the-preflight-digest-fix),
with the scope set by
[what the G12 delta reviews](m5-lab02-installed-transition.md#what-the-g12-delta-reviews).
It extends the review and the REV_S2 addendum above and replaces neither. It
covers only `REV_S2..REV_S3`. The builds and test runs used the lab host
(gate `open` from 18:24Z, about 187 GiB free) until the gate closed at
19:51Z for M-B attempt 3. There was no lab02 or lab01 access.

| | |
| --- | --- |
| **`REV_S3`** | **`3cadf7d139225b77975d1ff7a94beeb27099c567`** (merge of PR #587 into `codex/network-retention-integration`), reviewed at that commit, never at a later tip |
| `REV_S2` | `49a1a075f98e798b0024433520bb9ae8edbd7d59` |
| Containment | `git merge-base --is-ancestor 49a1a075 3cadf7d1`: **yes**. `git log 49a1a075..3cadf7d1`: 138 commits, 44 first-parent merges (#560–#606, listed in E3). #587 (`3cadf7d1`) and the renewal fix #596 (`f97c6c11`) + #606 (`4363bfab`) are in it |
| Not in `REV_S3` | #600 (SEC-56, merged after the freeze as `515b8478`, the branch tip this PR is based on), #591 and #598 (open, held until after the freeze), #559 (`REV_T2` marker, do not merge) |
| **Verdict** | **APPROVE WITH CONDITIONS** (see [Verdict for REV_S3](#verdict-for-rev_s3)) |

No product safety defect was found in the delta. I looked for double launch,
lost ownership, a reservation, slot or quota leak, a fence bypass, a
crash-consistency gap, an unauthenticated path and a lost revocation. Five
merges change release-binary sources:

- **#557 and #577** add a fail-closed history prune. It removes only settled,
  unreferenced, released qualification history, under the lane and pool
  locks.
- **#587** changes only how one config field is hashed, and only when it
  provably names the running helper.
- **#596 and #606** turn five fatal `node-agent run` exits into deferrals.
  In each case the agent stays up, withholds readiness and still exits 77
  on a verified revocation.

### E1. Carry-over from the REV_S review and the REV_S2 addendum

- `REV_S2` is an ancestor of `REV_S3`, so every merge of §1 and of D3 is one
  too. R2, R3, R4, O1 and O3 hold: none of
  `internal/nodeclient/checkpoint_transition_resume.go`,
  `checkpoint_transition_launch_linux.go`, `internal/machines` and the r4 G18
  checks has a non-test change in the delta.
- **REV_S2 conditions.**
  - Condition 3 (journal rule, #541) and condition 4 (capture-store hygiene,
    #554) carry over unchanged. None of the source-binding files changed:
    `qualification_provenance_{binding,files,retention}.go`,
    `checkpoint_transition_{evidence,provenance}.go`,
    `checkpoint_resume_retirement_current_linux.go`,
    `ordinary_resume_recovery_source_linux.go`,
    `persistent_suspended_lookup.go` and `localhelper/runtime.go`. So
    `requireQualificationSourceWindow`, the provenance scan and the typed
    suspended lookup are byte-unchanged. `nodeclient/lifecycle.go`,
    `runtime_reports.go` and `observe-qualification.sh` are unchanged too.
    The new history prune only reads the capture directory (with the same
    `scanQualificationCaptures`).
  - Condition 5 (the 10.3-day bound) is replaced by E5.
  - Condition 6 (R5) was done by #565.

### E2. Release-binary closure

The closures are `go list -deps` under the release environment
(`GOOS=linux GOARCH=amd64 CGO_ENABLED=0`, `-mod=readonly`, `golang:1.27.3`),
plus `vmctl` for `darwin/arm64`, taken at both commits:
- the in-repository package sets are identical at `REV_S2` and `REV_S3`;
- `go.mod`, `go.sum` and `migrations/` are unchanged (still ending at
  `0068`);
- no file a release package embeds changed;
- `internal/serviceinstall`, `internal/controlplane`, `internal/machines`,
  `internal/userclient` and `internal/checkpoint` have no non-test change.
  `internal/httpapi` has only test changes (#590).

"Compiled files changed" counts the files in each package's `GoFiles` for
that platform.

| Binary | In-repo packages | Compiled files changed |
| --- | ---: | --- |
| `control-plane` | 52 | 17, all in `internal/hostruntime` (#557, #577, #587's `policy.go`) |
| `control-plane-recovery` | 45 | the same 17 |
| `node-agent` | 54 | 25: the 17, plus `internal/installer/policy_digest.go`, `internal/localhelper/{policy,server,qualification_retention_log}.go`, `internal/nodeclient/{client,qualification,recovery}.go` and `cmd/node-agent/main.go` |
| `vmctl` (linux) | 59 | 24: the node-agent set without `cmd/node-agent/main.go` |
| `vmctl` (darwin, `vmctl-darwin`) | 57 | 15 (the `_linux.go` files drop out, `qualification_lane_other.go` comes in) |
| `guest-agent` | 20 | **none**. `git diff --name-only 49a1a075 3cadf7d1 -- <its 20 package dirs> go.mod go.sum` prints nothing, test files included |

The control plane calls none of the changed functions. Its packages
reference `hostruntime` types and command or result structs, but not
`PolicyObserver`, `QualificationRetention*`, the journal, pool or lane
functions, or `VerifyReleasedPersistentNetworkHistory` (`git grep` over the
non-test sources of its closure). Its two binaries change only because
`hostruntime` is linked in.

### E3. Commit-by-commit table

"Binary" means that a compiled file of some release closure changed. Every
merge was checked against the union closure of E2.

| PR | Merge | Binary | What changed | Safe for the installed M5 flow |
| --- | --- | --- | --- | --- |
| #560 | `c5b3b710` | no | tracker docs | n/a |
| #561 | `d8b21eb9` | no | part L report | n/a |
| #563 | `e7bd0b4c` | no | REV_S2 delta addendum | n/a |
| #562 | `84e8a518` | no | REV_T2 audit doc | n/a |
| #564 | `7b4d34b1` | no | `observe-runtime.sh` resume-event summary | n/a (pinned) |
| #566 | `912ea217` | no | r4 test | n/a |
| #565 | `5523bec6` | no | R5 guard table (`hostruntime` test file), runbook | n/a |
| #568 | `9cd669dd` | no | W1′ report | n/a |
| #569 | `2f48953d` | no | tracker docs | n/a |
| #567 | `d88f2923` | no | G3 re-pin, frozen-input test | n/a (pinned) |
| #570 | `07f98c38` | no | G3 pins | n/a |
| #571 | `0eb02e09` | no | W2′ report | n/a |
| #572 | `6b651e4d` | no | runbook | n/a |
| #573 | `63ae9987` | no | r4 binding (`m3teardown`, `cmd/lab-m5-teardown`) | n/a (not in any release closure) |
| **#557** | `36399907` | **yes** | qualification lane journal and network-pool history retention: `qualification_history_retention{,_linux}.go` (new), lone-receipt journal reading, released-only qualification pool sets in `readPool`, reboot-inventory midpoints | **yes**, see below |
| #574 | `16069eb3` | no | part M report | n/a |
| #575 | `15726a5e` | no | W3′ report | n/a |
| #578 | `693c3522` | no | tracker docs | n/a |
| #576 | `91c85830` | no | W4 delivery revision, G14 driver | n/a (pinned) |
| #579 | `99f06d71` | no | G14 pins | n/a |
| **#577** | `f5950659` | **yes** | #557 follow-ups: lone receipts accepted **only** in the lane journal (`journalScope`); only the pool-lock wait is bounded (5 s); removal uncancellable once started; `stagedOwnershipNetworkClaim` takes the pool lock; retention counters and the `qualification_retention_incomplete` journal line | **yes**, see below |
| #580 | `105693a6` | no | W4 report | n/a |
| #582 | `e8a66b1f` | no | W5 report | n/a |
| #583 | `40479151` | no | digest design note, known-defect tests (test files only) | n/a |
| #584 | `e2ccea82` | no | tracker docs | n/a |
| #585 | `91c152d3` | no | M-B r4 abandon mode (`m3teardown`, `m5purge`, `cmd/lab-m5-teardown`) | n/a (not in any release closure) |
| #586 | `28e21759` | no | M-B r4 pins | n/a |
| #588 | `f6163f95` | no | M-B report | n/a |
| #590 | `ae404e1e` | no | authz matrix (`httpapi` test files) | n/a |
| #592 | `f611573e` | no | design doc | n/a |
| #589 | `1a89bea1` | no | `internal/soak`, `internal/androidacceptance` (in no release closure), scripts | n/a |
| #593 | `6fb24dac` | no | REV_S3 runbook | n/a |
| #595 | `c28cb609` | no | design doc | n/a |
| #594 | `12415ec8` | no | `node-journal.sh`, crash note | n/a (pinned) |
| #597 | `8973baa7` | no | node-journal pins | n/a |
| #599 | `e710d574` | no | node-journal report | n/a |
| #601 | `c87b97f8` | no | design doc | n/a |
| #602 | `581a7be5` | no | tracker docs | n/a |
| #603 | `bd89eca0` | no | `node-unit-restart.sh` | n/a (pinned) |
| #604 | `28bfcd77` | no | its pins | n/a |
| **#596** | `f97c6c11` | **yes** | `nodeclient/qualification.go`: typed `qualificationRecoveryRequired` for the four retained-progress refusals (failed receipt, expired challenge, recovery pending, unresolved previous generation), deferred after an accepted heartbeat; `cmd/node-agent/main.go`: one extra line, no exit | **yes**, see below |
| #605 | `90b1c4d6` | no | M-B attempt-2 report | n/a |
| **#606** | `4363bfab` | **yes** | the same for a non-identity CP 4xx refusal of the challenge or result (`qualificationRefused`) and for a smoke reply that cannot be retained (`qualificationUnusableReceipt`, checked before the commit, also in `RecoverQualification`) | **yes**, see below |
| **#587** | `3cadf7d1` | **yes** | (b′): `installer.PreflightPolicyDigest` (preimage version 2, the self pin), `hostruntime.policyGeneration` observes the host generation first and passes its `HelperSHA256` to the observer, `localhelper.helperPreflightObserver` | **yes**, see below |

**#557 + #577 in detail.**
- **Selection** (`qualificationHistoryVictims`). A receipt is removed only if
  all of these hold:
  - it is not among the 16 newest;
  - it is not the run about to start;
  - it has no capture, acceptance or orphan record in
    `qualification-provenance/` (after the capture prune);
  - it has a non-zero `CompletedAt` at least 24 h old;
  - its pool allocation, if any, is a **released** `ac-qualification-<id>`
    claim.

  Fences are never removed. An intent without a receipt still fails the
  scan, so an unfinished run is never pruned.
- **Order** (`pruneQualificationHistory`). It takes the lane workspace flock
  non-blocking (`ErrBusy`), honours `recoveryAdmissionFence`, then takes the
  shared pool lock (5 s wait).
  - Every journal, capture and pool record is read durably and the
    directories are re-identified (`sameQualificationHistoryDir`). Nothing is
    removed on any doubt.
  - Four steps follow, each with a directory fsync: journal intents, pool
    intent/active, pool released, the lone receipts.
  - A death, power cut or I/O error leaves only states that the live readers
    and the reboot inventory accept. The next prune selects the same victims.
- **Relaxations.**
  - A lone receipt is accepted only by a `laneJournal` scan (#577). The
    root's legacy journal and standalone smoke journals still refuse it.
  - A released-only qualification pool set is accepted by `readPool`. A
    released record is written only after the allocation's kernel objects
    were verified gone, so it frees no slot that is still in use.
  - The reboot inventory accepts these midpoints only for receipts it
    classified as retiring.
- **Deferral.** The prune runs inside `runQualification`, under `f.mu`, and
  only after a completed capture prune. It is deferred (`deferred`, class
  `in_flight_session`) while any checkpoint activity, transition-resume,
  resume-retirement or ordinary-recovery session is held. Those are exactly
  the sessions that may bind a capture (and so a lane operation).
- **What still references a lane operation.** Only its capture (kept), the
  node's current challenge (the newest, kept) and its own Run/Fence (the
  current one). The CP never asks the helper about an old operation.

**Per phase of the installed flow (#557/#577).**
- **W2″.** The installer, serviceinstall and the drain verifier are
  unchanged. Nothing is pruned for the first 24 h (minimum age).
- **W3″ E.4.** The suspend's publication defers both prunes, and the source
  window keeps the E.4 captures and so their operations.
- **W3″ F.3.** The G4 quota sits on the owner directory. The prune touches
  only the root workspace's lane journal, `persistent-network` and the
  capture directory, and only unlinks and fsyncs. The clear gate
  (`observe-runtime.sh`) is unchanged.
- **W3″ F.4.** The retirement session defers the prune.
- **W3″ F.5.** It binds no source capture.
- **W4″.** H.2 runs right after a renewal (M5-H6(d)), so no prune or smoke
  overlaps the helper restart.
- **W5″ I.2–I.5.** The prepared transition session defers the prune, so
  deferral lines are expected there: per renewal a provenance `deferred`
  line followed by a history `not_run` line (condition 3).
  `stagedOwnershipNetworkClaim` (I.5's restore path) now takes the pool
  lock (20 s cap). Its caller released it just before, and no prune can
  hold it while the session is prepared.
- **W5″ K.** Collection removes the manifest. After that, A3's captures and
  then their operations may be pruned. Nothing later reads them.
- **W6 r4.** The drain verifier walks intents only: a lone receipt ends
  neither in `.intent.json` nor in `.started.json`, so it is ignored. Its
  `VerifyReleasedPersistentNetworkHistory` uses `readPool`, which accepts
  every prune midpoint. r4 parses neither the lane journal nor the pool by
  name (`git grep`). The prune only ever runs inside a renewal, so it
  changes nothing in r4's plan/apply inventory compared with the renewals
  that already add files.

**#596 + #606 in detail.**
- **The deferred set.** It grows by exactly:
  - the four `qualificationRecoveryRequired` sentinels, whose messages are
    byte-identical to before;
  - `qualificationRefused`: any non-retryable 4xx except 401 and 403 (429
    was already retryable, so already deferred);
  - `qualificationUnusableReceipt`.

  `qualificationHeartbeatError` runs only after the heartbeat POST was
  accepted and its acknowledgement validated.
- **Revocation.** A verified `node_revoked` (403 with the exact typed body,
  over verified TLS 1.3) returns `ErrNodeRevoked` from `post` before any
  typing. `qualificationRefusal` also excludes 401/403. So the revocation
  exit 77 still fires, including when the revocation answers the challenge
  or result request (tested in #606).
- **Readiness stays withheld.** No failed or unusable receipt is ever
  submitted, rerun or archived automatically. The CP code is unchanged, and
  it withholds `Ready` once the last acceptance's `valid_until` passes.
  `qualification-recover` remains the only way to advance a failed receipt,
  apart from a generation change.
- **Every other fatal exit is unchanged:** invalid persisted progress,
  identity failures, archive and retention failures, and a sequence
  exhausted.
- **Certificate rotation.** It runs in every loop iteration before the
  heartbeat (`main.go`), whatever the qualification state. A deferred agent
  therefore keeps its certificate fresh. #605's stop ("untrusted issued
  certificate" after the unit had been down past the 1-h certificate)
  cannot recur while the unit stays up.
- **H.2's helper restart.** If a renewal were in flight during it, the agent
  would now defer with `unresolved qualification on previous generation;
  recovery required` instead of crash-looping. H.3 would still fail (no B3
  acceptance), and that is a stop.

**#587 in detail.**
- **The self pin.** A node-agent pin is hashed as `self` only if all of
  these hold:
  - its sha256 is byte-equal to the generation's `HelperSHA256`, which
    `policyGeneration` takes from the host observation (`/proc/self/exe`),
    never from config;
  - its path is byte-equal to
    `/opt/agents-cloud-services/releases/<HelperSHA256>/node-agent`;
  - the snapshot holds exactly one node-agent observation, with that path and
    digest.

  Anything else is hashed literally, or is an error.
- **Why the digest stays equal at W4″.**
  - At W2″ serviceinstall writes exactly that path and sha
    (`internal/serviceinstall/apply.go:390-396`, `releaseRoot =
    /opt/agents-cloud-services`), so A3's installed config is a self pin.
  - The handoff tool (`HT` `407fc408…`) rewrites the same two strings to
    B3's.
  - `git diff 49a1a075 3cadf7d1 --
    scripts/lab/checkpoint_transition_handoff.py
    scripts/lab/checkpoint_transition_delivery.py
    scripts/lab/m5_lab02/handoff-*.sh` is empty.

  So A3 and B3 hash the same v2 preimage on the same boot. `HelperSHA256`
  A3→B3 stays visible in the generation, and the exact policy pair and audit
  still gate it.
- **What did not change.** No file defining or calling
  `ValidateCheckpointTransitionDiff`, `rebootGenerationComparable`, the
  transition preparation or launch, or `reboot_v3` changed (48 non-test
  files, `git diff --stat` empty). The CP, the node CLI and the launch check
  are unchanged too.
- **The (b′) tests exist at `3cadf7d1`:**
  - `TestAssembleTransitionEvidenceRefusesPreflightDigestDrift`
    (`checkpoint_transition_preflight_repin_linux_test.go`);
  - `TestCheckpointTransitionValidDigestDrift` and
    `TestCheckpointTransitionEveryGenerationField`
    (`checkpoint_transition_test.go`);
  - `TestW4HandoffSelfRepinPassesTransitionDiff`
    (`localhelper/transition_preflight_repin_test.go`).

  The three `hostruntime` tests PASS in E7's run on branch (before its
  gate stop). The `localhelper` one passed in #587's review (full
  localhelper `ok`).
- **v1 never meets v2.** Every generation's `PreflightPolicySHA256` is v2
  from W2″'s first observation, and nothing of a v1 install is retained.

**Interfaces that the runbook, observers, the G14 driver,
`node-journal.sh`/`node-unit-restart.sh` and r4 depend on.**
- **No change:**
  - CP error codes and the wire;
  - the receipt, capture and acceptance formats;
  - the helper HTTP API (`server.go` only installs the observer and the
    report hook);
  - migrations;
  - every `node agent failed: …` text, including the G14 driver's
    `W3_NOT_PENDING_ERRORS`;
  - the `Heartbeat accepted; qualification unavailable or awaiting recovery;
    continuing lifecycle reconciliation` line;
  - every pinned M5 payload's bytes (E6).
- **New node lines** (stderr, `run` and every other command). Each is
  `<fixed text>: <reason>`:
  - `Qualification awaiting explicit recovery (node-agent qualification-recover): …`
    (#596);
  - `Qualification refused by control plane; not Ready, repeating the same request at the next heartbeat: qualification <challenge|result> refused by control plane (HTTP <n>)`;
  - `Qualification blocked; not Ready, no further smoke for this challenge: qualification smoke receipt for operation <id> not retained: cleanup unverified; host inspection required`
    (or `… receipt names another operation or host generation; host inspection required`).

  None of them starts with `node agent failed:` or `Heartbeat accepted`.
  `node-journal.sh` counts them under `qualification_line`.
  `node-unit-restart.sh`'s gate counts only `agent_failed`, `exit`,
  `revoked` and the deferred-heartbeat line, so these lines change no
  verdict. The deferred-heartbeat line is now also printed for the refusal
  and unusable classes.
- **New helper line.** For every prune that did not complete, `log.Printf`
  with the default flags writes
  `YYYY/MM/DD HH:MM:SS {"version":1,"event":"qualification_retention_incomplete","prune":"provenance|history","outcome":"deferred|busy|not_run|failed","class":"…","consecutive_incomplete":n}`.
  A completed prune writes **nothing** (condition 3).
  - Both prunes run once per renewal, provenance first
    (`qualification_lane.go:223-230`). The history prune runs only after a
    completed provenance prune; otherwise it is recorded as `not_run` (class
    `capture_prune_incomplete`) without running.
  - Both prunes check the same in-flight sessions, and the provenance prune
    checks them first whenever `qualification-provenance/` exists (every
    installed renewal after the first capture). So a session deferral logs
    **two** lines per renewal: provenance `deferred`/`in_flight_session`, then
    history `not_run`/`capture_prune_incomplete`. A history `deferred` line
    does not occur in the installed flow. Each prune keeps its own
    `consecutive_incomplete` counter.
- **Changed counts.** `qualification/operations` and `persistent-network`
  now stay at about 200 entries and about 300 qualification records instead
  of growing. No observer prints them.

### E4. Release binaries (reproduced twice) and guest-agent reuse

These were built on the lab host with the release recipe
(`internal/releasebuild/build.go:139,231`):
- **Image:** `golang:1.27.3`,
  `sha256:e519d3b0a5b285e5aa53ab9eef02bc6bbb9cb04608389b743a136a9ce75f0d1e`,
  `go1.27.3 linux/amd64`.
- **Environment and flags:** `env -i` with `GOENV=off GOWORK=off
  GOTOOLCHAIN=local GOOS=linux GOARCH=amd64 CGO_ENABLED=0
  SOURCE_DATE_EPOCH=0`, then `go build -mod=readonly -trimpath
  -buildvcs=false -ldflags=-buildid=`.
- **Source:** `git archive <commit> | ssh root@192.168.50.141 'docker run -i
  --rm --cpus 8 --memory 12g golang:1.27.3 …'`.
- **Isolation:** a fresh container for each build (`g12d3-b1`, `g12d3-b2`,
  `g12d3-s2`), with empty caches inside it (every module downloaded), no
  volumes and no `--privileged`. All were removed, and
  `docker ps -a --filter name=g12d3-` is empty after each.

| Binary | `REV_S3` build 1 | `REV_S3` build 2 | Size | `REV_S2` (rebuilt once, `49a1a075`) | Changed |
| --- | --- | --- | ---: | --- | --- |
| `control-plane` | `1df716aee489c20d9587e59c85d9e6f96cf174178c1974fbf8e6c6159c2d1e13` | identical | 29167570 | `beef175e029ecbe7be97f7c11f31acd123bb4e56e26bb6835e8717ea91790df2` | **yes** (links `hostruntime`) |
| `control-plane-recovery` | `0b319a91233873d9018e332c306f02f726bb10a2b2b9453c465990d1586afa15` | identical | 19981584 | `d155d526514e64d0e5e0dcda643c177b7107b291f69161ad7c87974d331f2cff` | **yes** (same) |
| `guest-agent` | `656c6a33e6c4f8d32b8c7ae075bf440659d4850066487c5fc7839f459fe7f356` | identical | 7685780 | `656c6a33e6c4f8d32b8c7ae075bf440659d4850066487c5fc7839f459fe7f356` | **no** |
| `node-agent` | `6f5f440d0e42118dfc2aec1133aae92c6b4b8614ce205680cb56ffb7517abfa8` | identical | 29197403 | `c0ec99dca9543d5db1d1d6f96e9e6c713aa417a1f5def5518ea27f59416de38f` | **yes** (= `HELPER_A3`) |
| `vmctl` | `8a89e642212a34a53c2d17338e1f5e0c8a297a5eff9de67858ecac923d67b0b8` | identical | 22229960 | `f911414748768bd09ec32cb5eb40e68f57689e7a216358397081fb77934826b1` | **yes** |

The `REV_S2` rebuild reproduces all five A2 hashes and sizes of D4 exactly,
so the recipe is the one A2 was built with. `vmctl-darwin` was not built
here: its closure changed (E2), so W1″ B.2 builds a new one (new `RA`/`V`).

**Guest-agent reuse: yes.**
- *Early check:* the runbook's command over the 20 release-environment
  package directories of `./cmd/guest-agent`, plus `go.mod` and `go.sum`,
  prints nothing for `49a1a075..3cadf7d1` (test files included). The only
  external package is `golang.org/x/sys/unix`, whose version is unchanged.
- *Bytes:* the rebuilt `guest-agent` is `656c6a33…f356` twice, equal to
  A2's.

So `candidate-aXSTmFd4` is reused and B.3 is not planned, subject to the W1″
binding check (condition 1).

### E5. The lane-journal and pool bound

**The ~10-day bound is removed in steady state.** #557 and #577 are in
`REV_S3`, and the code matches the runbook's
[REV_S3 time bound](m5-lab02-installed-transition.md#rev_s3-time-bound):
- the retention rule (E3);
- its deferral conditions;
- the 2048-entry journal cap (`journal.go:278`) and the 1024-allocation pool
  cap (`network_pool.go:11`, plus at most 5120 files), which remain only as
  backstops.

At one renewal every about 14.5 minutes (about 99 a day), the 24-hour
minimum age keeps about 100 operations. That is about 200 journal entries
and about 100 qualification allocations (300 records), plus the 16 newest
and the captured ones. In steady state that is constant.

**What can still exhaust a cap:**
1. **Continuous deferral**, a session held across renewals. The journal
   reaches 2048 after about (2048 − 200) / 2 ≈ 924 renewals, which is
   **≈ 9.3 days**. The pool's 1024 allocations are shared with tenant
   allocations, so it is reached about `T` renewals earlier, `T` being the
   number of tenant allocations on disk. No REV_S3 window holds a session
   for more than a run. The cancel and settle paths that end every
   transition are unchanged.
2. **A prune that keeps not completing**:
   - `busy`: the lane lock is held, or the pool lock is held for more than
     5 s;
   - `not_run`: the capture prune did not complete (it is also logged on
     every deferral, after the provenance `deferred` line; E3);
   - `failed`: an unreadable or unexpected record anywhere in the journal,
     capture directory or pool, the recovery fence, or I/O.

   Each logs one helper journal line and leaves every file in place.
3. **Released tenant allocations**, which are never pruned. They grow with
   tenant starts, not with time (#577's tracker gap); W3″–W5″ add a handful.
4. **Fences**, one per operator recovery, never pruned.
5. **An unreleased qualification allocation** (a qualification run that
   failed with its pool claim still active) is kept forever. That state
   already blocks the lane through `qualificationIdleResidue`.

**When no renewal runs, nothing grows.** If the node agent is deferred on a
failed receipt, it asks for no new challenge.

**At a cap.** The renewal's run refuses with `ErrRecoveryRequired`. Under
`REV_S3` the node then defers: it logs `Heartbeat accepted; qualification
unavailable …`, stays up and goes `Validating` when the acceptance
expires. It no longer crash-loops.

The runbook's description is therefore correct, and the REV_S2 fallback
(finishing within about 10 days of D.7) is **not** needed. One correction
to its **observation rule** is needed (condition 3).

### E6. Re-pin list for step 6b ("step-7-style value re-pins")

**File pins.** I checked all 48 file rows of
[Pins of the committed M5 files](m5-lab02-installed-transition.md#pins-of-the-committed-m5-files)
against `3cadf7d1`:
- every pinned file's bytes equal its pin;
- no row reads `<pinned at merge>`.

These pin tests pass at `3cadf7d1` (E7): `test_m5_g10_pins.py` (1 usual
skip), `test_m5_g11a_pins.py`, `test_m5_g11b_pins.py`, `test_m5_g16_pins.py`,
`test_m5_node_journal_pins.py`, `test_m5_node_unit_restart_pins.py`,
`test_m5_purge_pins.py` and the m3 loopback table. **No byte re-pin is
needed for unchanged content.**

**Value re-pins:**

| Where | REV_S3 value |
| --- | --- |
| A3 release rows (W1″ table, G3 `RELEASE_PINS`) | `bin/control-plane` `1df716ae…1e13`, `bin/control-plane-recovery` `0b319a91…fa15`, `bin/node-agent` = `HELPER_A3` `6f5f440d…bfa8`, `bin/vmctl` (= `RELEASE_COMPANION_SHA`) `8a89e642…b0b8`, `bin/guest-agent` `656c6a33…f356` (unchanged) |
| B3 (`REV_T3`) | equal to A3 except `bin/node-agent` = `HELPER_B3` from the REV_S3 audit |
| G3 tool block (`PLACEHOLDER` … `GUEST_AGENT_SHA`) | `RELEASE_VERSION`, `RELEASE_DIR_NAME`, archive, manifest and companion hashes, `RELEASE_KEY_ID` from W1″. The unit and sysusers rows stay `6178afe7…`/`648519ac…`: `internal/serviceinstall` is unchanged. `GUEST_AGENT_SHA`, `CANDIDATE_NAME` and `CANDIDATE_PINS` stay |
| `TOOL_SHA` | new, from the pins PR after the G3 re-pin |
| `RA`, `V` (`vmctl-darwin`), the G14 `vmctl_sha256` | new, from W1″ B.2 (its closure changed) |
| `HELPER_A`/`HELPER_B` in D.6, F.0, F.4, F.5, H.1, H.4, I.1, the driver | `HELPER_A3` / `HELPER_B3` |
| G7 delivery (`DT` `ec0c3532…`) and handoff (`HT` `407fc408…`) | bytes unchanged. F.0's `NODE_SHA`/`NODE_UNIT_SHA` and H.1's `REL_T`/`DAY_T`/`NODE_UNIT_B` are re-sealed for A3/B3 |
| G14 driver embedded pins | `DELIVER_SHA256` `7e20b288…` unchanged; `OBSERVE_QUALIFICATION_SHA256` = the new G5 row of step 1b |
| G5 (step 1b) | `observe-qualification.sh`, its test and the README get new rows. The rest of G5 is unchanged |
| `test_m5_lab02_install.py` | `AUDIT` → `m5-helper-pair-audit-rev-s3.md` and its hash; `TestM5InstallInputsAreFrozen` relaxed to the two release-pin regions until step 9 |
| I.1 policy | `HELPER_A3`, `HELPER_B3`, the REV_S3 audit's `audit_evidence_sha256` |

### E7. Tests at `REV_S3`

| Run | Result |
| --- | --- |
| Release builds ×2 and `REV_S2` rebuild (E4) | identical |
| `scripts/lab` pin suites listed in E6 (`/usr/bin/python3 -I`) | all `OK` (g10: 6 run, 1 skip; g11a 6; g11b 8; g16 4; node-journal 4; node-unit-restart 5; purge 3); `test_m3_lab02_operator_helpers` 101 `OK` |
| `test_m5_transition_chain.py`, `test_m5_lab02_observe.py` | 66 `OK`, 75 `OK` |
| `test_m5_lab02_node_journal.py`, `test_m5_lab02_node_unit_restart.py` | 23 `OK`, 36 `OK` |
| `test_m5_lab02_install.py` (`python3.11 -I`) | 71 run, **1 FAIL** (R6): `ConfigTests.test_installer_data_dir_is_the_lab_mount_and_runtime_lives_on_it`. It passes at `49a1a075` |
| Full `go test -count=1 -json ./internal/hostruntime`, base `49a1a075` against branch `3cadf7d1`, to completion (runbook step 1's missing run) | **Incomplete: stopped by the gate.** It ran in one container on the lab host (golang:1.27.3, root, not privileged, fresh caches, `/etc/machine-id` set, owner-only `TMPDIR` on tmpfs, `-timeout 330m`) and started 19:09Z. The gate closed at 19:51Z for the M-B attempt-3 window, and the run's gate watcher stopped and removed the container at 19:51:39Z. By then 273 top-level tests had finished on base and 276 on branch, and both were inside `TestHostruntimeTransferProcessDeathAtEveryDurableOperation/chain2-cleanup`. **FAIL and SKIP lists identical by name, with one exception.** The shared lists: the 19 cold/reflink environment FAILs (`TestCheckpointCold*`, `TestColdContained*`) and 8 SKIPs (`*CrashChild` and the 3 known skips). The three extra branch tests are #587's (`TestAssembleTransitionEvidence{RefusesPreflightDigestDrift,SelfRelativePreflight}`, `TestCheckpointTransitionValidDigestDrift`), all PASS. The exception: `TestTransitionCleanedHistoryRefusesLookAlikes/cleanup_of_another_node_generation` failed on branch only with `cleanup smoke recovery required` (`checkpoint_transition_drain_linux_test.go:275`). That is the same name #587's review saw fail on **base** only under host load, and it then passed `-count=5` on both trees, so it is a known load flake. The test reaches no code changed in the delta. Condition 6 |

Earlier reviews recorded the other required runs, and I did not repeat them:
- **#587** (review on the merged head `aa73e139`). Full installer,
  localhelper and nodeclient, and `machines -tags integration` (PG), were
  `ok` on base and branch. The targeted hostruntime set completed on both
  sides with equal FAIL/SKIP lists, after a `-count=5` flake re-check of the
  four one-sided names.
- **#596 and #606** (step 1a). `go test -race -count=1 ./cmd/node-agent
  ./internal/nodeclient` was `ok` at each reviewed head (#606's final
  `c2b0f3cd`: 4.8 s and 154.6 s), with `-count=30` on the new whole-`run`
  tests.
- **The `qualification-history-prune` matrix row** in full (process death,
  power loss and I/O) in #557's and #577's reviews.

#### E7 note (2026-11-24): condition 6, full `hostruntime` run complete

**Verdict: condition 6 is met.** The whole `./internal/hostruntime` package
now has a completed run at base `49a1a075` and at branch `3cadf7d1`, in four
shards. No FAIL or SKIP name is on the branch side only, apart from one new
subprocess-only `*CrashChild` from #557, which skips by design. All three
transfer matrices pass on both trees, and
`TestTransitionCleanedHistoryRefusesLookAlikes` passes `-count=5` on both. Two
names fail on base only. They are source-guard tests that the delta fixes
(#565), and the branch passes them `-count=5`. So nothing here is a stop for
the freeze. This note replaces the partial run in the row above. It does not
edit that row.

**Environment.** All runs used the same setup: `golang:1.27.3` on the amd64
lab host (kernel `7.0.0-43-generic`), through the guarded lab-host runner.
Each container ran as root, not privileged, with `--cpus 8 --memory 12g`, a 4
GiB tmpfs `/tmp` and a fresh `/etc/machine-id`, and with `GOTMPDIR` unset.
Each tree was a clean detached worktree at the full commit
(`49a1a075f98e798b0024433520bb9ae8edbd7d59`,
`3cadf7d139225b77975d1ff7a94beeb27099c567`). Each container built its own
binary with `go test -c -o /tmp/ht.test ./internal/hostruntime` and ran it
from `internal/hostruntime`.

**`TMPDIR` recipe.** Every run set an owner-only temp directory:

```sh
chmod 755 /tmp && mkdir -m 700 /tmp/w && export TMPDIR=/tmp/w
```

`checkpoint.Open` walks every component of the store root. It refuses
(`ErrStore`) any directory with a group or other write bit (`st.Mode&0022`),
or one not owned by root or the effective uid
(`internal/checkpoint/store.go:75`, the same at both commits). Docker's tmpfs
`/tmp` is mode `1777`, so fixtures under the default `t.TempDir()` fail
closed. This is the designed refusal, not a defect. It is what the earlier
`REV_S3` failures with `TMPDIR=/tmp` were, and it closes the "pending
investigation" item under condition 6 (#615,
`docs/testing/hostruntime-test-environment.md`).

**Shards and commands.**

| Shard | Command (after the build and the `TMPDIR` recipe) | Base `49a1a075` | Branch `3cadf7d1` |
| --- | --- | --- | --- |
| A. Package without the three transfer matrices | `/tmp/ht.test -test.count=1 -test.v -test.timeout 300m -test.skip "^TestHostruntimeTransfer(PowerLoss\|ProcessDeath\|IOErrorInjection)"` | ran to completion, 14:57–15:20Z | ran to completion, 14:58–16:41Z |
| B. Power-loss and process-death matrices | #615's runs: `-test.run "TestHostruntimeTransfer(PowerLoss\|ProcessDeath)"` at base, and the selection `"TestAssembleTransitionEvidence\|TestTransition.*Shutdown\|TestHostruntimeTransfer(PowerLoss\|ProcessDeath)"` at branch. Same image and recipe, `-test.count=1 -test.v -test.timeout 120m`. I checked the logs and did not repeat the runs | both PASS (`ProcessDeath` 3514.66 s, `PowerLoss` 39.22 s), 17 + 23 subtests PASS | both PASS (3767.82 s, 37.88 s), 18 + 24 subtests PASS |
| C. I/O-error matrix `TestHostruntimeTransferIOErrorInjectionAtEveryDurableBoundary` | `-test.count=1 -test.v -test.timeout 240m -test.run "^…IOErrorInjectionAtEveryDurableBoundary$"`. On both trees this hit the 240m timeout inside `chain2-cleanup`, after 20 sequences had each printed their summary line. The rest went to sequence shards (`AGENTS_HJ_SEQUENCES`, read by `hjSelected`, `-test.timeout 360m`): `chain2-cleanup` alone, and `chain2-cleanup-direct,qualification-prune` (plus `qualification-history-prune` on branch) | all 23 sequences, 0 failing injections | all 24 sequences, 0 failing injections |
| D. Look-alike re-check | `-test.count=5 -test.v -test.run "^TestTransitionCleanedHistoryRefusesLookAlikes$"` | 5/5 PASS, 29/29 subtests each time | 5/5 PASS, 29/29 subtests each time |

In shard C, every sequence has the same injection count and the same count
of retries that failed closed on both trees. Each has `0 failing
injections`, `0 tolerated` and `0 not reached`, for 8,021 injections on base
and 8,598 on branch. The first pass ran 14:59Z–19:02Z on base and
15:20Z–19:23Z on branch. The shards ran 19:37Z–22:06Z and all exited 0:
`chain2-cleanup` had 374 injections on each tree, and `chain2-cleanup-direct`
had 486. The power-loss state counts differ slightly in `transition-cleanup`
(63,395 / 63,591), `chain2-cleanup-direct` (157,958 / 158,287) and
`chain2-cleanup` (95,278 / 95,265). The branch-only sequence `qualification-history-prune` is #557's,
with 577 injections and 0 failing. In shard B, the subtest names are the same
on both trees apart from that same branch-only sequence in each matrix.
`TestTransitionCleanedHistoryRefusesLookAlikes` also passed once in shard A
on both trees, including `cleanup_of_another_node_generation`, the name the
partial run above saw fail.

**Counts (shard A).**

| | Base top-level | Branch top-level | Base incl. subtests | Branch incl. subtests |
| --- | --- | --- | --- | --- |
| PASS | 700 | 732 | 2,947 | 3,504 |
| FAIL | 22 | 20 | 67 | 65 |
| SKIP | 28 | 29 | 51 | 52 |
| Total | 750 | 781 | | |

Every top-level `=== RUN` has a result line on both sides. The branch has 31
more top-level tests: 30 PASS and 1 SKIP (see below). They are #587's
(`f93e0dc7`, `7d4fb22b`: `TestAssembleTransitionEvidence{RefusesPreflightDigestDrift,SelfRelativePreflight}`,
`TestCheckpointTransitionValidDigestDrift`,
`TestPolicyGenerationPassesTheGenerationsHelperDigest`,
`TestRebootV3GenerationSetSelfRelativePreflight`), and #557's and #577's
qualification-history tests (`509ee181`, `3d177084`, `6339b9c8`). No test
exists at base only.

**FAIL list, by name.**
- **The same on both trees (20).** These are the 19 reflink fixtures, each
  `operation not supported` on tmpfs, as listed in the environment doc:
  `TestCheckpointColdClonesOnlyAuthenticatedDisks`,
  `TestCheckpointColdDisposal{RemovesAllocatedDisksAndReplays,RepairsCompletedWinnerWithoutLaunching,ResumesPinnedUnlinkPrefix,UnknownLaunchAndSubstitutionHeld}`,
  `TestCheckpointColdLaunchRecovery{CollectsAndRepairsPublication,DrainFailureRetainsFence,LiveCompletedWinnerRepairsSource,MutatedTargetPreservesSource,RejectsMissingOrChangedEvidence,RemovalPrefixes,RootArtifactsWithServiceGroup,StartedGapBindings}`,
  `TestColdContainedExecutableMetadataAndContent`,
  `TestColdContainedRecovery{InterruptedDrainRetainsExactFence,JournalAndPublicationReplay,KillJournalPrefixes,RefusesUnprovenAuthorityBeforeFence}`,
  `TestColdContainedRemovalReplaysMissingExecutable`. The twentieth is
  `TestPublicationAllocationMissingLinkCapabilityFailsClosed`. Its child
  drops `CAP_DAC_READ_SEARCH`, and the allocation still links (`allocation
  linked without required capability`). It is the same on both trees, and
  the test dates from #75. The environment doc does not list it yet
  (follow-up, not a stop); see the review below for the cause. The failing subtest names
  under these tests are also identical (44 on each side).
- **Base only (2).** `TestOwnerLocksApplyRebootRecoveryFence` and
  `TestOwnerLockGuardRejectsUnfencedPrimitives` fail with
  `internal/m5purge/plan_linux.go:Env.lock` and `…:Env.checkHost` "not
  classified in nonOwnerLockSites". Base has #556's `m5purge` lock sites but
  not their classification. That classification is `9a5e31ab` (REV_S2 R5,
  #565), which is in the delta. A `-count=5` re-check gave 5/5 FAIL on base,
  with the same message each time, and 5/5 PASS on branch. The difference
  favours the branch, so it is not a stop.
- **Branch only: none.**

**SKIP list, by name.**
- **The same on both trees: 28 top-level and 23 subtests.** 14 of the 28 are
  subprocess-only `*CrashChild` entry points:
  `Test{ClaimedRetirement,OrdinaryCleanup,OrdinaryDisposal,PublicationAdmission,PublicationAllocation,PublicationPrepared,QualificationPrune,RebootCollection,RebootRetirement,ResumeDisposal,TransitionAmbiguous,TransitionCollect,TransitionPredecessor,TransitionTerminal}CrashChild`.
  The other 14 are opt-in or lab-only fixtures:
  `TestCheckpointGateDisposableDebuggerBoundary`,
  `TestColdContainedKernelLeafKillAndReplay`,
  `TestContainedStartupRetainsOnlyAuthenticatedLiveLeaf`,
  `TestG4{FleetResumeUnderOwnerQuotaIsClaimedNeverLaunched,OwnerProjectQuotaSeparatesTheTwoChecks,WorkspaceFillerIsRefusedBeforeTheClaim}`
  (`AGENTS_CLOUD_G4_XFS_ROOT` not set),
  `TestManagedCheckpointActualRAMContinuity`,
  `TestOfflineExt4RealFormattedImage` (`mke2fs` unavailable),
  `TestPoolPolicyKernel{GuestLimits,HostileGuest}`,
  `TestPublication{Admission,Allocation,Prepared}VMResetCheckpoint` and
  `TestRestoreRouteKernelOrdering`. The 23 subtests are
  `TestPublicationAdmissionBeginSIGKILLReopenResumeAndAbort/*` (8),
  `TestPublicationAdmissionLegacyReplayAndMalformedRetention/*` (4) and
  `TestRebootInventoryTransitionRefusalCorpus/plain/*` (11). The partial run
  above counted 8 SKIPs only because it stopped early.
- **Branch only (1).** `TestQualificationHistoryPruneCrashChild` is new in
  #557 (`509ee181`). Like every other `*CrashChild`, it skips with
  `subprocess-only child` unless its parent sets the child environment. Its
  parent is the `qualification-history-prune` sequence of the process-death
  matrix, which PASSes in shard B with 152 deaths, so the child ran there 152
  times. It has no base counterpart to differ from, and a
  `-count=5` re-check on branch gave 5/5 SKIP with the same reason. Not a stop
  (see the review below for how the condition's wording applies).
- **Base only: none.**

**Logs** are kept on the Mac, in durable storage under
`~/.local/share/agents-cloud-tools/rev-s3-cond6-logs-20261124/`, in
`wt-49a1a075/` and `wt-3cadf7d1/`:
`labci-c6-rest-*.log` (A), `labci-c6-iolk-*.log` (C first pass + D),
`labci-c6-io2a-*.log` and `labci-c6-io2b-*.log` (C shards) and
`labci-c6-rck-*.log` (the `-count=5` re-checks). Shard B's logs are #615's
`labci-mx-49a1a075.log` and `labci-sel-good-3cadf7d1.log`. The review copied
them into `shard-b-from-615/` in the same directory, together with #615's
`cmd-good.txt`, `matrix-driver.sh` and the two `labci: exit 0` status files.
Before that they existed only in #615's worker scratchpad. SHA-256 prefixes:
`labci-c6-rest-49a1a075.log` `960dc3b5e172`, `labci-c6-rest-3cadf7d1.log` `b02a2ebe42a4`, `labci-c6-iolk-49a1a075.log` `d60c7ab12c61`, `labci-c6-iolk-3cadf7d1.log` `51c7cb026b18`, `labci-c6-io2a-49a1a075.log` `316debf75443`, `labci-c6-io2a-3cadf7d1.log` `f9663c18ba9e`, `labci-c6-io2b-49a1a075.log` `f8236045b9c7`, `labci-c6-io2b-3cadf7d1.log` `83c99417d068`, `labci-c6-rck-49a1a075.log` `c4199d6cc406`, `labci-c6-rck-3cadf7d1.log` `669b987bbbc6`, `labci-mx-49a1a075.log` `2ef37d432db4`, `labci-sel-good-3cadf7d1.log` `271772b6541b`.

**Independent review (2026-11-25, PR #641).** Verdict: **condition 6 is
met**, and the M5-H2 hard gate is clear on this condition. The reviewer
checked the evidence again from the logs and the source and did not rerun
anything.

- **Log binding.** All 12 SHA-256 prefixes match the files. The shard-B
  worktrees in #615's scratchpad are at the full commits
  `49a1a075f98e…` and `3cadf7d13922…`, and the I/O-matrix summaries print at
  `durable_transfer_fault_linux_test.go:297` on base and `:303` on branch,
  which matches each tree's source. All runs went through the same
  `labci-run.sh` (byte-identical copies), with `--cpus 8 --memory 12g`, a
  4 GiB tmpfs `/tmp`, `golang:1.27.3` and kernel `7.0.0-43-generic`.
- **Coverage.** The `func Test…(t *testing.T)` names in the package's
  linux/amd64 test files (753 at base, 784 at branch, excluding the
  `!linux` and `race` files) are exactly shard A's top-level `=== RUN` names
  plus the three transfer matrices. Every `=== RUN` in shard A has a result
  line. Shard A ran without `-test.run`, so `TestMain`'s environment check
  was enforcing: it would have exited 2 before any test if a precondition
  had been missing.
- **Sharding the I/O matrix is equivalent to one run.** `hjSelected`
  (`durable_transfer_fault_linux_test.go:205` at branch) only filters
  `hjSequences` by name. Each sequence is its own `t.Run` that builds its own
  fixture, so selecting a subset changes nothing else. The union of the
  three logs has every name in `hjSequences` exactly once (23 at base, 24 at
  branch), with no duplicates or missing names. The injection totals are
  8,021 and 8,598. `AGENTS_HJ_STRIDE` was not set. The counts confirm stride 1:
  `qualification-history-prune`'s 577 injections and 152 deaths equal #557's
  full-matrix figures (`docs/qualification-history-retention.md:265`). The
  condition itself allows sharding.
- **Reusing #615's power-loss and process-death runs is acceptable.** The
  commits are exact (above). The flags are `-test.count=1 -test.v
  -test.timeout 120m` with the same `TMPDIR` recipe, machine-id reset and
  `GOTMPDIR` unset (`cmd-good.txt`, `matrix-driver.sh`). Both used
  `-test.run`, with no `AGENTS_HJ_*` variable set. The branch selection also
  ran six `TestAssembleTransitionEvidence*` / `TestTransition*Shutdown*`
  tests first in the same process. That can only add risk, and all of them
  passed. The timeout differs from shard A (120m instead of 300m), but both
  matrices finished well within it. Subtest sets are identical apart from
  `qualification-history-prune`, and both runs exited 0. No rerun is needed.
- **FAIL/SKIP diff, recomputed.** Top-level FAIL: 22 at base, 20 at branch.
  The only difference is the two base-only owner-lock guard tests.
  Subtest FAIL names are identical (44 each). A naive `--- FAIL` count gives
  68 and 66. The extra line is
  `TestCheckpointColdLaunchRecoveryRootArtifactsWithServiceGroup` echoed from
  its subprocess output, so the note's 67 and 65 are right. SKIP: identical
  apart from `TestQualificationHistoryPruneCrashChild` at branch only, with
  23 identical subtest SKIPs. `9a5e31ab` is in `49a1a075..3cadf7d1` and not
  in base. Its message names exactly the two `m5purge` sites seen failing.
- **How the wording applies.** The condition stops on a difference "that
  does not pass a `-count=5` recheck". The two base-only FAILs pass it on the
  branch (5/5), so they are not a stop. `TestQualificationHistoryPruneCrashChild`
  cannot "pass" a recheck because its designed result run standalone is SKIP.
  The condition names only #587's new tests as exempt, because those were the
  only new tests the partial run reached. #557 is in the same frozen delta,
  and its child has no base counterpart. The reviewer applies the
  new-test exception to it. The equivalent of a passing recheck is its
  parent sequence passing with 152 child deaths (shard B) and a 5/5 SKIP
  with the same reason. This is recorded here as an explicit reading of the
  condition and is not left implicit. No other branch-only name exists.
- **`TestPublicationAllocationMissingLinkCapabilityFailsClosed`: not a
  product safety gap. This is a stale test premise on kernels 6.10 and
  later.** The child drops `CAP_DAC_READ_SEARCH` and only then calls
  `allocatePublicationPair`. That function opens its own `O_TMPFILE` fds
  (`publication_import_allocation_linux.go:370`) and links them with
  `linkat(fd, "", …, AT_EMPTY_PATH)` (`:414`). Upstream relaxed
  `linkat(AT_EMPTY_PATH)` in April 2024 ("vfs: relax linkat() AT_EMPTY_PATH
  — aka flink() — requirements"). Now the capability is required only when
  the fd's open-time credentials differ from the caller's. Here they are the
  same, so on the lab host's 7.0 kernel the link is allowed and the
  allocation completes correctly. The failure is the test's expectation, not
  an unsafe state. Production links only fds it opened itself, and the error
  path after `linkat` is unchanged on both trees. The fixture was on
  overlayfs (`type=0x794c7630`). The test does not check *which* error it
  got, so on a 6.8 overlayfs host it may pass on `O_TMPFILE` `EOPNOTSUPP`
  rather than on the capability. lab02 runs `6.8.0-149-generic`
  (`docs/reports/lab02-reboot-149-2026-11-17.md`), which predates the
  relaxation (backports not checked). So it does not affect M5 on lab02.
  Follow-up (test-only, not a stop and not a security-register row): list
  it in `docs/testing/hostruntime-test-environment.md`, and make the test
  assert the `linkat` errno (`EPERM`/`ENOENT`) and treat a relaxed-`flink`
  kernel as an environment result.
- **Look-alikes.** 5/5 PASS on each tree, 145 = 29 × 5 subtest PASS lines,
  and no FAIL or SKIP.

### E8. New findings

| ID | Severity | Where | Evidence |
| --- | --- | --- | --- |
| R6 | test regression in a pinned lab test, not a release input | `scripts/lab/test_m5_lab02_install.py:809` vs `internal/localhelper/server.go` (#587) | E7 |
| N3 | note: observation rule (runbook, step 1b) | `qualification_retention_report.go` `record`, `localhelper/qualification_retention_log.go` | E3, E5: completed prunes are silent, `consecutive_incomplete` also counts `deferred`, a deferral logs provenance `deferred` then history `not_run`, and lines carry the `log` date prefix |
| N4 | note: new failure form (runbook stop rows) | `cmd/node-agent/main.go:567-589` | E3: a failed renewal now leaves the unit `active/running` and the node `Validating`, not `failed/failed` |

**R6.** The G3 install test asserts a source string,
`installer.ValidateRuntimeWorkspace(snapshot, qualificationProfile.Workspace)`,
in `internal/localhelper/server.go`. #587 moved that call into the
`helperPreflightObserver` closure, where it reads
`installer.ValidateRuntimeWorkspace(s, qualificationProfile.Workspace)`. The
behaviour the test protects is unchanged: the observer still validates the
runtime workspace against `qualificationProfile.Workspace`, read at call
time, before the digest. Only the spelling differs. The fix is test-only and
belongs in step 6b's PR, which edits this pinned test anyway (its pins
section). The assertion should name the new spelling, or better a
behavioural anchor such as `helperPreflightObserver(config, installer.Observe`
together with `ValidateRuntimeWorkspace(s, qualificationProfile.Workspace)`.
No release binary changes.

No product defect.

### Verdict for REV_S3

**APPROVE WITH CONDITIONS.**

`REV_S3 = 3cadf7d139225b77975d1ff7a94beeb27099c567`:
- contains `REV_S2`, the (b′) fix #587 and the renewal fix (#596, #606);
- changes no CP database or wire contract, no migration and no
  serviceinstall code;
- reproduces its five release binaries bit for bit twice.

No product safety defect was found. `guest-agent` is unchanged, so the
minimal candidate is reused. `control-plane`, `control-plane-recovery`,
`node-agent` and `vmctl` (and `vmctl-darwin`) change.

Conditions:

1. **W1″ binding (B.2/C.2).** Release A3's signed manifest rows must equal
   E4's hashes:
   - `bin/control-plane` `1df716ae…1e13`
   - `bin/control-plane-recovery` `0b319a91…fa15`
   - `bin/guest-agent` `656c6a33…f356`
   - `bin/node-agent` `6f5f440d…bfa8`
   - `bin/vmctl` `8a89e642…b0b8`

   C.2's extracted `bin/guest-agent` must also be `656c6a33…`. If a row
   differs, stop; if the guest agent differs, B.3 runs. B3 (`REV_T3`) may
   differ from A3 only in `bin/node-agent`.
2. **Step 6b.** Apply E6: value re-pins only, and no byte re-pin for
   unchanged files.
3. **Step 1b and the REV_S3 time-bound rule (N3), before W3″'s first A
   uses it.**
   - **The line.** The G5 `retention_incomplete` line must parse the helper
     line behind its `YYYY/MM/DD HH:MM:SS ` `log` prefix.
   - **The rule cannot read state from `last_outcome` alone.** A completed
     prune writes no line, so `last_outcome` stays at the last incomplete
     prune of the boot. For example, W5″'s expected deferral lines during
     I.2–I.5 would still be the last lines at W6's A.
   - **A deferral ends in `not_run`, not `deferred`** (E3, "New helper
     line"). Each deferred renewal logs a provenance `deferred` line and then
     a history `not_run` line. So the runbook's rule misfires twice: the last
     line is `not_run`, not `deferred`, and after two deferred renewals the
     history `not_run` line carries `consecutive_incomplete` 2. The rule as
     written would stop every expected I.2–I.5 deferral and never see the
     "expected `deferred`" case.
   - **The counter.** `consecutive_incomplete` counts `deferred` and
     `not_run` too, so `busy`/`failed` after a deferral reads ≥ 2 at once.
   - **The fix.** Each window's A records `lines=`. Read the new lines since
     the previous window's A per renewal, with the provenance line first. A
     history `not_run` line right after a provenance line of the same
     renewal echoes that line and is not a signal of its own (a history
     `not_run` line always has one). A stop requires:
     - any new `failed` or `busy` line (either prune) whose count, less the
       deferral and echo lines just before it, is 2 or more;
     - or new provenance `deferred` lines in two consecutive windows' A
       while no session was expected.

     A `captures_total` that grows across windows is a stop on its own.
   - **Optionally**, the observer can also print the newest line's
     timestamp, so that a stale value is visible.

   This is runbook and observer text only. The retention code matches the
   runbook (E5).
4. **New failure form (N4), runbook stop table, before W2″.** From W2″ on, a
   failed renewal smoke, a CP refusal of the challenge or result, or an
   unretainable receipt no longer stops the unit. The agent keeps
   heartbeating, prints one of the three new lines (E3) every 30 s, and the
   CP node goes `Validating` when its acceptance expires.
   - The [node unit failure](m5-lab02-installed-transition.md#node-unit-failure-during-a-window)
     section should gain a sibling row. Any of the three lines, or the
     deferred-heartbeat line, in a window's node journal is a stop before
     the next step that needs a `Ready` node, with the same read-only
     diagnosis and no hand action.
   - `qualification-recover` needs its own reviewed payload, and none exists
     today.
   - Revocation still works in this state (exit 77). M5-H7 and r4's
     acceptance of a revoked unit are unaffected.
5. **R6, in step 6b's PR.** `test_m5_lab02_install.py` must be green again at
   the re-pin: the assertion at `:809` follows #587's spelling, and the G3
   test row is re-pinned with it.
6. **Step 1's full hostruntime run, before step 5 (M5-H2).** The run in E7
   was stopped by the gate after about 40 minutes. It is identical by name
   up to the stop, apart from one known load flake. When the gate reopens,
   it must be rerun to completion: base `49a1a075` against branch
   `3cadf7d1`, sharded if needed (for example the three
   `TestHostruntimeTransfer*` matrices apart from the rest), with
   `TestTransitionCleanedHistoryRefusesLookAlikes` also run `-count=5` on
   both trees. Record the result as a dated note under E7, or in the step-4
   audit PR. A FAIL or SKIP that differs by name from base (other than
   #587's new tests), and that does not pass a `-count=5` recheck, is a stop
   for the freeze. The approval is conditional on this run.
   - **Hard gate.** M5-H2 (step 5) does not start until this run is
     recorded complete with that result. The partial run in E7 does not
     satisfy it, and neither does the `-count=5` result of #587's review.
   - **Pending investigation (independent review, 2026-11-23).** A separate
     investigation of `REV_S3` `internal/hostruntime` failures is open:
     `TestAssembleTransitionEvidence*` and transfer/transition subtests. It
     is not recorded here. Its outcome must be read before this condition
     is closed. A product cause found there is a stop for the freeze, not a
     flake.

None of these conditions changes a release binary, so `REV_S3` stays frozen.

## Addendum: REV_S4 delta review (2026-11-27)

This is step 3 (G12 delta) of the runbook's REV_S4 re-freeze revision
(PR #785, head `616aa766`, proposed), with the scope set by its section
"What the G12 REV_S4 delta reviews". It extends the review and the REV_S2 and
REV_S3 addenda above and replaces none of them. It covers only
`REV_S3..REV_S4`. The builds and test runs used the lab host through the
guarded runner (gate `open` since 18:22Z, 107 GB free at the start, kernel
`7.0.0-44-generic`), 20:57Z–21:04Z, one container at a time. There was no
lab02 or lab01 access, and no Mac or Colima build.

Its sections F1–F8 follow the plan's E1–E8 form. Where the plan names
"the delta's E4" (the REV_S4 value re-pins), it means F4 here.

| | |
| --- | --- |
| **`REV_S4`** | **`1931f0d5bb5c7caeed8efe70b5a6de0a7a27c350`** (merge of PR #786 into `release/m5-rev-s4-base`), reviewed at that commit |
| `REV_S3` | `3cadf7d139225b77975d1ff7a94beeb27099c567` |
| Freeze checks | `git rev-parse 1931f0d5^1` = `3cadf7d1…c567`; `^2` = `312521b5` (#786's head). `git diff --name-only 3cadf7d1 1931f0d5` = `internal/vmm/firecracker/client.go` (numstat +35 −6) and `internal/vmm/firecracker/client_test.go` (+184). Nothing else |
| Not in `REV_S4` | everything merged into `codex/network-retention-integration` after `3cadf7d1`, including #784's `failure_cause.go` logging, #635 and CKP-12 |
| **Verdict** | **APPROVE WITH CONDITIONS** (see [Verdict for REV_S4](#verdict-for-rev_s4)) |

No product safety defect was found in the delta. The fix gives
`PUT /snapshot/create`, and only that request, its own `http.Client`. That
client has a 60 s bound and runs on the same transport and connection slot.
The caller's context still bounds it. Every other request keeps the 2 s
per-call bound.

### F1. Carry-over and scope

- `3cadf7d1` is the first parent, so the REV_S review, the REV_S2 addendum
  and the REV_S3 addendum (with its E7 note) carry over unchanged.
- The diff adds no import and no file, and it changes no `go.mod`, `go.sum`,
  migration, `scripts/` file or embedded file. `git diff --quiet 3cadf7d1
  1931f0d5 -- internal/hostruntime internal/localhelper internal/nodeclient
  internal/installer internal/serviceinstall cmd go.mod go.sum migrations
  scripts` is true. Every "unchanged" below rests on this check and on the
  freeze check above.

### F2. Release-binary closure

The release binaries are the five `names` of `internal/releasebuild/build.go:32`
(`control-plane`, `control-plane-recovery`, `guest-agent`, `node-agent`,
`vmctl`; the file is unchanged). `cmd/lab-runtime` is not one of them. The
closures are `go list -mod=readonly -deps ./cmd/<name>` in the release
environment (`GOOS=linux GOARCH=amd64 CGO_ENABLED=0`, `golang:1.27.3`),
plus `vmctl` for `darwin/arm64`. They were taken at both commits and give
the same counts. That follows from the diff, which changes no import.

| Binary | In-repo packages | External | `internal/vmm/firecracker` in closure | Imported by | Firecracker symbols linked at `REV_S4` (`go tool nm`) |
| --- | ---: | ---: | --- | --- | --- |
| `control-plane` | 52 | 55 | yes | `internal/hostruntime` | 3: `init`, `..inittask`, `identifier` |
| `control-plane-recovery` | 45 | 112 | yes | `internal/hostruntime` | the same 3 |
| `guest-agent` | 20 | 1 | **no** | — | 0 |
| `node-agent` | 54 | 108 | yes | `internal/hostruntime` | 23, including `New`, `(*Client).CreateFullSnapshot`, `(*Client).doWith` and `(*Client).Pause` |
| `vmctl` (linux) | 59 | 116 | yes | `internal/hostruntime` | the same 3 as `control-plane` |
| `vmctl` (darwin/arm64, `vmctl-darwin`) | 57 | 106 | yes | (`hostruntime`'s untagged `persistent_boot.go`, `persistent_snapshot_restore.go`) | not built here |
| `cmd/lab-runtime` (not a release binary) | 2 | 0 | yes | `cmd/lab-runtime` | not built |

`internal/vmm/firecracker` compiles one file, `client.go`, and embeds
nothing. So the compiled change is `client.go` in four closures. Only
`node-agent` links any of the changed functions. The other three link only
the package's initialiser, which did not change. F4 shows what still changes
in their bytes.

**Who reaches the changed code** (re-read at `1931f0d5`; these files are
unchanged since `3cadf7d1`):
- Importers outside the package's own tests:
  - `internal/hostruntime`: `checkpoint_backend_linux.go:15`,
    `persistent_boot.go:3`, `persistent_linux.go:11`,
    `persistent_snapshot_restore.go:8` and `runner_linux.go:10`;
  - `cmd/lab-runtime/main.go:16`.
- `CreateFullSnapshot` has two callers:
  - `CaptureCheckpoint`, at `checkpoint_backend_linux.go:176`, after `Pause`
    at `:163` and `checkpointPaused` at `:166`;
  - `cmd/lab-runtime/main.go:94`, a lab tool with a caller-chosen timeout.
- `firecracker.New` is called with 2 s at `persistent_linux.go:299` and
  `runner_linux.go:252`, and with the flag value at `lab-runtime/main.go:65`.
- The one-shot runner (`runner_linux.go`, the qualification smoke) never
  snapshots. So the renewal cycle does not reach the changed call.
- The path to `:176` is:
  1. the helper's `checkpoint_suspend` handler, which runs under
     `context.WithDeadline(r.Context(), grant.ExpiresAt)`
     (`localhelper/runtime_checkpoint.go:210-212`);
  2. `PersistentFleet.Suspend`;
  3. `PersistentManager.suspend`, which holds `m.mu` for the whole call
     (`persistent_checkpoint_manager.go:37-38`);
  4. `CaptureCheckpoint(work, …)` (`:186`).
- No test outside the package serves `/snapshot/create`:
  `git grep -l snapshot/create 1931f0d5 -- '*.go'` lists only the package's
  two files.

### F3. The diff, line by line

**`internal/vmm/firecracker/client.go`** (line numbers at `1931f0d5`):

| Lines | Change | Assessment |
| --- | --- | --- |
| 39-47 | `Client` gains `snapshot *http.Client`, with a comment. `http` is realigned by gofmt (whitespace only) | Correct. The comment states the reason (the reply comes after the memory and state files are written) |
| 49-55 | `const SnapshotCreateTimeout = 60 * time.Second`, with a comment | Its claims hold: the helper runs the suspend under the checkpoint grant, and `executiongrant.CheckpointMaxLifetime` is 30 s (`executiongrant/checkpoint.go:65`). The W3″ 2 s cut is the documented cause. It is an exported constant: this alone adds a DWARF entry to every binary that links the package (F4) |
| 57-60 | `New`'s doc comment: the per-call timeout bounds every request except the snapshot create | Accurate |
| 62-67 | The path and positive-timeout validation is unchanged and still runs first | — |
| 68-71 | `snapshotTimeout = max(SnapshotCreateTimeout, timeout)` | Correct. A caller with a longer per-call bound is never shortened. With `>` and `>=` the result is the same (the equivalent mutant of #786) |
| 72 | The dialer keeps `Timeout: timeout` (2 s) for both clients | Inert. The dial is to a local Unix socket, and after `Pause` the create normally reuses the idle connection (`MaxIdleConns: 1`, `IdleConnTimeout` 30 s) |
| 73-77 | The transport is unchanged, except that `ResponseHeaderTimeout` goes from `timeout` to `snapshotTimeout`. `MaxConnsPerHost: 1`, the idle limits, the 16 KiB header limit and the 30 s idle timeout are kept | **Inert for every other request** (re-check 3). `http.Client.Timeout` starts at `Do` and covers dial, write, headers and body. The header timer starts only after the write. The per-call client's 2 s therefore fires first: 2 s is less than 60 s, and it started earlier. Before the change both bounds were 2 s, so the header timer, which starts later, could never win. So no error text changes either. `TestOtherRequestsKeepPerCallTimeout` withholds headers on the ten other requests and sees each one time out at the per-call bound |
| 78 | `noRedirect` shared by both clients | Same policy as before (`http.ErrUseLastResponse`, so a 3xx becomes an `APIError`) |
| 79-83 | Two `http.Client`s on the **same** transport: `http` (`Timeout: timeout`) and `snapshot` (`Timeout: snapshotTimeout`) | Correct. There is still one connection slot, one dialer, no new goroutine and no new connection. `Close` (`:85`, unchanged) closes the shared transport's idle connections for both |
| 87-90 | `do` becomes a one-line wrapper over `doWith(ctx, c.http, …)` | All ten other methods still go through `do`, so through `c.http` |
| 90-132 | `doWith`: the only edit is `client.Do(req)` at `:107` in place of `c.http.Do(req)` | The request is still `NewRequestWithContext(ctx, …)` (`:102`). The 64 KiB request and response limits, `APIError`, decoding and the body read are byte-identical. The body read stays under the client's `Timeout` |
| 255 | `CreateFullSnapshot` calls `doWith(ctx, c.snapshot, …)` | The only use of `c.snapshot` (`git grep`). The path validation (`:247`) and the request body are unchanged |

**The re-checks of the plan:**
1. **Own client, own bound.** Only `CreateFullSnapshot` uses `c.snapshot`,
   with 60 s, or the per-call bound if that is larger. Every other request
   keeps 2 s (lines 79-90, 255).
2. **The caller's context still bounds it.** The context reaches
   `http.NewRequestWithContext`. The helper's deadline is the grant's
   `ExpiresAt`, at most 30 s after issue. The node allows 95 s for the helper
   call (`localhelper/runtime_checkpoint.go:289`), and the helper server's
   `WriteTimeout` is 130 s (`localhelper/server.go:377`). So in production
   the binding bound is the grant's remaining time, about 28 s once the
   checks before `Pause` have run. The 60 s bound is a backstop. A create
   that outruns the grant is cut after `Pause`, exactly as before but later.
   The runbook's E.4 rule covers it (condition 3).
3. **Shared transport.** The raised `ResponseHeaderTimeout` is inert for
   every other request (row 73-77).
4. **Single connection.** All uses of a session's client are
   `persistentSession` methods called under the manager's `m.mu`:
   - `persistent_linux.go:307-359` and `:445`;
   - `checkpoint_backend_linux.go:95`, `:133`, `:163` and `:176`;
   - the callers `persistent.go:223-259` and `fleet_checkpoint.go:68-76`.

   `suspend` holds `m.mu` from start to end. The sequence `Inspect`, `Pause`,
   `checkpointPaused`, `CreateFullSnapshot` is serial in one goroutine. So no
   other request of that session waits on the slot during the create. After a
   cancelled create the transport closes the connection and frees the slot
   (`TestSnapshotCreateCancelFreesConnection`).
5. **Nothing else moves.**
   - The create is not retried by the code. `TestSnapshotCreateOutlivesPerCallTimeout`
     counts exactly two requests for two calls. The transport's own replay,
     only of a request that wrote nothing on a reused connection, is
     unchanged and cannot reach Firecracker twice.
   - `Pause`, `checkpointPaused`, `LoadSnapshot`, the helper's error mapping
     (`unavailable()`) and every log line are unchanged. So A4's helper says
     nothing about a failed suspend, exactly like A3's.
   - The `Fstatat` ENOENT check before the create (`:170-175`) still makes
     any second create in the same capture directory refuse.

**`client_test.go`** (+184, tests only, adds `io`). There are five new tests:
- `TestSnapshotCreateOutlivesPerCallTimeout`: a 480 ms create passes under an
  80 ms per-call bound. `Pause` still times out. A caller deadline aborts the
  create, which is never retried.
- `TestSnapshotCreateTimeoutIsAtLeastPerCallTimeout`: pins 60 s and the max
  rule.
- `TestSnapshotCreateCancelAbortsExchange`: a cancel ends the exchange on
  both sides.
- `TestSnapshotCreateCancelFreesConnection`: the slot is free after a
  cancel.
- `TestOtherRequestsKeepPerCallTimeout`: all ten other requests keep the
  per-call bound while headers are withheld.

The handlers drain the request body, so the server sees the hang-up (Codex's
P2 on #786, fixed in `42fc7b04`). The seven existing tests are unchanged.

### F4. Release binaries (reproduced three times) and what changed

Recipe: the release recipe (`internal/releasebuild/build.go:139,231`),
unchanged since E4:
- **Image:** `golang:1.27.3`,
  `sha256:e519d3b0a5b285e5aa53ab9eef02bc6bbb9cb04608389b743a136a9ce75f0d1e`,
  `go1.27.3 linux/amd64`.
- **Build:** `env -i PATH=… GOENV=off GOWORK=off GOTOOLCHAIN=local GOOS=linux
  GOARCH=amd64 CGO_ENABLED=0 SOURCE_DATE_EPOCH=0`, then `go build
  -mod=readonly -trimpath -buildvcs=false -ldflags=-buildid=`.
- **Source.** The guarded runner `labci-run.sh` tars the tracked files of a
  clean detached worktree at the full commit. A tree digest (SHA-256 over the
  sorted per-file SHA-256 list) matches inside and outside the container:
  `e8ceb8f7…f3b7` for `3cadf7d1` and `a878c9a9…4d5e` for `1931f0d5`.
- **Cold.** Each build ran in its own fresh container (`g12-s3-b1..b3`,
  `g12-s4-b1..b3`). `GOCACHE`, `GOMODCACHE`, `GOPATH`, `HOME` and `TMPDIR`
  were in an empty directory on the container's tmpfs, checked at 0 entries,
  and every module was downloaded (24 downloads in each build). The runner mounts the
  shared cache volumes, but `env -i` points the build away from them, so no
  build read them. This differs from E4's `git archive` and no-volume form.
  `3cadf7d1` reproduces E4's five hashes and sizes exactly, so the recipe is
  the same.
- **Cleanup.** Every container and network was removed:
  `docker ps -a --filter name=g12-` is empty.

| Binary | `REV_S4` build 1 | `REV_S4` builds 2 and 3 | Size | `REV_S3` (rebuilt three times, `3cadf7d1`; all identical) | `REV_S3` size | Changed |
| --- | --- | --- | ---: | --- | ---: | --- |
| `control-plane` | `12c01bac218033515f555b5d279c54b62c41b8672bba163bbc67f68b67219256` | identical | 29167634 | `1df716aee489c20d9587e59c85d9e6f96cf174178c1974fbf8e6c6159c2d1e13` | 29167570 | **yes, DWARF only** |
| `control-plane-recovery` | `96a9627dd09084f7fda721133ec197044f250a900116b2868bdca205ea868feb` | identical | 19981760 | `0b319a91233873d9018e332c306f02f726bb10a2b2b9453c465990d1586afa15` | 19981584 | **yes, DWARF only** |
| `guest-agent` | `656c6a33e6c4f8d32b8c7ae075bf440659d4850066487c5fc7839f459fe7f356` | identical | 7685780 | `656c6a33e6c4f8d32b8c7ae075bf440659d4850066487c5fc7839f459fe7f356` | 7685780 | **no** |
| `node-agent` | `e126d95ea07d78147ed6d1f347b725a03aa1a0a4be8fea1dc24082a5c86b0c11` | identical | 29199666 | `6f5f440d0e42118dfc2aec1133aae92c6b4b8614ce205680cb56ffb7517abfa8` | 29197403 | **yes, code** (expected `HELPER_A4`; `REV_S3` is `HELPER_A3`) |
| `vmctl` | `c511f9dc33d1da006ee65bef181e883821d18bb82c97608c749a5df9c7a17551` | identical | 22229976 | `8a89e642212a34a53c2d17338e1f5e0c8a297a5eff9de67858ecac923d67b0b8` | 22229960 | **yes, DWARF only** |

The two warm diagnostic builds (`g12-s3-dw`, `g12-s4-dw`, with the same
flags) gave the same `control-plane`, `control-plane-recovery` and `vmctl`
hashes again.

**`control-plane`, `control-plane-recovery` and `vmctl`: the code and data
are byte-identical.** The binary hashes change only because of debug
information:
- Every loaded section with content has the same SHA-256 at both commits:
  `.text`, `.rodata`, `.gopclntab`, `.go.type`, `.go.func`,
  `.go.buildinfo`, `.go.fipsinfo`, `.go.module`, `.noptrdata` and `.data`.
  The ELF header is identical too.
- The symbol tables are identical by name, type and size (`go tool nm -size
  -type`).
- Of the non-loaded sections, after `objcopy --decompress-debug-sections`,
  only `.debug_info` differs. `.debug_line`, `.debug_frame`,
  `.debug_abbrev`, `.debug_loclists`, `.debug_rnglists`, `.debug_addr`,
  `.symtab`, `.strtab` and `.shstrtab` are identical.
- The `.debug_info` difference is one entry: the firecracker compile unit
  gains `DW_AT_name: …/internal/vmm/firecracker.SnapshotCreateTimeout`
  (4 lines more in `readelf --debug-dump=info`). The Go linker emits DWARF
  for the package-level constants of every linked package. These binaries
  link the package only for its initialiser (F2), so the new exported
  constant is their whole change.

So the plan's expectation, "the other four are expected to change", holds
for the hashes. An expectation that `control-plane` and `vmctl` stay
byte-identical does not. Their behaviour is unchanged, but their pins are
new values (N5).

**`node-agent`: the intended code change.**
- `.text` grows by 352 bytes.
- `(*Client).do` (2,522 bytes) becomes `(*Client).doWith` (2,522 bytes),
  with `do` inlined into the request methods (each 2–27 bytes larger).
  `New` grows from 657 to 805 bytes (the second client). `(*Client).Pause`
  is now emitted out of line.
- `CaptureCheckpoint` shrinks from 10,599 to 10,503 bytes (different
  inlining of the create).
- `.go.type` grows by 56 bytes: the `Client` struct has a third field.
- Nothing outside these symbols and the tables that index them changes.

`vmctl-darwin` was not built here: its closure has the package (F2), so W1‴
B.2 builds a new one (new `RA`/`V`), as the plan says.

### F5. Guest-agent reuse

**Yes.**
- **Early check (the plan's command).** The 20 release-environment package
  directories of `./cmd/guest-agent` at `1931f0d5` are the same 20 as at
  `3cadf7d1`. With `go.mod` and `go.sum` they give an empty `git diff
  --name-only 3cadf7d1 1931f0d5 -- <dirs> go.mod go.sum` (test files
  included). `internal/vmm/firecracker` is not in the closure.
- **Bytes.** `guest-agent` is `656c6a33…f356`, 7685780 bytes, in all six
  builds. That equals A3 and A2.

So `candidate-aXSTmFd4` is reused and B.3 is skipped, subject to the W1‴
binding check (condition 1).

### F6. REV_S3 conditions against REV_S4

| Condition | Against `1931f0d5` | Evidence |
| --- | --- | --- |
| REV_S3 1. W1″ release binding | **Replaced** by the W1‴ binding (condition 1 below), with F4's values. `bin/guest-agent` stays `656c6a33…` | F4, F5 |
| REV_S3 2. Step 6b: value re-pins only | **Carries over.** No `scripts/` file, `internal/serviceinstall` file or embedded file changed, so no G3 or G5 payload, unit (`6178afe7…`) or sysusers (`648519ac…`) row changes bytes. The REV_S4 G3 re-pins are values: `RELEASE_VERSION`, `RELEASE_PINS` `bin/control-plane`, `bin/vmctl`/`RELEASE_COMPANION_SHA` and `bin/node-agent` (`HELPER_A4`), `HELPER_B4`, plus the W1‴ archive, manifest, key and directory values. `bin/control-plane-recovery` is not a G3 pin (`RELEASE_PINS` has no such key). It is bound only by the W1‴ manifest binding (condition 1), as `bin/guest-agent` is. `observe-suspend.sh` is a new file (#787, #789), not a re-pin | F1 |
| REV_S3 3. N3, the retention observation rule | **Carries over unchanged.** `hostruntime/qualification_retention_report.go`, `localhelper/qualification_retention_log.go` and `hostruntime/qualification_provenance_retention.go` have no diff. The G5 observers are not in the delta | `git diff` empty |
| REV_S3 4. N4, deferred renewal lines as a stop before a step that needs `Ready` | **Carries over unchanged.** `cmd/node-agent/main.go` and `internal/nodeclient` (incl. `qualification.go`) have no diff. The sibling stop row stays | `git diff` empty |
| REV_S3 5. R6 in step 6b | **Done.** #623 merged at `e18e4755`. The install test is not in the delta | — |
| REV_S3 6. Full `internal/hostruntime` run before M5-H2 | **Met for `REV_S3`** (E7 note; #641 merged `c846eb8c`). It carries over because `internal/hostruntime` is byte-identical. For `REV_S4`, F7's firecracker runs are the hard gate, and they are recorded complete here. As the plan says, no new full `hostruntime`, `localhelper` or `nodeclient` run is needed: no test of theirs serves `/snapshot/create` (F2). #786's own `Persistent\|Checkpoint` runs (`s4b-hr`/`s4b-hrbase`, `rv786-hr`/`rv786-hrbase`) found the identical 13 `TestCheckpointCold*` reflink failures on both trees | F2, F7 |
| REV_S2 3. Node journal rule (#541) | **Carries over unchanged.** `persistent_suspended_lookup.go`, `nodeclient` and `localhelper` have no diff | `git diff` empty |
| REV_S2 4. Capture-store check | **Carries over unchanged.** `localhelper/runtime.go` and the provenance and capture files have no diff | `git diff` empty |
| The (b′) contract | **Carries over unchanged.** `checkpoint_transition.go`, `reboot_v3.go` and `installer/policy_digest.go` have no diff | `git diff` empty |
| The handoff rewrite is the self pin (`HT` `407fc408…`) | **Carries over unchanged.** `scripts/lab/checkpoint_transition_handoff.py` has no diff | `git diff` empty |
| The renewal fix (`QualificationDeferred`) | **Carries over unchanged.** `nodeclient` and `cmd/node-agent` have no diff | `git diff` empty |
| The 9-day CP qualification-row bound | **Carries over unchanged.** The renewal does not reach the changed call (F2), and `internal/enrollment` and `internal/nodeclient/recovery.go` have no diff. The plan's re-derivation stands | F1, F2 |

### F7. Tests

| Run | Tree | Result |
| --- | --- | --- |
| Release builds ×3, cold (F4) | both | identical within each tree; `3cadf7d1` = E4 |
| `go test -count=1 -v ./internal/vmm/firecracker/` (`g12-s3-t`) | `3cadf7d1` | `ok` 0.087 s: 7 top-level PASS, 0 FAIL, 0 SKIP |
| the same (`g12-s4-t`) | `1931f0d5` | `ok` 1.695 s: the same 7 plus the 5 new, 12 PASS, 0 FAIL, 0 SKIP. **FAIL and SKIP lists identical by name (both empty)** |
| `-count=5 -v -run '^(the five new tests)$'` | `1931f0d5` | `ok` 8.0 s, 25/25 PASS |
| `CGO_ENABLED=1 go test -race -count=3 ./internal/vmm/firecracker/` | `1931f0d5` | `ok` 6.1 s |
| `gofmt -l internal/vmm` | `1931f0d5` | empty |
| `GOOS=linux GOARCH=amd64 CGO_ENABLED=0 go vet ./...` | `1931f0d5` | clean, exit 0. It compiles every package and its tests against the changed client |

All runs used `golang:1.27.3` through `labci-run.sh` (`--cpus 8 --memory
12g`, 4 GiB tmpfs `/tmp`, owner-only `TMPDIR=/tmp/w`). Logs, scripts and the
runner are kept on the Mac under
`~/.local/share/agents-cloud-tools/rev-s4-g12-logs-20261127/`, in
`wt-3cadf7d1/` and `wt-1931f0d5/`. SHA-256 prefixes:
- `wt-3cadf7d1/`: `labci-g12-s3-b1.log` `45e5bf744985`,
  `labci-g12-s3-b2.log` `c283f888e2d7`, `labci-g12-s3-b3.log`
  `756e09db33f6`, `labci-g12-s3-dw.log` `541f45b07867`,
  `labci-g12-s3-dw2.log` `d2f6a3d55c60`, `labci-g12-s3-t.log`
  `44e231fd2e7a`;
- `wt-1931f0d5/`: `labci-g12-s4-b1.log` `2eb6f2e34947`,
  `labci-g12-s4-b2.log` `bebe7fce9ad5`, `labci-g12-s4-b3.log`
  `f16f8719a473`, `labci-g12-s4-dw.log` `c0e89312e5ea`,
  `labci-g12-s4-dw2.log` `30e06a450435`, `labci-g12-s4-t.log`
  `118df4b3a9a2`;
- scripts: `build.sh` `8c90088af196`, `test.sh` `b4c85b91ca90`,
  `dwarf.sh` `5d44312756f7`, `dw2.sh` `c2dd7fdfef9d`, `labci-run.sh`
  `b7cc56b2427b`.

### F8. New findings

| ID | Severity | Where | Evidence |
| --- | --- | --- | --- |
| N5 | note: new binding values, not a defect | `bin/control-plane`, `bin/control-plane-recovery`, `bin/vmctl` (= `RELEASE_COMPANION_SHA`) | F4: new hashes from one DWARF constant entry. Loaded sections and symbols are identical. The W1‴ binding (all three) and the G3 re-pins (`bin/control-plane`, `bin/vmctl`) take F4's values, never A3's |
| N6 | note: test gap, follow-up on the base, not in `REV_S4` | `client_test.go` | No test asserts that `c.snapshot` shares `c.http`'s transport, or that the snapshot client keeps the no-redirect policy. These are #786's surviving mutants P and Q. The code does both (`client.go:78-81`, read directly). A test-only follow-up can assert `c.snapshot.Transport == c.http.Transport` and run the redirect case against `CreateFullSnapshot` |
| N7 | note: residual, covered by the runbook | `checkpoint_backend_linux.go:162-178` | The fix moves the ceiling from 2 s to the grant's remaining time (about 28 s). A slower create still leaves the checkpoint `suspending` with a paused VMM, and A4's helper logs no reason. That is the E.4 rule's case (condition 3) and open follow-up D5 |

No product defect.

### Verdict for REV_S4

**APPROVE WITH CONDITIONS.**

`REV_S4 = 1931f0d5bb5c7caeed8efe70b5a6de0a7a27c350`:
- is `REV_S3` plus only the snapshot-create bound in
  `internal/vmm/firecracker/client.go` and its tests;
- changes no CP database or wire contract, no migration, no serviceinstall,
  helper, node or `scripts/` file;
- reproduces its five release binaries bit for bit, three times, cold.

No product safety defect was found. `guest-agent` is unchanged, so the
minimal candidate is reused. `node-agent` changes in code.
`control-plane`, `control-plane-recovery` and `vmctl` change in DWARF only.
`vmctl-darwin` is rebuilt in B.2.

Conditions:

1. **W1‴ binding (B.2/C.2).** Release A4's signed manifest rows must equal
   F4:
   - `bin/control-plane` `12c01bac…9256`
   - `bin/control-plane-recovery` `96a9627d…8feb`
   - `bin/guest-agent` `656c6a33…f356`
   - `bin/node-agent` `e126d95e…0c11`
   - `bin/vmctl` `c511f9dc…7551`

   C.2's extracted `bin/guest-agent` must also be `656c6a33…`. If a row
   differs, stop; if the guest agent differs, B.3 runs only by the
   coordinator's decision. B4 (`REV_T4`) may differ from A4 only in
   `bin/node-agent`.
2. **Step 4b.** The REV_S4 audit's A4.2 `HELPER_A4` must equal
   `e126d95e…0c11`. `REV_T4` must have `1931f0d5` as its parent and pass the
   plan's marker-diff check. K.1's suspend runs on helper B, so B4 must
   carry the fix too.
3. **The E.4 rule before W3‴ E.4.** The runbook's "E.4 under REV_S4" rule
   (S0–S4) and its stop-table row must be approved before W3‴ E.4 and apply
   at W5‴ K.1 (N7). The fix removes the 2 s cut, not the post-`Pause`
   failure mode.
4. **The REV_S3 conditions** stand as F6 records them. Condition 1 is
   replaced by condition 1 here, conditions 5 and 6 are met, and the rest
   carry over unchanged.

The hard gate before step 5 (M5-H2) is F7's firecracker runs, now recorded
complete. None of these conditions changes a release binary, so `REV_S4`
stays frozen.

**For the M5-H2 approver (A4.4 input).**
- The source difference between A3 and A4 is one bounded change: snapshot
  create gets 60 s, still capped by the 30 s checkpoint grant. Every other
  Firecracker request keeps 2 s.
- Only `node-agent`'s code changes. The other four binaries are
  behaviourally identical to A3. `guest-agent` is byte-identical.
  `control-plane`, `control-plane-recovery` and `vmctl` differ in debug
  information only, so their hashes are new.
- The hashes to approve are F4's (`HELPER_A4` `e126d95e…0c11`) and the
  REV_S4 audit's `HELPER_B4`. They must match the audit's own cold
  reproduction.
- What the fix does not do: it gives no recovery after a failed post-`Pause`
  suspend. A4's helper still logs no reason for a failed suspend; only the
  node's `helper_call … call=checkpoint_suspend` outcome lines show one.
  These stay with the E.4 rule and D5.
- **The plan's "E.4 under REV_S4" rule (S0–S4 and its stop row) must be
  approved before W3‴ E.4** (condition 3). It is approved with #785's merge.
  The fix makes the 2 s cut-off go away, but a create that outruns the
  grant still leaves the guest paused with a retained intent. Approving A4
  is not a substitute for approving that rule.
