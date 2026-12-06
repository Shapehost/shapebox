# Multi-generation reboot contract: steps 1 and 2 re-check (2026-11-30)

Item C8 of the [M5 exit-gate audit](m5-exit-gate-audit-2026-11-30.md) (#831): "Multi-generation
reboot contract steps 1–2 (before the security-review gate)". Design:
[multi-generation-reboot-contract.md](../design/multi-generation-reboot-contract.md), §7 steps 1
and 2. Base: `codex/network-retention-integration` at `65500b6f`.

**Result.** Steps 1 and 2 were already in source:
- step 1, the real two-generation fixture: #459 ([report](multi-generation-reboot-steps-1-2-2026-11-19.md));
- step 2, the guards and race test: #459;
- step 2, the version 3 types, set validity and refusal gates: #464
  ([report](multi-generation-reboot-v3-gates-2026-11-19.md)).

Both merged on 19 November, but the design's step 2 note still said "pending review". This
change re-checks that every entry point still refuses version 3 on the current base. It adds
the one gate the base lacked: the teardown planner, an inventory entry point added after
#464, now keeps the typed refusal.

Nothing accepts version 3. Steps 3 to 7 still need the human security review (§9, Q1–Q11).

- **No migration.** Design §5.1 puts the only migration in step 7. The next free number after
  the base (0085) was 0086, which #821 held. #821 has since merged, and this change takes none.
- **No wire or on-disk change.** The planner's typed reason is a string in the plan's
  `unattributed` list, which already carries the reader's typed reasons. A plan that would show
  `reboot_registration_v3_unsupported` showed `inventory_refused` before, and both make the plan
  not applicable.
- **No lock change.** The planner change is in the error mapping after the read-only reader
  returns.

## 1. Entry points and their gates (at `65500b6f`)

Every function that takes a reboot registration, graph, inventory request, retirement command
or collection command from outside its package:

| Side | Entry point | Gate | Test |
|---|---|---|---|
| node | registration, graph `Valid`/`valid`, commands `ValidFor`, `DecodeRecoveryGraph` | `internal/hostruntime/reboot_retirement.go:238`, `:419`, `:676`; `reboot_collection.go` | `TestRebootV3RefusedEverywhere` |
| node | inventory reader (`InspectRecoveryInventory`, and the pinned form the executors use) | `internal/hostruntime/reboot_inventory_linux.go:211` (`v3Refusal`) | `TestRebootV3RefusedEverywhere` (inventory request gate), `TestRebootV3RefusedByHostExecutors` |
| node | retirement executor, preparation, collection | `reboot_retirement_executor_linux.go:80`, `reboot_preparation.go:79`, `reboot_collection_linux.go:38` | `TestRebootV3RefusedByHostExecutors` |
| node | helper HTTP routes (retirement, prepared, collection) | `internal/localhelper/runtime_reboot_*.go` | `TestRebootV3RefusedAtHelperBoundary` |
| node | node agent before the helper | `internal/nodeclient/reboot_*.go` | `TestRebootV3AuthorityRefusedBeforeHelper` |
| node | `reboot-inventory-inspect` | the reader's gate, typed in the report | `TestInspectorReportsTypedV3Refusal` |
| node | **teardown planner** (CKP-02 T2, `vmctl node teardown-plan --inventory-request`) | the reader's gate. **Before this change the planner reported it as `inventory_refused`** | **`TestPlanRefusesVersion3InventoryRequestTyped` (new)** |
| CP | `RegisterRebootRoot` (input) and every call that loads a stored registration: `ConfirmRebootRoot`, `AdmitRebootRetirement`, `Authorize*`, `CompleteRebootRetirement`, `AdmitRebootCollection`, `AdmitRebootCollectionRepair`, `AuthorizeRebootCollection`, `CompleteRebootCollection`, both receipts | `internal/machines/reboot_retirement.go:69`, `:128` (`loadRebootRegistration`) | `TestRebootV3RefusedAtEveryCPCallSite` (PostgreSQL), `TestRebootCPV3GateClasses` |

The other `hostruntime` reboot types used outside the package carry no version 3 input:
- `allowsRoot` and `generationGraphMatches` run only after the gates above;
- `RetainedRecoveryBinding` has no registration.

#821 (CKP-06 D1, merged into this branch after the re-check) adds a version 2 collection variant only. Its `ValidFor` keeps the rule
that version 3 never carries it.

## 2. The change

`internal/nodeteardown/workspace_linux.go`: when the reader returns a `RebootVersionRefusal`,
the planner records the workspace as unattributed with that refusal's reason, as
`cmd/reboot-inventory-inspect` already does. All other errors keep their mapping.

The new test, `TestPlanRefusesVersion3InventoryRequestTyped`
(`internal/nodeteardown/reboot_v3_linux_test.go`):
- runs the **real** `hostruntime.InspectRecoveryInventory`, so the refusal is the reader's own
  gate;
- takes the generation set and root from the hostruntime version 3 golden
  (`testdata/reboot-v3-contract.json`), as the CP test does;
- **version skew:** puts every request through vmctl's exact request-file decoding (strict
  fields, one value). That stands for a request file written by another tool version.

| Request | Planner reason |
|---|---|
| version 3 with its set | `reboot_registration_v3_unsupported` |
| version 3 without a set | `reboot_registration_v3_unsupported` (the gate is on the version, not the set) |
| version 2 | `inventory_refused` (control) |
| version 2 carrying `OldGenerations` | `inventory_refused`, never the v3 reason |
| version 1 carrying `OldGenerations` | `inventory_refused`, never the v3 reason |

In every case the plan is not applicable, and the workspace is not attributed. The version 1
and 2 rows are "never the version 3 reason" controls: on this fixture the reader refuses them
for other reasons (the workspace is not the golden root), so they do not show that a version 1
or 2 request reaches the inventory walk. Version 1 and 2 acceptance is covered by the reader's
own tests and the planner's existing inventory tests.

## 3. Mutation testing

Each mutant was applied alone. It had to pass `go vet`, and it counts as killed when the new
test fails. **8 of 8 killed.** No mutant failed to compile.

| # | Mutant | Killed by (subtest) |
|---|---|---|
| M1 | planner drops the version branch | version 3 request (`inventory_refused`) |
| M2 | planner records `inventory_refused` for a version refusal | version 3 request |
| M3 | planner records the artifact name, not the reason | version 3 without a set (`inventory_request`) |
| M4 | planner records it on another object | version 3 request (object `…/fleet`) |
| M5 | reader gate removed | version 3 request (`inventory_refused`) |
| M6 | reader gate fires only with a set | version 3 without a set |
| M7 | reader gate fires on any v3 field | version 2 with a v3 field |
| M8 | reader gate fires on version 2 | version 2 request |

## 4. Runs (lab host, guarded runner, gate open, one container at a time)

`golang:1.27.3`, 4 CPU / 8 GB, `TMPDIR=/tmp/w` (docs/testing/hostruntime-test-environment.md). Code at `f2d517d7`. The later commits change only docs. Each run started while the gate read "open". Two queued attempts were refused when the gate closed for W4‴ and W5‴, before any container started.

| Run | Scope | Result |
|---|---|---|
| `c8-unit` | `gofmt -l`, `go vet` (nodeteardown, vmctl, hostruntime; machines with `-tags integration`); `./internal/nodeteardown`, `./cmd/vmctl`, `./cmd/reboot-inventory-inspect`, `./internal/nodeclient`, `./internal/localhelper` in full; the step 2 guards and gate tests in `internal/machines`; `TestMultiGenerationLineageGolden` | all pass. gofmt flagged the new test file, fixed in `f2d517d7` |
| `c8-mut` | the 8 mutants of §3 | 8/8 killed |
| `c8-reboot` | hostruntime chunk group `reboot` (`^Test(Reboot\|Transition)`), the group that holds `TestRebootV3*`, `TestRebootInventoryRefusesCollectedMultiGenerationLineage` and `TestRebootInventoryFamilyAuditCoversWriters`; `gofmt -l internal cmd` first | **281 passed, 0 failed, 6 skipped** (1362 s). The 6 skips are the `*CrashChild` helpers, which only run as children of their crash matrices. gofmt is clean. Every test named here passed, as did `TestRebootLegacyRoleBytesRemainUnchanged` |
| `c8-pg` | `go test -tags integration -p 1 ./internal/machines` on PostgreSQL 16.16 (tmpfs), the full package | **454 passed, 0 failed, 2 skipped** (800 s). The run kept only a summary, so the names of the 2 skipped tests were not recorded. #459 also reported 2 skips on this suite. Passed: `TestRebootV3RefusedAtEveryCPCallSite`, `TestMultiGenerationLineageFixtureIsRealCollectedTransition`, `TestRebootRegistrationRefusesMultiGenerationLineage`, `TestIncarnationQualificationCheckRefusesSeededRow`, `TestRebootFenceSerializesWithCheckpointGrantPrologue`, and both step 2 guards |

**After merging the base** (`395f18de`, which brings in #821 and migration 0086), all three runs were repeated:

| Run | Result |
|---|---|
| `c8m-unit`: gofmt (clean), vet, the same packages, then the 8 mutants | all pass; 8/8 killed |
| `c8m-reboot`: the hostruntime `reboot` group | 288 passed, 0 failed, 6 skipped (`*CrashChild`) |
| `c8m-pg`: the full `internal/machines` suite on PostgreSQL 16.16 | 458 passed, 0 failed, 2 skipped |

**Independent review** (head after merging the base at `2bb27e42`, docs-only commit on top), same runner:

| Run | Result |
|---|---|
| `rv837-unit`: gofmt (clean), vet, the five packages, the new test's five subtests, the lineage golden and step 2 unit guards, then the 8 mutants re-implemented by the reviewer | all pass; 8/8 killed, none failed to compile |
| `rv837-reboot2`: the hostruntime `reboot` group with `TMPDIR=/root/tmp` (mode 0700) and an `/etc/machine-id` | 288 passed, 0 failed, 6 skipped (`*CrashChild`) |
| `rv837-pg`: the full `internal/machines` suite on PostgreSQL 16.16 | 458 passed, 0 failed, 2 skipped (`TestControlPlaneDisasterRecovery`, `TestControlPlaneDisasterRecoveryDrillSeed`) |

A first `reboot` run with `TMPDIR=/tmp/w` failed 59 `Transition*` tests: the base's hostruntime
preconditions now refuse a TMPDIR under the world-writable `/tmp` ("checkpoint store requires
exact protected artifacts") and need `/etc/machine-id`
(docs/testing/hostruntime-test-environment.md). It was the environment, not this change.

## 5. Status

- Design §7 step 2's TODO is closed, and the status line names this re-check.
- Register: CKP-05 notes the contract's state. No status changes. The recount from the rows
  gave 639 rows after the `395f18de` base merge, which brought in #821's CKP-99: open 164,
  needs-lab-evidence 47, accepted-risk-proposed 49, fixed 379. At review, after the next base
  merge (`2bb27e42`), the recount gives 640 rows: open 164, needs-lab-evidence 46,
  accepted-risk-proposed 49, fixed 381. After the last base merge (`241624bc`) it gives 642 rows:
  open 166, needs-lab-evidence 46, accepted-risk-proposed 49, fixed 381. Each matches the register's totals line at its commit;
  the changes come from the base, not from this change.
- Not done here: steps 3 to 7, which need the §9 security review. Reboot item 6 of the audit
  still needs either those steps plus CKP-05, or an owner decision that a typed refusal across
  a reboot is enough for M5 exit.
