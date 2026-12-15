# G2 lab and reporting sample, 15 December 2026

The [selector](../../scripts/ci/g2_review.py) chose 36 of the 180 fixed
A8 rows at `d11f934e6`. The [register](../security/findings-register.md)
links the original reports by ID. The review below distinguishes current
test coverage from historical corrections and one-off operator actions.
A report correction alone cannot prove that a defect cannot recur.

## Current checks

At `fcb84e0c4` six Go checks passed with the race detector on macOS ARM64.
The nodeclient cancellation watcher failed on macOS because the journal
requires Linux openat2. It passed on Linux ARM64 with the cancellation
cleanup and dead resume tests in a network-disabled container using private
scratch space. All three are Linux results below. These checks used
Go 1.27.3. No installed guest was involved.

| Row | Source behavior and regression |
| --- | --- |
| TST-004 | Failed orientation retains teardown in the Android driver. `TestFailedOrientationActionDoesNotPanic` passed. |
| TST-038 | Soak interruption still drains and records failure. `TestInterruptedRunStillDrainsAndFails` passed. |
| TST-046 | The publication cancellation cleanup tool checks the intended lab identity. `TestValidationExactCanceledLabIdentity` passed on Linux. It does not exercise the historical outbox query against PostgreSQL. |
| TST-077 | `TestScrapeFailuresAreCategorised` passed in the soak package. The precise cancellation window still needs separate confirmation. |
| TST-078 | The corrected historical publication fixture passed `TestPublicationQueuedBulkCancellationThroughWatcher` on Linux. |
| TST-113 | The probe now supplies the accepted machine-command hash. `TestDeadResumeRecoveryPublishesExactExitAndRepairsLostJournal` passed on Linux. |
| TST-115 | `TestPythonWitnessReceiptInteroperability` passed against the Python consumer. |
| TST-144 | Both `TestCleanRunPassesAndDrains` and the deterministic `TestCleanRunDrainsLeftMachines` passed. One execution does not estimate flake frequency. |

Eight Python suites under `scripts/lab` ran 48 tests with no skips.
An initial isolated interpreter invocation could not import the adjacent
service split module. Running each script with `python3 -B` resolved it.

| Row | Suite and limits |
| --- | --- |
| TST-042 | `m3_browser_executor/test_stage.py` checked actual source pins. A stale viewer click was not reproduced. |
| TST-048 | `test_service_split_cleanup.py` covered missing namespaces and retention of owned namespaces. |
| TST-070 | `m3_browser_executor/test_guardian.py` checked verified absence after pending removal and refusal of another subject. |
| TST-075 | `test_cold_disposal_fixture.py` checked hashing protected Go bytes instead of reserialized Python objects. |
| TST-087 | `test_checkpoint_integrity_fixture.py` covered in-place changes and preservation. This run alone does not establish Python 3.9 compatibility. |
| TST-109 | `test_schema_scalar_callback.py` checked scalar output and size limits. It does not repeat the browser EOF scenario. |
| TST-111 | `test_preview_helper_fixture.py` checked bounded guest execution on startup. |
| TST-115 | `test_checkpoint_network_fixture.py` covered receipt and ledger handling. |

## Other sampled rows

These are source or report references. They still need a reviewer decision
on the adequacy of the evidence. No corresponding installed reruns took place.

| Row | Evidence and remaining limit |
| --- | --- |
| LAB-41 | The preflight report records the pending reboot. Repeat admission after kernel changes. |
| LAB-44 | The recovery preparation report corrected the command digest. Verify every new admission independently. |
| LAB-45 | The lab02 report corrects the import comparison. Recompute the dependency set on the shipping revision. |
| LAB-46 | The backup moved to the data volume. A placement correction cannot guarantee future free space. |
| LAB-49 | The ordinary recovery delivery runbook describes retaining the oneshot and checking typed service state. No live unit rerun. |
| LAB-54 | The upload failure report records the lost diagnostics. Historic output cannot be reconstructed. |
| TST-006 | Migration fixtures changed at `1c1416be` and `4ac8a6d7`. Check the upgrade history suite including `TestExecRetirementUpgradePreservesVersion44`. |
| TST-043 | The retained recovery report records a restore with views after the tool correction. No new view-specific restore here. |
| TST-053 | `file_stream_fixture.py` requires separate transfer and control state. Concurrent CLI transfer remains an installed check. |
| TST-055 | The register cites two deadline fixes. A complete repeat of all original failures remains outstanding. |
| TST-057 | The desktop constructors changed at `083166cf`. `TestDesktopDiscoveryPrincipalModeAndEpochBinding` exercises the fixture. |
| TST-062 | The historical clock rejection is retained. A fresh clock bound is required for every controller. |
| TST-081 | `TestHTTPTestSchemaDropTerminatesStragglingPoolTransactions` directly covers HTTP fixture cleanup. |
| TST-083 | The idle wake report corrects scope only. No driver regression identified. |
| TST-107 | `TestOversizedBodiesNeverReadPastBound` checks the HTTP body limit. |
| TST-118 | `TestPublicationAdmissionVMResetCheckpoint` uses the revised reset fixture from `cc5360c`. |
| TST-123 | `82b796b` selects the retention observer beside the executable. Verify on a host with a noexec run directory. |
| TST-124 | The recovery report records a fresh SSH connection. No multiplexing replay. |
| TST-125 | `test_real_fixture_hook_runs_after_restart_before_node_start` covers the generation hook. Review the separate account UI correction too. |
| TST-128 | `TestForwardingPrivateReadBoundAndType` was updated in `c6e8fd3`. Recheck the full environment matrix. |
| TST-133 | The witness plan records the staged dependency correction. Revalidate the next package manifest. |
