# M4 compressed dispatch foundation — 2026-11-14

This is a source and local-test increment at `805083ba3066a424f7058ded1eaf59dea3bd3277`. It binds compressed publication identity through control-plane records, helper commands, and node transfers, while **fresh managed v2 publication and restore remain disabled**. It does not establish a new VM runtime acceptance, off-host recovery, or completion of M4. Final combined native race checks, PostgreSQL integration checks, affected builds and source review passed. Runtime qualification remains separate.

## Identity and authority boundaries

The optional `publication_format` contains the exact tuple `version: 2`, `format: raw-zero-gzip-v2`, and `encoder_profile: gzip-best-speed-go1.27.3-profile1`. Nil retains legacy v1 JSON and hashes. Explicit empty, unsupported, or mixed tuples fail validation. Export envelope version 1 requires a nil selector; envelope version 2 requires the exact v2 selector. Runtime encoder availability is checked separately from historical command validity.

Migration 0026 adds persisted format columns with strict tuple constraints and legacy defaults. Publication projections expose the optional selector. Dispatch and restore descriptors bind it to existing command hashes and check it against persisted publication identity. Expected-version restoration preserves manifest hash and source binding; it does not probe an alternate version. Cold restart retains origin metadata and does not reimport either version.

Fresh v2 admission is hard-denied after exact idempotency replay comparison, before new quota holds or work. A changed selector under the same key conflicts. Fresh v2 dispatch, begin/read authority, managed restore admission, and initial restore authority are also denied. There is no public enable flag or operator configuration presented as qualification proof. Exact historical result, cancellation, and release handling remains available, including with the publication backend disabled.

The node shares one cancellable transfer slot across publication, verification, and import bulk work. Slot waiting does not hold the general client mutex; cancellation does not release another operation's permit. The queued-cancellation test at the final source revision exercises the watcher and drain path while another transfer retains the permit. Terminal reconciliation avoids acquiring a bulk slot unnecessarily. This concurrency bound is not a qualified memory budget: the existing 40 MiB publication staging reservation charges disk, not heap or RSS. Process memory policy, enforcement, and compatibility qualification remain necessary before managed v2 enablement.

## Executed local validation

Final PostgreSQL 16 validation ran against a private replacement fixture with a private URL supplied only through `AGENTS_CLOUD_TEST_DATABASE_URL`:

```text
go test -p 1 -tags integration ./internal/machines ./migrations \
  -run 'Publication|Restore|SnapshotRecovery' -count=1
machines: PASS 19.831s
migrations: PASS 1.490s
```

The focused new tests cover legacy admission request bytes, fresh v2 rejection without new holds, selector-sensitive idempotency, exact historical v2 admission replay, denial of pending v2 dispatch and fresh restore, SQL tuple rejection, historical v2 verification/result replay/release, retained remote accounting, and historical v2 cancellation drain/release with cleanup debt. Existing selected publication, restore, and recovery projection regressions passed. Local unit tests, vet, and diff checks passed. Linux node-agent/control-plane and native CLI builds passed at the stated final source revision, as recorded by the root executor.

The migration test upgrades an **empty publication schema** from version 25, verifies its unchanged migration checksum, checks non-null defaults for all three added columns, and repeats application. It does not itself seed and upgrade an existing publication row. Existing v1 publication admissions and projections are exercised after migration by the regression suite.

The v2 historical control-plane tests seed previously dispatched command records explicitly; they do not demonstrate that fresh managed v2 admission is enabled. They cover v2 publication completion and cancellation cleanup, not a dedicated PostgreSQL lifecycle test of a previously imported v2 restore followed by import abort. Existing restore-abort regression tests remain legacy coverage. Shared descriptor validation and node tests provide source-level compatibility checks but do not replace that future v2 abort lifecycle acceptance.

The final combined Darwin/ARM64 race run passed at the frozen source revision: nodeclient 24.057s, hostruntime 8.494s and machines 1.326s. Migrations has no ordinary test files; its actual PostgreSQL integration tests passed separately above. [Race output](evidence/m4-compressed-dispatch/compressed-dispatch-final-race.log), [PostgreSQL output](evidence/m4-compressed-dispatch/compressed-dispatch-cp-final-tests.log), and [643 source hashes plus build hashes](evidence/m4-compressed-dispatch/source-validation.json) preserve the validation boundaries.

## Retained failures and fixture cleanup

The first database attempt found an error in the new historical release test: its constructed `ExportStatus` omitted `Version` and `CommandSHA256`. The test returned `invalid machine request`. The fixture construction was corrected; no production validation was weakened. Its original raw log was overwritten during the next attempt. [the initial failure excerpt](evidence/m4-compressed-dispatch/compressed-dispatch-cp-initial-fixture-failure-excerpt.txt) is explicitly a reconstructed transcript excerpt, not an original raw log.

The second attempt encountered an unexpected EOF followed by PostgreSQL recovery-mode errors (`57P03`). The original private container exited with status 1 and was removed by `--rm`, so its server logs were unavailable. Docker events showed exit/destruction and no OOM event. **The cause is unconfirmed**; neither an OOM diagnosis nor a product regression is established. The retained test output is [the recovery-failure log](evidence/m4-compressed-dispatch/compressed-dispatch-cp-recovery-failure.log).

The replacement fixture retained its container for inspection and used 512 MiB tmpfs, a 768 MiB memory limit, 32 MiB shared buffers, 64 MiB maximum WAL, 32 MiB minimum WAL, and a 30-second checkpoint interval. Fsync and database integrity checks were not weakened. The final tests above passed on this replacement.

[Root cleanup evidence](evidence/m4-compressed-dispatch/compressed-dispatch-db-cleanup.json) reports the replacement schemas empty, the private container removed, and private configuration files removed. The seven pre-existing local containers were unchanged. These are local fixture cleanup claims; no credentials are included in this report.

## Remaining acceptance gates

Migration 0026 has not been applied to the lab VM by this increment, and no managed v2 runtime enablement is claimed. Later work must establish process memory enforcement and compatibility policy, managed v2 publication and restore acceptance including interrupted cleanup/abort, and the independent-host/provider recovery gates retained by the full M4 plan. Earlier codec/local storage evidence remains separate from this dispatch foundation.
