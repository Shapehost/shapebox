# Retiring the failed d03 witness

This is a separate terminal-evidence and archive path for the failed 100-cycle
attempt. It preserves the exact report SHA `8a17711d05e584f9b3afd36340e6ab7ea3d2c7f64310fe2cdfce12f841f31d4a`,
its 12 recorded cycles and resume-13 failure. It cannot confer 100-cycle acceptance.
No lab or endpoint action has been executed by this source change.

After accepted ordinary recovery, failed-copy disposal, full source cleanup,
peer normal-stop reconciliation/deletion, and installation teardown, assemble
these private inputs:

- `receipts.json`: exactly `cleanup` (the complete typed
  `OrdinaryResumeCleanupResult`, embedding recovery and disposal) and `peer`
  (the exact normal `DeleteReceipt`). Do not replace these with booleans.
- `observation.json`: fresh `observed_at`, exact `vm_uuid` and `vm_boot_id`,
  `cp_acceptance` and `absence` objects matching the strict schema in
  `plan_network_d03_retirement.py`. CP observation must bind the exact cleanup
  and peer deletion IDs/digests, deleted machines, and zero remaining machine
  and checkpoint holds. Absence covers the original controller, all owned
  process lineages/cgroups/namespaces, services, paths, account, forwarding,
  original installation-plan hash and parent comparison. Retain the underlying
  observation bytes whose hashes are recorded. Do not assert absence from old
  inactive-unit observations or infer release from physical deletion.
- Fresh endpoint observation in the existing failed-endpoint schema, with the
  pinned machine/unit/binary, authenticated consumed journal at sequence at
  least 8249, ownership lock and exact service PID/start ticks.

Build `./scripts/lab/failed-network-terminal` from the reviewed combined source;
record its binary SHA256. The executable consumes bounded JSON on stdin and uses
actual Go typed contract validation, including nested recovery/disposal, all
three cleanup removal classes and exact peer deletion. The d03 selector requires
13 checkpoint pins, original boot, failed operation and original owner identity.
Synthetic fixture data cannot pass the real selector.

Run `collect_network_d03_terminal.py --report <original> --receipts <private-json>
--observation <private-json> --validator <absolute-reviewed-binary>
--validator-sha256 <pinned-sha> --output <new-private-terminal-json>`.
The collector validates supplied evidence and writes exclusively; it does not
observe hosts, authenticate CP responses or grant mutation authority. Its digest
is a provenance pointer, not remote attestation. Root must review the underlying
observations and deploy the exact reviewed collector/validator before relying on
this output. Inputs remain private owner-only regular files, never credentials.

`plan_network_d03_retirement.py --report <original> --terminal-evidence <terminal>
--endpoint-observation <endpoint> --output <new-plan>` is local and plan-only.
Both observation times must be within five minutes at planning and archival.
The original failed report remains unchanged; the successful-run evidence
adapter is never used for this failure.

After review and fresh re-verification, the executable archive path is
`archive_network_d03_witness.py` with the same three input flags plus
`--expected-machine-id 049e085666244635bd3195e5bf230590` and
`--expected-unit-sha256 6c5be20401a151f0a0a74cd0026cdd5b886a8409f30b3b699b89ce19a510eaf9`.
Only root on the endpoint may execute it. It reuses the existing exclusive
transition lock, unique intent, exact service stop, journal ownership lock,
same-filesystem rename, preserved credential and durable archive receipt.
It never generates an identity, starts a service, retries or rolls back.

The dedicated history reader pins all seven existing transition directories and
phase/plan/baseline bytes, plus all four nested fresh phase/plan identities and
bytes from root's read-only 17 November inventories. It verifies
the completed 4b53-to-d03 rotation, authenticated old sequence-1045 archive, and
current state directory/ownership-lock lineage. Journal inode may change with
atomic commits; directory/lock identity may not. Unknown/pending transitions or
changed historical bytes fail closed before stop. Historical directories and
the consumed journal are preserved. Any interruption requires explicit review
of the durable phase; never rerun the executor automatically.

A future fresh run is a separate reviewed configuration and activation action.
The archived d03 identity must never restart. Source tests do not establish
installed cleanup, endpoint archival, or any M0–M7 acceptance.

## Prerequisite status, 17 November 2026 16:00 UTC

Ordinary recovery, failed-copy disposal, full source cleanup and peer
stop/deletion are complete, and CP holds are zero. Typed receipt inputs were
exported to a protected lab file, `final-typed-receipts-1/receipts.json`
(`ce4c1483…`), which holds the cleanup result `3ef946b5…` and the peer
`DeleteReceipt` `1715d1ca…`. Installation teardown has **not** been performed:
services, paths, account 61002 and enabled forwarding remain. The absence fields
therefore cannot be true yet. Do not assemble `observation.json` or run the
collector, planner or archive adapter until a reviewed teardown has completed and
been independently observed. See the
[peer cleanup report](../reports/retained-d03-peer-cleanup-2026-11-17.md#boundary-and-what-remains).

## Status, 17 November 2026 16:52 UTC

The first teardown run [refused at `plan`](../reports/retained-d03-installation-teardown-2026-11-17.md)
on the managed run's fixture symlinks. Nothing was applied, so the absence fields
are still false and retirement remains blocked. The endpoint was not contacted.
The original witness, failed report and consumed journal are unchanged.

## Status, 17 November 2026 17:27 UTC

The third teardown run [applied and was independently observed](../reports/retained-d03-installation-teardown-2026-11-17.md#third-attempt-1723-utc-teardown-applied-and-independently-observed).
Services, installation paths, account 61002 and forwarding are absent on boot
`d7a1d856…`, and the parent comparison is equal. Retirement was **not**
attempted, and the endpoint was not contacted. These inputs are still missing:

- the fresh `cp_acceptance` and `absence` observation, assembled into
  `observation.json`;
- root review, and the pinned `failed-network-terminal` validator and collector;
- a fresh endpoint observation within five minutes of the lab02 observation;
- the separate execution review that the plan's `execution_allowed: false`
  requires.

Run retirement before execution-order step 2 reinstalls services on lab02:
after that, the absence fields can no longer be observed fresh.

## Status, 17 November 2026 18:05 UTC

Phase 1 produced a [retirement plan](../reports/failed-d03-witness-retirement-plan-2026-11-17.md)
without executing anything. Read-only pre-checks confirmed that lab02 is still
clean on boot `d7a1d856…` with CP holds at 0. They also confirmed the endpoint
matches every pin at sequence 8249 and that no `failed-d03…` target exists.

No merged tool can produce `cp_acceptance` while the restricted CP is stopped.
The read-only `d03-cp-observe` for that is in review in
[PR #347](https://github.com/ccycv/agents-cloud/pull/347). Until it merges, do
not assemble `observation.json` and do not run the collector or planner.

The plan also records three preparation needs:
- the original `result.json` is 0644, so it needs a hash-verified 0400 copy;
- the validator `1c9e9c26…` needs a copy in a 0700 directory;
- staging on lab02 and the endpoint needs approval.

The plan lists exactly what the execution review must check.

## Phase 2 prerequisites and approvals, 17 November 2026

Nothing in this section has been executed. It records the review of phase 1 and
the coordinator's decisions for phase 2, which collects evidence and plans only.

**CP observer.** [PR #347](https://github.com/ccycv/agents-cloud/pull/347) was
reviewed and merged at `2a27a7370c1744e2d7f26721f881b85d9f2d70ed`. Build
`./scripts/lab/d03-cp-observe` from exactly that revision with `golang:1.27.3`
and `CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath`. The expected
SHA-256 is `ed709d411d0bd710c6ac989b3c78be3b6560721b8409235fb46e4ebd4c8d2b5c`.
Reproduce it before staging, and stage only bytes with that hash. The
pre-review build `15d091ed…` is superseded and must not be used.

Its `--typed-receipts` input is the validator's stdout for `receipts.json`. Run
the validator copy with `receipts.json` on stdin and write stdout to a new 0600
file in the working directory. The observer's `--database-url-file` is the
retained root 0600 DSN file, used in place. Never copy, print or log it.

**Approved for phase 2.** These are file writes outside every installation path
and absence check. They are not installations or witness changes.

1. **Report copy.** Make a 0400 copy of `result.json` in the working directory
   and verify that it hashes to `8a17711d…`. Leave the original untouched,
   including its 0644 mode.
2. **Validator copy.** Copy validator `1c9e9c26…` as a single-link 0500 file
   into a root 0700 directory, and re-verify its hash.
3. **Lab02 working directory.** Create one new root-only (0700) directory with
   an exclusive create. It must not be inside, or equal to, any teardown source
   or any path that `install_paths_absent` checks. It holds the observer, the
   validator copy, the report copy, the Python package and private outputs.
4. **Endpoint source package.** Stage one reviewed source package in a new
   root-only directory on the endpoint. It must be outside the service's
   installation, state and transition directories.
5. **Python package.** The staged package must contain the full import closure
   of the collector, planner and archive adapter, plus the two d03 pin files:
   twelve files in total. The [phase 1 report](../reports/failed-d03-witness-retirement-plan-2026-11-17.md#tool-revisions)
   lists their hashes. Write a hash manifest for the package and verify it after
   staging.

These approvals cover collection and planning only. The plan's
`execution_allowed: false` stands. Running `archive_network_d03_witness.py`
still requires a separate execution review after planning, and then a fresh
window.

**Glue scripts must be committed before use.** Phase 2 needs two pieces of glue:

- the lab02 absence payload that produces the `absence` object;
- the endpoint observer wrapper that produces the
  `failed_endpoint_readonly_observation`.

Neither is in the repository. Neither was found in the phase 1 records, which
hold only the pre-check scripts. Do not run either from inline or ad hoc text.
Before any use, phase 2 must commit both under `scripts/lab/`, next to the
collector and planner, and merge them through a reviewed pull request. That
review must confirm each of the following:

- **Read-only.** No mutation and no service or process start. The only writes
  are exclusive new files in the approved working directory.
- **Exact field mapping.** The absence output has exactly the nine `ABSENCE`
  booleans plus `observation_sha256`, `installation_plan_sha256` (`beec032c…`)
  and `controller_qga_pid` (4268). Each boolean is derived only from the
  evidence the phase 1 report's absence mapping names, observed fresh. That
  includes all 13 teardown sources, and every 61002 database: `passwd`, `group`,
  `shadow`, `gshadow`, `subuid` and `subgid`. `observation_sha256` is the
  SHA-256 of the retained raw output bytes.
- **Endpoint schema.** The wrapper composes only the reviewed
  `D03Host`/`FailedArchiveHost` read path and emits the existing
  failed-endpoint schema.
- **No secrets.** No output contains credential bytes or credential digests, a
  DSN, a ticket, a journal MAC or manifest content.
- **Tests.** Tests cover the field mapping and refusal of partial evidence.

After the merge, record both scripts' paths and SHA-256 values at the merged
revision in this runbook. The staged bytes must match them.

**Open decision.** Three root-owned `/run` entries still carry the dangling
GID 61002. The absence glue review must decide, and record, whether these
entries fail `account_absent`. Phase 2 must not assume either answer.
