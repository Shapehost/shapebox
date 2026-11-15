# Warm-descendant file cleanup validation

Status: the signed contract and CP/helper/relay integration have passed the source checks below. Installed cleanup after warm resume and active-I/O checkpoint acceptance remain **pending**. This report does not close M5 or supersede the separate private-preview acceptance ledger.

## Reviewed source

- `359a323`: immutable original-command/current-target envelope, ordered bounded lineage, separate release and metadata lookup grants.
- `a7dcddc`: helper and fleet verification of protected ownership, intermediate exits, current process and guest epoch; live successor streams return busy without cancellation.
- `88c5a440046c4ba2191f8b8b6d6389628f040304`: CP historical target selection, transient relay envelope and exact original-command receipt reconciliation.

Read-only integration review of the latter two revisions found no blocking issue. The shared contract's initial draft incorrectly required increasing assignment epoch; it was corrected before commit to epoch 1 for each new assignment, matching existing resume semantics. The regression covers two warm hops.

## Reported source validation

The coordinator ran `go test -race ./internal/executiongrant ./internal/guestfilestream -count=1`: execution grants **1.875s**, guest file stream **1.465s**. `go vet ./internal/executiongrant ./internal/guestfilestream` and `git diff --check` passed.

The helper implementer reported final focused warm race checks: hostruntime **1.393s**, localhelper **1.364s**, with vet passing. These include graph/proof substitution, actual guest-epoch mismatch, unchanged original command and joined-versus-live stream handling.

Root reported actual disposable PostgreSQL race checks matching `^TestFileTransfer`: six top-level tests with subtests passed in **5.343s**, including multi-hop cleanup and concurrent lifecycle/admission. Added system-reconciliation assertions subsequently passed in **2.441s**, with the same final CP source revision. Relay/HTTP focused native checks and vet were reported passing by their implementer. Exact sanitized execution logs and any later Linux qualification must be archived separately; these reported checks are not an installed runtime receipt.

## Remaining acceptance

The [contract/runbook](../warm-file-cleanup.md) specifies the required actual partial-upload, disk-write, suspend/resume, stale-data refusal, exact historical release, successor preservation, lost-response replay and normal teardown evidence. No such combined run is claimed here. Bounds of 32 requested hops, unchanged guest boot/file-agent epoch and conservative refusal of mixed cold/stopped/recovered ancestry remain explicit. Lookup is metadata only; a terminal old-command receipt is still required to release its hold. Independent-host/storage and broader M0–M7 requirements remain open.
