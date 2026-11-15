# Warm-descendant file cleanup validation

Status: retry `service-split-0a3ae6fb2122` reached a verified partial stage and the first signed Suspend, then failed joining the client process before Resume. Its original normal-cleanup result is false. Separate signed maintenance completed at 01:38:38 UTC; this does not convert the failed run into a pass or prove normal CP reservation release. The client fix is reviewed; corrected installed acceptance remains pending. M5 remains open.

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

## First installed attempt and scoped corrections

Run `service-split-91afc5eedce9` used fresh full-guest `candidate-HFaai4vp`. The initial upload client sent a 65,548-byte WebSocket message (12-byte file-frame header plus 65,536-byte payload), exceeding the existing 65,536-byte transport-message limit. The guest stage observer then failed before any checkpoint suspension. The original result remains unchanged; this is not a checkpoint-consistency failure or an accepted warm-cleanup run.

Client correction `b38080fe221072c16cfea6a6c4ca4e8642b66df3` splits the same file-frame bytes across 32,768/32,768/12-byte WebSocket messages. A regression against the production stream adapter rejects the original message and verifies the corrected bytes. Native race checks passed in **1.558s**, with vet passing and source review clear. Production transport and payload limits are unchanged.

Observer correction `cd174e4` preserves bounded metadata/hash diagnostics and fixed failure labels only for the owned stage probe. Guest execution uses the existing UID/GID 0 authority; no spool permissions changed. Ten focused Python tests passed in **0.411s**. The new diagnostic test initially timed out because macOS `stat` lacks the production Linux flags; its test-only bounded stat fixture corrected that environmental mismatch without changing the guest probe.

Actual Linux preparation at `03263e5` passed seven client race tests in **1.117s**, vet and the focused eight-test Python selection in **0.017s**; the earlier native combined 20-test selection is separate. Root independently verified all **1,105 source hashes and five binary pins** unchanged after the failed run. At 01:29:50 UTC, owned installation/service/account/runtime paths were absent, forwarding was 0 and no owned network namespaces remained. Local storage remained active and the old quarantine remained preserved. Parent containers, services and firewall matched the current baseline. Corrected installed acceptance remains pending; these cleanup observations do not convert the failed run into a pass.

## Second installed attempt: client join failure and separate maintenance

Retry `service-split-0a3ae6fb2122` passed the physical partial-stage check and reached the first signed Suspend. The fixture accepted the remote `stream_closed` event, then `process.wait(timeout=10)` timed out while the client joined its inherited stdin reader. Resume was not reached. Normal network recovery refused the retained checkpoint graph; the original run remains failed with cleanup false.

Client correction `57dd1cf7b1be2edb9cff2d436d8b114678d9b79f` duplicates the inherited pipe with nonblocking and close-on-exec flags and wraps a pollable file before admission. Closing that reader can interrupt and join it while the parent still owns an open writer. The real subprocess regression passed natively and exact source review found no blocker. Actual Linux validation and the next installed retry remain pending at this checkpoint; no Python EOF workaround or transport-limit relaxation was introduced.

Separate maintenance completed at **01:38:38 UTC** using signed checkpoint collection `13edd0d7a9c13129f004d78fa1a5f2e5` and ordinary peer deletion `82d56563009a196c57e9b1cc45ca8eba` from genuine stopped state. Owned runtime/installation paths, networking, disposable schema and account cleanup were verified. This is fixture disposal, **not a CP reservation-release claim**. The original failed-result SHA-256 remains `d96f7b82eb662dabf3c3594a8b5c451f31e23be7efd2fa1564e8a0d8062324ce`. Root retained the original report, separate maintenance receipt and runtime metadata under the local `runtime-attempt-2/guest-report` evidence directory. No raw private runtime metadata is published by this documentation update.
