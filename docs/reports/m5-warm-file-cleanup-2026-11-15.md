# Warm-descendant file cleanup validation

Status: **bounded installed acceptance passed** in run `service-split-d5b51cbf1b94` at product source `57dd1cf`, in **429.074301s**, with `passed: true` and normal `cleanup_verified: true`. Physical partial staging, an fsynced writer and the same RAM process survived two signed checkpoint cycles; historical release, successor preservation and typed cleanup passed. All 1,105 source hashes and five binary pins remained unchanged. Earlier failed runs and separate maintenance remain distinct. This does not complete M5.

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

The [contract/runbook](../warm-file-cleanup.md) specifies the required actual partial-upload, disk-write, suspend/resume, stale-data refusal, exact historical release, successor preservation, lost-response replay and normal teardown evidence. The combined run below establishes that bounded scope; no lost-response injection or live concurrent helper-busy test is claimed. Bounds of 32 requested hops, unchanged guest boot/file-agent epoch and conservative refusal of mixed cold/stopped/recovered ancestry remain explicit. Lookup is metadata only; a terminal old-command receipt is still required to release its hold. Independent-host/storage and broader M0–M7 requirements remain open.

## First installed attempt and scoped corrections

Run `service-split-91afc5eedce9` used fresh full-guest `candidate-HFaai4vp`. The initial upload client sent a 65,548-byte WebSocket message (12-byte file-frame header plus 65,536-byte payload), exceeding the existing 65,536-byte transport-message limit. The guest stage observer then failed before any checkpoint suspension. The original result remains unchanged; this is not a checkpoint-consistency failure or an accepted warm-cleanup run.

Client correction `b38080fe221072c16cfea6a6c4ca4e8642b66df3` splits the same file-frame bytes across 32,768/32,768/12-byte WebSocket messages. A regression against the production stream adapter rejects the original message and verifies the corrected bytes. Native race checks passed in **1.558s**, with vet passing and source review clear. Production transport and payload limits are unchanged.

Observer correction `cd174e4` preserves bounded metadata/hash diagnostics and fixed failure labels only for the owned stage probe. Guest execution uses the existing UID/GID 0 authority; no spool permissions changed. Ten focused Python tests passed in **0.411s**. The new diagnostic test initially timed out because macOS `stat` lacks the production Linux flags; its test-only bounded stat fixture corrected that environmental mismatch without changing the guest probe.

Actual Linux preparation at `03263e5` passed seven client race tests in **1.117s**, vet and the focused eight-test Python selection in **0.017s**; the earlier native combined 20-test selection is separate. Root independently verified all **1,105 source hashes and five binary pins** unchanged after the failed run. At 01:29:50 UTC, owned installation/service/account/runtime paths were absent, forwarding was 0 and no owned network namespaces remained. Local storage remained active and the old quarantine remained preserved. Parent containers, services and firewall matched the current baseline. At that checkpoint corrected installed acceptance remained pending; those cleanup observations do not convert the first failed run into a pass.

## Second installed attempt: client join failure and separate maintenance

Retry `service-split-0a3ae6fb2122` passed the physical partial-stage check and reached the first signed Suspend. The fixture accepted the remote `stream_closed` event, then `process.wait(timeout=10)` timed out while the client joined its inherited stdin reader. Resume was not reached. Normal network recovery refused the retained checkpoint graph; the original run remains failed with cleanup false.

Client correction `57dd1cf7b1be2edb9cff2d436d8b114678d9b79f` duplicates the inherited pipe with nonblocking and close-on-exec flags and wraps a pollable file before admission. Closing that reader can interrupt and join it while the parent still owns an open writer. The real subprocess regression passed natively and exact source review found no blocker. At that checkpoint actual Linux validation and the next installed retry remained pending; no Python EOF workaround or transport-limit relaxation was introduced.

Separate maintenance completed at **01:38:38 UTC** using signed checkpoint collection `13edd0d7a9c13129f004d78fa1a5f2e5` and ordinary peer deletion `82d56563009a196c57e9b1cc45ca8eba` from genuine stopped state. Owned runtime/installation paths, networking, disposable schema and account cleanup were verified. This is fixture disposal, **not a CP reservation-release claim**. The original failed-result SHA-256 remains `d96f7b82eb662dabf3c3594a8b5c451f31e23be7efd2fa1564e8a0d8062324ce`. Root retained the original report, separate maintenance receipt and runtime metadata under the local `runtime-attempt-2/guest-report` evidence directory. No raw private runtime metadata is published by this documentation update.

## Accepted installed run

Run `service-split-d5b51cbf1b94` physically observed **65,536 bytes** of the declared 1 MiB PUT, device **65040**, inode **18**, SHA-256 `156c38442089c1323d3e3ba549a6ac24341c47e8b6367bec4740c9b8c865826e`. The exact original command and allocated inode persisted through both warm hops. This observation is not a per-chunk protocol acknowledgement.

The partial socket opened at **01:42:33.514487247 UTC** and closed remotely at **01:42:39.992979838 UTC**, after Suspend began and before the captured attachment expiry **01:43:03.520142 UTC**. The recorded elapsed time was **6,478ms**, with no client timeout or terminal status. Thus ordinary lease/client expiry was not counted as Suspend closure.

The fsynced writer retained PID **714**, start ticks **9476** and boot `9f7aec96-4eaa-4d1d-857f-69db19ffa78c`; acknowledged disk sequences advanced **12 → 43** and **50 → 81**. The independent RAM counter retained PID **644**, start ticks **6698**, and values **100006 → 100056 → 100094**. Existing clock, disk-marker, source-exit and peer-preservation assertions passed.

Original staging was explicitly released at **01:45:00.782273845 UTC**, well before its **01:52:30.573621 UTC** command expiry. Stale data tickets were denied. A new partial transfer using the same basename remained unchanged and connected during exact replay of the old terminal receipt, then was explicitly released. Because the old transfer was already terminal in CP, this demonstrates CP replay preservation of successor work; helper busy/no-cancel behavior remains source/unit evidence. **No lost-reply fault was injected.** The successor remained a partial stage; preservation of an already published same-name destination is Linux engine unit evidence, not live proof from this run. Both live variants remain open.

Both checkpoints retired, normal typed collection completed, and checkpoint/machine reservations were released. The generic per-cycle `exact_key_replay` field is false for the first cycle and true for the second because of its existing custom-strategy field rule. The custom strategy independently asserts exact suspend and resume key replay in both cycles; the original result is preserved without rewriting that generic field.

Final independent observation at **01:47:16.641688 UTC** confirmed owned installation, runtime, work and service paths absent, account absent, forwarding **0**, and no network namespaces. Local storage remained active and the old quarantine remained intentionally preserved. Root verified the 1,105 source hashes and five binary pins before/after; sanitized accepted evidence is being archived separately from the two failed runs and maintenance. Broader M5 failure boundaries, old-boot recovery, mixed ancestry and independent-host/storage qualification remain open.

## Claimed-attempt retirement bridge

The claimed-resume recovery composition adds optional `retired_attempts` to a
warm cleanup hop. Omitting it preserves the prior JSON bytes and grant hash.
A hop may span consumed generations only when every intervening attempt has a
bounded, contiguous typed retirement history with distinct operation/assignment
identities, matching node and manifest, linked predecessor digests, and retained
quarantine/receipt identities. The final target still requires a real completed
resume receipt; a retirement never acts as a successful resume or process exit.

The host reconciles every resume intent against either its exact retirement
command/result and ownership history or its actual final resume result. Missing,
foreign, duplicated, or unmatched intents fail closed. The control plane includes
the completed ownership history in the signed cleanup envelope and limits actual
checkpoint hops to 32; its prior generation-delta shortcut could reject legitimate
retired generations. The existing 64 KiB envelope and 16 retirements per checkpoint
bounds remain enforced.

This permits historical file-transfer lookup/release only. It grants no old
read/write/commit authority and does not dispose of checkpoint quarantine or
release its storage reservation. Legacy checkpoint disposal remains unsupported
for these retained copies.

Native contract/host tests cover exact legacy bytes/hash, one and sixteen retired
attempts, thirteen malformed proof cases, and twelve host graph mismatch cases.
`TestFileTransferWarmCleanupAcrossRetiredAttempt` exercises normal control-plane
retirement and retry before requesting a signed historical release, and checks
that missing final resume evidence fails without releasing the transfer hold.
Compiling this integration test without PostgreSQL skips it; actual database and
runtime evidence must be recorded separately by the coordinator.
