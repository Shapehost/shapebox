# Qualification recovery and historical journal lookup

The current increment implements a prerequisite: authenticated read-only lookup of one exact helper operation ID and a `node-agent smoke-inspect` CLI. Live verification passed in `service-split-4adad537b079` with cleanup and 156 matching source hashes; [report](../reports/m1-journal-inspection-2026-11-07.md). Review and merge remain pending. Lookup does not launch a guest, reset progress, retire a challenge or promote Ready.

## Why lookup is necessary

The current agent preserves its challenge and started marker before invoking smoke. A lost helper reply can leave `Started=true` without a local receipt even after the helper finished cleanup. Once the challenge expires, the automatic path stops before replaying the helper operation. Similarly, losing the control-plane acceptance reply can leave a receipt whose original acceptance exists remotely but is unknown locally. Neither situation permits assuming the runtime is absent or starting replacement work.

Lookup must authenticate the existing Unix peer boundary, accept only the canonical exact operation ID, and read protected durable journal records under the same workspace serialization boundary. It must retrieve historical completed receipts without demanding that current artifacts, preflight observations or host generation still match the historical run. Those differences affect present qualification, not whether old evidence exists. Return the original receipt unchanged; it cannot become fresh evidence through lookup.

Unknown operations return HTTP 200 with `found: false`; malformed journals return HTTP 409. Unfinished intents, inconsistent journals and uncertain cleanup refuse recovery. Absence is a lookup result, not authorization to reset or launch. Lookup never calls the runner, creates an operation, kills a PID or deletes evidence. An absence response alone does not authorize a new launch or resetting the agent's started marker.

## Recovery mutation contract

The recovery transaction now implements control-plane compare-and-swap retirement and durable client history. Bind recovery to node identity, generation, original request key, challenge ID and expected progress revision. Serialize it against the running agent and concurrent operator recovery. Persist recovery intent before changing current progress; preserve the old receipt, status and reason in immutable history before advancing to another challenge.

For a lost control-plane reply, query authenticated status for that exact challenge and recover its exact accepted result. Do not extend the original acceptance validity. If it is already expired, retain that acceptance as history and require fresh qualification. A fresh challenge requires a distinct request key and operation ID after safe retirement of the prior attempt.

A completed receipt with verified cleanup provides evidence for safe retirement, whether smoke succeeded or failed. From the release after REV_S3 this includes a clean receipt the helper journaled for the attempt's operation under another host generation (the generation changed between the node's probe and the helper's start): progress cannot hold it, so recovery keeps it in the archive record (`other_generation_receipt`), and the automatic path abandons such an attempt as `generation_changed` without retirement, as for any attempt superseded by a generation change. Recovery likewise checks a whole status reply, and the retirement acknowledgement, before copying any of it into progress. An unfinished intent, malformed journal or unverified cleanup blocks automatic retirement. A started local attempt with no helper record is ambiguous: safe advancement requires an authoritative serialized absence check and a durable tombstone preventing a delayed request from launching the old ID. The verified missing-operation fence now supplies durable same-ID launch denial after missing-only and residue checks. Unknown control-plane keys and uncertain runtime ownership still block. Never use a stored PID as ownership proof or erase a journal to make a retry appear fresh.

Generation-change and normal renewal history must remain part of the wider retention policy; do not infer that this explicit recovery increment defines automatic retention or garbage collection. Control-plane retirement must reject stale compare-and-swap revisions and prevent late results from reactivating retired qualification. Policy revocation, certificate/node revocation and current-generation validation still apply independently.

## Acceptance sequence

First prove lookup of a completed successful and clean failed receipt, unchanged replay after helper restart and artifact/preflight changes, rejection of unknown/unfinished/corrupt records, exact peer authorization, and zero new launches or journal mutations. Bind the source and live evidence to this lookup-only scope.

Then test full recovery separately: lost helper reply after expiration, lost acceptance reply, expired never-started challenge, changed generation, duplicate/concurrent recovery, and crashes before/after archive and progress publication. Every path must preserve evidence and prevent duplicate runtime ownership. Active or ambiguous runtimes remain blocked until explicitly reconciled; database epochs alone are not fencing.

M1 readiness is scoped Linux evidence. Runtime reconciliation, transactional scheduling/admission, complete installation/recovery/packaging and original M0 independent-host/off-host, Android checkpoint/cycle and active-I/O gates remain open.

## Verified lookup interface

The authenticated endpoint is `GET /v1/linux-smoke/receipts/{id}`. The CLI is:

```sh
node-agent smoke-inspect --helper-socket PATH --operation-id ID
```

Responses use `scope: linux_smoke_history`, `ready: false`, `found` and an optional original receipt. The actual run verified historical retrieval after artifact drift and helper restart while new launch was denied, with unchanged journal contents. Focused race tests passed for hostruntime (2.141 s), localhelper (6.262 s) and cmd/node-agent (1.012 s); vet passed. No reset, challenge retirement or full recovery action was added.

The separate 08:14:09Z parent observation preserved eight baseline container identities and normalized firewall rules. The previously recorded rtkit discrepancy remains, with 54/55 baseline services running.

## Explicit recovery increment — verified, review pending

The read-only lookup prerequisite merged in [PR #27](https://github.com/Shapehost/shapebox/pull/27) as `7fd7ea0fec92a7ea0890915cc4f6018b5eec7f8d`. The mutation contract passed final source-bound verification in `service-split-5505895f4a3a` with cleanup and 162 matching source hashes; [report](../reports/m1-qualification-recovery-2026-11-07.md). Review and merge remain pending.

The control plane accepts an authenticated status POST containing `{key}` and returns `found`, the original `challenge`, optional `accepted`, and `retired_at`/`retirement_key`. Retirement POST contains `{key, retirement_key, challenge_id, epoch, generation_sha256}`. It performs historical compare-and-swap under the certificate/node lock; exact retirement-key replay is immutable. Retirement clears a matching current qualification pointer and denies late acceptance. A generation change does not permit rewriting historical challenge identity.

The client implements a locked explicit `RecoverQualification` flow. It persists immutable history before clearing current progress, retaining the original challenge and evidence across lost responses. Started work without a completed helper receipt remains blocked, including missing helper history. Recovery itself never invokes guest launch. Lost accepted-result replies are recovered as original evidence without extending validity.

The operator entry point is:

```sh
node-agent qualification-recover --config FILE
```

For an installed node, stop the daemon and run recovery under its existing service credentials and sandbox. Do not copy raw credentials into ad hoc locations or run a second process against active daemon state. The actual service-context recovery and subsequent automatic qualification were verified in the linked report. This command is not a journal deletion, force-reset or automatic runtime-adoption mechanism.

Acceptance must cover successful clean-history retirement, exact retry after a lost retirement response, refusal for missing/unfinished helper evidence, archive-before-clear crash points and no guest launch during recovery. Concurrent control-plane result acceptance/retirement must serialize; historical replay cannot revive Ready. Normal qualification after safely completed recovery is a separate action with a fresh identity.

Status requires the current authenticated certificate but does not impose historical challenge freshness. An unknown key returns `found: false` and cannot be retired; the client must retain a possibly delayed attempt rather than erase its key. From the release after REV_S3, recovery of key-only progress (no challenge stored) that meets `found: false` clears only its own retirement marker, which no retirement request ever carried, keeps the key, and reports the typed unknown-key result; the automatic path then repeats the same idempotent challenge request. Key-only progress is the only case it clears: a stored challenge with `found: false` is refused, with progress and marker kept, and any other field in a `found: false` reply is refused as an invalid status. The original accepted result remains unchanged by retirement. The first retirement timestamp/key is immutable: same-key replay succeeds and a different retirement key conflicts. Effective inventory additionally excludes retired qualification, even independently of pointer clearing. These control-plane semantics passed the recorded tests and actual recovery flow.

## Final evidence and remaining boundaries

Final run `service-split-5505895f4a3a` passed with cleanup and 162 matching source hashes. It recovered a lost local receipt and acceptance response, preserved the exact archive, rejected late acceptance of the retired challenge with HTTP 409, then completed automatic qualification using a new key and operation ID. The recovery command itself did not launch that replacement guest; automatic qualification was the subsequent action.

The earlier passing run `service-split-548f406b16c9` remains evidence for the revision before final save-retry fixes. It is not relabeled as final-source proof. Final race checks passed for enrollment (13.458 s), HTTP (3.102 s), migrations (8.221 s), command package (1.011 s), and the final nodeclient save-retry revision (1.628 s); vet passed. The 08:21:24Z parent observation preserved eight baseline container identities and normalized firewall rules; the existing rtkit discrepancy remains at 54/55 baseline services.

Retirement/history now includes a separately verified missing-operation fence. Automatic history-retention policy and fenced reconciliation of ambiguous runtimes remain unimplemented. These remain explicit gaps, alongside broader M0–M7 acceptance.

## Missing-operation fence increment — verified, review pending

Explicit recovery merged in [PR #28](https://github.com/Shapehost/shapebox/pull/28) as `3d9c173c03712ab58ab59ef55f0b6c755047fbba`. The next increment handles a started local operation whose helper journal has no operation record. Final run `service-split-c4390aa3e763` passed with cleanup and 167 matching hashes; [report](../reports/m1-qualification-fencing-2026-11-07.md). Review and merge remain pending.

The helper will write a durable `.fence.json` for an exact missing operation under the same workspace lock used by launch and history. It must first verify absence of intent/receipt and owned runtime residue. The fence makes a delayed launch of that ID fail rather than treating absence as permission to start. Existing operations, uncertain residue, inconsistent journals and invalid ownership must refuse fencing. A receipt may be inspected through existing history, not overwritten by a fence.

The client persists the returned fence proof before requesting control-plane retirement. A remotely accepted qualification combined with missing helper evidence is contradictory and blocks recovery; it cannot be normalized into a missing attempt. The fence is evidence about one operation ID, not proof that every runtime on the host is absent or authorization for arbitrary cleanup.

Required acceptance includes missing-only fence creation and exact replay; delayed same-ID launch rejection across helper restart; launch-versus-fence serialization; residue/unfinished/corrupt refusal; and durable retry after write/fsync or response loss. A partially written or unsynced fence must fail closed. The client must survive a crash after helper fence but before local proof save, and after proof save but before retirement, preserving the original operation identity and archive. Verify that no fence path silently discards prior intent, receipt or accepted control-plane evidence. Final source-bound live evidence is required before claiming this gap closed.

Final fence verification `service-split-c4390aa3e763` passed cleanup and 167 source hashes. Focused race tests passed: hostruntime 2.773 s, localhelper 6.266 s, nodeclient 2.155 s and command package 1.012 s; vet passed. Earlier attempts `service-split-08a543a8f5a0` and diagnostic `service-split-636bd79485b5` failed a harness replay check with cleanup: the replay command used the wrong socket path and stderr reported that the helper path must be a Unix socket. The corrected final harness used the same product source. These attempts remain historical rather than product fencing failures.

The 08:29:03Z parent observation preserved eight baseline container identities and normalized firewall rules, with the existing rtkit discrepancy at 54/55 baseline services. Unknown control-plane keys, uncertain runtime ownership and retention remain open. Next implementation priority is transactional VM admission/capacity and general runtime reconciliation, not further qualification-only expansion.
